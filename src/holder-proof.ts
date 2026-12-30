// Proof that the caller holds the key of the DID it names, for this request and this host.
// Invariant: docs/invariants/holder-proof-per-request.md, which also has an example.
//
// The agent signs the request as an HTTP Message Signature (RFC 9421) with the Ed25519 key
// of its DID. api.moltrust.ch uses the same scheme for its own endpoints but covers other
// components, so a signature made for one is refused by the other.
//
// The profile is narrow so that two implementations cannot disagree: one signature; covered
// components "@method", "@authority", "@path" and "@query", in any order; parameters created,
// nonce, keyid and alg="ed25519" required, expires and tag allowed, nothing else.
//
// WebCrypto and no node: import, because the Hono adapter also runs on edge runtimes.

const COMPONENTS = ['@method', '@authority', '@path', '@query'];
const MAX_AGE_S = 60;
const MAX_SKEW_S = 30;
/** A nonce is remembered one second longer than a signature carrying it can be accepted. */
const NONCE_MS = (MAX_AGE_S + MAX_SKEW_S + 1) * 1000;
/** After a rotation the retired key is still accepted for at most this long. */
const KEYS_MAX_AGE_MS = 60_000;
/** A DID document is read again after this long at the earliest, also for a key it does not list. */
const KEYS_RETRY_MS = 10_000;
const KEYS_TIMEOUT_MS = 5_000;
/**
 * What one middleware keeps in memory at most. Above the limits for nonces it refuses:
 * forgetting one would let its request through a second time.
 */
export const LIMITS = { nonces: 100_000, noncesPerDid: 10_000, dids: 1_000 };

const PARAMS = String.raw`;[a-z]+=(?:\d{1,15}|"[^"\\]*")`;
const SIGNATURE_INPUT = new RegExp(String.raw`^([a-z][a-z0-9_-]*)=(\(([^()]*)\)((?:${PARAMS})+))$`);
const PARAM = /;([a-z]+)=(?:(\d{1,15})|"([^"\\]*)")/g;
const SIGNATURE = /^([a-z][a-z0-9_-]*)=:([A-Za-z0-9+/]{86}==):$/;
const NONCE = /^[\x21-\x7e]{8,128}$/;

export interface HolderProofOptions {
  /**
   * Host under which agents call this service, read as in an https URL: 'shop.example', or
   * 'shop.example:8443' if the port is not 443. For plain http, as in a local test, leave out
   * port 80. Plain http on port 443 is not supported.
   */
  authority: string;
}

export type HolderProofRefusal =
  | 'no_proof'
  | 'malformed_proof'
  | 'proof_of_another_did'
  | 'proof_expired'
  | 'no_such_key'
  | 'invalid_signature'
  | 'proof_already_used';

/** Sent with every refusal: an agent that never signed a request learns here what is expected. */
export const PROOF_MESSAGE = 'This service accepts a DID only with a signature over the request by the key of that DID: '
  + 'https://github.com/MoltyCel/moltrust-sdk/blob/main/docs/invariants/holder-proof-per-request.md';

export interface SignedRequest {
  method: string;
  /** Request target as received, with the query; an absolute URL is accepted. */
  url: string;
  headers: Record<string, string | string[] | undefined>;
}

/** Null when did is proven, else the reason. Throws when that cannot be decided: no key lookup, no room for the nonce. */
export type HolderProofCheck = (did: string, request: SignedRequest) => Promise<HolderProofRefusal | null>;

/** The host agents sign. Never taken from the request: its Host header is the caller's claim. */
function configuredAuthority(options: HolderProofOptions): string {
  const authority = options?.authority;
  if (typeof authority === 'string' && /^[^\s/?#@\\]+$/.test(authority)) {
    try {
      return new URL(`https://${authority}`).host;
    } catch { /* refused below */ }
  }
  throw new TypeError("requireHolderProof needs { authority: 'shop.example' }, the host agents call");
}

function bytes(b64: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

/** Key ID -> public key as hex, for the keys the DID may authenticate with now. */
async function fetchKeys(did: string, apiBase: string): Promise<Map<string, string>> {
  const res = await fetch(`${apiBase}/identity/resolve/${encodeURIComponent(did)}`, {
    redirect: 'error', signal: AbortSignal.timeout(KEYS_TIMEOUT_MS),
  });
  const keys = new Map<string, string>();
  if (res.status === 400 || res.status === 404) return keys;
  if (!res.ok) throw new Error(`DID resolution failed: ${res.status}`);
  const doc = await res.json() as any;
  if (doc?.id !== did || doc.deactivated) return keys;
  // A retired key stays under verificationMethod; only the key in force is listed here.
  const inForce: unknown[] = Array.isArray(doc.authentication) ? doc.authentication : [];
  for (const method of Array.isArray(doc.verificationMethod) ? doc.verificationMethod : []) {
    if (inForce.includes(method?.id) && !method.revoked && /^[0-9a-f]{64}$/i.test(method.publicKeyHex)) {
      keys.set(method.id, method.publicKeyHex);
    }
  }
  return keys;
}

/**
 * The check for one middleware. Keys and used nonces are kept per middleware, in memory:
 * two middlewares on one route both accept the same request, and a second process does not
 * know the nonces of the first.
 */
export function holderProofCheck(options: HolderProofOptions, apiBase: string): HolderProofCheck {
  const authority = configuredAuthority(options);
  /** askedAt is when the request was sent, so the keys are never older than it says. */
  const keysByDid = new Map<string, { askedAt: number; keys: Map<string, string> }>();
  const keysAsked = new Map<string, Promise<Map<string, string>>>();
  const usedNonces = new Map<string, { until: number; did: string }>();
  const noncesByDid = new Map<string, number>();

  /** Entries go in with a constant lifetime, so the oldest come first. */
  function dropExpired(): void {
    const now = Date.now();
    for (const [nonce, { until, did }] of usedNonces) {
      if (until > now) break;
      usedNonces.delete(nonce);
      const left = noncesByDid.get(did)! - 1;
      if (left > 0) noncesByDid.set(did, left);
      else noncesByDid.delete(did);
    }
  }

  async function askForKeys(did: string): Promise<Map<string, string>> {
    const askedAt = Date.now();
    const keys = await fetchKeys(did, apiBase);
    keysByDid.delete(did);
    keysByDid.set(did, { askedAt, keys });
    if (keysByDid.size > LIMITS.dids) keysByDid.delete(keysByDid.keys().next().value!);
    return keys;
  }

  async function findKey(did: string, keyid: string): Promise<string | undefined> {
    const known = keysByDid.get(did);
    if (known) {
      const age = Date.now() - known.askedAt;
      const key = known.keys.get(keyid);
      if (age >= 0 && age < (key ? KEYS_MAX_AGE_MS : KEYS_RETRY_MS)) return key;
    }
    // Requests that arrive together share one lookup. A failed one is not kept.
    let asked = keysAsked.get(did);
    if (!asked) {
      asked = askForKeys(did).finally(() => keysAsked.delete(did));
      keysAsked.set(did, asked);
    }
    return (await asked).get(keyid);
  }

  return async (did, { method, url, headers }) => {
    dropExpired();
    const input = headers['signature-input'];
    const signature = headers['signature'];
    if (!input || !signature) return 'no_proof';

    const parsed = typeof input === 'string' ? SIGNATURE_INPUT.exec(input.trim()) : null;
    const value = typeof signature === 'string' ? SIGNATURE.exec(signature.trim()) : null;
    if (!parsed || !value || parsed[1] !== value[1]) return 'malformed_proof';
    const [, , signatureParams, componentList, paramList] = parsed;

    const components = componentList.split(' ');
    if (components.length !== COMPONENTS.length
      || !COMPONENTS.every((c) => components.includes(`"${c}"`))) return 'malformed_proof';

    const params: Record<string, string | number> = Object.create(null);
    for (const [, name, integer, text] of paramList.matchAll(PARAM)) {
      if (name in params) return 'malformed_proof';
      params[name] = integer !== undefined ? Number(integer) : text;
    }
    const { created, nonce, keyid, alg, expires, tag, ...unknown } = params;
    if (typeof created !== 'number' || typeof nonce !== 'string' || !NONCE.test(nonce)
      || typeof keyid !== 'string' || alg !== 'ed25519'
      || (expires !== undefined && typeof expires !== 'number')
      || (tag !== undefined && typeof tag !== 'string')
      || Object.keys(unknown).length > 0) return 'malformed_proof';

    if (!keyid.startsWith(did + '#')) return 'proof_of_another_did';
    const now = Date.now() / 1000;
    if (created > now + MAX_SKEW_S || now - created > MAX_AGE_S
      || (expires !== undefined && expires <= now)) return 'proof_expired';

    const publicKey = await findKey(did, keyid);
    if (!publicKey) return 'no_such_key';

    const target = url.replace(/^https?:\/\/[^/?#]*/i, '');
    const at = target.indexOf('?');
    const values: Record<string, string> = {
      '"@method"': method.toUpperCase(),
      '"@authority"': authority,
      '"@path"': (at < 0 ? target : target.slice(0, at)) || '/',
      '"@query"': at < 0 ? '?' : target.slice(at),
    };
    const base = [...components.map((c) => `${c}: ${values[c]}`), `"@signature-params": ${signatureParams}`].join('\n');
    const raw = Uint8Array.from(publicKey.match(/../g)!, (h) => parseInt(h, 16));
    const key = await crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
    if (!await crypto.subtle.verify({ name: 'Ed25519' }, key, bytes(value[2]), new TextEncoder().encode(base))) {
      return 'invalid_signature';
    }

    // Last, and without an await in between, so that of two copies only one gets through.
    const used = `${keyid}\n${nonce}`;
    if (usedNonces.has(used)) return 'proof_already_used';
    const usedByDid = noncesByDid.get(did) ?? 0;
    if (usedNonces.size >= LIMITS.nonces || usedByDid >= LIMITS.noncesPerDid) {
      throw new Error('Too many used nonces to remember another one');
    }
    usedNonces.set(used, { until: Date.now() + NONCE_MS, did });
    noncesByDid.set(did, usedByDid + 1);
    return null;
  };
}
