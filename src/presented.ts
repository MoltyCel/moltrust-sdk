// Credentials the agent presents itself, as the compact JWS MolTrust signed.
// Invariant: docs/invariants/mandate-decides-action.md, rule 4.
//
// MolTrust signs buyer agent, travel agent, prediction and SalesGuard product credentials
// and does not store them, so there is nothing to look up. The signature carries the proof
// instead. WebCrypto and no node: import, because the Hono adapter also runs on edge
// runtimes.
import type { LookupRefusal } from './client';

const ISSUER = 'did:web:moltrust.ch';
export const DEFAULT_ISSUER_DID_URL = 'https://moltrust.ch/.well-known/did.json';

/** The DID document lists keys of other services too; these sign credentials. */
const CREDENTIAL_KEY = /^did:web:moltrust\.ch#moltguard-key-[0-9]+$/;

/**
 * The same key signs attestations, proofs and data feeds. Only these credential types
 * are read as a mandate. A VerifiedSkillCredential is stored and goes by its ID. An
 * AuthorizedResellerCredential is a brand's statement about a DID it names, not a mandate
 * of that DID (rule 5 of the invariant, which has a row for every type).
 */
const TYPES = [
  'BuyerAgentCredential',
  'TravelAgentCredential',
  'PredictionTrackCredential',
  'ProductProvenanceCredential',
];

const COMPACT_JWS = /^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/;

const KEYS_MAX_AGE_MS = 10 * 60_000;
/** An unknown key ID asks for the document again, at most this often. */
const KEYS_MIN_AGE_MS = 60_000;
const KEYS_TIMEOUT_MS = 5_000;

type Keys = Map<string, { kty: string; crv: string; x: string }>;
const cache = new Map<string, { at: number; keys: Keys }>();
/** Requests that arrive together share one load of the document. */
const loading = new Map<string, Promise<Keys>>();

export type PresentedRefusal = LookupRefusal | 'credential_unverifiable' | 'no_envelope';
export type PresentedAnswer = { envelope: unknown } | { refused: PresentedRefusal };

/**
 * True for a credential, false for a credential ID. No ID has a dot. Everything with a
 * dot is handled here, also when malformed: a credential must not end up in a lookup URL.
 */
export function isPresentedCredential(value: string): boolean {
  return value.includes('.');
}

function bytes(b64url: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64url.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function json(b64url: string): any {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes(b64url)));
}

async function loadKeys(url: string): Promise<Keys> {
  const res = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(KEYS_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`DID document fetch failed: ${res.status}`);
  const doc = await res.json() as any;
  if (doc?.id !== ISSUER) throw new Error('DID document of another issuer');
  const asserting: unknown[] = Array.isArray(doc.assertionMethod) ? doc.assertionMethod : [];
  const keys: Keys = new Map();
  for (const method of Array.isArray(doc.verificationMethod) ? doc.verificationMethod : []) {
    const jwk = method?.publicKeyJwk;
    if (asserting.includes(method?.id) && CREDENTIAL_KEY.test(method.id)
      && jwk?.kty === 'OKP' && jwk.crv === 'Ed25519' && typeof jwk.x === 'string') {
      keys.set(method.id, { kty: jwk.kty, crv: jwk.crv, x: jwk.x });
    }
  }
  return keys;
}

/** The key named kid, or undefined if MolTrust does not list it. Throws when the list is unreachable. */
async function findKey(kid: string, url: string) {
  const cached = cache.get(url);
  const age = cached ? Date.now() - cached.at : Infinity;
  if (cached && age < KEYS_MAX_AGE_MS && (cached.keys.has(kid) || age < KEYS_MIN_AGE_MS)) {
    return cached.keys.get(kid);
  }
  let load = loading.get(url);
  if (!load) {
    load = loadKeys(url).then((keys) => {
      cache.set(url, { at: Date.now(), keys });
      return keys;
    }).finally(() => loading.delete(url));
    loading.set(url, load);
  }
  return (await load).get(kid);
}

/** The signed content in one form: prediction signs the W3C credential, the others JWT claims. */
function content(payload: any) {
  if (payload?.vc !== undefined) {
    const { iss, sub, exp, type, vc } = payload;
    return { issuer: iss, types: [type], subject: sub === vc?.id ? sub : undefined,
      expires: typeof exp === 'number' ? exp * 1000 : NaN, envelope: vc?.authorizationEnvelope };
  }
  const subject = payload?.credentialSubject;
  return { issuer: payload?.issuer, types: Array.isArray(payload?.type) ? payload.type : [],
    subject: subject?.id, expires: Date.parse(payload?.expirationDate), envelope: subject?.authorizationEnvelope };
}

/**
 * Verify a presented credential and return its envelope if MolTrust signed it for did
 * and it has not expired. The envelope itself is unchecked, src/mandate.ts does that.
 * Never throws: every failure is a refusal.
 */
export async function readPresentedCredential(
  credential: string,
  did: string,
  issuerDidUrl = DEFAULT_ISSUER_DID_URL,
): Promise<PresentedAnswer> {
  const refused = (reason: PresentedRefusal): PresentedAnswer => ({ refused: reason });
  try {
    const parts = COMPACT_JWS.exec(credential);
    if (!parts) return refused('credential_unverifiable');
    const [, head, body, signature] = parts;
    const header = json(head);
    if (header?.alg !== 'EdDSA' || header.crit !== undefined || typeof header.kid !== 'string'
      || !CREDENTIAL_KEY.test(header.kid)) return refused('credential_unverifiable');

    let jwk;
    try {
      jwk = await findKey(header.kid, issuerDidUrl);
    } catch {
      return refused('lookup_failed');
    }
    if (!jwk) return refused('credential_unverifiable');
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['verify']);
    const signed = new TextEncoder().encode(`${head}.${body}`);
    if (!await crypto.subtle.verify({ name: 'Ed25519' }, key, bytes(signature), signed)) {
      return refused('credential_unverifiable');
    }

    const { issuer, types, subject, expires, envelope } = content(json(body));
    if (issuer !== ISSUER || !types.some((t: unknown) => TYPES.includes(t as string))) {
      return refused('credential_unverifiable');
    }
    if (subject !== did) return refused('holder_mismatch');
    // `!(a > now)` also refuses a missing or unreadable date.
    if (!(expires > Date.now())) return refused('credential_expired');
    if (envelope === undefined || envelope === null) return refused('no_envelope');
    return { envelope };
  } catch {
    return refused('credential_unverifiable');
  }
}
