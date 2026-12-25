// The agent's side of requireHolderProof: the headers that prove its DID on one request.
// The check is in holder-proof.ts, the format in docs/invariants/holder-proof-per-request.md.
//
// WebCrypto and no node: import, like holder-proof.ts, so agents on edge runtimes can use it.

export interface SignRequestOptions {
  /** DID the agent calls as. */
  did: string;
  /** Ed25519 private key of that DID: the 32-byte seed, as bytes or as 64 hex characters. */
  privateKey: Uint8Array | string;
  /** Method of the request. */
  method: string;
  /** Absolute URL the request is sent to, with its query. */
  url: string | URL;
  /** Entry under `authentication` in the DID document; `<did>#key-1` until the key is rotated. */
  keyId?: string;
}

/** Headers to send with the request. They are good for this request only, once, for 60 seconds. */
export interface HolderProofHeaders {
  'X-Agent-DID': string;
  'Signature-Input': string;
  Signature: string;
}

const COMPONENTS = ['@method', '@authority', '@path', '@query'] as const;
/** RFC 8410: an Ed25519 private key in PKCS#8 is this prefix followed by the seed. */
const PKCS8_PREFIX = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
/** Printable ASCII without `"` and `\`, which would end the quoted parameter. */
const QUOTABLE = /^[\x21\x23-\x5b\x5d-\x7e]+$/;

/** Never puts the key, or a part of it, into the message. */
function seedBytes(privateKey: Uint8Array | string): Uint8Array {
  if (typeof privateKey === 'string' && /^[0-9a-f]{64}$/i.test(privateKey)) {
    return Uint8Array.from(privateKey.match(/../g)!, (h) => parseInt(h, 16));
  }
  if (privateKey instanceof Uint8Array && privateKey.length === 32) return privateKey;
  throw new TypeError('privateKey must be the 32-byte Ed25519 seed, as bytes or 64 hex characters');
}

/**
 * Signs one request as an HTTP Message Signature (RFC 9421) with the key of the agent's DID.
 * Call it for every request, right before sending: each result carries its own nonce.
 *
 * @example
 * const url = 'https://shop.example/buy';
 * const proof = await signRequest({ did, privateKey, method: 'POST', url });
 * await fetch(url, { method: 'POST', headers: { ...proof, 'X-Agent-Credential': credential } });
 */
export async function signRequest(options: SignRequestOptions): Promise<HolderProofHeaders> {
  const { did, privateKey, method, url, keyId = `${did}#key-1` } = options;
  if (typeof did !== 'string' || !did.startsWith('did:') || did.includes('#') || !QUOTABLE.test(did)) {
    throw new TypeError('did must be a DID');
  }
  if (typeof keyId !== 'string' || !keyId.startsWith(`${did}#`) || !QUOTABLE.test(keyId)) {
    throw new TypeError('keyId must be a key of did, as <did>#<name>');
  }
  if (typeof method !== 'string' || !/^[A-Za-z]+$/.test(method)) {
    throw new TypeError('method must be the method of the request');
  }
  // Parsed as fetch parses it, so that the signed parts are the ones that are sent.
  const target = new URL(url);
  if (target.protocol !== 'https:' && target.protocol !== 'http:') {
    throw new TypeError('url must be an http or https URL');
  }

  const values: Record<(typeof COMPONENTS)[number], string> = {
    '@method': method.toUpperCase(),
    '@authority': target.host,
    '@path': target.pathname,
    '@query': target.search || '?',
  };
  const signatureParams = `(${COMPONENTS.map((c) => `"${c}"`).join(' ')})`
    + `;created=${Math.floor(Date.now() / 1000)};nonce="${crypto.randomUUID()}";keyid="${keyId}";alg="ed25519"`;
  const base = [...COMPONENTS.map((c) => `"${c}": ${values[c]}`), `"@signature-params": ${signatureParams}`].join('\n');

  const key = await crypto.subtle.importKey(
    'pkcs8', new Uint8Array([...PKCS8_PREFIX, ...seedBytes(privateKey)]), { name: 'Ed25519' }, false, ['sign'],
  );
  const signature = await crypto.subtle.sign({ name: 'Ed25519' }, key, new TextEncoder().encode(base));

  return {
    'X-Agent-DID': did,
    'Signature-Input': `sig1=${signatureParams}`,
    Signature: `sig1=:${btoa(String.fromCharCode(...new Uint8Array(signature)))}:`,
  };
}
