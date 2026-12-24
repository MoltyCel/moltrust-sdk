// Shared local API stub and adapter runners for the middleware tests.
// No external network: everything answers from 127.0.0.1.
import http from 'http';
import type { AddressInfo } from 'net';
import { generateKeyPairSync, sign, type KeyObject } from 'crypto';

export const ACTION = 'commerce/purchase';

export function envelope(
  holder: string,
  allowedActions: string[],
  opts: { expired?: boolean; notYetValid?: boolean; deniedActions?: string[] } = {},
): Record<string, unknown> {
  const now = Date.now();
  // expired: ended a day ago. notYetValid: issuedAt one hour ahead.
  const issuedAt = opts.expired ? now - 3 * 86400e3 : opts.notYetValid ? now + 3600e3 : now - 3600e3;
  const expiresAt = opts.expired ? now - 86400e3 : now + 86400e3;
  return {
    mandate: {
      purpose: ['commerce'],
      allowedActions,
      ...(opts.deniedActions ? { deniedActions: opts.deniedActions } : {}),
    },
    constraints: {
      duration: { ttl: 86400 },
      limits: { autonomousThreshold: 100, stepUpThreshold: 1000, approvalThreshold: 100000, currency: 'USD' },
    },
    validity: {
      issuer: 'did:moltrust:testissuer000001',
      holderBinding: holder,
      issuedAt: new Date(issuedAt).toISOString(),
      expiresAt: new Date(expiresAt).toISOString(),
      revocationEndpoint: 'https://example.invalid/revoke',
    },
  };
}

export const ISSUER = 'did:web:moltrust.ch';
export const KID = ISSUER + '#moltguard-key-1';
export const issuerKey = generateKeyPairSync('ed25519');

/** The DID document moltrust.ch serves: the credential key and a key of another service. */
export function didDocument(keys: Record<string, KeyObject> = { [KID]: issuerKey.publicKey }): any {
  const all = { ...keys, [ISSUER + '#moltproof-key-1']: issuerKey.publicKey };
  return {
    id: ISSUER,
    verificationMethod: Object.entries(all).map(([id, key]) => ({
      id, type: 'JsonWebKey2020', controller: ISSUER,
      publicKeyJwk: { ...key.export({ format: 'jwk' }), alg: 'EdDSA', use: 'sig', kid: id },
    })),
    assertionMethod: Object.keys(all),
  };
}

/** Compact JWS as moltguard's createJWS() builds it. */
export function jws(payload: unknown, opts: { header?: object; key?: KeyObject } = {}): string {
  const part = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
  const input = part({ alg: 'EdDSA', typ: 'JWT', kid: KID, ...opts.header }) + '.' + part(payload);
  return input + '.' + sign(null, Buffer.from(input), opts.key ?? issuerKey.privateKey).toString('base64url');
}

/**
 * Signed payloads of the credentials moltguard issues and does not store, in the form
 * its issuers sign them (moltguard docs/invariants/issued-envelope-valid.md, check 5).
 */
export function claims(type: string, holder: string, aae: unknown, ttl = 86400): any {
  const now = Math.floor(Date.now() / 1000);
  return { sub: holder, iss: ISSUER, iat: now, exp: now + ttl, vc: { id: holder, authorizationEnvelope: aae }, type };
}
export function predictionClaims(holder: string, aae: unknown, ttl = 86400): any {
  return {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    type: ['VerifiableCredential', 'PredictionTrackCredential'],
    issuer: ISSUER,
    issuanceDate: new Date().toISOString(),
    expirationDate: new Date(Date.now() + ttl * 1000).toISOString(),
    credentialSubject: { id: holder, wallet: '0x' + '1'.repeat(40), authorizationEnvelope: aae },
  };
}

/** What the stub answers for a credential lookup. 'reset' drops the connection. */
export type LookupAnswer = { status: number; body: unknown } | 'reset';

/** The lookup api.moltrust.ch serves (moltguard, GET /vc/aae/envelope behind /guard). */
export const LOOKUP_PATH = '/guard/vc/aae/envelope';
const DID_PATH = '/.well-known/did.json';

export interface Stub {
  apiBase: string;
  /** credentialId -> answer on LOOKUP_PATH; any other path answers 404 */
  creds: Record<string, LookupAnswer>;
  /** Every credential lookup received, whatever its path. */
  lookups: Array<{ path: string; credentialId: string | null; did: string | null }>;
  /** URL of the issuer's DID document, and what it answers; null: 500. */
  issuerDidUrl: string;
  didDocument: any;
  didDocumentRequests: number;
  /** DID -> trust-score body; unknown DIDs get score 85 */
  scores: Record<string, unknown>;
  close(): Promise<void>;
}

export async function startStub(): Promise<Stub> {
  const creds: Record<string, LookupAnswer> = {};
  const scores: Record<string, unknown> = {};
  const lookups: Stub['lookups'] = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://stub');
    const m = url.pathname.match(/^\/skill\/trust-score\/(.+)$/);
    if (m) {
      const did = decodeURIComponent(m[1]);
      const body = scores[did] ?? { did, trust_score: 85, grade: 'A', withheld: false, flags: [] };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
      return;
    }
    if (url.pathname === DID_PATH) {
      stub.didDocumentRequests++;
      res.writeHead(stub.didDocument ? 200 : 500, { 'content-type': 'application/json' });
      res.end(JSON.stringify(stub.didDocument));
      return;
    }
    const cid = url.searchParams.get('credentialId');
    lookups.push({ path: url.pathname, credentialId: cid, did: url.searchParams.get('did') });
    // The real route wants both parameters and answers nowhere else.
    const served = url.pathname === LOOKUP_PATH && url.searchParams.get('did');
    const answer = served && cid !== null ? creds[cid] : undefined;
    if (answer === 'reset') {
      req.socket.destroy();
      return;
    }
    if (answer) {
      res.writeHead(answer.status, { 'content-type': 'application/json' });
      res.end(typeof answer.body === 'string' ? answer.body : JSON.stringify(answer.body));
      return;
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ detail: 'Not Found' }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const apiBase = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const stub: Stub = {
    apiBase,
    issuerDidUrl: apiBase + DID_PATH,
    didDocument: didDocument(),
    didDocumentRequests: 0,
    creds,
    scores,
    lookups,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
  return stub;
}

export type Outcome = { next: boolean; status?: number; body?: any; verification?: any };

export function runExpress(mw: any, headers: Record<string, string>): Promise<Outcome> {
  return new Promise((resolve) => {
    const req: any = { headers };
    const res: any = {
      statusCode: 200,
      status(code: number) { this.statusCode = code; return this; },
      json(body: unknown) { resolve({ next: false, status: this.statusCode, body }); },
    };
    mw(req, res, () => resolve({ next: true, verification: req.agentVerification }));
  });
}

export async function runHono(mw: any, headers: Record<string, string>): Promise<Outcome> {
  const store: Record<string, unknown> = {};
  let nextCalled = false;
  const c = {
    req: { raw: { headers: new Headers(headers) } },
    json: (body: unknown, status: number) => ({ __response: true, status, body }),
    set: (key: string, value: unknown) => { store[key] = value; },
  };
  const r = await mw(c, async () => { nextCalled = true; });
  if (r && r.__response) return { next: false, status: r.status, body: r.body };
  return { next: nextCalled, verification: store.agentVerification };
}
