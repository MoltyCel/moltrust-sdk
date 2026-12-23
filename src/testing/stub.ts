// Shared local API stub and adapter runners for the middleware tests.
// No external network: everything answers from 127.0.0.1.
import http from 'http';
import type { AddressInfo } from 'net';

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

/** What the stub answers for a credential lookup. 'reset' drops the connection. */
export type LookupAnswer = { status: number; body: unknown } | 'reset';

/** The lookup api.moltrust.ch serves (moltguard, GET /vc/aae/envelope behind /guard). */
export const LOOKUP_PATH = '/guard/vc/aae/envelope';

export interface Stub {
  apiBase: string;
  /** credentialId -> answer on LOOKUP_PATH; any other path answers 404 */
  creds: Record<string, LookupAnswer>;
  /** Every credential lookup received, whatever its path. */
  lookups: Array<{ path: string; credentialId: string | null; did: string | null }>;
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
  return {
    apiBase: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    creds,
    scores,
    lookups,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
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
