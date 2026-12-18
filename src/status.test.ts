// Revoked DIDs must always be refused by AgentTrust.verify() and by both
// middlewares; withheld scores only when minScore > 0.
// Runs against a local HTTP stub, no external network.
import http from 'http';
import type { AddressInfo } from 'net';
import { AgentTrust } from './agent-trust';
import { verify as expressVerify } from './middleware';
import { honoVerify } from './hono';

const GOOD = 'did:moltrust:good000000000001';
const WITHHELD = 'did:moltrust:withheld00000001';
const REVOKED_FIELD = 'did:moltrust:revokedfield0001';
const REVOKED_GRADE = 'did:moltrust:revokedgrade0001';
const REVOKED_FLAG = 'did:moltrust:revokedflag00001';

const bodies: Record<string, unknown> = {
  [GOOD]: { did: GOOD, trust_score: 82.5, grade: 'A', withheld: false, flags: [] },
  [WITHHELD]: { did: WITHHELD, trust_score: 0, grade: 'N/A', withheld: true, flags: [] },
  // Each revoked body carries exactly one revocation signal.
  [REVOKED_FIELD]: {
    did: REVOKED_FIELD, trust_score: 82.5, grade: 'A', withheld: false, flags: [],
    revoked: { at: '2026-12-01T00:00:00Z', reason: 'key_compromise' },
  },
  [REVOKED_GRADE]: { did: REVOKED_GRADE, trust_score: 82.5, grade: 'REVOKED', withheld: false, flags: [] },
  [REVOKED_FLAG]: { did: REVOKED_FLAG, trust_score: 82.5, grade: 'A', withheld: false, flags: ['revoked'] },
};

const REVOKED_CASES: Array<[string, string]> = [
  ['revoked field', REVOKED_FIELD],
  ['grade REVOKED', REVOKED_GRADE],
  ['revoked flag', REVOKED_FLAG],
];

let server: http.Server;
let apiBase: string;

beforeAll(async () => {
  server = http.createServer((req, res) => {
    const m = (req.url ?? '').match(/^\/skill\/trust-score\/(.+)$/);
    const body = m ? bodies[decodeURIComponent(m[1])] : undefined;
    res.writeHead(body ? 200 : 404, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body ?? { error: 'not found' }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  apiBase = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

type Outcome = { next: boolean; status?: number; body?: any; verification?: any };

function runExpress(mw: ReturnType<typeof expressVerify>, did: string): Promise<Outcome> {
  return new Promise((resolve) => {
    const req: any = { headers: { 'x-agent-did': did } };
    const res: any = {
      statusCode: 200,
      status(code: number) { this.statusCode = code; return this; },
      json(body: unknown) { resolve({ next: false, status: this.statusCode, body }); },
    };
    mw(req, res, () => resolve({ next: true, verification: req.agentVerification }));
  });
}

async function runHono(mw: ReturnType<typeof honoVerify>, did: string): Promise<Outcome> {
  const store: Record<string, unknown> = {};
  let nextCalled = false;
  const c = {
    req: { raw: { headers: new Headers({ 'x-agent-did': did }) } },
    json: (body: unknown, status: number) => ({ __response: true, status, body }),
    set: (key: string, value: unknown) => { store[key] = value; },
  };
  const r = await mw(c, async () => { nextCalled = true; });
  if (r && r.__response) return { next: false, status: r.status, body: r.body };
  return { next: nextCalled, verification: store.agentVerification };
}

describe('AgentTrust.verify() refuses revoked DIDs', () => {
  test.each(REVOKED_CASES)('%s', async (_label, did) => {
    const result = await AgentTrust.verify(did, { apiBase });
    expect(result.verified).toBe(false);
    expect(result.reason).toContain('revoked');
  });

  test.each(REVOKED_CASES)('%s, with unrelated blockFlags', async (_label, did) => {
    const result = await AgentTrust.verify(did, { apiBase, blockFlags: ['young_endorser_cluster'] });
    expect(result.verified).toBe(false);
  });

  test('revocation details are returned', async () => {
    const result = await AgentTrust.verify(REVOKED_FIELD, { apiBase });
    expect(result.revoked).toEqual({ at: '2026-12-01T00:00:00Z', reason: 'key_compromise' });
  });

  test('revoked DID with minScore 0 is refused', async () => {
    const result = await AgentTrust.verify(REVOKED_FIELD, { apiBase, minScore: 0 });
    expect(result.verified).toBe(false);
  });

  test('withheld score with minScore 0 is let through, marked withheld', async () => {
    const result = await AgentTrust.verify(WITHHELD, { apiBase, minScore: 0 });
    expect(result.verified).toBe(true);
    expect(result.withheld).toBe(true);
    expect(result.trustScore).toBe(0);
  });

  test('withheld score with minScore 70 is refused', async () => {
    const result = await AgentTrust.verify(WITHHELD, { apiBase, minScore: 70 });
    expect(result.verified).toBe(false);
    expect(result.withheld).toBe(true);
    expect(result.reason).toContain('withheld');
  });

  test('regular DID with sufficient score still verifies', async () => {
    const result = await AgentTrust.verify(GOOD, { apiBase, minScore: 50, blockFlags: ['x'] });
    expect(result.verified).toBe(true);
    expect(result.trustScore).toBe(82.5);
    expect(result.reason).toBeUndefined();
  });
});

describe('Express middleware refuses revoked DIDs, withheld scores only with minScore > 0', () => {
  test.each(REVOKED_CASES)('%s', async (_label, did) => {
    const out = await runExpress(expressVerify({ apiBase }), did);
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body.error).toBe('agent_revoked');
  });

  test('revoked DID with minScore 0 -> 403', async () => {
    const out = await runExpress(expressVerify({ apiBase, minScore: 0 }), REVOKED_FIELD);
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body.error).toBe('agent_revoked');
  });

  test('withheld score with minScore 0 -> let through, marked withheld', async () => {
    const out = await runExpress(expressVerify({ apiBase, minScore: 0 }), WITHHELD);
    expect(out.next).toBe(true);
    expect(out.verification).toMatchObject({ did: WITHHELD, verified: true, withheld: true });
  });

  test('withheld score with minScore 70 -> 403', async () => {
    const out = await runExpress(expressVerify({ apiBase, minScore: 70 }), WITHHELD);
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body.error).toBe('agent_trust_score_withheld');
  });

  test('regular DID with sufficient score passes', async () => {
    const out = await runExpress(expressVerify({ apiBase, minScore: 50 }), GOOD);
    expect(out.next).toBe(true);
    expect(out.verification).toMatchObject({ did: GOOD, trustScore: 82.5, verified: true });
  });
});

describe('Hono middleware refuses revoked DIDs, withheld scores only with minScore > 0', () => {
  test.each(REVOKED_CASES)('%s', async (_label, did) => {
    const out = await runHono(honoVerify({ apiBase }), did);
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body.error).toBe('agent_revoked');
  });

  test('revoked DID with minScore 0 -> 403', async () => {
    const out = await runHono(honoVerify({ apiBase, minScore: 0 }), REVOKED_FIELD);
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body.error).toBe('agent_revoked');
  });

  test('withheld score with minScore 0 -> let through, marked withheld', async () => {
    const out = await runHono(honoVerify({ apiBase, minScore: 0 }), WITHHELD);
    expect(out.next).toBe(true);
    expect(out.verification).toMatchObject({ did: WITHHELD, verified: true, withheld: true });
  });

  test('withheld score with minScore 70 -> 403', async () => {
    const out = await runHono(honoVerify({ apiBase, minScore: 70 }), WITHHELD);
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body.error).toBe('agent_trust_score_withheld');
  });

  test('regular DID with sufficient score passes', async () => {
    const out = await runHono(honoVerify({ apiBase, minScore: 50 }), GOOD);
    expect(out.next).toBe(true);
    expect(out.verification).toMatchObject({ did: GOOD, trustScore: 82.5, verified: true });
  });
});
