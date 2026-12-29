// Invariant: score-cache-bounded (docs/invariants/score-cache-bounded.md).
//
// The stub counts like the API (moltrust-api app/main.py, /skill/trust-score): 60 answers
// per minute and address, then 429 until the minute is over. No external network.
import http from 'http';
import type { AddressInfo } from 'net';
import { fetchTrustScore } from '../client';
import { verify as expressVerify } from '../middleware';
import { honoVerify } from '../hono';
import { runExpress, runHono, type Outcome } from '../testing/stub';

const LIMIT = 60;
const AGENT = 'did:moltrust:00000000000000b1';
const REVOKED = { trust_score: 0, grade: 'REVOKED', withheld: false, flags: ['revoked'] };

let server: http.Server;
let apiBase: string;
/** Every call received, answered or not. */
let calls: string[];
let windowStart: number;
let inWindow: number;
let revoked: Set<string>;
/** Status sent instead of an answer; 0: none. */
let failure: number;

let clock: jest.SpyInstance;
const start = Date.now();
let now: number;
const pass = (ms: number) => { now += ms; };

beforeEach(async () => {
  // A new port each time, so nothing is cached from the test before.
  server = http.createServer((req, res) => {
    const did = decodeURIComponent((req.url ?? '').replace('/skill/trust-score/', ''));
    calls.push(did);
    if (now - windowStart >= 60_000) { windowStart = now; inWindow = 0; }
    const status = failure || (++inWindow > LIMIT ? 429 : 200);
    res.writeHead(status, { 'content-type': 'application/json' });
    if (status !== 200) return void res.end('{"error":"Rate limit exceeded. Try again later."}');
    const score = revoked.has(did) ? REVOKED : { trust_score: 85, grade: 'A', withheld: false, flags: ['low_confidence'] };
    res.end(JSON.stringify({ did, ...score }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  apiBase = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  calls = [];
  inWindow = 0;
  failure = 0;
  revoked = new Set();
  now = windowStart = start;
  clock = jest.spyOn(Date, 'now').mockImplementation(() => now);
});

afterEach(async () => {
  clock.mockRestore();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

const ADAPTERS: Array<[string, (o: any) => any, typeof runExpress]> = [
  ['express', expressVerify, runExpress],
  ['hono', honoVerify, runHono],
];

describe.each(ADAPTERS)('%s', (_name, make, run) => {
  const shop = (options: object = {}) => {
    const mw = make({ apiBase, ...options });
    return (did = AGENT): Promise<Outcome> => run(mw, { 'x-agent-did': did });
  };
  const unavailable = { next: false, status: 503, body: { error: 'agent_verification_unavailable' } };
  const isRevoked = { next: false, status: 403, body: { error: 'agent_revoked' } };
  /** 60 other agents, after which the API answers 429. */
  const useUpLimit = async (here: (did: string) => Promise<Outcome>) => {
    for (let i = 0; i < LIMIT; i++) await here(`did:moltrust:${String(i).padStart(16, 'f')}`);
  };

  test.each([['no options', {}], ['minScore', { minScore: 50 }]])('200 requests of one agent in a minute, %s', async (_label, options) => {
    const here = shop(options);
    for (let i = 0; i < 200; i++) {
      expect(await here()).toMatchObject({ next: true, verification: { did: AGENT, trustScore: 85, verified: true } });
      pass(250);
    }
    expect(calls).toEqual([AGENT]);
  });

  test('200 requests at the same moment, and through two middlewares, are one call', async () => {
    const [one, two] = [shop(), shop({ minScore: 50 })];
    const outs = await Promise.all(Array.from({ length: 200 }, (_, i) => (i % 2 ? one : two)()));
    expect(outs.filter((o) => o.verification?.verified)).toHaveLength(200);
    expect(calls).toEqual([AGENT]);
  });

  test('a revocation takes effect after at most 60 seconds', async () => {
    const here = shop();
    expect((await here()).next).toBe(true);
    revoked.add(AGENT);
    pass(59_999);
    expect((await here()).next).toBe(true);
    pass(1);
    expect(await here()).toMatchObject(isRevoked);
  });

  test('60 seconds count from the question, however long the answer takes', async () => {
    const here = shop();
    server.prependOnceListener('request', () => pass(9_000));
    expect((await here()).next).toBe(true);
    revoked.add(AGENT);
    pass(51_000);
    expect(await here()).toMatchObject(isRevoked);
  });

  test('429: the last answer counts until it is 5 minutes old, a revocation no later than that', async () => {
    const here = shop();
    expect((await here()).next).toBe(true);
    revoked.add(AGENT);
    failure = 429;
    pass(299_999);
    expect(await here()).toMatchObject({ next: true, verification: { did: AGENT, trustScore: 85, verified: true } });
    pass(1);
    expect(await here()).toMatchObject(unavailable);
    failure = 0;
    expect(await here()).toMatchObject(isRevoked);
  });

  test('429: serving the last answer does not make it younger', async () => {
    const here = shop();
    expect((await here()).next).toBe(true);
    revoked.add(AGENT);
    failure = 429;
    for (let age = 50_000; age < 300_000; age += 50_000) {
      pass(50_000);
      expect((await here()).next).toBe(true);
    }
    pass(50_000);
    expect(await here()).toMatchObject(unavailable);
  });

  test('429: with an answer older than 60 seconds every request asks the API again', async () => {
    const here = shop();
    await here();
    failure = 429;
    pass(59_999);
    await here();
    expect(calls).toHaveLength(1);
    pass(1);
    for (let i = 2; i <= 5; i++) {
      expect((await here()).next).toBe(true);
      expect(calls).toHaveLength(i);
    }
  });

  test.each([['no options', {}], ['minScore', { minScore: 50 }]])('429: a revoked agent never gets through, %s', async (_label, options) => {
    const here = shop(options);
    const known = 'did:moltrust:00000000000000b2';
    revoked.add(AGENT).add(known);
    expect(await here(known)).toMatchObject(isRevoked);
    await useUpLimit(here);
    expect(await here(AGENT)).toMatchObject(unavailable);
    pass(59_999);
    expect(await here(known)).toMatchObject(isRevoked);
    pass(1);
    expect(await here(AGENT)).toMatchObject(isRevoked);
  });

  test('any other failure uses no old answer: refused with minScore, passed on unverified without options', async () => {
    const [plain, strict] = [shop(), shop({ minScore: 50 })];
    expect((await plain()).next).toBe(true);
    pass(60_000);
    failure = 500;
    expect(await strict()).toMatchObject(unavailable);
    expect(await plain()).toEqual({ next: true, verification: undefined });
    // A failure is not remembered.
    failure = 0;
    expect(await strict()).toMatchObject({ next: true, verification: { verified: true } });
  });

  test('a handler that changes the flags does not change the next request', async () => {
    const here = shop({ blockFlags: ['added'] });
    (await here()).verification.flags.push('added');
    expect(await here()).toMatchObject({ next: true, verification: { flags: ['low_confidence'] } });
  });
});

test('no more than 1000 answers are kept, the oldest goes first', async () => {
  // Without the server: on a busy machine 1001 real calls take longer than the 5 seconds jest allows.
  const network = jest.spyOn(global, 'fetch').mockImplementation(async (url) => Response.json({
    did: decodeURIComponent(String(url).split('/').pop()!), trust_score: 85, flags: [],
  }));
  try {
    for (let i = 0; i <= 1000; i++) await fetchTrustScore(`did:moltrust:${i}`, apiBase);
    expect(network).toHaveBeenCalledTimes(1001);
    await fetchTrustScore('did:moltrust:1', apiBase);
    await fetchTrustScore('did:moltrust:1000', apiBase);
    expect(network).toHaveBeenCalledTimes(1001);
    await fetchTrustScore('did:moltrust:0', apiBase);
    expect(network).toHaveBeenCalledTimes(1002);
  } finally {
    network.mockRestore();
  }
});

test('one API does not answer for another', async () => {
  await fetchTrustScore(AGENT, apiBase);
  await expect(fetchTrustScore(AGENT, 'http://127.0.0.1:1')).rejects.toThrow();
});
