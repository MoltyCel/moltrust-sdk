// Invariant: score-answer-checked (docs/invariants/score-answer-checked.md).
// Everything answers from 127.0.0.1, no external network.
import fs from 'fs';
import http from 'http';
import path from 'path';
import type { AddressInfo } from 'net';
import { AgentTrust } from '../agent-trust';
import { fetchTrustScore } from '../client';
import { verify as expressVerify } from '../middleware';
import { honoVerify } from '../hono';
import { runExpress, runHono } from '../testing/stub';

const DID = 'did:moltrust:00000000000000c1';
const OTHER = 'did:moltrust:00000000000000c2';
const GOOD = { did: DID, trust_score: 85, grade: 'A', withheld: false, flags: ['low_confidence'] };

let server: http.Server;
let apiBase: string;
/** Sent with status 200, as it is. */
let body: string;
let calls: number;

beforeEach(async () => {
  // A new port each time, so nothing is cached from the test before.
  calls = 0;
  server = http.createServer((_req, res) => {
    calls++;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  apiBase = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterEach(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

const without = (field: keyof typeof GOOD) => {
  const { [field]: _left, ...rest } = GOOD;
  return rest;
};

const UNUSABLE: Array<[string, string]> = ([
  ['an empty object', {}],
  ['null', null],
  ['a list', [GOOD]],
  ['an error with status 200', { error: 'internal' }],
  ['no trust_score', without('trust_score')],
  ['trust_score null, not withheld', { ...GOOD, trust_score: null }],
  ['trust_score null, withheld is a string', { ...GOOD, trust_score: null, withheld: 'true' }],
  ['no trust_score, withheld', { ...without('trust_score'), withheld: true }],
  ['trust_score a string', { ...GOOD, trust_score: '85' }],
  ['trust_score a list', { ...GOOD, trust_score: [85] }],
  ['trust_score below 0', { ...GOOD, trust_score: -1 }],
  ['trust_score above 100', { ...GOOD, trust_score: 100.1 }],
  ['no DID', without('did')],
  ['another DID', { ...GOOD, did: OTHER }],
  ['no flags', without('flags')],
  ['flags a string', { ...GOOD, flags: 'sybil_cluster' }],
  ['flags not strings', { ...GOOD, flags: [{ name: 'sybil_cluster' }] }],
] as Array<[string, unknown]>).map(([label, answer]): [string, string] => [label, JSON.stringify(answer)]);
UNUSABLE.push(['trust_score infinite', JSON.stringify(GOOD).replace('85', '1e999')], ['not JSON', '<html>']);

/** What a missing or mistyped setting becomes. NaN and 'abc' used to let every score through. */
const NO_MINIMUM = [NaN, Infinity, -1, 100.1, 'abc', '', '70', null];

const ADAPTERS: Array<[string, (o: any) => any, typeof runExpress]> = [
  ['express', expressVerify, runExpress],
  ['hono', honoVerify, runHono],
];

describe.each(ADAPTERS)('%s', (_name, make, run) => {
  const ask = (options: object = {}) => run(make({ apiBase, ...options }), { 'x-agent-did': DID });

  test.each(UNUSABLE)('unusable, %s: refused with an option that decides, never verified without one', async (_label, answer) => {
    body = answer;
    for (const options of [
      { minScore: 50 },
      { requireAAE: true },
      { evaluateAction: 'commerce/purchase' },
      { requireHolderProof: { authority: 'shop.example' } },
    ]) {
      expect(await ask(options)).toMatchObject({ next: false, status: 503, body: { error: 'agent_verification_unavailable' } });
    }
    expect(await ask()).toEqual({ next: true, verification: undefined });
    expect(await ask({ blockFlags: ['sybil_cluster'] })).toEqual({ next: true, verification: undefined });
  });

  test.each<[string, object, object]>([
    ['a score', GOOD, { trustScore: 85, flags: ['low_confidence'] }],
    ['the lowest score', { ...GOOD, trust_score: 0 }, { trustScore: 0 }],
    ['the highest score', { ...GOOD, trust_score: 100 }, { trustScore: 100 }],
    ['a withheld score', { ...GOOD, trust_score: null, grade: 'N/A', withheld: true, flags: [] },
      { trustScore: 0, grade: 'N/A', withheld: true }],
    ['a withheld score with a number', { ...GOOD, withheld: true }, { trustScore: 0, grade: 'N/A', withheld: true }],
    ['a withheld score without a grade', { ...without('grade'), trust_score: null, withheld: true }, { trustScore: 0, grade: 'N/A' }],
    ['no grade', without('grade'), { trustScore: 85, grade: 'F' }],
    ['grade null', { ...GOOD, grade: null }, { trustScore: 85, grade: 'F' }],
    ['grade not a string', { ...GOOD, grade: 1 }, { trustScore: 85, grade: 'F' }],
  ])('usable: %s', async (_label, answer, verification) => {
    body = JSON.stringify(answer);
    const outcome = await ask();
    expect(outcome).toMatchObject({ next: true, verification: { did: DID, verified: true, ...verification } });
    // AgentTrust.verify() reads the same answer in the same way.
    const { trustScore, grade, flags, withheld } = await AgentTrust.verify(DID, { apiBase });
    expect(outcome.verification).toMatchObject({ trustScore, grade, flags });
    expect(outcome.verification.withheld).toBe(withheld);
  });

  test.each(NO_MINIMUM)('minScore %p does not start', (minScore) => {
    expect(() => make({ apiBase, minScore })).toThrow(/minScore/);
  });

  test('minScore from 0 to 100, or left out, starts', () => {
    for (const minScore of [undefined, 0, 0.5, 100]) expect(() => make({ apiBase, minScore })).not.toThrow();
  });

  test('a revocation counts in an answer that is broken otherwise', async () => {
    for (const answer of [{ revoked: true }, { grade: 'REVOKED' }, { flags: ['revoked'] }, { ...GOOD, did: OTHER, revoked: true }]) {
      body = JSON.stringify(answer);
      // Another host name each time, so that no answer is taken from the call before.
      const fresh = apiBase + '/' + calls;
      expect(await ask({ apiBase: fresh })).toMatchObject({ next: false, status: 403, body: { error: 'agent_revoked' } });
    }
  });
});

test.each(UNUSABLE)('AgentTrust.verify(), unusable, %s: not verified', async (_label, answer) => {
  body = answer;
  expect(await AgentTrust.verify(DID, { apiBase })).toMatchObject({ verified: false, trustScore: 0 });
  expect(await AgentTrust.verify(DID, { apiBase, minScore: 50 })).toMatchObject({ verified: false, trustScore: 0 });
});

test.each(NO_MINIMUM)('AgentTrust.verify(), minScore %p: not verified', async (minScore) => {
  body = JSON.stringify({ ...GOOD, trust_score: 5 });
  expect(await AgentTrust.verify(DID, { apiBase, minScore: minScore as number }))
    .toMatchObject({ verified: false, reason: expect.stringMatching(/minScore/) });
});

test('an unusable answer is not kept', async () => {
  body = '{}';
  await expect(fetchTrustScore(DID, apiBase)).rejects.toThrow();
  body = JSON.stringify(GOOD);
  expect(await fetchTrustScore(DID, apiBase)).toEqual(GOOD);
  expect(calls).toBe(2);
});

test('every source file that asks for a trust score checks the answer', () => {
  const src = path.join(__dirname, '..');
  const asking = fs.readdirSync(src).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
    .map((f): [string, string] => [f, fs.readFileSync(path.join(src, f), 'utf8')])
    .filter(([, code]) => code.includes('/skill/trust-score/'));
  expect(asking.map(([f]) => f).sort()).toEqual(['agent-trust.ts', 'client.ts']);
  for (const [, code] of asking) expect(code).toMatch(/readScoreAnswer\(await res\.json\(\), did\)/);
});
