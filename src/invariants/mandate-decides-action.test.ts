// Invariant: mandate-decides-action (docs/invariants/mandate-decides-action.md).
//
// Rule 1 (behaviour): over every combination of adapter, credential lookup outcome,
// minScore, requireAAE, evaluateAction and trust-score availability, a request that
// reaches the handler satisfies:
//   a. evaluateAction set  => verification present, verified true, aaeEvaluation.allowed
//                             true, no step-up or human approval pending, and aae usable
//                             (see below);
//   b. requireAAE set      => verification present and aae usable;
//   c. aae attached at all => usable.
// Usable: aae.validity.holderBinding equals the request DID and
// issuedAt <= now < expiresAt.
// Rule 2 (structure): the envelope decision lives in one place, src/mandate.ts. The
// adapters call it and neither calls evaluate() or fetchCredentialAAE() itself, so a
// fix in one adapter cannot miss the other.
import fs from 'fs';
import http from 'http';
import path from 'path';
import type { AddressInfo } from 'net';
import { fetchCredentialAAE } from '../client';
import { verify as expressVerify } from '../middleware';
import { honoVerify } from '../hono';
import { startStub, envelope, jws, claims, runExpress, runHono, ACTION, LOOKUP_PATH, type Stub, type Outcome } from '../testing/stub';

const DID = 'did:moltrust:invagent00000001';
const OTHER = 'did:moltrust:invother00000001';

let stub: Stub;

const LOOKUPS: Record<string, unknown> = {
  'cred-404': { status: 404, body: { detail: 'Not Found' } },
  'cred-500': { status: 500, body: { error: 'internal' } },
  'cred-badjson': { status: 200, body: '{not json' },
  'cred-reset': 'reset',
  'cred-empty': { status: 200, body: {} },
  'cred-null': { status: 200, body: { authorizationEnvelope: null } },
  'cred-string': { status: 200, body: { authorizationEnvelope: 'permit-all' } },
  'cred-malformed': { status: 200, body: { authorizationEnvelope: { validity: { issuedAt: '2000-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z' } } } },
  'cred-other': { status: 200, body: { authorizationEnvelope: envelope(OTHER, [ACTION]) } },
  'cred-other-wild': { status: 200, body: { authorizationEnvelope: envelope(OTHER, ['**']) } },
  'cred-expired': { status: 200, body: { authorizationEnvelope: envelope(DID, [ACTION], { expired: true }) } },
  'cred-notyet': { status: 200, body: { authorizationEnvelope: envelope(DID, [ACTION], { notYetValid: true }) } },
  'cred-denied': { status: 200, body: { authorizationEnvelope: envelope(DID, ['commerce/*'], { deniedActions: [ACTION] }) } },
  'cred-noaction': { status: 200, body: { authorizationEnvelope: envelope(DID, ['data/read']) } },
  'cred-revoked': { status: 410, body: { error: 'credential_revoked', authorizationEnvelope: envelope(DID, [ACTION]) } },
  'cred-ok': { status: 200, body: { authorizationEnvelope: envelope(DID, [ACTION]) } },
};
/** The agent sends the credential itself. The label stands for the JWS in messages. */
const PRESENTED: Record<string, string> = {
  'jws-ok': jws(claims('BuyerAgentCredential', DID, envelope(DID, [ACTION]))),
  'jws-noaction': jws(claims('BuyerAgentCredential', DID, envelope(DID, ['data/read']))),
  'jws-other': jws(claims('BuyerAgentCredential', OTHER, envelope(OTHER, ['**']))),
  'jws-other-inside': jws(claims('BuyerAgentCredential', DID, envelope(OTHER, ['**']))),
  'jws-expired': jws(claims('BuyerAgentCredential', DID, envelope(DID, [ACTION], { expired: true }))),
  'jws-notyet': jws(claims('BuyerAgentCredential', DID, envelope(DID, [ACTION], { notYetValid: true }))),
  'jws-unsigned': jws(claims('BuyerAgentCredential', DID, envelope(DID, [ACTION]))).replace(/[^.]+$/, 'AAAA'),
  'jws-othertype': jws(claims('TrustProof', DID, envelope(DID, [ACTION]))),
};
const CREDENTIALS: Array<string | null> = [null, ...Object.keys(LOOKUPS), ...Object.keys(PRESENTED)];

beforeAll(async () => {
  stub = await startStub();
  Object.assign(stub.creds, LOOKUPS);
});

afterAll(() => stub.close());

function usable(v: any): boolean {
  if (!v || !v.aae || !v.aae.validity || v.aae.validity.holderBinding !== DID) return false;
  const now = Date.now();
  return Date.parse(v.aae.validity.issuedAt) <= now && now < Date.parse(v.aae.validity.expiresAt);
}

function violations(out: Outcome, opts: { requireAAE: boolean; evaluateAction?: string }): string[] {
  if (!out.next) return [];
  const v = out.verification;
  const found: string[] = [];
  if (opts.evaluateAction) {
    if (!v) found.push('a: handler reached without verification');
    else {
      if (v.verified !== true) found.push('a: verified is not true');
      if (!v.aaeEvaluation || v.aaeEvaluation.allowed !== true) found.push('a: no allowed aaeEvaluation');
      if (v.aaeEvaluation?.requiresStepUp || v.aaeEvaluation?.requiresHumanApproval) found.push('a: approval still pending');
      if (!usable(v)) found.push('a: envelope not bound to the DID or not active');
    }
  }
  if (opts.requireAAE && !usable(v)) found.push('b: requireAAE without an active envelope bound to the DID');
  if (v && v.aae !== undefined && !usable(v)) found.push('c: envelope of another holder or outside its validity attached');
  return found;
}

test('rule 1: no request reaches the handler without the mandate deciding', async () => {
  const adapters: Array<[string, (o: any) => any, typeof runExpress]> = [
    ['express', expressVerify, runExpress],
    ['hono', honoVerify, runHono],
  ];
  const failures: string[] = [];
  const passedWithEnvelope = new Set<string>();
  let cases = 0;
  for (const [name, make, run] of adapters) {
    for (const scoreUp of [true, false]) {
      for (const minScore of [0, 50]) {
        for (const requireAAE of [false, true]) {
          for (const evaluateAction of [undefined, ACTION]) {
            for (const cred of CREDENTIALS) {
              // Port 1 refuses connections: the trust-score lookup fails.
              const apiBase = scoreUp ? stub.apiBase : 'http://127.0.0.1:1';
              const opts = { apiBase, issuerDidUrl: stub.issuerDidUrl, minScore, requireAAE, evaluateAction, evaluateAmount: 50 };
              const headers: Record<string, string> = { 'x-agent-did': DID };
              if (cred) headers['x-agent-credential'] = PRESENTED[cred] ?? cred;
              const out = await run(make(opts), headers);
              cases++;
              if (out.next && out.verification?.aae) passedWithEnvelope.add(name + ' ' + cred);
              for (const f of violations(out, { requireAAE, evaluateAction })) {
                failures.push(`${name} score=${scoreUp ? 'up' : 'down'} minScore=${minScore} requireAAE=${requireAAE} evaluateAction=${evaluateAction ?? '-'} credential=${cred ?? '-'}: ${f}`);
              }
            }
          }
        }
      }
    }
  }
  expect(cases).toBe(2 * 2 * 2 * 2 * 2 * CREDENTIALS.length);
  expect(failures).toEqual([]);
  // Rule 3: refusing everything satisfies the statement and is what 1.1.2 and 1.1.3 did.
  // cred-noaction, cred-denied and jws-noaction attach a valid envelope when only
  // requireAAE is set.
  expect([...passedWithEnvelope].sort()).toEqual(
    ['express', 'hono'].flatMap((a) => ['cred-denied', 'cred-noaction', 'cred-ok', 'jws-noaction', 'jws-ok'].map((c) => a + ' ' + c)),
  );
  // 800 requests one after another; on a busy machine that exceeds the 5 s default.
}, 60_000);

const ADAPTERS: Array<[string, (o: any) => any, typeof runExpress]> = [
  ['express', expressVerify, runExpress],
  ['hono', honoVerify, runHono],
];

describe.each(ADAPTERS)('rule 6, %s: only an amount the agent may spend on its own reaches the handler', (_name, make, run) => {
  // The limits of envelope(): 100 autonomous, 1000 stepUpThreshold, 100000 approval.
  const STEP_UP = 'step_up_required';
  const HUMAN = 'human_approval_required';
  const obliged = envelope(DID, [ACTION]) as any;
  obliged.constraints.obligations = { requireHumanApprovalAbove: 60 };

  beforeAll(() => { stub.creds['cred-obliged'] = { status: 200, body: { authorizationEnvelope: obliged } }; });

  test.each<[string, number, string | undefined]>([
    ['cred-ok', 0, undefined],
    ['cred-ok', 100, undefined],
    ['cred-ok', 100.01, STEP_UP],
    ['cred-ok', 1000, STEP_UP],
    ['cred-ok', 1001, STEP_UP],
    ['cred-ok', 100000, STEP_UP],
    ['cred-ok', 100001, HUMAN],
    ['cred-obliged', 60, undefined],
    ['cred-obliged', 61, HUMAN],
    ['jws-ok', 100, undefined],
    ['jws-ok', 101, STEP_UP],
    ['jws-ok', 100001, HUMAN],
  ])('%s, amount %d -> %s', async (cred, evaluateAmount, reason) => {
    const mw = make({ apiBase: stub.apiBase, issuerDidUrl: stub.issuerDidUrl, requireAAE: true, evaluateAction: ACTION, evaluateAmount });
    const out = await run(mw, { 'x-agent-did': DID, 'x-agent-credential': PRESENTED[cred] ?? cred });
    if (reason) expect(out).toEqual({ next: false, status: 403, body: { error: 'agent_approval_required', did: DID, reason } });
    else expect(out).toMatchObject({ next: true, verification: { verified: true, aaeEvaluation: { reason: 'permitted' } } });
  });

  test.each([NaN, Infinity, -1, '25', null])('evaluateAmount %p throws when the middleware is created', (evaluateAmount) => {
    expect(() => make({ evaluateAction: ACTION, evaluateAmount })).toThrow('evaluateAmount');
  });
});

test('rule 6: every version of @moltrust/aae in range starts step-up above autonomousThreshold', () => {
  // 1.0.0 and 1.1.0 call an amount up to stepUpThreshold "permitted".
  const { dependencies } = JSON.parse(fs.readFileSync(path.join(__dirname, '../../package.json'), 'utf8'));
  const [, major, minor, patch] = /^\^(\d+)\.(\d+)\.(\d+)$/.exec(dependencies['@moltrust/aae'])!.map(Number);
  expect(major * 1e6 + minor * 1e3 + patch).toBeGreaterThanOrEqual(1_001_001);
});

test('an API that never answers the lookup refuses after 10 seconds', async () => {
  const silent = http.createServer(() => {});
  await new Promise<void>((resolve) => silent.listen(0, '127.0.0.1', resolve));
  const timeout = AbortSignal.timeout.bind(AbortSignal);
  const spy = jest.spyOn(AbortSignal, 'timeout').mockImplementation(() => timeout(20));
  try {
    const apiBase = `http://127.0.0.1:${(silent.address() as AddressInfo).port}`;
    // Without a time limit the server hangs up, so that the test run ends as well.
    const hangUp = setTimeout(() => silent.closeAllConnections(), 2_000);
    expect(await fetchCredentialAAE('cred-ok', DID, apiBase)).toEqual({ refused: 'lookup_failed' });
    clearTimeout(hangUp);
    expect(spy).toHaveBeenCalledWith(10_000);
  } finally {
    spy.mockRestore();
    silent.closeAllConnections();
    await new Promise<void>((resolve) => silent.close(() => resolve()));
  }
});

test('rule 3: the lookup asked is the one the API serves, and it names the DID', () => {
  expect(stub.lookups.length).toBeGreaterThan(0);
  expect(stub.lookups.filter((l) => l.path !== LOOKUP_PATH || l.did !== DID)).toEqual([]);
  // Rule 4: a presented credential is checked here and never sent anywhere.
  expect(stub.lookups.filter((l) => l.credentialId?.includes('.'))).toEqual([]);
});

test('rule 2: the envelope decision lives only in src/mandate.ts', () => {
  const src = path.join(__dirname, '..');
  const read = (f: string) => fs.readFileSync(path.join(src, f), 'utf8');
  expect(fs.existsSync(path.join(src, 'mandate.ts'))).toBe(true);
  for (const adapter of ['middleware.ts', 'hono.ts']) {
    const code = read(adapter);
    expect({ adapter, importsMandate: /from '\.\/mandate'/.test(code) }).toEqual({ adapter, importsMandate: true });
    expect({ adapter, callsEvaluate: /\bevaluate\s*\(/.test(code) }).toEqual({ adapter, callsEvaluate: false });
    expect({ adapter, callsLookup: /(fetchCredentialAAE|readPresentedCredential)\s*\(/.test(code) }).toEqual({ adapter, callsLookup: false });
  }
  // No other source file outside mandate.ts calls evaluate() from @moltrust/aae.
  const offenders = fs.readdirSync(src)
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts') && f !== 'mandate.ts')
    .filter((f) => /from '@moltrust\/aae'/.test(read(f)) && /\bevaluate\s*\(/.test(read(f)));
  expect(offenders).toEqual([]);
});
