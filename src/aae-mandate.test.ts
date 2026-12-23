// evaluateAction / requireAAE: a request reaches the handler only when an
// Authorization Envelope bound to the request DID was found and, if an action
// is configured, evaluate() allowed it. Every other outcome of the credential
// lookup refuses, in both adapters, whatever minScore says.
// Runs against a local HTTP stub, no external network.
import { verify as expressVerify } from './middleware';
import { honoVerify } from './hono';
import { startStub, envelope, runExpress, runHono, ACTION, LOOKUP_PATH, type Stub } from './testing/stub';

const DID = 'did:moltrust:agent0000000001';
const OTHER = 'did:moltrust:other0000000001';

let stub: Stub;

beforeAll(async () => {
  stub = await startStub();
  stub.creds['cred-404'] = { status: 404, body: { detail: 'Not Found' } };
  stub.creds['cred-500'] = { status: 500, body: { error: 'internal' } };
  stub.creds['cred-badjson'] = { status: 200, body: '{not json' };
  stub.creds['cred-reset'] = 'reset';
  stub.creds['cred-empty'] = { status: 200, body: {} };
  stub.creds['cred-noaction'] = { status: 200, body: { authorizationEnvelope: envelope(DID, ['data/read']) } };
  stub.creds['cred-other'] = { status: 200, body: { authorizationEnvelope: envelope(OTHER, [ACTION]) } };
  stub.creds['cred-malformed'] = {
    status: 200,
    body: { authorizationEnvelope: { validity: { issuedAt: '2000-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z' } } },
  };
  stub.creds['cred-expired'] = { status: 200, body: { authorizationEnvelope: envelope(DID, [ACTION], { expired: true }) } };
  stub.creds['cred-notyet'] = { status: 200, body: { authorizationEnvelope: envelope(DID, [ACTION], { notYetValid: true }) } };
  stub.creds['cred-ok'] = { status: 200, body: { authorizationEnvelope: envelope(DID, [ACTION]) } };
});

afterAll(() => stub.close());

const ADAPTERS: Array<[string, (o: any) => any, typeof runExpress]> = [
  ['express', expressVerify, runExpress],
  ['hono', honoVerify, runHono],
];

const NO_ENVELOPE: Array<[string, Record<string, string>]> = [
  ['lookup 404 (route missing)', { 'x-agent-did': DID, 'x-agent-credential': 'cred-404' }],
  ['lookup 500', { 'x-agent-did': DID, 'x-agent-credential': 'cred-500' }],
  ['lookup invalid JSON', { 'x-agent-did': DID, 'x-agent-credential': 'cred-badjson' }],
  ['lookup connection reset', { 'x-agent-did': DID, 'x-agent-credential': 'cred-reset' }],
  ['lookup without authorizationEnvelope', { 'x-agent-did': DID, 'x-agent-credential': 'cred-empty' }],
  ['no X-Agent-Credential', { 'x-agent-did': DID }],
  ['envelope of another holder', { 'x-agent-did': DID, 'x-agent-credential': 'cred-other' }],
  ['malformed envelope', { 'x-agent-did': DID, 'x-agent-credential': 'cred-malformed' }],
];

describe.each(ADAPTERS)('%s: evaluateAction without a bound envelope is refused', (_name, make, run) => {
  test.each(NO_ENVELOPE)('%s, minScore 50', async (_label, headers) => {
    const out = await run(make({ apiBase: stub.apiBase, minScore: 50, evaluateAction: ACTION, evaluateAmount: 50 }), headers);
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body.error).toBe('agent_aae_required');
  });

  test.each(NO_ENVELOPE)('%s, minScore 0', async (_label, headers) => {
    const out = await run(make({ apiBase: stub.apiBase, minScore: 0, evaluateAction: ACTION }), headers);
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body.error).toBe('agent_aae_required');
  });
});

describe.each(ADAPTERS)('%s: requireAAE accepts only an envelope bound to the DID', (_name, make, run) => {
  test('envelope of another holder -> 403', async () => {
    const out = await run(make({ apiBase: stub.apiBase, requireAAE: true }), { 'x-agent-did': DID, 'x-agent-credential': 'cred-other' });
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body.error).toBe('agent_aae_required');
  });

  test.each([
    ['expired envelope', 'cred-expired', 0],
    ['expired envelope', 'cred-expired', 50],
    ['envelope not yet valid', 'cred-notyet', 0],
    ['envelope not yet valid', 'cred-notyet', 50],
  ])('%s (%s, minScore %d) -> 403 inactive_envelope', async (_label, cred, minScore) => {
    const out = await run(make({ apiBase: stub.apiBase, requireAAE: true, minScore }), { 'x-agent-did': DID, 'x-agent-credential': cred as string });
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body).toMatchObject({ error: 'agent_aae_required', reason: 'inactive_envelope' });
  });

  test('bound envelope -> passes with the envelope attached', async () => {
    const out = await run(make({ apiBase: stub.apiBase, requireAAE: true }), { 'x-agent-did': DID, 'x-agent-credential': 'cred-ok' });
    expect(out.next).toBe(true);
    expect(out.verification.aae.validity.holderBinding).toBe(DID);
  });
});

describe.each(ADAPTERS)('%s: the mandate decides once an envelope is found', (_name, make, run) => {
  test('envelope without the action -> 403 agent_action_not_permitted', async () => {
    const out = await run(make({ apiBase: stub.apiBase, evaluateAction: ACTION }), { 'x-agent-did': DID, 'x-agent-credential': 'cred-noaction' });
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body.error).toBe('agent_action_not_permitted');
  });

  test('bound envelope permitting the action -> passes with aaeEvaluation', async () => {
    const out = await run(make({ apiBase: stub.apiBase, minScore: 50, evaluateAction: ACTION, evaluateAmount: 50 }), { 'x-agent-did': DID, 'x-agent-credential': 'cred-ok' });
    expect(out.next).toBe(true);
    expect(out.verification).toMatchObject({ did: DID, verified: true });
    expect(out.verification.aae.validity.holderBinding).toBe(DID);
    expect(out.verification.aaeEvaluation).toMatchObject({ allowed: true, reason: 'permitted' });
  });
});

describe.each(ADAPTERS)('%s: the lookup asks for the envelope of the calling DID', (_name, make, run) => {
  test('one request to the bound lookup, with credentialId and did', async () => {
    stub.lookups.length = 0;
    await run(make({ apiBase: stub.apiBase, requireAAE: true }), { 'x-agent-did': DID, 'x-agent-credential': 'cred-ok' });
    expect(stub.lookups).toEqual([{ path: LOOKUP_PATH, credentialId: 'cred-ok', did: DID }]);
  });

  test('did and credentialId are encoded, neither can add a parameter', async () => {
    stub.lookups.length = 0;
    const did = 'did:web:example.com&did=' + DID;
    await run(make({ apiBase: stub.apiBase, requireAAE: true }), { 'x-agent-did': did, 'x-agent-credential': 'cred-ok&did=' + DID });
    expect(stub.lookups).toEqual([{ path: LOOKUP_PATH, credentialId: 'cred-ok&did=' + DID, did }]);
  });

  test.each([
    [403, 'holder_mismatch', 'holder_mismatch'],
    [404, 'credential_not_found', 'credential_not_found'],
    [410, 'credential_revoked', 'credential_revoked'],
    [410, 'holder_revoked', 'holder_revoked'],
    [410, 'credential_expired', 'credential_expired'],
    [410, 'inactive_envelope', 'inactive_envelope'],
    [422, 'invalid_envelope', 'invalid_envelope'],
    [503, 'lookup_unavailable', 'lookup_failed'],
    [404, 'something new', 'lookup_failed'],
    [404, 'constructor', 'lookup_failed'],
  ])('API refusal %d %s -> 403 with reason %s', async (status, error, reason) => {
    stub.creds['cred-refused'] = { status, body: { error, message: 'x' } };
    const out = await run(make({ apiBase: stub.apiBase, evaluateAction: ACTION }), { 'x-agent-did': DID, 'x-agent-credential': 'cred-refused' });
    expect(out.next).toBe(false);
    expect(out.status).toBe(403);
    expect(out.body).toMatchObject({ error: 'agent_aae_required', reason });
  });

  test('an envelope in a refusal is not used', async () => {
    stub.creds['cred-refused'] = { status: 410, body: { error: 'credential_revoked', authorizationEnvelope: envelope(DID, [ACTION]) } };
    const out = await run(make({ apiBase: stub.apiBase, evaluateAction: ACTION }), { 'x-agent-did': DID, 'x-agent-credential': 'cred-refused' });
    expect(out.next).toBe(false);
  });
});

describe.each(ADAPTERS)('%s: without evaluateAction and requireAAE nothing changes', (_name, make, run) => {
  test('lookup 404 -> passes, no envelope attached', async () => {
    const out = await run(make({ apiBase: stub.apiBase, minScore: 50 }), { 'x-agent-did': DID, 'x-agent-credential': 'cred-404' });
    expect(out.next).toBe(true);
    expect(out.verification).toMatchObject({ did: DID, verified: true });
    expect(out.verification.aae).toBeUndefined();
  });

  test('envelope of another holder is not attached', async () => {
    const out = await run(make({ apiBase: stub.apiBase }), { 'x-agent-did': DID, 'x-agent-credential': 'cred-other' });
    expect(out.next).toBe(true);
    expect(out.verification.aae).toBeUndefined();
  });

  test.each([['expired', 'cred-expired'], ['not yet valid', 'cred-notyet']])('%s envelope is not attached', async (_label, cred) => {
    const out = await run(make({ apiBase: stub.apiBase }), { 'x-agent-did': DID, 'x-agent-credential': cred });
    expect(out.next).toBe(true);
    expect(out.verification.aae).toBeUndefined();
  });
});
