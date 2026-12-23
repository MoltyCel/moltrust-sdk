// Invariant: mandate-decides-action, rule 4 (docs/invariants/mandate-decides-action.md).
// MolTrust signs buyer agent, travel agent, prediction and SalesGuard credentials and does
// not store them. The agent sends the credential itself; the signature decides.
// Runs against a local HTTP stub, no external network.
import { generateKeyPairSync } from 'crypto';
import { verify as expressVerify } from '../middleware';
import { honoVerify } from '../hono';
import {
  startStub, envelope, jws, claims, predictionClaims, didDocument, issuerKey, runExpress, runHono, ISSUER, KID,
  type Stub,
} from '../testing/stub';

const DID = 'did:moltrust:holder0000000001';
const OTHER = 'did:moltrust:other0000000001';
// What the issuers sign today without a list from the caller: one path segment.
const act = { evaluateAction: 'purchase', evaluateAmount: 50 };
const mandate = (holder = DID) => envelope(holder, ['*']);

const PATHS: Array<[string, (holder: string) => unknown]> = [
  ['buyer agent', (h) => claims('BuyerAgentCredential', h, mandate(h))],
  ['travel agent', (h) => claims('TravelAgentCredential', h, mandate(h))],
  ['prediction', (h) => predictionClaims(h, mandate(h))],
  ['SalesGuard product', (h) => claims('ProductProvenanceCredential', h, mandate(h))],
  ['SalesGuard reseller', (h) => claims('AuthorizedResellerCredential', h, mandate(h))],
];
const ADAPTERS: Array<[string, (o: any) => any, typeof runExpress]> = [
  ['express', expressVerify, runExpress],
  ['hono', honoVerify, runHono],
];

let stub: Stub;
beforeEach(async () => { stub = await startStub(); });
afterEach(async () => {
  jest.restoreAllMocks();
  await stub.close();
});

describe.each(ADAPTERS)('%s', (_name, make, run) => {
  const ask = (credential: string, opts: object = act, did = DID) =>
    run(make({ apiBase: stub.apiBase, issuerDidUrl: stub.issuerDidUrl, ...opts }),
      { 'x-agent-did': did, 'x-agent-credential': credential });

  test.each(PATHS)('%s: the holder passes, nothing is looked up', async (_label, payload) => {
    const credential = jws(payload(DID));
    for (const opts of [act, { requireAAE: true }, { ...act, requireAAE: true, minScore: 50 }]) {
      const out = await ask(credential, opts);
      expect({ next: out.next, body: out.body }).toEqual({ next: true, body: undefined });
      expect(out.verification.aae.validity.holderBinding).toBe(DID);
      if ('evaluateAction' in opts) expect(out.verification.aaeEvaluation.allowed).toBe(true);
      expect(out.verification.credentialId).toBeUndefined();
    }
    expect(stub.lookups).toEqual([]);
  });

  test.each(PATHS)('%s: presented by another agent -> holder_mismatch', async (_label, payload) => {
    const out = await ask(jws(payload(OTHER)));
    expect(out).toMatchObject({ next: false, status: 403, body: { error: 'agent_aae_required', reason: 'holder_mismatch' } });
  });

  test('an action the mandate does not cover -> agent_action_not_permitted', async () => {
    const out = await ask(jws(claims('BuyerAgentCredential', DID, mandate())), { evaluateAction: 'commerce/purchase' });
    expect(out).toMatchObject({ next: false, status: 403, body: { error: 'agent_action_not_permitted' } });
  });

  const buyer = (change: object = {}) => ({ ...claims('BuyerAgentCredential', DID, mandate()), ...change });
  const part = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
  const ok = jws(buyer());
  const [head, body, signature] = ok.split('.');
  const foreignKey = generateKeyPairSync('ed25519').privateKey;

  test.each<[string, string, string]>([
    ['payload changed after signing', [head, part(buyer({ iat: 1 })), signature].join('.'), 'credential_unverifiable'],
    ['signed by another key', jws(buyer(), { key: foreignKey }), 'credential_unverifiable'],
    ['key ID unknown', jws(buyer(), { header: { kid: ISSUER + '#moltguard-key-9' } }), 'credential_unverifiable'],
    ['key ID of another service', jws(buyer(), { header: { kid: ISSUER + '#moltproof-key-1' } }), 'credential_unverifiable'],
    ['key ID of another issuer', jws(buyer(), { header: { kid: 'did:web:example.com#moltguard-key-1' } }), 'credential_unverifiable'],
    ['key ID missing', jws(buyer(), { header: { kid: undefined } }), 'credential_unverifiable'],
    ['alg none', jws(buyer(), { header: { alg: 'none' } }), 'credential_unverifiable'],
    ['alg HS256', jws(buyer(), { header: { alg: 'HS256' } }), 'credential_unverifiable'],
    ['critical header', jws(buyer(), { header: { crit: ['x'] } }), 'credential_unverifiable'],
    ['key carried in the header', jws(buyer(), { key: foreignKey, header: { jwk: issuerKey.publicKey.export({ format: 'jwk' }) } }), 'credential_unverifiable'],
    ['another issuer in the payload', jws(buyer({ iss: 'did:web:example.com' })), 'credential_unverifiable'],
    ['another type', jws(buyer({ type: 'TrustProof' })), 'credential_unverifiable'],
    ['no type', jws(buyer({ type: undefined })), 'credential_unverifiable'],
    ['type list with a foreign type', jws({ ...predictionClaims(DID, mandate()), type: ['VerifiableCredential'] }), 'credential_unverifiable'],
    ['payload null', jws(null), 'credential_unverifiable'],
    ['sub and subject differ', jws(buyer({ sub: OTHER })), 'holder_mismatch'],
    ['envelope of another holder inside', jws(claims('BuyerAgentCredential', DID, mandate(OTHER))), 'holder_mismatch'],
    ['expired', jws(claims('BuyerAgentCredential', DID, mandate(), -1)), 'credential_expired'],
    ['no expiry', jws(buyer({ exp: undefined })), 'credential_expired'],
    ['prediction, expired', jws(predictionClaims(DID, mandate(), -1)), 'credential_expired'],
    ['prediction, no expiry', jws({ ...predictionClaims(DID, mandate()), expirationDate: undefined }), 'credential_expired'],
    ['envelope expired', jws(claims('BuyerAgentCredential', DID, envelope(DID, ['*'], { expired: true }))), 'inactive_envelope'],
    ['envelope next to the signed part, as travel until 2026-12-23', jws({ ...claims('TravelAgentCredential', DID, undefined), authorizationEnvelope: mandate() }), 'no_envelope'],
    ['envelope malformed', jws(claims('BuyerAgentCredential', DID, { mandate: {} })), 'invalid_envelope'],
    ['not a JWS', 'a.b', 'credential_unverifiable'],
    ['three parts of nothing', 'a.b.c', 'credential_unverifiable'],
    ['two credentials in one header', ok + ', ' + ok, 'credential_unverifiable'],
    ['ID with a dot', '12.5', 'credential_unverifiable'],
  ])('refused: %s', async (_label, credential, reason) => {
    const out = await ask(credential);
    expect(out).toMatchObject({ next: false, status: 403, body: { error: 'agent_aae_required', reason } });
    const open = await ask(credential, {});
    expect(open.next).toBe(true);
    expect(open.verification.aae).toBeUndefined();
    // Not even a broken one goes to the API: it would stand in a URL.
    expect(stub.lookups).toEqual([]);
  });

  test.each<[string, () => any, string]>([
    ['unreachable', () => null, 'lookup_failed'],
    ['of another issuer', () => ({ ...didDocument(), id: 'did:web:example.com' }), 'lookup_failed'],
    ['without the key under assertionMethod', () => ({ ...didDocument(), assertionMethod: [] }), 'credential_unverifiable'],
  ])('refused: DID document %s', async (_label, doc, reason) => {
    stub.didDocument = doc();
    expect(await ask(ok)).toMatchObject({ next: false, status: 403, body: { reason } });
  });

  test('a revoked agent is refused, whatever it presents', async () => {
    stub.scores[DID] = { did: DID, trust_score: 0, grade: 'REVOKED', withheld: false, flags: ['revoked'] };
    expect(await ask(ok)).toMatchObject({ next: false, status: 403, body: { error: 'agent_revoked' } });
  });

  test('the keys are fetched once, and again for a new key', async () => {
    const at = Date.now();
    const next = generateKeyPairSync('ed25519');
    const kid = ISSUER + '#moltguard-key-2';
    const rotated = jws(buyer(), { key: next.privateKey, header: { kid } });
    expect((await ask(ok)).next).toBe(true);
    expect((await ask(ok)).next).toBe(true);
    expect((await ask(rotated)).next).toBe(false);
    expect(stub.didDocumentRequests).toBe(1);

    stub.didDocument = didDocument({ [KID]: issuerKey.publicKey, [kid]: next.publicKey });
    jest.spyOn(Date, 'now').mockReturnValue(at + 61_000);
    expect((await ask(rotated)).next).toBe(true);
    expect(stub.didDocumentRequests).toBe(2);

    // A key that is no longer listed stops counting after ten minutes.
    stub.didDocument = didDocument({ [kid]: next.publicKey });
    jest.spyOn(Date, 'now').mockReturnValue(at + 61_000 + 10 * 60_000);
    expect((await ask(ok)).next).toBe(false);
  });
});
