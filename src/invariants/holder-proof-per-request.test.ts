// Invariant: holder-proof-per-request (docs/invariants/holder-proof-per-request.md).
//
// Everything runs against the Express and the Hono adapter. The victim's DID and its
// credential, by ID and as a JWS, are what a shop sees when the agent calls it.
import { generateKeyPairSync } from 'crypto';
import { verify as expressVerify } from '../middleware';
import { honoVerify } from '../hono';
import { LIMITS } from '../holder-proof';
import { signRequest } from '../sign-request';
import {
  startStub, envelope, jws, claims, agentDidDocument, signedHeaders, runExpress, runHono, ACTION,
  type Outcome, type Stub, type Target,
} from '../testing/stub';

const DID = 'did:moltrust:00000000000000a1';
const THIEF = 'did:moltrust:00000000000000b2';
const agent = generateKeyPairSync('ed25519');
const thief = generateKeyPairSync('ed25519');
const SHOP = 'b.example';

let stub: Stub;
beforeAll(async () => { stub = await startStub(); });
afterAll(() => stub.close());
beforeEach(() => {
  stub.creds['4711'] = { status: 200, body: { authorizationEnvelope: envelope(DID, [ACTION]) } };
  stub.agents[DID] = agentDidDocument(DID, [agent.publicKey]);
  stub.agents[THIEF] = agentDidDocument(THIEF, [thief.publicKey]);
  stub.resolved.length = 0;
});
afterEach(() => jest.restoreAllMocks());

const CREDENTIALS = { id: '4711', jws: jws(claims('BuyerAgentCredential', DID, envelope(DID, [ACTION]))) };
const copied = (credential = CREDENTIALS.id) => ({ 'x-agent-did': DID, 'x-agent-credential': credential });

const lowerCase = (headers: object) => Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));

const ADAPTERS: Array<[string, (o: any) => any, typeof runExpress]> = [
  ['express', expressVerify, runExpress],
  ['hono', honoVerify, runHono],
];

describe.each(ADAPTERS)('%s', (_name, make, run) => {
  const shop = (options: object = {}) => {
    const mw = make({
      apiBase: stub.apiBase, issuerDidUrl: stub.issuerDidUrl, evaluateAction: ACTION,
      requireHolderProof: { authority: SHOP }, ...options,
    });
    return (headers: Record<string, string>, target?: Target): Promise<Outcome> => run(mw, headers, target);
  };
  const own = (request: object = {}, opts: object = {}) => ({
    ...copied(), ...signedHeaders(agent.privateKey, DID, { authority: SHOP, ...request }, opts),
  });
  const refused = (reason: string) => ({
    next: false, status: 403, body: expect.objectContaining({ error: 'agent_proof_required', did: DID, reason }),
  });

  describe.each(Object.entries(CREDENTIALS))('copied credential, sent as %s', (_form, credential) => {
    test('the agent itself gets through', async () => {
      const out = await shop()({ ...own(), 'x-agent-credential': credential });
      expect(out).toMatchObject({ next: true, verification: { did: DID, verified: true, aaeEvaluation: { allowed: true } } });
    });

    test('DID and credential alone are refused', async () => {
      expect(await shop()(copied(credential))).toEqual(refused('no_proof'));
    });

    test('the whole request, copied by another shop, is refused, also with the Host header of that shop', async () => {
      const atOtherShop = { ...own({ authority: 'a.example' }), 'x-agent-credential': credential };
      expect((await shop({ requireHolderProof: { authority: 'a.example' } })(atOtherShop)).next).toBe(true);
      const here = shop();
      expect(await here(atOtherShop)).toEqual(refused('invalid_signature'));
      expect(await here({ ...atOtherShop, host: 'a.example', 'x-forwarded-host': 'a.example' })).toEqual(refused('invalid_signature'));
    });

    test('a signature with the thief\'s own key is refused', async () => {
      const here = shop();
      const signed = (keyid: string) => ({
        ...copied(credential), ...signedHeaders(thief.privateKey, THIEF, { authority: SHOP }, { params: { keyid } }),
      });
      expect(await here(signed(THIEF + '#key-1'))).toEqual(refused('proof_of_another_did'));
      expect(await here(signed(DID + '#key-1'))).toEqual(refused('invalid_signature'));
    });
  });

  test('the same request a second time is refused, also when both arrive together', async () => {
    const here = shop();
    const once = own();
    expect((await here(once)).next).toBe(true);
    expect(await here(once)).toEqual(refused('proof_already_used'));
    const twice = own();
    const both = await Promise.all([here(twice), here(twice)]);
    expect(both.filter((o) => o.next)).toHaveLength(1);
    expect(both).toContainEqual(refused('proof_already_used'));
  });

  test('a refused signature does not use up the nonce', async () => {
    const here = shop();
    const good = own();
    const bad = { ...good, signature: `sig1=:${Buffer.alloc(64, 1).toString('base64')}:` };
    expect(await here(bad)).toEqual(refused('invalid_signature'));
    expect((await here(good)).next).toBe(true);
  });

  test('two middlewares on one route both accept the request', async () => {
    const once = own();
    expect((await shop({ evaluateAction: undefined })(once)).next).toBe(true);
    expect((await shop()(once)).next).toBe(true);
  });

  test('method, path and query belong to the proof', async () => {
    const here = shop();
    const request = { method: 'GET', path: '/api/buy', query: '?item=1' };
    expect((await here(own(request), { method: 'GET', url: '/api/buy?item=1' })).next).toBe(true);
    for (const target of [
      { method: 'POST', url: '/api/buy?item=1' },
      { method: 'GET', url: '/api/sell?item=1' },
      { method: 'GET', url: '/api/buy?item=2' },
      { method: 'GET', url: '/api/buy' },
    ]) {
      expect(await here(own(request), target)).toEqual(refused('invalid_signature'));
    }
  });

  test('a proof is good for a minute, and 30 seconds ahead of our clock', async () => {
    const here = shop();
    const now = Math.floor(Date.now() / 1000);
    jest.spyOn(Date, 'now').mockReturnValue(now * 1000);
    for (const [params, ok] of [
      [{ created: now - 60 }, true], [{ created: now - 61 }, false],
      [{ created: now + 30 }, true], [{ created: now + 31 }, false],
      [{ expires: now + 1 }, true], [{ expires: now }, false],
    ] as const) {
      const out = await here(own({}, { params }));
      expect({ params, next: out.next }).toEqual({ params, next: ok });
      if (!ok) expect(out).toEqual(refused('proof_expired'));
    }
  });

  test('a used nonce is remembered until the proof has expired', async () => {
    const here = shop();
    const start = Math.floor(Date.now() / 1000);
    const clock = jest.spyOn(Date, 'now').mockReturnValue(start * 1000);
    const early = own({}, { params: { created: start + 30 } });
    expect((await here(early)).next).toBe(true);
    clock.mockReturnValue((start + 90) * 1000);
    expect(await here(early)).toEqual(refused('proof_already_used'));
    clock.mockReturnValue((start + 91) * 1000);
    expect(await here(early)).toEqual(refused('proof_expired'));
  });

  test('only the key in force counts, and a retired one for at most a minute', async () => {
    const next = generateKeyPairSync('ed25519');
    const here = shop();
    const start = Date.now();
    const clock = jest.spyOn(Date, 'now').mockReturnValue(start);
    const withNew = () => ({
      ...copied(), ...signedHeaders(next.privateKey, DID, { authority: SHOP }, { params: { keyid: DID + '#key-2' } }),
    });
    expect((await here(own())).next).toBe(true);
    expect(await here(withNew())).toEqual(refused('no_such_key'));

    stub.agents[DID] = agentDidDocument(DID, [agent.publicKey, next.publicKey]);
    // The DID document was read a moment ago and is not read again within 10 seconds.
    clock.mockReturnValue(start + 9_999);
    expect(await here(withNew())).toEqual(refused('no_such_key'));
    clock.mockReturnValue(start + 10_000);
    expect((await here(withNew())).next).toBe(true);
    expect(await here(own())).toEqual(refused('no_such_key'));

    // Not looked up again within the minute: the old key is still known here.
    stub.agents[DID] = agentDidDocument(DID, [agent.publicKey]);
    const other = shop();
    expect((await other(own())).next).toBe(true);
    stub.agents[DID] = agentDidDocument(DID, [agent.publicKey, next.publicKey]);
    clock.mockReturnValue(start + 10_000 + 60_000);
    expect(await other(own())).toEqual(refused('no_such_key'));
  });

  test('a DID without a usable key is refused', async () => {
    const doc = agentDidDocument(DID, [agent.publicKey]);
    for (const answer of [
      404, 400,
      { ...doc, id: THIEF },
      { ...doc, deactivated: true },
      { ...doc, authentication: [] },
      { ...doc, authentication: undefined, verificationMethod: undefined },
      { ...doc, verificationMethod: [{ ...doc.verificationMethod[0], revoked: true }] },
      { ...doc, verificationMethod: [{ ...doc.verificationMethod[0], publicKeyHex: 'aa' }] },
    ]) {
      stub.agents[DID] = answer;
      // A new middleware each time, because the keys are kept.
      expect(await shop()(own())).toEqual(refused('no_such_key'));
    }
  });

  test('requests of one agent that arrive together read its DID document once', async () => {
    const here = shop();
    const out = await Promise.all(Array.from({ length: 31 }, () => here(own())));
    expect(out.filter((o) => o.next)).toHaveLength(31);
    expect(stub.resolved).toEqual([DID]);
  });

  test('a failed lookup is not kept, and refuses all requests that waited for it', async () => {
    const here = shop();
    stub.agents[DID] = 500;
    const out = await Promise.all([here(own()), here(own())]);
    expect(out).toEqual([expect.objectContaining({ status: 503 }), expect.objectContaining({ status: 503 })]);
    stub.agents[DID] = agentDidDocument(DID, [agent.publicKey]);
    expect((await here(own())).next).toBe(true);
  });

  test('unknown key IDs and unknown DIDs do not cause a lookup per request', async () => {
    const here = shop();
    for (let i = 0; i < 40; i++) {
      expect(await here(own({}, { params: { keyid: `${DID}#key-${100 + i}` } }))).toEqual(refused('no_such_key'));
    }
    expect(stub.resolved).toEqual([DID]);
    expect((await here(own())).next).toBe(true);

    stub.agents[DID] = 404;
    stub.resolved.length = 0;
    const other = shop();
    for (let i = 0; i < 40; i++) expect(await other(own())).toEqual(refused('no_such_key'));
    expect(stub.resolved).toEqual([DID]);
  });

  test('used nonces: an agent above its share is refused with 503, the others are not', async () => {
    jest.replaceProperty(LIMITS, 'noncesPerDid', 3);
    const here = shop({ evaluateAction: undefined });
    const other = () => ({ 'x-agent-did': THIEF, ...signedHeaders(thief.privateKey, THIEF, { authority: SHOP }) });
    const start = Math.floor(Date.now() / 1000) * 1000;
    const clock = jest.spyOn(Date, 'now').mockReturnValue(start);
    const first = own();
    for (const headers of [first, own(), own()]) expect((await here(headers)).next).toBe(true);
    expect(await here(own())).toMatchObject({ next: false, status: 503, body: { error: 'agent_verification_unavailable' } });
    // Nothing is forgotten to make room.
    expect(await here(first)).toEqual(refused('proof_already_used'));
    expect((await here(other())).next).toBe(true);
    // The share is free again once the signatures have expired.
    clock.mockReturnValue(start + 91_000);
    for (let i = 0; i < 3; i++) expect((await here(own())).next).toBe(true);
    expect(await here(own())).toMatchObject({ next: false, status: 503 });
  });

  test('used nonces: a full memory refuses with 503 and forgets nothing', async () => {
    jest.replaceProperty(LIMITS, 'nonces', 2);
    const here = shop({ evaluateAction: undefined });
    const first = own();
    expect((await here(first)).next).toBe(true);
    expect((await here({ 'x-agent-did': THIEF, ...signedHeaders(thief.privateKey, THIEF, { authority: SHOP }) })).next).toBe(true);
    expect(await here(own())).toMatchObject({ next: false, status: 503 });
    expect(await here(first)).toEqual(refused('proof_already_used'));
  });

  test('keys: above the limit the oldest go first', async () => {
    jest.replaceProperty(LIMITS, 'dids', 1);
    const here = shop({ evaluateAction: undefined });
    const other = () => ({ 'x-agent-did': THIEF, ...signedHeaders(thief.privateKey, THIEF, { authority: SHOP }) });
    for (const headers of [own(), other(), other(), own()]) expect((await here(headers)).next).toBe(true);
    expect(stub.resolved).toEqual([DID, THIEF, DID]);
  });

  test('anything but the one signature form is refused', async () => {
    const here = shop();
    const good = own();
    const variants: Array<Record<string, string>> = [
      own({}, { components: ['@method', '@path', '@query'] }),
      own({}, { components: ['@method', '@authority', '@path', '@query', 'x-moltrust-did'] }),
      own({}, { components: ['@method', '@method', '@path', '@query'] }),
      // What the agent signs for api.moltrust.ch (moltrust-api app/enforcement/request_signature.py).
      own({}, { components: ['@method', '@path', 'x-moltrust-did', 'content-digest'] }),
      own({}, { params: { nonce: undefined } }),
      own({}, { params: { nonce: 'short' } }),
      own({}, { params: { created: undefined } }),
      own({}, { params: { created: String(Math.floor(Date.now() / 1000)) } }),
      own({}, { params: { keyid: undefined } }),
      own({}, { params: { alg: undefined } }),
      own({}, { params: { alg: 'hmac-sha256' } }),
      own({}, { params: { expires: 'never' } }),
      own({}, { params: { purpose: 'other' } }),
      { ...good, 'signature-input': good['signature-input'] + ';created=1' },
      { ...good, 'signature-input': good['signature-input'] + ', ' + good['signature-input'].replace('sig1', 'sig2') },
      { ...good, signature: good.signature.replace('sig1', 'sig2') },
      { ...good, signature: 'sig1=:AAAA:' },
      { ...good, signature: 'none' },
    ];
    for (const headers of variants) {
      expect({ headers, out: await here(headers) }).toEqual({ headers, out: refused('malformed_proof') });
    }
    // Order of the components and a tag are free.
    expect((await here(own({}, { components: ['@query', '@path', '@authority', '@method'], params: { tag: 'shop' } }))).next).toBe(true);
  });

  test('no answer about the key or the score refuses, whatever else is configured', async () => {
    for (const status of [429, 500]) {
      stub.agents[DID] = status;
      expect(await shop({ evaluateAction: undefined })(own())).toMatchObject({ next: false, status: 503 });
    }
    // Port 1 refuses connections.
    expect(await shop({ evaluateAction: undefined, apiBase: 'http://127.0.0.1:1' })(own())).toMatchObject({ next: false, status: 503 });
  });

  test('a proof replaces no other check', async () => {
    // Its own API, because the score of DID on the shared one is cached.
    const api = await startStub();
    api.scores[DID] = { did: DID, trust_score: 85, grade: 'REVOKED', withheld: false, flags: [] };
    expect(await shop({ apiBase: api.apiBase })(own())).toMatchObject({ next: false, body: { error: 'agent_revoked' } });
    await api.close();
    stub.creds['4711'] = { status: 200, body: { authorizationEnvelope: envelope(DID, ['data/read']) } };
    expect(await shop()(own())).toMatchObject({ next: false, body: { error: 'agent_action_not_permitted' } });
  });

  test('without the option nothing changes: signatures are not read, no key is looked up', async () => {
    const open = shop({ requireHolderProof: undefined });
    const plain = await open(copied());
    expect(plain.next).toBe(true);
    expect(await open({ ...copied(), 'signature-input': 'x', signature: 'y' })).toEqual(plain);
    expect(stub.resolved).toEqual([]);
  });

  // Rule 1. The last two are the configurations the documentation rules out: they refuse.
  test.each([
    ['b.example', 'https://b.example/buy', true],
    ['b.example:443', 'https://b.example:443/buy', true],
    ['b.example', 'http://b.example/buy', true],
    ['b.example', 'http://b.example:80/buy', true],
    ['b.example:8080', 'http://b.example:8080/buy', true],
    ['b.example:80', 'http://b.example:80/buy', false],
    ['b.example:443', 'http://b.example:443/buy', false],
  ])('authority %s, request to %s: accepted %s', async (authority, url, accepted) => {
    const privateKey = Buffer.from(agent.privateKey.export({ format: 'jwk' }).d!, 'base64url').toString('hex');
    const headers = { ...copied(), ...lowerCase(await signRequest({ did: DID, privateKey, method: 'GET', url })) };
    const out = await shop({ requireHolderProof: { authority } })(headers, { method: 'GET', url: '/buy' });
    expect(out).toEqual(accepted ? expect.objectContaining({ next: true }) : refused('invalid_signature'));
  });

  test('the option without a host does not start', () => {
    for (const value of [true, false, null, {}, { authority: '' }, { authority: undefined }, { authority: 'https://b.example' },
      { authority: 'b.example/shop' }, { authority: 'me@b.example' }, { authority: 'b.example:x' }]) {
      expect(() => make({ requireHolderProof: value })).toThrow(/requireHolderProof/);
    }
    expect(() => make({ requireHolderProof: { authority: 'B.example:8443' } })).not.toThrow();
  });
});

test('the configured host is compared as RFC 9421 normalises it', async () => {
  for (const [configured, signed] of [['B.Example:443', 'b.example'], ['b.example:8443', 'b.example:8443']]) {
    const mw = expressVerify({ apiBase: stub.apiBase, requireHolderProof: { authority: configured } } as any);
    const headers = { 'x-agent-did': DID, ...signedHeaders(agent.privateKey, DID, { authority: signed }) };
    expect((await runExpress(mw, headers)).next).toBe(true);
  }
});

test('the limits that docs and changelog name', () => {
  expect(LIMITS).toEqual({ nonces: 100_000, noncesPerDid: 10_000, dids: 1_000 });
});
