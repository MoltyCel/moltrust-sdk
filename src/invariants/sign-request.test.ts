// Invariant: holder-proof-per-request, the agent's side (docs/invariants/holder-proof-per-request.md).
//
// What signRequest (TypeScript) and sign_request (Python) produce gets through the Express
// and the Hono adapter, over real HTTP, with the URL as fetch and httpx send it.
import { execFile, spawnSync } from 'child_process';
import { generateKeyPairSync, randomBytes } from 'crypto';
import http from 'http';
import type { AddressInfo } from 'net';
import { join } from 'path';
import { verify as expressVerify } from '../middleware';
import { honoVerify } from '../hono';
import { signRequest, type SignRequestOptions } from '../sign-request';
import { startStub, agentDidDocument, runExpress, runHono, type Stub } from '../testing/stub';

const DID = 'did:moltrust:00000000000000c3';
const agent = generateKeyPairSync('ed25519');
const next = generateKeyPairSync('ed25519');
/** The private key as an agent holds it: the 32-byte seed. */
const seed = (key: typeof agent) => Buffer.from(key.privateKey.export({ format: 'jwk' }).d!, 'base64url').toString('hex');

interface Send {
  method: string;
  url: string;
  /** Sign this URL, send to url. */
  signUrl?: string;
  keyId?: string;
  times?: number;
}
type Client = (requests: Send[], privateKey: string) => Promise<any[]>;

const typescriptClient: Client = async (requests, privateKey) => {
  const answers = [];
  for (const { method, url, signUrl, keyId, times = 1 } of requests) {
    const headers = { ...await signRequest({ did: DID, privateKey, method, url: signUrl ?? url, keyId }) };
    for (let i = 0; i < times; i++) answers.push(await (await fetch(url, { method, headers })).json());
  }
  return answers;
};

const PYTHON = process.env.PYTHON ?? 'python3';
const pythonClient: Client = (requests, privateKey) => new Promise((resolve, reject) => {
  const child = execFile(PYTHON, [join(__dirname, '../../tests/holder_proof_client.py')], (error, stdout, stderr) => {
    if (error) reject(new Error(stderr || error.message));
    else resolve(JSON.parse(stdout));
  });
  child.stdin!.end(JSON.stringify({ did: DID, seed: privateKey, requests }));
});

// In CI a missing interpreter or package is a failure; on a machine without Python the cases are skipped.
const hasPython = Boolean(process.env.CI) || spawnSync(PYTHON, ['-c', 'import httpx, cryptography']).status === 0;

/** Paths and queries that a client may rewrite on the way out. */
const TARGETS = [
  '/buy', '/', '/buy?', '/buy?item=1&to=%2Fhome', '/a%20b?x=%C3%A4', '/ä ö?q=é f', '/a/./b/../c',
  "/p;v=1/@:!$&'()*+,=?k=v|w^`{}", '/list[1]?a[]=1&b="2"<3>', '/x#fragment', '//double//slash?a=1?b=2',
];

let stub: Stub;
let server: http.Server;
let origin: string;
let middleware: any;
let run: typeof runExpress;

beforeAll(async () => {
  stub = await startStub();
  server = http.createServer(async (req, res) => {
    const out = await run(middleware, req.headers as Record<string, string>, { method: req.method!, url: req.url! });
    res.writeHead(out.status ?? 200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(out.next ? { did: out.verification?.did } : { reason: out.body?.reason ?? out.body?.error }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(async () => {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
  await stub.close();
});

const ADAPTERS: Array<[string, (o: any) => any, typeof runExpress]> = [
  ['express', expressVerify, runExpress],
  ['hono', honoVerify, runHono],
];
const CLIENTS: Array<[string, Client, boolean]> = [
  ['signRequest', typescriptClient, true],
  ['sign_request', pythonClient, hasPython],
];

describe.each(ADAPTERS)('%s', (_adapter, make, adapter) => {
  beforeEach(() => {
    stub.agents[DID] = agentDidDocument(DID, [agent.publicKey]);
    middleware = make({ apiBase: stub.apiBase, requireHolderProof: { authority: origin.slice('http://'.length) } });
    run = adapter;
  });

  for (const [name, client, available] of CLIENTS) {
    (available ? describe : describe.skip)(name, () => {
      test('every request the agent signs gets through', async () => {
        const requests = TARGETS.flatMap((t) => ['GET', 'POST'].map((method) => ({ method, url: origin + t })));
        const answers = await client(requests, seed(agent));
        expect(requests.map((r, i) => [r.method, r.url, answers[i]])).toEqual(requests.map((r) => [r.method, r.url, { did: DID }]));
      }, 30_000);

      test('a proof is good once, and for the URL and the key it was made with', async () => {
        const url = origin + '/buy?item=1';
        expect(await client([{ method: 'POST', url, times: 2 }], seed(agent)))
          .toEqual([{ did: DID }, { reason: 'proof_already_used' }]);
        expect(await client([{ method: 'POST', url, signUrl: origin + '/buy?item=2' }], seed(agent)))
          .toEqual([{ reason: 'invalid_signature' }]);
        expect(await client([{ method: 'POST', url, signUrl: 'http://other.example/buy?item=1' }], seed(agent)))
          .toEqual([{ reason: 'invalid_signature' }]);
        expect(await client([{ method: 'POST', url }], randomBytes(32).toString('hex')))
          .toEqual([{ reason: 'invalid_signature' }]);
      }, 30_000);

      test('after a key rotation the new key needs its keyId', async () => {
        stub.agents[DID] = agentDidDocument(DID, [agent.publicKey, next.publicKey]);
        const url = origin + '/buy';
        expect(await client([{ method: 'POST', url }], seed(next))).toEqual([{ reason: 'no_such_key' }]);
        expect(await client([{ method: 'POST', url, keyId: DID + '#key-2' }], seed(next))).toEqual([{ did: DID }]);
      }, 30_000);
    });
  }
});

describe('signRequest', () => {
  const options: SignRequestOptions = { did: DID, privateKey: seed(agent), method: 'POST', url: 'https://b.example/buy' };

  test('takes the seed as bytes and the URL as a URL', async () => {
    const headers = await signRequest({
      ...options, privateKey: Buffer.from(seed(agent), 'hex'), url: new URL('https://B.example:443/buy'),
    });
    expect(headers['X-Agent-DID']).toBe(DID);
    expect(headers['Signature-Input']).toMatch(
      /^sig1=\("@method" "@authority" "@path" "@query"\);created=\d+;nonce="[0-9a-f-]{36}";keyid="did:moltrust:00000000000000c3#key-1";alg="ed25519"$/,
    );
  });

  test('signs the host and path as the shop configures and receives them', async () => {
    stub.agents[DID] = agentDidDocument(DID, [agent.publicKey]);
    const mw = expressVerify({ apiBase: stub.apiBase, requireHolderProof: { authority: 'b.example' } });
    const proof = await signRequest({ ...options, method: 'post', url: 'https://B.Example:443/a/./b?' });
    const headers = Object.fromEntries(Object.entries(proof).map(([k, v]) => [k.toLowerCase(), v]));
    const out = await runExpress(mw, headers, { method: 'POST', url: '/a/b?' });
    expect(out.next).toBe(true);
  });

  test('two calls give two nonces', async () => {
    const [a, b] = await Promise.all([signRequest(options), signRequest(options)]);
    expect(a['Signature-Input']).not.toBe(b['Signature-Input']);
  });

  test.each([
    ['did', 'moltrust:abc'], ['did', 'did:moltrust:a"b'], ['did', DID + '#key-1'], ['did', 'did:moltrust:a\r\nb'],
    ['keyId', 'did:moltrust:other#key-1'], ['keyId', DID + '#key 1'],
    ['method', ''], ['method', 'GET /'], ['url', '/buy'], ['url', 'ftp://b.example/buy'],
    ['privateKey', 'ab'.repeat(31)], ['privateKey', 'ab'.repeat(64)], ['privateKey', new Uint8Array(64)],
  ])('refuses %s %j', async (name, value) => {
    await expect(signRequest({ ...options, [name]: value })).rejects.toThrow();
  });

  test('a refused key does not appear in the message', async () => {
    const secret = seed(agent) + 'zz';
    const error = await signRequest({ ...options, privateKey: secret }).catch((e) => e);
    expect(error).toBeInstanceOf(TypeError);
    expect(error.message).not.toContain(secret.slice(0, 8));
  });
});
