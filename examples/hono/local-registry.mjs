// A stand-in for api.moltrust.ch with two agents, so that the demo has private keys to sign
// with and needs no account. It answers the two lookups the middleware makes.
import { generateKeyPairSync } from 'node:crypto';
import { Hono } from 'hono';
import { serve } from '@hono/node-server';

function newAgent(did, score) {
  const { x, d } = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' });
  const hex = (b64) => Buffer.from(b64, 'base64url').toString('hex');
  return { did, score, publicKey: hex(x), privateKey: hex(d) };
}

export async function startRegistry() {
  const good = newAgent('did:moltrust:demo-good', 82);
  const low = newAgent('did:moltrust:demo-low', 20);
  const agents = new Map([good, low].map((a) => [a.did, a]));

  const app = new Hono();
  app.get('/skill/trust-score/:did', (c) => {
    const agent = agents.get(c.req.param('did'));
    if (!agent) return c.json({ error: 'not_found' }, 404);
    return c.json({ did: agent.did, trust_score: agent.score, grade: 'B', withheld: false, flags: [] });
  });
  app.get('/identity/resolve/:did', (c) => {
    const agent = agents.get(c.req.param('did'));
    if (!agent) return c.json({ error: 'not_found' }, 404);
    const id = `${agent.did}#key-1`;
    return c.json({
      id: agent.did,
      verificationMethod: [{ id, type: 'Ed25519VerificationKey2020', publicKeyHex: agent.publicKey }],
      authentication: [id],
    });
  });

  const { server, port } = await listen(app);
  return { good, low, apiBase: `http://localhost:${port}`, close: () => server.close() };
}

/** Starts app on a free port. */
export function listen(app) {
  return new Promise((resolve) => {
    const server = serve({ fetch: app.fetch, port: 0 }, ({ port }) => resolve({ server, port }));
  });
}
