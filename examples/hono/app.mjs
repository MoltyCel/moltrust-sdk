import { Hono } from 'hono';
import { AgentTrust } from '@moltrust/sdk';

/**
 * authority is the host agents call, for example "shop.example" or "localhost:3000".
 * apiBase is only set by the demo and the tests, which bring their own registry.
 */
export function createApp({ authority, apiBase }) {
  const app = new Hono();

  // The agent signs each request with the key of its DID.
  app.use('/orders', AgentTrust.honoMiddleware({
    minScore: 60,
    requireHolderProof: { authority },
    apiBase,
  }));

  // For comparison: without requireHolderProof the DID in the header is a claim.
  // Anyone who has seen the DID of a well-rated agent can send it.
  app.use('/orders-unproven', AgentTrust.honoMiddleware({ minScore: 60, apiBase }));

  const placeOrder = (c) => {
    // The middleware lets a request without a DID through, so the handler decides.
    const agent = c.get('agentVerification');
    if (!agent) return c.json({ error: 'agent_did_required' }, 401);
    return c.json({ ok: true, agent: agent.did, trustScore: agent.trustScore });
  };
  app.post('/orders', placeOrder);
  app.post('/orders-unproven', placeOrder);

  return app;
}
