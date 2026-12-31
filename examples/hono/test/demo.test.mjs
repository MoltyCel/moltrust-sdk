import assert from 'node:assert/strict';
import test from 'node:test';
import { createApp } from '../app.mjs';
import { runScenario } from '../demo.mjs';

test('the demo answers as the README says', async () => {
  const got = (await runScenario()).map(([what, status, answer]) => [what, status, answer.reason ?? answer.error ?? 'ok']);
  assert.deepEqual(got, [
    ['signed by the agent', 200, 'ok'],
    ['the same signature again', 403, 'proof_already_used'],
    ['copied DID, no signature', 403, 'no_proof'],
    ['signed, score below 60', 403, 'agent_trust_score_insufficient'],
    ['no DID', 401, 'agent_did_required'],
    ['copied DID, route without requireHolderProof', 200, 'ok'],
  ]);
});

test('against api.moltrust.ch a DID without a signature is refused', async () => {
  const app = createApp({ authority: 'shop.example' });
  const res = await app.request('https://shop.example/orders', {
    method: 'POST',
    headers: { 'X-Agent-DID': 'did:moltrust:d34ed796a4dc4698' },
  });
  assert.equal(res.status, 403);
  assert.equal((await res.json()).reason, 'no_proof');
});
