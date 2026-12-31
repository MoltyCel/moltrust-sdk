import { pathToFileURL } from 'node:url';
import { signRequest } from '@moltrust/sdk';
import { createApp } from './app.mjs';
import { listen, startRegistry } from './local-registry.mjs';

/** Sends the requests of the demo and returns [what, status, answer] for each. */
export async function runScenario() {
  const registry = await startRegistry();
  // The port has to be known before the app is created, because agents sign it.
  let app;
  const { server, port } = await listen({ fetch: (...args) => app.fetch(...args) });
  const origin = `http://localhost:${port}`;
  app = createApp({ authority: `localhost:${port}`, apiBase: registry.apiBase });

  const results = [];
  const send = async (what, path, headers) => {
    const res = await fetch(origin + path, { method: 'POST', headers });
    results.push([what, res.status, await res.json()]);
  };
  const sign = ({ did, privateKey }) => signRequest({ did, privateKey, method: 'POST', url: `${origin}/orders` });

  const proof = await sign(registry.good);
  await send('signed by the agent', '/orders', proof);
  await send('the same signature again', '/orders', proof);
  await send('copied DID, no signature', '/orders', { 'X-Agent-DID': registry.good.did });
  await send('signed, score below 60', '/orders', await sign(registry.low));
  await send('no DID', '/orders', {});
  await send('copied DID, route without requireHolderProof', '/orders-unproven', { 'X-Agent-DID': registry.good.did });

  server.close();
  registry.close();
  return results;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const [what, status, answer] of await runScenario()) {
    console.log(`${status}  ${what}\n     ${answer.error ?? 'ok'}${answer.reason ? ` (${answer.reason})` : ''}`);
  }
}
