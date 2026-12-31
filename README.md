# @moltrust/sdk: verify the AI agent that calls your API

Put one middleware in front of a route and a request that names an AI agent's identity (a DID) passes only if it is signed with that identity's key and the trust score is high enough.

```bash
npm install @moltrust/sdk express
```

```js
const express = require('express');
const { verify } = require('@moltrust/sdk');

const app = express();
app.get('/orders', verify({ minScore: 60, requireHolderProof: { authority: 'shop.example' } }), (req, res) =>
  res.json({ agent: req.agentVerification?.did ?? null }));

const server = app.listen(0, async () => {
  const url = `http://127.0.0.1:${server.address().port}/orders`;
  const call = async (headers) => {
    const res = await fetch(url, { headers });
    console.log(res.status, await res.text());
  };
  await call({ 'X-Agent-DID': 'did:moltrust:d34ed796a4dc4698' }); // claims an identity, no signature
  await call({});                                          // no agent header at all
  server.close();
});
```

A call that claims an identity without signing is refused with 403 `agent_proof_required`. A call without an agent header passes, because the middleware only judges requests that name an agent. Keep your normal authentication on the route. `authority` is the host name agents call, with the port if it is not 443. An agent signs its requests with `signRequest()` from this package. For Hono use `honoVerify()` with the same options.

Without `requireHolderProof` the DID in the header is only a claim. The signature covers method, host, path and query, not the request body. Each middleware remembers used signatures in its own memory, so with several processes the same request can pass once in each.

## API

| Export | What it does |
|---|---|
| `verify(options)` | Express middleware |
| `honoVerify(options)` | Hono middleware |
| `signRequest(options)` | headers with which an agent signs its request |
| `AgentTrust.verify(did, options)` | check one DID without middleware; returns a result and does not throw |
| `AgentTrust.register({ displayName, apiKey })` | register an agent |
| `fetchTrustScore(did)` | the raw score answer of the registry |

Options of the middleware: `minScore`, `blockFlags`, `requireHolderProof`, `requireAAE`, `evaluateAction`, `evaluateAmount`, `evaluateJurisdiction`, `issuerDidUrl`, `apiBase`. A DID the registry reports as revoked is refused whatever the options say. If the registry cannot be reached and a score, an envelope or a proof is required, the answer is 503.

Results, revocation, the signed request and its limits: [TypeScript reference](https://github.com/MoltyCel/moltrust-sdk/blob/main/docs/typescript.md).
