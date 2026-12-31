# Check which AI agent is calling your Hono API

A Hono app with one route for agents. The middleware from [`@moltrust/sdk`](https://www.npmjs.com/package/@moltrust/sdk) looks up the trust score of the calling agent and checks that the agent signed the request with the key of its DID (decentralized identifier, the name an agent registers under).

```bash
npm install
npm run demo
```

It needs Node.js 22.12 or later, like Hono 5. The demo starts the app and a small local registry with two test agents, sends six requests and prints the answers:

```
200  signed by the agent
     ok
403  the same signature again
     agent_proof_required (proof_already_used)
403  copied DID, no signature
     agent_proof_required (no_proof)
403  signed, score below 60
     agent_trust_score_insufficient
401  no DID
     agent_did_required
200  copied DID, route without requireHolderProof
     ok
```

`npm start` runs the same app against api.moltrust.ch on port 3000. The lookup needs no account. In production, set `AUTHORITY` to the host agents call, for example `shop.example`.

## What is not checked without `requireHolderProof`

`X-Agent-DID` is a plain header. The last line of the demo shows the consequence: on a route without `requireHolderProof`, a caller who copied the DID of a well-rated agent gets through. Use the option wherever the identity of the caller matters.

Three cases stay with your handler, also with the option:

- A request that names no DID passes the middleware. `app.mjs` answers it with 401.
- The signature covers method, host, path and query. The request body is outside it.
- Used signatures are remembered in the memory of one process. With several processes behind a load balancer, the same signature can get through once in each of them within 60 seconds.

The agent's side is `signRequest` in `demo.mjs`. All options are in the [SDK documentation](https://github.com/MoltyCel/moltrust-sdk#hono-middleware).
