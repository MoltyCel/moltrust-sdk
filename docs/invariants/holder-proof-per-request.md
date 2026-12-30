# Invariant: holder-proof-per-request

Tests: `src/invariants/holder-proof-per-request.test.ts` for the middleware and
`src/invariants/sign-request.test.ts` for the signing functions (both run in CI, job `jest`).

## Statement

When an integrator configures `requireHolderProof: { authority }` on the Express or Hono
middleware, a request that names a DID reaches the handler only if it carries a signature by
the key in force of that DID, made for this method, this host, this path and this query, no
more than 60 seconds ago, and not seen before by this middleware. Every other outcome
refuses: 403 `agent_proof_required` with a `reason`, or 503 when the key or the trust score
cannot be looked up or the memory for used nonces is full (rule 6). No other option changes this.

Without the option nothing changes. `X-Agent-DID` is then a claim, and a copied DID and
credential get through.

A request that names no DID passes as before, without `agentVerification`. A handler that is
for agents only has to check that `agentVerification` is set.

## Signing with the SDK

One call returns the headers `X-Agent-DID`, `Signature-Input` and `Signature` for one request.
`privateKey` is the 32-byte Ed25519 seed of the agent's DID, as bytes or 64 hex characters.
Call it for every request, right before sending.

TypeScript (`@moltrust/sdk`):

```ts
import { signRequest } from '@moltrust/sdk';

const url = 'https://shop.example/buy';
const proof = await signRequest({ did, privateKey, method: 'POST', url });
await fetch(url, { method: 'POST', headers: { ...proof, 'X-Agent-Credential': credential } });
```

Python (`pip install "moltrust[holder-proof]"`, which adds `cryptography`):

```python
import httpx
from moltrust import sign_request

with httpx.Client() as client:
    request = client.build_request("POST", "https://shop.example/buy", json=order)
    request.headers.update(sign_request(
        did=did, private_key=seed, method=request.method, url=request.url))
    client.send(request)
```

Both sign the URL as `fetch` and `httpx` send it. A client that writes path or query
differently on the way out breaks the signature, and the request is refused. The same happens
when the server rewrites it on arrival, so percent-encode `^` and `\` in a path (`%5E`, `%5C`).

After a key rotation, pass the new entry under `authentication` as `keyId` (`key_id` in
Python). A redirected request needs a new proof for the new URL.

## What the agent sends

An HTTP Message Signature (RFC 9421), Ed25519, with the key registered for its DID:

```
POST /buy HTTP/1.1
Host: shop.example
X-Agent-DID: did:moltrust:0123456789abcdef
X-Agent-Credential: ...
Signature-Input: sig1=("@method" "@authority" "@path" "@query");created=1798118400;nonce="5f0c1e6a-7b1d";keyid="did:moltrust:0123456789abcdef#key-1";alg="ed25519"
Signature: sig1=:<base64 signature over the lines below>:
```

```
"@method": POST
"@authority": shop.example
"@path": /buy
"@query": ?
"@signature-params": ("@method" "@authority" "@path" "@query");created=1798118400;nonce="5f0c1e6a-7b1d";keyid="did:moltrust:0123456789abcdef#key-1";alg="ed25519"
```

The lines are joined with a line feed, without one at the end. `@query` is the query with its
question mark, and a lone `?` when there is none.

- One signature. The four components, in any order, and no others.
- `created`, `nonce`, `keyid` and `alg` are required. `expires` and `tag` are allowed, nothing
  else is.
- `created` is at most 60 seconds old, and at most 30 seconds ahead of the clock of the service.
- `nonce` is 8 to 128 printable ASCII characters without space, `"` and `\`.
- `keyid` is the entry under `authentication` in the DID document,
  `GET https://api.moltrust.ch/identity/resolve/<did>`.

## Rules

1. The host comes from the configuration, never from the request. A shop that compared with
   the `Host` header would accept a proof made for another shop together with that shop's name.
   A missing or malformed `authority` throws when the middleware is created. It is read as the
   host of an `https` URL, so port 443 can be named or left out. For plain `http`, leave out port
   80: with `shop.example:80` every proof is refused. Plain `http` on port 443 is not supported.
2. Only the key under `authentication` counts. A key retired by a rotation is refused, at the
   latest 60 seconds after the rotation, because keys are kept that long. A new key can be
   refused with `no_such_key` for up to 10 seconds, see rule 7.
3. The nonce is marked as used last, after the signature has verified, and without a gap
   between the check and the mark.
4. A signature made for `api.moltrust.ch` is refused here and the other way round: that
   service covers other components.
5. The proof replaces no other check. A revoked DID, a low score and a missing mandate refuse
   as before.
6. A middleware remembers at most 100,000 used nonces, of which 10,000 per DID. Above that it
   answers 503 and forgets none, because a forgotten nonce would let its request through a
   second time. A nonce is remembered for 91 seconds, so one agent can send about 110 requests
   a second for as long as it likes.
7. Requests of one DID that arrive together share one lookup of its DID document. The document
   is read again after 10 seconds at the earliest, also when it does not list the key or the
   DID is unknown. A failed lookup is not kept. Documents of at most 1000 DIDs are kept, the
   oldest goes first.

## Limits

- The API answers 30 lookups of a DID document a minute per IP address. Every DID a caller
  names costs one, a DID that does not exist too. Above 30 different DIDs a minute the rest
  get 503 until the minute is over.

- The request body is not covered, the middleware does not see it. Whoever can change the
  request on its way can change the body.
- Used nonces are kept in memory. With several processes the same signature can get through once
  in each of them within its 60 seconds, also with another body.
- A proxy that rewrites the path or the query breaks the signature. Such a request is refused.
- The middleware reads the DID document over TLS from `apiBase` and trusts the answer.
- The API answers 30 lookups of a DID document a minute per IP address. The middleware keeps
  the keys of an agent for 60 seconds. A service with more than 30 different agents a minute
  answers some of them with 503 until the minute is over.

## Why

`X-Agent-DID` and `X-Agent-Credential` can both be copied. Every shop an agent calls receives
them, and could use them at the next shop. `requireAAE` and `evaluateAction` check that the
credential was issued to the DID, which a copy satisfies.

`GET /vc/challenge` and `POST /vc/verify-binding` are not used for this. The agent signs the bare
nonce there, which names neither the shop nor the request, so a shop can pass the signature on.

## When this test fails

Do not relax the check. An agent that cannot send a proof belongs on a route without the
option.
