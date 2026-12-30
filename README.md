# moltrust

[![PyPI](https://img.shields.io/pypi/v/moltrust.svg)](https://pypi.org/project/moltrust/)
[![Python](https://img.shields.io/pypi/pyversions/moltrust.svg)](https://pypi.org/project/moltrust/)
[![License](https://img.shields.io/pypi/l/moltrust.svg)](LICENSE)

DID resolver and trust layer for the agent economy. Python + TypeScript SDKs for `did:moltrust:*` and `did:web:*` resolution against [api.moltrust.ch](https://api.moltrust.ch).

## What is MolTrust?

MolTrust resolves W3C Decentralized Identifiers (DIDs) for autonomous agents and exposes trust scores, verifiable credentials, and reputation signals through a single API. It is operated by [CryptoKRI GmbH, Zürich](https://moltrust.ch).

This package ships two SDKs:
- **Python** (`pip install moltrust`) — primary, includes the DID resolver
- **TypeScript** (`npm install @moltrust/sdk`) — standalone trust verification

---

## Quick Start (Python)

```bash
pip install moltrust
```

Resolve a DID:

```python
from moltrust import MolTrustResolver

with MolTrustResolver() as resolver:
    doc = resolver.resolve("did:moltrust:d34ed796a4dc4698")
    print(doc.id)
    # did:moltrust:d34ed796a4dc4698
```

Async variant:

```python
from moltrust import AsyncMolTrustResolver

async with AsyncMolTrustResolver() as resolver:
    doc = await resolver.resolve("did:web:api.moltrust.ch")
    print(doc.id)
```

Use as a drop-in resolver for any DID-aware harness that accepts the W3C resolution Protocol:

```python
from moltrust import MolTrustResolver

# Constructor injection: any harness that accepts a `resolve(did) -> DIDDocument`
# Protocol can use MolTrustResolver as-is.
harness = SomeHarness(resolver=MolTrustResolver())
```

### Supported DID Methods

| Method                | Status | Notes |
|-----------------------|--------|-------|
| `did:moltrust:*`      | ✅ Native | Including bridge-resolved `did:moltrust:ext_*` |
| `did:web:*`           | ✅ Native | Resolved via the MolTrust API |
| `did:agentnexus:*`    | 🔜 Roadmap | Bridge-resolution path planned |
| `did:meeet:*`         | 🔜 Roadmap | Bridge-resolution path planned |
| `did:key:*`           | ❌ Out of scope | Use a `did:key` resolver such as `didkit-py` |
| Other                 | `methodNotSupported` | Caller can fall back to a different resolver |

### Errors

`MolTrustResolver.resolve()` raises `ResolutionError` with a `reason` attribute matching the W3C error codes:

| Reason              | When |
|---------------------|------|
| `methodNotSupported`| DID method not handled by this resolver |
| `notFound`          | DID syntactically valid, no document found |
| `invalidDid`        | Malformed DID input |
| `didNotResolved`    | Network error, malformed response, document `id` differs from the requested DID, etc. |

### Other Python APIs

```python
from moltrust import MolTrust, AsyncMolTrust

with MolTrust(api_key="mt_...") as mt:
    agent = mt.register("My Agent")
    rep = mt.get_reputation(agent.did)
    cred = mt.issue_credential(agent.did)
```

See `moltrust.client.MolTrust` for the full client API.

---

## Quick Start (TypeScript)

```bash
npm install @moltrust/sdk
```

```typescript
import { AgentTrust } from '@moltrust/sdk';

const result = await AgentTrust.verify('did:moltrust:abc123');
if (!result.verified) throw new Error(result.reason);
```

### VerificationResult

```typescript
{
  verified: boolean;     // true if all checks passed
  did: string;
  trustScore: number;    // 0-100, 0 when withheld or revoked
  grade: string;         // "A" | "B" | "C" | "D" | "F", "N/A" when withheld, "REVOKED"
  flags: string[];       // anomaly flags (empty = clean)
  reason?: string;       // why verified=false
  revoked?: { at?: string; reason?: string }; // set when refused as revoked
  withheld?: boolean;    // true when the score is withheld (< 3 endorsers)
  checkedAt: string;     // ISO timestamp
}
```

A DID the API reports as revoked (a `revoked` field, grade `REVOKED`, or a `revoked`
flag) is refused, independent of `minScore` and `blockFlags`. A withheld score
(fewer than 3 endorsers) is refused only when `minScore` is above 0; with the
default `minScore: 0` it is let through with `withheld: true`,
`trustScore: 0` and grade `N/A`. The Express and Hono middleware answer refusals with 403
(`agent_revoked`, `agent_trust_score_withheld`) and put the same `trustScore`, `grade`, `flags`
and `withheld` into `agentVerification`.

### Express Middleware

```typescript
import express from 'express';
import { AgentTrust } from '@moltrust/sdk';

const app = express();

app.use('/api/action', AgentTrust.middleware({ minScore: 70 }));

app.post('/api/action', (req, res) => {
  const trust = req.agentVerification;
  res.json({ ok: true, trust });
});
```

### Hono Middleware

```typescript
import { Hono } from 'hono';
import { AgentTrust } from '@moltrust/sdk';

const app = new Hono();
app.use('/secure/*', AgentTrust.honoMiddleware({ minScore: 60 }));
```

The middleware keeps a trust score for 60 seconds. While the API answers, the revocation of a DID
takes effect after at most 60 seconds, and after at most 5 minutes while it answers 429. This is
about DIDs. The credentials that carry an envelope today cannot be revoked on their own: they end
with their expiry or with the revocation of the DID.

If the API cannot be reached or fails in another way, the middleware does not learn of a
revocation. With `minScore` above 0, `requireAAE`, `evaluateAction` or `requireHolderProof` it then
answers 503. Without any of them, also with `blockFlags` alone, the request goes on without
`agentVerification`, like a request that names no DID. `minScore: 0` is the default and means no
minimum. A `minScore` that is not a number from 0 to 100 throws when the middleware is created.
Set one of the four options, or check
`req.agentVerification?.verified` (Hono: `c.get('agentVerification')?.verified`) in the handler.

### Proof of the DID

`X-Agent-DID` is a claim: whoever has seen an agent's DID and credential can send a copy. With
`requireHolderProof` the agent has to sign each request with the key of its DID.

```typescript
// The service. authority is the host agents call.
app.use('/api/action', AgentTrust.middleware({ requireHolderProof: { authority: 'shop.example' } }));
```

```typescript
// The agent. privateKey is the 32-byte Ed25519 seed of its DID, as bytes or hex.
import { signRequest } from '@moltrust/sdk';

const url = 'https://shop.example/api/action';
const proof = await signRequest({ did, privateKey, method: 'POST', url });
await fetch(url, { method: 'POST', headers: proof });
```

`authority` is the host as in an `https` URL, with the port if it is not 443. For plain `http`,
leave out port 80.

In Python: `sign_request` from `moltrust`, installed with `pip install "moltrust[holder-proof]"`.

What the proof does not cover:

- **The request body.** The signature covers method, host, path and query. `verified: true` says
  nothing about the body: whoever can change the request on its way can change the body.
- **Several processes.** A signature is good for 60 seconds, and once per middleware. Used ones are
  remembered in memory, so behind a load balancer, with several workers or regions, the same
  signature can get through once in each process, also with another body. If an action must not
  run twice, check that in your handler, for example with an order number.

The service accepts one narrow form of HTTP Message Signatures (RFC 9421) and refuses other
signatures that are valid under the RFC. A client that does not use `signRequest` or `sign_request`
has to send exactly this form.
Format and limits: [docs/invariants/holder-proof-per-request.md](docs/invariants/holder-proof-per-request.md).

### Trust Flags

Informational anomaly signals — no score deduction:

| Flag | Trigger |
|---|---|
| `repetitive_endorsements` | >80% of endorsements to one DID |
| `low_confidence` | Active in only 1 vertical after 30+ days |
| `young_endorser_cluster` | Endorsed by >5 agents under 7 days old |
| `score_drop_anomaly` | Score dropped >20 points in 24h |

### Headers Convention

| Header | Purpose |
|---|---|
| `X-Agent-DID` | Agent's MolTrust DID (primary) |
| `X-Agent-Credential` | Used by `requireAAE` and `evaluateAction`, issued to the DID above. For a VerifiedSkillCredential: its `skillHash`. For a buyer agent, travel agent, prediction or SalesGuard product credential: the signed credential itself (`proof.jws`, for prediction `jws`) |
| `Signature-Input`, `Signature` | Used by `requireHolderProof`: signature over method, host, path and query by the key of the DID (a profile of RFC 9421) |
| `Authorization: Bearer did:...` | Fallback DID extraction |

---

## Used By

- [aeoess/a2a-compliance-harness](https://github.com/aeoess/a2a-compliance-harness) — A2A protocol compliance probing (drop-in via constructor injection)

## License

MIT — see [LICENSE](LICENSE).

Full developer docs: https://moltrust.ch/developers
Open issues: https://github.com/MoltyCel/moltrust-sdk/issues
