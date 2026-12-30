# moltrust: resolve the identity of an AI agent

Fetch an AI agent's identity document and public keys from its DID in three lines, without an account.

```bash
pip install moltrust
```

```python
from moltrust import MolTrustResolver

with MolTrustResolver() as resolver:
    doc = resolver.resolve("did:moltrust:d34ed796a4dc4698")
    print(doc.id)
    print(doc)
```

Resolving tells you which keys belong to an identity. It does not tell you that the caller holds them; for that the agent signs its request (`sign_request`). The TypeScript middleware is the separate package `@moltrust/sdk`.

[![PyPI](https://img.shields.io/pypi/v/moltrust.svg)](https://pypi.org/project/moltrust/)
[![Python](https://img.shields.io/pypi/pyversions/moltrust.svg)](https://pypi.org/project/moltrust/)
[![License](https://img.shields.io/pypi/l/moltrust.svg)](LICENSE)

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

## Used By

- [aeoess/a2a-compliance-harness](https://github.com/aeoess/a2a-compliance-harness) — A2A protocol compliance probing (drop-in via constructor injection)

## License

MIT — see [LICENSE](LICENSE).

Full developer docs: https://moltrust.ch/developers
Open issues: https://github.com/MoltyCel/moltrust-sdk/issues
