# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Version headings without a package name refer to the Python package `moltrust`
(PyPI). Entries for the TypeScript package are headed `@moltrust/sdk`.

## @moltrust/sdk 1.3.1, moltrust 0.3.1

- New package description, keywords and readme opening. No change in behaviour.

## @moltrust/sdk [1.3.0] — 2026-12-30

### Added
- Option `requireHolderProof: { authority: 'shop.example' }` for the Express and Hono
  middleware. The agent signs each request with the key of its DID, over method, host, path and
  query. The format is a narrow profile of HTTP Message Signatures (RFC 9421), not the whole
  RFC: other signatures that are valid under it are refused. The signature is accepted for this
  host only, for 60 seconds, and once per middleware (see Notes). Without it the middleware
  answers 403 `agent_proof_required` with a `reason`, or 503 when the key cannot be looked up.
  Without the option `X-Agent-DID` remains a claim: a copied DID and credential get through.
- `signRequest({ did, privateKey, method, url })` returns the headers an agent sends to such a
  service.

### Changed
- The middleware keeps a trust score for 60 seconds per DID. The revocation of a DID takes
  effect after at most 60 seconds. While the API answers 429 (more than 60 calls a minute from
  one IP address), the last answer counts until it is 5 minutes old, and a revocation takes effect after at most
  5 minutes. While the API fails in any other way (no connection, HTTP 500), the middleware does
  not learn of a revocation. As before, it then answers 503 only if `minScore` above 0,
  `requireAAE`, `evaluateAction` or `requireHolderProof` is set, and otherwise passes the request on without
  `agentVerification`. `fetchTrustScore()` follows the same rules. `AgentTrust.verify()` keeps
  nothing.
- **Changed behaviour without options:** If the API answers 429 and no answer younger than 5
  minutes is known for the DID, the middleware answers 503 `agent_verification_unavailable`,
  also when none of `minScore`, `requireAAE`, `evaluateAction` and `requireHolderProof` is set.
  Such requests used to be passed on without `agentVerification`. Measured with 1.2.0 and 68
  requests of one agent within a minute: the API refused 8, the middleware answered 5 of those
  with 503 and passed 3 on.
- **`minScore` has to be a number from 0 to 100.** With any other value, a number written as a
  string included, the middleware throws when it is created, and `AgentTrust.verify()` returns
  `verified: false`. `Number(process.env.MIN_SCORE)` with the variable not set is `NaN`, which
  used to switch the minimum off without a message.
- `typescript` is no longer a dependency of this package. It is still installed, because
  `@moltrust/aae` 1.0.0 names it.
- `package.json` names the versions of `hono` (4 or later) and Node (20 or later) it works with.
  The entry for `fastify` is gone, there is no Fastify adapter.

### Fixed
- An answer of the trust score API that lacks the score no longer verifies an agent. With HTTP
  200 and no `trust_score`, `minScore` let the agent through and `agentVerification.verified`
  was `true`; without `flags`, `blockFlags` found nothing to block. An answer now counts only if
  it names the DID asked for and carries a score from 0 to 100, or `null` with
  `withheld: true`, and a list of flags. Anything else counts as a failed lookup.
  `AgentTrust.verify()` then returns `verified: false`. We know of no such answer from
  api.moltrust.ch.
- For a withheld score `agentVerification.trustScore` was `null`, although its type is `number`.
  It is now 0 with grade `N/A`, as in the result of `AgentTrust.verify()`. If the API leaves out
  the grade, both report `F`; before, `agentVerification.grade` was missing. The type
  `TrustScoreResponse` now says `trust_score: number | null`.
- The lookup of a credential by its ID gives up after 10 seconds and refuses. It had no limit.
- Requests that arrive together with a presented credential load the DID document of MolTrust
  once. Each of them used to load it.

### Notes
- `requireHolderProof` does not cover the request body, and `verified: true` says nothing about
  it. Used signatures are remembered in memory: with several processes, for example behind a load
  balancer, the same signature can get through once in each of them within its 60 seconds, also
  with another body.
- A middleware remembers at most 100,000 used signatures, of which 10,000 per DID, each for 91
  seconds. Above that it answers 503. One agent can send about 110 requests a second.
- A request that names no DID passes as before, without `agentVerification`.
- A new key can be refused with `no_such_key` for up to 10 seconds after a rotation.
- With `requireHolderProof` the middleware reads the DID document of an agent once a minute, and
  again after 10 seconds at the earliest if it does not list the key. The API answers 30 of these
  lookups a minute per IP address, and every DID a caller names costs one, also one that does not
  exist. Above 30 different DIDs a minute the rest get 503 until the minute is over.
- `requireHolderProof` and `signRequest` need Ed25519 in WebCrypto: Node 20 or later.
- Format, rules and limits: `docs/invariants/holder-proof-per-request.md`,
  `docs/invariants/score-cache-bounded.md` and `docs/invariants/score-answer-checked.md`.

## [0.3.0] — 2026-12-30

### Added
- `sign_request(did=, private_key=, method=, url=)` returns the headers that prove the agent's
  DID to a service that uses `requireHolderProof` of `@moltrust/sdk` 1.3.0. It needs
  `cryptography`: `pip install "moltrust[holder-proof]"`.

### Changed
- Requires Python 3.10. Python 3.9 has been out of support since October 2025; `pip` keeps
  0.2.2 there.

### Fixed
- `MolTrust.resolve()` and `AsyncMolTrust.resolve()` returned a DID document whose `id`
  differed from the requested DID. They now raise `ResolutionError("didNotResolved")`, as
  the two resolver classes have since 0.2.2.
- The package now contains the marker file `py.typed`. Type checkers such as mypy ignored its
  type hints without it.

## @moltrust/sdk [1.2.1] — 2026-12-28

### Fixed
- An `AuthorizedResellerCredential` no longer counts as a mandate. 1.2.0 accepted one in
  `X-Agent-Credential` with `requireAAE` and `evaluateAction`, although it is a brand's
  statement about a reseller it names and the named agent has no part in it. It now answers
  403 `agent_aae_required` with reason `credential_unverifiable`, or `lookup_failed`
  while the DID document of MolTrust cannot be loaded. Buyer agent, travel agent, prediction
  and SalesGuard product credentials work as before. If you use one of the two options with
  1.2.0, please update.

## @moltrust/sdk [1.2.0] — 2026-12-24

### Added
- `X-Agent-Credential` also takes the signed credential itself, as the compact JWS MolTrust
  issued (`proof.jws`, for a prediction credential the field `jws`). This is the way for
  buyer agent, travel agent, prediction and SalesGuard credentials: the API does not store
  them, so 1.1.4 refused their holders with `credential_not_found`. The Express and Hono
  middleware check the signature against the keys in
  `https://moltrust.ch/.well-known/did.json`, the issuer, the credential type, that the
  subject is the DID in `X-Agent-DID`, and the expiry. The envelope then passes the same
  checks as one from the lookup.
- Option `issuerDidUrl`, if you mirror the DID document.
- Refusal reasons `credential_unverifiable` and `no_envelope`.

### Changed
- A value of `X-Agent-Credential` that contains a dot is now read as a credential. No
  credential ID contains a dot. For a presented credential
  `agentVerification.credentialId` is not set.

### Notes
- A travel credential issued before 2026-12-24 carries its authorization envelope outside
  the signature and is refused with `no_envelope`. A newly issued one works.
- Checking a presented credential needs Ed25519 in WebCrypto: Node 20 or later.
- The agent hands the whole credential to your service. A travel credential includes the
  list of travelers. The header is about 1.5 to 1.8 KB long.
- A presented credential cannot be revoked on its own. It ends with its expiry; a revoked
  DID is refused as before.
- The credential shows that MolTrust issued it to this DID, not that the caller controls
  the DID. `X-Agent-DID` remains a claim, as with a credential ID.
- An envelope that allows `*` covers actions of one path segment: `purchase` passes,
  `commerce/purchase` answers 403 `agent_action_not_permitted`.

## @moltrust/sdk [1.1.4] — 2026-12-23

### Fixed
- `evaluateAction` and `requireAAE` refused every agent, a valid envelope included,
  because the SDK asked `GET /vc/aae/info`, which the API does not serve. The
  Express (`verify`) and Hono (`honoVerify`) middleware now ask
  `GET /guard/vc/aae/envelope` with the credential ID and the request DID. The API
  returns the envelope only if the credential was issued to that DID. The checks in
  the SDK (AAE schema, `validity.holderBinding`, validity window, action) are
  unchanged.

### Changed
- The `reason` of an `agent_aae_required` response can now also be
  `credential_not_found`, `credential_revoked`, `holder_revoked` or
  `credential_expired`. `lookup_failed` remains for every other failure of the
  lookup.

### Notes
- `X-Agent-Credential` takes the skill hash (`sha256:…`) of a VerifiedSkillCredential,
  or the row number of a credential that carries an envelope. Buyer agent, travel agent,
  prediction and SalesGuard credentials are not stored by the API and cannot be looked up.
- A VerifiedSkillCredential issued today allows `*`, which covers actions of one path
  segment. `evaluateAction: 'purchase'` passes; `evaluateAction: 'commerce/purchase'`
  answers 403 `agent_action_not_permitted`.
- VerifiedSkillCredentials issued before 2026-12-23 can carry a `ttl` above the limit of
  the AAE schema. They answer 403 `agent_aae_required` with reason `invalid_envelope`;
  a new version of the skill file gets a new credential.

## @moltrust/sdk [1.1.3] — 2026-12-22

### Fixed
- With `requireAAE` set and no `evaluateAction`, the Express (`verify`) and Hono
  (`honoVerify`) middleware accepted an envelope outside its validity window
  (expired, or `issuedAt` in the future) and let the request through as
  `verified: true`; the window was checked only inside `evaluate()`. Such an
  envelope now answers 403 with `agent_aae_required` and reason
  `inactive_envelope`. Without either option it is no longer attached to
  `agentVerification.aae`.

### Changed
- With `evaluateAction` set, an expired or not yet valid envelope now answers
  403 `agent_aae_required` with reason `inactive_envelope` instead of
  `agent_action_not_permitted` with `credential_expired_or_not_yet_valid`.

## @moltrust/sdk [1.1.2] — 2026-12-22

### Fixed
- With `evaluateAction` set, the Express (`verify`) and Hono (`honoVerify`)
  middleware let a request through as `verified: true` without evaluating the
  action whenever no envelope came back: the credential lookup failed (the API
  does not serve `GET /vc/aae/info`, so it always failed), or the request had
  no `X-Agent-Credential`. Both middleware now answer 403 with
  `agent_aae_required` in these cases.
- An envelope was used without checking `validity.holderBinding` against the
  request DID, so a credential of another agent counted. With `evaluateAction`
  or `requireAAE` such an envelope now answers 403 with `agent_aae_required`;
  without either option it is no longer attached to `agentVerification.aae`.
- A malformed envelope made the middleware call the next handler without a
  verification when `minScore` was 0. Envelopes are now checked against the
  AAE schema; an invalid one answers 403 with `agent_aae_required`.
- The Hono middleware did not attach `aaeEvaluation`; it now does, like Express.

### Changed
- `agent_aae_required` responses carry a `reason`: `no_credential`,
  `lookup_failed`, `invalid_envelope` or `holder_mismatch`.
- With `evaluateAction` or `requireAAE` set, an API error answers 503
  `agent_verification_unavailable` also when `minScore` is 0.
- Until the API serves an envelope lookup, `evaluateAction` and `requireAAE`
  refuse every agent. Before, `requireAAE` already did, and `evaluateAction`
  checked nothing.

## [0.2.2] — 2026-12-17

### Fixed
- `MolTrustResolver.resolve()` and `AsyncMolTrustResolver.resolve()` accepted a
  DID document whose `id` differed from the requested DID. They now raise
  `ResolutionError("didNotResolved")` unless `id` equals the requested DID.
- Both resolvers put the DID into the request path unencoded, so `/`, `?` and
  `#` in a DID changed the path, added a query or were cut off. The DID is now
  percent-encoded as one path segment, as `MolTrust` and `AsyncMolTrust` already
  do. For an ordinary DID the decoded path is unchanged.

## @moltrust/sdk [1.1.1] — 2026-12-17

### Fixed
- `AgentTrust.verify()` returned `verified: true` for a revoked DID unless
  `minScore` excluded it. A DID is now refused as revoked if the trust-score
  response has a `revoked` field, grade `REVOKED`, or the `revoked` flag,
  before `minScore` and `blockFlags` are checked.
- The Express (`verify`) and Hono (`honoVerify`) middleware passed revoked DIDs
  through to the next handler. They now answer 403 with `agent_revoked`,
  before `minScore` and `blockFlags` are checked.
- The middleware passed withheld scores (fewer than 3 endorsers) through even
  when `minScore` was set. With `minScore` above 0 they now answer 403 with
  `agent_trust_score_withheld`.

### Changed
- Withheld scores are handled the same way in `AgentTrust.verify()` and both
  middleware: refused only when `minScore` is above 0. With the default
  `minScore: 0`, `verify()` now returns `verified: true` with `withheld: true`
  and `trustScore: 0` (1.1.0 refused it), and the middleware lets the request
  through with `withheld: true` on the attached verification.

### Added
- `revoked` on `TrustScoreResponse` and on `VerificationResult` (set when a
  DID is refused as revoked); `RevocationInfo` and `TrustScoreResponse` are
  exported as types.
- `withheld` on `VerificationResult` and `AgentVerification`.

## [0.2.1] — 2026-12-06

### Fixed
- `Credential.is_signed` raised `AttributeError` on a hybrid credential
  (Ed25519 + ML-DSA-65, issued only on request), whose `proof` is a list of
  two proof objects. `Credential` now accepts `proof` as a single object or
  as a list.

### Added
- `Credential.proofs`: every proof object, in issued order.
- `Credential.proof_types`: the type of every proof, e.g.
  `["Ed25519Signature2020", "DilithiumSignature2026"]` for a hybrid credential.

### Changed
- `Credential.proof` holds the primary proof as a dict: the entry whose type
  is exactly `Ed25519Signature2020`, otherwise the first entry, or `{}` if
  there is none. For an Ed25519-only credential this is the proof as issued,
  so existing code behaves as before. `to_dict()` still returns the
  credential as received, with all proofs.
- `Credential.is_signed` is `True` only if there is at least one proof and
  every proof carries a non-empty string `proofValue`. A missing or malformed
  proof gives `False` and no longer raises. It checks presence only; use
  `verify_credential` to verify the signatures.
- CI runs `tests/test_models.py` with the unit tests.

## [0.2.0] — 2026-04-25

### Added
- `MolTrustResolver` and `AsyncMolTrustResolver` classes for W3C DID resolution
  against `api.moltrust.ch`
- New types: `DIDDocument`, `ResolutionResult`, `ResolutionError`
- Native support for `did:moltrust:*` (including bridge-resolved `did:moltrust:ext_*`)
- `did:web:*` resolution support via the MolTrust API
- 19-test pytest suite covering unit + live integration cases
- `Typing :: Typed` classifier
- `[test]` extras: `pytest`, `pytest-asyncio`

### Changed
- `httpx` minimum version bumped from `>=0.25.0` to `>=0.27.0`
- README restructured with Python quickstart as the primary section
- `mcp_server.py` now reads `MOLTRUST_API_KEY` and `MOLTRUST_API_URL` from
  environment variables instead of hardcoded defaults
- `tests/test_integration.py` fallback for missing `MOLTRUST_API_KEY` is now
  empty string (was `***REMOVED***`)

### Notes
- `did:moltrust:ext_*` resolution depends on MolTrust API ≥ Phase-2 deploy
  (2026-04-25). Earlier API versions return HTTP 400 for bridged DIDs.
- `did:agentnexus:*` and `did:meeet:*` raise `ResolutionError("methodNotSupported")`.
  Bridge-resolution support is on the roadmap.

## [0.1.0] — 2026-02-19

### Added
- Initial release with `MolTrust` and `AsyncMolTrust` client classes
- `Agent`, `Credential`, `Reputation`, `VerificationResult` models
- `MolTrustError` exception
- Sync and async `register`, `verify`, `resolve`, `get_reputation`, `rate`,
  `issue_credential`, `verify_credential`, `did_document`, `health` methods
