# Invariant: mandate-decides-action

Tests: `src/invariants/mandate-decides-action.test.ts`,
`src/invariants/presented-credential.test.ts` (run in CI, job `jest`).

## Statement

When an integrator configures `evaluateAction` or `requireAAE` on the Express or Hono
middleware, a request reaches the handler only if an Agent Authorization Envelope was
found whose `validity.holderBinding` equals the request DID and whose validity window
holds (`issuedAt <= now < expiresAt`), and, with `evaluateAction`, `evaluate()` allowed
the action without asking for step-up or human approval. Every other outcome refuses: an
amount that needs an approval, no `X-Agent-Credential`, a failed or unknown
lookup, an answer without an envelope, a malformed envelope, an envelope of another
holder, an expired or not yet valid envelope, a failed trust-score lookup. `minScore`
does not change this.

An envelope that is attached to `agentVerification.aae` is always bound to the request DID
and inside its validity window, also when neither option is set.

## Rules

1. Behaviour. The test runs both adapters over every combination of credential lookup
   outcome (16 answers, 8 presented credentials and no credential header), `minScore` 0 and
   50, `requireAAE` on and off, `evaluateAction` set and unset, trust-score lookup up and
   down (400 cases per adapter) and checks the statement on every request that reaches the handler.
2. Structure. The envelope decision lives in `src/mandate.ts`. `middleware.ts` and
   `hono.ts` import it and call none of `evaluate()`, `fetchCredentialAAE()` and
   `readPresentedCredential()` themselves;
   no other source file calls `evaluate()` from `@moltrust/aae`.

3. Lookup. A valid envelope of the request DID gets through in both adapters, and every
   credential lookup goes to `GET /guard/vc/aae/envelope` with both `credentialId` and
   `did`. The API answers there only for the DID the credential was issued to
   (moltguard `docs/invariants/envelope-lookup-bound.md`). The adapters still check the
   binding themselves. An API that does not answer within 10 seconds refuses.
4. Presented credential. `X-Agent-Credential` with a dot in it is a credential, not an ID.
   Its envelope counts only if the JWS verifies with a `moltguard-key-*` that
   `did:web:moltrust.ch` lists under `assertionMethod`, the issuer is MolTrust, the type is
   marked "yes" in the table below, the subject is the request DID and the credential
   has not expired. The envelope then goes through the same checks as one from the lookup.
   The credential is sent to no API and is not put into `agentVerification.credentialId`.
   An unreachable DID document refuses.
5. Types. A credential is a mandate of its subject only if the subject is not merely named by
   the caller: it proved its DID before MolTrust signed, or MolTrust created the DID for the
   caller in the first place. The signature of MolTrust does not tell the two apart, the type
   does. The list `TYPES` in `src/presented.ts` holds exactly the types marked "yes", and the
   test compares the two.

| type | signed at (MoltGuard) | subject | mandate |
|---|---|---|---|
| `BuyerAgentCredential` | `POST /vc/buyer-agent/issue` | holder proof | yes |
| `TravelAgentCredential` | `POST /vc/travel-agent/issue` | holder proof | yes |
| `PredictionTrackCredential` | `POST /vc/prediction/issue` | holder proof | yes |
| `ProductProvenanceCredential` | `POST /salesguard/product/register` | new DID | yes |
| `VerifiedSkillCredential` | `POST /vc/skill/issue` | holder proof | no, it goes by its ID |
| `AuthorizedResellerCredential` | `POST /salesguard/reseller/authorize` | named by the caller | no |
| `AgentTrustCredential` | `POST /api/credential/issue` | named by the caller | no |

6. Amounts. With `evaluateAction` and `evaluateAmount` a request passes only up to
   `limits.autonomousThreshold` and `obligations.requireHumanApprovalAbove` of the envelope.
   Above that `evaluate()` answers `allowed: true` together with `requiresStepUp` or
   `requiresHumanApproval`, and the middleware answers 403 `agent_approval_required` with
   reason `step_up_required` or `human_approval_required`. The middleware cannot learn that an
   approval was given. An `evaluateAmount` that is not a finite number of 0 or more throws when
   the middleware is created, because `NaN` compares false with every limit. The range of
   `@moltrust/aae` starts at 1.1.1: earlier versions call an amount between
   `autonomousThreshold` and `stepUpThreshold` permitted.

The subject column of rule 5 follows moltguard `docs/invariants/holder-binding-before-signing.md`:
"holder proof" is a route marked `binding` there. A new type needs a row here, and a "yes"
only after its route is one of those.

Neither path shows that the caller controls the request DID: `X-Agent-DID` is a claim. Who
holds a copy of a credential can present it together with the DID it was issued to, as with
an ID. An integrator who needs that proof sets `requireHolderProof`
(`docs/invariants/holder-proof-per-request.md`).

A presented credential cannot be revoked on its own, MolTrust keeps no record of it. It ends
with its expiry, or when the DID is revoked, which the trust-score lookup reports.

## Why

In 1.1.1 the credential lookup asked for a route the API does not serve and turned the
404 into "no envelope"; with `evaluateAction` set the middleware then skipped the
evaluation and let the request through as `verified: true`. A missing credential header
did the same, and the Hono adapter dropped `aaeEvaluation`. Rule 1 catches any path that
passes without the mandate deciding; rule 2 keeps the two adapters from drifting apart,
which is how the Hono adapter lost `aaeEvaluation`.

In 1.1.2 the validity window was checked only inside `evaluate()`. With `requireAAE` alone,
an expired envelope (or one issued in the future) passed as `verified: true`, and without
either option it was attached to `agentVerification.aae`. Rule 1 therefore checks the
window on every attached envelope, not only on evaluated ones.

1.1.2 and 1.1.3 refused every agent, a valid envelope included, because the API had no
lookup bound to the DID. The statement holds for a middleware that refuses everything, so
the test did not show it; rule 3 does.

Buyer agent, travel agent, prediction and SalesGuard credentials are signed and not stored,
so 1.1.4 still refused their holders. Rule 4 lets them through on the signature.

1.2.0 took all five of them. An `AuthorizedResellerCredential` is a brand's statement about a
reseller it names, and the reseller has no part in it. Read as the reseller's own mandate, it
gave an agent an authorization it had never asked for (external report, 2026-12-28). Rule 5
ties the list to who stands behind the subject.

Up to 1.3.1 the middleware read only `allowed` of the evaluation. An amount above both limits of
the envelope reached the handler as `verified: true` (external report, 2027-01-02). The test ran
with one amount below every limit, so it did not show this; rule 6 runs the amounts around each.

## When this test fails

Do not relax the predicate. A new option or lookup outcome that should let a request
through without an evaluated, bound envelope needs its own documented exception here
first.
