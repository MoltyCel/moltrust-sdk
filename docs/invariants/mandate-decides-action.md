# Invariant: mandate-decides-action

Test: `src/invariants/mandate-decides-action.test.ts` (runs in CI, job `jest`).

## Statement

When an integrator configures `evaluateAction` or `requireAAE` on the Express or Hono
middleware, a request reaches the handler only if an Agent Authorization Envelope was
found whose `validity.holderBinding` equals the request DID and whose validity window
holds (`issuedAt <= now < expiresAt`), and, with `evaluateAction`, `evaluate()` allowed
the action. Every other outcome refuses: no `X-Agent-Credential`, a failed or unknown
lookup, an answer without an envelope, a malformed envelope, an envelope of another
holder, an expired or not yet valid envelope, a failed trust-score lookup. `minScore`
does not change this.

An envelope that is attached to `agentVerification.aae` is always bound to the request DID
and inside its validity window, also when neither option is set.

## Rules

1. Behaviour. The test runs both adapters over every combination of credential lookup
   outcome (16 answers and no credential header), `minScore` 0 and 50, `requireAAE` on and
   off, `evaluateAction` set and unset, trust-score lookup up and down (272 cases per
   adapter) and checks the statement on every request that reaches the handler.
2. Structure. The envelope decision lives in `src/mandate.ts`. `middleware.ts` and
   `hono.ts` import it and call neither `evaluate()` nor `fetchCredentialAAE()` themselves;
   no other source file calls `evaluate()` from `@moltrust/aae`.

3. Lookup. A valid envelope of the request DID gets through in both adapters, and every
   credential lookup goes to `GET /guard/vc/aae/envelope` with both `credentialId` and
   `did`. The API answers there only for the DID the credential was issued to
   (moltguard `docs/invariants/envelope-lookup-bound.md`). The adapters still check the
   binding themselves.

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

## When this test fails

Do not relax the predicate. A new option or lookup outcome that should let a request
through without an evaluated, bound envelope needs its own documented exception here
first.
