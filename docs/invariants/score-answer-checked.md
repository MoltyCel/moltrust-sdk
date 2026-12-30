# Invariant: score-answer-checked

Test: `src/invariants/score-answer-checked.test.ts` (runs in CI, job `jest`).

## Statement

An agent is marked `verified: true` only on an answer of the trust score API that

- names the DID asked for,
- carries a `trust_score` from 0 to 100, or `null` together with `withheld: true`,
- and carries `flags` as a list of strings.

Any other answer counts as a failed lookup, also with status 200. The middleware then answers
503 `agent_verification_unavailable` if `minScore` above 0, `requireAAE`, `evaluateAction` or
`requireHolderProof` is set, and passes the request on without `agentVerification` if none is.
`AgentTrust.verify()` returns `verified: false`.

A revocation counts in every answer, also in one that is broken otherwise.

`agentVerification` of the middleware and the result of `AgentTrust.verify()` report the same
`trustScore`, `grade`, `flags` and `withheld` for the same answer. `trustScore` is a number and
`grade` a string in both: a withheld score is 0 with grade `N/A`. The grade decides nothing, so an
answer without one is usable, and the grade reported is then `F`.

`minScore` is a number from 0 to 100, and 0 means no minimum. With any other value, `NaN` and
numbers written as strings included, the middleware throws when it is created, and
`AgentTrust.verify()` returns `verified: false`.

## Rules

1. `readScoreAnswer()` in `src/client.ts` is the one place that reads an answer. Every source
   file that asks for `/skill/trust-score/` passes the answer through it.
2. `reportedScore()` in the same file is the one place that turns an answer into `trustScore` and
   `grade`.
3. An unusable answer is not kept, so the next request asks again. An earlier answer does not
   stand in for it (`score-cache-bounded.md`, rule 3).

## Why

Up to 1.2.1 the answer was cast to its type and not read. Without a `trust_score`, `minScore`
compared `undefined < 50`, which is false, and the agent got through as `verified: true`.
Without `flags`, `blockFlags` found nothing to block. A `minScore` of `NaN`, as from
`Number(process.env.MIN_SCORE)` with the variable not set, let every score through in the same way.

The middleware also passed `trust_score: null` of a withheld score on as `trustScore`, which its type
calls a number.

## When this test fails

If the API changes the format of its answer, change `readScoreAnswer()` and the table of the
test together. Do not turn a field the decision depends on into an optional one.
