# Invariant: score-cache-bounded

Test: `src/invariants/score-cache-bounded.test.ts` (runs in CI, job `jest`).

## Statement

The Express and Hono middleware use the answer of the API about a DID for 60 seconds and
ask again after that. While the API answers, a revocation takes effect after at most
**60 seconds**. While it answers 429, the last answer counts until it is 5 minutes old, so
a revocation then takes effect after at most **5 minutes**. When the API answers 429 and no
answer that young is known, the request is refused with 503
`agent_verification_unavailable`, whatever the options.

While the API fails in any other way, the middleware does not learn of a revocation at all.
A revoked agent is then refused with 503 only if `minScore` above 0, `requireAAE`, `evaluateAction` or
`requireHolderProof` is set. Without one of them, also with `blockFlags` alone, its request
passes like any other: without `agentVerification`.

## Rules

1. The age of an answer counts from the moment the question was sent. Using an answer does
   not make it younger.
2. Requests for one DID that arrive together share one call. All middlewares of a process
   share the answers, because the API counts calls per IP address.
3. Only a 429 extends the 60 seconds. After any other failure (timeout after 10 seconds, no
   connection, another status, an answer that fails `score-answer-checked.md`) no earlier
   answer is used. The request is then refused with 503 if `minScore` above 0, `requireAAE`,
   `evaluateAction` or `requireHolderProof` is set, and passes without `agentVerification` if
   none is.
4. A failure is not kept. A revoked answer is kept like any other.
5. The handler gets a copy of the answer.
6. At most 1000 answers are kept, the oldest goes first.

One call per DID in 60 seconds is therefore the normal case and no upper bound. The API is
asked more often

- after a failure: nothing is kept, so the next request asks again;
- during a 429, when the known answer is older than 60 seconds: every request that does not
  arrive together with another asks again, and uses the known answer after the refusal;
- when more than 1000 DIDs call within 60 seconds: the answer about a DID that was dropped is
  fetched again.

`fetchTrustScore()` follows the same rules and throws where the middleware refuses.
`AgentTrust.verify()` keeps nothing and asks the API on every call.

## Limits

The API allows 60 calls a minute per IP address, and every DID not seen in the last 60
seconds costs one. A service with more than 60 different agents a minute gets 429 for some of
them. Known agents get through on answers up to 5 minutes old, which covers about 300 agents
that keep coming back. New agents above the limit get 503 until the minute is over. Several
processes behind one address share the 60 calls and do not share answers.

## Why

Up to 1.2.0 the middleware asked on every request. The 61st request in a minute was refused
with 503 if `minScore` was set, even when all 61 came from one agent. Without options it
was passed on without `agentVerification`.

## When this test fails

Do not raise the two times to make a test pass. They are what an integrator is told about
revocation. Changing them needs a changelog entry.
