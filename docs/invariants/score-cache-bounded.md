# Invariant: score-cache-bounded

Test: `src/invariants/score-cache-bounded.test.ts` (runs in CI, job `jest`).

## Statement

The Express and Hono middleware ask the API for the trust score of a DID at most once in
60 seconds per process while the API answers. A revocation takes effect after at most
**60 seconds**. While the API answers 429, the last answer counts until it is 5 minutes old, so
a revocation then takes effect after at most **5 minutes**. When the API answers 429 and no
answer that young is known, the request is refused with 503
`agent_verification_unavailable`, whatever the options.

## Rules

1. The age of an answer counts from the moment the question was sent. Using an answer does
   not make it younger.
2. Requests for one DID that arrive together share one call. All middlewares of a process
   share the answers, because the API counts calls per IP address.
3. Only a 429 extends the 60 seconds. After any other failure (timeout after 10 seconds, no
   connection, another status) no earlier answer is used. The request is then refused with
   503 if `minScore`, `requireAAE`, `evaluateAction` or `requireHolderProof` is set, and
   passes without `agentVerification` if none is.
4. A failure is not kept. A revoked answer is kept like any other.
5. The handler gets a copy of the answer.
6. At most 1000 answers are kept, the oldest goes first.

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
