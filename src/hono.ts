// Hono adapter
import type { VerifyOptions } from './types';
import { checkMinScore, fetchTrustScore, isRevoked, RateLimitedError, reportedScore, revocationInfo } from './client';
import { decideMandate, needsEnvelope } from './mandate';
import { extractFromHeaders } from './extract';
import { holderProofCheck, PROOF_MESSAGE } from './holder-proof';

export function honoVerify(options: VerifyOptions = {}) {
  const {
    minScore = 0,
    blockFlags = [],
    requireAAE = false,
    evaluateAction,
    evaluateAmount,
    evaluateJurisdiction,
    apiBase = 'https://api.moltrust.ch',
    issuerDidUrl,
    requireHolderProof,
  } = options;
  checkMinScore(minScore);
  const mandateOptions = { requireAAE, evaluateAction, evaluateAmount, evaluateJurisdiction, apiBase, issuerDidUrl };
  const checkProof = requireHolderProof === undefined ? undefined : holderProofCheck(requireHolderProof, apiBase);

  return async function(c: any, next: any): Promise<any> {
    const headers = Object.fromEntries(c.req.raw.headers.entries());
    const { did, credential, credentialId } = extractFromHeaders(headers);

    if (!did) return next();

    try {
      const scoreData = await fetchTrustScore(did, apiBase);
      const flags = scoreData.flags ?? [];
      const { trustScore, grade } = reportedScore(scoreData);

      // Refuse revoked DIDs, whatever minScore and blockFlags say
      if (isRevoked(scoreData)) {
        return c.json({ error: 'agent_revoked', did, revoked: revocationInfo(scoreData) }, 403);
      }

      // Withheld score (< 3 endorsers): refused only when a minimum score is required
      if (scoreData.withheld && minScore > 0) {
        return c.json({ error: 'agent_trust_score_withheld', did, required: minScore }, 403);
      }

      if (minScore > 0 && trustScore < minScore) {
        return c.json({
          error: 'agent_trust_score_insufficient',
          trust_score: trustScore,
          required: minScore
        }, 403);
      }

      // Check blocked flags
      if (blockFlags.length > 0) {
        const blocked = flags.filter((f: string) => blockFlags.includes(f));
        if (blocked.length > 0) {
          return c.json({ error: 'agent_blocked_flags', did, flags: blocked }, 403);
        }
      }

      // With requireHolderProof the caller must have signed this request with the key of the DID
      const refusal = await checkProof?.(did, { method: c.req.raw.method, url: c.req.raw.url, headers });
      if (refusal) {
        return c.json({ error: 'agent_proof_required', did, reason: refusal, message: PROOF_MESSAGE }, 403);
      }

      // Envelope: with requireAAE or evaluateAction only a valid envelope bound to
      // this DID passes, and evaluateAction must be allowed by it.
      const mandate = await decideMandate(did, credential, mandateOptions);
      if (!mandate.ok) {
        return c.json({ error: mandate.error, did, reason: mandate.reason }, mandate.status);
      }
      const { aae, aaeEvaluation } = mandate;

      c.set('agentVerification', {
        did,
        trustScore,
        grade,
        flags,
        aae,
        aaeEvaluation,
        credentialId: credentialId ?? undefined,
        verified: true,
        ...(scoreData.withheld ? { withheld: true } : {}),
      });

      return next();
    } catch (err) {
      // Fail closed when a score, an envelope or a proof is required, else continue.
      // A 429 without a known answer always refuses, or a revocation would not take effect in the stated time.
      if (minScore > 0 || needsEnvelope(mandateOptions) || checkProof || err instanceof RateLimitedError) {
        return c.json({ error: 'agent_verification_unavailable' }, 503);
      }
      return next();
    }
  };
}
