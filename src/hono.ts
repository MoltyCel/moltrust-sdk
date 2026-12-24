// Hono adapter
import type { VerifyOptions } from './types';
import { fetchTrustScore, isRevoked, revocationInfo } from './client';
import { decideMandate, needsEnvelope } from './mandate';
import { extractFromHeaders } from './extract';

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
  } = options;
  const mandateOptions = { requireAAE, evaluateAction, evaluateAmount, evaluateJurisdiction, apiBase, issuerDidUrl };

  return async function(c: any, next: any): Promise<any> {
    const headers = Object.fromEntries(c.req.raw.headers.entries());
    const { did, credential, credentialId } = extractFromHeaders(headers);

    if (!did) return next();

    try {
      const scoreData = await fetchTrustScore(did, apiBase);
      const flags = scoreData.flags ?? [];

      // Refuse revoked DIDs, whatever minScore and blockFlags say
      if (isRevoked(scoreData)) {
        return c.json({ error: 'agent_revoked', did, revoked: revocationInfo(scoreData) }, 403);
      }

      // Withheld score (< 3 endorsers): refused only when a minimum score is required
      if (scoreData.withheld && minScore > 0) {
        return c.json({ error: 'agent_trust_score_withheld', did, required: minScore }, 403);
      }

      if (minScore > 0 && scoreData.trust_score < minScore) {
        return c.json({
          error: 'agent_trust_score_insufficient',
          trust_score: scoreData.trust_score,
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

      // Envelope: with requireAAE or evaluateAction only a valid envelope bound to
      // this DID passes, and evaluateAction must be allowed by it.
      const mandate = await decideMandate(did, credential, mandateOptions);
      if (!mandate.ok) {
        return c.json({ error: mandate.error, did, reason: mandate.reason }, mandate.status);
      }
      const { aae, aaeEvaluation } = mandate;

      c.set('agentVerification', {
        did,
        trustScore: scoreData.trust_score,
        grade: scoreData.grade,
        flags,
        aae,
        aaeEvaluation,
        credentialId: credentialId ?? undefined,
        verified: true,
        ...(scoreData.withheld ? { withheld: true } : {}),
      });

      return next();
    } catch {
      // Fail closed when a score or an envelope is required, else continue
      if (minScore > 0 || needsEnvelope(mandateOptions)) {
        return c.json({ error: 'agent_verification_unavailable' }, 503);
      }
      return next();
    }
  };
}
