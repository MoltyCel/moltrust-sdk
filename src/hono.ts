// Hono adapter
import { evaluate } from '@moltrust/aae';
import type { VerifyOptions } from './types';
import { fetchTrustScore, fetchCredentialAAE, isRevoked, revocationInfo } from './client';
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
  } = options;

  return async function(c: any, next: any): Promise<any> {
    const headers = Object.fromEntries(c.req.raw.headers.entries());
    const { did, credentialId } = extractFromHeaders(headers);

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

      let aae = credentialId ? await fetchCredentialAAE(credentialId, apiBase) : undefined;

      if (requireAAE && !aae) {
        return c.json({ error: 'agent_aae_required' }, 403);
      }

      if (aae && evaluateAction) {
        const evaluation = evaluate(aae, {
          action: evaluateAction,
          amount: evaluateAmount,
          jurisdiction: evaluateJurisdiction,
        });
        if (!evaluation.allowed) {
          return c.json({ error: 'agent_action_not_permitted', reason: evaluation.reason }, 403);
        }
      }

      c.set('agentVerification', {
        did,
        trustScore: scoreData.trust_score,
        grade: scoreData.grade,
        flags,
        aae,
        credentialId,
        verified: true,
        ...(scoreData.withheld ? { withheld: true } : {}),
      });

      return next();
    } catch {
      if (minScore > 0) return c.json({ error: 'agent_verification_unavailable' }, 503);
      return next();
    }
  };
}
