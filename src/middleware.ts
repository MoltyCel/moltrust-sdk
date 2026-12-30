import type { Request, Response, NextFunction } from 'express';
import type { VerifyOptions, AgentVerification } from './types';
import { checkMinScore, fetchTrustScore, isRevoked, RateLimitedError, reportedScore, revocationInfo } from './client';
import { decideMandate, needsEnvelope } from './mandate';
import { extractFromHeaders } from './extract';
import { holderProofCheck, PROOF_MESSAGE } from './holder-proof';

export function verify(options: VerifyOptions = {}) {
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

  return async function agentTrustMiddleware(
    req: Request,
    res: Response,
    next: NextFunction
  ): Promise<void> {
    // 1. Extract agent DID from request
    const { did, credential, credentialId } = extractFromHeaders(req.headers as Record<string, string | undefined>);

    if (!did) {
      // No DID present — pass through (non-agent request)
      return next();
    }

    try {
      // 2. Fetch trust score
      const scoreData = await fetchTrustScore(did, apiBase);

      const flags = scoreData.flags ?? [];
      const { trustScore, grade } = reportedScore(scoreData);

      // 3. Refuse revoked DIDs, whatever minScore and blockFlags say
      if (isRevoked(scoreData)) {
        res.status(403).json({
          error: 'agent_revoked',
          did,
          revoked: revocationInfo(scoreData),
        });
        return;
      }

      // Withheld score (< 3 endorsers): refused only when a minimum score is required
      if (scoreData.withheld && minScore > 0) {
        res.status(403).json({
          error: 'agent_trust_score_withheld',
          did,
          required: minScore,
        });
        return;
      }

      // 3a. Check minimum score
      if (minScore > 0 && trustScore < minScore) {
        res.status(403).json({
          error: 'agent_trust_score_insufficient',
          did,
          trust_score: trustScore,
          required: minScore
        });
        return;
      }

      // 3b. Check blocked flags
      if (blockFlags.length > 0) {
        const blocked = flags.filter((f: string) => blockFlags.includes(f));
        if (blocked.length > 0) {
          res.status(403).json({
            error: 'agent_blocked_flags',
            did,
            flags: blocked,
          });
          return;
        }
      }

      // 3c. With requireHolderProof the caller must have signed this request with the key of the DID
      const refusal = await checkProof?.(did, { method: req.method, url: req.originalUrl, headers: req.headers });
      if (refusal) {
        res.status(403).json({ error: 'agent_proof_required', did, reason: refusal, message: PROOF_MESSAGE });
        return;
      }

      // 4./5. Envelope: with requireAAE or evaluateAction only a valid envelope bound
      // to this DID passes, and evaluateAction must be allowed by it.
      const mandate = await decideMandate(did, credential, mandateOptions);
      if (!mandate.ok) {
        res.status(mandate.status).json(
          mandate.error === 'agent_aae_required'
            ? {
                error: mandate.error,
                did,
                reason: mandate.reason,
                message: 'A valid Agent Authorization Envelope bound to this agent is required',
              }
            : { error: mandate.error, did, reason: mandate.reason },
        );
        return;
      }
      const { aae, aaeEvaluation } = mandate;

      // 6. Attach verification result to request
      const verification: AgentVerification = {
        did,
        trustScore,
        grade,
        flags,
        aae,
        aaeEvaluation,
        credentialId: credentialId ?? undefined,
        verified: true,
        ...(scoreData.withheld ? { withheld: true } : {}),
      };

      req.agentVerification = verification;
      next();

    } catch (err) {
      // API error: fail closed when a score, an envelope or a proof is required, else continue.
      // A 429 without a known answer always refuses, or a revocation would not take effect in the stated time.
      if (minScore > 0 || needsEnvelope(mandateOptions) || checkProof || err instanceof RateLimitedError) {
        res.status(503).json({
          error: 'agent_verification_unavailable',
          message: 'Could not verify agent trust score'
        });
        return;
      }
      next();
    }
  };
}
