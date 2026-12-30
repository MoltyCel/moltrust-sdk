import type { AAE, EvaluationResult } from '@moltrust/aae';
import type { RevocationInfo } from './client';
import type { HolderProofOptions } from './holder-proof';

export type { HolderProofOptions, RevocationInfo };

export interface AgentVerification {
  did: string;
  /** From 0 to 100; 0 when the score is withheld. */
  trustScore: number;
  /** "A" to "F", or "N/A" when the score is withheld. */
  grade: string;
  flags: string[];
  aae?: AAE;
  aaeEvaluation?: EvaluationResult;
  /** The ID from X-Agent-Credential. Absent when the agent presented the credential itself. */
  credentialId?: string;
  verified: boolean;
  /** True when the trust score is withheld (fewer than 3 endorsers); only let through with minScore 0. */
  withheld?: boolean;
}

/** Result from standalone AgentTrust.verify(did) */
export interface VerificationResult {
  verified: boolean;
  did: string;
  /** From 0 to 100; 0 when the score is withheld, the DID is revoked or the lookup failed. */
  trustScore: number;
  /** "A" to "F", "N/A" when the score is withheld, "REVOKED" for a revoked DID. */
  grade: string;
  flags: string[];
  reason?: string;
  /** Present when verification was refused because the DID is revoked. */
  revoked?: RevocationInfo;
  /** True when the trust score is withheld (fewer than 3 endorsers). */
  withheld?: boolean;
  checkedAt: string;
}

/** Options for standalone AgentTrust.verify(did, options) */
export interface StandaloneVerifyOptions {
  minScore?: number;
  blockFlags?: string[];
  timeout?: number;
  apiBase?: string;
}

/** Options for middleware (Express/Hono) */
export interface VerifyOptions {
  minScore?: number;           // minimum trust score, a number from 0 to 100, default: 0 (no minimum)
  blockFlags?: string[];       // flags that trigger 403
  requireAAE?: boolean;        // require AAE in credential, default: false
  evaluateAction?: string;     // URI of action to evaluate against AAE
  evaluateAmount?: number;     // transaction amount for threshold checks
  evaluateJurisdiction?: string; // ISO 3166-1 alpha-2
  onUnauthorized?: (reason: string) => void; // custom handler
  apiBase?: string;            // MolTrust API base URL, default: https://api.moltrust.ch
  issuerDidUrl?: string;       // DID document with the keys for presented credentials, default: https://moltrust.ch/.well-known/did.json
  /**
   * An agent must sign each request with the key of the DID it names (RFC 9421, see
   * src/holder-proof.ts). Without this option X-Agent-DID is a claim: a copied DID and
   * credential get through. A request that names no DID still passes, without agentVerification.
   */
  requireHolderProof?: HolderProofOptions;
}

/** Options for AgentTrust.register() */
export interface RegisterOptions {
  displayName: string;
  platform?: string;
  publicKey?: string;
  apiKey: string;
}

// Express augmentation
declare global {
  namespace Express {
    interface Request {
      agentVerification?: AgentVerification;
    }
  }
}
