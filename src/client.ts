import type { AAE } from '@moltrust/aae';

const DEFAULT_API = 'https://api.moltrust.ch';

/** Revocation details reported for a revoked DID. */
export interface RevocationInfo {
  at?: string;
  reason?: string;
}

export interface TrustScoreResponse {
  did: string;
  trust_score: number;
  grade: string;
  withheld: boolean;
  /** Set when the DID has been revoked. */
  revoked?: RevocationInfo | null;
  flags?: string[];
  flag_count?: number;
}

/**
 * True if the trust-score response marks the DID as revoked: a truthy
 * `revoked` field, grade "REVOKED", or a "revoked" flag. Any one is enough.
 */
export function isRevoked(data: Partial<TrustScoreResponse> | null | undefined): boolean {
  if (!data) return false;
  if (data.revoked) return true;
  if (typeof data.grade === 'string' && data.grade.toUpperCase() === 'REVOKED') return true;
  return Array.isArray(data.flags) && data.flags.some(
    (f) => typeof f === 'string' && f.toLowerCase() === 'revoked',
  );
}

/** Revocation details from a revoked response, if the API supplied an object. */
export function revocationInfo(data: Partial<TrustScoreResponse>): RevocationInfo | undefined {
  return data.revoked && typeof data.revoked === 'object' ? data.revoked : undefined;
}

export interface CredentialResponse {
  credentialId: string;
  authorizationEnvelope?: AAE;
}

export async function fetchTrustScore(
  did: string,
  apiBase = DEFAULT_API
): Promise<TrustScoreResponse> {
  const res = await fetch(`${apiBase}/skill/trust-score/${encodeURIComponent(did)}`);
  if (!res.ok) throw new Error(`Trust score fetch failed: ${res.status}`);
  return res.json() as Promise<TrustScoreResponse>;
}

/**
 * Raw `authorizationEnvelope` from the credential lookup, unchecked; undefined when the
 * lookup fails or the answer has none. Callers must validate it and check its holder
 * binding (src/mandate.ts does). api.moltrust.ch serves no such lookup today, so this
 * returns undefined there and evaluateAction / requireAAE refuse.
 */
export async function fetchCredentialAAE(
  credentialId: string,
  apiBase = DEFAULT_API
): Promise<unknown> {
  try {
    const res = await fetch(`${apiBase}/vc/aae/info?credentialId=${encodeURIComponent(credentialId)}`);
    if (!res.ok) return undefined;
    const data = await res.json() as unknown;
    if (!data || typeof data !== 'object') return undefined;
    return (data as Record<string, unknown>).authorizationEnvelope ?? undefined;
  } catch {
    return undefined;
  }
}
