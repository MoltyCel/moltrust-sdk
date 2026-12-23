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

export async function fetchTrustScore(
  did: string,
  apiBase = DEFAULT_API
): Promise<TrustScoreResponse> {
  const res = await fetch(`${apiBase}/skill/trust-score/${encodeURIComponent(did)}`);
  if (!res.ok) throw new Error(`Trust score fetch failed: ${res.status}`);
  return res.json() as Promise<TrustScoreResponse>;
}

/** Reasons the API gives for refusing an envelope that are passed on as they are. */
const REFUSALS = [
  'credential_not_found',
  'holder_mismatch',
  'credential_revoked',
  'holder_revoked',
  'credential_expired',
  'inactive_envelope',
  'invalid_envelope',
] as const;

export type LookupRefusal = (typeof REFUSALS)[number] | 'lookup_failed';

export type EnvelopeAnswer = { envelope: unknown } | { refused: LookupRefusal };

/**
 * Ask the API for the envelope of credentialId as issued to did. The API compares the
 * two (moltguard docs/invariants/envelope-lookup-bound.md); the envelope is returned
 * unchecked all the same, and src/mandate.ts validates it and its holder binding.
 * Never throws: every failure is a refusal.
 */
export async function fetchCredentialAAE(
  credentialId: string,
  did: string,
  apiBase = DEFAULT_API
): Promise<EnvelopeAnswer> {
  try {
    const query = `credentialId=${encodeURIComponent(credentialId)}&did=${encodeURIComponent(did)}`;
    const res = await fetch(`${apiBase}/guard/vc/aae/envelope?${query}`);
    const data = await res.json() as Record<string, unknown> | null;
    if (!res.ok) {
      const refused = REFUSALS.find((r) => r === data?.error);
      return { refused: refused ?? 'lookup_failed' };
    }
    const envelope = data?.authorizationEnvelope;
    return envelope === undefined || envelope === null ? { refused: 'lookup_failed' } : { envelope };
  } catch {
    return { refused: 'lookup_failed' };
  }
}
