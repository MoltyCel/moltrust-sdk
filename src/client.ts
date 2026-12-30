const DEFAULT_API = 'https://api.moltrust.ch';

/** Revocation details reported for a revoked DID. */
export interface RevocationInfo {
  at?: string;
  reason?: string;
}

export interface TrustScoreResponse {
  did: string;
  /** From 0 to 100, or null when the score is withheld. */
  trust_score: number | null;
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

/**
 * The API's answer if it can decide about did: it names did and carries a score from 0 to
 * 100, or null and `withheld`, and a list of flags. Throws otherwise, which counts as a failed
 * lookup. A revocation counts in any answer, also in one that is broken otherwise.
 * Invariant: docs/invariants/score-answer-checked.md
 */
export function readScoreAnswer(answer: unknown, did: string): TrustScoreResponse {
  const data = answer as TrustScoreResponse | null;
  if (data && isRevoked(data)) return data;
  const score: unknown = data?.trust_score;
  const hasScore = typeof score === 'number' && score >= 0 && score <= 100;
  const isWithheld = score === null && data?.withheld === true;
  if (data?.did !== did || !(hasScore || isWithheld)
    || !Array.isArray(data.flags) || !data.flags.every((f) => typeof f === 'string')) {
    throw new Error('Trust score answer not usable');
  }
  return data;
}

/**
 * trustScore and grade as the middleware and AgentTrust.verify() report them. A withheld score
 * is 0 with grade "N/A". The grade decides nothing, so an answer without one counts, as "F".
 */
export function reportedScore(data: TrustScoreResponse): { trustScore: number; grade: string } {
  if (data.withheld) return { trustScore: 0, grade: 'N/A' };
  return { trustScore: data.trust_score ?? 0, grade: typeof data.grade === 'string' ? data.grade : 'F' };
}

/**
 * Throws unless minScore is a number from 0 to 100. NaN, as from Number() of a variable that is
 * not set, compares false with every score and would switch the minimum off.
 */
export function checkMinScore(minScore: unknown): void {
  if (typeof minScore !== 'number' || !(minScore >= 0 && minScore <= 100)) {
    throw new TypeError('minScore must be a number from 0 to 100');
  }
}

/** An answer counts for this long: a revocation takes effect after at most 60 seconds. */
export const SCORE_MAX_AGE_MS = 60_000;
/** While the API answers 429 the last answer counts for this long: at most 5 minutes. */
export const SCORE_MAX_AGE_LIMITED_MS = 5 * 60_000;
const TIMEOUT_MS = 10_000;
/** Above the 300 DIDs that 60 calls a minute can bring in within 5 minutes. */
const SCORES_KEPT = 1_000;

/** askedAt is when the request was sent, so the answer is never older than it says. */
interface ScoreAnswer {
  askedAt: number;
  data: TrustScoreResponse;
}

/** Shared by all middlewares of a process, because the API counts per IP address. */
const scores = new Map<string, ScoreAnswer>();
const scoresAsked = new Map<string, Promise<ScoreAnswer>>();

/** The API answered 429, and no answer young enough is known for the DID. */
export class RateLimitedError extends Error {}

function isYounger(answer: ScoreAnswer, maxAge: number): boolean {
  const age = Date.now() - answer.askedAt;
  return age >= 0 && age < maxAge;
}

async function askForScore(key: string, did: string, apiBase: string): Promise<ScoreAnswer> {
  const askedAt = Date.now();
  const res = await fetch(`${apiBase}/skill/trust-score/${encodeURIComponent(did)}`, {
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (res.status === 429) {
    const known = scores.get(key);
    if (known && isYounger(known, SCORE_MAX_AGE_LIMITED_MS)) return known;
    throw new RateLimitedError('Trust score fetch failed: 429');
  }
  if (!res.ok) throw new Error(`Trust score fetch failed: ${res.status}`);
  const answer = { askedAt, data: readScoreAnswer(await res.json(), did) };
  scores.delete(key);
  scores.set(key, answer);
  // The oldest comes first.
  if (scores.size > SCORES_KEPT) scores.delete(scores.keys().next().value!);
  return answer;
}

/**
 * The trust score of did: from the API, or from an earlier answer less than 60 seconds old.
 * The API allows 60 calls a minute per IP address. While it answers 429, an earlier answer
 * counts until it is 5 minutes old. Every other failure throws, an unusable answer included.
 * Invariant: docs/invariants/score-cache-bounded.md
 */
export async function fetchTrustScore(
  did: string,
  apiBase = DEFAULT_API
): Promise<TrustScoreResponse> {
  const key = `${apiBase} ${did}`;
  let answer = scores.get(key);
  if (!answer || !isYounger(answer, SCORE_MAX_AGE_MS)) {
    // Requests that arrive together share one call.
    let asked = scoresAsked.get(key);
    if (!asked) {
      asked = askForScore(key, did, apiBase).finally(() => scoresAsked.delete(key));
      scoresAsked.set(key, asked);
    }
    answer = await asked;
  }
  // A copy, because the handler gets the flags and may change them.
  return structuredClone(answer.data);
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
    const res = await fetch(`${apiBase}/guard/vc/aae/envelope?${query}`, {
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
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
