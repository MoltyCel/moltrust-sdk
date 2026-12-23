// The envelope decision shared by the Express and Hono adapters.
// Invariant: docs/invariants/mandate-decides-action.md
import { evaluate, isActive, validate } from '@moltrust/aae';
import type { AAE, EvaluationResult } from '@moltrust/aae';
import { fetchCredentialAAE, type LookupRefusal } from './client';

export type MandateRefusalReason =
  | 'no_credential'
  | 'invalid_envelope'
  | 'holder_mismatch'
  | 'inactive_envelope'
  | LookupRefusal;

export type MandateDecision =
  | { ok: true; aae?: AAE; aaeEvaluation?: EvaluationResult }
  | { ok: false; status: 403; error: 'agent_aae_required'; reason: MandateRefusalReason }
  | { ok: false; status: 403; error: 'agent_action_not_permitted'; reason: string };

export interface MandateOptions {
  requireAAE: boolean;
  evaluateAction?: string;
  evaluateAmount?: number;
  evaluateJurisdiction?: string;
  apiBase: string;
}

/** True when the options make the request depend on an envelope. */
export function needsEnvelope(opts: Pick<MandateOptions, 'requireAAE' | 'evaluateAction'>): boolean {
  return opts.requireAAE || !!opts.evaluateAction;
}

/**
 * Look up the envelope for credentialId, as issued to did, and decide.
 *
 * With requireAAE or evaluateAction, the request passes only with an envelope that
 * validates against the AAE schema, whose validity.holderBinding equals did, whose
 * validity window holds (issuedAt <= now < expiresAt) and, with evaluateAction, that
 * evaluate() allows. Without either option the request passes; an envelope is
 * attached only if it is valid, bound to did and inside its validity window.
 */
export async function decideMandate(
  did: string,
  credentialId: string | null | undefined,
  opts: MandateOptions,
): Promise<MandateDecision> {
  const required = needsEnvelope(opts);

  const answer = credentialId ? await fetchCredentialAAE(credentialId, did, opts.apiBase) : undefined;
  const raw = answer && 'envelope' in answer ? answer.envelope : undefined;

  let reason: MandateRefusalReason | undefined;
  let aae: AAE | undefined;
  if (!answer) reason = 'no_credential';
  else if ('refused' in answer) reason = answer.refused;
  else if (!validate(raw).valid) reason = 'invalid_envelope';
  else if ((raw as AAE).validity.holderBinding !== did) reason = 'holder_mismatch';
  else if (!isActive(raw as AAE)) reason = 'inactive_envelope';
  else aae = raw as AAE;

  if (!aae) {
    if (required) return { ok: false, status: 403, error: 'agent_aae_required', reason: reason! };
    return { ok: true };
  }

  if (!opts.evaluateAction) return { ok: true, aae };

  const aaeEvaluation = evaluate(aae, {
    action: opts.evaluateAction,
    amount: opts.evaluateAmount,
    jurisdiction: opts.evaluateJurisdiction,
  });
  if (!aaeEvaluation.allowed) {
    return { ok: false, status: 403, error: 'agent_action_not_permitted', reason: aaeEvaluation.reason };
  }
  return { ok: true, aae, aaeEvaluation };
}
