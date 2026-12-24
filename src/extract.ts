// Extract agent DID and credential from request headers/body
// Convention:
//   X-Agent-DID: did:moltrust:agent042
//   X-Agent-Credential: <credentialId>, or the credential itself as a compact JWS
//   Authorization: Bearer <did> (fallback)
import { isPresentedCredential } from './presented';

export interface ExtractedAgent {
  did: string | null;
  /** X-Agent-Credential as sent: an ID or a JWS. */
  credential: string | null;
  /** Set only for an ID, so that a whole credential does not end up in logs as one. */
  credentialId: string | null;
}

export function extractFromHeaders(headers: Record<string, string | string[] | undefined>): ExtractedAgent {
  const did =
    (headers['x-agent-did'] as string) ||
    (headers['x-moltrust-did'] as string) ||
    extractBearerDid(headers['authorization'] as string) ||
    null;

  const credential =
    (headers['x-agent-credential'] as string) ||
    (headers['x-moltrust-credential'] as string) ||
    null;

  const credentialId = credential && !isPresentedCredential(credential) ? credential : null;
  return { did, credential, credentialId };
}

function extractBearerDid(auth?: string): string | null {
  if (!auth?.startsWith('Bearer did:')) return null;
  return auth.slice(7); // Remove "Bearer "
}
