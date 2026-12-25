export { AgentTrust } from './agent-trust';
export { verify } from './middleware';
export { honoVerify } from './hono';
export { fetchTrustScore } from './client';
export { signRequest } from './sign-request';
export type { SignRequestOptions, HolderProofHeaders } from './sign-request';
export type { TrustScoreResponse } from './client';
export type {
  HolderProofOptions,
  RevocationInfo,
  VerifyOptions,
  StandaloneVerifyOptions,
  VerificationResult,
  AgentVerification,
  RegisterOptions,
} from './types';
