// The verification entry point. The local token issuer lives behind its own
// export path (`jwt-tenant-auth/local-issuer`) and nothing here imports it.
export { createTokenCheck, TENANT_HEADER } from './token-check.ts';
export { AUTH0_CLAIM_SUFFIXES } from './claims.ts';
export { IssuerKeysUnavailableError } from './issuer-keys.ts';
export { callerOrRefusal } from './caller-or-refusal.ts';
export type {
  Auth0CallerClaims,
  Auth0ClaimsMapping,
  Authenticated,
  AuthenticateResult,
  Caller,
  CheckFailed,
  FailureLogger,
  Refused,
  RequestHeaders,
  TenantNotNamed,
  TokenCheck,
  TokenCheckSettings,
  TrustedIssuer,
  WireId,
} from './types.ts';
