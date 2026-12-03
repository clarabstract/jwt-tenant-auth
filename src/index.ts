// The verification entry point. The local token issuer lives behind its own
// export path (`jwt-tenant-auth/local-issuer`) and nothing here imports it.
export {
  createTokenCheck,
  ALLOWED_ALGORITHMS,
  ClaimsMapperError,
  DEFAULT_TENANT_HEADER,
  EXPIRY_CLOCK_TOLERANCE_S,
  MAX_EXPIRY_AHEAD_S,
  TENANT_HEADER,
} from './token-check.ts';
export { auth0Claims, CLAIM_NAMES } from './claims.ts';
export {
  IssuerKeysUnavailableError,
  KEY_FETCH_COOLDOWN_MS,
  KEYS_DROPPED_AFTER_MS,
  KEYS_REFRESH_AFTER_MS,
} from './issuer-keys.ts';
export { runModeOf } from './mode.ts';
export { logAuthenticateFailure, ISSUER_KEYS_LOG_INTERVAL_MS, type FailureLogger } from './failure-log.ts';
export { callerOrRefusal, type CallerOrRefusal } from './caller-or-refusal.ts';
export type {
  Authenticate,
  AuthenticateResult,
  Caller,
  ClaimsMapper,
  ClaimsMapping,
  MappedClaims,
  RequestHeaders,
  RunMode,
  TokenCheck,
  TokenCheckSettings,
  TrustedIssuer,
} from './types.ts';
