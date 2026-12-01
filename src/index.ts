// The verification entry point. The local token issuer lives behind its own
// export path (`jwt-tenant-auth/local-issuer`) and nothing here imports it.
export { createTokenCheck, ALLOWED_ALGORITHMS, DEFAULT_TENANT_HEADER } from './token-check.ts';
export { auth0Claims, CLAIM_NAMES } from './claims.ts';
export { IssuerKeysUnavailableError, KEY_FETCH_COOLDOWN_MS } from './issuer-keys.ts';
export type {
  AuthenticateResult,
  Caller,
  ClaimsMapper,
  ClaimsMapping,
  MappedClaims,
  RequestHeaders,
  TokenCheck,
  TokenCheckSettings,
  TrustedIssuer,
} from './types.ts';
