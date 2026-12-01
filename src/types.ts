/** The caller a request speaks for, in the one tenant it runs in. IDs are in wire form. */
export interface Caller {
  userId: string;
  tenantId: string;
  roles: readonly string[];
  scopes: readonly string[];
}

export type AuthenticateResult =
  | { ok: true; caller: Caller }
  | { ok: false; outcome: 'unauthenticated' | 'badInput' | 'notAllowed'; message: string };

/** The one thing read from a request. A WHATWG `Headers` fits. */
export interface RequestHeaders {
  get(name: string): string | null;
}

export interface TokenCheck {
  /** Verifies the bearer token and picks the tenant the request runs in. */
  authenticate(headers: RequestHeaders): Promise<AuthenticateResult>;
  /** The same token check, then the caller in `tenantId` if the token lists it. The tenant header is ignored. */
  authenticateInTenant(headers: RequestHeaders, tenantId: string): Promise<AuthenticateResult>;
  /** The `iss` values this check accepts, in settings order. */
  readonly trustedIssuers: readonly string[];
}

/**
 * What a claims mapper pulls out of a verified token's payload. Values are
 * left unchecked on purpose: the token check validates every one of them
 * the same way whichever mapper produced it.
 */
export interface MappedClaims {
  /** The internal user ID, never the provider's `sub`. */
  userId: unknown;
  /** A JSON object from tenant ID to an array of role names. */
  tenants: unknown;
  /** The tenant ID the token marks as the default, or undefined. */
  defaultTenant: unknown;
  /** An array of scope names, or undefined for none. */
  scopes: unknown;
}

export type ClaimsMapper = (payload: Readonly<Record<string, unknown>>) => MappedClaims;

/**
 * How to read the caller out of an issuer's tokens: the built-in Auth0
 * mapping with its claim namespace, or a mapper function for a provider
 * this package doesn't know yet.
 */
export type ClaimsMapping = { provider: 'auth0'; namespace: string } | ClaimsMapper;

export interface TrustedIssuer {
  /** The exact `iss` value of this issuer's tokens, e.g. `https://example.eu.auth0.com/`. */
  issuer: string;
  /** Where the issuer publishes its signing keys (a JWK Set), e.g. `https://example.eu.auth0.com/.well-known/jwks.json`. */
  keysUrl: string;
  claims: ClaimsMapping;
}

export interface TokenCheckSettings {
  /** The service's audience; a token must list it in `aud`. */
  audience: string;
  /** At least one. Keys are only ever fetched from these. */
  trustedIssuers: readonly TrustedIssuer[];
  /** The header a request names its tenant with. Default `X-Tenant-Id`. */
  tenantHeader?: string;
}
