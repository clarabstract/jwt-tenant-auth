/** The caller a request speaks for, in the one tenant it runs in. IDs are in wire form. */
export interface Caller {
  userId: string;
  tenantId: string;
  /** Every role name the token lists for this tenant, as written. The runner drops the ones its schema doesn't declare. */
  roles: readonly string[];
  /** Every scope the token grants, as written (no case folding). */
  scopes: readonly string[];
}

export type AuthenticateResult =
  | {
      ok: true;
      caller: Caller;
      /** Every tenant the token lists, wire form, in the token's order (for an MCP tool's tenant argument). */
      tenants: readonly string[];
    }
  | {
      ok: false;
      outcome: 'unauthenticated' | 'badInput' | 'notAllowed';
      message: string;
      /**
       * Present only on the one refusal a named tenant would cure: a valid
       * token that lists several tenants and marks no default, on a request
       * that named none. Every tenant the token lists, as above.
       */
      tenants?: readonly string[];
    };

/** The one thing read from a request. A WHATWG `Headers` fits. */
export interface RequestHeaders {
  get(name: string): string | null;
}

export interface TokenCheck {
  /** Verifies the bearer token and picks the tenant the request runs in: the one the Tenant-Id header names, else the token's default, else its only tenant. */
  authenticate(headers: RequestHeaders): Promise<AuthenticateResult>;
  /**
   * The same token check, then the caller in `tenantId` if the token lists it
   * (for an MCP tool call's tenant argument). If the Tenant-Id header is
   * malformed or names a different tenant, the result is `badInput`.
   */
  authenticateInTenant(headers: RequestHeaders, tenantId: string): Promise<AuthenticateResult>;
  /** The `iss` values this check accepts, in settings order. */
  readonly trustedIssuers: readonly string[];
  /** The mode the check runs in, after resolving the `mode` setting. */
  readonly mode: RunMode;
}

/** The token check's `authenticate`, as the surfaces and the host take it. */
export type Authenticate = TokenCheck['authenticate'];

/**
 * `development` or `test` only when the `mode` setting is exactly that
 * string; anything else, including no setting, is `production`.
 */
export type RunMode = 'development' | 'test' | 'production';

/**
 * What a claims mapper pulls out of a verified token's payload. Values are
 * left unchecked on purpose: the token check validates every one of them
 * the same way whichever mapper produced it.
 */
export interface MappedClaims {
  /** The internal user ID, never the provider's `sub`. */
  userId: unknown;
  /** A JSON object from tenant ID to an array of role names, or undefined for none. */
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
  /** The exact `iss` value of this issuer's tokens, e.g. `https://example.eu.auth0.com/`. Compared as written. */
  issuer: string;
  /** Where the issuer publishes its signing keys (a JWK Set), e.g. `https://example.eu.auth0.com/.well-known/jwks.json`. */
  keysUrl: string;
  claims: ClaimsMapping;
}

export interface TokenCheckSettings {
  /** The service's one audience (the host passes its MCP endpoint's address); a token's `aud` must be it or a list containing it. */
  audience: string;
  /** At least one. Keys are only ever fetched from these. */
  trustedIssuers: readonly TrustedIssuer[];
  /**
   * Exactly `'development'` or `'test'` also allows an issuer and key URL
   * over plain http to a loopback IP address (the local issuer). Any other
   * value, or none, is production: https only. This package never reads
   * the environment for it.
   */
  mode?: string;
  /** Milliseconds since the epoch. For tests; default `Date.now`. */
  now?: () => number;
  /** For tests (a fake key server); default the global `fetch`. */
  fetch?: typeof fetch;
}
