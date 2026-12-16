import { decodeJwt, decodeProtectedHeader, errors, jwtVerify, type JWTPayload, type JWTVerifyOptions } from 'jose';
import { claimsReaderFor, type ClaimsReader, type TokenIdentity } from './claims.ts';
import { wireIdOf } from './ids.ts';
import { createIssuerKeys, IssuerKeysUnavailableError, type IssuerKeys, type IssuerKeysOptions } from './issuer-keys.ts';
import { isLoopbackHost, runModeOf, type RunMode } from './mode.ts';
import type { AuthenticateResult, Caller, Refused, RequestHeaders, TokenCheck, TokenCheckSettings } from './types.ts';

/**
 * Signature algorithms a token may use: asymmetric only. RS256 and PS256
 * are what Auth0 signs with, ES256 and EdDSA/Ed25519 cover other OpenID
 * providers. `none` and every HMAC algorithm are refused before any key is
 * looked at.
 */
const ALLOWED_ALGORITHMS: readonly string[] = ['RS256', 'PS256', 'ES256', 'EdDSA', 'Ed25519'];

/**
 * The header a request names its tenant in, on every surface. Header
 * names are case-insensitive.
 */
export const TENANT_HEADER = 'Tenant-Id';

/**
 * The longest a token may have left, and the longest it may live from its
 * `iat`: 24 hours, and 5 minutes for clocks that disagree. An issuer that
 * gives its tokens exactly 24 hours (Auth0's default) puts `exp` a little
 * further ahead than that on any service whose clock runs behind its own.
 */
const MAX_LIFETIME_S = 24 * 60 * 60 + 5 * 60;

// Well above any real access token, well below Node's header limit.
const MAX_TOKEN_LENGTH = 8192;
const BEARER = /^Bearer +([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i;

const MESSAGES = {
  noToken: 'A bearer token is required in the Authorization header.',
  invalidToken: 'The bearer token is not valid.',
  expiredToken: 'The bearer token has expired.',
  noUser: 'The bearer token names no user.',
  badTenant: 'The tenant ID is malformed.',
  tenantConflict: 'The Tenant-Id header names a different tenant from the one the call asks for.',
  tenantNotListed: 'Not allowed: the token does not list the caller in that tenant.',
  noTenants: 'Not allowed: the token lists no tenant for the caller.',
  strayDefault: 'Not allowed: the token marks a default tenant it does not list.',
  chooseTenant: 'The request must name a tenant: the token marks none as the default.',
} as const;

interface IssuerEntry {
  issuer: string;
  keys: IssuerKeys;
  readClaims: ClaimsReader;
}

function refuse(outcome: Refused['outcome'], message: string): Refused {
  return { ok: false, outcome, message };
}

/**
 * Sets up the token check for one service. Fetches nothing: an
 * issuer's keys are first fetched for the first token that names the
 * issuer.
 *
 * @throws {TypeError} When the settings break a rule that
 * `TokenCheckSettings`, `TrustedIssuer` or `Auth0ClaimsMapping`
 * gives, such as no audience, no issuer, an http issuer in production
 * mode, keys on another origin than the issuer's, or a namespace of
 * Auth0's own. They are checked when this runs, types included,
 * because they may come from JSON.
 */
export function createTokenCheck(settings: TokenCheckSettings): TokenCheck {
  const { audience, trustedIssuers } = settings ?? ({} as TokenCheckSettings);
  const mode = runModeOf(settings?.mode);
  const now = settings?.now ?? (() => Date.now());
  const elapsed = settings?.elapsed;
  const fetchImpl = settings?.fetch;

  if (typeof audience !== 'string' || audience === '') throw new TypeError('settings.audience must be a non-empty string');
  if (typeof now !== 'function') throw new TypeError('settings.now must be a function');
  if (elapsed !== undefined && typeof elapsed !== 'function') throw new TypeError('settings.elapsed must be a function');
  if (fetchImpl !== undefined && typeof fetchImpl !== 'function') throw new TypeError('settings.fetch must be a function');
  if (!Array.isArray(trustedIssuers) || trustedIssuers.length === 0) {
    throw new TypeError('settings.trustedIssuers must list at least one issuer');
  }

  // Only the hooks the caller gave. Passing on the default `now` would make
  // it the measure of elapsed time too, in place of one that setting the
  // system clock doesn't change.
  const hooks: IssuerKeysOptions = {
    ...(settings.now ? { now: settings.now } : {}),
    ...(elapsed ? { elapsed } : {}),
    ...(fetchImpl ? { fetch: fetchImpl } : {}),
  };

  const issuers = new Map<string, IssuerEntry>();
  for (const trusted of trustedIssuers) {
    const issuer = trusted?.issuer;
    if (typeof issuer !== 'string' || issuer === '') throw new TypeError('Each trusted issuer needs a non-empty issuer');
    if (issuers.has(issuer)) throw new TypeError(`Trusted issuer ${issuer} is listed twice`);
    assertIssuerUrl(issuer, mode);
    issuers.set(issuer, {
      issuer,
      keys: createIssuerKeys(parseKeysUrl(trusted.keysUrl, issuer, mode), hooks),
      readClaims: claimsReaderFor(trusted.claims),
    });
  }

  async function verify(headers: RequestHeaders): Promise<TokenIdentity | Refused> {
    // Only the Authorization header carries a token: never a cookie or the query string.
    const token = bearerToken(headers.get('authorization'));
    if (!token) return refuse('unauthenticated', MESSAGES.noToken);

    // Read the issuer and algorithm before verifying, so a token from an
    // unlisted issuer or with a refused algorithm never causes a key fetch.
    let alg: unknown, kid: unknown, iss: unknown;
    try {
      ({ alg, kid } = decodeProtectedHeader(token));
      ({ iss } = decodeJwt(token));
    } catch {
      return refuse('unauthenticated', MESSAGES.invalidToken);
    }
    if (typeof alg !== 'string' || !ALLOWED_ALGORITHMS.includes(alg)) return refuse('unauthenticated', MESSAGES.invalidToken);
    // A key ID is required so the key is picked by ID, not by trying each one.
    if (typeof kid !== 'string' || kid === '') return refuse('unauthenticated', MESSAGES.invalidToken);
    // Exact string match against the trusted list: no normalising of slashes or case.
    const entry = typeof iss === 'string' ? issuers.get(iss) : undefined;
    if (!entry) return refuse('unauthenticated', MESSAGES.invalidToken);

    let payload: Record<string, unknown>;
    const verifyOptions: JWTVerifyOptions = {
      algorithms: [...ALLOWED_ALGORITHMS],
      issuer: entry.issuer,
      audience,
      requiredClaims: ['exp', 'iat'],
      currentDate: new Date(now()),
      // jose rounds the clock down to the second, which would refuse an `nbf`
      // with a fraction too long. This second of grace is safe only because
      // `exp` and `nbf` are both checked exactly below.
      clockTolerance: 1,
    };
    try {
      try {
        ({ payload } = await jwtVerify(token, entry.keys.getKey, verifyOptions));
      } catch (error) {
        if (!(error instanceof errors.JWKSMultipleMatchingKeys)) throw error;
        // The issuer published several keys with this key ID: try each, and
        // refuse the token only if none of them verifies it.
        payload = await verifyWithAny(token, error, verifyOptions);
      }
    } catch (error) {
      if (error instanceof IssuerKeysUnavailableError) throw error;
      if (error instanceof errors.JWTExpired) return refuse('unauthenticated', MESSAGES.expiredToken);
      // Anything else means no key of the issuer's verifies it: a JOSE error,
      // or the plain TypeError jose throws for a key it won't use, such as an
      // RSA key under 2048 bits.
      return refuse('unauthenticated', MESSAGES.invalidToken);
    }
    // jose has checked that these are numbers, nbf where it is there. The
    // clock is read again: fetching the issuer's keys may have taken seconds,
    // and a token that expired meanwhile is not valid. Written so that a NaN
    // refuses.
    const nowMs = now();
    const { exp, iat, nbf } = payload as { exp: number; iat: number; nbf?: number };
    if (!(exp * 1000 > nowMs)) return refuse('unauthenticated', MESSAGES.expiredToken);
    if (nbf !== undefined && !(nbf * 1000 <= nowMs)) return refuse('unauthenticated', MESSAGES.invalidToken);
    if (!(exp * 1000 - nowMs <= MAX_LIFETIME_S * 1000 && exp - iat <= MAX_LIFETIME_S)) {
      return refuse('unauthenticated', MESSAGES.invalidToken);
    }

    const read = entry.readClaims(payload);
    switch (read.kind) {
      case 'ok':
        return read.identity;
      case 'noUser':
        return refuse('unauthenticated', MESSAGES.noUser);
      case 'noTenant':
        return refuse('notAllowed', MESSAGES.noTenants);
      case 'strayDefault':
        return refuse('notAllowed', MESSAGES.strayDefault);
    }
  }

  /** Every tenant the token lists, in its order. */
  function tenantsOf(identity: TokenIdentity): readonly string[] {
    return Object.freeze([...identity.tenants.keys()]);
  }

  function callerIn(identity: TokenIdentity, tenantId: string): AuthenticateResult {
    const roles = identity.tenants.get(tenantId);
    if (!roles) return refuse('notAllowed', MESSAGES.tenantNotListed);
    const caller: Caller = Object.freeze({ userId: identity.userId, tenantId, roles, scopes: identity.scopes });
    return { ok: true, caller, tenants: tenantsOf(identity) };
  }

  /** The tenant the Tenant-Id header names: undefined if absent, null if malformed. */
  function namedTenant(headers: RequestHeaders): string | null | undefined {
    const named = headers.get(TENANT_HEADER);
    if (named === null || named === undefined) return undefined;
    return wireIdOf(named) ?? null;
  }

  async function authenticate(headers: RequestHeaders): Promise<AuthenticateResult> {
    const identity = await verify(headers);
    if ('ok' in identity) return identity;

    const named = namedTenant(headers);
    if (named === null) return refuse('badInput', MESSAGES.badTenant);
    if (named !== undefined) return callerIn(identity, named);
    if (identity.defaultTenant !== undefined) return callerIn(identity, identity.defaultTenant);
    const tenants = tenantsOf(identity);
    // One that is left after another was left out isn't the token's only
    // tenant: the request may have been meant for the other.
    if (tenants.length === 1 && !identity.leftOutTenant) return callerIn(identity, tenants[0]!);
    return { ok: false, outcome: 'tenantNotNamed', message: MESSAGES.chooseTenant, tenants };
  }

  async function authenticateInTenant(headers: RequestHeaders, tenantId: string): Promise<AuthenticateResult> {
    const identity = await verify(headers);
    if ('ok' in identity) return identity;
    const asked = wireIdOf(tenantId);
    if (!asked) return refuse('badInput', MESSAGES.badTenant);
    const named = namedTenant(headers);
    if (named === null) return refuse('badInput', MESSAGES.badTenant);
    if (named !== undefined && named !== asked) return refuse('badInput', MESSAGES.tenantConflict);
    return callerIn(identity, asked);
  }

  return Object.freeze({
    authenticate,
    authenticateInTenant,
    trustedIssuers: Object.freeze([...issuers.keys()]),
  });
}

async function verifyWithAny(token: string, candidates: errors.JWKSMultipleMatchingKeys, options: JWTVerifyOptions): Promise<JWTPayload> {
  let failure: unknown = new errors.JWSSignatureVerificationFailed();
  for await (const key of candidates) {
    try {
      return (await jwtVerify(token, key, options)).payload;
    } catch (error) {
      // A key that doesn't verify it, or that jose won't use, is just not the
      // one. Any other failure is about the token's claims: keep that one.
      if (error instanceof errors.JOSEError && !(error instanceof errors.JWSSignatureVerificationFailed)) failure = error;
    }
  }
  throw failure;
}

function bearerToken(value: string | null | undefined): string | undefined {
  if (typeof value !== 'string') return undefined;
  const token = BEARER.exec(value)?.[1];
  return token !== undefined && token.length <= MAX_TOKEN_LENGTH ? token : undefined;
}

/**
 * Whether a URL may be used in this mode: https always; plain http only in
 * development or test mode, and only to a loopback IP address.
 */
function allowedTransport(url: URL, mode: RunMode): boolean {
  if (url.protocol === 'https:') return true;
  return url.protocol === 'http:' && mode !== 'production' && isLoopbackHost(url.hostname);
}

// The issuer is an https URL in production (OpenID Connect requires it), so
// the local development issuer, which is http on loopback, can be listed
// only in development or test mode.
function assertIssuerUrl(issuer: string, mode: RunMode): void {
  const url = URL.parse(issuer);
  if (!url) throw new TypeError(`Trusted issuer ${JSON.stringify(issuer)} must be a URL`);
  if (!allowedTransport(url, mode)) {
    throw new TypeError(
      mode === 'production'
        ? `Trusted issuer ${issuer} must be an https URL in production mode`
        : `Trusted issuer ${issuer} must be an https URL, or http on a loopback IP address`,
    );
  }
}

function parseKeysUrl(value: unknown, issuer: string, mode: RunMode): URL {
  const issuerOrigin = new URL(issuer).origin;
  const url = typeof value === 'string' ? URL.parse(value) : null;
  if (!url) throw new TypeError(`Trusted issuer ${issuer} needs a keysUrl that is a URL`);
  if (!allowedTransport(url, mode)) {
    throw new TypeError(
      mode === 'production'
        ? `Trusted issuer ${issuer} must publish its keys over https in production mode`
        : `Trusted issuer ${issuer} must publish its keys over https, or http on a loopback IP address`,
    );
  }
  // Keys come from the issuer's own address and no other: same scheme, host and port.
  if (url.origin !== issuerOrigin) {
    throw new TypeError(`Trusted issuer ${issuer} must publish its keys from its own origin (${issuerOrigin}), not ${url.origin}`);
  }
  if (url.username || url.password) throw new TypeError(`Trusted issuer ${issuer} has credentials in its keysUrl`);
  return url;
}
