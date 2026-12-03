import { decodeJwt, decodeProtectedHeader, errors, jwtVerify, type JWTPayload, type JWTVerifyOptions } from 'jose';
import { claimsMapperFor, validateClaims, type TokenIdentity } from './claims.ts';
import { normalizeRequestedId } from './ids.ts';
import { createIssuerKeys, IssuerKeysUnavailableError, type IssuerKeys } from './issuer-keys.ts';
import { isLoopbackHost, runModeOf } from './mode.ts';
import type {
  AuthenticateResult,
  Caller,
  ClaimsMapper,
  RequestHeaders,
  RunMode,
  TokenCheck,
  TokenCheckSettings,
} from './types.ts';

/**
 * Signature algorithms a token may use: asymmetric only. RS256 and PS256
 * are what Auth0 signs with, ES256 and EdDSA/Ed25519 cover other OpenID
 * providers. `none` and every HMAC algorithm are refused before any key is
 * looked at.
 */
export const ALLOWED_ALGORITHMS: readonly string[] = Object.freeze(['RS256', 'PS256', 'ES256', 'EdDSA', 'Ed25519']);

/** The one header a request names its tenant with, on every surface. */
export const TENANT_HEADER = 'Tenant-Id';
/** @deprecated The tenant header is no longer configurable; use `TENANT_HEADER`. Same value. */
export const DEFAULT_TENANT_HEADER = TENANT_HEADER;

/** A token whose `exp` is further ahead than this (plus `EXPIRY_CLOCK_TOLERANCE_S`) is not valid. */
export const MAX_EXPIRY_AHEAD_S = 24 * 60 * 60;

/**
 * Slack added to `MAX_EXPIRY_AHEAD_S` only. An issuer that sets a token's
 * lifetime to exactly the maximum (Auth0's default is 24 hours) puts `exp` a
 * little further ahead than the maximum on any service whose clock runs
 * behind the issuer's, and a fresh token would be refused. Five minutes
 * covers ordinary clock drift and widens the cap by well under 1%.
 */
export const EXPIRY_CLOCK_TOLERANCE_S = 5 * 60;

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
  chooseTenant: 'The token lists several tenants and marks none as the default; name one in the Tenant-Id header.',
} as const;

/**
 * A custom claims mapper threw. This is a fault in the service's own code,
 * not in the token, so it is thrown, never reported as an unauthenticated
 * caller. The message is fixed and no cause is attached, so nothing from
 * the token or its payload can reach a log through it.
 */
export class ClaimsMapperError extends Error {
  override name = 'ClaimsMapperError';
  constructor() {
    super('The claims mapper for a trusted issuer threw an error.');
  }
}

interface IssuerEntry {
  issuer: string;
  keys: IssuerKeys;
  mapClaims: ClaimsMapper;
}

type Refusal = Extract<AuthenticateResult, { ok: false }>;

function refuse(outcome: Refusal['outcome'], message: string): Refusal {
  return { ok: false, outcome, message };
}

/**
 * Sets up the token check for one service. Throws on settings that can't
 * work; after that, `authenticate` rejects only for the service's own
 * faults (an issuer's keys can't be fetched), never for a bad token.
 */
export function createTokenCheck(settings: TokenCheckSettings): TokenCheck {
  const { audience, trustedIssuers } = settings ?? ({} as TokenCheckSettings);
  const mode = runModeOf(settings?.mode);
  const now = settings?.now ?? (() => Date.now());
  const fetchImpl = settings?.fetch;

  if (typeof audience !== 'string' || audience === '') throw new TypeError('settings.audience must be a non-empty string');
  if (settings && 'tenantHeader' in settings && (settings as { tenantHeader?: unknown }).tenantHeader !== undefined) {
    throw new TypeError(`settings.tenantHeader is no longer supported: the tenant is named only in the ${TENANT_HEADER} header`);
  }
  if (typeof now !== 'function') throw new TypeError('settings.now must be a function');
  if (fetchImpl !== undefined && typeof fetchImpl !== 'function') throw new TypeError('settings.fetch must be a function');
  if (!Array.isArray(trustedIssuers) || trustedIssuers.length === 0) {
    throw new TypeError('settings.trustedIssuers must list at least one issuer');
  }

  const issuers = new Map<string, IssuerEntry>();
  for (const trusted of trustedIssuers) {
    const issuer = trusted?.issuer;
    if (typeof issuer !== 'string' || issuer === '') throw new TypeError('Each trusted issuer needs a non-empty issuer');
    if (issuers.has(issuer)) throw new TypeError(`Trusted issuer ${issuer} is listed twice`);
    assertIssuerUrl(issuer, mode);
    issuers.set(issuer, {
      issuer,
      keys: createIssuerKeys(parseKeysUrl(trusted.keysUrl, issuer, mode), { now, ...(fetchImpl ? { fetch: fetchImpl } : {}) }),
      mapClaims: claimsMapperFor(trusted.claims),
    });
  }

  async function verify(headers: RequestHeaders): Promise<TokenIdentity | Refusal> {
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

    const nowMs = now();
    let payload: Record<string, unknown>;
    const verifyOptions: JWTVerifyOptions = {
      algorithms: [...ALLOWED_ALGORITHMS],
      issuer: entry.issuer,
      audience,
      requiredClaims: ['exp'],
      currentDate: new Date(nowMs),
      clockTolerance: 0,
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
      if (error instanceof errors.JOSEError) return refuse('unauthenticated', MESSAGES.invalidToken);
      throw error;
    }
    // jose has checked that exp is a number in the future.
    if ((payload.exp as number) > Math.floor(nowMs / 1000) + MAX_EXPIRY_AHEAD_S + EXPIRY_CLOCK_TOLERANCE_S) {
      return refuse('unauthenticated', MESSAGES.invalidToken);
    }

    let mapped: ReturnType<ClaimsMapper>;
    try {
      mapped = entry.mapClaims(payload);
    } catch {
      throw new ClaimsMapperError();
    }
    const checked = validateClaims(mapped);
    switch (checked.kind) {
      case 'ok':
        return checked.identity;
      case 'noUser':
        return refuse('unauthenticated', MESSAGES.noUser);
      case 'malformed':
        return refuse('unauthenticated', MESSAGES.invalidToken);
      case 'noTenant':
        return refuse('notAllowed', MESSAGES.noTenants);
      case 'strayDefault':
        return refuse('notAllowed', MESSAGES.strayDefault);
    }
  }

  function callerIn(identity: TokenIdentity, tenantId: string): AuthenticateResult {
    const roles = identity.tenants.get(tenantId);
    if (!roles) return refuse('notAllowed', MESSAGES.tenantNotListed);
    const caller: Caller = Object.freeze({ userId: identity.userId, tenantId, roles, scopes: identity.scopes });
    return { ok: true, caller, tenants: tenantsOf(identity) };
  }

  function tenantsOf(identity: TokenIdentity): readonly string[] {
    return Object.freeze([...identity.tenants.keys()]);
  }

  /** The tenant the Tenant-Id header names: undefined if absent, null if malformed. */
  function namedTenant(headers: RequestHeaders): string | null | undefined {
    const named = headers.get(TENANT_HEADER);
    if (named === null || named === undefined) return undefined;
    return normalizeRequestedId(named) ?? null;
  }

  async function authenticate(headers: RequestHeaders): Promise<AuthenticateResult> {
    const identity = await verify(headers);
    if ('ok' in identity) return identity;

    const named = namedTenant(headers);
    if (named === null) return refuse('badInput', MESSAGES.badTenant);
    if (named !== undefined) return callerIn(identity, named);
    if (identity.defaultTenant !== undefined) return callerIn(identity, identity.defaultTenant);
    if (identity.tenants.size === 1) return callerIn(identity, identity.tenants.keys().next().value!);
    return { ...refuse('badInput', MESSAGES.chooseTenant), tenants: tenantsOf(identity) };
  }

  async function authenticateInTenant(headers: RequestHeaders, tenantId: string): Promise<AuthenticateResult> {
    const identity = await verify(headers);
    if ('ok' in identity) return identity;
    const asked = normalizeRequestedId(tenantId);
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
    mode,
  });
}

async function verifyWithAny(token: string, candidates: errors.JWKSMultipleMatchingKeys, options: JWTVerifyOptions): Promise<JWTPayload> {
  let failure: unknown = new errors.JWSSignatureVerificationFailed();
  for await (const key of candidates) {
    try {
      return (await jwtVerify(token, key, options)).payload;
    } catch (error) {
      // A key that doesn't verify it is just not the one; so is a token that
      // another key would reject for the same claims reasons.
      if (!(error instanceof errors.JOSEError)) throw error;
      if (!(error instanceof errors.JWSSignatureVerificationFailed)) failure = error;
    }
  }
  throw failure;
}

function bearerToken(value: string | null | undefined): string | undefined {
  if (typeof value !== 'string' || value.length > MAX_TOKEN_LENGTH + 16) return undefined;
  return BEARER.exec(value)?.[1];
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
  let url: URL;
  try {
    url = new URL(issuer);
  } catch {
    throw new TypeError(`Trusted issuer ${JSON.stringify(issuer)} must be a URL`);
  }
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
  let url: URL;
  try {
    url = new URL(String(value));
  } catch {
    throw new TypeError(`Trusted issuer ${issuer} needs a keysUrl that is a URL`);
  }
  if (typeof value !== 'string') throw new TypeError(`Trusted issuer ${issuer} needs a keysUrl that is a URL`);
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
