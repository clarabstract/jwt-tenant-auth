import { decodeJwt, decodeProtectedHeader, errors, jwtVerify } from 'jose';
import { claimsMapperFor, validateClaims, type TokenIdentity } from './claims.ts';
import { normalizeRequestedId } from './ids.ts';
import { createIssuerKeys, IssuerKeysUnavailableError, type IssuerKeys } from './issuer-keys.ts';
import type {
  AuthenticateResult,
  Caller,
  ClaimsMapper,
  RequestHeaders,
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

export const DEFAULT_TENANT_HEADER = 'X-Tenant-Id';

// Well above any real access token, well below Node's header limit.
const MAX_TOKEN_LENGTH = 8192;
const BEARER = /^Bearer +([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i;
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

const MESSAGES = {
  noToken: 'A bearer token is required in the Authorization header.',
  invalidToken: 'The bearer token is not valid.',
  expiredToken: 'The bearer token has expired.',
  badTenant: 'The tenant ID is malformed.',
  tenantNotListed: 'The token does not list the caller in that tenant.',
  noTenants: 'The token lists no tenant for the caller.',
  chooseTenant: 'The token lists several tenants and marks none as the default; name one in the tenant header.',
} as const;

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
  const tenantHeader = settings?.tenantHeader ?? DEFAULT_TENANT_HEADER;

  if (typeof audience !== 'string' || audience === '') throw new TypeError('settings.audience must be a non-empty string');
  if (typeof tenantHeader !== 'string' || !HEADER_NAME.test(tenantHeader)) {
    throw new TypeError('settings.tenantHeader must be an HTTP header name');
  }
  if (tenantHeader.toLowerCase() === 'authorization' || tenantHeader.toLowerCase() === 'cookie') {
    throw new TypeError('settings.tenantHeader must not be Authorization or Cookie');
  }
  if (!Array.isArray(trustedIssuers) || trustedIssuers.length === 0) {
    throw new TypeError('settings.trustedIssuers must list at least one issuer');
  }

  const issuers = new Map<string, IssuerEntry>();
  for (const trusted of trustedIssuers) {
    const issuer = trusted?.issuer;
    if (typeof issuer !== 'string' || issuer === '') throw new TypeError('Each trusted issuer needs a non-empty issuer');
    if (issuers.has(issuer)) throw new TypeError(`Trusted issuer ${issuer} is listed twice`);
    issuers.set(issuer, {
      issuer,
      keys: createIssuerKeys(parseKeysUrl(trusted.keysUrl, issuer)),
      mapClaims: claimsMapperFor(trusted.claims),
    });
  }

  async function verify(headers: RequestHeaders): Promise<TokenIdentity | Refusal> {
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
    const entry = typeof iss === 'string' ? issuers.get(iss) : undefined;
    if (!entry) return refuse('unauthenticated', MESSAGES.invalidToken);

    let payload: Record<string, unknown>;
    try {
      ({ payload } = await jwtVerify(token, entry.keys.getKey, {
        algorithms: [...ALLOWED_ALGORITHMS],
        issuer: entry.issuer,
        audience,
        requiredClaims: ['exp'],
      }));
    } catch (error) {
      if (error instanceof IssuerKeysUnavailableError) throw error;
      if (error instanceof errors.JWTExpired) return refuse('unauthenticated', MESSAGES.expiredToken);
      if (error instanceof errors.JOSEError) return refuse('unauthenticated', MESSAGES.invalidToken);
      throw error;
    }

    const identity = validateClaims(entry.mapClaims(payload));
    return identity ?? refuse('unauthenticated', MESSAGES.invalidToken);
  }

  function callerIn(identity: TokenIdentity, tenantId: string): AuthenticateResult {
    const roles = identity.tenants.get(tenantId);
    if (!roles) return refuse('notAllowed', MESSAGES.tenantNotListed);
    const caller: Caller = Object.freeze({ userId: identity.userId, tenantId, roles, scopes: identity.scopes });
    return { ok: true, caller };
  }

  async function authenticate(headers: RequestHeaders): Promise<AuthenticateResult> {
    const identity = await verify(headers);
    if ('ok' in identity) return identity;

    const named = headers.get(tenantHeader);
    if (named !== null && named !== undefined) {
      const tenantId = normalizeRequestedId(named);
      if (!tenantId) return refuse('badInput', MESSAGES.badTenant);
      return callerIn(identity, tenantId);
    }
    if (identity.defaultTenant !== undefined) return callerIn(identity, identity.defaultTenant);
    if (identity.tenants.size === 1) return callerIn(identity, identity.tenants.keys().next().value!);
    if (identity.tenants.size === 0) return refuse('notAllowed', MESSAGES.noTenants);
    return refuse('badInput', MESSAGES.chooseTenant);
  }

  async function authenticateInTenant(headers: RequestHeaders, tenantId: string): Promise<AuthenticateResult> {
    const identity = await verify(headers);
    if ('ok' in identity) return identity;
    const normalized = normalizeRequestedId(tenantId);
    if (!normalized) return refuse('badInput', MESSAGES.badTenant);
    return callerIn(identity, normalized);
  }

  return Object.freeze({
    authenticate,
    authenticateInTenant,
    trustedIssuers: Object.freeze([...issuers.keys()]),
  });
}

function bearerToken(value: string | null | undefined): string | undefined {
  if (typeof value !== 'string' || value.length > MAX_TOKEN_LENGTH + 16) return undefined;
  return BEARER.exec(value)?.[1];
}

function isLoopback(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '[::1]' || /^127(\.\d{1,3}){3}$/.test(hostname);
}

function parseKeysUrl(value: unknown, issuer: string): URL {
  let url: URL;
  try {
    url = new URL(String(value));
  } catch {
    throw new TypeError(`Trusted issuer ${issuer} needs a keysUrl that is a URL`);
  }
  if (typeof value !== 'string') throw new TypeError(`Trusted issuer ${issuer} needs a keysUrl that is a URL`);
  // Plain http only for a development issuer on this machine.
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback(url.hostname))) {
    throw new TypeError(`Trusted issuer ${issuer} must publish its keys over https`);
  }
  if (url.username || url.password) throw new TypeError(`Trusted issuer ${issuer} has credentials in its keysUrl`);
  return url;
}
