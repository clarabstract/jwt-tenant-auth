import { isWireId } from './ids.ts';
import type { ClaimsMapper, ClaimsMapping, MappedClaims } from './types.ts';

/** Names of the custom claims, each prefixed with the issuer's namespace. */
export const CLAIM_NAMES = {
  userId: 'user_id',
  tenants: 'tenants',
  defaultTenant: 'default_tenant',
} as const;

// Roles are matched against role names a GraphQL schema declares, so only
// GraphQL names can ever match. Anything else in a token is an issuer bug
// and refuses the token rather than being dropped quietly.
const ROLE_NAME = /^[_A-Za-z][_0-9A-Za-z]*$/;
// RFC 6749 scope-token: printable ASCII except space, double quote and backslash.
const SCOPE_NAME = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const MAX_TENANTS = 1000;
const MAX_ROLES_PER_TENANT = 100;
const MAX_SCOPES = 100;

/**
 * Auth0's mapping. Auth0 access tokens carry the service's own data in
 * namespaced custom claims (`<namespace>user_id`, `<namespace>tenants`,
 * `<namespace>default_tenant`) and the granted scopes as the standard
 * space-separated `scope` string. `sub` is never read.
 */
export function auth0Claims(namespace: string): ClaimsMapper {
  assertNamespace(namespace);
  const userIdClaim = namespace + CLAIM_NAMES.userId;
  const tenantsClaim = namespace + CLAIM_NAMES.tenants;
  const defaultTenantClaim = namespace + CLAIM_NAMES.defaultTenant;
  return (payload) => {
    const scope = own(payload, 'scope');
    return {
      userId: own(payload, userIdClaim),
      tenants: own(payload, tenantsClaim),
      defaultTenant: own(payload, defaultTenantClaim),
      // `scope` must be a string; anything else becomes a value validation refuses.
      scopes: scope === undefined ? undefined : typeof scope === 'string' ? scope.split(' ').filter((s) => s !== '') : false,
    };
  };
}

export function assertNamespace(namespace: unknown): asserts namespace is string {
  let url: URL | undefined;
  try {
    url = typeof namespace === 'string' ? new URL(namespace) : undefined;
  } catch {
    url = undefined;
  }
  if (
    typeof namespace !== 'string' ||
    !url ||
    (url.protocol !== 'https:' && url.protocol !== 'http:') ||
    !namespace.endsWith('/') ||
    url.href !== namespace
  ) {
    throw new TypeError(
      `A claims namespace must be an http(s) URL in normal form that ends with "/", such as "https://example.org/claims/"; got ${JSON.stringify(namespace)}`,
    );
  }
}

export function claimsMapperFor(mapping: ClaimsMapping): ClaimsMapper {
  if (typeof mapping === 'function') return mapping;
  if (mapping && typeof mapping === 'object' && mapping.provider === 'auth0') return auth0Claims(mapping.namespace);
  throw new TypeError('Each trusted issuer needs claims: { provider: "auth0", namespace } or a claims mapper function');
}

export interface TokenIdentity {
  userId: string;
  /** Tenant ID to its roles. A Map, so no tenant ID can reach an object prototype. */
  tenants: ReadonlyMap<string, readonly string[]>;
  defaultTenant: string | undefined;
  scopes: readonly string[];
}

/** Validates what a mapper pulled out. Returns undefined if anything is off, which refuses the token. */
export function validateClaims(mapped: MappedClaims): TokenIdentity | undefined {
  if (!mapped || typeof mapped !== 'object') return undefined;
  const { userId, tenants, defaultTenant, scopes } = mapped;

  if (!isWireId(userId)) return undefined;

  if (!isPlainJsonObject(tenants)) return undefined;
  const entries = Object.entries(tenants);
  if (entries.length > MAX_TENANTS) return undefined;
  const tenantMap = new Map<string, readonly string[]>();
  for (const [tenantId, roles] of entries) {
    if (!isWireId(tenantId)) return undefined;
    if (!Array.isArray(roles) || roles.length > MAX_ROLES_PER_TENANT) return undefined;
    if (!roles.every((r) => typeof r === 'string' && ROLE_NAME.test(r))) return undefined;
    tenantMap.set(tenantId, Object.freeze([...new Set(roles as string[])]));
  }

  if (defaultTenant !== undefined && !(isWireId(defaultTenant) && tenantMap.has(defaultTenant))) return undefined;

  let scopeList: string[] = [];
  if (scopes !== undefined) {
    if (!Array.isArray(scopes) || scopes.length > MAX_SCOPES) return undefined;
    if (!scopes.every((s) => typeof s === 'string' && SCOPE_NAME.test(s))) return undefined;
    scopeList = [...new Set(scopes as string[])];
  }

  return {
    userId,
    tenants: tenantMap,
    defaultTenant: defaultTenant as string | undefined,
    scopes: Object.freeze(scopeList),
  };
}

function own(payload: Readonly<Record<string, unknown>>, name: string): unknown {
  return Object.hasOwn(payload, name) ? payload[name] : undefined;
}

function isPlainJsonObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}
