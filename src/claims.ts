import { isWireId } from './ids.ts';
import type { ClaimsMapper, ClaimsMapping, MappedClaims } from './types.ts';

/** Names of the custom claims, each prefixed with the issuer's namespace. */
export const CLAIM_NAMES = {
  userId: 'user_id',
  tenants: 'tenants',
  defaultTenant: 'default_tenant',
} as const;

// Role names are handed on as written, whatever they look like: the runner
// keeps only the ones its schema declares, so an odd name is dropped there
// and never makes the token invalid here. A non-string entry in a role list
// can't be a role name and is dropped. There is no cap on roles per tenant;
// the token's length cap bounds them.
// RFC 6749 scope-token: printable ASCII except space, double quote and backslash.
const SCOPE_NAME = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const MAX_TENANTS = 1000;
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

/**
 * What validating a mapper's output found, in the order it is checked:
 * no internal user ID (whatever else the token holds), then no tenant, then
 * a tenants claim of the wrong shape, then a default the token doesn't
 * list, then the other claims of the wrong shape.
 */
export type ClaimsCheck =
  | { kind: 'ok'; identity: TokenIdentity }
  /** No internal user ID: unauthenticated. */
  | { kind: 'noUser' }
  /** A claim of the wrong shape: unauthenticated. */
  | { kind: 'malformed' }
  /** A user, but no tenant: not allowed. */
  | { kind: 'noTenant' }
  /** A default tenant the token doesn't list: not allowed. */
  | { kind: 'strayDefault' };

/** A tenants claim that lists nothing, whatever its JSON type: missing, null, {} or []. */
function listsNoTenant(tenants: unknown): boolean {
  if (tenants === undefined || tenants === null) return true;
  if (Array.isArray(tenants)) return tenants.length === 0;
  return isPlainJsonObject(tenants) && Object.keys(tenants).length === 0;
}

/** Validates what a mapper pulled out. */
export function validateClaims(mapped: MappedClaims): ClaimsCheck {
  if (!mapped || typeof mapped !== 'object') return { kind: 'noUser' };
  const { userId, tenants, defaultTenant, scopes } = mapped;

  // Checked first: without a user nothing else in the token matters.
  if (!isWireId(userId)) return { kind: 'noUser' };
  // Then no tenant, before any claim is checked for its shape.
  if (listsNoTenant(tenants)) return { kind: 'noTenant' };

  const tenantMap = new Map<string, readonly string[]>();
  if (!isPlainJsonObject(tenants)) return { kind: 'malformed' };
  const entries = Object.entries(tenants);
  if (entries.length > MAX_TENANTS) return { kind: 'malformed' };
  for (const [tenantId, roles] of entries) {
    if (!isWireId(tenantId)) return { kind: 'malformed' };
    // Roles not given as a list count as none for that tenant.
    const names = Array.isArray(roles) ? roles.filter((r): r is string => typeof r === 'string') : [];
    tenantMap.set(tenantId, Object.freeze([...new Set(names)]));
  }

  // Any default that isn't a tenant the token lists, malformed ones included.
  if (defaultTenant !== undefined && !(typeof defaultTenant === 'string' && tenantMap.has(defaultTenant))) {
    return { kind: 'strayDefault' };
  }

  let scopeList: string[] = [];
  if (scopes !== undefined) {
    if (!Array.isArray(scopes) || scopes.length > MAX_SCOPES) return { kind: 'malformed' };
    if (!scopes.every((s) => typeof s === 'string' && SCOPE_NAME.test(s))) return { kind: 'malformed' };
    scopeList = [...new Set(scopes as string[])];
  }

  return {
    kind: 'ok',
    identity: {
      userId,
      tenants: tenantMap,
      defaultTenant: defaultTenant as string | undefined,
      scopes: Object.freeze(scopeList),
    },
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
