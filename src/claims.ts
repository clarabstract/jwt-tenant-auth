import { wireIdOf } from './ids.ts';
import type { Auth0ClaimsMapping } from './types.ts';

/**
 * What the Auth0 mapping's claims are called after the namespace. A
 * claim's full name is the namespace followed directly by one of
 * these, compared exactly, case included. With the namespace
 * `https://example.org/`, the user is in
 * `https://example.org/user_id`.
 *
 * `Auth0CallerClaims` gives each claim's shape.
 */
export const AUTH0_CLAIM_SUFFIXES = Object.freeze({
  userId: 'user_id',
  tenants: 'tenants',
  defaultTenant: 'default_tenant',
} as const);

/** Domains Auth0 keeps for its own claims, subdomains included. */
const AUTH0_OWN_DOMAINS = ['auth0.com', 'webtask.io', 'webtask.run'];

/** Who a verified token speaks for, before a tenant is picked. */
export interface TokenIdentity {
  userId: string;
  /** Tenant ID to its roles, never empty. A Map, so no tenant ID can reach an object prototype. */
  tenants: ReadonlyMap<string, readonly string[]>;
  /** Whether a tenant was left out of `tenants` for being listed twice in different case. */
  leftOutTenant: boolean;
  /** One of `tenants`. */
  defaultTenant: string | undefined;
  scopes: readonly string[];
}

/** What reading a token's claims found. The refusals are in the order they are checked. */
export type ClaimsResult =
  | { kind: 'ok'; identity: TokenIdentity }
  /** No internal user ID: unauthenticated. */
  | { kind: 'noUser' }
  /** A user, but no tenant: not allowed. */
  | { kind: 'noTenant' }
  /** A default tenant the token doesn't list: not allowed. */
  | { kind: 'strayDefault' };

export type ClaimsReader = (payload: Readonly<Record<string, unknown>>) => ClaimsResult;

/** Checks a trusted issuer's `claims` setting and gives the reader for it. Throws a TypeError. */
export function claimsReaderFor(mapping: Auth0ClaimsMapping): ClaimsReader {
  if (mapping === null || typeof mapping !== 'object' || mapping.provider !== 'auth0') {
    throw new TypeError('Each trusted issuer needs claims: { provider: "auth0", namespace }');
  }
  const { namespace } = mapping;
  assertNamespace(namespace);
  const userIdClaim = namespace + AUTH0_CLAIM_SUFFIXES.userId;
  const tenantsClaim = namespace + AUTH0_CLAIM_SUFFIXES.tenants;
  const defaultTenantClaim = namespace + AUTH0_CLAIM_SUFFIXES.defaultTenant;

  return (payload) => {
    // Checked first: without a user nothing else in the token matters.
    // `sub` is never read.
    const userId = wireIdOf(own(payload, userIdClaim));
    if (userId === undefined) return { kind: 'noUser' };

    const { tenants, leftOutTenant } = readTenants(own(payload, tenantsClaim));
    if (tenants.size === 0) return { kind: 'noTenant' };

    // Any default that is there and isn't a listed tenant, null included.
    const markedDefault = own(payload, defaultTenantClaim);
    const defaultTenant = wireIdOf(markedDefault);
    if (markedDefault !== undefined && !(defaultTenant !== undefined && tenants.has(defaultTenant))) {
      return { kind: 'strayDefault' };
    }

    return { kind: 'ok', identity: { userId, tenants, leftOutTenant, defaultTenant, scopes: readScopes(own(payload, 'scope')) } };
  };
}

/**
 * The tenants a claim lists, with their roles. A claim that isn't a JSON
 * object, or that has any key that isn't an ID, lists none at all. When keys
 * are the same ID in different case, none of them counts.
 */
function readTenants(claim: unknown): Pick<TokenIdentity, 'tenants' | 'leftOutTenant'> {
  const none = { tenants: new Map<string, readonly string[]>(), leftOutTenant: false };
  if (claim === null || typeof claim !== 'object' || Array.isArray(claim)) return none;
  const tenants = new Map<string, readonly string[]>();
  const repeated = new Set<string>();
  for (const [key, roles] of Object.entries(claim)) {
    const tenantId = wireIdOf(key);
    if (tenantId === undefined) return none;
    if (tenants.has(tenantId)) repeated.add(tenantId);
    tenants.set(tenantId, readRoles(roles));
  }
  for (const tenantId of repeated) tenants.delete(tenantId);
  return { tenants, leftOutTenant: repeated.size > 0 };
}

// Role names are handed on as written, whatever they look like: dropping the
// ones the service's schema doesn't declare is the caller's job.
function readRoles(roles: unknown): readonly string[] {
  if (!Array.isArray(roles)) return Object.freeze([]);
  return Object.freeze([...new Set(roles.filter((r): r is string => typeof r === 'string'))]);
}

function readScopes(scope: unknown): readonly string[] {
  if (typeof scope !== 'string') return Object.freeze([]);
  return Object.freeze([...new Set(scope.split(' ').filter((s) => s !== ''))]);
}

function assertNamespace(namespace: unknown): asserts namespace is string {
  const url = typeof namespace === 'string' ? URL.parse(namespace) : null;
  if (
    typeof namespace !== 'string' ||
    !url ||
    (url.protocol !== 'https:' && url.protocol !== 'http:') ||
    url.href !== namespace ||
    // In a normalised URL these start a query or a fragment, even an empty one.
    /[?#]/.test(namespace) ||
    !namespace.endsWith('/')
  ) {
    throw new TypeError(
      `A claims namespace must be an http(s) URL in normal form, with no query or fragment, that ends with "/", such as "https://example.org/claims/"; got ${JSON.stringify(namespace)}`,
    );
  }
  // `auth0.com.` is the same host as `auth0.com`.
  const host = url.hostname.replace(/\.$/, '');
  if (AUTH0_OWN_DOMAINS.some((domain) => host === domain || host.endsWith(`.${domain}`))) {
    throw new TypeError(`A claims namespace can't be on ${AUTH0_OWN_DOMAINS.join(', ')} or a subdomain of one, which Auth0 keeps for itself; got ${JSON.stringify(namespace)}`);
  }
}

function own(payload: Readonly<Record<string, unknown>>, name: string): unknown {
  return Object.hasOwn(payload, name) ? payload[name] : undefined;
}
