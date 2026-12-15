/**
 * An internal ID in its wire form: 26 lowercase Crockford base32
 * characters (`0-9` and `a-z` without `i`, `l`, `o` and `u`), the
 * first of them `0` to `7`. Only the form is checked, never what it
 * decodes to.
 */
export type WireId = string;

/**
 * The claims the Auth0 mapping reads the caller from, for whatever
 * writes them into an access token. `Namespace` is the same string as
 * the `namespace` in the service's settings (see
 * `Auth0ClaimsMapping`).
 *
 * The values are JSON, as shown: the tenants claim is an object and
 * not a string holding one. For the namespace `https://example.org/`:
 *
 * ```json
 * {
 *   "https://example.org/user_id": "01jdq8m2k4t9v6x3c5b7n0p2r4",
 *   "https://example.org/tenants": {
 *     "01jdq8m2k4t9v6x3c5b7n0p2r5": ["EDITOR", "VIEWER"],
 *     "01jdq8m2k4t9v6x3c5b7n0p2r6": []
 *   },
 *   "https://example.org/default_tenant":
 *     "01jdq8m2k4t9v6x3c5b7n0p2r5"
 * }
 * ```
 *
 * - For a user without an internal ID, write none of the claims. The
 *   type covers only a user who has one. The provider's own subject
 *   is never a substitute.
 * - Always write the tenants claim. For a user in no tenant it is
 *   `{}`.
 * - For a user with no default tenant, leave the default claim out.
 *   `null` and the empty string count as a default that isn't listed.
 * - Together the claims take at most 4096 bytes: the length in UTF-8
 *   of one JSON object holding them and nothing else, with no spaces
 *   between its parts. For a user whose claims are longer, fail the
 *   login with a message that says so, and never shorten the list.
 *   This keeps the signed token within the 8192 characters that
 *   `TokenCheck` accepts, as long as Auth0's own claims stay ordinary
 *   in size.
 *
 * The type checks the claims' names only when `Namespace` is a
 * literal. With a plain `string` it accepts an object that lacks
 * them, so build the names from `AUTH0_CLAIM_SUFFIXES`.
 *
 * Nothing a user or a client can set may decide any of these values,
 * and nothing else may write a claim in the namespace.
 *
 * The mapping reads one claim besides these: the standard `scope`, a
 * string of scope names separated by spaces. Auth0 writes it, from
 * what the client asked for, so it isn't namespaced. It says what the
 * client may do on the user's behalf and nothing about what the user
 * may do: it only ever gives scopes, never a user, a role or a
 * tenant. Whoever sets Auth0 up must see to it that a client gets a
 * scope only if it was granted that scope on this API, and that the
 * user's consent is skipped only for clients the service's owner
 * controls. No other claim of Auth0's says anything about the caller:
 * `sub`, `permissions`, `roles`, `groups` and `org_id` are never read
 * as a user, a role, a scope or a tenant.
 *
 * Leaves to `TokenCheck` reading the claims and picking the tenant,
 * and to its callers dropping the roles their schema doesn't declare.
 */
export type Auth0CallerClaims<Namespace extends string> = {
  /** The internal user ID. */
  readonly [Name in `${Namespace}user_id`]: WireId;
} & {
  /**
   * Every tenant the user belongs to, each with the names of the
   * roles they hold there. An empty list is a member with no role.
   */
  readonly [Name in `${Namespace}tenants`]: {
    readonly [tenantId: WireId]: readonly string[];
  };
} & {
  /** One of the tenants listed, to use when a request names none. */
  readonly [Name in `${Namespace}default_tenant`]?: WireId;
};

/** Reads Auth0's tokens, as `Auth0CallerClaims` says. */
export interface Auth0ClaimsMapping {
  readonly provider: 'auth0';
  /**
   * What the names of the caller's claims start with: an absolute
   * http or https URL in its normalised form, with no query or
   * fragment, ending in `/`. Its host can't be `auth0.com`,
   * `webtask.io`, `webtask.run` or a subdomain of one, which Auth0
   * keeps for itself. Nothing is ever fetched from it.
   */
  readonly namespace: string;
}

/** An issuer whose tokens are accepted. */
export interface TrustedIssuer {
  /**
   * The exact `iss` of its tokens, compared as written, trailing
   * slash and case included. An https URL, or in development and test
   * mode also an http URL whose host is a loopback IP address
   * (`127.0.0.0/8` or `[::1]`, and not the name `localhost`).
   */
  readonly issuer: string;
  /**
   * Where it publishes its signing keys as a JWK Set. On the issuer's
   * own origin (scheme, host and port), with no credentials in it,
   * and under the same rule for https as `issuer`.
   */
  readonly keysUrl: string;
  /** How its tokens say who the caller is. */
  readonly claims: Auth0ClaimsMapping;
}

/** What `createTokenCheck` takes. All but the test hooks is JSON. */
export interface TokenCheckSettings {
  /**
   * The service's one audience, a non-empty string. A token's `aud`
   * must be it, or a list that contains it, compared as written.
   */
  readonly audience: string;
  /** At least one, and none listed twice. */
  readonly trustedIssuers: readonly TrustedIssuer[];
  /**
   * Exactly `development` or `test` names that mode. Anything else,
   * another case or no value included, is production. The environment
   * is never read for it.
   */
  readonly mode?: string;
  /**
   * The time in milliseconds since the epoch, for tests. Default: the
   * system clock.
   */
  readonly now?: () => number;
  /**
   * The elapsed time in milliseconds since any fixed moment, for
   * tests. It never goes back. Default: `now` when that is given,
   * which then mustn't go back either, or else a clock that setting
   * the system clock doesn't change.
   */
  readonly elapsed?: () => number;
  /**
   * Fetches the issuers' keys, for tests. Default: the global
   * `fetch`.
   */
  readonly fetch?: typeof globalThis.fetch;
}

/**
 * All the token check reads of a request. A WHATWG `Headers` fits.
 * `get` takes a name in any case and gives `null` for a header that
 * isn't there, and the values joined with `, ` for one sent twice.
 */
export interface RequestHeaders {
  get(name: string): string | null;
}

/** Who a request speaks for, in the one tenant it runs in. */
export interface Caller {
  /** The internal user ID, never the provider's own subject. */
  readonly userId: WireId;
  readonly tenantId: WireId;
  /**
   * Every role name the token lists for this tenant, as written, in
   * the token's order, without repeats. Names the service's schema
   * doesn't declare are still here.
   */
  readonly roles: readonly string[];
  /**
   * Every scope the token grants, as written, in the token's order,
   * without repeats. None is implied by another.
   */
  readonly scopes: readonly string[];
}

/** A request that may run, as this caller. */
export interface Authenticated {
  readonly ok: true;
  readonly caller: Caller;
}

/** A request that may not run. */
export interface Refused {
  readonly ok: false;
  /**
   * - `unauthenticated`: there is no valid token, or it has no user.
   * - `notAllowed`: the token is valid, but lists no tenant, or not
   *   the one asked for, or marks a default it doesn't list.
   * - `badInput`: the token is valid, but the request names its
   *   tenant badly, or has to name one and doesn't.
   */
  readonly outcome: 'unauthenticated' | 'notAllowed' | 'badInput';
  /**
   * A sentence that is safe to send to the caller. It repeats nothing
   * from the token or the request. The wording may change.
   */
  readonly message: string;
  /**
   * There only when naming a tenant would cure the refusal: the
   * request names none, and the token lists several and marks no
   * default. Every tenant the token lists, in the token's order.
   */
  readonly tenants?: readonly WireId[];
}

/** What a token check found. */
export type AuthenticateResult = Authenticated | Refused;

/**
 * One service's token check. Both checks read only the
 * `Authorization` and `Tenant-Id` headers, through `get`, so they can
 * run before any of a request's body is read. Both are safe to call
 * concurrently, and neither remembers a caller between calls.
 *
 * **Which tokens are valid.** The token comes as `Bearer <token>` in
 * the `Authorization` header, the scheme in any case, and is one
 * signed JWT in compact form of at most 8192 characters. All of this
 * holds, or the result is `unauthenticated`:
 *
 * - `iss` is a trusted issuer, exactly as written.
 * - The signature is by a key that issuer publishes, named by the
 *   token's `kid`, using RS256, PS256, ES256, EdDSA or Ed25519. RSA
 *   keys have at least 2048 bits. Keys, or addresses of keys, in the
 *   token itself are ignored.
 * - `aud` is the service's audience, or a list that contains it.
 * - `exp` and `iat` are there, and `exp` is in the future. `exp` is
 *   at most 24 hours and 5 minutes ahead, and at most that long after
 *   `iat`. The 5 minutes are for clocks that disagree.
 * - `nbf`, when it's there, isn't in the future.
 *
 * **Who the caller is.** Read from a valid token's claims, in this
 * order. The first that applies is the result:
 *
 * 1. The user claim is missing or isn't a `WireId`:
 *    `unauthenticated`.
 * 2. No tenant is listed: `notAllowed`. A tenants claim that isn't a
 *    JSON object, or that has any key that isn't a `WireId`, lists
 *    none.
 * 3. The default claim is there and isn't a listed tenant:
 *    `notAllowed`.
 * 4. Otherwise the request's tenant is picked, as each check says.
 *
 * Roles that aren't a list count as none for that tenant, and an
 * entry in the list that isn't a string is dropped. A `scope` claim
 * that is missing or isn't a string grants no scope. None of these
 * makes a token invalid.
 *
 * **When keys are fetched.** An issuer's keys are fetched at most
 * once every 30 seconds, for whatever reason and whether or not it
 * worked, and calls that need the same fetch share it. They are
 * fetched when there are none yet, when they are 5 minutes old, and
 * when a token names a key that isn't among them. If that fetch
 * fails, the last keys keep working until they are 10 minutes old,
 * and no longer. So a withdrawn key stops working within 10 minutes,
 * whether or not the issuer can be reached. A fetch doesn't follow
 * redirects, and fails after 5 seconds, on any status but 200, on
 * more than 256 KiB, and on anything but a JWK Set. A token that is
 * refused whatever the keys are, for its issuer, its algorithm or a
 * missing `kid`, causes no fetch.
 *
 * The 30 seconds are elapsed time, which setting the system clock
 * doesn't change. A key's age counts from when its fetch began, and
 * is the elapsed time or the time the system clock shows, whichever
 * is longer. So setting the clock back never makes a key last longer
 * or causes a fetch, and time the machine spent suspended counts.
 * Setting it forward can make keys too old early. Until the 30
 * seconds allow another fetch, a call that needs them then throws
 * `IssuerKeysUnavailableError`. A token's own times are judged by the
 * system clock alone.
 *
 * Leaves to its callers: answering in each surface's own form,
 * reading no body before the check has passed, dropping the roles the
 * schema doesn't declare, and checking that the caller has the scope
 * and role an operation needs.
 */
export interface TokenCheck {
  /**
   * The caller a request's headers speak for. The tenant is the one
   * the `Tenant-Id` header names, or else the token's default, or
   * else the only one the token lists.
   *
   * The header's value is a `WireId`, with uppercase letters accepted
   * as their lowercase. One that isn't, an empty one or one sent
   * twice included, is `badInput`. A tenant the token doesn't list is
   * `notAllowed`. When no tenant is named, several are listed and
   * none is the default, the result is `badInput` with `tenants`.
   *
   * @throws {IssuerKeysUnavailableError} (by rejecting) When it can't
   * tell whether the token is good.
   */
  authenticate(headers: RequestHeaders): Promise<AuthenticateResult>;
  /**
   * The same check, for a request that names its tenant outside the
   * headers, such as in an MCP tool call's argument. The caller is in
   * `tenantId`, which takes the same form as the header's value.
   *
   * A `tenantId` or a `Tenant-Id` header in the wrong form is
   * `badInput`, and so is a header that names another tenant than
   * `tenantId`. A tenant the token doesn't list is `notAllowed`.
   *
   * @throws {IssuerKeysUnavailableError} (by rejecting) When it can't
   * tell whether the token is good.
   */
  authenticateInTenant(
    headers: RequestHeaders,
    tenantId: string,
  ): Promise<AuthenticateResult>;
  /** Each trusted issuer's `issuer`, in the settings' order. */
  readonly trustedIssuers: readonly string[];
}

/** Where `callerOrRefusal` logs. */
export interface FailureLogger {
  error(message: string, details?: Record<string, unknown>): void;
  warn(message: string, details?: Record<string, unknown>): void;
}

/** A check that failed, already logged. Answer an internal error. */
export interface CheckFailed {
  readonly ok: false;
  readonly outcome: 'internal';
}
