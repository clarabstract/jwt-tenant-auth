# jwt-tenant-auth

![AI-DECLARATION: auto](https://img.shields.io/badge/䷼%20AI--DECLARATION-auto-ede9fe?labelColor=ede9fe)

> **Status: vibecoded, not reviewed.** Written by Claude, an AI coding agent,
> in one unattended session from a brief; no human has read the code. It has
> unit tests that run real tokens through a real key fetch, but treat it as
> unaudited: this is the part whose failure lets anyone on the internet act
> as any caller in any tenant. Details in [AI-DECLARATION.md](AI-DECLARATION.md).

Turns a request's bearer token into the caller it speaks for: the internal
user ID, the one tenant the request runs in, the caller's roles there, and
the token's scopes. It verifies JWTs from a list of trusted issuers and
never issues tokens outside development and tests. It doesn't decide which
operations a role may call or which scope an operation needs; it hands the
token's roles and scopes on with the caller, as written.

It reads only a request's headers, so a surface can call it before it reads
any of the body or the query string.

## Usage

```ts
import { createTokenCheck } from 'jwt-tenant-auth';

const tokenCheck = createTokenCheck({
  audience: 'https://wishlist.example.org/mcp', // the service's MCP endpoint address
  trustedIssuers: [
    {
      issuer: 'https://example.eu.auth0.com/',
      keysUrl: 'https://example.eu.auth0.com/.well-known/jwks.json',
      claims: { provider: 'auth0', namespace: 'https://example.org/' },
    },
  ],
  // mode: 'development' | 'test', // anything else, or none, is production
});

const result = await tokenCheck.authenticate(request.headers); // anything with get(name)
if (result.ok) result.caller; // { userId, tenantId, roles, scopes }
else result.outcome; // 'unauthenticated' | 'badInput' | 'notAllowed', with a message safe to send
```

A caller also comes with `result.tenants`: every tenant the token lists, in
wire form and the token's order, so an MCP surface can offer a tenant
argument. The refusal for a token that lists several tenants, marks no
default and meets a request that names none carries the same `tenants`
list; no other refusal does, so a surface can tell that one (which a tenant
argument cures) apart.

`authenticateInTenant(headers, tenantId)` runs the same token check, then
gives the caller in `tenantId` if the token lists it: this is how an MCP
tool call's tenant argument moves the caller into another of its tenants.
If the request's `Tenant-Id` header is malformed or names a different
tenant, the result is `badInput`; a header naming the same tenant is fine.

Both reject (throw) only for the service's own faults, never for a bad
token, and a surface should report a throw as an internal error, distinct
from `unauthenticated`:

- `IssuerKeysUnavailableError` when a trusted issuer's keys can't be
  fetched, or a token names a key the cached keys don't have while it is
  too soon to fetch again (see [Key fetching](#key-fetching)). Retrying
  later can work.
- `ClaimsMapperError` when a custom claims mapper throws. Its message is
  fixed and it carries no cause, so nothing from the token or its payload
  reaches a log through it.

`callerOrRefusal(check, logger, context?)` is how every surface and the host
take a token check's result: it runs `check` (a call to `authenticate` or
`authenticateInTenant`) and resolves to the result itself when it is a
caller with its tenants or a refusal with a message, and to
`{ ok: false, outcome: 'internal' }` when the check threw or gave anything
else. Both of those are logged first, with `context` in the line; the
surface then only answers the outcome in its own form, the internal one as
an internal error.

```ts
const result = await callerOrRefusal(() => authenticate(headers), logger, { method, path });
if (result.ok) /* run as result.caller */;
else if (result.outcome === 'internal') /* a masked internal error */;
else /* refuse with result.outcome and result.message */;
```

`logAuthenticateFailure(logger, error, context?)`, which it uses, logs a
throw: at error with the cause, except
`IssuerKeysUnavailableError` (told by its name), which anyone can cause with
a forged token naming a trusted issuer. That one is logged at warn, with its
message and no stack, at most once every `ISSUER_KEYS_LOG_INTERVAL_MS`
(30 s) across the process; the next line counts the ones left out. `logger`
is anything with `error(message, details?)` and `warn(message, details?)`.

The `Authenticate` type is `TokenCheck['authenticate']`, the function each
surface takes.

## Settings

```ts
interface TokenCheckSettings {
  audience: string;                       // the one audience; aud must be it or a list containing it
  trustedIssuers: readonly {
    issuer: string;                       // exact iss value, compared as written; an https URL
    keysUrl: string;                      // the issuer's JWK Set, over https, on the issuer's own origin
    claims: { provider: 'auth0'; namespace: string } | ClaimsMapper;
  }[];
  mode?: string;                          // 'development' or 'test', exactly; else production
  now?: () => number;                     // ms since the epoch; for tests
  fetch?: typeof fetch;                   // for tests (a fake key server)
}
```

The settings are plain JSON when every issuer uses the built-in Auth0
mapping, so a host can pass them straight through from a service's
settings file. `createTokenCheck` throws a `TypeError` for settings that
can't work: no issuers, an issuer listed twice, an issuer or key URL not
allowed in the mode, a key URL on another origin (scheme, host, port) than its
issuer's, a malformed namespace, the old `tenantHeader` setting,
and so on.

### Modes

The caller passes the mode in; this package never reads `NODE_ENV` or any
other environment variable. `tokenCheck.mode` gives the resolved mode, and
`runModeOf(value)` resolves a value the same way.

- `'development'` and `'test'`, compared exactly (no case folding, no
  trimming, no prefixes), allow an issuer and key URL over plain http, but
  only to a loopback IP address (`127.0.0.0/8` or `[::1]`; not
  `localhost`, which is a name that could resolve elsewhere). That is how
  the local issuer gets on the trusted list.
- Any other value, or none, is production: issuers and key URLs must be
  https, so the local issuer can't be listed.

A `ClaimsMapper` is a function from the verified payload to
`{ userId, tenants, defaultTenant, scopes }` for a provider without a
built-in mapping. What it returns is validated exactly like the built-in
mapping's output, so a mapper can't hand on a malformed caller. A mapper
that throws makes `authenticate` throw `ClaimsMapperError`.

## The claims a token must carry

For `{ provider: 'auth0', namespace }` (the local issuer uses the same
mapping). `namespace` is an http(s) URL ending in `/`; with
`https://example.org/` the claim names are `https://example.org/user_id`
and so on.

| Claim | JSON type | Meaning |
| --- | --- | --- |
| `<namespace>user_id` | string | The internal user ID, wire form. Required. `sub` is never read. |
| `<namespace>tenants` | object | Each tenant ID (wire form) the user belongs to, mapped to an array of role names. Without it, or empty, the token lists no tenant. |
| `<namespace>default_tenant` | string | The tenant to run in when a request names none. Optional; must be a key of the tenants map. |
| `scope` | string | The standard space-separated scopes. Optional; none if absent. |
| `iss`, `aud`, `exp` | standard | Required. `nbf` is honoured if present. |

Example payload with namespace `https://example.org/`:

```json
{
  "iss": "https://example.eu.auth0.com/",
  "sub": "auth0|6650f0c2...",
  "aud": ["https://wishlist.example.org/mcp", "https://example.eu.auth0.com/userinfo"],
  "exp": 1798000000,
  "scope": "wishlist:read wishlist:write",
  "https://example.org/user_id": "01jdq8m2k4t9v6x3c5b7n0p2r4",
  "https://example.org/tenants": {
    "01jdq8m2k4t9v6x3c5b7n0p2r5": ["ADMIN", "MEMBER"],
    "01jdq8m2k4t9v6x3c5b7n0p2r6": ["MEMBER"]
  },
  "https://example.org/default_tenant": "01jdq8m2k4t9v6x3c5b7n0p2r5"
}
```

The claims are checked in this order, after the signature, issuer,
audience and lifetime:

1. No internal user ID (absent or not a lowercase wire-form ID):
   `unauthenticated`, whatever else the token holds.
2. A user but no tenant: `notAllowed`. A tenants claim that is empty, of
   any JSON type (missing, `null`, `{}`, `[]`), lists no tenant.
3. A tenants claim that isn't empty and isn't a JSON object, a tenant key
   that isn't a lowercase wire-form ID (`__proto__`, `constructor` and the
   like included), or more than 1000 tenants: `unauthenticated`.
4. A default tenant the token doesn't list (malformed ones included):
   `notAllowed`.
5. A `scope` that isn't a string of RFC 6749 scope tokens (at most 100):
   `unauthenticated`. This comes after steps 2 and 4, so a token with no
   tenant is `notAllowed` whatever its scope.

A tenant whose roles aren't given as a list has no roles; the token stays
valid.

Role names are handed on as written, whatever they look like: not a GraphQL
name, empty, odd characters, any number of them. None of them ever makes
the token invalid; dropping the ones a schema doesn't declare is the
runner's job. A non-string entry in a role list isn't a role name and is
dropped. Duplicate roles and scopes are dropped. Scopes are handed on
exactly as granted, with no case folding. The tenants map is held in a
`Map`, never a plain object.

## Which tokens are valid

- Only `Authorization: Bearer <token>` (scheme in any case). Cookies and
  the query string never carry a token. A header with anything but one
  compact JWS is refused.
- Allowed signature algorithms: **RS256, PS256, ES256, EdDSA, Ed25519**.
  Asymmetric only: `none` and every HMAC algorithm (`HS256` and so on) are
  refused before any key is looked at, so an issuer's public key can't be
  used as an HMAC secret. RS256 and PS256 need keys of 2048 bits or more
  (jose enforces this).
- The token must name its key (`kid`). Keys in the token header (`jwk`,
  `jku`, `x5u`) are ignored.
- The token's `iss` is looked up in the trusted list, exactly as written,
  *before* any key is fetched, and only that issuer's keys are tried. Keys
  are only ever fetched from the `keysUrl` of a listed issuer, and that
  URL must have the issuer's own origin (scheme, host and port), in every
  mode.
- `aud` must be the service's audience or a list containing it.
- `exp` is required, must be in the future, and must be at most a day
  (`MAX_EXPIRY_AHEAD_S`, 86 400 s) ahead. `nbf`, if present, must not be in
  the future. No clock tolerance.
- Verification uses [jose](https://github.com/panva/jose) 6.2.19 or a later 6.x (a caret range, so fixes arrive with `npm update`)
  (`jwtVerify`, `createLocalJWKSet`).

### Key fetching

This package fetches the keys itself rather than using jose's
`createRemoteJWKSet`, whose 30-second cooldown only starts after a
*successful* fetch: while an issuer is failing, every request with an
unknown key ID would try again. Here:

- At most one key fetch per issuer every 30 seconds
  (`KEY_FETCH_COOLDOWN_MS`), whatever the reason (first use, refresh,
  unknown key ID) and whether it worked. Requests that arrive together
  share one fetch.
- A key ID the cached set doesn't have triggers a refetch, within that
  limit. A token naming an unknown key before the limit allows another
  fetch throws `IssuerKeysUnavailableError` (the key may be new), also
  after a fetch that worked. Once the limit ends, the next such token
  fetches: found, it verifies normally; still not found, it is refused as
  `unauthenticated` and the limit starts again. A token whose unknown key
  is not in the keys fetched for that very request is refused as
  `unauthenticated`, since the key isn't new.
- Keys are fetched afresh on first use after 10 minutes
  (`KEYS_REFRESH_AFTER_MS`), so a key the issuer withdraws stops working.
- While an issuer can't be reached (any failed fetch: network error,
  non-200, junk), the keys last fetched keep working for up to an hour
  (`KEYS_DROPPED_AFTER_MS`) since they were fetched; after that the check
  throws `IssuerKeysUnavailableError`. A token whose key isn't among the
  last keys fetched also throws `IssuerKeysUnavailableError` while the last
  fetch failed, rather than being refused as `unauthenticated`.
- If a key set publishes several keys with the same key ID, each is tried
  and the token is refused only if none verifies it.
- Fetches don't follow redirects, time out after 5 s, and read at most
  256 KiB.

## Tenant selection

A request names its tenant only in the `Tenant-Id` header
(`TENANT_HEADER`), on every surface. Nothing else picks it: not
`X-Tenant-Id`, not a cookie, not the query string. The header is read by
WHATWG `Headers` rules, so its name is case-insensitive; its value may be
uppercase.

| Request | Token | Result |
| --- | --- | --- |
| any | no user ID | `unauthenticated` |
| any | user, but lists no tenant | `notAllowed` |
| any | marks a default it doesn't list | `notAllowed` |
| names a tenant | lists it | caller in that tenant |
| names a tenant | doesn't list it | `notAllowed` |
| header present but not a wire-form ID (including empty) | | `badInput` |
| names none | marks a default | caller in the default tenant |
| names none | lists exactly one tenant, no default | caller in that tenant |
| names none | lists several, no default | `badInput` |

The token is checked first: an invalid token is `unauthenticated` whatever
the tenant header says.

`authenticateInTenant(headers, tenantId)` follows the same rows, with
`tenantId` as the named tenant, plus: a `Tenant-Id` header naming another
tenant is `badInput`.

## The local token issuer (development and tests only)

```ts
import { startLocalIssuer } from 'jwt-tenant-auth/local-issuer';

const issuer = await startLocalIssuer({ mode: 'test' }); // ES256 by default
const tokenCheck = createTokenCheck({ mode: 'test', audience, trustedIssuers: [issuer.trustedIssuer] });
const token = await issuer.issueToken({ audience, userId, tenants: { [tenantId]: ['ADMIN'] }, defaultTenant: tenantId, scopes: ['read'] });
await issuer.rotateKey(); // publish a new key and sign with it
await issuer.close();
```

It makes a key pair each time it starts and serves its public keys and an
OpenID discovery document over HTTP on `127.0.0.1`, so a token check
pointed at it runs the same fetch and refetch path as against Auth0. It
starts only when its `mode` option is exactly `'development'` or `'test'`;
any other value, or none, refuses to start, and it never reads `NODE_ENV`.
A token check can list it only in those modes too, since it is plain http.
It lives behind its own export path, and nothing in the main entry point
imports it. `signToken(payload, header)` signs anything, for building
malformed tokens in tests; a `now` option sets the clock for `iat` and
`exp`.

## Tests

```
npm install
npm test        # build, type-check, unit tests
npm run test:unit
```

All tests are unit tests with no database. Most run real signed tokens
through the real key fetch against local issuers. The mode, lifetime,
audience and key-timing tests use an https issuer that exists only as a
fake `fetch`, with a clock the test moves, so nothing waits.

## Design notes

In the ideas vault (`C:\agents\ideas`): `framework/how-it-works/auth.md`,
sections "One function, each adapter's own hook" and "Tenant memberships in
the token".

The plan is `C:\agents\solutions\framework-runtime\spec\solution-spec.yaml`,
component `jwt-tenant-auth`.
