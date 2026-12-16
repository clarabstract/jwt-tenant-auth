# jwt-tenant-auth

![AI-DECLARATION: auto](https://img.shields.io/badge/䷼%20AI--DECLARATION-auto-ede9fe?labelColor=ede9fe)

> **Status: vibecoded, not reviewed.** Written by Claude, an AI coding agent,
> in unattended sessions from a brief; no human has read the code. It has
> unit tests that run real tokens through a real key fetch, but treat it as
> unaudited: this is the part whose failure lets anyone on the internet act
> as any caller in any tenant. Details in [AI-DECLARATION.md](AI-DECLARATION.md).

Turns a request's bearer token into the caller it speaks for: the internal
user ID, the one tenant the request runs in, the caller's roles there, and
the token's scopes. It verifies JWTs from a list of trusted issuers and
never issues tokens outside development and tests. It doesn't decide which
operations a role may call or which scope an operation needs; it hands the
token's roles and scopes on with the caller, as written. Needs Node 22.18
or later.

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
if (result.ok) result.caller; // { userId, tenantId, roles, scopes }, with result.tenants beside it
else if (result.outcome === 'tenantNotNamed') result.tenants; // the tenants to choose from
else result.outcome; // 'unauthenticated' | 'badInput' | 'notAllowed'; every refusal has a message safe to send
```

`result.tenants` is the IDs of every tenant the token lists, in its order,
in a frozen list and without the roles held there. It is for showing the
tenants or choosing one: an operation runs in `caller.tenantId` and no
other.

`tenantNotNamed` means that the token and its user are fine, and only the
tenant is missing: the request names none, the token marks no default, and
no single tenant can be taken as its only one. A surface whose requests can
name a tenant outside the headers, as an MCP tool call does in an argument,
may read on, offer `tenants` as the choices, and get the caller from
`authenticateInTenant` once one is named. Until then no operation runs, and
one that names no tenant is answered as bad input. Any other surface
answers bad input at once. Never pick from the list for whoever made the
request, even when it holds one tenant. No other refusal says anything of
the token's tenants.

`authenticateInTenant(headers, tenantId)` runs the same token check, then
gives the caller in `tenantId` if the token lists it: this is how an MCP
tool call's tenant argument moves the caller into another of its tenants.
If the request's `Tenant-Id` header is malformed or names a different
tenant, the result is `badInput`; a header naming the same tenant is fine.
The result is never `tenantNotNamed`.

Both reject only with `IssuerKeysUnavailableError`, for the service's own
faults, never for a bad token: a trusted issuer's keys can't be fetched, or
a token names a key the cached keys don't have while it is too soon to
fetch again (see [Key fetching](#key-fetching)). Retrying later can work. A
surface reports it as an internal error, not `unauthenticated`.

`callerOrRefusal(check, logger, context?)` is how every surface and the host
take a token check's result: it runs `check` (a call to `authenticate` or
`authenticateInTenant`) and resolves to the result itself when it is a
caller or a refusal with every field its type has, and to
`{ ok: false, outcome: 'internal' }` when the check threw or gave anything
else. Both of those are logged first, with `context` in the line; the
surface then only answers the outcome in its own form.

```ts
const result = await callerOrRefusal(() => tokenCheck.authenticate(headers), logger, { method, path });
if (result.ok) /* run as result.caller */;
else if (result.outcome === 'internal') /* a masked internal error */;
else if (result.outcome === 'tenantNotNamed') /* bad input, or read on for a tenant argument */;
else /* refuse with result.outcome and result.message */;
```

A throw is logged at error with the cause, except
`IssuerKeysUnavailableError`, which anyone can cause with a forged token
naming a trusted issuer. That one is logged at warn, with its message and no
stack, at most once every 30 seconds across the process; the next line's
`suppressed` count says how many were left out. `logger` is anything with
`error(message, details?)` and `warn(message, details?)`.

No token is ever logged: anything in the form of a signed JWT, and the
value after the word `Bearer`, is replaced by `[token]` in all the text in
the line, `context` and the names of its fields included. Text joined to a
JWT by letters, digits, `_`, `-` or dots goes with it. White space, quotes,
`:`, `=`, `+` and percent-encoded characters may stand between `Bearer` and
its value, and the value ends at white space, a quote or a comma. Where the
name of a field in `context` ends in `Bearer`, in any case, and the field
holds text, that text counts as following the word. Of `context`, strings,
numbers, bigints, booleans, `null`, `undefined`, arrays and plain objects
are logged, at most five levels deep, and an error by its name, message,
stack and causes. Anything else, such as a `Headers` or a `URL`, is logged
only as its `typeof`. Other secrets, such as a cookie, aren't recognised:
keep them out of `context`.

## Exports

From `jwt-tenant-auth`: `createTokenCheck`, `callerOrRefusal`,
`TENANT_HEADER` (`'Tenant-Id'`), `AUTH0_CLAIM_SUFFIXES` (the claim names
after the namespace: `user_id`, `tenants`, `default_tenant`),
`IssuerKeysUnavailableError`, and the types `TokenCheck`,
`TokenCheckSettings`, `TrustedIssuer`, `Auth0ClaimsMapping`,
`Auth0CallerClaims`, `RequestHeaders`, `AuthenticateResult`,
`Authenticated`, `Caller`, `TenantNotNamed`, `Refused`, `CheckFailed`,
`FailureLogger`, `WireId`.

From `jwt-tenant-auth/local-issuer`: `startLocalIssuer` and the types
`LocalIssuerOptions`, `LocalTokenRequest`, `LocalIssuer`.

`Auth0CallerClaims<Namespace>` is the type for whatever writes the claims
into an access token. Together they take at most 4096 bytes: the UTF-8
length of one JSON object holding them and nothing else, with no spaces
between its parts. That keeps the signed token within the 8192 characters
a token check accepts.

## Settings

```ts
interface TokenCheckSettings {
  audience: string;                       // the one audience; aud must be it or a list containing it
  trustedIssuers: readonly {
    issuer: string;                       // exact iss value, compared as written; an https URL
    keysUrl: string;                      // the issuer's JWK Set, over https, on the issuer's own origin
    claims: { provider: 'auth0'; namespace: string };
  }[];
  mode?: string;                          // 'development' or 'test', exactly; else production
  now?: () => number;                     // the system clock, ms since the epoch; for tests
  elapsed?: () => number;                 // ms since any fixed moment, never going back; for tests
  fetch?: typeof fetch;                   // for tests (a fake key server)
}
```

The settings are plain JSON apart from the three test hooks, so a host can
pass them straight through from a service's settings file. `elapsed`
defaults to `now` when that is given, which then mustn't go back either, or
else to a clock that setting the system clock doesn't change.
`createTokenCheck` throws a `TypeError` for settings that can't work: no
audience, no issuers, an issuer listed twice, an issuer or key URL not
allowed in the mode, a key URL on another origin (scheme, host, port) than
its issuer's or with credentials in it, a malformed namespace, and so on.
A `namespace` is an http(s) URL in its normalised form, ending in `/`, with
no query or fragment, not on `auth0.com`, `webtask.io` or `webtask.run` or
a subdomain of one.

### Modes

The caller passes the mode in; this package never reads the environment.

- `'development'` and `'test'`, compared exactly (no case folding, no
  trimming, no prefixes), allow an issuer and key URL over plain http, but
  only to a loopback IP address (`127.0.0.0/8` or `[::1]`; not
  `localhost`, which is a name that could resolve elsewhere). That is how
  the local issuer gets on the trusted list.
- Any other value, or none, is production: issuers and key URLs must be
  https, so the local issuer can't be listed.

## The claims a token must carry

For `{ provider: 'auth0', namespace }` (the local issuer uses the same
mapping). With `https://example.org/` the claim names are
`https://example.org/user_id` and so on, compared exactly, case included.

| Claim | JSON type | Meaning |
| --- | --- | --- |
| `<namespace>user_id` | string | The internal user ID, wire form. Required. `sub` is never read. |
| `<namespace>tenants` | object | Each tenant ID (wire form) the user belongs to, mapped to an array of role names. If it isn't an object, or any key isn't an ID, the token lists no tenant. |
| `<namespace>default_tenant` | string | The tenant to run in when a request names none. Optional; must be a key of the tenants map. |
| `scope` | string | The standard space-separated scopes. If missing or not a string, no scope is granted. |
| `iss`, `aud`, `exp`, `iat` | standard | Required. `nbf` is honoured if present. |

Example payload with namespace `https://example.org/`:

```json
{
  "iss": "https://example.eu.auth0.com/",
  "sub": "auth0|6650f0c2...",
  "aud": ["https://wishlist.example.org/mcp", "https://example.eu.auth0.com/userinfo"],
  "iat": 1797913600,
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

An ID, in a claim or in a request, has its letters `A` to `Z` made
lowercase before it is compared, looked up or handed on, so every ID in a
result is in lowercase wire form. No other character is changed or read as
another.

The claims are checked in this order, after the signature, issuer,
audience and lifetime:

1. No internal user ID (absent or malformed): `unauthenticated`, whatever
   else the token holds.
2. A user but no tenant: `notAllowed`. A tenants claim that is empty, isn't
   a JSON object, or has any malformed key (`__proto__`, `constructor` and
   the like included) lists no tenant. When two keys are the same ID in
   different case, neither counts, and what is left is never taken as the
   token's only tenant.
3. A default tenant the token doesn't list (malformed ones included):
   `notAllowed`.

A tenant whose roles aren't given as a list has no roles, and a `scope`
that is missing or not a string grants no scope; neither makes the token
invalid. Role names and scopes are handed on as written, whatever they look
like (not a GraphQL name, empty, odd characters, no case folding) and in
any number. None of them ever makes the token invalid; dropping the roles
a schema doesn't declare is the runner's job. A non-string entry in a role
list is dropped, and so are duplicate roles and scopes. The tenants map is
held in a `Map`, never a plain object.

## Which tokens are valid

- Only `Authorization: Bearer <token>` (scheme in any case). Cookies and
  the query string never carry a token. A header with anything but one
  compact JWS of at most 8192 characters is refused.
- Allowed signature algorithms: **RS256, PS256, ES256, EdDSA, Ed25519**.
  Asymmetric only: `none` and every HMAC algorithm (`HS256` and so on) are
  refused before any key is looked at, so an issuer's public key can't be
  used as an HMAC secret. RS256 and PS256 need keys of 2048 bits or more
  (jose enforces this).
- The token must name its key (`kid`). `jwk`, `jku` and `x5u` are ignored.
- The token's `iss` is looked up in the trusted list, exactly as written,
  *before* any key is fetched, and only that issuer's keys are tried. Keys
  are only ever fetched from the `keysUrl` of a listed issuer, and that
  URL must have the issuer's own origin (scheme, host and port), in every
  mode.
- `aud` must be the service's audience or a list containing it.
- `exp` and `iat` are required. `exp` must be in the future, at most 24
  hours and 5 minutes ahead, and at most that long after `iat`; the 5
  minutes keep an issuer's 24-hour tokens valid when this service's clock
  runs a little behind. `nbf`, if present, must not be in the future.
  There is no other clock tolerance. These times are judged by the system
  clock once the keys are there, so a token that expires while its issuer's
  keys are being fetched is refused. A token whose `nbf` passes while the
  keys are being fetched may still be refused; the next try works.
- Verification uses [jose](https://github.com/panva/jose) 6.2.19 or a later 6.x (a caret range, so fixes arrive with `npm update`)
  (`jwtVerify`, `createLocalJWKSet`).

### Key fetching

This package fetches the keys itself rather than using jose's
`createRemoteJWKSet`, whose 30-second cooldown only starts after a
*successful* fetch, so a failing issuer would be tried on every request
with an unknown key ID. Here:

- At most one key fetch per issuer every 30 seconds, whatever the reason
  (first use, refresh, unknown key ID) and whether it worked. Requests
  that arrive together share one fetch. The 30 seconds are elapsed time,
  which setting the system clock doesn't change.
- A key ID the cached set doesn't have triggers a refetch, within that
  limit. A token naming an unknown key before the limit allows another
  fetch throws `IssuerKeysUnavailableError` (the key may be new), also
  after a fetch that worked. Once the limit ends, the next such token
  fetches: found, it verifies normally; still not found, it is refused as
  `unauthenticated` and the limit starts again. A token whose unknown key
  is not in the keys fetched for that very request is refused as
  `unauthenticated`, since the key isn't new. If the request only joined a
  fetch already running, it throws `IssuerKeysUnavailableError` instead: the
  key may have been published since the issuer answered.
- A token naming a published key ID with an algorithm that key isn't for
  is refused as `unauthenticated`: its key isn't new, so it triggers no
  refetch.
- Keys are fetched again on first use at 5 minutes old, and are never used
  from 10 minutes old, whether or not the issuer can be reached, so a key
  the issuer withdraws stops working within 10 minutes. A key's age counts
  from when its fetch began, and is the elapsed time or the time the system
  clock shows, whichever is longer. So setting the clock back never makes a
  key last longer or causes a fetch, and time the machine spent suspended
  counts. Setting it forward can make keys too old early; until the 30
  seconds allow another fetch, a request that needs them then throws
  `IssuerKeysUnavailableError`.
- While an issuer can't be reached (any failed fetch: network error,
  non-200, junk), the keys last fetched keep working until they are 10
  minutes old; after that the check throws `IssuerKeysUnavailableError`. A
  token whose key isn't among the last keys fetched also throws it while
  the last fetch failed, rather than being refused as `unauthenticated`.
- If a key set publishes several keys with the same key ID, each is tried
  and the token is refused only if none verifies it.
- Fetches don't follow redirects, time out after 5 s, read at most 256 KiB.

## Tenant selection

A request names its tenant only in the `Tenant-Id` header
(`TENANT_HEADER`), on every surface. Nothing else picks it: not
`X-Tenant-Id`, not a cookie, not the query string. Its name is
case-insensitive; its value may be uppercase.

| Request | Token | Result |
| --- | --- | --- |
| any | no user ID | `unauthenticated` |
| any | user, but lists no tenant | `notAllowed` |
| any | marks a default it doesn't list | `notAllowed` |
| names a tenant | lists it | caller in that tenant |
| names a tenant | doesn't list it | `notAllowed` |
| header present but not a wire-form ID (including empty or sent twice) | | `badInput` |
| names none | marks a default | caller in the default tenant |
| names none | lists exactly one tenant, no default | caller in that tenant |
| names none | lists several, or one after another was left out for being listed twice in different case; no default | `tenantNotNamed`, with `tenants` |

The token is checked first: an invalid token is `unauthenticated` whatever
the tenant header says.

## The local token issuer (development and tests only)

```ts
import { startLocalIssuer } from 'jwt-tenant-auth/local-issuer';

const issuer = await startLocalIssuer({ mode: 'test' }); // port: any free one by default
const tokenCheck = createTokenCheck({ mode: 'test', audience, trustedIssuers: [issuer.trustedIssuer] });
const token = await issuer.issueToken({ audience, userId, tenants: { [tenantId]: ['ADMIN'] }, defaultTenant: tenantId, scopes: ['read'] });
await issuer.rotateKey(); // publish a new key and sign with it
await issuer.close();
```

It makes an ES256 key pair each time it starts and serves its public keys,
and nothing else, over HTTP on `127.0.0.1`, so a token check pointed at it
runs the same fetch and refetch path as against Auth0. Tokens come only
from `issueToken`. It starts only when its `mode` option is exactly
`'development'` or `'test'`; any other value, or none, refuses to start,
and it never reads `NODE_ENV`. A token check can list it only in those
modes too, since it is plain http. Nothing in the main entry point imports
it. A token check that already has its keys may accept its tokens for up to
10 minutes after the issuer closes or restarts.

The 30-second fetch limit applies to local keys too, so a test that rotates
keys moves the token check's `now` hook forward, and `elapsed` follows it:

```ts
let clock = Date.now();
const tokenCheck = createTokenCheck({ mode: 'test', audience, trustedIssuers: [issuer.trustedIssuer], now: () => clock });
await tokenCheck.authenticate(headersWith(token)); // fetches the keys
await issuer.rotateKey();
clock += 31_000; // past the limit, so the new key can be fetched
await tokenCheck.authenticate(headersWith(await issuer.issueToken(request)));
```

## Tests

```
npm install
npm test        # build, type-check, unit tests
npm run test:unit
```

All tests are unit tests with no database. Most run real signed tokens
through the real key fetch against local issuers. The mode, lifetime,
audience and key-timing tests use an https issuer that exists only as a
fake `fetch`, with a clock the test moves, so nothing waits but the test of
the 5-second fetch timeout.
