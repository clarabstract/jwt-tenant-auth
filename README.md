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
token's roles and scopes on with the caller.

## Usage

```ts
import { createTokenCheck } from 'jwt-tenant-auth';

const tokenCheck = createTokenCheck({
  audience: 'https://wishlist.example.org',
  trustedIssuers: [
    {
      issuer: 'https://example.eu.auth0.com/',
      keysUrl: 'https://example.eu.auth0.com/.well-known/jwks.json',
      claims: { provider: 'auth0', namespace: 'https://example.org/' },
    },
  ],
  // tenantHeader: 'X-Tenant-Id', // the default
});

const result = await tokenCheck.authenticate(request.headers); // anything with get(name)
if (result.ok) result.caller; // { userId, tenantId, roles, scopes }
else result.outcome; // 'unauthenticated' | 'badInput' | 'notAllowed', with a message safe to send
```

`authenticateInTenant(headers, tenantId)` runs the same token check, then
gives the caller in `tenantId` if the token lists it (for a tool call that
names its tenant). It ignores the tenant header.

Both reject (throw) only for the service's own faults, such as a trusted
issuer's keys that can't be fetched (`IssuerKeysUnavailableError`), never
for a bad token. A surface should report a throw as an internal error.

## Settings

```ts
interface TokenCheckSettings {
  audience: string;                       // must appear in the token's aud
  trustedIssuers: readonly {
    issuer: string;                       // exact iss value, compared as a string
    keysUrl: string;                      // the issuer's JWK Set; https, or http on loopback only
    claims: { provider: 'auth0'; namespace: string } | ClaimsMapper;
  }[];
  tenantHeader?: string;                  // default 'X-Tenant-Id'
}
```

The settings are plain JSON when every issuer uses the built-in Auth0
mapping, so a host can pass them straight through from a service's
settings file. `createTokenCheck` throws a `TypeError` for settings that
can't work: no issuers, an issuer listed twice, a key URL over plain http
to anything but loopback, a malformed namespace, and so on.

A `ClaimsMapper` is a function from the verified payload to
`{ userId, tenants, defaultTenant, scopes }` for a provider without a
built-in mapping. What it returns is validated exactly like the built-in
mapping's output, so a mapper can't hand on a malformed caller.

## The claims a token must carry

For `{ provider: 'auth0', namespace }` (the local issuer uses the same
mapping). `namespace` is an http(s) URL ending in `/`; with
`https://example.org/` the claim names are `https://example.org/user_id`
and so on.

| Claim | JSON type | Meaning |
| --- | --- | --- |
| `<namespace>user_id` | string | The internal user ID, wire form. Required. `sub` is never read. |
| `<namespace>tenants` | object | Each tenant ID (wire form) the user belongs to, mapped to an array of role names. Required; may be `{}`. |
| `<namespace>default_tenant` | string | The tenant to run in when a request names none. Optional; must be a key of the tenants map. |
| `scope` | string | The standard space-separated scopes. Optional; none if absent. |
| `iss`, `aud`, `exp` | standard | Required. `nbf` is honoured if present. |

Example payload with namespace `https://example.org/`:

```json
{
  "iss": "https://example.eu.auth0.com/",
  "sub": "auth0|6650f0c2...",
  "aud": ["https://wishlist.example.org", "https://example.eu.auth0.com/userinfo"],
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

Rules, each of which refuses the whole token as unauthenticated when broken:

- IDs in claims are lowercase wire form: 26 Crockford base32 characters,
  first character `0`-`7`. Uppercase is refused in a token (it is accepted
  in the tenant header).
- Role names are GraphQL names (`[_A-Za-z][_0-9A-Za-z]*`), at most 100 per
  tenant; at most 1000 tenants. Duplicates are dropped.
- Scopes are RFC 6749 scope tokens, at most 100.
- `__proto__`, `constructor` and every other non-ID key in the tenants map
  refuse the token; the map is held in a `Map`, never a plain object.

## Which tokens are valid

- Only `Authorization: Bearer <token>` (scheme in any case). Cookies are
  never read. A header with anything but one compact JWS is refused.
- Allowed signature algorithms: **RS256, PS256, ES256, EdDSA, Ed25519**.
  Asymmetric only: `none` and every HMAC algorithm (`HS256` and so on) are
  refused before any key is looked at, so an issuer's public key can't be
  used as an HMAC secret. RS256 and PS256 need keys of 2048 bits or more
  (jose enforces this).
- The token must name its key (`kid`). Keys in the token header (`jwk`,
  `jku`, `x5u`) are ignored.
- The token's `iss` is looked up in the trusted list *before* any key is
  fetched, and only that issuer's keys are tried. Keys are only ever fetched
  from the `keysUrl` of a listed issuer.
- `aud` must contain the service's audience; `exp` is required and must be
  in the future; `nbf`, if present, must not be. No clock tolerance.
- Verification uses [jose](https://github.com/panva/jose) 6.2.19 or a later 6.x (a caret range, so fixes arrive with `npm update`)
  (`jwtVerify`, `createLocalJWKSet`).

### Key fetching

This package fetches the keys itself rather than using jose's
`createRemoteJWKSet`, whose 30-second cooldown only starts after a
*successful* fetch: while an issuer is failing, every request with an
unknown key ID would try again. Here:

- At most one key fetch per issuer every 30 seconds, whatever the reason
  (first use, refresh, unknown key ID) and whether it worked. Requests that
  arrive together share one fetch.
- A key ID the cached set doesn't have triggers a refetch, within that
  limit; after it the token is refused.
- Keys are refreshed on first use after 10 minutes. If the refresh fails,
  the old keys stay in use for up to an hour, then the check throws.
- Fetches don't follow redirects, time out after 5 s, and read at most
  256 KiB.

## Tenant selection

| Request | Token | Result |
| --- | --- | --- |
| names a tenant (header, uppercase accepted) | lists it | caller in that tenant |
| names a tenant | doesn't list it | `notAllowed` |
| header present but not a wire-form ID (including empty) | | `badInput` |
| names none | marks a default | caller in the default tenant |
| names none | lists exactly one tenant, no default | caller in that tenant |
| names none | lists several, no default | `badInput` |
| names none | lists none | `notAllowed` |

The token is checked first: an invalid token is `unauthenticated` whatever
the tenant header says.

## The local token issuer (development and tests only)

```ts
import { startLocalIssuer } from 'jwt-tenant-auth/local-issuer';

const issuer = await startLocalIssuer(); // ES256 by default
const tokenCheck = createTokenCheck({ audience, trustedIssuers: [issuer.trustedIssuer] });
const token = await issuer.issueToken({ audience, userId, tenants: { [tenantId]: ['ADMIN'] }, defaultTenant: tenantId, scopes: ['read'] });
await issuer.rotateKey(); // publish a new key and sign with it
await issuer.close();
```

It makes a key pair and serves its public keys and an OpenID discovery
document over HTTP on `127.0.0.1`, so a token check pointed at it runs the
same fetch and refetch path as against Auth0. It refuses to start when
`NODE_ENV` is `production`, it lives behind its own export path, and
nothing in the main entry point imports it. `signToken(payload, header)`
signs anything, for building malformed tokens in tests.

## Tests

```
npm install
npm test        # build, type-check, unit tests
npm run test:unit
```

All tests are unit tests with no database. Most run real signed tokens
through the real key fetch against local issuers; the cooldown tests mock
`Date` instead of waiting.

## Design notes

In the ideas vault (`C:\agents\ideas`): `framework/how-it-works/auth.md`,
sections "One function, each adapter's own hook" and "Tenant memberships in
the token".

The plan is `C:\agents\solutions\framework-runtime\spec\solution-spec.yaml`,
component `jwt-tenant-auth`.
