import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, createPublicKey } from 'node:crypto';
import { createTokenCheck, IssuerKeysUnavailableError, type AuthenticateResult, type TokenCheck } from '../../src/index.ts';
import { claimsReaderFor } from '../../src/claims.ts';
import type { LocalTokenRequest } from '../../src/local-issuer.ts';
import { base64url, bearer, headers, rawToken, wireId } from '../support/helpers.ts';
import { startSigningIssuer, type SigningIssuer } from '../support/signing-issuer.ts';

const AUDIENCE = 'https://wishlist.example.test';

let a: SigningIssuer; // trusted, RS256 like Auth0
let b: SigningIssuer; // trusted, ES256, different namespace
let c: SigningIssuer; // not trusted

before(async () => {
  a = await startSigningIssuer({ algorithm: 'RS256', namespace: 'https://a.example.test/claims/' });
  b = await startSigningIssuer({ algorithm: 'ES256' });
  c = await startSigningIssuer({ algorithm: 'RS256', namespace: 'https://a.example.test/claims/' });
});

after(async () => {
  await Promise.all([a.close(), b.close(), c.close()]);
});

function newCheck(): TokenCheck {
  return createTokenCheck({ mode: 'test', audience: AUDIENCE, trustedIssuers: [a.trustedIssuer, b.trustedIssuer] });
}

const user = wireId();
const home = wireId();
const work = wireId();

function request(overrides: Partial<LocalTokenRequest> = {}): LocalTokenRequest {
  return {
    audience: AUDIENCE,
    userId: user,
    tenants: { [home]: ['ADMIN', 'MEMBER'], [work]: ['MEMBER'] },
    defaultTenant: home,
    scopes: ['wishlist:read', 'wishlist:write'],
    ...overrides,
  };
}

/** A payload with every claim a valid token from `issuer` needs. */
function validPayload(issuer: SigningIssuer, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: issuer.issuer,
    sub: 'auth0|abc',
    aud: AUDIENCE,
    iat: now,
    exp: now + 300,
    scope: 'wishlist:read',
    [`${issuer.namespace}user_id`]: user,
    [`${issuer.namespace}tenants`]: { [home]: ['MEMBER'] },
    ...overrides,
  };
}

function assertRefused(result: AuthenticateResult, outcome: string, message?: RegExp): void {
  assert.equal(result.ok, false, `expected ${outcome}, got a caller`);
  if (result.ok) return;
  assert.equal(result.outcome, outcome, result.message);
  if (message) assert.match(result.message, message);
}

function assertCaller(result: AuthenticateResult): asserts result is Extract<AuthenticateResult, { ok: true }> {
  assert.equal(result.ok, true, result.ok ? '' : `${result.outcome}: ${result.message}`);
}

describe('a valid token', () => {
  it('gives the caller from the namespaced claims, never from sub', async () => {
    const token = await a.issueToken(request({ claims: { sub: wireId() } }));
    const result = await newCheck().authenticate(bearer(token));
    assertCaller(result);
    assert.deepEqual(result.caller, {
      userId: user,
      tenantId: home,
      roles: ['ADMIN', 'MEMBER'],
      scopes: ['wishlist:read', 'wishlist:write'],
    });
    assert.ok(Object.isFrozen(result.caller));
    assert.ok(Object.isFrozen(result.caller.roles));
    assert.ok(Object.isFrozen(result.caller.scopes));
  });

  it('works for each trusted issuer, each with its own claim namespace', async () => {
    const check = newCheck();
    assertCaller(await check.authenticate(bearer(await a.issueToken(request()))));
    assertCaller(await check.authenticate(bearer(await b.issueToken(request()))));
  });

  it('accepts an aud array that contains the audience, as Auth0 sends', async () => {
    const token = await a.issueToken(request({ audience: [AUDIENCE, 'https://a.example.test/userinfo'] }));
    assertCaller(await newCheck().authenticate(bearer(token)));
  });

  it('accepts the scheme in any case', async () => {
    const token = await a.issueToken(request());
    assertCaller(await newCheck().authenticate(headers({ authorization: `bearer ${token}` })));
  });

  it('has no scopes when the token has no scope claim', async () => {
    const token = await a.issueToken(request({ claims: { scope: undefined } }));
    const result = await newCheck().authenticate(bearer(token));
    assertCaller(result);
    assert.deepEqual(result.caller.scopes, []);
  });

  it('lists the trusted issuers', () => {
    assert.deepEqual(newCheck().trustedIssuers, [a.issuer, b.issuer]);
    assert.ok(Object.isFrozen(newCheck().trustedIssuers));
  });
});

describe('the Authorization header', () => {
  const malformed: Record<string, string> = {
    'another scheme': 'Basic dXNlcjpwYXNz',
    'no token': 'Bearer',
    'no token after the space': 'Bearer ',
    'two segments': 'Bearer abc.def',
    'five segments (an encrypted token)': 'Bearer a.b.c.d.e',
    'an empty signature': 'Bearer abc.def.',
    'characters outside base64url': 'Bearer ab+c.de/f.gh=',
    'two tokens': 'Bearer a.b.c, Bearer d.e.f',
    'a token with no scheme': 'a.b.c',
  };
  for (const [name, value] of Object.entries(malformed)) {
    it(`refuses ${name} as unauthenticated`, async () => {
      assertRefused(await newCheck().authenticate(headers({ authorization: value })), 'unauthenticated', /bearer token/);
    });
  }

  it('refuses a request with no Authorization header', async () => {
    assertRefused(await newCheck().authenticate(headers({})), 'unauthenticated', /required/);
  });

  it('refuses a valid token sent only in a cookie, and fetches no keys', async () => {
    const token = await a.issueToken(request());
    const check = newCheck();
    const before = a.keyFetches;
    for (const cookie of [`access_token=${token}`, `Authorization=Bearer ${token}`, token]) {
      assertRefused(await check.authenticate(headers({ cookie })), 'unauthenticated');
    }
    assert.equal(a.keyFetches, before);
  });

  it('takes a token of 8192 characters and refuses one of 8193', async () => {
    const check = newCheck();
    // Padding in the payload moves the length by 1 or 2 characters at a time, and padding in the header covers the gaps.
    const unpadded = (await a.signToken(validPayload(a, { pad: '' }), { pad: '' })).length;
    const ofLength = async (length: number): Promise<string> => {
      const about = Math.floor((length - unpadded) * 0.75);
      for (let i = 0; i < 24; i++) {
        const token = await a.signToken(validPayload(a, { pad: 'x'.repeat(about - 4 + Math.floor(i / 3)) }), { pad: 'x'.repeat(i % 3) });
        if (token.length === length) return token;
      }
      throw new Error('no padding gives that length');
    };
    const atCap = await ofLength(8192);
    assertCaller(await check.authenticate(bearer(atCap)));
    // Further spaces before the token don't count towards it.
    assertCaller(await check.authenticate(headers({ authorization: `Bearer      ${atCap}` })));
    assertRefused(await check.authenticate(bearer(await ofLength(8193))), 'unauthenticated');
  });

  it('never repeats token content or key detail in the message', async () => {
    const token = await c.issueToken(request());
    const result = await newCheck().authenticate(bearer(token));
    assertRefused(result, 'unauthenticated');
    if (!result.ok) {
      assert.ok(!result.message.includes(token.slice(0, 20)));
      assert.ok(!result.message.includes(c.currentKeyId));
      assert.ok(!result.message.includes(c.issuer));
    }
  });
});

describe('the issuer', () => {
  it('refuses a token from an unlisted issuer without fetching its keys', async () => {
    const token = await c.issueToken(request());
    const before = c.keyFetches;
    assertRefused(await newCheck().authenticate(bearer(token)), 'unauthenticated');
    assert.equal(c.keyFetches, before, 'no key fetch went to the unlisted issuer');
  });

  it('refuses an unlisted issuer whose URL differs from a listed one only by a trailing slash', async () => {
    const token = await a.signToken(validPayload(a, { iss: a.issuer.slice(0, -1) }));
    assertRefused(await newCheck().authenticate(bearer(token)), 'unauthenticated');
  });

  it('refuses a token with no iss, or a non-string iss', async () => {
    const check = newCheck();
    assertRefused(await check.authenticate(bearer(await a.signToken(validPayload(a, { iss: undefined })))), 'unauthenticated');
    assertRefused(await check.authenticate(bearer(await a.signToken(validPayload(a, { iss: [a.issuer] })))), 'unauthenticated');
  });

  it("refuses a token signed with trusted issuer A's key that claims trusted issuer B", async () => {
    const forged = await a.signToken(validPayload(b, { iss: b.issuer }));
    assertRefused(await newCheck().authenticate(bearer(forged)), 'unauthenticated');
    // Same, with B's key ID in the header so B's key set is consulted for that ID.
    const withBKid = await a.signToken(validPayload(b, { iss: b.issuer }), { alg: 'RS256', kid: b.currentKeyId });
    assertRefused(await newCheck().authenticate(bearer(withBKid)), 'unauthenticated');
  });

  it('ignores keys and key URLs carried in the token header', async () => {
    const response = await fetch(c.keysUrl);
    const { keys } = (await response.json()) as { keys: Array<Record<string, unknown>> };
    const before = c.keyFetches;
    const token = await c.signToken(validPayload(a), { jwk: keys[0], jku: c.keysUrl, x5u: c.keysUrl });
    assertRefused(await newCheck().authenticate(bearer(token)), 'unauthenticated');
    assert.equal(c.keyFetches, before, 'the jku in the header was not fetched');
  });

  it("refuses a token from an untrusted issuer that claims a trusted issuer, even reusing that issuer's key ID", async () => {
    const check = newCheck();
    const claimsA = validPayload(a);
    assertRefused(await check.authenticate(bearer(await c.signToken(claimsA))), 'unauthenticated');
    assertRefused(await check.authenticate(bearer(await c.signToken(claimsA, { kid: a.currentKeyId }))), 'unauthenticated');
  });
});

describe('the audience and the token lifetime', () => {
  it('refuses a token for another audience', async () => {
    const token = await a.issueToken(request({ audience: 'https://other-service.example.test' }));
    assertRefused(await newCheck().authenticate(bearer(token)), 'unauthenticated');
  });

  it('refuses a token with no aud', async () => {
    assertRefused(await newCheck().authenticate(bearer(await a.signToken(validPayload(a, { aud: undefined })))), 'unauthenticated');
  });

  it('refuses an expired token, and a token that expires this second', async () => {
    const check = newCheck();
    const now = Math.floor(Date.now() / 1000);
    assertRefused(await check.authenticate(bearer(await a.signToken(validPayload(a, { exp: now - 60 })))), 'unauthenticated', /expired/);
    assertRefused(await check.authenticate(bearer(await a.signToken(validPayload(a, { exp: now })))), 'unauthenticated', /expired/);
  });

  it('refuses a token that is not valid yet', async () => {
    const nbf = Math.floor(Date.now() / 1000) + 60;
    assertRefused(await newCheck().authenticate(bearer(await a.signToken(validPayload(a, { nbf })))), 'unauthenticated');
  });

  it('refuses a token with no expiry', async () => {
    const payload = validPayload(a);
    delete payload.exp;
    assertRefused(await newCheck().authenticate(bearer(await a.signToken(payload))), 'unauthenticated');
  });

  it('refuses an expiry or an issue time that is not a number', async () => {
    const check = newCheck();
    for (const time of ['9999999999', null, true, [9999999999]]) {
      assertRefused(await check.authenticate(bearer(await a.signToken(validPayload(a, { exp: time })))), 'unauthenticated', /not valid/);
      assertRefused(await check.authenticate(bearer(await a.signToken(validPayload(a, { iat: time })))), 'unauthenticated', /not valid/);
    }
  });
});

describe('the signature and algorithm', () => {
  it('refuses a token whose signature was changed', async () => {
    const token = await a.issueToken(request());
    const [h, p, s] = token.split('.') as [string, string, string];
    const flipped = s.slice(0, 10) + (s[10] === 'A' ? 'B' : 'A') + s.slice(11);
    assertRefused(await newCheck().authenticate(bearer(`${h}.${p}.${flipped}`)), 'unauthenticated');
  });

  it('refuses a token whose payload was changed after signing', async () => {
    const token = await a.issueToken(request({ tenants: { [home]: ['MEMBER'] } }));
    const [h, , s] = token.split('.') as [string, string, string];
    const payload = validPayload(a, { [`${a.namespace}tenants`]: { [home]: ['ADMIN'] } });
    assertRefused(await newCheck().authenticate(bearer(`${h}.${base64url(JSON.stringify(payload))}.${s}`)), 'unauthenticated');
  });

  it('refuses alg "none", with or without a signature, before fetching any key', async () => {
    const check = newCheck();
    const before = a.keyFetches;
    for (const alg of ['none', 'None', 'NONE']) {
      const unsigned = rawToken({ alg, typ: 'JWT', kid: a.currentKeyId }, validPayload(a), '');
      assertRefused(await check.authenticate(headers({ authorization: `Bearer ${unsigned}` })), 'unauthenticated');
      const junk = rawToken({ alg, typ: 'JWT', kid: a.currentKeyId }, validPayload(a));
      assertRefused(await check.authenticate(bearer(junk)), 'unauthenticated');
    }
    assert.equal(a.keyFetches, before);
  });

  it("refuses an HMAC token keyed with the issuer's public key, before fetching any key", async () => {
    // The classic key-confusion attack: an RS256 public key used as an HS256 secret.
    const response = await fetch(a.keysUrl);
    const { keys } = (await response.json()) as { keys: Array<Record<string, string>> };
    const jwk = keys.find((k) => k.kid === a.currentKeyId)!;
    const pem = createPublicKey({ key: jwk as never, format: 'jwk' }).export({ type: 'spki', format: 'pem' }) as string;
    const check = newCheck();
    const before = a.keyFetches;
    for (const alg of ['HS256', 'HS384', 'HS512']) {
      for (const secret of [pem, JSON.stringify(jwk), jwk.n!]) {
        const head = base64url(JSON.stringify({ alg, typ: 'JWT', kid: a.currentKeyId }));
        const body = base64url(JSON.stringify(validPayload(a)));
        const hash = `sha${alg.slice(2)}`;
        const sig = createHmac(hash, secret).update(`${head}.${body}`).digest('base64url');
        assertRefused(await check.authenticate(bearer(`${head}.${body}.${sig}`)), 'unauthenticated');
      }
    }
    assert.equal(a.keyFetches, before);
  });

  it('refuses algorithms outside the allowed list, and a token with no key ID', async () => {
    const check = newCheck();
    for (const alg of ['RS384', 'ES512', 'PS512', 'RSA-OAEP', '', 42]) {
      assertRefused(await check.authenticate(bearer(rawToken({ alg, kid: a.currentKeyId }, validPayload(a)))), 'unauthenticated');
    }
    const noKid = await a.signToken(validPayload(a), { kid: undefined });
    assertRefused(await check.authenticate(bearer(noKid)), 'unauthenticated');
  });

  it('refuses a token whose header alg does not match the key it names', async () => {
    // A's key is RSA; a header claiming ES256 with A's key ID finds no usable key.
    const token = rawToken({ alg: 'ES256', kid: a.currentKeyId }, validPayload(a));
    assertRefused(await newCheck().authenticate(bearer(token)), 'unauthenticated');
  });

  it('refuses an unencoded payload and an unknown critical header', async () => {
    const check = newCheck();
    assertRefused(await check.authenticate(bearer(rawToken({ alg: 'RS256', kid: a.currentKeyId, b64: false, crit: ['b64'] }, validPayload(a)))), 'unauthenticated');
    assertRefused(await check.authenticate(bearer(rawToken({ alg: 'RS256', kid: a.currentKeyId, crit: ['exotic'], exotic: 1 }, validPayload(a)))), 'unauthenticated');
  });

  it('refuses a header or payload that is not a JSON object', async () => {
    const check = newCheck();
    for (const token of [
      `${base64url('not json')}.${base64url(JSON.stringify(validPayload(a)))}.c2ln`,
      `${base64url('[]')}.${base64url(JSON.stringify(validPayload(a)))}.c2ln`,
      `${base64url(JSON.stringify({ alg: 'RS256', kid: 'k' }))}.${base64url('"a string"')}.c2ln`,
      `${base64url(JSON.stringify({ alg: 'RS256', kid: 'k' }))}.${base64url('null')}.c2ln`,
    ]) {
      assertRefused(await check.authenticate(bearer(token)), 'unauthenticated');
    }
  });
});

describe('key rotation and the refetch limit', () => {
  it('fetches the keys once, then uses them from memory', async () => {
    const check = newCheck();
    const before = a.keyFetches;
    for (let i = 0; i < 5; i++) assertCaller(await check.authenticate(bearer(await a.issueToken(request()))));
    assert.equal(a.keyFetches, before + 1);
  });

  it('shares one fetch between requests that arrive together', async () => {
    const check = newCheck();
    const before = a.keyFetches;
    const tokens = await Promise.all(Array.from({ length: 10 }, () => a.issueToken(request())));
    const results = await Promise.all(tokens.map((t) => check.authenticate(bearer(t))));
    for (const r of results) assertCaller(r);
    assert.equal(a.keyFetches, before + 1);
  });

  it('picks up a rotated key, refetching at most once every 30 seconds', async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const issuer = await startSigningIssuer({ algorithm: 'ES256' });
    try {
      const check = createTokenCheck({ mode: 'test', audience: AUDIENCE, trustedIssuers: [issuer.trustedIssuer], now: () => Date.now() });
      const issue = () => issuer.issueToken(request());
      assertCaller(await check.authenticate(bearer(await issue())));
      assert.equal(issuer.keyFetches, 1);

      // The first rotation comes 31 s after the first fetch: the unknown key ID triggers one refetch.
      t.mock.timers.tick(31_000);
      await issuer.rotateKey();
      assertCaller(await check.authenticate(bearer(await issue())));
      assert.equal(issuer.keyFetches, 2);

      // A second rotation within 30 s of that refetch: refused, and no fetch, however many tries.
      t.mock.timers.tick(10_000);
      await issuer.rotateKey();
      for (let i = 0; i < 5; i++) await assert.rejects(check.authenticate(bearer(await issue())), IssuerKeysUnavailableError);
      t.mock.timers.tick(19_000);
      await assert.rejects(check.authenticate(bearer(await issue())), IssuerKeysUnavailableError);
      assert.equal(issuer.keyFetches, 2);

      // 30 s after the last fetch, the next unknown key ID may refetch again.
      t.mock.timers.tick(1_000);
      assertCaller(await check.authenticate(bearer(await issue())));
      assert.equal(issuer.keyFetches, 3);
    } finally {
      await issuer.close();
    }
  });

  it('makes at most one fetch for a flood of made-up key IDs', async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const issuer = await startSigningIssuer({ algorithm: 'ES256' });
    try {
      const check = createTokenCheck({ mode: 'test', audience: AUDIENCE, trustedIssuers: [issuer.trustedIssuer], now: () => Date.now() });
      assertCaller(await check.authenticate(bearer(await issuer.issueToken(request()))));
      t.mock.timers.tick(30_000);
      const fakes = await Promise.all(
        Array.from({ length: 50 }, (_, i) => issuer.signToken(validPayload(issuer), { kid: `made-up-${i}` })),
      );
      const results = await Promise.allSettled(fakes.map((f) => check.authenticate(bearer(f))));
      // The one that began the fetch is refused. Any that joined it can't tell whether their key is new.
      assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
      for (const r of results) {
        if (r.status === 'fulfilled') assertRefused(r.value, 'unauthenticated');
        else assert.ok(r.reason instanceof IssuerKeysUnavailableError);
      }
      assert.equal(issuer.keyFetches, 2);
    } finally {
      await issuer.close();
    }
  });

  it('stops accepting a retired key once the keys are refreshed', async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const issuer = await startSigningIssuer({ algorithm: 'ES256' });
    try {
      const check = createTokenCheck({ mode: 'test', audience: AUDIENCE, trustedIssuers: [issuer.trustedIssuer], now: () => Date.now() });
      const oldKey = issuer.currentKeyId;
      assertCaller(await check.authenticate(bearer(await issuer.issueToken(request({ expiresIn: 3600 })))));
      await issuer.rotateKey({ retire: true });
      // Keys are refreshed at 5 minutes old, on next use.
      t.mock.timers.tick(5 * 60_000);
      const signedWithOld = await issuer.signToken(validPayload(issuer, { exp: Math.floor(Date.now() / 1000) + 300 }), {}, oldKey);
      assertRefused(await check.authenticate(bearer(signedWithOld)), 'unauthenticated');
      assert.equal(issuer.keyFetches, 2);
      assertCaller(await check.authenticate(bearer(await issuer.issueToken(request()))));
    } finally {
      await issuer.close();
    }
  });

  it("throws, rather than refusing the caller, when a trusted issuer's keys can't be fetched", async () => {
    const gone = await startSigningIssuer();
    const trusted = gone.trustedIssuer;
    const token = await gone.issueToken(request());
    await gone.close();
    const check = createTokenCheck({ mode: 'test', audience: AUDIENCE, trustedIssuers: [trusted] });
    await assert.rejects(check.authenticate(bearer(token)), IssuerKeysUnavailableError);
    // Within the cooldown it throws again without trying.
    await assert.rejects(check.authenticate(bearer(token)), /under 30 s/);
    // A bad token still gets a plain refusal.
    assertRefused(await check.authenticate(headers({ authorization: 'Bearer a.b.c' })), 'unauthenticated');
  });
});

describe('claims about the caller', () => {
  async function withClaims(claims: Record<string, unknown>, extra: Record<string, string> = {}): Promise<AuthenticateResult> {
    return newCheck().authenticate(bearer(await a.issueToken(request({ claims })), extra));
  }
  const ns = 'https://a.example.test/claims/';

  it('refuses a token with no internal user ID, even when sub is a wire-form ID', async () => {
    assertRefused(await withClaims({ [`${ns}user_id`]: undefined, sub: wireId() }), 'unauthenticated', /no user/);
  });

  it('checks for the user first: no user is unauthenticated whatever else the token holds', async () => {
    const noUser = { [`${ns}user_id`]: undefined };
    for (const extra of [
      {},
      { [`${ns}tenants`]: undefined, [`${ns}default_tenant`]: undefined },
      { [`${ns}tenants`]: {}, [`${ns}default_tenant`]: undefined },
      { [`${ns}default_tenant`]: wireId() },
      { [`${ns}tenants`]: 'junk' },
      { scope: 42 },
    ]) {
      assertRefused(await withClaims({ ...noUser, ...extra }), 'unauthenticated', /no user/);
      assertRefused(await withClaims({ ...noUser, ...extra }, { 'Tenant-Id': 'junk' }), 'unauthenticated', /no user/);
    }
  });

  it('refuses a malformed user ID', async () => {
    for (const userId of [`${user.slice(0, -1)}\u212A`, `${user}x`, user.slice(1), 'u'.repeat(26), `8${user.slice(1)}`, 42, null, [user], { id: user }]) {
      assertRefused(await withClaims({ [`${ns}user_id`]: userId }), 'unauthenticated', /no user/);
    }
  });

  it('refuses claims under another namespace', async () => {
    assertRefused(await withClaims({ [`${ns}user_id`]: undefined, 'https://evil.example.test/user_id': user }), 'unauthenticated');
  });

  it('takes a tenants claim that is not a JSON object as listing no tenant', async () => {
    for (const tenants of [[home], [], home, '', JSON.stringify({ [home]: ['ADMIN'] }), 1, 0, true, false, null, undefined]) {
      const claims = { [`${ns}tenants`]: tenants, [`${ns}default_tenant`]: undefined };
      for (const header of [{}, { 'Tenant-Id': home }, { 'Tenant-Id': 'junk' }] as Record<string, string>[]) {
        assertRefused(await withClaims(claims, header), 'notAllowed', /no tenant/);
      }
    }
  });

  it('gives a tenant no roles when its roles are not a list, and the token stays valid', async () => {
    for (const roles of ['chat', 'ADMIN', 1, true, null, { ADMIN: true }, {}]) {
      const result = await withClaims({ [`${ns}tenants`]: { [home]: roles }, [`${ns}default_tenant`]: undefined });
      assertCaller(result);
      assert.deepEqual(result.caller.roles, []);
    }
    // Other tenants keep their roles.
    const result = await withClaims({ [`${ns}tenants`]: { [home]: 'chat', [work]: ['MEMBER'] }, [`${ns}default_tenant`]: undefined }, { 'Tenant-Id': work });
    assertCaller(result);
    assert.deepEqual(result.caller.roles, ['MEMBER']);
  });

  it('checks for no tenant before a stray default', async () => {
    for (const tenants of [undefined, null, {}, [], 'junk', { 'not-an-id': [] }]) {
      assertRefused(await withClaims({ [`${ns}tenants`]: tenants, [`${ns}default_tenant`]: wireId() }), 'notAllowed', /no tenant/);
    }
  });

  it('takes a tenants map with any key that is not a wire ID as listing no tenant', async () => {
    for (const tenants of [
      { [`${home.slice(0, -1)}\u212A`]: ['ADMIN'] },
      { 'not-an-id': ['ADMIN'] },
      { [home]: ['ADMIN'], '': ['MEMBER'] },
      { [home]: ['ADMIN'], [`${work}x`]: ['MEMBER'] },
    ]) {
      const claims = { [`${ns}tenants`]: tenants, [`${ns}default_tenant`]: undefined };
      assertRefused(await withClaims(claims), 'notAllowed', /no tenant/);
      // Not even the well-formed tenant beside the bad key.
      assertRefused(await withClaims(claims, { 'Tenant-Id': home }), 'notAllowed', /no tenant/);
      assertRefused(await withClaims({ ...claims, [`${ns}default_tenant`]: home }), 'notAllowed', /no tenant/);
    }
  });

  it('accepts any number of tenants and scopes', () => {
    // More than fit in a token's 8192 characters, so straight through the claims reader.
    const tenants = Object.fromEntries(Array.from({ length: 1500 }, () => [wireId(), []]));
    const scope = Array.from({ length: 500 }, (_, i) => `s${i}`).join(' ');
    const read = claimsReaderFor({ provider: 'auth0', namespace: ns })({ [`${ns}user_id`]: user, [`${ns}tenants`]: tenants, scope });
    assert.equal(read.kind, 'ok');
    if (read.kind !== 'ok') return;
    assert.deepEqual([...read.identity.tenants.keys()], Object.keys(tenants));
    assert.equal(read.identity.scopes.length, 500);
  });

  it('hands on role names of any shape as written, and never refuses a token over one', async () => {
    const odd = ['ADMIN', ' ADMIN', 'ADMIN,OWNER', '', 'admin role', 'with-dash', '1st', 'émoji🙂', '__proto__', 'constructor', 'x'.repeat(500), 'Member', 'MEMBER'];
    const result = await withClaims({ [`${ns}tenants`]: { [home]: odd } });
    assertCaller(result);
    assert.deepEqual(result.caller.roles, odd);
  });

  it('accepts any number of roles in a tenant', async () => {
    const many = Array.from({ length: 300 }, (_, i) => `R${i}`);
    const result = await withClaims({ [`${ns}tenants`]: { [home]: many } });
    assertCaller(result);
    assert.equal(result.caller.roles.length, 300);
  });

  it('drops entries in a role list that are not strings, rather than refusing the token', async () => {
    const result = await withClaims({ [`${ns}tenants`]: { [home]: [1, null, ['ADMIN'], { r: 1 }, 'MEMBER'] } });
    assertCaller(result);
    assert.deepEqual(result.caller.roles, ['MEMBER']);
  });

  it('takes prototype-pollution keys in the tenants map as listing no tenant, and pollutes nothing', async () => {
    for (const key of ['__proto__', 'constructor', 'prototype', 'hasOwnProperty', 'toString']) {
      const tenants = JSON.parse(`{${JSON.stringify(key)}: ["ADMIN"], ${JSON.stringify(home)}: ["MEMBER"]}`);
      const token = await a.signToken(validPayload(a, { [`${ns}tenants`]: tenants }));
      for (const tenantHeader of [undefined, key, home]) {
        const result = await newCheck().authenticate(bearer(token, tenantHeader ? { 'tenant-id': tenantHeader } : {}));
        assertRefused(result, 'notAllowed', /no tenant/);
      }
    }
    assert.equal(({} as Record<string, unknown>).ADMIN, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(Object.prototype, '0'), false);
  });

  it('refuses a default tenant the token does not list, malformed ones included, as not allowed', async () => {
    for (const defaultTenant of [wireId(), `${home.slice(0, -1)}\u212A`, `${home} `, '', null, 1, [home]]) {
      assertRefused(await withClaims({ [`${ns}default_tenant`]: defaultTenant }), 'notAllowed', /default tenant/);
      // Even when the request names a tenant the token does list.
      assertRefused(await withClaims({ [`${ns}default_tenant`]: defaultTenant }, { 'Tenant-Id': home }), 'notAllowed', /default tenant/);
    }
  });

  it('grants no scope for a scope claim that is not a string, and the token stays valid', async () => {
    for (const scope of [['wishlist:read'], [], 1, null, true, { read: true }, '', ' ']) {
      const result = await withClaims({ scope });
      assertCaller(result);
      assert.deepEqual(result.caller.scopes, [], JSON.stringify(scope));
    }
  });

  it('hands on scope names of any shape as written', async () => {
    const odd = ['"quoted"', 'back\\slash', 'émoji🙂', 'tab\there', '__proto__', 'x'.repeat(300)];
    const result = await withClaims({ scope: odd.join(' ') });
    assertCaller(result);
    assert.deepEqual(result.caller.scopes, odd);
  });

  it("never reads Auth0's own claims as a user, a role, a scope or a tenant", async () => {
    const result = await withClaims({ permissions: ['admin:all'], roles: ['OWNER'], groups: ['g'], org_id: work, scp: ['x'] });
    assertCaller(result);
    assert.deepEqual(result.caller, { userId: user, tenantId: home, roles: ['ADMIN', 'MEMBER'], scopes: ['wishlist:read', 'wishlist:write'] });
  });

  it('removes duplicate roles and scopes', async () => {
    const result = await withClaims({ [`${ns}tenants`]: { [home]: ['MEMBER', 'MEMBER'] }, scope: 'a  a b' });
    assertCaller(result);
    assert.deepEqual(result.caller.roles, ['MEMBER']);
    assert.deepEqual(result.caller.scopes, ['a', 'b']);
  });

  it('hands on scopes exactly as granted, with no case folding', async () => {
    const result = await withClaims({ scope: 'wishlist:read Wishlist:Write' });
    assertCaller(result);
    assert.deepEqual(result.caller.scopes, ['wishlist:read', 'Wishlist:Write']);
  });
});

describe('the tenant the request runs in', () => {
  async function auth(tokenRequest: Partial<LocalTokenRequest>, extra: Record<string, string> = {}) {
    return newCheck().authenticate(bearer(await a.issueToken(request(tokenRequest)), extra));
  }

  it('runs in the tenant the header names, with its roles', async () => {
    const result = await auth({}, { 'Tenant-Id': work });
    assertCaller(result);
    assert.equal(result.caller.tenantId, work);
    assert.deepEqual(result.caller.roles, ['MEMBER']);
  });

  it('accepts the header in uppercase and gives the tenant in lowercase', async () => {
    const result = await auth({}, { 'tenant-id': work.toUpperCase() });
    assertCaller(result);
    assert.equal(result.caller.tenantId, work);
  });

  it('refuses a named tenant the token does not list as not allowed', async () => {
    assertRefused(await auth({}, { 'Tenant-Id': wireId() }), 'notAllowed', /^Not allowed: /);
  });

  it('refuses a malformed tenant header as bad input', async () => {
    for (const value of [
      '',
      'abc',
      `${home}x`,
      `8${home.slice(1)}`,
      `${home.slice(0, -1)}u`,
      `${home}, ${work}`,
      '__proto__',
      'constructor',
      'toString',
    ]) {
      assertRefused(await auth({}, { 'Tenant-Id': value }), 'badInput');
    }
  });

  it('refuses malformed tenant headers a non-WHATWG headers object can carry', async () => {
    const token = await a.issueToken(request());
    // Untrimmed, and a Kelvin sign (U+212A), which lowercases to an ASCII "k".
    for (const tenant of [` ${home}`, `${home.slice(0, -1)}K`, `${home.slice(0, -1)}İ`]) {
      const values: Record<string, string> = { authorization: `Bearer ${token}`, 'tenant-id': tenant };
      const result = await newCheck().authenticate({ get: (name) => values[name.toLowerCase()] ?? null });
      assertRefused(result, 'badInput');
    }
  });

  it('checks the token before the tenant header', async () => {
    assertRefused(await newCheck().authenticate(headers({ 'Tenant-Id': 'junk' })), 'unauthenticated');
  });

  it('runs in the default tenant when none is named', async () => {
    const result = await auth({ defaultTenant: work });
    assertCaller(result);
    assert.equal(result.caller.tenantId, work);
  });

  it('runs in the only tenant when none is named and none is marked', async () => {
    const result = await auth({ tenants: { [work]: ['OWNER'] }, defaultTenant: undefined });
    assertCaller(result);
    assert.equal(result.caller.tenantId, work);
    assert.deepEqual(result.caller.roles, ['OWNER']);
  });

  it('gives tenantNotNamed, with the tenants, for several tenants with no default and none named', async () => {
    const result = await auth({ defaultTenant: undefined });
    assert.deepEqual(result, {
      ok: false,
      outcome: 'tenantNotNamed',
      message: 'The request must name a tenant: the token marks none as the default.',
      tenants: [home, work],
    });
    assert.ok('tenants' in result && Object.isFrozen(result.tenants));
  });

  it("gives every tenant the token lists beside a caller, in the token's order, frozen and without roles", async () => {
    const token = await a.issueToken(request({ tenants: { [work]: ['MEMBER'], [home]: ['ADMIN'] }, defaultTenant: home }));
    for (const result of [
      await newCheck().authenticate(bearer(token)),
      await newCheck().authenticate(bearer(token, { 'Tenant-Id': work })),
      await newCheck().authenticateInTenant(bearer(token), work),
    ]) {
      assertCaller(result);
      assert.deepEqual(Object.keys(result).sort(), ['caller', 'ok', 'tenants']);
      assert.deepEqual(result.tenants, [work, home]);
      assert.ok(Object.isFrozen(result.tenants));
    }
  });

  it('gives no tenants on any other refusal', async () => {
    const token = await a.issueToken(request());
    for (const other of [
      await auth({ defaultTenant: home }, { 'Tenant-Id': wireId() }),
      await auth({ defaultTenant: undefined }, { 'Tenant-Id': 'junk' }),
      await auth({ tenants: {}, defaultTenant: undefined }),
      await auth({ defaultTenant: wireId() }),
      await newCheck().authenticateInTenant(bearer(token), wireId()),
      await newCheck().authenticateInTenant(bearer(token), 'junk'),
      await newCheck().authenticateInTenant(bearer(token, { 'Tenant-Id': home }), work),
      await newCheck().authenticate(headers({})),
    ]) {
      assert.deepEqual(Object.keys(other).sort(), ['message', 'ok', 'outcome'], JSON.stringify(other));
    }
  });

  it('never gives tenantNotNamed when the tenant is an argument', async () => {
    const result = await newCheck().authenticateInTenant(bearer(await a.issueToken(request({ defaultTenant: undefined }))), work);
    assertCaller(result);
    assert.equal(result.caller.tenantId, work);
  });

  it('refuses a token that lists no tenant as not allowed', async () => {
    assertRefused(await auth({ tenants: {}, defaultTenant: undefined }), 'notAllowed');
  });

  it('refuses a named tenant the token does not list as not allowed, even with a default', async () => {
    assertRefused(await auth({ defaultTenant: home }, { 'Tenant-Id': wireId() }), 'notAllowed', /does not list/);
  });

  it('gives no roles in a tenant the token lists with none', async () => {
    const result = await auth({ tenants: { [home]: [] } });
    assertCaller(result);
    assert.deepEqual(result.caller.roles, []);
  });

  it('reads the tenant only from Tenant-Id: X-Tenant-Id and other headers pick nothing', async () => {
    const result = await auth({ defaultTenant: home }, { 'X-Tenant-Id': work, 'X-Household': work });
    assertCaller(result);
    assert.equal(result.caller.tenantId, home);
    assertCaller(await auth({ defaultTenant: home }, { 'X-Tenant-Id': 'junk' }));
  });

  it('never takes the tenant from a cookie', async () => {
    const result = await auth({ defaultTenant: home }, { cookie: `Tenant-Id=${work}; tenant=${work}` });
    assertCaller(result);
    assert.equal(result.caller.tenantId, home);
  });
});

describe('IDs in uppercase', () => {
  // Fixed, so that each has a letter: an ID of digits alone has no case.
  const [U, A, B, C] = ['r4', 'r5', 'r6', 'r7'].map((end) => `01jdq8m2k4t9v6x3c5b7n0p2${end}`) as [string, string, string, string];
  const upper = (id: string) => id.toUpperCase();

  it('are lowercased in each of the three claims before they are compared or handed on', async () => {
    const token = await a.issueToken(request({ userId: upper(U), tenants: { [upper(A)]: ['ADMIN'], [B]: ['MEMBER'] }, defaultTenant: upper(B) }));
    const byDefault = await newCheck().authenticate(bearer(token));
    assertCaller(byDefault);
    assert.equal(byDefault.caller.userId, U);
    assert.equal(byDefault.caller.tenantId, B);
    assert.deepEqual(byDefault.tenants, [A, B]);
    for (const named of [A, upper(A)]) {
      for (const result of [await newCheck().authenticate(bearer(token, { 'Tenant-Id': named })), await newCheck().authenticateInTenant(bearer(token), named)]) {
        assertCaller(result);
        assert.equal(result.caller.tenantId, A);
        assert.deepEqual(result.caller.roles, ['ADMIN']);
      }
    }
    const marked = await a.issueToken(request({ tenants: { [upper(A)]: ['ADMIN'], [B]: [] }, defaultTenant: A }));
    const result = await newCheck().authenticate(bearer(marked));
    assertCaller(result);
    assert.equal(result.caller.tenantId, A);
  });

  /** Puts A's two entries, in both orders, around the others in every way that keeps the others' order. */
  function listings(others: readonly string[]): Record<string, string[]>[] {
    const out: Record<string, string[]>[] = [];
    for (const [first, second] of [[A, upper(A)], [upper(A), A]] as const) {
      for (let i = 0; i <= others.length; i++) {
        for (let j = i; j <= others.length; j++) {
          const keys = [...others.slice(0, i), first, ...others.slice(i, j), second, ...others.slice(j)];
          out.push(Object.fromEntries(keys.map((key) => [key, ['MEMBER']])));
        }
      }
    }
    return out;
  }

  type Expected = { caller: string } | { outcome: string; tenants?: string[] };
  const cases: { also: string[]; marked?: string; named?: string; expected: Expected }[] = [
    { also: [B], expected: { outcome: 'tenantNotNamed', tenants: [B] } },
    { also: [B], named: B, expected: { caller: B } },
    { also: [B], named: A, expected: { outcome: 'notAllowed' } },
    { also: [B], marked: B, expected: { caller: B } },
    ...[A, upper(A)].flatMap((marked) => [undefined, A, B].map((named) => ({ also: [B], marked, ...(named ? { named } : {}), expected: { outcome: 'notAllowed' } }))),
    { also: [B, C], expected: { outcome: 'tenantNotNamed', tenants: [B, C] } },
    ...[undefined, A, upper(A), B].flatMap((marked) =>
      [undefined, A, B].map((named) => ({ also: [], ...(marked ? { marked } : {}), ...(named ? { named } : {}), expected: { outcome: 'notAllowed' } })),
    ),
  ];
  const nameOf = (id?: string) => (id === undefined ? 'none' : id === A ? 'a' : id === upper(A) ? 'A' : id === B ? 'b' : 'c');
  for (const { also, marked, named, expected } of cases) {
    const wanted = 'caller' in expected ? `runs in ${nameOf(expected.caller)}` : expected.outcome;
    it(`a listed twice in different case, also listed [${also.map(nameOf)}], default ${nameOf(marked)}, named ${nameOf(named)}: ${wanted}`, async () => {
      for (const tenants of listings(also)) {
        const token = await a.issueToken(request({ tenants, defaultTenant: marked }));
        const results = [await newCheck().authenticate(bearer(token, named ? { 'Tenant-Id': named } : {}))];
        if (named) results.push(await newCheck().authenticateInTenant(bearer(token), named));
        for (const result of results) {
          if ('caller' in expected) {
            assertCaller(result);
            assert.equal(result.caller.tenantId, expected.caller);
            assert.deepEqual(result.tenants, also);
          } else {
            assertRefused(result, expected.outcome);
            assert.deepEqual('tenants' in result ? result.tenants : undefined, expected.tenants);
          }
        }
      }
    });
  }

  it('leave a token that lists one tenant, once, to run there', async () => {
    const result = await newCheck().authenticate(bearer(await a.issueToken(request({ tenants: { [upper(B)]: ['MEMBER'] }, defaultTenant: undefined }))));
    assertCaller(result);
    assert.equal(result.caller.tenantId, B);
    assert.deepEqual(result.tenants, [B]);
  });
});

describe('authenticateInTenant', () => {
  it('gives the caller in a tenant the token lists', async () => {
    const result = await newCheck().authenticateInTenant(bearer(await a.issueToken(request())), work.toUpperCase());
    assertCaller(result);
    assert.equal(result.caller.tenantId, work);
    assert.deepEqual(result.caller.roles, ['MEMBER']);
  });

  it('refuses a tenant the token does not list, and a malformed one', async () => {
    const check = newCheck();
    const token = await a.issueToken(request());
    assertRefused(await check.authenticateInTenant(bearer(token), wireId()), 'notAllowed');
    for (const tenantId of ['', '__proto__', 'constructor', `${work}x`, 42 as unknown as string]) {
      assertRefused(await check.authenticateInTenant(bearer(token), tenantId), 'badInput');
    }
  });

  it('runs the whole token check first', async () => {
    const check = newCheck();
    assertRefused(await check.authenticateInTenant(headers({}), home), 'unauthenticated');
    const expired = await a.signToken(validPayload(a, { exp: Math.floor(Date.now() / 1000) - 1 }));
    assertRefused(await check.authenticateInTenant(bearer(expired), home), 'unauthenticated');
  });

  it('accepts a Tenant-Id header that names the same tenant, in any case', async () => {
    const result = await newCheck().authenticateInTenant(bearer(await a.issueToken(request()), { 'Tenant-Id': work.toUpperCase() }), work);
    assertCaller(result);
    assert.equal(result.caller.tenantId, work);
  });

  it('refuses as bad input a Tenant-Id header that names another tenant, even one the token lists', async () => {
    const token = await a.issueToken(request());
    assertRefused(await newCheck().authenticateInTenant(bearer(token, { 'Tenant-Id': home }), work), 'badInput', /different tenant/);
    assertRefused(await newCheck().authenticateInTenant(bearer(token, { 'Tenant-Id': wireId() }), work), 'badInput', /different tenant/);
  });

  it('refuses a malformed Tenant-Id header as bad input', async () => {
    const token = await a.issueToken(request());
    assertRefused(await newCheck().authenticateInTenant(bearer(token, { 'Tenant-Id': 'junk' }), work), 'badInput');
  });

  it('ignores X-Tenant-Id', async () => {
    const result = await newCheck().authenticateInTenant(bearer(await a.issueToken(request()), { 'X-Tenant-Id': home }), work);
    assertCaller(result);
    assert.equal(result.caller.tenantId, work);
  });

  it('moves the caller out of the default tenant into another the token lists', async () => {
    const token = await a.issueToken(request({ defaultTenant: home }));
    const check = newCheck();
    const first = await check.authenticate(bearer(token));
    assertCaller(first);
    assert.equal(first.caller.tenantId, home);
    const moved = await check.authenticateInTenant(bearer(token), work);
    assertCaller(moved);
    assert.equal(moved.caller.tenantId, work);
  });

  it('refuses a token with no user, no tenant or a stray default, whatever tenant is asked for', async () => {
    const check = newCheck();
    const ns = a.namespace;
    const noUser = await a.issueToken(request({ claims: { [`${ns}user_id`]: undefined } }));
    assertRefused(await check.authenticateInTenant(bearer(noUser), work), 'unauthenticated');
    const noTenant = await a.issueToken(request({ tenants: {}, defaultTenant: undefined }));
    assertRefused(await check.authenticateInTenant(bearer(noTenant), work), 'notAllowed');
    const stray = await a.issueToken(request({ claims: { [`${ns}default_tenant`]: wireId() } }));
    assertRefused(await check.authenticateInTenant(bearer(stray), work), 'notAllowed');
  });
});

describe('settings', () => {
  const trusted = () => a.trustedIssuer;

  it('refuses settings that cannot work', () => {
    const bad: unknown[] = [
      undefined,
      { trustedIssuers: [trusted()] },
      null,
      { audience: '', trustedIssuers: [trusted()] },
      { audience: [AUDIENCE], trustedIssuers: [trusted()] },
      { audience: 42, trustedIssuers: [trusted()] },
      { audience: AUDIENCE, trustedIssuers: [] },
      { audience: AUDIENCE },
      { audience: AUDIENCE, trustedIssuers: [trusted(), trusted()] },
      { audience: AUDIENCE, trustedIssuers: trusted() },
      { audience: AUDIENCE, trustedIssuers: [null] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), issuer: '' }] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), keysUrl: [trusted().keysUrl] }] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), keysUrl: trusted().keysUrl.replace('//', '//user:pw@') }] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), keysUrl: 'http://keys.example.test/jwks.json' }] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), keysUrl: 'not a url' }] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), keysUrl: 'https://user:pw@keys.example.test/' }] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), claims: undefined }] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), claims: { provider: 'okta' } }] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), claims: { provider: 'auth0', namespace: 'https://example.test' } }] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), claims: { provider: 'auth0', namespace: 'example/' } }] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), claims: null }] },
      { audience: AUDIENCE, trustedIssuers: [{ ...trusted(), claims: () => ({}) }] },
      { audience: AUDIENCE, trustedIssuers: [trusted()], now: 5 },
      { audience: AUDIENCE, trustedIssuers: [trusted()], elapsed: 5 },
      { audience: AUDIENCE, trustedIssuers: [trusted()], elapsed: null },
      { audience: AUDIENCE, trustedIssuers: [trusted()], fetch: 'x' },
    ];
    for (const settings of bad) {
      const withMode = settings && typeof settings === 'object' ? { mode: 'test', ...settings } : settings;
      assert.throws(() => createTokenCheck(withMode as never), TypeError, JSON.stringify(settings));
    }
  });

  it('accepts https key URLs and JSON-shaped settings', () => {
    const check = createTokenCheck(
      JSON.parse(
        JSON.stringify({
          audience: AUDIENCE,
          trustedIssuers: [
            {
              issuer: 'https://example.eu.auth0.com/',
              keysUrl: 'https://example.eu.auth0.com/.well-known/jwks.json',
              claims: { provider: 'auth0', namespace: 'https://example.test/' },
            },
          ],
        }),
      ),
    );
    assert.deepEqual(check.trustedIssuers, ['https://example.eu.auth0.com/']);
  });

  it('refuses a namespace that is not a normalised http(s) URL ending in "/", with no query or fragment', () => {
    const withNamespace = (namespace: unknown) =>
      createTokenCheck({ mode: 'test', audience: AUDIENCE, trustedIssuers: [{ ...trusted(), claims: { provider: 'auth0', namespace } }] } as never);
    for (const namespace of [
      undefined, '', 42, 'example.org/', '/claims/', 'urn:example/', 'ftp://example.org/', 'https://example.org', 'https://example.org/claims',
      'https://EXAMPLE.org/', 'https://example.org:443/', 'https://example.org/a/../', ' https://example.org/',
      'https://example.org/?/', 'https://example.org/?q=/', 'https://example.org/#/', 'https://example.org/claims/?', 'https://example.org/claims/#',
    ]) {
      assert.throws(() => withNamespace(namespace), TypeError, String(namespace));
    }
    for (const namespace of ['https://example.org/', 'http://example.org/claims/', 'https://example.org:8443/', 'https://example.org/%3F/']) withNamespace(namespace);
  });

  it("refuses a namespace on Auth0's own domains, and not on one that only looks like it", () => {
    const withNamespace = (namespace: string) =>
      createTokenCheck({ mode: 'test', audience: AUDIENCE, trustedIssuers: [{ ...trusted(), claims: { provider: 'auth0', namespace } }] });
    for (const domain of ['auth0.com', 'webtask.io', 'webtask.run']) {
      for (const host of [domain, `example.eu.${domain}`, `a.${domain}`, `${domain}.`, `a.${domain}.`, `${domain}:8443`]) {
        for (const scheme of ['https', 'http']) assert.throws(() => withNamespace(`${scheme}://${host}/claims/`), TypeError, host);
      }
      for (const host of [`my${domain}`, `${domain}.example.org`]) withNamespace(`https://${host}/`);
      withNamespace(`https://example.org/${domain}/`);
    }
  });
});

describe('a refusal without a valid token', () => {
  it('is small and fixed, whatever the request held, so a surface can answer it in under 1 KiB', async () => {
    const check = newCheck();
    const now = Math.floor(Date.now() / 1000);
    const huge = `${'a'.repeat(5000)}.${'b'.repeat(5000)}.${'c'.repeat(5000)}`;
    const results = [
      await check.authenticate(headers({})),
      await check.authenticate(headers({ authorization: `Bearer ${huge}` })),
      await check.authenticate(headers({ authorization: `Basic ${'x'.repeat(8000)}` })),
      await check.authenticate(headers({ authorization: `Bearer ${rawToken({ alg: 'RS256', kid: 'k' }, { iss: 'x'.repeat(3000) })}` })),
      await check.authenticate(bearer(await a.signToken(validPayload(a, { exp: now - 1 })))),
      await check.authenticate(bearer(await a.issueToken(request({ claims: { [`${a.namespace}user_id`]: 'u'.repeat(3000) } })))),
      await check.authenticateInTenant(headers({ authorization: `Bearer ${huge}` }), 'x'.repeat(3000)),
    ];
    const messages = new Set<string>();
    for (const result of results) {
      assertRefused(result, 'unauthenticated');
      assert.ok(Buffer.byteLength(JSON.stringify(result)) <= 256, JSON.stringify(result));
      if (!result.ok) messages.add(result.message);
    }
    // One message each for no token, a bad one, an expired one and one with no user: nothing from the request.
    assert.equal(messages.size, 4, [...messages].join(' | '));
  });
});
