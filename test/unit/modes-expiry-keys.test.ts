// The token check against an https issuer that exists only as a fake fetch,
// with a clock the test moves: run modes, the expiry window, the audience,
// and when keys are fetched, kept and dropped.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { CompactSign, exportJWK, generateKeyPair } from 'jose';
import { createTokenCheck, IssuerKeysUnavailableError, type AuthenticateResult, type TokenCheckSettings } from '../../src/index.ts';
import { fakeKeyServer, type FakeKeyServer } from '../support/fake-key-server.ts';
import { base64url, bearer, wireId } from '../support/helpers.ts';

const AUDIENCE = 'https://wishlist.example.test/mcp';
const KEY_FETCH_COOLDOWN_MS = 30_000;
const KEYS_REFRESH_AFTER_MS = 5 * 60_000;
const KEYS_DROPPED_AFTER_MS = 10 * 60_000;
const DAY_S = 86_400;
/** 24 hours and 5 minutes. */
const MAX_LIFETIME_S = DAY_S + 300;
const user = wireId();
const home = wireId();

function checkFor(server: FakeKeyServer, extra: Partial<TokenCheckSettings> = {}) {
  return createTokenCheck({ audience: AUDIENCE, trustedIssuers: [server.trustedIssuer], now: server.now, fetch: server.fetch, ...extra });
}

function assertRefused(result: AuthenticateResult, outcome: string): void {
  assert.equal(result.ok, false, `expected ${outcome}, got a caller`);
  if (!result.ok) assert.equal(result.outcome, outcome, result.message);
}

function assertCaller(result: AuthenticateResult): void {
  assert.equal(result.ok, true, result.ok ? '' : `${result.outcome}: ${result.message}`);
}

describe('run modes', () => {
  it('runs in production mode when told none, and accepts an https issuer there', async () => {
    const server = await fakeKeyServer();
    assertCaller(await checkFor(server).authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))));
  });

  it('offers only its two checks and its issuers, and no mode', async () => {
    assert.deepEqual(Object.keys(checkFor(await fakeKeyServer())).sort(), ['authenticate', 'authenticateInTenant', 'trustedIssuers']);
  });

  it('never reads NODE_ENV: development there still means production here', async () => {
    const server = await fakeKeyServer();
    const saved = process.env.NODE_ENV;
    process.env.NODE_ENV = 'development';
    try {
      const http = { issuer: 'http://127.0.0.1:9/', keysUrl: 'http://127.0.0.1:9/jwks.json', claims: server.trustedIssuer.claims };
      assert.throws(() => createTokenCheck({ audience: AUDIENCE, trustedIssuers: [http] }), TypeError);
    } finally {
      if (saved === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = saved;
    }
  });

  const claims = { provider: 'auth0' as const, namespace: 'https://claims.example.test/' };
  const loopback = [
    ['http://127.0.0.1:4000/', 'http://127.0.0.1:4000/jwks.json'],
    ['http://127.1.2.3/', 'http://127.1.2.3/jwks.json'],
    ['http://[::1]:4000/', 'http://[::1]:4000/jwks.json'],
  ] as const;

  it('refuses plain http in production, and in any mode not named exactly', () => {
    for (const mode of [undefined, null, '', 'production', 'prod', 'Development', 'DEVELOPMENT', 'TEST', 'Test', 'dev', 'testing', 'staging', 'test-e2e', 'test ', ' test', 'development\n', 1, {}, ['test']]) {
      for (const [issuer, keysUrl] of loopback) {
        assert.throws(() => createTokenCheck({ mode, audience: AUDIENCE, trustedIssuers: [{ issuer, keysUrl, claims }] } as never), TypeError, `${mode} ${keysUrl}`);
      }
      // An https issuer with http keys, too.
      assert.throws(
        () => createTokenCheck({ mode, audience: AUDIENCE, trustedIssuers: [{ issuer: 'https://i.example.test/', keysUrl: 'http://127.0.0.1/jwks.json', claims }] } as never),
        TypeError,
      );
    }
  });

  it('allows plain http in development and test mode, only to a loopback IP address', () => {
    for (const mode of ['development', 'test']) {
      for (const [issuer, keysUrl] of loopback) {
        createTokenCheck({ mode, audience: AUDIENCE, trustedIssuers: [{ issuer, keysUrl, claims }] });
      }
      for (const host of ['localhost', 'keys.example.test', '10.0.0.1', '192.168.1.10', '0.0.0.0', '[::]', '128.0.0.1', '127.0.0.1.nip.io']) {
        assert.throws(
          () => createTokenCheck({ mode, audience: AUDIENCE, trustedIssuers: [{ issuer: `http://${host}/`, keysUrl: `http://${host}/jwks.json`, claims }] }),
          TypeError,
          `${mode} ${host}`,
        );
        assert.throws(
          () => createTokenCheck({ mode, audience: AUDIENCE, trustedIssuers: [{ issuer: 'https://i.example.test/', keysUrl: `http://${host}/jwks.json`, claims }] }),
          TypeError,
          `${mode} keys at ${host}`,
        );
      }
    }
  });

  it('refuses an issuer that is not an https URL in production', () => {
    for (const issuer of ['example-issuer', 'http://issuer.example.test/', 'ftp://issuer.example.test/']) {
      assert.throws(() => createTokenCheck({ audience: AUDIENCE, trustedIssuers: [{ issuer, keysUrl: 'https://issuer.example.test/jwks.json', claims }] }), TypeError, issuer);
    }
  });
});

describe('the token lifetime', () => {
  it('refuses a token with no expiry, or no issue time', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    for (const missing of ['exp', 'iat']) {
      assertRefused(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home, { [missing]: undefined })))), 'unauthenticated');
    }
  });

  it('accepts an expiry 24 hours and 5 minutes ahead and refuses one a second further', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    // Issued by a clock that is ahead, so only the distance from now is at its limit.
    const iat = server.nowS() + 300;
    const at = async (ahead: number) => check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home, { iat, exp: server.nowS() + ahead }))));
    assertCaller(await at(DAY_S));
    assertCaller(await at(MAX_LIFETIME_S));
    assertRefused(await at(MAX_LIFETIME_S + 1), 'unauthenticated');
    assertRefused(await at(365 * DAY_S), 'unauthenticated');
    assertRefused(await at(1e300), 'unauthenticated');
  });

  it('accepts a token that lives 24 hours and 5 minutes from its issue and refuses one that lives a second longer', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const exp = server.nowS() + 60;
    const living = async (lifetime: number) => check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home, { iat: exp - lifetime, exp }))));
    assertCaller(await living(MAX_LIFETIME_S));
    assertRefused(await living(MAX_LIFETIME_S + 1), 'unauthenticated');
    assertRefused(await living(365 * DAY_S), 'unauthenticated');
  });

  it('refuses a long-lived token on its last day too', async () => {
    const server = await fakeKeyServer();
    const token = await server.sign(server.payload(AUDIENCE, user, home, { exp: server.nowS() + 30 * DAY_S }));
    const check = checkFor(server);
    for (const day of [0, 29, 29.9]) {
      server.state.clock = Date.UTC(2026, 11, 1, 12, 0, 0) + day * DAY_S * 1000;
      assertRefused(await check.authenticate(bearer(token)), 'unauthenticated');
    }
  });

  it('refuses numbers too large for JSON to hold', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    for (const [exp, iat] of [['1e999', '0'], [String(server.nowS() + 60), '-1e999'], ['1e999', '1e999']]) {
      const token = await server.signText(JSON.stringify(server.payload(AUDIENCE, user, home, { exp: 'EXP', iat: 'IAT' })).replace('"EXP"', exp!).replace('"IAT"', iat!));
      assertRefused(await check.authenticate(bearer(token)), 'unauthenticated');
    }
  });

  it('judges the expiry after the key fetch, not before it', async () => {
    for (const duplicate of [false, true]) {
      for (const [left, accepted] of [[2, false], [4, false], [5, true], [10, true]] as const) {
        const server = await fakeKeyServer();
        const slowFetch = (async (input: string | URL) => {
          const { keys } = (await (await server.fetch(input)).json()) as { keys: unknown[] };
          server.tick(4_000);
          return new Response(JSON.stringify({ keys: duplicate ? [...keys, ...keys] : keys }));
        }) as typeof fetch;
        const token = await server.sign(server.payload(AUDIENCE, user, home, { exp: server.nowS() + left }));
        const result = await checkFor(server, { fetch: slowFetch }).authenticate(bearer(token));
        if (accepted) assertCaller(result);
        else assertRefused(result, 'unauthenticated');
      }
    }
  });

  it('checks a fractional not-before time to the millisecond', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const token = await server.sign(server.payload(AUDIENCE, user, home, { nbf: server.nowS() + 0.5 }));
    server.tick(499);
    assertRefused(await check.authenticate(bearer(token)), 'unauthenticated');
    server.tick(1);
    assertCaller(await check.authenticate(bearer(token)));
  });

  it('refuses a not-before time that is not a number', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    for (const nbf of ['0', null, [0], true]) {
      assertRefused(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home, { nbf })))), 'unauthenticated');
    }
  });

  it('checks a fractional expiry to the millisecond', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const token = await server.sign(server.payload(AUDIENCE, user, home, { exp: server.nowS() + 0.5 }));
    server.tick(499);
    assertCaller(await check.authenticate(bearer(token)));
    server.tick(1);
    assertRefused(await check.authenticate(bearer(token)), 'unauthenticated');
  });

  it('refuses a token that is not valid yet, with no clock tolerance', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const nbf = server.nowS() + 1;
    const token = await server.sign(server.payload(AUDIENCE, user, home, { nbf }));
    assertRefused(await check.authenticate(bearer(token)), 'unauthenticated');
    server.tick(1000);
    assertCaller(await check.authenticate(bearer(token)));
  });

  it('refuses a token from the second it expires, with no clock tolerance', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const token = await server.sign(server.payload(AUDIENCE, user, home, { exp: server.nowS() + 10 }));
    server.tick(9_999);
    assertCaller(await check.authenticate(bearer(token)));
    server.tick(1);
    assertRefused(await check.authenticate(bearer(token)), 'unauthenticated');
  });
});

describe('the audience', () => {
  it('needs the one audience the caller passes in, alone or in a list', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const withAud = async (aud: unknown) => check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home, { aud }))));
    assertCaller(await withAud(AUDIENCE));
    assertCaller(await withAud(['https://issuer.example.test/userinfo', AUDIENCE]));
    for (const aud of [undefined, 'https://other.example.test/mcp', [], ['https://other.example.test/mcp'], `${AUDIENCE}/`, AUDIENCE.toUpperCase(), 'https://wishlist.example.test']) {
      assertRefused(await withAud(aud), 'unauthenticated');
    }
  });
});

describe('fetching the keys', () => {
  it('fetches keys only from the listed issuer, and not for an unlisted one', async () => {
    const server = await fakeKeyServer();
    const other = await fakeKeyServer({ issuer: 'https://other.example.test/' });
    const check = checkFor(server);
    assertRefused(await check.authenticate(bearer(await other.sign(other.payload(AUDIENCE, user, home)))), 'unauthenticated');
    assert.deepEqual(server.state.fetched, []);
    // An issuer that differs only in case or a trailing slash isn't the listed one.
    for (const iss of ['https://ISSUER.example.test/', 'https://issuer.example.test', 'https://issuer.example.test//']) {
      assertRefused(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home, { iss })))), 'unauthenticated');
    }
    assert.deepEqual(server.state.fetched, []);
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))));
    assert.deepEqual(server.state.fetched, [server.keysUrl]);
  });

  it('refetches for an unknown key ID at most once every 30 seconds', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))));
    assert.equal(server.keyFetches(), 1);

    server.tick(KEY_FETCH_COOLDOWN_MS);
    // The first one may fetch, doesn't find its key, and is refused; the rest are inside the limit.
    assertRefused(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home), 'unknown-0'))), 'unauthenticated');
    for (let i = 1; i < 20; i++) {
      await assert.rejects(check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home), `unknown-${i}`))), IssuerKeysUnavailableError);
    }
    assert.equal(server.keyFetches(), 2);

    // A key published inside the limit: an internal error until the limit ends, then it verifies.
    server.tick(KEY_FETCH_COOLDOWN_MS - 1);
    const fresh = await server.addKey();
    const signedWithFresh = await server.sign(server.payload(AUDIENCE, user, home), fresh);
    await assert.rejects(check.authenticate(bearer(signedWithFresh)), IssuerKeysUnavailableError);
    assert.equal(server.keyFetches(), 2);
    server.tick(1);
    assertCaller(await check.authenticate(bearer(signedWithFresh)));
    assert.equal(server.keyFetches(), 3);

    // A token still not found after that fetch is refused as unauthenticated, and the limit starts again.
    server.tick(KEY_FETCH_COOLDOWN_MS);
    const never = await server.sign(server.payload(AUDIENCE, user, home), 'never');
    assertRefused(await check.authenticate(bearer(never)), 'unauthenticated');
    assert.equal(server.keyFetches(), 4);
    await assert.rejects(check.authenticate(bearer(never)), IssuerKeysUnavailableError);
    assert.equal(server.keyFetches(), 4);
  });

  it('takes a key ID unknown on the very first fetch as unauthenticated, not an internal error', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    assertRefused(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home), 'unknown'))), 'unauthenticated');
    assert.equal(server.keyFetches(), 1);
  });

  it('tries each key that shares a key ID, and refuses only if none verifies', async () => {
    const server = await fakeKeyServer();
    const real = server.state.currentKeyId;
    const { publicKey } = await generateKeyPair('ES256', { extractable: true });
    const decoy = { ...(await exportJWK(publicKey)), kid: real, alg: 'ES256', use: 'sig' };
    for (const decoyFirst of [true, false]) {
      const fetchWithDuplicate = (async (input: string | URL, init?: RequestInit) => {
        const body = (await (await server.fetch(input, init)).json()) as { keys: unknown[] };
        return new Response(JSON.stringify({ keys: decoyFirst ? [decoy, ...body.keys] : [...body.keys, decoy] }), { status: 200 });
      }) as typeof fetch;
      const check = checkFor(server, { fetch: fetchWithDuplicate });
      assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home), real))));
      server.tick(KEY_FETCH_COOLDOWN_MS);
      // A token signed by neither key is refused, not an internal error.
      assertRefused(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home), 'not-published'))), 'unauthenticated');
      const stranger = await generateKeyPair('ES256');
      const forged = await new CompactSign(new TextEncoder().encode(JSON.stringify(server.payload(AUDIENCE, user, home))))
        .setProtectedHeader({ alg: 'ES256', kid: real })
        .sign(stranger.privateKey);
      assertRefused(await check.authenticate(bearer(forged)), 'unauthenticated');
    }
  });

  it('refuses a keysUrl on another origin than its issuer, in every mode', () => {
    const claims = { provider: 'auth0' as const, namespace: 'https://claims.example.test/' };
    const cases: Array<[string, string, string[]]> = [
      ['https://a.test/', 'https://b.test/jwks.json', ['production', 'development', 'test']],
      ['https://a.test/', 'https://a.test:8443/jwks.json', ['production']],
      ['https://a.test/', 'https://keys.a.test/jwks.json', ['production']],
      ['http://127.0.0.1:4000/', 'http://127.0.0.1:4001/jwks.json', ['development', 'test']],
      ['http://127.0.0.1:4000/', 'http://127.0.0.2:4000/jwks.json', ['development', 'test']],
      ['http://127.0.0.1:4000/', 'https://127.0.0.1:4000/jwks.json', ['development', 'test']],
    ];
    for (const [issuer, keysUrl, modes] of cases) {
      for (const mode of modes) {
        assert.throws(() => createTokenCheck({ mode, audience: AUDIENCE, trustedIssuers: [{ issuer, keysUrl, claims }] }), /own origin/, `${mode} ${issuer} ${keysUrl}`);
      }
    }
    // The same origin, on any path, is fine; so is an explicit default port.
    createTokenCheck({ audience: AUDIENCE, trustedIssuers: [{ issuer: 'https://a.test/', keysUrl: 'https://a.test:443/some/where/jwks.json', claims }] });
  });

  it('fetches afresh at 5 minutes, so a withdrawn key stops working', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const oldKey = server.state.currentKeyId;
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))));
    await server.addKey();
    server.withdrawKey(oldKey);

    server.tick(KEYS_REFRESH_AFTER_MS - 1);
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home), oldKey))));
    assert.equal(server.keyFetches(), 1);

    server.tick(1);
    assertRefused(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home), oldKey))), 'unauthenticated');
    assert.equal(server.keyFetches(), 2);
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))));
  });

  it('keeps the last keys working until they are 10 minutes old while the issuer is unreachable, then fails as an internal error', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const fetchedAt = server.state.clock;
    const now = async () => check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home))));
    assertCaller(await now());
    server.state.down = true;

    for (const at of [KEYS_REFRESH_AFTER_MS, 8 * 60_000, KEYS_DROPPED_AFTER_MS - 1]) {
      server.state.clock = fetchedAt + at;
      assertCaller(await now());
    }

    server.tick(1);
    await assert.rejects(now(), IssuerKeysUnavailableError);
    server.tick(60 * 60_000);
    await assert.rejects(now(), IssuerKeysUnavailableError);

    // Once the issuer is back, the next allowed fetch restores the check.
    server.state.down = false;
    server.tick(KEY_FETCH_COOLDOWN_MS);
    assertCaller(await now());
  });

  it('stops a withdrawn key within 10 minutes even if every fetch since has failed', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const oldKey = server.state.currentKeyId;
    const signedWithOld = async () => check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home), oldKey)));
    assertCaller(await signedWithOld());
    server.withdrawKey(oldKey);
    server.state.down = true;
    for (let minutes = 1; minutes < 10; minutes++) {
      server.tick(60_000);
      assertCaller(await signedWithOld());
    }
    server.tick(60_000);
    await assert.rejects(signedWithOld(), IssuerKeysUnavailableError);
  });

  it('names the key address and nothing from the token when it cannot tell', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))));
    const forged = await server.sign(server.payload(AUDIENCE, user, home), 'made-up-key');
    const error = await check.authenticate(bearer(forged)).then(
      () => assert.fail('expected it to reject'),
      (e: unknown) => e as Error,
    );
    assert.ok(error instanceof IssuerKeysUnavailableError);
    assert.equal(error.name, 'IssuerKeysUnavailableError');
    assert.ok(error.message.includes(server.keysUrl));
    for (const secret of ['made-up-key', user, home, forged]) assert.ok(!error.message.includes(secret));
  });

  it('refuses a token whose published key is unusable, rather than failing', async () => {
    const server = await fakeKeyServer();
    const weak = generateKeyPairSync('rsa', { modulusLength: 1024 });
    const strong = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwk = (key: KeyObject, kid: string) => ({ ...key.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' });
    const keys = [
      jwk(weak.publicKey, 'weak'),
      { kty: 'RSA', kid: 'broken', alg: 'RS256', n: '!!', e: 'AQAB' },
      jwk(strong.privateKey, 'private'),
      jwk(weak.publicKey, 'shared'),
      jwk(strong.publicKey, 'shared'),
    ];
    const check = checkFor(server, { fetch: (async () => new Response(JSON.stringify({ keys }))) as typeof fetch });
    // jose won't sign with a weak key either, so sign with node:crypto.
    const signed = (kid: string, key: KeyObject) => {
      const text = [{ alg: 'RS256', kid }, server.payload(AUDIENCE, user, home)].map((part) => base64url(JSON.stringify(part))).join('.');
      return bearer(`${text}.${sign('sha256', Buffer.from(text), key).toString('base64url')}`);
    };
    for (const kid of ['weak', 'broken', 'private', 'shared']) assertRefused(await check.authenticate(signed(kid, weak.privateKey)), 'unauthenticated');
    assertRefused(await check.authenticate(signed('private', strong.privateKey)), 'unauthenticated');
    // The weak key beside it doesn't stop the good one.
    assertCaller(await check.authenticate(signed('shared', strong.privateKey)));
  });

  it('fails a token whose key cannot be fetched while the issuer is unreachable as an internal error, not unauthenticated', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const knownKey = server.state.currentKeyId;
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))));
    server.state.down = true;
    const newKey = await server.addKey();
    const signedWithNewKey = await server.sign(server.payload(AUDIENCE, user, home), newKey);

    // The refetch it triggers fails.
    server.tick(KEY_FETCH_COOLDOWN_MS);
    await assert.rejects(check.authenticate(bearer(signedWithNewKey)), IssuerKeysUnavailableError);
    // Inside the cooldown that follows, still an internal error, with no new fetch.
    const fetches = server.keyFetches();
    await assert.rejects(check.authenticate(bearer(signedWithNewKey)), IssuerKeysUnavailableError);
    assert.equal(server.keyFetches(), fetches);
    // Meanwhile a token whose key is known still works.
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home), knownKey))));
  });

  it('measures elapsed time apart from the system clock when given no hook for either', async (t) => {
    const server = await fakeKeyServer();
    t.mock.timers.enable({ apis: ['Date'], now: server.state.clock });
    const check = createTokenCheck({ audience: AUDIENCE, trustedIssuers: [server.trustedIssuer], fetch: server.fetch });
    const now = async () => {
      server.state.clock = Date.now();
      return check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home))));
    };
    assertCaller(await now());
    server.state.down = true;
    t.mock.timers.setTime(Date.now() - 60 * 60_000);
    assertCaller(await now());
    assert.equal(server.keyFetches(), 1);
  });

  it('takes its measure of elapsed time from the hook', async () => {
    const server = await fakeKeyServer();
    let elapsed = 0;
    const check = checkFor(server, { elapsed: () => elapsed });
    const now = async () => check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home))));
    assertCaller(await now());
    server.tick(-60 * 60_000);
    assertCaller(await now());
    assert.equal(server.keyFetches(), 1);
    elapsed = KEYS_REFRESH_AFTER_MS;
    assertCaller(await now());
    assert.equal(server.keyFetches(), 2);
  });

  it('fails as an internal error when no keys were ever fetched', async () => {
    const server = await fakeKeyServer();
    server.state.down = true;
    const check = checkFor(server);
    const token = await server.sign(server.payload(AUDIENCE, user, home));
    await assert.rejects(check.authenticate(bearer(token)), IssuerKeysUnavailableError);
    await assert.rejects(check.authenticate(bearer(token)), IssuerKeysUnavailableError);
    assert.equal(server.keyFetches(), 1);
  });

  it('still refuses a bad token plainly while the issuer is unreachable', async () => {
    const server = await fakeKeyServer();
    server.state.down = true;
    const check = checkFor(server);
    assertRefused(await check.authenticate(bearer('a.b.c')), 'unauthenticated');
    const other = await fakeKeyServer({ issuer: 'https://other.example.test/' });
    assertRefused(await check.authenticate(bearer(await other.sign(other.payload(AUDIENCE, user, home)))), 'unauthenticated');
  });
});
