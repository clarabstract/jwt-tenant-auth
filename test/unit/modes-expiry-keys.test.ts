// The token check against an https issuer that exists only as a fake fetch,
// with a clock the test moves: run modes, the expiry window, the audience,
// and when keys are fetched, kept and dropped.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { CompactSign, exportJWK, generateKeyPair } from 'jose';
import {
  createTokenCheck,
  IssuerKeysUnavailableError,
  KEY_FETCH_COOLDOWN_MS,
  KEYS_DROPPED_AFTER_MS,
  KEYS_REFRESH_AFTER_MS,
  EXPIRY_CLOCK_TOLERANCE_S,
  MAX_EXPIRY_AHEAD_S,
  runModeOf,
  type AuthenticateResult,
  type TokenCheckSettings,
} from '../../src/index.ts';
import { fakeKeyServer, type FakeKeyServer } from '../support/fake-key-server.ts';
import { bearer, wireId } from '../support/helpers.ts';

const AUDIENCE = 'https://wishlist.example.test/mcp';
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
  it('is production unless the mode is exactly development or test', () => {
    assert.equal(runModeOf('development'), 'development');
    assert.equal(runModeOf('test'), 'test');
    for (const value of [undefined, null, '', 'production', 'prod', 'Development', 'DEVELOPMENT', 'Test', 'dev', 'testing', 'test ', ' test', 'development\n', 1, {}, ['test']]) {
      assert.equal(runModeOf(value), 'production', JSON.stringify(value));
    }
  });

  it('runs in production mode when told none, and accepts an https issuer there', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    assert.equal(check.mode, 'production');
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))));
  });

  it('never reads NODE_ENV: development there still means production here', async () => {
    const server = await fakeKeyServer();
    const saved = process.env.NODE_ENV;
    process.env.NODE_ENV = 'development';
    try {
      const http = { issuer: 'http://127.0.0.1:9/', keysUrl: 'http://127.0.0.1:9/jwks.json', claims: server.trustedIssuer.claims };
      assert.throws(() => createTokenCheck({ audience: AUDIENCE, trustedIssuers: [http] }), TypeError);
      assert.equal(checkFor(server).mode, 'production');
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
    for (const mode of [undefined, 'production', 'Development', 'TEST', 'dev', 'staging', 'test-e2e']) {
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

  it('refuses the old tenantHeader setting rather than ignoring it', async () => {
    const server = await fakeKeyServer();
    assert.throws(() => checkFor(server, { tenantHeader: 'X-Tenant-Id' } as never), /tenantHeader/);
  });
});

describe('the token lifetime', () => {
  it('refuses a token with no expiry', async () => {
    const server = await fakeKeyServer();
    assertRefused(await checkFor(server).authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home, { exp: undefined })))), 'unauthenticated');
  });

  it('accepts an expiry a day ahead plus the clock tolerance and refuses one a second further', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const exp = server.nowS() + MAX_EXPIRY_AHEAD_S + EXPIRY_CLOCK_TOLERANCE_S;
    assert.equal(MAX_EXPIRY_AHEAD_S, 86_400);
    assert.equal(EXPIRY_CLOCK_TOLERANCE_S, 300);
    // an issuer's exact 24-hour token, seen by a service whose clock is behind by up to the tolerance
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home, { exp: server.nowS() + MAX_EXPIRY_AHEAD_S })))));
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home, { exp })))));
    assertRefused(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home, { exp: exp + 1 })))), 'unauthenticated');
    assertRefused(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home, { exp: exp + 365 * 86_400 })))), 'unauthenticated');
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

  it('fetches afresh after 10 minutes, so a withdrawn key stops working', async () => {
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

  it('keeps the last keys working for up to an hour while the issuer is unreachable, then fails as an internal error', async () => {
    const server = await fakeKeyServer();
    const check = checkFor(server);
    const fetchedAt = server.state.clock;
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))));
    server.state.down = true;

    for (const at of [KEYS_REFRESH_AFTER_MS, 30 * 60_000, KEYS_DROPPED_AFTER_MS - 1]) {
      server.state.clock = fetchedAt + at;
      assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))));
    }

    server.tick(1);
    await assert.rejects(check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))), IssuerKeysUnavailableError);

    // Once the issuer is back, the next allowed fetch restores the check.
    server.state.down = false;
    server.tick(KEY_FETCH_COOLDOWN_MS);
    assertCaller(await check.authenticate(bearer(await server.sign(server.payload(AUDIENCE, user, home)))));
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
