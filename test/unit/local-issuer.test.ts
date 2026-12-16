import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { startLocalIssuer, type LocalIssuer, type LocalTokenRequest } from '../../src/local-issuer.ts';
import { createTokenCheck, IssuerKeysUnavailableError, type TokenCheckSettings } from '../../src/index.ts';
import { bearer, wireId } from '../support/helpers.ts';

const src = fileURLToPath(new URL('../../src/', import.meta.url));
const AUDIENCE = 'https://wishlist.example.test';
const user = wireId();
const home = wireId();

const request = (overrides: Partial<LocalTokenRequest> = {}): LocalTokenRequest => ({ audience: AUDIENCE, userId: user, tenants: { [home]: ['MEMBER'] }, ...overrides });

const checkFor = (issuer: LocalIssuer, extra: Partial<TokenCheckSettings> = {}) =>
  createTokenCheck({ mode: 'test', audience: AUDIENCE, trustedIssuers: [issuer.trustedIssuer], ...extra });

async function publishedKeys(issuer: LocalIssuer): Promise<Array<Record<string, unknown>>> {
  return ((await (await fetch(issuer.trustedIssuer.keysUrl)).json()) as { keys: Array<Record<string, unknown>> }).keys;
}

const part = (token: string, index: number) => JSON.parse(Buffer.from(token.split('.')[index]!, 'base64url').toString()) as Record<string, unknown>;

describe('starting the local token issuer', () => {
  it('starts only in development or test mode, named exactly', async () => {
    for (const mode of [undefined, '', 'production', 'Development', 'TEST', 'dev', 'testing', 'test ', ' development', 'development-x', 42, null]) {
      await assert.rejects(startLocalIssuer({ mode: mode as string }), /development and tests/, String(mode));
    }
    for (const mode of ['development', 'test']) {
      const issuer = await startLocalIssuer({ mode });
      await issuer.close();
    }
  });

  it('ignores NODE_ENV: development or test there does not let it start without the mode', async () => {
    const saved = process.env.NODE_ENV;
    try {
      for (const value of ['development', 'test']) {
        process.env.NODE_ENV = value;
        await assert.rejects(startLocalIssuer({} as never), /development and tests/);
        await assert.rejects(startLocalIssuer(undefined as never), /development and tests/);
      }
    } finally {
      if (saved === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = saved;
    }
  });

  it('listens on the port it is given, and rejects when it cannot', async () => {
    const first = await startLocalIssuer({ mode: 'test' });
    const port = Number(new URL(first.trustedIssuer.issuer).port);
    await assert.rejects(startLocalIssuer({ mode: 'test', port }), { code: 'EADDRINUSE' });
    await assert.rejects(startLocalIssuer({ mode: 'test', port: 70_000 }), Error);
    await first.close();
    const second = await startLocalIssuer({ mode: 'test', port });
    assert.equal(second.trustedIssuer.issuer, first.trustedIssuer.issuer);
    await second.close();
  });

  it('can be listed only by a token check in development or test mode', async () => {
    const issuer = await startLocalIssuer({ mode: 'test' });
    try {
      for (const mode of [undefined, 'production', 'Test', 'staging']) {
        assert.throws(() => createTokenCheck({ mode, audience: 'x', trustedIssuers: [issuer.trustedIssuer] } as never), TypeError, String(mode));
      }
      for (const mode of ['development', 'test']) checkFor(issuer, { mode });
    } finally {
      await issuer.close();
    }
  });

  it('signs with a key made when it starts, with a new key ID, different each time', async () => {
    const first = await startLocalIssuer({ mode: 'test' });
    const second = await startLocalIssuer({ mode: 'test' });
    try {
      const [[a], [b]] = [await publishedKeys(first), await publishedKeys(second)];
      assert.notEqual(a!.kid, b!.kid);
      assert.notEqual(a!.x, b!.x);
    } finally {
      await Promise.all([first.close(), second.close()]);
    }
  });

  it('is not reachable from the verification entry point', async () => {
    // Only local-issuer.ts may mention it; nothing the main entry loads imports it.
    for (const file of await readdir(src)) {
      if (file === 'local-issuer.ts') continue;
      const text = await readFile(src + file, 'utf8');
      assert.doesNotMatch(text, /from ['"][^'"]*local-issuer/, `${file} imports the local issuer`);
    }
  });
});

describe('a running local issuer', () => {
  let issuer: LocalIssuer;
  before(async () => {
    issuer = await startLocalIssuer({ mode: 'test' });
  });
  after(() => issuer.close());

  it('offers only its trusted-issuer entry, tokens, rotation and closing', () => {
    assert.deepEqual(Object.keys(issuer).sort(), ['close', 'issueToken', 'rotateKey', 'trustedIssuer']);
  });

  it('listens on loopback and publishes its public key and nothing secret', async () => {
    assert.match(issuer.trustedIssuer.issuer, /^http:\/\/127\.0\.0\.1:\d+\/$/);
    const keys = await publishedKeys(issuer);
    assert.equal(keys.length, 1);
    assert.deepEqual(Object.keys(keys[0]!).sort(), ['alg', 'crv', 'kid', 'kty', 'use', 'x', 'y']);
  });

  it('never hands out a token over http: everything but the keys is a bare 404', async () => {
    const { issuer: origin, keysUrl } = issuer.trustedIssuer;
    const body = JSON.stringify({ audience: AUDIENCE, userId: user, tenants: {}, grant_type: 'client_credentials' });
    for (const path of ['', 'token', 'oauth/token', 'issueToken', 'authorize', '.well-known/openid-configuration', '.well-known/jwks.json?token=1']) {
      for (const init of [{ method: 'GET' }, { method: 'POST', body }]) {
        const response = await fetch(origin + path, init);
        assert.equal(response.status, 404, `${init.method} /${path}`);
        assert.equal(await response.text(), '');
      }
    }
    for (const method of ['POST', 'PUT', 'DELETE']) assert.equal((await fetch(keysUrl, { method })).status, 404, method);
  });

  it('issues tokens the token check accepts, as the caller asked for', async () => {
    const result = await checkFor(issuer).authenticate(bearer(await issuer.issueToken(request({ scopes: ['read', 'write'], defaultTenant: home }))));
    assert.deepEqual(result, { ok: true, caller: { userId: user, tenantId: home, roles: ['MEMBER'], scopes: ['read', 'write'] }, tenants: [home] });
  });

  it('puts iat and a 300-second exp in by default, and no default tenant', async () => {
    const payload = part(await issuer.issueToken(request()), 1);
    assert.equal((payload.exp as number) - (payload.iat as number), 300);
    assert.ok(Math.abs((payload.iat as number) - Date.now() / 1000) < 5);
    assert.equal(Object.keys(payload).some((name) => name.endsWith('default_tenant')), false);
    const past = part(await issuer.issueToken(request({ expiresIn: -10 })), 1);
    assert.equal((past.exp as number) - (past.iat as number), -10);
  });

  it('applies extra claims last, unchecked, and leaves out the undefined ones', async () => {
    const claims = JSON.parse('{"__proto__": {"a": 1}, "iss": "https://other.example.test/", "extra": 5}') as Record<string, unknown>;
    const payload = part(await issuer.issueToken(request({ claims: { ...claims, iat: undefined } })), 1);
    assert.equal(payload.iss, 'https://other.example.test/');
    assert.equal(payload.extra, 5);
    assert.equal('iat' in payload, false);
    const check = checkFor(issuer);
    for (const bad of [{ iat: undefined }, { exp: undefined }, { aud: 'https://other.example.test' }, { iss: 'https://other.example.test/' }]) {
      const result = await check.authenticate(bearer(await issuer.issueToken(request({ claims: bad }))));
      assert.equal(result.ok === false && result.outcome, 'unauthenticated', JSON.stringify(bad));
    }
  });
});

describe("rotating a local issuer's key", () => {
  it('signs with the new key and keeps the old one published unless told to retire it', async () => {
    const issuer = await startLocalIssuer({ mode: 'test' });
    try {
      const kidOf = async () => part(await issuer.issueToken(request()), 0).kid;
      const ids = async () => (await publishedKeys(issuer)).map((key) => key.kid);
      const first = await kidOf();
      assert.equal(await issuer.rotateKey(), undefined);
      const second = await kidOf();
      assert.notEqual(second, first);
      assert.deepEqual(await ids(), [first, second]);
      assert.equal(await issuer.rotateKey({ retire: true }), undefined);
      const third = await kidOf();
      assert.deepEqual(await ids(), [first, third]);
    } finally {
      await issuer.close();
    }
  });

  it("is seen by a token check once its clock is past the fetch limit, and a retired key's tokens stop", async () => {
    const issuer = await startLocalIssuer({ mode: 'test' });
    try {
      let ahead = 0;
      const check = checkFor(issuer, { now: () => Date.now() + ahead });
      const old = await issuer.issueToken(request({ expiresIn: 3600 }));
      assert.equal((await check.authenticate(bearer(old))).ok, true);
      await issuer.rotateKey({ retire: true });
      const fresh = await issuer.issueToken(request({ expiresIn: 3600 }));
      await assert.rejects(check.authenticate(bearer(fresh)), IssuerKeysUnavailableError);
      ahead = 30_000;
      assert.equal((await check.authenticate(bearer(fresh))).ok, true);
      const result = await check.authenticate(bearer(old)).catch((error: unknown) => error);
      assert.ok(result instanceof IssuerKeysUnavailableError, 'gone from the keys just fetched, so it might be new until the next fetch');
      ahead = 60_000;
      const refused = await check.authenticate(bearer(old));
      assert.equal(refused.ok === false && refused.outcome, 'unauthenticated');
    } finally {
      await issuer.close();
    }
  });

  it('leaves tokens usable for at most 10 minutes after it closes', async () => {
    const issuer = await startLocalIssuer({ mode: 'test' });
    let ahead = 0;
    const check = checkFor(issuer, { now: () => Date.now() + ahead });
    const token = await issuer.issueToken(request({ expiresIn: 3600 }));
    assert.equal((await check.authenticate(bearer(token))).ok, true);
    await issuer.close();
    ahead = 9 * 60_000;
    assert.equal((await check.authenticate(bearer(token))).ok, true);
    ahead = 10 * 60_000;
    await assert.rejects(check.authenticate(bearer(token)), IssuerKeysUnavailableError);
  });
});
