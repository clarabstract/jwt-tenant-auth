import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { startLocalIssuer } from '../../src/local-issuer.ts';
import { createTokenCheck } from '../../src/index.ts';

const src = fileURLToPath(new URL('../../src/', import.meta.url));

describe('the local token issuer', () => {
  it('does not start when NODE_ENV is production', async () => {
    const saved = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      await assert.rejects(startLocalIssuer(), /development and tests/);
    } finally {
      if (saved === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = saved;
    }
  });

  it('is not reachable from the verification entry point', async () => {
    // Only local-issuer.ts may mention it; nothing the main entry loads imports it.
    for (const file of await readdir(src)) {
      if (file === 'local-issuer.ts') continue;
      const text = await readFile(src + file, 'utf8');
      assert.doesNotMatch(text, /from ['"][^'"]*local-issuer/, `${file} imports the local issuer`);
    }
    const main = await import('../../src/index.ts');
    assert.equal('startLocalIssuer' in main, false);
  });

  it('listens on loopback only and publishes its keys and discovery document like a real issuer', async () => {
    const issuer = await startLocalIssuer({ algorithm: 'RS256' });
    try {
      assert.match(issuer.issuer, /^http:\/\/127\.0\.0\.1:\d+\/$/);
      const discovery = (await (await fetch(`${issuer.issuer}.well-known/openid-configuration`)).json()) as Record<string, unknown>;
      assert.equal(discovery.issuer, issuer.issuer);
      assert.equal(discovery.jwks_uri, issuer.keysUrl);
      const set = (await (await fetch(issuer.keysUrl)).json()) as { keys: Array<Record<string, unknown>> };
      assert.deepEqual(set.keys.map((k) => k.kid), [issuer.currentKeyId]);
      for (const key of set.keys) {
        for (const secret of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k']) assert.equal(key[secret], undefined, `published ${secret}`);
      }
      const rotated = await issuer.rotateKey({ retire: true });
      assert.deepEqual(issuer.publishedKeyIds(), [rotated]);
    } finally {
      await issuer.close();
    }
  });

  it('signs with each algorithm the token check allows, and the check accepts each', async () => {
    const tenant = '1'.repeat(26);
    for (const algorithm of ['ES256', 'RS256', 'PS256', 'EdDSA'] as const) {
      const issuer = await startLocalIssuer({ algorithm });
      try {
        const token = await issuer.issueToken({ audience: 'x', userId: '0'.repeat(26), tenants: { [tenant]: ['MEMBER'] } });
        assert.equal(JSON.parse(Buffer.from(token.split('.')[0]!, 'base64url').toString()).alg, algorithm);
        const check = createTokenCheck({ audience: 'x', trustedIssuers: [issuer.trustedIssuer] });
        const result = await check.authenticate(new Headers({ authorization: `Bearer ${token}` }));
        assert.equal(result.ok, true, algorithm);
      } finally {
        await issuer.close();
      }
    }
  });
});
