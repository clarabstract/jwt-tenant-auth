// What each entry point offers, and nothing more. The type-level half of this
// file is checked by `npm run typecheck`.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as main from '../../src/index.ts';
import * as local from '../../src/local-issuer.ts';
import type { Auth0CallerClaims } from '../../src/index.ts';
import { startSigningIssuer } from '../support/signing-issuer.ts';
import { bearer, wireId } from '../support/helpers.ts';

describe('the entry points', () => {
  it('export exactly the public API', () => {
    assert.deepEqual(Object.keys(main).sort(), ['AUTH0_CLAIM_SUFFIXES', 'IssuerKeysUnavailableError', 'TENANT_HEADER', 'callerOrRefusal', 'createTokenCheck']);
    assert.deepEqual(Object.keys(local), ['startLocalIssuer']);
    assert.equal(main.TENANT_HEADER, 'Tenant-Id');
    assert.deepEqual(main.AUTH0_CLAIM_SUFFIXES, { userId: 'user_id', tenants: 'tenants', defaultTenant: 'default_tenant' });
  });
});

describe('Auth0CallerClaims', () => {
  it('describes claims the token check reads', async () => {
    type Namespace = 'https://example.org/';
    const [user, home, work] = [wireId(), wireId(), wireId()];
    const claims: Auth0CallerClaims<Namespace> = {
      'https://example.org/user_id': user,
      'https://example.org/tenants': { [home]: ['EDITOR', 'VIEWER'], [work]: [] },
      'https://example.org/default_tenant': work,
    };
    // @ts-expect-error The tenants claim is always written.
    const noTenants: Auth0CallerClaims<Namespace> = { 'https://example.org/user_id': user };
    assert.ok(noTenants);

    const issuer = await startSigningIssuer({ namespace: 'https://example.org/' satisfies Namespace });
    try {
      const now = Math.floor(Date.now() / 1000);
      const token = await issuer.signToken({ iss: issuer.issuer, aud: 'x', iat: now, exp: now + 60, ...claims });
      const check = main.createTokenCheck({ mode: 'test', audience: 'x', trustedIssuers: [issuer.trustedIssuer] });
      assert.deepEqual(await check.authenticate(bearer(token)), { ok: true, caller: { userId: user, tenantId: work, roles: [], scopes: [] }, tenants: [home, work] });
    } finally {
      await issuer.close();
    }
  });
});

describe('the signature algorithms', () => {
  it('accepts each one the token check allows', async () => {
    for (const algorithm of ['RS256', 'PS256', 'ES256', 'EdDSA', 'Ed25519'] as const) {
      const issuer = await startSigningIssuer({ algorithm });
      try {
        const token = await issuer.issueToken({ audience: 'x', userId: wireId(), tenants: { [wireId()]: ['MEMBER'] } });
        const check = main.createTokenCheck({ mode: 'test', audience: 'x', trustedIssuers: [issuer.trustedIssuer] });
        assert.equal((await check.authenticate(bearer(token))).ok, true, algorithm);
      } finally {
        await issuer.close();
      }
    }
  });
});
