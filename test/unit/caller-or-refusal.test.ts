// How a surface sorts one token check's result: a caller, a refusal in its own
// form, or an internal error that has already been logged.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { callerOrRefusal, type AuthenticateResult } from '../../src/index.ts';

function memoryLogger() {
  const entries: { level: 'error' | 'warn'; message: string; details?: Record<string, unknown> }[] = [];
  return {
    entries,
    error(message: string, details?: Record<string, unknown>) {
      entries.push({ level: 'error', message, ...(details ? { details } : {}) });
    },
    warn(message: string, details?: Record<string, unknown>) {
      entries.push({ level: 'warn', message, ...(details ? { details } : {}) });
    },
  };
}

const caller = { userId: 'u', tenantId: 't', roles: [], scopes: [] };

describe('callerOrRefusal', () => {
  it('gives back a caller, and each refusal with its message, logging nothing', async () => {
    const logger = memoryLogger();
    const results: AuthenticateResult[] = [
      { ok: true, caller, tenants: ['t', 'b'] },
      { ok: false, outcome: 'unauthenticated', message: 'No token.' },
      { ok: false, outcome: 'tenantNotNamed', message: 'Choose a tenant.', tenants: ['a', 'b'] },
      { ok: false, outcome: 'badInput', message: 'Malformed.' },
      { ok: false, outcome: 'notAllowed', message: 'Not your tenant.' },
    ];
    for (const result of results) assert.equal(await callerOrRefusal(async () => result, logger), result);
    assert.deepEqual(logger.entries, []);
  });

  it('makes a check that throws internal, logged with the context', async () => {
    const logger = memoryLogger();
    const sorted = await callerOrRefusal(
      async () => {
        throw new Error('broken');
      },
      logger,
      { path: '/x' },
    );
    assert.deepEqual(sorted, { ok: false, outcome: 'internal' });
    assert.equal(logger.entries.length, 1);
    assert.equal(logger.entries[0]!.message, 'authenticate failed');
    assert.equal(logger.entries[0]!.details?.['path'], '/x');
  });

  it('makes anything that is neither a caller nor a refusal internal, logged at error', async () => {
    const tenants = ['t'];
    const odd = [undefined, null, {}, { ok: true }, { ok: true, caller: null, tenants }, { ok: true, caller: {}, tenants }, { ok: true, caller: { ...caller, tenantId: undefined }, tenants }, { ok: true, caller: { ...caller, roles: 'ADMIN' }, tenants }, { ok: 1, caller, tenants }, { ok: true, caller }, { ok: true, caller, tenants: 't' }, 'x', 42, { ok: false, outcome: 'other', message: 'x' }, { ok: false, outcome: 'badInput' }, { ok: false, outcome: 'tenantNotNamed', message: 'x' }, { ok: false, outcome: 'tenantNotNamed', message: 'x', tenants: 'a' }, { ok: false, outcome: 'tenantNotNamed', tenants }, { ok: false, outcome: 'internal' }];
    for (const result of odd) {
      const logger = memoryLogger();
      assert.deepEqual(await callerOrRefusal(async () => result as never, logger), { ok: false, outcome: 'internal' }, JSON.stringify(result));
      assert.equal(logger.entries[0]?.level, 'error');
      assert.equal(logger.entries[0]?.message, 'authenticate returned something that is neither a caller nor a refusal');
    }
  });

  it('turns a check that throws before it gives a promise into internal too', async () => {
    const check = (() => {
      throw new TypeError('not a promise');
    }) as never;
    assert.deepEqual(await callerOrRefusal(check, memoryLogger()), { ok: false, outcome: 'internal' });
  });

  it('never logs a token, wherever a failed check left one', async () => {
    const token = `${Buffer.from('{"alg":"RS256"}').toString('base64url')}.eyJzdWIiOiJ4In0.c2lnbmF0dXJl`;
    const loop = new Error(`loop ${token}`);
    loop.cause = loop;
    const thrown = [new Error(`bad header: Bearer ${token}`, { cause: new Error(token) }), `Bearer ${token}`, { token }, [token], loop, new Error('bearer opaque-token-value')];
    const named = new Error(`keys for ${token}`);
    named.name = 'IssuerKeysUnavailableError';
    for (const error of [...thrown, named]) {
      const logger = memoryLogger();
      assert.deepEqual(await callerOrRefusal(() => Promise.reject(error), logger), { ok: false, outcome: 'internal' });
      assert.equal(logger.entries.length, 1);
      assert.doesNotMatch(JSON.stringify(logger.entries), /eyJ|c2lnbmF0dXJl|opaque-token/);
    }
    const logger = memoryLogger();
    await callerOrRefusal(async () => ({ ok: token, outcome: token }) as never, logger);
    assert.doesNotMatch(JSON.stringify(logger.entries), /eyJ/);
  });
});
