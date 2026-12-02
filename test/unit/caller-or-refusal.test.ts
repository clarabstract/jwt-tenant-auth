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
  it('gives back a caller with its tenants, and each refusal with its message, logging nothing', async () => {
    const logger = memoryLogger();
    const results: AuthenticateResult[] = [
      { ok: true, caller, tenants: ['t'] },
      { ok: false, outcome: 'unauthenticated', message: 'No token.' },
      { ok: false, outcome: 'badInput', message: 'Choose a tenant.', tenants: ['a', 'b'] },
      { ok: false, outcome: 'notAllowed', message: 'Not your tenant.' },
    ];
    for (const result of results) assert.deepEqual(await callerOrRefusal(async () => result, logger), result);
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
    const odd = [undefined, null, {}, { ok: true }, { ok: true, caller }, { ok: true, caller: null, tenants: [] }, { ok: false, outcome: 'other', message: 'x' }, { ok: false, outcome: 'badInput' }];
    for (const result of odd) {
      const logger = memoryLogger();
      assert.deepEqual(await callerOrRefusal(async () => result as never, logger), { ok: false, outcome: 'internal' }, JSON.stringify(result));
      assert.equal(logger.entries[0]?.message, 'authenticate returned something that is neither a caller nor a refusal');
    }
  });
});
