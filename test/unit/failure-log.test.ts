// A token naming a trusted issuer and a key it hasn't published fails the
// token check with IssuerKeysUnavailableError, answered as a 500. Anyone can
// forge one, so each must not write an error line with a stack: it is
// logged at warn, without one, at most once per 30 seconds.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { callerOrRefusal, IssuerKeysUnavailableError, type FailureLogger } from '../../src/index.ts';

const ISSUER_KEYS_LOG_INTERVAL_MS = 30_000;

const failWith = (logger: FailureLogger, error: unknown, context?: Record<string, unknown>) => callerOrRefusal(() => Promise.reject(error), logger, context);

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

const unavailable = () =>
  new IssuerKeysUnavailableError('The key a token names is not among the keys fetched from https://a.example/jwks.json less than 30 s ago', {
    cause: new Error('no applicable key found in the JSON Web Key Set'),
  });

describe('logging a check that failed', () => {
  it('logs unavailable issuer keys at warn, without a stack, once per 30 seconds', async (t) => {
    // Far from any earlier test's clock, so the process-wide limit starts afresh.
    t.mock.timers.enable({ apis: ['Date'], now: 1e15 });
    const logger = memoryLogger();
    for (let i = 0; i < 50; i++) await failWith(logger, unavailable());
    assert.equal(logger.entries.length, 1);
    assert.equal(logger.entries[0]!.level, 'warn');
    assert.equal(typeof logger.entries[0]!.details?.['suppressed'], 'number');
    assert.match(String((logger.entries[0]!.details?.['error'] as { message: string }).message), /https:\/\/a\.example\/jwks\.json/);
    assert.doesNotMatch(JSON.stringify(logger.entries), /\bat \S+ \(|stack|no applicable key/i, 'no stack or cause');

    t.mock.timers.tick(ISSUER_KEYS_LOG_INTERVAL_MS - 1);
    await failWith(logger, unavailable());
    assert.equal(logger.entries.length, 1, 'still inside the 30 seconds');
    t.mock.timers.tick(1);
    await failWith(logger, unavailable());
    assert.equal(logger.entries.length, 2);
    assert.equal(logger.entries[1]!.details?.['suppressed'], 50, 'says how many it left out');
  });

  it('tells the error by its name, so another copy of this package counts too', async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: 2e15 });
    const logger = memoryLogger();
    const copy = new Error('keys unavailable');
    copy.name = 'IssuerKeysUnavailableError';
    await failWith(logger, copy, { path: '/x' });
    assert.equal(logger.entries[0]!.level, 'warn');
    assert.equal(logger.entries[0]!.details?.['path'], '/x');
  });

  it('logs every other failure of the token check at error, with its stack', async () => {
    const logger = memoryLogger();
    for (let i = 0; i < 3; i++) await failWith(logger, new Error('the token check broke'));
    assert.equal(logger.entries.length, 3);
    assert.ok(logger.entries.every((e) => e.level === 'error' && e.message === 'authenticate failed'));
    assert.match(JSON.stringify(logger.entries[0]!.details), /stack/);
  });
});
