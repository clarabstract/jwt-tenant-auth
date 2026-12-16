// A token naming a trusted issuer and a key it hasn't published fails the
// token check with IssuerKeysUnavailableError, answered as a 500. Anyone can
// forge one, so each must not write an error line with a stack: it is
// logged at warn, without one, at most once per 30 seconds.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { inspect } from 'node:util';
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

describe('keeping tokens out of the log', () => {
  const b64 = (text: string) => Buffer.from(text).toString('base64url');
  const SIGNATURE = 'c2lnbmF0dXJlLW9mLXRoZS10b2tlbg';
  const tokenOf = (header: string, claims: string) => `${b64(`${header}"alg":"RS256","kid":"k"}`)}.${b64(`${claims}"sub":"someone"}`)}.${SIGNATURE}`;
  const token = tokenOf('{', '{');

  /** Everything the logger got, at full depth: JSON shows a `Headers` as `{}`. */
  const shown = (entries: unknown) => inspect(entries, { depth: Infinity, showHidden: true, maxStringLength: Infinity, maxArrayLength: Infinity });
  function assertNoToken(entries: unknown): void {
    const text = shown(entries);
    for (const part of token.split('.')) assert.ok(!text.includes(part), text);
  }

  const unavailableNow = () => new IssuerKeysUnavailableError('no keys from https://a.example/jwks.json');
  /** The three ways a check fails, each with a log line of its own. */
  const failures: Record<string, () => Promise<never>> = {
    'a check that throws': () => Promise.reject(new Error('broken')),
    'issuer keys that are unavailable': () => Promise.reject(unavailableNow()),
    'a result that is neither': async () => ({ ok: 'odd' }) as never,
  };

  const loop: Record<string, unknown> = { token };
  loop['self'] = loop;
  const contexts: Record<string, Record<string, unknown>> = {
    'a string': { authorization: `Bearer ${token}`, bare: token },
    "an address's query": { path: `/mcp?access_token=${token}&x=1` },
    "a field's name": { [token]: 1, inner: { [`Bearer ${token}`]: 1 } },
    'an object and an array': { request: { headers: [{ authorization: token }, [token]] } },
    'an error': { failure: new TypeError(`bad ${token}`, { cause: new Error(token) }) },
    'objects of other kinds': {
      headers: new Headers({ authorization: `Bearer ${token}` }),
      url: new URL(`https://a.example/?t=${token}`),
      map: new Map([[token, token]]),
      bytes: Buffer.from(token),
      get: () => token,
      symbol: Symbol(token),
    },
    itself: loop,
  };

  let clock = 3e15;
  for (const [failure, check] of Object.entries(failures)) {
    for (const [where, context] of Object.entries(contexts)) {
      it(`takes a token in ${where} out of the context of ${failure}`, async (t) => {
        // Each on its own far-off clock, so the warn limit never hides a line.
        t.mock.timers.enable({ apis: ['Date'], now: (clock += 1e9) });
        const logger = memoryLogger();
        assert.deepEqual(await callerOrRefusal(check, logger, context), { ok: false, outcome: 'internal' });
        assert.equal(logger.entries.length, 1);
        assertNoToken(logger.entries);
      });
    }
  }

  it('logs the rest of a context as it is, an object of another kind by its type, and five levels at most', async () => {
    const logger = memoryLogger();
    const context = { path: '/x', n: 1, big: 2n, yes: true, nothing: null, missing: undefined, list: ['a', { b: 'c' }], url: new URL('https://a.example/'), deep: { 2: { 3: { 4: { 5: {} } } } } };
    await failWith(logger, new Error('broken'), context);
    const { error: _error, ...logged } = logger.entries[0]!.details!;
    assert.deepEqual(logged, { ...context, url: 'object', deep: { 2: { 3: { 4: { 5: 'object' } } } } });
    assert.ok(context.url instanceof URL, 'the context itself is left alone');
  });

  it("takes a token out of an error's name", async () => {
    const logger = memoryLogger();
    const error = new Error('broken', { cause: Object.assign(new Error('inner'), { name: token }) });
    error.name = `Failed ${token}`;
    await failWith(logger, error);
    assertNoToken(logger.entries);
    assert.equal((logger.entries[0]!.details?.['error'] as { name: string }).name, 'Failed [token]');
  });

  const opens = ['', ' ', '\n', '\r\n', '\t', ' '.repeat(50), '\uFEFF'].flatMap((before) => ['', ' ', '\n'].map((after) => `${before}{${after}`));
  for (const header of opens) {
    it(`takes out a token whose header starts ${JSON.stringify(header)}, whatever its claims start with and whatever is around it`, async () => {
      for (const claims of opens) {
        const spaced = tokenOf(header, claims);
        const texts = ['', 'Bearer ', 'Bearer%20', '?t=', '%3D', '"', 'token_', 'a.b.'].flatMap((before) =>
          ['', '.', '&x=1', '.txt'].map((after) => before + spaced + after),
        );
        const logger = memoryLogger();
        await failWith(logger, new Error('broken'), { texts });
        const logged = logger.entries[0]!.details!['texts'] as string[];
        assert.equal(logged.length, texts.length);
        for (const [i, text] of logged.entries()) {
          for (const part of spaced.split('.')) assert.ok(!text.includes(part), `${JSON.stringify(claims)}: ${texts[i]} became ${text}`);
        }
      }
    });
  }

  /** What `text` becomes in the log. */
  async function logged(text: string): Promise<unknown> {
    const logger = memoryLogger();
    await failWith(logger, new Error('broken'), { text });
    return logger.entries[0]!.details!['text'];
  }

  const separators = [' ', '   ', '\t', '\n', '\r\n', ':', ': ', '=', '+', '%20', '%09', ' "', " '", ' \\"', '":"'];
  const values = ['SECRETopaque', 'SECRET.a_b~c+d/e-f=='];
  for (const between of separators) {
    it(`takes out the value after Bearer and ${JSON.stringify(between)}`, async () => {
      for (const value of values) {
        for (const bearer of ['Bearer', 'bearer', 'BEARER']) {
          for (const before of ['', '"', '%22', '%3D', '_', 'Authorization: ']) {
            assert.equal(await logged(before + bearer + between + value), `${before}${bearer} [token]`);
          }
        }
      }
    });
  }

  for (const first of separators) {
    it(`takes the word Bearer for the word again, not for the value, after Bearer and ${JSON.stringify(first)}`, async () => {
      for (const second of separators) {
        for (const value of values) {
          for (const bearer of ['Bearer', 'bearer']) {
            for (const text of [bearer + first + bearer + second + value, bearer + first + bearer + second + bearer + first + value]) {
              assert.equal(await logged(text), `${bearer} [token]`, JSON.stringify(text));
            }
          }
        }
      }
    });
  }

  it('takes out a value that only starts with Bearer, and leaves what ends a repeated one', async () => {
    assert.equal(await logged('Bearer BearerSECRET'), 'Bearer [token]');
    assert.equal(await logged('Bearer Bearer, x'), 'Bearer [token], x');
    assert.equal(await logged('Bearer Bearer'), 'Bearer [token]');
  });

  const bearerFields: [Record<string, unknown>, Record<string, unknown>][] = [
    [{ Bearer: 'SECRETopaque' }, { Bearer: '[token]' }],
    [{ bearer: 'SECRETopaque two' }, { bearer: '[token] two' }],
    [{ auth: { 'X-Bearer': 'Bearer SECRETopaque' } }, { auth: { 'X-Bearer': '[token]' } }],
    [{ list: [{ BEARER: 'SECRETopaque' }] }, { list: [{ BEARER: '[token]' }] }],
    ...[{ bearer: '' }, { bearer: true }, { scheme: 'Bearer', method: 'GET' }].map((same): [Record<string, unknown>, Record<string, unknown>] => [same, same]),
  ];
  for (const [context, expected] of bearerFields) {
    it(`logs the context ${JSON.stringify(context)} as ${JSON.stringify(expected)}`, async (t) => {
      t.mock.timers.enable({ apis: ['Date'], now: (clock += 1e9) }); // so the warn limit never hides a line
      for (const [error, level] of [[new Error('broken'), 'error'], [unavailableNow(), 'warn']] as const) {
        const logger = memoryLogger();
        await failWith(logger, error, context);
        assert.equal(logger.entries[0]!.level, level);
        const { error: _error, suppressed: _suppressed, ...rest } = logger.entries[0]!.details!;
        assert.deepEqual(rest, expected);
      }
    });
  }

  it('takes out each of several bearer values, and ends a value at a comma', async () => {
    assert.equal(await logged('Bearer aaa, Bearer bbb'), 'Bearer [token], Bearer [token]');
    assert.equal(await logged('Bearer "a,b"'), 'Bearer [token],b"');
  });

  it("logs a failure whose error's message isn't text by the message's type", async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: clock });
    for (const message of [undefined, 42, Symbol('odd'), Object.create(null) as object]) {
      for (const error of [new Error('broken'), unavailableNow()]) {
        Object.defineProperty(error, 'message', { value: message });
        const logger = memoryLogger();
        t.mock.timers.setTime((clock += 1e9)); // so the warn limit never hides a line
        assert.deepEqual(await callerOrRefusal(() => Promise.reject(error), logger), { ok: false, outcome: 'internal' });
        assert.equal(logger.entries.length, 1);
        assert.equal((logger.entries[0]!.details!['error'] as { message: string }).message, typeof message);
      }
    }
  });

  for (const field of ['name', 'message', 'stack', 'cause']) {
    it(`logs a failure with an error whose ${field} throws when it is read`, async (t) => {
      t.mock.timers.enable({ apis: ['Date'], now: clock });
      const throwing = (error: Error) =>
        Object.defineProperty(error, field, {
          get() {
            throw new Error('SECRETthrown');
          },
        });
      const cases: { error: unknown; context?: Record<string, unknown>; level: 'error' | 'warn' }[] = [
        { error: throwing(new Error('broken')), level: 'error' },
        // Without a name to tell it by, it is a failure like any other.
        { error: throwing(unavailableNow()), level: field === 'name' ? 'error' : 'warn' },
        { error: new Error('outer', { cause: throwing(new Error('broken')) }), level: 'error' },
        { error: new Error('outer'), context: { failure: throwing(new Error('broken')), list: [throwing(unavailableNow())] }, level: 'error' },
        { error: unavailableNow(), context: { failure: throwing(new Error('broken')) }, level: 'warn' },
      ];
      for (const { error, context, level } of cases) {
        const logger = memoryLogger();
        t.mock.timers.setTime((clock += 1e9)); // so the warn limit never hides a line
        assert.deepEqual(await callerOrRefusal(() => Promise.reject(error), logger, context), { ok: false, outcome: 'internal' });
        assert.deepEqual(logger.entries.map((entry) => entry.level), [level]);
        assert.ok(!shown(logger.entries).includes('SECRETthrown'));
      }
    });
  }

  it('logs the word unreadable for each field that throws', async () => {
    const error = new Error('broken');
    for (const field of ['name', 'message', 'stack', 'cause']) {
      Object.defineProperty(error, field, {
        get() {
          throw new Error('SECRETthrown');
        },
      });
    }
    const logger = memoryLogger();
    await failWith(logger, error);
    assert.deepEqual(logger.entries[0]!.details!['error'], { name: 'unreadable', message: 'unreadable', stack: 'unreadable', cause: { thrown: 'unreadable' } });
  });

  it('reads each field of an error once, and logs that reading', async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: (clock += 1e9) });
    for (const name of ['Error', 'IssuerKeysUnavailableError']) {
      const reads: Record<string, number> = {};
      const error = new Error('broken');
      for (const [field, value] of Object.entries({ name, message: 'first', stack: 'first', cause: 'first' })) {
        Object.defineProperty(error, field, {
          get() {
            reads[field] = (reads[field] ?? 0) + 1;
            return reads[field] === 1 ? value : 'SECRETsecond';
          },
        });
      }
      const logger = memoryLogger();
      await failWith(logger, error);
      assert.equal(logger.entries.length, 1);
      const details = logger.entries[0]!.details!['error'] as Record<string, unknown>;
      assert.equal(details['name'], name);
      assert.equal(details['message'], 'first');
      assert.ok(Object.values(reads).every((count) => count === 1), JSON.stringify(reads));
    }
  });

  it('leaves ordinary text and addresses alone', async () => {
    const texts = [
      'https://eyes.example.test/.well-known/jwks.json',
      'https://www.eyeglasses.com/a.b.c',
      'https://example.eu.auth0.com/',
      'node_modules/jose/dist/webapi/jwt/verify.js',
      '10.20.30.40',
      'BearerTokenError: x',
      'node_modules/express-bearer-token/lib/index.js:3:4',
      'src/bearer.ts:12:3',
      '{"scheme":"Bearer","n":1}',
      'basic, bearer, or none',
    ];
    for (const text of [...texts, `GET ${texts[0]} failed`]) {
      const logger = memoryLogger();
      await failWith(logger, new Error(text), { path: text });
      assert.equal(logger.entries[0]!.details?.['path'], text);
      assert.equal((logger.entries[0]!.details?.['error'] as { message: string }).message, text);
    }
  });
});
