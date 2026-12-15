import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import { exportJWK, generateKeyPair, type JWK } from 'jose';
import { createIssuerKeys, IssuerKeysUnavailableError } from '../../src/issuer-keys.ts';

const KEY_FETCH_COOLDOWN_MS = 30_000;
const KEYS_REFRESH_AFTER_MS = 5 * 60_000;
const KEYS_DROPPED_AFTER_MS = 10 * 60_000;

async function publicJwk(kid: string): Promise<JWK> {
  const { publicKey } = await generateKeyPair('ES256', { extractable: true });
  return { ...(await exportJWK(publicKey)), kid, alg: 'ES256', use: 'sig' };
}

/** A fake issuer endpoint and clock, so every fetch and every second is under the test's control. */
function fakeIssuer(initial: JWK[], options: { apart?: boolean } = {}) {
  const state = {
    clock: 1_000_000,
    /** Elapsed time, used only when it is measured `apart` from the clock. */
    elapsed: 5_000,
    fetches: 0,
    keys: initial,
    respond: undefined as undefined | (() => Response | Promise<Response>),
  };
  const fetchImpl = (async () => {
    state.fetches++;
    if (state.respond) return state.respond();
    return new Response(JSON.stringify({ keys: state.keys }), { status: 200 });
  }) as typeof fetch;
  const keys = createIssuerKeys(new URL('https://issuer.example.test/.well-known/jwks.json'), {
    now: () => state.clock,
    ...(options.apart ? { elapsed: () => state.elapsed } : {}),
    fetch: fetchImpl,
  });
  const getKey = (kid: string) => keys.getKey({ alg: 'ES256', kid }, { payload: '', signature: '' });
  return { state, keys, getKey };
}

describe('fetching an issuer’s keys', () => {
  it('fetches on first use and then serves from memory', async () => {
    const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
    await getKey('k1');
    await getKey('k1');
    assert.equal(state.fetches, 1);
  });

  it('shares one fetch between concurrent first uses', async () => {
    const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
    await Promise.all(Array.from({ length: 20 }, () => getKey('k1')));
    assert.equal(state.fetches, 1);
  });

  it('refetches for an unknown key ID at most once per cooldown', async () => {
    const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
    await getKey('k1');
    state.clock += KEY_FETCH_COOLDOWN_MS;
    state.keys = [...state.keys, await publicJwk('k2')];
    await getKey('k2');
    assert.equal(state.fetches, 2);

    state.keys = [...state.keys, await publicJwk('k3')];
    state.clock += KEY_FETCH_COOLDOWN_MS - 1;
    // Too soon to fetch again: the key may be new, so this is an internal error, not a refusal of the token.
    await assert.rejects(getKey('k3'), IssuerKeysUnavailableError);
    await assert.rejects(getKey('nope'), IssuerKeysUnavailableError);
    assert.equal(state.fetches, 2);

    state.clock += 1;
    await getKey('k3');
    assert.equal(state.fetches, 3);
  });

  it('counts a failed fetch toward the cooldown', async () => {
    const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
    state.respond = () => new Response('down', { status: 503 });
    await assert.rejects(getKey('k1'), IssuerKeysUnavailableError);
    await assert.rejects(getKey('k1'), IssuerKeysUnavailableError);
    assert.equal(state.fetches, 1);
    state.respond = undefined;
    state.clock += KEY_FETCH_COOLDOWN_MS;
    await getKey('k1');
    assert.equal(state.fetches, 2);
  });

  it('refreshes keys at 5 minutes old, and keeps the old ones if that fails', async () => {
    const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
    await getKey('k1');
    state.clock += KEYS_REFRESH_AFTER_MS - 1;
    await getKey('k1');
    assert.equal(state.fetches, 1);
    state.clock += 1;
    state.respond = () => new Response('down', { status: 500 });
    await getKey('k1');
    assert.equal(state.fetches, 2);
    // Inside the cooldown, the stale keys are used without trying again.
    await getKey('k1');
    assert.equal(state.fetches, 2);
  });

  it('never uses keys from 10 minutes old, whether a fetch fails or is not allowed yet', async () => {
    const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
    await getKey('k1');
    state.respond = () => new Response('down', { status: 500 });
    state.clock += KEYS_DROPPED_AFTER_MS - 1;
    await getKey('k1');
    assert.equal(state.fetches, 2);
    state.clock += 1;
    // Inside the cooldown of the failed fetch a millisecond ago: no fetch, and still not used.
    await assert.rejects(getKey('k1'), IssuerKeysUnavailableError);
    assert.equal(state.fetches, 2);
    state.clock += KEY_FETCH_COOLDOWN_MS;
    await assert.rejects(getKey('k1'), IssuerKeysUnavailableError);
    assert.equal(state.fetches, 3);
    state.respond = undefined;
    state.clock += KEY_FETCH_COOLDOWN_MS;
    await getKey('k1');
  });

  it("counts the keys' age from when the fetch began, not from when it ended", async () => {
    const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
    const startedAt = state.clock;
    state.respond = () => {
      const response = new Response(JSON.stringify({ keys: state.keys }), { status: 200 });
      state.clock += 4_000; // the answer takes 4 s to arrive
      return response;
    };
    await getKey('k1');
    state.respond = () => new Response('down', { status: 500 });
    state.clock = startedAt + KEYS_DROPPED_AFTER_MS - 1;
    await getKey('k1');
    state.clock = startedAt + KEYS_DROPPED_AFTER_MS;
    await assert.rejects(getKey('k1'), IssuerKeysUnavailableError);
  });

  describe('when the system clock is set, with elapsed time measured apart from it', () => {
    const HOUR_MS = 60 * 60_000;

    it('set back an hour: the keys still work and nothing is fetched', async () => {
      const { state, getKey } = fakeIssuer([await publicJwk('k1')], { apart: true });
      await getKey('k1');
      state.respond = () => new Response('down', { status: 500 });
      state.elapsed += 10_000;
      state.clock += 10_000 - HOUR_MS;
      await getKey('k1');
      assert.equal(state.fetches, 1);
      // Nor does it lift the fetch limit for a key the set lacks.
      await assert.rejects(getKey('k2'), IssuerKeysUnavailableError);
      assert.equal(state.fetches, 1);
    });

    it('set back 8 minutes: keys 9 minutes old still stop at 10 minutes of elapsed time', async () => {
      const { state, getKey } = fakeIssuer([await publicJwk('k1')], { apart: true });
      await getKey('k1');
      state.respond = () => new Response('down', { status: 500 });
      state.elapsed += 9 * 60_000;
      state.clock += 1 * 60_000;
      await getKey('k1');
      state.elapsed += 60_000 - 1;
      state.clock += 60_000 - 1;
      await getKey('k1');
      state.elapsed += 1;
      state.clock += 1;
      await assert.rejects(getKey('k1'), IssuerKeysUnavailableError);
    });

    it('moved on 2 hours while elapsed time stood still, as when a machine is suspended: the keys are not used', async () => {
      const { state, getKey } = fakeIssuer([await publicJwk('k1')], { apart: true });
      await getKey('k1');
      state.respond = () => new Response('down', { status: 500 });
      state.clock += 2 * HOUR_MS;
      await assert.rejects(getKey('k1'), IssuerKeysUnavailableError);
    });

    it('set forward an hour just after a fetch: unavailable without a fetch until the 30 seconds are up', async () => {
      const { state, getKey } = fakeIssuer([await publicJwk('k1')], { apart: true });
      await getKey('k1');
      state.elapsed += 10_000;
      state.clock += 10_000 + HOUR_MS;
      await assert.rejects(getKey('k1'), IssuerKeysUnavailableError);
      state.elapsed += 20_000 - 1;
      state.clock += 20_000 - 1;
      await assert.rejects(getKey('k1'), IssuerKeysUnavailableError);
      assert.equal(state.fetches, 1);
      state.elapsed += 1;
      state.clock += 1;
      await getKey('k1');
      assert.equal(state.fetches, 2);
    });
  });

  describe('a fetch that several calls share', () => {
    /** Holds each answer, written when the request comes, until it is let go. */
    function heldAnswers(state: ReturnType<typeof fakeIssuer>['state']) {
      let resolve = () => {};
      const promise = new Promise<void>((done) => (resolve = done));
      state.respond = async () => {
        const answer = JSON.stringify({ keys: state.keys });
        await promise;
        return new Response(answer, { status: 200 });
      };
      return resolve;
    }

    it('on first use, is too early to call a key unknown for the calls that joined it', async () => {
      const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
      const letGo = heldAnswers(state);
      const known = getKey('k1');
      state.keys = [...state.keys, await publicJwk('k2')]; // published after the issuer wrote its answer
      const joined = [getKey('k2'), getKey('k2')].map((call) => assert.rejects(call, IssuerKeysUnavailableError));
      const joinedKnown = getKey('k1');
      letGo();
      await Promise.all([known, joinedKnown, ...joined]);
      assert.equal(state.fetches, 1, 'joining causes no further fetch');
      state.respond = undefined;
      state.clock += KEY_FETCH_COOLDOWN_MS;
      await getKey('k2');
    });

    it('for a key the set lacks, refuses it only for the call that began the fetch', async () => {
      const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
      await getKey('k1');
      state.clock += KEY_FETCH_COOLDOWN_MS;
      const letGo = heldAnswers(state);
      const began = assert.rejects(getKey('made-up'), { code: 'ERR_JWKS_NO_MATCHING_KEY' });
      await setImmediate(); // until that fetch is running
      assert.equal(state.fetches, 2);
      state.keys = [...state.keys, await publicJwk('k2')];
      const joined = assert.rejects(getKey('k2'), IssuerKeysUnavailableError);
      await setImmediate();
      letGo();
      await Promise.all([began, joined]);
      assert.equal(state.fetches, 2);
    });
  });

  it('does not fetch again for a published key ID that the token uses with another algorithm', async () => {
    const { state, getKey, keys } = fakeIssuer([await publicJwk('k1')]);
    await getKey('k1');
    const asRsa = () => keys.getKey({ alg: 'RS256', kid: 'k1' }, { payload: '', signature: '' });
    // Inside the cooldown it isn't "maybe new", and after it there is nothing to fetch.
    await assert.rejects(asRsa(), { code: 'ERR_JWKS_NO_MATCHING_KEY' });
    state.clock += KEY_FETCH_COOLDOWN_MS;
    await assert.rejects(asRsa(), { code: 'ERR_JWKS_NO_MATCHING_KEY' });
    assert.equal(state.fetches, 1);
  });

  it('gives up on a fetch after 5 seconds', { timeout: 20_000 }, async () => {
    const keys = createIssuerKeys(new URL('https://issuer.example.test/jwks'), {
      fetch: ((_url: string, init: RequestInit) =>
        new Promise((_resolve, reject) => {
          // Keeps the process alive as a socket would: AbortSignal.timeout doesn't.
          const alive = setInterval(() => {}, 1_000);
          init.signal!.addEventListener('abort', () => {
            clearInterval(alive);
            reject(init.signal!.reason as Error);
          });
        })) as unknown as typeof fetch,
    });
    const began = performance.now();
    await assert.rejects(keys.getKey({ alg: 'ES256', kid: 'k1' }, { payload: '', signature: '' }), IssuerKeysUnavailableError);
    const took = performance.now() - began;
    assert.ok(took > 4_500 && took < 7_000, `took ${took} ms`);
  });

  it('throws IssuerKeysUnavailableError, not no-matching-key, for an unknown key while the issuer is down', async () => {
    const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
    await getKey('k1');
    state.respond = () => new Response('down', { status: 503 });
    state.clock += KEY_FETCH_COOLDOWN_MS;
    await assert.rejects(getKey('k2'), IssuerKeysUnavailableError);
    assert.equal(state.fetches, 2);
    // Inside the cooldown after that failure: still unavailable, no new fetch, known keys still served.
    await assert.rejects(getKey('k2'), IssuerKeysUnavailableError);
    await getKey('k1');
    assert.equal(state.fetches, 2);
    // Once a fetch works again, an unknown key is a plain no-matching-key.
    state.respond = undefined;
    state.clock += KEY_FETCH_COOLDOWN_MS;
    await assert.rejects(getKey('k2'), { code: 'ERR_JWKS_NO_MATCHING_KEY' });
    assert.equal(state.fetches, 3);
    // That fetch worked and still lacked the key, and restarted the cooldown: now it is too soon again.
    await assert.rejects(getKey('k2'), IssuerKeysUnavailableError);
    assert.equal(state.fetches, 3);
    state.clock += KEY_FETCH_COOLDOWN_MS - 1;
    await assert.rejects(getKey('k2'), IssuerKeysUnavailableError);
    assert.equal(state.fetches, 3);
    state.clock += 1;
    await assert.rejects(getKey('k2'), { code: 'ERR_JWKS_NO_MATCHING_KEY' });
    assert.equal(state.fetches, 4);
  });

  it('tries each key that shares a key ID by handing the verifier all of them', async () => {
    const { getKey } = fakeIssuer([await publicJwk('dup'), await publicJwk('dup')]);
    await assert.rejects(getKey('dup'), { code: 'ERR_JWKS_MULTIPLE_MATCHING_KEYS' });
  });

  it('drops a key the issuer stopped publishing once it refreshes', async () => {
    const { state, getKey } = fakeIssuer([await publicJwk('k1'), await publicJwk('k2')]);
    await getKey('k1');
    state.keys = state.keys.filter((k) => k.kid !== 'k1');
    state.clock += KEYS_REFRESH_AFTER_MS;
    await assert.rejects(getKey('k1'), { code: 'ERR_JWKS_NO_MATCHING_KEY' });
  });

  const badResponses: Record<string, () => Response> = {
    'a non-200 status': () => new Response(JSON.stringify({ keys: [] }), { status: 201 }),
    'a redirect': () => new Response(null, { status: 302, headers: { location: 'https://evil.example.test/' } }),
    'a body that is not JSON': () => new Response('<html>', { status: 200 }),
    'JSON that is not a key set': () => new Response(JSON.stringify({ keys: 'x' }), { status: 200 }),
    'a body over the size limit': () => new Response('x'.repeat(300 * 1024), { status: 200 }),
    'a declared length over the limit': () =>
      new Response('{}', { status: 200, headers: { 'content-length': String(10 * 1024 * 1024) } }),
  };
  for (const [name, respond] of Object.entries(badResponses)) {
    it(`throws IssuerKeysUnavailableError for ${name}`, async () => {
      const { state, getKey } = fakeIssuer([]);
      state.respond = respond;
      await assert.rejects(getKey('k1'), IssuerKeysUnavailableError);
    });
  }

  it('asks fetch not to follow redirects', async () => {
    let init: RequestInit | undefined;
    const keys = createIssuerKeys(new URL('https://issuer.example.test/jwks'), {
      fetch: (async (_url: string, i: RequestInit) => {
        init = i;
        return new Response(JSON.stringify({ keys: [await publicJwk('k1')] }));
      }) as unknown as typeof fetch,
    });
    await keys.getKey({ alg: 'ES256', kid: 'k1' }, { payload: '', signature: '' });
    assert.equal(init?.redirect, 'error');
  });

  it('refuses a private key published in the set', async () => {
    const { privateKey } = await generateKeyPair('ES256', { extractable: true });
    const { state, getKey } = fakeIssuer([{ ...(await exportJWK(privateKey)), kid: 'k1', alg: 'ES256' }]);
    await assert.rejects(getKey('k1'));
    assert.equal(state.fetches, 1);
  });
});
