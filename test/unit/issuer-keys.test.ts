import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { exportJWK, generateKeyPair, type JWK } from 'jose';
import {
  createIssuerKeys,
  IssuerKeysUnavailableError,
  KEY_FETCH_COOLDOWN_MS,
  KEYS_DROPPED_AFTER_MS,
  KEYS_REFRESH_AFTER_MS,
} from '../../src/issuer-keys.ts';

async function publicJwk(kid: string): Promise<JWK> {
  const { publicKey } = await generateKeyPair('ES256', { extractable: true });
  return { ...(await exportJWK(publicKey)), kid, alg: 'ES256', use: 'sig' };
}

/** A fake issuer endpoint and clock, so every fetch and every second is under the test's control. */
function fakeIssuer(initial: JWK[]) {
  const state = {
    clock: 1_000_000,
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
    fetch: fetchImpl,
  });
  const getKey = (kid: string) => keys.getKey({ alg: 'ES256', kid }, { payload: '', signature: '' });
  return { state, getKey };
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

  it('refreshes keys after the refresh age, and keeps the old ones if that fails', async () => {
    const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
    await getKey('k1');
    state.clock += KEYS_REFRESH_AFTER_MS;
    state.respond = () => new Response('down', { status: 500 });
    await getKey('k1');
    assert.equal(state.fetches, 2);
    // Inside the cooldown, the stale keys are used without trying again.
    await getKey('k1');
    assert.equal(state.fetches, 2);
  });

  it('drops keys that could not be refreshed for too long', async () => {
    const { state, getKey } = fakeIssuer([await publicJwk('k1')]);
    await getKey('k1');
    state.respond = () => new Response('down', { status: 500 });
    state.clock += KEYS_DROPPED_AFTER_MS;
    await assert.rejects(getKey('k1'), IssuerKeysUnavailableError);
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
