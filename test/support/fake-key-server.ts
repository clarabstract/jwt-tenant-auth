import { randomUUID } from 'node:crypto';
import { CompactSign, exportJWK, generateKeyPair, type CryptoKey, type JWK } from 'jose';
import type { TrustedIssuer } from '../../src/index.ts';

/**
 * An https issuer that exists only as a fake `fetch`, with a clock the test
 * moves by hand. Nothing listens on a socket and nothing sleeps.
 */
export async function fakeKeyServer(options: { issuer?: string; namespace?: string } = {}) {
  const issuer = options.issuer ?? 'https://issuer.example.test/';
  const keysUrl = `${issuer}.well-known/jwks.json`;
  const namespace = options.namespace ?? 'https://claims.example.test/';
  const keys = new Map<string, { privateKey: CryptoKey; publicJwk: JWK }>();
  const published = new Set<string>();

  const state = {
    /** Milliseconds since the epoch, as the token check sees it. */
    clock: Date.UTC(2026, 11, 1, 12, 0, 0),
    /** Every URL fetched, in order. */
    fetched: [] as string[],
    /** When true, every fetch fails as if the issuer can't be reached. */
    down: false,
    currentKeyId: '',
  };

  async function addKey(): Promise<string> {
    const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
    const kid = randomUUID();
    keys.set(kid, { privateKey, publicJwk: { ...(await exportJWK(publicKey)), kid, alg: 'ES256', use: 'sig' } });
    published.add(kid);
    state.currentKeyId = kid;
    return kid;
  }
  await addKey();

  const fetchImpl = (async (input: string | URL) => {
    const url = String(input);
    state.fetched.push(url);
    if (state.down) throw new TypeError('fetch failed');
    if (url !== keysUrl) return new Response('not found', { status: 404 });
    return new Response(JSON.stringify({ keys: [...published].map((kid) => keys.get(kid)!.publicJwk) }), { status: 200 });
  }) as typeof fetch;

  const nowS = () => Math.floor(state.clock / 1000);

  /** Signs the payload's JSON text as it is, with a stranger's key if `kid` isn't one of these. */
  async function signText(payload: string, kid = state.currentKeyId): Promise<string> {
    const signer = keys.get(kid)?.privateKey ?? (await generateKeyPair('ES256')).privateKey;
    return new CompactSign(new TextEncoder().encode(payload)).setProtectedHeader({ alg: 'ES256', kid, typ: 'at+jwt' }).sign(signer);
  }

  return {
    state,
    issuer,
    keysUrl,
    namespace,
    fetch: fetchImpl,
    now: () => state.clock,
    trustedIssuer: { issuer, keysUrl, claims: { provider: 'auth0', namespace } } as TrustedIssuer,
    /** Fetches that went to this issuer's keys. */
    keyFetches: () => state.fetched.filter((u) => u === keysUrl).length,
    tick(ms: number) {
      state.clock += ms;
    },
    addKey,
    withdrawKey(kid: string) {
      published.delete(kid);
    },
    nowS,
    /** A payload valid now, for `audience`, for one user in one tenant. */
    payload(audience: string, userId: string, tenantId: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
      return {
        iss: issuer,
        sub: 'auth0|someone',
        aud: audience,
        iat: nowS(),
        exp: nowS() + 300,
        scope: 'wishlist:read',
        [`${namespace}user_id`]: userId,
        [`${namespace}tenants`]: { [tenantId]: ['MEMBER'] },
        ...overrides,
      };
    },
    /** Signs a payload; a key `undefined` in the payload removes that claim. */
    sign(payload: Record<string, unknown>, kid = state.currentKeyId): Promise<string> {
      return signText(JSON.stringify(payload), kid);
    },
    signText,
  };
}

export type FakeKeyServer = Awaited<ReturnType<typeof fakeKeyServer>>;
