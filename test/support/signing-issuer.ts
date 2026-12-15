import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomUUID } from 'node:crypto';
import { CompactSign, exportJWK, generateKeyPair, type CryptoKey, type JWK } from 'jose';
import type { TrustedIssuer } from '../../src/index.ts';
import type { LocalTokenRequest } from '../../src/local-issuer.ts';

/**
 * An issuer on loopback HTTP for these tests only. Unlike the package's own
 * local issuer it signs any payload and header, with any algorithm the token
 * check allows, counts its key fetches, and picks its claim namespace.
 */
export async function startSigningIssuer(
  options: { algorithm?: 'ES256' | 'RS256' | 'PS256' | 'EdDSA' | 'Ed25519'; namespace?: string } = {},
) {
  const alg = options.algorithm ?? 'ES256';
  const namespace = options.namespace ?? 'https://signing-issuer.test/';

  interface Key {
    kid: string;
    privateKey: CryptoKey;
    publicJwk: JWK;
  }
  async function makeKey(): Promise<Key> {
    const { privateKey, publicKey } = await generateKeyPair(alg);
    const kid = randomUUID();
    return { kid, privateKey, publicJwk: { ...(await exportJWK(publicKey)), kid, alg, use: 'sig' } };
  }

  const keys = new Map<string, Key>();
  const published = new Set<string>();
  let current = await makeKey();
  keys.set(current.kid, current);
  published.add(current.kid);
  let keyFetches = 0;

  const server = createServer((_req, res) => {
    keyFetches++;
    res.writeHead(200, { 'content-type': 'application/jwk-set+json' });
    res.end(JSON.stringify({ keys: [...published].map((kid) => keys.get(kid)!.publicJwk) }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  const keysUrl = `${issuer}jwks.json`;

  /** Signs any payload and header with the current key, or the one `keyId` names. */
  async function signToken(payload: Record<string, unknown>, header: Record<string, unknown> = {}, keyId = current.kid): Promise<string> {
    const key = keys.get(keyId)!;
    return new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
      .setProtectedHeader({ alg, kid: key.kid, typ: 'at+jwt', ...header } as { alg: string })
      .sign(key.privateKey);
  }

  return {
    issuer,
    keysUrl,
    namespace,
    trustedIssuer: { issuer, keysUrl, claims: { provider: 'auth0', namespace } } satisfies TrustedIssuer,
    get currentKeyId() {
      return current.kid;
    },
    get keyFetches() {
      return keyFetches;
    },
    signToken,
    issueToken(request: LocalTokenRequest): Promise<string> {
      const now = Math.floor(Date.now() / 1000);
      return signToken({
        iss: issuer,
        sub: `local|${randomUUID()}`,
        aud: request.audience,
        iat: now,
        exp: now + (request.expiresIn ?? 300),
        scope: (request.scopes ?? []).join(' '),
        [`${namespace}user_id`]: request.userId,
        [`${namespace}tenants`]: request.tenants,
        [`${namespace}default_tenant`]: request.defaultTenant,
        ...request.claims,
      });
    },
    async rotateKey({ retire = false } = {}): Promise<void> {
      const next = await makeKey();
      keys.set(next.kid, next);
      published.add(next.kid);
      if (retire) published.delete(current.kid);
      current = next;
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

export type SigningIssuer = Awaited<ReturnType<typeof startSigningIssuer>>;
