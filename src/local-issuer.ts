// A token issuer for development and tests only. It serves its public keys
// over HTTP on the loopback interface, the way a real issuer publishes them,
// so a token check pointed at it runs the same fetch, cache and refetch path
// as in production. It starts only when told it runs in development or test
// mode, it never reads the environment, and the verification entry point
// (`jwt-tenant-auth`) never imports it.
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomUUID } from 'node:crypto';
import { CompactSign, exportJWK, generateKeyPair, type CryptoKey, type JWK } from 'jose';
import { assertNamespace, CLAIM_NAMES } from './claims.ts';
import { runModeOf } from './mode.ts';
import type { TrustedIssuer } from './types.ts';

export type LocalIssuerAlgorithm = 'ES256' | 'RS256' | 'PS256' | 'EdDSA';

export interface LocalIssuerOptions {
  /**
   * Required: exactly `'development'` or `'test'`. Any other value, or none,
   * is production, and the issuer refuses to start.
   */
  mode?: string;
  /** Milliseconds since the epoch, for `iat` and `exp` of issued tokens. Default `Date.now`. */
  now?: () => number;
  /** Claim namespace for the Auth0-shaped claims. Default `https://local-issuer.test/`. */
  namespace?: string;
  /** Default ES256 (fast to generate). */
  algorithm?: LocalIssuerAlgorithm;
  /** Loopback port; default any free port. */
  port?: number;
}

export interface LocalTokenRequest {
  audience: string | string[];
  /** Internal user ID, wire form. */
  userId: string;
  /** Tenant ID (wire form) to role names. */
  tenants: Record<string, string[]>;
  defaultTenant?: string;
  scopes?: string[];
  /** Seconds from now. Default 300. */
  expiresIn?: number;
  /** Extra or replacement claims, applied last. A value of undefined removes the claim. */
  claims?: Record<string, unknown>;
}

export interface LocalIssuer {
  /** The `iss` value of its tokens, `http://127.0.0.1:<port>/`. */
  readonly issuer: string;
  /** Where it publishes its keys. */
  readonly keysUrl: string;
  readonly namespace: string;
  /** The entry to put in `trustedIssuers`. */
  readonly trustedIssuer: TrustedIssuer;
  /** Key ID tokens are signed with now. */
  readonly currentKeyId: string;
  /** Key IDs in the published key set. */
  publishedKeyIds(): string[];
  /** How many times the key set has been fetched. */
  readonly keyFetches: number;
  /** A token with the framework's claims, signed with the current key. */
  issueToken(request: LocalTokenRequest): Promise<string>;
  /** Signs any payload and header with the current key (or `keyId`), for building malformed tokens in tests. */
  signToken(payload: Record<string, unknown>, header?: Record<string, unknown>, keyId?: string): Promise<string>;
  /** Makes a new current key. The old one stays published unless `retire` is true. */
  rotateKey(options?: { retire?: boolean }): Promise<string>;
  /** Stops publishing a key; it can still sign through `signToken`. */
  unpublishKey(keyId: string): void;
  close(): Promise<void>;
}

interface IssuerKey {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JWK;
}

export async function startLocalIssuer(options: LocalIssuerOptions = {}): Promise<LocalIssuer> {
  const mode = runModeOf(options.mode);
  if (mode === 'production') {
    throw new Error('The local token issuer is for development and tests: it starts only with mode "development" or "test", and never in production');
  }
  const clock = options.now ?? (() => Date.now());
  const namespace = options.namespace ?? 'https://local-issuer.test/';
  assertNamespace(namespace);
  const alg = options.algorithm ?? 'ES256';

  const keys = new Map<string, IssuerKey>();
  const published = new Set<string>();
  let current = await makeKey(alg);
  keys.set(current.kid, current);
  published.add(current.kid);
  let keyFetches = 0;

  const server: Server = createServer((req, res) => {
    const path = (req.url ?? '').split('?')[0];
    if (req.method === 'GET' && path === '/.well-known/jwks.json') {
      keyFetches++;
      const body = JSON.stringify({ keys: [...published].map((kid) => keys.get(kid)!.publicJwk) });
      res.writeHead(200, { 'content-type': 'application/jwk-set+json', 'cache-control': 'no-store' });
      res.end(body);
      return;
    }
    if (req.method === 'GET' && path === '/.well-known/openid-configuration') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ issuer, jwks_uri: keysUrl, id_token_signing_alg_values_supported: [alg] }));
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 0, '127.0.0.1', () => resolve());
  });
  const { port } = server.address() as AddressInfo;
  const issuer = `http://127.0.0.1:${port}/`;
  const keysUrl = `${issuer}.well-known/jwks.json`;

  async function signToken(payload: Record<string, unknown>, header: Record<string, unknown> = {}, keyId?: string): Promise<string> {
    const key = keyId === undefined ? current : keys.get(keyId);
    if (!key) throw new Error(`No key ${keyId}`);
    return new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
      .setProtectedHeader({ alg, kid: key.kid, typ: 'at+jwt', ...header } as { alg: string })
      .sign(key.privateKey);
  }

  async function issueToken(request: LocalTokenRequest): Promise<string> {
    const now = Math.floor(clock() / 1000);
    const payload: Record<string, unknown> = {
      iss: issuer,
      // A provider subject unlike the internal user ID, so nothing can mistake one for the other.
      sub: `local|${randomUUID()}`,
      aud: request.audience,
      iat: now,
      exp: now + (request.expiresIn ?? 300),
      scope: (request.scopes ?? []).join(' '),
      [namespace + CLAIM_NAMES.userId]: request.userId,
      [namespace + CLAIM_NAMES.tenants]: request.tenants,
    };
    if (request.defaultTenant !== undefined) payload[namespace + CLAIM_NAMES.defaultTenant] = request.defaultTenant;
    for (const [name, value] of Object.entries(request.claims ?? {})) {
      if (value === undefined) delete payload[name];
      else payload[name] = value;
    }
    return signToken(payload);
  }

  return {
    issuer,
    keysUrl,
    namespace,
    trustedIssuer: { issuer, keysUrl, claims: { provider: 'auth0', namespace } },
    get currentKeyId() {
      return current.kid;
    },
    publishedKeyIds: () => [...published],
    get keyFetches() {
      return keyFetches;
    },
    issueToken,
    signToken,
    async rotateKey({ retire = false } = {}) {
      const next = await makeKey(alg);
      keys.set(next.kid, next);
      published.add(next.kid);
      if (retire) published.delete(current.kid);
      current = next;
      return next.kid;
    },
    unpublishKey(keyId) {
      published.delete(keyId);
    },
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
        server.closeAllConnections();
      }),
  };
}

async function makeKey(alg: LocalIssuerAlgorithm): Promise<IssuerKey> {
  const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true, ...(alg === 'EdDSA' ? { crv: 'Ed25519' } : {}) });
  const kid = randomUUID();
  const publicJwk = { ...(await exportJWK(publicKey)), kid, alg, use: 'sig' };
  return { kid, privateKey, publicJwk };
}
