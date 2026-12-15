// A token issuer for development and tests only. It serves its public keys
// over HTTP on the loopback interface, the way a real issuer publishes them,
// so a token check pointed at it runs the same fetch, cache and refetch path
// as in production. It starts only when told it runs in development or test
// mode, it never reads the environment, and the verification entry point
// (`jwt-tenant-auth`) never imports it. Tokens come only from `issueToken`,
// in this process: the HTTP server answers with public keys and nothing else.
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomUUID } from 'node:crypto';
import { CompactSign, exportJWK, generateKeyPair, type CryptoKey, type JWK } from 'jose';
import { AUTH0_CLAIM_SUFFIXES } from './claims.ts';
import { runModeOf } from './mode.ts';
import type { TrustedIssuer, WireId } from './types.ts';

const ALGORITHM = 'ES256';
const NAMESPACE = 'https://local-issuer.test/';
const KEYS_PATH = '/.well-known/jwks.json';

/** What `startLocalIssuer` takes. */
export interface LocalIssuerOptions {
  /** Has to be exactly `development` or `test`. */
  readonly mode: string;
  /** The port to listen on. Default: any free one. */
  readonly port?: number;
}

/** What a token from the local issuer says. */
export interface LocalTokenRequest {
  readonly audience: string | readonly string[];
  readonly userId: WireId;
  /** Each tenant's role names. */
  readonly tenants: {
    readonly [tenantId: WireId]: readonly string[];
  };
  /** Default: the token marks none. */
  readonly defaultTenant?: WireId;
  /** Default: none. */
  readonly scopes?: readonly string[];
  /** Seconds until it expires, or negative if past. Default: 300. */
  readonly expiresIn?: number;
  /**
   * Claims to add or replace by their full names, applied last, for
   * making a token that should be refused. `undefined` leaves the
   * claim out. Default: none.
   */
  readonly claims?: Readonly<Record<string, unknown>>;
}

/** A running local issuer. */
export interface LocalIssuer {
  /**
   * Its entry for a token check's `trustedIssuers`. The token check
   * accepts it only in development and test mode, since it is http.
   * Its `claims` is the Auth0 mapping, with a namespace of its own.
   */
  readonly trustedIssuer: TrustedIssuer;
  /**
   * A token signed with the current key, which carries `iat` as well
   * as `exp`. Its claims go unchecked.
   */
  issueToken(request: LocalTokenRequest): Promise<string>;
  /**
   * Makes a new key, publishes it and signs with it from then on. The
   * old key stays published unless `retire` is true. Default: false.
   */
  rotateKey(options?: { readonly retire?: boolean }): Promise<void>;
  /** Stops listening. */
  close(): Promise<void>;
}

interface SigningKey {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JWK;
}

/**
 * Starts a token issuer for development and tests, which publishes
 * its keys over http on `127.0.0.1` as a real issuer does over https.
 * It makes its signing key afresh each time it starts, with a new key
 * ID, and never stores it. A token check that has already fetched its
 * keys may accept its tokens for up to 10 minutes after it closes or
 * restarts, and no longer. The environment is never read.
 *
 * @throws {Error} (by rejecting) When `mode` isn't exactly
 * `development` or `test`, or the port can't be listened on.
 */
export async function startLocalIssuer(options: LocalIssuerOptions): Promise<LocalIssuer> {
  // `?.` because plain JavaScript can leave the options out.
  if (runModeOf(options?.mode) === 'production') {
    throw new Error('The local token issuer is for development and tests: it starts only with mode "development" or "test", and never in production');
  }

  let current = await makeKey();
  let published: readonly SigningKey[] = [current];

  const server = createServer((req, res) => {
    if (req.method !== 'GET' || req.url !== KEYS_PATH) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, { 'content-type': 'application/jwk-set+json', 'cache-control': 'no-store' });
    res.end(JSON.stringify({ keys: published.map((key) => key.publicJwk) }));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 0, '127.0.0.1', () => resolve());
  });
  const { port } = server.address() as AddressInfo;
  const origin = `http://127.0.0.1:${port}`;
  const issuer = `${origin}/`;

  return {
    trustedIssuer: { issuer, keysUrl: origin + KEYS_PATH, claims: { provider: 'auth0', namespace: NAMESPACE } },

    async issueToken(request) {
      const now = Math.floor(Date.now() / 1000);
      // No prototype, so that even a claim named `__proto__` is just a claim.
      const payload: Record<string, unknown> = Object.assign(Object.create(null), {
        iss: issuer,
        // A provider subject unlike the internal user ID, so nothing can mistake one for the other.
        sub: `local|${randomUUID()}`,
        aud: request.audience,
        iat: now,
        exp: now + (request.expiresIn ?? 300),
        scope: (request.scopes ?? []).join(' '),
        [NAMESPACE + AUTH0_CLAIM_SUFFIXES.userId]: request.userId,
        [NAMESPACE + AUTH0_CLAIM_SUFFIXES.tenants]: request.tenants,
        [NAMESPACE + AUTH0_CLAIM_SUFFIXES.defaultTenant]: request.defaultTenant,
      });
      for (const [name, value] of Object.entries(request.claims ?? {})) payload[name] = value;
      // JSON leaves out every claim that is undefined.
      return new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
        .setProtectedHeader({ alg: ALGORITHM, kid: current.kid, typ: 'at+jwt' })
        .sign(current.privateKey);
    },

    async rotateKey({ retire = false } = {}) {
      const next = await makeKey();
      const old = current;
      published = [...(retire ? published.filter((key) => key !== old) : published), next];
      current = next;
    },

    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
        server.closeAllConnections();
      }),
  };
}

async function makeKey(): Promise<SigningKey> {
  // The private key can't be exported, so nothing can write it out.
  const { privateKey, publicKey } = await generateKeyPair(ALGORITHM);
  const kid = randomUUID();
  return { kid, privateKey, publicJwk: { ...(await exportJWK(publicKey)), kid, alg: ALGORITHM, use: 'sig' } };
}
