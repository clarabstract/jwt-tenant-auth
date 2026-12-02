import { createLocalJWKSet, errors, type FlattenedJWSInput, type JWSHeaderParameters } from 'jose';

/** At most one key fetch per issuer in this window, whatever the reason and whether it succeeded. */
export const KEY_FETCH_COOLDOWN_MS = 30_000;
/** Keys older than this are fetched again on next use. */
export const KEYS_REFRESH_AFTER_MS = 10 * 60_000;
/** If refreshing keeps failing, keys older than this are dropped and tokens can't be checked. */
export const KEYS_DROPPED_AFTER_MS = 60 * 60_000;
const FETCH_TIMEOUT_MS = 5_000;
const MAX_KEY_SET_BYTES = 256 * 1024;

/**
 * The issuer's keys couldn't be fetched or read. This is the service's
 * problem (or the issuer's), not the token's, so it is thrown, never
 * reported as an unauthenticated caller.
 */
export class IssuerKeysUnavailableError extends Error {
  override name = 'IssuerKeysUnavailableError';
}

type LocalKeySet = ReturnType<typeof createLocalJWKSet>;
type VerifyKey = Awaited<ReturnType<LocalKeySet>>;

export interface IssuerKeysOptions {
  now?: () => number;
  fetch?: typeof fetch;
}

export interface IssuerKeys {
  getKey(header: JWSHeaderParameters, token: FlattenedJWSInput): Promise<VerifyKey>;
}

/**
 * One issuer's published signing keys, fetched lazily. Keys are fetched
 * when there are none yet, when they are older than the refresh age, or
 * when a token names a key ID the set doesn't have; every one of those is
 * subject to the same cooldown, so a flood of tokens with made-up key IDs
 * costs the issuer one request per cooldown window.
 */
export function createIssuerKeys(keysUrl: URL, options: IssuerKeysOptions = {}): IssuerKeys {
  const now = options.now ?? Date.now;
  const fetchImpl = options.fetch ?? fetch;
  const href = keysUrl.href;
  let keys: LocalKeySet | undefined;
  let fetchedAt = 0;
  let attemptedAt: number | undefined;
  // Whether the last fetch attempt failed: the issuer is unreachable (or
  // serving junk) until a fetch works again.
  let lastAttemptFailed = false;
  let pending: Promise<void> | undefined;

  function coolingDown(): boolean {
    if (attemptedAt === undefined) return false;
    const elapsed = now() - attemptedAt;
    // A clock that went backwards ends the cooldown rather than extending it forever.
    return elapsed >= 0 && elapsed < KEY_FETCH_COOLDOWN_MS;
  }

  /** Fetches the keys unless cooling down; joins a fetch already running. Returns whether keys were (re)loaded. */
  async function refetch(): Promise<boolean> {
    if (!pending) {
      if (coolingDown()) return false;
      attemptedAt = now();
      const current = load().finally(() => {
        if (pending === current) pending = undefined;
      });
      pending = current;
    }
    await pending;
    return true;
  }

  async function load(): Promise<void> {
    let json: unknown;
    try {
      json = await fetchKeySet(href, fetchImpl);
    } catch (cause) {
      lastAttemptFailed = true;
      throw new IssuerKeysUnavailableError(`Could not fetch the signing keys from ${href}`, { cause });
    }
    try {
      keys = createLocalJWKSet(json as Parameters<typeof createLocalJWKSet>[0]);
    } catch (cause) {
      lastAttemptFailed = true;
      throw new IssuerKeysUnavailableError(`The signing keys at ${href} are not a valid JWK Set`, { cause });
    }
    lastAttemptFailed = false;
    fetchedAt = now();
  }

  function age(): number {
    return now() - fetchedAt;
  }

  async function getKey(header: JWSHeaderParameters, token: FlattenedJWSInput): Promise<VerifyKey> {
    // Whether this very call fetched the keys it looks in: a key missing
    // from keys fetched just now isn't "new", it is unknown.
    let fetchedByThisCall = false;
    if (!keys || age() >= KEYS_REFRESH_AFTER_MS || age() < 0) {
      try {
        fetchedByThisCall = await refetch();
      } catch (error) {
        // A failed refresh keeps the last keys for a while, so a short
        // outage at the issuer doesn't refuse every caller.
        if (!keys || age() >= KEYS_DROPPED_AFTER_MS) throw error;
      }
      if (!keys) {
        throw new IssuerKeysUnavailableError(`No signing keys from ${href} yet, and the last fetch was under ${KEY_FETCH_COOLDOWN_MS / 1000} s ago`);
      }
      if (age() >= KEYS_DROPPED_AFTER_MS) {
        throw new IssuerKeysUnavailableError(`The signing keys from ${href} are too old and could not be refreshed`);
      }
    }
    const known = keys;
    try {
      return await known(header, token);
    } catch (error) {
      if (!(error instanceof errors.JWKSNoMatchingKey)) throw error;
      if (fetchedByThisCall) throw error;
      // A key the set doesn't have: the issuer may have rotated keys. Where
      // the key can't be fetched, that is an internal error, not a bad token:
      // while the issuer can't be reached, and while the cooldown forbids
      // fetching again, since the key may be new.
      // A failed refetch throws IssuerKeysUnavailableError itself; inside the
      // cooldown, the last attempt says why the key couldn't be looked for.
      if (!(await refetch())) throw lastAttemptFailed ? unavailable(error) : tooSoon(error);
      return await keys(header, token);
    }
  }

  function unavailable(cause: unknown): IssuerKeysUnavailableError {
    return new IssuerKeysUnavailableError(`The key a token names is not among the last keys fetched from ${href}, and that issuer can't be reached`, { cause });
  }

  function tooSoon(cause: unknown): IssuerKeysUnavailableError {
    return new IssuerKeysUnavailableError(`The key a token names is not among the keys fetched from ${href} less than ${KEY_FETCH_COOLDOWN_MS / 1000} s ago, and it is too soon to fetch them again; the key may be new`, { cause });
  }

  return { getKey };
}

async function fetchKeySet(href: string, fetchImpl: typeof fetch): Promise<unknown> {
  const response = await fetchImpl(href, {
    method: 'GET',
    redirect: 'error',
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    headers: { accept: 'application/jwk-set+json, application/json' },
  });
  if (response.status !== 200) {
    await response.body?.cancel();
    throw new Error(`Expected 200 from the key set, got ${response.status}`);
  }
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_KEY_SET_BYTES) {
    await response.body?.cancel();
    throw new Error('The key set is too large');
  }
  const text = await readCapped(response, MAX_KEY_SET_BYTES);
  return JSON.parse(text);
}

async function readCapped(response: Response, limit: number): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      throw new Error('The key set is too large');
    }
    chunks.push(value);
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
}
