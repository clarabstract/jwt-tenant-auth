import { createLocalJWKSet, errors, type FlattenedJWSInput, type JWSHeaderParameters } from 'jose';

/** At most one key fetch per issuer in this window, whatever the reason and whether it succeeded. */
const KEY_FETCH_COOLDOWN_MS = 30_000;
/** Keys this old are fetched again on next use. */
const KEYS_REFRESH_AFTER_MS = 5 * 60_000;
/**
 * Keys this old are never used, whether or not the issuer can be reached, so
 * a key the issuer withdraws stops working within this time.
 */
const KEYS_DROPPED_AFTER_MS = 10 * 60_000;
const FETCH_TIMEOUT_MS = 5_000;
const MAX_KEY_SET_BYTES = 256 * 1024;

/**
 * The service can't tell whether a token is good. The caller may
 * retry and shouldn't log in again, so it's an internal error and
 * never `unauthenticated`. The token names a trusted issuer, and one
 * of these holds:
 *
 * - The issuer's keys can't be fetched, and there are none less than
 *   10 minutes old.
 * - The token names a key that isn't among the last ones fetched, and
 *   they can't be fetched again now: the issuer can't be reached, or
 *   the last fetch was under 30 seconds ago, so the key may be new.
 *
 * A key that is missing from keys fetched for that very call is not
 * new, and the token is refused as `unauthenticated`.
 *
 * The message names the issuer's key address and nothing from the
 * token.
 *
 * Leaves to the surfaces answering it as an internal error, in their
 * own form.
 */
export class IssuerKeysUnavailableError extends Error {
  override readonly name = 'IssuerKeysUnavailableError';
}

type LocalKeySet = ReturnType<typeof createLocalJWKSet>;
type VerifyKey = Awaited<ReturnType<LocalKeySet>>;

export interface IssuerKeysOptions {
  /** The system clock, in milliseconds since the epoch. */
  now?: () => number;
  /** Milliseconds since any fixed moment, never going back. Default: `now` when that is given, or else a clock that setting the system clock doesn't change. */
  elapsed?: () => number;
  fetch?: typeof fetch;
}

export interface IssuerKeys {
  getKey(header: JWSHeaderParameters, token: FlattenedJWSInput): Promise<VerifyKey>;
}

interface FetchedKeys {
  find: LocalKeySet;
  /** Every key ID in the set, usable for a token's algorithm or not. */
  ids: ReadonlySet<unknown>;
  /** When the fetch that gave them began, by the system clock. */
  fetchedAt: number;
  /** The same moment, by elapsed time. */
  fetchedAtElapsed: number;
}

/**
 * One issuer's published signing keys, fetched lazily. Keys are fetched
 * when there are none yet, when they have reached the refresh age, or
 * when a token names a key ID the set doesn't have; every one of those is
 * subject to the same cooldown, so a flood of tokens with made-up key IDs
 * costs the issuer one request per cooldown window.
 */
export function createIssuerKeys(keysUrl: URL, options: IssuerKeysOptions = {}): IssuerKeys {
  const now = options.now ?? (() => Date.now());
  const elapsed = options.elapsed ?? options.now ?? (() => performance.now());
  const fetchImpl = options.fetch ?? fetch;
  const href = keysUrl.href;
  let latest: FetchedKeys | undefined;
  // By elapsed time, so that setting the system clock never allows a fetch early.
  let attemptedAt: number | undefined;
  // Whether the last fetch attempt failed: the issuer is unreachable (or
  // serving junk) until a fetch works again.
  let lastAttemptFailed = false;
  let pending: Promise<FetchedKeys> | undefined;

  function coolingDown(): boolean {
    return attemptedAt !== undefined && elapsed() - attemptedAt < KEY_FETCH_COOLDOWN_MS;
  }

  /**
   * Fetches the keys, or joins a fetch already running. Gives undefined,
   * without fetching, while cooling down. `joined` says the fetch began
   * before this call: the issuer may have published a key since it answered.
   */
  async function refetch(): Promise<{ keys: FetchedKeys; joined: boolean } | undefined> {
    if (pending) return { keys: await pending, joined: true };
    if (coolingDown()) return undefined;
    const startedAt = { fetchedAt: now(), fetchedAtElapsed: elapsed() };
    attemptedAt = startedAt.fetchedAtElapsed;
    const current = load(startedAt).finally(() => {
      if (pending === current) pending = undefined;
    });
    pending = current;
    return { keys: await current, joined: false };
  }

  async function load(startedAt: Pick<FetchedKeys, 'fetchedAt' | 'fetchedAtElapsed'>): Promise<FetchedKeys> {
    let json: unknown;
    try {
      json = await fetchKeySet(href, fetchImpl);
    } catch (cause) {
      lastAttemptFailed = true;
      throw new IssuerKeysUnavailableError(`Could not fetch the signing keys from ${href}`, { cause });
    }
    try {
      const find = createLocalJWKSet(json as Parameters<typeof createLocalJWKSet>[0]);
      // Their age counts from before the request: the issuer may withdraw a
      // key any time after it has written its answer.
      latest = { find, ids: new Set(find.jwks().keys.map((key) => key.kid)), ...startedAt };
    } catch (cause) {
      lastAttemptFailed = true;
      throw new IssuerKeysUnavailableError(`The signing keys at ${href} are not a valid JWK Set`, { cause });
    }
    lastAttemptFailed = false;
    return latest;
  }

  /**
   * The last keys, if they are younger than `maxAge`. They are as old as the
   * longer of two measures: elapsed time can stop while the machine is
   * suspended, and the system clock can be set back.
   */
  function keysYoungerThan(maxAge: number): FetchedKeys | undefined {
    if (!latest) return undefined;
    const age = Math.max(elapsed() - latest.fetchedAtElapsed, now() - latest.fetchedAt);
    return age < maxAge ? latest : undefined;
  }

  async function getKey(header: JWSHeaderParameters, token: FlattenedJWSInput): Promise<VerifyKey> {
    // Whether this very call fetched the keys it looks in: a key missing
    // from keys asked for after the token came isn't "new", it is unknown.
    // Keys from a fetch this call only joined don't count.
    let fetchedByThisCall = false;
    let keys = keysYoungerThan(KEYS_REFRESH_AFTER_MS);
    if (!keys) {
      let failure: unknown;
      try {
        fetchedByThisCall = (await refetch())?.joined === false;
      } catch (error) {
        failure = error;
      }
      // A failed refresh keeps the last keys for a while, so a short
      // outage at the issuer doesn't refuse every caller.
      keys = keysYoungerThan(KEYS_DROPPED_AFTER_MS);
      if (!keys) {
        throw failure ?? new IssuerKeysUnavailableError(`There are no signing keys from ${href} recent enough to use, and the last fetch was under ${KEY_FETCH_COOLDOWN_MS / 1000} s ago`);
      }
    }
    try {
      return await keys.find(header, token);
    } catch (error) {
      if (!(error instanceof errors.JWKSNoMatchingKey)) throw error;
      // The issuer may publish a key of that name, only not for this
      // algorithm or use. Fetching again wouldn't make the token good.
      if (fetchedByThisCall || keys.ids.has(header.kid)) throw error;
      // A key the set doesn't have: the issuer may have rotated keys. Where
      // the key can't be fetched, that is an internal error, not a bad token:
      // while the issuer can't be reached, and while the cooldown forbids
      // fetching again, since the key may be new.
      // A failed refetch throws IssuerKeysUnavailableError itself; inside the
      // cooldown, the last attempt says why the key couldn't be looked for.
      const fresh = await refetch();
      if (!fresh) throw lastAttemptFailed ? unreachable(error) : tooSoon(error);
      if (fresh.joined && !fresh.keys.ids.has(header.kid)) throw tooSoon(error);
      return await fresh.keys.find(header, token);
    }
  }

  function unreachable(cause: unknown): IssuerKeysUnavailableError {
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
