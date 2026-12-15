import type { FailureLogger } from './types.ts';

/** The least time between two log lines about issuer keys that can't be fetched. */
const ISSUER_KEYS_LOG_INTERVAL_MS = 30_000;
/** How many causes deep an error is logged; a chain of causes can be a loop. */
const MAX_CAUSE_DEPTH = 5;
/** How many levels deep a context is logged; it can be a loop. */
const MAX_CONTEXT_DEPTH = 5;

// Process-wide, so every caller of the token check in one service (each
// surface and the host's router) shares it.
let last = { at: -Infinity, suppressed: 0 };

/**
 * Logs a token check that threw: at error with the cause, except for
 * IssuerKeysUnavailableError (told by its name, so a copy of this package
 * elsewhere in the tree counts too), which anyone can cause with a forged
 * token naming a trusted issuer. That one is logged at warn, with its
 * message and no stack, at most once every 30 seconds; the next line counts
 * the ones left out.
 */
export function logFailedCheck(logger: FailureLogger, error: unknown, context: Record<string, unknown>): void {
  if (!(error instanceof Error && error.name === 'IssuerKeysUnavailableError')) {
    logger.error('authenticate failed', { ...cleanedContext(context), error: errorDetails(error) });
    return;
  }
  const now = Date.now();
  if (now >= last.at && now - last.at < ISSUER_KEYS_LOG_INTERVAL_MS) {
    last.suppressed++;
    return;
  }
  const suppressed = last.suppressed;
  last = { at: now, suppressed: 0 };
  logger.warn("a token's issuer keys are unavailable; answered as an internal error", {
    ...cleanedContext(context),
    error: { name: error.name, message: withoutTokens(error.message) },
    suppressed,
  });
}

/** A run of base64url parts joined by dots, which is what a JWT is. */
const DOTTED_RUN = /(?<![\w-])[\w-]+(?:\.[\w-]+)+/g;
/** How a JSON object with anything in it starts: JSON allows white space around the brace, and decoders drop a byte order mark. */
const JSON_OBJECT_START = /^\uFEFF?[\t\n\r ]*\{[\t\n\r ]*"/;

/** Text with anything that looks like a bearer token or a JWT taken out. */
export function withoutTokens(text: string): string {
  return (
    text
      // A JWT's claims are a JSON object in a part after the first. They are
      // looked for there, since a dot always marks where that part starts,
      // while other text may run straight into the header.
      .replace(DOTTED_RUN, (run) => (run.split('.').slice(1).some(isJsonObject) ? '[token]' : run))
      // The start of one that was cut short.
      .replace(/\beyJ[\w-]*\.[\w.-]*/g, '[token]')
      .replace(/\b(Bearer) +[^\s"',]+/gi, '$1 [token]')
  );
}

function isJsonObject(part: string): boolean {
  return JSON_OBJECT_START.test(Buffer.from(part, 'base64url').toString('utf8'));
}

/** A caller's context, safe to log: see `callerOrRefusal`. */
export function cleanedContext(context: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(context).map(([name, value]) => [withoutTokens(name), cleaned(value, 1)]));
}

function cleaned(value: unknown, depth: number): unknown {
  if (typeof value === 'string') return withoutTokens(value);
  if (typeof value === 'function' || typeof value === 'symbol') return typeof value;
  if (value === null || typeof value !== 'object') return value;
  if (value instanceof Error) return errorDetails(value);
  if (depth >= MAX_CONTEXT_DEPTH) return typeof value;
  if (Array.isArray(value)) return value.map((item) => cleaned(item, depth + 1));
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== null && prototype !== Object.prototype) return typeof value;
  return Object.fromEntries(Object.entries(value).map(([name, item]) => [withoutTokens(name), cleaned(item, depth + 1)]));
}

// Only these fields of an error are logged, and only the type of a thrown
// value that isn't an error or a string: either can hold anything, a token
// included.
function errorDetails(error: unknown, depth = 0): Record<string, unknown> {
  if (!(error instanceof Error)) return { thrown: typeof error === 'string' ? withoutTokens(error) : typeof error };
  const out: Record<string, unknown> = {
    name: withoutTokens(String(error.name)),
    message: withoutTokens(String(error.message)),
    stack: withoutTokens(String(error.stack)),
  };
  if (error.cause !== undefined && depth < MAX_CAUSE_DEPTH) out['cause'] = errorDetails(error.cause, depth + 1);
  return out;
}
