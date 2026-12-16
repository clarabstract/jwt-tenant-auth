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
  const name = error instanceof Error ? fieldOf(error, 'name') : undefined;
  if (!(error instanceof Error && name === 'IssuerKeysUnavailableError')) {
    logger.error('authenticate failed', { ...cleanedContext(context), error: errorDetails(error, 0, text(name)) });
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
    error: { name: 'IssuerKeysUnavailableError', message: text(fieldOf(error, 'message')) },
    suppressed,
  });
}

/** A run of base64url parts joined by dots, which is what a JWT is. */
const DOTTED_RUN = /(?<![\w-])[\w-]+(?:\.[\w-]+)+/g;
/** How a JSON object with anything in it starts: JSON allows white space around the brace, and decoders drop a byte order mark. */
const JSON_OBJECT_START = /^\uFEFF?[\t\n\r ]*\{[\t\n\r ]*"/;

/**
 * What may stand between `Bearer` and its value: white space, quotes (escaped
 * or not), `:`, `=`, `+` and percent-encoded characters.
 */
const BETWEEN = /(?:[\s"'`:=+]|%[\da-f]{2}|\\+["'])/.source;
/** `Bearer` and the value after it. A repeated `Bearer` is not the value: the value is what follows the last one. */
const BEARER_VALUE = new RegExp(`(Bearer)(?:${BETWEEN}+Bearer)*${BETWEEN}+[^\\s"',]+`, 'gi');
/** A field's name that makes the field's text a bearer value. */
const ENDS_IN_BEARER = new RegExp(`Bearer${BETWEEN}*$`, 'i');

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
      .replace(BEARER_VALUE, '$1 [token]')
  );
}

function isJsonObject(part: string): boolean {
  return JSON_OBJECT_START.test(Buffer.from(part, 'base64url').toString('utf8'));
}

/** A caller's context, safe to log: see `callerOrRefusal`. */
export function cleanedContext(context: Record<string, unknown>): Record<string, unknown> {
  return cleanedFields(context, 1);
}

function cleanedFields(fields: object, depth: number): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(fields).map(([name, value]: [string, unknown]) => [
      withoutTokens(name),
      typeof value === 'string' && ENDS_IN_BEARER.test(name) ? withoutBearerValue(value) : cleaned(value, depth),
    ]),
  );
}

/** Text that follows `Bearer`, with the value at its start taken out, and any other token. */
function withoutBearerValue(text: string): string {
  const before = 'Bearer ';
  return withoutTokens(before + text).slice(before.length);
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
  return cleanedFields(value, depth + 1);
}

/** An error's field, safe to log. It should be text, but nothing makes it so. */
function text(value: unknown): string {
  return typeof value === 'string' ? withoutTokens(value) : typeof value;
}

/**
 * An error's field, or the word `unreadable` if reading it throws. What it
 * throws is never logged: it can hold a token too. Read each field once, since
 * a second reading can differ. Any field can be a getter that throws, and Node
 * writes the stack when it is first read, which throws if the message can't be
 * turned into text, as a symbol can't.
 */
function fieldOf(error: Error, field: 'name' | 'message' | 'stack' | 'cause'): unknown {
  try {
    return error[field];
  } catch {
    return 'unreadable';
  }
}

// Only these fields of an error are logged, and only the type of a thrown
// value that isn't an error or a string: either can hold anything, a token
// included.
function errorDetails(error: unknown, depth = 0, name?: string): Record<string, unknown> {
  if (!(error instanceof Error)) return { thrown: text(error) };
  const out: Record<string, unknown> = {
    name: name ?? text(fieldOf(error, 'name')),
    message: text(fieldOf(error, 'message')),
    stack: text(fieldOf(error, 'stack')),
  };
  const cause = fieldOf(error, 'cause');
  if (cause !== undefined && depth < MAX_CAUSE_DEPTH) out['cause'] = errorDetails(cause, depth + 1);
  return out;
}
