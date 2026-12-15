import type { FailureLogger } from './types.ts';

/** The least time between two log lines about issuer keys that can't be fetched. */
const ISSUER_KEYS_LOG_INTERVAL_MS = 30_000;
/** How many causes deep an error is logged; a chain of causes can be a loop. */
const MAX_CAUSE_DEPTH = 5;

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
    logger.error('authenticate failed', { ...context, error: errorDetails(error) });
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
    ...context,
    error: { name: error.name, message: withoutTokens(error.message) },
    suppressed,
  });
}

/** Text with anything that looks like a bearer token or a JWT taken out. */
export function withoutTokens(text: string): string {
  return text.replace(/\beyJ[\w-]*\.[\w.-]*/g, '[token]').replace(/\b(Bearer) +[^\s"',]+/gi, '$1 [token]');
}

// Only these fields of an error are logged, and only the type of a thrown
// value that isn't an error or a string: either can hold anything, a token
// included.
function errorDetails(error: unknown, depth = 0): Record<string, unknown> {
  if (!(error instanceof Error)) return { thrown: typeof error === 'string' ? withoutTokens(error) : typeof error };
  const out: Record<string, unknown> = {
    name: error.name,
    message: withoutTokens(String(error.message)),
    stack: withoutTokens(String(error.stack)),
  };
  if (error.cause !== undefined && depth < MAX_CAUSE_DEPTH) out['cause'] = errorDetails(error.cause, depth + 1);
  return out;
}
