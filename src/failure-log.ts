/** The least time between two log lines about issuer keys that can't be fetched. */
export const ISSUER_KEYS_LOG_INTERVAL_MS = 30_000;

/** Where `logAuthenticateFailure` writes: any logger with `error` and `warn`, such as graphql-command-runner's. */
export interface FailureLogger {
  error(message: string, details?: Record<string, unknown>): void;
  warn(message: string, details?: Record<string, unknown>): void;
}

// Process-wide, so every caller of the token check in one service (each
// surface and the host's router) shares it.
let last = { at: -Infinity, suppressed: 0 };

/**
 * Logs a token check that threw (`authenticate` or `authenticateInTenant`
 * rejected; the caller answers it as an internal error): at error with the
 * cause, except for IssuerKeysUnavailableError (told by its name, so a copy
 * of this package elsewhere in the tree counts too), which anyone can cause
 * with a forged token naming a trusted issuer. That one is logged at warn,
 * with its message and no stack, at most once every
 * `ISSUER_KEYS_LOG_INTERVAL_MS`; the next line counts the ones left out.
 */
export function logAuthenticateFailure(logger: FailureLogger, error: unknown, context: Record<string, unknown> = {}): void {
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
  logger.warn("a token's issuer keys are unavailable; answered as an internal error", { ...context, error: { name: error.name, message: error.message }, suppressed });
}

// graphql-command-runner exports the same for everything else; this package
// depends on nothing of the framework's, so it keeps its own.
function errorDetails(error: unknown): Record<string, unknown> {
  if (!(error instanceof Error)) return { error };
  const out: Record<string, unknown> = { name: error.name, message: error.message, stack: error.stack };
  if (error.cause !== undefined) out['cause'] = errorDetails(error.cause);
  return out;
}
