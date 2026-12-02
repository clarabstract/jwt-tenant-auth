import { logAuthenticateFailure, type FailureLogger } from './failure-log.ts';
import type { AuthenticateResult } from './types.ts';

/**
 * A token check's result as a surface answers it: the caller, a refusal to
 * answer in the surface's own form, or `internal` for a check that threw or
 * gave something that is neither (already logged; answer it as an internal
 * error, never as unauthenticated).
 */
export type CallerOrRefusal = AuthenticateResult | { ok: false; outcome: 'internal' };

const REFUSALS = new Set(['unauthenticated', 'badInput', 'notAllowed']);

/**
 * Runs one token check (`authenticate` or `authenticateInTenant`, called by
 * `check`) and sorts its result. A check that throws is logged with
 * `logAuthenticateFailure`; a result that is neither a caller (with its
 * tenants) nor a refusal with a message is logged at error. Both come back as
 * `internal`. `context` goes into those log lines.
 */
export async function callerOrRefusal(
  check: () => Promise<AuthenticateResult>,
  logger: FailureLogger,
  context: Record<string, unknown> = {},
): Promise<CallerOrRefusal> {
  let result: AuthenticateResult;
  try {
    result = await check();
  } catch (error) {
    logAuthenticateFailure(logger, error, context);
    return { ok: false, outcome: 'internal' };
  }
  if (result?.ok === true && result.caller !== null && typeof result.caller === 'object' && Array.isArray(result.tenants)) return result;
  if (result?.ok === false && REFUSALS.has(result.outcome) && typeof result.message === 'string') return result;
  const { ok, outcome } = (result ?? {}) as { ok?: unknown; outcome?: unknown };
  logger.error('authenticate returned something that is neither a caller nor a refusal', { ...context, ok, outcome });
  return { ok: false, outcome: 'internal' };
}
