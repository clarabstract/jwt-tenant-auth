import { cleanedContext, logFailedCheck, withoutTokens } from './failure-log.ts';
import type { Authenticated, AuthenticateResult, CheckFailed, FailureLogger, Refused, TenantNotNamed } from './types.ts';

const REFUSALS: ReadonlySet<unknown> = new Set<Refused['outcome']>(['unauthenticated', 'badInput', 'notAllowed']);

/**
 * Runs one check and gives its result, with a check that throws
 * turned into `internal`. Never rejects because the check did.
 *
 * A caller or a refusal comes back as it is and isn't logged: an
 * `Authenticated`, a `TenantNotNamed` or a `Refused` with every field
 * its type has, and with a list wherever the type has one. A check
 * that throws, or gives something that is neither, is logged with
 * `context` among the details: at `error`, except
 * `IssuerKeysUnavailableError`, which anyone can cause with a forged
 * token. That one is logged at `warn`, at most once every 30 seconds
 * in the process, and each such line's details have a `suppressed`
 * count of the ones left out since the line before.
 * No token is ever logged: anything in the form of a signed JWT, and
 * the value after the word `Bearer`, is taken out of all the text in
 * the line, `context` and the names of its fields included. White
 * space, quotes, `:`, `=`, `+` and percent-encoded characters may
 * stand between `Bearer` and its value, and the value ends at white
 * space, a quote or a comma.
 * Where the name of a field in `context` ends in `Bearer`, in any
 * case, and the field holds text, that text counts as following the
 * word.
 * In `context`, strings, numbers, bigints, booleans, `null`,
 * `undefined`, arrays and plain objects are logged, at most five
 * levels deep, and an error by its name, message, stack and causes.
 * Anything else, such as a `Headers` or a `URL`, is logged only as
 * its `typeof`. Other secrets, such as a cookie, aren't recognised:
 * keep them out of `context`.
 */
export async function callerOrRefusal(
  check: () => Promise<AuthenticateResult>,
  logger: FailureLogger,
  context: Record<string, unknown> = {},
): Promise<AuthenticateResult | CheckFailed> {
  let result: unknown;
  try {
    result = await check();
  } catch (error) {
    logFailedCheck(logger, error, context);
    return { ok: false, outcome: 'internal' };
  }
  if (isAuthenticated(result) || isTenantNotNamed(result) || isRefused(result)) return result;
  const { ok, outcome } = (result ?? {}) as { ok?: unknown; outcome?: unknown };
  logger.error('authenticate returned something that is neither a caller nor a refusal', {
    ...cleanedContext(context),
    ok: typeof ok === 'boolean' ? ok : typeof ok,
    outcome: typeof outcome === 'string' ? withoutTokens(outcome) : typeof outcome,
  });
  return { ok: false, outcome: 'internal' };
}

function isAuthenticated(result: unknown): result is Authenticated {
  const { ok, caller, tenants } = (result ?? {}) as Partial<Authenticated>;
  return (
    ok === true &&
    typeof caller === 'object' &&
    caller !== null &&
    typeof caller.userId === 'string' &&
    typeof caller.tenantId === 'string' &&
    Array.isArray(caller.roles) &&
    Array.isArray(caller.scopes) &&
    Array.isArray(tenants)
  );
}

function isTenantNotNamed(result: unknown): result is TenantNotNamed {
  const { ok, outcome, message, tenants } = (result ?? {}) as Partial<TenantNotNamed>;
  return ok === false && outcome === 'tenantNotNamed' && typeof message === 'string' && Array.isArray(tenants);
}

function isRefused(result: unknown): result is Refused {
  const { ok, outcome, message } = (result ?? {}) as Partial<Refused>;
  return ok === false && REFUSALS.has(outcome) && typeof message === 'string';
}
