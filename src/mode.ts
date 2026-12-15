export type RunMode = 'development' | 'test' | 'production';

/**
 * The mode a value names. Only the exact strings `development` and `test`
 * name those modes; anything else (another case, a prefix, a non-string,
 * nothing at all) is production, so a typo fails closed.
 */
export function runModeOf(value: unknown): RunMode {
  return value === 'development' || value === 'test' ? value : 'production';
}

/**
 * True for a URL host that is this machine as an IP literal: 127.0.0.0/8
 * or [::1]. `localhost` is not accepted, since a name can resolve
 * elsewhere. Expects `URL.hostname`, which normalises forms like `127.1`.
 */
export function isLoopbackHost(hostname: string): boolean {
  return hostname === '[::1]' || /^127(\.\d{1,3}){3}$/.test(hostname);
}
