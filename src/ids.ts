// The wire form of an ID: a UUID's 128 bits as 26 Crockford base32
// characters, lowercase. The first character can only be 0-7, or the value
// would not fit in 128 bits. This package checks the form only; it never
// decodes IDs.
const WIRE_ID_ANY_CASE = /^[0-7][0-9a-hjkmnp-tv-zA-HJKMNP-TV-Z]{25}$/;

/**
 * An ID from a token or a request in its wire form, its letters A to Z made
 * lowercase, or undefined if it isn't one. Every ID goes through this before
 * it is compared, looked up or handed on. The ASCII-only check comes before
 * lowercasing, so characters such as the Kelvin sign, which lowercases to
 * "k", are refused.
 */
export function wireIdOf(value: unknown): string | undefined {
  if (typeof value !== 'string' || !WIRE_ID_ANY_CASE.test(value)) return undefined;
  return value.toLowerCase();
}
