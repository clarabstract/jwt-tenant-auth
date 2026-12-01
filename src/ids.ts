// The wire form of an ID: a UUID's 128 bits as 26 Crockford base32
// characters, lowercase. The first character can only be 0-7, or the value
// would not fit in 128 bits. This package checks the form only; it never
// decodes IDs.
const WIRE_ID = /^[0-7][0-9a-hjkmnp-tv-z]{25}$/;
const WIRE_ID_ANY_CASE = /^[0-7][0-9a-hjkmnp-tv-zA-HJKMNP-TV-Z]{25}$/;

/** True for a lowercase wire-form ID, the only form a token may carry. */
export function isWireId(value: unknown): value is string {
  return typeof value === 'string' && WIRE_ID.test(value);
}

/**
 * The lowercase wire form of an ID a request names, where uppercase is
 * accepted. The ASCII-only check comes before lowercasing, so characters
 * such as the Kelvin sign, which lowercases to "k", are refused.
 */
export function normalizeRequestedId(value: unknown): string | undefined {
  if (typeof value !== 'string' || !WIRE_ID_ANY_CASE.test(value)) return undefined;
  return value.toLowerCase();
}
