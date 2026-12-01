import { randomInt } from 'node:crypto';
import type { RequestHeaders } from '../../src/index.ts';

const ALPHABET = '0123456789abcdefghjkmnpqrstvwxyz';

/** A random wire-form ID (form only; tests don't need real UUIDv7 bits). */
export function wireId(): string {
  let out = String(randomInt(0, 8));
  for (let i = 0; i < 25; i++) out += ALPHABET[randomInt(0, 32)];
  return out;
}

export function headers(values: Record<string, string>): RequestHeaders {
  return new Headers(values);
}

export function bearer(token: string, extra: Record<string, string> = {}): RequestHeaders {
  return new Headers({ authorization: `Bearer ${token}`, ...extra });
}

export function base64url(value: string | Uint8Array): string {
  return Buffer.from(value).toString('base64url');
}

/** A compact JWS with whatever header, payload and signature text the test wants. */
export function rawToken(header: unknown, payload: unknown, signature = 'c2lnbmF0dXJl'): string {
  return `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}.${signature}`;
}
