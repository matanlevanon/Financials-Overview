import { base64url, fromBase64url, hex, toBytes } from './shared.js';

/**
 * Tokens and signed links (Security_Baseline section 3).
 * - randomToken: 256 bits, base64url. Store only sha256Hex(token).
 * - safeEqual: constant-time compare.
 * - signLink / verifyLink: an HMAC-signed payload with a purpose and an expiry.
 */

export function randomToken(bytes = 32): string {
  return base64url(crypto.getRandomValues(new Uint8Array(bytes)));
}

export async function sha256Hex(input: string | ArrayBuffer | ArrayBufferView): Promise<string> {
  return hex(await crypto.subtle.digest('SHA-256', toBytes(input)));
}

/** Constant time for strings of the same length. A length difference returns false without a shortcut on content. */
export function safeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
  const x = toBytes(a);
  const y = toBytes(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

async function hmacKey(secret: string, usage: KeyUsage[]): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', toBytes(secret), { name: 'HMAC', hash: 'SHA-256' }, false, usage);
}

export async function hmacSha256(secret: string, data: string | ArrayBuffer | ArrayBufferView): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(secret, ['sign']), toBytes(data)));
}

export async function hmacHex(secret: string, data: string | ArrayBuffer | ArrayBufferView): Promise<string> {
  return hex(await hmacSha256(secret, data));
}

export interface LinkPayload {
  /** What the link is for, such as "share-pdf". A link made for one purpose fails for another. */
  purpose: string;
  /** What the link points at, such as a document id. */
  subject: string;
  /** Expiry, seconds since the epoch. */
  exp: number;
  /** A version the server can bump to revoke every link for this subject. */
  v?: number;
}

/** `<payload>.<signature>`, both base64url. */
export async function signLink(payload: LinkPayload, secret: string): Promise<string> {
  if (!secret) throw new Error('signLink needs a secret.');
  const body = base64url(new TextEncoder().encode(JSON.stringify(payload)));
  return `${body}.${base64url(await hmacSha256(secret, body))}`;
}

/** The payload when the signature, purpose and expiry all hold, otherwise null. */
export async function verifyLink(token: string, secret: string, purpose: string, now = Date.now()): Promise<LinkPayload | null> {
  if (!secret) return null;
  const [body, sig, extra] = token.split('.');
  if (!body || !sig || extra !== undefined) return null;
  const given = fromBase64url(sig);
  if (!given) return null;
  const want = await hmacSha256(secret, body);
  if (!safeEqual(given, want)) return null;
  const bytes = fromBase64url(body);
  if (!bytes) return null;
  let payload: LinkPayload;
  try {
    payload = JSON.parse(new TextDecoder().decode(bytes)) as LinkPayload;
  } catch {
    return null;
  }
  if (payload.purpose !== purpose || typeof payload.exp !== 'number' || payload.exp * 1000 <= now) return null;
  return payload;
}
