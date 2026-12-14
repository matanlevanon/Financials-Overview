import { base64url, fromBase64url, hex, toBytes } from './shared.js';
/**
 * Tokens and signed links (Security_Baseline section 3).
 * - randomToken: 256 bits, base64url. Store only sha256Hex(token).
 * - safeEqual: constant-time compare.
 * - signLink / verifyLink: an HMAC-signed payload with a purpose and an expiry.
 */
export function randomToken(bytes = 32) {
    return base64url(crypto.getRandomValues(new Uint8Array(bytes)));
}
export async function sha256Hex(input) {
    return hex(await crypto.subtle.digest('SHA-256', toBytes(input)));
}
/** Constant time for strings of the same length. A length difference returns false without a shortcut on content. */
export function safeEqual(a, b) {
    const x = toBytes(a);
    const y = toBytes(b);
    let diff = x.length ^ y.length;
    for (let i = 0; i < Math.max(x.length, y.length); i++)
        diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
    return diff === 0;
}
async function hmacKey(secret, usage) {
    return crypto.subtle.importKey('raw', toBytes(secret), { name: 'HMAC', hash: 'SHA-256' }, false, usage);
}
export async function hmacSha256(secret, data) {
    return new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(secret, ['sign']), toBytes(data)));
}
export async function hmacHex(secret, data) {
    return hex(await hmacSha256(secret, data));
}
/** `<payload>.<signature>`, both base64url. */
export async function signLink(payload, secret) {
    if (!secret)
        throw new Error('signLink needs a secret.');
    const body = base64url(new TextEncoder().encode(JSON.stringify(payload)));
    return `${body}.${base64url(await hmacSha256(secret, body))}`;
}
/** The payload when the signature, purpose and expiry all hold, otherwise null. */
export async function verifyLink(token, secret, purpose, now = Date.now()) {
    if (!secret)
        return null;
    const [body, sig, extra] = token.split('.');
    if (!body || !sig || extra !== undefined)
        return null;
    const given = fromBase64url(sig);
    if (!given)
        return null;
    const want = await hmacSha256(secret, body);
    if (!safeEqual(given, want))
        return null;
    const bytes = fromBase64url(body);
    if (!bytes)
        return null;
    let payload;
    try {
        payload = JSON.parse(new TextDecoder().decode(bytes));
    }
    catch {
        return null;
    }
    if (payload.purpose !== purpose || typeof payload.exp !== 'number' || payload.exp * 1000 <= now)
        return null;
    return payload;
}
