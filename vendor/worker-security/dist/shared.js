/**
 * Small shapes the kit needs, written as structural types so an app does not need Hono or
 * @cloudflare/workers-types to compile the kit. Hono's Context and D1Database fit them.
 */
const enc = new TextEncoder();
export function toBytes(input) {
    if (typeof input === 'string')
        return enc.encode(input);
    if (input instanceof ArrayBuffer)
        return new Uint8Array(input);
    if (input.buffer instanceof ArrayBuffer)
        return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    return new Uint8Array(new Uint8Array(input.buffer, input.byteOffset, input.byteLength));
}
export function hex(bytes) {
    return [...toBytes(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
export function base64url(bytes) {
    let binary = '';
    for (const b of toBytes(bytes))
        binary += String.fromCharCode(b);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function fromBase64url(text) {
    if (!/^[A-Za-z0-9_-]*$/.test(text))
        return null;
    try {
        const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4));
        return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
    }
    catch {
        return null;
    }
}
/** A SQL identifier the kit will put in a statement. Letters, digits and underscores only. */
export function identifier(name) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name))
        throw new Error(`Not a safe SQL identifier: ${name}`);
    return name;
}
/**
 * Reads a body, stopping at `max` bytes. Null when the body is larger. The stream is cancelled at
 * the cap, so a large upload is never held in memory.
 */
export async function readCapped(body, max) {
    if (!body)
        return new Uint8Array(0);
    const reader = body.getReader();
    const chunks = [];
    let size = 0;
    for (;;) {
        const { done, value } = await reader.read();
        if (done)
            break;
        size += value.byteLength;
        if (size > max) {
            await reader.cancel();
            return null;
        }
        chunks.push(value);
    }
    const out = new Uint8Array(size);
    let at = 0;
    for (const chunk of chunks) {
        out.set(chunk, at);
        at += chunk.byteLength;
    }
    return out;
}
