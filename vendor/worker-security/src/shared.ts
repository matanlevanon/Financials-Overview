/**
 * Small shapes the kit needs, written as structural types so an app does not need Hono or
 * @cloudflare/workers-types to compile the kit. Hono's Context and D1Database fit them.
 */

/** The part of a Hono Context the middleware uses. */
export interface ContextLike {
  res: Response;
  req: { raw: Request };
}

export type MiddlewareLike = (c: ContextLike, next: () => Promise<void>) => Promise<void | Response>;

/** The part of D1 the kit uses. D1Database fits it. */
export interface D1Like {
  prepare(query: string): D1StatementLike;
}

export interface D1StatementLike {
  bind(...values: unknown[]): D1StatementLike;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  run(): Promise<unknown>;
}

const enc = new TextEncoder();

export function toBytes(input: ArrayBuffer | ArrayBufferView | string): Uint8Array<ArrayBuffer> {
  if (typeof input === 'string') return enc.encode(input) as Uint8Array<ArrayBuffer>;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (input.buffer instanceof ArrayBuffer) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  return new Uint8Array(new Uint8Array(input.buffer, input.byteOffset, input.byteLength));
}

export function hex(bytes: ArrayBuffer | Uint8Array): string {
  return [...toBytes(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function base64url(bytes: ArrayBuffer | Uint8Array): string {
  let binary = '';
  for (const b of toBytes(bytes)) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64url(text: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) return null;
  try {
    const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4));
    return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
  } catch {
    return null;
  }
}

/** A SQL identifier the kit will put in a statement. Letters, digits and underscores only. */
export function identifier(name: string): string {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) throw new Error(`Not a safe SQL identifier: ${name}`);
  return name;
}

/**
 * Reads a body, stopping at `max` bytes. Null when the body is larger. The stream is cancelled at
 * the cap, so a large upload is never held in memory.
 */
export async function readCapped(body: ReadableStream<Uint8Array> | null, max: number): Promise<Uint8Array | null> {
  if (!body) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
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
