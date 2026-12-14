/**
 * Small shapes the kit needs, written as structural types so an app does not need Hono or
 * @cloudflare/workers-types to compile the kit. Hono's Context and D1Database fit them.
 */
/** The part of a Hono Context the middleware uses. */
export interface ContextLike {
    res: Response;
    req: {
        raw: Request;
    };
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
export declare function toBytes(input: ArrayBuffer | ArrayBufferView | string): Uint8Array<ArrayBuffer>;
export declare function hex(bytes: ArrayBuffer | Uint8Array): string;
export declare function base64url(bytes: ArrayBuffer | Uint8Array): string;
export declare function fromBase64url(text: string): Uint8Array | null;
/** A SQL identifier the kit will put in a statement. Letters, digits and underscores only. */
export declare function identifier(name: string): string;
/**
 * Reads a body, stopping at `max` bytes. Null when the body is larger. The stream is cancelled at
 * the cap, so a large upload is never held in memory.
 */
export declare function readCapped(body: ReadableStream<Uint8Array> | null, max: number): Promise<Uint8Array | null>;
