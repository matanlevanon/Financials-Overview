/**
 * Tokens and signed links (Security_Baseline section 3).
 * - randomToken: 256 bits, base64url. Store only sha256Hex(token).
 * - safeEqual: constant-time compare.
 * - signLink / verifyLink: an HMAC-signed payload with a purpose and an expiry.
 */
export declare function randomToken(bytes?: number): string;
export declare function sha256Hex(input: string | ArrayBuffer | ArrayBufferView): Promise<string>;
/** Constant time for strings of the same length. A length difference returns false without a shortcut on content. */
export declare function safeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean;
export declare function hmacSha256(secret: string, data: string | ArrayBuffer | ArrayBufferView): Promise<Uint8Array>;
export declare function hmacHex(secret: string, data: string | ArrayBuffer | ArrayBufferView): Promise<string>;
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
export declare function signLink(payload: LinkPayload, secret: string): Promise<string>;
/** The payload when the signature, purpose and expiry all hold, otherwise null. */
export declare function verifyLink(token: string, secret: string, purpose: string, now?: number): Promise<LinkPayload | null>;
