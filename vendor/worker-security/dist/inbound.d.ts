/**
 * What comes in from outside (Security_Baseline section 4). From Ledger R80 tasks 4 and 7.
 * - verifyWebhook: size cap, timestamp window and HMAC over `<timestamp>.<sha256 of body>`.
 * - senderVerified: was the mail really sent by an allowed domain, per Cloudflare Email Routing.
 * - zipFilter: an fflate filter that takes only named entries under a size cap.
 */
export interface WebhookOptions {
    /** Largest body accepted, in bytes. Default 1 MB. */
    maxBytes?: number;
    /** How far the signed timestamp may be from now, in seconds. Default 300. */
    toleranceSeconds?: number;
    /** Header with the hex HMAC. Default `x-signature`. */
    header?: string;
    /** Header with the Unix timestamp in seconds. Default `x-timestamp`. */
    timestampHeader?: string;
    /** Return false when this signature was seen before (replay). Store it with a TTL of 2 x tolerance. */
    seen?: (signature: string) => Promise<boolean> | boolean;
    now?: number;
}
export type WebhookResult = {
    ok: true;
    body: Uint8Array;
} | {
    ok: false;
    status: 400 | 401 | 413;
    reason: 'missing' | 'stale' | 'too_large' | 'bad_signature' | 'replay';
};
/** The signature a sender computes: hex HMAC-SHA256 of `<timestamp>.<hex sha256 of body>`. */
export declare function signWebhook(body: string | Uint8Array, secret: string, timestamp: number): Promise<string>;
export declare function verifyWebhook(request: Request, secret: string, options?: WebhookOptions): Promise<WebhookResult>;
export declare const CLOUDFLARE_AUTHSERV_ID = "mx.cloudflare.net";
export interface AuthResult {
    method: string;
    result: string;
    props: Record<string, string>;
}
export type SenderCheck = {
    verified: true;
    by: 'dkim' | 'spf' | 'dmarc';
    domain: string;
} | {
    verified: false;
    reason: 'no_results' | 'other_authserv' | 'failed' | 'not_allowed';
};
/** The header block of a raw message, unfolded, as [lowercase name, value] pairs in order. */
export declare function headerFields(raw: ArrayBuffer | Uint8Array | string): [string, string][];
/** RFC 8601: authserv-id, then `method=result prop=value ...` units separated by semicolons. */
export declare function parseAuthenticationResults(value: string): {
    authservId: string;
    results: AuthResult[];
};
export declare const domainOf: (value: string) => string;
/** The first Authentication-Results field of the raw message, when Cloudflare added it. */
export declare function cloudflareResults(raw: ArrayBuffer | Uint8Array | string): AuthResult[] | 'none' | 'other';
/** Does the envelope sender's domain pass, by Cloudflare's own results? */
export declare function checkSender(raw: ArrayBuffer | Uint8Array | string, envelopeFrom: string): SenderCheck;
/**
 * The message as an Email Worker gets it: `raw` is the full MIME (bytes or stream already read),
 * `from` the envelope sender. Verified only when Cloudflare's results pass for the sender's domain
 * and that domain (or a parent) is in `allowedDomains`. Pass an empty list to accept any verified sender.
 */
export declare function senderVerified(message: {
    raw: ArrayBuffer | Uint8Array | string;
    from: string;
}, allowedDomains: readonly string[]): SenderCheck;
/** The entry info fflate passes to a filter. */
export interface ZipEntryInfo {
    name: string;
    size: number;
    originalSize: number;
    compression: number;
}
export interface ZipFilterOptions {
    /** Entry names to keep. A RegExp tests the full path; strings match the file name, case ignored. */
    names: RegExp | readonly string[];
    /** Largest uncompressed entry. */
    maxFileBytes: number;
    /** Largest uncompressed total over kept entries. */
    maxTotalBytes: number;
}
/**
 * For fflate's `unzipSync(bytes, { filter })`. fflate bounds the output to originalSize, so a
 * lying header can't inflate past the cap. Check `tooLarge()` after unzipping: when true, refuse
 * the file. Also cap the ZIP itself before unzipping.
 */
export declare function zipFilter(options: ZipFilterOptions): {
    filter: (file: ZipEntryInfo) => boolean;
    tooLarge: () => string | null;
};
