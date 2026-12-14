import { type ContextLike, type D1Like } from './shared.js';
/**
 * Rate limits (Security_Baseline section 3).
 *
 * Two backends:
 * - The Workers Rate Limiting binding (`[[ratelimits]]` in wrangler, period 10 or 60 seconds).
 *   Fast and free of D1 writes, but counts are approximate and kept per Cloudflare location.
 *   Use it for broad abuse limits: sign-in pages, public forms, API bursts.
 * - A D1 fixed window. Exact across locations, one write per request. Use it where the count must
 *   hold: codes sent per address per day, guesses per account, periods longer than 60 seconds.
 * Strict per-object limits (one counter that must never go over) belong in attempts.ts or a
 * Durable Object. Key on an account, an address or a token, not only on IP.
 */
/** The binding as Workers types it. */
export interface RateLimitBinding {
    limit(options: {
        key: string;
    }): Promise<{
        success: boolean;
    }>;
}
/** Run once per database, in a migration. */
export declare const RATE_LIMIT_TABLE_SQL = "CREATE TABLE IF NOT EXISTS rate_limit_hits (\n  key TEXT NOT NULL,\n  window INTEGER NOT NULL,\n  count INTEGER NOT NULL DEFAULT 0,\n  PRIMARY KEY (key, window)\n)";
export interface RateLimitOptions {
    binding?: RateLimitBinding;
    db?: D1Like;
    key: string;
    /** For D1: requests allowed per window. The binding has its own limit in wrangler. */
    limit?: number;
    /** For D1: window length in seconds. */
    periodSeconds?: number;
    now?: number;
}
export interface RateLimitResult {
    ok: boolean;
    /** Seconds until the D1 window ends. The binding gives no time, so 60. */
    retryAfter: number;
    via: 'binding' | 'd1';
}
export declare function checkRateLimit(options: RateLimitOptions): Promise<RateLimitResult>;
/** Deletes finished D1 windows. Call it from a scheduled handler. */
export declare function pruneRateLimits(db: D1Like, periodSeconds: number, now?: number): Promise<void>;
/** A 429 with Retry-After and a short JSON body. */
export declare function tooManyRequests(retryAfter: number): Response;
/** Hono middleware. `options` builds the limit for each request, or returns null to skip it. */
export declare function rateLimit<C extends ContextLike = ContextLike>(options: (c: C) => RateLimitOptions | null | Promise<RateLimitOptions | null>): (c: C, next: () => Promise<void>) => Promise<Response | void>;
