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
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

/** Run once per database, in a migration. */
export const RATE_LIMIT_TABLE_SQL = `CREATE TABLE IF NOT EXISTS rate_limit_hits (
  key TEXT NOT NULL,
  window INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (key, window)
)`;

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

export async function checkRateLimit(options: RateLimitOptions): Promise<RateLimitResult> {
  if (options.binding) {
    const { success } = await options.binding.limit({ key: options.key });
    return { ok: success, retryAfter: 60, via: 'binding' };
  }
  if (!options.db || !options.limit || !options.periodSeconds) throw new Error('checkRateLimit needs a binding, or db with limit and periodSeconds.');
  const nowSec = Math.floor((options.now ?? Date.now()) / 1000);
  const window = Math.floor(nowSec / options.periodSeconds);
  const row = await options.db
    .prepare('INSERT INTO rate_limit_hits (key, window, count) VALUES (?, ?, 1) ON CONFLICT (key, window) DO UPDATE SET count = count + 1 RETURNING count')
    .bind(options.key, window)
    .first<{ count: number }>();
  const count = row?.count ?? Number.POSITIVE_INFINITY;
  return { ok: count <= options.limit, retryAfter: (window + 1) * options.periodSeconds - nowSec, via: 'd1' };
}

/** Deletes finished D1 windows. Call it from a scheduled handler. */
export async function pruneRateLimits(db: D1Like, periodSeconds: number, now = Date.now()): Promise<void> {
  await db.prepare('DELETE FROM rate_limit_hits WHERE window < ?').bind(Math.floor(now / 1000 / periodSeconds) - 1).run();
}

/** A 429 with Retry-After and a short JSON body. */
export function tooManyRequests(retryAfter: number): Response {
  return Response.json({ error: { code: 'rate_limited', message: 'Too many requests. Try again later.' } }, { status: 429, headers: { 'Retry-After': String(Math.max(1, retryAfter)) } });
}

/** Hono middleware. `options` builds the limit for each request, or returns null to skip it. */
export function rateLimit<C extends ContextLike = ContextLike>(options: (c: C) => RateLimitOptions | null | Promise<RateLimitOptions | null>) {
  return async (c: C, next: () => Promise<void>): Promise<Response | void> => {
    const o = await options(c);
    if (!o) return next();
    const r = await checkRateLimit(o);
    if (!r.ok) return tooManyRequests(r.retryAfter);
    return next();
  };
}
