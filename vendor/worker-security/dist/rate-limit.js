import {} from './shared.js';
/** Run once per database, in a migration. */
export const RATE_LIMIT_TABLE_SQL = `CREATE TABLE IF NOT EXISTS rate_limit_hits (
  key TEXT NOT NULL,
  window INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (key, window)
)`;
export async function checkRateLimit(options) {
    if (options.binding) {
        const { success } = await options.binding.limit({ key: options.key });
        return { ok: success, retryAfter: 60, via: 'binding' };
    }
    if (!options.db || !options.limit || !options.periodSeconds)
        throw new Error('checkRateLimit needs a binding, or db with limit and periodSeconds.');
    const nowSec = Math.floor((options.now ?? Date.now()) / 1000);
    const window = Math.floor(nowSec / options.periodSeconds);
    const row = await options.db
        .prepare('INSERT INTO rate_limit_hits (key, window, count) VALUES (?, ?, 1) ON CONFLICT (key, window) DO UPDATE SET count = count + 1 RETURNING count')
        .bind(options.key, window)
        .first();
    const count = row?.count ?? Number.POSITIVE_INFINITY;
    return { ok: count <= options.limit, retryAfter: (window + 1) * options.periodSeconds - nowSec, via: 'd1' };
}
/** Deletes finished D1 windows. Call it from a scheduled handler. */
export async function pruneRateLimits(db, periodSeconds, now = Date.now()) {
    await db.prepare('DELETE FROM rate_limit_hits WHERE window < ?').bind(Math.floor(now / 1000 / periodSeconds) - 1).run();
}
/** A 429 with Retry-After and a short JSON body. */
export function tooManyRequests(retryAfter) {
    return Response.json({ error: { code: 'rate_limited', message: 'Too many requests. Try again later.' } }, { status: 429, headers: { 'Retry-After': String(Math.max(1, retryAfter)) } });
}
/** Hono middleware. `options` builds the limit for each request, or returns null to skip it. */
export function rateLimit(options) {
    return async (c, next) => {
        const o = await options(c);
        if (!o)
            return next();
        const r = await checkRateLimit(o);
        if (!r.ok)
            return tooManyRequests(r.retryAfter);
        return next();
    };
}
