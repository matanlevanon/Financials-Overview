import { identifier } from './shared.js';
export function attemptTable(spec) {
    return {
        table: identifier(spec.table),
        id: identifier(spec.id ?? 'id'),
        attempts: identifier(spec.attempts ?? 'attempts'),
        ...(spec.where ? { where: spec.where } : {}),
    };
}
/**
 * Counts one attempt before the caller compares anything. Returns the new count, or null when the
 * row is missing, used up (attempts already at max) or fails `where`. Compare only after a number.
 */
export async function bumpAttempt(db, t, id, max) {
    const extra = t.where ? ` AND (${t.where})` : '';
    const row = await db
        .prepare(`UPDATE ${t.table} SET ${t.attempts} = ${t.attempts} + 1 WHERE ${t.id} = ? AND ${t.attempts} < ?${extra} RETURNING ${t.attempts} AS n`)
        .bind(id, max)
        .first();
    return row ? row.n : null;
}
export function limitTable(spec) {
    return { table: identifier(spec.table), subject: identifier(spec.subject), createdAt: identifier(spec.createdAt ?? 'created_at') };
}
/**
 * Inserts a row only when the cooldown has passed and the daily cap is not reached, in one
 * statement. `values` are column => value. The subject and created_at columns are set here.
 * The table needs an integer `id` primary key.
 */
export async function insertWithLimits(db, t, subject, values, limits) {
    const now = limits.now ?? new Date();
    const nowIso = now.toISOString();
    const cols = [t.subject, t.createdAt, ...Object.keys(values).map(identifier)];
    const params = [subject, nowIso, ...Object.values(values)];
    const conditions = [];
    const conditionParams = [];
    if (limits.cooldownSeconds) {
        conditions.push(`NOT EXISTS (SELECT 1 FROM ${t.table} WHERE ${t.subject} = ? AND ${t.createdAt} > ?)`);
        conditionParams.push(subject, new Date(now.getTime() - limits.cooldownSeconds * 1000).toISOString());
    }
    if (limits.dailyMax !== undefined) {
        conditions.push(`(SELECT COUNT(*) FROM ${t.table} WHERE ${t.subject} = ? AND ${t.createdAt} > ?) < ?`);
        conditionParams.push(subject, new Date(now.getTime() - 86_400_000).toISOString(), limits.dailyMax);
    }
    const where = conditions.length ? ` WHERE ${conditions.join(' AND ')}` : '';
    const row = await db
        .prepare(`INSERT INTO ${t.table} (${cols.join(', ')}) SELECT ${cols.map(() => '?').join(', ')}${where} RETURNING id`)
        .bind(...params, ...conditionParams)
        .first();
    if (row)
        return { inserted: true, id: row.id };
    const reason = limits.dailyMax !== undefined && (await countSince(db, t, subject, new Date(now.getTime() - 86_400_000))) >= limits.dailyMax ? 'daily_cap' : 'cooldown';
    return { inserted: false, reason };
}
/** Rows for this subject created after `since`. */
export async function countSince(db, t, subject, since) {
    const row = await db.prepare(`SELECT COUNT(*) AS n FROM ${t.table} WHERE ${t.subject} = ? AND ${t.createdAt} > ?`).bind(subject, since.toISOString()).first();
    return row?.n ?? 0;
}
