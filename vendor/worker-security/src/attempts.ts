import { type D1Like, identifier } from './shared.js';

/**
 * Attempt counters, cooldowns and daily caps (Security_Baseline section 3). From Ledger R80 task 3.
 *
 * Every check and write is one SQL statement, so parallel requests can't slip past a limit.
 * Table and column names come from the caller's code through attemptTable() and limitTable(),
 * which accept letters, digits and underscores only. Never pass request input as a name.
 */

export interface AttemptTable {
  table: string;
  id: string;
  attempts: string;
  /** Extra condition the row must meet to take a guess, such as `used_at IS NULL`. Fixed SQL, no input. */
  where?: string;
}

export function attemptTable(spec: { table: string; id?: string; attempts?: string; where?: string }): AttemptTable {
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
export async function bumpAttempt(db: D1Like, t: AttemptTable, id: string | number, max: number): Promise<number | null> {
  const extra = t.where ? ` AND (${t.where})` : '';
  const row = await db
    .prepare(`UPDATE ${t.table} SET ${t.attempts} = ${t.attempts} + 1 WHERE ${t.id} = ? AND ${t.attempts} < ?${extra} RETURNING ${t.attempts} AS n`)
    .bind(id, max)
    .first<{ n: number }>();
  return row ? row.n : null;
}

export interface LimitTable {
  table: string;
  /** The column naming who the row belongs to (a signer, an email, a user id). */
  subject: string;
  /** An ISO-8601 time column, written by the insert. */
  createdAt: string;
}

export function limitTable(spec: { table: string; subject: string; createdAt?: string }): LimitTable {
  return { table: identifier(spec.table), subject: identifier(spec.subject), createdAt: identifier(spec.createdAt ?? 'created_at') };
}

export interface InsertLimits {
  /** No new row while one is younger than this. */
  cooldownSeconds?: number;
  /** At most this many rows in the last 24 hours. */
  dailyMax?: number;
  now?: Date;
}

export type InsertResult = { inserted: true; id: number } | { inserted: false; reason: 'cooldown' | 'daily_cap' };

/**
 * Inserts a row only when the cooldown has passed and the daily cap is not reached, in one
 * statement. `values` are column => value. The subject and created_at columns are set here.
 * The table needs an integer `id` primary key.
 */
export async function insertWithLimits(
  db: D1Like,
  t: LimitTable,
  subject: string | number,
  values: Record<string, unknown>,
  limits: InsertLimits,
): Promise<InsertResult> {
  const now = limits.now ?? new Date();
  const nowIso = now.toISOString();
  const cols = [t.subject, t.createdAt, ...Object.keys(values).map(identifier)];
  const params: unknown[] = [subject, nowIso, ...Object.values(values)];
  const conditions: string[] = [];
  const conditionParams: unknown[] = [];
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
    .first<{ id: number }>();
  if (row) return { inserted: true, id: row.id };
  const reason = limits.dailyMax !== undefined && (await countSince(db, t, subject, new Date(now.getTime() - 86_400_000))) >= limits.dailyMax ? 'daily_cap' : 'cooldown';
  return { inserted: false, reason };
}

/** Rows for this subject created after `since`. */
export async function countSince(db: D1Like, t: LimitTable, subject: string | number, since: Date): Promise<number> {
  const row = await db.prepare(`SELECT COUNT(*) AS n FROM ${t.table} WHERE ${t.subject} = ? AND ${t.createdAt} > ?`).bind(subject, since.toISOString()).first<{ n: number }>();
  return row?.n ?? 0;
}
