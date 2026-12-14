import { type D1Like } from './shared.js';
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
export declare function attemptTable(spec: {
    table: string;
    id?: string;
    attempts?: string;
    where?: string;
}): AttemptTable;
/**
 * Counts one attempt before the caller compares anything. Returns the new count, or null when the
 * row is missing, used up (attempts already at max) or fails `where`. Compare only after a number.
 */
export declare function bumpAttempt(db: D1Like, t: AttemptTable, id: string | number, max: number): Promise<number | null>;
export interface LimitTable {
    table: string;
    /** The column naming who the row belongs to (a signer, an email, a user id). */
    subject: string;
    /** An ISO-8601 time column, written by the insert. */
    createdAt: string;
}
export declare function limitTable(spec: {
    table: string;
    subject: string;
    createdAt?: string;
}): LimitTable;
export interface InsertLimits {
    /** No new row while one is younger than this. */
    cooldownSeconds?: number;
    /** At most this many rows in the last 24 hours. */
    dailyMax?: number;
    now?: Date;
}
export type InsertResult = {
    inserted: true;
    id: number;
} | {
    inserted: false;
    reason: 'cooldown' | 'daily_cap';
};
/**
 * Inserts a row only when the cooldown has passed and the daily cap is not reached, in one
 * statement. `values` are column => value. The subject and created_at columns are set here.
 * The table needs an integer `id` primary key.
 */
export declare function insertWithLimits(db: D1Like, t: LimitTable, subject: string | number, values: Record<string, unknown>, limits: InsertLimits): Promise<InsertResult>;
/** Rows for this subject created after `since`. */
export declare function countSince(db: D1Like, t: LimitTable, subject: string | number, since: Date): Promise<number>;
