// A small D1 stand-in on Node's built-in SQLite. In memory, built from schema.sql.
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";

const SCHEMA = readFileSync(new URL("../schema.sql", import.meta.url), "utf8");

class Statement {
  constructor(db, sql, args = []) { this.db = db; this.sql = sql; this.args = args; }
  bind(...args) {
    // D1 refuses undefined and objects, so the stand-in does too.
    for (const a of args) {
      if (a === undefined || (a !== null && typeof a === "object")) throw new Error(`D1_TYPE_ERROR: ${typeof a} not supported`);
    }
    return new Statement(this.db, this.sql, args.map((a) => (typeof a === "boolean" ? Number(a) : a)));
  }
  exec() {
    const st = this.db.prepare(this.sql);
    if (st.columns().length) {
      const results = st.all(...this.args).map((r) => ({ ...r }));
      return { results, success: true, meta: { changes: 0 } };
    }
    const r = st.run(...this.args);
    return { results: [], success: true, meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } };
  }
  async all() { return this.exec(); }
  async run() { return this.exec(); }
  async first(col) {
    const row = this.exec().results[0] ?? null;
    return row && col ? row[col] : row;
  }
}

export function createD1() {
  const db = new DatabaseSync(":memory:");
  db.exec(SCHEMA);
  return {
    raw: db,
    prepare: (sql) => new Statement(db, sql),
    async batch(stmts) {
      db.exec("BEGIN");
      try { const out = stmts.map((s) => s.exec()); db.exec("COMMIT"); return out; }
      catch (err) { db.exec("ROLLBACK"); throw err; }
    }
  };
}
