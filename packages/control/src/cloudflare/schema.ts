import type { DatabaseSync } from "node:sqlite";

/** Tables of the optional Cloudflare integration. Created on every start; empty and unused while CF is off. */
export function ensureCloudflareTables(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS cf_domains (
      zone_id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      roles TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);
}
