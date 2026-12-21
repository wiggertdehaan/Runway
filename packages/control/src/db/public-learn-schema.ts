import type { DatabaseSync } from "node:sqlite";

/** Learning mode for the IP list of public paths (see cloudflare/public-learn.ts). */
export function ensurePublicLearnTables(database: DatabaseSync): void {
  database.exec(`
    CREATE TABLE IF NOT EXISTS public_learning (
      app_id TEXT PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
      state TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'proposal',
      min_requests INTEGER NOT NULL DEFAULT 20,
      hours INTEGER,
      started_at TEXT,
      ends_at TEXT,
      finished_at TEXT,
      source TEXT,
      polled_until TEXT,
      outcome TEXT,
      proposal TEXT,
      watch INTEGER NOT NULL DEFAULT 0,
      watch_polled_until TEXT,
      last_error TEXT
    );
    CREATE TABLE IF NOT EXISTS public_traffic (
      app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
      kind TEXT NOT NULL,
      path TEXT NOT NULL,
      ip TEXT NOT NULL,
      count INTEGER NOT NULL,
      first_seen TEXT NOT NULL,
      last_seen TEXT NOT NULL,
      asn INTEGER,
      asn_name TEXT,
      country TEXT,
      statuses TEXT NOT NULL DEFAULT '{}',
      PRIMARY KEY (app_id, kind, path, ip)
    );
  `);
  // Added in 0.77.1: dimensions the Cloudflare plan does not give (JSON list), shown in the source note.
  const cols = database.prepare(`PRAGMA table_info(public_learning)`).all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === "unavailable")) database.exec(`ALTER TABLE public_learning ADD COLUMN unavailable TEXT`);
}
