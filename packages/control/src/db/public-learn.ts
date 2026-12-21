import { db } from "./index.js";
import { MAX_TRAFFIC_ROWS, mergeTraffic, type LearnMode, type LearnSource, type Proposal, type Traffic } from "../cloudflare/public-learn.js";

/** "learn": seen while learning (origin = seen by the forwardAuth check, cf = seen by Cloudflare), "refused": after locking. */
export type TrafficKind = "learn_cf" | "learn_origin" | "refused";

export interface LearningRow {
  app_id: string;
  state: "learning" | "proposal" | "idle";
  mode: LearnMode;
  min_requests: number;
  hours: number | null;
  started_at: string | null;
  ends_at: string | null;
  finished_at: string | null;
  source: LearnSource | null;
  polled_until: string | null;
  outcome: string | null;
  proposal: string | null;
  watch: number;
  watch_polled_until: string | null;
  last_error: string | null;
  /** JSON list of Cloudflare dimensions the plan does not give. */
  unavailable: string | null;
}

export function getLearning(appId: string): LearningRow | undefined {
  return db.prepare(`SELECT * FROM public_learning WHERE app_id = ?`).get(appId) as unknown as LearningRow | undefined;
}

export function listLearning(): LearningRow[] {
  return db.prepare(`SELECT * FROM public_learning`).all() as unknown as LearningRow[];
}

/** Insert or replace the whole row of an app. */
export function putLearning(r: LearningRow): void {
  db.prepare(
    `INSERT OR REPLACE INTO public_learning (app_id, state, mode, min_requests, hours, started_at, ends_at, finished_at, source, polled_until, outcome, proposal, watch, watch_polled_until, last_error, unavailable)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(r.app_id, r.state, r.mode, r.min_requests, r.hours, r.started_at, r.ends_at, r.finished_at, r.source, r.polled_until, r.outcome, r.proposal, r.watch, r.watch_polled_until, r.last_error, r.unavailable);
}

export function patchLearning(appId: string, patch: Partial<Omit<LearningRow, "app_id">>): void {
  const cur = getLearning(appId);
  if (cur) putLearning({ ...cur, ...patch });
}

export function parseProposal(r: Pick<LearningRow, "proposal"> | undefined): Proposal | null {
  try {
    const p = JSON.parse(r?.proposal ?? "null");
    return p && Array.isArray(p.items) && Array.isArray(p.ranges) ? (p as Proposal) : null;
  } catch {
    return null;
  }
}

type Row = { path: string; ip: string; count: number; first_seen: string; last_seen: string; asn: number | null; asn_name: string | null; country: string | null; statuses: string };

function toTraffic(r: Row): Traffic {
  let statuses: Record<string, number> = {};
  try {
    statuses = JSON.parse(r.statuses) as Record<string, number>;
  } catch {
    /* unreadable: none */
  }
  return { path: r.path, ip: r.ip, count: r.count, first: r.first_seen, last: r.last_seen, asn: r.asn, asnName: r.asn_name, country: r.country, statuses };
}

export function listTraffic(appId: string, kind: TrafficKind): Traffic[] {
  return (db.prepare(`SELECT * FROM public_traffic WHERE app_id = ? AND kind = ?`).all(appId, kind) as unknown as Row[]).map(toTraffic);
}

/** Add traffic to what is stored (counts add up). New addresses beyond the cap are dropped. One transaction. */
export function addTraffic(appId: string, kind: TrafficKind, rows: Traffic[]): void {
  if (rows.length === 0) return;
  db.exec("BEGIN");
  try {
    let n = (db.prepare(`SELECT COUNT(*) AS n FROM public_traffic WHERE app_id = ? AND kind = ?`).get(appId, kind) as { n: number }).n;
    const get = db.prepare(`SELECT * FROM public_traffic WHERE app_id = ? AND kind = ? AND path = ? AND ip = ?`);
    const put = db.prepare(
      `INSERT OR REPLACE INTO public_traffic (app_id, kind, path, ip, count, first_seen, last_seen, asn, asn_name, country, statuses) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const r of rows) {
      const old = get.get(appId, kind, r.path, r.ip) as unknown as Row | undefined;
      if (!old) {
        if (n >= MAX_TRAFFIC_ROWS) continue;
        n++;
      }
      const m = mergeTraffic(old ? toTraffic(old) : undefined, r);
      put.run(appId, kind, m.path, m.ip, m.count, m.first, m.last, m.asn, m.asnName, m.country, JSON.stringify(m.statuses));
    }
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
}

export function clearTraffic(appId: string, kind?: TrafficKind): void {
  if (kind) db.prepare(`DELETE FROM public_traffic WHERE app_id = ? AND kind = ?`).run(appId, kind);
  else db.prepare(`DELETE FROM public_traffic WHERE app_id = ?`).run(appId);
}

export function deleteTrafficForIp(appId: string, kind: TrafficKind, ip: string): void {
  db.prepare(`DELETE FROM public_traffic WHERE app_id = ? AND kind = ? AND ip = ?`).run(appId, kind, ip);
}
