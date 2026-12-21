import { isIP } from "node:net";

/**
 * Public paths of an app: path prefixes that stay outside Cloudflare Access because the app checks them
 * itself (a webhook with its own key, say), optionally limited to a list of IP ranges. Everything else
 * of the app keeps its login. Only an administrator sets them, like "make the app public".
 */
export const MAX_PUBLIC_PATHS = 10;
export const MAX_PUBLIC_PATH_LENGTH = 200;
export const MAX_IP_RANGES = 50;

export type PublicPathsError =
  | "not_a_list"
  | "too_many"
  | "not_a_path"
  | "root"
  | "too_long"
  | "bad_chars"
  | "wildcard"
  | "dots"
  | "ip_not_a_list"
  | "ip_too_many"
  | "ip_invalid"
  | "ip_everyone";

export const PUBLIC_PATHS_MESSAGES: Record<PublicPathsError, string> = {
  not_a_list: "paths must be a list of path prefixes.",
  too_many: `At most ${MAX_PUBLIC_PATHS} public paths.`,
  not_a_path: "A public path starts with a slash, like /api/webhook/.",
  root: "A public path cannot be just / : that would make the whole app public. Switch Access off for that (administrator).",
  too_long: `A public path is at most ${MAX_PUBLIC_PATH_LENGTH} characters.`,
  bad_chars: "A public path may only use letters, digits and - _ . ~ / : @ ! $ & ' ( ) + , ; = (no query string, spaces or % escapes).",
  wildcard: "No wildcards: a path prefix already covers everything below it.",
  dots: "No . or .. segments and no empty segments (//) in a public path.",
  ip_not_a_list: "ip_ranges must be a list of IP addresses or CIDR ranges.",
  ip_too_many: `At most ${MAX_IP_RANGES} IP ranges.`,
  ip_invalid: "Not an IPv4/IPv6 address or CIDR range, like 203.0.113.0/24 or 2001:db8::/32.",
  ip_everyone: "A range that covers every address (/0) is the same as no list: leave the list empty instead.",
};

export type PathsCheck = { ok: true; paths: string[] } | { ok: false; error: PublicPathsError; value?: string };
export type IpCheck = { ok: true; ranges: string[] } | { ok: false; error: PublicPathsError; value?: string };

/** Validate and normalise (trailing slash removed, duplicates dropped, sorted) the prefixes. Pure. */
export function checkPublicPaths(input: unknown): PathsCheck {
  if (!Array.isArray(input) || input.some((p) => typeof p !== "string")) return { ok: false, error: "not_a_list" };
  const out = new Set<string>();
  for (const raw of input as string[]) {
    const p = raw.trim();
    if (!p.startsWith("/")) return { ok: false, error: "not_a_path", value: raw };
    if (p.length > MAX_PUBLIC_PATH_LENGTH) return { ok: false, error: "too_long", value: raw.slice(0, 40) };
    if (p.includes("*")) return { ok: false, error: "wildcard", value: p };
    if (!/^[A-Za-z0-9\-_.~/:@!$&'()+,;=]+$/.test(p)) return { ok: false, error: "bad_chars", value: p };
    const norm = p.replace(/\/+$/, "");
    if (norm === "") return { ok: false, error: "root", value: p };
    // Every segment is a name: no "", "." or ".." (also catches "//" inside the path).
    if (norm.slice(1).split("/").some((s) => s === "" || s === "." || s === "..")) return { ok: false, error: "dots", value: p };
    out.add(norm);
  }
  if (out.size > MAX_PUBLIC_PATHS) return { ok: false, error: "too_many" };
  return { ok: true, paths: [...out].sort() };
}

/** Validate the IP list: IPv4/IPv6 address or CIDR, no /0. Pure. */
export function checkIpRanges(input: unknown): IpCheck {
  if (!Array.isArray(input) || input.some((p) => typeof p !== "string")) return { ok: false, error: "ip_not_a_list" };
  const out = new Set<string>();
  for (const raw of input as string[]) {
    const r = raw.trim();
    const [addr = "", len, ...rest] = r.split("/");
    const v = isIP(addr);
    if (v === 0 || rest.length > 0) return { ok: false, error: "ip_invalid", value: raw.slice(0, 60) };
    if (len !== undefined) {
      if (!/^\d{1,3}$/.test(len) || Number(len) > (v === 4 ? 32 : 128)) return { ok: false, error: "ip_invalid", value: raw.slice(0, 60) };
      if (Number(len) === 0) return { ok: false, error: "ip_everyone", value: raw.slice(0, 60) };
    }
    out.add(len === undefined ? addr.toLowerCase() : `${addr.toLowerCase()}/${Number(len)}`);
  }
  if (out.size > MAX_IP_RANGES) return { ok: false, error: "ip_too_many" };
  return { ok: true, ranges: [...out].sort() };
}

/** Stored JSON list -> list; anything unreadable is "none" (fails closed: nothing becomes public). */
export function parseStoredList(v: string | null | undefined): string[] {
  try {
    const x = JSON.parse(v ?? "[]");
    return Array.isArray(x) ? x.filter((s): s is string => typeof s === "string") : [];
  } catch {
    return [];
  }
}

/**
 * Is this request path inside one of the public prefixes? Segment-wise (`/api/webhook` covers `/api/webhook`
 * and `/api/webhook/x`, not `/api/webhooks`). A path with % escapes, dot segments or doubled slashes is never
 * public here, however it would be read further on. `uri` may carry a query string. Pure.
 */
export function isPublicPath(uri: string | undefined, prefixes: string[]): boolean {
  if (!uri || prefixes.length === 0) return false;
  const path = uri.split(/[?#]/, 1)[0] ?? "";
  if (!path.startsWith("/") || path.includes("%") || path.includes("\\") || path.includes("//")) return false;
  if (path.split("/").some((s) => s === "." || s === "..")) return false;
  return prefixes.some((p) => path === p || path.startsWith(`${p}/`));
}

/** One line for the audit log: who may reach what, without the app's secrets (there are none here). */
export function publicPathsAuditDetail(app: { id: string; public_paths: string | null; public_ip_ranges: string | null }): string {
  const paths = parseStoredList(app.public_paths);
  const ips = parseStoredList(app.public_ip_ranges);
  return `app=${app.id} paths=${paths.join(",") || "none"} ip_ranges=${ips.length ? ips.join(",") : paths.length ? "everyone" : "n/a"}`;
}
