import { createHash } from "node:crypto";

/**
 * What an old host name does: answers with a permanent redirect to the app's
 * current name, keeping path and query, and nothing else. Never the app. Two
 * renderings of the same plan: a Traefik route file (the gateway serves them,
 * with its own Let's Encrypt certificate per name) and a Caddyfile for the
 * separate redirector container (used when the gateway publishes no ports).
 * Pure, so what they say can be asserted.
 */

export interface RedirectEntry {
  /** The old name. */
  host: string;
  /** The app's current name. */
  target: string;
}

const HOST_RE = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/;

/** Hostnames are written into config files: nothing but plain host names may pass. */
export function assertPlainHost(host: string): string {
  if (!HOST_RE.test(host) || host.length > 253) throw new Error(`not a plain host name: ${host.slice(0, 40)}`);
  return host;
}

const key = (host: string) => `old-${host.replace(/[^a-z0-9]/g, "-").slice(0, 40)}-${createHash("sha1").update(host).digest("hex").slice(0, 8)}`;

/** Traefik dynamic config: one router per old name, a redirectRegex middleware, no backend. */
export function buildOldNameRoutesDoc(entries: RedirectEntry[]): Record<string, unknown> | null {
  if (entries.length === 0) return null;
  const routers: Record<string, unknown> = {};
  const middlewares: Record<string, unknown> = {};
  for (const e of [...entries].sort((a, b) => a.host.localeCompare(b.host))) {
    const host = assertPlainHost(e.host);
    const target = assertPlainHost(e.target);
    const k = key(host);
    middlewares[`${k}-redirect`] = {
      redirectRegex: {
        // scheme and host are dropped, path and query are kept
        regex: "^https?://[^/]+(.*)$",
        replacement: `https://${target}$1`,
        permanent: true,
      },
    };
    routers[k] = {
      rule: `Host(\`${host}\`)`,
      entryPoints: ["websecure"],
      // noop@internal: there is no backend to reach, the middleware answers
      service: "noop@internal",
      tls: { certResolver: "letsencrypt" },
      middlewares: [`${k}-redirect`],
    };
  }
  return { http: { routers, middlewares } };
}

/**
 * The redirector's Caddyfile. Named sites get their certificate from Let's
 * Encrypt and an automatic http to https redirect; anything else on port 80
 * (a request for an app's name sent straight to the server's address, say)
 * gets a plain 404, and on 443 has no certificate at all.
 */
export function buildCaddyfile(entries: RedirectEntry[], acmeEmail?: string): string {
  const lines = ["{", "\tadmin off", "\tstorage file_system /data"];
  if (acmeEmail && /^[^\s@{}"']+@[^\s@{}"']+$/.test(acmeEmail)) lines.push(`\temail ${acmeEmail}`);
  lines.push("\tservers {", "\t\tprotocols h1 h2", "\t}", "}", "", "http:// {", '\trespond "Not found" 404', "}");
  for (const e of [...entries].sort((a, b) => a.host.localeCompare(b.host))) {
    const host = assertPlainHost(e.host);
    const target = assertPlainHost(e.target);
    lines.push("", `${host} {`, `\tredir https://${target}{uri} permanent`, "}");
  }
  return lines.join("\n") + "\n";
}
