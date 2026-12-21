/** The "Cloudflare Access" card on an app's page (only while Cloudflare is on). */
import { appUsesAccess } from "../cloudflare/access.js";
import { APP_DOMAINS_MESSAGES } from "../cloudflare/access-domains.js";
import type { App } from "../db/apps.js";
import { PUBLIC_PATHS_MESSAGES, parseStoredList, type PublicPathsError } from "../cloudflare/public-paths.js";

function esc(v: string): string {
  return v.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

export function renderAppAccessCard(app: Pick<App, "id" | "cf_access" | "cf_access_domains">, admin: boolean, error?: string | null): string {
  const on = appUsesAccess(app);
  return `<div class="card" id="cloudflare">
    <h2>Cloudflare Access <small class="hint">${on ? "&#9679; On" : "&#9675; Public"}</small></h2>
    <p class="hint" style="margin:0.5rem 0 1rem">
      ${on ? "Visitors sign in through Cloudflare first, with an e-mail domain that is allowed." : '<strong style="color:var(--status-warn)">This app is public on purpose: anyone on the internet can reach it.</strong>'}
    </p>
    ${error === "cf_admin" ? '<div class="error">Only an administrator can make an app public.</div>' : error === "cf_domains" ? '<div class="error">Use valid e-mail domains, like example.com.</div>' : error === "cf_domains_public_mail" ? `<div class="error">${APP_DOMAINS_MESSAGES.public_mail}</div>` : error === "cf_domains_not_allowed" ? `<div class="error">${APP_DOMAINS_MESSAGES.not_allowed}</div>` : ""}
    <form method="POST" action="/apps/${encodeURIComponent(app.id)}/cf-access">
      ${on && !admin ? '<input type="hidden" name="enabled" value="1" />' : ""}
      <label class="check"><input type="checkbox" name="enabled" value="1"${on ? " checked" : ""}${on && !admin ? " disabled" : ""} /> Require Cloudflare Access</label>
      ${on && !admin ? '<p class="hint">Only an administrator can make an app public.</p>' : ""}
      <input type="text" name="domains" value="${esc(app.cf_access_domains ?? "")}" placeholder="Own allowed e-mail domains (empty = the instance's list)" style="margin-top:0.5rem" />
      <button type="submit" style="margin-top:0.5rem;width:auto">Save</button>
    </form>
  </div>`;
}

const PUBLIC_PATHS_ERRORS = new Set<string>(Object.keys(PUBLIC_PATHS_MESSAGES));

/** The "Public paths" section of the Access card: administrators edit, everyone else reads. */
export function renderPublicPathsSection(app: Pick<App, "id" | "cf_access" | "public_paths" | "public_ip_ranges">, admin: boolean, error?: string | null): string {
  const paths = parseStoredList(app.public_paths);
  const ips = parseStoredList(app.public_ip_ranges);
  const on = appUsesAccess(app);
  const msg = error && error.startsWith("pp_") && PUBLIC_PATHS_ERRORS.has(error.slice(3)) ? PUBLIC_PATHS_MESSAGES[error.slice(3) as PublicPathsError] : null;
  return `<div class="card" id="public-paths">
    <h2>Public paths <small class="hint">${paths.length ? `&#9679; ${paths.length}` : "&#9675; None"}</small></h2>
    <p class="hint" style="margin:0.5rem 0 1rem">
      Paths that stay outside the Cloudflare login, for a caller that cannot sign in (a webhook from another platform).
      <strong>These paths need their own check in the app</strong> (a key, a signature): anyone who may reach them gets straight to the app.
      Everything else keeps the login. A prefix covers everything below it: <code>/api/webhook/</code> covers <code>/api/webhook/nl/submission-change</code>.
    </p>
    ${msg ? `<div class="error">${esc(msg)}</div>` : ""}
    ${!on && paths.length ? '<p class="hint"><strong>Not in effect:</strong> this app is public, so there is nothing to make an exception to.</p>' : ""}
    ${
      admin
        ? `<form method="POST" action="/apps/${encodeURIComponent(app.id)}/public-paths">
      <label for="pp-paths" class="hint">Path prefixes, one per line (at most 10)</label>
      <textarea id="pp-paths" name="paths" rows="3" placeholder="/api/webhook/" style="width:100%;font-family:monospace">${esc(paths.join("\n"))}</textarea>
      <label for="pp-ips" class="hint" style="margin-top:0.5rem;display:block">Only these IP addresses or ranges may use them (empty = anyone)</label>
      <textarea id="pp-ips" name="ip_ranges" rows="2" placeholder="203.0.113.0/24" style="width:100%;font-family:monospace">${esc(ips.join("\n"))}</textarea>
      <button type="submit" style="margin-top:0.5rem;width:auto">Save</button>
    </form>`
        : `${paths.length ? `<ul>${paths.map((p) => `<li><code>${esc(p)}</code></li>`).join("")}</ul>${ips.length ? `<p class="hint">Only from: ${ips.map((i) => `<code>${esc(i)}</code>`).join(", ")}</p>` : '<p class="hint">From any address.</p>'}` : '<p class="hint">None.</p>'}<p class="hint">Only an administrator can change these.</p>`
    }
  </div>`;
}
