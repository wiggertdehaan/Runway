/** The "Cloudflare Access" card on an app's page (only while Cloudflare is on). */
import { appUsesAccess } from "../cloudflare/access.js";
import { APP_DOMAINS_MESSAGES } from "../cloudflare/access-domains.js";
import type { App } from "../db/apps.js";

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
