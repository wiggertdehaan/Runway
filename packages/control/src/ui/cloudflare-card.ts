/**
 * The "Cloudflare" card on /settings. Pure string builder; every stored value
 * is escaped. The API token is never rendered, only whether one is stored.
 */
import type { CfConfig } from "../cloudflare/config.js";

function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export const CF_ERROR_TEXT: Record<string, string> = {
  cf_account_id: "The account id is the 32-character id from the Cloudflare dashboard.",
  cf_team_domain: "The team domain looks like yourteam.cloudflareaccess.com.",
  cf_email_domains: "Add at least one valid e-mail domain, like roamler.com.",
  cf_token_missing: "Cloudflare needs an API token before it can be switched on.",
  cf_idps: "Identity provider ids are UUIDs, as shown in Cloudflare under Settings, Authentication.",
  cf_token_bad: "That does not look like a Cloudflare API token.",
};

export function cfErrorFromQuery(q: string | undefined): string | null {
  return q && CF_ERROR_TEXT[q] ? CF_ERROR_TEXT[q]! : null;
}

export function renderCloudflareCard(cfg: CfConfig, opts: { error?: string | null; test?: string | null } = {}): string {
  const status = cfg.enabled ? "&#9679; On" : "&#9675; Off";
  const test =
    opts.test === "ok"
      ? '<p class="hint" style="color:var(--ok)">Connection works: the token is active.</p>'
      : opts.test
        ? `<p class="error">${esc(opts.test)}</p>`
        : "";
  return `<div class="card" id="cloudflare">
    <h2>Cloudflare Zero Trust <small class="hint">${status}</small></h2>
    <p class="hint" style="margin:0.5rem 0 1rem">
      Optional. Off means Runway works exactly as before (Traefik and Let's Encrypt on ports 80/443).
      On, Runway can put the dashboard and apps behind Cloudflare Access through a tunnel.
    </p>
    ${opts.error ? `<div class="error">${esc(opts.error)}</div>` : ""}
    ${test}
    <form method="POST" action="/settings/cloudflare">
      <label class="check"><input type="checkbox" name="enabled" value="1"${cfg.enabled ? " checked" : ""} /> Use Cloudflare on this instance</label>
      <div style="display:grid;gap:0.5rem;margin-top:0.75rem">
        <input type="password" name="api_token" value="" placeholder="${cfg.hasToken ? "API token (leave blank to keep)" : "API token"}" autocomplete="new-password" />
        <input type="text" name="account_id" value="${esc(cfg.accountId)}" placeholder="Account id (32 characters)" />
        <input type="text" name="team_domain" value="${esc(cfg.teamDomain)}" placeholder="Access team domain, e.g. yourteam.cloudflareaccess.com" />
        <textarea name="email_domains" rows="2" placeholder="Allowed e-mail domains, e.g. roamler.com, wsvdebreek.nl">${esc(cfg.allowedEmailDomains.join(", "))}</textarea>
        <input type="text" name="idps" value="${esc(cfg.allowedIdps.join(", "))}" placeholder="Identity provider ids (optional; empty = all enabled, one-time PIN included)" />
        <label class="check"><input type="checkbox" name="origin_locked" value="1"${cfg.originLocked ? " checked" : ""} /> Ports 80/443 on this server are closed (then the visitor address from Cloudflare is trusted)</label>
      </div>
      <p class="hint" style="margin:0.5rem 0">Token rights: Zone DNS edit, Cloudflare Tunnel edit and Access apps and policies edit, for the zones and account you use.</p>
      <div class="flex"><button type="submit" style="width:auto">Save</button></div>
    </form>
    ${
      cfg.hasToken
        ? `<form method="POST" action="/settings/cloudflare/test" style="margin-top:0.5rem"><button type="submit" class="secondary" style="width:auto">Test connection</button></form>`
        : ""
    }
  </div>`;
}
