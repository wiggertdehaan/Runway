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
  cf_email_domains: "Add at least one valid e-mail domain, like example.com.",
  cf_token_missing: "Cloudflare needs an API token before it can be switched on.",
  cf_idps: "Identity provider ids are UUIDs, as shown in Cloudflare under Settings, Authentication.",
  cf_token_bad: "That does not look like a Cloudflare API token.",
  cf_service_off: "Switch Cloudflare on (and save a valid token) first.",
  cf_service_api: "Cloudflare did not create or remove the service token. Check the API token rights (Access: service tokens edit).",
};

export function cfErrorFromQuery(q: string | undefined): string | null {
  return q && CF_ERROR_TEXT[q] ? CF_ERROR_TEXT[q]! : null;
}

export interface ServiceTokenView {
  /** The option is on: /api/v1 and /mcp need the Cloudflare service token. */
  on: boolean;
  clientId?: string;
  /** Shown once, right after it was made. */
  reveal?: { clientId: string; secret: string } | null;
}

function renderServiceTokenBlock(cfg: CfConfig, st: ServiceTokenView): string {
  if (!cfg.enabled) return "";
  const reveal = st.reveal
    ? `<div class="card" style="border-color:var(--ok)"><strong>Copy these now, the secret is shown only here:</strong>
         <pre style="white-space:pre-wrap;word-break:break-all;margin:0.5rem 0">CF-Access-Client-Id: ${esc(st.reveal.clientId)}\nCF-Access-Client-Secret: ${esc(st.reveal.secret)}</pre>
         <p class="hint">Send both headers with every request to /api/v1 and /mcp, next to the usual Runway token. It disappears from this page after ten minutes.</p></div>`
    : "";
  return `<div id="cf-api-token" style="margin-top:1.25rem;border-top:1px solid var(--line2);padding-top:1rem">
    <h3>API and MCP only with a Cloudflare service token <small class="hint">${st.on ? "&#9679; On" : "&#9675; Off"}</small></h3>
    <p class="hint" style="margin:0.25rem 0 0.75rem">
      Off (default): /api/v1 and /mcp sit outside the Cloudflare login and rely on the Runway token alone, which is what
      claude.ai connectors and most agents need. On: Cloudflare Access also asks for a service token
      (<code>CF-Access-Client-Id</code> / <code>CF-Access-Client-Secret</code>) before a request reaches Runway; the Runway
      token stays required. Clients that cannot send extra headers (some connectors) stop working while this is on.
      /llms.txt stays public.
    </p>
    ${reveal}
    ${st.on && st.clientId ? `<p class="hint">Client id: <code>${esc(st.clientId)}</code></p>` : ""}
    <form method="POST" action="/settings/cloudflare/api-service-token" class="flex">
      ${
        st.on
          ? `<button type="submit" name="action" value="rotate" class="secondary" style="width:auto">New token</button>
             <button type="submit" name="action" value="off" class="secondary" style="width:auto">Turn off</button>`
          : `<button type="submit" name="action" value="on" class="secondary" style="width:auto">Turn on and create the token</button>`
      }
    </form>
  </div>`;
}

export function renderCloudflareCard(cfg: CfConfig, opts: { error?: string | null; test?: string | null; serviceToken?: ServiceTokenView; portsWarning?: string | null } = {}): string {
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
    ${opts.portsWarning ? `<div class="error" id="ports-warning">${esc(opts.portsWarning)}</div>` : ""}
    ${test}
    <form method="POST" action="/settings/cloudflare">
      <label class="check"><input type="checkbox" name="enabled" value="1"${cfg.enabled ? " checked" : ""} /> Use Cloudflare on this instance</label>
      <div style="display:grid;gap:0.5rem;margin-top:0.75rem">
        <input type="password" name="api_token" value="" placeholder="${cfg.hasToken ? "API token (leave blank to keep)" : "API token"}" autocomplete="new-password" />
        <input type="text" name="account_id" value="${esc(cfg.accountId)}" placeholder="Account id (32 characters)" />
        <input type="text" name="team_domain" value="${esc(cfg.teamDomain)}" placeholder="Access team domain, e.g. yourteam.cloudflareaccess.com" />
        <textarea name="email_domains" rows="2" placeholder="Allowed e-mail domains, e.g. example.com, example.org">${esc(cfg.allowedEmailDomains.join(", "))}</textarea>
        <input type="text" name="idps" value="${esc(cfg.allowedIdps.join(", "))}" placeholder="Identity provider ids (optional; empty = all enabled, one-time PIN included)" />
        <label class="check"><input type="checkbox" name="origin_locked" value="1"${cfg.originLocked ? " checked" : ""} /> Ports 80/443 on this server are closed (what the redirector for old names relies on)</label>
      </div>
      <p class="hint" style="margin:0.5rem 0">Token rights: Zone DNS edit, Cloudflare Tunnel edit and Access apps and policies edit, for the zones and account you use.</p>
      <div class="flex"><button type="submit" style="width:auto">Save</button></div>
    </form>
    ${
      cfg.hasToken
        ? `<form method="POST" action="/settings/cloudflare/test" style="margin-top:0.5rem"><button type="submit" class="secondary" style="width:auto">Test connection</button></form>`
        : ""
    }
    ${renderServiceTokenBlock(cfg, opts.serviceToken ?? { on: false })}
  </div>`;
}
