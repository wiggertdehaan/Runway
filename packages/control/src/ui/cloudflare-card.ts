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
    <h3>API and MCP only with a Cloudflare service token ${st.on ? '<span class="badge badge-ok">on</span>' : '<span class="badge badge-off">off</span>'}</h3>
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
  const status = cfg.enabled ? '<span class="badge badge-ok">on</span>' : '<span class="badge badge-off">off</span>';
  const test =
    opts.test === "ok"
      ? '<p class="hint" style="color:var(--ok)">Connection works: the token is active.</p>'
      : opts.test === "ok_analytics"
        ? '<p class="hint" style="color:var(--ok)">Connection works: the token is active and can read Zone Analytics (learning mode for public paths uses the real visitor addresses).</p>'
        : opts.test === "ok_analytics_partial"
          ? '<p class="hint" style="color:var(--ok)">Connection works: the token is active and can read Zone Analytics, but this Cloudflare plan does not give every detail (for example the AS number). Learning mode still works and says what is missing.</p>'
          : opts.test === "ok_no_analytics"
          ? '<p class="hint" style="color:var(--ok)">Connection works: the token is active.</p><p class="hint">It cannot read Zone Analytics. Learning mode for public paths then only sees callers that come through the tunnel. Add the right Zone, Analytics: Read to use Cloudflare\'s own figures.</p>'
          : opts.test
        ? `<p class="error">${esc(opts.test)}</p>`
        : "";
  return `<div class="card" id="cloudflare">
    <h2>Cloudflare Zero Trust ${status}</h2>
    <p class="hint" style="margin:0.5rem 0 1rem">
      Optional. Off means Runway works exactly as before (Traefik and Let's Encrypt on ports 80/443).
      On, Runway can put the dashboard and apps behind Cloudflare Access through a tunnel.
      ${cfg.enabled ? 'Tunnel, zones and DNS records are on the <a href="/domains">Domains</a> page.' : ""}
    </p>
    ${opts.error ? `<div class="error">${esc(opts.error)}</div>` : ""}
    ${opts.portsWarning ? `<div class="error" id="ports-warning">${esc(opts.portsWarning)}</div>` : ""}
    ${test}
    <form method="POST" action="/settings/cloudflare">
      <label class="check"><input type="checkbox" name="enabled" value="1"${cfg.enabled ? " checked" : ""} /> Use Cloudflare on this instance</label>
      <div class="cf-fields">
        <div class="cf-field">
          <label class="lbl" for="cf-api-token">API token</label>
          <input id="cf-api-token" type="password" name="api_token" value="" placeholder="${cfg.hasToken ? "Stored. Leave blank to keep it." : ""}" autocomplete="new-password" />
          <p class="hint">${cfg.hasToken ? "A token is stored; it is never shown again. Paste a new one to replace it." : "Create it in Cloudflare under My Profile, API Tokens."}</p>
        </div>
        <div class="cf-field">
          <label class="lbl" for="cf-account-id">Account id</label>
          <input id="cf-account-id" type="text" name="account_id" value="${esc(cfg.accountId)}" placeholder="32 characters" />
          <p class="hint">Shown in the Cloudflare dashboard, on the account's overview.</p>
        </div>
        <div class="cf-field">
          <label class="lbl" for="cf-team">Access team domain</label>
          <input id="cf-team" type="text" name="team_domain" value="${esc(cfg.teamDomain)}" placeholder="yourteam.cloudflareaccess.com" />
          <p class="hint">The address of your team's Access login page.</p>
        </div>
        <div class="cf-field">
          <label class="lbl" for="cf-email-domains">Allowed e-mail domains</label>
          <textarea id="cf-email-domains" name="email_domains" rows="2" placeholder="example.com, example.org">${esc(cfg.allowedEmailDomains.join(", "))}</textarea>
          <p class="hint">Only people with an address on one of these domains get through Access. Separate with commas.</p>
        </div>
        <div class="cf-field">
          <label class="lbl" for="cf-idps">Identity providers <span class="hint" style="display:inline">(optional)</span></label>
          <input id="cf-idps" type="text" name="idps" value="${esc(cfg.allowedIdps.join(", "))}" />
          <p class="hint">Provider ids (UUIDs) from Cloudflare under Settings, Authentication. Empty means every enabled provider, one-time PIN included.</p>
        </div>
        <div class="cf-field">
          <label class="check"><input type="checkbox" name="origin_locked" value="1"${cfg.originLocked ? " checked" : ""} /> Ports 80/443 on this server are closed</label>
          <p class="hint">Tick this only when they really are. The redirector for old names relies on it, and visitor addresses from Cloudflare are only believed then.</p>
        </div>
      </div>
      <div class="cf-field" style="margin-top:1rem">
        <span class="lbl" style="font-weight:600;font-size:0.85rem">Token rights</span>
        <ul class="cf-rights">
          <li>Zone, DNS: edit</li>
          <li>Account, Cloudflare Tunnel: edit</li>
          <li>Account, Access: apps and policies: edit</li>
          <li>Zone, Analytics: read (optional, for learning the IP list of public paths)</li>
        </ul>
        <p class="hint">For the zones and the account you use. The service token option below also needs Access: service tokens edit.</p>
      </div>
      <div class="flex" style="margin-top:1rem"><button type="submit" style="width:auto">Save</button></div>
    </form>
    ${
      cfg.hasToken
        ? `<form method="POST" action="/settings/cloudflare/test" style="margin-top:0.5rem"><button type="submit" class="secondary" style="width:auto">Test connection</button></form>`
        : ""
    }
    ${renderServiceTokenBlock(cfg, opts.serviceToken ?? { on: false })}
  </div>`;
}
