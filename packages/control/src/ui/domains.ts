/** The /domains page (Cloudflare). Pure string builder; stored and remote values are escaped. */
import type { CfZone } from "../cloudflare/api.js";
import type { DnsAction } from "../cloudflare/dns.js";
import { DOMAIN_ROLES, type CfDomain, type DomainRole } from "../cloudflare/domains.js";

function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const ROLE_LABEL: Record<DomainRole, string> = {
  dashboard: "Dashboard",
  apps: "App base",
  own: "Own domains",
};
const ROLE_HINT: Record<DomainRole, string> = {
  dashboard: "the dashboard's hostname lives here",
  apps: "app subdomains are made here",
  own: "custom domains of single apps",
};

export const DOMAIN_ERRORS: Record<string, string> = {
  zone_unknown: "That zone is not available to the Cloudflare token.",
  roles: "Choose at least one role.",
  cf_off: "Switch Cloudflare on in Settings first.",
  cf_api: "Cloudflare did not answer or refused the request. Check the token in Settings.",
  tunnel: "Create the tunnel first.",
  sync_partial: "Not everything could be synced. Check the Runway log for the steps that failed.",
};

function roleBoxes(selected: DomainRole[], prefix = ""): string {
  return DOMAIN_ROLES.map(
    (r) =>
      `<label class="check" title="${esc(ROLE_HINT[r])}"><input type="checkbox" name="roles" value="${r}"${selected.includes(r) ? " checked" : ""} /> ${esc(ROLE_LABEL[r])}</label>`
  ).join(" ");
}

const ACTION_TEXT: Record<DnsAction["kind"], string> = {
  create: "will be created",
  update: "will be corrected",
  delete: "will be removed (no longer used)",
  keep: "in place",
  conflict: "conflict",
};

export function renderDomainsPage(input: {
  domains: CfDomain[];
  available: CfZone[];
  tunnelId?: string;
  /** cloudflared container: running, not running, or null when unknown. */
  tunnelRunning?: boolean | null;
  actions: DnsAction[];
  flash?: { saved?: boolean; error?: string | null; sync?: string | null; apiError?: string | null };
  /** Old names of all apps (rendered as a card, with the 80/443 note). */
  oldNames?: string;
  /** "Ports closed" is ticked but the gateway still publishes 80/443 (or that cannot be checked). */
  portsWarning?: string | null;
}): string {
  const f = input.flash ?? {};
  const rows = input.domains
    .map(
      (d) => `<tr>
        <td><strong>${esc(d.name)}</strong></td>
        <td>
          <form method="POST" action="/domains/${esc(d.zoneId)}/roles" class="flex">
            ${roleBoxes(d.roles)}
            <button type="submit" class="secondary" style="width:auto">Save</button>
          </form>
        </td>
        <td>
          <form method="POST" action="/domains/${esc(d.zoneId)}/remove"><button type="submit" class="secondary" style="width:auto">Remove</button></form>
        </td>
      </tr>`
    )
    .join("");
  const addOptions = input.available.map((z) => `<option value="${esc(z.id)}">${esc(z.name)}</option>`).join("");
  const plan = input.actions
    .map((a) => {
      const extra = a.kind === "conflict" ? ` (${esc(a.existing)})` : "";
      return `<tr><td>${esc(a.host)}</td><td class="${a.kind === "conflict" ? "error" : ""}">${ACTION_TEXT[a.kind]}${extra}</td></tr>`;
    })
    .join("");
  const pending = input.actions.filter((a) => a.kind !== "keep").length;
  return `
    <h1>Domains</h1>
    ${f.saved ? '<div class="card" style="border-color:var(--ok);color:var(--ok)">Saved.</div>' : ""}
    ${f.error ? `<div class="error">${esc(f.error)}</div>` : ""}
    ${f.apiError ? `<div class="error">${esc(f.apiError)}</div>` : ""}
    ${f.sync ? `<div class="card">${esc(f.sync)}</div>` : ""}

    ${input.portsWarning ? `<div class="error" id="ports-warning">${esc(input.portsWarning)}</div>` : ""}
    ${input.oldNames ?? ""}

    <div class="card" id="tunnel">
      <h2>Tunnel</h2>
      ${
        input.tunnelId
          ? `<p class="hint">Tunnel ready (<code>${esc(input.tunnelId)}</code>). DNS records point at it. The connector (cloudflared) is ${input.tunnelRunning === true ? "<strong>running</strong>" : input.tunnelRunning === false ? "<strong>not running</strong>; sync to start it" : "in an unknown state"}.</p>`
          : `<p class="hint" style="margin:0.5rem 0 1rem">DNS records need a tunnel in your Cloudflare account. Runway creates one for this instance.</p>
             <form method="POST" action="/domains/tunnel"><button type="submit" style="width:auto">Create tunnel</button></form>`
      }
    </div>

    <div class="card" id="domains">
      <h2>Managed domains</h2>
      ${
        input.domains.length === 0
          ? '<p class="hint">No domains yet. Add a zone below.</p>'
          : `<table><thead><tr><th>Domain</th><th>Roles</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
      }
      <form method="POST" action="/domains/add" style="margin-top:1rem">
        <div class="flex">
          <select name="zone_id" required><option value="">Choose a zone&hellip;</option>${addOptions}</select>
          ${roleBoxes(["apps"])}
          <button type="submit" style="width:auto">Add domain</button>
        </div>
        ${input.available.length === 0 ? '<p class="hint">No other zones available to this token.</p>' : ""}
      </form>
    </div>

    <div class="card" id="dns">
      <h2>DNS records</h2>
      <p class="hint" style="margin:0.5rem 0 1rem">Runway only creates, corrects and removes records it made itself (marked <code>runway-managed</code>). A name that already holds someone else's record is reported, never overwritten.</p>
      ${
        !input.tunnelId
          ? '<p class="hint">Create the tunnel to see what would change.</p>'
          : input.actions.length === 0
            ? '<p class="hint">Nothing to do: no hostname falls inside a managed domain with a matching role.</p>'
            : `<table><thead><tr><th>Hostname</th><th>Status</th></tr></thead><tbody>${plan}</tbody></table>
               ${`<form method="POST" action="/domains/sync" style="margin-top:0.75rem"><button type="submit" style="width:auto">${pending > 0 ? `Sync now (${pending})` : "Sync again"}</button></form>`}`
      }
    </div>`;
}
