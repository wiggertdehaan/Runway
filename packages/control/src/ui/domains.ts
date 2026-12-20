/** The /domains page (Cloudflare). Pure string builder; stored and remote values are escaped. */
import type { CfZone } from "../cloudflare/api.js";
import type { DnsAction } from "../cloudflare/dns.js";
import { DEEP_HOST_MESSAGE } from "../cloudflare/ssl.js";
import { baseDomainZone, type CfDomain, type DomainRole } from "../cloudflare/domains.js";
import type { MovePlan } from "../deploy/base-migration.js";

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
  base_role: "Only a zone with the App base role can be the base domain.",
  deep_host: "Some hosts were not published: Cloudflare's certificate does not cover them (see the warning in the DNS records card).",
  sync_partial: "Not everything could be synced. Check the Runway log for the steps that failed.",
};


export { baseDomainZone };

const ACTION_LABEL: Record<DnsAction["kind"], string> = {
  create: "create",
  update: "update",
  delete: "delete",
  keep: "in place",
  blocked: "no certificate",
  conflict: "conflict",
};
const ACTION_CLASS: Record<DnsAction["kind"], string> = {
  create: "badge-info",
  update: "badge-warn",
  delete: "badge-warn",
  keep: "badge-off",
  blocked: "badge-warn",
  conflict: "badge-warn",
};

type StepState = "ok" | "warn" | "off";
interface Step {
  state: StepState;
  title: string;
  detail: string;
  /** Pre-escaped HTML for a link or action on the right. */
  aside?: string;
}

export type ConnectionState = "ok" | "bad" | "unknown";

function stepHtml(s: Step): string {
  return `<li class="cf-step">
    <span class="health-dot ${s.state === "off" ? "idle" : s.state === "warn" ? "warn" : "ok"}" aria-hidden="true"></span>
    <div><div class="cf-step-t">${esc(s.title)} <span class="sr-only">(${s.state === "ok" ? "done" : s.state === "warn" ? "needs attention" : "not started"})</span></div><div class="cf-step-d">${s.detail}</div></div>
    <div>${s.aside ?? ""}</div>
  </li>`;
}

function utc(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "unknown" : d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

function shortId(id: string): string {
  return id.length > 13 ? `${id.slice(0, 8)}…${id.slice(-4)}` : id;
}

export function renderDomainsPage(input: {
  domains: CfDomain[];
  available: CfZone[];
  /** Does the stored Cloudflare token work? "unknown" when it could not be asked. */
  connection?: { state: ConnectionState; message?: string };
  tunnelId?: string;
  tunnelName?: string;
  /** cloudflared container: running, not running, or null when unknown. */
  tunnelRunning?: boolean | null;
  lastSync?: { at: string; errors: number } | null;
  actions: DnsAction[];
  /** The instance's base domain (Settings), "" when none. */
  baseDomain?: string;
  /** The base domain's apps would sit deeper than Universal SSL reaches, and nothing covers them. */
  baseNoCert?: boolean;
  originLocked?: boolean;
  flash?: { saved?: boolean; moved?: { moved: number; skipped: number } | null; error?: string | null; sync?: string | null; apiError?: string | null };
  /** What "Move apps to the base domain" would do (apps whose generated name is not on the base domain). */
  move?: MovePlan;
  moveProblemText?: Record<string, string>;
  /** The dashboard's current host and its old names (instance level, redirect only). */
  dashboardHost?: string;
  oldDashboardNames?: string[];
  /** Old names of all apps (rendered as a card, with the 80/443 note). */
  oldNames?: string;
  /** "Ports closed" is ticked but the gateway still publishes 80/443 (or that cannot be checked). */
  portsWarning?: string | null;
}): string {
  const f = input.flash ?? {};
  const base = (input.baseDomain ?? "").trim().toLowerCase();
  const covered = baseDomainZone(base, input.domains);
  const appsZones = input.domains.filter((d) => d.roles.includes("apps"));
  const pending = input.actions.filter((a) => a.kind !== "keep").length;
  const conflicts = input.actions.filter((a) => a.kind === "conflict").length;
  const conn = input.connection ?? { state: "unknown" as ConnectionState };

  const steps: Step[] = [];
  steps.push(
    conn.state === "ok"
      ? { state: "ok", title: "Cloudflare connection", detail: "The API token works.", aside: '<a class="btn-link btn-sm" href="/settings#cloudflare">Settings</a>' }
      : conn.state === "bad"
        ? { state: "warn", title: "Cloudflare connection", detail: esc(conn.message ?? "Cloudflare did not accept the token."), aside: '<a class="btn-link btn-sm" href="/settings#cloudflare">Check token</a>' }
        : { state: "off", title: "Cloudflare connection", detail: "Not checked: Cloudflare did not answer.", aside: '<a class="btn-link btn-sm" href="/settings#cloudflare">Settings</a>' }
  );
  steps.push(
    !input.tunnelId
      ? { state: "off", title: "Tunnel", detail: "Not created yet. DNS records need one.", aside: '<a class="btn-link btn-sm" href="#tunnel">Create</a>' }
      : input.tunnelRunning === true
        ? { state: "ok", title: "Tunnel", detail: "Created, and the connector (cloudflared) is online." }
        : input.tunnelRunning === false
          ? { state: "warn", title: "Tunnel", detail: "Created, but the connector is not running. Sync to start it.", aside: '<a class="btn-link btn-sm" href="#tunnel">Sync</a>' }
          : { state: "off", title: "Tunnel", detail: "Created; the connector state is unknown from here." }
  );
  steps.push(
    input.domains.length === 0
      ? { state: "warn", title: "Managed domains", detail: "No zone yet. Add one below.", aside: '<a class="btn-link btn-sm" href="#domains">Add</a>' }
      : { state: "ok", title: "Managed domains", detail: `${input.domains.length} zone${input.domains.length === 1 ? "" : "s"}: ${input.domains.map((d) => `<code>${esc(d.name)}</code>`).join(", ")}.` }
  );
  steps.push(
    covered
      ? { state: "ok", title: "Base domain is on a managed domain", detail: `<code>${esc(base)}</code> sits under <code>${esc(covered.name)}</code>, which has the App base role.`, aside: '<a class="btn-link btn-sm" href="/settings#domain">Settings</a>' }
      : appsZones.length > 0
        ? { state: "warn", title: "Base domain is on a managed domain", detail: `${base ? `The base domain is <code>${esc(base)}</code>` : "No base domain is set"}, which is not under a zone with the App base role. Apps get no name in ${appsZones.map((d) => `<code>${esc(d.name)}</code>`).join(", ")} yet.`, aside: '<a class="btn-link btn-sm" href="/settings#domain">Settings</a>' }
        : { state: "off", title: "Base domain is on a managed domain", detail: `${base ? `Base domain: <code>${esc(base)}</code>. ` : ""}Give a zone the App base role first.`, aside: '<a class="btn-link btn-sm" href="/settings#domain">Settings</a>' }
  );
  steps.push(
    !input.tunnelId
      ? { state: "off", title: "Last sync", detail: "Nothing to sync before the tunnel exists." }
      : !input.lastSync
        ? { state: "off", title: "Last sync", detail: "Not synced since this server started.", aside: '<form method="POST" action="/domains/sync" class="inline-form"><button type="submit" class="btn-sm">Sync now</button></form>' }
        : input.lastSync.errors > 0
          ? { state: "warn", title: "Last sync", detail: `${esc(utc(input.lastSync.at))}, with ${input.lastSync.errors} error${input.lastSync.errors === 1 ? "" : "s"}. See the Runway log.`, aside: '<form method="POST" action="/domains/sync" class="inline-form"><button type="submit" class="btn-sm">Sync now</button></form>' }
          : pending > 0
            ? { state: "warn", title: "Last sync", detail: `${esc(utc(input.lastSync.at))}. ${pending} change${pending === 1 ? "" : "s"} waiting${conflicts ? `, ${conflicts} conflict${conflicts === 1 ? "" : "s"}` : ""}.`, aside: '<form method="POST" action="/domains/sync" class="inline-form"><button type="submit" class="btn-sm">Sync now</button></form>' }
            : { state: "ok", title: "Last sync", detail: `${esc(utc(input.lastSync.at))}, no errors.` }
  );
  steps.push(
    !input.originLocked
      ? { state: "off", title: "Ports 80/443 closed", detail: "Not marked as closed (optional). Tick it in Settings once the server firewall or the gateway binding blocks them.", aside: '<a class="btn-link btn-sm" href="/settings#cloudflare">Settings</a>' }
      : input.portsWarning
        ? { state: "warn", title: "Ports 80/443 closed", detail: esc(input.portsWarning), aside: '<a class="btn-link btn-sm" href="/settings#cloudflare">Settings</a>' }
        : { state: "ok", title: "Ports 80/443 closed", detail: "The gateway does not publish them to the network." }
  );
  const attention = steps.filter((s) => s.state === "warn").length;

  const rows = input.domains
    .map((d) => {
      const fid = `roles-${esc(d.zoneId)}`;
      const box = (r: DomainRole) =>
        `<td class="role-col"><input type="checkbox" form="${fid}" name="roles" value="${r}"${d.roles.includes(r) ? " checked" : ""} aria-label="${esc(ROLE_LABEL[r])} for ${esc(d.name)}" title="${esc(ROLE_HINT[r])}" /></td>`;
      const useBase =
        d.roles.includes("apps") && baseDomainZone(base, [d]) === null
          ? `<form method="POST" action="/domains/${esc(d.zoneId)}/base" class="inline-form" data-confirm="${esc(`Use ${d.name} as the base domain? New apps get their name there. Apps that exist keep the name they have now; to move one, rename it and keep the old name as a 301 redirect.`)}"><button type="submit" class="ghost btn-sm">Use as base domain</button></form>`
          : "";
      return `<tr>
        <td><strong>${esc(d.name)}</strong>${baseDomainZone(base, [d]) ? ' <span class="badge badge-ok">base domain</span>' : ""}</td>
        ${box("dashboard")}${box("apps")}${box("own")}
        <td><div class="tbl-act">
          ${useBase}
          <form id="${fid}" method="POST" action="/domains/${esc(d.zoneId)}/roles" class="inline-form" data-dirty><button type="submit" class="btn-sm" data-save disabled>Save</button></form>
          <form method="POST" action="/domains/${esc(d.zoneId)}/remove" class="inline-form" data-confirm="${esc(`Remove ${d.name}? Runway's own DNS records in this zone are deleted. Records Runway did not make stay. Apps on names in this zone stop being reachable through the tunnel.`)}"><button type="submit" class="danger btn-sm">Remove</button></form>
        </div></td>
      </tr>`;
    })
    .join("");
  const addOptions = input.available.map((z) => `<option value="${esc(z.id)}">${esc(z.name)}</option>`).join("");

  const target = input.tunnelId ? `${esc(input.tunnelId)}.cfargotunnel.com` : "";
  const ordered = [...input.actions].sort((a, b) => Number(a.kind === "keep") - Number(b.kind === "keep") || a.host.localeCompare(b.host));
  const plan = ordered
    .map((a) => {
      const type = a.kind === "conflict" ? esc(a.existing.split(" ")[0] ?? "") : "CNAME";
      const to = a.kind === "conflict" ? esc(a.existing.split(" ").slice(1).join(" ") || a.existing) : target;
      return `<tr${a.kind === "conflict" ? ' class="dns-conflict"' : ""}><td>${esc(a.host)}</td><td>${type}</td><td class="cf-target">${to}</td><td><span class="badge ${ACTION_CLASS[a.kind]}">${ACTION_LABEL[a.kind]}</span></td></tr>`;
    })
    .join("");

  const blockedHosts = input.actions.filter((a) => a.kind === "blocked").map((a) => a.host);
  const deepWarning = blockedHosts.length
    ? `<div class="error" id="deep-warning"><strong>Not published: no certificate.</strong> ${esc(DEEP_HOST_MESSAGE)}
        <ul>${blockedHosts.map((h) => `<li><code>${esc(h)}</code></li>`).join("")}</ul>
        Name them directly under the zone, or turn on Advanced Certificate Manager or Total TLS for them in Cloudflare (Runway then sees the certificate and publishes by itself). Only if you know the certificate is handled otherwise:
        <form method="POST" action="/domains/sync" class="inline-form" style="margin-top:0.5rem" data-confirm="${esc(`Publish ${blockedHosts.length} host${blockedHosts.length === 1 ? "" : "s"} without a covering certificate? Visitors get a TLS handshake failure until one exists.`)}"><input type="hidden" name="confirm_deep_tls" value="1" /><button type="submit" class="danger btn-sm">Publish anyway</button></form></div>`
    : "";
  const baseDeepWarning = input.baseNoCert && base
    ? `<div class="error" id="base-deep-warning">${esc(DEEP_HOST_MESSAGE)} The base domain <code>${esc(base)}</code> puts every app two levels under its zone.</div>`
    : "";
  const baseWarning =
    appsZones.length > 0 && !covered
      ? `<div class="error" id="base-warning">${esc(base ? `The base domain is ${base}` : "No base domain is set")}, so apps get no name in ${appsZones.map((d) => esc(d.name)).join(", ")} yet. The checkbox "App base" only says that Runway may create records in that zone; the base domain itself is set in Settings${appsZones.length ? ", or with &ldquo;Use as base domain&rdquo; below" : ""}.</div>`
      : "";

  return `
    <h1>Domains</h1>
    ${f.saved ? '<div class="card" style="border-color:var(--ok);color:var(--ok)">Saved.</div>' : ""}
    ${f.error ? `<div class="error">${esc(f.error)}</div>` : ""}
    ${f.apiError ? `<div class="error">${esc(f.apiError)}</div>` : ""}
    ${f.sync ? `<div class="card">${esc(f.sync)}</div>` : ""}
    ${f.moved ? `<div class="card" style="border-color:var(--ok);color:var(--ok)">${f.moved.moved} app${f.moved.moved === 1 ? "" : "s"} moved to the base domain${f.moved.skipped ? `, ${f.moved.skipped} left as they were (see the list)` : ""}.</div>` : ""}

    ${input.portsWarning && !input.originLocked ? `<div class="error" id="ports-warning">${esc(input.portsWarning)}</div>` : ""}
    ${baseWarning}
    ${baseDeepWarning}

    <div class="card" id="steps">
      <h2>Setup <span class="badge ${attention ? "badge-warn" : "badge-ok"}">${attention ? `${attention} to check` : "all good"}</span></h2>
      <ol class="cf-steps">${steps.map(stepHtml).join("")}</ol>
    </div>

    <div class="card" id="tunnel">
      <h2>Tunnel</h2>
      ${
        input.tunnelId
          ? `<dl class="kv">
               <dt>Name</dt><dd>${esc(input.tunnelName ?? "")}</dd>
               <dt>Id</dt><dd><code title="${esc(input.tunnelId)}">${esc(shortId(input.tunnelId))}</code></dd>
               <dt>Connector</dt><dd><span class="badge ${input.tunnelRunning === true ? "badge-ok" : input.tunnelRunning === false ? "badge-warn" : "badge-off"}">${input.tunnelRunning === true ? "online" : input.tunnelRunning === false ? "not running" : "unknown"}</span></dd>
               <dt>Last sync</dt><dd>${input.lastSync ? esc(utc(input.lastSync.at)) : "not yet"}</dd>
             </dl>
             <form method="POST" action="/domains/sync" class="inline-form"><button type="submit">Sync now</button></form>`
          : `<p class="hint">DNS records need a tunnel in your Cloudflare account. Runway creates one for this instance.</p>
             <form method="POST" action="/domains/tunnel" class="inline-form"><button type="submit">Create tunnel</button></form>`
      }
    </div>

    <div class="card" id="domains">
      <h2>Managed domains</h2>
      <p class="hint">Runway may create DNS records in these zones. <em>Dashboard</em>: the dashboard's name lives here. <em>App base</em>: app subdomains are made here. <em>Own domains</em>: custom domains of single apps.</p>
      ${
        input.domains.length === 0
          ? '<p class="hint">No domains yet.</p>'
          : `<table class="apps-tbl cf-tbl"><thead><tr><th>Domain</th><th class="role-col">Dashboard</th><th class="role-col">App base</th><th class="role-col">Own domains</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
      }
      ${
        input.available.length === 0
          ? '<p class="hint" style="margin:0">Every zone this token can reach is already managed.</p>'
          : `<form method="POST" action="/domains/add" class="add-row">
               <select name="zone_id" required aria-label="Zone"><option value="">Choose a zone&hellip;</option>${addOptions}</select>
               <label class="check"><input type="checkbox" name="roles" value="dashboard" /> Dashboard</label>
               <label class="check"><input type="checkbox" name="roles" value="apps" checked /> App base</label>
               <label class="check"><input type="checkbox" name="roles" value="own" /> Own domains</label>
               <button type="submit" class="btn-sm">Add domain</button>
             </form>`
      }
    </div>

    ${renderMoveCard(input.move, input.moveProblemText ?? {})}

    ${input.oldNames ?? ""}

    ${renderOldDashboardCard(input.dashboardHost ?? "", input.oldDashboardNames ?? [])}

    <div class="card" id="dns">
      <h2>DNS records</h2>
      ${deepWarning}
      <p class="hint">Runway only creates, corrects and removes records it made itself (marked <code>runway-managed</code>). A name that already holds someone else's record is reported as a conflict, never overwritten.</p>
      ${
        !input.tunnelId
          ? '<p class="hint" style="margin:0">Create the tunnel to see what would change.</p>'
          : input.actions.length === 0
            ? '<p class="hint" style="margin:0">Nothing to do: no hostname falls inside a managed domain with a matching role.</p>'
            : `<table class="apps-tbl cf-tbl"><thead><tr><th>Host</th><th>Type</th><th>Target</th><th>Action</th></tr></thead><tbody>${plan}</tbody></table>
               <form method="POST" action="/domains/sync" class="inline-form"><button type="submit">${pending > 0 ? `Sync now (${pending})` : "Sync again"}</button></form>`
      }
    </div>`;
}

function renderMoveCard(move: MovePlan | undefined, problemText: Record<string, string>): string {
  if (!move || !move.base || move.items.length === 0) return "";
  const rows = move.items
    .map(
      (i) => `<tr${i.problem ? ' class="dns-conflict"' : ""}><td>${esc(i.appName)}</td><td class="cf-target">${esc(i.from)}</td><td class="cf-target">${i.to ? esc(i.to) : "&ndash;"}</td><td>${
        i.problem ? `<span class="badge badge-warn">skipped</span> <span class="hint" style="margin:0">${esc(problemText[i.problem] ?? i.problem)}</span>` : '<span class="badge badge-info">move</span>'
      }</td></tr>`
    )
    .join("");
  const n = move.movable;
  return `<div class="card" id="move">
      <h2>Move apps to <code>${esc(move.base)}</code></h2>
      <p class="hint">Changing the base domain only affects apps made afterwards. These apps still have a generated name on another domain. Moving renames them to <code>&lt;name&gt;.${esc(move.base)}</code> and keeps the old name as a 301 redirect to the new one. Apps with a custom domain are not listed.</p>
      <table class="apps-tbl cf-tbl"><thead><tr><th>App</th><th>Now</th><th>New</th><th>Result</th></tr></thead><tbody>${rows}</tbody></table>
      ${
        n > 0
          ? `<form method="POST" action="/domains/move-apps" class="inline-form" data-confirm="${esc(`Move ${n} app${n === 1 ? "" : "s"} to ${move.base}? Each gets a new address and its old address becomes a 301 redirect. Links that people saved keep working, but anything that has the old address hard-coded (an OAuth redirect URI, a webhook, a single sign-on login) must be updated.`)}"><button type="submit">Move ${n} app${n === 1 ? "" : "s"}</button></form>`
          : '<p class="hint" style="margin:0">Nothing can be moved until the problems above are solved.</p>'
      }
    </div>`;
}

function renderOldDashboardCard(dashboardHost: string, names: string[]): string {
  const list = names
    .map(
      (h) => `<tr><td class="cf-target">${esc(h)}</td><td>301 &rarr; <code>${esc(dashboardHost)}</code></td><td><form method="POST" action="/domains/old-dashboard-names/delete" class="inline-form" data-confirm="${esc(`Stop redirecting ${h}?`)}"><input type="hidden" name="host" value="${esc(h)}" /><button type="submit" class="danger btn-sm">Remove</button></form></td></tr>`
    )
    .join("");
  return `<div class="card" id="old-dashboard">
      <h2>Old dashboard names</h2>
      <p class="hint">After the dashboard moved to <code>${esc(dashboardHost || "a new host")}</code>, its former host can redirect there (a 301, path kept). It never serves anything else. Point the old name's DNS at this server; Runway gets the certificate itself.</p>
      ${names.length ? `<table class="apps-tbl cf-tbl"><thead><tr><th>Old name</th><th>Does</th><th></th></tr></thead><tbody>${list}</tbody></table>` : ""}
      ${
        dashboardHost
          ? `<form method="POST" action="/domains/old-dashboard-names" class="add-row"><input type="text" name="host" placeholder="apps.example.org" aria-label="Old dashboard name" required /><button type="submit" class="btn-sm">Add old name</button></form>`
          : '<p class="hint" style="margin:0">This instance has no dashboard domain, so there is nothing to redirect to.</p>'
      }
    </div>`;
}
