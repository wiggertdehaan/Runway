import type { App } from "../db/apps.js";
import { LEARN_DEFAULT_HOURS, LEARN_DEFAULT_MIN_REQUESTS, LEARN_MESSAGES, type ProposalItem } from "../cloudflare/public-learn.js";
import type { LearningView } from "../cloudflare/public-learn-run.js";
import { parseStoredList } from "../cloudflare/public-paths.js";

function esc(v: string): string {
  return v.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

const utc = (iso: string | null): string => (iso ? iso.replace("T", " ").slice(0, 16) + " UTC" : "-");

const statusText = (s: Record<string, number>): string => {
  const e = Object.entries(s).sort((a, b) => b[1] - a[1]).slice(0, 4);
  return e.length ? e.map(([k, n]) => `${esc(k)}: ${n}`).join(", ") : "not known";
};

function itemRow(i: ProposalItem, selectable: boolean): string {
  const block = i.addresses.length > 1 || i.range.includes("/");
  return `<tr>
    <td>${selectable ? `<input type="checkbox" name="range" value="${esc(i.range)}" checked aria-label="Lock ${esc(i.range)}" />` : ""}</td>
    <td><code>${esc(i.range)}</code>${block ? `<br><span class="hint">${i.addresses.length} address${i.addresses.length === 1 ? "" : "es"}</span>` : ""}</td>
    <td>${esc(i.asns.join(", ") || "unknown network")}${i.countries.length ? `<br><span class="hint">${esc(i.countries.join(", "))}</span>` : ""}</td>
    <td>${i.requests}</td>
    <td class="hint">${esc(utc(i.first))}<br>${esc(utc(i.last))}</td>
    <td class="hint">${statusText(i.statuses)}</td>
  </tr>`;
}

const HEAD = `<thead><tr><th></th><th>Address / range</th><th>Network</th><th>Requests</th><th>First / last seen</th><th>Answers</th></tr></thead>`;

/** The "Learn the IP list" section of an app page (below the public paths). Administrators act, others read. */
export function renderLearningSection(app: Pick<App, "id" | "public_paths" | "public_ip_ranges" | "cf_access">, v: LearningView, admin: boolean, error?: string | null): string {
  const hasPaths = parseStoredList(app.public_paths).length > 0;
  const ranges = parseStoredList(app.public_ip_ranges);
  const id = encodeURIComponent(app.id);
  const code = error && error.startsWith("pl_") ? error.slice(3) : "";
  const msg = code && Object.prototype.hasOwnProperty.call(LEARN_MESSAGES, code) ? LEARN_MESSAGES[code as keyof typeof LEARN_MESSAGES] : null;
  if (!hasPaths && v.state === "off" && !v.watching) return "";
  const parts: string[] = [];

  if (v.state === "learning") {
    const p = v.proposal;
    parts.push(`<p><span class="badge badge-building">learning</span> Since ${esc(utc(v.started_at))}, until ${esc(utc(v.ends_at))}. Access does not change while learning.
      ${v.mode === "auto" ? `At the end the list is locked automatically if at least ${v.min_requests} requests were seen.` : "At the end a proposal waits for approval."}</p>
      <p class="hint">${v.source === "graphql" ? "Source: Cloudflare analytics (the address Cloudflare saw). Counts are Cloudflare's estimates and arrive hourly." : esc(v.source_note ?? "")}</p>
      ${v.source === "graphql" && v.source_note ? `<p class="hint">${esc(v.source_note)}</p>` : ""}
      <p>So far: <strong>${p?.items.reduce((n, i) => n + i.addresses.length, 0) ?? 0}</strong> address(es), <strong>${p?.requests ?? 0}</strong> request(s).</p>`);
    if (p && p.items.length) parts.push(`<table>${HEAD}<tbody>${p.items.map((i) => itemRow(i, false)).join("")}</tbody></table>`);
    if (admin) parts.push(`<form method="POST" action="/apps/${id}/public-paths/learn/stop"><button type="submit" class="secondary" style="width:auto">Stop learning</button></form>`);
  } else if (v.state === "proposal" && v.proposal) {
    const p = v.proposal;
    const why =
      v.outcome === "insufficient"
        ? `Only ${p.requests} request(s) were seen, fewer than the ${v.min_requests} needed to lock automatically.`
        : v.outcome === "too_many"
          ? "The list would be longer than Runway allows, so it was not locked automatically. Pick entries."
          : "Learning ended.";
    parts.push(`<p><span class="badge badge-building">proposal</span> ${esc(why)} Review it: only addresses you recognise belong on the list. Entries already on the list stay.</p>`);
    if (p.skippedAddresses.length) parts.push(`<p class="hint">Left out because they only got error answers (probably probes): ${p.skippedAddresses.slice(0, 10).map((a) => `<code>${esc(a)}</code>`).join(", ")}${p.skippedAddresses.length > 10 ? ", ..." : ""}</p>`);
    if (admin) {
      parts.push(`<form method="POST" action="/apps/${id}/public-paths/learn/lock"><table>${HEAD}<tbody>${p.items.map((i) => itemRow(i, true)).join("")}</tbody></table>
        <button type="submit" style="width:auto;margin-top:0.5rem">Lock the selected entries</button></form>
        <form method="POST" action="/apps/${id}/public-paths/learn/stop" style="margin-top:0.5rem"><button type="submit" class="secondary" style="width:auto">Discard proposal</button></form>`);
    } else {
      parts.push(`<table>${HEAD}<tbody>${p.items.map((i) => itemRow(i, false)).join("")}</tbody></table><p class="hint">Only an administrator can lock it.</p>`);
    }
  } else if (admin && hasPaths && app.cf_access !== 0) {
    parts.push(`<p class="hint">Watch who calls the public paths for a while, then lock the IP list. Nothing changes while learning.
      Uses Cloudflare analytics when the token has Zone Analytics: Read; otherwise only callers that come through the tunnel are seen.</p>
      <form method="POST" action="/apps/${id}/public-paths/learn/start" class="flex" style="gap:0.75rem;flex-wrap:wrap;align-items:flex-end">
        <div><label class="hint" for="pl-hours">Hours (1 to 336)</label><br><input id="pl-hours" type="number" name="hours" min="1" max="336" value="${LEARN_DEFAULT_HOURS}" style="width:6rem" /></div>
        <div><label class="hint" for="pl-mode">At the end</label><br><select id="pl-mode" name="mode"><option value="proposal">Propose, I approve</option><option value="auto">Lock automatically</option></select></div>
        <div><label class="hint" for="pl-min">Auto-lock needs at least</label><br><input id="pl-min" type="number" name="min_requests" min="1" value="${LEARN_DEFAULT_MIN_REQUESTS}" style="width:6rem" /> <span class="hint">requests</span></div>
        <button type="submit" style="width:auto">Start learning</button>
      </form>`);
  }

  if (v.last_error) parts.push(`<p class="hint" style="color:var(--err)">Last collection problem: ${esc(v.last_error)}</p>`);
  if (v.state === "off" && v.outcome === "locked_auto") parts.push('<p class="hint">The list was locked automatically after the last learning period.</p>');

  if (v.watching) {
    const edge = v.refusals.filter((r) => r.by === "edge");
    const app403 = v.refusals.filter((r) => r.by === "app");
    parts.push(`<h3 style="margin-top:1rem">Refused callers</h3>`);
    if (edge.length === 0 && app403.length === 0) parts.push('<p class="hint">Nobody was refused since the list was locked (checked hourly, needs Zone Analytics: Read).</p>');
    if (edge.length) {
      parts.push(`<div class="error" style="margin:0.5rem 0">${edge.length} address${edge.length === 1 ? " was" : "es were"} stopped by the IP list. If one of them is a legitimate caller (a cloud sender often has several outgoing addresses), add it.</div>
      <table><thead><tr><th>Address</th><th>Network</th><th>Requests</th><th>Last seen</th><th>Answers</th><th></th></tr></thead><tbody>${edge
        .map(
          (r) => `<tr><td><code>${esc(r.ip)}</code></td><td>${esc(r.asnLabel ?? "unknown network")}${r.country ? `<br><span class="hint">${esc(r.country)}</span>` : ""}</td><td>${r.count}</td><td class="hint">${esc(utc(r.last))}</td><td class="hint">${statusText(r.statuses)}</td><td>${
            admin ? `<form method="POST" action="/apps/${id}/public-paths/refused/add"><input type="hidden" name="ip" value="${esc(r.ip)}" /><button type="submit" class="secondary" style="width:auto">Add this address</button></form>` : ""
          }</td></tr>`
        )
        .join("")}</tbody></table>`);
    }
    if (app403.length) parts.push(`<p class="hint">Addresses on the list that the app itself answered with 403 (its own check refused them): ${app403.map((r) => `<code>${esc(r.ip)}</code> (${r.count})`).join(", ")}</p>`);
  } else if (ranges.length === 0 && v.outcome === "locked_manual") {
    parts.push("");
  }

  return `<div class="card" id="public-learn">
    <h2>Learn the IP list <small class="hint">${v.state === "learning" ? "&#9679; learning" : v.state === "proposal" ? "&#9679; proposal waiting" : v.watching ? "&#9679; watching" : "&#9675; off"}</small></h2>
    ${msg ? `<div class="error">${esc(msg)}</div>` : ""}
    ${parts.join("\n")}
  </div>`;
}

/** A banner for the dashboard: proposals waiting and refused callers, one line per app. */
export function renderLearnBanner(items: Array<{ appId: string; name: string; kind: "proposal" | "refused"; count: number }>): string {
  if (items.length === 0) return "";
  return `<div class="card" id="learn-banner" style="border-color:var(--warn,var(--line2));margin-bottom:1rem"><strong>Public paths need a look</strong><ul style="margin:0.4rem 0 0 1.25rem">${items
    .map(
      (i) =>
        `<li><a href="/apps/${encodeURIComponent(i.appId)}#public-learn">${esc(i.name)}</a>: ${
          i.kind === "proposal" ? `a proposed IP list (${i.count} ${i.count === 1 ? "entry" : "entries"}) waits for approval` : `${i.count} refused ${i.count === 1 ? "address" : "addresses"} after locking`
        }</li>`
    )
    .join("")}</ul></div>`;
}
