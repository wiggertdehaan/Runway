/** Old host names: the card on an app's Access tab and the overview on the Domains page. Pure string builders. */
import type { OldNameError } from "../util/old-names.js";
import { OLD_NAME_MESSAGES } from "../util/old-names.js";

function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export interface OldNameRow {
  host: string;
  /** What the owner chose. */
  mode: "redirect" | "serve";
  /** What it does now (a "serve" name redirects when the app is not public). */
  effective: "redirect" | "serve";
}

export function oldNameErrorMessage(code: string | undefined): string {
  if (!code) return "";
  if (code === "not_found") return "That old name does not exist for this app.";
  return OLD_NAME_MESSAGES[code as OldNameError] ?? "That old name could not be saved.";
}

export function renderOldNamesCard(input: {
  appId: string;
  /** The app's current name (where an old name redirects to); null while it has none. */
  target: string | null;
  names: OldNameRow[];
  error?: string;
  answeredBy: "gateway" | "redirector";
  portsNote: string | null;
  /** May a name be set to "serve"? Only for a public app. */
  canServe: boolean;
  serveWhyNot?: string;
}): string {
  const id = encodeURIComponent(input.appId);
  const rows = input.names
    .map(
      (n) => `<tr>
        <td><code>${esc(n.host)}</code></td>
        <td>${n.effective === "serve" ? "also serves the app" : `redirects (301) to <code>${esc(input.target ?? "")}</code>`}${n.mode === "serve" && n.effective === "redirect" ? ' <span class="hint">(set to serve, redirects while the app is not public)</span>' : ""}</td>
        <td>
          <form method="POST" action="/apps/${id}/old-names/delete" class="flex">
            <input type="hidden" name="host" value="${esc(n.host)}" />
            <button type="submit" class="secondary" style="width:auto">Remove</button>
          </form>
        </td>
      </tr>`
    )
    .join("");
  return `
    <div class="card" id="old-names">
      <h2>Old names</h2>
      <p class="hint" style="margin:0.5rem 0 1rem">
        A name this app used to have. It answers <strong>only</strong> with a permanent redirect to
        ${input.target ? `<code>${esc(input.target)}</code>` : "the app's current name"} (path and query kept),
        never with the app itself, so it is no way around the access rules of the new name.
        Point the old name's DNS at this server; Runway gets its own certificate for it.
      </p>
      ${input.error ? `<div class="error" style="margin-bottom:0.75rem">${esc(oldNameErrorMessage(input.error))}</div>` : ""}
      ${input.names.length ? `<table><thead><tr><th>Old name</th><th>Does</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : '<p class="hint">No old names.</p>'}
      <form method="POST" action="/apps/${id}/old-names" style="margin-top:1rem">
        <div class="flex">
          <input type="text" name="host" placeholder="old-name.example.org" required style="flex:1" />
          <button type="submit">Add</button>
        </div>
        <label class="check" style="margin-top:0.5rem" title="${esc(input.canServe ? "" : (input.serveWhyNot ?? ""))}">
          <input type="checkbox" name="serve" value="1"${input.canServe ? "" : " disabled"} />
          Also serve the app on this name (public apps only)
        </label>
        ${input.canServe ? '<p class="hint" style="margin:0.25rem 0 0">Anyone can then open the app on the old name, with the same sign-in as on the new one. Leave it off unless you need both names to work.</p>' : input.serveWhyNot ? `<p class="hint" style="margin:0.25rem 0 0">${esc(input.serveWhyNot)}</p>` : ""}
      </form>
      ${input.portsNote ? `<p class="hint" style="margin-top:0.75rem">${esc(input.portsNote)}</p>` : ""}
      <p class="hint" style="margin-top:0.5rem">Answered by the ${input.answeredBy === "redirector" ? "separate redirector container (the gateway publishes no ports)" : "gateway"}.</p>
    </div>`;
}

export interface OldNameOverviewRow {
  host: string;
  appName: string;
  target: string | null;
  effective: "redirect" | "serve";
}

/** The Domains page: every old name of the instance, who answers, and why 80/443 cannot be closed yet. */
export function renderOldNamesOverview(input: {
  rows: OldNameOverviewRow[];
  answeredBy: "gateway" | "redirector";
  cfEnabled: boolean;
  originLocked: boolean;
}): string {
  if (input.rows.length === 0) return "";
  const body = input.rows
    .map(
      (r) =>
        `<tr><td><code>${esc(r.host)}</code></td><td>${esc(r.appName)}</td><td>${r.effective === "serve" ? "also serves the app" : `301 to <code>${esc(r.target ?? "?")}</code>`}</td></tr>`
    )
    .join("");
  const note =
    input.answeredBy === "redirector"
      ? "The redirector container holds ports 80 and 443 and answers for these names. The gateway publishes no ports, so nothing else is reachable on the server's address."
      : input.cfEnabled
        ? "Ports 80 and 443 cannot be closed while these names exist: the gateway answers for them. To close the gateway's ports, move it off 80/443 (<code>RUNWAY_GATEWAY_BIND</code> and the two port variables in <code>.env</code>), restart the stack and tick \"ports closed\" in Settings: Runway then starts a separate, minimal redirector on 80/443 that only redirects these names."
        : "These names are answered by the gateway on ports 80 and 443.";
  return `
    <div class="card" id="old-names">
      <h2>Old names</h2>
      <table><thead><tr><th>Old name</th><th>App</th><th>Does</th></tr></thead><tbody>${body}</tbody></table>
      <p class="hint" style="margin-top:0.75rem">${note}</p>
    </div>`;
}
