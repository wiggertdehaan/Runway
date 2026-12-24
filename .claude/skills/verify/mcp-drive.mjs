// Drives the real MCP server (packages/mcp/dist) over stdio, the way an agent's client does, and prints one JSON
// object with what came back. verify.sh judges it. Config: MCP_ROOT (repo root), RUNWAY_URL, MCP_TOKEN (can deploy),
// MCP_READ_TOKEN (read scope only), MCP_HOME (an empty directory used as home), MCP_PROJECT (the sample app directory), MCP_APP_NAME.
import { createRequire } from "node:module";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = process.env.MCP_ROOT;
const require = createRequire(join(root, "packages/mcp/package.json"));
const { Client } = require("@modelcontextprotocol/sdk/client/index.js");
const { StdioClientTransport } = require("@modelcontextprotocol/sdk/client/stdio.js");

// A config file that points at a server that does not exist, in the home the MCP server will see. If the file were
// used instead of RUNWAY_URL + RUNWAY_TOKEN, every call below would fail: precedence is tested by everything working.
mkdirSync(join(process.env.MCP_HOME, ".runway"), { recursive: true });
writeFileSync(
  join(process.env.MCP_HOME, ".runway", "config.json"),
  JSON.stringify({ runways: [{ name: "decoy", url: "https://decoy.invalid", token: "rwu_" + "d".repeat(40) }] }),
  { mode: 0o600 }
);

async function session(token, { url = process.env.RUNWAY_URL, stderr } = {}) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [join(root, "packages/mcp/dist/index.js")],
    stderr: stderr ? "pipe" : "inherit",
    env: {
      PATH: process.env.PATH,
      // An empty home: the MCP server must not find a real ~/.runway/config.json and talk to a real Runway.
      HOME: process.env.MCP_HOME,
      USERPROFILE: process.env.MCP_HOME,
      ...(url ? { RUNWAY_URL: url } : {}),
      ...(token ? { RUNWAY_TOKEN: token } : {}),
      NODE_TLS_REJECT_UNAUTHORIZED: "0", // the local gateway's own certificate
      NODE_OPTIONS: `--require=${join(root, ".claude/skills/verify/dns-local.cjs")}`,
    },
  });
  if (stderr) transport.stderr?.on("data", (d) => stderr.push(String(d)));
  const client = new Client({ name: "verify", version: "1" });
  await client.connect(transport);
  const call = async (name, args = {}) => {
    const r = await client.callTool({ name, arguments: args });
    return { isError: !!r.isError, text: (r.content ?? []).map((c) => c.text ?? "").join("\n") };
  };
  return { client, call };
}

const out = {};
const main = await session(process.env.MCP_TOKEN);
out.runways = JSON.parse((await main.call("runway_list_runways")).text);
out.tools = (await main.client.listTools()).tools.map((t) => t.name);
const created = await main.call("runway_create_app");
out.create = created;
let id = "";
try {
  id = JSON.parse(created.text).id ?? "";
} catch {
  /* judged by verify.sh */
}
out.app_id = id;
if (id) {
  out.configure = await main.call("runway_configure", { app: id, name: process.env.MCP_APP_NAME, runtime: "node" });
  out.config = await main.call("runway_get_config", { app: id });
  // The new value can be chosen over MCP, and the answer explains it. The deploy below runs at the default.
  out.threshold = await main.call("runway_set_scan_threshold", { app: id, threshold: "critical-fixable" });
  out.deploy = await main.call("runway_deploy", { app: id, project_root: process.env.MCP_PROJECT });
  out.status = await main.call("runway_status", { app: id });
  out.logs = await main.call("runway_logs", { app: id });
  const read = await session(process.env.MCP_READ_TOKEN);
  out.read_status = await read.call("runway_status", { app: id });
  out.read_deploy = await read.call("runway_deploy", { app: id, project_root: process.env.MCP_PROJECT });
  out.read_create = await read.call("runway_create_app");
  await read.client.close();
}
// Only one of the pair set, next to a config file: a clear error, never a silent fall back to the file.
const errText = [];
try {
  const half = await session(null, { stderr: errText });
  await half.client.close();
  out.half_pair_refused = false;
} catch {
  out.half_pair_refused = true;
}
await new Promise((r) => setTimeout(r, 200));
out.half_pair_error = errText.join("");
await main.client.close();
console.log(JSON.stringify(out));
