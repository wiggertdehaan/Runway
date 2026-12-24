// Drives the real MCP server (packages/mcp/dist) over stdio, the way an agent's client does, and prints one JSON
// object with what came back. verify.sh judges it. Config: MCP_ROOT (repo root), RUNWAY_URL, MCP_TOKEN (can deploy),
// MCP_READ_TOKEN (read scope only), MCP_HOME (an empty directory used as home), MCP_PROJECT (the sample app directory), MCP_APP_NAME.
import { createRequire } from "node:module";
import { join } from "node:path";

const root = process.env.MCP_ROOT;
const require = createRequire(join(root, "packages/mcp/package.json"));
const { Client } = require("@modelcontextprotocol/sdk/client/index.js");
const { StdioClientTransport } = require("@modelcontextprotocol/sdk/client/stdio.js");

async function session(token) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [join(root, "packages/mcp/dist/index.js")],
    env: {
      PATH: process.env.PATH,
      // An empty home: the MCP server must not find a real ~/.runway/config.json and talk to a real Runway.
      HOME: process.env.MCP_HOME,
      USERPROFILE: process.env.MCP_HOME,
      RUNWAY_URL: process.env.RUNWAY_URL,
      RUNWAY_TOKEN: token,
      NODE_TLS_REJECT_UNAUTHORIZED: "0", // the local gateway's own certificate
      NODE_OPTIONS: `--require=${join(root, ".claude/skills/verify/dns-local.cjs")}`,
    },
  });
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
  out.deploy = await main.call("runway_deploy", { app: id, project_root: process.env.MCP_PROJECT });
  out.status = await main.call("runway_status", { app: id });
  out.logs = await main.call("runway_logs", { app: id });
  const read = await session(process.env.MCP_READ_TOKEN);
  out.read_status = await read.call("runway_status", { app: id });
  out.read_deploy = await read.call("runway_deploy", { app: id, project_root: process.env.MCP_PROJECT });
  out.read_create = await read.call("runway_create_app");
  await read.client.close();
}
await main.client.close();
console.log(JSON.stringify(out));
