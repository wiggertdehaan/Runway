// Preloaded into the MCP server process by verify.sh (NODE_OPTIONS=--require). Names under the verification
// domain resolve to this machine, like `curl --resolve` does for the other checks; every other name resolves normally.
const dns = require("node:dns");
const original = dns.lookup;
const suffix = process.env.VERIFY_RESOLVE_SUFFIX || ".verify.example.test";
dns.lookup = function (hostname, options, callback) {
  if (typeof options === "function") {
    callback = options;
    options = {};
  }
  if (typeof hostname === "string" && hostname.endsWith(suffix)) {
    const opts = typeof options === "number" ? { family: options } : options || {};
    return opts.all ? callback(null, [{ address: "127.0.0.1", family: 4 }]) : callback(null, "127.0.0.1", 4);
  }
  return original.call(dns, hostname, options, callback);
};
