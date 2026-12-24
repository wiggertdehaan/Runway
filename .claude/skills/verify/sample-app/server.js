// Smallest possible app for verifying Runway: answers with its version, and /healthz for the health check.
const { createServer } = require("node:http");
const { readFileSync } = require("node:fs");
const version = readFileSync(__dirname + "/VERSION", "utf8").trim();
createServer((req, res) => {
  if (req.url === "/healthz") return res.end("ok");
  res.setHeader("content-type", "text/plain");
  res.end(`sample ${version}\n`);
}).listen(3000);
