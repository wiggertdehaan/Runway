# Product

What Runway is for, what it is not, and the principles behind its choices. It is written for
people and agents who change Runway, so that a small decision can be made without asking.
Everything here comes from the README, the docs, the code or `CLAUDE.md`. Lines marked
**(assumption)** are inferred, not decided: check them before you lean on them.

## For whom

- **A person or small team with a server of their own** who builds apps with coding agents
  and wants them live on a real address, scanned and kept patched, without a CI/CD pipeline or
  Kubernetes. One server, one install command.
- **An agent** (Claude Code or any other) that is told "deploy this". The agent is a first-class
  user: Runway publishes its own instructions at `/llms.txt`, offers MCP tools, and tells the
  agent what happened through events.
- **Several people sharing one Runway**, each with their own apps: admins, app owners and
  visitors are different roles with different rights.
- **(assumption)** The person who owns the server is often not a full-time operator. They
  want to be told in plain words what needs them, and to have the safe thing happen by default.

## What it is

A deploy target on one Linux host: it builds a source tarball in an isolated builder, scans it,
runs it in a hardened container on its own network, serves it over HTTPS on its own subdomain
and then keeps it patched (rebuilds, base-image and dependency updates, a countdown for actively
exploited vulnerabilities). It has a dashboard, a REST API, MCP endpoints, an audit log and an
optional Cloudflare integration (tunnel, DNS, Access).

## What it is not

- **Not Kubernetes or a cluster.** One server, one Docker daemon, no high availability.
- **Not a host for strangers' code.** Whoever may deploy can run code in the builder, so deploy
  rights are treated as trusted (`docs/security.md`, Known limits).
- **Not a CI system or a git host.** It stores the last uploaded sources so you can pull them
  back, but it does not watch repositories or run your tests.
- **Not a managed database or backup service.** Apps get named volumes; backing up the Runway
  database is the operator's job (`scripts/backup-db.sh`).
- **(assumption)** Not a general PaaS for non-HTTP workloads: an app is one container serving
  HTTP on one port.

## Principles

1. **Agents and people use the same system.** The dashboard, the API and the MCP tools decide
   rights with the same functions. A capability added to the API is added to `/llms.txt` and the
   MCP tools too.
2. **Safe by default, fail closed.** A scan can block a deploy; Cloudflare Access and SSO deny
   until they are sure; a setting that cannot be read means "not allowed". Making something
   less safe is always an explicit, audited choice by an admin.
3. **It patches itself, and never makes things worse.** Rebuilds and updates go live only if the
   result is not worse than what runs and still becomes healthy; otherwise the old version is
   put back. Risky changes (major dependency updates) are an opt-in.
4. **Plain words.** The overview says what needs attention and offers one button per line.
   A countdown is written as "goes offline in 2 days", not as a CVE table.
5. **Your server, few dependencies.** SQLite, one Node.js process, Traefik with files. Outbound
   traffic is limited to what is needed and listed in the README. Cloudflare is optional and off
   by default; without it nothing changes.
6. **Secrets are shown once and never logged.** Tokens are stored as hashes, the audit log
   records field names and not values, and app output reaches an agent only as fenced data.
7. **Small and boring.** Prefer an existing mechanism (a pure function with a test, an event
   code, a settings key) over a new moving part. Do not add features beyond what was asked.
8. **The repository is public.** Code, docs, tests and commits are in English and contain no
   personal data, real hostnames, addresses or keys (`example.com`, `example.org`, `example.app`).

## Deciding in a gray area **(assumption)**

When two choices both look reasonable: pick the one that is safer for a visitor and an owner
who is not watching, then the one that needs fewer new concepts, then the one that is easier
to explain in a sentence on the dashboard. If it changes who can do what, or what leaves the
server, stop and ask.
