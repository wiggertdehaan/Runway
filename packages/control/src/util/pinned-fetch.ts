import https from "node:https";
import { isIP } from "node:net";
import { assertSafeOutboundUrl } from "./ssrf-guard.js";

/**
 * An outbound HTTPS request that cannot be steered at an internal address.
 *
 * `assertSafeOutboundUrl` resolves the name and checks the addresses; a plain
 * `fetch` afterwards resolves the name AGAIN, and an attacker's DNS server can
 * answer differently the second time (rebinding). Here the connection is made
 * to the very addresses that were checked: the TLS handshake and certificate
 * check still use the real host name, only the lookup is pinned.
 *
 * Redirects are never followed (a 3xx would be a new, unchecked destination):
 * by default one is an error, with `redirect: "manual"` it is returned as is.
 * The body is read up to a limit.
 */

export const PINNED_MAX_BODY_BYTES = 5 * 1024 * 1024;

export interface PinnedInit {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  signal?: AbortSignal;
  redirect?: "error" | "manual" | "follow";
  /** Most response bytes read. */
  maxBytes?: number;
}

export class BlockedOutboundError extends Error {
  constructor(readonly reason: string) {
    super(`outbound request blocked: ${reason}`);
    this.name = "BlockedOutboundError";
  }
}

export async function pinnedFetch(input: string | URL, init: PinnedInit = {}): Promise<Response> {
  const raw = typeof input === "string" ? input : input.toString();
  const check = await assertSafeOutboundUrl(raw);
  if (!check.ok) throw new BlockedOutboundError(check.error);
  const addresses = check.addresses ?? [];
  if (addresses.length === 0) throw new BlockedOutboundError("no_address");
  const url = new URL(raw);
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const maxBytes = init.maxBytes ?? PINNED_MAX_BODY_BYTES;

  return new Promise<Response>((resolve, reject) => {
    const req = https.request(
      {
        protocol: "https:",
        hostname: host,
        port: url.port ? Number(url.port) : 443,
        path: `${url.pathname}${url.search}`,
        method: init.method ?? "GET",
        headers: init.headers,
        signal: init.signal,
        // Only the addresses that passed the check; a name is never looked up again.
        lookup: (_name, options, callback) => {
          const list = addresses.map((address) => ({ address, family: isIP(address) }));
          const opts = options as { all?: boolean };
          if (opts?.all) (callback as unknown as (e: null, r: typeof list) => void)(null, list);
          else callback(null, list[0]!.address, list[0]!.family);
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400 && (init.redirect ?? "error") === "error") {
          res.destroy();
          reject(new BlockedOutboundError("redirect"));
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          size += c.length;
          if (size > maxBytes) {
            res.destroy();
            reject(new BlockedOutboundError("response_too_large"));
            return;
          }
          chunks.push(c);
        });
        res.on("error", reject);
        res.on("end", () => {
          const headers = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (Array.isArray(v)) v.forEach((x) => headers.append(k, x));
            else if (v !== undefined) headers.set(k, v);
          }
          const nullBody = status === 204 || status === 205 || status === 304 || (status >= 100 && status < 200);
          resolve(new Response(nullBody ? null : Buffer.concat(chunks), { status, statusText: res.statusMessage, headers }));
        });
      }
    );
    req.on("error", reject);
    if (init.body !== undefined) req.write(init.body);
    req.end();
  });
}

/**
 * Read a response body as text, but never more than `maxBytes`: it is read as a stream and cancelled at the limit,
 * so a server that sends no Content-Length (or lies about it) cannot make this buffer an unbounded body.
 * Returns null when the body is larger than the limit.
 */
export async function readBoundedText(res: Response, maxBytes: number): Promise<string | null> {
  const declared = parseInt(res.headers.get("content-length") ?? "", 10);
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => {});
    return null;
  }
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > maxBytes) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}
