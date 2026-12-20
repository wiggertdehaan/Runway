/**
 * pinnedFetch: the address that passed the SSRF check is the address the
 * connection goes to (DNS rebinding), redirects are not followed, the body is
 * bounded, and a private target never reaches the network.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EventEmitter } from "node:events";
import https from "node:https";

const dnsLookup = vi.hoisted(() => vi.fn());
vi.mock("node:dns/promises", () => ({ lookup: dnsLookup }));

import { BlockedOutboundError, pinnedFetch } from "./pinned-fetch.js";

type Cb = (res: unknown) => void;
let seen: Array<{ options: Record<string, any>; written: string[] }> = [];

/** Replace https.request: remember how it was called and answer like a server would. */
function stubServer(reply: { status: number; headers?: Record<string, string>; body?: string | Buffer[]; }) {
  vi.spyOn(https, "request").mockImplementation(((options: Record<string, any>, cb: Cb) => {
    const req = new EventEmitter() as EventEmitter & { write: (s: string) => void; end: () => void };
    const call = { options, written: [] as string[] };
    seen.push(call);
    req.write = (s) => void call.written.push(s);
    req.end = () => {
      const res = new EventEmitter() as EventEmitter & { statusCode: number; statusMessage: string; headers: Record<string, string>; destroy: () => void };
      res.statusCode = reply.status;
      res.statusMessage = "x";
      res.headers = reply.headers ?? {};
      res.destroy = () => void 0;
      cb(res);
      const parts = typeof reply.body === "string" ? [Buffer.from(reply.body)] : reply.body ?? [];
      for (const p of parts) res.emit("data", p);
      res.emit("end");
    };
    return req;
  }) as never);
}

beforeEach(() => {
  seen = [];
  dnsLookup.mockReset();
});
afterEach(() => vi.restoreAllMocks());

const PUBLIC = [{ address: "93.184.216.34", family: 4 }];

describe("pinning", () => {
  it("connects only to the address that was checked, by name (so the certificate is still checked for the host)", async () => {
    dnsLookup.mockResolvedValue(PUBLIC);
    stubServer({ status: 200, body: "ok" });
    const res = await pinnedFetch("https://hooks.example.org/x?y=1", { method: "POST", body: '{"a":1}', headers: { "content-type": "application/json" } });
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("ok");
    const o = seen[0]!.options;
    expect(o.hostname).toBe("hooks.example.org");
    expect(o.path).toBe("/x?y=1");
    expect(o.method).toBe("POST");
    expect(seen[0]!.written).toEqual(['{"a":1}']);
    // the connection's own lookup answers with the checked address, in both calling styles
    const one = await new Promise<[string, number]>((r) => o.lookup("hooks.example.org", {}, (_e: unknown, a: string, f: number) => r([a, f])));
    expect(one).toEqual(["93.184.216.34", 4]);
    const all = await new Promise<unknown>((r) => o.lookup("hooks.example.org", { all: true }, (_e: unknown, l: unknown) => r(l)));
    expect(all).toEqual([{ address: "93.184.216.34", family: 4 }]);
  });

  it("DNS rebinding: a name that answers differently the second time is not looked up again", async () => {
    dnsLookup.mockResolvedValueOnce(PUBLIC).mockResolvedValue([{ address: "169.254.169.254", family: 4 }]);
    stubServer({ status: 200, body: "" });
    await pinnedFetch("https://rebind.example.org/");
    const calls = dnsLookup.mock.calls.length;
    const o = seen[0]!.options;
    const answer = await new Promise<string>((r) => o.lookup("rebind.example.org", {}, (_e: unknown, a: string) => r(a)));
    expect(answer).toBe("93.184.216.34");
    expect(dnsLookup.mock.calls.length).toBe(calls); // the pinned lookup never asks DNS
  });
});

describe("what never reaches the network", () => {
  it.each([
    ["a private resolution", "https://internal.example.org/", [{ address: "10.0.0.5", family: 4 }]],
    ["a name that resolves to the metadata address", "https://meta.example.org/", [{ address: "169.254.169.254", family: 4 }]],
    ["a mixed answer with one private address", "https://mixed.example.org/", [{ address: "93.184.216.34", family: 4 }, { address: "127.0.0.1", family: 4 }]],
    ["a mapped-IPv6 loopback", "https://v6.example.org/", [{ address: "::ffff:7f00:1", family: 6 }]],
    ["an IPv6 literal for loopback", "https://[::1]/", null],
    ["a plain http URL", "http://example.org/", PUBLIC],
    ["localhost with a trailing dot", "https://localhost./", PUBLIC],
  ])("%s", async (_n, url, answer) => {
    if (answer) dnsLookup.mockResolvedValue(answer);
    const spy = vi.spyOn(https, "request");
    await expect(pinnedFetch(url as string)).rejects.toBeInstanceOf(BlockedOutboundError);
    expect(spy).not.toHaveBeenCalled();
  });
});

describe("redirects and size", () => {
  it("a redirect is an error by default: it would be a new destination nobody checked", async () => {
    dnsLookup.mockResolvedValue(PUBLIC);
    stubServer({ status: 302, headers: { location: "http://169.254.169.254/latest/meta-data/" } });
    await expect(pinnedFetch("https://hooks.example.org/")).rejects.toThrow(/redirect/);
  });
  it("with redirect: manual it is handed back, never followed", async () => {
    dnsLookup.mockResolvedValue(PUBLIC);
    stubServer({ status: 301, headers: { location: "https://elsewhere.example/" } });
    const res = await pinnedFetch("https://hooks.example.org/", { redirect: "manual" });
    expect(res.status).toBe(301);
    expect(res.headers.get("location")).toBe("https://elsewhere.example/");
    expect(seen).toHaveLength(1);
  });
  it("stops reading at the size limit", async () => {
    dnsLookup.mockResolvedValue(PUBLIC);
    stubServer({ status: 200, body: [Buffer.alloc(600), Buffer.alloc(600)] });
    await expect(pinnedFetch("https://hooks.example.org/", { maxBytes: 1000 })).rejects.toThrow(/too_large/);
  });
  it("a 204 has no body", async () => {
    dnsLookup.mockResolvedValue(PUBLIC);
    stubServer({ status: 204 });
    expect((await pinnedFetch("https://hooks.example.org/")).status).toBe(204);
  });
});

describe("the webhook senders use it", () => {
  it("a webhook whose name now resolves inside is not called, and does not throw", async () => {
    dnsLookup.mockResolvedValue([{ address: "10.1.2.3", family: 4 }]);
    const spy = vi.spyOn(https, "request");
    const { db, migrate } = await import("../db/index.js");
    migrate();
    const { setSetting } = await import("../db/settings.js");
    setSetting("webhook_url", "https://hooks.example.org/in");
    const { notifyAdminWebhook, notifyDeployFailure, notifyRebuildSummary } = await import("./webhook.js");
    await notifyAdminWebhook("hi");
    await notifyDeployFailure("app", "a1", "boom");
    await notifyRebuildSummary("done", 1);
    expect(spy).not.toHaveBeenCalled();
    db.prepare("DELETE FROM settings WHERE key = 'webhook_url'").run();
  });
  it("a public webhook is called once, pinned, and a redirect answer is not followed", async () => {
    dnsLookup.mockResolvedValue(PUBLIC);
    stubServer({ status: 302, headers: { location: "http://127.0.0.1/" } });
    const { migrate } = await import("../db/index.js");
    migrate();
    const { setSetting } = await import("../db/settings.js");
    setSetting("webhook_url", "https://hooks.example.org/in");
    const { notifyAdminWebhook } = await import("./webhook.js");
    await notifyAdminWebhook("hi");
    expect(seen).toHaveLength(1);
    expect(seen[0]!.options.hostname).toBe("hooks.example.org");
  });
});
