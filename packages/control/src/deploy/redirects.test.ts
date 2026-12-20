import { describe, expect, it } from "vitest";
import * as yaml from "js-yaml";
import { assertPlainHost, buildCaddyfile, buildOldNameRoutesDoc } from "./redirects.js";
import { ensureRedirector, redirectorContainerConfig, redirectorImage, DEFAULT_REDIRECTOR_IMAGE, removeRedirector, REDIRECTOR_NETWORK, type RedirectorDocker, type RedirectorSpec, type RedirectorState } from "./redirector.js";

const entries = [
  { host: "locatie.apps.example.org", target: "locatie.example.app" },
  { host: "alv.apps.example.org", target: "alv.example.app" },
];

describe("Traefik route for old names", () => {
  it("is nothing without names", () => {
    expect(buildOldNameRoutesDoc([])).toBeNull();
  });

  it("answers with a permanent redirect to the new name, keeping path and query, and has no backend", () => {
    const doc = buildOldNameRoutesDoc(entries) as any;
    const routers = Object.values(doc.http.routers) as any[];
    expect(routers).toHaveLength(2);
    for (const r of routers) {
      expect(r.service).toBe("noop@internal"); // there is nothing to reach: it cannot be the app
      expect(r.entryPoints).toEqual(["websecure"]);
      expect(r.tls).toEqual({ certResolver: "letsencrypt" }); // its own certificate
      expect(r.middlewares).toHaveLength(1);
    }
    const mw = Object.values(doc.http.middlewares) as any[];
    expect(mw.map((m) => m.redirectRegex.replacement).sort()).toEqual(["https://alv.example.app$1", "https://locatie.example.app$1"]);
    for (const m of mw) {
      expect(m.redirectRegex.permanent).toBe(true);
      expect(m.redirectRegex.regex).toBe("^https?://[^/]+(.*)$");
    }
    const rules = routers.map((r) => r.rule).sort();
    expect(rules).toEqual(["Host(`alv.apps.example.org`)", "Host(`locatie.apps.example.org`)"]);
    expect(JSON.stringify(doc)).not.toContain("loadBalancer"); // never a server of any app
    expect(JSON.stringify(doc)).not.toContain("http://");
  });

  it("is stable (same input, same file) and survives a YAML round trip", () => {
    const a = yaml.dump(buildOldNameRoutesDoc(entries));
    expect(yaml.dump(buildOldNameRoutesDoc([...entries].reverse()))).toBe(a);
    expect(yaml.load(a)).toEqual(buildOldNameRoutesDoc(entries));
  });

  it("refuses a name that is not a plain host name (it ends up in a rule)", () => {
    for (const bad of ["a`) || Host(`b", "x.example.org/path", "a b.example.org", "", "*.example.org", "-x.example.org", "exa$mple.org"]) {
      expect(() => buildOldNameRoutesDoc([{ host: bad, target: "t.example.app" }]), bad).toThrow();
      expect(() => buildOldNameRoutesDoc([{ host: "old.example.org", target: bad }]), bad).toThrow();
    }
    expect(assertPlainHost("a.b-c.example.org")).toBe("a.b-c.example.org");
  });
});

describe("Caddyfile of the redirector", () => {
  const text = buildCaddyfile(entries, "ops@example.org");
  it("redirects each old name permanently with path and query", () => {
    expect(text).toContain("alv.apps.example.org {\n\tredir https://alv.example.app{uri} permanent\n}");
    expect(text).toContain("locatie.apps.example.org {\n\tredir https://locatie.example.app{uri} permanent\n}");
  });
  it("knows nothing else: no proxy, no file server, a 404 for any other name on port 80", () => {
    expect(text).toContain('http:// {\n\trespond "Not found" 404\n}');
    for (const word of ["reverse_proxy", "file_server", "php", "root *", "forward_proxy", "import "]) expect(text).not.toContain(word);
    expect(text).toContain("admin off");
    expect(text).toContain("email ops@example.org");
  });
  it("drops an acme address that is not plain, and refuses unplain names", () => {
    expect(buildCaddyfile(entries, 'x@y.org\n}\nevil {')).not.toContain("email");
    expect(() => buildCaddyfile([{ host: "a.example.org {\n\tredir x", target: "t.example.app" }])).toThrow();
  });
  it("is empty of sites when there are no names, still answering 404", () => {
    const empty = buildCaddyfile([]);
    expect(empty).toContain("404");
    expect(empty).not.toContain("redir");
  });
});

class FakeRedirectorDocker implements RedirectorDocker {
  state: RedirectorState | null = null;
  images = new Set<string>();
  calls: string[] = [];
  async inspect() { return this.state; }
  async remove(n: string) { this.calls.push(`remove ${n}`); this.state = null; }
  async hasImage(i: string) { return this.images.has(i); }
  async pull(i: string) { this.calls.push(`pull`); this.images.add(i); }
  async ensureNetwork(n: string) { this.calls.push(`network ${n}`); }
  async createAndStart(s: RedirectorSpec) { this.calls.push(`start ${s.configHash}`); this.state = { running: true, image: s.image, configHash: s.configHash }; }
}
const spec = (h = "h1"): RedirectorSpec => ({ name: "runway-redirector", image: DEFAULT_REDIRECTOR_IMAGE, configHash: h });

describe("the redirector container", () => {
  it("has the smallest possible rights: no Docker socket, no app network, read-only, one capability, published 80/443", () => {
    const c = redirectorContainerConfig(spec()) as any;
    const hc = c.HostConfig;
    expect(hc.NetworkMode).toBe(REDIRECTOR_NETWORK);
    expect(Object.keys(c.NetworkingConfig.EndpointsConfig)).toEqual([REDIRECTOR_NETWORK]);
    expect(hc.ReadonlyRootfs).toBe(true);
    expect(hc.CapDrop).toEqual(["ALL"]);
    expect(hc.CapAdd).toEqual(["NET_BIND_SERVICE"]);
    expect(hc.SecurityOpt).toEqual(["no-new-privileges:true"]);
    expect(hc.Privileged).toBeUndefined();
    expect(hc.PortBindings).toEqual({ "80/tcp": [{ HostPort: "80" }], "443/tcp": [{ HostPort: "443" }] });
    expect(hc.Binds.join(" ")).not.toMatch(/docker\.sock|\/var\/run|runway-internal|gateway/);
    expect(hc.Binds).toEqual(["runway-redirector-config:/etc/caddy:ro", "runway-redirector-data:/data"]);
    expect(hc.Memory).toBeLessThanOrEqual(256 * 1024 * 1024);
    expect(hc.PidsLimit).toBeGreaterThan(0);
    expect(c.Labels["runway.config"]).toBe("h1");
  });
  it("is pinned by release and digest and the override must look like an image", () => {
    expect(DEFAULT_REDIRECTOR_IMAGE).toMatch(/^caddy:\d+\.\d+\.\d+@sha256:[a-f0-9]{64}$/);
    expect(redirectorImage({})).toBe(DEFAULT_REDIRECTOR_IMAGE);
    expect(redirectorImage({ REDIRECTOR_IMAGE: "x; rm -rf /" })).toBe(DEFAULT_REDIRECTOR_IMAGE);
  });
  it("starts, leaves a matching one alone, and replaces it when the config changed", async () => {
    const d = new FakeRedirectorDocker();
    expect(await ensureRedirector(d, spec("h1"))).toBe("started");
    expect(d.calls).toEqual(["pull", "network runway-redirector", "start h1"]);
    expect(await ensureRedirector(d, spec("h1"))).toBe("unchanged");
    expect(await ensureRedirector(d, spec("h2"))).toBe("recreated");
    expect(d.calls.filter((c) => c.startsWith("remove"))).toHaveLength(1);
    expect(await removeRedirector(d)).toBe(true);
    expect(await removeRedirector(d)).toBe(false);
  });
});
