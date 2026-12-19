import { beforeAll, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { createApp, updateApp } from "../db/apps.js";
import { createSession } from "../db/sessions.js";
import { createUser } from "../db/users.js";

let cookie = "";
beforeAll(async () => {
  migrate();
  const admin = await createUser("root", "pw-root-123456", "admin");
  cookie = `runway_session=${createSession(admin.id).token}`;
  const a = createApp({ id: admin.id, username: "root" });
  updateApp(a.id, { name: "Leden <b>", runtime: "node", port: 3000, domain: "leden.example.com" } as never);
  db.prepare(`INSERT INTO deploys (app_id, status, created_at) VALUES (?, 'success', datetime('now', '-2 hours'))`).run(a.id);
});

describe("sidebar", () => {
  it("has one main button, a count on Apps and the recent deploys with relative times (escaped)", async () => {
    const html = await (await app.request("/overview", { headers: { cookie } })).text();
    const side = html.match(/<aside class="side"[\s\S]*?<\/aside>/)![0];
    expect(side).toMatch(/<form method="POST" action="\/apps" class="side-new">[\s\S]*New app/);
    expect(side).toMatch(/href="\/"[^>]*>[\s\S]*?<span class="nav-count neutral"[^>]*>1<\/span>/);
    expect(side).toContain("<h2>Recent</h2>");
    expect(side).toContain("2 h ago");
    expect(side).toContain("Leden &lt;b&gt;");
    expect(side).not.toContain("Leden <b>");
  });
  it("is absent on the login page", async () => {
    expect(await (await app.request("/login")).text()).not.toContain('class="side-new"');
  });
});
