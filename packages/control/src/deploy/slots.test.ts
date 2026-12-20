import { afterEach, describe, expect, it } from "vitest";
import { DeployQueueFullError, SlotLimiter, maxConcurrentDeploys, maxQueuedDeploys } from "./slots.js";

const gate = () => {
  let open!: () => void;
  const p = new Promise<void>((r) => (open = r));
  return { p, open };
};
const tick = () => new Promise((r) => setTimeout(r, 0));

afterEach(() => {
  delete process.env.RUNWAY_MAX_CONCURRENT_DEPLOYS;
  delete process.env.RUNWAY_MAX_QUEUED_DEPLOYS;
});

describe("SlotLimiter", () => {
  it("never runs more than the limit at once, and runs the rest in order as slots free up", async () => {
    const lim = new SlotLimiter(() => 2);
    let running = 0;
    let peak = 0;
    const order: number[] = [];
    const gates = [gate(), gate(), gate(), gate(), gate()];
    const jobs = gates.map((g, i) =>
      lim.run(async () => {
        running += 1;
        peak = Math.max(peak, running);
        order.push(i);
        await g.p;
        running -= 1;
        return i;
      })
    );
    await tick();
    expect(lim.running).toBe(2);
    expect(lim.queued).toBe(3);
    expect(order).toEqual([0, 1]);
    gates[0]!.open();
    await tick();
    expect(order).toEqual([0, 1, 2]);
    for (const g of gates) g.open();
    expect(await Promise.all(jobs)).toEqual([0, 1, 2, 3, 4]);
    expect(peak).toBe(2);
    expect(lim.running).toBe(0);
    expect(lim.queued).toBe(0);
  });

  it("frees the slot when a job throws", async () => {
    const lim = new SlotLimiter(() => 1);
    await expect(lim.run(async () => { throw new Error("boom"); })).rejects.toThrow("boom");
    expect(await lim.run(async () => "after")).toBe("after");
    expect(lim.running).toBe(0);
  });

  it("refuses when the line is already long, but still lets a waiter-by-choice wait", async () => {
    const lim = new SlotLimiter(() => 1);
    const g = gate();
    const first = lim.run(() => g.p);
    const waiting = lim.run(async () => "queued", { maxQueue: 1 });
    await tick();
    await expect(lim.run(async () => "no", { maxQueue: 1 })).rejects.toBeInstanceOf(DeployQueueFullError);
    const patient = lim.run(async () => "patient"); // an internal caller (rebuild) has no limit on waiting
    g.open();
    expect(await Promise.all([first, waiting, patient])).toEqual([undefined, "queued", "patient"]);
  });

  it("an error from DeployQueueFullError carries a retry hint", () => {
    expect(new DeployQueueFullError().retryAfterSeconds).toBeGreaterThan(0);
  });
});

describe("settings", () => {
  it("default to 2 at once and 8 waiting, follow the environment, ignore nonsense", () => {
    expect(maxConcurrentDeploys()).toBe(2);
    expect(maxQueuedDeploys()).toBe(8);
    process.env.RUNWAY_MAX_CONCURRENT_DEPLOYS = "4";
    process.env.RUNWAY_MAX_QUEUED_DEPLOYS = "0";
    expect(maxConcurrentDeploys()).toBe(4);
    expect(maxQueuedDeploys()).toBe(0);
    process.env.RUNWAY_MAX_CONCURRENT_DEPLOYS = "0";
    process.env.RUNWAY_MAX_QUEUED_DEPLOYS = "lots";
    expect(maxConcurrentDeploys()).toBe(2);
    expect(maxQueuedDeploys()).toBe(8);
  });
});
