/**
 * How many deploys run their heavy part (build, scan, image load) at once.
 * Each one unpacks a source tree and saves an image: several at the same time
 * is what exhausts memory and disk, and BuildKit is one daemon anyway. The rest
 * wait in line. An upload that arrives while the line is already long is
 * refused with a retry hint instead of piling up more work behind it.
 */

export class DeployQueueFullError extends Error {
  constructor(readonly retryAfterSeconds = 30) {
    super("Too many deploys are running or waiting. Try again in a moment.");
    this.name = "DeployQueueFullError";
  }
}

function envInt(name: string, def: number, min: number, max: number): number {
  const n = Number(process.env[name]);
  return Number.isInteger(n) && n >= min && n <= max ? n : def;
}

export const maxConcurrentDeploys = () => envInt("RUNWAY_MAX_CONCURRENT_DEPLOYS", 2, 1, 16);
export const maxQueuedDeploys = () => envInt("RUNWAY_MAX_QUEUED_DEPLOYS", 8, 0, 100);

export class SlotLimiter {
  private active = 0;
  private waiting: Array<() => void> = [];

  constructor(private readonly limit: () => number) {}

  get running(): number {
    return this.active;
  }
  get queued(): number {
    return this.waiting.length;
  }

  /**
   * Run `fn` when a slot is free. With `maxQueue`, refuse (DeployQueueFullError)
   * when that many are already waiting; without it, wait however long it takes.
   */
  async run<T>(fn: () => Promise<T>, opts: { maxQueue?: number } = {}): Promise<T> {
    if (this.active >= this.limit()) {
      if (opts.maxQueue !== undefined && this.waiting.length >= opts.maxQueue) throw new DeployQueueFullError();
      await new Promise<void>((resolve) => this.waiting.push(resolve));
      // the slot was handed over by release(): active already counts us
    } else {
      this.active += 1;
    }
    try {
      return await fn();
    } finally {
      this.release();
    }
  }

  private release(): void {
    const next = this.waiting.shift();
    if (next) next(); // hand the slot to the next one: active stays the same
    else this.active -= 1;
  }
}

export const deploySlots = new SlotLimiter(maxConcurrentDeploys);
