/**
 * Hook between the gateway code and the Cloudflare integration. The gateway
 * (writeAppRoute and friends) calls routesChanged() after it changes a route;
 * nothing is registered unless the integration installs a listener at startup,
 * and that listener checks the on/off flag itself. So with Cloudflare off this
 * is a call to an empty function.
 */
let listener: (() => void) | null = null;

export function onRoutesChanged(fn: (() => void) | null): void {
  listener = fn;
}

export function routesChanged(): void {
  try {
    listener?.();
  } catch {
    /* a failing listener must never break a deploy */
  }
}
