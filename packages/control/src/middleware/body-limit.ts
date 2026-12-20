import type { Context, Next } from "hono";
import { bodyLimit } from "hono/body-limit";

/**
 * Nobody gets to make control read an unbounded body into memory. Every
 * request is capped, except the deploy upload, which is streamed to disk
 * under its own limit (deploy/upload.ts). The cap is checked on
 * Content-Length and, for a body without one, on the stream itself.
 *
 * RUNWAY_BODY_LIMIT_BYTES overrides the default (1 MB); a typo falls back.
 */
export const DEFAULT_BODY_LIMIT_BYTES = 1024 * 1024;

export function bodyLimitBytes(): number {
  const n = Number(process.env.RUNWAY_BODY_LIMIT_BYTES);
  return Number.isInteger(n) && n >= 1024 && n <= 64 * 1024 * 1024 ? n : DEFAULT_BODY_LIMIT_BYTES;
}

export function isDeployUpload(method: string, path: string): boolean {
  return method === "POST" && path === "/api/v1/app/deploy";
}

export async function limitBodies(c: Context, next: Next) {
  if (isDeployUpload(c.req.method, c.req.path)) return next();
  return bodyLimit({
    maxSize: bodyLimitBytes(),
    onError: (ctx) => ctx.json({ error: "Request body too large" }, 413),
  })(c, next);
}
