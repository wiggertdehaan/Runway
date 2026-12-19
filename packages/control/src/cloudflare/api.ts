/**
 * The part of the Cloudflare API Runway uses, behind an interface so the
 * rest of the code (and every test) never talks to a real account. The real
 * client is a thin fetch wrapper; tests use cloudflare/fake.ts.
 */

export interface CfZone {
  id: string;
  name: string;
}

export interface CfTokenStatus {
  ok: boolean;
  /** Human-readable reason when not ok. Never contains the token. */
  message: string;
}

export interface CloudflareApi {
  /** Is the token valid and active? */
  verifyToken(): Promise<CfTokenStatus>;
  /** Zones the token can see (for the account, when an account id is set). */
  listZones(): Promise<CfZone[]>;
}

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

const BASE = "https://api.cloudflare.com/client/v4";

export class CloudflareError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
    this.name = "CloudflareError";
  }
}

interface CfEnvelope<T> {
  success: boolean;
  result: T;
  errors?: Array<{ code?: number; message?: string }>;
  result_info?: { page: number; total_pages: number };
}

/** Real client. The token only ever goes into the Authorization header. */
export function createCloudflareApi(
  opts: { token: string; accountId?: string },
  fetchImpl: FetchLike = fetch
): CloudflareApi {
  async function call<T>(path: string, init: RequestInit = {}): Promise<CfEnvelope<T>> {
    const res = await fetchImpl(`${BASE}${path}`, {
      ...init,
      headers: {
        authorization: `Bearer ${opts.token}`,
        "content-type": "application/json",
        ...(init.headers ?? {}),
      },
      signal: init.signal ?? AbortSignal.timeout(15_000),
    });
    let body: CfEnvelope<T> | undefined;
    try {
      body = (await res.json()) as CfEnvelope<T>;
    } catch {
      /* not JSON */
    }
    if (!res.ok || !body?.success) {
      const msg = body?.errors?.map((e) => e.message).filter(Boolean).join("; ");
      throw new CloudflareError(msg || `Cloudflare answered HTTP ${res.status}`, res.status);
    }
    return body;
  }

  return {
    async verifyToken() {
      try {
        const r = await call<{ status: string }>("/user/tokens/verify");
        return r.result.status === "active"
          ? { ok: true, message: "Token is active." }
          : { ok: false, message: `Token status is "${r.result.status}".` };
      } catch (err) {
        return { ok: false, message: err instanceof Error ? err.message : "Request failed." };
      }
    },
    async listZones() {
      const zones: CfZone[] = [];
      for (let page = 1; page <= 20; page++) {
        const q = new URLSearchParams({ per_page: "50", page: String(page) });
        if (opts.accountId) q.set("account.id", opts.accountId);
        const r = await call<Array<{ id: string; name: string }>>(`/zones?${q}`);
        for (const z of r.result) zones.push({ id: z.id, name: z.name });
        if (!r.result_info || page >= r.result_info.total_pages) break;
      }
      return zones;
    },
  };
}
