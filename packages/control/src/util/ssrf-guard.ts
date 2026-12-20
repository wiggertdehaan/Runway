import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { ipv6Groups } from "./ipv6.js";

export type SsrfError =
  | "invalid_url"
  | "bad_scheme"
  | "bad_host"
  | "private_target"
  | "dns_failure";

export type SsrfCheckResult =
  | { ok: true; /** The addresses that were checked: connect to THESE, do not resolve the name again. */ addresses?: string[] }
  | { ok: false; error: SsrfError; detail?: string };

/**
 * Validate a user-supplied outbound URL (webhooks, callbacks, ...)
 * against common SSRF targets. Rejects non-https schemes, hostnames
 * that resolve to loopback / link-local / RFC1918 / CGNAT IPs, and
 * IPv6 loopback + ULA + link-local.
 *
 * DNS is re-resolved on every call: callers should invoke this once
 * on save (to reject obviously bad input early) and once more just
 * before the outbound fetch (to defeat DNS rebinding).
 */
export async function assertSafeOutboundUrl(
  raw: string
): Promise<SsrfCheckResult> {
  if (!raw || typeof raw !== "string") {
    return { ok: false, error: "invalid_url" };
  }

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: "invalid_url" };
  }

  if (url.protocol !== "https:") {
    return { ok: false, error: "bad_scheme", detail: url.protocol };
  }

  // An IPv6 literal comes with brackets ("[::1]"); a trailing dot ("localhost.") is the same name.
  const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!host) return { ok: false, error: "bad_host" };

  // Hostnames that are obviously internal even before DNS resolution.
  const lowered = host.toLowerCase();
  if (
    lowered === "localhost" ||
    lowered.endsWith(".localhost") ||
    lowered.endsWith(".internal") ||
    lowered.endsWith(".local")
  ) {
    return { ok: false, error: "private_target", detail: host };
  }

  // If the host is a literal IP, check directly; otherwise resolve.
  let addresses: { address: string; family: number }[];
  if (isIP(host)) {
    addresses = [{ address: host, family: isIP(host) }];
  } else {
    try {
      addresses = await lookup(host, { all: true });
    } catch {
      return { ok: false, error: "dns_failure", detail: host };
    }
  }

  for (const a of addresses) {
    if (isPrivateIp(a.address)) {
      return { ok: false, error: "private_target", detail: a.address };
    }
  }

  return { ok: true, addresses: addresses.map((a) => a.address) };
}

export function isPrivateIp(ip: string): boolean {
  const fam = isIP(ip);
  if (fam === 4) return isPrivateIPv4(ip);
  if (fam === 6) return isPrivateIPv6(ip);
  return true; // not a valid IP — treat as unsafe
}

function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split(".").map((p) => parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local (incl. cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 documentation
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 old 6to4 relay
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 documentation
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 documentation
  if (a >= 224) return true; // multicast + reserved
  return false;
}

const v4 = (hi: number, lo: number) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;

/**
 * IPv6, by the numbers (not by text prefix): every form of the same address is
 * judged the same, including the ones that CARRY an IPv4 address.
 */
function isPrivateIPv6(ip: string): boolean {
  const g = ipv6Groups(ip.replace(/%.*$/, ""));
  if (!g) return true; // unreadable: unsafe
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g as [number, number, number, number, number, number, number, number];
  const head5Zero = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0;
  if (head5Zero && g5 === 0 && g6 === 0 && (g7 === 0 || g7 === 1)) return true; // :: and ::1
  // IPv4-mapped (::ffff:a.b.c.d, also written ::ffff:7f00:1) and IPv4-compatible (::a.b.c.d)
  if (head5Zero && (g5 === 0xffff || g5 === 0)) return isPrivateIPv4(v4(g6, g7));
  // NAT64: 64:ff9b::/96 carries an IPv4 address; 64:ff9b:1::/48 is local-use
  if (g0 === 0x64 && g1 === 0xff9b) {
    if (g2 === 1) return true;
    if (g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return isPrivateIPv4(v4(g6, g7));
  }
  if (g0 === 0x2002) return true; // 6to4: the address carries an IPv4 one, never a public web server
  if (g0 === 0x2001 && g1 === 0) return true; // Teredo 2001::/32
  if (g0 === 0x2001 && g1 < 0x200) return true; // 2001::/23 IETF protocol assignments
  if (g0 === 0x2001 && g1 === 0xdb8) return true; // documentation
  if (g0 === 0x100 && g1 === 0 && g2 === 0 && g3 === 0) return true; // 100::/64 discard
  if ((g0 & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g0 & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local (deprecated, still routed in places)
  if ((g0 & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((g0 & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  return false;
}
