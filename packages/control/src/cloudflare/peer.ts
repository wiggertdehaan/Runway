import Docker from "dockerode";
import { isIP } from "node:net";

/**
 * Who is really talking to control when the traffic comes through the tunnel.
 *
 * `CF-Connecting-IP` names the visitor Cloudflare saw, but it is a header: a client that reaches
 * Traefik directly (a port that is still open) can write anything in it. It is believed only for a
 * request that provably came from the cloudflared container: Traefik adds the address of the
 * connection it accepted as the LAST entry of X-Forwarded-For (a client cannot write that one), and
 * that address must be one of cloudflared's addresses on the internal network. The "ports closed"
 * tick in Settings is a statement by the administrator and proves nothing, so it is not used for this.
 */
export const CLOUDFLARED_CONTAINER_NAME = "runway-cloudflared";
export const GATEWAY_CONTAINER_NAME = "runway-gateway";

let known = new Set<string>();

const clean = (ip: string): string => {
  const t = ip.trim();
  const mapped = t.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  return (mapped ? mapped[1]! : t).toLowerCase();
};

export function setCloudflaredAddresses(addresses: Iterable<string>): void {
  known = new Set([...addresses].map(clean).filter((a) => isIP(a) !== 0));
}

export function cloudflaredAddresses(): ReadonlySet<string> {
  return known;
}

/** The address Traefik itself saw: the last entry of X-Forwarded-For. Null when there is none. */
export function lastForwarded(xff: string | undefined | null): string | null {
  if (!xff) return null;
  const parts = xff.split(",").map((p) => p.trim()).filter(Boolean);
  const last = parts[parts.length - 1];
  return last && isIP(clean(last)) !== 0 ? clean(last) : null;
}

/** Did this request reach Traefik from the cloudflared container? */
export function requestCameThroughTunnel(xff: string | undefined | null): boolean {
  const last = lastForwarded(xff);
  return !!last && known.has(last);
}

// ── Docker side (injectable for tests) ───────────────────────────────

export interface ContainerInspector {
  inspect(name: string): Promise<{ networks: Record<string, string[]>; ports: Record<string, Array<{ hostIp: string; hostPort: string }> | null> } | null>;
}

export function dockerodeInspector(docker: Docker): ContainerInspector {
  return {
    async inspect(name) {
      try {
        const i = await docker.getContainer(name).inspect();
        const networks: Record<string, string[]> = {};
        for (const [net, n] of Object.entries(i.NetworkSettings?.Networks ?? {})) {
          networks[net] = [n.IPAddress, n.GlobalIPv6Address].filter((a): a is string => !!a);
        }
        const ports: Record<string, Array<{ hostIp: string; hostPort: string }> | null> = {};
        for (const [p, b] of Object.entries(i.NetworkSettings?.Ports ?? {})) {
          ports[p] = b ? b.map((x) => ({ hostIp: x.HostIp ?? "", hostPort: x.HostPort ?? "" })) : null;
        }
        return { networks, ports };
      } catch (err) {
        if ((err as { statusCode?: number })?.statusCode === 404) return null;
        throw err;
      }
    },
  };
}

let inspector: ContainerInspector | null = null;
export function setContainerInspector(i: ContainerInspector | null): void {
  inspector = i;
}
async function getInspector(): Promise<ContainerInspector> {
  if (inspector) return inspector;
  const { docker } = await import("../deploy/docker.js");
  inspector = dockerodeInspector(docker as unknown as Docker);
  return inspector;
}

/** Read the addresses of the cloudflared container. Never throws; on any trouble nothing is trusted. */
export async function refreshCloudflaredAddresses(): Promise<void> {
  try {
    const i = await (await getInspector()).inspect(CLOUDFLARED_CONTAINER_NAME);
    setCloudflaredAddresses(i ? Object.values(i.networks).flat() : []);
  } catch {
    setCloudflaredAddresses([]);
  }
}

// ── "Ports closed" as a measured fact ────────────────────────────────

export interface ExposedPort {
  port: string;
  hostIp: string;
  hostPort: string;
}

const LOOPBACK = /^(127\.|::1$|localhost$)/;

/** The gateway's ports 80 and 443 that are published on an address other than loopback. Pure. */
export function exposedGatewayPorts(ports: Record<string, Array<{ hostIp: string; hostPort: string }> | null>): ExposedPort[] {
  const out: ExposedPort[] = [];
  for (const [port, bindings] of Object.entries(ports)) {
    if (!/^(80|443)\/tcp$/.test(port) || !bindings) continue;
    for (const b of bindings) {
      if (LOOPBACK.test(b.hostIp.trim())) continue; // reachable from the server itself only
      out.push({ port, hostIp: b.hostIp || "0.0.0.0", hostPort: b.hostPort });
    }
  }
  return out;
}

export type GatewayPortsState = { state: "closed" } | { state: "exposed"; exposed: ExposedPort[] } | { state: "unknown" };

/** Does the gateway publish 80/443 to the world? "unknown" when Docker cannot be asked. */
export async function checkGatewayPorts(): Promise<GatewayPortsState> {
  try {
    const i = await (await getInspector()).inspect(GATEWAY_CONTAINER_NAME);
    if (!i) return { state: "unknown" };
    const exposed = exposedGatewayPorts(i.ports);
    return exposed.length > 0 ? { state: "exposed", exposed } : { state: "closed" };
  } catch {
    return { state: "unknown" };
  }
}

/** The warning for the Settings and Domains pages, or null. Only meaningful once "ports closed" is ticked. */
export function portsClosedWarning(originLocked: boolean, s: GatewayPortsState): string | null {
  if (!originLocked) return null;
  if (s.state === "exposed") {
    const list = s.exposed.map((p) => `${p.hostIp}:${p.hostPort}`).join(", ");
    return `"Ports closed" is ticked, but the gateway still publishes ${list} to the network. Anybody who can reach the server can then skip Cloudflare. Set RUNWAY_GATEWAY_BIND=127.0.0.1 (and the two port variables) in .env and run docker compose up -d, or untick this.`;
  }
  if (s.state === "unknown") return `"Ports closed" is ticked, but Runway cannot check from here that the gateway is not published (no answer from Docker). Check the server with: ss -ltn | grep -E ':(80|443)\\b'.`;
  return null;
}
