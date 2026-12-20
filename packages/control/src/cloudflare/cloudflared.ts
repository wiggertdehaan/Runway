import Docker from "dockerode";

/**
 * The cloudflared container, managed by Runway (not by docker-compose, so the
 * default install has no trace of it). It joins runway-internal, where the
 * gateway lives, and dials out to Cloudflare: no published ports.
 */
export const CLOUDFLARED_CONTAINER = "runway-cloudflared";
// Pinned by tag AND digest (the multi-arch index of the tag): the tag alone can be moved
// under us. Bump both together, check the digest with
// `docker buildx imagetools inspect cloudflare/cloudflared:<tag>`.
// Override with CLOUDFLARED_IMAGE to move to a newer release.
export const DEFAULT_CLOUDFLARED_IMAGE =
  "cloudflare/cloudflared:2026.12.2@sha256:1984c699f48667554b8249e4f4953bf3d217ec20a9f6974a3770fb79712087e4";
export const INTERNAL_NETWORK = "runway-internal";

export function cloudflaredImage(env: NodeJS.ProcessEnv = process.env): string {
  const v = env.CLOUDFLARED_IMAGE?.trim();
  return v && /^[a-z0-9][a-z0-9._\\/-]*(:[A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$/.test(v) ? v : DEFAULT_CLOUDFLARED_IMAGE;
}

export interface CloudflaredSpec {
  name: string;
  image: string;
  network: string;
  token: string;
}

export interface CloudflaredState {
  running: boolean;
  image: string;
  env: string[];
}

/** The slice of Docker this needs, so tests can use a fake. */
export interface CloudflaredDocker {
  inspect(name: string): Promise<CloudflaredState | null>;
  remove(name: string): Promise<void>;
  hasImage(image: string): Promise<boolean>;
  pull(image: string): Promise<void>;
  createAndStart(spec: CloudflaredSpec): Promise<void>;
}

export type CloudflaredOutcome = "unchanged" | "started" | "recreated";

/**
 * Make the container match the spec. A running container with the same image
 * and token is left alone (a sync must not drop live connections); anything
 * else is replaced.
 */
export async function ensureCloudflared(d: CloudflaredDocker, spec: CloudflaredSpec): Promise<CloudflaredOutcome> {
  const cur = await d.inspect(spec.name);
  if (cur && cur.running && cur.image === spec.image && cur.env.includes(`TUNNEL_TOKEN=${spec.token}`)) return "unchanged";
  if (cur) await d.remove(spec.name);
  if (!(await d.hasImage(spec.image))) await d.pull(spec.image);
  await d.createAndStart(spec);
  return cur ? "recreated" : "started";
}

export async function removeCloudflared(d: CloudflaredDocker, name = CLOUDFLARED_CONTAINER): Promise<boolean> {
  if (!(await d.inspect(name))) return false;
  await d.remove(name);
  return true;
}

const notFound = (err: unknown) => (err as { statusCode?: number })?.statusCode === 404;

/** Adapter over dockerode. */
export function dockerodeCloudflared(docker: Docker): CloudflaredDocker {
  return {
    async inspect(name) {
      try {
        const i = await docker.getContainer(name).inspect();
        return { running: !!i.State?.Running, image: i.Config?.Image ?? "", env: i.Config?.Env ?? [] };
      } catch (err) {
        if (notFound(err)) return null;
        throw err;
      }
    },
    async remove(name) {
      try {
        await docker.getContainer(name).remove({ force: true });
      } catch (err) {
        if (!notFound(err)) throw err;
      }
    },
    async hasImage(image) {
      try {
        await docker.getImage(image).inspect();
        return true;
      } catch (err) {
        if (notFound(err)) return false;
        throw err;
      }
    },
    async pull(image) {
      await new Promise<void>((resolve, reject) => {
        docker.pull(image, (err: Error | null, stream: NodeJS.ReadableStream) => {
          if (err) return reject(err);
          docker.modem.followProgress(stream, (e: Error | null) => (e ? reject(e) : resolve()));
        });
      });
    },
    async createAndStart(spec) {
      const c = await docker.createContainer({
        name: spec.name,
        Image: spec.image,
        Cmd: ["tunnel", "--no-autoupdate", "run"],
        Env: [`TUNNEL_TOKEN=${spec.token}`],
        Labels: { "runway.role": "cloudflared" },
        HostConfig: {
          RestartPolicy: { Name: "unless-stopped" },
          NetworkMode: spec.network,
          CapDrop: ["ALL"],
          SecurityOpt: ["no-new-privileges:true"],
          ReadonlyRootfs: true,
        },
        NetworkingConfig: { EndpointsConfig: { [spec.network]: {} } },
      });
      await c.start();
    },
  };
}

let current: CloudflaredDocker | null = null;

/** Tests inject a fake; production builds the dockerode adapter on first use. */
export function setCloudflaredDocker(d: CloudflaredDocker | null): void {
  current = d;
}

export async function getCloudflaredDocker(): Promise<CloudflaredDocker> {
  if (current) return current;
  const { docker } = await import("../deploy/docker.js");
  current = dockerodeCloudflared(docker as unknown as Docker);
  return current;
}
