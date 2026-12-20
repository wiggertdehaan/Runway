import Docker from "dockerode";

/**
 * The redirector: a minimal Caddy container that, when the gateway publishes no
 * ports, is the only thing listening on 80/443. It answers for the old names of
 * apps with a 301 and for nothing else, so it cannot be a way to an app:
 *
 *   - no Docker socket, no network to the apps or to control (its own network),
 *   - read-only root filesystem, every capability dropped but binding a low port,
 *   - the Caddyfile comes in read-only; certificates live in their own volume,
 *   - it knows no app: a request for an app's name sent straight to the server's
 *     address gets a 404 (80) or no certificate (443).
 *
 * Managed by Runway like cloudflared (not by compose), replaced when its config
 * or image changes, removed when no longer wanted.
 */
export const REDIRECTOR_CONTAINER = "runway-redirector";
export const REDIRECTOR_NETWORK = "runway-redirector";
export const REDIRECTOR_CONFIG_VOLUME = "runway-redirector-config";
export const REDIRECTOR_DATA_VOLUME = "runway-redirector-data";
// Pinned by tag and by the digest of the multi-arch index (check with
// `docker buildx imagetools inspect caddy:<tag>`). CADDY_IMAGE overrides.
export const DEFAULT_REDIRECTOR_IMAGE = "caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7";

export function redirectorImage(env: NodeJS.ProcessEnv = process.env): string {
  const v = env.REDIRECTOR_IMAGE?.trim();
  return v && /^[a-z0-9][a-z0-9._\/-]*(:[A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$/.test(v) ? v : DEFAULT_REDIRECTOR_IMAGE;
}

export interface RedirectorSpec {
  name: string;
  image: string;
  /** Hash of the Caddyfile: a different one means a new container. */
  configHash: string;
}

export interface RedirectorState {
  running: boolean;
  image: string;
  configHash: string;
}

export interface RedirectorDocker {
  inspect(name: string): Promise<RedirectorState | null>;
  remove(name: string): Promise<void>;
  hasImage(image: string): Promise<boolean>;
  pull(image: string): Promise<void>;
  ensureNetwork(name: string): Promise<void>;
  createAndStart(spec: RedirectorSpec): Promise<void>;
}

export type RedirectorOutcome = "unchanged" | "started" | "recreated";

export async function ensureRedirector(d: RedirectorDocker, spec: RedirectorSpec): Promise<RedirectorOutcome> {
  const cur = await d.inspect(spec.name);
  if (cur && cur.running && cur.image === spec.image && cur.configHash === spec.configHash) return "unchanged";
  if (cur) await d.remove(spec.name);
  if (!(await d.hasImage(spec.image))) await d.pull(spec.image);
  await d.ensureNetwork(REDIRECTOR_NETWORK);
  await d.createAndStart(spec);
  return cur ? "recreated" : "started";
}

export async function removeRedirector(d: RedirectorDocker, name = REDIRECTOR_CONTAINER): Promise<boolean> {
  if (!(await d.inspect(name))) return false;
  await d.remove(name);
  return true;
}

const notFound = (err: unknown) => (err as { statusCode?: number })?.statusCode === 404;

/** The container's configuration, as one object so a test can read what it is allowed to do. */
export function redirectorContainerConfig(spec: RedirectorSpec): Record<string, unknown> {
  return {
    name: spec.name,
    Image: spec.image,
    Cmd: ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"],
    Env: ["XDG_CONFIG_HOME=/tmp", "XDG_DATA_HOME=/data"],
    Labels: { "runway.role": "redirector", "runway.config": spec.configHash },
    ExposedPorts: { "80/tcp": {}, "443/tcp": {} },
    HostConfig: {
      RestartPolicy: { Name: "unless-stopped" },
      NetworkMode: REDIRECTOR_NETWORK,
      PortBindings: { "80/tcp": [{ HostPort: "80" }], "443/tcp": [{ HostPort: "443" }] },
      Binds: [`${REDIRECTOR_CONFIG_VOLUME}:/etc/caddy:ro`, `${REDIRECTOR_DATA_VOLUME}:/data`],
      Tmpfs: { "/tmp": "rw,nosuid,nodev,noexec,size=16m" },
      ReadonlyRootfs: true,
      CapDrop: ["ALL"],
      CapAdd: ["NET_BIND_SERVICE"],
      SecurityOpt: ["no-new-privileges:true"],
      Memory: 128 * 1024 * 1024,
      MemorySwap: 128 * 1024 * 1024,
      PidsLimit: 128,
      LogConfig: { Type: "json-file", Config: { "max-size": "10m", "max-file": "3" } },
    },
    NetworkingConfig: { EndpointsConfig: { [REDIRECTOR_NETWORK]: {} } },
  };
}

export function dockerodeRedirector(docker: Docker): RedirectorDocker {
  return {
    async inspect(name) {
      try {
        const i = await docker.getContainer(name).inspect();
        return { running: !!i.State?.Running, image: i.Config?.Image ?? "", configHash: i.Config?.Labels?.["runway.config"] ?? "" };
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
    async ensureNetwork(name) {
      try {
        await docker.getNetwork(name).inspect();
      } catch (err) {
        if (!notFound(err)) throw err;
        await docker.createNetwork({ Name: name, Driver: "bridge", Labels: { "runway.role": "redirector" } });
      }
    },
    async createAndStart(spec) {
      const c = await docker.createContainer(redirectorContainerConfig(spec) as unknown as Docker.ContainerCreateOptions);
      await c.start();
    },
  };
}

let current: RedirectorDocker | null = null;

/** Tests inject a fake; production builds the dockerode adapter on first use. */
export function setRedirectorDocker(d: RedirectorDocker | null): void {
  current = d;
}

export async function getRedirectorDocker(): Promise<RedirectorDocker> {
  if (current) return current;
  const { docker } = await import("./docker.js");
  current = dockerodeRedirector(docker as unknown as Docker);
  return current;
}
