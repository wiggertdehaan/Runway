import { getSetting, setSetting } from "../db/settings.js";

const KEY = "cf_deep_tls_ack";

/** Parents (`runway.example.app`) an administrator confirmed to publish without a covering certificate. */
export function getDeepAck(): string[] {
  try {
    const v = JSON.parse(getSetting(KEY) ?? "[]");
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

export function addDeepAck(parents: string[]): void {
  const next = [...new Set([...getDeepAck(), ...parents.map((p) => p.toLowerCase())])].sort();
  setSetting(KEY, JSON.stringify(next));
}
