import { getSetting } from "./settings.js";
import { parseMode, parseSsoCounts, type Policy } from "../auth/twofa-policy.js";

/** The instance-wide second-factor rule, read fresh on every use. */
export function getPolicy(): Policy {
  return {
    mode: parseMode(getSetting("require_2fa")),
    ssoCounts: parseSsoCounts(getSetting("sso_counts_as_2fa")),
  };
}
