import { describe, expect, it } from "vitest";
import { sourceKey } from "./ip-key.js";

describe("sourceKey", () => {
  it("leaves IPv4 and non-IPs alone", () => {
    expect(sourceKey("203.0.113.9")).toBe("203.0.113.9");
    expect(sourceKey("unknown")).toBe("unknown");
  });
  it("counts an IPv6 /64 as one source, however the address is written", () => {
    const a = sourceKey("2001:db8:1:2:aaaa:bbbb:cccc:dddd");
    expect(a).toBe("2001:db8:1:2::/64");
    expect(sourceKey("2001:db8:1:2::1")).toBe(a);
    expect(sourceKey("2001:0DB8:0001:0002:0:0:0:ffff")).toBe(a);
    expect(sourceKey("2001:db8:1:3::1")).not.toBe(a);
  });
  it("handles compressed and short forms", () => {
    expect(sourceKey("::1")).toBe("0:0:0:0::/64");
    expect(sourceKey("2001:db8::1")).toBe("2001:db8:0:0::/64");
  });
  it("turns an IPv4-mapped IPv6 address back into IPv4", () => {
    expect(sourceKey("::ffff:203.0.113.9")).toBe("203.0.113.9");
  });
  it("a scoped key (scope + address) is not an address, so it is never rewritten", () => {
    expect(sourceKey("setup:all")).toBe("setup:all");
    expect(sourceKey("2fa:2001:db8:1:2::/64")).toBe("2fa:2001:db8:1:2::/64");
  });
});
