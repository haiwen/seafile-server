import { expect, test } from "bun:test";
import { plainIP } from "./native";

test("only addresses Django stores unchanged are recorded", () => {
  for (const ip of ["192.0.2.7", "2001:db8::1", "::1"]) expect(plainIP(ip)).toBe(true);
  for (const ip of [undefined, "", "unknown", "1.2.3", "01.2.3.4", "2001:DB8::1", "2001:db8:0::1", "::ffff:1.2.3.4", "fe80::1%en0"]) {
    expect(plainIP(ip)).toBe(false);
  }
});
