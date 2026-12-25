import { expect, test } from "bun:test";
import { base, clean, isoSeconds, pathHash } from "./library";

test("paths and times as Seahub reads them", () => {
  expect(["/", "", "a", "/a/b/", "//a"].map(clean)).toEqual(["/", "/", "/a", "/a/b", "/a"]);
  expect(base("/a/b.txt")).toBe("b.txt");
  expect(pathHash("r", "/a/b.txt")).toBe(new Bun.CryptoHasher("md5").update("r/a").digest("hex"));
  expect(pathHash("r", "/b.txt")).toBe(new Bun.CryptoHasher("md5").update("r/").digest("hex"));
  expect(isoSeconds("2024-02-29T01:00:00+01:00")).toBe(Date.UTC(2024, 1, 29) / 1000);
  for (const text of ["2024-02-30T00:00:00Z", "2024-01-01T00:00:00", "2024-01-01T00:00:00 01:00", "2024-01-01", "2024-01-01T00:00:00+25:00"]) {
    expect(isoSeconds(text)).toBeNull();
  }
});
