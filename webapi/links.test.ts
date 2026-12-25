import { expect, test } from "bun:test";
import { decodePassword, encodePassword, expiry, linkPermission, passwordAllowed } from "./links";
import { writesApp } from "./writes";

test("passwords use the format of AESPasswordHasher", () => {
  // Made with pycryptodome under this key.
  const secret = "0123456789abcdef0123456789abcdef-and-more";
  const stored = "aes$WYuZeRR7CqxaQ87Pw9N61A==";
  expect(encodePassword("Secret-123", secret)).toBe(stored);
  expect(decodePassword(stored, secret)).toBe("Secret-123");
  for (const text of ["", "x".repeat(16), "a{b", "~".repeat(40)]) expect(decodePassword(encodePassword(text, secret), secret)).toBe(text);
  expect(decodePassword(encodePassword("tail{{", secret), secret)).toBe("tail"); // as in Seahub
  for (const bad of [null, "", "pbkdf2_sha256$1$a$b", "aes$AAAA", stored.replace("aes$", "aes$AAAA")]) expect(decodePassword(bad, secret)).toBe("");
  const rules = { passwordLength: 5, passwordStrength: 3 };
  expect(["aB1xx", "aB-12", "aB1x", "abcd1", "aB1é5"].map(p => passwordAllowed(p, rules))).toEqual([true, true, false, false, false]);
});

test("link permissions", () => {
  for (const [value, want] of [[undefined, "view_download"], ["", "view_download"], [{}, "view_download"], ['{"can_edit":true}', "edit_download"],
    [{ can_edit: true, can_download: false, can_upload: true }, "edit_only"], [{ can_download: false, can_upload: true }, "view_only"],
    [{ can_upload: true }, "view_download_upload"]] as const) expect(linkPermission(value)).toBe(want);
  for (const bad of ["x", "[]", "1", [], 1, true, { can_edit: "true" }, '{"can_download":null}']) expect(() => linkPermission(bad)).toThrow();
});

test("expiration dates and limits", () => {
  const now = Date.UTC(2026, 0, 10, 12, 30, 0, 500), free = { min: 0, max: 0, default: 0 }, tight = { min: 2, max: 5, default: 3 };
  expect(expiry(undefined, "", free, now)).toBeNull();
  expect(expiry("3", undefined, tight, now)).toBe("2026-01-13 12:30:00");
  expect(expiry(0, "2026-01-13T01:00:00.9+08:00", tight, now)).toBe("2026-01-12 17:00:00");
  expect(expiry(null, "2020-02-29T00:00:00", free, now)).toBe("2020-02-29 00:00:00");
  expect(expiry("", "2026-01-15T23:59:59Z", tight, now)).toBe("2026-01-15 23:59:59");
  for (const [days, time] of [["1", ""], ["6", ""], ["0", ""], ["-1", ""], ["1.5", ""], [1.5, ""], [true, ""], ["3", "2026-01-13T00:00:00Z"],
    ["", "2026-01-12T00:00:00Z"], ["", "2026-01-15T23:59:59.9Z"], ["", "2026-01-16T00:00:00Z"], ["", "2026-02-30T00:00:00Z"],
    ["", "2026-01-13"], ["", "2026-01-13T00:00:00 08:00"], ["", "2026-01-13T24:00:00Z"], ["", 5]] as const) {
    expect(() => expiry(days, time, tight, now)).toThrow();
  }
});

test("without an exported policy links stay in Seahub", async () => {
  const app = writesApp({} as never, { fetch: () => new Response(null, { status: 418 }) });
  const token = "0123456789abcdef4123";
  for (const kind of ["share", "upload"]) for (const path of ["", token + "/", "clean-invalid/"]) for (const method of ["GET", "POST", "PUT", "DELETE"]) {
    const response = await app.request(`/api/v2.1/${kind}-links/${path}`, { method, headers: { Authorization: "Token " + "a".repeat(40) } });
    expect(response.status).toBe(418);
  }
});
