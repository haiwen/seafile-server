import { expect, test } from "bun:test";
import { redirectTarget, strongEnough } from "./signin";
import { decodeSession } from "./web";
import { encodeSession } from "./session";

test("password strength follows seahub.utils.password", () => {
  expect(["short", "abcdefgh1", "Abcdef1!", "aaaaaaaaaaaaaaaa", "Aa1!"].map(p => strongEnough(p, false))).toEqual([false, true, true, true, true]);
  expect(["abcdefgh1", "Abcdef1!", "Abcdefgh1", "Abcdefghijk1"].map(p => strongEnough(p, true))).toEqual([false, true, false, true]);
});

test("redirects stay on this host and are encoded like Django's iri_to_uri", () => {
  expect(redirectTarget("/library/x/Döcs & \"a\"/?p=%2F", "h:80")).toBe("/library/x/D%C3%B6cs%20&%20%22a%22/?p=%2F");
  expect(redirectTarget("http://h:80/a", "h:80")).toBe("http://h:80/a");
  for (const bad of ["", "//evil", "/\\evil", "\\/evil", "http://evil/", "http://h:80.evil/", "http://h:80@evil/", "javascript:alert(1)",
    "/a\nb", " /a", "https:/evil", "x", "http:///evil"]) expect(redirectTarget(bad, "h:80")).toBeNull();
});

test("a stored session reads back", () => {
  expect(decodeSession(encodeSession({ a: "ü" }, "k", 1e9), "k")).toEqual({ a: "ü" });
});
