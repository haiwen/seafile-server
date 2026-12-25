import { expect, test } from "bun:test";
import { constanceValue, parseFields, pyQuote } from "./auth";

test("pyQuote matches urllib.parse.quote", () => {
  // python3 -c 'from urllib.parse import quote; print(quote("UserLoginAttempt_a+b!c(d)*e\'f/g h@é"))'
  expect(pyQuote("UserLoginAttempt_a+b!c(d)*e'f/g h@é"))
    .toBe("UserLoginAttempt_a%2Bb%21c%28d%29%2Ae%27f/g%20h%40%C3%A9");
});

test("parseFields follows DRF CharField or defers", () => {
  const form = "application/x-www-form-urlencoded";
  expect(parseFields(form, "username=+a%40b.c+&password=%20pw%20&platform=mac"))
    .toEqual({ username: "a@b.c", password: "pw", platform: "mac" });
  expect(parseFields("application/json", '{"username":"a","password":"p","x":1}')).toEqual({ username: "a", password: "p" });
  expect(parseFields(form, "username=a&password=p&platform_version=")).toEqual({ username: "a", password: "p" });
  expect(parseFields("application/json", '{"username":"a","password":"p","platform_version":""}')).toBeNull();
  expect(parseFields(form, "username=&password=p")).toBeNull();
  expect(parseFields(form, "username=a&password=p&username=b")).toBeNull();
  expect(parseFields(form, "username=a&password=+")).toBeNull();
  expect(parseFields(form, "username=a&password=p%1F")).toBeNull();
  expect(parseFields("application/json", '{"username":"a","password":1}')).toBeNull();
  expect(parseFields("multipart/form-data; boundary=x", "")).toBeNull();
});

test("constanceValue decodes picklefield ints and bools", () => {
  // base64.b64encode(pickle.dumps(v, 2)) for True, False, 5, 300, 70000, -1
  expect(["gAKILg==", "gAKJLg==", "gAJLBS4=", "gAJNLAEu", "gAJKcBEBAC4=", "gAJK/////y4="].map(constanceValue))
    .toEqual([1, 0, 5, 300, 70000, -1]);
  expect(constanceValue("gAJYAQAAAGFxAC4=")).toBeNull();
});
