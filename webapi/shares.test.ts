import { expect, test } from "bun:test";
import { GROUP, USERNAME, detail } from "./shares";

test("notification details are encoded like Python json.dumps", () => {
  expect(detail("a@b.cd", "R", "/é")).toBe('{"share_from": "a@b.cd", "repo_id": "R", "path": "/\\u00e9", "org_id": null}');
  expect(detail("a@b.cd", "R", "/", { group: 5 })).toBe('{"share_from": "a@b.cd", "repo_id": "R", "group_id": 5, "path": "/", "org_id": null}');
  expect(detail("a@b.cd", "R", "/", { permission: "rw" })).toEndWith('"org_id": null, "permission": "rw"}');
});

test("only plain targets are native", () => {
  for (const name of ["a@b.cd", "0f3c@auth.local", "a.b+c@x-y.example.invalid"]) expect(USERNAME.test(name)).toBe(true);
  for (const name of ["", "a", "A@b.cd ", "a@b", ".a@b.cd", "a..b@b.cd", "a b@b.cd", "a@b.cd\n", "a@-b.cd", "a'@b.cd"]) expect(USERNAME.test(name)).toBe(false);
  for (const id of ["0", "-1", "1.0", " 1", "1\n", "x", "9999999999"]) expect(GROUP.test(id)).toBe(false);
  expect(GROUP.test("12")).toBe(true);
});
