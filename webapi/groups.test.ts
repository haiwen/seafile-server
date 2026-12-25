import { expect, test } from "bun:test";
import { emailList, validName } from "./groups";

test("only group names Seahub accepts as well are native", () => {
  for (const name of ["Team", "Ünits (2) - a.b's", "团队（一）", "_"]) expect(validName(name)).toBe(true);
  for (const name of ["", "a/b", "a\tb", "a\u00a0b", "e\u0301", "a&b", "½", "x".repeat(256)]) expect(validName(name)).toBe(false);
});

test("a bulk list is split like Python and left to Seahub when unusual", () => {
  expect(emailList(" a@b.cd,C@b.cd;\n d@b.cd,,a@b.cd")).toEqual(["a@b.cd", "c@b.cd", "d@b.cd"]);
  for (const text of ["", ",", "a@b.cd,A@b.cd", "a@b.cd,name", "a@b.cd,\tc@b.cd"]) expect(emailList(text)).toBeNull();
});
