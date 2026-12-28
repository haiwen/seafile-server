import { expect, test } from "bun:test";
import { pyJson } from "./repos";

test("activity details are encoded like Python json.dumps", () => {
  expect(pyJson('a"b\\ café\x7f😀')).toBe('"a\\"b\\\\ caf\\u00e9\\u007f\\ud83d\\ude00"');
});
