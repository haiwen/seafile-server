import { expect, test } from "bun:test";
import { adminGate, adminLog, plainText } from "./admin";
import { isSysPage } from "./web";
import { Fallback } from "./writes";

const admin = { roles: { default_admin: { can_manage_user: true }, daily_admin: { can_manage_group: true }, audit_admin: { can_view_admin_log: true } } } as never;
const gate = (role: string | null, permission: string[], staff = true) => adminGate(
  (async () => role === null ? [] : [{ role }]) as never,
  (async (op: string, _user: string, args: { op: string }) => {
    expect([op, args.op]).toEqual(["w/admin", "check"]);
    if (!staff) throw new Fallback();
  }) as never, admin, "a@x.test", permission as never);

test("the gate asks Go first and then the current admin role", async () => {
  expect(await gate(null, ["can_manage_user"])).toBe("default_admin");
  expect(await gate("", ["can_manage_user"])).toBe("");
  expect(await gate("daily_admin", ["can_manage_group"])).toBe("daily_admin");
  expect(await gate("daily_admin", ["can_manage_user", "can_manage_group"])).toBe("daily_admin");
  for (const [role, permission, staff] of [["daily_admin", "can_manage_user"], ["unknown", "can_manage_user"], ["toString", "can_manage_user"],
    ["audit_admin", "can_manage_group"], [null, "can_manage_user", false], [null, "missing"]] as const) {
    expect(gate(role, [permission], staff)).rejects.toBeInstanceOf(Fallback);
  }
  expect(gate(null, [], false)).rejects.toBeInstanceOf(Fallback);
});

test("admin log details match Python's json.dumps", () => {
  expect(adminLog({ id: 7, name: 'A "ü"', user: "a@x.test" })).toBe('{"id": 7, "name": "A \\"\\u00fc\\"", "user": "a@x.test"}');
});

test("only text without links is formatted here", () => {
  expect(plainText("Back at 5 <b>&'")).toBe("Back at 5 &lt;b&gt;&amp;&#x27;");
  for (const text of ["see www.x.test", "http://x", "a@b.c", "x.com", "HTTPS://y"]) expect(() => plainText(text)).toThrow(Fallback);
});

test("only the pages of the admin app are rendered", () => {
  for (const path of ["info", "users", "users/admins", "users/a@b.test/groups", "groups/12/members", "libraries/" + "a".repeat(36), "libraries/" + "a".repeat(36) + "/n/a/b", "departments/3"]) {
    expect([path, isSysPage(`/sys/${path}/`)]).toEqual([path, true]);
  }
  for (const path of ["sudo", "check-license", "groups/12", "groups/x/members", "users/a/b/groups", "info/x", "useradmin/export-excel"]) {
    expect([path, isSysPage(`/sys/${path}/`)]).toEqual([path, false]);
  }
});
