import { expect, test } from "bun:test";
import { createApp } from "./app";

const headers = { "X-Real-IP": "192.0.2.1" };
test("anonymous JSON ping and sliding throttle", async () => {
  let now = 0;
  const app = createApp(1, () => now);
  const ping = () => app.request("/api2/ping/", { headers });
  const result = await ping();
  expect(await result.text()).toBe('"pong"');
  expect(result.headers.get("content-type")).toContain("application/json");
  now = 1000;
  const blocked = await ping();
  expect(blocked.status).toBe(429);
  expect(blocked.headers.get("retry-after")).toBe("59");
  now = 60_000;
  expect((await ping()).status).toBe(200);
});
test("delegate authenticated and unsupported requests to Seahub", async () => {
  const app = createApp();
  for (const init of [{ method: "HEAD", headers }, { method: "POST", headers },
    { headers: { ...headers, Authorization: "Token example" } },
    { headers: { ...headers, Cookie: "sessionid=example" } },
    { headers: { ...headers, Accept: "text/html" } }, {}]) {
    expect((await app.request("/api2/ping/", init)).status).toBe(418);
  }
  for (const path of ["/api2/auth/ping/", "/api2/ping/?format=json", "/api2/repos/"]) {
    expect((await app.request(path, { headers })).status).toBe(418);
  }
});

import { serverInfo } from "./server-info";

test("server discovery preserves feature order and custom settings", async () => {
  const result = serverInfo({
    version: "13.0.32", libraryVersion: 1, hashAlgorithm: "example", hashParams: "p",
    pro: false, search: true, onlyOffice: true, disableSync: true, browserSSO: true,
    checkOverrides: false, databaseBackend: true, keys: ["a", "b"], brand: "Test",
  });
  const app = createApp(1, Date.now, async () => result);
  const response = await app.request("/api2/server-info/", { headers });
  expect(await response.json()).toEqual({
    version: "13.0.32", encrypted_library_version: 2,
    encrypted_library_pwd_hash_algo: "example", encrypted_library_pwd_hash_params: "p",
    "desktop-custom-brand": "Test",
    features: ["seafile-basic", "file-search", "disable-sync-with-any-folder",
      "client-sso-via-local-browser", "onlyoffice"],
  });
  expect((await app.request("/api2/server-info/", { headers: { ...headers, Cookie: "session=x" } })).status).toBe(418);
  for (const get of [async () => null, async () => { throw new Error("db down"); }]) {
    expect((await createApp(1, Date.now, get).request("/api2/server-info/", { headers })).status).toBe(418);
  }
});

import type { SQL } from "bun";
import { codePointCompare, fileSize, libraries, pyFloat, relativeTime } from "./native";

test("library sizes and UTC relative times preserve client formatting", () => {
  expect(fileSize(1)).toBe("1\u00a0byte");
  expect(fileSize(1023)).toBe("1023\u00a0bytes");
  expect(fileSize(1536)).toBe("1.5\u00a0KB");
  expect(fileSize(1024 ** 3)).toBe("1.0\u00a0GB");
  expect(relativeTime(0, 0)).toContain(">Just now</time>");
  expect(relativeTime(0, 120000)).toContain(">2 minutes ago</time>");
  expect(relativeTime(0, 15 * 86400000)).toContain(">1970-01-01</time>");
});

test("formatting matches Python and Django", () => {
  expect(fileSize(1280)).toBe("1.2\u00a0KB");
  expect(fileSize(1792)).toBe("1.8\u00a0KB");
  expect(relativeTime(0, 90000)).toContain(">1 minutes ago</time>");
  expect(relativeTime(0, 3700000)).toContain(">1 hours ago</time>");
  expect(relativeTime(0, 1000)).toContain(">1 second ago</time>");
  expect(pyFloat(50)).toBe("50.0");
  expect(pyFloat(1e-6)).toBe("1e-06");
  expect(pyFloat(0.5)).toBe("0.5");
  expect(codePointCompare("\u{1F600}", "\uFF01")).toBeGreaterThan(0);
  expect(codePointCompare("a", "b")).toBeLessThan(0);
});

test("library sections keep Seahub's order, filters and names", async () => {
  const lib = (id: string, mtime: number) => ({
    id, name: id.toUpperCase(), size: 1, version: 1, encrypted: false, "last-modify": mtime,
    "last-modifier": null, "head-cmmt-id": "h", "enc-version": 0, salt: null, user: "bob@x", permission: "r",
  });
  const lists: Record<string, object[]> = {
    mine: [lib("m", 1)], shared: [lib("s1", 5), lib("s2", 9), lib("s3", 5)], group: [lib("g", 7)],
    org: [lib("o1", 1), lib("o2", 2)],
  };
  const sql = ((parts: unknown[]) => String(parts).includes("extrashare") ? [{ repo_id: "s3" }] :
    String(parts).includes("profile_profile") ? [{ user: "Bob@x", nickname: " Bob ", contact_email: null }] : []) as unknown as SQL;
  const real = globalThis.fetch;
  globalThis.fetch = (async (_: string, init: RequestInit) => Response.json(Object.fromEntries(
    JSON.parse(init.body as string).sections.map((s: string) => [s, lists[s]])))) as unknown as typeof fetch;
  try {
    const list = (query: string, viewOrg = true) => libraries(sql, "me@x", new URLSearchParams(query),
      { checkOverrides: false, encryptedKey: "", viewOrg }) as Promise<Record<string, unknown>[] | null>;
    const ids = async (query: string) => (await list(query))!.map(r => r.id).join();
    expect(await ids("")).toBe("m,s2,s1,s3,g,o1,o2");
    expect(await ids("type=org, shared")).toBe("s2,s1,s3,o1,o2");
    expect(await ids("type=nothing")).toBe("");
    expect(await ids("nameContains=S")).toBe("s2,s1,s3");
    expect(await list("", false)).toBeNull();
    expect((await list("type=mine", false))!.length).toBe(1);
    const shared = (await list("type=shared"))!;
    expect(shared.map(r => r.is_admin)).toEqual([false, false, true]);
    expect(shared[0]).toMatchObject({ owner: "bob@x", owner_name: "Bob", owner_contact_email: "bob@x",
      modifier_email: null, modifier_name: "" });
    expect("size_formatted" in (await list("type=group"))![0]).toBe(false);
  } finally {
    globalThis.fetch = real;
  }
});
