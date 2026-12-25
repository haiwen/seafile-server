import { expect, test } from "bun:test";
import { dirname, isoTime, pyQuote, writesApp } from "./writes";

test("Python path helpers", () => {
  expect(pyQuote("/a b/café!(x)*'~.txt")).toBe("/a%20b/caf%C3%A9%21%28x%29%2A%27~.txt");
  expect([dirname("/a"), dirname("/a/b"), dirname("//a"), dirname("/a//b")]).toEqual(["/", "/a", "//", "/a"]);
  expect(isoTime(0)).toBe("1970-01-01T00:00:00+00:00");
});

test("unported requests fall back and reads reach the next app", async () => {
  const app = writesApp({} as never, { fetch: () => new Response("next") });
  const repo = "/api2/repos/" + "0".repeat(8) + "-0000-0000-0000-" + "0".repeat(12);
  expect(await (await app.request("/api2/repos/")).text()).toBe("next");
  expect(await (await app.request(repo + "/dir/?p=/")).text()).toBe("next");
  for (const [path, init] of [[repo + "/upload-link/", { headers: { Cookie: "a=b" } }],
    [repo + "/file/", { method: "PUT" }], ["/api2/repos/", { method: "POST" }]] as const) {
    expect((await app.request(path, init)).status).toBe(418);
  }
});
