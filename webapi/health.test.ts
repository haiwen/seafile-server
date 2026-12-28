import { expect, test } from "bun:test";
import { healthApp } from "./health";

test("health returns 200 when all checks pass", async () => {
  const app = healthApp({
    database: async () => {},
    cache: async () => {},
    files: async () => {},
  });
  const result = await app.request("/healthz");
  expect(result.status).toBe(200);
  expect(await result.json()).toEqual({ database: true, cache: true, files: true });
  expect(result.headers.get("cache-control")).toBe("no-store");
});

test("health returns 503 when one check rejects", async () => {
  const app = healthApp({
    database: async () => {},
    cache: async () => { throw new Error("down"); },
    files: async () => {},
  });
  const result = await app.request("/healthz");
  expect(result.status).toBe(503);
  expect(await result.json()).toEqual({ database: true, cache: false, files: true });
});

test("health caches result for 5 seconds", async () => {
  let now = 0;
  let calls = 0;
  const check = async () => { calls++; };
  const app = healthApp({ database: check, cache: check, files: check }, () => now);
  expect((await app.request("/healthz")).status).toBe(200);
  expect(calls).toBe(3);
  now = 4999;
  expect((await app.request("/healthz")).status).toBe(200);
  expect(calls).toBe(3);
  now = 5001;
  expect((await app.request("/healthz")).status).toBe(200);
  expect(calls).toBe(6);
});
