import { Hono } from "hono";

// One process per installation. Bound both the time window and the number
// of tracked peers. Overflow is handled by Seahub like any unsupported call.
export function createApp(limit = 3000, now = Date.now, info?: () => Promise<object | null>) {
  const peers = new Map<string, number[]>();
  const app = new Hono();
  app.use("*", async (c, next) => {
    const peer = c.req.header("X-Real-IP");
    if (!peer || c.req.method !== "GET" || c.req.header("Authorization") ||
        c.req.header("Cookie") || c.req.url.includes("?") ||
        !["*/*", "application/json"].includes(c.req.header("Accept") ?? "*/*")) {
      return c.body(null, 418);
    }
    await next();
  });
  app.get("/api2/server-info/", async (c) => {
    const result = await info?.().catch(() => null);
    if (!result) return c.body(null, 418);
    c.header("X-Seafile-Discovery", "hono");
    c.header("Allow", "GET, HEAD, OPTIONS");
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    return c.json(result, 200, { "Content-Type": "application/json; charset=utf-8" });
  });
  app.get("/api2/ping/", (c) => {
    const peer = c.req.header("X-Real-IP")!;
    const time = now();
    const cutoff = time - 60_000;
    // Map insertion order follows the last accepted request.
    for (const [key, times] of peers) {
      if (times[times.length - 1] > cutoff) break;
      peers.delete(key);
    }
    const times = peers.get(peer) ?? [];
    if (!times.length && peers.size >= 512) return c.body(null, 418);
    while (times.length && times[0] <= cutoff) times.shift();
    if (times.length >= limit) {
      const seconds = Math.ceil((times[0] - cutoff) / 1000);
      c.header("Retry-After", String(seconds));
      return c.json({ detail: `Request was throttled. Expected available in ${seconds} seconds.` }, 429);
    }
    times.push(time);
    peers.delete(peer);
    peers.set(peer, times);
    c.header("Allow", "GET, HEAD, OPTIONS");
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    return c.json("pong");
  });
  app.notFound((c) => c.body(null, 418));
  return app;
}
