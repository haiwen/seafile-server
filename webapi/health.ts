import { Hono } from "hono";

export type Checks = Record<"database" | "cache" | "files", () => Promise<unknown>>;
export type HealthResult = Record<"database" | "cache" | "files", boolean>;

export function healthApp(checks: Checks, now = Date.now): Hono {
  const app = new Hono();
  let cached: { expiresAt: number; promise: Promise<HealthResult> } | null = null;

  const runCheck = async (check: () => Promise<unknown>): Promise<boolean> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        check(),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error("timeout")), 2000);
        }),
      ]);
      return true;
    } catch {
      return false;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  };

  app.get("/healthz", async (c) => {
    const current = now();
    if (!cached || current >= cached.expiresAt) {
      const promise = Promise.all([
        runCheck(checks.database),
        runCheck(checks.cache),
        runCheck(checks.files),
      ]).then(([database, cache, files]) => ({ database, cache, files }));
      cached = { expiresAt: current + 5000, promise };
    }
    const result = await cached.promise;
    c.header("Cache-Control", "no-store");
    return c.json(result, result.database && result.cache && result.files ? 200 : 503);
  });
  return app;
}
