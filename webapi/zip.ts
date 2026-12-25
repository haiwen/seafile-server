import type { Context, Hono } from "hono";
import { throttle } from "./auth";
import { origin, readFiles } from "./files";
import type { Link, Visitor } from "./public";
import { rpc } from "./native";
import { fallback, isJson, query, REPO } from "./writes";

// Tokens for zip downloads: ZipTaskView and ShareLinkZipTaskView. The Go file server packs while it
// sends, so there is no progress to query and the web app does not ask for any.
type Zip = { zip_token: string };

const strip = (p: string) => p.replace(/^\/+|\/+$/g, "");
const names = (v: unknown): v is string[] => Array.isArray(v) && v.length > 0 && v.every(n => typeof n === "string" && n);
// is_windows_operating_system
const visit = (c: Context) => ({ windows: /windows/i.test(c.req.header("User-Agent") ?? ""), ...origin(c) });

export function zipRoutes(app: Hono, { guard, reply }: {
  guard: (c: Context<any>) => Promise<{ user: string }>; reply: (c: Context, body: unknown) => Response;
}) {
  app.on(["GET", "POST"], "/api/v2.1" + REPO + "zip-task/", async c => {
    const { user } = await guard(c);
    let path: unknown, dirents: unknown;
    if (c.req.method === "GET") {
      const params = new URL(c.req.url).searchParams;
      if (params.getAll("parent_dir").length !== 1) return fallback();
      [path, dirents] = [params.get("parent_dir"), params.getAll("dirents")];
    } else {
      if (!/^(multipart\/form-data|application\/x-www-form-urlencoded)/.test(c.req.header("Content-Type") ?? "")) return fallback();
      const data = await c.req.parseBody({ all: true });
      [path, dirents] = [data.parent_dir, Array.isArray(data.dirents) ? data.dirents : [data.dirents]];
    }
    if (typeof path !== "string" || !names(dirents)) return fallback();
    return reply(c, await rpc<Zip>("zip", user, {
      repo: c.req.param("repo"), path, names: dirents, onetime: (await readFiles()).oneTime, ...visit(c) }));
  });
}

type Limit = ReturnType<typeof throttle>;
export function publicZipRoutes(app: Hono<{ Bindings: Bun.Server<unknown> }>, { api, link, reply }: {
  api: (c: Context<{ Bindings: Bun.Server<unknown> }>, limit: Limit) => Promise<Visitor & { limited: Response | null }>;
  link: (v: Visitor, token: string, type: "d") => Promise<Link>; reply: (c: Context, body: unknown) => Response;
}) {
  const zipThrottled = throttle(10); // ShareLinkZipTaskThrottle
  app.on(["GET", "POST"], "/api/v2.1/share-link-zip-task/", async c => {
    const site = await readFiles();
    if (!site.zipRate) return fallback();
    const { limited, ...v } = await api(c, zipThrottled);
    if (limited) return limited;
    let token: unknown, path: unknown, dirents: unknown;
    if (c.req.method === "GET") {
      const get = query(c, ["share_link_token", "path"]);
      [token, path] = [get("share_link_token"), get("path")];
    } else {
      if (!isJson(c)) return fallback();
      const data = await c.req.json().catch(fallback);
      [token, path, dirents] = [data?.token, data?.parent_dir === undefined ? "/" : data.parent_dir, data?.dirents];
      if (!names(dirents)) return fallback();
    }
    if (typeof token !== "string" || !/^[a-f0-9]+$/.test(token) || typeof path !== "string" || !path) return fallback();
    const share = await link(v, token, "d");
    if (share.permission === "view_only") return fallback();
    c.header("Allow", "GET, POST, HEAD, OPTIONS");
    return reply(c, await rpc<Zip>("public-zip", share.username, {
      repo: share.repo_id, link: "/" + strip(share.path), path: "/" + strip(path), names: dirents, onetime: site.oneTime, visitor: v.user, ...visit(c) }));
  });
}
