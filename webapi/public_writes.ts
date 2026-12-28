import type { Context, Hono } from "hono";
import type { SQL } from "bun";
import type { throttle } from "./auth";
import { rpc } from "./native";
import type { Link, Visitor } from "./public";
import { pyJson } from "./repos";
import { notify } from "./shares";
import { absolute, fallback, form, pyQuote, query, WriteFailed } from "./writes";

// What the pages of a share or upload link ask for besides reading: a missing thumbnail, the owner's notice
// of an upload, and saving shared files to one's own library.
type C = Context<{ Bindings: Bun.Server<unknown> }>;
type Helpers = {
  visitor: (c: C, ajax?: boolean) => Promise<Visitor>;
  api: (c: C, limit?: ReturnType<typeof throttle>) => Promise<Visitor & { limited: Response | null }>;
  link: (v: Visitor, token: string, type: "d" | "f" | "u" | "thumbnail") => Promise<Link>;
  reply: (c: Context, body: unknown) => Response;
};

const TOKEN = ":token{[a-f0-9]+}";
const API = `/api/v2.1/share-links/${TOKEN}/`;
const strip = (p: string) => p.replace(/^\/+|\/+$/g, "");

// Go answers 503 only when nothing changed. Seahub must not repeat anything else.
async function change<T>(user: string, args: object): Promise<T> {
  const response = await fetch("http://localhost/public-save", {
    unix: "/run/seafile-native/rpc.sock", method: "POST", body: JSON.stringify({ user, ...args }), signal: AbortSignal.timeout(30000),
  }).catch(() => { throw new WriteFailed(); });
  if (response.status === 503) return fallback();
  if (!response.ok) throw new WriteFailed();
  return response.json() as Promise<T>;
}

export function publicWriteRoutes(app: Hono<{ Bindings: Bun.Server<unknown> }>, sql: SQL, { visitor, api, link, reply }: Helpers) {
  // share_link_thumbnail_create
  app.get(`/thumbnail/${TOKEN}/create/`, async c => {
    const v = await visitor(c, true), { web } = v, token = c.req.param("token");
    const get = query(c, ["path", "size"]);
    const path = get("path") ?? "", size = get("size") ?? String(web.thumbnailDefaultSize);
    if (!web.cachedThumbnails || token.length === 36 || !path || path.includes("../") || !/^[1-9]\d{0,3}$/.test(size)) return fallback();
    const share = await link(v, token, "thumbnail");
    const file = share.s_type === "f" ? share.path : "/" + path.replace(/^\/+/, "");
    const ext = file.split("/").at(-1)!.match(/[^.].*\.([^.]+)$/)?.[1].toLowerCase();
    if (!ext || !web.thumbnailImages?.includes(ext)) return fallback();
    await rpc("public", share.username, { repo: share.repo_id, link: "/" + strip(share.path),
      path: share.s_type === "f" ? "/" : file, kind: "thumbnail", size: Number(size) }, 25_000);
    c.header("Vary", "Accept-Language, Cookie");
    c.header("Content-Language", "en");
    return c.body(`{"encoded_thumbnail_src": ${JSON.stringify(pyQuote(`thumbnail/${token}/${size}/${path.replace(/^\/+/, "")}`))}}`, 200,
      { "Content-Type": "application/json; charset=utf-8" });
  });

  // ShareLinkUploadDone, for both kinds of links: the owner's notification.
  app.post(API + "upload/done/", async c => {
    const { limited, ...v } = await api(c);
    if (limited) return limited;
    query(c, []);
    const token = c.req.param("token");
    const data = await form(c, true);
    const share = await link(v, token, (await sql`SELECT 1 FROM share_uploadlinkshare WHERE token=${token}`).length ? "u" : "d");
    if (share.s_type === "d" && share.permission !== "view_download_upload") return fallback();
    const folder = (data("is_dir") ?? "false").toLowerCase() === "true";
    const asked = data("file_path") ?? "", path = folder ? asked.replace(/\/+$/, "") : asked;
    // Seahub accepts any path of the library here. Keep to the shared folder.
    const root = "/" + strip(share.path), inside = root === "/" ? path : path.startsWith(root + "/") ? path.slice(root.length) : "";
    if (!inside.startsWith("/") || inside === "/") return fallback();
    await rpc("public", share.username, { repo: share.repo_id, link: root, path: inside, kind: folder ? "done-dir" : "done-file" });
    const at = path.lastIndexOf("/");
    await notify(sql, share.username, folder ? "folder_uploaded" : "file_uploaded",
      `{"${folder ? "folder" : "file"}_name": ${pyJson(path.slice(at + 1))}, "repo_id": "${share.repo_id}", "uploaded_to": ${pyJson(path.slice(0, at) || "/")}}`,
    ).catch(() => { throw new WriteFailed(); });
    c.header("Allow", "POST, OPTIONS");
    return reply(c, { success: true });
  });

  // ShareLinkSaveFileToRepo and ShareLinkSaveItemsToRepo.
  for (const items of [false, true]) app.post(`${API}save-${items ? "items" : "file"}-to-repo/`, async c => {
    const { limited, ...v } = await api(c);
    if (limited) return limited;
    if (!v.user || !/^(multipart\/form-data|application\/x-www-form-urlencoded)/.test(c.req.header("Content-Type") ?? "")) return fallback();
    query(c, []);
    absolute(c, "/");
    const data = await c.req.parseBody({ all: true });
    const { dst_repo_id: dstRepo, dst_parent_dir: dst } = data;
    if (typeof dstRepo !== "string" || typeof dst !== "string" || !/^[0-9a-f-]{36}$/.test(dstRepo) || !dst.startsWith("/")) return fallback();
    const share = await link(v, c.req.param("token"), "thumbnail");
    // Seahub fails to save a file link as items.
    if (share.permission === "view_only" || (items && share.s_type === "f")) return fallback();
    const root = "/" + strip(share.path);
    let path = "/", names: unknown[] = [];
    if (items) {
      if (typeof data.src_parent_dir !== "string" || !data.src_parent_dir) return fallback();
      path = "/" + strip(data.src_parent_dir);
      names = [data.src_dirents].flat();
    } else if (share.s_type === "d") {
      if (typeof data.path !== "string" || !strip(data.path)) return fallback();
      const file = "/" + strip(data.path), at = file.lastIndexOf("/");
      [path, names] = [file.slice(0, at) || "/", [file.slice(at + 1)]];
    }
    if (!names.every(n => typeof n === "string" && n)) return fallback();
    const { background, task } = await change<{ background: boolean; task: string }>(share.username, {
      repo: share.repo_id, link: root, path, names, single: !items, visitor: v.user, dstRepo, dst: "/" + strip(dst) });
    c.header("Allow", "POST, OPTIONS");
    return reply(c, items ? background ? { task_id: task } : {} : { success: true });
  });
}
