import { Hono, type Context } from "hono";
import type { SQL } from "bun";
import { clientWrites } from "./client";
import { rpc, touchDevice, tokenUser, authorNames, relativeTime, fileSize, renderListing, wantsJson } from "./native";
import { accountsRoutes } from "./accounts";
import { adminRoutes } from "./admin";
import { groupsRoutes } from "./groups";
import { linkRoutes } from "./links";
import { reposRoutes } from "./repos";
import { sharesRoutes } from "./shares";
import { zipRoutes } from "./zip";
import { libraryRoutes } from "./library";
import { trashRoutes } from "./trash";
import { signinRoutes } from "./signin";
import { userCallRoutes } from "./user_calls";
import { csrfAllows, readWeb, sameConstance, sessionUser, type Web } from "./web";

// Transfer links and simple writes, with a token or a web session. Go repeats every
// Seahub permission check and finishes them before mutating anything; any
// denial, unusual argument or side effect we do not replicate returns 418 so
// Seahub answers instead.
type Settings = { nativeReads: boolean; fileServerRoot?: string };
export type RepoInfo = {
  repo: Record<string, any>; raw_perm: string; share_perm: string; owner: string;
  server_size: number; ctime: number; root: string; token?: string;
};
type Written = { name: string; dirent: { "obj-id": string; mtime: number; size: number } | null; commit_id?: string };

export class Fallback extends Error {}
export class WriteFailed extends Error {}
export const fallback = (): never => { throw new Fallback(); };
export const REPO = "/repos/:repo{[0-9a-f-]{36}}/";

// Python urllib.parse.quote with safe="/".
export function pyQuote(s: string) {
  return encodeURIComponent(s).replace(/[!'()*]/g, ch => "%" + ch.charCodeAt(0).toString(16).toUpperCase())
    .replace(/%2F/g, "/");
}

// Python os.path.dirname for an absolute path.
export function dirname(p: string) {
  const head = p.slice(0, p.lastIndexOf("/") + 1);
  return /^\/+$/.test(head) ? head : head.replace(/\/+$/, "");
}

// timestamp_to_isoformat_timestr with TIME_ZONE=UTC (nativeReads requires it).
export function isoTime(t: number) {
  return new Date(t * 1000).toISOString().slice(0, 19) + "+00:00";
}

// Django builds absolute URLs from Host and Gunicorn's trusted proxy headers.
export function absolute(c: Context, path: string) {
  const host = c.req.header("Host");
  const proto = c.req.header("X-Forwarded-Proto");
  if (!host || c.req.header("X-Forwarded-Ssl") || c.req.header("X-Forwarded-Protocol") ||
      (proto && proto !== "https")) fallback();
  return (proto ? "https" : "http") + "://" + host + path;
}

// Django's QueryDict.get returns the last duplicate; refuse duplicates instead.
export function query(c: Context, allowed: string[]) {
  const params = new URL(c.req.url).searchParams;
  if (new Set(params.keys()).size !== params.size || [...params.keys()].some(k => !allowed.includes(k))) fallback();
  return (key: string) => params.get(key);
}

export const isJson = (c: Context) => /^application\/json\s*(;|$)/i.test(c.req.header("Content-Type") ?? "");

export async function form(c: Context, json: boolean) {
  const type = c.req.header("Content-Type") ?? "";
  let data: Record<string, unknown>;
  if (json && isJson(c)) data = await c.req.json().catch(fallback);
  else if (type.startsWith("application/x-www-form-urlencoded") || type.startsWith("multipart/form-data")) {
    data = await c.req.parseBody({ all: true });
  } else return fallback();
  if (!data || typeof data !== "object" || Object.values(data).some(v => typeof v !== "string")) fallback();
  return (key: string) => data[key] as string | undefined;
}

// Relative times are only rendered in English.
export const english = (c: Context) =>
  (c.req.header("Accept-Language") || "en").split(",").every(t => /^\s*(?:en(?:-[\w-]+)?|\*)\s*(?:;|$)/i.test(t));

// api2 repo_download_info.
export function downloadInfo(user: string, info: RepoInfo) {
  const r = info.repo;
  const enc = r["enc-version"];
  return {
    relay_id: "44e8f253849ad910dc142247227c8ece8ec0f971", relay_addr: "127.0.0.1", relay_port: "80",
    email: user, token: info.token, repo_id: r.id, repo_name: r.name, repo_desc: r.desc,
    repo_size: r.size, repo_size_formatted: fileSize(r.size), mtime: info.ctime,
    mtime_relative: relativeTime(info.ctime), encrypted: r.encrypted ? 1 : "", enc_version: enc,
    salt: enc >= 3 ? r.salt : "", magic: r.encrypted ? r.magic : "", random_key: r["random-key"] || "",
    repo_version: r.version, head_commit_id: r["head-cmmt-id"], permission: info.raw_perm,
    pwd_hash: r["pwd-hash"] || "", pwd_hash_algo: r["pwd-hash-algo"] || "", pwd_hash_params: r["pwd-hash-params"] || "",
  };
}

// seahub.views.file can_preview_file and can_edit_file.
export function fileFlags(web: Web | null, name: string) {
  if (!web?.fileFlags) return fallback();
  const dot = name.lastIndexOf(".");
  const ext = dot > 0 && /[^.]/.test(name.slice(0, dot)) ? name.slice(dot + 1).toLowerCase() : "";
  const flags = Object.hasOwn(web.fileFlags, ext) ? web.fileFlags[ext] : [[false, false], [false, false]];
  return flags ?? fallback();
}

const base = (p: string) => p.slice(p.lastIndexOf("/") + 1);

export function writesApp(sql: SQL, next: { fetch: (r: Request) => Response | Promise<Response> }) {
  const app = new Hono();
  // shortcut: per-process window, not shared with native reads or Seahub's cache; share one store if limits must be exact.
  const windows = new Map<string, number[]>();

  // Mirrors SessionAuthentication: a session is enough to read, a write also needs its CSRF token.
  async function webSession(c: Context) {
    const web = await readWeb();
    const session = web && await sessionUser(sql, c, web);
    if (!session || c.req.method === "GET") return session;
    // Django reads the form field before the header, and only for POST.
    const field = c.req.method === "POST" ? (await c.req.parseBody({ all: true })).csrfmiddlewaretoken : undefined;
    if (field !== undefined && typeof field !== "string") return null;
    return csrfAllows(web, absolute(c, ""), name => c.req.header(name), field) ? session : null;
  }

  async function guard(c: Context<{ Bindings: Bun.Server<unknown> }>, sessions = true) {
    const cookie = c.req.header("Cookie") !== undefined;
    if ((cookie && !sessions) || !wantsJson(c)) fallback();
    const settings: Settings = await Bun.file("/run/seafile-public/settings.json").json().catch(fallback);
    if (!settings.nativeReads || !settings.fileServerRoot) fallback();
    // Allow slow requests to finish before Bun closes the connection.
    c.env.timeout(c.req.raw, 60);
    const token = await (cookie ? webSession(c) : tokenUser(sql, c));
    if (!token) return fallback();
    if (token.refresh) {
      // Like Seahub, record the device before the view, once Go confirmed the account.
      await rpc("ping", token.user);
      if (!await touchDevice(sql, c, token)) return fallback();
    }
    const now = Date.now();
    const times = windows.get(token.user) ?? [];
    while (times.length && times[0] <= now - 60000) times.shift();
    if (times.length >= 3000 || (!windows.has(token.user) && windows.size >= 512)) {
      for (const [key, values] of windows) if (values.at(-1)! <= now - 60000) windows.delete(key);
      fallback();
    }
    times.push(now);
    windows.set(token.user, times);
    return { user: token.user, root: settings.fileServerRoot!, settings };
  }

  function secure(c: Context) {
    c.header("X-Seafile-Backend", "hono");
    c.header("Cache-Control", "private, no-store");
    c.header("Vary", "Authorization, Cookie");
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
  }

  function reply(c: Context, body: unknown, status = 200) {
    secure(c);
    return c.json(body, status as 200);
  }

  // Go answers 503 only when nothing changed. Any other failure, including a
  // timeout, may follow a mutation, so Seahub must not repeat it.
  async function call<T>(op: string, user: string, args: object): Promise<T> {
    const fail = () => op === "token" || op === "repo" ? fallback() : Promise.reject(new WriteFailed());
    const response = await fetch("http://localhost/w/" + op, {
      unix: "/run/seafile-native/rpc.sock", method: "POST", body: JSON.stringify({ user, ...args }),
      signal: AbortSignal.timeout(30000),
    }).catch(fail);
    if (response.status === 503) fallback();
    if (!response.ok) console.warn("file server call failed", op, response.status);
    return response.ok ? response.json().catch(fail) as Promise<T> : fail();
  }

  // api2 UploadLinkView, UpdateLinkView, UploadBlksLinkView.get, UpdateBlksLinkView.get.
  const link = (op: string) => async (c: Context) => {
    const blks = op.endsWith("-blks-api");
    const { user, root } = await guard(c, !blks); // the block link views take tokens only
    const get = query(c, blks ? ["p"] : ["p", "from", "replace"]);
    const p = get("p") ?? "/";
    const from = get("from") ?? "api";
    if (!p || !["api", "web"].includes(from)) fallback();
    const { token } = await call<{ token: string }>("token", user, { repo: c.req.param("repo"), path: p, op });
    let url = root + "/" + (blks ? op : `${op}-${from === "web" ? "aj" : "api"}`) + "/" + token;
    if (op === "upload" && from === "api" && ["t", "true", "1"].includes((get("replace") ?? "").toLowerCase())) url += "?replace=1";
    return reply(c, url);
  };
  app.get("/api2" + REPO + "upload-link/", link("upload"));
  app.get("/api2" + REPO + "update-link/", link("update"));
  app.get("/api2" + REPO + "upload-blks-link/", link("upload-blks-api"));
  app.get("/api2" + REPO + "update-blks-link/", link("update-blks-api"));

  // api2 FileView.get, download links only.
  app.get("/api2" + REPO + "file/", async c => {
    const { user, root } = await guard(c);
    const get = query(c, ["p", "op", "reuse"]);
    const p = get("p");
    const reuse = get("reuse") ?? "0";
    if (!p || (get("op") ?? "download") !== "download" || !["0", "1"].includes(reuse)) return fallback();
    const { token, oid } = await call<{ token: string; oid: string }>("token", user, {
      repo: c.req.param("repo"), path: p, op: "download", onetime: reuse !== "1",
      ip: (c.req.header("X-Forwarded-For") ?? "").split(",")[0], agent: c.req.header("User-Agent") ?? "" });
    secure(c);
    c.header("oid", oid);
    c.header("Content-Type", "application/json; charset=utf-8");
    return c.body(JSON.stringify(root + "/files/" + token + "/" + pyQuote(base(p))));
  });

  // api2 DownloadRepo (sync clients adding a library) and Repo.get.
  const repoInfo = (sync: boolean) => async (c: Context) => {
    const { user } = await guard(c);
    query(c, []);
    if (sync && !english(c)) fallback();
    const info = await call<RepoInfo>("repo", user, { repo: c.req.param("repo"), path: "/", sync });
    const r = info.repo;
    const modifier = r["last-modifier"];
    if (!Number.isSafeInteger(r.size) || !Number.isSafeInteger(info.server_size) || !Number.isInteger(info.ctime) ||
        typeof modifier !== "string" || !modifier) fallback();
    const enc = r["enc-version"];
    if (sync) return reply(c, downloadInfo(user, info));
    const author = (await authorNames(sql, [modifier]))(modifier);
    return reply(c, {
      type: "repo", id: r.id, owner: user === info.owner ? "self" : "share", name: r.name, mtime: info.ctime,
      size: info.server_size, encrypted: r.encrypted, root: info.root, permission: info.share_perm,
      modifier_email: modifier, modifier_contact_email: author.contact, modifier_name: author.name,
      file_count: r["file-count"], head_commit_id: r["head-cmmt-id"],
      ...(r.encrypted ? { enc_version: enc, salt: enc >= 3 ? r.salt : "", magic: r.magic, random_key: r["random-key"] } : {}),
    });
  };
  app.get("/api2" + REPO, repoInfo(false));
  app.get("/api2" + REPO + "download-info/", repoInfo(true));

  // api2 Repo.post op=rename (web and mobile rename libraries this way).
  app.post("/api2" + REPO, async c => {
    const { user } = await guard(c);
    if (query(c, ["op"])("op") !== "rename") fallback();
    const data = await form(c, false);
    const name = data("repo_name");
    if (!name) fallback();
    return reply(c, await call<string>("repo-rename", user,
      { repo: c.req.param("repo"), path: "/", name, desc: data("repo_desc") ?? null }));
  });

  // After mkdir, create and rename Seahub attaches the tags of the folder above
  // parent, so the native listing only matches while neither folder has tags.
  const requireUntagged = async (repo: string, parent: string) => {
    if (parent === "/") return;
    const rows = await sql`SELECT 1 FROM tags_fileuuidmap m JOIN file_tags_filetags f ON f.file_uuid_id=m.uuid
      WHERE m.repo_id_parent_path_md5 IN (MD5(CONCAT(${repo}, ${parent})), MD5(CONCAT(${repo}, ${dirname(parent)}))) LIMIT 1`;
    if (rows.length) fallback();
  };

  // Render the post-write listing for reloaddir=true. A failed render
  // after a successful write is a 500, never a fallback (the write is done).
  const reload = async (c: Context, user: string, repo: string, parent: string) => {
    const rendered = await renderListing(sql, user, repo, parent).catch(() => null);
    if (!rendered) throw new WriteFailed();
    for (const [k, v] of Object.entries(rendered.headers)) c.header(k, v);
    return reply(c, rendered.body);
  };

  // api2 and v2.1 DirView.post: mkdir and rename.
  const dirPost = (legacy: boolean) => async (c: Context) => {
    const { user } = await guard(c);
    // Only the api2 mkdir honors reloaddir; api2 rename ignores it.
    const get = query(c, legacy ? ["p", "reloaddir"] : ["p"]);
    let p = get("p") ?? "";
    const reloaddir = get("reloaddir")?.toLowerCase() === "true";
    if (!p.startsWith("/") || p === "/") fallback();
    const data = await form(c, !legacy);
    const operation = (data("operation") ?? "").toLowerCase();
    p = legacy ? p.replace(/\/$/, "") : p.replace(/\/+$/, "");
    const repo = c.req.param("repo");
    const parent = dirname(p);
    let result: Written;
    if (operation === "mkdir") {
      const parents = data("create_parents");
      if (!legacy && parents !== undefined) fallback();
      // Validate the Location URL before mutating: after a successful
      // write, falling back would make Seahub repeat it.
      if (legacy) absolute(c, "/");
      if (reloaddir) await requireUntagged(repo, parent);
      result = await call<Written>(["true", "1"].includes((parents ?? "").toLowerCase()) ? "mkdir-parents" : "mkdir",
        user, { repo, path: p });
      if (reloaddir) return reload(c, user, repo, parent);
      if (legacy) {
        c.header("Location", absolute(c, `/api2/repos/${repo}/dir/?p=` + pyQuote(parent + "/" + result.name)));
        return reply(c, "success", 201);
      }
    } else if (operation === "rename") {
      const name = data("newname");
      if (!name || name === base(p)) fallback();
      result = await call<Written>("rename", user, { repo, path: p, name, kind: "dir" });
      if (legacy) return reply(c, "success");
    } else return fallback();
    // The write already happened; never fall back from here.
    if (!result.dirent) throw new WriteFailed();
    return reply(c, { type: "dir", repo_id: repo, parent_dir: parent, obj_name: result.name,
      obj_id: result.dirent!["obj-id"], mtime: isoTime(result.dirent!.mtime) });
  };
  app.post("/api2" + REPO + "dir/", dirPost(true));
  app.post("/api/v2.1" + REPO + "dir/", dirPost(false));

  // api2 FileView.post: rename, create, move and copy.
  app.post("/api2" + REPO + "file/", async c => {
    const { user } = await guard(c);
    const get = query(c, ["p", "reloaddir"]);
    const p = get("p") ?? "";
    const reloaddir = get("reloaddir")?.toLowerCase() === "true";
    const data = await form(c, false);
    const operation = (data("operation") ?? "").toLowerCase();
    const repo = c.req.param("repo");
    const parent = dirname(p);
    if (!p.startsWith("/") || p.endsWith("/")) fallback();
    if (operation === "rename") {
      const name = data("newname");
      if (!name || [...name].length > 255 || name === base(p)) fallback();
      absolute(c, "/"); // validate before mutating, see dirPost
      if (reloaddir) await requireUntagged(repo, parent);
      const result = await call<Written>("rename", user, { repo, path: p, name, kind: "file" });
      if (reloaddir) return reload(c, user, repo, parent);
      c.header("Location", absolute(c, `/api2/repos/${repo}/file/?p=`) + pyQuote(parent) + "/" + pyQuote(result.name));
      return reply(c, "success", 301);
    }
    if (operation === "create") {
      if (!base(p) || [...base(p)].length > 255) fallback();
      absolute(c, "/");
      if (reloaddir) await requireUntagged(repo, parent);
      const result = await call<Written>("create", user, { repo, path: p });
      if (reloaddir) return reload(c, user, repo, parent);
      // Seahub omits the separator here, so a subfolder path runs into the name.
      c.header("Location", absolute(c, `/api2/repos/${repo}/file/?p=`) + pyQuote(parent) + pyQuote(result.name));
      return reply(c, "success", 201);
    }
    if (operation === "move" || operation === "copy") {
      const dstRepo = data("dst_repo");
      let dst = data("dst_dir") ?? "";
      // Seahub crashes on copy with reloaddir, after copying.
      if (!dstRepo || !dst.startsWith("/") || (operation === "copy" && reloaddir)) return fallback();
      if (!dst.endsWith("/")) dst += "/";
      absolute(c, "/");
      const { name } = await call<Written>(operation, user, { repo, path: p, dstRepo, dst: dst.slice(0, -1) || "/" });
      if (reloaddir) return reload(c, user, dstRepo, dst);
      c.header("Location", absolute(c, `/api2/repos/${dstRepo}/file/?p=`) + pyQuote(dst) + pyQuote(name));
      return reply(c, { repo_id: dstRepo, parent_dir: dst, obj_name: name }, operation === "move" ? 301 : 200);
    }
    return fallback();
  });

  // v2.1 FileView.post: create and rename.
  app.post("/api/v2.1" + REPO + "file/", async c => {
    const { user } = await guard(c);
    const p = query(c, ["p"])("p") ?? "";
    if (!p.startsWith("/") || p.endsWith("/")) fallback();
    const data = await form(c, true);
    const operation = (data("operation") ?? "").toLowerCase();
    const name = operation === "rename" ? data("newname") : base(p);
    if (!["create", "rename"].includes(operation) || !name || [...name].length > 255) return fallback();
    // Seahub fills new Office files from a template and registers new SeaDoc and Excalidraw files.
    if (operation === "create" ? /\.(sdoc|exdraw|xlsx|pptx|docxf?)$/i.test(name) : name === base(p)) fallback();
    // Settled before the write: a unique name keeps its extension.
    const web = await readWeb();
    const flags = fileFlags(web, name);
    if (!web || !await sameConstance(sql, web)) return fallback();
    const repo = c.req.param("repo");
    const { name: created, dirent } = await call<Written>(operation, user, { repo, path: p, name, kind: "file" });
    if (!dirent) throw new WriteFailed();
    const [can_preview, can_edit] = flags[dirent.size > web.previewMax ? 1 : 0];
    return reply(c, { type: "file", repo_id: repo, parent_dir: dirname(p), obj_name: created, obj_id: dirent["obj-id"],
      size: dirent.size, mtime: isoTime(dirent.mtime), is_locked: false, can_preview, can_edit });
  });

  // ReposBatchDeleteItemView, ReposSyncBatchMoveItemView and ReposSyncBatchCopyItemView. The web app
  // uses the synchronous views inside one library only, so other libraries stay in Seahub.
  const batch = (op: "delete" | "move" | "copy") => async (c: Context) => {
    const { user } = await guard(c);
    query(c, []);
    if (!isJson(c)) fallback();
    const data = await c.req.json().catch(fallback);
    const [repo, dir, names, dst] = op === "delete" ? [data?.repo_id, data?.parent_dir, data?.dirents, "/"] :
      [data?.src_repo_id, data?.src_parent_dir, data?.src_dirents, data?.dst_parent_dir];
    if (![repo, dir, dst].every(v => typeof v === "string" && v) || (op !== "delete" && data.dst_repo_id !== repo) ||
        !Array.isArray(names) || !names.length || !names.every(n => typeof n === "string")) fallback();
    // Seahub also copies the images of a SeaDoc.
    if (op === "copy" && names.some((n: string) => /\.sdoc$/i.test(n))) fallback();
    const strip = (p: string) => p.replace(/(.)\/+$/, "$1");
    const result = await call<{ commit_id: string }>("batch", user, { op, repo, path: strip(dir), dst: strip(dst), names });
    return reply(c, op === "delete" ? { success: true, commit_id: result.commit_id } : { success: true });
  };
  app.delete("/api/v2.1/repos/batch-delete-item/", batch("delete"));
  app.post("/api/v2.1/repos/sync-batch-move-item/", batch("move"));
  app.post("/api/v2.1/repos/sync-batch-copy-item/", batch("copy"));

  // api2 and v2.1 DirView.delete and FileView.delete.
  const remove = (legacy: boolean, kind: "dir" | "file") => async (c: Context) => {
    const { user } = await guard(c);
    let p = query(c, ["p"])("p") ?? "";
    if (kind === "dir") p = legacy ? p.replace(/(.)\/$/, "$1") : p.replace(/(.)\/+$/, "$1");
    // SeaDoc and Excalidraw deletes also clean comments and UUID maps in Seahub.
    if (!p.startsWith("/") || p === "/" || /\.(sdoc|exdraw)$/i.test(p)) fallback();
    const result = await call<Written>("delete", user, { repo: c.req.param("repo"), path: p, kind });
    return reply(c, legacy ? "success" : { success: true, commit_id: result.commit_id });
  };
  app.delete("/api2" + REPO + "dir/", remove(true, "dir"));
  app.delete("/api2" + REPO + "file/", remove(true, "file"));
  app.delete("/api/v2.1" + REPO + "dir/", remove(false, "dir"));
  app.delete("/api/v2.1" + REPO + "file/", remove(false, "file"));

  reposRoutes(app, sql, { guard, reply, call });
  linkRoutes(app, sql, { guard, reply });
  sharesRoutes(app, sql, { guard, reply, call });
  zipRoutes(app, { guard, reply });
  clientWrites(app, sql, guard, call, reply);
  accountsRoutes(app, sql, { guard, reply, call });
  groupsRoutes(app, sql, { guard, reply, call });
  libraryRoutes(app, sql, { guard, reply, call });
  trashRoutes(app, sql, { guard, reply, call });
  adminRoutes(app, sql, { guard, reply, call });
  signinRoutes(app, sql, { guard, reply, call });
  userCallRoutes(app, sql, { guard, reply, call });
  app.get("*", c => next.fetch(c.req.raw));
  app.all("*", fallback);
  app.onError((err, c) => {
    if (err instanceof Fallback) return c.body(null, 418);
    if (!(err instanceof WriteFailed)) console.warn("native write unavailable", (err as { code?: string }).code ?? err.name);
    return c.json({ error_msg: "Internal Server Error" }, 500);
  });
  return app;
}
