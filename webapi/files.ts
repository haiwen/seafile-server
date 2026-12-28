import { Hono, type Context } from "hono";
import type { SQL } from "bun";
import { createHash, randomUUID } from "node:crypto";
import { avatar } from "./client";
import { authorNames, codePointCompare, rpc, type Settings } from "./native";
import { extension, fill } from "./public";
import { cookies, escapejs, maskCsrf, readWeb, sessionUser, setCsrf, viewport } from "./web";
import { absolute, dirname, Fallback, fallback, pyQuote, query, WriteFailed } from "./writes";

// Opening and downloading files with a web session: view_lib_file, view_raw_file and download_file.
// Go repeats Seahub's library checks as the user. Everything unusual returns 418, so Seahub answers.

// Written by export_files.py at Seahub startup.
export type Files = {
  ready: boolean; pages: Record<string, string>; types: Record<string, string | null>; tooBig: string;
  previewMax: number; custom: Record<string, boolean>; oneTime: boolean; zipRate: boolean;
};
type Entry = { name: string; dir: boolean };
type Info = {
  name: string; perm: "r" | "rw"; staff: boolean; repoAdmin: boolean; size: number; mtime: number; modifier: string;
  head: string; origin: string; real: string; text?: string; token?: string; entries?: Entry[];
};
type C = Context<{ Bindings: Bun.Server<unknown> }>;

const REPO = "[-0-9a-f]{36}";
const base = (p: string) => p.slice(p.lastIndexOf("/") + 1);
export const readFiles = () => Bun.file("/run/seafile-public/files.json").json().catch(fallback) as Promise<Files>;
// What Seahub's audit events record about a request.
export const origin = (c: Context) => ({ ip: (c.req.header("X-Forwarded-For") ?? "").split(",")[0], agent: c.req.header("User-Agent") ?? "" });

export function filesApp(sql: SQL) {
  const app = new Hono<{ Bindings: Bun.Server<unknown> }>();

  async function visitor(c: C) {
    const settings: Settings & { fileServerRoot?: string } = await Bun.file("/run/seafile-public/settings.json").json().catch(fallback);
    const site = await readFiles(), web = await readWeb();
    if (!web || !site.ready || !settings.nativeReads || !settings.fileServerRoot) return fallback();
    const session = await sessionUser(sql, c, web);
    if (!session) return fallback();
    c.header("X-Seafile-Backend", "hono");
    c.header("Content-Language", "en");
    return { user: session.user, mobile: session.mobile, web, site, settings, root: settings.fileServerRoot };
  }

  function redirect(c: C, url: string) {
    c.header("Vary", "Accept-Language, Cookie");
    c.header("Location", url);
    return c.body("", 302, { "Content-Type": "text/html; charset=utf-8" });
  }

  // normalize_file_path. Go refuses anything path.Clean would change.
  function filePath(raw: string) {
    try { return "/" + decodeURIComponent(raw).replace(/^\/+|\/+$/g, ""); } catch { return fallback(); }
  }

  // Not a route: "*" does not match a name with a line separator, U+2028.
  app.notFound(async c => {
    // Allow slow requests to finish before Bun closes the connection.
    c.env.timeout(c.req.raw, 60);
    if (c.req.method !== "GET") return fallback();
    const url = new URL(c.req.url).pathname;
    // InternalCheckFileOperationAccess for the file server's /repos/{id}/files/. nginx does not route this
    // path and adds X-Forwarded-For to everything it proxies.
    if (url === "/session") {
      if (c.req.header("X-Forwarded-For")) return fallback();
      return c.json({ User: (await visitor(c)).user });
    }
    let match = new RegExp(`^/lib/(${REPO})/file(/.+)$`).exec(url);
    if (match) return open(c, match[1], filePath(match[2]));
    match = new RegExp(`^/repo/(${REPO})/raw/(.+)$`).exec(url);
    if (match) {
      const { user, site, root } = await visitor(c);
      query(c, []);
      const path = filePath(match[2]);
      const { token } = await rpc<{ token: string }>("file-token", user, {
        repo: match[1], path, kind: "repo-raw", onetime: site.oneTime, audit: path, ...origin(c) });
      return redirect(c, `${root}/files/${token}/${pyQuote(base(path))}`);
    }
    match = new RegExp(`^/repo/(${REPO})/([0-9a-f]{40})/download/$`).exec(url);
    if (match) {
      const { user, root } = await visitor(c);
      const path = query(c, ["p"])("p");
      if (!path) return fallback();
      const { token } = await rpc<{ token: string }>("file-token", user, {
        repo: match[1], obj: match[2], kind: "history", onetime: false, audit: path, ...origin(c) });
      return redirect(c, `${root}/files/${token}/${pyQuote(base(path.replace(/\/+$/, "")))}`);
    }
    return fallback();
  });

  // view_lib_file
  async function open(c: C, repo: string, path: string) {
    const v = await visitor(c);
    const { user, web, site, root } = v;
    const get = query(c, ["dl", "raw", "mode", "file_enc"]);
    const name = base(path), ext = extension(name);
    const type = Object.hasOwn(site.types, ext) ? site.types[ext] : "Unknown";
    const direct = get("dl") === "1" ? "dl" : get("raw") === "1" ? "raw" : null;
    const permanent = `${root}/repos/${repo}/files/${pyQuote(path.slice(1))}/?op=download`;
    if (direct) {
      if (type === "SDoc") return fallback(); // Seahub redirects to its export.
      const { token } = await rpc<{ token: string }>("file-token", user, {
        repo, path, kind: direct, onetime: site.oneTime, audit: path, ...origin(c) });
      return redirect(c, direct === "dl" ? permanent : `${root}/files/${token}/${pyQuote(name)}`);
    }

    const mode = ["edit", "viewer", "plain"].find(m => m === get("mode")) ?? "viewer";
    const kind = type === "Markdown" && mode === "plain" ? "Plain" : type;
    const html = kind && Object.hasOwn(site.pages, kind) ? site.pages[kind] : fallback();
    // Python knows more encodings, and Seahub leaves values for scripts out of the page.
    if (!["auto", "utf-8"].includes(get("file_enc") ?? "auto") || v.mobile || c.req.header("X-Requested-With")) return fallback();
    const csrf = cookies(c.req.header("Cookie") ?? "").get(web.csrfCookie);
    if (!csrf || !/^[A-Za-z0-9]{32}$/.test(csrf)) return fallback();
    const protocol = absolute(c, "").split(":")[0], domain = c.req.header("Host")!;
    if (!web.csrf || !/^[\w.-]+(:\d+)?$/.test(domain)) return fallback(); // custom ALLOWED_HOSTS or forwarded-host settings

    // The size decides between the preview and an error page.
    const read = (args: object) => rpc<Info>("file-page", user, { repo, path, ...args }).catch(fallback);
    let info = await read({});
    if (!Number.isSafeInteger(info.size) || info.size < 0 || !Number.isInteger(info.mtime) || !info.modifier) return fallback();
    const err = ["Unknown", "Document", "SpreadSheet"].includes(kind!) ? "File preview unsupported" :
      (kind === "Image" || kind === "Text") && info.size > site.previewMax ? site.tooBig : "";
    if (!err && ["Image", "SVG", "Audio", "Text"].includes(kind!)) {
      info = await read(kind === "Text" ? { kind: "text" } : { kind: "raw", siblings: kind === "Image", onetime: kind !== "Audio" });
    }
    const images = (info.entries ?? []).filter(e => !e.dir && site.types[extension(e.name)] === "Image")
      .map(e => e.name).sort((a, b) => codePointCompare(a.toLowerCase(), b.toLowerCase()));
    const index = images.indexOf(name), parent = dirname(path);
    if (images.length > 1 && index < 0) return fallback();
    const near = (i: number) => images.length > 1 && images[i] !== undefined ?
      `'${escapejs((parent === "/" ? "" : parent) + "/" + images[i])}'` : "false";

    const folder = dirname(info.real), md5 = createHash("md5").update(info.origin + folder).digest("hex");
    const [row] = await sql`
      SELECT p.nickname, p.contact_email,
        (SELECT COUNT(*) FROM base_userstarredfiles WHERE email=${user} AND repo_id=${repo} AND path IN (${path}, ${path + "/"})) AS stars,
        EXISTS(SELECT 1 FROM share_extrasharepermission WHERE repo_id=${repo} AND share_to=${user})
          OR EXISTS(SELECT 1 FROM share_extragroupssharepermission WHERE repo_id=${repo}) AS admins,
        EXISTS(SELECT 1 FROM notifications_notification WHERE \`primary\`=1) AS note
      FROM (SELECT ${user} AS email) u LEFT JOIN profile_profile p ON p.user=u.email LIMIT 2`;
    // Seahub deletes duplicate stars. Share administrators may have additional rights.
    if (Number(row.stars) > 1 || Number(row.note) || (!info.repoAdmin && Number(row.admins))) return fallback();
    const uuids = await sql`SELECT uuid FROM tags_fileuuidmap
      WHERE repo_id_parent_path_md5=${md5} AND filename=${base(info.real)} AND NOT is_dir`;
    // An uploaded logo changes the page without a restart.
    const files = Object.keys(site.custom);
    const exist = await rpc<boolean[]>("files", user, { files }).catch(fallback);
    const photo = await avatar(sql, v.settings, user, user, v.settings.avatars?.size ?? 0);
    if (files.some((file, i) => exist[i] !== site.custom[file]) || !photo) return fallback();

    const id: string = uuids[0]?.uuid ?? randomUUID().replaceAll("-", "");
    if (!/^[0-9a-f]{32}$/.test(id)) return fallback();
    const contact = row.contact_email || user;
    const page = fill(html, {
      csrf: maskCsrf(csrf), viewport: viewport(c.req.header("User-Agent"), c.req.header("Accept")),
      staff: String(info.staff), starred: String(Number(row.stars) === 1), repoadmin: String(info.repoAdmin),
      canedit: String(!err && kind === "Text" && info.perm === "rw"),
      username: user, contact, nick: row.nickname?.trim() || contact.split("@")[0], avatar: photo.url,
      repo, reponame: info.name, head: info.head, quoted: pyQuote(path), path, parent, name, perm: info.perm, ext, err, mode,
      modifier: info.modifier, editor: (await authorNames(sql, [info.modifier]))(info.modifier).name, modified: String(info.mtime),
      uuid: id.replace(/^(.{8})(.{4})(.{4})(.{4})/, "$1-$2-$3-$4-"), download: permanent,
      raw: info.token ? `${root}/files/${info.token}/${pyQuote(name)}` : ["PDF", "Video", "Markdown", "Plain"].includes(kind!) ? permanent : "",
      prev: near(index - 1), next: near(index + 1), enc: err ? "" : get("file_enc") ?? "auto", content: info.text ?? "",
      protocol, domain,
    });
    // The page is complete. From here a failure must not make Seahub repeat the visit.
    if (!uuids.length) {
      await sql`INSERT INTO tags_fileuuidmap (uuid, repo_id, repo_id_parent_path_md5, parent_path, filename, is_dir)
        VALUES (${id}, ${info.origin}, ${md5}, ${folder}, ${base(info.real)}, 0)`.catch(() => { throw new WriteFailed(); });
    }
    if (!err && ["Image", "SVG", "Audio", "Text"].includes(kind!)) {
      // Like Seahub, serve the page even if an event is lost. It reads text through the file server, which counts the traffic.
      await rpc("file-opened", user, { repo, path, audit: path, bytes: kind === "Text" ? info.size : 0, ...origin(c) })
        .catch(() => console.warn("audit event lost"));
    }
    if (html.includes("{{csrf}}")) setCsrf(c, web, csrf);
    c.header("Vary", html.includes("{{csrf}}") ? "Cookie, Accept-Language" : "Accept-Language, Cookie");
    return c.body(page, 200, { "Content-Type": "text/html; charset=utf-8" });
  }

  app.onError((err, c) => {
    // Never the message: it can hold a path.
    if (err instanceof Fallback) return new Response(null, { status: 418 });
    if (!(err instanceof WriteFailed)) console.warn("file view unavailable", (err as { code?: string }).code ?? err.name);
    return c.text("Internal Server Error", 500);
  });
  return app;
}
