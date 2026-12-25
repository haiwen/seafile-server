import { Hono, type Context } from "hono";
import type { SQL } from "bun";
import { createHash, createHmac } from "node:crypto";
import { anonThrottled, throttle } from "./auth";
import { avatar } from "./client";
import { decodePassword } from "./links";
import { authorNames, codePointCompare, folderTags, rpc, type Settings } from "./native";
import { rememberInSession } from "./session";
import { ccnet, cookies, csrfAllows, englishOnly, escapejs, maskCsrf, newCsrf, readSession, readWeb, sameConstance, sessionUser, setCsrf, viewport, type Web } from "./web";
import { absolute, Fallback, fallback, isoTime, pyQuote, query, WriteFailed } from "./writes";
import { publicWriteRoutes } from "./public_writes";
import { publicZipRoutes } from "./zip";

// Visitors of share and upload links, logged in or not. Go repeats Seahub's library checks as the
// link's owner. Email verification codes, denials and anything unusual return 418, so Seahub answers.

// Written by export_public.py at Seahub startup.
type Public = {
  ready: boolean; pages: Record<string, string>; crumb: string; icons: Record<string, string>;
  kinds: Record<string, { type: string; page: boolean; err: [string, string] | null }>;
  maxUpload: number; previewMax: number; custom: Record<string, boolean>;
  thumbnailSizes: { list: number; grid: number }; thumbnailTypes: string[];
  who: [anonymous: string, member: string][]; loginUrl: string;
};
type Row = { username: string; repo_id: string; path: string; s_type: string; permission: string;
  password: string | null; user_scope: string; authed_details: string };
export type Link = Row & {
  denied: boolean; // The scope wants another user.
  key: [name: string, version: string] | null; // What a session holds once the password was entered.
  locked: boolean;
};
export type Visitor = {
  web: Web; site: Public; settings: Settings & { fileServerRoot?: string }; root: string; csrf: string;
  user: string; key: string | null; session: Record<string, unknown>;
};
type C = Context<{ Bindings: Bun.Server<unknown> }>;
type Entry = { name: string; id: string; size: number; mtime: number; dir: boolean };
type Info = { name: string; head: string; max: number; size: number; mtime?: number; token: string; entries: Entry[]; text?: string };

const TOKEN = ":token{[a-f0-9]+}", METHODS = ["GET", "POST"];
const strip = (p: string) => p.replace(/^\/+|\/+$/g, "");
const folder = (p: string) => strip(p) ? "/" + strip(p) + "/" : "/"; // normalize_dir_path
const base = (p: string) => p.slice(p.lastIndexOf("/") + 1);
const join = (a: string, b: string) => a.endsWith("/") ? a + b : a + "/" + b; // posixpath.join, b relative

// django.utils.html.escape
export const escapeHtml = (s: string) => s.replace(/[&<>"']/g, ch =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;" })[ch]!);

// One pass, so a file named "{{j_token}}" is not expanded again.
export function fill(page: string, values: Record<string, string>) {
  return page.replace(/\{\{(?:([hj])_)?([a-z]+)\}\}/g, (_, kind, key) => {
    if (!Object.hasOwn(values, key)) throw new Error("unknown placeholder");
    return kind === "h" ? escapeHtml(values[key]) : kind === "j" ? escapejs(values[key]) : values[key];
  });
}

// os.path.splitext(name)[1][1:].lower()
export function extension(name: string) {
  const dot = name.lastIndexOf(".");
  return dot > 0 && /[^.]/.test(name.slice(0, dot)) ? name.slice(dot + 1).toLowerCase() : "";
}

const kindOf = (site: Public, ext: string) => site.kinds[Object.hasOwn(site.kinds, ext) ? ext : ""];

// gen_path_link
export function crumbs(unit: string, path: string, root: string) {
  const names = path.slice(1).split("/");
  return [[root, "/"], ...names.map((name, i) => [name, "/" + names.slice(0, i + 1).join("/")])]
    .map(([crumb, crumbpath]) => fill(unit, { crumb, crumbpath })).join("");
}

// FILE_TYPE_FOR_NEW_FILE_LINK: their viewers load the file from its permanent address.
const served = (type: string) => ["PDF", "Video", "Markdown"].includes(type);

// get_share_link_password_version: a session unlocks a link only until its password changes.
export function passwordVersion(password: string, secret: string) {
  const key = createHash("sha256").update("share-link-password" + secret).digest();
  return createHmac("sha256", key).update(password).digest("hex");
}

// check_share_link_user_access and check_share_link_access_by_scope, where both agree.
export function inScope(row: Pick<Row, "username" | "user_scope" | "authed_details">, user: string, email?: unknown) {
  if (row.user_scope === "all_users" || (user && user === row.username)) return true;
  let known: { authed_users?: unknown; authed_emails?: unknown } | null = null;
  try { known = JSON.parse(row.authed_details); } catch { /* nobody */ }
  const [list, name] = row.user_scope === "specific_users" ? [known?.authed_users, user] :
    row.user_scope === "specific_emails" ? [known?.authed_emails, email] : [];
  return Array.isArray(list) && typeof name === "string" && name !== "" && list.includes(name);
}

const userThrottled = throttle(3000);

export function publicApp(sql: SQL) {
  const app = new Hono<{ Bindings: Bun.Server<unknown> }>();

  // What every visit needs: exported settings that still hold and a session that is absent or understood.
  async function visitor(c: C, ajax = false): Promise<Visitor> {
    const read = (name: string) => Bun.file(`/run/seafile-public/${name}.json`).json().catch(fallback);
    const [web, site, settings]: [Web | null, Public, Settings & { fileServerRoot?: string }] =
      await Promise.all([readWeb(), read("public"), read("settings")]);
    const cookie = c.req.header("Cookie") ?? "";
    // web.csrf is null for custom ALLOWED_HOSTS or forwarded-host settings.
    if (!web?.ready || !web.csrf || !site.ready || !settings.nativeReads || !settings.fileServerRoot ||
        c.req.header("Authorization") || (!ajax && c.req.header("X-Requested-With")) || !englishOnly(c, web)) return fallback();
    const known = cookies(cookie).get(web.csrfCookie);
    if (known !== undefined && !/^[A-Za-z0-9]{32}$/.test(known)) return fallback();
    let user = "", key: string | null = null, session: Record<string, unknown> = {};
    if (cookie.includes(web.sessionCookie)) {
      const login = await sessionUser(sql, c, web);
      if (login) {
        ({ user, key, session } = login);
        // A visitor verified by email is recorded under that address, and pending messages are shown.
        if (session.anonymous_email !== undefined || session._messages !== undefined) return fallback();
        await rpc("ping", user);
      } else {
        ({ key, session } = await readSession(sql, c, web) ?? fallback());
        if (Object.keys(session).some(k => !/^(visited_u?fs|link_authed_email)_[a-f0-9]+$/.test(k))) return fallback();
      }
    }
    if (!await sameConstance(sql, web)) return fallback();
    c.header("X-Seafile-Backend", "hono");
    return { web, site, settings, root: settings.fileServerRoot, csrf: known ?? newCsrf(), user, key, session };
  }

  // Read on every request: a deleted, expired or newly protected link must stop working at once.
  async function find(v: Visitor, token: string, type: "d" | "f" | "u" | "thumbnail"): Promise<Link> {
    const rows: Row[] = type === "u" ? await sql`
        SELECT username, repo_id, path, 'u' AS s_type, '' AS permission, password, 'all_users' AS user_scope, '' AS authed_details
        FROM share_uploadlinkshare WHERE token=${token} AND (expire_date IS NULL OR expire_date >= UTC_TIMESTAMP(6))
          AND NOT EXISTS (SELECT 1 FROM share_fileshare WHERE token=${token})` : await sql`
        SELECT username, repo_id, path, s_type, permission, password, user_scope, authed_details FROM share_fileshare
        WHERE token=${token} AND (expire_date IS NULL OR expire_date >= UTC_TIMESTAMP(6))
          AND permission IN ('view_download', 'view_only', 'view_download_upload')
          AND NOT EXISTS (SELECT 1 FROM share_uploadlinkshare WHERE token=${token})`;
    if (rows.length !== 1) return fallback();
    const [row] = rows, kind = row.s_type;
    if (type === "thumbnail" ? kind !== "d" && kind !== "f" : kind !== type) return fallback();
    // Older links hold a hash that only Django can check.
    if (row.password !== null && !row.password.startsWith("aes$")) return fallback();
    const key: Link["key"] = row.password === null ? null :
      [`visited_${type === "u" ? "u" : ""}fs_${token}`, passwordVersion(row.password, v.web.secret)];
    return { ...row, key, locked: key !== null && v.session[key[0]] !== key[1],
      denied: !inScope(row, v.user, v.session["link_authed_email_" + token]) };
  }

  // A link this visitor may use.
  async function link(v: Visitor, token: string, type: "d" | "f" | "u" | "thumbnail") {
    const share = await find(v, token, type);
    return share.denied || share.locked ? fallback() : share;
  }

  // The gate of a page: the link, or the login or password page. After a correct password the link still
  // says locked, so that commit() remembers it.
  async function enter(c: C, v: Visitor, token: string, type: "d" | "f" | "u", action: string): Promise<Link | Response> {
    let password: string | null | undefined;
    if (c.req.method === "POST") {
      if (!/^application\/x-www-form-urlencoded$/i.test(c.req.header("Content-Type") ?? "") ||
          !/^\d{1,4}$/.test(c.req.header("Content-Length") ?? "")) return fallback();
      const form = new URLSearchParams(await c.req.text());
      if (new Set(form.keys()).size !== form.size || !csrfAllows(v.web, absolute(c, ""), name => c.req.header(name),
        form.get("csrfmiddlewaretoken") ?? undefined, v.key === null)) return fallback();
      password = form.get("password");
    }
    const share = await find(v, token, type);
    if (share.denied) {
      const { pathname, search } = new URL(c.req.url), next = pathname + search;
      if (v.user || share.user_scope !== "specific_users" || !/^[\w\/?=&.~-]*$/.test(next)) return fallback();
      if (type === "f") setCsrf(c, v.web, v.csrf); // ensure_csrf_cookie
      c.header("Vary", type === "f" ? "Cookie, Accept-Language" : "Accept-Language, Cookie");
      return redirect(c, `${v.site.loginUrl}?next=${pyQuote(next)}`);
    }
    if (!share.locked) return share;
    if (password && password === decodePassword(share.password, v.web.secret)) return share;
    // Pending messages are part of this page, and so is the administrator's notice.
    if (cookies(c.req.header("Cookie") ?? "").has("messages") || (v.user && await noticed())) return fallback();
    const err = password === undefined ? "" : password ? "Please enter a correct password." : "Password can't be empty";
    return page(c, v, await render(c, v, share, v.user ? "member" : "anonymous", {
      action, error: err && `\n    <p class="error">${escapeHtml(err)}</p>\n    ` }));
  }
  const noticed = async () => (await sql`SELECT 1 FROM notifications_notification WHERE \`primary\`=1 LIMIT 1`).length > 0;

  const open = (share: Link, kind: "page" | "list" | "file", args: object = {}) => rpc<Info>("public", share.username, {
    repo: share.repo_id, link: "/" + strip(share.path), path: "/", kind, ...args });

  // The first change of a visit, after every check: count it and remember an entered password. A failed
  // update may have counted, so it is never retried.
  async function commit(c: C, v: Visitor, share: Link, token: string, counted: boolean) {
    const policy = share.locked ? v.web.session ?? fallback() : null;
    if (!counted && !policy) return;
    const table = share.s_type === "u" ? "share_uploadlinkshare" : "share_fileshare";
    const cookie = await sql.begin(async tx => {
      if (counted && !(await tx`UPDATE ${tx(table)} SET view_cnt=view_cnt+1 WHERE token=${token}`).affectedRows) fallback();
      return policy && rememberInSession(tx, v.web, policy, v.key, ...share.key!);
    }).catch(err => { throw err instanceof Fallback ? err : new WriteFailed(); });
    if (cookie) c.header("Set-Cookie", cookie, { append: true });
  }

  // Like Seahub, serve the visitor even if the event is lost.
  const audit = (c: Context, v: Visitor, share: Link, path: string, bytes = 0) => rpc("public-audit", share.username, {
    repo: share.repo_id, path, bytes, visitor: v.user, ip: (c.req.header("X-Forwarded-For") ?? "").split(",")[0],
    agent: c.req.header("User-Agent") ?? "" }).catch(() => console.warn("audit event lost"));

  // Everything that can fail comes before the caller counts the visit.
  async function render(c: Context, v: Visitor, share: Link, name: string, values: Record<string, string>) {
    // An uploaded logo changes the page without a restart.
    const files = Object.keys(v.site.custom);
    const exist = await rpc<boolean[]>("files", share.username, { files });
    if (files.some((file, i) => exist[i] !== v.site.custom[file])) return fallback();
    const author = await authorNames(sql, v.user ? [share.username, v.user] : [share.username]);
    const owner = author(share.username).name;
    const lines = v.site.pages[name].replace(/\{\{who(\d+)\}\}/g, (_, i) => v.site.who[i][v.user ? 1 : 0]);
    if (v.user && name !== "member") {
      const [account] = await sql`SELECT is_staff FROM ${sql(ccnet)}.EmailUser WHERE email=${v.user}`;
      const photo = await avatar(sql, v.settings, v.user, v.user, v.settings.avatars?.size ?? 0);
      if (!account || !photo || await noticed()) return fallback();
      const { name: nick, contact } = author(v.user);
      Object.assign(values, { visitor: v.user, nick, contact, photo: photo.url, staff: String(Number(account.is_staff) === 1) });
    }
    return fill(lines, { ...values, owner, repo: share.repo_id, token: c.req.param("token")!,
      url: new URL(c.req.url).pathname, csrf: maskCsrf(v.csrf), viewport: viewport(c.req.header("User-Agent"), c.req.header("Accept")) });
  }

  function page(c: Context, v: Visitor, html: string) {
    setCsrf(c, v.web, v.csrf);
    c.header("Vary", "Cookie, Accept-Language");
    c.header("Content-Language", "en");
    return c.body(html, 200, { "Content-Type": "text/html; charset=utf-8" });
  }

  function redirect(c: Context, url: string) {
    c.header("Location", url);
    c.header("Content-Language", "en");
    return c.body("", 302, { "Content-Type": "text/html; charset=utf-8" });
  }

  function reply(c: Context, body: unknown) {
    c.header("Vary", "Accept-Language, Cookie");
    if (!c.res.headers.has("Allow")) c.header("Allow", "GET, HEAD, OPTIONS");
    c.header("Content-Language", "en");
    return c.json(body);
  }

  // DRF throttles before the view runs.
  async function api(c: C, limit = userThrottled) {
    if (!["*/*", "application/json", "application/json, text/plain, */*"].includes(c.req.header("Accept") || "*/*")) fallback();
    const v = await visitor(c);
    const ident = c.req.header("X-Forwarded-For")?.replace(/\s/g, "");
    if (!ident) return fallback();
    // SessionAuthentication: a write by a logged-in user needs the CSRF token.
    if (v.user && c.req.method !== "GET" && !csrfAllows(v.web, absolute(c, ""), name => c.req.header(name))) return fallback();
    // AnonRateThrottle skips users, the others count each user once.
    return { ...v, limited: v.user && limit === anonThrottled ? null : limit(c, v.user || ident) };
  }

  app.use("*", async (c, next) => {
    // Allow slow requests to finish before Bun closes the connection.
    c.env.timeout(c.req.raw, 60);
    await next();
  });

  publicWriteRoutes(app, sql, { visitor, api, link, reply });
  // share_link_thumbnail_get never counts a visit or mints a download token.
  app.get("/thumbnail/*", async c => {
    const v = await visitor(c);
    if (!v.web.cachedThumbnails || c.req.method !== "GET" ||
        ["Range", "If-Range", "If-Match", "If-None-Match", "If-Unmodified-Since"]
          .some(h => c.req.header(h) !== undefined)) return fallback();
    const match = /^\/thumbnail\/([a-f0-9]+)\/([1-9]\d{0,3})\/([^/].*)$/.exec(new URL(c.req.url).pathname);
    // Seahub resolves 36-character strings as library IDs before matching tokens.
    if (!match || match[1].length === 36) return fallback();
    const [, token, size, raw] = match;
    let file: string;
    try { file = decodeURIComponent(raw); } catch { return fallback(); }
    const since = c.req.header("If-Modified-Since");
    if (since && new Date(since).toUTCString() !== since) return fallback();
    const share = await link(v, token, "thumbnail");
    // For a file link Seahub ignores the trailing path and always reads that file.
    const { data, mtime } = await rpc<{ data: string; mtime: number }>("public", share.username, {
      repo: share.repo_id, link: "/" + strip(share.path), path: share.s_type === "d" ? "/" + file : "/",
      kind: "thumbnail", size: Number(size),
    }, 25_000);
    c.header("Vary", "Accept-Language, Cookie");
    c.header("Content-Language", "en");
    if (mtime) c.header("Last-Modified", new Date(mtime * 1000).toUTCString()); // none for a new thumbnail
    if (since && mtime && Date.parse(since) >= mtime * 1000) return c.body(null, 304);
    return c.body(Buffer.from(data, "base64"), 200, { "Content-Type": "image/jpeg" });
  });

  // view_shared_dir
  app.on(METHODS, `/d/${TOKEN}/`, async c => {
    const v = await visitor(c);
    const get = query(c, ["p", "mode"]);
    const token = c.req.param("token");
    const share = await enter(c, v, token, "d", `/d/${token}/`);
    if (share instanceof Response) return share;
    const path = folder(get("p") ?? "/");
    const mode = (get("mode") ?? "list") === "list" ? "list" : "grid";
    const info = await open(share, "page", { path: "/" + strip(path) });
    if (info.max !== v.site.maxUpload) return fallback();
    const real = folder(join(folder(share.path), strip(path)));
    const html = await render(c, v, share, "folder", {
      name: share.path === "/" ? info.name : base(real.slice(0, -1)), real, path, mode, thumb: String(v.site.thumbnailSizes[mode]),
      candownload: String(share.permission !== "view_only"), canupload: String(share.permission === "view_download_upload") });
    await commit(c, v, share, token, path === "/");
    return page(c, v, html);
  });

  // view_shared_upload_link
  app.on(METHODS, `/u/d/${TOKEN}/`, async c => {
    const v = await visitor(c);
    query(c, []);
    const token = c.req.param("token");
    const share = await enter(c, v, token, "u", `/u/d/${token}/`);
    if (share instanceof Response) return share;
    const info = await open(share, "page", { token: "upload-link" });
    const photo = await avatar(sql, v.settings, share.username, share.username, v.settings.avatars?.size ?? 0);
    if (info.max !== v.site.maxUpload || !photo) return fallback();
    const html = await render(c, v, share, "upload", {
      name: share.path === "/" ? info.name : base(share.path.slice(0, -1)), path: share.path, avatar: photo.url });
    await commit(c, v, share, token, true);
    return page(c, v, html);
  });

  // view_shared_file and view_file_via_shared_dir.
  const file = (type: "f" | "d") => async (c: C) => {
    const v = await visitor(c);
    const get = query(c, type === "d" ? ["p", "dl", "raw"] : ["dl", "raw"]);
    const token = c.req.param("token")!;
    const inside = type === "d", asked = "/" + strip(get("p") ?? "");
    if (inside && asked === "/") return fallback();
    const share = await enter(c, v, token, type, inside ? `/d/${token}/files/?p=${asked}` : `/f/${token}/${get("dl") === "1" ? "?dl=1" : ""}`);
    if (share instanceof Response) return share;
    const path = inside ? asked : "/" + strip(share.path);
    if (path === "/") return fallback();
    const real = inside ? join(folder(share.path), path.slice(1)) : path;
    const name = base(path), ext = extension(name);
    const kind = kindOf(v.site, ext);
    const permanentView = served(kind.type);
    const can = share.permission !== "view_only";
    const direct = get("dl") === "1" ? "dl" : get("raw") === "1" ? "raw" : null;
    // Django writes the extension unescaped by escapejs, so an odd one can break the script.
    if (direct ? !can : !kind.page || !/^[\w+~-]*$/.test(ext)) return fallback();
    const siblings = !direct && inside && kind.type === "Image", textual = !direct && ["Text", "Markdown"].includes(kind.type);
    const info = await open(share, "file", {
      path: inside ? path : "/", siblings, text: textual ? v.site.previewMax : 0, token: inside && direct === "dl" ? "download-link" : "view" });
    const temporary = `${v.root}/files/${info.token}/${pyQuote(name)}`, permanent = `${v.root}/f/${token}/`;

    if (direct) {
      await commit(c, v, share, token, !inside);
      if (!inside) setCsrf(c, v.web, v.csrf); // ensure_csrf_cookie
      if (inside || direct === "raw" || !permanentView) await audit(c, v, share, real);
      c.header("Vary", inside ? "Accept-Language, Cookie" : "Cookie, Accept-Language");
      return redirect(c, direct === "dl" && !inside ? permanent : temporary);
    }

    if (!Number.isSafeInteger(info.size) || info.size < 0) return fallback();
    const err = kind.err![info.size > v.site.previewMax ? 1 : 0];
    if (textual && !err && info.text === undefined) return fallback();
    const images = siblings && !err ? info.entries.filter(e => !e.dir && v.site.kinds[extension(e.name)]?.type === "Image")
      .map(e => e.name).sort((a, b) => codePointCompare(a.toLowerCase(), b.toLowerCase())) : [];
    const index = images.indexOf(name);
    if (images.length > 1 && index < 0) return fallback();
    const parent = path.slice(0, path.lastIndexOf("/") + 1);
    const near = (i: number) => images[i] === undefined ? "" : parent + images[i];
    const hidden = !!err && !can;
    const dot = name.lastIndexOf(".");
    const icon = dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
    const html = await render(c, v, share, `${kind.type} ${can} ${inside}`.toLowerCase(), {
      path, name, ext, err, content: info.text ?? "", size: String(info.size), head: info.head, modified: info.mtime === undefined ? "" : isoTime(info.mtime),
      raw: hidden ? "" : permanentView && !inside ? permanent : temporary, download: hidden ? "" : permanent,
      icon: "256/" + v.site.icons[Object.hasOwn(v.site.icons, icon) ? icon : "default"],
      prev: near(index - 1), next: near(index + 1),
      crumbs: crumbs(v.site.crumb, path, share.path === "/" ? info.name : base(share.path.slice(0, -1))) });
    await commit(c, v, share, token, !inside);
    // Seahub reads text through the file server, which counts that without a user.
    if (!err && (inside || !permanentView || textual)) {
      await audit(c, v, share, inside || !permanentView ? real : "", textual ? info.size : 0);
    }
    return page(c, v, html);
  };
  app.on(METHODS, `/f/${TOKEN}/`, file("f"));
  app.on(METHODS, `/d/${TOKEN}/files/`, file("d"));

  const API = "/api/v2.1/";
  // ShareLinkDirents
  app.get(`${API}share-links/${TOKEN}/dirents/`, async c => {
    const { limited, ...v } = await api(c), { site, settings } = v;
    if (limited) return limited;
    const get = query(c, ["path", "thumbnail_size"]);
    const token = c.req.param("token");
    const size = get("thumbnail_size") ?? String(site.thumbnailSizes.list);
    const asked = get("path") ?? "/";
    if (!/^[1-9]\d{0,4}$/.test(size) || !asked) return fallback();
    const share = await link(v, token, "d");
    const { entries } = await open(share, "list", { path: "/" + strip(asked) });
    const real = folder(join(folder(share.path), strip(asked)));
    if (entries.some(e => !Number.isInteger(e.mtime) || e.mtime < 0 || e.mtime > 2147483647)) return fallback();
    const tags = await folderTags(sql, share.repo_id, real.slice(0, -1) || "/");
    const images = entries.filter(e => !e.dir && site.thumbnailTypes.includes(site.kinds[extension(e.name)]?.type));
    const dir = settings.thumbnails.replace(/[^/]+$/, size);
    const exist = images.length ? await rpc<boolean[]>("files", share.username, { files: images.map(e => `${dir}/${e.id}`) }) : [];
    const thumbnails = new Set(images.filter((_, i) => exist[i]));
    return reply(c, { dirent_list: entries.map(e => {
      const path = join(asked, e.name), common = { size: e.size, last_modified: isoTime(e.mtime), is_dir: e.dir };
      if (e.dir) return { ...common, folder_path: folder(path), folder_name: e.name };
      return { ...common, file_path: "/" + strip(path), file_name: e.name,
        ...(thumbnails.has(e) ? { encoded_thumbnail_src: pyQuote(`thumbnail/${token}/${size}/${path.replace(/^\/+/, "")}`) } : {}),
        ...(tags.has(e.name) ? { file_tags: tags.get(e.name) } : {}) };
    }), dir_path: real });
  });

  // ShareLinkRepoTags, which every folder page asks for. Libraries that use tags stay in Seahub.
  app.get(`${API}share-links/${TOKEN}/repo-tags/`, async c => {
    const { limited, ...v } = await api(c);
    if (limited) return limited;
    query(c, []);
    const share = await link(v, c.req.param("token"), "d");
    await open(share, "page");
    const used = await sql`SELECT 1 FROM repo_tags_repotags t JOIN file_tags_filetags f ON f.repo_tag_id=t.id
      WHERE t.repo_id=${share.repo_id} LIMIT 1`;
    return used.length ? fallback() : reply(c, { repo_tags: [] });
  });

  // ShareLinkUpload and UploadLinkUpload: the file server address for one folder.
  app.get(`${API}share-links/${TOKEN}/upload/`, async c => {
    const { limited, ...v } = await api(c);
    if (limited) return limited;
    const asked = query(c, ["path"])("path") ?? "/";
    const share = await link(v, c.req.param("token"), "d");
    if (share.permission !== "view_download_upload") return fallback();
    const { token } = await open(share, "page", { path: "/" + strip(asked), token: "upload-link" });
    return reply(c, { upload_link: `${v.root}/upload-api/${token}` });
  });
  app.get(`${API}upload-links/${TOKEN}/upload/`, async c => {
    const { limited, ...v } = await api(c, anonThrottled);
    if (limited) return limited;
    query(c, []);
    const { token } = await open(await link(v, c.req.param("token"), "u"), "page", { token: "upload-link" });
    return reply(c, { upload_link: `${v.root}/upload-api/${token}` });
  });

  // InternalCheckShareLinkAccess for the file server's /f/{token}/. nginx does not route this path and
  // adds X-Forwarded-For to everything it proxies.
  app.get(`/link/${TOKEN}`, async c => {
    if (c.req.header("X-Forwarded-For")) return fallback();
    const v = await visitor(c), { site } = v;
    if (userThrottled(c, v.user || "127.0.0.1")) return fallback();
    const share = await link(v, c.req.param("token"), "f");
    if (share.permission === "view_only" && !served(kindOf(site, extension(base(share.path))).type)) return fallback();
    return c.json({ User: share.username, Repo: share.repo_id, Path: "/" + strip(share.path), Visitor: v.user });
  });

  publicZipRoutes(app, { api, link, reply });
  app.all("*", fallback);
  app.notFound(fallback); // "*" does not match a name with a line separator, U+2028.
  app.onError((err, c) => {
    // Never the message: it can hold a path.
    if (err instanceof Fallback) return new Response(null, { status: 418 });
    if (!(err instanceof WriteFailed)) console.warn("public link unavailable", (err as { code?: string }).code ?? err.name);
    return c.text("Internal Server Error", 500);
  });
  return app;
}
