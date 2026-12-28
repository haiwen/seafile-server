import type { Context, Hono } from "hono";
import type { SQL } from "bun";
import { createCipheriv, createDecipheriv, createHash, randomInt } from "node:crypto";
import { avatar } from "./client";
import { authorNames, rpc, type Settings as ReadSettings } from "./native";
import { fallback, fileFlags, form, isJson, query, REPO, WriteFailed } from "./writes";
import { readWeb, sameConstance, type Web } from "./web";
import { pyJson } from "./repos";

// Share and upload links from their owner's side. The rows live in Seahub's database. Go confirms the
// account, its role and its permission first, and every check precedes the first change. Another user's
// link, like any other denial, goes to Seahub.
type Kind = "share" | "upload";
type Limits = { min: number; max: number; default: number };
type Links = {
  constance: string; url: string; share: Limits & { roles: object }; upload: Limits & { roles: object };
  tokenLength: number; forcePassword: boolean; passwordLength: number; passwordStrength: number; maxNumber: number;
};
type Settings = ReadSettings & { links?: Links | null; fileServerRoot: string };
type Row = {
  id: number; username: string; repo_id: string; path: string; token: string; view_cnt: number; password: string | null;
  ctime: string; expire: string | null; expired: number | null; s_type: string; permission: string; user_scope: string;
};
type Info = {
  repo: { name: string; virtual: boolean; owned: boolean } | null;
  id: string | null; dir?: boolean; size?: number; perm: string | null; users?: string[];
};
type Session = { user: string; web: Web; links: Links; settings: Settings };
type Helpers = {
  guard: (c: Context) => Promise<{ user: string; settings: unknown }>;
  reply: (c: Context, body: unknown, status?: number) => Response;
};

const DAY = 86400000;
export const PERMISSIONS: Record<string, [edit: boolean, download: boolean, upload: boolean]> = {
  view_download: [false, true, false], view_only: [false, false, false], edit_download: [true, true, false],
  edit_only: [true, false, false], view_download_upload: [false, true, true],
};
const TOKEN = /^[0-9a-f]{1,100}$/;
const falsy = (v: unknown) => v === undefined || v === null || v === "" || v === 0 || v === false;
const given = (v: unknown, missing: unknown) => v === undefined ? missing : v;
const strip = (p: string) => p.replace(/(.)\/+$/, "$1");
export const objName = (p: string) => p === "/" ? "/" : strip(p).split("/").at(-1)!;
const sqlTime = (ms: number) => new Date(ms).toISOString().slice(0, 19).replace("T", " ");
// Python compares strings by code point.
const byName = (a: { obj_name: string }, b: { obj_name: string }) => Buffer.compare(Buffer.from(a.obj_name), Buffer.from(b.obj_name));

// seahub.utils.hasher.AESPasswordHasher: AES-ECB under the start of SECRET_KEY, padded with "{".
function cipherKey(secret: string) {
  const key = Buffer.from([...secret].slice(0, 32).join(""));
  return [`aes-${key.length * 8}-ecb`, key, null] as const;
}
export function encodePassword(password: string, secret: string) {
  const cipher = createCipheriv(...cipherKey(secret)).setAutoPadding(false);
  const text = password + "{".repeat(16 - password.length % 16);
  return "aes$" + Buffer.concat([cipher.update(text), cipher.final()]).toString("base64");
}
export function decodePassword(stored: string | null, secret: string) {
  if (!stored?.startsWith("aes$")) return "";
  try {
    const cipher = createDecipheriv(...cipherKey(secret)).setAutoPadding(false);
    const text = Buffer.concat([cipher.update(Buffer.from(stored.slice(4), "base64")), cipher.final()]);
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(text).replace(/\{+$/, "");
  } catch { return ""; }
}

export function passwordAllowed(password: string, rules: Pick<Links, "passwordLength" | "passwordStrength">) {
  const kinds = [/[0-9]/, /[A-Z]/, /[a-z]/, /[^0-9A-Za-z]/].filter(kind => kind.test(password)).length;
  return /^[\x00-\x7f]*$/.test(password) && password.length >= rules.passwordLength && kinds >= rules.passwordStrength;
}

// check_permissions_arg
export function linkPermission(value: unknown) {
  if (falsy(value)) return "view_download";
  if (typeof value === "string") try { value = JSON.parse(value); } catch { fallback(); }
  if (!value || typeof value !== "object" || Array.isArray(value)) return fallback();
  const { can_edit = false, can_download = true, can_upload = false } = value as Record<string, unknown>;
  if (![can_edit, can_download, can_upload].every(v => typeof v === "boolean")) return fallback();
  if (can_edit) return can_download ? "edit_download" : "edit_only";
  return can_download ? can_upload ? "view_download_upload" : "view_download" : "view_only";
}

const wholeNumber = (value: unknown) => {
  const n = typeof value === "string" && /^\d{1,6}$/.test(value) ? Number(value) : value;
  return typeof n === "number" && Number.isInteger(n) && n > 0 && n < 1e6 ? n : fallback();
};

// The new expire_date in UTC, or null when the request sets none.
export function expiry(days: unknown, time: unknown, limits: Limits, now = Date.now()) {
  if (!falsy(days)) {
    const n = wholeNumber(days);
    if (!falsy(time) || n < limits.min || (limits.max > 0 && n > limits.max)) fallback();
    return sqlTime(now + n * DAY);
  }
  if (falsy(time)) return null;
  const match = /^((?:19[7-9]|[2-9]\d\d)\d-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,6})?(?:Z|([+-])(\d\d):(\d\d))?$/.exec(String(time));
  if (typeof time !== "string" || !match) return fallback();
  const [, local, fraction, sign, hours, minutes] = match;
  const wall = Date.parse(local + "Z");
  if (Number.isNaN(wall) || new Date(wall).toISOString().slice(0, 19) !== local || Number(hours ?? 0) > 14 || Number(minutes ?? 0) > 59) fallback();
  const at = sign ? wall - (sign === "-" ? -1 : 1) * (Number(hours) * 60 + Number(minutes)) * 60000 : wall;
  // Seahub zeroes the clock of its limits but keeps the fraction of a second: leave that second to it.
  if ((limits.min > 0 && at <= new Date(now + limits.min * DAY).setUTCHours(0, 0, 0)) ||
      (limits.max > 0 && at + (fraction ? 999 : 0) > new Date(now + limits.max * DAY).setUTCHours(23, 59, 59))) fallback();
  return sqlTime(at);
}

async function fields(c: Context) {
  if (!isJson(c)) return form(c, false) as Promise<(key: string) => unknown>;
  const data = await c.req.json().catch(fallback);
  if (!data || typeof data !== "object" || Array.isArray(data)) return fallback();
  return (key: string): unknown => Object.hasOwn(data, key) ? data[key] : undefined;
}

// From here on the database may have changed, so Seahub must not repeat the request.
const write = <T>(work: Promise<T>) => work.catch(err => {
  console.warn("link change failed", err.code ?? err.name);
  throw new WriteFailed();
});

const TABLES = { share: "share_fileshare", upload: "share_uploadlinkshare" };

export function linkRoutes(app: Hono, sql: SQL, { guard, reply }: Helpers) {
  // `where` is always a constant; values only travel as parameters.
  const find = (kind: Kind, where: string, values: unknown[], db = sql): Promise<Row[]> => db.unsafe(
    `SELECT id, username, repo_id, path, token, view_cnt, password, DATE_FORMAT(ctime, '%Y-%m-%dT%H:%i:%s+00:00') AS ctime,
      DATE_FORMAT(expire_date, '%Y-%m-%dT%H:%i:%s+00:00') AS expire, expire_date < UTC_TIMESTAMP(6) AS expired,
      ${kind === "share" ? "s_type, permission, user_scope" : "'d' AS s_type"} FROM ${TABLES[kind]} WHERE ${where}`, values);

  async function open(c: Context): Promise<Session> {
    const { user, settings } = await guard(c) as { user: string; settings: Settings };
    const web = await readWeb();
    const links = settings.links;
    // Link rows hold lowercase owners.
    if (!links || web?.constance !== links.constance || user !== user.toLowerCase() || !await sameConstance(sql, links)) return fallback();
    return { user, web, links, settings };
  }

  const describe = (s: Session, rows: { repo_id: string; path: string }[], roles?: object) =>
    rpc<Info[]>("links", s.user, { roles, items: rows.map(r => ({ repo: r.repo_id, path: strip(r.path) })) });
  const check = (s: Session, op: string, repo: string, path: string, more: { roles?: object; perm?: string; emails?: string[] } = {}) =>
    rpc<Info>("link-check", s.user, { op, items: [{ repo, path }], ...more });

  // Column collations ignore case and accents, so compare the owner again.
  function own(s: Session, rows: Row[]) {
    if (rows.some(r => r.username !== s.user)) fallback();
    return rows;
  }
  const mine = async (s: Session, kind: Kind, where = "", values: unknown[] = []) => {
    const rows = own(s, await find(kind, `username=? ${where}`, [s.user, ...values]));
    return rows.length > 1000 ? fallback() : rows;
  };

  const canEdit = (s: Session, path: string, size: number) =>
    fileFlags(s.web, objName(path))[size > s.web.previewMax ? 1 : 0][1];
  const address = (s: Session, row: Pick<Row, "s_type" | "token">) => `${s.links.url}/${row.s_type === "f" ? "f" : "d"}/${row.token}/`;

  function permissions(name: string) {
    const [can_edit, can_download, can_upload] = PERMISSIONS[name] ?? fallback();
    return { can_edit, can_download, can_upload, can_copy_content: can_download };
  }

  // get_share_link_info and get_upload_link_info
  function render(s: Session, kind: Kind, row: Row, info: Info) {
    const dir = row.s_type === "d";
    // A file that replaced the folder, or the reverse.
    if (info.id && info.dir !== dir) return fallback();
    const common = {
      username: row.username, repo_id: row.repo_id, repo_name: info.repo?.name ?? "", path: row.path, obj_name: objName(row.path),
      obj_id: info.id ?? "", token: row.token, view_cnt: row.view_cnt, ctime: row.ctime, expire_date: row.expire ?? "",
      is_expired: Boolean(Number(row.expired)), password: decodePassword(row.password, s.web.secret),
    };
    if (kind === "upload") return { ...common, link: `${s.links.url}/u/d/${row.token}/` };
    return {
      ...common, is_dir: dir, link: address(s, row), download_link: `${s.settings.fileServerRoot}/f/${row.token}/`,
      show_download_link: row.password === null && row.user_scope === "all_users", permissions: permissions(row.permission),
      user_scope: row.user_scope, can_edit: !dir && info.id !== null && canEdit(s, row.path, info.size!),
    };
  }

  function insert(s: Session, kind: Kind, v: { repo: string; path: string; type?: string; password: string | null; expire: string | null; perm?: string; scope?: string; authed?: string }, db: SQL) {
    // uuid4().hex[:length], as Seahub's URL patterns only accept hexadecimal tokens.
    const token = crypto.randomUUID().replaceAll("-", "").slice(0, s.links.tokenLength);
    const common = [s.user, v.repo, v.path, token, sqlTime(Date.now()), v.password, v.expire];
    return (kind === "upload" ?
      db.unsafe(`INSERT INTO share_uploadlinkshare (username, repo_id, path, token, ctime, password, expire_date, view_cnt)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0)`, common) :
      db.unsafe(`INSERT INTO share_fileshare (username, repo_id, path, token, ctime, password, expire_date, view_cnt, s_type, permission, user_scope, authed_details)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`, [...common, v.type, v.perm ?? "view_download", v.scope ?? "all_users", v.authed ?? ""])
    ).then(() => token);
  }
  const reread = async (kind: Kind, token: string, db = sql) => (await find(kind, "token=?", [token], db))[0] ?? Promise.reject(new WriteFailed());

  // Seahub looks for an existing link and then inserts. The lock keeps two clients from both finding none.
  async function single(s: Session, kind: Kind, v: Parameters<typeof insert>[2], existing: (row: Row) => Row) {
    const lock = "seafile-link:" + createHash("sha256").update(JSON.stringify([kind, s.user, v.repo, v.path])).digest("hex").slice(0, 48);
    const db = await sql.reserve();
    try {
      const [{ locked }] = await db.unsafe("SELECT GET_LOCK(?, 2) AS locked", [lock]);
      if (Number(locked) !== 1) fallback();
      try {
        const [row] = own(s, await find(kind, "repo_id=? AND username=? AND path=? ORDER BY id LIMIT 1", [v.repo, s.user, v.path], db));
        return row ? existing(row) : await write(insert(s, kind, v, db).then(token => reread(kind, token, db)));
      } finally {
        await db.unsafe("SELECT RELEASE_LOCK(?)", [lock]).catch(() => db.close());
      }
    } finally { db.release(); }
  }

  const remove = (kind: Kind, ids: number[]) => write(sql.begin(async tx => {
    const marks = ids.map(() => "?").join();
    if (kind === "share") await tx.unsafe(`DELETE FROM share_orgfileshare WHERE file_share_id IN (${marks})`, ids);
    await tx.unsafe(`DELETE FROM ${TABLES[kind]} WHERE id IN (${marks})`, ids);
  }));
  // Seahub keeps the root link of a published library.
  const requireUnpublished = async (rows: Row[]) => {
    for (const { repo_id } of rows.filter(r => r.path === "/"))
      if ((await sql`SELECT 1 FROM wiki_wiki WHERE repo_id=${repo_id} LIMIT 1`).length) fallback();
  };

  function newPassword(s: Session, value: unknown) {
    if (value === undefined || value === null) return s.links.forcePassword ? fallback() : null;
    if (typeof value !== "string" || (value ? !passwordAllowed(value, s.links) : s.links.forcePassword)) return fallback();
    const stored = encodePassword(value, s.web.secret);
    return stored.length > 128 ? fallback() : stored;
  }
  const newExpiry = (s: Session, kind: Kind, days: unknown, time: unknown) =>
    expiry(days, time, s.links[kind]) ?? (s.links[kind].default > 0 ? sqlTime(Date.now() + s.links[kind].default * DAY) : null);
  function target(data: (key: string) => unknown, name = "path") {
    const repo = data("repo_id"), raw = data(name);
    if (typeof repo !== "string" || typeof raw !== "string" || !raw.startsWith("/")) return fallback();
    return { repo, raw, path: strip(raw) };
  }
  // normalize_dir_path and normalize_file_path
  function stored(raw: string, path: string, info: Info) {
    if (!info.dir && raw !== path) fallback();
    return { path: info.dir && path !== "/" ? path + "/" : path, type: info.dir ? "d" : "f" };
  }
  const requireRoom = async (repo: string, count = 1) => {
    const [row] = await sql`SELECT COUNT(*) AS count FROM share_fileshare WHERE repo_id=${repo}`;
    if (Number(row.count) + count > 500000) fallback();
  };

  function page(get: (key: string) => string | null) {
    const [number, size] = [get("page") ?? "1", get("per_page") ?? "25"];
    if (![number, size].every(v => /^[1-9]\d{0,8}$/.test(v)) || Number(size) > 1000) fallback();
    return [Number(size), Number(size) * (Number(number) - 1)];
  }
  // Seahub sets no order; its index scans return rows by id.
  const PAGE = "ORDER BY id LIMIT ? OFFSET ?";

  app.get("/api/v2.1/share-links/", async c => {
    const s = await open(c);
    const get = query(c, ["repo_id", "path", "page", "per_page"]);
    const repo = get("repo_id"), raw = get("path"), { roles } = s.links.share;
    if (raw && !repo) fallback();
    let rows: Row[];
    if (repo) {
      const [found] = await describe(s, [{ repo_id: repo, path: raw || "/" }], roles);
      if (!found.id) fallback();
      const path = raw && raw !== "/" && found.dir ? strip(raw) + "/" : strip(raw ?? "");
      rows = path ? await mine(s, "share", `AND repo_id=? AND path=? ${PAGE}`, [repo, path, ...page(get)]) :
        await mine(s, "share", `AND repo_id=? ${PAGE}`, [repo, ...page(get)]);
    } else rows = await mine(s, "share", PAGE, page(get));
    const infos = await describe(s, rows, roles);
    // Seahub measures files of a shared subfolder with the last library of the list.
    if (infos.some((info, i) => info.repo?.virtual && rows[i].s_type === "f") && new Set(rows.map(r => r.repo_id)).size > 1) fallback();
    const out = rows.map((row, i) => {
      const { obj_id: _, ...rest } = render(s, "share", row, infos[i]);
      return { ...rest, is_dir: row.s_type === "d", repo_folder_permission: infos[i].perm };
    });
    return reply(c, [true, false].flatMap(dir => out.filter(l => l.is_dir === dir).sort(byName)));
  });

  app.get("/api/v2.1/upload-links/", async c => {
    const s = await open(c);
    const get = query(c, ["repo_id", "path"]);
    const repo = get("repo_id"), path = get("path"), { roles } = s.links.upload;
    if (path && !repo) fallback();
    let rows = await mine(s, "upload", "ORDER BY id");
    if (repo) {
      const [found] = await describe(s, [{ repo_id: repo, path: path || "/" }], roles);
      if (!found.id || !found.dir) fallback();
      rows = rows.filter(r => r.repo_id === repo && (!path || r.path === (path.endsWith("/") ? path : path + "/")));
    }
    const infos = await describe(s, rows, roles);
    return reply(c, rows.map((row, i) => render(s, "upload", row, infos[i])).sort(byName));
  });

  // ShareLinks.post and MultiShareLinks.post
  const create = (multi: boolean) => async (c: Context) => {
    const s = await open(c);
    query(c, []);
    const data = await fields(c);
    const { repo, raw, path } = target(data);
    if (data("number") !== undefined) fallback();
    const password = newPassword(s, data("password"));
    const expire = newExpiry(s, "share", data("expire_days"), data("expiration_time"));
    const perm = linkPermission(data("permissions"));
    const scope = data("user_scope"), emails = scope === "specific_users" ? given(data("emails"), []) : [];
    // Links for email addresses send mail.
    if (scope === "specific_emails" || !(falsy(scope) || typeof scope === "string") ||
        !Array.isArray(emails) || emails.length > 1000 || !emails.every(e => typeof e === "string")) return fallback();
    await requireRoom(repo);
    const info = await check(s, "share", repo, path, { roles: s.links.share.roles, perm, emails });
    const at = stored(raw, path, info);
    if (at.type === "f" && !canEdit(s, path, info.size!) && perm.startsWith("edit")) fallback();
    const link = { repo, ...at, password, expire, perm, ...(scope === "specific_users" ?
      { scope, authed: `{"authed_users": [${info.users!.map(pyJson).join(", ")}]}` } : {}) };
    const row = multi ? await write(insert(s, "share", link, sql).then(token => reread("share", token))) :
      await single(s, "share", link, fallback);
    return reply(c, render(s, "share", row, info));
  };
  app.post("/api/v2.1/share-links/", create(false));
  app.post("/api/v2.1/multi-share-links/", create(true));

  // MultiShareLinksBatch.post
  app.post("/api/v2.1/multi-share-links/batch/", async c => {
    const s = await open(c);
    query(c, []);
    const data = await fields(c);
    const { repo, raw, path } = target(data);
    const number = wholeNumber(data("number")), auto = String(data("auto_generate_password")).toLowerCase();
    if (number > s.links.maxNumber || number > 1000 || typeof data("auto_generate_password") !== "string" ||
        !["true", "false"].includes(auto) || (s.links.forcePassword && auto === "false")) fallback();
    const expire = newExpiry(s, "share", data("expire_days"), data("expiration_time"));
    const perm = linkPermission(data("permissions"));
    await requireRoom(repo, number);
    const info = await check(s, "share", repo, path, { roles: s.links.share.roles, perm });
    const at = stored(raw, path, info);
    if (at.type === "f" && !canEdit(s, path, info.size!) && perm.startsWith("edit")) fallback();
    const rows = await write(sql.begin(async tx => {
      const out: Row[] = [];
      for (let i = 0; i < number; i++) {
        // generate_share_link_password: any printable ASCII character but the space.
        const plain = auto === "true" ? Array.from({ length: 8 }, () => String.fromCharCode(33 + randomInt(94))).join("") : null;
        const password = plain && encodePassword(plain, s.web.secret);
        out.push(await reread("share", await insert(s, "share", { repo, ...at, password, expire, perm }, tx), tx));
      }
      return out;
    }));
    return reply(c, rows.map(row => ({
      username: s.user, repo_id: repo, repo_name: info.repo!.name, path: raw, obj_name: objName(raw), is_dir: at.type === "d",
      token: row.token, link: address(s, row), ctime: row.ctime, expire_date: row.expire ?? "", permissions: permissions(perm),
      password: decodePassword(row.password, s.web.secret),
    })));
  });

  app.post("/api/v2.1/upload-links/", async c => {
    const s = await open(c);
    query(c, []);
    const data = await fields(c);
    const { repo, raw, path } = target(data);
    const password = newPassword(s, data("password"));
    const expire = newExpiry(s, "upload", data("expire_days"), data("expiration_time"));
    const info = await check(s, "upload", repo, path, { roles: s.links.upload.roles });
    const row = await single(s, "upload", { repo, path: stored(raw, path, info).path, password, expire }, link => link);
    return reply(c, render(s, "upload", row, info));
  });

  for (const kind of ["share", "upload"] as const) {
    const base = `/api/v2.1/${kind}-links/`, one = base + ":token{[0-9a-f]{1,100}}/";
    const byToken = (c: Context) => find(kind, "token=?", [c.req.param("token")]);

    app.get(one, async c => {
      const s = await open(c);
      query(c, []);
      const [row] = own(s, await byToken(c));
      if (!row) return fallback();
      return reply(c, render(s, kind, row, (await describe(s, [row], s.links[kind].roles))[0]));
    });

    app.put(one, async c => {
      const s = await open(c);
      query(c, []);
      const [row] = own(s, await byToken(c));
      if (!row) return fallback();
      const data = await fields(c), { roles } = s.links[kind];
      const set: [string, string | null][] = [];
      let info: Info;
      if (kind === "share") {
        const perm = falsy(data("permissions")) ? undefined : linkPermission(data("permissions"));
        info = await check(s, "update", row.repo_id, strip(row.path), { roles, perm });
        if (info.dir !== (row.s_type === "d") || (!info.dir && perm?.startsWith("edit") && !canEdit(s, row.path, info.size!))) fallback();
        if (perm) set.push(["permission", perm]);
        const scope = data("user_scope");
        if (["all_users", "specific_users", "specific_emails"].includes(scope as string)) {
          set.push(["user_scope", scope as string], ["authed_details", null]);
        } else if (!falsy(scope) && typeof scope !== "string") fallback();
      } else [info] = await describe(s, [row], roles);
      const expire = expiry(data("expire_days"), data("expiration_time"), s.links[kind]);
      if (expire) set.push(["expire_date", expire]);
      const unchanged = render(s, kind, row, info); // Anything it leaves to Seahub must surface before the change.
      if (!set.length) return reply(c, unchanged);
      const after = await write(sql.unsafe(`UPDATE ${TABLES[kind]} SET ${set.map(([k]) => k + "=?").join()} WHERE id=? AND username=?`,
        [...set.map(([, v]) => v), row.id, s.user]).then(() => reread(kind, row.token)));
      return reply(c, render(s, kind, after, info));
    });

    app.delete(one, async c => {
      const s = await open(c);
      query(c, []);
      const rows = own(s, await byToken(c));
      await requireUnpublished(kind === "share" ? rows : []);
      await describe(s, [], s.links[kind].roles);
      if (rows.length) await remove(kind, [rows[0].id]);
      return reply(c, { success: true });
    });

    app.delete(base, async c => {
      const s = await open(c);
      query(c, []);
      const tokens = (await fields(c))("tokens");
      if (!Array.isArray(tokens) || !tokens.length || tokens.length > 1000 || !tokens.every(t => typeof t === "string" && TOKEN.test(t))) return fallback();
      const rows = own(s, await find(kind, `token IN (${tokens.map(() => "?").join()})`, tokens));
      await requireUnpublished(kind === "share" ? rows : []);
      await describe(s, [], s.links[kind].roles);
      if (rows.length) await remove(kind, rows.map(r => r.id));
      return reply(c, { failed: [], success: tokens.map(token => ({ token })) });
    });

    app.delete(base + "clean-invalid/", async c => {
      const s = await open(c);
      query(c, []);
      const rows = await mine(s, kind, "ORDER BY id LIMIT 1001");
      const infos = await describe(s, rows, s.links[kind].roles);
      const dead = rows.filter((row, i) => Number(row.expired) || !infos[i].id || (infos[i].dir !== (row.s_type === "d") && fallback()));
      if (dead.length) await remove(kind, dead.map(r => r.id));
      return reply(c, { success: true });
    });

    // RepoShareLinks and RepoUploadLinks, for the library's owner. Its other administrators stay in Seahub.
    const inRepo = "/api/v2.1" + REPO + kind + "-links/";
    app.get(inRepo, async c => {
      const s = await open(c);
      const limits = page(query(c, ["page", "per_page"]));
      const repo = c.req.param("repo")!;
      const { repo: found } = await check(s, "admin", repo, "/");
      const rows = await find(kind, `repo_id=? ${PAGE}`, [repo, ...limits]);
      const creators = [...new Set(rows.map(r => r.username))];
      const names = await authorNames(sql, creators), avatars = new Map<string, string>();
      for (const creator of creators) {
        avatars.set(creator, (await avatar(sql, s.settings, s.user, creator, s.settings.avatars?.size ?? 0))?.url ?? fallback());
      }
      return reply(c, rows.map(row => ({
        creator_email: row.username, creator_name: names(row.username).name, creator_contact_email: names(row.username).contact,
        creator_avatar: avatars.get(row.username), path: row.path, obj_name: objName(row.path), token: row.token,
        ...(kind === "share" ? { is_dir: row.s_type === "d", link: address(s, row) } : { link: `${s.links.url}/u/d/${row.token}/` }),
        ctime: row.ctime, expire_date: row.expire ?? "", view_cnt: row.view_cnt, repo_id: repo, repo_name: found!.name,
      })));
    });

    app.delete(inRepo + ":token{[0-9a-f]{1,100}}/", async c => {
      const s = await open(c);
      query(c, []);
      const rows = await byToken(c);
      // Seahub ignores the library in the URL and checks the one of the link.
      if (rows[0]?.repo_id !== c.req.param("repo")) return fallback();
      await requireUnpublished(kind === "share" ? rows : []);
      await check(s, "admin", rows[0].repo_id, "/");
      await remove(kind, [rows[0].id]);
      return reply(c, { success: true });
    });

    // SharedLinksView and SharedUploadLinksView. Seahub removes dead links while it lists them.
    app.get(kind === "share" ? "/api2/shared-links/" : "/api2/shared-upload-links/", async c => {
      const s = await open(c);
      query(c, []);
      const rows = await mine(s, kind, "ORDER BY id LIMIT 1001");
      const infos = await describe(s, rows);
      if (rows.some((row, i) => !infos[i].id || !infos[i].repo!.owned || infos[i].dir !== (row.s_type === "d"))) fallback();
      const out = rows.map(({ username, repo_id, path, token, view_cnt, ctime, expire, s_type }) => ({ username, repo_id, path, token, view_cnt,
        ...(kind === "share" ? { ctime: null, s_type } : { ctime, expire_date: expire ?? "" }) }));
      return reply(c, kind === "share" ? { fileshares: out } : out);
    });
  }

  app.delete("/api2/shared-links/", async c => {
    const s = await open(c);
    const token = query(c, ["t"])("t") ?? "";
    if (!TOKEN.test(token)) fallback();
    await describe(s, []);
    for (const kind of ["share", "upload"] as const) {
      const [row] = await mine(s, kind, "AND token=?", [token]);
      if (!row) continue;
      await remove(kind, [row.id]);
      return reply(c, {});
    }
    return fallback();
  });

  // FileSharedLinkView.put returns an existing link whatever its options.
  app.put("/api2" + REPO + "file/shared-link/", async c => {
    const s = await open(c);
    query(c, []);
    const data = await fields(c);
    const { repo, raw, path } = target(key => key === "repo_id" ? c.req.param("repo") : data(key), "p");
    const type = given(data("share_type"), "download"), secret = data("password") ?? null, days = given(data("expire"), 0);
    const kind = type === "download" ? "share" : type === "upload" ? "upload" : fallback();
    // This view has its own password rule: a minimum length, and never a requirement.
    if (secret !== null && (typeof secret !== "string" || (secret && !passwordAllowed(secret, { ...s.links, passwordStrength: 0 })))) return fallback();
    const password = secret === null ? null : encodePassword(secret, s.web.secret);
    if (password && password.length > 128) fallback();
    const { min, max, default: usual, roles } = { ...s.links.share, roles: s.links[kind].roles };
    const wanted = Number(days === 0 || days === "0" ? usual : wholeNumber(days));
    if (kind === "share" && (wanted < min || (max > 0 && wanted > max))) fallback();
    const info = await check(s, kind === "share" ? "download" : "upload", repo, path, { roles });
    const row = await single(s, kind, { repo, ...stored(raw, path, info), password,
      expire: kind === "share" && wanted > 0 ? sqlTime(Date.now() + wanted * DAY) : null }, link => link);
    const done = reply(c, null, 201);
    done.headers.delete("Content-Type");
    done.headers.set("Location", kind === "share" ? address(s, row) : `${s.links.url}/u/d/${row.token}/`);
    return new Response(null, done);
  });
}
