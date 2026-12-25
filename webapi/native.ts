import { notificationRead } from "./notifications";
import { activityRead } from "./activities";
import { Hono, type Context } from "hono";
import type { SQL } from "bun";
import { readHistory } from "./history";
import { readWeb, sessionUser } from "./web";
import { avatar, clientRead } from "./client";
import { english, fallback, pyQuote } from "./writes";
import { isIPv4, isIPv6 } from "node:net";

export type Settings = {
  nativeReads: boolean;
  libraries?: { activities?: boolean };
  previewMax: number;
  textExtensions: string[];
  officeDisabled: boolean;
  textKey: string;
  defaultAvatar: string;
  encryptedLibraries: boolean;
  encryptedKey: string;
  checkOverrides: boolean;
  viewOrg: boolean;
  avatars: { root: string; url: string; size: number } | null;
  groupAvatar: string;
  thumbnails: string;
  imageExtensions: string[];
};

export async function rpc<T>(operation: string, user: string, args: object = {}, timeout = 1500): Promise<T> {
  const response = await fetch("http://localhost/" + operation, {
    unix: "/run/seafile-native/rpc.sock",
    method: "POST",
    body: JSON.stringify({ user, ...args }),
    signal: AbortSignal.timeout(timeout),
  });
  if (!response.ok) return fallback();
  return response.json() as Promise<T>;
}

// Django's normal form of an address, so storing it matches Seahub's row.
export function plainIP(ip: string | undefined): ip is string {
  return !!ip && (isIPv4(ip) || (isIPv6(ip) && !/[.%]/.test(ip) && new URL(`http://[${ip}]/`).hostname === `[${ip}]`));
}

// The last form is what the web app (axios) sends; DRF answers it with JSON as well.
export const wantsJson = (c: Context) =>
  ["*/*", "application/json", "application/json, text/plain, */*"].includes(c.req.header("Accept") || "*/*");

// Never cache token validity. A v2 device with a client upgrade or a wipe must
// pass through the original handler. touchDevice() records a new IP.
export async function tokenUser(sql: SQL, c: Context) {
  const match = /^(?:Token|Bearer) ([0-9a-f]{40})$/i.exec(c.req.header("Authorization") ?? "");
  if (!match) return null;
  const key = match[1];
  const rows = await sql`
    SELECT user, 2 AS generation, wiped_at, last_login_ip, client_version,
           platform_version, TIMESTAMPDIFF(SECOND,last_accessed,UTC_TIMESTAMP()) AS age
      FROM api2_tokenv2 WHERE \`key\`=${key}
    UNION ALL
    SELECT user, 1, NULL, NULL, NULL, NULL, NULL FROM api2_token WHERE \`key\`=${key}`;
  if (rows.length !== 1) return null;
  const row = rows[0];
  let moved = false;
  if (Number(row.generation) === 2) {
    const client = c.req.header("X-Seafile-Client-Version");
    const platform = c.req.header("X-Seafile-Platform-Version");
    const ip = c.req.header("X-Forwarded-For")?.split(",")[0];
    if (row.last_login_ip !== ip && !plainIP(ip)) return null;
    moved = row.last_login_ip !== ip;
    if (row.wiped_at || row.age == null || Number(row.age) < 0 ||
        (client && client !== row.client_version) ||
        (platform && platform !== row.platform_version)) return null;
  }
  return { user: row.user as string, refresh: moved || Number(row.age) >= 600 ? key : null };
}

// Record a device's activity like TokenAuthentication. Call it only after the
// Go service validated the account. Never recreate a deleted or wiped device.
export async function touchDevice(sql: SQL, c: Context, token: { user: string; refresh: string | null }) {
  if (!token.refresh) return true;
  await sql`UPDATE api2_tokenv2 SET last_accessed=UTC_TIMESTAMP(6), last_login_ip=${c.req.header("X-Forwarded-For")!.split(",")[0]}
    WHERE \`key\`=${token.refresh} AND user=${token.user} AND wiped_at IS NULL`;
  return (await tokenUser(sql, c))?.user === token.user;
}

type Quota = { total: number; usage: number; is_staff: boolean };
export async function account(sql: SQL, user: string, settings: Settings) {
  const quota = await rpc<Quota>("account", user);
  if (!Number.isSafeInteger(quota.total) || !Number.isSafeInteger(quota.usage)) return null;
  const rows = await sql`
    SELECT p.id, p.nickname, p.contact_email, p.login_id, p.institution, d.department,
       EXISTS(SELECT 1 FROM avatar_avatar WHERE emailuser=${user} AND \`primary\`=1) AS custom_avatar,
       (SELECT option_val FROM options_useroptions WHERE email=${user}
         AND option_key='file_updates_email_interval') AS updates,
       (SELECT option_val FROM options_useroptions WHERE email=${user}
         AND option_key='collaborate_email_interval') AS collaborate
    FROM (SELECT ${user} AS email) u
    LEFT JOIN profile_profile p ON u.email=p.user
    LEFT JOIN profile_detailedprofile d ON u.email=d.user`;
  const profile = rows[0];
  if (rows.length !== 1) return null;
  const custom = Number(profile.custom_avatar) ? await avatar(sql, settings, user, user, settings.avatars?.size ?? 0) : null;
  if (Number(profile.custom_avatar) && !custom) return null;
  const percent = quota.usage / quota.total * 100;
  return {
    ...quota, email: user, avatar_url: custom?.url ?? settings.defaultAvatar,
    name: profile.nickname?.trim() || (profile.contact_email || user).split("@")[0],
    login_id: profile.login_id || "", institution: profile.institution || "",
    contact_email: profile.id == null ? "" : profile.contact_email,
    department: profile.department ?? "", enable_subscription: false,
    space_usage: quota.total > 0 ? pyFloat(percent) + "%" : "0%",
    file_updates_email_interval: Number(profile.updates) || 0,
    collaborate_email_interval: Number(profile.collaborate) || 0,
  };
}

// Python str(float): "1.0", "1e-06".
export function pyFloat(x: number) {
  if (Number.isInteger(x) && Math.abs(x) < 1e16) return x.toFixed(1);
  if (x !== 0 && Math.abs(x) < 1e-4) return x.toExponential().replace(/e([+-])(\d)$/, "e$10$2");
  return String(x);
}

export function relativeTime(timestamp: number, now = Date.now()) {
  const date = new Date(timestamp * 1000);
  const iso = date.toISOString().slice(0, 19);
  const seconds = Math.floor(now / 1000) - timestamp;
  let label = "Just now";
  if (seconds > 14 * 86400) label = iso.slice(0, 10);
  else if (seconds > 0) {
    const [unit, divisor] = seconds >= 86400 ? ["day", 86400] as const :
      seconds > 3600 ? ["hour", 3600] as const : seconds > 60 ? ["minute", 60] as const : ["second", 1] as const;
    const n = Math.floor(seconds / divisor);
    label = n + " " + unit + (n === 1 && (unit === "second" || unit === "day") ? "" : "s") + " ago";
  }
  const title = date.toUTCString().replace("GMT", "+0000");
  return `<time datetime="${iso}" is="relative-time" title="${title}" >${label}</time>`;
}

export function fileSize(size: number) {
  if (size < 1024) return size + "\u00a0" + (size === 1 ? "byte" : "bytes");
  const scale = Math.min(5, Math.floor(Math.log2(size) / 10));
  const tenths = size / 1024 ** scale * 10;
  const floor = Math.floor(tenths);
  const rounded = tenths - floor === 0.5 ? floor + (floor % 2) : Math.round(tenths);
  return (rounded / 10).toFixed(1) + "\u00a0" + ["", "KB", "MB", "GB", "TB", "PB"][scale];
}

export async function authorNames(sql: SQL, authors: string[]) {
  const profiles = authors.length ? await sql`SELECT user, nickname, contact_email FROM profile_profile WHERE user IN ${sql(authors)}` : [];
  // Like Django's lookup, ignore case: the server lowercases the sharing user.
  const names = new Map(profiles.map(p => [p.user.toLowerCase(), p] as const));
  return function author(email: string) {
    const profile = names.get(email?.toLowerCase());
    const contact = profile?.contact_email || email || "";
    return { contact, name: profile?.nickname?.trim() || contact.split("@")[0] };
  }
}

type FileInfo = { id: string; permission: string; mtime: number; modifier: string; size: number };

async function fileDetail(sql: SQL, user: string, repo: string, path: string, settings: Settings) {
  const index = path.lastIndexOf("/");
  const parent = path.slice(0, index) || "/";
  const name = path.slice(index + 1);
  if (!name || !path.startsWith("/")) return null;
  const dot = name.lastIndexOf(".");
  const ext = dot > 0 && /[^.]/.test(name.slice(0, dot)) ? name.slice(dot + 1).toLowerCase() : "";
  // Keep office-suite, SeaDoc and drawing policies in Seahub.
  if (ext === "sdoc" || ext === "exdraw") return null;
  if (!settings.officeDisabled && ["csv", "doc", "docx", "docxf", "oform", "ppt", "pptx",
       "odt", "fodt", "odp", "fodp", "odg", "pages", "xls", "xlsx", "ods", "fods"].includes(ext)) return null;
  const text = settings.textExtensions.includes(ext);
  const markdown = !text && (ext === "md" || ext === "markdown");
  const { id, permission, mtime, modifier, size } = await rpc<FileInfo>("file-detail", user, { repo, path });
  if (!modifier || !Number.isSafeInteger(size) || size < 0 ||
      !Number.isInteger(mtime) || mtime < 0 || mtime > 2147483647) return null;
  const rows = await sql`
    SELECT p.nickname, p.contact_email,
      EXISTS(SELECT 1 FROM avatar_avatar WHERE emailuser=${modifier} AND \`primary\`=1) AS custom_avatar,
      EXISTS(SELECT 1 FROM constance_config WHERE constance_key=${settings.textKey}) AS overridden,
      EXISTS(SELECT 1 FROM base_userstarredfiles WHERE repo_id=${repo} AND path=${path} AND email=${user}) AS starred,
      (SELECT COUNT(*) FROM base_filecomment WHERE uuid_id=m.uuid) AS comments
    FROM (SELECT ${modifier} AS email) u
    LEFT JOIN profile_profile p ON p.user=u.email
    LEFT JOIN tags_fileuuidmap m ON m.repo_id_parent_path_md5=MD5(CONCAT(${repo}, ${parent}))
      AND m.repo_id=${repo} AND m.filename=${name} AND m.is_dir=0 LIMIT 2`;
  const row = rows[0];
  if (rows.length !== 1 || Number(row.overridden)) return null;
  const photo = Number(row.custom_avatar) ? await avatar(sql, settings, user, modifier, settings.avatars?.size ?? 0) : null;
  if (Number(row.custom_avatar) && !photo) return null;
  const contact = row.contact_email || modifier;
  return {
    type: "file", id, name, permission,
    ...(markdown ? { is_draft: false, has_draft: false, draft_file_path: "", draft_id: null } : {}),
    mtime, last_modified: new Date(mtime * 1000).toISOString().slice(0, 19) + "+00:00",
    last_modifier_email: modifier, last_modifier_name: row.nickname?.trim() || contact.split("@")[0],
    last_modifier_contact_email: contact, last_modifier_avatar: photo?.url ?? settings.defaultAvatar,
    size, starred: Boolean(Number(row.starred)), comment_total: Number(row.comments),
    can_edit: (text || markdown) && size <= settings.previewMax,
  };
}

type Tag = { file_tag_id: number; repo_tag_id: number; tag_name: string; tag_color: string };
type Tree = {
  oid: string;
  permission: string;
  raw_permission: string;
  encrypted?: boolean;
  entries: Array<{ id: string; encoded_thumbnail_src?: string; type: string; name: string; parent_dir?: string; starred?: boolean; file_tags?: Tag[]; modifier_email?: string | null; modifier_name?: string; modifier_contact_email?: string }>;
};

export async function folderTags(sql: SQL, repo: string, dir: string) {
  const rows = await sql`
    SELECT m.filename, f.id AS file_tag_id, t.id AS repo_tag_id, t.name AS tag_name, t.color AS tag_color
    FROM tags_fileuuidmap m JOIN file_tags_filetags f ON f.file_uuid_id=m.uuid
    JOIN repo_tags_repotags t ON t.id=f.repo_tag_id
    WHERE m.repo_id_parent_path_md5=MD5(CONCAT(${repo}, ${dir}))
      AND m.repo_id=${repo} AND t.repo_id=${repo} ORDER BY f.id`;
  const tags = new Map<string, Tag[]>();
  for (const {filename, ...tag} of rows) {
    const list = tags.get(filename) ?? [];
    list.push(tag as Tag);
    tags.set(filename, list);
  }
  return tags;
}

async function directory(sql: SQL, user: string, repo: string, query: URLSearchParams, legacy: boolean, thumbnails = false) {
  const recursive = query.get("recursive") === "1";
  const filter = query.get("t") || "";
  if (!["0", "1"].includes(query.get("recursive") ?? "0") || !["", "f", "d"].includes(filter) ||
      [...query.keys()].some(key => !["recursive", "t", "p"].includes(key))) return null;
  const dir = (query.get("p") || "").replace(/^\/+|\/+$/g, "");
  const path = dir ? "/" + dir + "/" : "/";
  const tree = await rpc<Tree>("tree", user, { repo, path, filter, recursive, thumbnails });
  const authors = [...new Set(tree.entries.map(e => e.modifier_email).filter((e): e is string => !!e))];
  if (authors.length > 1000) return null;
  const author = await authorNames(sql, authors);
  for (const entry of tree.entries) {
    if (entry.type !== "file") continue;
    entry.modifier_email ??= null;
    const who = author(entry.modifier_email || "");
    entry.modifier_name = who.name;
    entry.modifier_contact_email = who.contact;
  }
  if (!recursive) {
    const stars = await sql`SELECT path FROM base_userstarredfiles
      WHERE email=${user} AND repo_id=${repo} AND org_id=-1 AND LEFT(path, CHAR_LENGTH(${path}))=${path}`;
    const starred = new Set(stars.map(r => r.path.replace(/\/+$/, "")));
    const tags = await folderTags(sql, repo, dir ? "/" + dir : "/");
    for (const entry of tree.entries) {
      if (legacy) delete entry.parent_dir;
      if (!legacy || entry.type === "file") entry.starred = starred.has(path + entry.name);
      if (entry.type === "file" && tags.has(entry.name)) entry.file_tags = tags.get(entry.name);
    }
    tree.entries.sort((a,b) => {
      if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
      return codePointCompare(a.name.toLowerCase(), b.name.toLowerCase());
    });
  }
  return tree;
}

function thumbnailExtension(name: string) {
  const dot = name.lastIndexOf(".");
  return dot > 0 && /[^.]/.test(name.slice(0, dot)) ? name.slice(dot + 1).toLowerCase() : "";
}

// Like Seahub, advertise cached previews only. Never generate one during a listing.
async function addThumbnails(tree: Tree, user: string, repo: string, settings: Settings, size: number, extensions: string[]) {
  const images = tree.entries.filter(e => e.type === "file" && extensions.includes(thumbnailExtension(e.name)));
  const dir = settings.thumbnails.replace(/[^/]+$/, String(size));
  // Keep each request below the socket's 1 MiB limit even in large folders.
  for (let i = 0; i < images.length; i += 1000) {
    const batch = images.slice(i, i + 1000);
    const exists = await rpc<boolean[]>("files", user, { files: batch.map(e => dir + "/" + e.id) });
    batch.forEach((entry, j) => {
      if (exists[j]) entry.encoded_thumbnail_src =
        pyQuote(`thumbnail/${repo}/${size}/${entry.parent_dir!.replace(/^\/+/, "")}${entry.name}`);
    });
  }
}

// Render the api2 post-write directory listing Seahub returns for reloaddir=true.
// Returns null when any read-side check fails; callers must treat a null
// after a successful write as a 500, never a fallback.
export async function renderListing(sql: SQL, user: string, repo: string, parentDir: string) {
  const tree = await directory(sql, user, repo, new URLSearchParams({ p: parentDir }), true);
  return tree && { headers: { oid: tree.oid, dir_perm: tree.raw_permission }, body: tree.entries };
}

// JS < compares UTF-16 units; Python compares code points (differs for emoji vs U+E000+).
export function codePointCompare(x: string, y: string) {
  if (x === y) return 0;
  if (!/[\uD800-\uDFFF]/.test(x + y)) return x < y ? -1 : 1;
  const a = Array.from(x, ch => ch.codePointAt(0)!), b = Array.from(y, ch => ch.codePointAt(0)!);
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

type Library = {
  department?: string;
  id: string; name: string; size: number; version: number; encrypted: boolean;
  "last-modify": number; "last-modifier": string | null; "head-cmmt-id": string;
  "enc-version": number; salt: string | null; user: string; permission: string;
  "share-type": string; "group-id": number; "group-name": string | null;
  "is-virtual": boolean; "origin-repo-id": string | null;
};
const sections = ["mine", "shared", "group", "org"] as const;
export async function libraries(sql: SQL, user: string, query: URLSearchParams,
    settings: Pick<Settings, "checkOverrides" | "encryptedKey" | "viewOrg">) {
  const type = query.get("type");
  const wanted: readonly string[] = type ? type.split(",").map(t => t.trim()) : sections;
  if (settings.checkOverrides) {
    const overrides = await sql`SELECT 1 FROM constance_config WHERE constance_key=${settings.encryptedKey} LIMIT 1`;
    if (overrides.length) return null;
  }
  const { mine = [], shared = [], group = [], org = [] } = await rpc<Partial<Record<typeof sections[number], Library[]>>>(
    "libraries", user, { sections: sections.filter(s => wanted.includes(s)) });
  if (org.length && !settings.viewOrg) return null;
  const repos = [...mine, ...shared, ...group, ...org];
  const authors = [...new Set([user, ...repos.flatMap(r => [r.user, r["last-modifier"]])])].filter((e): e is string => !!e);
  if (authors.length > 1000 || repos.some(r => !Number.isSafeInteger(r.size))) return null;
  const author = await authorNames(sql, authors);
  const admin = new Set(shared.length ? (await sql`SELECT repo_id FROM share_extrasharepermission
    WHERE share_to=${user} AND permission='admin'`).map(r => r.repo_id) : []);
  const owner = author(user);
  const filter = query.get("nameContains")?.toLowerCase();
  const named = (list: Library[]) => list.filter(r => !filter || r.name.toLowerCase().includes(filter));
  const recent = (list: Library[]) => named(list).sort((a, b) => b["last-modify"] - a["last-modify"]);
  const common = (r: Library) => {
    const modifier = author(r["last-modifier"] ?? "");
    return {
      id: r.id, name: r.name, modifier_email: r["last-modifier"],
      modifier_name: modifier.name, modifier_contact_email: modifier.contact,
      mtime: r["last-modify"], mtime_relative: relativeTime(r["last-modify"]),
      size: r.size, encrypted: r.encrypted, root: "", head_commit_id: r["head-cmmt-id"],
      version: r.version, salt: r["enc-version"] >= 3 ? r.salt : "",
    };
  };
  const sharer = (r: Library) => {
    const from = author(r.user);
    return { share_from: r.user, share_from_name: from.name, share_from_contact_email: from.contact };
  };
  return [
    ...recent(mine).map(r => ({
      type: "repo", ...common(r), owner: user, owner_name: owner.name, owner_contact_email: owner.contact,
      size_formatted: fileSize(r.size), permission: "rw", virtual: false,
    })),
    ...recent(shared).map(r => {
      const from = author(r.user);
      return {
        type: "srepo", ...common(r), owner: r.user, owner_name: from.name, owner_nickname: from.name,
        owner_contact_email: from.contact, size_formatted: fileSize(r.size), permission: r.permission,
        share_type: r["share-type"], group_name: r.department ?? "", is_virtual: r["is-virtual"],
        origin_repo_id: r["origin-repo-id"], is_admin: admin.has(r.id),
      };
    }),
    // Seahub sends no size_formatted for group libraries and does not sort public ones.
    ...recent(group).map(r => ({
      type: "grepo", ...common(r), ...sharer(r), groupid: r["group-id"], group_name: r["group-name"],
      owner: r["group-name"], permission: r.permission,
    })),
    ...named(org).map(r => ({
      type: "grepo", ...common(r), ...sharer(r), owner: "Organization", size_formatted: fileSize(r.size),
      permission: r.permission, share_type: r["share-type"],
    })),
  ];
}

export function nativeApp(sql: SQL) {
  const app = new Hono();
  const windows = new Map<string, number[]>();
  app.get("*", async c => {
    const fallback = () => c.body(null, 418);
    if (c.req.method !== "GET" || !wantsJson(c)) return fallback();
    const settings: Settings = await Bun.file("/run/seafile-public/settings.json").json();
    if (!settings.nativeReads) return fallback();
    // Browser session reads: GET needs no CSRF. Token requests with cookies stay on Seahub.
    const web = c.req.header("Cookie") ? await readWeb() : null;
    const token = web ? await sessionUser(sql, c, web) : await tokenUser(sql, c);
    if (!token) return fallback();
    const { user } = token;
    const now = Date.now();
    const times = windows.get(user) ?? [];
    while (times.length && times[0] <= now - 60000) times.shift();
    if (times.length >= 3000) {
      const wait = Math.ceil((times[0] + 60000 - now) / 1000);
      c.header("Retry-After", String(wait));
      return c.json({ detail: `Request was throttled. Expected available in ${wait} seconds.` }, 429);
    }
    if (!windows.has(user) && windows.size >= 512) {
      for (const [key, values] of windows) if (values.at(-1)! <= now - 60000) windows.delete(key);
      if (windows.size >= 512) return fallback();
    }
    times.push(now);
    windows.set(user, times);
    const url = new URL(c.req.url);
    const params = url.searchParams;
    if (new Set(params.keys()).size !== params.size || params.has("format")) return fallback();
    let result;
    const preview = /^\/api2\/repos\/([0-9a-f-]{36})\/thumbnail\/$/.exec(url.pathname);
    if (preview) {
      const path = params.get("p"), size = params.get("size");
      // Seahub rejects video even on a cache hit. Only handle known image types.
      const config = web ?? await readWeb();
      const ext = thumbnailExtension(path?.split("/").at(-1) ?? "");
      if (params.size !== 2 || !path?.startsWith("/") || !size || !/^[1-9]\d{0,3}$/.test(size) ||
          !config?.cachedThumbnails || !ext || !config.thumbnailImages?.includes(ext))
        return fallback();
      const { data } = await rpc<{ data: string }>("thumbnail", user, { repo: preview[1], path, size: Number(size) },
        3500); // shortcut: nginx waits 4 s here, so Seahub creates slow ones; give this path its own location if that is common.
      result = Buffer.from(data, "base64");
    } else if (url.pathname === "/api2/auth/ping/") {
      if (web) return fallback(); // AuthPing is token-only.
      result = await rpc<string>("ping", user);
    } else if (url.pathname === "/api2/account/info/") {
      result = await account(sql, user, settings);
    } else if (url.pathname === "/api2/repos/") {
      if (!english(c)) return fallback();
      result = await libraries(sql, user, params, settings);
      if (result) c.header("enable_encrypted_library", settings.encryptedLibraries ? "True" : "False");
    } else if (url.pathname.endsWith("/file/detail/")) {
      const repo = /^\/api2\/repos\/([0-9a-f-]{36})\/file\/detail\/$/.exec(url.pathname)?.[1];
      if (!repo || params.size !== 1 || !params.has("p")) return fallback();
      result = await fileDetail(sql, user, repo, params.get("p")!, settings);
    } else if (url.pathname.endsWith("/metadata/")) {
      const match = /^\/api2\/repos\/([0-9a-f-]{36})\/(dir|file)\/metadata\/$/.exec(url.pathname);
      if (!match) return fallback();
      const file = match[2] === "file";
      const input = params.get("p") ?? (file ? "" : "/");
      const path = file ? input : input.replace(/\/+$/, "") || "/";
      if (!path.startsWith("/") || (file && path.endsWith("/"))) return fallback();
      result = await rpc(file ? "file-id" : "dir-id", user, { repo: match[1], path });
    } else if (url.pathname.endsWith("/dir/")) {
      const repo = /^\/(?:api2|api\/v2\.1)\/repos\/([0-9a-f-]{36})\/dir\/$/.exec(url.pathname)?.[1];
      if (!repo) return fallback();
      const thumbnails = params.get("with_thumbnail");
      const size = params.get("thumbnail_size") ?? settings.thumbnails.split("/").at(-1)!;
      if (thumbnails !== null || params.has("thumbnail_size")) {
        if (url.pathname.startsWith("/api2/") || !["true", "false"].includes(thumbnails ?? "false") ||
            !/^\d+$/.test(params.get("thumbnail_size") ?? "0")) return fallback();
        params.delete("with_thumbnail");
        params.delete("thumbnail_size");
      }
      // with_parents: also every folder above, folders before files.
      const parents = params.get("with_parents");
      if (parents !== null && (url.pathname.startsWith("/api2/") || !["true", "false"].includes(parents) || params.get("recursive") === "1")) return fallback();
      params.delete("with_parents");
      const names = parents === "true" ? (params.get("p") ?? "").split("/").filter(Boolean) : [];
      const above = names.map((_, i) => "/" + names.slice(0, i).join("/"));
      const previews = thumbnails === "true" && params.get("recursive") !== "1";
      const tree = await directory(sql, user, repo, params, url.pathname.startsWith("/api2/"), previews);
      if (!tree || above.length > 50) return fallback();
      const upper = [];
      for (const p of above) {
        upper.push(...((await directory(sql, user, repo, new URLSearchParams({ p, t: params.get("t") ?? "" }), false)) ?? fallback()).entries);
      }
      if (above.length) tree.entries = [...upper, ...tree.entries].sort((a, b) => Number(a.type === "file") - Number(b.type === "file"));
      if (previews) {
        if (typeof tree.encrypted !== "boolean" || !/^\d{1,9}$/.test(size)) return fallback();
        if (!tree.encrypted) {
          const extensions = (web ?? await readWeb())?.thumbnailExtensions;
          if (!extensions) return fallback();
          await addThumbnails(tree, user, repo, settings, Number(size), extensions);
        }
      }
      if (url.pathname.startsWith("/api2/")) {
        c.header("oid", tree.oid);
        c.header("dir_perm", params.get("recursive") === "1" ? tree.permission : tree.raw_permission);
        result = tree.entries;
      } else {
        result = params.get("recursive") === "1" ? { dirent_list: tree.entries } :
          { user_perm: tree.permission, dir_id: tree.oid, dirent_list: tree.entries };
      }
    } else if (url.pathname === "/api/v2.1/activities/") {
      result = await activityRead(sql, user, params, settings);
    } else if (/^\/api\/v2\.1\/(?:notifications|sdoc-notifications|all-notifications|sys-user-notifications\/unseen)\/$/.test(url.pathname)) {
      result = await notificationRead(sql, user, url.pathname, params, settings);
    } else if (!url.pathname.includes("/repos/")) {
      result = await clientRead(sql, user, url.pathname, params, settings, !!web);
    } else {
      const repo = /^\/api\/v2\.1\/repos\/([0-9a-f-]{36})\/file\/new_history\/$/.exec(url.pathname)?.[1];
      const path = params.get("path");
      if (!repo || !path || !/^\d+$/.test(params.get("page") ?? "1") ||
          !/^\d+$/.test(params.get("per_page") ?? "25")) return fallback();
      const days = await rpc<number>("history", user, { repo, path });
      result = await readHistory(sql, { repo, path, days, page: Number(params.get("page") ?? 1),
        count: Number(params.get("per_page") ?? 25), defaultAvatar: settings.defaultAvatar });
      if (result?.data.some(row => row.creator_avatar_url === null)) return fallback();
      c.header("X-Seafile-History", "hono");
    }
    if (result == null) return fallback();
    if (!await touchDevice(sql, c, token)) return fallback();
    // Last, so that a request falling back to Seahub is not counted twice.
    if (url.pathname === "/api2/repos/") {
      await rpc("login-event", user).catch(() => console.warn("user-login event not published"));
    }
    c.header("X-Seafile-Backend", "hono");
    c.header("Cache-Control", "private, no-store");
    c.header("Vary", "Authorization, Cookie");
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    if (Buffer.isBuffer(result)) return c.body(result, 200, { "Content-Type": "image/jpeg" });
    return c.json(result);
  });
  app.onError((err, c) => {
    console.warn("native read unavailable", (err as { code?: string }).code ?? err.name);
    return c.body(null, 418);
  });
  return app;
}
