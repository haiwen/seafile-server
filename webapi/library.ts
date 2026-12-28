import type { Context, Hono } from "hono";
import type { SQL } from "bun";
import { createHash, randomUUID } from "node:crypto";
import { avatar } from "./client";
import { authorNames, libraries, rpc, type Settings } from "./native";
import type { Helpers } from "./repos";
import { REPO, Fallback, dirname, fallback, form, isJson, isoTime, query } from "./writes";
import { ccnet, sameConstance } from "./web";

// What the web app loads and sets for one library besides its folder listings.
type Library = {
  constance: string; onlyOffice: boolean | null; snapshotLabels: boolean; resumable: boolean; resetPasswords: boolean;
  cleanTrash: boolean; restore: boolean; historySetting: boolean; notifier: boolean;
};
export type LibrarySettings = Settings & { library?: Library | null };
type Auth = { user: string; settings: LibrarySettings; library: Library };
type Commit = { [key: string]: any };

// Spelled out: REPO is not ready yet while the modules load each other.
export const V21 = "/api/v2.1/repos/:repo{[0-9a-f-]{36}}/";
// normalize_file_path and normalize_dir_path without the final slash. Go rejects anything path.Clean would change.
export const clean = (p: string) => "/" + p.replace(/^\/+|\/+$/g, "");
export const base = (p: string) => p.slice(p.lastIndexOf("/") + 1);
export const STATUS = ["normal", "read-only"];

export function libraryTools(app: Hono, sql: SQL, { guard, reply, call }: Helpers) {
  async function begin(c: Context): Promise<Auth> {
    const { user, settings } = await guard(c);
    const { library } = settings as LibrarySettings;
    return { user, settings: settings as LibrarySettings, library: library ?? fallback() };
  }
  // Some of these scan a library's whole history.
  const ask = <T>(op: string, user: string, args: object) => rpc<T>("w/library", user, { op, path: "/", ...args }, 25000);
  const change = <T>(op: string, user: string, args: object) => call<T>("library", user, { op, path: "/", ...args });
  // A read changes nothing, so Seahub can answer after any failure.
  const read = (path: string, allowed: string[], handler: (auth: Auth, get: (key: string) => string | null, c: Context) => Promise<unknown>) =>
    app.get(path, async c => {
      const auth = await begin(c);
      try {
        return reply(c, await handler(auth, query(c, allowed), c));
      } catch (err) {
        if (!(err instanceof Fallback)) console.warn("library read unavailable", (err as { code?: string }).code ?? (err as Error).name);
        return fallback();
      }
    });
  // The caller's rows of the tables behind is_repo_admin.
  async function admin(repo: string, user: string) {
    const users = await sql`SELECT 1 FROM share_extrasharepermission WHERE repo_id=${repo} AND share_to=${user} AND permission='admin' LIMIT 1`;
    const groups = await sql`SELECT group_id FROM share_extragroupssharepermission WHERE repo_id=${repo} AND permission='admin'`;
    return { admin: users.length > 0, adminGroups: groups.map(r => Number(r.group_id)) };
  }
  return { begin, ask, change, read, admin };
}

export function libraryRoutes(app: Hono, sql: SQL, helpers: Helpers) {
  const { reply } = helpers;
  const { begin, ask, change, read, admin } = libraryTools(app, sql, helpers);
  const picture = async (settings: Settings, user: string, email: string) =>
    (await avatar(sql, settings, user, email, settings.avatars?.size ?? 0) ?? fallback()).url;

  // get_user_common_info of each user.
  async function people(settings: Settings, user: string, emails: string[]) {
    if (emails.length > 200) fallback();
    const author = await authorNames(sql, emails);
    const out = [];
    for (const email of emails) {
      const { name, contact } = author(email);
      out.push({ email, name, contact_email: contact, avatar_url: await picture(settings, user, email) });
    }
    return out;
  }

  const root = (user: string, repo: string, path = "/") => ask<{ perm: string; virtual: boolean }>("root", user, { repo, path });
  async function writable(user: string, repo: string, path = "/") {
    const { perm, virtual } = await root(user, repo, path);
    // Seahub files the tags of a shared subfolder under its origin.
    if (perm !== "rw" || virtual) fallback();
  }
  // The id Seahub gave a file, which its tags, participants and relations refer to.
  const uuidOf = async (db: SQL, repo: string, path: string) => (await db`SELECT uuid FROM tags_fileuuidmap
    WHERE repo_id_parent_path_md5=${pathHash(repo, path)} AND filename=${base(path)} AND is_dir=0`)[0]?.uuid as string | undefined;

  // RepoView.get.
  read(V21, [], async ({ user, settings, library }, _, c) => {
    const repo = c.req.param("repo")!;
    if (library.onlyOffice === null) fallback();
    const info = await ask<{ repo: Commit; perm: string; owner: string; department: string; admin: boolean; no_quota: boolean; shared: boolean; locked: boolean }>(
      "view", user, { repo, ...await admin(repo, user) });
    const r = info.repo;
    if (![r.size, r["file-count"], r["last-modify"]].every(Number.isSafeInteger)) fallback();
    const owner = (await authorNames(sql, [info.owner]))(info.owner);
    const monitored = await sql`SELECT 1 FROM base_usermonitoredrepos WHERE email=${user} AND repo_id=${repo} LIMIT 1`;
    return {
      repo_id: r.id, repo_name: r.name, repo_type: r["repo-type"], owner_email: info.owner, owner_name: info.department || owner.name,
      owner_contact_email: owner.contact, owner_avatar: await picture(settings, user, info.owner),
      size: r.size, encrypted: r.encrypted, file_count: r["file-count"], permission: info.perm, no_quota: info.no_quota,
      is_admin: info.admin, is_virtual: r["is-virtual"], has_been_shared_out: info.shared, lib_need_decrypt: info.locked,
      last_modified: isoTime(r["last-modify"]), status: STATUS[r.status] ?? "", enable_onlyoffice: library.onlyOffice,
      monitored: monitored.length > 0,
    };
  });

  // ReposView.get. Its `type` parameter repeats.
  app.get("/api/v2.1/repos/", async c => {
    const { user, settings, library } = await begin(c);
    try {
      const params = new URL(c.req.url).searchParams;
      const types = params.getAll("type").map(t => t.trim());
      if ([...params.keys()].some(k => k !== "type") || library.onlyOffice === null) fallback();
      const repos = await libraryList(sql, user, settings, library.onlyOffice!, types, email => picture(settings, user, email));
      await rpc("login-event", user).catch(() => console.warn("user-login event not published"));
      return reply(c, { repos });
    } catch (err) {
      if (!(err instanceof Fallback)) console.warn("library list unavailable", (err as { code?: string }).code ?? (err as Error).name);
      return fallback();
    }
  });

  // DirDetailView.get. Extended properties add sums from the metadata server.
  read(V21 + "dir/detail/", ["path"], async ({ user }, get, c) => {
    const repo = c.req.param("repo")!, path = clean(get("path") ?? "");
    if (path === "/") fallback();
    const d = await ask<{ perm: string; name: string; mtime: number }>("dirent", user, { repo, path });
    if ((await sql`SELECT 1 FROM repo_metadata WHERE repo_id=${repo} AND enabled=1 LIMIT 1`).length) fallback();
    return { repo_id: repo, path: path + "/", name: d.name, mtime: isoTime(d.mtime), permission: d.perm };
  });

  // RepoTagsView.
  type Tag = { id: number; repo_id: string; name: string; color: string };
  const tagInfo = (t: Tag) => ({ repo_tag_id: Number(t.id), repo_id: t.repo_id, tag_name: t.name, tag_color: t.color });
  read(V21 + "repo-tags/", ["include_file_count"], async ({ user }, get, c) => {
    const repo = c.req.param("repo")!, count = get("include_file_count") ?? "true";
    if (!["true", "false"].includes(count)) fallback();
    await root(user, repo);
    const counts = new Map(count === "false" ? [] : (await sql`SELECT f.repo_tag_id, COUNT(*) AS files FROM file_tags_filetags f
      JOIN repo_tags_repotags t ON t.id=f.repo_tag_id WHERE t.repo_id=${repo} GROUP BY f.repo_tag_id`)
      .map(r => [Number(r.repo_tag_id), Number(r.files)] as const));
    const tags: Tag[] = await sql`SELECT id, repo_id, name, color FROM repo_tags_repotags WHERE repo_id=${repo}`;
    return { repo_tags: tags.map(t => ({ ...tagInfo(t), files_count: counts.get(Number(t.id)) ?? 0 })) };
  });
  async function tagForm(c: Context) {
    const data = await form(c, true);
    const name = data("name") || fallback(), color = data("color") || fallback();
    if ([...name].length > 255 || [...color].length > 255) fallback();
    return { name, color };
  }
  app.post(V21 + "repo-tags/", async c => {
    const { user } = await begin(c);
    const repo = c.req.param("repo");
    query(c, []);
    const { name, color } = await tagForm(c);
    await writable(user, repo);
    if ((await sql`SELECT 1 FROM repo_tags_repotags WHERE repo_id=${repo} AND name=${name} LIMIT 1`).length) fallback();
    const id = await insert(sql, tx => tx`INSERT INTO repo_tags_repotags (repo_id, name, color) VALUES (${repo}, ${name}, ${color})`);
    return reply(c, { repo_tag: tagInfo({ id, repo_id: repo, name, color }) }, 201);
  });
  // Seahub looks a tag up by id alone, so one of another library stays there.
  const TAG = V21 + "repo-tags/:tag{[1-9][0-9]{0,8}}/";
  const ownTag = async (repo: string, tag: string | number) =>
    (await sql`SELECT 1 FROM repo_tags_repotags WHERE id=${tag} AND repo_id=${repo}`).length ? Number(tag) : fallback();
  app.put(TAG, async c => {
    const { user } = await begin(c);
    const repo = c.req.param("repo");
    query(c, []);
    const { name, color } = await tagForm(c);
    await writable(user, repo);
    const id = await ownTag(repo, c.req.param("tag"));
    await sql`UPDATE repo_tags_repotags SET name=${name}, color=${color} WHERE id=${id} AND repo_id=${repo}`;
    return reply(c, { repo_tag: tagInfo({ id, repo_id: repo, name, color }) });
  });
  app.delete(TAG, async c => {
    const { user } = await begin(c);
    const repo = c.req.param("repo");
    query(c, []);
    await writable(user, repo);
    const id = await ownTag(repo, c.req.param("tag"));
    await sql.begin(async tx => {
      await tx`DELETE FROM file_tags_filetags WHERE repo_tag_id=${id}`;
      await tx`DELETE FROM repo_tags_repotags WHERE id=${id} AND repo_id=${repo}`;
    });
    return reply(c, { success: "true" });
  });

  // RepoFileTagsView, RepoFileTagView and TaggedFilesView.
  read(V21 + "file-tags/", ["file_path"], async ({ user }, get, c) => {
    const repo = c.req.param("repo")!, path = clean(get("file_path") ?? "");
    if (path === "/" || (await root(user, repo, path)).virtual) fallback();
    const uuid = await uuidOf(sql, repo, path);
    const tags = uuid ? await sql`SELECT f.id, f.repo_tag_id, t.name, t.color FROM file_tags_filetags f
      JOIN repo_tags_repotags t ON t.id=f.repo_tag_id WHERE f.file_uuid_id=${uuid}` : [];
    return { file_tags: tags.map(t => ({
      file_tag_id: Number(t.id), repo_tag_id: Number(t.repo_tag_id), tag_name: t.name, tag_color: t.color })) };
  });
  app.post(V21 + "file-tags/", async c => {
    const { user } = await begin(c);
    const repo = c.req.param("repo");
    query(c, []);
    const data = await form(c, true);
    const path = clean(data("file_path") ?? ""), wanted = data("repo_tag_id") ?? "";
    if (path === "/" || !/^[1-9]\d{0,8}$/.test(wanted)) fallback();
    await writable(user, repo, path);
    const tag = await ownTag(repo, wanted);
    let uuid = await uuidOf(sql, repo, path);
    if (uuid && (await sql`SELECT 1 FROM file_tags_filetags WHERE file_uuid_id=${uuid} AND repo_tag_id=${tag} LIMIT 1`).length) fallback();
    const id = await insert(sql, async tx => {
      if (!uuid) {
        uuid = randomUUID().replaceAll("-", "");
        await tx`INSERT INTO tags_fileuuidmap (uuid, repo_id, repo_id_parent_path_md5, parent_path, filename, is_dir)
          VALUES (${uuid}, ${repo}, ${pathHash(repo, path)}, ${dirname(path)}, ${base(path)}, 0)`;
      }
      await tx`INSERT INTO file_tags_filetags (repo_tag_id, file_uuid_id) VALUES (${tag}, ${uuid})`;
    });
    return reply(c, { file_tag: { file_tag_id: id, repo_tag_id: tag } }, 201);
  });
  app.delete(V21 + "file-tags/:tag{[1-9][0-9]{0,8}}/", async c => {
    const { user } = await begin(c);
    const repo = c.req.param("repo"), id = Number(c.req.param("tag"));
    query(c, []);
    await writable(user, repo);
    if (!(await sql`SELECT 1 FROM file_tags_filetags f JOIN tags_fileuuidmap m ON m.uuid=f.file_uuid_id
      WHERE f.id=${id} AND m.repo_id=${repo}`).length) fallback();
    await sql`DELETE FROM file_tags_filetags WHERE id=${id}`;
    return reply(c, { success: "true" });
  });
  read(V21 + "tagged-files/:tag{[1-9][0-9]{0,8}}/", [], async ({ user }, _, c) => {
    const repo = c.req.param("repo")!;
    if ((await root(user, repo)).virtual) fallback();
    const tag = await ownTag(repo, c.req.param("tag")!);
    const files = await sql`SELECT f.id, m.repo_id, m.parent_path, m.filename FROM file_tags_filetags f
      JOIN tags_fileuuidmap m ON m.uuid=f.file_uuid_id WHERE f.repo_tag_id=${tag}`;
    if (!files.length) return {};
    if (files.length > 1000 || files.some(f => f.repo_id !== repo)) fallback();
    const found = await ask<({ size: number; mtime: number; modifier: string } | null)[]>("dirents", user,
      { repo, paths: files.map(f => f.parent_path.replace(/\/$/, "") + "/" + f.filename) });
    const author = await authorNames(sql, [...new Set(found.flatMap(d => d?.modifier ? [d.modifier] : []))]);
    return { tagged_files: files.map((f, i) => {
      const d = found[i], id = Number(f.id);
      if (!d) return { file_deleted: true, file_tag_id: id, filename: f.filename };
      const who = author(d.modifier);
      return { file_tag_id: id, parent_path: f.parent_path, filename: f.filename, size: d.size, mtime: d.mtime,
        last_modified: isoTime(d.mtime), modifier_email: d.modifier, modifier_contact_email: who.contact, modifier_name: who.name };
    }) };
  });

  // RepoRelatedUsersView.get.
  read(V21 + "related-users/", [], async ({ user, settings }, _, c) => {
    const users = await ask<string[]>("users", user, { repo: c.req.param("repo") });
    const active = await sql`SELECT email FROM ${sql(ccnet)}.EmailUser
      WHERE email IN ${sql(users)} AND is_active=1 AND email NOT LIKE '%@seafile_group'`;
    return { user_list: await people(settings, user, active.map(r => r.email)) };
  });

  // Seahub gives a file an id when these two first ask for it, so only a known file is answered here.
  const knownFile = async (user: string, repo: string, path: string) => {
    if (path === "/" || (await root(user, repo, path)).virtual) fallback();
    return await uuidOf(sql, repo, path) ?? fallback();
  };
  read(V21 + "file/participants/", ["path"], async ({ user, settings }, get, c) => {
    const uuid = await knownFile(user, c.req.param("repo")!, clean(get("path") ?? ""));
    const rows = await sql`SELECT id, uuid_id, username FROM file_participants_fileparticipant WHERE uuid_id=${uuid}`;
    return { participant_list: await people(settings, user, rows.map(r => r.username)) };
  });
  // Relations may lead to libraries the caller cannot open, which Seahub does not check.
  read("/api/v2.1/related-files/", ["repo_id", "file_path"], async ({ user }, get) => {
    const uuid = await knownFile(user, get("repo_id") || fallback(), clean(get("file_path") ?? ""));
    if ((await sql`SELECT 1 FROM related_files_relatedfiles WHERE o_uuid_id=${uuid} OR r_uuid_id=${uuid} LIMIT 1`).length) fallback();
    return { related_files: [] };
  });

  read("/api/v2.1/recent-added-files/", ["days"], async ({ user, settings }, get) => {
    const days = get("days") ?? "3";
    if (!settings.libraries?.activities || !/^\d{1,4}$/.test(days)) fallback();
    await rpc("ping", user);
    const ids = await sql`SELECT activity_id FROM UserActivity WHERE username=${user}
      AND timestamp BETWEEN UTC_TIMESTAMP(6) - INTERVAL ${Number(days)} DAY AND UTC_TIMESTAMP(6)`;
    if (ids.length > 10000) fallback();
    const rows = ids.length ? await sql`SELECT op_type, obj_type, repo_id, path, DATE_FORMAT(timestamp, '%Y-%m-%dT%H:%i:%s') AS time
      FROM Activity WHERE id IN ${sql(ids.map(r => r.activity_id))} ORDER BY timestamp` : [];
    return { recent_added_files: rows.filter(r => r.op_type === "create" && r.obj_type === "file")
      .map(r => ({ repo_id: r.repo_id, path: r.path, added_time: r.time })) };
  });

  // RepoFileUploadedBytesView.get. Seahub checks no permission; without one the request stays there.
  read(V21 + "file-uploaded-bytes/", ["parent_dir", "file_name", "file_mtime"], async ({ user, library }, get, c) => {
    const parent = get("parent_dir") ?? "", name = get("file_name") ?? "", time = get("file_mtime");
    const mtime = time ? isoSeconds(time) : 0;
    if (!parent.startsWith("/") || !name || mtime === null) fallback();
    const uploadedBytes = await ask<number>("offset", user, { repo: c.req.param("repo"), path: clean(parent), paths: [name], time: mtime });
    if (library.resumable) c.header("Accept-Ranges", "bytes");
    return { uploadedBytes };
  });

  read(V21 + "custom-share-permissions/", [], async ({ user }, _, c) => {
    const repo = c.req.param("repo")!;
    await root(user, repo);
    const rows = await sql`SELECT id, name, description, permission FROM custom_share_permission WHERE repo_id=${repo}`;
    return { permission_list: rows.map(r => ({
      id: Number(r.id), name: r.name, description: r.description, permission: JSON.parse(r.permission) })) };
  });

  // A day count as Seahub's int() reads it. The number 0 is falsy there and refused.
  async function dayCount(c: Context, key: string) {
    const data = isJson(c) ? fallback() : await form(c, false);
    const value = data(key) ?? "";
    return /^-?\d{1,5}$/.test(value) ? Number(value) : fallback();
  }

  // RepoAutoDeleteView.
  read(V21 + "auto-delete/", [], async ({ user }, _, c) => {
    const repo = c.req.param("repo")!;
    await ask("share", user, { repo });
    const [row] = await sql`SELECT days FROM repo_auto_delete WHERE repo_id=${repo}`;
    return { auto_delete_days: row ? row.days : 0 };
  });
  app.put(V21 + "auto-delete/", async c => {
    const { user } = await begin(c);
    const repo = c.req.param("repo");
    query(c, []);
    const days = await dayCount(c, "auto_delete_days");
    if (days < 0) fallback();
    await ask("admin", user, { repo, ...await admin(repo, user) });
    await sql`INSERT INTO repo_auto_delete (repo_id, days) VALUES (${repo}, ${days}) ON DUPLICATE KEY UPDATE days=${days}`;
    return reply(c, { auto_delete_days: days });
  });

  // api2 RepoHistoryLimit.
  read("/api2" + REPO + "history-limit/", [], async ({ user }, _, c) =>
    ({ keep_days: await ask<number>("limit", user, { repo: c.req.param("repo") }) }));
  app.put("/api2" + REPO + "history-limit/", async c => {
    const { user, library } = await begin(c);
    query(c, []);
    const days = await dayCount(c, "keep_days");
    if (!library.historySetting || !await sameConstance(sql, library)) fallback();
    return reply(c, { keep_days: await change<number>("limit-set", user, { repo: c.req.param("repo"), days }) });
  });

  // RepoSetPassword.post: unlock an encrypted library.
  app.post(V21 + "set-password/", async c => {
    const { user, library } = await begin(c);
    query(c, []);
    const password = (await form(c, true))("password");
    if (!password || library.resetPasswords) fallback();
    await change("password", user, { repo: c.req.param("repo"), password });
    return reply(c, { success: true });
  });

  // ReposAsyncBatchMoveItemView and ReposAsyncBatchCopyItemView: transfers between two libraries.
  type Started = { background: boolean; task: string };
  const strip = (p: string) => p.replace(/(.)\/+$/, "$1");
  for (const task of ["move", "copy"]) app.post(`/api/v2.1/repos/async-batch-${task}-item/`, async c => {
    const { user } = await begin(c);
    query(c, []);
    const data = isJson(c) ? await c.req.json().catch(fallback) : fallback();
    const { src_repo_id: repo, src_parent_dir: dir, src_dirents: paths, dst_repo_id: dstRepo, dst_parent_dir: dst } = data ?? fallback();
    if (![repo, dir, dstRepo, dst].every(v => typeof v === "string" && v) || !Array.isArray(paths) || !paths.length ||
        // Seahub also moves the images of a SeaDoc.
        !paths.every(n => typeof n === "string" && !/\.sdoc$/i.test(n))) fallback();
    const { background, task: id } = await change<Started>("transfer", user, { task, repo, path: strip(dir), paths, dstRepo, dst: strip(dst) });
    return reply(c, { task_id: background ? id : "" });
  });

  // CopyMoveTaskView and QueryCopyMoveProgressView.
  app.post("/api/v2.1/copy-move-task/", async c => {
    const { user } = await begin(c);
    query(c, []);
    const data = await form(c, true);
    const [repo, dir, name, dstRepo, dst] = ["src_repo_id", "src_parent_dir", "src_dirent_name", "dst_repo_id", "dst_parent_dir"]
      .map(key => data(key) || fallback());
    const task = data("operation")?.toLowerCase(), kind = data("dirent_type")?.toLowerCase();
    if (!["move", "copy"].includes(task!) || !["file", "dir"].includes(kind!) || (dst + name).length > 4096) fallback();
    const { background, task: id } = await change<Started>("transfer", user,
      { task, kind, repo, path: strip(dir), paths: [name], dstRepo, dst: strip(dst) });
    return reply(c, background ? { task_id: id } : {});
  });
  app.delete("/api/v2.1/copy-move-task/", async c => {
    const { user } = await begin(c);
    query(c, []);
    await change("cancel", user, { task: (await form(c, true))("task_id") || fallback() });
    return reply(c, { success: true });
  });
  // Seahub forgets a finished task once it was reported, so a lost answer must not be asked for again.
  app.get("/api/v2.1/query-copy-move-progress/", async c => {
    const { user } = await begin(c);
    const { done, total, canceled, failed, successful } = await change<Commit>("task", user, { task: query(c, ["task_id"])("task_id") || fallback() });
    return reply(c, { done, total, canceled, failed, successful });
  });
}

// FileUUIDMap.md5_repo_id_parent_path of a file's folder.
export const pathHash = (repo: string, path: string) => createHash("md5").update(repo + dirname(path)).digest("hex");

const insert = (sql: SQL, work: (tx: SQL) => PromiseLike<unknown>): Promise<number> => sql.begin(async tx => {
  await work(tx);
  const [{ id }] = await tx`SELECT LAST_INSERT_ID() AS id`;
  return Number(id);
});

// The spelling of the web app. Seahub accepts all of ISO 8601.
export function isoSeconds(text: string) {
  const [, local] = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(text) ?? [];
  const day = local ? new Date(local + "Z") : null;
  return day && !isNaN(+day) && day.toISOString().slice(0, 19) === local ? Date.parse(text) / 1000 : null;
}

async function libraryList(sql: SQL, user: string, settings: Settings, onlyOffice: boolean, types: string[], picture: (email: string) => Promise<string>) {
  const wanted = (type: string) => !types.length || types.includes(type);
  type Repo = { [key: string]: any };
  const sections = ([["mine", "mine"], ["shared", "shared"], ["group", "group"], ["public", "org"]] as const).filter(([type]) => wanted(type));
  const found = await rpc<Record<string, Repo[]>>("libraries", user, { sections: sections.map(([, section]) => section) });
  const all = Object.values(found).flat();
  if (all.length > 5000 || (found.org?.length && !settings.viewOrg) ||
      all.some(r => !Number.isSafeInteger(r.size) || !Number.isSafeInteger(r["last-modify"]))) fallback();
  const author = await authorNames(sql, [...new Set([user, ...all.flatMap(r => [r.user, r["last-modifier"]])])].filter(Boolean));
  const ids = async (rows: PromiseLike<any[]>) => new Set((await rows).map(r => r.repo_id as string));
  const starred = await ids(sql`SELECT repo_id FROM base_userstarredfiles WHERE email=${user} AND path='/'`);
  const monitored = await ids(sql`SELECT repo_id FROM base_usermonitoredrepos WHERE email=${user}`);
  const admin = await ids(sql`SELECT repo_id FROM share_extrasharepermission WHERE share_to=${user} AND permission='admin'`);
  const pictures = new Map<string, string>();
  const out = [];
  for (const [type, section] of sections) {
    const repos = found[section];
    if (type !== "public") repos.sort((a, b) => b["last-modify"] - a["last-modify"]);
    for (const r of repos) {
      const email = type === "mine" ? user : r.user;
      if (type !== "group" && !pictures.has(email)) pictures.set(email, await picture(email));
      const owner = author(email), modifier = author(r["last-modifier"]);
      out.push({
        type, ...(type === "group" ? { group_id: r["group-id"], group_name: r["group-name"] } : {
          owner_email: email, owner_name: r.department || owner.name, owner_contact_email: r.department ? "" : owner.contact, owner_avatar: pictures.get(email) }),
        repo_id: r.id, repo_name: r.name, last_modified: isoTime(r["last-modify"]), modifier_email: r["last-modifier"],
        modifier_name: modifier.name, modifier_contact_email: modifier.contact, size: r.size, encrypted: r.encrypted,
        permission: type === "mine" ? "rw" : r.permission, starred: starred.has(r.id),
        ...(type === "public" ? {} : { monitored: monitored.has(r.id) }), status: STATUS[r.status] ?? "",
        salt: r["enc-version"] >= 3 ? r.salt : "", enable_onlyoffice: onlyOffice,
        ...(type === "shared" ? { is_admin: admin.has(r.id) } : {}),
      });
    }
  }
  return out;
}
