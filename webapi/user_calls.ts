import type { Context, Hono } from "hono";
import type { SQL } from "bun";
import { randomBytes, randomUUID } from "node:crypto";
import { avatar } from "./client";
import { base, clean, libraryTools, pathHash, V21, type LibrarySettings } from "./library";
import { authorNames, rpc } from "./native";
import { pyJson, type Helpers } from "./repos";
import { sameConstance } from "./web";
import { dirname, fallback, form, isoTime, query, WriteFailed } from "./writes";

// Smaller calls of the web app around one library: internal links, API tokens, file comments and
// whom a folder is shared with.
const ID = /^[1-9]\d{0,8}$/;
const dashed = (uuid: string) => uuid.replace(/^(.{8})(.{4})(.{4})(.{4})/, "$1-$2-$3-$4-");
// Some of these tables cannot store characters outside the BMP.
const storable = (text: string) => /[\u{10000}-\u{10ffff}]/u.test(text) ? fallback() : text;
const now = () => new Date().toISOString().slice(0, 23).replace("T", " ");
const seconds = (time: string) => isoTime(Date.parse(time.replace(" ", "T") + "Z") / 1000);
// Python json.dumps of a flat dict.
const dumps = (data: Record<string, string | number | boolean>) =>
  `{${Object.entries(data).map(([k, v]) => `"${k}": ${typeof v === "string" ? pyJson(v) : v}`).join(", ")}}`;

export function userCallRoutes(app: Hono, sql: SQL, helpers: Helpers) {
  const { reply } = helpers;
  const { begin, ask, read } = libraryTools(app, sql, helpers);
  // Nothing before the first statement of `work` may have changed anything, and nothing after it is repeated.
  const change = <T>(work: (tx: SQL) => Promise<T>): Promise<T> => sql.begin(work).catch(err => {
    console.warn("change failed", err.code ?? err.name);
    throw new WriteFailed();
  });
  const lastId = async (tx: SQL) => Number((await tx`SELECT LAST_INSERT_ID() AS id`)[0].id);

  // SmartLink.get, which gives a file or folder its id when it has none.
  app.get("/api/v2.1/smart-link/", async c => {
    const { user, settings } = await begin(c);
    const { links } = settings as { links?: { url: string; constance: string } | null };
    const get = query(c, ["repo_id", "path", "is_dir"]);
    const repo = get("repo_id") ?? "", path = clean(get("path") ?? ""), kind = (get("is_dir") ?? "").toLowerCase();
    if (!links || !await sameConstance(sql, links) || path === "/" || !["true", "false"].includes(kind)) return fallback();
    const folder = kind === "true";
    // A shared subfolder is filed under its origin.
    if ((await ask<{ virtual: boolean }>("root", user, { repo, path: folder ? "/" : path })).virtual) fallback();
    if (folder) await ask("dirent", user, { repo, path });
    let [uuid] = (await sql`SELECT uuid FROM tags_fileuuidmap WHERE repo_id_parent_path_md5=${pathHash(repo, path)}
      AND filename=${base(path)} AND is_dir=${folder ? 1 : 0}`).map(r => r.uuid as string);
    if (!uuid) {
      storable(path);
      uuid = randomUUID().replaceAll("-", "");
      await change(tx => tx`INSERT INTO tags_fileuuidmap (uuid, repo_id, repo_id_parent_path_md5, parent_path, filename, is_dir)
        VALUES (${uuid}, ${repo}, ${pathHash(repo, path)}, ${dirname(path)}, ${base(path)}, ${folder ? 1 : 0})`);
    }
    return reply(c, { smart_link: `${links.url}/smart-link/${dashed(uuid)}/`, smart_link_token: dashed(uuid), name: base(path) });
  });
  read("/api/v2.1/smart-links/:token{[0-9a-f-]{36}}/", [], async ({ user }, _, c) => {
    const [row] = await sql`SELECT repo_id, parent_path, filename, is_dir FROM tags_fileuuidmap
      WHERE uuid=${c.req.param("token")!.replaceAll("-", "")}`;
    if (!row) return fallback();
    await ask("root", user, { repo: row.repo_id });
    return { repo_id: row.repo_id, path: row.parent_path.replace(/\/$/, "") + "/" + row.filename, is_dir: Number(row.is_dir) === 1 };
  });

  // RepoShareInfoView.get.
  read(V21 + "share-info/", ["path"], async ({ user }, get, c) => {
    const { users, groups } = await rpc<{ users: { user: string }[]; groups: { group: number }[] }>("w/share", user,
      { op: "list", repo: c.req.param("repo"), path: get("path") ?? "/" });
    return { shared_user_emails: users.map(u => u.user), shared_group_ids: groups.map(g => g.group) };
  });

  // RepoAPITokensView and RepoAPITokenView: for the owner. Go keeps department libraries in Seahub.
  type Token = { repo_id: string; app_name: string; generated_by: string; permission: string; token: string };
  const token = ({ repo_id, app_name, generated_by, permission, token }: Token) => ({ repo_id, app_name, generated_by, permission, api_token: token });
  const owned = (user: string, repo: string) => ask("admin", user, { repo });
  read(V21 + "repo-api-tokens/", [], async ({ user }, _, c) => {
    const repo = c.req.param("repo")!;
    await owned(user, repo);
    return { repo_api_tokens: (await sql`SELECT repo_id, app_name, generated_by, permission, token FROM repo_api_tokens
      WHERE repo_id=${repo} ORDER BY generated_at DESC`).map(token) };
  });
  const APP = V21 + "repo-api-tokens/:app{[^/]+}/";
  // The row a name refers to, as the database compares names.
  const named = async (repo: string, app: string): Promise<(Token & { id: number }) | undefined> => (await sql`
    SELECT id, repo_id, app_name, generated_by, permission, token FROM repo_api_tokens
    WHERE app_name=${app} AND repo_id=${repo} ORDER BY id LIMIT 1`)[0];
  app.post(V21 + "repo-api-tokens/", async c => {
    const { user } = await begin(c);
    query(c, []);
    const repo = c.req.param("repo"), data = await form(c, true);
    const app_name = storable(data("app_name") ?? ""), permission = data("permission") || "rw";
    if (!app_name || [...app_name].length > 255 || !["r", "rw"].includes(permission)) fallback();
    await owned(user, repo);
    if (await named(repo, app_name)) fallback();
    const row = { repo_id: repo, app_name, generated_by: user, permission, token: randomBytes(20).toString("hex") };
    await change(tx => tx`INSERT INTO repo_api_tokens (repo_id, app_name, token, generated_at, generated_by, last_access, permission)
      VALUES (${repo}, ${app_name}, ${row.token}, UTC_TIMESTAMP(), ${user}, UTC_TIMESTAMP(), ${permission})`);
    return reply(c, token(row));
  });
  app.put(APP, async c => {
    const { user } = await begin(c);
    query(c, []);
    const repo = c.req.param("repo"), permission = (await form(c, true))("permission") ?? "";
    if (!["r", "rw"].includes(permission)) fallback();
    await owned(user, repo);
    const row = await named(repo, c.req.param("app")) ?? fallback();
    await change(tx => tx`UPDATE repo_api_tokens SET permission=${permission}, last_access=UTC_TIMESTAMP() WHERE id=${row.id}`);
    return reply(c, token({ ...row, permission }));
  });
  app.delete(APP, async c => {
    const { user } = await begin(c);
    query(c, []);
    const repo = c.req.param("repo");
    await owned(user, repo);
    const row = await named(repo, c.req.param("app")) ?? fallback();
    await change(tx => tx`DELETE FROM repo_api_tokens WHERE id=${row.id}`);
    return reply(c, { success: true });
  });

  // FileCommentsView, FileCommentView, FileCommentRepliesView and FileCommentReplyView.
  const COMMENTS = V21 + "file/:file{[0-9a-f-]{36}}/comments/", COMMENT = COMMENTS + ":comment{[1-9][0-9]{0,8}}/";
  const REPLIES = COMMENT + "replies/", REPLY = REPLIES + ":reply{[1-9][0-9]{0,8}}/";
  type File = { id: string; repo_id: string; parent_path: string; filename: string };
  // Seahub lets a member of any library read and change the comments of every file. Here the file must be of this one.
  async function commented(user: string, c: Context): Promise<File> {
    const repo = c.req.param("repo")!, id = c.req.param("file")!;
    if (dashed(id.replaceAll("-", "")) !== id) fallback();
    await ask("share", user, { repo });
    const [row] = await sql`SELECT repo_id, parent_path, filename FROM tags_fileuuidmap WHERE uuid=${id.replaceAll("-", "")}`;
    return row?.repo_id === repo ? { id, repo_id: repo, parent_path: row.parent_path, filename: row.filename } : fallback();
  }
  // user_to_dict of each author.
  async function people(settings: LibrarySettings, user: string, emails: string[]) {
    const all = [...new Set(emails)], out = new Map<string, Record<string, string>>();
    if (all.length > 200) fallback();
    const author = await authorNames(sql, all);
    for (const email of all) {
      const image = await avatar(sql, settings, user, email, settings.avatars?.size ?? 0) ?? fallback();
      out.set(email, { user_name: author(email).name, user_email: email, user_contact_email: author(email).contact, avatar_url: image.url });
    }
    return (email: string) => out.get(email)!;
  }
  const rowsOf = {
    comment: (where: ReturnType<SQL>) => sql`SELECT id, author, comment, detail, resolved, TIMESTAMPDIFF(SECOND, '1970-01-01', created_at) AS created,
      TIMESTAMPDIFF(SECOND, '1970-01-01', updated_at) AS updated FROM base_filecomment WHERE ${where}`,
    reply: (where: ReturnType<SQL>) => sql`SELECT id, author, reply, type, comment_id, doc_uuid, TIMESTAMPDIFF(SECOND, '1970-01-01', created_at) AS created,
      TIMESTAMPDIFF(SECOND, '1970-01-01', updated_at) AS updated FROM sdoc_comment_reply WHERE ${where}`,
  };
  const times = (r: any) => ({ created_at: isoTime(Number(r.created)), updated_at: isoTime(Number(r.updated)) });
  const describe = (file: File, r: any, replies: unknown[] = []) => ({
    id: Number(r.id), repo_id: file.repo_id, parent_path: file.parent_path, item_name: file.filename, comment: r.comment,
    ...times(r), resolved: Number(r.resolved) === 1, detail: r.detail, replies });
  const describeReply = (r: any) => ({
    id: Number(r.id), author: r.author, reply: r.reply, type: r.type, comment_id: Number(r.comment_id), doc_uuid: r.doc_uuid, ...times(r) });
  const commentOf = async (file: File, id: string) =>
    (await rowsOf.comment(sql`id=${Number(id)} AND uuid_id=${file.id.replaceAll("-", "")}`))[0] ?? fallback();
  const replyOf = async (file: File, comment: string, id: string) =>
    (await rowsOf.reply(sql`id=${Number(id)} AND doc_uuid=${file.id} AND comment_id=${Number(comment)}`))[0] ?? fallback();
  // Seahub shows everything without a page.
  function slice(get: (key: string) => string | null) {
    const page = get("page") || "", size = get("per_page") ?? "25";
    if (!page) return sql`LIMIT 1000`;
    return ID.test(page) && ID.test(size) && Number(page) * Number(size) < 1e9 ?
      sql`LIMIT ${Number(size)} OFFSET ${(Number(page) - 1) * Number(size)}` : fallback();
  }

  read(COMMENTS, ["resolved", "page", "per_page"], async ({ user, settings }, get, c) => {
    const file = await commented(user, c), id = file.id.replaceAll("-", ""), resolved = get("resolved");
    if (![null, "true", "false"].includes(resolved)) fallback();
    const [{ total }] = await sql`SELECT COUNT(*) AS total FROM base_filecomment WHERE uuid_id=${id}`;
    const rows = await rowsOf.comment(resolved === null ? sql`uuid_id=${id} ORDER BY id ${slice(get)}` :
      sql`uuid_id=${id} AND resolved=${resolved === "true" ? 1 : 0} ORDER BY id ${slice(get)}`);
    const replies = rows.length ? await rowsOf.reply(sql`doc_uuid=${file.id} ORDER BY id LIMIT 1001`) : [];
    if (rows.length === 1000 || replies.length > 1000) fallback();
    const who = await people(settings, user, [...rows, ...replies].map(r => r.author));
    return { comments: rows.map((r: any) => ({
      ...describe(file, r, replies.filter((x: any) => Number(x.comment_id) === Number(r.id)).map((x: any) => ({ ...describeReply(x), ...who(x.author) }))),
      ...who(r.author) })), total_count: Number(total) };
  });
  read(COMMENT, [], async ({ user, settings }, _, c) => {
    const file = await commented(user, c), row = await commentOf(file, c.req.param("comment")!);
    return { ...describe(file, row), ...(await people(settings, user, [row.author]))(row.author) };
  });
  read(REPLIES, ["page", "per_page"], async ({ user, settings }, get, c) => {
    const file = await commented(user, c), comment = Number(c.req.param("comment"));
    await commentOf(file, c.req.param("comment")!);
    const [{ total }] = await sql`SELECT COUNT(*) AS total FROM sdoc_comment_reply WHERE comment_id=${comment}`;
    const rows = await rowsOf.reply(sql`comment_id=${comment} ORDER BY id ${slice(get)}`);
    if (rows.length === 1000) fallback();
    const who = await people(settings, user, rows.map((r: any) => r.author));
    return { replies: rows.map((r: any) => ({ ...describeReply(r), ...who(r.author) })), total_count: Number(total) };
  });
  read(REPLY, [], async ({ user, settings }, _, c) => {
    const file = await commented(user, c);
    await commentOf(file, c.req.param("comment")!);
    const row = await replyOf(file, c.req.param("comment")!, c.req.param("reply")!);
    return { ...describeReply(row), ...(await people(settings, user, [row.author]))(row.author) };
  });

  // Every change also tells the notification server, so with one the request stays in Seahub.
  async function start(c: Context) {
    const auth = await begin(c);
    if (auth.library.notifier !== false) fallback();
    query(c, []);
    return auth;
  }
  // A SeadocNotification for every other participant of the file.
  async function tell(tx: SQL, file: File, users: string[], detail: Record<string, string | number | boolean>, at: string) {
    for (const to of users) {
      await tx`INSERT INTO sdoc_notification (doc_uuid, username, msg_type, created_at, detail, seen)
        VALUES (${file.id}, ${to}, ${detail.msg_type}, ${at}, ${dumps(detail)}, 0)`;
    }
    return { ...detail, to_users: users };
  }
  const others = async (file: File, user: string) => (await sql`SELECT username FROM file_participants_fileparticipant
    WHERE uuid_id=${file.id.replaceAll("-", "")}`).map(r => r.username as string).filter(name => name !== user);

  app.post(COMMENTS, async c => {
    const { user, settings } = await start(c), data = await form(c, true);
    const comment = storable(data("comment") ?? ""), detail = storable(data("detail") ?? "");
    const file = await commented(user, c), who = (await people(settings, user, [user]))(user), users = await others(file, user);
    const at = now(), time = seconds(at);
    return reply(c, await change(async tx => {
      await tx`INSERT INTO base_filecomment (uuid_id, author, comment, created_at, updated_at, resolved, detail)
        VALUES (${file.id.replaceAll("-", "")}, ${user.toLowerCase()}, ${comment}, ${at}, ${at}, 0, ${detail})`;
      const id = await lastId(tx);
      const notification = await tell(tx, file, users, { author: user, comment_id: id, comment, msg_type: "comment", created_at: time, updated_at: time, ...who }, at);
      return { ...describe(file, { id, comment, detail, resolved: 0, created: 0, updated: 0 }), created_at: time, updated_at: time, ...who, notification };
    }));
  });
  app.put(COMMENT, async c => {
    const { user, settings } = await start(c), data = await form(c, true);
    const resolved = data("resolved"), comment = data("comment"), detail = data("detail");
    if (![undefined, "true", "false"].includes(resolved)) fallback();
    storable((comment ?? "") + (detail ?? ""));
    const file = await commented(user, c), row = await commentOf(file, c.req.param("comment"));
    const who = (await people(settings, user, [row.author]))(row.author), at = now();
    const edited = comment !== undefined || detail !== undefined;
    const next = { ...row, comment: comment ?? row.comment, detail: detail ?? row.detail, resolved: resolved === undefined ? row.resolved : Number(resolved === "true"),
      ...(edited ? { updated: Date.parse(at.replace(" ", "T") + "Z") / 1000 } : {}) };
    await change(async tx => {
      await tx`UPDATE base_filecomment SET resolved=${next.resolved} WHERE id=${row.id}`;
      if (edited) await tx`UPDATE base_filecomment SET comment=${next.comment}, detail=${next.detail}, updated_at=${at} WHERE id=${row.id}`;
    });
    return reply(c, { ...describe(file, next), ...who });
  });
  app.delete(COMMENT, async c => {
    const { user } = await start(c);
    const file = await commented(user, c), { id } = await commentOf(file, c.req.param("comment"));
    await change(async tx => {
      await tx`DELETE FROM base_filecomment WHERE id=${id}`;
      await tx`DELETE FROM sdoc_comment_reply WHERE comment_id=${id}`;
    });
    return reply(c, { success: true });
  });
  app.post(REPLIES, async c => {
    const { user, settings } = await start(c), data = await form(c, true);
    const text = data("reply") ?? "", type = data("type") ?? "reply";
    if ([...type].length > 36) fallback();
    const file = await commented(user, c), row = await commentOf(file, c.req.param("comment"));
    // Python and JavaScript strip different characters.
    if (/^[\x1c-\x1f\x85\ufeff]|[\x1c-\x1f\x85\ufeff]$/.test(row.comment)) fallback();
    const who = (await people(settings, user, [user]))(user), users = await others(file, user), at = now(), time = seconds(at);
    return reply(c, await change(async tx => {
      await tx`INSERT INTO sdoc_comment_reply (author, reply, type, comment_id, doc_uuid, created_at, updated_at)
        VALUES (${user}, ${text}, ${type}, ${row.id}, ${file.id}, ${at}, ${at})`;
      const id = await lastId(tx);
      const notification = await tell(tx, file, users, { author: user, comment_id: Number(row.id), reply_id: id, reply: text, msg_type: "reply",
        created_at: time, updated_at: time, is_resolved: false, resolve_comment: row.comment.trim(), ...who }, at);
      return { id, author: user, reply: text, type, comment_id: String(row.id), // as in the URL
        doc_uuid: file.id, created_at: time, updated_at: time, ...who, notification };
    }));
  });
  app.put(REPLY, async c => {
    const { user, settings } = await start(c), text = (await form(c, true))("reply") ?? fallback();
    const file = await commented(user, c);
    await commentOf(file, c.req.param("comment"));
    const row = await replyOf(file, c.req.param("comment"), c.req.param("reply"));
    const who = (await people(settings, user, [row.author]))(row.author), at = now();
    await change(tx => tx`UPDATE sdoc_comment_reply SET reply=${text}, updated_at=${at} WHERE id=${row.id}`);
    return reply(c, { ...describeReply(row), reply: text, updated_at: seconds(at), ...who });
  });
  app.delete(REPLY, async c => {
    const { user } = await start(c), file = await commented(user, c);
    await commentOf(file, c.req.param("comment"));
    const { id } = await replyOf(file, c.req.param("comment"), c.req.param("reply"));
    await change(tx => tx`DELETE FROM sdoc_comment_reply WHERE id=${id}`);
    return reply(c, { success: true });
  });
}
