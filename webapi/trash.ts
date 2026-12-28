import type { Hono } from "hono";
import type { SQL } from "bun";
import { authorNames } from "./native";
import { activity, finish, type Helpers } from "./repos";
import { REPO, english, fallback, form, isJson, isoTime, query } from "./writes";
import { V21, clean, libraryTools } from "./library";
import { sameConstance } from "./web";

// The history and trash of a library, restoring from them, and deleted libraries.
type Entry = Record<string, any>;
const isDir = (mode: number) => (mode & 0o170000) === 0o040000;
const COMMIT = ":commit{[0-9a-f]{40}}/";
// Django's icontains and iendswith.
const like = (s: string) => s.replace(/[\\%_]/g, "\\$&");

export function trashRoutes(app: Hono, sql: SQL, helpers: Helpers) {
  const { reply } = helpers;
  const { begin, ask, change, read, admin } = libraryTools(app, sql, helpers);
  // Seahub replaces an unusable page with the default and fails on a negative one.
  const count = (value: string | null, initial: number) =>
    value === null ? initial : /^[1-9]\d{0,5}$/.test(value) ? Number(value) : fallback();

  // RepoTrash.get, which walks the commits.
  read(V21 + "trash/", ["path", "show_days", "scan_stat"], async ({ user }, get, c) => {
    const days = get("show_days") ?? "0", path = get("path") ?? "/";
    if (!/^\d{1,5}$/.test(days) || !path.startsWith("/")) fallback();
    const entries = await ask<Entry[]>("trash", user, { repo: c.req.param("repo"), path: clean(path), days: Number(days), scan: get("scan_stat") });
    const scan = (entries.pop() ?? fallback())["scan-stat"];
    return {
      data: entries.sort((a, b) => b["delete-time"] - a["delete-time"]).map(e => ({
        parent_dir: e.basedir, obj_name: e["obj-name"], deleted_time: isoTime(e["delete-time"]), scan_stat: e["scan-stat"],
        commit_id: e["commit-id"], is_dir: isDir(e.mode), size: isDir(e.mode) ? "" : e["file-size"], obj_id: isDir(e.mode) ? "" : e["obj-id"],
      })),
      more: scan !== null, scan_stat: scan,
    };
  });

  // RepoTrash2 and SearchRepoTrash2 read the table seafevents fills.
  const trash2 = (search: boolean) => read(V21 + "trash2/" + (search ? "search/" : ""),
    ["page", "per_page", ...(search ? ["q", "op_users", "time_from", "time_to", "suffixes"] : [])], async ({ user }, get, c) => {
      const repo = c.req.param("repo")!;
      const page = count(get("page"), 1), size = count(get("per_page"), search ? 20 : 100);
      if (size > 1000) fallback();
      const list = (key: string) => (get(key) || "").split(",").filter(Boolean);
      const seconds = ["time_from", "time_to"].map(key => /^\d{0,10}$/.test(get(key) ?? "") ? Number(get(key)) : fallback());
      const days = await ask<number>("keep", user, { repo });
      if (days === 0) return { items: [], total_count: 0, ...(search ? {} : { can_search: false }) };
      if (days < -1) fallback();
      let where = sql`repo_id=${repo}`;
      if (days > 0) where = sql`${where} AND delete_time >= UTC_TIMESTAMP(6) - INTERVAL ${days} DAY`;
      if (search) {
        const word = get("q"), users = list("op_users"), suffixes = list("suffixes");
        if (users.length > 100 || suffixes.length > 100) fallback();
        if (word) where = sql`${where} AND obj_name LIKE ${"%" + like(word) + "%"}`;
        if (users.length) where = sql`${where} AND user IN ${sql(users)}`;
        if (seconds[0] && seconds[1]) where = sql`${where} AND delete_time BETWEEN ${sqlTime(seconds[0])} AND ${sqlTime(seconds[1])}`;
        if (suffixes.length) {
          let any = sql`obj_name LIKE ${"%" + like(suffixes[0])}`;
          for (const suffix of suffixes.slice(1)) any = sql`${any} OR obj_name LIKE ${"%" + like(suffix)}`;
          where = sql`${where} AND (${any})`;
        }
      }
      const rows = await sql`SELECT obj_type, obj_id, obj_name, DATE_FORMAT(delete_time, '%Y-%m-%dT%H:%i:%s') AS time, commit_id, path, size
        FROM FileTrash WHERE ${where} ORDER BY delete_time DESC LIMIT ${size} OFFSET ${(page - 1) * size}`;
      const [{ total }] = await sql`SELECT COUNT(*) AS total FROM FileTrash WHERE ${where}`;
      return {
        items: rows.map((r: Entry) => {
          const dir = r.obj_type === "dir";
          return { parent_dir: r.path, obj_name: r.obj_name, deleted_time: r.time + "+00:00", commit_id: r.commit_id,
            is_dir: dir, size: dir ? "" : Number(r.size), obj_id: dir ? "" : r.obj_id };
        }),
        total_count: Number(total), ...(search ? {} : { can_search: true }),
      };
    });
  trash2(false);
  trash2(true);

  // RepoTrash.delete, with the receiver of its signal.
  app.delete(V21 + "trash/", async c => {
    const { user, library } = await begin(c);
    query(c, []);
    const body = isJson(c) ? await c.req.json().catch(fallback) : fallback();
    const repo = c.req.param("repo")!, days = body?.keep_days ?? 0;
    if (!body || !Number.isInteger(days) || days < 0 || days > 36500 || !library.cleanTrash || !await sameConstance(sql, library)) fallback();
    const { name, users } = await change<{ name: string; users: string[] }>("clean", user, { repo, days, ...await admin(repo, user) });
    // Seahub only logs a failure from here on.
    await sql.begin(async tx => {
      await activity(tx, "clean-up-trash", user, repo, name, users, days);
      if (days) await tx`DELETE FROM FileTrash WHERE repo_id=${repo} AND delete_time < UTC_TIMESTAMP(6) - INTERVAL ${days} DAY`;
      else await tx`DELETE FROM FileTrash WHERE repo_id=${repo}`;
    }).catch(err => console.warn("trash cleaned but its records failed", err.code ?? err.name));
    return reply(c, { success: true });
  });

  // RepoTrashRevertDirents.post.
  app.post(V21 + "trash/revert-dirents/", async c => {
    const { user } = await begin(c);
    query(c, []);
    if (!/^(application\/x-www-form-urlencoded|multipart\/form-data)/.test(c.req.header("Content-Type") ?? "")) fallback();
    const data = await c.req.parseBody({ all: true });
    const paths = [data.path ?? []].flat(), commit = data.commit_id;
    if (!paths.length || !paths.every(p => typeof p === "string") || typeof commit !== "string" || !/^[0-9a-f]{40}$/.test(commit)) fallback();
    return reply(c, await change("restore-all", user, { repo: c.req.param("repo"), commit, paths }));
  });

  // RepoHistory.get of v2.1. The api2 view of that name differs.
  read(V21 + "history/", ["page", "per_page"], async ({ user, library }, get, c) => {
    const page = count(get("page"), 1), size = count(get("per_page"), 100);
    if (library.snapshotLabels || size > 1000 || !english(c)) fallback();
    const commits = await ask<Entry[]>("history", user, { repo: c.req.param("repo"), start: (page - 1) * size, count: size + 1 });
    const shown = commits.slice(0, size).filter(m => !(m["second-parent-id"] !== null && m["new-merge"] === true && m.conflict === false));
    const author = await authorNames(sql, [...new Set(shown.map(m => m["creator-name"]).filter(Boolean))]);
    return {
      data: shown.map(m => {
        const who = author(m["creator-name"]);
        const text: string = m.desc;
        return { email: m["creator-name"], name: who.name, contact_email: who.contact, time: isoTime(m.ctime), commit_id: m.id,
          description: text.startsWith("Reverted repo") ? text.replaceAll("repo", "library") : text,
          client_version: m["client-version"], device_name: m["device-name"], second_parent_id: m["second-parent-id"], tags: [] };
      }),
      more: commits.length === size + 1,
    };
  });

  // RepoCommitDirView.get.
  read(V21 + "commits/" + COMMIT + "dir/", ["path"], async ({ user }, get, c) => {
    const path = clean(get("path") ?? "/");
    const entries = await ask<Entry[]>("commit-dir", user, { repo: c.req.param("repo"), commit: c.req.param("commit"), path });
    const parent_dir = path === "/" ? path : path + "/";
    return { dirent_list: entries.map(e => ({ ...(isDir(e.mode) ? { type: "dir" } : { type: "file", size: e.size }),
      parent_dir, obj_id: e["obj-id"], name: e["obj-name"] })) };
  });
  // RepoCommitRevertView.post.
  app.post(V21 + "commits/" + COMMIT + "revert/", async c => {
    const { user } = await begin(c);
    query(c, []);
    await change("revert", user, { repo: c.req.param("repo"), commit: c.req.param("commit") });
    return reply(c, { success: true });
  });

  // api2 FileRevert and DirRevert.
  for (const kind of ["file", "dir"]) app.put("/api2" + REPO + kind + "/revert/", async c => {
    const { user } = await begin(c);
    query(c, []);
    const data = await form(c, true);
    const path = data("p") ?? "", commit = data("commit_id") ?? "";
    if (!path.startsWith("/") || !/^[0-9a-f]{40}$/.test(commit)) fallback();
    await change("restore-" + kind, user, { repo: c.req.param("repo"), commit, path });
    return reply(c, { success: true });
  });

  // DeletedRepos.
  read("/api/v2.1/deleted-repos/", [], async ({ user }) => {
    const repos = await ask<Entry[]>("deleted", user, {});
    const owner = (await authorNames(sql, [user]))(user);
    return repos.map(r => ({ repo_id: r["repo-id"], owner_email: user, owner_name: owner.name, owner_contact_email: owner.contact,
      repo_name: r["repo-name"], org_id: null, head_commit_id: r["head-id"], encrypted: r.encrypted,
      del_time: isoTime(r["del-time"]), size: r.size }));
  });
  app.post("/api/v2.1/deleted-repos/", async c => {
    const { user, library } = await begin(c);
    query(c, []);
    const repo = (await form(c, false))("repo_id") || fallback();
    if (!library.restore) fallback();
    const { name, users } = await change<{ name: string; users: string[] }>("undelete", user, { repo });
    await finish(sql.begin(tx => activity(tx, "recover", user, repo, name, users)));
    return reply(c, { success: true });
  });
}

const sqlTime = (seconds: number) => new Date(seconds * 1000).toISOString().slice(0, 19).replace("T", " ");
