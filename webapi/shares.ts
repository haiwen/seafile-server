import type { Context, Hono } from "hono";
import type { SQL } from "bun";
import { avatar } from "./client";
import { authorNames, codePointCompare, rpc, type Settings } from "./native";
import { finish, pyJson, type Helpers } from "./repos";
import { REPO, english, fallback, form, isJson, isoTime, query } from "./writes";
import { seafile } from "./web";

// Sharing with users and groups. Go checks a request and describes its targets
// before anything changes. Rows that make a user or group library admin are
// removed before the share changes and added after it, so a failure in between
// leaves less access than was asked for, never more.
type Sharing = { roles: Record<string, boolean>; allGroups: boolean; allGroupsKey: string; departments: boolean };
type Target = { user?: string; group?: number; name?: string; perm?: string; refused?: string; members?: string[] };
type Out = Record<string, any>;

// Strictly inside Seahub's is_valid_username, and lowercase like the stored names.
export const USERNAME = /^[-\w+]+(\.[-\w+]+)*@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,}$/;
export const GROUP = /^[1-9]\d{0,8}$/;

// The notification details of seahub.notifications.models.
export function detail(from: string, repo: string, path: string, extra: { group?: number; permission?: string } = {}) {
  return `{"share_from": ${pyJson(from)}, "repo_id": "${repo}", ` + (extra.group ? `"group_id": ${extra.group}, ` : "") +
    `"path": ${pyJson(path)}, "org_id": null` + (extra.permission ? `, "permission": "${extra.permission}"` : "") + "}";
}

export const notify = (tx: SQL, to: string, type: string, text: string) =>
  tx`INSERT INTO notifications_usernotification (to_user, msg_type, detail, timestamp, seen)
    VALUES (${to.toLowerCase()}, ${type}, ${text}, UTC_TIMESTAMP(6), 0)`;

export function sharesRoutes(app: Hono, sql: SQL, { guard, reply, call }: Helpers) {
  async function begin(c: Context) {
    const { user, settings } = await guard(c);
    const { sharing } = settings as { sharing?: Sharing | null };
    if (!sharing) return fallback();
    return { user, sharing, settings: settings as Settings };
  }

  const allGroups = async (sharing: Sharing, settings: Settings) => settings.checkOverrides &&
    (await sql`SELECT 1 FROM constance_config WHERE constance_key=${sharing.allGroupsKey} LIMIT 1`).length ? fallback() : sharing.allGroups;

  // Rows of the two extra permission tables. Seahub only writes "admin".
  async function admins(repo: string) {
    const users = await sql`SELECT share_to, permission FROM share_extrasharepermission WHERE repo_id=${repo}`;
    const groups = await sql`SELECT group_id, permission FROM share_extragroupssharepermission WHERE repo_id=${repo}`;
    if ([...users, ...groups].some(r => r.permission !== "admin")) fallback();
    return { users: new Set(users.map(r => r.share_to as string)), groups: new Set(groups.map(r => Number(r.group_id))) };
  }

  const removeAdmin = (tx: SQL, repo: string, t: Target) => t.user ?
    tx`DELETE FROM share_extrasharepermission WHERE repo_id=${repo} AND share_to=${t.user}` :
    tx`DELETE FROM share_extragroupssharepermission WHERE repo_id=${repo} AND group_id=${t.group}`;
  const addAdmin = (tx: SQL, repo: string, t: Target) => t.user ?
    tx`INSERT INTO share_extrasharepermission (repo_id, share_to, permission) VALUES (${repo}, ${t.user}, 'admin')` :
    tx`INSERT INTO share_extragroupssharepermission (repo_id, group_id, permission) VALUES (${repo}, ${t.group}, 'admin')`;

  // The user_info of each user, or a fallback while Seahub has an avatar to render.
  async function people(settings: Settings, user: string, emails: string[]) {
    if (emails.length > 1000) fallback();
    const author = await authorNames(sql, emails);
    const out = new Map<string, { name: string; nickname: string; contact_email: string; avatar_url: string }>();
    for (const email of emails) {
      const image = await avatar(sql, settings, user, email, settings.avatars?.size ?? 0) ?? fallback();
      out.set(email, { name: email, nickname: author(email).name, contact_email: author(email).contact, avatar_url: image.url });
    }
    return out;
  }

  const folder = (get: (key: string) => string | null) => get("p") ?? "/";
  // The target of an update or removal, for Go.
  function target(kind: string | null | undefined, user: string | null | undefined, group: string | null | undefined) {
    if (["user", "personal"].includes(kind!) && user && USERNAME.test(user)) return { users: [user] };
    if (kind === "group" && group && GROUP.test(group)) return { groups: [Number(group)] };
    return fallback();
  }
  // Form or JSON, where the web app sends a group id as a number.
  async function body(c: Context) {
    if (!isJson(c)) return form(c, false);
    const data = await c.req.json().catch(fallback);
    if (!data || Object.values(data).some(v => typeof v !== "string" && !Number.isSafeInteger(v))) fallback();
    return (key: string) => data[key] === undefined ? undefined : String(data[key]);
  }

  // DirSharedItemsEndpoint.get.
  app.get("/api2" + REPO + "dir/shared_items/", async c => {
    const { user, settings } = await begin(c);
    const get = query(c, ["p", "share_type"]);
    const kinds = (get("share_type") || "user,group").split(",").map(k => k.trim());
    const repo = c.req.param("repo");
    const { users, groups } = await rpc<{ users: Target[]; groups: Target[] }>("w/share", user, { op: "list", repo, path: folder(get) });
    const admin = await admins(repo);
    const info = await people(settings, user, kinds.includes("user") ? users.map(u => u.user!) : []);
    return reply(c, [
      ...(kinds.includes("user") ? users : []).map(u => ({
        share_type: "user", user_info: info.get(u.user!), permission: u.perm, is_admin: admin.users.has(u.user!) })),
      ...(kinds.includes("group") ? groups : []).map(g => ({
        share_type: "group", group_info: { id: g.group, name: g.name }, permission: g.perm, is_admin: admin.groups.has(g.group!) })),
    ]);
  });

  // DirSharedItemsEndpoint.put.
  app.put("/api2" + REPO + "dir/shared_items/", async c => {
    const { user, sharing, settings } = await begin(c);
    const path = folder(query(c, ["p"]));
    if (isJson(c) || !english(c)) fallback();
    const data = await c.req.parseBody({ all: true });
    const list = (key: string) => [data[key] ?? []].flat() as unknown[] as string[];
    const kind = list("share_type")[0], permission = list("permission")[0] ?? "r";
    const targets = list(kind === "user" ? "username" : "group_id");
    if (!["user", "group"].includes(kind) || list("share_type").length > 1 || list("permission").length > 1 ||
        !targets.length || targets.length > 200 || !targets.every(t => typeof t === "string" && (kind === "user" ? USERNAME : GROUP).test(t))) fallback();
    const repo = c.req.param("repo"), root = path === "/";
    const admin = await admins(repo);
    const args = { op: "add", repo, path, permission, ...(kind === "user" ? { users: targets } : { groups: targets.map(Number) }),
      roles: sharing.roles, allGroups: kind === "group" && await allGroups(sharing, settings), departments: sharing.departments,
      admin: admin.users.has(user), adminGroups: [...admin.groups] };
    const plan = await rpc<Target[]>("w/share", user, args);
    // Seahub drops an admin row left from an older share.
    if (root && plan.some(t => !t.refused && (t.user ? admin.users.has(t.user) : admin.groups.has(t.group!)))) fallback();
    const info = await people(settings, user, plan.flatMap(t => t.user && t.refused !== "missing" ? [t.user] : []));
    return finish((async () => {
      const done = await call<Target[]>("share", user, { ...args, apply: true });
      const shared = done.filter(t => !t.refused);
      await sql.begin(async tx => {
        for (const t of shared) {
          if (root && permission === "admin") await addAdmin(tx, repo, t);
          if (t.user) await notify(tx, t.user, "repo_share", detail(user, repo, path));
          for (const member of t.members ?? []) {
            await notify(tx, member, "repo_share_to_group", detail(user, repo, path, { group: t.group }));
          }
        }
      });
      const [virtual] = await sql`SELECT repo_id FROM ${sql(seafile)}.VirtualRepo WHERE origin_repo=${repo} AND path=${root ? "" : path} LIMIT 1`;
      const reasons: Record<string, (t: Target) => string> = {
        missing: t => t.user ? `User ${t.user} not found.` : `Group ${t.group} not found`, denied: () => "Permission denied.",
        shared: t => `This item has been shared to ${t.user ? info.get(t.user)!.nickname : t.name}.`, error: () => "Internal Server Error",
      };
      return reply(c, {
        failed: done.filter(t => t.refused).map(t => ({
          ...(t.user ? { email: t.user } : t.name ? { group_name: t.name } : {}), error_msg: reasons[t.refused!](t) })),
        success: shared.map(t => ({
          share_type: kind, ...(t.user ? { user_info: info.get(t.user) } : { group_info: { id: t.group, name: t.name } }),
          permission: permission === "admin" ? "rw" : permission, is_admin: permission === "admin" })),
        virtual_repo_id: virtual?.repo_id ?? null,
      });
    })());
  });

  // Update or remove one share. The v2.1 views are for the owner and notify nobody.
  async function change(c: Context, op: "update" | "remove", path: string, to: { users?: string[]; groups?: number[] },
      permission: string | undefined, legacy: boolean) {
    const { user, sharing } = await begin(c);
    const repo = c.req.param("repo")!, root = path === "/";
    const admin = await admins(repo);
    const t: Target = { user: to.users?.[0], group: to.groups?.[0] };
    const wasAdmin = root && (t.user ? admin.users.has(t.user) : admin.groups.has(t.group!));
    const args = { op, repo, path, permission, ...to, roles: sharing.roles, ownerOnly: !legacy,
      admin: admin.users.has(user), adminGroups: [...admin.groups], adminTarget: wasAdmin };
    await rpc("w/share", user, args);
    return finish((async () => {
      if (wasAdmin && permission !== "admin") await removeAdmin(sql, repo, t);
      await call("share", user, { ...args, apply: true });
      await sql.begin(async tx => {
        if (root && permission === "admin") {
          await removeAdmin(tx, repo, t);
          await addAdmin(tx, repo, t);
        }
        if (legacy && t.user) await notify(tx, t.user, op === "update" ? "repo_share_perm_change" : "repo_share_perm_delete",
          detail(user, repo, path, { permission }));
      });
      return reply(c, { success: true });
    })());
  }

  // DirSharedItemsEndpoint.post and delete.
  app.post("/api2" + REPO + "dir/shared_items/", async c => {
    const get = query(c, ["p", "share_type", "username", "group_id"]);
    const data = await body(c);
    return change(c, "update", folder(get), target(get("share_type"), get("username"), get("group_id")), data("permission") ?? "r", true);
  });
  app.delete("/api2" + REPO + "dir/shared_items/", c => {
    const get = query(c, ["p", "share_type", "username", "group_id"]);
    return change(c, "remove", folder(get), target(get("share_type"), get("username"), get("group_id")), undefined, true);
  });

  // SharedRepo.put and delete, except for public libraries.
  const SHARED = "/api/v2.1/shared-repos/:repo{[0-9a-f-]{36}}/";
  app.put(SHARED, async c => {
    query(c, []);
    const data = await body(c);
    const kind = data("share_type");
    return change(c, "update", "/", target(kind === "user" ? null : kind, data("user"), data("group_id")), data("permission"), false);
  });
  app.delete(SHARED, c => {
    const get = query(c, ["share_type", "user", "group_id"]);
    const kind = get("share_type");
    return change(c, "remove", "/", target(kind === "user" ? null : kind, get("user"), get("group_id")), undefined, false);
  });

  // BeSharedRepo.delete, for a share the caller received personally.
  app.delete("/api2/beshared-repos/:repo{[0-9a-f-]{36}}/", async c => {
    const { user } = await begin(c);
    const get = query(c, ["share_type", "from"]);
    const from = get("from") ?? "";
    if (get("share_type") !== "personal" || !USERNAME.test(from)) fallback();
    const repo = c.req.param("repo");
    const args = { op: "leave", repo, path: "/", from, adminTarget: (await admins(repo)).users.has(user) };
    await rpc("w/share", user, args);
    return finish((async () => {
      await removeAdmin(sql, repo, { user });
      await call("share", user, { ...args, apply: true });
      return reply(c, { success: true });
    })());
  });

  // SharedRepos.get and SharedFolders.get.
  const out = (folders: boolean) => async (c: Context) => {
    const { user } = await begin(c);
    query(c, []);
    const all = await rpc<Out[]>("w/share", user, { op: "out" });
    // Seahub sorts by name after joining the lists, and cannot sort a missing one.
    if (all.some(r => typeof r["repo-name"] !== "string" || (folders && r["share-type"] === "group" && !r["group-name"]))) fallback();
    const shares = all.sort((a, b) => codePointCompare(a["repo-name"], b["repo-name"]));
    const repos = [...new Set(shares.filter(r => !r["is-virtual"]).map(r => r["repo-id"] as string))];
    const rows = async <T>(run: (ids: string[]) => Promise<T[]>) => repos.length ? run(repos) : [];
    const custom = new Map((await rows(ids => sql`SELECT id, name FROM custom_share_permission WHERE repo_id IN ${sql(ids)}`))
      .map(r => ["custom-" + r.id, r.name]));
    const listed = shares.filter(r => Boolean(r["is-virtual"]) === folders && !(folders && r["share-type"] === "public"));
    const personal = listed.filter(r => r["share-type"] === "personal");
    const author = await authorNames(sql, [...new Set([...personal.map(r => r.user), ...listed.map(r => r["last-modifier"])].filter(Boolean))]);
    const adminUsers = folders ? [] : await rows(ids => sql`SELECT repo_id, share_to FROM share_extrasharepermission
      WHERE permission='admin' AND repo_id IN ${sql(ids)}`);
    const adminGroups = folders ? [] : await rows(ids => sql`SELECT repo_id, group_id FROM share_extragroupssharepermission
      WHERE permission='admin' AND repo_id IN ${sql(ids)}`);
    const admin = new Set([...adminUsers.map(r => r.repo_id + r.share_to), ...adminGroups.map(r => r.repo_id + r.group_id)]);
    return reply(c, listed.map(r => {
      const kind = r["share-type"], to = author(r.user), modifier = author(r["last-modifier"]);
      return {
        ...(folders ? { repo_id: r["origin-repo-id"], repo_name: r["origin-repo-name"], path: r["origin-path"], folder_name: r.name } :
          { repo_id: r["repo-id"], repo_name: r["repo-name"], encrypted: r.encrypted }),
        share_type: kind, share_permission: r.permission, share_permission_name: custom.get(r.permission) ?? "",
        ...(folders ? {} : { modifier_email: r["last-modifier"], modifier_name: modifier.name, modifier_contact_email: modifier.contact }),
        ...(kind === "personal" ? { user_name: to.name, user_email: r.user, contact_email: to.contact } : {}),
        ...(kind === "group" ? { group_id: r["group-id"], group_name: r["group-name"] } : {}),
        ...(folders || kind === "public" ? {} : { is_admin: admin.has(r["repo-id"] + (kind === "group" ? r["group-id"] : r.user)) }),
      };
    }));
  };
  app.get("/api/v2.1/shared-repos/", out(false));
  app.get("/api/v2.1/shared-folders/", out(true));

  // RepoFolderShareInfo.get. The unsorted statements keep the order Seahub gets.
  app.get("/api/v2.1/repo-folder-share-info/", async c => {
    const { user } = await begin(c);
    const get = query(c, ["repo_id", "share_to"]);
    const repo = get("repo_id") ?? "", only = get("share_to");
    if (!/^[0-9a-f-]{36}$/.test(repo) || (only && !["user", "group"].includes(only))) fallback();
    const admin = await admins(repo);
    const db = sql(seafile);
    const shares: Out[] = [
      ...(only === "group" ? [] : [
        ...await sql`SELECT 'user' AS type, '/' AS path, s.from_email AS sharer, s.to_email AS target, s.permission
          FROM ${db}.SharedRepo s WHERE repo_id=${repo}`,
        ...await sql`SELECT 'user' AS type, v.path, s.from_email AS sharer, s.to_email AS target, s.permission
          FROM ${db}.SharedRepo s JOIN ${db}.VirtualRepo v ON s.repo_id=v.repo_id WHERE v.origin_repo=${repo}`]),
      ...(only === "user" ? [] : [
        ...await sql`SELECT 'group' AS type, '/' AS path, s.user_name AS sharer, s.group_id AS target, s.permission
          FROM ${db}.RepoGroup s WHERE repo_id=${repo}`,
        ...await sql`SELECT 'group' AS type, v.path, r.user_name AS sharer, r.group_id AS target, r.permission
          FROM ${db}.RepoGroup r JOIN ${db}.VirtualRepo v ON r.repo_id=v.repo_id WHERE v.origin_repo=${repo}`]),
    ];
    const info = await rpc<{ name: string; groups: Record<string, string> }>("w/share", user, { op: "info", repo, path: "/",
      groups: [...new Set(shares.filter(s => s.type === "group").map(s => Number(s.target)))],
      admin: admin.users.has(user), adminGroups: [...admin.groups] });
    const author = await authorNames(sql, [...new Set(shares.filter(s => s.type === "user").map(s => s.target as string))]);
    const custom = new Map((await sql`SELECT id, name FROM custom_share_permission WHERE repo_id=${repo}`).map(r => ["custom-" + r.id, r.name]));
    return reply(c, { share_info_list: shares.map(s => {
      const inner = s.path.replace(/^\/+|\/+$/g, ""), path = inner ? `/${inner}/` : "/";
      const isAdmin = path === "/" && (s.type === "user" ? admin.users.has(s.target) : admin.groups.has(Number(s.target)));
      const permission = isAdmin ? "admin" : s.permission;
      return { share_type: s.type, repo_id: repo, path, share_from: s.sharer, share_to: s.type === "user" ? s.target : Number(s.target), permission,
        repo_name: info.name, share_to_name: s.type === "user" ? author(s.target).name : info.groups[s.target],
        permission_name: permission.startsWith("custom-") ? custom.get(permission) ?? null : "" };
    }) });
  });

  // ShareableGroups.get. Listing every group may involve a custom function.
  app.get("/api/v2.1/shareable-groups/", async c => {
    const { user, sharing, settings } = await begin(c);
    query(c, []);
    if (await allGroups(sharing, settings)) fallback();
    const groups = await rpc<Out[] | null>("groups", user) ?? [];
    return reply(c, groups.filter(g => sharing.departments || g["parent-group-id"] === 0).map(g => ({
      id: g.id, parent_group_id: g["parent-group-id"], name: g["group-name"], owner: g["creator-name"],
      // Older groups have seconds here, newer ones microseconds.
      created_at: isoTime(g.timestamp > 2147483647 ? Math.floor(g.timestamp / 1e6) : g.timestamp),
    })));
  });
}
