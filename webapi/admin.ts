import type { Context, Hono } from "hono";
import type { SQL } from "bun";
import { people, PLATFORMS, forgetCached, unlinkDevice, whole } from "./accounts";
import { adminStats } from "./admin_stats";
import { adminUsers } from "./admin_users";
import { created, validName } from "./groups";
import { STATUS } from "./library";
import { objName, PERMISSIONS } from "./links";
import { authorNames, fileSize, rpc, type Settings } from "./native";
import { escapeHtml } from "./public";
import { activity, finish, forgetLibrary, pyJson, type Helpers } from "./repos";
import { GROUP, USERNAME } from "./shares";
import { english, Fallback, fallback, form, isJson, isoTime, query, WriteFailed } from "./writes";
import { ccnet, readWeb, sameConstance, seafile } from "./web";

// The system admin panel. route() is the only way to add an endpoint and pages
// call adminGate() too, so nothing here runs for anybody but staff of now.
type Permission = "can_view_system_info" | "can_config_system" | "can_manage_library" | "can_manage_user" | "can_update_user" |
  "can_manage_group" | "other_permission" | "can_view_statistic";
export type Admin = {
  statistics: boolean; metrics: boolean; sudoPage?: string; writeSettings?: string[];
  sudo: boolean; roles: Record<string, Partial<Record<Permission, boolean>>>; shell: Record<string, string>; url: string;
  sortUsers: boolean; mail: boolean; editUsers: boolean; deleteUsers: boolean; resetPassword: boolean; forceChange: boolean;
  createRoles: Record<string, boolean>; createLibraries: boolean; members: boolean; webSettings: Record<string, unknown> | null;
};
export type AdminRequest = {
  c: Context; user: string; settings: Settings & { links?: unknown; libraries?: { delete: boolean } }; admin: Admin;
  ask: <T>(op: string, args?: object) => Promise<T>;
  change: <T>(op: string, args: object) => Promise<T>;
  // seahub.admin_log.models.admin_operation_cb
  log: (tx: SQL, operation: string, detail: Record<string, string | number>) => Promise<unknown>;
};
export type Route = (method: string, path: string, permission: Permission[], handler: (r: AdminRequest) => Promise<Response>) => void;

// IsAdminUser and request.user.admin_permissions. Go confirms that the account
// is active staff at this moment, and the role is read again for every request.
export async function adminGate(sql: SQL, ask: typeof rpc, admin: Admin, user: string, permission: Permission[]) {
  await ask("w/admin", user, { op: "check" }, 10_000);
  const [row] = await sql`SELECT role FROM role_permissions_adminrole WHERE email=${user}`;
  const role: string = row ? row.role : "default_admin";
  // Without a role Seahub grants everything, and to an unknown one what an auditor may do.
  const rights = admin.roles[!role ? "default_admin" : Object.hasOwn(admin.roles, role) ? role : "audit_admin"];
  if (permission.length && !permission.some(name => rights[name] === true)) fallback();
  return role;
}

export const adminLog = (detail: Record<string, string | number>) =>
  "{" + Object.entries(detail).map(([key, value]) => `"${key}": ${typeof value === "number" ? value : pyJson(value)}`).join(", ") + "}";

// django.utils.html.urlize only changes text that may hold a link or an address.
export const plainText = (text: string) =>
  /:\/\/|www\.|@|mailto:|\.(?:com|edu|gov|int|mil|net|org)/i.test(text) ? fallback() : escapeHtml(text);

export const page = (get: (key: string) => string | null, size: number) => {
  const current = whole(get("page") ?? "1"), limit = whole(get("per_page") ?? String(size));
  return limit > 1000 ? fallback() : { current, start: (current - 1) * limit, limit };
};

export function adminRoutes(app: Hono, sql: SQL, { guard, reply, call }: Helpers) {
  const route: Route = (method, path, permission, handler) => app.on(method, "/api/v2.1/admin/" + path, async (c: Context) => {
    const { user, settings } = await guard(c);
    const web = await readWeb();
    const admin = web?.ready ? web.admin : null;
    if (!admin || !await sameConstance(sql, web!)) return fallback();
    await adminGate(sql, rpc, admin, user, permission);
    let changed = false;
    try {
      return await handler({
        c, user, settings: settings as AdminRequest["settings"], admin,
        ask: (op, args) => rpc("w/admin", user, { op, ...args }, 25_000),
        change: async (op, args) => {
          const result = await call<any>("admin", user, { op, ...args });
          changed = true;
          return result;
        },
        log: (tx, operation, detail) => tx`INSERT INTO admin_log_adminlog (email, operation, detail, datetime)
          VALUES (${user}, ${operation}, ${adminLog(detail)}, UTC_TIMESTAMP(6))`,
      });
    } catch (err) {
      // Seahub must not repeat a change, whatever stopped the rest.
      throw changed && err instanceof Fallback ? new WriteFailed() : err;
    }
  });
  const ok = { success: true };
  // The connection is taken before Go changes anything, and records follow the change.
  const recorded = <T>(work: () => Promise<T>, record: (tx: SQL, result: T) => Promise<unknown>) => sql.begin(async tx => {
    const result = await work();
    await finish(record(tx, result));
    return result;
  }) as Promise<T>;

  adminUsers(route, sql, reply);
  adminStats(route, sql, reply);

  // SysInfo.
  route("GET", "sysinfo/", ["can_view_system_info"], async ({ c, ask }) => {
    query(c, []);
    const info = await ask<Record<"groups" | "repos" | "active" | "inactive" | "files" | "storage", number>>("sysinfo");
    const [devices] = await sql`SELECT COUNT(*) AS total, COALESCE(SUM(last_accessed >= UTC_TIMESTAMP(6) - INTERVAL 1 HOUR), 0) AS connected
      FROM api2_tokenv2 WHERE wiped_at IS NULL`;
    return reply(c, {
      users_count: info.active + info.inactive, active_users_count: info.active, repos_count: info.repos,
      total_files_count: info.files, groups_count: info.groups, org_count: 0, multi_tenancy_enabled: false, is_pro: false,
      with_license: false, license_expiration: "", license_mode: "", license_maxusers: 0, license_to: "", total_storage: info.storage,
      total_devices_count: Number(devices.total), current_connected_devices_count: Number(devices.connected),
    });
  });

  // AdminWebSettings.get. The gate confirmed that nothing changed since the export.
  route("GET", "web-settings/", ["can_config_system"], async ({ c, admin }) => {
    query(c, []);
    return reply(c, admin.webSettings ?? fallback());
  });

  // AdminWebSettings.put sends no admin_operation signal. A changed
  // constance hash hands subsequent requests to Seahub until re-export.
  route("PUT", "web-settings/", ["can_config_system"], async ({ c, admin, settings }) => {
    query(c, []);
    if (!admin.webSettings || !admin.writeSettings) return fallback();
    const data = isJson(c) ? await c.req.json().catch(fallback) : await c.req.parseBody({ all: true });
    if (!data || typeof data !== "object" || Array.isArray(data)) return fallback();
    const values = { ...admin.webSettings }, changes = new Map<string, string>();
    for (const [key, raw] of Object.entries(data)) {
      if (!Object.hasOwn(values, key) || !admin.writeSettings.includes(key) || typeof raw !== "string") return fallback();
      let value: string | number = raw;
      if (["TEXT_PREVIEW_EXT", "SITE_NAME", "SITE_TITLE", "CUSTOM_CSS"].includes(key)) {
        if ((!raw && key !== "CUSTOM_CSS") || Buffer.byteLength(raw) > 45000 || /[\uD800-\uDFFF]/u.test(raw)) return fallback();
      } else {
        if (!/^[0-9]{1,9}$/.test(raw)) return fallback();
        value = Number(raw);
        if (key === "SHARE_LINK_PASSWORD_STRENGTH_LEVEL" && (value < 1 || value > 4)) return fallback();
      }
      values[key] = value;
      changes.set(key, settingValue(value));
    }
    if (!changes.size) return fallback();
    const clear = await forgetCached(settings, [...admin.writeSettings, "autofilled"]);
    try {
      await sql.begin(async tx => {
        for (const [key, encoded] of changes) {
          await tx`INSERT INTO constance_config (constance_key, value) VALUES (${key}, ${encoded})
            ON DUPLICATE KEY UPDATE value=VALUES(value)`;
        }
      });
      await clear();
      return reply(c, values);
    } catch {
      throw new WriteFailed();
    }
  });

  // AdminDevices.
  route("GET", "devices/", ["other_permission"], async ({ c }) => {
    const get = query(c, ["page", "per_page", "platform"]);
    const { current, start, limit } = page(get, 50), platform = get("platform");
    const wanted = platform === "desktop" ? PLATFORMS.slice(0, 3) : platform === "mobile" ? PLATFORMS.slice(3) : null;
    const rows = await sql`SELECT client_version, device_id, device_name, last_login_ip, user, platform,
      DATE_FORMAT(last_accessed, '%Y-%m-%dT%H:%i:%s+00:00') AS used FROM api2_tokenv2
      WHERE wiped_at IS NULL ${wanted ? sql`AND platform IN ${sql(wanted)}` : sql``}
      ORDER BY last_accessed DESC LIMIT ${limit + 1} OFFSET ${start}`;
    const devices = rows.slice(0, limit), author = await authorNames(sql, [...new Set<string>(devices.map((d: any) => d.user))]);
    return reply(c, { page_info: { has_next_page: rows.length > limit, current_page: current }, devices: devices.map((d: any) => ({
      client_version: d.client_version, device_id: d.device_id, device_name: d.device_name, last_accessed: d.used,
      last_login_ip: d.last_login_ip, user: d.user, user_name: author(d.user).name, platform: d.platform,
      is_desktop_client: PLATFORMS.slice(0, 3).includes(d.platform) })) });
  });
  // Seahub checks no admin role here.
  route("DELETE", "devices/", [], async ({ c, change }) => {
    query(c, []);
    const data = await form(c, true);
    const user = data("user") ?? "";
    if (!USERNAME.test(user)) fallback();
    await unlinkDevice(sql, user, data, device => change("unlink", { email: user, device }));
    return reply(c, ok);
  });

  // AdminSysNotificationsView and AdminSysNotificationView.
  route("GET", "sys-notifications/", ["other_permission"], async ({ c }) => {
    const rows = await sql`SELECT id, message, \`primary\` AS active FROM notifications_notification ORDER BY id DESC`;
    return reply(c, { notifications: rows.map((r: any) => ({ id: Number(r.id), msg: r.message, is_current: !!Number(r.active) })) });
  });
  route("POST", "sys-notifications/", ["other_permission"], async ({ c }) => {
    const msg = (await form(c, true))("msg");
    if (!msg || [...msg].length > 512) return fallback();
    const id = await finish(sql.begin(async tx => {
      await tx`INSERT INTO notifications_notification (message, \`primary\`) VALUES (${msg}, 0)`;
      const [row] = await tx`SELECT LAST_INSERT_ID() AS id`;
      return Number(row.id);
    }));
    return reply(c, { notification: { id, msg, is_current: false } });
  });
  for (const method of ["PUT", "DELETE"]) route(method, "sys-notifications/:id/", ["other_permission"], async ({ c, settings }) => {
    const id = Number(c.req.param("id"));
    if (!Number.isSafeInteger(id) || id <= 0 || c.req.header("Content-Length") && c.req.header("Content-Length") !== "0") return fallback();
    // Invalidate Seahub's cached banner on both sides of the transaction.
    const invalidate = await forgetCached(settings, ["CUR_TOPINFO"]);
    const result = await finish(sql.begin(async tx => {
      const [row] = await tx`SELECT message FROM notifications_notification WHERE id=${id} FOR UPDATE`;
      if (!row) return null;
      if (method === "DELETE") {
        await tx`DELETE FROM notifications_notification WHERE id=${id}`;
        return ok;
      }
      await tx`UPDATE notifications_notification SET \`primary\`=(id=${id}) WHERE \`primary\`=1 OR id=${id}`;
      return { notification: { id, msg: row.message, is_current: true } };
    }));
    if (!result) return fallback();
    await finish(invalidate());
    return reply(c, result);
  });

  // AdminSysUserNotificationsView and AdminSysUserNotificationView, open to every admin role.
  const notes = (where: SQL | any) => sql`SELECT id, message, to_user, seen,
    DATE_FORMAT(created_at, '%Y-%m-%dT%H:%i:%s+00:00') AS created FROM notifications_sysusernotification ${where}`;
  async function describeNotes(rows: any[]) {
    const author = await authorNames(sql, [...new Set<string>(rows.map(n => n.to_user))]);
    return rows.map(n => ({ id: Number(n.id), msg: n.message, username: n.to_user, name: author(n.to_user).name,
      contact_email: author(n.to_user).contact, seen: Boolean(Number(n.seen)), org_name: "", created_at: n.created, msg_format: plainText(n.message) }));
  }
  route("GET", "sys-user-notifications/", [], async ({ c }) => {
    const { start, limit } = page(query(c, ["page", "per_page"]), 25);
    const [{ total }] = await sql`SELECT COUNT(*) AS total FROM notifications_sysusernotification`;
    const rows = await notes(sql`ORDER BY id DESC LIMIT ${limit} OFFSET ${start}`);
    return reply(c, { notifications: await describeNotes(rows), total_count: Number(total) });
  });
  route("POST", "sys-user-notifications/", [], async ({ c, ask }) => {
    query(c, []);
    const data = await form(c, true);
    const msg = data("msg") || fallback(), user = data("username") ?? "";
    if (!USERNAME.test(user) || !(await ask<unknown[]>("users", { emails: [user] }))[0]) fallback();
    plainText(msg);
    const [note] = await finish(sql.begin(async tx => {
      await tx`INSERT INTO notifications_sysusernotification (message, to_user, seen, created_at) VALUES (${msg}, ${user}, 0, UTC_TIMESTAMP(6))`;
      const [{ id }] = await tx`SELECT LAST_INSERT_ID() AS id`;
      return tx`SELECT id, message, to_user, seen, DATE_FORMAT(created_at, '%Y-%m-%dT%H:%i:%s+00:00') AS created
        FROM notifications_sysusernotification WHERE id=${id}`;
    }));
    return reply(c, { notification: (await finish(describeNotes([note])))[0] });
  });
  route("DELETE", "sys-user-notifications/:id{[1-9][0-9]{0,8}}/", [], async ({ c }) => {
    query(c, []);
    const id = c.req.param("id")!;
    if (!(await notes(sql`WHERE id=${id}`)).length) fallback();
    await finish(sql`DELETE FROM notifications_sysusernotification WHERE id=${id}`);
    return reply(c, ok);
  });

  // Share and upload links.
  for (const kind of ["share", "upload"] as const) {
    const table = kind === "share" ? "share_fileshare" : "share_uploadlinkshare";
    // `rest` is always a constant; values only travel as parameters.
    const find = (rest: string, values: unknown[]): Promise<any[]> => sql.unsafe(`SELECT repo_id, username, path, token, view_cnt,
      ${kind === "share" ? "s_type, permission" : "'d' AS s_type"}, DATE_FORMAT(ctime, '%Y-%m-%dT%H:%i:%s+00:00') AS ctime,
      DATE_FORMAT(expire_date, '%Y-%m-%dT%H:%i:%s+00:00') AS expire, expire_date < UTC_TIMESTAMP(6) AS expired FROM ${table} ${rest}`, values);
    route("GET", `${kind}-links/`, ["other_permission"], async ({ c }) => {
      const get = query(c, ["page", "per_page", "order_by", "direction"]);
      const { start, limit } = page(get, 100), order = get("order_by") || "", direction = get("direction") ?? "desc";
      if (!["", "ctime", "view_cnt"].includes(order) || !["asc", "desc"].includes(direction)) fallback();
      const sorted = order ? `${order} ${direction}` : kind === "share" ? "ctime DESC" : "ctime";
      const rows = await find(`ORDER BY ${sorted} LIMIT ? OFFSET ?`, [limit, start]);
      const [{ count }] = await sql.unsafe(`SELECT COUNT(*) AS count FROM ${table}`);
      const author = await authorNames(sql, [...new Set<string>(rows.map(r => r.username))]);
      return reply(c, { [`${kind}_link_list`]: rows.map(r => ({
        ...(kind === "share" ? { obj_name: objName(r.path) } : { path: r.path }), token: r.token, creator_email: r.username,
        creator_name: author(r.username).name, ctime: r.ctime, view_cnt: r.view_cnt, expire_date: r.expire ?? "",
        is_expired: Boolean(Number(r.expired)) })), count: Number(count) });
    });
    route("GET", `${kind}-links/:token{[a-f0-9]+}/`, ["other_permission"], async ({ c, ask, admin }) => {
      query(c, []);
      const [r, more] = await find("WHERE token=? LIMIT 2", [c.req.param("token")]);
      if (!r || more) return fallback();
      const [target] = await ask<{ name: string | null; size?: number }[]>("targets", { items: [{ repo: r.repo_id, path: r.path }] });
      const file = r.s_type === "f", creator = (await authorNames(sql, [r.username]))(r.username);
      // Seahub fails for a file that is gone.
      if (file && target.size === undefined) fallback();
      const [can_edit, can_download, can_upload] = kind === "share" ? PERMISSIONS[r.permission] ?? fallback() : [];
      return reply(c, {
        creator_email: r.username, creator_name: creator.name, creator_contact_email: creator.contact, repo_id: r.repo_id,
        repo_name: target.name ?? "", path: r.path, obj_name: objName(r.path), token: r.token, view_cnt: r.view_cnt, ctime: r.ctime,
        link: `${admin.url}/${kind === "upload" ? "u/d" : file ? "f" : "d"}/${r.token}/`,
        ...(kind === "share" ? { is_dir: !file, expire_date: r.expire ?? "", is_expired: Boolean(Number(r.expired)),
          permissions: { can_edit, can_download, can_upload, can_copy_content: can_download }, ...(file ? { size: target.size } : {}) } : {}),
      });
    });
    route("DELETE", `${kind}-links/:token{[a-f0-9]+}/`, ["other_permission"], async ({ c, settings }) => {
      query(c, []);
      const token = c.req.param("token");
      const [r, more] = await find("WHERE token=? LIMIT 2", [token]);
      if (!settings.links || !r || more) return fallback();
      // The link of a published wiki.
      if (kind === "share" && r.path === "/" && (await sql`SELECT 1 FROM wiki_wiki WHERE repo_id=${r.repo_id} LIMIT 1`).length) fallback();
      await finish(sql.begin(async tx => {
        if (kind === "share") await tx`DELETE FROM share_orgfileshare WHERE file_share_id IN (SELECT id FROM share_fileshare WHERE token=${token})`;
        await tx.unsafe(`DELETE FROM ${table} WHERE token=?`, [token]);
      }));
      return reply(c, ok);
    });
  }

  libraries();
  groups();

  function libraries() {
    type Repo = { id: string; name: string; owner: string; group: string | null; size: number; encrypted: unknown; file_count: number;
      status: number; last_modified: number };
    const MANAGE: Permission[] = ["can_manage_library"];
    const id = (c: Context) => c.req.param("repo")!;
    const REPO = ":repo{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}}/";

    // get_repo_info for each library
    async function describe(repos: Repo[]) {
      if (repos.some(r => !Number.isSafeInteger(r.size) || !Number.isSafeInteger(r.last_modified))) fallback();
      const author = await authorNames(sql, [...new Set(repos.map(r => r.owner))].filter(Boolean));
      return repos.map(r => ({ id: r.id, name: r.name, owner: r.owner, owner_email: r.owner, owner_contact_email: author(r.owner).contact,
        size: r.size, size_formatted: fileSize(r.size), encrypted: r.encrypted, file_count: r.file_count, status: STATUS[r.status] ?? "",
        last_modified: created(r.last_modified), ...(r.group === null ? {} : { group_name: r.group }), owner_name: r.group ?? author(r.owner).name }));
    }
    const info = async ({ ask, c }: AdminRequest, repo: string) => reply(c, (await describe([await ask<Repo>("library", { repo })]))[0]);

    // AdminLibraries.
    route("GET", "libraries/", MANAGE, async ({ c, ask }) => {
      const get = query(c, ["page", "per_page", "order_by", "name", "owner"]);
      const name = get("name") ?? "", owner = get("owner") ?? "", orderBy = get("order_by") ?? "";
      if (!["", "size", "file_count"].includes(orderBy)) fallback();
      if (name || owner) {
        const { repos } = await ask<{ repos: Repo[] }>("libraries", { name, owner });
        return reply(c, { name, owner, repos: await describe(repos) });
      }
      const { current, start, limit } = page(get, 100);
      const { more, repos } = await ask<{ more: boolean; repos: Repo[] }>("libraries", { start, limit, orderBy });
      return reply(c, { page_info: { has_next_page: more, current_page: current }, repos: await describe(repos) });
    });
    route("POST", "libraries/", MANAGE, async r => {
      const { c, user, admin, change, log } = r;
      query(c, []);
      const data = await form(c, true);
      const name = data("name") || fallback(), owner = data("owner") || user;
      if (!admin.createLibraries || !USERNAME.test(owner)) fallback();
      const repo = await recorded(() => change<string>("library-create", { name, owner }),
        (tx, id) => log(tx, "repo_create", { id, name, owner }));
      return info(r, repo);
    });

    // AdminSearchLibrary.
    route("GET", "search-library/", MANAGE, async ({ c, ask }) => {
      const get = query(c, ["query", "page", "per_page"]);
      const name = (get("query") ?? "").toLowerCase().trim() || fallback(), { current, start, limit } = page(get, 25);
      const { more, repos } = await ask<{ more: boolean; repos: Repo[] }>("search-libraries", { name, start, limit });
      const found = await describe(repos);
      return reply(c, { repo_list: repos.map((r, i) => ({ id: r.id, name: r.name, owner_email: r.owner, owner_name: found[i].owner_name,
        owner_contact_email: r.group === null ? found[i].owner_contact_email : "", size: r.size, encrypted: r.encrypted,
        file_count: r.file_count, status: found[i].status })), page_info: { has_next_page: more, current_page: current } });
    });

    // AdminLibrary.
    route("GET", "libraries/" + REPO, MANAGE, async r => {
      query(r.c, []);
      return info(r, id(r.c));
    });
    route("DELETE", "libraries/" + REPO, MANAGE, async ({ c, user, settings, ask, change, log }) => {
      query(c, []);
      if (!settings.libraries?.delete) fallback();
      const repo = id(c), { name, owner } = await ask<Repo>("library", { repo });
      if (!owner) fallback();
      await recorded(() => change("library-delete", { repo }), async tx => {
        await activity(tx, "delete", user, repo, name, [owner]);
        await forgetLibrary(tx, repo);
        await log(tx, "repo_delete", { id: repo, name, owner });
      });
      return reply(c, ok);
    });
    // One change at a time, as the web app sends them.
    route("PUT", "libraries/" + REPO, MANAGE, async r => {
      const { c, user, admin, ask, change, log } = r;
      query(c, []);
      const data = await form(c, true), repo = id(c);
      const status = data("status"), name = data("name"), to = data("owner");
      if ([status, name, to].filter(Boolean).length !== 1) fallback();
      if (!to) {
        if (status && !STATUS.includes(status)) fallback();
        await change("library-update", { repo, ...(status ? { status: STATUS.indexOf(status) } : { name }) });
        return info(r, repo);
      }
      const { name: title, owner: from } = await ask<Repo>("library", { repo });
      // Departments stay in Seahub on both sides.
      if (!USERNAME.test(to) || to === from || !from || from.includes("@seafile_group") || to.includes("@seafile_group")) fallback();
      const [target] = await ask<({ role: string | null } | null)[]>("users", { emails: [to] });
      const role = target ? target.role || "default" : fallback();
      if (!admin.createRoles[Object.hasOwn(admin.createRoles, role) ? role : "default"]) fallback();
      const permission = await call<string | null>("admin", user, { op: "library-public", repo, owner: from }) ?? "";
      if (!["", "r", "rw"].includes(permission)) fallback();
      const records = async (tx: SQL) => {
        await tx`INSERT INTO RepoTransfer (repo_id, org_id, from_user, \`to\`, operator, timestamp)
          VALUES (${repo}, -1, ${from}, ${to}, ${user}, UTC_TIMESTAMP(6))`;
        await tx`UPDATE share_uploadlinkshare SET username=${to} WHERE username=${from} AND repo_id=${repo}`;
        await tx`UPDATE share_fileshare SET username=${to} WHERE username=${from} AND repo_id=${repo}`;
        await log(tx, "repo_transfer", { id: repo, name: title, from, to });
      };
      const args = { repo, owner: to, name: permission };
      if ((data("reshare") ?? "false") === "false") {
        await sql.begin(async tx => {
          await records(tx);
          await change("library-transfer", args);
        });
        return info(r, repo);
      }
      // Seahub keeps the shares by changing the owner in the database.
      const db = sql(seafile);
      const ids: string[] = [repo, ...(await sql`SELECT repo_id FROM ${db}.VirtualRepo WHERE origin_repo=${repo}`).map((v: any) => v.repo_id)];
      return finish((async () => {
        await sql.begin(async tx => {
          await tx`UPDATE ${db}.RepoOwner SET owner_id=${to} WHERE repo_id IN ${sql(ids)}`;
          await tx`UPDATE ${db}.SharedRepo SET from_email=${to} WHERE repo_id IN ${sql(ids)}`;
          await tx`UPDATE ${db}.RepoGroup SET user_name=${to} WHERE repo_id IN ${sql(ids)}`;
          await tx`DELETE FROM ${db}.RepoUserToken WHERE repo_id=${repo} AND email=${from}`;
          await records(tx);
        });
        await change("library-moved", args);
        return info(r, repo);
      })());
    });

    // AdminTrashLibraries and AdminTrashLibrary.
    route("GET", "trash-libraries/", MANAGE, async ({ c, ask }) => {
      const get = query(c, ["page", "per_page", "owner"]);
      const owner = get("owner") ?? "", { current, start, limit } = page(get, 100);
      if (owner && !USERNAME.test(owner)) fallback();
      const { more, repos } = await ask<{ more: boolean; repos: (Repo & { time: number })[] }>("trash", { start, limit, owner });
      const author = await authorNames(sql, [...new Set(repos.map(r => r.owner))].filter(Boolean));
      const list = repos.map(r => ({ name: r.name, id: r.id, owner: r.owner, owner_name: author(r.owner).name, delete_time: created(r.time),
        ...(r.group === null ? {} : { group_name: r.group }) }));
      return reply(c, owner ? { search_owner: owner, repos: list } : { page_info: { has_next_page: more, current_page: current }, repos: list });
    });
    route("DELETE", "trash-libraries/", MANAGE, async ({ c, change }) => {
      query(c, []);
      const owner = c.req.header("Content-Type") ? (await form(c, true))("owner") ?? "" : "";
      if (owner && !USERNAME.test(owner)) fallback();
      await change("trash-empty", { owner });
      return reply(c, ok);
    });
    for (const [method, op] of [["PUT", "trash-restore"], ["DELETE", "trash-delete"]]) {
      route(method, "trash-libraries/" + REPO, MANAGE, async ({ c, change }) => {
        query(c, []);
        await change(op, { repo: id(c) });
        return reply(c, ok);
      });
    }
  }

  function groups() {
    type Group = { id: number; name: string; owner: string; timestamp: number };
    type Member = { user: string; admin: boolean; owner: boolean; failed?: "missing" | "member" | "error" };
    const MANAGE: Permission[] = ["can_manage_group"];
    const id = (c: Context) => GROUP.test(c.req.param("id")!) ? Number(c.req.param("id")) : fallback();
    const address = (c: Context) => USERNAME.test(c.req.param("email")!) ? c.req.param("email")! : fallback();

    // get_group_info for each group
    async function describe(found: Group[]) {
      const author = await authorNames(sql, [...new Set(found.map(g => g.owner))].filter(Boolean));
      return found.map(g => ({ id: g.id, name: g.name, owner: g.owner, owner_name: author(g.owner).name, created_at: created(g.timestamp),
        quota: 0, parent_group_id: 0 }));
    }
    // get_group_member_info. The list shows an address only when the user has set one.
    async function members({ settings, user }: AdminRequest, group: number, found: Member[], listed = false) {
      const emails = found.map(m => m.user), render = await people(sql, settings, user, emails);
      const profiles = emails.length ? await sql`SELECT user, contact_email, login_id FROM profile_profile WHERE user IN ${sql(emails)}` : [];
      const profile = new Map<string, any>(profiles.map((p: any) => [p.user.toLowerCase(), p]));
      return (m: Member) => {
        const own = profile.get(m.user.toLowerCase()), info = render(m.user);
        return { group_id: group, name: info.name, email: m.user, contact_email: listed ? own ? own.contact_email : "" : info.contact_email,
          login_id: own?.login_id || "", avatar_url: info.avatar_url, is_admin: m.admin, role: m.owner ? "Owner" : m.admin ? "Admin" : "Member" };
      };
    }

    // AdminGroups and AdminSearchGroup.
    const search = async (ask: AdminRequest["ask"], name: string, limit: number) =>
      describe((await ask<{ groups: Group[] }>("search-groups", { name, start: 0, limit })).groups);
    route("GET", "groups/", MANAGE, async ({ c, ask }) => {
      const get = query(c, ["page", "per_page", "name"]), name = (get("name") ?? "").trim();
      if (name) {
        const found = await search(ask, name, 1000);
        return found.length === 1000 ? fallback() : reply(c, { name, groups: found });
      }
      const { current, start, limit } = page(get, 100);
      const { more, groups } = await ask<{ more: boolean; groups: Group[] }>("groups", { start, limit });
      return reply(c, { page_info: { has_next_page: more, current_page: current }, groups: await describe(groups) });
    });
    route("GET", "search-group/", MANAGE, async ({ c, ask }) => {
      const name = (query(c, ["query"])("query") ?? "").toLowerCase().trim() || fallback();
      return reply(c, { group_list: await search(ask, name, 25) });
    });
    route("POST", "groups/", MANAGE, async ({ c, user, change, log }) => {
      query(c, []);
      const data = await form(c, true);
      const name = (data("group_name") ?? "").trim(), owner = data("group_owner") || user;
      if (!validName(name) || !USERNAME.test(owner)) fallback();
      const group = await recorded(() => change<Group>("group-create", { name, owner }),
        (tx, g) => log(tx, "group_create", { id: g.id, name, owner }));
      return reply(c, (await describe([group]))[0], 201);
    });

    // AdminGroup: one change at a time. Quotas and departments stay in Seahub.
    route("PUT", "groups/:id/", MANAGE, async ({ c, settings, ask, change, log }) => {
      query(c, []);
      const data = await form(c, true), group = id(c), owner = data("new_owner"), name = data("name");
      if (data("quota") || data("target_group_id") || !owner === !name) fallback();
      const before = await ask<Group>("group", { group });
      if (owner) {
        if (!USERNAME.test(owner)) fallback();
        await recorded(() => change("group-transfer", { group, email: owner }),
          tx => log(tx, "group_transfer", { id: group, name: before.name, from: before.owner, to: owner }));
      } else {
        if (!validName(name!)) fallback();
        const forget = await forgetCached(settings, ["GROUP_ID_" + group]);
        await change("group-rename", { group, name });
        await finish(forget());
      }
      return reply(c, (await describe([await ask<Group>("group", { group })]))[0]);
    });
    route("DELETE", "groups/:id/", MANAGE, async ({ c, ask, change, log }) => {
      query(c, []);
      const group = id(c), { name, owner } = await ask<Group>("group", { group });
      await recorded(() => change("group-delete", { group }), async tx => {
        await tx`DELETE FROM share_extragroupssharepermission WHERE group_id=${group}`;
        await log(tx, "group_delete", { id: group, name, owner });
      });
      return reply(c, ok);
    });

    // AdminGroupMembers and AdminGroupMember.
    route("GET", "groups/:id/members/", MANAGE, async r => {
      const { c, ask } = r, { start, limit } = page(query(c, ["page", "per_page"]), 100), group = id(c);
      const { name, owner } = await ask<Group>("group", { group });
      const [{ total }] = await sql`SELECT COUNT(1) AS total FROM ${sql(ccnet)}.GroupUser WHERE group_id=${group}`;
      const rows = await sql`SELECT user_name, is_staff FROM ${sql(ccnet)}.GroupUser WHERE group_id=${group} ORDER BY id LIMIT ${limit} OFFSET ${start}`;
      const found: Member[] = rows.map((m: any) => ({ user: m.user_name, admin: Boolean(Number(m.is_staff)), owner: m.user_name === owner }));
      return reply(c, { group_id: group, group_name: name, members: found.map(await members(r, group, found, true)), total_count: Number(total) });
    });
    route("POST", "groups/:id/members/", MANAGE, async r => {
      const { c, user, admin, ask, change, log } = r;
      query(c, []);
      const group = id(c), type = c.req.header("Content-Type") ?? "";
      if (!admin.members || !english(c) || !/^(application\/x-www-form-urlencoded|multipart\/form-data)/.test(type)) fallback();
      const emails = [(await c.req.parseBody({ all: true })).email ?? []].flat() as string[];
      if (!emails.length || emails.length > 200 || emails.some(e => typeof e !== "string" || !USERNAME.test(e)) || new Set(emails).size !== emails.length) fallback();
      const { name } = await ask<Group>("group", { group });
      const render = await members(r, group, emails.map(email => ({ user: email, admin: false, owner: false })));
      const result = await recorded(() => change<Member[]>("group-add", { group, emails }), async (tx, result) => {
        for (const m of result.filter(m => !m.failed || m.failed === "error")) {
          await tx`INSERT INTO notifications_usernotification (to_user, msg_type, detail, timestamp, seen)
            VALUES (${m.user}, 'add_user_to_group', ${adminLog({ group_staff: user, group_id: group })}, UTC_TIMESTAMP(6), 0)`;
          await log(tx, "group_member_add", { id: group, name, user: m.user });
        }
      });
      const failed = result.filter(m => m.failed).sort((a, b) => Number(a.failed === "error") - Number(b.failed === "error"));
      return reply(c, {
        failed: failed.map(m => ({ email: m.user, error_msg: m.failed === "missing" ? `User ${m.user} not found.` :
          m.failed === "member" ? `User ${render(m).name} is already a group member.` : "Internal Server Error" })),
        success: result.filter(m => !m.failed).map(render),
      });
    });
    route("PUT", "groups/:id/members/:email/", MANAGE, async r => {
      const { c, change } = r;
      query(c, []);
      const group = id(c), email = address(c), value = (await form(c, true))("is_admin")?.toLowerCase() ?? "";
      if (!["true", "false"].includes(value)) fallback();
      const render = await members(r, group, [{ user: email, admin: false, owner: false }]);
      return reply(c, render(await change<Member>("group-admin", { group, email, admin: value === "true" })));
    });
    route("DELETE", "groups/:id/members/:email/", MANAGE, async ({ c, ask, change, log }) => {
      query(c, []);
      const group = id(c), email = address(c), { name } = await ask<Group>("group", { group });
      await recorded(() => change("group-remove", { group, email }), tx => log(tx, "group_member_delete", { id: group, name, user: email }));
      return reply(c, ok);
    });

    // AdminGroupLibraries and AdminGroupLibrary.
    route("GET", "groups/:id/libraries/", MANAGE, async ({ c, ask }) => {
      query(c, []);
      const group = id(c);
      const { name, libraries } = await ask<Group & { libraries: { id: string; name: string; size: number; user: string; group: string | null;
        permission: string; encrypted: unknown }[] }>("group-libraries", { group });
      if (libraries.some(r => !Number.isSafeInteger(r.size))) fallback();
      const author = await authorNames(sql, [...new Set(libraries.map(r => r.user))].filter(Boolean));
      return reply(c, { group_id: group, group_name: name, libraries: libraries.map(r => ({ repo_id: r.id, name: r.name, size: r.size,
        shared_by: r.user, shared_by_name: r.group ?? author(r.user).name, permission: r.permission, group_id: group, encrypted: r.encrypted })) });
    });
    route("DELETE", "groups/:id/libraries/:repo{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}}/", MANAGE, async ({ c, change }) => {
      query(c, []);
      await change("group-unshare", { group: id(c), repo: c.req.param("repo") });
      return reply(c, ok);
    });
  }
}

// picklefield protocol 2. Only an integer or a length-prefixed UTF-8
// string is emitted. No user text is interpreted as a pickle instruction.
function settingValue(value: string | number) {
  if (typeof value === "number") {
    const bytes = Buffer.alloc(4);
    bytes.writeInt32LE(value);
    const [code, size] = value < 256 ? [75, 1] : value < 65536 ? [77, 2] : [74, 4];
    return Buffer.from([128, 2, code, ...bytes.subarray(0, size), 46]).toString("base64");
  }
  const data = Buffer.from(value), prefix = Buffer.from([128, 2, 88, 0, 0, 0, 0]);
  prefix.writeUInt32LE(data.length, 3);
  return Buffer.concat([prefix, data, Buffer.from([113, 0, 46])]).toString("base64");
}
