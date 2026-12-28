import type { Context } from "hono";
import type { SQL } from "bun";
import { randomBytes, randomInt } from "node:crypto";
import { page, type AdminRequest, type Route } from "./admin";
import { forgetCached, people } from "./accounts";
import { created } from "./groups";
import { STATUS } from "./library";
import { objName } from "./links";
import { authorNames, codePointCompare } from "./native";
import { finish, type Helpers } from "./repos";
import { USERNAME } from "./shares";
import { fallback, form, isJson, query } from "./writes";
import { ccnet, seafile } from "./web";

// Accounts in the system admin panel (users.py and users_batch.py). Organizations, LDAP and mails stay in Seahub.
type Account = { email: string; role: string | null; staff: boolean; active: boolean; ctime: number; usage: number; quota: number };
const ISO = "'%Y-%m-%dT%H:%i:%s+00:00'";
const CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

// to_python_boolean
const bool = (text: string) => ({ t: true, true: true, 1: true, f: false, false: false, 0: false } as Record<string, boolean>)[text.toLowerCase()] ?? fallback();
const megabytes = (text: string) => /^\d{1,9}$/.test(text) ? Number(text) * 1e6 : fallback();

export function adminUsers(route: Route, sql: SQL, reply: Helpers["reply"]) {
  const address = (c: Context) => USERNAME.test(c.req.param("email")!) ? c.req.param("email")! : fallback();
  const ok = { success: true };

  // Everything the views say about each account, or a fallback while Seahub has something to repair.
  // `keys` are the ones the view returns.
  async function describe({ ask, settings, user }: AdminRequest, emails: string[], keys: string, usage?: Map<string, number>) {
    if (!emails.length) return [];
    const wanted = keys.split(" ");
    const accounts = await ask<(Account | null)[]>("users", { emails });
    const profiles = await sql`SELECT user, contact_email, login_id FROM profile_profile WHERE user IN ${sql(emails)}`;
    const logins = await sql.unsafe(`SELECT username, DATE_FORMAT(last_login, ${ISO}) AS time FROM base_userlastlogin
      WHERE username IN (${emails.map(() => "?").join()})`, emails);
    const devices = await sql.unsafe(`SELECT user, DATE_FORMAT(MAX(last_accessed), ${ISO}) AS time FROM api2_tokenv2
      WHERE user IN (${emails.map(() => "?").join()}) GROUP BY user`, emails);
    const social = wanted.includes("social_auth") ? await sql`SELECT username, provider, uid FROM social_auth_usersocialauth WHERE username IN ${sql(emails)}` : [];
    const roles = wanted.includes("admin_role") ? await sql`SELECT email, role FROM role_permissions_adminrole WHERE email IN ${sql(emails)}` : [];
    const by = (rows: any[], key: string) => {
      const map = new Map<string, any>(rows.map(r => [r[key].toLowerCase(), r]));
      return map.size === rows.length ? (email: string) => map.get(email.toLowerCase()) : fallback(); // Seahub removes duplicates.
    };
    const profile = by(profiles, "user"), login = by(logins, "username"), device = by(devices, "user"), role = by(roles, "email");
    const author = wanted.includes("avatar_url") ? await people(sql, settings, user, emails) : null, names = await authorNames(sql, emails);
    return accounts.map((account, i) => {
      if (!account || ![account.usage, account.quota, account.ctime].every(Number.isSafeInteger)) return fallback();
      const email = emails[i], own = profile(email), last = login(email)?.time ?? "", used = device(email)?.time ?? "";
      const all: Record<string, unknown> = {
        avatar_url: author?.(email).avatar_url, email, name: names(email).name, contact_email: names(email).contact, own_contact: own?.contact_email || "",
        login_id: own?.login_id || "", is_staff: account.staff, is_active: account.active, source: "db",
        quota_usage: usage ? usage.get(email) ?? -1 : account.usage, quota_total: account.quota, create_time: created(account.ctime),
        last_login: last, last_access_time: used > last ? used : last, role: account.role || "default",
        social_auth: social.filter((s: any) => s.username.toLowerCase() === email.toLowerCase()).map((s: any) => ({ provider: s.provider, uid: s.uid })),
        admin_role: role(email) ? role(email).role : "default_admin",
      };
      return Object.fromEntries(wanted.map(key => key === "own_contact" ? ["contact_email", all[key]] : [key, all[key]]));
    });
  }

  // get_user_info
  async function info(r: AdminRequest, email: string, more = "") {
    const [devices] = await sql`SELECT EXISTS(SELECT 1 FROM two_factor_totpdevice WHERE user=${email}) OR EXISTS(SELECT 1 FROM two_factor_phonedevice
      WHERE user=${email}) OR EXISTS(SELECT 1 FROM two_factor_staticdevice WHERE user=${email}) AS any_device,
      EXISTS(SELECT 1 FROM options_useroptions WHERE email=${email} AND option_key='force_2fa') AS forced`;
    if (Number(devices.any_device)) fallback();
    const [user] = await describe(r, [email], "email name own_contact login_id is_staff is_active quota_usage quota_total create_time role" + more);
    return { ...user, has_default_device: false, is_force_2fa: Boolean(Number(devices.forced)) };
  }

  const existing = async ({ ask }: AdminRequest, emails: string[]) => {
    const found = await ask<(Account | null)[]>("users", { emails });
    return emails.filter((_, i) => found[i]);
  };

  // AdminAdminUsers.
  route("GET", "admin-users/", ["can_manage_user"], async r => {
    query(r.c, []);
    return reply(r.c, { admin_user_list: await describe(r, await r.ask<string[]>("superusers"),
      "email name contact_email login_id is_staff is_active quota_usage quota_total create_time last_login last_access_time admin_role") });
  });

  // AdminUsers.
  route("GET", "users/", ["can_manage_user"], async r => {
    const { c, ask, admin } = r;
    const get = query(c, ["page", "per_page", "is_active", "role", "source", "order_by", "direction"]);
    const { start, limit } = page(get, 25), active = get("is_active"), role = get("role") ?? "", order = get("order_by") ?? "";
    const direction = get("direction") ?? "desc";
    if ((get("source") ?? "DB").toLowerCase() !== "db" || ![null, "0", "1"].includes(active) || !["", "quota_usage"].includes(order) ||
        !["asc", "desc"].includes(direction)) fallback();
    const db = sql(ccnet);
    if (order) {
      const all: any[] = await sql`SELECT t1.id, t1.email, t1.is_staff, t1.is_active, t1.ctime, t2.role, t1.passwd FROM ${db}.EmailUser t1
        LEFT JOIN ${db}.UserRole t2 ON t1.email = t2.email WHERE t1.email NOT LIKE '%@seafile_group'`;
      if (all.length > 500 && !admin.sortUsers) fallback();
      const usage = new Map<string, number>();
      for (const { user, usage: size } of await ask<{ user: string; usage: number }[]>("usage")) if (!usage.has(user)) usage.set(user, size);
      const size = (u: any) => usage.get(u.email) ?? -1;
      const users = all.sort((a, b) => direction === "desc" ? size(b) - size(a) : size(a) - size(b))
        .filter(u => (active === null || Number(u.is_active) === Number(active)) && (!role || (u.role || "default") === role));
      return reply(c, { data: await describe(r, users.slice(start, start + limit).map(u => u.email), "email name contact_email login_id is_staff " +
        "is_active create_time quota_usage quota_total last_login last_access_time role", usage), total_count: all.length });
    }
    const where = sql`t1.email NOT LIKE '%@seafile_group' ${active === null ? sql`` : sql`AND t1.is_active = ${Number(active)}`}
      ${!role ? sql`` : role === "default" ? sql`AND (t2.role IS NULL OR t2.role = 'default')` : sql`AND t2.role = ${role}`}`;
    const [{ total }] = await sql`SELECT COUNT(1) AS total FROM ${db}.EmailUser t1 LEFT JOIN ${db}.UserRole t2 ON t1.email = t2.email WHERE ${where}`;
    // Seahub asks for one more than a page and returns it.
    const rows: any[] = await sql`SELECT t1.email FROM ${db}.EmailUser t1 LEFT JOIN ${db}.UserRole t2 ON t1.email = t2.email WHERE ${where}
      ORDER BY t1.id LIMIT ${limit + 1} OFFSET ${start}`;
    const data = await describe(r, rows.map(u => u.email), "avatar_url email name contact_email login_id is_staff is_active quota_usage quota_total " +
      "role create_time last_login last_access_time social_auth");
    // This list comes from the database, where flags are numbers.
    return reply(c, { data: data.map(u => ({ ...u, is_staff: Number(u.is_staff), is_active: Number(u.is_active) })), total_count: Number(total) });
  });

  // AdminSearchUser.
  route("GET", "search-user/", ["can_manage_user"], async r => {
    const { c, ask } = r;
    const get = query(c, ["query", "page", "per_page"]);
    const name = (get("query") ?? "").toLowerCase() || fallback(), paged = Boolean(get("page") && get("per_page"));
    const { current, start, limit } = paged ? page(get, 25) : { current: 1, start: 0, limit: 10 };
    const end = start + limit;
    if (end > 1000) fallback();
    const found = await ask<string[]>("search-users", { name, limit: end });
    const text = `%${name.replace(/[\\%_]/g, ch => "\\" + ch)}%`;
    const profiles = async (count: number, skip: string[]) => (await sql`SELECT user FROM profile_profile
      WHERE (nickname LIKE ${text} OR contact_email LIKE ${text} OR login_id LIKE ${text})
      ${skip.length ? sql`AND NOT (user IN ${sql(skip)})` : sql``} LIMIT ${count}`).map((p: any) => p.user as string);
    const real = async (emails: string[]) => emails.length ? await existing(r, emails) : [];
    let users: string[], next: boolean | "" = "";
    if (!paged) users = [...found, ...await real((await profiles(10, [])).filter((e: string) => !found.includes(e)))];
    else {
      const more = found.length < end ? await profiles(end - found.length, found) : [];
      const full = Math.floor(found.length / limit);
      users = full >= current - 1 ? [...found.slice(start), ...await real(more)] : await real(more.slice(-limit));
      next = found.length + more.length >= end;
    }
    const list = await describe(r, [...new Set(users)], "avatar_url email name own_contact is_staff is_active source quota_usage quota_total " +
      "create_time last_login last_access_time role social_auth");
    // Without an own address the answer depends on Seahub's cache.
    if (list.some(u => !u.contact_email)) fallback();
    return reply(c, { user_list: list, page_info: { has_next_page: next, current_page: paged ? current : "" } });
  });

  // AdminUserList, open to every admin role.
  route("POST", "user-list/", [], async ({ c, user, settings }) => {
    query(c, []);
    if (!isJson(c)) fallback();
    const ids = (await c.req.json().catch(fallback))?.user_id_list;
    if (!Array.isArray(ids) || ids.length > 1000 || !ids.every(id => typeof id === "string" && USERNAME.test(id))) fallback();
    return reply(c, { user_list: ids.map(await people(sql, settings, user, ids)) });
  });

  // AdminUser.get and the lists about one account.
  route("GET", "users/:email{[^/]+@[^/]+}/", ["can_manage_user", "can_update_user"], async r => {
    query(r.c, []);
    return reply(r.c, await info(r, address(r.c), " avatar_url last_login last_access_time social_auth"));
  });
  route("GET", "users/:email{[^/]+@[^/]+}/groups/", ["can_manage_user"], async ({ c, ask }) => {
    query(c, []);
    const email = address(c);
    const groups = await ask<{ id: number; name: string; owner: string; timestamp: number; staff: boolean }[]>("user-groups", { email });
    const author = await authorNames(sql, [...new Set(groups.map(g => g.owner))]);
    return reply(c, { group_list: groups.map(g => ({ id: g.id, name: g.name, owner_email: g.owner, owner_name: author(g.owner).name,
      created_at: created(g.timestamp), parent_group_id: 0, role: g.owner === email ? "Owner" : g.staff ? "Admin" : "Member" })) });
  });
  for (const kind of ["share", "upload"] as const) route("GET", `users/:email{[^/]+@[^/]+}/${kind}-links/`, ["can_manage_user"], async r => {
    const { c, ask, admin } = r;
    query(c, []);
    const email = address(c);
    if (!(await existing(r, [email])).length) fallback();
    const rows: any[] = kind === "share" ? await sql`SELECT repo_id, path, token, view_cnt, s_type FROM share_fileshare WHERE username=${email}` :
      await sql`SELECT repo_id, path, token, view_cnt FROM share_uploadlinkshare WHERE username=${email}`;
    const targets = await ask<{ name: string | null; size?: number }[]>("targets", { items: rows.map(l => ({ repo: l.repo_id, path: l.path })) });
    return reply(c, { [`${kind}_link_list`]: rows.map((l, i) => {
      const file = l.s_type === "f";
      if (file && targets[i].size === undefined) fallback(); // Seahub skips it or fails.
      return { repo_name: targets[i].name ?? "", token: l.token, link: `${admin.url}/${kind === "upload" ? "u/d" : file ? "f" : "d"}/${l.token}/`,
        path: l.path, obj_name: objName(l.path), ...(kind === "share" ? { is_dir: !file } : {}), view_cnt: l.view_cnt,
        ...(kind === "share" ? { size: file ? targets[i].size : "" } : {}) };
    }) });
  });
  type Shared = Record<string, any>;
  route("GET", "users/:email{[^/]+@[^/]+}/beshared-repos/", ["can_manage_user"], async ({ c, ask }) => {
    query(c, []);
    const repos = await ask<Shared[]>("shared-in", { email: address(c) });
    const author = await authorNames(sql, [...new Set(repos.map(r => r.user))]);
    return reply(c, { repo_list: repos.map(r => ({ id: r["repo-id"], name: r["repo-name"], owner_email: r.user,
      owner_name: r.department ?? author(r.user).name, size: r.size, encrypted: r.encrypted, file_count: r["file-count"],
      status: STATUS[r.status] ?? "", last_modify: created(r["last-modify"]) })) });
  });
  for (const folders of [false, true]) route("GET", `users/:email{[^/]+@[^/]+}/shared-${folders ? "folders" : "repos"}/`, ["can_manage_user"], async ({ c, ask }) => {
    query(c, []);
    const email = address(c), all = await ask<Shared[]>("shared-out", { email });
    // Seahub cannot sort damaged libraries, and removes the shared folders of missing groups.
    if (all.some(r => typeof r["repo-name"] !== "string" || (folders && r["is-virtual"] && r["share-type"] === "group" && r.group == null))) fallback();
    const repos = all.filter(r => !folders || r["share-type"] !== "public").sort((a, b) => codePointCompare(a["repo-name"], b["repo-name"]))
      .filter(r => Boolean(r["is-virtual"]) === folders);
    const ids = [...new Set(all.filter(r => !r["is-virtual"] && (!folders || r["share-type"] !== "public")).map(r => r["repo-id"]))];
    const custom = new Map<string, string>(ids.length ? (await sql`SELECT id, name FROM custom_share_permission WHERE repo_id IN ${sql(ids)}`)
      .map((p: any) => [`custom-${p.id}`, p.name]) : []);
    const author = await authorNames(sql, [...new Set([email, ...repos.flatMap(r => [r.user, r["last-modifier"]])])].filter(Boolean));
    return reply(c, repos.map(r => ({
      ...(folders ? { repo_id: r["origin-repo-id"], repo_name: r["origin-repo-name"], path: r["origin-path"], folder_name: r.name } :
        { repo_id: r["repo-id"], repo_name: r["repo-name"], encrypted: r.encrypted }),
      share_type: r["share-type"], share_permission: r.permission, share_permission_name: custom.get(r.permission) ?? "",
      ...(folders ? {} : { modifier_email: r["last-modifier"], modifier_name: author(r["last-modifier"]).name, modifier_contact_email: author(r["last-modifier"]).contact }),
      share_from: email, share_from_user_name: author(email).name,
      ...(r["share-type"] === "personal" ? { user_name: author(r.user).name, user_email: r.user, contact_email: author(r.user).contact } : {}),
      ...(r["share-type"] === "group" ? { group_id: r["group-id"], group_name: r.group ?? "" } : {}),
    })));
  });

  const clearTokens = async (tx: SQL, email: string) => {
    await tx`DELETE FROM api2_token WHERE user=${email}`;
    await tx`DELETE FROM api2_tokenv2 WHERE user=${email}`;
  };
  const forceChange = async (tx: SQL, email: string) => {
    await tx`DELETE FROM options_useroptions WHERE email=${email} AND option_key='force_passwd_change'`;
    await tx`INSERT INTO options_useroptions (email, option_key, option_val) VALUES (${email}, 'force_passwd_change', '1')`;
  };
  const cleanName = (name: string | undefined) => name && ([...name].length > 64 || name.includes("/")) ? fallback() : name?.trim();
  const taken = async (column: "login_id" | "contact_email", value: string) =>
    (await sql`SELECT user FROM profile_profile WHERE ${sql(column)}=${value} LIMIT 1`)[0]?.user as string | undefined;

  // AdminUsers.post.
  route("POST", "users/", ["can_manage_user"], async r => {
    const { c, admin, change, log, ask } = r;
    query(c, []);
    const data = await form(c, true);
    const email = data("email") ?? "", password = data("password") || fallback(), login = data("login_id")?.trim();
    const staff = bool(data("is_staff") ?? "False"), active = bool(data("is_active") ?? "True"), name = cleanName(data("name")) ?? "";
    const quota = data("quota_total") ? megabytes(data("quota_total")!) : 0;
    // Seahub creates the account before it fails for an empty login id that is in use.
    if (admin.mail || !admin.editUsers || !USERNAME.test(email) || email.length > 225 || password === "!" || login === "" ||
        await taken("contact_email", email) || (login && (login.length > 225 || await taken("login_id", login))) ||
        (await ask<unknown[]>("users", { emails: [email] }))[0]) fallback();
    const id = randomBytes(16).toString("hex") + "@auth.local"; // gen_user_virtual_id
    await sql.begin(async tx => {
      await tx`INSERT INTO profile_profile (user, nickname, intro, lang_code, login_id, contact_email, is_manually_set_contact_email, institution,
        list_in_address_book) VALUES (${id}, ${name}, '', NULL, ${login ?? null}, ${email}, 0, '', 0)`;
      if (admin.forceChange) await forceChange(tx, id);
      await log(tx, "user_add", { email });
      await change("user-add", { email: id, password, staff, active, ...(quota ? { quota } : {}) });
    });
    return reply(c, { ...await info(r, id), add_user_tip: `Successfully added user ${email}.` });
  });

  // AdminUser.put.
  route("PUT", "users/:email{[^/]+@[^/]+}/", ["can_manage_user", "can_update_user"], async r => {
    const { c, user, settings, admin, change, ask } = r;
    query(c, []);
    const email = address(c), data = await form(c, true);
    const given = (key: string) => data(key) === "" ? fallback() : data(key);
    if (["role", "institution", "upload_rate_limit", "download_rate_limit"].some(key => data(key) !== undefined)) fallback();
    const staffText = given("is_staff"), activeText = given("is_active"), quotaText = given("quota_total"), password = data("password") || undefined;
    const staff = staffText && bool(staffText), active = activeText ? bool(activeText) : undefined;
    const quota = quotaText ? megabytes(quotaText) : undefined;
    const name = cleanName(data("name")), login = data("login_id")?.trim(), contact = data("contact_email")?.trim();
    if (!admin.editUsers || password === "!" || (active && admin.mail) || (login !== undefined && (login.length > 225 || await taken("login_id", login) !== undefined))) fallback();
    if (contact !== undefined) {
      const owner = await taken("contact_email", contact);
      if ((contact && !USERNAME.test(contact)) || contact.length > 225 || (owner !== undefined && owner !== email)) fallback();
    }
    const [account] = await ask<(Account | null)[]>("users", { emails: [email] });
    if (!account) return fallback();
    const profile = [["nickname", name], ["login_id", login], ["contact_email", contact]].filter((p): p is [string, string] => p[1] !== undefined);
    // Without a row Seahub creates one.
    if (profile.length && !(await sql`SELECT 1 FROM profile_profile WHERE user=${email}`).length) fallback();
    const owned = active === false ? await ask<string[]>("owned", { email }) : [];
    const forget = await forgetCached(settings, ["NICKNAME_" + email, "CONTACT_" + email]);
    await sql.begin(async tx => {
      for (const [column, value] of profile) await tx`UPDATE profile_profile SET ${sql(column)}=${value} WHERE user=${email}`;
      if (password || !(active ?? account.active)) await clearTokens(tx, email);
      if (owned.length) await tx`DELETE FROM repo_api_tokens WHERE repo_id IN ${sql(owned)}`;
      if (active !== undefined && data("keep_sharing") === "false") {
        const db = sql(seafile);
        await tx`DELETE FROM ${db}.SharedRepo WHERE to_email=${email}`;
        await tx`DELETE FROM ${db}.SharedRepo WHERE from_email=${email}`;
        await tx`DELETE FROM ${db}.RepoGroup WHERE user_name=${email}`;
        // Seahub removes the rows of the admin here, not those of the account.
        await tx`DELETE FROM share_extrasharepermission WHERE share_to=${user}`;
      }
      await change("user-update", { email, password, staff, active, quota });
    });
    await finish(forget());
    return reply(c, { ...await info(r, email), update_status_tip: active === undefined ? "" : "Edit succeeded" });
  });

  // User.delete with the receivers of user_deleted.
  async function remove({ settings, admin, ask, change, log }: AdminRequest, email: string) {
    if (!admin.deleteUsers || !settings.links) fallback();
    const owned = await ask<string[]>("owned", { email });
    await sql.begin(async tx => {
      if (owned.length) await tx`DELETE FROM repo_auto_delete WHERE repo_id IN ${sql(owned)}`;
      await tx`DELETE FROM share_extrasharepermission WHERE share_to=${email}`;
      await clearTokens(tx, email);
      await tx`DELETE FROM share_orgfileshare WHERE file_share_id IN (SELECT id FROM share_fileshare WHERE username=${email})`;
      await tx`DELETE FROM share_fileshare WHERE username=${email}`;
      await tx`DELETE FROM share_uploadlinkshare WHERE username=${email}`;
      await tx`DELETE FROM social_auth_usersocialauth WHERE username=${email}`;
      await tx`DELETE FROM sysadmin_extra_userloginlog WHERE username=${email}`;
      await tx`DELETE FROM profile_profile WHERE user=${email}`;
      await tx`DELETE FROM options_useroptions WHERE email=${email}`;
      await log(tx, "user_delete", { email });
      await change("user-delete", { email });
    });
  }
  route("DELETE", "users/:email{[^/]+@[^/]+}/", ["can_manage_user"], async r => {
    query(r.c, []);
    await remove(r, address(r.c));
    return reply(r.c, ok);
  });

  // AdminUserResetPassword.
  route("PUT", "users/:email{[^/]+@[^/]+}/reset-password/", ["can_manage_user"], async r => {
    const { c, admin, change } = r;
    query(c, []);
    const email = address(c);
    if (admin.mail || !admin.resetPassword || (await sql`SELECT 1 FROM social_auth_usersocialauth WHERE username=${email} LIMIT 1`).length) fallback();
    const password = Array.from({ length: 10 }, () => CHARS[randomInt(CHARS.length)]).join(""); // settings.genpassword
    await sql.begin(async tx => {
      await clearTokens(tx, email);
      if (admin.forceChange) await forceChange(tx, email);
      await change("user-update", { email, password });
    });
    return reply(c, { new_password: password, reset_tip: `Successfully reset password to ${password} for user ${email}. ` +
      "But email notification can not be sent, because Email service is not properly configured." });
  });

  // AdminAdminUsersBatch and AdminUsersBatch.
  async function batch({ c }: AdminRequest) {
    query(c, []);
    if (!/^(application\/x-www-form-urlencoded|multipart\/form-data)/.test(c.req.header("Content-Type") ?? "")) fallback();
    const data = await c.req.parseBody({ all: true });
    const emails = [data.email ?? []].flat() as string[];
    if (!emails.length || emails.length > 200 || new Set(emails).size !== emails.length || emails.some(e => typeof e !== "string" || !USERNAME.test(e))) fallback();
    return { emails, data: data as Record<string, unknown> };
  }
  route("POST", "admin-users/batch/", ["can_manage_user"], async r => {
    const { emails } = await batch(r);
    const accounts = await r.ask<(Account | null)[]>("users", { emails });
    if (accounts.some(a => a && !a.active)) fallback(); // Seahub also clears their tokens.
    const known = emails.filter((_, i) => accounts[i]);
    for (const email of known) await r.change("user-update", { email, staff: true });
    return reply(r.c, { failed: emails.filter(e => !known.includes(e)).map(email => ({ email, error_msg: `user ${email} not found.` })),
      success: await describe(r, known, "email name contact_email login_id is_staff is_active quota_total quota_usage create_time last_login admin_role") });
  });
  route("POST", "users/batch/", ["can_manage_user"], async r => {
    const { emails, data } = await batch(r);
    const known = await existing(r, emails), failed = emails.filter(e => !known.includes(e)).map(email => ({ email, error_msg: `User ${email} not found.` }));
    if (data.operation === "set-quota") {
      const quota = typeof data.quota_total === "string" ? megabytes(data.quota_total) : fallback();
      for (const email of known) await r.change("user-quota", { email, quota });
      return reply(r.c, { failed, success: await describe(r, known, "email quota_total") });
    }
    if (data.operation !== "delete-user") fallback();
    for (const email of known) await remove(r, email);
    return reply(r.c, { failed, success: known.map(email => ({ email })) });
  });
}
