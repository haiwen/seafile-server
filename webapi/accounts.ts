import type { Context, Hono } from "hono";
import type { SQL } from "bun";
import { avatar } from "./client";
import { sameBranding, seahubCache } from "./login";
import { authorNames, rpc, type Settings } from "./native";
import { finish, type Helpers } from "./repos";
import { USERNAME } from "./shares";
import { fallback, form, isJson, isoTime, pyQuote, query } from "./writes";
import { cookies, englishOnly, readWeb, sameConstance, sessionUser, viewport } from "./web";

// Logout, looking up users, linked devices and the caller's own profile.
export type LogoutPage = { html: string; anonymous: string[]; session: string; custom: Record<string, boolean> };
type Rules = {
  addGroup: Record<string, boolean>; addressBook: Record<string, boolean>;
  members: boolean; search: boolean; profile: boolean;
};

// Written by export_accounts.py, or null when Seahub has to answer.
export const accountSettings = (settings: unknown) => (settings as { accounts?: Rules | null }).accounts ?? fallback();

// Python's int() for the plain numbers a client sends.
export const whole = (text: string) => /^[1-9]\d{0,4}$/.test(text) ? Number(text) : fallback();

// get_user_common_info for each user, or a fallback while Seahub has an avatar to render.
export async function people(sql: SQL, settings: Settings, user: string, emails: string[], size = settings.avatars?.size ?? 0) {
  if (emails.length > 1000) fallback();
  const author = await authorNames(sql, emails);
  const images = new Map<string, string>();
  for (const email of new Set(emails)) {
    const image = await avatar(sql, settings, user, email, size) ?? fallback();
    images.set(email, image.url);
  }
  return (email: string) => ({ email, name: author(email).name, contact_email: author(email).contact, avatar_url: images.get(email)! });
}

// Drops values from Seahub's cache. Clears them once now, to know that the
// cache answers, and returns the same call for after the database changed.
export async function forgetCached(settings: unknown, names: string[]) {
  const { login } = settings as { login?: { cacheHost: string; keyPrefix: string } | null };
  if (!login || (process.env.CACHE_PROVIDER || "redis") !== "redis") return fallback();
  const forget = () => seahubCache(login).send("DEL", names.map(name => login.keyPrefix + pyQuote(name).slice(0, 200)));
  await forget().catch(fallback);
  return forget;
}

export const PLATFORMS = ["windows", "linux", "mac", "android", "ios"];

// do_unlink_device. `clear` removes the sync tokens of a desktop client in Go, before its row changes.
export async function unlinkDevice(sql: SQL, user: string, data: (key: string) => string | undefined, clear: (device: string) => Promise<unknown>, other?: () => Promise<unknown>) {
  const platform = data("platform") ?? "", device = data("device_id") ?? "";
  const desktop = PLATFORMS.indexOf(platform) < 3;
  if (!PLATFORMS.includes(platform) || !(desktop ? /^[0-9a-z]{40}$/ : /^[\w-]{1,40}$/).test(device)) fallback();
  await (desktop ? clear(device) : other?.());
  await finish(data("wipe_device") === "true" ?
    sql`UPDATE api2_tokenv2 SET wiped_at=UTC_TIMESTAMP(6), last_accessed=UTC_TIMESTAMP(6)
      WHERE user=${user} AND platform=${platform} AND device_id=${device}` :
    sql`DELETE FROM api2_tokenv2 WHERE user=${user} AND platform=${platform} AND device_id=${device}`);
}

export function accountsRoutes(app: Hono, sql: SQL, { guard, reply, call }: Helpers) {
  const begin = async (c: Context) => {
    const { user, settings } = await guard(c);
    return { user, settings: settings as Settings, rules: accountSettings(settings) };
  };

  // seahub.auth.views.logout. A plain GET logs out in Seahub too, without a CSRF token.
  app.get("/accounts/logout/", async (c: Context) => {
    c.env.timeout(c.req.raw, 60);
    const web = await readWeb();
    const page = web?.ready && web.logout, agent = c.req.header("User-Agent");
    if (!page || new URL(c.req.url).search || c.req.header("Authorization") || agent?.includes(web.officeAgent)) return fallback();
    const jar = cookies(c.req.header("Cookie") ?? "");
    // Pending messages are part of the page.
    if (jar.has("messages") || !await sameBranding(page.custom)) fallback();
    const key = jar.get(web.sessionCookie);
    if (key !== undefined) {
      const { user } = await sessionUser(sql, c, web) ?? fallback();
      await call("group", user, { op: "logout" });
      await finish(sql`DELETE FROM django_session WHERE session_key=${key}`);
    } else if (!englishOnly(c, web) || !await sameConstance(sql, web)) fallback();
    for (const cookie of [...page.anonymous, ...(key === undefined ? [] : [page.session])]) c.header("Set-Cookie", cookie, { append: true });
    c.header("Vary", "Cookie, Accept-Language");
    c.header("Content-Language", "en");
    c.header("X-Seafile-Backend", "hono");
    return c.body(page.html.replace("{{viewport}}", viewport(agent, c.req.header("Accept"))), 200,
      { "Content-Type": "text/html; charset=utf-8" });
  });

  // SearchUser.get for roles that may use the global address book.
  app.get("/api2/search-user/", async c => {
    const { user, settings, rules } = await begin(c);
    const get = query(c, ["q", "include_self"]);
    const q = get("q") || fallback(), self = get("include_self") ?? "1";
    if (!rules.search || !["0", "1"].includes(self)) fallback();
    const exact = await rpc<{ email: string | null; active: boolean | null }>("w/group", user, { op: "lookup", email: q, roles: rules.addressBook });
    // Seahub lists an address in other letters twice.
    if (exact.email && exact.email !== q) fallback();
    const db = sql(process.env.SEAFILE_MYSQL_DB_CCNET_DB_NAME || "ccnet_db");
    // CcnetDB.list_eligible_users, where the search text may hold wildcards.
    const found: string[] = (await sql`SELECT t1.email FROM ${db}.EmailUser t1 LEFT JOIN ${db}.UserRole t2 ON t1.email = t2.email
      WHERE t1.email NOT LIKE '%@seafile_group' AND t1.is_active = 1 AND t1.email LIKE ${`%${q}%`} ORDER BY t1.id LIMIT 10`).map((r: any) => r.email);
    // search_user_from_profile: ten pages at most, in the order the database returns them.
    const text = `%${q.replace(/[\\%_]/g, ch => "\\" + ch)}%`, named: string[] = [];
    for (let page = 0; page < 10 && named.length < 10; page++) {
      const rows = await sql`SELECT user FROM profile_profile
        WHERE nickname LIKE ${text} OR contact_email LIKE ${text} OR login_id LIKE ${text} LIMIT 10 OFFSET ${page * 10}`;
      const active = rows.length ? await sql`SELECT email FROM ${db}.EmailUser WHERE email IN ${sql(rows.map((r: any) => r.user))}
        AND is_active = 1 AND email NOT LIKE '%@seafile_group'` : [];
      named.push(...active.map((r: any) => r.email).filter((e: string) => !named.includes(e)));
      if (rows.length < 10) break;
    }
    let users = [...new Set([...found, ...named.slice(0, 10)])];
    if (exact.active) users = [q, ...users.filter(e => e !== q)];
    if (self === "0") users = users.filter(e => e !== user);
    users = users.slice(0, 10);
    return reply(c, { users: users.map(await people(sql, settings, user, users)) });
  });

  // UserListView.post.
  app.post("/api/v2.1/user-list/", async c => {
    const { user, settings } = await begin(c);
    query(c, []);
    if (!isJson(c)) fallback();
    const ids = (await c.req.json().catch(fallback))?.user_id_list;
    if (!Array.isArray(ids) || ids.length > 1000 || !ids.every(id => typeof id === "string" && USERNAME.test(id))) fallback();
    await rpc("ping", user);
    return reply(c, { user_list: ids.map(await people(sql, settings, user, ids)) });
  });

  // api2 DevicesView. Seahub's sort by last use never swaps anything, so the database order stays.
  app.get("/api2/devices/", async c => {
    const { user } = await begin(c);
    query(c, []);
    await rpc("ping", user);
    const devices = await sql`SELECT \`key\`, user, platform, device_id, device_name, client_version, platform_version,
      TIMESTAMPDIFF(SECOND, '1970-01-01', last_accessed) AS used, last_login_ip
      FROM api2_tokenv2 WHERE user=${user} AND wiped_at IS NULL`;
    if (devices.some((d: any) => !PLATFORMS.includes(d.platform))) fallback();
    return reply(c, devices.map(({ used, ...d }: any) => ({
      ...d, last_accessed: isoTime(Number(used)), wiped_at: null, is_desktop_client: PLATFORMS.indexOf(d.platform) < 3 })));
  });
  app.delete("/api2/devices/", async c => {
    const { user } = await begin(c);
    query(c, []);
    const data = await form(c, true);
    await unlinkDevice(sql, user, data, device => call("group", user, { op: "unlink", device }), () => rpc("ping", user));
    return reply(c, { success: true });
  });

  // api2/endpoints/user.py User.
  async function profile(user: string) {
    const rows = await sql`SELECT nickname, contact_email, login_id, list_in_address_book FROM profile_profile WHERE user=${user}`;
    const details = await sql`SELECT telephone FROM profile_detailedprofile WHERE user=${user} LIMIT 2`;
    if (details.length > 1) fallback(); // Seahub removes the duplicates.
    const p = rows[0];
    return { email: user, name: p?.nickname || "", contact_email: p?.contact_email || "", telephone: details[0]?.telephone ?? "",
      login_id: p ? p.login_id : "", list_in_address_book: Boolean(Number(p?.list_in_address_book ?? 0)), stored: rows.length, detailed: details.length };
  }
  app.get("/api/v2.1/user/", async c => {
    const { user } = await begin(c);
    query(c, []);
    await rpc("ping", user);
    const { stored, detailed, ...info } = await profile(user);
    return reply(c, info);
  });
  app.put("/api/v2.1/user/", async c => {
    const { user, settings, rules } = await begin(c);
    query(c, []);
    const data = await form(c, true);
    const clean = (key: string) => {
      const value = data(key) ?? "";
      return /[\x00-\x1f\x7f-\x9f\ufeff]/.test(value) ? fallback() : value.trim();
    };
    const name = clean("name"), phone = clean("telephone"), listed = data("list_in_address_book")?.toLowerCase();
    if (!rules.profile || data("contact_email") || [...name].length > 64 || name.includes("/") || [...phone].length > 100 ||
        ![undefined, "true", "false"].includes(listed)) fallback();
    await rpc("ping", user);
    const before = await profile(user);
    // Without a row Seahub creates one, or fails to for a phone number.
    if (!before.stored || (phone && !before.detailed)) fallback();
    const forget = await forgetCached(settings, ["NICKNAME_" + user, "CONTACT_" + user]);
    return finish((async () => {
      await sql.begin(async tx => {
        if (name) await tx`UPDATE profile_profile SET nickname=${name} WHERE user=${user}`;
        if (listed) await tx`UPDATE profile_profile SET list_in_address_book=${listed === "true" ? 1 : 0} WHERE user=${user}`;
        if (phone) await tx`UPDATE profile_detailedprofile SET telephone=${phone} WHERE user=${user}`;
      });
      await forget();
      const { stored, detailed, ...info } = await profile(user);
      return reply(c, info);
    })());
  });
}
