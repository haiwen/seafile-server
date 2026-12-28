import type { Context, Hono } from "hono";
import type { SQL } from "bun";
import { pbkdf2Sync, randomInt, randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { accountSettings, forgetCached } from "./accounts";
import { newKey } from "./auth";
import { avatar } from "./client";
import { decodePassword, passwordAllowed } from "./links";
import { sameBranding, visitorSession } from "./login";
import { account, rpc, type Settings } from "./native";
import { finish, type Helpers } from "./repos";
import { createSession, encodeSession, passwordKey, sessionCookie } from "./session";
import { USERNAME } from "./shares";
import { absolute, Fallback, fallback, form, isJson, query, WriteFailed } from "./writes";
import { ccnet, cookies, csrfAllows, englishOnly, escapejs, maskCsrf, readWeb, sameConstance, sessionUser, setCsrf, viewport, type Web } from "./web";

// Changing the password, the settings page with what it saves, and the desktop client's login tokens.
// Written by export_signin.py. A null part stays in Seahub.
type Signin = {
  custom: Record<string, boolean>; languages: string[]; webdav: { min: number; strength: number } | null;
  sessionToken: boolean; strong: boolean; password: Record<string, string> | null; settings: Record<"true" | "false", string> | null;
};
const readSignin = () => Bun.file("/run/seafile-public/signin.json").json().catch(fallback) as Promise<Signin>;

// seahub.utils.password.is_password_strength_valid, for printable ASCII.
export function strongEnough(password: string, strict: boolean) {
  const kinds = [/[A-Z]/, /[a-z]/, /[0-9]/, /[~!@#$%^&*()_\-+=<>?:"{}|,./;'\\]/].filter(kind => kind.test(password)).length;
  const length = [16, 12, 8, 6].findIndex(n => password.length >= n);
  return kinds + (length < 0 ? 0 : 4 - length) >= (strict ? 6 : 4);
}

// The Location Django sends for a path or an address on this host; null for anything it might refuse or read differently.
export function redirectTarget(value: string, host: string) {
  const own = ["http://", "https://"].find(scheme => value.startsWith(scheme + host));
  const path = own ? value.slice(own.length + host.length) : value;
  if (!(own ? /^(?:[/?#]|$)/ : /^\/(?!\/)/).test(path) || /[\\\x00-\x1f\x7f-\x9f]/.test(value) || !value.isWellFormed() ||
      value.length > 2048) return null;
  // django.utils.encoding.iri_to_uri
  return value.replace(/[^\w.~/#%[\]=:;$&()+,!?*@'-]+/g, encodeURIComponent);
}

function headers(c: Context) {
  c.header("Vary", "Cookie, Accept-Language");
  c.header("Content-Language", "en");
  c.header("X-Seafile-Backend", "hono");
}

export function signinRoutes(app: Hono, sql: SQL, { guard, reply, call }: Helpers) {
  // A page for a signed-in browser, once nothing about the request or the account is unusual.
  async function begin(c: Context, forced: boolean) {
    c.env.timeout(c.req.raw, 60);
    const web = await readWeb(), pages = await readSignin();
    const jar = cookies(c.req.header("Cookie") ?? "");
    const csrf = jar.get(web?.csrfCookie ?? "") ?? "";
    if (!web?.session || !/^[A-Za-z0-9]{32}$/.test(csrf) || new URL(c.req.url).search ||
        c.req.header("User-Agent")?.includes(web.officeAgent) || jar.has("messages")) return fallback();
    const found = await sessionUser(sql, c, web, forced) ?? fallback();
    // Pending messages and the notice of an administrator are part of the page.
    if (found.session._messages || !await sameBranding(pages.custom) ||
        (await sql`SELECT 1 FROM notifications_notification WHERE \`primary\`=1 LIMIT 1`).length) fallback();
    await rpc("ping", found.user);
    return { ...found, web, pages, csrf };
  }

  function show(c: Context, web: Web, html: string, csrf: string, values: Record<string, string> = {}) {
    const all: Record<string, string> = { ...values, csrf: maskCsrf(csrf), viewport: viewport(c.req.header("User-Agent"), c.req.header("Accept")) };
    if (html.includes("{{csrf}}")) setCsrf(c, web, csrf);
    headers(c);
    // One pass, so a name such as "{{contact}}" is not expanded again.
    return c.body(html.replace(/\{\{([a-z]+)\}\}/g, (_, key) => all[key] ?? fallback()), 200, { "Content-Type": "text/html; charset=utf-8" });
  }

  // seahub.auth.views.password_change with PasswordChangeForm.
  app.get("/accounts/password/change/", async c => {
    const { web, pages, csrf, session } = await begin(c, true);
    return show(c, web, pages.password?.[session.force_passwd_change ? "forced" : "plain"] ?? fallback(), csrf);
  });
  app.get("/accounts/password/change/done/", async c => {
    const { web, pages, csrf } = await begin(c, true);
    return show(c, web, pages.password?.done ?? fallback(), csrf);
  });
  app.post("/accounts/password/change/", async c => {
    const { web, pages, csrf, session, user, key } = await begin(c, true);
    if (!pages.password || !/^application\/x-www-form-urlencoded$/i.test(c.req.header("Content-Type") ?? "")) return fallback();
    const data = new URLSearchParams(await c.req.text());
    const token = data.get("csrfmiddlewaretoken");
    if (new Set(data.keys()).size !== data.size || !token || !csrfAllows(web, absolute(c, ""), name => c.req.header(name), token)) return fallback();
    const [old, first, second] = ["old_password", "new_password1", "new_password2"].map(name => data.get(name) ?? "");
    // Seahub trims the fields, and reports empty ones by themselves.
    if ([old, first, second].some(p => !/^[\x21-\x7e](?:[\x20-\x7e]{0,4000}[\x21-\x7e])?$/.test(p))) return fallback();
    const forced = Boolean(session.force_passwd_change);
    const state = !strongEnough(first, pages.strong) ? "weak" : first === second ? "ok" : "mismatch";
    const expiry = session._session_expiry ?? web.session!.age;
    if (typeof expiry !== "number" || !Number.isInteger(expiry) || expiry <= 0) return fallback();
    const { valid } = await call<{ valid: boolean }>("password", user, { old });
    if (!valid || state !== "ok") {
      return show(c, web, pages.password[`${forced ? "forced" : "plain"}-${valid ? "ok" : "wrong"}-${state}`] ?? fallback(), csrf);
    }
    // In Seahub's order: a failure in between leaves the account with less access, not more.
    return finish((async () => {
      await sql.begin(async tx => {
        await tx`DELETE FROM api2_token WHERE user=${user}`;
        await tx`DELETE FROM api2_tokenv2 WHERE user=${user}`;
      });
      await call("password", user, { old, new: first });
      await sql.begin(async tx => {
        const [{ passwd }] = await tx`SELECT passwd FROM ${tx(ccnet)}.EmailUser WHERE email=${user}`;
        if (!(await tx`SELECT 1 FROM django_session WHERE session_key=${key} FOR UPDATE`).length) throw new WriteFailed();
        if (forced) await tx`DELETE FROM options_useroptions WHERE email=${user} AND option_key='force_passwd_change'`;
        const { force_passwd_change, ...kept } = session;
        const stored = encodeSession({ ...kept, password_session_password_hash_key: passwordKey(web, passwd) }, web.secret, Date.now() / 1000);
        await tx`UPDATE django_session SET session_data=${stored}, expire_date=TIMESTAMPADD(SECOND, ${expiry}, UTC_TIMESTAMP(6))
          WHERE session_key=${key}`;
      });
      c.header("Set-Cookie", sessionCookie(web.session!, key, expiry));
      headers(c);
      return c.redirect("/accounts/password/change/done/", 302);
    })());
  });

  // seahub.options UserOptions, where Seahub fails or cleans up when an option is stored twice.
  async function option(db: SQL, user: string, key: string) {
    const rows = await db`SELECT id, option_val FROM options_useroptions WHERE email=${user} AND option_key=${key} LIMIT 2 FOR UPDATE`;
    return rows.length > 1 ? fallback() : rows[0] as { id: number; option_val: string } | undefined;
  }
  async function setOption(tx: SQL, user: string, key: string, value: string | null) {
    const row = await option(tx, user, key);
    if (value === null) await tx`DELETE FROM options_useroptions WHERE email=${user} AND option_key=${key}`;
    else if (row) await tx`UPDATE options_useroptions SET option_val=${value} WHERE id=${row.id}`;
    else await tx`INSERT INTO options_useroptions (email, option_key, option_val) VALUES (${user}, ${key}, ${value})`;
  }
  // A fallback inside the transaction rolls it back, so Seahub may still answer.
  const save = (work: (tx: SQL) => Promise<void>) => sql.begin(work).catch(err => { throw err instanceof Fallback ? err : new WriteFailed(); });

  // seahub.profile.views.edit_profile
  app.get("/profile/", async c => {
    const { web, pages, csrf, user } = await begin(c, false);
    if (!pages.settings) return fallback();
    const settings: Settings = await Bun.file("/run/seafile-public/settings.json").json();
    const { is_staff } = await rpc<{ is_staff: boolean }>("account", user);
    const image = await avatar(sql, settings, user, user, settings.avatars?.size ?? 0) ?? fallback();
    const path = image.url.replace(/^https?:\/\/[^/]+/, "");
    const [row] = await sql`SELECT nickname, contact_email FROM profile_profile WHERE user=${user}`;
    const seconds = async (key: string, missing: number) => {
      const value = (await option(sql, user, key))?.option_val;
      return !value ? String(missing) : /^-?\d{1,15}$/.test(value) ? String(Number(value)) : fallback();
    };
    if (!/^[\w:/.[\]-]+$/.test(image.url)) fallback();
    const contact = row?.contact_email || user;
    return show(c, web, pages.settings[is_staff ? "true" : "false"], csrf, {
      username: escapejs(user), contact: escapejs(contact), name: escapejs(row?.nickname?.trim() || contact.split("@")[0]),
      avatar: image.url, avatarpath: path, updates: await seconds("file_updates_email_interval", 0),
      collaborate: await seconds("collaborate_email_interval", 3600),
      webdav: (await option(sql, user, "webdav_secret"))?.option_val ? "true" : "false",
    });
  });

  // api2 AccountInfo.put for the email intervals. Seahub changes the name.
  app.put("/api2/account/info/", async c => {
    const { user, settings } = await guard(c);
    query(c, []);
    const data = isJson(c) ? await c.req.json().catch(fallback) : await form(c, false).then(get =>
      ({ name: get("name"), file_updates_email_interval: get("file_updates_email_interval"), collaborate_email_interval: get("collaborate_email_interval") }));
    if (!data || typeof data !== "object" || Array.isArray(data) || (data.name ?? null) !== null || !USERNAME.test(user)) return fallback();
    const seconds = (value: unknown) => (value ?? null) === null ? null :
      ["string", "number"].includes(typeof value) && /^-?\d{1,9}$/.test(String(value)) ? Number(value) : fallback();
    const updates = seconds(data.file_updates_email_interval), collaborate = seconds(data.collaborate_email_interval);
    // Settle what the answer needs before anything changes.
    if (!await account(sql, user, settings as Settings)) return fallback();
    await save(async tx => {
      if (updates !== null) await setOption(tx, user, "file_updates_email_interval", updates > 0 ? String(updates) : null);
      if (collaborate !== null) await setOption(tx, user, "collaborate_email_interval", String(collaborate));
    });
    return finish((async () => {
      const info = await account(sql, user, settings as Settings);
      if (!info) throw new WriteFailed();
      return reply(c, info);
    })());
  });

  // WebdavSecretView
  app.get("/api/v2.1/webdav-secret/", async c => {
    const { user } = await guard(c);
    query(c, []);
    if (!(await readSignin()).webdav) fallback();
    await rpc("ping", user);
    const stored = (await option(sql, user, "webdav_secret"))?.option_val;
    if (!stored?.startsWith("aes")) return reply(c, { secret: null });
    return reply(c, { secret: decodePassword(stored, ((await readWeb()) ?? fallback()).secret) || fallback() });
  });
  app.put("/api/v2.1/webdav-secret/", async c => {
    const { user } = await guard(c);
    query(c, []);
    const { webdav } = await readSignin();
    const secret = (await form(c, true))("secret");
    if (!webdav || !USERNAME.test(user) || (secret && (secret.length >= 30 ||
        !passwordAllowed(secret, { passwordLength: webdav.min, passwordStrength: webdav.strength })))) return fallback();
    await rpc("ping", user);
    // seahub.utils.hash_password, which the WebDAV server reads.
    const salt = Array.from({ length: 4 }, () => randomInt(36).toString(36)).join("");
    await save(tx => setOption(tx, user, "webdav_secret",
      secret ? `sha1$${salt}$${pbkdf2Sync(secret, salt, 10000, 20, "sha1").toString("hex")}` : null));
    return reply(c, { success: true });
  });

  // AuthTokenBySession, for sessions only.
  app.on(["GET", "POST", "DELETE"], "/api/v2.1/auth-token-by-session/", async c => {
    if (!c.req.header("Cookie")) return fallback();
    const { user } = await guard(c);
    query(c, []);
    if (!(await readSignin()).sessionToken || !USERNAME.test(user)) fallback();
    await rpc("ping", user);
    if (c.req.method === "DELETE") {
      await finish(sql`DELETE FROM api2_token WHERE user=${user}`);
      return reply(c, { success: true });
    }
    const [row] = await sql`SELECT \`key\` FROM api2_token WHERE user=${user}`;
    if (c.req.method === "GET") return reply(c, { token: row?.key ?? "" });
    if (row) return fallback();
    const token = newKey();
    await finish(sql`INSERT INTO api2_token (\`key\`, user, created) VALUES (${token}, ${user}, UTC_TIMESTAMP(6))`);
    return reply(c, { token });
  });

  // seahub.views.i18n. A plain GET in Seahub too, without a CSRF token.
  app.get("/i18n/", async (c: Context) => {
    const web = await readWeb(), { languages } = await readSignin();
    const lang = query(c, ["lang"])("lang") ?? "", referer = c.req.header("Referer");
    const target = referer === undefined ? "/" : /^[\x21-\x7e]+$/.test(referer) ? redirectTarget(referer, c.req.header("Host") || fallback()) : null;
    if (!web?.ready || !web.csrf || !languages.includes(lang) || !target || !englishOnly(c, web)) return fallback();
    const key = cookies(c.req.header("Cookie") ?? "").get(web.sessionCookie);
    // Seahub removes the cookie of a session that is gone.
    const visitor = key === undefined || await visitorSession(sql, web, key);
    if (visitor === undefined) return fallback();
    if (visitor === null) {
      const { user } = await sessionUser(sql, c, web) ?? fallback();
      await rpc("ping", user);
      const settings = await Bun.file("/run/seafile-public/settings.json").json();
      if (!accountSettings(settings).profile || !(await sql`SELECT 1 FROM profile_profile WHERE user=${user}`).length) fallback();
      const forget = await forgetCached(settings, ["NICKNAME_" + user, "CONTACT_" + user]);
      await finish((async () => {
        await sql`UPDATE profile_profile SET lang_code=${lang} WHERE user=${user}`;
        await forget();
      })());
    }
    const age = 30 * 86400;
    c.header("Set-Cookie", `${web.languageCookie}=${lang}; expires=${new Date(Date.now() + age * 1000).toUTCString()}; Max-Age=${age}; Path=/`);
    headers(c);
    return c.redirect(target, 302);
  });

  // ClientLoginTokenView. Web sessions, and so these tokens, are native only without two-factor login.
  app.post("/api2/client-login/", async c => {
    const { user } = await guard(c, false);
    query(c, []);
    const web = await readWeb();
    if (!web?.session || !await sameConstance(sql, web)) return fallback();
    await rpc("ping", user);
    const token = randomUUID().replaceAll("-", "");
    await finish(sql`INSERT INTO base_clientlogintoken (token, username, timestamp) VALUES (${token}, ${user}, UTC_TIMESTAMP(6))`);
    return reply(c, { token });
  });

  // client_token_login. Seahub answers for tokens that are missing, used or expired.
  app.get("/client-login/", async (c: Context) => {
    c.env.timeout(c.req.raw, 60);
    const get = query(c, ["token", "next"]);
    const web = await readWeb(), token = get("token") ?? "", ip = c.req.header("X-Forwarded-For")?.split(",")[0];
    const target = redirectTarget(get("next") ?? "/", c.req.header("Host") || fallback());
    if (!web?.session || !web.csrf || !/^[0-9a-f]{32}$/.test(token) || !target || !ip || !isIP(ip) || !englishOnly(c, web)) return fallback();
    const [row] = await sql`SELECT token, username FROM base_clientlogintoken WHERE token=${token}`;
    if (row?.token !== token) return fallback();
    const user: string = row.username;
    let previous = await visitorSession(sql, web, cookies(c.req.header("Cookie") ?? "").get(web.sessionCookie));
    if (previous === null) {
      const found = await sessionUser(sql, c, web) ?? fallback();
      previous = found.key;
      if (found.user === user) {
        await rpc("ping", user);
        await finish(sql`DELETE FROM base_clientlogintoken WHERE token=${token}`);
        headers(c);
        return c.redirect(target, 302);
      }
    }
    const [stored] = await sql`SELECT passwd FROM ${sql(ccnet)}.EmailUser WHERE email=${user}`;
    if (!stored) return fallback();
    await rpc("ping", user);
    const { cookie } = await createSession(sql, web, web.session, user, stored.passwd, ip, false, { previous, token });
    c.header("Set-Cookie", cookie);
    headers(c);
    return c.redirect(target, 302);
  });
}
