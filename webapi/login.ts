import type { Context } from "hono";
import { RedisClient, type SQL } from "bun";
import { stat } from "node:fs/promises";
import { isIP } from "node:net";
import { rpc } from "./native";
import { adminGate } from "./admin";
import { createSession, encodeSession, sessionCookie } from "./session";
import { absolute, Fallback, pyQuote } from "./writes";
import { csrfAllows, decodeSession, readWeb, cookies, sessionUser, englishOnly, maskCsrf, newCsrf, sameConstance, setCsrf, viewport, type Web } from "./web";

export type LoginPage = {
  html: string; month: number; custom: Record<string, boolean>; limit: number; freeze: boolean; errors: boolean;
};

let cache: RedisClient | undefined;
let host: string | undefined;

export function seahubCache(login: { cacheHost: string }) {
  if (!cache || host !== login.cacheHost) {
    const password = process.env.REDIS_PASSWORD;
    const client = new RedisClient(`redis://${password ? ":" + encodeURIComponent(password) + "@" : ""}${login.cacheHost}`,
      { connectionTimeout: 1000, maxRetries: 1 });
    // Bun never reconnects a client that lost Redis, so the next caller makes a new one.
    client.onclose = () => { if (cache === client) cache = undefined; };
    cache = client;
    host = login.cacheHost;
  }
  return cache;
}

// Branding can be updated independently of the settings table.
export async function sameBranding(custom: Record<string, boolean>) {
  for (const [path, existed] of Object.entries(custom)) {
    const exists = await stat(path).then(() => true, e => {
      if (e.code !== "ENOENT") throw e;
      return false;
    });
    if (exists !== existed) return false;
  }
  return true;
}

type Counters = { cacheHost: string; keyPrefix: string; attemptTimeout: number };

// Seahub's failed login counters, or null when they are not in this Redis.
async function counters(): Promise<Counters | null> {
  if ((process.env.CACHE_PROVIDER || "redis") !== "redis") return null;
  const settings = await Bun.file("/run/seafile-public/settings.json").json();
  return (settings.nativeReads && settings.login) || null;
}
const attemptKey = (login: Counters, name: string) => login.keyPrefix + pyQuote("UserLoginAttempt_" + name).slice(0, 200);

// Counts an attempt for every key before the password is checked, so that parallel guesses cannot share
// one old value. Returns 0 and counts nothing when a failure would reach the limit: Seahub takes that one.
const COUNT = `local most = 0
for _, key in ipairs(KEYS) do
  local value = redis.call('GET', key)
  if value then most = math.max(most, tonumber(value) or 1e9) end
end
if most + 1 >= tonumber(ARGV[1]) then return 0 end
for _, key in ipairs(KEYS) do
  if redis.call('EXISTS', key) == 1 then redis.call('INCR', key) else redis.call('SET', key, 1, 'EX', ARGV[2]) end
end
return 1`;
// Takes back an attempt that was not a failure.
const UNCOUNT = `for _, key in ipairs(KEYS) do
  local value = tonumber(redis.call('GET', key) or 0)
  if value > 1 then redis.call('DECR', key) elseif value == 1 then redis.call('DEL', key) end
end
return 1`;

// The browser GET chooses the CAPTCHA by IP. Seahub enforces challenges.
async function needsCaptcha(c: Context, limit: number) {
  const ip = c.req.header("X-Forwarded-For")?.split(",")[0];
  const login = await counters();
  if (!ip || !isIP(ip) || !login) return true;
  const value = await seahubCache(login).send("GET", [attemptKey(login, ip)]) as string | null;
  return value !== null && (!/^\d+$/.test(value) || Number(value) >= limit);
}

// The session a visitor sends without being signed in. Seahub's login page leaves such rows behind.
// Returns its key, undefined when there is no live row, or null when Seahub has to look at it.
export async function visitorSession(sql: SQL, web: Web, key: string | undefined) {
  if (key === undefined) return undefined;
  if (!/^[a-z0-9]{32}$/.test(key)) return null;
  const [row] = await sql`SELECT session_data FROM django_session WHERE session_key=${key} AND expire_date > UTC_TIMESTAMP(6)`;
  if (!row) return undefined;
  const session = decodeSession(row.session_data, web.secret);
  return session && Object.keys(session).every(k => k === "testcookie") ? key : null;
}

const SAFE_NEXT = /^\/(?!\/)[a-zA-Z0-9_./~-]*$/;
const known = (web: Web, jar: Map<string, string>) =>
  [...jar.keys()].every(k => [web.csrfCookie, web.languageCookie, web.sessionCookie].includes(k));

function headers(c: Context) {
  c.header("Vary", "Cookie, Accept-Language");
  c.header("Content-Language", "en");
  c.header("Cache-Control", "max-age=0, no-cache, no-store, must-revalidate, private");
  c.header("Expires", new Date().toUTCString());
  c.header("X-Seafile-Backend", "hono");
}

function render(c: Context, web: Web, html: string, csrf: string, next: string) {
  setCsrf(c, web, csrf);
  headers(c);
  return c.body(html.replace("{{csrf}}", maskCsrf(csrf)).replace("{{next}}", next)
    .replace("{{viewport}}", viewport(c.req.header("User-Agent"), c.req.header("Accept"))),
    200, { "Content-Type": "text/html; charset=utf-8" });
}

export async function loginPage(c: Context, sql: SQL, web: Web): Promise<Response> {
  const fallback = () => c.body(null, 418);
  const page = web.login;
  const agent = c.req.header("User-Agent");
  if (!page || !web.ready || !web.csrf || c.req.method !== "GET" ||
      c.req.header("Authorization") || agent?.includes(web.officeAgent) || !englishOnly(c, web) ||
      page.month !== new Date().getUTCMonth() + 1) return fallback();
  const query = new URL(c.req.url).searchParams;
  const next = query.get("next") || "/";
  if (query.size > 1 || (query.size && !query.has("next")) || !SAFE_NEXT.test(next)) return fallback();
  const jar = cookies(c.req.header("Cookie") || "");
  if (!known(web, jar)) return fallback();
  if (await visitorSession(sql, web, jar.get(web.sessionCookie)) === null) {
    const session = await sessionUser(sql, c, web);
    if (!session) return fallback();
    await rpc("ping", session.user);
    headers(c);
    return c.redirect(next, 302);
  }
  const csrf = jar.get(web.csrfCookie) ?? newCsrf();
  if (!/^[a-zA-Z0-9]{32}$/.test(csrf) || !await sameConstance(sql, web) ||
      (!page.freeze && await needsCaptcha(c, page.limit))) return fallback();
  if (!await sameBranding(page.custom)) return fallback();
  return render(c, web, page.html, csrf, next);
}

// Seahub handles the attempt that reaches the limit, challenges, signed-in visitors and
// non-local authentication. Nothing before the password check may depend on whether an account
// exists, because the answer shows which side gave it.
export async function loginPost(c: Context, sql: SQL) {
  const fallback = () => c.body(null, 418);
  const web = await readWeb();
  const query = new URL(c.req.url).searchParams;
  if (query.size > 1 || (query.size && !query.has("next"))) return fallback();
  const header = (name: string) => c.req.header(name);
  const host = header("Host"), proto = header("X-Forwarded-Proto");
  const ip = header("X-Forwarded-For")?.split(",")[0];
  if (!web?.ready || !web.session || !web.login || !web.csrf || !englishOnly(c, web) ||
      !host || !ip || !isIP(ip) || header("Authorization") || header("X-Forwarded-Ssl") ||
      header("X-Forwarded-Protocol") || (proto && proto !== "https") ||
      header("User-Agent")?.includes(web.officeAgent) ||
      !/^application\/x-www-form-urlencoded$/i.test(header("Content-Type") ?? "") ||
      !/^[1-9]\d{0,3}$/.test(header("Content-Length") ?? "")) return fallback();
  c.env.timeout(c.req.raw, 60);
  const jar = cookies(header("Cookie") ?? "");
  const page = web.login, csrf = jar.get(web.csrfCookie) ?? "";
  if (!page.errors || page.month !== new Date().getUTCMonth() + 1 || !known(web, jar) || !/^[a-zA-Z0-9]{32}$/.test(csrf)) return fallback();
  const form = new URLSearchParams(await c.req.text());
  if (new Set(form.keys()).size !== form.size || [...form.keys()].some(k =>
      !["login", "password", "next", "csrfmiddlewaretoken", "remember_me"].includes(k))) return fallback();
  const token = form.get("csrfmiddlewaretoken");
  if (!token || !csrfAllows(web, (proto ? "https://" : "http://") + host, header, token, true)) return fallback();
  const login = form.get("login") ?? "", password = form.get("password") ?? "";
  const next = form.get("next") || query.get("next") || "/";
  if (!/^[\x21-\x7e]{1,255}$/.test(login) || login === ip || !password || password !== password.trim() ||
      /[\x00-\x1f\x7f-\x9f\ufeff\ufffd]/.test(password) || !SAFE_NEXT.test(next) ||
      !await sameConstance(sql, web) || !await sameBranding(page.custom)) return fallback();
  const previous = await visitorSession(sql, web, jar.get(web.sessionCookie));
  const cached = await counters();
  if (previous === null || !cached) return fallback();
  const ids = await sql`SELECT user FROM profile_profile WHERE login_id=${login} LIMIT 2`;
  const rows = ids.length ? ids : await sql`SELECT user FROM profile_profile WHERE contact_email=${login} LIMIT 2`;
  if (rows.length > 1) return fallback();
  const user = rows[0]?.user ?? login;
  const ccnet = process.env.SEAFILE_MYSQL_DB_CCNET_DB_NAME || "ccnet_db";
  // Read before the password is checked, see createSession.
  const [account] = await sql`SELECT email, passwd FROM ${sql(ccnet)}.EmailUser WHERE email=${user} AND is_active=1`;
  const [profile] = await sql`SELECT login_id FROM profile_profile WHERE user=${user}`;
  const run = (command: string, script: string, names: string[], ...args: unknown[]) =>
    seahubCache(cached).send(command, [...(script ? [script, String(names.length)] : []), ...names.map(n => attemptKey(cached, n)), ...args.map(String)]);
  let counted = false;
  try {
    if (await run("EVAL", COUNT, [login, ip], page.limit, cached.attemptTimeout) !== 1) return fallback();
    counted = true;
    const auth = await rpc<{ status: string; email: string; role: string }>("login", user, { username: user, password }, 10_000);
    if (auth.status !== "ok") {
      await sql`INSERT INTO sysadmin_extra_userloginlog (username, login_ip, login_date, login_success)
        VALUES (${login}, ${ip}, UTC_TIMESTAMP(6), 0)`;
      const error = auth.status === "disabled" ? "This account is inactive." : "Incorrect email or password";
      return render(c, web, page.html.replace('<p class="error mt-2 hide"></p>',
        `\n        <p class="error mt-2">${error}</p>\n        `), csrf, next);
    }
    if (!account || account.email !== user || auth.email !== user || !["", "default"].includes(auth.role)) throw new Fallback();
    const signedIn = await createSession(sql, web, web.session, user, account.passwd, ip, form.get("remember_me") === "on", { previous });
    // Like Seahub, a login clears the counters of the account but not one for its contact email.
    const cleared = [user, ip, ...(profile?.login_id ? [profile.login_id] : [])];
    await run("DEL", "", cleared);
    if (!cleared.includes(login)) await run("EVAL", UNCOUNT, [login]);
    c.header("Set-Cookie", signedIn.cookie);
    headers(c);
    return c.redirect(signedIn.force ? "/accounts/password/change/" : next, 302);
  } catch (err) {
    if (err instanceof Fallback && counted && await run("EVAL", UNCOUNT, [login, ip]).then(() => true, () => false)) return fallback();
    console.warn("browser login failed", (err as { code?: string }).code ?? (err as Error).name);
    return new Response(null, { status: 500 });
  }
}

// sys_sudo_mode. Only a local staff session may extend its own sudo window.
export async function sudoPage(c: Context, sql: SQL) {
  const fallback = () => c.body(null, 418);
  const web = await readWeb(), page = web?.login, admin = web?.admin;
  const header = (name: string) => c.req.header(name);
  const params = new URL(c.req.url).searchParams, next = params.get("next") ?? "/sys/info/";
  if (!web?.session || !admin?.sudoPage || !page || !web.csrf || params.size > 1 ||
      !SAFE_NEXT.test(next) || header("User-Agent")?.includes(web.officeAgent) ||
      !await sameBranding(page.custom)) return fallback();
  const csrf = cookies(header("Cookie") ?? "").get(web.csrfCookie);
  const current = await sessionUser(sql, c, web);
  if (!current || !csrf || !/^[a-zA-Z0-9]{32}$/.test(csrf)) return fallback();
  const { key, user, session } = current;
  await adminGate(sql, rpc, admin, user, []);
  if ((await sql`SELECT 1 FROM notifications_notification WHERE \`primary\`=1 LIMIT 1`).length) return fallback();
  let html = admin.sudoPage;
  const respond = () => {
    setCsrf(c, web, csrf);
    c.header("Vary", "Cookie, Accept-Language");
    c.header("Content-Language", "en");
    c.header("X-Seafile-Backend", "hono");
    return c.html(html.replace("{{csrf}}", maskCsrf(csrf)).replace("{{viewport}}", viewport(header("User-Agent"), header("Accept"))));
  };
  if (c.req.method === "GET") return respond();
  c.env.timeout(c.req.raw, 60);
  const ip = header("X-Forwarded-For")?.split(",")[0];
  if (!ip || !isIP(ip) || !/^application\/x-www-form-urlencoded$/i.test(header("Content-Type") ?? "") ||
      !/^[1-9]\d{0,3}$/.test(header("Content-Length") ?? "")) return fallback();
  const data = new URLSearchParams(await c.req.text()), password = data.get("password");
  if (data.size !== 2 || !password || /[\x00\ufffd]/.test(password) || !data.has("csrfmiddlewaretoken") ||
      !csrfAllows(web, absolute(c, ""), header, data.get("csrfmiddlewaretoken")!)) return fallback();
  const age = session._session_expiry || web.session.age;
  const cache = await counters();
  if (!cache || typeof age !== "number" || !Number.isSafeInteger(age) || age < 1) return fallback();
  const [profile] = await sql`SELECT login_id FROM profile_profile WHERE user=${user}`;
  const keys = [user, ip].map(name => attemptKey(cache, name));
  const redis = seahubCache(cache);
  // Seahub logs out on the failure *after* reaching the limit. Hand that attempt to it.
  try {
    if (await redis.send("EVAL", [COUNT, "2", ...keys, String(page.limit + 1), String(cache.attemptTimeout)]) !== 1) return fallback();
    const auth = await rpc<{ status: string; email: string }>("login", user, { username: user, password }, 10_000);
    if (auth.status !== "ok" || auth.email !== user) {
      html = html.replace('<p class="error mt-1 hide"></p>', '<p class="error mt-1">Incorrect password</p>');
      return respond();
    }
    // Do not resurrect a logged-out session or overwrite a concurrent session change.
    const saved = await sql.begin(async tx => {
      const [row] = await tx`SELECT session_data FROM django_session WHERE session_key=${key} AND expire_date>UTC_TIMESTAMP(6) FOR UPDATE`;
      if (!row || JSON.stringify(decodeSession(row.session_data, web.secret)) !== JSON.stringify(session)) return false;
      const now = Date.now() / 1000;
      const encoded = encodeSession({ ...session, sudo_expire_ts: now + 7200 }, web.secret, now);
      await tx`UPDATE django_session SET session_data=${encoded}, expire_date=TIMESTAMPADD(SECOND, ${age}, UTC_TIMESTAMP(6)) WHERE session_key=${key}`;
      return true;
    });
    if (!saved) return c.body(null, 500);
    if (profile?.login_id) keys.push(attemptKey(cache, profile.login_id));
    await redis.send("DEL", keys);
    c.header("Set-Cookie", sessionCookie(web.session, key, age));
    c.header("X-Seafile-Backend", "hono");
    c.header("Vary", "Accept-Language, Cookie");
    c.header("Content-Language", "en");
    return c.body(null, 302, { Location: next, "Content-Type": "text/html; charset=utf-8" });
  } catch {
    return c.body(null, 500);
  }
}
