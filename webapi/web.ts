import { pyQuote } from "./writes";
import { Hono, type Context } from "hono";
import type { SQL } from "bun";
import { createHash, createHmac, randomInt, timingSafeEqual } from "node:crypto";
import { passwordKey, type SessionPolicy } from "./session";
import { sudoPage, loginPage, loginPost, type LoginPage } from "./login";
import type { LogoutPage } from "./accounts";
import { adminGate, type Admin } from "./admin";
import { inflateSync } from "node:zlib";

// Written by export_shell.py at Seahub startup. Private: holds SECRET_KEY.
export type Web = {
  session?: SessionPolicy | null;
  login?: LoginPage | null;
  logout?: LogoutPage | null;
  admin?: Admin | null;
  ready: boolean; secret: string; constance: string;
  sessionCookie: string; languageCookie: string; csrfCookie: string; csrfAttributes: string; csrfAge: number;
  csrf: { header: string; trustedOrigins: string[]; cookieDomain: string | null } | null;
  previewMax: number; fileFlags: Record<string, [preview: boolean, edit: boolean][] | null> | null;
  thumbnailDefaultSize?: number;
  cachedThumbnails?: boolean; thumbnailImages?: string[];
  officeAgent: string; thumbnailExtensions: string[]; shell: Record<"true" | "false", string> | null;
};

export const readWeb = () => Bun.file("/run/seafile-public/web.json").json().catch(() => null) as Promise<Web | null>;
const env = process.env;
export const ccnet = env.SEAFILE_MYSQL_DB_CCNET_DB_NAME || "ccnet_db";
export const seafile = env.SEAFILE_MYSQL_DB_SEAFILE_DB_NAME || "seafile_db";

export function cookies(header: string) {
  // django.http.cookie.parse_cookie: last duplicate wins.
  const out = new Map<string, string>();
  for (const chunk of header.split(";")) {
    const i = chunk.indexOf("=");
    const [key, value] = i < 0 ? ["", chunk.trim()] : [chunk.slice(0, i).trim(), chunk.slice(i + 1).trim()];
    if (key || value) out.set(key, value);
  }
  return out;
}

const b64 = (data: Buffer) => data.toString("base64url");

// django.core.signing.loads(salt="django.contrib.sessions.SessionStore", compress=True)
export function decodeSession(data: string, secret: string): Record<string, unknown> | null {
  const sep = data.lastIndexOf(":");
  const value = data.slice(0, sep);
  const payload = value.slice(0, value.lastIndexOf(":"));
  const key = createHash("sha256").update("django.contrib.sessions.SessionStoresigner" + secret).digest();
  const expected = Buffer.from(b64(createHmac("sha256", key).update(value).digest()));
  const actual = Buffer.from(data.slice(sep + 1));
  if (sep < 0 || !payload || actual.length !== expected.length || !timingSafeEqual(actual, expected)) return null;
  const raw = Buffer.from(payload.replace(/^\./, ""), "base64url");
  const json = JSON.parse((payload.startsWith(".") ? inflateSync(raw) : raw).toString());
  return json && typeof json === "object" && !Array.isArray(json) ? json : null;
}

export function englishOnly(c: Context, web: Web) {
  const lang = cookies(c.req.header("Cookie") ?? "").get(web.languageCookie);
  if (lang !== undefined) return lang === "en";
  return (c.req.header("Accept-Language") || "en").split(",").every(t => /^\s*en(?:-[\w-]+)?\s*(?:;|$)/i.test(t));
}

// The live, signed session a request names, whoever it belongs to.
export async function readSession(sql: SQL, c: Context, web: Web) {
  const key = cookies(c.req.header("Cookie") ?? "").get(web.sessionCookie);
  if (!key || !/^[a-z0-9]{32}$/.test(key)) return null;
  const rows = await sql`SELECT session_data FROM django_session
    WHERE session_key=${key} AND expire_date > UTC_TIMESTAMP(6)`;
  const session = rows.length === 1 ? decodeSession(rows[0].session_data, web.secret) : null;
  return session && { key, session };
}

// Mirror Seahub's middleware chain for a cookie request: session, password hash, flags.
// Never cache: every request re-reads the session row and the account.
// `forced` also accepts a session that has to change its password first.
export async function sessionUser(sql: SQL, c: Context, web: Web, forced = false) {
  if (!web.ready || c.req.header("Authorization") || !englishOnly(c, web)) return null;
  const { key, session } = await readSession(sql, c, web) ?? {};
  const user = session?._auth_user_name;
  if (typeof user !== "string" || session!._auth_user_backend_2 !== "seahub.base.accounts.AuthBackend" ||
      (session!.force_passwd_change && !forced) || session!.dark_mode) return null;
  const [account] = await sql`
    SELECT (SELECT passwd FROM ${sql(ccnet)}.EmailUser WHERE email=${user}) AS passwd,
      EXISTS(SELECT 1 FROM ${sql(ccnet)}.UserRole WHERE email=${user}) AS role`;
  const passwd = account.passwd as string | null;
  if (!passwd || passwd === "!" || Number(account.role)) return null;
  if (session!.password_session_password_hash_key !== passwordKey(web, passwd)) return null;
  if (!await sameConstance(sql, web)) return null;
  return { user, refresh: null, mobile: Boolean(session!.MOBILE_LOGIN), key: key!, session: session! };
}

// Whether the admin web settings still match the ones exported at Seahub startup.
export async function sameConstance(sql: SQL, web: Pick<Web, "constance">) {
  const settings = await sql`SELECT constance_key, value FROM constance_config ORDER BY constance_key`;
  const text = settings.map(r => r.constance_key + "\x00" + (r.value ?? "\x02")).join("\x01");
  return createHash("sha256").update(text).digest("hex") === web.constance;
}

// Like Django's get_token(): renew the CSRF cookie on every rendered page.
export function setCsrf(c: Context, web: Web, csrf: string) {
  const expires = new Date(Date.now() + web.csrfAge * 1000).toUTCString();
  c.header("Set-Cookie", `${web.csrfCookie}=${csrf}` + web.csrfAttributes.replace("{expires}", expires), { append: true });
}

const CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
export const newCsrf = () => Array.from({ length: 32 }, () => CHARS[randomInt(CHARS.length)]).join("");

// django.middleware.csrf._mask_cipher_secret
export function maskCsrf(secret: string) {
  let mask = "", cipher = "";
  for (const ch of secret) {
    const m = randomInt(CHARS.length);
    mask += CHARS[m];
    cipher += CHARS[(CHARS.indexOf(ch) + m) % CHARS.length];
  }
  return mask + cipher;
}

// django.middleware.csrf._unmask_cipher_token; a 32 character secret is used as is.
const unmaskCsrf = (token: string) => token.length === 32 ? token : [...token.slice(32)].map((ch, i) =>
  CHARS[(CHARS.indexOf(ch) - CHARS.indexOf(token[i]) + CHARS.length) % CHARS.length]).join("");

// django.utils.http.is_same_domain
const sameDomain = (host: string, pattern: string) => pattern !== "" && (pattern.startsWith(".") ?
  host.endsWith(pattern.toLowerCase()) || host === pattern.slice(1).toLowerCase() : host === pattern.toLowerCase());

const URL_HOST = /^([a-z]+):\/\/((?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::\d+)?)(?:[/?#]|$)/;
const TOKEN = /^(?:[A-Za-z0-9]{32}|[A-Za-z0-9]{64})$/;

// The CSRF check of a session write. DRF marks its views csrf_exempt, so Django's middleware skips
// them and SessionAuthentication.enforce_csrf runs CsrfViewMiddleware.process_view (5.2) instead.
// `site` is scheme://host as Django sees it and `formToken` a POST form's csrfmiddlewaretoken.
// False is not a verdict: Seahub repeats the check, so anything unclear is false as well.
export function csrfAllows(web: Web, site: string, header: (name: string) => string | undefined, formToken?: string, anonymous = false) {
  const rules = web.csrf;
  const names = (header("Cookie") ?? "").split(";").map(pair => pair.split("=")[0].trim());
  // Of two cookies with one name Django reads the last, but the browser may have meant the first.
  const required = anonymous ? [web.csrfCookie] : [web.csrfCookie, web.sessionCookie];
  if (!rules || !URL_HOST.test(site) || required.some(
    name => names.filter(n => n === name).length !== 1)) return false;
  const trusted = rules.trustedOrigins.map(value => {
    const [, scheme, host] = /^([^:/]+):\/\/([^/?#]*)/.exec(value) ?? ["", "", ""];
    return { value, scheme, host: host.replace(/^\*+/, "") };
  });
  const origin = header("Origin");
  if (origin !== undefined) {
    const url = URL_HOST.exec(origin);
    if (!url || (origin !== site && !trusted.some(t => t.value.includes("*") ?
      url[1] === t.scheme && sameDomain(url[2], t.host) : origin === t.value))) return false;
  } else if (site.startsWith("https:")) {
    const url = URL_HOST.exec(header("Referer") ?? "");
    // With a cookie domain Django compares Gunicorn's own port, which is not known here.
    const own = rules.cookieDomain === null ? site.slice(8) : "";
    if (url?.[1] !== "https" || ![own, ...trusted.map(t => t.host)].some(host => sameDomain(url[2], host))) return false;
  }
  const secret = cookies(header("Cookie")!).get(web.csrfCookie)!;
  const token = formToken || header(rules.header) || "";
  return TOKEN.test(secret) && TOKEN.test(token) &&
    timingSafeEqual(Buffer.from(unmaskCsrf(token)), Buffer.from(unmaskCsrf(secret)));
}

// django.utils.html.escapejs
export function escapejs(value: string) {
  return value.replace(/[\\'"<>&=\-;`\u2028\u2029\x00-\x1f]/g,
    ch => "\\u" + ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0"));
}

// seahub.base.middleware.UserAgentMiddleWare
const prefixes = "w3c |acs-|alav|alca|amoi|audi|avan|benq|bird|blac|blaz|brew|cell|cldc|cmd-|dang|doco|eric|hipt|inno|ipaq|java|jigs|kddi|keji|leno|lg-c|lg-d|lg-g|lge-|maui|maxo|midp|mits|mmef|mobi|mot-|moto|mwbp|nec-|newt|noki|xda|palm|pana|pant|phil|play|port|prox|qwap|sage|sams|sany|sch-|sec-|send|seri|sgh-|shar|sie-|siem|smal|smar|sony|sph-|symb|t-mo|teli|tim-|tosh|tsm-|upg1|upsi|vk-v|voda|wap-|wapa|wapi|wapp|wapr|webc|winw|xda-";
export function handheld(agent: string | undefined, accept = "") {
  if (agent === undefined) return false;
  const mobile = (/up.browser|up.link|mmp|symbian|smartphone|midp|wap|phone|windows ce|pda|mobile|mini|palm|netfront|opera mobi/i.test(agent) && !/ipad/i.test(agent)) ||
    /application\/vnd\.wap\.xhtml\+xml/i.test(accept) || new RegExp("^(?:" + prefixes + ")", "i").test(agent);
  return mobile || /ipad|tablet/i.test(agent) || (/android/i.test(agent) && !/mobile/i.test(agent));
}

export const viewport = (agent?: string, accept?: string) => handheld(agent, accept) ?
  '<meta name="viewport" content="width=device-width, initial-scale=1, user-scalable=no" />' :
  '<meta name="viewport" content="width=device-width, initial-scale=1" />';

// react_fake_view pages without page-specific checks, plus lib_view.
const SHELL = /^\/(?:|libraries\/|my-libs\/|my-libs\/deleted\/|starred\/|shared-libs\/|groups\/|group\/\d+\/|activities\/(?:all|mine)\/|linked-devices\/|share-admin-(?:libs|folders|share-links|upload-links)\/|library\/[-0-9a-f]{36}\/(?:([^/]+)\/(.*))?)$/;

// sysadmin_react_fake_view pages. The rest of /sys/ (exports, previews) stays in Seahub.
const SYS = new RegExp("^/sys/(?:info|statistics/(?:file|storage|user|traffic|reports|metrics)|devices/(?:desktop|mobile|errors)|notifications|" +
  "web-settings|all-libraries|all-wikis|search-libraries|system-library|trash-libraries|libraries/[-0-9a-f]{36}(?:/[^/]+/.*)?|" +
  "groups(?:/\\d+/(?:libraries|members))?|search-groups|departments(?:/\\d+(?:/(?:members|libraries))?)?|" +
  "users(?:/[^/]+(?:/(?:owned-libraries|shared-libraries|shared-links|groups))?)?|search-users|" +
  "logs/(?:login|file-access|file-update|share-permission|repo-transfer|group-member-audit)|admin-logs/(?:operation|login)|" +
  "share-links|upload-links|terms-and-conditions|invitations|abuse-reports)/$");
export const isSysPage = (path: string) => SYS.test(path);

export function webApp(sql: SQL, rpc: <T>(op: string, user: string, args?: object, timeout?: number) => Promise<T>) {
  const app = new Hono<{ Bindings: Bun.Server<unknown> }>();
  app.on(["GET", "POST"], "/sys/sudo/", c => sudoPage(c, sql));
  app.post("/accounts/login/", c => loginPost(c, sql));
  app.get("*", async c => {
    const fallback = () => c.body(null, 418);
    const raw = new URL(c.req.url).pathname;
    let path: string;
    try { path = decodeURIComponent(raw); } catch { return fallback(); }
    const match = SHELL.exec(path);
    const web = await readWeb();
    if (path === "/accounts/login/" && web) return loginPage(c, sql, web);
    const agent = c.req.header("User-Agent");
    if (!web?.shell || agent?.includes(web.officeAgent)) return fallback();
    // A new thumbnail can wait for others. Bun closes idle requests after 10 seconds.
    if (path.startsWith("/thumbnail/")) c.env.timeout(c.req.raw, 60);
    const create = /^\/thumbnail\/([-0-9a-f]{36})\/create\/$/.exec(path);
    if (create && web.cachedThumbnails) {
      if (c.req.method !== "GET" || c.req.header("X-Requested-With") !== "XMLHttpRequest") return fallback();
      const params = new URL(c.req.url).searchParams;
      const file = params.get("path");
      const size = params.get("size") ?? String(web.thumbnailDefaultSize);
      const ext = file?.split("/").at(-1)?.match(/\.([^.]+)$/)?.[1].toLowerCase();
      // generate_thumbnail rejects video before checking the cache. Restrict hits to known images.
      if (!file?.startsWith("/") || !ext || !web.thumbnailImages?.includes(ext) ||
          params.size !== (params.has("size") ? 2 : 1) || !/^\d{1,5}$/.test(size) ||
          Number(size) < 1 || Number(size) > 4096) return fallback();
      const session = await sessionUser(sql, c, web);
      if (!session) return fallback();
      const repo = create[1];
      await rpc("thumbnail", session.user, { repo, size: Number(size), path: file }, 25_000);
      // Django normalizes size on disk, but echoes the original spelling in get_thumbnail_src.
      const src = pyQuote(`thumbnail/${repo}/${size}/${file.slice(1)}`);
      c.header("X-Seafile-Backend", "hono");
      c.header("Vary", "Accept-Language, Cookie");
      c.header("Content-Language", "en");
      return c.body(`{"encoded_thumbnail_src": ${JSON.stringify(src)}}`, 200,
        { "Content-Type": "application/json; charset=utf-8" });
    }
    const preview = /^\/thumbnail\/([-0-9a-f]{36})\/([1-9]\d{0,3})\/([^/].*)$/.exec(path);
    if (preview && web.cachedThumbnails) {
      if (c.req.method !== "GET" || ["Range", "If-Range", "If-Match", "If-None-Match", "If-Unmodified-Since"]
          .some(h => c.req.header(h) !== undefined)) return fallback();
      const session = await sessionUser(sql, c, web);
      if (!session) return fallback();
      const [, repo, size, file] = preview;
      const { data, mtime } = await rpc<{ data: string; mtime: number }>("thumbnail", session.user,
        { repo, size: Number(size), path: "/" + file }, 25_000);
      const modified = new Date(mtime * 1000).toUTCString();
      const since = c.req.header("If-Modified-Since");
      if (since && new Date(since).toUTCString() !== since) return fallback();
      c.header("X-Seafile-Backend", "hono");
      c.header("Vary", "Accept-Language, Cookie");
      c.header("Content-Language", "en");
      if (mtime) c.header("Last-Modified", modified); // none for a new thumbnail
      if (since && mtime && Date.parse(since) >= mtime * 1000) return c.body(null, 304);
      return c.body(Buffer.from(data, "base64"), 200, {
        "Content-Type": "image/jpeg", "Cache-Control": "private, max-age=604800",
      });
    }
    const sys = isSysPage(path);
    if (!match && !(sys && web.admin)) return fallback();
    const csrf = cookies(c.req.header("Cookie") ?? "").get(web.csrfCookie);
    if (!csrf || !/^[A-Za-z0-9]{32}$/.test(csrf)) return fallback();
    const session = await sessionUser(sql, c, web);
    if (!session) return fallback();
    const { user } = session;
    // The Go service rejects inactive or missing accounts.
    const { is_staff } = await rpc<{ is_staff: boolean }>("account", user);
    let shell = web.shell[is_staff ? "true" : "false"];
    if (sys) {
      if (!is_staff) return fallback();
      const role = await adminGate(sql, rpc, web.admin!, user, []);
      // sys_staff_required. The page of an unknown role depends on more than its permissions.
      if (!Object.hasOwn(web.admin!.shell, role)) return fallback();
      if (web.admin!.sudo && !(Number(session.session.sudo_expire_ts ?? 0) > Date.now() / 1000)) {
        if (new URL(c.req.url).search || !/^[\w\/.@-]+$/.test(raw)) return fallback();
        c.header("Vary", "Accept-Language, Cookie");
        c.header("Content-Language", "en");
        c.header("X-Seafile-Backend", "hono");
        c.header("Content-Type", "text/html; charset=utf-8");
        return c.body(null, 302, { Location: "/sys/sudo/?next=" + pyQuote(raw) });
      }
      shell = web.admin!.shell[role];
    } else if (match![1] !== undefined) {
      // normalize_dir_path; Go rejects anything path.Clean would change.
      const dir = "/" + match![2].replace(/^\/+|\/+$/g, "");
      await rpc("dir-id", user, { repo: path.slice(9, 45), path: dir });
    }
    const [row] = await sql`
      SELECT p.nickname, p.contact_email,
        EXISTS(SELECT 1 FROM avatar_avatar WHERE emailuser=${user}) AS avatar,
        (SELECT GROUP_CONCAT(option_val) FROM options_useroptions WHERE email=${user} AND option_key='user_guide') AS guide,
        EXISTS(SELECT 1 FROM notifications_notification WHERE \`primary\`=1) AS note,
        EXISTS(SELECT 1 FROM ${sql(seafile)}.SeafileConf WHERE (cfg_group='library_trash' AND cfg_key='expire_days')
          OR (cfg_group='fileserver' AND cfg_key='max_upload_size')) AS conf
      FROM (SELECT ${user} AS email) u LEFT JOIN profile_profile p ON p.user=u.email LIMIT 2`;
    // A guide-enabled user makes Seahub create the default library.
    if (Number(row.avatar) || (!sys && row.guide !== "0") || Number(row.note) || Number(row.conf)) return fallback();
    const contact = row.contact_email || user;
    const name = row.nickname?.trim() || contact.split("@")[0];
    const values: Record<string, string> = {
      csrf: maskCsrf(csrf), name: escapejs(name), contact: escapejs(contact), username: escapejs(user),
      viewport: viewport(agent, c.req.header("Accept")),
    };
    // One pass, so a nickname such as "{{contact}}" is not expanded again.
    const html = shell
      .replace(/\{\{(csrf|name|contact|username|viewport)\}\}/g, (_, key) => values[key]);
    setCsrf(c, web, csrf);
    c.header("Vary", "Cookie, Accept-Language");
    c.header("Content-Language", "en");
    c.header("X-Seafile-Backend", "hono");
    return c.body(html, 200, { "Content-Type": "text/html; charset=utf-8" });
  });
  app.notFound(c => c.body(null, 418)); // "*" does not match a name with a line separator, U+2028.
  app.onError((err, c) => {
    console.warn("web shell unavailable", (err as { code?: string }).code ?? err.name);
    return c.body(null, 418);
  });
  return app;
}
