import { Hono, type Context } from "hono";
import type { SQL } from "bun";
import { seahubCache } from "./login";
import { rpc } from "./native";

type Login = {
  cacheHost: string; keyPrefix: string; attemptLimit: number; attemptTimeout: number;
  freeze: boolean; twoFactor: boolean; keys: string[]; connect: Record<string, boolean>;
};
type Fields = Record<string, string>;

// Python urllib.parse.quote with its default safe="/".
export function pyQuote(s: string) {
  return encodeURIComponent(s).replace(/[!'()*]/g, c => "%" + c.charCodeAt(0).toString(16).toUpperCase())
    .replace(/%2F/g, "/");
}

// DRF CharField: required, trimmed, not blank. Anything Python and JS would
// trim or validate differently goes to Seahub.
export function parseFields(type: string, body: string): Fields | null {
  const raw: Record<string, unknown> = {};
  if (/^application\/x-www-form-urlencoded\s*(;\s*charset="?utf-8"?\s*)?$/i.test(type)) {
    const form = new URLSearchParams(body);
    if (new Set(form.keys()).size !== form.size) return null;
    // DRF reads a blank optional form field as missing: seafile-client always sends platform_version="".
    for (const [k, v] of form) if (v || k === "username" || k === "password") raw[k] = v;
  } else if (/^application\/json\s*(;\s*charset="?utf-8"?\s*)?$/i.test(type)) {
    const value = JSON.parse(body);
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    Object.assign(raw, value);
  } else return null;
  const out: Fields = {};
  for (const name of ["username", "password", "platform", "device_id", "device_name", "client_version", "platform_version"]) {
    const value = raw[name];
    if (value === undefined) continue;
    if (typeof value !== "string" || !value.isWellFormed() || /[\x00-\x1f\x7f-\x9f\ufeff]/.test(value)) return null;
    out[name] = value.trim();
    if (!out[name]) return null;
  }
  return out.username && out.password ? out : null;
}

// get_token_v2 device id rules. Unknown platforms and bad ids stay in Seahub.
function validDevice(platform: string, id: string) {
  if (["windows", "linux", "mac"].includes(platform)) return id.length === 40;
  if (platform === "android") return /^[a-f0-9]{1,16}$/.test(id.toLowerCase());
  return platform === "ios" && id.length === 36;
}

// Constance stores ints and bools as base64 pickle protocol 2 (django-picklefield).
export function constanceValue(text: string): number | null {
  const b = Buffer.from(text, "base64");
  if (b[0] !== 0x80 || b[1] !== 2 || b.at(-1) !== 0x2e) return null;
  const size = b.length;
  if (size === 4 && (b[2] === 0x88 || b[2] === 0x89)) return b[2] === 0x88 ? 1 : 0;
  if (size === 5 && b[2] === 0x4b) return b[3];
  if (size === 6 && b[2] === 0x4d) return b.readUInt16LE(3);
  if (size === 8 && b[2] === 0x4a) return b.readInt32LE(3);
  return null;
}

export const newKey = () => Buffer.from(crypto.getRandomValues(new Uint8Array(20))).toString("hex");
const ascii = (s: string, max: number) => /^[\x20-\x7e]*$/.test(s) && s.length <= max;

// Seahub's SimpleRateThrottle: a sliding minute per visitor address chain.
export function throttle(limit: number) {
  const windows = new Map<string, number[]>();
  return (c: Context, ident: string) => {
    const now = Date.now();
    const times = windows.get(ident) ?? [];
    while (times.length && times[0] <= now - 60000) times.shift();
    if (times.length >= limit) {
      const wait = Math.ceil((times[0] + 60000 - now) / 1000);
      c.header("Retry-After", String(wait));
      return c.json({ detail: `Request was throttled. Expected available in ${wait} second${wait === 1 ? "" : "s"}.` }, 429);
    }
    if (!windows.has(ident) && windows.size >= 4096) {
      for (const [key, values] of windows) if (values.at(-1)! <= now - 60000) windows.delete(key);
      if (windows.size >= 4096) return c.body(null, 418);
    }
    times.push(now);
    windows.set(ident, times);
    return null;
  };
}
// Seahub counts every anonymous view in one 60/minute window.
export const anonThrottled = throttle(60);

export function authApp(sql: SQL) {
  const app = new Hono();
  const env = process.env;

  app.post("/api2/auth-token/", async c => {
    const fallback = () => c.body(null, 418);
    c.header("X-Seafile-Backend", "hono");
    const header = (name: string) => c.req.header(name);
    if (["Cookie", "Authorization", "X-Seafile-OTP", "X-Seafile-S2FA", "X-Seafile-2FA-Trust-Device"].some(header) ||
        (env.CACHE_PROVIDER || "redis") !== "redis") return fallback();
    const settings = await Bun.file("/run/seafile-public/settings.json").json().catch(() => null);
    const login: Login | null = settings?.nativeReads ? settings.login : null;
    if (!login) return fallback();
    const forwarded = header("X-Forwarded-For");
    if (!forwarded) return fallback();
    const limited = anonThrottled(c, forwarded.replace(/\s/g, ""));
    if (limited) return limited;

    const fields = parseFields(header("Content-Type") ?? "", await c.req.text());
    if (!fields) return fallback();
    const { username: loginId, password, platform, device_id, device_name } = fields;
    const v2 = [platform, device_id, device_name].filter(v => v !== undefined).length;
    const client = fields.client_version ?? "", system = fields.platform_version ?? "";
    if (v2 === 1 || v2 === 2 || (v2 === 3 && (!validDevice(platform, device_id) || login.connect[platform] !== true ||
        !ascii(client, 16) || !ascii(system, 16)))) return fallback();
    // Admin web settings override the settings file defaults.
    for (const row of login.keys.length ? await sql`SELECT constance_key, value FROM constance_config WHERE constance_key IN ${sql(login.keys)}` : []) {
      const value = constanceValue(row.value);
      if (value === null) return fallback();
      const name = login.keys.indexOf(row.constance_key);
      if (name === 0) login.attemptLimit = value;
      else if (name === 1) login.freeze = value !== 0;
      else login.twoFactor = value !== 0;
    }

    const profile = await sql`SELECT user FROM profile_profile WHERE login_id=${loginId}`;
    const contact = profile.length ? profile : await sql`SELECT user FROM profile_profile WHERE contact_email=${loginId}`;
    const username: string = contact[0]?.user ?? loginId;
    const result = await rpc<{ status: string; email?: string; role?: string }>("login", loginId, { username, password });
    const error = (message: string) => c.json({ non_field_errors: [message] }, 400);
    if (result.status === "disabled") return error("User account is disabled.");
    if (result.status === "bad") {
      const cache = seahubCache(login);
      const key = login.keyPrefix + pyQuote("UserLoginAttempt_" + username).slice(0, 200);
      // Count first: parallel guesses must not all pass a check on the old value.
      const first = await cache.send("SET", [key, "1", "EX", String(login.attemptTimeout), "NX"]) !== null;
      const failures = first ? 1 : await cache.incr(key);
      // Freezing an account also emails admins: let Seahub do the final attempt.
      if (login.freeze && failures >= login.attemptLimit) return fallback();
      return error("Unable to login with provided credentials.");
    }
    const email = result.email!;
    if (result.status !== "ok" || !ascii(email, 255) || !["", "default"].includes(result.role ?? "")) return fallback();
    if (login.twoFactor) {
      const devices = await sql`SELECT 1 FROM two_factor_totpdevice WHERE user=${email}
        UNION ALL SELECT 1 FROM two_factor_phonedevice WHERE user=${email}
        UNION ALL SELECT 1 FROM two_factor_staticdevice WHERE user=${email} LIMIT 1`;
      if (devices.length) return fallback();
    }

    let key: string;
    if (v2 === 0) {
      const rows = await sql`SELECT \`key\` FROM api2_token WHERE user=${email}`;
      key = rows[0]?.key ?? newKey();
      if (!rows.length) await sql`INSERT INTO api2_token (\`key\`, user, created) VALUES (${key}, ${email.toLowerCase()}, UTC_TIMESTAMP())`;
    } else {
      // TokenV2.objects.get_or_create_token. LowerCaseCharField lowercases on assignment.
      const name = Array.from(device_name).slice(0, 40).join("");
      const rows = await sql`SELECT \`key\`, wiped_at, device_name, client_version, platform_version FROM api2_tokenv2
        WHERE user=${email} AND platform=${platform} AND device_id=${device_id}`;
      let token = rows[0];
      if (token?.wiped_at) {
        await sql`DELETE FROM api2_tokenv2 WHERE \`key\`=${token.key}`;
        token = undefined;
      }
      key = token?.key ?? newKey();
      if (token && (token.client_version !== client || token.platform_version !== system || token.device_name !== name)) {
        await sql`UPDATE api2_tokenv2 SET device_name=${name}, client_version=${client.toLowerCase()},
          platform_version=${system.toLowerCase()}, last_accessed=UTC_TIMESTAMP() WHERE \`key\`=${key}`;
      } else if (!token) {
        await sql`INSERT INTO api2_tokenv2 (\`key\`, user, platform, device_id, device_name, platform_version,
            client_version, last_accessed, last_login_ip, created_at)
          VALUES (${key}, ${email.toLowerCase()}, ${platform.toLowerCase()}, ${device_id}, ${name}, ${system.toLowerCase()},
            ${client.toLowerCase()}, UTC_TIMESTAMP(), ${forwarded.split(",")[0]}, UTC_TIMESTAMP())`;
      }
    }
    return c.json({ token: key });
  });
  app.onError((err, c) => {
    console.warn("native login unavailable", (err as { code?: string }).code ?? err.name);
    return c.body(null, 500);
  });
  return app;
}
