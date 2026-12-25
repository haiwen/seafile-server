import type { SQL } from "bun";
import { createHash, createHmac, randomInt } from "node:crypto";
import { decodeSession, sameConstance, type Web } from "./web";
import { fallback, WriteFailed } from "./writes";

export type SessionPolicy = {
  age: number; rememberAge: number; sudo: boolean; secure: boolean; sameSite: "Strict" | "Lax" | "None";
};

const ccnet = process.env.SEAFILE_MYSQL_DB_CCNET_DB_NAME || "ccnet_db";
const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
function timestamp(value: number) {
  let result = "";
  do {
    result = digits[value % 62] + result;
    value = Math.floor(value / 62);
  } while (value);
  return result;
}

// Django's TimestampSigner accepts uncompressed JSON. No password or raw
// credential is serialized into the session.
export function encodeSession(data: object, secret: string, now: number) {
  // Django reads the bytes as Latin-1, so other characters must be escaped.
  const json = JSON.stringify(data).replace(/[\x80-\uffff]/g, ch => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
  const payload = Buffer.from(json).toString("base64url") + ":" + timestamp(Math.floor(now));
  const key = createHash("sha256").update("django.contrib.sessions.SessionStoresigner" + secret).digest();
  return payload + ":" + createHmac("sha256", key).update(payload).digest("base64url");
}

const md5 = (s: string) => createHash("md5").update(s).digest("hex");
// seahub.password_session: a session ends when the stored password no longer matches this.
export const passwordKey = (web: Pick<Web, "secret">, passwd: string) => md5(md5(passwd) + web.secret);

export function sessionCookie(policy: SessionPolicy, id: string, age: number) {
  const expires = new Date(Date.now() + age * 1000).toUTCString();
  return `sessionid=${id}; expires=${expires}; HttpOnly; Max-Age=${age}; Path=/; SameSite=${policy.sameSite}` +
    (policy.secure ? "; Secure" : "");
}

const newKey = () => Array.from({ length: 32 }, () => randomInt(36).toString(36)).join("");
// SessionMiddleware saving one new value, in the visitor's session or in a new anonymous one. Returns the cookie.
export async function rememberInSession(tx: SQL, web: Web, policy: SessionPolicy, key: string | null, name: string, value: string) {
  let session: Record<string, unknown> = {};
  if (key) {
    const [row] = await tx`SELECT session_data FROM django_session WHERE session_key=${key} AND expire_date > UTC_TIMESTAMP(6) FOR UPDATE`;
    session = (row && decodeSession(row.session_data, web.secret)) ?? fallback();
  }
  const age = session._session_expiry || policy.age, now = Date.now() / 1000;
  if (typeof age !== "number" || !Number.isInteger(age) || age < 0) return fallback();
  const id = key ?? newKey(), data = encodeSession({ ...session, [name]: value }, web.secret, now);
  if (key) await tx`UPDATE django_session SET session_data=${data}, expire_date=TIMESTAMPADD(SECOND, ${age}, UTC_TIMESTAMP(6)) WHERE session_key=${id}`;
  else await tx`INSERT INTO django_session (session_key, session_data, expire_date)
    VALUES (${id}, ${data}, TIMESTAMPADD(SECOND, ${age}, UTC_TIMESTAMP(6)))`;
  return sessionCookie(policy, id, age);
}

// passwd is the encoded EmailUser.passwd observed BEFORE the caller validated
// the password. A concurrent password reset must invalidate the login.
// The session id is always new. `previous` is the visitor's old session, which ends here. `token` is a
// desktop client's single-use login token (client_token_login): it skips sudo mode and forced password changes.
export async function createSession(sql: SQL, web: Web, policy: SessionPolicy, user: string,
    passwd: string, ip: string, remember: boolean,
    { previous, token }: { previous?: string; token?: string } = {}): Promise<{ cookie: string; force: boolean }> {
  if (!web.ready || web.sessionCookie !== "sessionid" || !passwd || passwd === "!" ||
      !/^[\x21-\x7e]{1,255}$/.test(user)) return fallback();
  const id = newKey();
  const age = remember ? policy.rememberAge : policy.age;
  let writing = false;
  try {
    return await sql.begin(async tx => {
      const [row] = await tx`SELECT email, passwd, is_active, is_staff FROM ${tx(ccnet)}.EmailUser
        WHERE email=${user} FOR UPDATE`;
      if (!row || row.email !== user || Number(row.is_active) !== 1 || row.passwd !== passwd ||
          (await tx`SELECT 1 FROM ${tx(ccnet)}.UserRole WHERE email=${user} FOR UPDATE`).length ||
          (await tx`SELECT 1 FROM ${tx(ccnet)}.OrgUser WHERE email=${user} FOR UPDATE`).length ||
          (token && !(await tx`SELECT 1 FROM base_clientlogintoken WHERE token=${token} AND username=${user}
            AND ABS(TIMESTAMPDIFF(MICROSECOND, timestamp, UTC_TIMESTAMP(6))) < 30000000 FOR UPDATE`).length) ||
          !await sameConstance(tx, web)) return fallback();
      const last = await tx`SELECT id FROM base_userlastlogin WHERE username=${user} LIMIT 2 FOR UPDATE`;
      const forced = await tx`SELECT option_val FROM options_useroptions WHERE email=${user}
        AND option_key='force_passwd_change' LIMIT 2 FOR UPDATE`;
      if (last.length > 1 || forced.length > 1) return fallback();
      const force = !token && forced[0]?.option_val === "1";
      const now = Date.now() / 1000;
      const data = encodeSession({
        ...(token ? {} : { remember_me: remember }),
        ...(force ? { force_passwd_change: true } : {}),
        _auth_user_name: user,
        _auth_user_backend_2: "seahub.base.accounts.AuthBackend",
        ...(remember ? { _session_expiry: age } : {}),
        ...(policy.sudo && !token && Number(row.is_staff) === 1 ? { sudo_expire_ts: now + 7200 } : {}),
        password_session_password_hash_key: passwordKey(web, passwd),
      }, web.secret, now);
      writing = true;
      if (token) await tx`DELETE FROM base_clientlogintoken WHERE token=${token}`;
      if (previous) await tx`DELETE FROM django_session WHERE session_key=${previous}`;
      await tx`INSERT INTO django_session (session_key, session_data, expire_date)
        VALUES (${id}, ${data}, TIMESTAMPADD(SECOND, ${age}, UTC_TIMESTAMP(6)))`;
      if (last.length) {
        await tx`UPDATE base_userlastlogin SET last_login=UTC_TIMESTAMP(6) WHERE id=${last[0].id}`;
      } else {
        await tx`INSERT INTO base_userlastlogin (username, last_login) VALUES (${user}, UTC_TIMESTAMP(6))`;
      }
      await tx`INSERT INTO sysadmin_extra_userloginlog (username, login_ip, login_date, login_success)
        VALUES (${user}, ${ip}, UTC_TIMESTAMP(6), 1)`;
      return { cookie: sessionCookie(policy, id, age), force };
    });
  } catch (err) {
    if (writing) throw new WriteFailed();
    throw err;
  }
}
