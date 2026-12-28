import type { SQL } from "bun";
import { avatar } from "./client";
import { authorNames, rpc, type Settings } from "./native";

type Activity = {
  op_type: string; op_user: string; obj_type: string; repo_id: string;
  commit_id: string | null; path: string; detail: string; event_time: string;
};

// Follow seafevents/events/db.py: page the user's IDs first, then fetch distinct
// activities ordered by the activity timestamp. The actor filter instead joins
// before paging and orders by the timestamp on UserActivity.
async function pageOfEvents(sql: SQL, user: string, actor: string, offset: number, limit: number): Promise<Activity[]> {
  if (actor) {
    return sql`SELECT a.*, DATE_FORMAT(a.timestamp, '%Y-%m-%dT%H:%i:%s+00:00') AS event_time
      FROM Activity a JOIN UserActivity u ON u.activity_id=a.id
      WHERE u.username=${user} AND a.op_user=${actor}
      ORDER BY u.timestamp DESC LIMIT ${limit} OFFSET ${offset}`;
  }
  const ids = await sql`SELECT CAST(activity_id AS CHAR) AS aid FROM UserActivity
    WHERE username=${user} ORDER BY timestamp DESC LIMIT ${limit} OFFSET ${offset}`;
  if (!ids.length) return [];
  return sql`SELECT a.*, DATE_FORMAT(a.timestamp, '%Y-%m-%dT%H:%i:%s+00:00') AS event_time
    FROM Activity a WHERE a.id IN ${sql(ids.map(r => r.aid))} ORDER BY a.timestamp DESC`;
}

const basename = (path: string) => path.slice(path.lastIndexOf("/") + 1);

export async function activityRead(sql: SQL, user: string, params: URLSearchParams, settings: Settings) {
  if (!settings.libraries?.activities || [...params.keys()].some(k => !["page", "per_page", "op_user"].includes(k)))
    return null;
  const page = params.get("page") ?? "1", count = params.get("per_page") ?? "25";
  if (!/^[1-9]\d{0,6}$/.test(page) || !/^[1-9]\d{0,2}$/.test(count) || Number(count) > 200) return null;
  await rpc("ping", user);
  const rows = await pageOfEvents(sql, user, params.get("op_user") ?? "", (Number(page) - 1) * Number(count), Number(count));
  if (!rows.length) return { events: [] };

  const authors = [...new Set(rows.map(r => r.op_user))];
  const author = await authorNames(sql, authors);
  const profiles = await sql`SELECT user, login_id FROM profile_profile WHERE user IN ${sql(authors)}`;
  const logins = new Map(profiles.map(p => [p.user.toLowerCase(), p.login_id || ""]));
  const custom = await sql`SELECT DISTINCT emailuser FROM avatar_avatar
    WHERE emailuser IN ${sql(authors)} AND \`primary\`=1`;
  if (custom.length > 10) return null;
  const urls = new Map<string, string>();
  for (const { emailuser } of custom) {
    const image = await avatar(sql, settings, user, emailuser, settings.avatars?.size ?? 0);
    if (!image) return null;
    urls.set(emailuser.toLowerCase(), image.url);
  }

  const events = [];
  for (const row of rows) {
    const { op_type, obj_type, repo_id, commit_id, path, op_user } = row;
    const detail = JSON.parse(row.detail);
    // UserActivityDetail copies detail over the ORM fields. Unexpected keys
    // (in particular overrides of those fields) must stay on Seahub.
    if (typeof detail?.repo_name !== "string" || Object.keys(detail).some(key =>
      !["repo_name", "old_path", "old_repo_name", "days", "size", "obj_id"].includes(key))) return null;
    const who = author(op_user), key = op_user.toLowerCase();
    const event: Record<string, unknown> = {
      op_type, repo_id, repo_name: detail.repo_name, obj_type, commit_id, path, name: basename(path),
      author_email: op_user, author_name: who.name, author_contact_email: who.contact,
      login_id: logins.get(key) ?? "", avatar_url: urls.get(key) ?? settings.defaultAvatar, time: row.event_time,
    };
    if (op_type === "clean-up-trash") {
      if (!Number.isSafeInteger(detail.days)) return null;
      event.days = detail.days;
    } else if (op_type === "rename" && obj_type === "repo") {
      if (typeof detail.old_repo_name !== "string") return null;
      event.old_repo_name = detail.old_repo_name;
    } else if (op_type === "publish" || (["move", "rename"].includes(op_type) && ["file", "dir"].includes(obj_type))) {
      if (typeof detail.old_path !== "string") return null;
      event.old_path = detail.old_path;
      if (op_type === "rename") event.old_name = basename(detail.old_path);
    }
    events.push(event);
  }
  return { events };
}
