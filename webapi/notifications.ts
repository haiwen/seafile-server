import type { SQL } from "bun";
import { avatar } from "./client";
import { authorNames, rpc, type Settings } from "./native";

// The two feeds have independent offsets and counts. Seahub discards notices for
// deleted libraries *after* pagination and includes them in both counts.
type Notice = { id: number; msg_type: string; detail: string; time: string; seen: number; doc_uuid?: string };
const uuid = /^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const shares = new Set(["repo_share", "repo_share_perm_change", "repo_share_perm_delete", "repo_share_to_group"]);
const uploads = new Set(["file_uploaded", "folder_uploaded"]);
const plain = new Set(["group_join_request", "user_message", "guest_invitation_accepted"]);

async function feed(sql: SQL, user: string, settings: Settings, discussion: boolean, limit: number, offset: number) {
  const [totals] = discussion
    ? await sql`SELECT COUNT(*) AS total, COUNT(IF(seen=0,1,NULL)) AS unseen FROM sdoc_notification WHERE username=${user}`
    : await sql`SELECT COUNT(*) AS total, COUNT(IF(seen=0,1,NULL)) AS unseen FROM notifications_usernotification WHERE to_user=${user}`;
  const notification_list: object[] = [];
  const result = { notification_list, count: Number(totals.total), unseen_count: Number(totals.unseen) };
  if (offset >= result.count) return result;
  const rows: Notice[] = discussion
    ? await sql`SELECT id, msg_type, detail, seen, doc_uuid, DATE_FORMAT(created_at,'%Y-%m-%dT%H:%i:%s+00:00') AS time
        FROM sdoc_notification WHERE username=${user} ORDER BY created_at DESC LIMIT ${limit} OFFSET ${offset}`
    : await sql`SELECT id, msg_type, detail, seen, DATE_FORMAT(timestamp,'%Y-%m-%dT%H:%i:%s+00:00') AS time
        FROM notifications_usernotification WHERE to_user=${user} ORDER BY timestamp DESC LIMIT ${limit} OFFSET ${offset}`;
  const repos = new Set<string>(), people = new Set<string>();
  const parsed = new Map<Notice, Record<string, any>>();
  let groupsNeeded = false;
  for (const row of rows) {
    const type = row.msg_type;
    if (discussion) {
      if (!row.doc_uuid || !uuid.test(row.doc_uuid) || !["comment", "reply"].includes(type)) return null;
    } else if (plain.has(type)) continue;
    else if (!shares.has(type) && !uploads.has(type) &&
             !["repo_transfer", "deleted_files", "add_user_to_group", "face_cluster", "saml_sso_failed"].includes(type)) return null;
    let d;
    try { d = JSON.parse(row.detail); } catch { return null; }
    if (!d || typeof d !== "object" || Array.isArray(d)) return null;
    parsed.set(row, d);
    if (shares.has(type) || uploads.has(type) || type === "repo_transfer" || type === "deleted_files") {
      if (typeof d.repo_id !== "string" || !uuid.test(d.repo_id)) return null;
      repos.add(d.repo_id);
    }
    if (shares.has(type) && d.path !== undefined && d.path !== "/") return null;
    if (type === "repo_share_perm_change" && !["r", "rw", "admin"].includes(d.permission)) return null;
    if (type === "repo_share_to_group" || type === "add_user_to_group") groupsNeeded = true;
    if (discussion || shares.has(type) || type === "repo_transfer" || type === "add_user_to_group") {
      const email = discussion ? d.author : type === "repo_transfer" ? d.repo_owner :
        type === "add_user_to_group" ? d.group_staff : d.share_from;
      if (typeof email !== "string" || !email.includes("@")) return null;
      people.add(email);
    }
  }
  const libraries = repos.size ? (await rpc<{ repos: Record<string, { name: string } | null> }>("starred", user,
    { items: [...repos].map(repo => ({ repo, path: "/" })) })).repos : {};
  const groups = groupsNeeded ? await rpc<{ id: number; "group-name": string }[] | null>("groups", user) : null;
  const docs = discussion && rows.length ? await sql`SELECT uuid, parent_path, filename, repo_id FROM tags_fileuuidmap
    WHERE uuid IN ${sql(rows.map(r => r.doc_uuid!.replaceAll("-", "")))}` : [];
  const author = await authorNames(sql, [...people]);
  const images = new Map<string, string>();
  for (const email of people) {
    const image = await avatar(sql, settings, user, email, settings.avatars?.size ?? 0);
    if (!image) return null;
    images.set(email, image.url);
  }
  for (const row of rows) {
    const type = row.msg_type, d = parsed.get(row);
    if (d) {
      if (discussion) {
        const doc = docs.find(doc => doc.uuid === row.doc_uuid!.replaceAll("-", ""));
        if (!doc || doc.filename.startsWith("/")) return null;
        d.avatar_url = images.get(d.author);
        d.sdoc_path = doc.parent_path.replace(/\/?$/, "/") + doc.filename;
        d.sdoc_name = doc.filename;
        d.repo_id = doc.repo_id;
      }
      if (shares.has(type) || uploads.has(type) || type === "repo_transfer" || type === "deleted_files") {
        const repo = libraries[d.repo_id];
        if (!repo) continue;
        if (type !== "repo_transfer") d.repo_name = repo.name;
      }
      if (type === "repo_share_to_group" || type === "add_user_to_group") {
        const group = groups?.find(g => g.id === d.group_id);
        if (!group) return null; // Non-members still see some Seahub notices.
        d.group_name = group["group-name"];
      }
      if (shares.has(type) || type === "repo_transfer" || type === "add_user_to_group") {
        const [key, prefix] = type === "repo_transfer" ? ["repo_owner", "transfer_from_user"] :
          type === "add_user_to_group" ? ["group_staff", "group_staff"] : ["share_from", "share_from_user"];
        const email = d[key], who = author(email);
        delete d[key];
        if (type !== "add_user_to_group") delete d.org_id;
        d[prefix + "_name"] = who.name;
        d[prefix + "_email"] = email;
        d[prefix + "_contact_email"] = who.contact;
        d[prefix + "_avatar_url"] = images.get(email);
      }
      if (uploads.has(type)) {
        const file = type === "file_uploaded", title = file ? d.file_name : d.folder_name;
        if (typeof title !== "string" || typeof d.uploaded_to !== "string") return null;
        const parent = d.uploaded_to.replace(/\/+$/, "");
        d[file ? "folder_path" : "parent_dir_path"] = d.uploaded_to;
        d[file ? "folder_name" : "parent_dir_name"] = d.uploaded_to === "/" ? d.repo_name : parent.split("/").at(-1);
        d[file ? "file_path" : "folder_path"] = parent + "/" + title;
        d.uploaded_user_avatar_url = settings.defaultAvatar;
        delete d.uploaded_to;
      }
    }
    notification_list.push({ id: Number(row.id), type, detail: d ?? row.detail, time: row.time, seen: !!Number(row.seen) });
  }
  return result;
}

export async function notificationRead(sql: SQL, user: string, path: string, params: URLSearchParams, settings: Settings) {
  await rpc("ping", user); // Active-account check even for an empty feed.
  if (path === "/api/v2.1/sys-user-notifications/unseen/") {
    const rows = await sql`SELECT 1 FROM notifications_sysusernotification WHERE to_user=${user} AND seen=0 LIMIT 1`;
    return rows.length ? null : { notifications: [] }; // Django urlize and organization names.
  }
  const all = path === "/api/v2.1/all-notifications/";
  // The individual feeds reset both values if either parameter is absent.
  const defaults = !all && !(params.has("page") && params.has("per_page"));
  const page = defaults ? "1" : params.get("page") ?? "1";
  const size = defaults ? "25" : params.get("per_page") ?? "25";
  if (!/^[1-9]\d{0,5}$/.test(page) || !/^[1-9]\d{0,2}$/.test(size) || Number(size) > 100) return null;
  const limit = Number(size), offset = (Number(page) - 1) * limit;
  if (!all) return feed(sql, user, settings, path === "/api/v2.1/sdoc-notifications/", limit, offset);
  const general = await feed(sql, user, settings, false, limit, offset);
  if (!general) return null;
  const discussion = await feed(sql, user, settings, true, limit, offset);
  return discussion && { general, discussion, total_unseen_count: general.unseen_count + discussion.unseen_count };
}
