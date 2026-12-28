import { Hono } from "hono";
import { SQL } from "bun";

type Page = {
  repo: string;
  path: string;
  page: number;
  count: number;
  days: number;
  defaultAvatar: string;
};

export async function readHistory(sql: SQL, input: Page) {
  const { repo, path, page, count, days, defaultAvatar } = input;
  const offset = (page - 1) * count;
  if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isInteger(count) ||
      count < 1 || count > 200 || !Number.isInteger(days)) return null;

  // FileHistory uses a path digest to locate the latest file, then follows
  // its UUID through renames. Scope both reads to the authorized library.
  // The count is independent of LIMIT so even an empty last page has a total.
  const rows = await sql`
    WITH latest AS (
      SELECT file_uuid FROM FileHistory
      WHERE repo_id_path_md5 = MD5(CONCAT(${repo}, ${path}))
        AND repo_id = ${repo} AND BINARY path = BINARY ${path}
      ORDER BY id DESC LIMIT 1
    ), revisions AS (
      SELECT h.* FROM latest l JOIN FileHistory h ON h.file_uuid = l.file_uuid
      WHERE h.repo_id = ${repo} AND (${days} < 0 OR
        h.timestamp BETWEEN DATE_SUB(UTC_TIMESTAMP(6), INTERVAL ${days} DAY) AND UTC_TIMESTAMP(6))
    ), entries AS (
      SELECT * FROM revisions ORDER BY id DESC LIMIT ${count} OFFSET ${offset}
    )
    SELECT totals.total_count, e.id, e.op_user, e.op_type, e.commit_id, e.size,
           e.file_id, e.old_path, e.path,
           DATE_FORMAT(e.timestamp, '%Y-%m-%dT%H:%i:%s+00:00') AS ctime,
           p.nickname, p.contact_email,
           EXISTS (SELECT 1 FROM avatar_avatar a
                   WHERE a.emailuser = e.op_user AND a.\`primary\` = 1) AS custom_avatar
    FROM (SELECT COUNT(*) AS total_count FROM revisions) totals
    LEFT JOIN entries e ON TRUE
    LEFT JOIN profile_profile p ON p.user = e.op_user
    ORDER BY e.id DESC`;

  const data = [];
  for (const row of rows) {
    if (row.id == null) continue;
    if (row.size == null || !Number.isSafeInteger(Number(row.size))) return null;
    const contact = row.contact_email || row.op_user;
    data.push({
      creator_email: row.op_user,
      creator_avatar_url: Number(row.custom_avatar) ? null : defaultAvatar,
      creator_name: row.nickname?.trim() || contact.split("@")[0],
      creator_contact_email: contact,
      op_type: row.op_type, ctime: row.ctime, commit_id: row.commit_id,
      size: Number(row.size), rev_file_id: row.file_id,
      old_path: row.old_path, path: row.path,
    });
  }
  return { data, page, total_count: Number(rows[0].total_count) };
}

// Only mounted on a private Unix socket, after Seahub has authenticated
// the caller, checked the file and library, and resolved the retention policy.
export function historyApp(sql: SQL) {
  const app = new Hono();
  app.post("/history", async (c) => {
    const result = await readHistory(sql, await c.req.json<Page>());
    return result ? c.json(result) : c.body(null, 422);
  });
  app.onError((err, c) => {
    console.error("history query failed", (err as { code?: string }).code ?? err.name);
    return c.body(null, 503);
  });
  return app;
}
