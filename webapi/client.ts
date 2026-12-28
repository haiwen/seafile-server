import type { Context, Hono } from "hono";
import type { SQL } from "bun";
import { createHash } from "node:crypto";
import { authorNames, rpc, type Settings } from "./native";
import { fallback, form, isJson, isoTime, pyQuote, WriteFailed } from "./writes";

// What a logged-in desktop client polls or asks at login, besides native.ts.

// seahub.avatar api_avatar_url. Seahub creates a missing size, so only serve existing files.
export async function avatar(sql: SQL, settings: Settings, user: string, email: string, size: number) {
  const known = await rpc<string | null>("email", user, { email });
  const rows = known ? await sql`SELECT avatar, TIMESTAMPDIFF(SECOND,'1970-01-01',date_uploaded) AS mtime
    FROM avatar_avatar WHERE emailuser=${known} AND \`primary\`=1 LIMIT 2` : [];
  if (!rows.length) return { url: settings.defaultAvatar, is_default: true, mtime: 0 };
  const name = /([\w-][\w.-]*)\.\w+$/.exec(rows[0].avatar)?.[1];
  if (rows.length > 1 || !settings.avatars || !size || !name || known !== known!.toLowerCase()) return null;
  const hash = createHash("md5").update(known!).digest("hex");
  const file = `/${hash[0]}/${hash[1]}/${hash.slice(2)}/resized/${size}/${name}.png`;
  const [exists] = await rpc<boolean[]>("files", user, { files: [settings.avatars.root + file] });
  return exists ? { url: settings.avatars.url + file, is_default: false, mtime: Number(rows[0].mtime) } : null;
}

type Star = { email: string; repo_id: string; path: string; is_dir: boolean | number };
type Starred = {
  repos: Record<string, { name: string | null; encrypted: boolean; mtime: number } | null>;
  dirents: Array<{ id: string; mtime: number } | null>;
};

// StarredItems.get_starred_item_info for each row, or null when Seahub must answer.
async function describe(sql: SQL, user: string, rows: Star[], settings: Settings) {
  if (rows.length > 1000) return null;
  const { repos, dirents } = await rpc<Starred>("starred", user, { items: rows.map(r => ({ repo: r.repo_id, path: r.path })) });
  const author = await authorNames(sql, [...new Set(rows.map(r => r.email))]);
  const images = new Map<number, string>();
  const items = rows.map((row, i) => {
    const repo = repos[row.repo_id], root = row.path === "/", dirent = dirents[i];
    const found = root ? repo : dirent;
    const name = root ? repo?.name ?? (repo ? null : "") : row.path.replace(/\/+$/, "").split("/").at(-1)!;
    const dot = name?.lastIndexOf(".") ?? -1;
    if (dirent && !Number(row.is_dir) && dot > 0 && /[^.]/.test(name!.slice(0, dot)) &&
        settings.imageExtensions.includes(name!.slice(dot + 1).toLowerCase())) images.set(i, dirent.id);
    const who = author(row.email);
    return {
      repo_id: row.repo_id, repo_name: repo ? repo.name : "", repo_encrypted: repo ? repo.encrypted : false,
      is_dir: Boolean(Number(row.is_dir)), path: row.path, obj_name: name,
      mtime: found ? isoTime(found.mtime) : "", deleted: !found, encoded_thumbnail_src: undefined as string | undefined,
      user_email: row.email, user_name: who.name, user_contact_email: who.contact,
    };
  });
  if ([...Object.values(repos), ...dirents].some(o => o && !(o.mtime >= 0 && o.mtime <= 2147483647))) return null;
  if (images.size) {
    // An edited text extension list can turn an image type into text.
    if ((await sql`SELECT 1 FROM constance_config WHERE constance_key=${settings.textKey}`).length) return null;
    const exists = await rpc<boolean[]>("files", user, { files: [...images.values()].map(id => settings.thumbnails + "/" + id) });
    [...images.keys()].forEach((i, n) => {
      const { repo_id, path } = rows[i];
      if (exists[n]) items[i].encoded_thumbnail_src =
        pyQuote(`thumbnail/${repo_id}/${settings.thumbnails.split("/").at(-1)}/${path.replace(/^\/+/, "")}`);
    });
  }
  return items;
}

export async function clientRead(sql: SQL, user: string, path: string, params: URLSearchParams, settings: Settings, web: boolean) {
  if (path === "/api2/unseen_messages/") {
    if (web) return null; // Token-only in Seahub.
    await rpc("ping", user);
    const [row] = await sql`SELECT COUNT(*) AS count FROM notifications_usernotification WHERE to_user=${user} AND seen=0`;
    return { count: Number(row.count) };
  }
  if (path === "/api/v2.1/starred-items/") {
    const rows: Star[] = await sql`SELECT email, repo_id, path, is_dir FROM base_userstarredfiles WHERE email=${user} ORDER BY id`;
    const items = await describe(sql, user, rows, settings);
    if (!items) return null;
    const newest = items.sort((a, b) => a.mtime === b.mtime ? 0 : a.mtime < b.mtime ? 1 : -1);
    const kind = (i: typeof items[number]) => i.path === "/" ? 0 : i.is_dir ? 1 : 2;
    return { starred_item_list: [0, 1, 2].flatMap(k => newest.filter(i => kind(i) === k)) };
  }
  if (path === "/api2/groups/") {
    if ([...params.keys()].some(k => k !== "with_msg")) return null;
    type Group = { id: number; "group-name": string; "creator-name": string; timestamp: number };
    const groups = await rpc<Group[] | null>("groups", user) ?? [];
    const base = groups.map(g => ({ id: g.id, name: g["group-name"], creator: g["creator-name"], ctime: g.timestamp }));
    if ((params.get("with_msg") ?? "true") === "true") return { groups: base.map(g => ({ ...g, msgnum: 0 })), replynum: 0 };
    const shown = base.slice(0, 8);
    if (shown.length && (await sql`SELECT 1 FROM avatar_groupavatar WHERE group_id IN ${sql(shown.map(g => String(g.id)))} LIMIT 1`).length) return null;
    return shown.map(g => ({ ...g, avatar: `<img src="${settings.groupAvatar}" alt="" width="36" height="36" class="avatar" />` }));
  }
  const match = /^\/api2\/avatars\/user\/([^\/\s]+@[\w.-]+\.[\w.-]+)\/resized\/([1-9]\d{0,3})\/$/.exec(decodeURIComponent(path));
  return match && avatar(sql, settings, user, match[1], Number(match[2]));
}

type Guard = (c: Context<any>, sessions?: boolean) => Promise<{ user: string }>;
type Call = <T>(op: string, user: string, args: object) => Promise<T>;
type Reply = (c: Context, body: unknown) => Response;

export function clientWrites(app: Hono, sql: SQL, guard: Guard, call: Call, reply: Reply) {
  for (const discussion of [false, true]) {
    const route = "/api/v2.1/" + (discussion ? "sdoc-" : "") + "notification";
    const table = discussion ? "sdoc_notification" : "notifications_usernotification";
    const owner = discussion ? "username" : "to_user";
    app.put(route + "/", async c => {
      const { user } = await guard(c);
      await rpc("ping", user);
      const id = isJson(c) ? (await c.req.json().catch(fallback))?.notice_id : (await form(c, false))("notice_id");
      if (!["string", "number"].includes(typeof id) || !/^[1-9]\d{0,14}$/.test(String(id))) return fallback();
      // Let Seahub distinguish a missing notification from somebody else's.
      const [row] = await sql`SELECT ${sql(owner)} AS recipient FROM ${sql(table)} WHERE id=${id}`;
      if (row?.recipient !== user) return fallback();
      await sql`UPDATE ${sql(table)} SET seen=1 WHERE id=${id} AND ${sql(owner)}=${user} AND seen=0`;
      return reply(c, { success: true });
    });
    app.on(["PUT", "DELETE"], route + "s/", async c => {
      const { user } = await guard(c);
      await rpc("ping", user);
      if (c.req.method === "DELETE") await sql`DELETE FROM ${sql(table)} WHERE ${sql(owner)}=${user}`;
      else await sql`UPDATE ${sql(table)} SET seen=1 WHERE ${sql(owner)}=${user} AND seen=0`;
      return reply(c, { success: true });
    });
  }
  app.put("/api/v2.1/all-notifications/", async c => {
    const { user } = await guard(c);
    await rpc("ping", user);
    await sql.begin(async tx => {
      await tx`UPDATE notifications_usernotification SET seen=1 WHERE to_user=${user} AND seen=0`;
      await tx`UPDATE sdoc_notification SET seen=1 WHERE username=${user} AND seen=0`;
    });
    return reply(c, { success: true });
  });

  // A read in name only: each call creates new sync tokens.
  app.get("/api2/repo-tokens/", async c => {
    const { user } = await guard(c, false); // Token-only in Seahub.
    const params = new URL(c.req.url).searchParams;
    const repos = (params.get("repos") ?? "").split(",").filter(Boolean);
    if (params.size !== 1 || !repos.length || repos.length > 500 || new Set(repos).size !== repos.length ||
        repos.some(r => !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(r))) fallback();
    const tokens = await call<Record<string, string>>("repo-tokens", user, { repos });
    return reply(c, Object.fromEntries(repos.filter(r => tokens[r]).map(r => [r, tokens[r]])));
  });

  const strip = (path: string) => path.replace(/^\/+|\/+$/g, "");
  app.post("/api/v2.1/starred-items/", async c => {
    const { user } = await guard(c);
    const settings: Settings = await Bun.file("/run/seafile-public/settings.json").json();
    const data = await form(c, true);
    const repo_id = data("repo_id"), raw = data("path");
    if (!repo_id || !raw?.startsWith("/")) return fallback();
    const file = "/" + strip(raw), folder = file === "/" ? "/" : file + "/";
    const { dir } = await rpc<{ dir: boolean }>("star", user, { repo: repo_id, path: file });
    if (!dir && raw.endsWith("/")) fallback();
    const path = dir ? folder : file;
    const rows: Star[] = await sql`SELECT email, repo_id, path, is_dir FROM base_userstarredfiles
      WHERE email=${user} AND repo_id=${repo_id} AND path IN (${file}, ${folder}) ORDER BY id`;
    // Build the answer first: nothing may fall back after the insert.
    const [item] = await describe(sql, user, [rows[0] ?? { email: user, repo_id, path, is_dir: dir }], settings) ?? fallback();
    if (!rows.length) {
      await sql`INSERT INTO base_userstarredfiles (email, org_id, repo_id, path, is_dir)
        VALUES (${user}, -1, ${repo_id}, ${path}, ${dir ? 1 : 0})`.catch(() => { throw new WriteFailed(); });
    }
    return reply(c, item);
  });

  // Seahub asks for no permission here, so stars on lost libraries can be removed.
  app.delete("/api/v2.1/starred-items/", async c => {
    const { user } = await guard(c);
    const params = new URL(c.req.url).searchParams;
    const repo_id = params.get("repo_id"), path = params.get("path");
    if (params.size !== 2 || !repo_id || !path) return fallback();
    await rpc("ping", user);
    const file = strip(path) && "/" + strip(path);
    const rows = await sql`SELECT id FROM base_userstarredfiles
      WHERE email=${user} AND repo_id=${repo_id} AND path IN (${file}, ${file + "/"})`;
    if (!rows.length) fallback();
    await sql`DELETE FROM base_userstarredfiles WHERE id IN ${sql(rows.map(r => r.id))}`.catch(() => { throw new WriteFailed(); });
    return reply(c, { success: true });
  });
}
