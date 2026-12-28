import type { Context, Hono } from "hono";
import type { SQL } from "bun";
import { accountSettings, forgetCached, people, whole } from "./accounts";
import { authorNames, codePointCompare, fileSize, relativeTime, rpc, type Settings } from "./native";
import { finish, pyJson, type Helpers } from "./repos";
import { GROUP, USERNAME } from "./shares";
import { english, fallback, form, isoTime, query } from "./writes";

// Groups of the web app. Go confirms the caller, reads and changes the group.
// Department quota requests, organizations and every refusal stay in Seahub.
type Group = { id: number; name: string; owner: string; timestamp: number; admins: string[]; repos?: Repo[] };
type Repo = {
  id: string; name: string; size: number; "last-modified": number; "last-modifier": string | null;
  encrypted: boolean; permission: string; owner: string; department: string;
};
type Member = { user: string; admin: boolean; owner: boolean; failed?: "missing" | "member" | "error" };

// A subset of validate_group_name. Seahub renders the error for any other name.
export const validName = (name: string) => /^[()（）\p{L}\p{Nd}_ '.-]+$/u.test(name) && [...name].length <= 255;

// string2list of the bulk endpoint, or null when the outcome would depend on Python's set order.
export function emailList(text: string) {
  const found = [...new Set(text.split(/[;,\n\r]/).map(e => e.replace(/^ +| +$/g, "")).filter(Boolean))].map(e => e.toLowerCase());
  return found.length && found.length <= 200 && new Set(found).size === found.length && found.every(e => USERNAME.test(e)) ? found : null;
}

// Older groups have seconds here, newer ones microseconds.
export const created = (t: number) => isoTime(t > 2147483647 ? Math.floor(t / 1e6) : t);
const brief = (g: Group) => ({ id: g.id, name: g.name, owner: g.owner, created_at: created(g.timestamp) });
const details = (g: Group) => ({ ...brief(g), parent_group_id: 0, admins: g.admins, group_quota_usage: "" });

export function groupsRoutes(app: Hono, sql: SQL, { guard, reply, call }: Helpers) {
  const begin = async (c: Context) => {
    const { user, settings } = await guard(c);
    return { user, settings: settings as Settings, rules: accountSettings(settings) };
  };
  const ask = <T>(user: string, op: string, args: object = {}) => rpc<T>("w/group", user, { op, ...args });
  const change = <T>(user: string, op: string, args: object) => call<T>("group", user, { op, ...args });
  const id = (c: Context) => GROUP.test(c.req.param("id")!) ? Number(c.req.param("id")) : fallback();
  const address = (c: Context) => USERNAME.test(c.req.param("email")!) ? c.req.param("email")! : fallback();

  // Everything about a user's view of these libraries that Seahub keeps itself.
  async function describe(user: string, repos: Repo[]) {
    if (repos.length > 2000 || repos.some(r => !Number.isSafeInteger(r.size) || !(r["last-modified"] > 0 && r["last-modified"] <= 2147483647))) fallback();
    const ids = [...new Set(repos.map(r => r.id))];
    const starred = await sql`SELECT repo_id FROM base_userstarredfiles WHERE email=${user} AND path='/'`;
    const monitored = ids.length ? await sql`SELECT repo_id FROM base_usermonitoredrepos WHERE email=${user} AND repo_id IN ${sql(ids)}` : [];
    const admins = ids.length ? await sql`SELECT repo_id, group_id, permission FROM share_extragroupssharepermission WHERE repo_id IN ${sql(ids)}` : [];
    const author = await authorNames(sql, [...new Set(repos.flatMap(r => [r.owner, r["last-modifier"]]))].filter((e): e is string => !!e));
    const stars = new Set(starred.map(r => r.repo_id)), monitors = new Set(monitored.map(r => r.repo_id));
    return { author, flags: (r: Repo) => ({ starred: stars.has(r.id), monitored: monitors.has(r.id) }),
      // One of the two lists only counts "admin" rows, the other one any row.
      admin: (r: Repo, group: number, any: boolean) => admins.some(a => a.repo_id === r.id && Number(a.group_id) === group && (any || a.permission === "admin")) };
  }

  async function members(settings: Settings, user: string, group: number, found: Member[]) {
    const info = await people(sql, settings, user, found.map(m => m.user));
    const logins = found.length ? await sql`SELECT user, login_id FROM profile_profile WHERE user IN ${sql(found.map(m => m.user))}` : [];
    const login = new Map(logins.map(r => [r.user.toLowerCase(), r.login_id]));
    return (m: Member) => ({ group_id: group, ...info(m.user), login_id: login.get(m.user) || "",
      is_admin: m.admin, role: m.owner ? "Owner" : m.admin ? "Admin" : "Member" });
  }

  // Groups.get and AllGroups.get.
  app.get("/api/v2.1/groups/", async c => {
    const { user } = await begin(c);
    const get = query(c, ["with_repos", "avatar_size"]);
    const repos = get("with_repos") ?? "0";
    if (!["0", "1"].includes(repos) || (repos === "1" && !english(c))) fallback();
    const groups = await ask<Group[]>(user, "mine", { repos: repos === "1" });
    if (repos === "0") return reply(c, groups.map(details));
    const { author, admin, flags } = await describe(user, groups.flatMap(g => g.repos!));
    return reply(c, groups.map(g => ({ ...details(g), repos: g.repos!.map(r => ({
      id: r.id, repo_id: r.id, name: r.name, repo_name: r.name, size: r.size, size_formatted: fileSize(r.size),
      mtime: r["last-modified"], mtime_relative: relativeTime(r["last-modified"]), last_modified: isoTime(r["last-modified"]),
      encrypted: r.encrypted, permission: r.permission, owner: r.owner, owner_email: r.owner,
      owner_name: r.department || author(r.owner).name, owner_contact_email: r.department ? "" : author(r.owner).contact, is_admin: admin(r, g.id, false), ...flags(r),
    })) })));
  });
  app.get("/api/v2.1/all-groups/", async c => {
    const { user } = await begin(c);
    query(c, ["avatar_size"]);
    return reply(c, (await ask<Group[]>(user, "all")).map(details));
  });

  // SearchGroup.get.
  app.get("/api/v2.1/search-group/", async c => {
    const { user, rules } = await begin(c);
    const q = query(c, ["q"])("q")?.toLowerCase() || fallback();
    const groups = await ask<Group[]>(user, "search", { roles: rules.addressBook });
    return reply(c, groups.filter(g => g.name?.toLowerCase().includes(q)).map(brief));
  });

  // Group.get.
  app.get("/api/v2.1/groups/:id/", async c => {
    const { user } = await begin(c);
    query(c, ["avatar_size"]);
    return reply(c, details(await ask<Group>(user, "info", { group: id(c) })));
  });

  // GroupLibraries.get.
  app.get("/api/v2.1/groups/:id/libraries/", async c => {
    const { user } = await begin(c);
    const get = query(c, ["page", "per_page"]);
    const page = whole(get("page") ?? "1"), size = whole(get("per_page") ?? "100"), group = id(c);
    const all = (await ask<Repo[]>(user, "libraries", { group })).sort((a, b) => b["last-modified"] - a["last-modified"]);
    const repos = all.slice((page - 1) * size, page * size);
    const { author, admin, flags } = await describe(user, repos);
    return reply(c, repos.map(r => {
      const owner = author(r.owner), modifier = author(r["last-modifier"] ?? ""), time = isoTime(r["last-modified"]);
      return {
        repo_id: r.id, repo_name: r.name, mtime: time, last_modified: time, permission: r.permission, size: r.size,
        encrypted: r.encrypted, is_admin: admin(r, group, true), owner_email: r.owner, owner_name: r.department || owner.name,
        owner_contact_email: r.department ? "" : owner.contact, modifier_email: r["last-modifier"], modifier_name: modifier.name,
        modifier_contact_email: modifier.contact, ...flags(r),
      };
    }));
  });

  app.get("/api/v2.1/address-book/departments/:id/members/", async c => {
    const { user, settings } = await begin(c);
    query(c, []);
    const found = await ask<Member[]>(user, "address-members", { group: id(c) });
    const info = await people(sql, settings, user, found.map(m => m.user), 80);
    return reply(c, { members: found.map(m => ({ ...info(m.user), is_admin: m.admin, role: m.admin ? "Admin" : "Member" })) });
  });

  // GroupMembers.get, GroupSearchMember.get and GroupMember.get.
  app.get("/api/v2.1/groups/:id/members/", async c => {
    const { user, settings } = await begin(c);
    const get = query(c, ["page", "per_page", "is_admin", "avatar_size"]);
    const page = whole(get("page") ?? "1"), size = whole(get("per_page") ?? "100"), group = id(c);
    const found = (await ask<Member[]>(user, "members", { group, start: (page - 1) * size, limit: size }))
      .filter(m => get("is_admin") !== "true" || m.admin);
    return reply(c, found.map(await members(settings, user, group, found)));
  });
  app.get("/api/v2.1/groups/:id/search-member/", async c => {
    const { user, settings } = await begin(c);
    const group = id(c), name = query(c, ["q"])("q") || fallback();
    const found = await ask<Member[]>(user, "search-member", { group, name });
    return reply(c, found.map(await members(settings, user, group, found)));
  });
  app.get("/api/v2.1/groups/:id/members/:email/", async c => {
    const { user, settings } = await begin(c);
    query(c, []);
    const group = id(c), found = await ask<Member[]>(user, "member", { group, email: address(c) });
    return reply(c, (await members(settings, user, group, found))(found[0]));
  });

  // Groups.post.
  app.post("/api/v2.1/groups/", async c => {
    const { user, rules } = await begin(c);
    query(c, []);
    const name = (await form(c, true))("name")?.replace(/^ +| +$/g, "") ?? "";
    if (!validName(name)) fallback();
    const group = await change<Group>(user, "create", { name, roles: rules.addGroup });
    return reply(c, details(group), 201);
  });

  // Group.put, for one change at a time.
  app.put("/api/v2.1/groups/:id/", async c => {
    const { user, settings } = await begin(c);
    query(c, []);
    const data = await form(c, true);
    const name = data("name"), owner = data("owner"), group = id(c);
    if (data("wiki_enabled") || !name === !owner) return fallback();
    if (owner) {
      if (!USERNAME.test(owner)) fallback();
      return reply(c, details(await change<Group>(user, "transfer", { group, email: owner })));
    }
    if (!validName(name!)) fallback();
    // Also tells whether the cache is reachable before anything changes.
    const forget = await forgetCached(settings, ["GROUP_ID_" + group]);
    const result = await change<Group>(user, "rename", { group, name });
    return finish((async () => {
      await forget();
      return reply(c, details(result));
    })());
  });

  // The connection is taken before Go changes anything: without one the group stays as it is.
  const recorded = <T>(work: () => Promise<T>, record: (tx: SQL, result: T) => Promise<unknown>) => sql.begin(async tx => {
    const result = await work();
    await finish(record(tx, result));
    return result;
  }) as Promise<T>;
  const audit = (tx: SQL, group: number, email: string, operator: string, operation: "add" | "delete") =>
    tx`INSERT INTO group_member_audit (org_id, group_id, user, operator, operation, timestamp)
      VALUES (-1, ${group}, ${email}, ${operator}, ${"group_member_" + operation}, UTC_TIMESTAMP(6))`;

  // Group.delete.
  app.delete("/api/v2.1/groups/:id/", async c => {
    const { user } = await begin(c);
    query(c, []);
    const group = id(c);
    await recorded(() => change(user, "delete", { group }),
      tx => tx`DELETE FROM share_extragroupssharepermission WHERE group_id=${group}`);
    return reply(c, { success: true });
  });

  // GroupMembers.post and GroupMembersBulk.post. Only the bulk endpoint writes an audit record.
  const add = (bulk: boolean) => async (c: Context) => {
    const { user, settings, rules } = await begin(c);
    query(c, []);
    if (!rules.members || !english(c)) fallback();
    const group = id(c), data = await form(c, true);
    const email = data("email") ?? "";
    const emails = bulk ? emailList(data("emails") ?? "") : USERNAME.test(email) ? [email] : null;
    if (!emails) return fallback();
    const render = await members(settings, user, group, emails.map(email => ({ user: email, admin: false, owner: false })));
    // A single address that cannot be added gets an error of its own.
    if (!bulk && !(await ask<Member[]>(user, "check-add", { group, emails, single: !bulk })).every(m => !m.failed)) fallback();
    const result = await recorded(() => change<Member[]>(user, "add", { group, emails, single: !bulk }), async (tx, result) => {
      if (!bulk && result[0].failed) throw new Error("group member not added");
      for (const m of result.filter(m => !m.failed || m.failed === "error")) {
        await tx`INSERT INTO notifications_usernotification (to_user, msg_type, detail, timestamp, seen)
          VALUES (${m.user}, 'add_user_to_group', ${`{"group_staff": ${pyJson(user)}, "group_id": ${group}}`}, UTC_TIMESTAMP(6), 0)`;
      }
      if (bulk) for (const m of result.filter(m => !m.failed)) await audit(tx, group, m.user, user, "add");
    });
    if (!bulk) return reply(c, render(result[0]), 201);
    return reply(c, {
      failed: result.filter(m => m.failed).map(m => {
        const { name } = render(m);
        if (m.failed === "error") return { email: m.user, error_msg: "Internal Server Error" };
        return { email: m.user, email_name: name,
          error_msg: m.failed === "missing" ? `User ${name} not found.` : `User ${name} is already a group member.` };
      }),
      success: result.filter(m => !m.failed).map(render),
    });
  };
  app.post("/api/v2.1/groups/:id/members/", add(false));
  app.post("/api/v2.1/groups/:id/members/bulk/", add(true));

  // GroupMember.put.
  app.put("/api/v2.1/groups/:id/members/:email/", async c => {
    const { user, settings } = await begin(c);
    query(c, []);
    const group = id(c), email = address(c), value = (await form(c, true))("is_admin")?.toLowerCase() ?? "";
    if (!["true", "false"].includes(value)) fallback();
    const render = await members(settings, user, group, [{ user: email, admin: false, owner: false }]);
    return reply(c, render(await change<Member>(user, "admin", { group, email, admin: value === "true" })));
  });

  // GroupMember.delete: leave a group or remove somebody else.
  app.delete("/api/v2.1/groups/:id/members/:email/", async c => {
    const { user, rules } = await begin(c);
    query(c, []);
    if (!rules.members) fallback();
    const group = id(c), email = address(c);
    await recorded(() => change(user, "remove", { group, email }), tx => audit(tx, group, email, user, "delete"));
    return reply(c, { success: true });
  });
}
