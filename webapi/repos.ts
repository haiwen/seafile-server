import type { Context, Hono } from "hono";
import type { SQL } from "bun";
import { rpc } from "./native";
import { REPO, WriteFailed, downloadInfo, english, fallback, form, query, type RepoInfo } from "./writes";

// Creating and deleting libraries. Go checks and changes the library, then the
// signal receivers of Seahub are repeated here in one transaction.
type Settings = {
  checkOverrides: boolean; encryptedLibraries: boolean; encryptedKey: string; libraryVersion: number;
  libraries?: { create: boolean; delete: boolean; createRoles: Record<string, boolean> };
  library?: { resetPasswords: boolean }; hashAlgorithm: string; hashParams: string | null;
};
export type Helpers = {
  guard: (c: Context, sessions?: boolean) => Promise<{ user: string; settings: unknown }>;
  reply: (c: Context, body: unknown, status?: number) => Response;
  call: <T>(op: string, user: string, args: object) => Promise<T>;
};

// Python json.dumps of a string.
export function pyJson(s: string) {
  return JSON.stringify(s).replace(/[^ -~]/g, ch => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
}

// seafevents save_user_activity. A new library has no other users yet, and a
// deleted one has lost its shares before Seahub looks for them.
export async function activity(tx: SQL, op: string, user: string, repo: string, name: string, users = [user], days?: number) {
  const now = new Date().toISOString().slice(0, 23).replace("T", " ");
  await tx`INSERT INTO Activity (op_type, op_user, obj_type, timestamp, repo_id, path, detail)
    VALUES (${op}, ${user}, 'repo', ${now}, ${repo}, '/', ${`{${days === undefined ? "" : `"days": ${days}, `}"repo_name": ${pyJson(name)}}`})`;
  const [{ id }] = await tx`SELECT LAST_INSERT_ID() AS id`;
  for (const username of users.slice(0, 50)) { // USER_ACTIVITIES_GENERATE_LIMIT
    await tx`INSERT INTO UserActivity (username, activity_id, timestamp) VALUES (${username}, ${id}, ${now})`;
  }
}

// The library has already changed, so any failure is final, as it is in Seahub.
export const finish = <T>(work: Promise<T>) => work.catch(err => {
  console.warn("library changed but its records failed", err.code ?? err.name);
  throw new WriteFailed();
});

// The other receivers of repo_deleted.
export async function forgetLibrary(tx: SQL, repo: string) {
  await tx`DELETE FROM share_orgfileshare WHERE file_share_id IN (SELECT id FROM share_fileshare WHERE repo_id=${repo})`;
  await tx`DELETE FROM share_fileshare WHERE repo_id=${repo}`;
  await tx`DELETE FROM share_uploadlinkshare WHERE repo_id=${repo}`;
  await tx`DELETE FROM share_extrasharepermission WHERE repo_id=${repo}`;
  await tx`DELETE FROM share_extragroupssharepermission WHERE repo_id=${repo}`;
  await tx`DELETE FROM custom_share_permission WHERE repo_id=${repo}`;
  await tx`DELETE FROM repo_auto_delete WHERE repo_id=${repo}`;
  await tx`DELETE FROM wiki_wiki WHERE repo_id=${repo}`;
}

export function reposRoutes(app: Hono, sql: SQL, { guard, reply, call }: Helpers) {
  // api2 Repos.post.
  app.post("/api2/repos/", async c => {
    const auth = await guard(c);
    const { user } = auth;
    const settings = auth.settings as Settings;
    const web = query(c, ["from"])("from") === "web"; // The web app needs no sync token.
    if (!settings.libraries?.create || !english(c)) fallback();
    const data = await form(c, true);
    const name = data("name");
    if (!name || data("library_template")) return fallback();
    const repo = data("repo_id"), password = data("passwd");
    if (password && (repo || settings.library?.resetPasswords !== false)) fallback();
    if (repo) {
      const version = data("enc_version") ?? "";
      if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(repo) || !/^[2-4]$/.test(version) ||
          Number(version) > settings.libraryVersion) fallback();
    }
    if ((repo || password) && (!settings.encryptedLibraries || (settings.checkOverrides &&
        (await sql`SELECT 1 FROM constance_config WHERE constance_key=${settings.encryptedKey} LIMIT 1`).length))) fallback();
    const info = await call<RepoInfo>("repo-create", user, {
      name, desc: data("desc") ?? "", roles: settings.libraries!.createRoles, web,
      ...(password ? { password, encVersion: settings.libraryVersion, pwdHashAlgo: settings.hashAlgorithm || null,
        pwdHashParams: settings.hashParams || null } : {}),
      ...(repo ? { repo, encVersion: Number(data("enc_version")), magic: data("magic"), randomKey: data("random_key"),
        salt: data("salt"), pwdHash: data("pwd_hash"), pwdHashAlgo: data("pwd_hash_algo"),
        pwdHashParams: data("pwd_hash_params") } : {}),
    });
    return finish((async () => {
      await sql.begin(tx => activity(tx, "create", user, info.repo.id, name));
      return reply(c, downloadInfo(user, { ...info, token: info.token ?? "" }));
    })());
  });

  // api2 Repo.delete and v2.1 RepoView.delete.
  const remove = async (c: Context) => {
    const { user, settings } = await guard(c);
    query(c, []);
    if (!(settings as Settings).libraries?.delete) fallback();
    const repo = c.req.param("repo")!;
    const { name } = await call<{ name: string }>("repo-delete", user, { repo });
    await finish(sql.begin(async tx => {
      await activity(tx, "delete", user, repo, name);
      await forgetLibrary(tx, repo);
    }));
    return reply(c, "success");
  };
  app.delete("/api2" + REPO, remove);
  app.delete("/api/v2.1" + REPO, remove);

  // api2 DefaultRepoView.get. Creating one copies the template library and stays in Seahub.
  app.get("/api2/default-repo/", async c => {
    const { user } = await guard(c, false);
    query(c, []);
    const rows = await sql`SELECT option_val FROM options_useroptions WHERE email=${user} AND option_key='default_repo' LIMIT 2`;
    if (rows.length > 1) fallback(); // Seahub removes the duplicates.
    const repo = rows[0]?.option_val as string | undefined;
    const exists = await rpc<boolean>("w/repo-exists", user, { repo });
    return reply(c, exists ? { exists, repo_id: repo } : { exists });
  });
}
