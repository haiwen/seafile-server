"""Compare creating and deleting libraries in Hono with Seahub.

Each operation runs through Hono on one library and through Seahub on its
twin; the responses and the rows of every table with a repo_id column must
match. Denied requests must be answered by Seahub with nothing changed,
settings that add side effects must keep the operation there, a failure after
the change must not repeat it, and all of it must work with Gunicorn stopped.

  python3 tests/docker/check_repos.py IMAGE
"""

import json
import logging
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from native_server import Server, sh, teardown, wait_until  # noqa: E402

log = logging.getLogger("check_repos")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
REPOS = "/api2/repos/"
FORM = "application/x-www-form-urlencoded"
KEYS = {"enc_version": "2", "magic": "a1" * 32, "random_key": "b2" * 48}
HASHED = {"enc_version": "2", "magic": "", "random_key": "b2" * 48, "pwd_hash": "c3" * 32,
          "pwd_hash_algo": "argon2id", "pwd_hash_params": "2,102400,8"}


def call(method, path, form=None, seahub=False, token=None, headers=None):
    """Return (status, backend, body)."""
    headers = {"Authorization": "Token " + (token or s.token), **(headers or {})}
    if seahub:
        headers["Cookie"] = "test=reference"
    data = None
    if form is not None:
        as_json = headers.get("Content-Type") == "application/json"
        data = (json.dumps(form) if as_json else urllib.parse.urlencode(form)).encode()
        headers.setdefault("Content-Type", FORM)
    request = urllib.request.Request(s.url + path, data=data, method=method, headers=headers)
    try:
        response = urllib.request.urlopen(request, timeout=90)
    except urllib.error.HTTPError as err:
        response = err
    body = response.read()
    backend = "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub"
    return (response.status, backend,
            json.loads(body) if "json" in response.headers.get("Content-Type", "") else body.decode())


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 -NB seahub_db -e "$1"',
              "sh", statement)


def rows(repo):
    """Everything the databases hold about one library, with its id and times removed."""
    counts = db(" UNION ALL ".join(f"SELECT '{t}', COUNT(*) FROM {t} WHERE {c}='{repo}'" for t, c in tables))
    out = [line for line in counts.splitlines() if not line.endswith("\t0")]
    out += db(f"""SELECT op_type, op_user, obj_type, path, commit_id IS NULL, detail FROM Activity WHERE repo_id='{repo}' ORDER BY id;
        SELECT u.username, a.op_type, u.timestamp=a.timestamp, ABS(TIMESTAMPDIFF(SECOND, a.timestamp, UTC_TIMESTAMP()))<120
          FROM UserActivity u JOIN Activity a ON a.id=u.activity_id WHERE a.repo_id='{repo}' ORDER BY u.id;
        SELECT owner_id FROM seafile_db.RepoOwner WHERE repo_id='{repo}';
        SELECT name, version, is_encrypted, last_modifier, status FROM seafile_db.RepoInfo WHERE repo_id='{repo}';
        SELECT repo_name, owner_id, size, org_id FROM seafile_db.RepoTrash WHERE repo_id='{repo}'""").splitlines()
    return sorted(out)


def same(a, b):
    # seafevents and the size scheduler write some rows a moment later.
    for _ in range(20):
        left, right = rows(a), rows(b)
        if left == right:
            return
        time.sleep(1)
    raise AssertionError(set(left) ^ set(right) or (left, right))


def total():
    return db("""SELECT COUNT(*) FROM seafile_db.Repo; SELECT COUNT(*) FROM seafile_db.RepoTrash;
        SELECT COUNT(*) FROM Activity WHERE obj_type='repo'; SELECT COUNT(*) FROM UserActivity;
        SELECT COUNT(*) FROM share_fileshare; SELECT COUNT(*) FROM share_extrasharepermission""")


def norm(body, repo):
    text = json.dumps(body, sort_keys=True).replace(repo, "REPO")
    text = re.sub(r"<time [^>]*>[^<]*</time>", "TIME", text)
    text = re.sub(r'"(token|head_commit_id)": "[0-9a-f]{40}"', r'"\1": "ID"', text)
    return re.sub(r'"mtime": \d+', '"mtime": 0', text)


def create(form, token=None, backend="hono", headers=None):
    """Create twins and return them, Hono's first."""
    out = []
    for seahub in (False, True):
        fields = {k: str(uuid.uuid4()) if v is uuid else v for k, v in form.items()}
        status, answered, body = call("POST", REPOS, fields, seahub, token, headers)
        assert (status, answered) == (200, "seahub" if seahub else backend), (form, status, answered, body)
        assert body["repo_id"] == fields.get("repo_id", body["repo_id"])
        out.append(body)
    a, b = out[0]["repo_id"], out[1]["repo_id"]
    assert norm(out[0], a) == norm(out[1], b), out
    assert abs(out[0]["mtime"] - time.time()) < 60
    same(a, b)
    for body in out:  # the sync token works, and the library is what the sync client expects
        request = urllib.request.Request(s.url + f"/seafhttp/repo/{body['repo_id']}/permission-check/?op=upload",
                                         headers={"Seafile-Repo-Token": body["token"]})
        assert urllib.request.urlopen(request, timeout=30).status == 200
        got = call("GET", REPOS + body["repo_id"] + "/download-info/", token=token)[2]
        assert norm(got, body["repo_id"]) == norm(body, body["repo_id"]), (got, body)
    log.info("created %s through %s", {k: v if isinstance(v, str) else "UUID" for k, v in form.items()}, backend)
    return a, b


def unchanged(method, path, form=None, status=None, **kwargs):
    """Seahub must answer, with nothing changed and the same answer as without Hono."""
    before = total()
    got = call(method, path, form, **kwargs)
    assert got[1] == "seahub", (method, path, form, got)
    assert got == call(method, path, form, seahub=True, **kwargs), (path, form, got)
    assert got[0] == status, (method, path, form, got)
    assert total() == before, (method, path, form)
    log.info("denied %s %s %s -> %s", method, path.replace(s.url, ""), list(form or ()), got[0])


def user(email):
    s.api("PUT", f"/api2/accounts/{email}/", urllib.parse.urlencode({"password": s.password, "email": email}).encode(),
          raw=True, headers={"Content-Type": FORM})
    token = s.api("POST", "/api2/auth-token/", urllib.parse.urlencode(
        {"username": email, "password": s.password}).encode(), auth=False)["token"]
    return token, call("GET", "/api2/account/info/", token=token)[2]["email"]


def furnish(repo):
    """Attach a row of every kind the deletion must clean up, and some it must leave alone."""
    def ok(method, path, form):
        status, _, body = call(method, path, form, seahub=True)
        assert status < 300 and not (isinstance(body, dict) and body.get("failed")), (path, status, body)
        return body
    ok("POST", f"/api2/repos/{repo}/dir/?p=/sub", {"operation": "mkdir"})
    ok("POST", f"/api2/repos/{repo}/file/?p=/sub/a.txt", {"operation": "create"})
    # Let seafevents record these before the shares, which add readers to its records.
    wait_until("activity", lambda: db(f"SELECT COUNT(*) FROM Activity WHERE repo_id='{repo}'") == "3", timeout=30, interval=1)
    ok("POST", "/api/v2.1/share-links/", {"repo_id": repo, "path": "/sub/a.txt"})
    ok("POST", "/api/v2.1/share-links/", {"repo_id": repo, "path": "/sub/"})
    ok("POST", "/api/v2.1/upload-links/", {"repo_id": repo, "path": "/sub/"})
    ok("POST", "/api/v2.1/starred-items/", {"repo_id": repo, "path": "/"})
    items = f"/api2/repos/{repo}/dir/shared_items/?p="
    ok("PUT", items + "/", {"share_type": "user", "username": alice[1], "permission": "admin"})
    ok("PUT", items + "/", {"share_type": "group", "group_id": group, "permission": "admin"})
    ok("PUT", items + "/sub", {"share_type": "user", "username": bob[1], "permission": "rw"})
    call("GET", f"/api2/repos/{repo}/download-info/", token=alice[0])  # a sync token of another user
    db(f"""INSERT INTO custom_share_permission (repo_id, name, description, permission) VALUES ('{repo}', 'n', 'd', '{{}}');
        INSERT INTO repo_auto_delete (repo_id, days) VALUES ('{repo}', 30);
        INSERT INTO wiki_wiki (username, name, slug, repo_id, permission, created_at)
          VALUES ('{s.email}', 'w', '{repo}', '{repo}', 'private', UTC_TIMESTAMP());
        INSERT INTO share_orgfileshare (org_id, file_share_id) SELECT 1, id FROM share_fileshare WHERE repo_id='{repo}'""")


def restart(settings):
    exported = "/run/seafile-public/settings.json"
    sh("docker", "exec", name, "sh", "-c", f"printf '%s' \"$1\" >> /opt/seafile/conf/seahub_settings.py; rm {exported}; "
       "for i in 1 2 3; do /opt/seafile/seafile-server-latest/seahub.sh restart && exit; sleep 2; done; exit 1",  # stopping can be slow
       "sh", settings)
    wait_until("Seahub settings", lambda: sh("docker", "exec", name, "ls", exported), timeout=60, interval=1)
    wait_until("Seahub", lambda: call("GET", "/api2/account/info/", seahub=True)[0] == 200, timeout=60, interval=1)


logging.basicConfig(level=logging.INFO, format="%(message)s")
logging.getLogger("disposable").setLevel(logging.WARNING)
try:
    s.start()
    alice, bob, guest = (user(f"{n}@example.invalid") for n in ("alice", "bob", "guest"))
    me = call("GET", "/api2/account/info/")[2]["email"]
    tables = [line.split("\t") for line in db(
        """SELECT CONCAT(table_schema, '.', table_name), column_name FROM information_schema.columns
           WHERE column_name IN ('repo_id', 'origin_repo') AND table_schema IN ('seahub_db', 'seafile_db', 'ccnet_db')""").splitlines()]
    assert len(tables) > 30, tables
    # Django cascades through foreign keys, so there must be no other than this one.
    assert db("""SELECT table_name FROM information_schema.key_column_usage WHERE referenced_table_name IN
        ('share_fileshare', 'share_uploadlinkshare', 'share_extrasharepermission', 'share_extragroupssharepermission',
         'custom_share_permission', 'repo_auto_delete', 'wiki_wiki')""") == "share_orgfileshare"
    group = call("POST", "/api/v2.1/groups/", {"name": "Team"}, seahub=True)[2]["id"]
    call("POST", f"/api/v2.1/groups/{group}/members/", {"email": bob[1]}, seahub=True)

    # Create.
    first = create({"name": "Plain"})
    create({"name": "Plain", "desc": ""})  # names may repeat
    create({"name": "Bücher \"&' 日本 𝒳", "desc": "Zeile 1\nZeile 2 ü \\ \" 𝒳"})
    create({"name": " spaces ", "desc": "json", "passwd": "", "library_template": ""},
           headers={"Content-Type": "application/json"})
    create({"name": "Of Alice"}, token=alice[0])
    locked = create({"name": "Locked", "desc": "", "repo_id": uuid, **KEYS})
    create({"name": "Hashed ü", "repo_id": uuid, **HASHED})
    assert call("POST", REPOS, {"name": "Server side", "passwd": s.password})[:2] == (200, "hono")
    create({"name": "Template", "library_template": "none"}, backend="seahub")

    # Denied or invalid.
    for form, status in (
            ({}, 400), ({"name": ""}, 400), ({"name": "a/b"}, 400), ({"name": ".."}, 400), ({"name": "a\\b"}, 400),
            ({"name": "\U0001F600"}, 400),
            ({"name": "x", "repo_id": "zz", **KEYS}, 400), ({"name": "x", "repo_id": str(uuid.uuid4()).upper(), **KEYS}, 400),
            ({"name": "x", "repo_id": locked[0], **KEYS}, 500), ({"name": "x", "repo_id": first[0], **KEYS}, 500),
            ({"name": "x", "repo_id": str(uuid.uuid4())}, 500),
            *(({"name": "x", "repo_id": str(uuid.uuid4()), **KEYS, k: v}, code) for k, v, code in (
                ("enc_version", "3", 400), ("enc_version", "x", 400), ("enc_version", "1", 500), ("magic", "a1", 500),
                ("random_key", "", 500), ("pwd_hash_algo", "md5", 500), ("pwd_hash_algo", "", 500)))):
        unchanged("POST", REPOS, form, status)
    db(f"REPLACE INTO ccnet_db.UserRole (email, role) VALUES ('{guest[1]}', 'guest')")
    unchanged("POST", REPOS, {"name": "x"}, 403, token=guest[0])
    unchanged("POST", REPOS, {"name": "x", "repo_id": str(uuid.uuid4()), **KEYS}, 403, token=guest[0])
    db(f"UPDATE ccnet_db.UserRole SET role='unknown' WHERE email='{guest[1]}'")
    create({"name": "Unknown role"}, token=guest[0])
    assert call("PUT", "/api/v2.1/admin/web-settings/", {"ENABLE_ENCRYPTED_LIBRARY": "0"})[0] == 200
    unchanged("POST", REPOS, {"name": "x", "repo_id": str(uuid.uuid4()), **KEYS}, 403)
    create({"name": "Plain despite the override"})
    assert call("PUT", "/api/v2.1/admin/web-settings/", {"ENABLE_ENCRYPTED_LIBRARY": "1"})[0] == 200
    assert call("POST", REPOS, {"name": "x", "repo_id": str(uuid.uuid4()), **KEYS})[:2] == (200, "seahub")
    db("DELETE FROM constance_config WHERE constance_key LIKE '%ENABLE_ENCRYPTED_LIBRARY'")
    assert call("POST", REPOS, {"name": "German"}, headers={"Accept-Language": "de"})[:2] == (200, "seahub")
    assert call("POST", REPOS + "?from=web", {"name": "Web"})[:2] == (200, "hono")
    log.info("creation matches Seahub")

    # Default library.
    for option, exists in ((None, False), (first[0], True), (str(uuid.uuid4()), False)):
        db(f"DELETE FROM options_useroptions WHERE email='{me}' AND option_key='default_repo'")
        if option:
            db(f"INSERT INTO options_useroptions (email, option_key, option_val) VALUES ('{me}', 'default_repo', '{option}')")
        got, want = (call("GET", "/api2/default-repo/", seahub=flag) for flag in (False, True))
        assert got == (200, "hono", {"exists": True, "repo_id": option} if exists else {"exists": False}), got
        assert (got[0], got[2]) == (want[0], want[2]), (got, want)
    made = call("POST", "/api2/default-repo/", {})
    assert made[:2] == (200, "seahub") and made[2]["exists"], made
    assert call("GET", "/api2/default-repo/")[1:] == ("hono", made[2])
    log.info("default library matches Seahub")

    # Delete, with everything attached, next to a furnished library that must keep every row.
    keep = call("POST", REPOS, {"name": "Keep"})[2]["repo_id"]
    furnish(keep)
    kept = rows(keep)
    for path in (REPOS + "{}/", "/api/v2.1/repos/{}/"):
        twins = create({"name": "Doomed \"ü\""})
        for repo in twins:
            furnish(repo)
        same(*twins)
        assert {t for t in ("seahub_db.share_fileshare", "seahub_db.share_uploadlinkshare", "seahub_db.wiki_wiki",
                            "seahub_db.share_extrasharepermission", "seahub_db.share_extragroupssharepermission",
                            "seahub_db.custom_share_permission", "seahub_db.repo_auto_delete", "seafile_db.VirtualRepo",
                            "seafile_db.SharedRepo", "seafile_db.RepoGroup")} <= {r.split("\t")[0] for r in rows(twins[0])}
        for token, status in ((alice[0], 403), (bob[0], 403), ("0" * 40, 401)):  # a share admin, a group member, nobody
            unchanged("DELETE", path.format(twins[0]), status=status, token=token)
        db(f"UPDATE seafile_db.RepoInfo SET status=1 WHERE repo_id='{twins[0]}'")
        if "v2.1" in path:
            unchanged("DELETE", path.format(twins[0]), status=403)
        db(f"UPDATE seafile_db.RepoInfo SET status=0 WHERE repo_id='{twins[0]}'")
        got, want = (call("DELETE", path.format(repo), seahub=repo == twins[1]) for repo in twins)
        assert got == (200, "hono", "success") and want == (200, "seahub", "success"), (got, want)
        same(*twins)
        assert rows(keep) == kept, (kept, rows(keep))
        assert db("SELECT COUNT(*) FROM share_orgfileshare") == "2", "only the two links of the kept library remain"
        left = {r.split("\t")[0] for r in rows(twins[0])}
        assert "seafile_db.RepoTrash" in left and not left & {"seafile_db.Repo", "seahub_db.share_fileshare",
                                                             "seafile_db.VirtualRepo"}, left
        log.info("deleted through %s, left in %s", path, sorted(t for t in left if "_db." in t))
        assert call("DELETE", path.format(twins[0]))[:2] == ((404, "seahub") if "api2" in path else (200, "seahub"))
        assert twins[0] not in [r["id"] for r in call("GET", REPOS + "?type=mine")[2]]
    unchanged("DELETE", REPOS + str(uuid.uuid4()) + "/", status=404)
    # A shared subfolder and a wiki are the owner's too, but only Seahub deletes them.
    virtual = db(f"SELECT repo_id FROM seafile_db.VirtualRepo WHERE origin_repo='{keep}'")
    assert virtual and call("DELETE", REPOS + virtual + "/")[1] == "seahub"
    wiki = call("POST", REPOS, {"name": "Wiki"})[2]["repo_id"]
    db(f"UPDATE seafile_db.RepoInfo SET type='wiki' WHERE repo_id='{wiki}'")
    assert call("DELETE", REPOS + wiki + "/")[:2] == (200, "seahub")
    for repo in locked:
        assert call("DELETE", REPOS + repo + "/", seahub=repo == locked[1])[0] == 200
    same(*locked)
    # A client may create its library again under the same id.
    again = call("POST", REPOS, {"name": "Locked again", "repo_id": locked[0], **KEYS})
    assert again[:2] == (200, "hono") and again[2]["repo_name"] == "Locked again", again
    log.info("deletion matches Seahub")

    # Disabled and revoked accounts.
    own = call("POST", REPOS, {"name": "Bob's"}, token=bob[0])
    assert own[:2] == (200, "hono"), own
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{bob[1]}'")
    for method, path, form in (("POST", REPOS, {"name": "x"}), ("DELETE", REPOS + own[2]["repo_id"] + "/", None),
                               ("GET", "/api2/default-repo/", None)):
        unchanged(method, path, form, 403, token=bob[0])
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{bob[1]}'")
    db(f"DELETE FROM api2_token WHERE `key`='{bob[0]}'")
    unchanged("DELETE", REPOS + own[2]["repo_id"] + "/", status=401, token=bob[0])

    # The library changed but its activity could not be recorded.
    pair = create({"name": "No record"})
    db("RENAME TABLE Activity TO ActivityAway")
    try:
        before = db("SELECT COUNT(*) FROM seafile_db.Repo")
        for i, seahub in enumerate((False, True), 1):
            assert call("POST", REPOS, {"name": "Lost"}, seahub)[0] == 500
            assert int(db("SELECT COUNT(*) FROM seafile_db.Repo")) == int(before) + i
        for i, repo in enumerate(pair, 1):
            assert call("DELETE", REPOS + repo + "/", seahub=repo == pair[1])[0] == 500
            assert int(db("SELECT COUNT(*) FROM seafile_db.Repo")) == int(before) + 2 - i
    finally:
        db("RENAME TABLE ActivityAway TO Activity")
    log.info("a failed record is a 500 in both, and nothing is repeated")

    # Settings that add or change side effects.
    restart("""
LIBRARY_TEMPLATES = {'T': ['/one', '/two/three']}
ENCRYPTED_LIBRARY_VERSION = 4
ENABLE_RESET_ENCRYPTED_REPO_PASSWORD = True
ENABLED_ROLE_PERMISSIONS = {'guest': {'can_add_repo': True}, 'default': {'can_add_repo': False}}
""")
    unchanged("POST", REPOS, {"name": "x"}, 403)
    unchanged("POST", REPOS, {"name": "x"}, 403, token=guest[0])  # an unknown role is the default role
    db(f"UPDATE ccnet_db.UserRole SET role='guest' WHERE email='{guest[1]}'")
    create({"name": "Guest"}, token=guest[0])
    create({"name": "v4", "repo_id": uuid, **KEYS, "enc_version": "4", "salt": "d4" * 32}, token=guest[0])
    made = create({"name": "From template", "library_template": "T"}, token=guest[0], backend="seahub")
    assert [d["name"] for d in call("GET", REPOS + made[0] + "/dir/?p=/", token=guest[0])[2]] == ["one", "two"]
    restart("""
ENABLED_ROLE_PERMISSIONS = {}
def repo_created_callback(sender, **kwargs):
    import pathlib
    pathlib.Path('/tmp/created').open('a').write(kwargs['repo_name'] + '\\n')
""")
    create({"name": "Callback"}, backend="seahub")
    assert sh("docker", "exec", name, "cat", "/tmp/created").split() == ["Callback"] * 2
    assert call("DELETE", REPOS + made[0] + "/", token=guest[0])[:2] == (200, "hono")
    restart("""
del repo_created_callback
ENABLE_METADATA_MANAGEMENT = True
ENABLE_METADATA_FOR_NEW_LIBRARY = True
""")
    assert call("POST", REPOS, {"name": "Metadata"})[:2] == (200, "seahub")
    restart("\nENABLE_METADATA_FOR_NEW_LIBRARY = False\n")
    create({"name": "No metadata"})
    log.info("roles, templates, callback and metadata settings are respected")

    # Gunicorn stopped.
    sh("docker", "exec", name, "sh", "-c", 'kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    stopped = lambda: sh("docker", "exec", name, "sh", "-c", "pgrep -f seahub[.]wsgi >/dev/null || echo stopped") == "stopped"  # noqa: E731
    wait_until("Gunicorn stopped", stopped, timeout=25, interval=1)
    for form, path in (({"name": "Offline"}, REPOS), ({"name": "Offline", "repo_id": str(uuid.uuid4()), **KEYS}, "/api/v2.1/repos/")):
        status, backend, body = call("POST", REPOS, form)
        assert (status, backend) == (200, "hono"), body
        assert body["repo_id"] in [r["id"] for r in call("GET", REPOS + "?type=mine")[2]]
        assert call("DELETE", path + body["repo_id"] + "/") == (200, "hono", "success")
        assert db(f"SELECT GROUP_CONCAT(op_type ORDER BY id) FROM Activity WHERE repo_id='{body['repo_id']}'") == "create,delete"
    assert call("GET", "/api2/default-repo/")[:2] == (200, "hono")
    assert call("DELETE", REPOS + keep + "/", token=alice[0])[0] == 502
    assert db(f"SELECT COUNT(*) FROM seafile_db.Repo WHERE repo_id='{keep}'") == "1"
    # A creation slower than Bun's default 10 s idle limit happens once.
    before = int(db("SELECT COUNT(*) FROM seafile_db.Repo"))
    sh("docker", "exec", name, "pkill", "-STOP", "-x", "seaf-server")
    resume = threading.Timer(12, sh, ("docker", "exec", name, "pkill", "-CONT", "-x", "seaf-server"))
    resume.start()
    slow = call("POST", REPOS, {"name": "Slow"})
    resume.join()
    assert slow[:2] == (200, "hono") and int(db("SELECT COUNT(*) FROM seafile_db.Repo")) == before + 1, slow
    assert stopped()
    log.info("Gunicorn stopped, creating and deleting still work")
    log.info("ALL PASSED")
except Exception:
    log.error("\n".join(line for line in s.logs().splitlines() if "native" in line or "rror" in line or "library" in line)[-3000:])
    raise
finally:
    teardown(run)
