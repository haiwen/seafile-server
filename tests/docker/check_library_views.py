"""Compare what the web app reads and changes around a library with Seahub.

Reads are asked of Hono and of Seahub on the same library and must be equal.
Writes run through Hono on one library and through Seahub on its twin; the
answers, the trees and the rows about both must match. Denied, revoked and
forged requests must change nothing. Finally everything runs with Gunicorn
stopped.

  python3 tests/docker/check_library_views.py IMAGE

Token requests with the cookie "test=reference" are the reference, and so are
session requests with "Accept-Language: xx, en;q=0.5".
"""

import http.cookiejar
import json
import logging
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from native_server import Server, sh, teardown, wait_until  # noqa: E402
from check_fixes import multipart  # noqa: E402

log = logging.getLogger("check_library_views")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
FORM = "application/x-www-form-urlencoded"
V = "/api/v2.1/repos/{}/"


def call(method, path, body=None, who=None, seahub=False, headers=None):
    """Return (status, backend, body). `who` is a token, or a (session, CSRF token) pair like the web app's."""
    who = who or s.token
    if isinstance(who, tuple):
        head = {"Cookie": "sessionid=%s; sfcsrftoken=%s" % who, "X-CSRFToken": who[1], "Accept": "application/json, text/plain, */*",
                "Accept-Language": "xx, en;q=0.5" if seahub else "en-US,en;q=0.9", "Origin": s.url}
    else:
        head = {"Authorization": "Token " + who, **({"Cookie": "test=reference"} if seahub else {})}
    data = None
    if isinstance(body, dict) and "json" in body:
        data, head["Content-Type"] = json.dumps(body["json"]).encode(), "application/json"
    elif isinstance(body, dict) and "multipart" in body:
        data, head["Content-Type"] = multipart(body["multipart"], [])
    elif body is not None:
        data, head["Content-Type"] = urllib.parse.urlencode(body, doseq=True).encode(), FORM
    head = {k: v for k, v in {**head, **(headers or {})}.items() if v is not None}
    request = urllib.request.Request(s.url + path, data=data, method=method, headers=head)
    try:
        response = urllib.request.urlopen(request, timeout=90)
    except urllib.error.HTTPError as err:
        response = err
    raw = response.read()
    backend = "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub"
    return (response.status, backend, json.loads(raw) if "json" in response.headers.get("Content-Type", "") else raw.decode("utf-8", "replace")[:200])


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 -NB seahub_db -e "$1"', "sh", statement)


def reference(method, path, body=None, status=200, **kwargs):
    got = call(method, path, body, seahub=True, **kwargs)
    assert got[:2] == (status, "seahub"), (path, got)
    return got[2]


def differences(got, want, at=""):
    """The parts of two JSON values that differ, for a readable failure."""
    if type(got) is type(want) and isinstance(got, (dict, list)) and len(got) == len(want):
        keys = got if isinstance(got, dict) else range(len(got))
        return [d for k in keys for d in (differences(got[k], want[k], f"{at}/{k}") if not isinstance(got, dict) or k in want else [(at, k)])]
    return [] if got == want else [(at, got, want)]


def same(path, who=None, status=200, native=None, quiet=False):
    """Both backends must give one answer about the same library."""
    got, want = call("GET", path, who=who), call("GET", path, who=who, seahub=True)
    native = status == 200 if native is None else native
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub", (path, got, want)
    assert got[0] == want[0] == status, (path, got, want)
    assert got[2] == want[2], (path, *differences(got[2], want[2]))
    if isinstance(got[2], dict):
        assert list(got[2]) == list(want[2]), (path, list(got[2]), list(want[2]))
    if not quiet:
        log.info("%s %s -> %s", "parity" if native else "fallback", path, status)
    return got[2]


def new(name, token=None):
    return reference("POST", "/api2/repos/", {"name": name}, who=token)["repo_id"]


def share(repo, user=None, group=None, permission="r", path="/"):
    body = {"share_type": "user", "username": user} if user else {"share_type": "group", "group_id": group}
    done = reference("PUT", f"/api2/repos/{repo}/dir/shared_items/?p={path}", {**body, "permission": permission})
    assert done["success"], done


def upload(repo, files, parent="/"):
    link = reference("GET", f"/api2/repos/{repo}/upload-link/?p={urllib.parse.quote(parent)}")
    data, kind = multipart({"parent_dir": parent}, files)
    urllib.request.urlopen(urllib.request.Request(link, data=data, headers={"Content-Type": kind}), timeout=60).read()


def tree(repo):
    listing = s.api("GET", f"/api/v2.1/repos/{repo}/dir/?p=/&recursive=1")["dirent_list"]
    return sorted((d["parent_dir"], d["name"], d["type"], d.get("size")) for d in listing)


def rows(repo):
    """What the databases hold about a library, without its ids and times."""
    return db(f"""SELECT 'tag', name, color FROM repo_tags_repotags WHERE repo_id='{repo}' ORDER BY id;
        SELECT 'uuid', LENGTH(uuid), parent_path, filename, is_dir, repo_id_parent_path_md5=MD5(CONCAT(repo_id, parent_path))
          FROM tags_fileuuidmap WHERE repo_id='{repo}' ORDER BY parent_path, filename;
        SELECT 'filetag', t.name, m.parent_path, m.filename FROM file_tags_filetags f JOIN repo_tags_repotags t ON t.id=f.repo_tag_id
          JOIN tags_fileuuidmap m ON m.uuid=f.file_uuid_id WHERE m.repo_id='{repo}' ORDER BY f.id;
        SELECT 'days', days FROM repo_auto_delete WHERE repo_id='{repo}';
        SELECT 'limit', days FROM seafile_db.RepoHistoryLimit WHERE repo_id='{repo}';
        SELECT 'since', timestamp > 0 FROM seafile_db.RepoValidSince WHERE repo_id='{repo}';
        SELECT 'owner', owner_id FROM seafile_db.RepoOwner WHERE repo_id='{repo}';
        SELECT 'info', name, version, is_encrypted, last_modifier, status FROM seafile_db.RepoInfo WHERE repo_id='{repo}';
        SELECT 'token', email FROM seafile_db.RepoUserToken WHERE repo_id='{repo}' ORDER BY email;
        SELECT 'gone', repo_name, owner_id, org_id FROM seafile_db.RepoTrash WHERE repo_id='{repo}';
        SELECT 'trash', user, obj_type, obj_name, path, size FROM FileTrash WHERE repo_id='{repo}' ORDER BY path, obj_name, obj_id;
        SELECT 'activity', op_type, op_user, path, detail FROM Activity WHERE repo_id='{repo}' AND obj_type='repo' ORDER BY id;
        SELECT 'reader', a.op_type, u.username, u.timestamp=a.timestamp FROM UserActivity u JOIN Activity a ON a.id=u.activity_id
          WHERE a.repo_id='{repo}' AND a.obj_type='repo' ORDER BY u.id""").replace(repo, "REPO")


def commits(repo):
    status, _, body = call("GET", f"/api/v2.1/repos/{repo}/history/?per_page=200", seahub=True)
    history = body["data"] if status == 200 else []  # 403 on a locked library
    return [re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d|[0-9a-f]{40}", "", h["description"]) for h in history]


def state(repo):
    return tree(repo), rows(repo), commits(repo)


def fill(value, repo):
    for old, now in (("{}", repo), ("{dst}", partner.get(repo, "")), *subst.get(repo, {}).items()):
        value = json.loads(json.dumps(value).replace(old, now)) if value is not None else None
    return value


def norm(body):
    text = json.dumps(body, sort_keys=True)
    text = re.sub(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|\b[0-9a-f]{40}\b", "ID", text)
    text = re.sub(r'"(repo_tag_id|file_tag_id)": \d+', r'"\1": 0', text)
    text = re.sub(r"tag \d+ ", "tag ID ", text)
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00", "TIME", text)


def settle(*pairs):
    for attempt in range(30):  # seafevents writes some rows a moment later
        left, right = ([state(r) for r in side] for side in zip(*pairs))
        if left == right:
            return left
        time.sleep(1)
    raise AssertionError([(x, y) for l, r in zip(left, right) for x, y in zip(l, r) if x != y])


def twin(method, path, body=None, status=200, native=True, changed=True, who=None, headers=None):
    """Run on `a` through Hono and on `b` in Seahub, then compare the answers and what they left behind."""
    pairs = [(a, b), (partner[a], partner[b])]
    before = settle(*pairs)
    got = call(method, fill(path, a), fill(body, a), who=who, headers=headers)
    want = call(method, fill(path, b), fill(body, b), who=who, headers=headers, seahub=True)
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub", (path, fill(body, a), got, want)
    assert got[0] == want[0] == status, (path, body, got, want)
    assert norm(got[2]) == norm(want[2]), (path, body, got, want)
    for reply in (got, want):
        if isinstance(reply[2], dict) and reply[2].get("task_id"):
            finish(reply[2]["task_id"], reply is want)
    after = settle(*pairs)
    if not changed:
        # seafevents may still be filing the trash of an earlier commit. settle() compared those rows with Seahub's.
        before, after = ([(files, re.sub(r"(?m)^trash\t.*\n?", "", held), log) for files, held, log in side] for side in (before, after))
    assert (after != before) == changed, (path, body, before, after)
    log.info("%s %s %s %s -> %s", "parity" if native else "fallback", method, path, json.dumps(body, ensure_ascii=False), status)
    return got[2], want[2]


def progress(task, seahub=False):
    return call("GET", "/api/v2.1/query-copy-move-progress/?task_id=" + task, seahub=seahub)


def finish(task, seahub=False):
    """Poll like the web app. Seahub forgets a finished task once it was reported."""
    for _ in range(100):
        got = progress(task, seahub)
        assert got[:2] == (200, "seahub" if seahub else "hono"), got
        assert list(got[2]) == ["done", "total", "canceled", "failed", "successful"], got
        if got[2]["successful"] or got[2]["failed"]:
            assert progress(task)[:2] == (500, "seahub")
            return got[2]
        time.sleep(0.2)
    raise AssertionError("task did not finish")


def user(email):
    s.api("PUT", f"/api2/accounts/{email}/", urllib.parse.urlencode({"password": s.password, "email": email}).encode(),
          raw=True, headers={"Content-Type": FORM})
    token = s.api("POST", "/api2/auth-token/", urllib.parse.urlencode(
        {"username": email, "password": s.password}).encode(), auth=False)["token"]
    return token, call("GET", "/api2/account/info/", who=token)[2]["email"]


def login(email):
    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    browser.open(s.url + "/accounts/login/").read()
    csrf = next(c.value for c in jar if c.name == "sfcsrftoken")
    form = urllib.parse.urlencode({"csrfmiddlewaretoken": csrf, "login": email, "password": s.password, "next": "/"}).encode()
    browser.open(urllib.request.Request(s.url + "/accounts/login/", form, headers={"Referer": s.url + "/accounts/login/"})).read()
    cookies = {c.name: c.value for c in jar}
    return cookies["sessionid"], cookies["sfcsrftoken"]


def head(repo):
    return s.api("GET", f"/api2/repos/{repo}/")["head_commit_id"]


def configure(line):
    sh("docker", "exec", name, "sh", "-c", r"""conf=/opt/seafile/conf/seahub_settings.py
sed -i '/# harness$/d' $conf && printf '%s # harness\n' "$1" >> $conf; rm /run/seafile-public/settings.json
for i in 1 2 3; do /opt/seafile/seafile-server-latest/seahub.sh restart && exit; sleep 2; done; exit 1""", "sh", line)
    wait_until("Seahub settings", lambda: sh("docker", "exec", name, "ls", "/run/seafile-public/settings.json"), timeout=90, interval=1)
    wait_until("Seahub", lambda: call("GET", "/api2/account/info/", seahub=True)[0] == 200, timeout=90, interval=1)


def enable(setting):
    """Undo a web setting. Seahub caches it, so the row alone is not enough."""
    assert call("PUT", "/api/v2.1/admin/web-settings/", {setting: "1"})[0] == 200
    db(f"DELETE FROM constance_config WHERE constance_key LIKE '%{setting}'")


logging.basicConfig(level=logging.INFO, format="%(message)s")
logging.getLogger("disposable").setLevel(logging.WARNING)
partner, subst = {}, {}
try:
    s.start()
    alice, bob, carol, dave = (user(f"{n}@example.invalid") for n in ("alice", "bob", "carol", "dave"))
    me = call("GET", "/api2/account/info/")[2]["email"]
    admin = login(s.email)
    group = reference("POST", "/api/v2.1/groups/", {"name": "Team"}, 201)["id"]
    for member in (bob, dave):
        reference("POST", f"/api/v2.1/groups/{group}/members/", {"email": member[1]}, 201)
    a, b, da, dst_b = new("twin"), new("twin"), new("target"), new("target")
    partner.update({a: da, b: dst_b})
    for repo in (a, b):
        for path in ("/docs", "/docs/sub", "/caf%C3%A9%20x", "/empty"):
            reference("POST", f"/api2/repos/{repo}/dir/?p={path}", {"operation": "mkdir"}, 201)
        upload(repo, [("a.txt", b"a" * 10), ("é b.md", b"# hi"), ("Pic.png", b"png"), ("z.xyz", b"")])
        upload(repo, [("deep.txt", b"deep"), ("a.txt", b"other")], "/docs")
        upload(repo, [("x.txt", b"x")], "/docs/sub")
        share(repo, alice[1], permission="admin")
        share(repo, group=group)

    # Libraries as the web app loads them.
    everyone = {"owner": None, "library admin": alice[0], "group reader": bob[0], "session": admin}
    kinds = ["", "?type=mine", "?type=shared&type=mine", "?type=mine&type=shared&type=public", "?type=group", "?type=x"]
    for who in everyone.values():
        same(V.format(a), who)
        for kind in kinds:
            same("/api/v2.1/repos/" + kind, who, quiet=True)
    same("/api/v2.1/repos/?type=mine&page=1", native=False)
    same(V.format(a), carol[0], 403)
    same(V.format(uuid.uuid4()), None, 404)
    plain, secret = new("public"), reference("POST", "/api2/repos/", {"name": "Locked", "passwd": s.password})["repo_id"]
    db(f"""INSERT INTO seafile_db.InnerPubRepo (repo_id, permission) VALUES ('{plain}', 'r');
        INSERT INTO base_usermonitoredrepos (email, repo_id, timestamp) VALUES ('{me}', '{a}', UTC_TIMESTAMP()), ('{bob[1]}', '{a}', UTC_TIMESTAMP());
        INSERT INTO base_userstarredfiles (email, repo_id, path, is_dir, org_id) VALUES ('{me}', '{a}', '/', 1, -1), ('{alice[1]}', '{b}', '/', 1, -1)""")
    share(a, carol[1], permission="rw", path="/docs")
    virtual = next(r["repo_id"] for r in reference("GET", "/api/v2.1/repos/?type=shared", who=carol[0])["repos"])
    db(f"UPDATE seafile_db.RepoInfo SET status=1 WHERE repo_id='{dst_b}'")
    for who in (*everyone.values(), carol[0]):
        for kind in kinds:
            same("/api/v2.1/repos/" + kind, who, quiet=True)
        same(V.format(plain), who)
    view = same(V.format(a))
    assert view["monitored"] and view["is_admin"] and view["has_been_shared_out"], view
    assert same(V.format(a), alice[0])["is_admin"] and not same(V.format(a), bob[0])["is_admin"]
    assert same(V.format(dst_b))["status"] == "read-only"
    db(f"UPDATE seafile_db.RepoInfo SET status=0 WHERE repo_id='{dst_b}'")
    assert same(V.format(virtual), carol[0])["is_virtual"]
    assert same(V.format(secret))["lib_need_decrypt"]
    db(f"REPLACE INTO seafile_db.UserQuota (user, quota) VALUES ('{me}', 1)")
    assert same(V.format(a))["no_quota"]
    db(f"DELETE FROM seafile_db.UserQuota WHERE user='{me}'")
    log.info("library details and lists match Seahub")

    # Listings with every folder above.
    for path in ("/", "/docs/sub", "/docs/sub/", "/caf%C3%A9%20x", "docs"):
        for extra in ("with_parents=true", "with_parents=true&with_thumbnail=true", "with_parents=false", "with_parents=true&t=d", "with_parents=true&t=f"):
            same(f"/api/v2.1/repos/{a}/dir/?p={path}&{extra}", quiet=extra != "with_parents=true")
    same(f"/api/v2.1/repos/{a}/dir/?p=/docs&with_parents=true", admin)
    same(f"/api/v2.1/repos/{a}/dir/?p=/docs&with_parents=x", status=400)
    same(f"/api/v2.1/repos/{a}/dir/?p=/nowhere/x&with_parents=true", status=404)

    # Tags. Tag ids differ between the twins, so they are looked up by name.
    def tag_ids():
        for repo in (a, b):
            subst[repo] = {f"TAG{i}": t for i, t in enumerate(db(f"SELECT id FROM repo_tags_repotags WHERE repo_id='{repo}' ORDER BY id").split())}
            subst[repo].update({f"LINK{i}": t for i, t in enumerate(db(f"""SELECT f.id FROM file_tags_filetags f JOIN tags_fileuuidmap m
                ON m.uuid=f.file_uuid_id WHERE m.repo_id='{repo}' ORDER BY f.id""").split())})

    TAGS, LINKS = V + "repo-tags/", V + "file-tags/"
    same(TAGS.format(a))
    for tag in ("Red ü", "blue", "gone"):
        twin("POST", TAGS, {"multipart": {"name": tag, "color": "#FF8000"}}, 201)
    twin("POST", TAGS, {"json": {"name": "json", "color": "#000"}}, 201)
    tag_ids()
    for file, tag in (("/a.txt", "TAG0"), ("/docs/deep.txt", "TAG0"), ("/a.txt", "TAG1"), ("/é b.md", "TAG2"), ("/z.xyz", "TAG0")):
        twin("POST", LINKS, {"multipart": {"file_path": file, "repo_tag_id": tag}}, 201)
    tag_ids()
    twin("PUT", TAGS + "TAG1/", {"name": "Blau", "color": "#00F"})
    twin("DELETE", TAGS + "TAG2/")  # takes the tag off its file as well
    twin("DELETE", LINKS + "LINK4/")
    for body, status in (({"name": "Blau", "color": "x"}, 400), ({"name": "BLAU", "color": "x"}, 400), ({"name": "", "color": "x"}, 400), ({"name": "x"}, 400)):
        twin("POST", TAGS, body, status, native=False, changed=False)
    for body, status in (({"file_path": "/a.txt", "repo_tag_id": "TAG0"}, 400), ({"file_path": "/gone", "repo_tag_id": "TAG0"}, 404),
                         ({"file_path": "/a.txt", "repo_tag_id": "99999"}, 404), ({"file_path": "/a.txt"}, 400)):
        twin("POST", LINKS, body, status, native=False, changed=False)
    for who in (bob[0], carol[0]):
        twin("POST", TAGS, {"name": "x", "color": "y"}, 403, native=False, changed=False, who=who)
        twin("DELETE", TAGS + "TAG0/", None, 403, native=False, changed=False, who=who)
        twin("PUT", TAGS + "TAG0/", {"name": "x", "color": "y"}, 403, native=False, changed=False, who=who)
        twin("POST", LINKS, {"file_path": "/z.xyz", "repo_tag_id": "TAG0"}, 403, native=False, changed=False, who=who)
        twin("DELETE", LINKS + "LINK0/", None, 403, native=False, changed=False, who=who)
    twin("PUT", TAGS, {"json": {"tags": [{"name": "bulk", "color": "z"}]}}, native=False)
    reference("DELETE", f"/api2/repos/{a}/file/?p=/docs/deep.txt")
    reference("DELETE", f"/api2/repos/{b}/file/?p=/docs/deep.txt")
    for who in (None, bob[0], admin):
        for query in ("", "?include_file_count=true", "?include_file_count=false"):
            same(TAGS.format(a) + query, who)
        for i in "013":
            same(V.format(a) + f"tagged-files/{subst[a]['TAG' + i]}/", who)
        for file in ("/a.txt", "a.txt", "/docs/a.txt", "/%C3%A9%20b.md"):
            same(LINKS.format(a) + "?file_path=" + file, who, quiet=True)
    same(TAGS.format(a) + "?include_file_count=x", status=400)
    same(LINKS.format(a) + "?file_path=/gone", status=404)
    same(LINKS.format(a), status=400)
    same(TAGS.format(a), carol[0], 403)
    same(V.format(a) + f"tagged-files/{subst[b]['TAG0']}/", native=False)
    log.info("tags match Seahub")

    # The other reads.
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{dave[1]}'")
    assert len(same(V.format(a) + "related-users/")["user_list"]) == 3
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{dave[1]}'")
    file_uuid = db(f"SELECT uuid FROM tags_fileuuidmap WHERE repo_id='{a}' AND filename='a.txt' AND parent_path='/'")
    same(V.format(a) + "file/participants/?path=/a.txt")
    db(f"INSERT INTO file_participants_fileparticipant (uuid_id, username) VALUES ('{file_uuid}', '{me}'), ('{file_uuid}', '{alice[1]}')")
    assert len(same(V.format(a) + "file/participants/?path=/a.txt")["participant_list"]) == 2
    same(V.format(a) + "file/participants/?path=/gone", status=404)
    same(f"/api/v2.1/related-files/?repo_id={a}&file_path=/a.txt")
    db(f"""INSERT INTO related_files_relatedfiles (o_uuid_id, r_uuid_id) SELECT '{file_uuid}', uuid FROM tags_fileuuidmap
        WHERE repo_id='{a}' AND filename='z.xyz'""")
    same(f"/api/v2.1/related-files/?repo_id={a}&file_path=/a.txt", native=False)
    for path in ("custom-share-permissions/", "auto-delete/", "dir/detail/?path=/docs", "dir/detail/?path=caf%C3%A9%20x/",
                 "file-uploaded-bytes/?parent_dir=/&file_name=new.bin", "related-users/"):
        for who in (None, bob[0], admin):
            same(V.format(a) + path, who)
        same(V.format(a) + path, carol[0], 200 if path.startswith("file-up") else 403, native=False)
    db(f"INSERT INTO custom_share_permission (repo_id, name, description, permission) VALUES ('{a}', 'n ü', 'd', '{{\"upload\": true}}')")
    same(V.format(a) + "custom-share-permissions/")
    for path, status in (("dir/detail/", 400), ("dir/detail/?path=/", 400), ("dir/detail/?path=/a.txt", 404), ("file-uploaded-bytes/?parent_dir=/", 400),
                         ("file-uploaded-bytes/?parent_dir=/&file_name=x&file_mtime=2024-01-01T00:00:00", 400),
                         ("file-uploaded-bytes/?parent_dir=/gone&file_name=x", 404)):
        same(V.format(a) + path, status=status)
    # An interrupted upload, found by its path and modification time.
    offset = V.format(a) + "file-uploaded-bytes/?" + urllib.parse.urlencode({"parent_dir": "/docs/", "file_name": "big ü.bin"})
    link = reference("GET", f"/api2/repos/{a}/upload-link/?p=/docs")
    data, kind = multipart({"parent_dir": "/docs"}, [("big ü.bin", bytes(1 << 20))])
    urllib.request.urlopen(urllib.request.Request(link, data=data, headers={
        "Content-Type": kind, "Content-Range": "bytes 0-1048575/3145728",
        "Content-Disposition": "attachment; filename=\"" + urllib.parse.quote("big ü.bin") + "\""}), timeout=60).read()
    log.info("offset of an interrupted upload: %s", same(offset))
    same(offset + "&file_mtime=" + urllib.parse.quote("2024-01-01T02:00:00+02:00"))
    wait_until("activities", lambda: len(same("/api/v2.1/recent-added-files/", quiet=True)["recent_added_files"]) >= 10, timeout=60, interval=2)
    for query, status in (("?days=1", 200), ("?days=0", 200), ("?days=x", 400)):
        same("/api/v2.1/recent-added-files/" + query, status=status)
    same("/api/v2.1/recent-added-files/", bob[0])

    # Settings of a library.
    LIMIT, DAYS = "/api2/repos/{}/history-limit/", V + "auto-delete/"
    for days in ("30", "-1", "0", "7"):
        twin("PUT", LIMIT, {"multipart": {"keep_days": days}})
        assert same(LIMIT.format(a)) == {"keep_days": int(days)}
    for days in ("60", "0", "5"):
        twin("PUT", DAYS, {"multipart": {"auto_delete_days": days}}, who=alice[0])
        assert same(DAYS.format(a)) == {"auto_delete_days": int(days)}
    twin("PUT", DAYS, {"json": {"auto_delete_days": 9}}, native=False)
    for path, key in ((LIMIT, "keep_days"), (DAYS, "auto_delete_days")):
        for value in ("", "x", "1.5"):
            twin("PUT", path, {key: value}, 400, native=False, changed=False)
        twin("PUT", path, {key: "8"}, 403, native=False, changed=False, who=bob[0])
        twin("PUT", path, {key: "8"}, 403, native=False, changed=False, who=carol[0])
    same(LIMIT.format(a), alice[0], 403)
    twin("PUT", LIMIT, {"keep_days": "-1"})
    assert call("PUT", "/api/v2.1/admin/web-settings/", {"ENABLE_REPO_HISTORY_SETTING": "0"})[0] == 200
    twin("PUT", LIMIT, {"keep_days": "9"}, 403, native=False, changed=False)
    enable("ENABLE_REPO_HISTORY_SETTING")
    log.info("reads and settings match Seahub")

    # Creating libraries in the web app.
    def create(form, native=True, who=None):
        made = [call("POST", "/api2/repos/?from=web", {"json": form}, who=who or admin, seahub=flag) for flag in (False, True)]
        assert [m[:2] for m in made] == [(200, "hono" if native else "seahub"), (200, "seahub")], (form, made)
        blank = [{**m[2], **{k: bool(m[2][k]) for k in ("magic", "random_key", "salt", "mtime", "mtime_relative")}} for m in made]
        assert norm(blank[0]) == norm(blank[1]) and made[0][2]["token"] == "", made
        ids = [m[2]["repo_id"] for m in made]
        settle(ids)
        log.info("created %s", {k: "..." if k == "passwd" and v else v for k, v in form.items()})
        return ids

    create({"name": "Web ü", "passwd": ""})
    locked = create({"name": "Secret", "passwd": s.password})
    for repo, seahub in zip(locked, (False, True)):
        assert same(V.format(repo))["lib_need_decrypt"] is True
        path = V.format(repo) + "set-password/"
        for body, status in (({"password": "wrong"}, 400), ({"password": ""}, 400)):
            got, want = (call("POST", path, {"multipart": body}, who=admin, seahub=flag) for flag in (False, True))
            assert got == want and got[:2] == (status, "seahub"), (got, want)
        assert call("POST", path, {"multipart": {"password": s.password}}, who=carol[0])[:2] == (403, "seahub")
        assert same(V.format(repo))["lib_need_decrypt"] is True
        opened = call("POST", path, {"multipart": {"password": s.password}}, who=admin, seahub=seahub)
        assert opened == (200, "seahub" if seahub else "hono", {"success": True}), opened
        assert same(V.format(repo))["lib_need_decrypt"] is False
        upload(repo, [("inside.txt", b"secret text")])
        link = reference("GET", f"/api2/repos/{repo}/file/?p=/inside.txt")
        assert urllib.request.urlopen(link, timeout=30).read() == b"secret text"
    assert call("POST", V.format(a) + "set-password/", {"password": "x"})[:2] == (400, "seahub")
    count = db("SELECT COUNT(*) FROM seafile_db.Repo")
    for form, status in (({"name": "a/b", "passwd": s.password}, 400), ({"name": "", "passwd": ""}, 400)):
        assert call("POST", "/api2/repos/?from=web", {"json": form}, who=admin)[:2] == (status, "seahub")
    db(f"REPLACE INTO ccnet_db.UserRole (email, role) VALUES ('{dave[1]}', 'guest')")
    assert call("POST", "/api2/repos/?from=web", {"json": {"name": "x", "passwd": s.password}}, who=dave[0])[:2] == (403, "seahub")
    db(f"DELETE FROM ccnet_db.UserRole WHERE email='{dave[1]}'")
    assert call("PUT", "/api/v2.1/admin/web-settings/", {"ENABLE_ENCRYPTED_LIBRARY": "0"})[0] == 200
    assert call("POST", "/api2/repos/?from=web", {"name": "x", "passwd": s.password})[:2] == (403, "seahub")
    enable("ENABLE_ENCRYPTED_LIBRARY")
    assert db("SELECT COUNT(*) FROM seafile_db.Repo") == count
    logs = sh("docker", "exec", name, "sh", "-c", 'grep -rlF "$1" /shared/seafile/logs /opt/seafile/logs || true', "sh", s.password)
    assert not logs, logs
    log.info("web creation and unlocking match Seahub, and no log holds the password")

    # Moves and copies between libraries.
    def batch(names, dst="/", src="/", **extra):
        return {"json": {"src_repo_id": "{}", "src_parent_dir": src, "src_dirents": names, "dst_repo_id": "{dst}", "dst_parent_dir": dst, **extra}}

    def single(name, kind, operation, dst="/", src="/", **extra):
        return {"multipart": {"src_repo_id": "{}", "src_parent_dir": src, "src_dirent_name": name, "dst_repo_id": "{dst}",
                              "dst_parent_dir": dst, "operation": operation, "dirent_type": kind, **extra}}

    COPY, MOVE = ("/api/v2.1/repos/async-batch-%s-item/" % op for op in ("copy", "move"))
    TASK, STATUS = "/api/v2.1/copy-move-task/", "/api/v2.1/query-copy-move-progress/"
    done = twin("POST", COPY, batch(["a.txt", "docs"]))
    assert done[0]["task_id"], done
    twin("POST", COPY, batch(["a.txt", "docs"]))  # both names are taken
    twin("POST", COPY, batch(["é b.md"], "/docs/sub/"), who=admin)
    twin("POST", MOVE, batch(["z.xyz", "empty"], "/docs"))
    twin("POST", MOVE, batch(["x.txt"], "/docs", "/docs/sub"))
    twin("POST", TASK, single("a.txt", "file", "copy", "/docs"))
    twin("POST", TASK, single("docs", "dir", "copy", "/docs/sub"))
    twin("POST", TASK, single("Pic.png", "file", "move"))
    same_library = {"dst_repo_id": "{}"}
    twin("POST", TASK, single("a.txt", "file", "copy", **same_library))
    twin("POST", TASK, single("a (1).txt", "file", "move", "/docs", **same_library))
    for body, status in ((single("docs", "dir", "move", "/docs/sub", **same_library), 400), (single("a.txt", "file", "move", **same_library), 400),
                         (single("gone", "file", "move"), 404), (single("a.txt", "dir", "move"), 404), (single("a.txt", "file", "x"), 400),
                         (single("a.txt", "file", "copy", "/nowhere"), 404), (single("a.txt", "x", "copy"), 400)):
        twin("POST", TASK, body, status, native=False, changed=False)
    for body, status in ((batch(["a.txt"], "/nowhere"), 404), (batch(["a.txt"], "/", "/nowhere"), 404), (batch([]), 400),
                         (batch(["a.txt"], dst_repo_id=str(uuid.uuid4())), 404)):
        for path in (COPY, MOVE):
            twin("POST", path, body, status, native=False, changed=False)
    # Permissions on both ends.
    for path, body in ((COPY, batch(["a.txt"])), (MOVE, batch(["a.txt"])), (TASK, single("a.txt", "file", "copy")), (TASK, single("a.txt", "file", "move"))):
        twin("POST", path, body, 403, native=False, changed=False, who=bob[0])  # cannot write the target
        twin("POST", path, body, 403, native=False, changed=False, who=carol[0])
    for repo in (da, dst_b):
        share(repo, bob[1], permission="rw")
    twin("POST", COPY, batch(["a.txt"], "/docs"), who=bob[0])  # may read the source
    twin("POST", MOVE, batch(["a.txt"]), 403, native=False, changed=False, who=bob[0])
    twin("POST", TASK, single("a.txt", "file", "move"), 403, native=False, changed=False, who=bob[0])
    for repo in (a, b):
        share(repo, bob[1], permission="rw")
        db(f"INSERT INTO seafile_db.FolderUserPerm (repo_id, path, permission, user) SELECT '{repo}', '/docs', 'r', '{bob[1]}'")
    listed = same(f"/api/v2.1/repos/{a}/dir/?p=/", bob[0], native=None)["dirent_list"]
    log.info("folder permission of the community server: %s", {d["name"]: d["permission"] for d in listed if d["type"] == "dir"})
    db("DELETE FROM seafile_db.FolderUserPerm")
    for repo in (a, b):
        reference("DELETE", f"/api2/repos/{repo}/dir/shared_items/?p=/&share_type=user&username={bob[1]}")
    # Quota: the single dirent view asks first, the batch views leave it to the task.
    db(f"REPLACE INTO seafile_db.UserQuota (user, quota) VALUES ('{me}', 1)")
    twin("POST", TASK, single("a.txt", "file", "copy"), 443, native=False, changed=False)
    for seahub, repo in ((False, a), (True, b)):
        got = call("POST", COPY, fill(batch(["a.txt"]), repo), seahub=seahub)
        assert got[:2] == (200, "seahub" if seahub else "hono"), got
        assert finish(got[2]["task_id"], seahub)["failed"] is True
    settle((a, b), (da, dst_b))
    db(f"DELETE FROM seafile_db.UserQuota WHERE user='{me}'")
    for repo in (a, b):
        reference("POST", f"/api2/repos/{repo}/dir/?p=/x.sdoc", {"operation": "mkdir"}, 201)
    twin("POST", MOVE, batch(["x.sdoc"]), native=False)
    twin("POST", COPY, batch(["a.txt"], dst_repo_id=secret), 403, native=False, changed=False)
    db(f"UPDATE seafile_db.RepoInfo SET status=1 WHERE repo_id IN ('{da}', '{dst_b}')")
    twin("POST", COPY, batch(["a.txt"]), 403, native=False, changed=False)
    db(f"UPDATE seafile_db.RepoInfo SET status=0 WHERE repo_id IN ('{da}', '{dst_b}')")
    for body, answer in (({"json": {"task_id": str(uuid.uuid4())}}, (200, "hono")), ({"json": {}}, (400, "seahub"))):  # an unknown task counts as cancelled
        got, want = (call("DELETE", TASK, body, seahub=flag) for flag in (False, True))
        assert got[:2] == answer and want == (answer[0], "seahub", got[2]), (got, want)
    same(STATUS + "?task_id=" + str(uuid.uuid4()), status=500)
    same(STATUS, status=400)
    # A task that is still running can be cancelled.
    many, names = new("many"), [f"f{i}.txt" for i in range(900)]
    for part in range(0, 900, 300):
        upload(many, [(n, n.encode() * 50) for n in names[part:part + 300]])
    # Only Hono is asked: Seahub needs so long to name 900 files that the task is over first.
    started = call("POST", COPY, {"json": {"src_repo_id": many, "src_parent_dir": "/", "src_dirents": names,
                                           "dst_repo_id": plain, "dst_parent_dir": "/"}})
    assert started[:2] == (200, "hono"), started
    stopped = call("DELETE", TASK, {"json": {"task_id": started[2]["task_id"]}})
    assert stopped == (200, "hono", {"success": True}), stopped
    wait_until("cancelled", lambda: progress(started[2]["task_id"])[2].get("canceled"), timeout=30, interval=0.2)
    assert tree(plain) == []
    log.info("moves and copies between libraries match Seahub")

    # Trash and history. seafevents records a deletion a moment later.
    for repo in (a, b):
        for kind, path in (("file", "/a.txt"), ("dir", "/docs/sub"), ("dir", "/caf%C3%A9%20x"), ("file", "/docs/a.txt")):
            reference("DELETE", f"/api/v2.1/repos/{repo}/{kind}/?p={path}")
    # Six rows come from the moves above.
    wait_until("trash rows", lambda: db(f"SELECT COUNT(*) FROM FileTrash WHERE repo_id IN ('{a}', '{b}')") == "20", timeout=120, interval=1)
    settle((a, b))
    TRASH, TRASH2 = V + "trash/", V + "trash2/"
    bin_ = same(TRASH2.format(a))
    assert len(bin_["items"]) == 10 and {i["is_dir"] for i in bin_["items"]} == {True, False}, bin_
    for who in (bob[0], admin):
        for path in (TRASH, TRASH2, TRASH2 + "search/", V + "history/"):
            same(path.format(a), who)
    for path in (TRASH, TRASH2, TRASH2 + "search/", V + "history/"):
        same(path.format(a), carol[0], 403)
    for query in ("?page=2&per_page=2", "?page=1&per_page=3", "?page=9&per_page=100"):
        for path in (TRASH2, TRASH2 + "search/", V + "history/"):
            same(path.format(a) + query)
    now = int(time.time())
    for query in ("?q=TXT", "?q=%25", "?q=a_t", "?q=caf%C3%A9", "?suffixes=txt,.md", "?suffixes=T", f"?op_users={me}", f"?op_users={alice[1]},", "?op_users=x",
                  f"?time_from={now - 3600}&time_to={now + 60}", f"?time_from={now + 60}&time_to={now + 90}", f"?time_from={now - 60}",
                  f"?page=1&per_page=20&q=a&op_users={me}&time_from=&time_to=&suffixes=txt"):
        same(TRASH2.format(a) + "search/" + query)
    for query, status in (("?page=0", 500), ("?page=x", 200), ("?per_page=-1", 500)):
        same(TRASH2.format(a) + query, status=status, native=False)
    for query in ("?show_days=1", "?path=/docs", "?path=/docs/&show_days=7", "?show_days=0"):
        same(TRASH.format(a) + query)
    same(TRASH.format(a) + "?show_days=-1", status=400)
    same(TRASH.format(a) + "?path=/gone", status=404)
    reference("PUT", LIMIT.format(a), {"keep_days": "2"})
    same(TRASH2.format(a))
    same(TRASH2.format(a) + "search/")
    reference("PUT", LIMIT.format(a), {"keep_days": "0"})
    assert same(TRASH2.format(a))["can_search"] is False
    same(TRASH2.format(a) + "search/?q=a")
    reference("PUT", LIMIT.format(a), {"keep_days": "-1"})
    history = same(V.format(a) + "history/")["data"]
    same(V.format(a) + "history/?page=0", status=400)
    first = history[-2]["commit_id"]
    for path in ("", "?path=/", "?path=/docs", "?path=docs/"):
        same(V.format(a) + f"commits/{history[len(history) // 2]['commit_id']}/dir/{path}", bob[0])
    same(V.format(a) + f"commits/{first}/dir/?path=/gone", status=404)
    same(V.format(a) + f"commits/{'0' * 40}/dir/", status=404, native=False)
    same(V.format(a) + f"commits/{first}/dir/", carol[0], 403)
    unlocked, still_locked = locked[0], create({"name": "Still locked", "passwd": s.password})[0]
    same(V.format(unlocked) + "history/")
    same(V.format(still_locked) + "history/", status=call("GET", V.format(still_locked) + "history/", seahub=True)[0])
    log.info("trash and history match Seahub")

    # Restoring. The commit of a trash item is the one before the deletion.
    def deletions():
        for repo in (a, b):
            for path, file, commit in (r.split("\t") for r in db(f"SELECT path, obj_name, commit_id FROM FileTrash WHERE repo_id='{repo}' ORDER BY id").splitlines()):
                subst.setdefault(repo, {})["COMMIT:" + path.rstrip("/") + "/" + file] = commit
            subst[repo]["HEAD"], subst[repo]["FIRST"] = head(repo), reference("GET", f"/api/v2.1/repos/{repo}/history/?per_page=200")["data"][-6:][0]["commit_id"]

    deletions()
    REVERT = "/api2/repos/{}/%s/revert/"
    twin("PUT", REVERT % "file", {"json": {"commit_id": "COMMIT:/a.txt", "p": "/a.txt"}}, who=admin)
    twin("PUT", REVERT % "file", {"json": {"commit_id": "COMMIT:/a.txt", "p": "/a.txt"}}, changed=False)  # already the same
    twin("PUT", REVERT % "dir", {"json": {"commit_id": "COMMIT:/docs/sub", "p": "/docs/sub"}})
    for kind, path, status, who in (("file", "/docs/a.txt", 403, bob[0]),
                                    ("dir", "/gone", 404, None), ("file", "/docs", 404, None), ("dir", "/docs/a.txt", 404, None), ("file", "", 400, None)):
        twin("PUT", REVERT % kind, {"commit_id": "COMMIT:/docs/a.txt", "p": path}, status, native=False, changed=False, who=who)
    twin("PUT", REVERT % "file", {"commit_id": "0" * 40, "p": "/a.txt"}, call("PUT", (REVERT % "file").format(a), {"commit_id": "0" * 40, "p": "/a.txt"}, seahub=True)[0],
         native=False, changed=False)
    ALL = V + "trash/revert-dirents/"
    twin("POST", ALL, {"path": ["/docs/a.txt"], "commit_id": "COMMIT:/docs/a.txt"}, 403, native=False, changed=False, who=bob[0])
    result, _ = twin("POST", ALL, {"path": ["/docs/a.txt", "/gone", "/café x", "/docs/a.txt"], "commit_id": "COMMIT:/docs/a.txt"})
    assert len(result["failed"]) + len(result["success"]) == 4 and result["failed"], result
    twin("POST", ALL, {"path": [], "commit_id": "HEAD"}, 400, native=False, changed=False)
    twin("POST", ALL, {"path": ["/a.txt"], "commit_id": "0" * 40}, native=False, changed=False)
    REPO_BACK = V + "commits/FIRST/revert/"
    for who in (alice[0], bob[0], carol[0]):
        twin("POST", REPO_BACK, None, 403, native=False, changed=False, who=who)
    twin("POST", V + "commits/" + "0" * 40 + "/revert/", None, 404, native=False, changed=False)
    twin("POST", REPO_BACK, None, who=admin)
    same(V.format(a) + "history/")
    assert call("POST", V.format(still_locked) + f"commits/{head(still_locked)}/revert/")[:2] == (403, "seahub")

    # Cleaning. With days, older rows go and newer ones stay.
    for body, status, who in (({"json": {"keep_days": "x"}}, 400, None), ({"json": {"keep_days": 0}}, 403, bob[0]), ({"json": {"keep_days": 0}}, 403, carol[0])):
        twin("DELETE", TRASH, body, status, native=False, changed=False, who=who)
    for repo in (a, b):
        db(f"UPDATE FileTrash SET delete_time=delete_time - INTERVAL 5 DAY WHERE repo_id='{repo}' AND obj_type='dir'")
    twin("DELETE", TRASH, {"json": {"keep_days": 3}}, who=alice[0])
    assert 0 < int(db(f"SELECT COUNT(*) FROM FileTrash WHERE repo_id='{a}'")), "kept rows"
    same(TRASH.format(a))
    twin("DELETE", TRASH, {"json": {"keep_days": 0}}, who=admin)
    assert db(f"SELECT COUNT(*) FROM FileTrash WHERE repo_id='{a}'") == "0"
    detail = db(f"SELECT DISTINCT detail FROM Activity WHERE repo_id='{a}' AND op_type='clean-up-trash'")
    assert detail == '{"days": 3, "repo_name": "twin"}\n{"days": 0, "repo_name": "twin"}', detail
    same("/api/v2.1/activities/?page=1&per_page=5", bob[0])
    same(TRASH.format(a))
    assert call("PUT", "/api/v2.1/admin/web-settings/", {"ENABLE_USER_CLEAN_TRASH": "0"})[0] == 200
    twin("DELETE", TRASH, {"json": {"keep_days": 0}}, 403, native=False, changed=False)
    enable("ENABLE_USER_CLEAN_TRASH")
    log.info("restoring and cleaning match Seahub")

    # Deleted libraries.
    BIN = "/api/v2.1/deleted-repos/"
    assert same(BIN) == []
    pair = [new("Lost ü"), new("Lost ü")]
    for repo in pair:
        upload(repo, [("kept.txt", b"kept")])
        share(repo, alice[1])
        assert call("DELETE", f"/api/v2.1/repos/{repo}/")[0] == 200
    assert len(same(BIN)) == 2 and same(BIN, alice[0]) == []
    for body, status, who in (({"repo_id": pair[0]}, 403, alice[0]), ({"repo_id": ""}, 400, None), ({"repo_id": a}, 400, None), ({"json": {"repo_id": pair[0]}}, 400, None)):
        got, want = (call("POST", BIN, body, who=who, seahub=flag) for flag in (False, True))
        assert got == want and got[:2] == (status, "seahub"), (body, got, want)
    assert len(same(BIN)) == 2
    for repo, seahub in zip(pair, (False, True)):
        got = call("POST", BIN, {"multipart": {"repo_id": repo}}, who=admin, seahub=seahub)
        assert got == (200, "seahub" if seahub else "hono", {"success": True}), got
    left = settle(pair)[0]
    assert left[0] == [("/", "kept.txt", "file", 4)] and "recover" in left[1], left
    assert same(BIN) == []
    log.info("deleted libraries match Seahub")

    # Sessions: every new cookie write needs the CSRF token, and a revoked account gets nothing.
    tag_ids()
    deletions()
    writes = [("POST", TAGS, {"name": "evil", "color": "x"}), ("PUT", TAGS + "TAG0/", {"name": "evil", "color": "x"}), ("DELETE", TAGS + "TAG0/", None),
              ("POST", LINKS, {"file_path": "/a.txt", "repo_tag_id": "TAG1"}), ("DELETE", LINKS + "LINK0/", None),
              ("PUT", LIMIT, {"keep_days": "1"}), ("PUT", DAYS, {"auto_delete_days": "1"}), ("DELETE", TRASH, {"json": {"keep_days": 0}}),
              ("POST", ALL, {"path": "/evil", "commit_id": "HEAD"}), ("POST", REPO_BACK, None),
              ("PUT", REVERT % "file", {"json": {"commit_id": "FIRST", "p": "/a.txt"}}), ("PUT", REVERT % "dir", {"json": {"commit_id": "FIRST", "p": "/docs"}}),
              ("POST", COPY, batch(["docs"])), ("POST", MOVE, batch(["docs"])), ("POST", TASK, single("docs", "dir", "move")),
              ("DELETE", TASK, {"json": {"task_id": str(uuid.uuid4())}}), ("POST", BIN, {"repo_id": pair[0]}),
              ("POST", "/api2/repos/?from=web", {"json": {"name": "evil", "passwd": ""}}), ("POST", V + "set-password/", {"password": "x"})]
    reads = [V, TAGS, LINKS + "?file_path=/a.txt", V + "related-users/", V + "file/participants/?path=/a.txt", DAYS, V + "custom-share-permissions/", LIMIT,
             V + "dir/detail/?path=/docs", V + "dir/?p=/docs&with_parents=true", TRASH, TRASH2, TRASH2 + "search/", V + "history/", V + "commits/HEAD/dir/",
             V + "file-uploaded-bytes/?parent_dir=/&file_name=x", V + "tagged-files/TAG0/", BIN, "/api/v2.1/repos/", "/api/v2.1/recent-added-files/",
             "/api/v2.1/related-files/?repo_id={}&file_path=/a.txt", STATUS + "?task_id=" + str(uuid.uuid4())]
    other = login("alice@example.invalid")

    def refused(label, who, headers=None, codes=(401, 403), stopped=False):
        before = None if stopped else (settle((a, b), (da, dst_b)), db("SELECT COUNT(*) FROM seafile_db.Repo"))
        for method, path, body in writes + ([("GET", path, None) for path in reads] if label.startswith("account") else []):
            got = call(method, fill(path, a), fill(body, a), who=who, headers=headers)
            open_in_seahub = "file-uploaded-bytes" in path and not stopped  # it asks nobody to log in
            assert got[1] == "seahub" and got[0] in ((200,) if open_in_seahub else codes), (label, method, path, got)
        assert stopped or before == (settle((a, b), (da, dst_b)), db("SELECT COUNT(*) FROM seafile_db.Repo")), label
        log.info("refused %s", label)

    refused("no CSRF token", admin, {"X-CSRFToken": None})
    refused("wrong CSRF token", admin, {"X-CSRFToken": "a" * 32})
    refused("another session's CSRF token", (admin[0], admin[1]), {"X-CSRFToken": other[1]})
    refused("foreign Origin", admin, {"Origin": "https://evil.test"})
    refused("forged session", ("a" * 32, admin[1]))
    for repo in (a, b, da, dst_b):
        share(repo, dave[1], permission="rw")
    disabled = login("dave@example.invalid")
    assert call("GET", V.format(a), who=disabled)[:2] == (200, "hono")
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{dave[1]}'")
    refused("account disabled, session", disabled)
    refused("account disabled, token", dave[0])
    db(f"DELETE FROM ccnet_db.EmailUser WHERE email='{dave[1]}'")
    refused("account deleted, token", dave[0])
    log.info("CSRF and account verdicts match Seahub")

    # Settings that change the answers.
    configure("ENABLE_ONLYOFFICE = True; ENABLE_RESUMABLE_FILEUPLOAD = True; ENABLE_REPO_SNAPSHOT_LABEL = True; ENABLE_RESET_ENCRYPTED_REPO_PASSWORD = True")
    log.info("enable_onlyoffice: %s", same(V.format(a))["enable_onlyoffice"])
    same(V.format(a) + "history/", native=False)
    same(offset)
    assert call("POST", V.format(still_locked) + "set-password/", {"password": s.password})[1] == "seahub"
    assert call("POST", "/api2/repos/?from=web", {"name": "Kept key", "passwd": s.password})[1] == "seahub"
    configure("ENABLE_MULTIPLE_OFFICE_SUITE = True")
    same(V.format(a), native=False)
    same("/api/v2.1/repos/", native=False)
    configure("")
    same(V.format(a))

    # Gunicorn stopped.
    lost = pair[0]
    assert call("DELETE", f"/api/v2.1/repos/{lost}/")[1] == "hono"
    before = tree(a)
    sh("docker", "exec", name, "sh", "-c", 'kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    wait_until("Gunicorn stopped", lambda: sh("docker", "exec", name, "sh", "-c",
               "pgrep -f seahub[.]wsgi >/dev/null || echo stopped", check=False) == "stopped", timeout=40, interval=1)
    db("DELETE FROM related_files_relatedfiles")
    for who in (None, admin):
        for path in reads[:-1]:
            got = call("GET", fill(path, a), who=who)
            assert got[:2] == (200, "hono"), (path, got)
    refused("no CSRF token, stopped", admin, {"X-CSRFToken": None}, (502,), True)
    refused("account deleted, stopped", dave[0], None, (502,), True)
    assert tree(a) == before
    spare = call("POST", "/api2/repos/?from=web", {"json": {"name": "Offline", "passwd": s.password}}, who=admin)
    assert spare[:2] == (200, "hono"), spare
    steps = [("POST", V.format(spare[2]["repo_id"]) + "set-password/", {"password": s.password}, 200),
             ("POST", TAGS, {"name": "offline", "color": "x"}, 201), ("PUT", TAGS + "TAG0/", {"name": "renamed", "color": "x"}, 200),
             ("POST", LINKS, {"file_path": "/a.txt", "repo_tag_id": "TAG3"}, 201), ("DELETE", LINKS + "LINK0/", None, 200), ("DELETE", TAGS + "TAG0/", None, 200),
             ("PUT", LIMIT, {"keep_days": "-1"}, 200), ("PUT", DAYS, {"auto_delete_days": "3"}, 200),
             ("POST", COPY, batch(["docs"]), 200), ("POST", TASK, single("a.txt", "file", "move"), 200),
             ("PUT", REVERT % "file", {"json": {"commit_id": "HEAD", "p": "/a.txt"}}, 200),
             ("POST", ALL, {"path": ["/a.txt"], "commit_id": "HEAD"}, 200), ("POST", V + "commits/HEAD/revert/", None, 200),
             ("DELETE", TRASH, {"json": {"keep_days": 0}}, 200), ("POST", BIN, {"repo_id": lost}, 200)]
    subst[a]["HEAD"] = head(a)
    for method, path, body, status in steps:
        got = call(method, fill(path, a), fill(body, a), who=admin)
        assert got[:2] == (status, "hono"), (path, got)
        if isinstance(got[2], dict) and got[2].get("task_id"):
            for _ in range(100):
                task = progress(got[2]["task_id"])[2]
                if task["successful"]:
                    break
                time.sleep(0.2)
            else:
                raise AssertionError(task)
    assert tree(a) == before, (tree(a), before)
    assert tree(lost) == [("/", "kept.txt", "file", 4)]
    log.info("Gunicorn stopped: reads and writes passed, attacks refused; all checks passed")
except Exception:
    log.error("%s", sh("docker", "exec", name, "tail", "-n", "25", "/opt/seafile/logs/seahub.log", "/opt/seafile/logs/seafile.log", check=False))
    raise
finally:
    teardown(run)
