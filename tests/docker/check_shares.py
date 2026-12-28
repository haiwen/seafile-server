"""Compare sharing libraries and folders with users and groups in Hono with Seahub.

Each request runs through Hono on one library and through Seahub on its twin.
The answers and every row about the twins (shares, virtual libraries, admin
rows, notifications, permission audit) must match. Denied and unusual requests
must be answered by Seahub, a failed write must never report success or leave
more access than requested, and everything must work with Gunicorn stopped.

  python3 tests/docker/check_shares.py IMAGE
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

log = logging.getLogger("check_shares")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
ITEMS = "/api2/repos/{}/dir/shared_items/"
REPO = "/api/v2.1/shared-repos/{}/"
FORM = "application/x-www-form-urlencoded"
KEYS = {"enc_version": "2", "magic": "a1" * 32, "random_key": "b2" * 48}


def call(method, path, form=None, who=None, seahub=False, as_json=False, headers=None):
    """`who` is a token, or a web session as (sessionid, csrf token). Return (status, backend, body)."""
    who = who or s.token
    if isinstance(who, tuple):
        head = {"Cookie": "sessionid=%s; sfcsrftoken=%s" % who, "Accept": "application/json, text/plain, */*",
                "Accept-Language": "xx, en;q=0.5" if seahub else "en-US,en;q=0.9", "X-CSRFToken": who[1]}
        if method != "GET":
            head["Origin"] = s.url
    else:
        head = {"Authorization": "Token " + who, **({"Cookie": "test=reference"} if seahub else {})}
    data = None
    if form is not None:
        data = (json.dumps(form) if as_json else urllib.parse.urlencode(form, doseq=True)).encode()
        head["Content-Type"] = "application/json" if as_json else FORM
    head = {k: v for k, v in {**head, **(headers or {})}.items() if v is not None}
    request = urllib.request.Request(s.url + path, data=data, method=method, headers=head)
    try:
        response = urllib.request.urlopen(request, timeout=90)
    except urllib.error.HTTPError as err:
        response = err
    body = response.read()
    backend = "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub"
    return (response.status, backend,
            json.loads(body) if "json" in response.headers.get("Content-Type", "") else body.decode())


def url(path, **query):
    return path + ("?" + urllib.parse.urlencode(query) if query else "")


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 -NB seahub_db -e "$1"',
              "sh", statement)


def norm(value, repo):
    text = (value if isinstance(value, str) else json.dumps(value, sort_keys=True)).replace(repo, "REPO")
    return re.sub(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", "UUID", text)


def rows(repo):
    """Every row sharing can add, change or remove for one library."""
    return norm(db(f"""SELECT 'user', from_email, to_email, permission FROM seafile_db.SharedRepo WHERE repo_id='{repo}' ORDER BY to_email;
        SELECT 'group', user_name, group_id, permission FROM seafile_db.RepoGroup WHERE repo_id='{repo}' ORDER BY group_id;
        SELECT 'folder', v.path, o.owner_id, i.name FROM seafile_db.VirtualRepo v JOIN seafile_db.RepoOwner o ON o.repo_id=v.repo_id
          JOIN seafile_db.RepoInfo i ON i.repo_id=v.repo_id WHERE v.origin_repo='{repo}' ORDER BY v.path;
        SELECT 'folder user', v.path, s.from_email, s.to_email, s.permission FROM seafile_db.VirtualRepo v
          JOIN seafile_db.SharedRepo s ON s.repo_id=v.repo_id WHERE v.origin_repo='{repo}' ORDER BY v.path, s.to_email;
        SELECT 'folder group', v.path, s.user_name, s.group_id, s.permission FROM seafile_db.VirtualRepo v
          JOIN seafile_db.RepoGroup s ON s.repo_id=v.repo_id WHERE v.origin_repo='{repo}' ORDER BY v.path, s.group_id;
        SELECT 'admin user', share_to, permission FROM share_extrasharepermission WHERE repo_id='{repo}' ORDER BY share_to;
        SELECT 'admin group', group_id, permission FROM share_extragroupssharepermission WHERE repo_id='{repo}' ORDER BY group_id;
        SELECT 'note', to_user, msg_type, detail, seen, ABS(TIMESTAMPDIFF(SECOND, timestamp, UTC_TIMESTAMP()))<900
          FROM notifications_usernotification WHERE detail LIKE '%{repo}%' ORDER BY id;
        SELECT 'public', permission FROM seafile_db.InnerPubRepo WHERE repo_id='{repo}';
        SELECT 'audit', etype, from_user, `to`, org_id, file_path, permission FROM PermAudit WHERE repo_id='{repo}' ORDER BY eid
        """), repo)


def same():
    # seafevents writes the audit rows a moment later.
    for _ in range(40):
        left, right = rows(a), rows(b)
        if left == right:
            return left
        time.sleep(0.5)
    raise AssertionError("\n".join(set(left.splitlines()) ^ set(right.splitlines())) or (left, right))


def twin(method, path, form=None, who=None, status=200, native=True, changed=None, audited=True, as_json=False, headers=None):
    """Send to A as usual and for B to Seahub, then compare the answers and the rows."""
    before = same()
    got = call(method, path.replace("{}", a), form, who, False, as_json, headers)
    want = call(method, path.replace("{}", b), form, who, True, as_json, headers)
    where = (method, path, form, got, want)
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub", where
    assert got[0] == want[0] == status, where
    assert norm(got[2], a) == norm(want[2], b), where
    if changed is None:
        changed = method != "GET" and status == 200
    if changed and audited and method != "GET":
        wait_until("audit", lambda: min(rows(r).count("audit\t") for r in (a, b)) > before.count("audit\t"), timeout=20, interval=0.3)
    after = same()
    assert (after != before) == changed, (where, before, after)
    log.info("%s %s %s %s -> %s", "parity" if native else "fallback", method, path[:110], json.dumps(form, ensure_ascii=False), status)
    return got[2]


def refused(method, path, form=None, status=403, **options):
    return twin(method, path, form, status=status, native=False, changed=False, **options)


def login(email):
    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    browser.open(s.url + "/accounts/login/").read()
    csrf = next(c.value for c in jar if c.name == "sfcsrftoken")
    form = urllib.parse.urlencode({"csrfmiddlewaretoken": csrf, "login": email, "password": s.password, "next": "/"}).encode()
    browser.open(urllib.request.Request(s.url + "/accounts/login/", form, headers={"Referer": s.url + "/accounts/login/"})).read()
    found = {c.name: c.value for c in jar}
    return found["sessionid"], found["sfcsrftoken"]


def user(nick):
    email = nick + "@example.invalid"
    s.api("PUT", f"/api2/accounts/{email}/", urllib.parse.urlencode({"password": s.password, "email": email}).encode(),
          raw=True, headers={"Content-Type": FORM})
    token = s.api("POST", "/api2/auth-token/", urllib.parse.urlencode(
        {"username": email, "password": s.password}).encode(), auth=False)["token"]
    return token, call("GET", "/api2/account/info/", who=token)[2]["email"]


def restart(settings):
    exported = "/run/seafile-public/settings.json"
    sh("docker", "exec", name, "sh", "-c", f"printf '%s' \"$1\" >> /opt/seafile/conf/seahub_settings.py; rm {exported}; "
       "for i in 1 2 3; do /opt/seafile/seafile-server-latest/seahub.sh restart && exit; sleep 2; done; exit 1", "sh", settings)
    wait_until("Seahub settings", lambda: sh("docker", "exec", name, "ls", exported), timeout=60, interval=1)
    wait_until("Seahub", lambda: call("GET", "/api2/account/info/", seahub=True)[0] == 200, timeout=60, interval=1)


def clear():
    """Forget all shares of the twins."""
    for repo in (a, b):
        db(f"""DELETE FROM seafile_db.SharedRepo WHERE repo_id='{repo}' OR repo_id IN (SELECT repo_id FROM seafile_db.VirtualRepo WHERE origin_repo='{repo}');
            DELETE FROM seafile_db.RepoGroup WHERE repo_id='{repo}' OR repo_id IN (SELECT repo_id FROM seafile_db.VirtualRepo WHERE origin_repo='{repo}');
            DELETE FROM share_extrasharepermission WHERE repo_id='{repo}'; DELETE FROM share_extragroupssharepermission WHERE repo_id='{repo}'""")


def put(kind, targets, permission=None, path="/", **options):
    form = {"share_type": kind, "username" if kind == "user" else "group_id": targets, **({} if permission is None else {"permission": permission})}
    return twin("PUT", url(ITEMS, p=path), form, **options)


def one(method, target, permission=None, path="/", **options):
    """Update or remove one share; users are strings and groups are numbers."""
    query = {"share_type": "group", "group_id": target} if isinstance(target, int) else {"share_type": "user", "username": target}
    return twin(method, url(ITEMS, p=path, **query), {"permission": permission} if permission else None, **options)


logging.basicConfig(level=logging.INFO, format="%(message)s")
logging.getLogger("disposable").setLevel(logging.WARNING)
try:
    s.start()
    alice, bob, carol, dave, guest = (user(n) for n in ("alice", "bob", "carol", "dave", "guest"))
    me = call("GET", "/api2/account/info/")[2]["email"]
    web, alice_web = login(s.email), login("alice@example.invalid")
    db(f"""UPDATE profile_profile SET nickname=' Änne \\"Q\\" ' WHERE user='{carol[1]}'""")
    sh("docker", "exec", s.name + "-redis", "redis-cli", "FLUSHALL")  # Seahub caches names

    def group(title, owner, *members):
        gid = call("POST", "/api/v2.1/groups/", {"name": title}, owner, True)[2]["id"]
        for member in members:
            assert call("POST", f"/api/v2.1/groups/{gid}/members/", {"email": member[1]}, owner, True)[0] in (200, 201)
        return gid

    team = group("Team ü", s.token, bob, carol)
    other = group("Other", alice[0], bob)
    staffed, plain = group("Department", s.token, dave), group("Branch", alice[0], (s.token, me))
    db(f"UPDATE ccnet_db.`Group` SET parent_group_id=-1 WHERE group_id IN ({staffed}, {plain}); "
       f"INSERT INTO ccnet_db.GroupStructure (group_id, path) VALUES ({staffed}, '{staffed}'), ({plain}, '{plain}')")
    a, b = (call("POST", "/api2/repos/", {"name": "Twin ü"})[2]["repo_id"] for _ in range(2))
    for repo in (a, b):
        for folder in ("/docs", "/docs/sub", "/é x"):
            assert call("POST", url(f"/api2/repos/{repo}/dir/", p=folder), {"operation": "mkdir"})[0] == 201
    wait_until("activity", lambda: db("SELECT COUNT(*) FROM Activity") >= "8", timeout=30, interval=1)

    # The permission audit is off by default. The monitor restarts seafevents.
    sh("docker", "exec", name, "sh", "-c",
       "printf '\\n[Audit]\\nenabled = true\\n' >> /opt/seafile/conf/seafevents.conf && pkill -f seafevents[.]main")

    def recorded():
        call("POST", url(ITEMS.replace("{}", c), share_type="user", username=bob[1]), {"permission": "r"}, seahub=True)
        return db("SELECT COUNT(*) FROM PermAudit") != "0"

    c = call("POST", "/api2/repos/", {"name": "Spare"})[2]["repo_id"]
    wait_until("permission audit", recorded, timeout=120, interval=2)

    # Libraries with users, as owner over a token and a web session.
    twin("GET", ITEMS)
    result = put("user", [alice[1], "nobody@example.invalid", bob[1]], "admin")
    assert len(result["success"]) == 2 and result["success"][0]["is_admin"] and len(result["failed"]) == 1, result
    result = put("user", [bob[1], carol[1]], "r", who=web)
    assert "bob" in result["failed"][0]["error_msg"] and len(result["success"]) == 1, result
    result = put("user", [carol[1]], who=web, changed=False)
    assert "Änne" in result["failed"][0]["error_msg"], result
    put("user", [dave[1]])  # the default permission
    for query in ({}, {"share_type": "user"}, {"share_type": "group"}, {"share_type": "user, group"}, {"p": "/docs"}):
        for who in (s.token, web, alice[0], carol[0]):
            twin("GET", url(ITEMS, **query), who=who)
    one("POST", dave[1], "rw")
    one("POST", bob[1], "r")  # no longer an admin
    assert db(f"SELECT COUNT(*) FROM share_extrasharepermission WHERE share_to='{bob[1]}'") == "0"
    one("POST", carol[1], "admin", who=web)
    one("POST", carol[1], "admin", who=web)
    twin("POST", url(ITEMS, p="/", share_type="user", username=dave[1]), {"permission": "r"}, who=web, as_json=True)
    # A library admin shares like the owner; others do not.
    twin("PUT", ITEMS, {"share_type": "group", "group_id": other, "permission": "r"}, who=alice[0])
    one("POST", dave[1], "rw", who=alice_web)
    for who in (bob[0], dave[0], guest[0]):
        refused("PUT", ITEMS, {"share_type": "user", "username": guest[1]}, who=who)
        refused("POST", url(ITEMS, share_type="user", username=bob[1]), {"permission": "rw"}, who=who)
        refused("DELETE", url(ITEMS, share_type="user", username=carol[1]), who=who)
    refused("GET", ITEMS, who=guest[0])
    one("DELETE", dave[1], who=alice[0])
    one("DELETE", carol[1])
    twin("GET", ITEMS)
    log.info("users match Seahub")

    # Groups. Bob is staff of a group that administers the library.
    result = put("group", [team, other, 99999, staffed, plain], "admin")
    assert [g["group_info"]["id"] for g in result["success"]] == [team, staffed] and len(result["failed"]) == 3, result
    put("group", [team], "r", changed=False)
    twin("GET", ITEMS, who=web)
    db(f"UPDATE ccnet_db.GroupUser SET is_staff=1 WHERE group_id={staffed} AND user_name='{dave[1]}'")
    put("user", [dave[1]], "r", who=dave[0])  # dave, as group staff, shares with dave
    db(f"UPDATE ccnet_db.GroupUser SET is_staff=0 WHERE group_id={staffed} AND user_name='{dave[1]}'")
    refused("PUT", ITEMS, {"share_type": "user", "username": guest[1]}, who=dave[0])
    one("POST", team, "r")
    one("POST", team, "admin", who=web)
    one("POST", other, "rw")
    one("DELETE", staffed)
    one("DELETE", team, who=alice[0])
    log.info("groups match Seahub")

    # Folders. Each first share creates a virtual library; admin means rw here.
    result = put("user", [bob[1], dave[1]], "admin", "/docs")
    assert result["virtual_repo_id"], result
    again = put("user", [carol[1]], "r", "/docs", who=web)
    assert again["virtual_repo_id"] == result["virtual_repo_id"]
    put("group", [team], "rw", "/docs")
    put("group", [team], "r", "/é x")
    put("user", [carol[1]], "rw", "/docs/sub")
    for path in ("/docs", "/é x", "/docs/sub", "/"):
        twin("GET", url(ITEMS, p=path))
    one("POST", bob[1], "r", "/docs")
    one("POST", team, "r", "/docs", who=web)
    twin("POST", url(ITEMS, p="/docs", share_type="group", group_id=team), {"permission": "rw"}, who=web, as_json=True)
    log.info("folders match Seahub")

    # Lists of what was shared, compared for the whole account.
    def listed(path, who=None, native=True):
        got, want = call("GET", path, who=who), call("GET", path, who=who, seahub=True)
        assert got[1:2] == ("hono" if native else "seahub",) and (got[0], got[2]) == (want[0], want[2]), (path, got, want)
        log.info("%s %s: %d", "parity" if native else "fallback", path, len(got[2]))
        return got[2]

    db(f"""INSERT INTO custom_share_permission (repo_id, name, description, permission) VALUES ('{a}', 'Mine', 'd', '{{}}');
        INSERT INTO seafile_db.InnerPubRepo (repo_id, permission) VALUES ('{a}', 'r'), ('{b}', 'rw')""")
    custom = "custom-" + db("SELECT MAX(id) FROM custom_share_permission")
    db(f"UPDATE seafile_db.SharedRepo SET permission='{custom}' WHERE repo_id='{a}' AND to_email='{dave[1]}'")
    db(f"UPDATE seafile_db.SharedRepo SET permission='custom-999' WHERE repo_id='{b}' AND to_email='{dave[1]}'")
    for who in (s.token, web, alice[0]):
        shares, folders = listed("/api/v2.1/shared-repos/", who), listed("/api/v2.1/shared-folders/", who)
        groups = listed("/api/v2.1/shareable-groups/", who)
        for repo in (a, b):
            for only in ("", "&share_to=user", "&share_to=group", "&share_to="):
                listed(f"/api/v2.1/repo-folder-share-info/?repo_id={repo}{only}", who)
    assert not shares and not folders and {g["name"] for g in groups} == {"Other", "Branch"}
    shares = listed("/api/v2.1/shared-repos/")
    assert {x["share_type"] for x in shares} == {"personal", "group", "public"} and "Mine" in [x["share_permission_name"] for x in shares]
    assert any(x["is_admin"] for x in shares if x["share_type"] == "personal") and len(listed("/api/v2.1/shared-folders/")) == 12
    listed(f"/api2/repos/{a}/dir/shared_items/")
    db(f"DELETE FROM seafile_db.InnerPubRepo; DELETE FROM custom_share_permission; "
       f"UPDATE seafile_db.SharedRepo SET permission='r' WHERE to_email='{dave[1]}' AND repo_id IN ('{a}', '{b}')")
    refused("GET", "/api/v2.1/repo-folder-share-info/?repo_id={}", who=bob[0])
    refused("GET", "/api/v2.1/repo-folder-share-info/?repo_id={}&share_to=x", status=400)
    log.info("lists match Seahub")

    # The owner's own page, which notifies nobody.
    twin("PUT", REPO, {"share_type": "personal", "user": dave[1], "permission": "admin"}, who=web, as_json=True)
    twin("PUT", REPO, {"share_type": "personal", "user": dave[1], "permission": "rw"})
    twin("PUT", REPO, {"share_type": "group", "group_id": other, "permission": "admin"}, who=web, as_json=True)
    twin("DELETE", url(REPO, share_type="group", group_id=other), who=web)
    twin("DELETE", url(REPO, share_type="personal", user=alice[1]))
    assert db(f"SELECT COUNT(*) FROM share_extrasharepermission WHERE share_to='{alice[1]}'") == "0"
    # Admin rows that older versions left behind grant nothing, and sharing again drops them.
    for repo in (a, b):
        db(f"INSERT INTO share_extrasharepermission (repo_id, share_to, permission) VALUES ('{repo}', '{alice[1]}', 'admin')")
        db(f"INSERT INTO share_extragroupssharepermission (repo_id, group_id, permission) VALUES ('{repo}', {other}, 'admin'), ('{repo}', {team}, 'admin')")
    for path in ("/api/v2.1/repo-folder-share-info/?repo_id={}", "/api/v2.1/repos/{}/share-links/"):
        refused("GET", path, who=alice[0])
    refused("DELETE", url(REPO, share_type="personal", user=dave[1]), who=alice[0])
    put("user", [alice[1]], "r", native=False)
    put("group", [team], "r", native=False)
    assert db(f"SELECT COUNT(*) FROM share_extrasharepermission WHERE share_to='{alice[1]}'") == "0"
    assert db(f"SELECT COUNT(*) FROM share_extragroupssharepermission WHERE group_id={team}") == "0"
    one("POST", alice[1], "admin")
    refused("PUT", REPO, {"share_type": "personal", "user": bob[1], "permission": "r"}, who=alice[0])
    refused("DELETE", url(REPO, share_type="nobody", user=bob[1]), status=400)
    refused("PUT", REPO, {"share_type": "personal", "user": bob[1], "permission": "x"}, status=400)
    refused("PUT", REPO, {"share_type": "group", "group_id": 99999, "permission": "r"}, status=404)
    twin("PUT", REPO, {"share_type": "public", "permission": "r"}, native=False)
    twin("DELETE", REPO + "?share_type=public", native=False)

    # Leaving a share of a library and of a folder.
    LEAVE = "/api2/beshared-repos/{}/"
    refused("DELETE", url(LEAVE, share_type="personal", **{"from": "bad"}), status=400, who=dave[0])
    twin("DELETE", url(LEAVE, share_type="personal", **{"from": bob[1]}), who=dave[0], native=False)  # not the sharer: only an audit row
    twin("DELETE", url(LEAVE, share_type="personal", **{"from": me}), who=dave[0])
    twin("DELETE", url(LEAVE, share_type="personal", **{"from": me}), who=alice_web)  # with an admin row
    virtual = [db(f"SELECT repo_id FROM seafile_db.VirtualRepo WHERE origin_repo='{r}' AND path='/docs'") for r in (a, b)]
    for repo, seahub in zip(virtual, (False, True)):
        gone = call("DELETE", url(LEAVE.replace("{}", repo), share_type="personal", **{"from": me}), who=carol[0], seahub=seahub)
        assert gone == (200, "seahub" if seahub else "hono", {"success": True}), gone
    wait_until("audit", lambda: f"audit\tdelete-repo-perm\t{carol[1]}\t{carol[1]}\t-1\t/docs\tr" in same(), timeout=20, interval=0.3)
    one("DELETE", team, path="/docs")
    one("DELETE", bob[1], path="/docs", who=web)
    log.info("the owner's page and leaving match Seahub")

    # Folders whose names differ only in case or accents are different folders.
    clear()
    twins = ("/Case", "/case", "/cäse")
    for repo in (a, b):
        for folder in twins:
            assert call("POST", url(f"/api2/repos/{repo}/dir/", p=folder), {"operation": "mkdir"})[0] == 201
    found = [put("user", [bob[1]], "r", folder)["virtual_repo_id"] for folder in twins]
    put("user", [carol[1]], "r", "/case")
    put("group", [team], "r", "/case")
    one("POST", bob[1], "rw", "/case")
    one("POST", team, "rw", "/case")
    ids = db(f"SELECT DISTINCT repo_id FROM seafile_db.VirtualRepo WHERE origin_repo='{a}' AND path IN ('/Case', '/case', '/cäse')").split()
    assert len(found) == 3 and len(ids) == 3, (found, ids)
    assert db(f"SELECT v.path, s.permission FROM seafile_db.SharedRepo s JOIN seafile_db.VirtualRepo v ON v.repo_id=s.repo_id "
              f"WHERE v.origin_repo='{a}' AND s.to_email='{bob[1]}' ORDER BY v.path").splitlines() == ["/Case\tr", "/case\trw", "/cäse\tr"]
    one("DELETE", bob[1], path="/case")
    one("DELETE", team, path="/case")
    assert len(twin("GET", url(ITEMS, p="/Case"))) == 1 and len(twin("GET", url(ITEMS, p="/case"))) == 1
    log.info("similar folder names stay apart")

    # Denied, invalid or unusual.
    clear()
    put("user", [alice[1]], "admin")
    put("user", [bob[1]], "rw")
    for targets, permission, options in (
            ([me], "r", {"status": 400}), ([bob[1]], "x", {"status": 400}), ([bob[1]], "", {"status": 400}), ([bob[1]], custom, {"status": 400}),
            (["bad"], "r", {}), ([bob[1], "a b@c.de"], "r", {}), ([], "r", {})):
        put("user", targets, permission, native=False, changed=False, **options)
    result = put("user", [carol[1], me], "r", native=False, changed=True, status=400)  # Seahub shares, then refuses the owner
    put("user", [dave[1], dave[1]], "r", native=False)
    put("user", [guest[1]], "r", path="/docs/", native=False)
    put("group", ["x", team], "r", native=False)
    refused("PUT", url(ITEMS, p="/none"), {"share_type": "user", "username": bob[1]}, status=404)
    refused("PUT", ITEMS, {"share_type": "all", "username": bob[1]}, status=400)
    refused("POST", url(ITEMS, share_type="user", username="nobody@example.invalid"), {"permission": "r"}, status=400)
    refused("POST", url(ITEMS, share_type="group", group_id=99999), {"permission": "r"}, status=404)
    refused("GET", url(ITEMS, p="/none"), status=404)
    twin("POST", url(ITEMS, share_type="group", group_id=other), {"permission": "r"}, native=False)  # not shared: only an audit row
    one("DELETE", guest[1], native=False, audited=False)  # not shared: only a notification
    missing = "/api2/repos/%s/dir/shared_items/" % uuid.uuid4()
    refused("GET", missing, status=404)
    db(f"REPLACE INTO ccnet_db.UserRole (email, role) VALUES ('{alice[1]}', 'guest')")
    refused("PUT", ITEMS, {"share_type": "user", "username": guest[1]}, who=alice[0])
    refused("DELETE", url(ITEMS, share_type="user", username=bob[1]), who=alice[0])
    twin("GET", ITEMS, who=alice[0])  # reading needs no role
    db(f"DELETE FROM ccnet_db.UserRole WHERE email='{alice[1]}'")
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email IN ('{alice[1]}', '{guest[1]}')")
    for method, path, form in (("GET", ITEMS, None), ("PUT", ITEMS, {"share_type": "user", "username": guest[1]}),
                               ("DELETE", url(ITEMS, share_type="user", username=bob[1]), None), ("GET", "/api/v2.1/shared-repos/", None),
                               ("DELETE", url(LEAVE, share_type="personal", **{"from": me}), None), ("GET", "/api/v2.1/shareable-groups/", None)):
        for who in (alice[0], alice_web):
            refused(method, path, form, who=who)
    one("POST", bob[1], "r")
    one("DELETE", guest[1], path="/docs")  # an inactive user keeps or loses shares like anyone
    put("user", [guest[1]], "rw", path="/docs/sub")
    db("UPDATE ccnet_db.EmailUser SET is_active=1")
    # Read-only libraries, deleted groups, department libraries, encrypted folders and libraries of a folder.
    db(f"UPDATE seafile_db.RepoInfo SET status=1 WHERE repo_id IN ('{a}','{b}')")
    one("POST", bob[1], "rw")
    db("DELETE FROM seafile_db.VirtualRepo WHERE path='/é x'")
    result = put("user", [bob[1]], "r", "/é x", native=False, changed=False)
    assert result["failed"], result
    db(f"UPDATE seafile_db.RepoInfo SET status=0 WHERE repo_id IN ('{a}','{b}')")
    db(f"INSERT INTO seafile_db.RepoGroup (repo_id, group_id, user_name, permission) VALUES ('{a}', 77777, '{me}', 'r'), ('{b}', 77777, '{me}', 'r')")
    twin("GET", ITEMS, native=False, changed=True)  # Seahub removes it
    db(f"UPDATE seafile_db.RepoOwner SET owner_id='{staffed}@seafile_group' WHERE repo_id IN ('{a}','{b}')")
    twin("GET", ITEMS, who=alice[0])
    db(f"UPDATE seafile_db.RepoOwner SET owner_id='{me}' WHERE repo_id IN ('{a}','{b}')")
    shared = db(f"SELECT repo_id FROM seafile_db.VirtualRepo WHERE origin_repo='{a}' LIMIT 1")
    assert call("GET", ITEMS.replace("{}", shared))[:2] == (200, "seahub")
    plain_twins, a, b = (a, b), *(call("POST", "/api2/repos/", {"name": "Locked", "repo_id": str(uuid.uuid4()), **KEYS})[2]["repo_id"] for _ in range(2))
    put("user", [bob[1]], "admin")
    put("group", [team], "r", who=web)
    refused("PUT", url(ITEMS, p="/x"), {"share_type": "user", "username": bob[1]}, status=404)
    a, b = plain_twins
    # CSRF. Hono refuses nothing itself.
    for headers in ({"X-CSRFToken": None}, {"X-CSRFToken": "a" * 32}, {"Origin": "https://evil.test"}):
        refused("PUT", ITEMS, {"share_type": "user", "username": dave[1]}, who=web, headers=headers)
        refused("DELETE", url(ITEMS, share_type="user", username=bob[1]), who=web, headers=headers)
        refused("DELETE", url(REPO, share_type="personal", user=bob[1]), who=web, headers=headers)
        refused("DELETE", url(LEAVE, share_type="personal", **{"from": me}), who=alice_web, headers=headers)
    log.info("denials match Seahub")

    # Failures. A trigger makes one database write of seaf-server fail.
    def failing(event, table, condition):
        db(f"DELIMITER //\nCREATE TRIGGER seafile_db.harness BEFORE {event} ON seafile_db.{table} FOR EACH ROW "
           f"BEGIN IF {condition} THEN SIGNAL SQLSTATE '45000'; END IF; END//")

    def own(table):
        return db(f"SELECT permission FROM {table} WHERE repo_id='{a}' AND " +
                  (f"share_to='{carol[1]}'" if "extra" in table else f"to_email='{carol[1]}'"))

    clear()
    failing("INSERT", "SharedRepo", f"NEW.to_email='{dave[1]}'")
    put_carol = {"share_type": "user", "username": [dave[1], carol[1]], "permission": "admin"}
    result = call("PUT", ITEMS.replace("{}", a), put_carol)
    assert result[:2] == (200, "hono") and result[2]["failed"] == [{"email": dave[1], "error_msg": "Internal Server Error"}], result
    assert [x["user_info"]["name"] for x in result[2]["success"]] == [carol[1]]
    assert db(f"SELECT COUNT(*) FROM share_extrasharepermission WHERE share_to='{dave[1]}' AND repo_id='{a}'") == "0"
    db("DROP TRIGGER seafile_db.harness")
    failing("UPDATE", "SharedRepo", "TRUE")
    notes = db("SELECT COUNT(*) FROM notifications_usernotification")
    result = call("POST", url(ITEMS.replace("{}", a), share_type="user", username=carol[1]), {"permission": "r"})
    assert result[0] == 500 and own("seafile_db.SharedRepo") == "rw" and own("share_extrasharepermission") == "", result
    assert db("SELECT COUNT(*) FROM notifications_usernotification") == notes
    db("DROP TRIGGER seafile_db.harness")
    call("POST", url(ITEMS.replace("{}", a), share_type="user", username=carol[1]), {"permission": "admin"})
    failing("DELETE", "SharedRepo", "TRUE")
    result = call("DELETE", url(ITEMS.replace("{}", a), share_type="user", username=carol[1]))
    assert result[0] == 500 and own("seafile_db.SharedRepo") == "rw" and own("share_extrasharepermission") == "", result
    db("DROP TRIGGER seafile_db.harness")
    call("POST", url(ITEMS.replace("{}", a), share_type="user", username=carol[1]), {"permission": "r"})
    db("RENAME TABLE notifications_usernotification TO notes_away")
    result = call("POST", url(ITEMS.replace("{}", a), share_type="user", username=carol[1]), {"permission": "admin"})
    db("RENAME TABLE notes_away TO notifications_usernotification")
    assert result[0] == 500 and own("seafile_db.SharedRepo") == "rw" and own("share_extrasharepermission") == "", result
    log.info("failures are reported and never leave more access than requested")

    # A sync client loses a withdrawn share at once.
    def sync(token):
        request = urllib.request.Request(s.url + f"/seafhttp/repo/{a}/commit/{head}", headers={"Seafile-Repo-Token": token})
        try:
            return urllib.request.urlopen(request, timeout=30).status
        except urllib.error.HTTPError as err:
            return err.code

    head = db(f"SELECT commit_id FROM seafile_db.Branch WHERE name='master' AND repo_id='{a}'")
    token = call("GET", f"/api2/repos/{a}/download-info/", who=carol[0])[2]["token"]
    assert sync(token) == 200
    assert call("DELETE", url(ITEMS.replace("{}", a), share_type="user", username=carol[1]))[:2] == (200, "hono")
    seen = sync(token), call("GET", f"/api2/repos/{a}/dir/?p=/", who=carol[0])[:2]
    assert seen[0] == 403 and seen[1][0] == 403, seen
    log.info("withdrawn shares stop syncing at once")

    # Settings, in the web interface and in the file.
    wait_until("audit", lambda: "delete-repo-perm" in rows(a).splitlines()[-1], timeout=20, interval=0.3)
    db("DELETE FROM notifications_usernotification; DELETE FROM PermAudit")
    clear()
    assert call("PUT", "/api/v2.1/admin/web-settings/", {"ENABLE_SHARE_TO_ALL_GROUPS": "1"})[0] == 200
    listed("/api/v2.1/shareable-groups/", native=False)
    put("group", [other], "r", native=False)
    put("user", [bob[1]], "r")
    db("DELETE FROM constance_config WHERE constance_key LIKE '%ENABLE_SHARE_TO_ALL_GROUPS'")
    sh("docker", "exec", s.name + "-redis", "redis-cli", "FLUSHALL")
    restart("""
ENABLE_SHARE_TO_DEPARTMENT = False
ENABLED_ROLE_PERMISSIONS = {'guest': {'can_share_repo': True}, 'default': {'can_share_repo': False}}
""")
    clear()
    assert "Department" not in [g["name"] for g in listed("/api/v2.1/shareable-groups/")]
    refused("PUT", ITEMS, {"share_type": "user", "username": bob[1]})
    db(f"REPLACE INTO ccnet_db.UserRole (email, role) VALUES ('{me}', 'guest')")
    result = put("group", [staffed, team], "r")
    assert result["failed"] == [{"group_name": "Department", "error_msg": "Permission denied."}], result
    restart("\nENABLE_SHARE_TO_ALL_GROUPS = True\nENABLED_ROLE_PERMISSIONS = {}\n")
    db("DELETE FROM ccnet_db.UserRole")
    listed("/api/v2.1/shareable-groups/", native=False)
    put("group", [other], "r")
    restart("\nCLOUD_MODE = True\n")
    put("user", [dave[1]], "r", native=False)
    restart("\nCLOUD_MODE = False\nENABLE_SHARE_TO_ALL_GROUPS = False\n")
    log.info("settings are respected")

    # Gunicorn stopped.
    clear()
    sh("docker", "exec", name, "sh", "-c", 'kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    stopped = lambda: sh("docker", "exec", name, "sh", "-c", "pgrep -f seahub[.]wsgi >/dev/null || echo stopped") == "stopped"  # noqa: E731
    wait_until("Gunicorn stopped", stopped, timeout=25, interval=1)

    def alone(method, path, form=None, who=None, **options):
        result = call(method, path.replace("{}", a), form, who, **options)
        assert result[:2] == (200, "hono"), (method, path, result)
        return result[2]

    for who in (s.token, web):
        assert len(alone("PUT", ITEMS, {"share_type": "user", "username": [alice[1], bob[1]], "permission": "admin"}, who)["success"]) == 2
        assert len(alone("PUT", url(ITEMS, p="/docs"), {"share_type": "group", "group_id": [team, other]}, who)["success"]) == 1
        assert len(alone("GET", ITEMS, who=who)) == 2 and len(alone("GET", "/api/v2.1/shared-folders/", who=who)) >= 1
        alone("POST", url(ITEMS, share_type="user", username=bob[1]), {"permission": "r"}, who)
        assert [x["is_admin"] for x in sorted(alone("GET", ITEMS, who=who), key=lambda x: x["user_info"]["nickname"])] == [True, False]
        alone("PUT", REPO, {"share_type": "personal", "user": bob[1], "permission": "rw"}, who, as_json=True)
        alone("DELETE", url(LEAVE, share_type="personal", **{"from": me}), who=alice[0])
        alone("DELETE", url(ITEMS, p="/docs", share_type="group", group_id=team), who=who)
        alone("GET", "/api/v2.1/repo-folder-share-info/?repo_id={}", who=who)
        alone("DELETE", url(REPO, share_type="personal", user=bob[1]), who=who)
        assert alone("GET", ITEMS, who=who) == [] and alone("GET", "/api/v2.1/shareable-groups/", who=who)
    assert call("PUT", ITEMS.replace("{}", a), {"share_type": "user", "username": guest[1]}, bob[0])[0] == 502
    assert call("PUT", ITEMS.replace("{}", a), {"share_type": "user", "username": guest[1]}, web, headers={"X-CSRFToken": None})[0] == 502
    assert alone("GET", ITEMS) == [] and stopped()
    log.info("Gunicorn stopped, sharing still works")
    log.info("ALL PASSED")
except Exception:
    log.error("\n".join(line for line in s.logs().splitlines() if "native" in line or "rror" in line or "library" in line)[-3000:])
    raise
finally:
    teardown(run)
