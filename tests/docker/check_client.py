"""Compare what a logged-in desktop client polls, in Hono and in Seahub, then replay it without Django.

Seahub is the reference: requests with a cookie go to it. The final phase stops Gunicorn and sends the
requests of seafile-client at startup and on its 5 minute timers, with the headers Qt sends.

  python3 tests/docker/check_client.py IMAGE
"""

import json
import logging
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

from native_server import Server, png, sh, teardown, wait_until  # noqa: E402

log = logging.getLogger("check_client")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
QT = {"User-Agent": "Mozilla/5.0", "Accept-Language": "en-US,*", "Accept-Encoding": "identity",
      "X-Seafile-Client-Version": "9.0.16"}
STARS = "/api/v2.1/starred-items/"


def call(method, path, token, seahub=False, data=None, headers=None):
    """Return (status, backend, JSON body, headers)."""
    headers = {**({"Authorization": "Token " + token} if token else {}), **(headers or {})}
    if seahub:
        headers["Cookie"] = "test=reference"
    if isinstance(data, dict):
        data = urllib.parse.urlencode(data).encode()
    request = urllib.request.Request(s.url + path, data=data, method=method, headers=headers)
    try:
        response = urllib.request.urlopen(request, timeout=60)
    except urllib.error.HTTPError as err:
        response = err
    body = response.read()
    hono = "hono" in (response.headers.get("X-Seafile-Backend"), response.headers.get("X-Seafile-Discovery"))
    return (response.status, "hono" if hono else "seahub",
            json.loads(body) if "json" in response.headers.get("Content-Type", "") else body, response.headers)


def same(path, token, backend="hono"):
    got, want = call("GET", path, token), call("GET", path, token, seahub=True)
    assert (got[1], want[1]) == (backend, "seahub"), (path, got[:3], want[:3])
    # Types matter too: json.dumps tells true from 1.
    texts = [json.dumps(r[2], sort_keys=True) for r in (got, want)]
    assert got[0] == want[0] and texts[0] == texts[1], (path, got[:3], want[:3])
    return got[2]


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 -NB seahub_db -e "$1"',
              "sh", statement)


def shell(command, check=True):
    return sh("docker", "exec", name, "sh", "-c", command, check=check)


def account(email):
    s.api("PUT", f"/api2/accounts/{email}/", urllib.parse.urlencode({"password": s.password, "email": email}).encode(),
          raw=True, headers={"Content-Type": "application/x-www-form-urlencoded"})
    token = login(email)
    return token, call("GET", "/api2/account/info/", token)[2]["email"]


def login(email, headers=None, **device):
    status, _, body, _ = call("POST", "/api2/auth-token/", None, headers=headers,
                              data={"username": email, "password": s.password, **device})
    assert status == 200, body
    return body["token"]


def library(token, title):
    return call("POST", "/api2/repos/", token, data={"name": title})[2]["repo_id"]


def share(token, repo, permission, **target):
    kind = "group" if "group_id" in target else "user"
    result = call("PUT", f"/api2/repos/{repo}/dir/shared_items/?p=/", token,
                  data={"share_type": kind, "permission": permission, **target})
    assert len(result[2]["success"]) == 1, result[:3]


def set_avatar(token, shade):
    b = uuid.uuid4().hex
    body = (f'--{b}\r\nContent-Disposition: form-data; name="avatar"; filename="me.png"\r\n'
            "Content-Type: image/png\r\n\r\n").encode() + png(300, shade) + f"\r\n--{b}--\r\n".encode()
    result = call("POST", "/api/v2.1/user-avatar/", token, data=body,
                  headers={"Content-Type": f"multipart/form-data; boundary={b}"})
    assert result[0] == 200, result[:3]


def stars(where="1=1"):
    return db(f"SELECT email,org_id,repo_id,path,is_dir FROM base_userstarredfiles WHERE {where} ORDER BY id")


def star_twice(method, token, path, data=None, headers=None, status=200):
    """Run one star change through Hono, restore the table, run it through Seahub and compare."""
    db("DROP TABLE IF EXISTS star_backup; CREATE TABLE star_backup AS SELECT * FROM base_userstarredfiles")
    before, results = stars(), []
    for seahub in (False, True):
        result = call(method, path, token, seahub, data, headers)
        results.append((result[0], json.dumps(result[2]), stars()))
        if not seahub:
            assert result[1] == ("hono" if status == 200 else "seahub"), (path, data, result[:3])
            if result[1] == "seahub" and status != 200:
                assert stars() == before, (path, data)
            db("DELETE FROM base_userstarredfiles; INSERT INTO base_userstarredfiles SELECT * FROM star_backup")
    assert results[0] == results[1] and results[0][0] == status, (method, path, data, results)
    log.info("star parity %s %s %s -> %s", method, path, data or "", status)


def sync_tokens(user=None):
    return int(db("SELECT COUNT(*) FROM seafile_db.RepoUserToken" + (f" WHERE email='{user}'" if user else "")))


def repo_tokens(repos, token, expect, email):
    before = sync_tokens()
    path = "/api2/repo-tokens/?repos=" + ",".join(repos)
    got, want = call("GET", path, token), call("GET", path, token, seahub=True)
    assert (got[0], got[1], want[0], want[1]) == (200, "hono", 200, "seahub"), (got[:3], want[:3])
    assert list(got[2]) == list(want[2]) == expect, (got[2], want[2], expect)
    assert sync_tokens() == before + 2 * len(expect)
    for repo, key in got[2].items():
        assert len(key) == 40 and key != want[2][repo]
        assert db(f"SELECT repo_id,email FROM seafile_db.RepoUserToken WHERE token='{key}'") == f"{repo}\t{email}"
        request = urllib.request.Request(f"{s.url}/seafhttp/repo/{repo}/commit/HEAD", headers={"Seafile-Repo-Token": key})
        assert urllib.request.urlopen(request, timeout=30).status == 200


logging.basicConfig(level=logging.INFO, format="%(message)s")
try:
    s.start()
    admin, admin_id = s.token, s.email
    alice, alice_id = account("alice@example.invalid")
    bob, bob_id = account("bob@example.invalid")

    # Server info: the client sends its token, Seahub ignores it, valid or not.
    plain = same("/api2/server-info/", None)
    for token in (admin, "0" * 40):
        assert same("/api2/server-info/", token) == plain
    assert call("GET", "/api2/server-info/", None, headers={"Authorization": "Basic !"})[:2] == (403, "seahub")
    # Qt's default language header.
    assert call("GET", "/api2/repos/", admin, headers=QT)[:2] == (200, "hono")
    assert call("GET", "/api2/repos/", admin, headers={**QT, "Accept-Language": "de-DE,en,*"})[1] == "seahub"
    log.info("server info with a token and Qt's Accept-Language are native")

    # Unread notifications.
    unseen = "/api2/unseen_messages/"
    db("DELETE FROM notifications_usernotification")
    assert same(unseen, alice) == {"count": 0}
    feeds = ["/api/v2.1/" + suffix + "/" for suffix in
             ("notifications", "sdoc-notifications", "all-notifications", "sys-user-notifications/unseen")]
    for path in feeds:
        same(path, alice)
    inbox_repo = library(admin, "Notices")
    share(admin, inbox_repo, "r", username=alice_id)
    db(f"INSERT INTO notifications_usernotification (to_user,msg_type,detail,timestamp,seen) VALUES "
       f"('{alice_id}', 'file_uploaded', JSON_OBJECT('file_name','demo.txt','uploaded_to','/docs/',"
       f"'repo_id','{inbox_repo}'),UTC_TIMESTAMP() - INTERVAL 1 DAY,1)")
    combined = same(feeds[2], alice)
    assert combined["general"]["count"] == 2 and combined["total_unseen_count"] == 1
    for path in ("?page=1&per_page=1", "?page=2&per_page=1", "?page=3&per_page=1", "?per_page=1"):
        same(feeds[0] + path, alice)
        same(feeds[2] + path, alice)
    assert same(feeds[0], bob)["count"] == 0
    assert same(unseen, alice) == {"count": 1}
    db("DELETE FROM notifications_usernotification")
    call("DELETE", f"/api2/repos/{inbox_repo}/", admin)
    log.info("notification feeds match including uploads, shares, pagination and isolation")
    db("INSERT INTO notifications_usernotification (to_user,msg_type,detail,timestamp,seen) VALUES " + ",".join(
        f"('{user}','repo_share','{{}}',UTC_TIMESTAMP(),{seen})"
        for user, seen in ((alice_id, 0), (alice_id, 0), (alice_id, 1), (bob_id, 0))))
    assert same(unseen, alice) == {"count": 2} and same(unseen, bob) == {"count": 1}
    assert db("SELECT COUNT(*) FROM notifications_usernotification WHERE seen=0") == "3"
    log.info("unread count matches and marks nothing as seen")
    for prefix, table, owner in (("", "notifications_usernotification", "to_user"),
                                 ("sdoc-", "sdoc_notification", "username")):
        if prefix:
            for recipient in (alice_id, bob_id):
                db(f"INSERT INTO sdoc_notification (username,doc_uuid,msg_type,detail,created_at,seen) "
                   f"VALUES ('{recipient}',UUID(),'reply','{{}}',UTC_TIMESTAMP(),0)")
        route = f"/api/v2.1/{prefix}notification"
        nid = db(f"SELECT MIN(id) FROM {table} WHERE {owner}='{alice_id}' AND seen=0")
        assert call("PUT", route + "/", bob, data={"notice_id": nid})[0] == 403
        assert db(f"SELECT seen FROM {table} WHERE id={nid}") == "0"
        assert call("PUT", route + "/", alice, data={"notice_id": nid})[:3] == (200, "hono", {"success": True})
        assert db(f"SELECT seen FROM {table} WHERE id={nid}") == "1"
        assert call("PUT", route + "s/", alice)[:2] == (200, "hono")
        assert call("DELETE", route + "s/", alice)[:2] == (200, "hono")
        assert db(f"SELECT COUNT(*) FROM {table} WHERE {owner}='{alice_id}'") == "0"
        assert db(f"SELECT COUNT(*) FROM {table} WHERE {owner}='{bob_id}' AND seen=0") == "1"
    assert call("PUT", feeds[2], bob)[:2] == (200, "hono")
    assert same(unseen, bob) == {"count": 0}
    assert db(f"SELECT seen FROM sdoc_notification WHERE username='{bob_id}'") == "1"

    activities = "/api/v2.1/activities/"
    activity_repo = str(uuid.uuid4())
    for index, (actor, operation, kind, path, detail) in enumerate((
        (alice_id, "create", "repo", "/", {}),
        (bob_id, "rename", "file", "/new.txt", {"old_path": "/old.txt"}),
        (alice_id, "move", "dir", "/d", {"old_path": "/sub/d"}),
        (alice_id, "rename", "repo", "/", {"old_repo_name": "Old"}),
        (bob_id, "clean-up-trash", "repo", "/", {"days": 30}),
    )):
        stamp = f"2035-01-01 00:00:0{index}"
        payload = json.dumps({"repo_name": "Feed", **detail})
        db(f"""INSERT INTO Activity (op_type, op_user, obj_type, timestamp, repo_id, path, detail)
               VALUES ('{operation}', '{actor}', '{kind}', '{stamp}', '{activity_repo}', '{path}', '{payload}');
               INSERT INTO UserActivity (username, activity_id, timestamp) VALUES ('{alice_id}', LAST_INSERT_ID(), '{stamp}')""")
    feed = same(activities, alice)["events"]
    assert [e["op_type"] for e in feed[:5]] == ["clean-up-trash", "rename", "move", "rename", "create"]
    assert same(activities + "?page=2&per_page=2", alice)["events"] == feed[2:4]
    by_actor = activities + "?op_user=" + urllib.parse.quote(bob_id)
    assert same(by_actor, alice)["events"][:2] == [feed[0], feed[3]]
    assert all(e["repo_id"] != activity_repo for e in same(activities, bob)["events"])
    log.info("activity feed matches Seahub for pagination, actor filtering and user isolation")

    # Avatars.
    def avatar(email, size=256):
        return f"/api2/avatars/user/{email}/resized/{size}/"
    for email in (alice_id, admin_id, "nobody@example.invalid", "a+b@example.invalid"):
        assert same(avatar(email), alice)["is_default"]
    set_avatar(alice, 10)
    for token in (alice, bob):
        assert not same(avatar(alice_id), token)["is_default"]
    url = same(avatar(alice_id), bob)["url"]
    assert urllib.request.urlopen(url, timeout=30).read(8) == b"\x89PNG\r\n\x1a\n"
    assert same("/api2/account/info/", alice)["avatar_url"] == url
    # Another size is rendered by Seahub once, then served by Hono.
    assert call("GET", avatar(alice_id, 72), bob)[1] == "seahub"
    assert not same(avatar(alice_id, 72), bob)["is_default"]
    set_avatar(alice, 200)
    fresh = same(avatar(alice_id), bob)
    assert fresh["mtime"] > 0 and fresh["url"] == same("/api2/account/info/", alice)["avatar_url"]
    assert call("GET", avatar("no-dot@localhost"), bob)[1] == "seahub"
    log.info("default, custom, resized and replaced avatars match")

    # The file details use the modifier's avatar, even for a different reader.
    set_avatar(admin, 90)
    reports = library(admin, "Reports")
    share(admin, reports, "r", username=alice_id)
    s.upload(reports, "report.xlsx", b"test")
    detail = f"/api2/repos/{reports}/file/detail/?p=/report.xlsx"
    assert same(detail, alice)["last_modifier_avatar"] == same(avatar(admin_id), alice)["url"]

    star_twice("POST", alice, STARS, {"repo_id": reports, "path": "/report.xlsx"})
    assert same(detail, alice)["starred"] is True
    assert same(detail, admin)["starred"] is False
    star_twice("DELETE", alice, STARS + f"?repo_id={reports}&path=/report.xlsx")

    # Starred items.
    repo, gone, shared = library(admin, "Stärs"), library(admin, "Gone"), library(alice, "Alice shared")
    for folder in ("/dir", "/caf%C3%A9%20x"):
        call("POST", f"/api2/repos/{repo}/dir/?p={folder}", admin, data={"operation": "mkdir"})
    for title, data in (("a b'é.txt", b"x"), ("photo.PNG", png(300, 1)), ("raw.png", b"not an image"), ("deleted.txt", b"y")):
        s.upload(repo, title, data)
    s.upload(gone, "file.txt", b"z")
    link = call("GET", f"/api2/repos/{shared}/upload-link/", alice)
    assert link[0] == 200
    share(alice, shared, "r", username=admin_id)
    call("POST", f"/api2/repos/{shared}/dir/?p=/docs", alice, data={"operation": "mkdir"})
    assert same(STARS, admin) == {"starred_item_list": []}
    paths = ["/", "/dir", "/dir/", "/café x/", "/a b'é.txt", "/photo.PNG", "/raw.png", "/deleted.txt"]
    for path in paths:
        star_twice("POST", admin, STARS, {"repo_id": repo, "path": path})  # "/dir/" is already starred
    star_twice("POST", admin, STARS, json.dumps({"repo_id": gone, "path": "/file.txt"}).encode(),
               {"Content-Type": "application/json"})
    star_twice("POST", admin, STARS, {"repo_id": gone, "path": "/"})
    star_twice("POST", admin, STARS, {"repo_id": shared, "path": "/docs"})  # read-only share
    star_twice("POST", bob, STARS, {"repo_id": repo, "path": "/dir"}, status=403)
    star_twice("POST", admin, STARS, {"repo_id": repo, "path": "/missing"}, status=404)
    star_twice("POST", admin, STARS, {"repo_id": str(uuid.uuid4()), "path": "/"}, status=404)
    star_twice("POST", admin, STARS, {"repo_id": repo}, status=400)
    assert len(same(STARS, admin)["starred_item_list"]) == 10
    preview = f"/api2/repos/{repo}/thumbnail/?p=/photo.PNG&size=256"
    thumbnail = call("GET", preview, admin)
    assert thumbnail[:2] == (200, "hono") and thumbnail[2].startswith(b"\xff\xd8")
    hit = call("GET", preview, admin)
    assert hit[:3] == (200, "hono", thumbnail[2])
    assert hit[3]["Content-Type"] == thumbnail[3]["Content-Type"]
    assert call("GET", preview, bob)[:2] == (403, "seahub")
    listing = same(f"/api/v2.1/repos/{repo}/dir/?p=/&with_thumbnail=true&thumbnail_size=256", admin)
    cached = [e["name"] for e in listing["dirent_list"] if "encoded_thumbnail_src" in e]
    assert cached == ["photo.PNG"], cached
    call("DELETE", f"/api2/repos/{repo}/file/?p=/deleted.txt", admin)
    call("DELETE", f"/api2/repos/{gone}/", admin)
    call("DELETE", f"/api2/repos/{shared}/dir/shared_items/?p=/&share_type=user&username={admin_id}", alice)
    items = {(i["repo_id"], i["path"]): i for i in same(STARS, admin)["starred_item_list"]}
    assert "encoded_thumbnail_src" in items[repo, "/photo.PNG"] and "encoded_thumbnail_src" not in items[repo, "/raw.png"]
    assert items[repo, "/deleted.txt"]["deleted"]
    assert len(items) == int(db(f"SELECT COUNT(*) FROM base_userstarredfiles WHERE email='{admin_id}'"))
    log.info("starred list matches: %d items, deleted file and library, revoked share, thumbnail", len(items))
    assert same(STARS, bob) == {"starred_item_list": []}
    db(f"INSERT INTO base_userstarredfiles (email,org_id,repo_id,path,is_dir) VALUES ('{admin_id}',-1,'{gone}','/again.txt',0)")
    assert same(STARS, admin)["starred_item_list"]

    def unstar(repo_id, path):
        return STARS + "?" + urllib.parse.urlencode({"repo_id": repo_id, "path": path})
    for target in ((repo, "/dir"), (repo, "/café x/"), (repo, "/a b'é.txt"), (repo, "/"), (gone, "/again.txt"), (shared, "/docs/")):
        star_twice("DELETE", admin, unstar(*target))
    star_twice("DELETE", bob, unstar(repo, "/photo.PNG"), status=404)
    star_twice("DELETE", admin, unstar(repo, "/dir"), status=404)
    star_twice("DELETE", admin, STARS + "?repo_id=" + repo, status=400)
    assert same(STARS, admin)["starred_item_list"]

    # Sync tokens: exactly the libraries Seahub would hand out.
    group = call("POST", "/api/v2.1/groups/", admin, data={"name": "Team Ä"})[2]["id"]
    call("POST", f"/api/v2.1/groups/{group}/members/", admin, data={"email": bob_id})
    mine, read, write, grouped, private = (library(t, n) for t, n in (
        (bob, "mine"), (admin, "read"), (admin, "write"), (admin, "grouped"), (admin, "private")))
    share(admin, read, "r", username=bob_id)
    share(admin, write, "rw", username=bob_id)
    share(admin, grouped, "rw", group_id=group)
    call("POST", f"/api2/repos/{private}/dir/?p=/sub", admin, data={"operation": "mkdir"})
    asked = [private, grouped, mine, str(uuid.uuid4()), gone, read, write]
    repo_tokens(asked, bob, [grouped, mine, read, write], bob_id)
    db(f"UPDATE seafile_db.RepoInfo SET status=1 WHERE repo_id='{write}'")
    repo_tokens(asked, bob, [grouped, mine, read, write], bob_id)
    call("DELETE", f"/api2/repos/{read}/dir/shared_items/?p=/&share_type=user&username={bob_id}", admin)
    call("DELETE", f"/api/v2.1/groups/{group}/members/{urllib.parse.quote(bob_id)}/", admin)
    repo_tokens(asked, bob, [mine, write], bob_id)
    repo_tokens([private], bob, [], bob_id)
    before = sync_tokens()
    for query, status in (("", 400), ("?repos=", 400), ("?repos=bad", 400), (f"?repos={mine},bad", 400)):
        result = call("GET", "/api2/repo-tokens/" + query, bob)
        assert result[:2] == (status, "seahub"), result[:3]
    assert sync_tokens() == before
    log.info("sync tokens match: private, revoked, deleted and unknown libraries left out; each token syncs")

    # Groups, as listed by the share dialog.
    for query in ("", "?with_msg=true", "?with_msg=false"):
        same("/api2/groups/" + query, admin)
        same("/api2/groups/" + query, bob)
    assert same("/api2/groups/?with_msg=false", admin)[0]["id"] == group
    assert call("GET", "/api2/groups/?with_msg=false&limit=1", admin)[1] == "seahub"
    log.info("groups match")

    # A device token as the client uses it. Only the network address and last access change natively.
    def device_row():
        return db("SELECT last_login_ip,client_version,TIMESTAMPDIFF(SECOND,last_accessed,UTC_TIMESTAMP())<60 "
                  f"FROM api2_tokenv2 WHERE `key`='{device}'")

    def age(sets="last_accessed=UTC_TIMESTAMP() - INTERVAL 11 MINUTE"):
        db(f"UPDATE api2_tokenv2 SET {sets} WHERE `key`='{device}'")
    home, away = "192.0.2.7", "2001:db8::7"
    device = login(admin_id, {**QT, "X-Forwarded-For": home}, platform="mac", device_id="c" * 40, device_name="laptop",
                   client_version="9.0.16", platform_version="")
    headers = {**QT, "X-Forwarded-For": home}
    native = db(f"SELECT * FROM api2_tokenv2 WHERE `key`='{device}'")
    assert login(admin_id, {**headers, "Cookie": "test=reference"}, platform="mac", device_id="c" * 40, device_name="laptop",
                 client_version="9.0.16", platform_version="") == device
    assert native == db(f"SELECT * FROM api2_tokenv2 WHERE `key`='{device}'")
    assert call("GET", unseen, device, headers=headers)[:2] == (200, "hono")
    for ip in (away, home):
        assert call("GET", unseen, device, headers={**headers, "X-Forwarded-For": ip})[:2] == (200, "hono")
        native = device_row()
        age()
        assert call("GET", unseen, device, True, headers={**headers, "X-Forwarded-For": ip})[1] == "seahub"
        assert native.lower() == device_row().lower() == f"{ip}\t9.0.16\t1", (native, device_row())
    assert call("GET", unseen, device, headers={**headers, "X-Forwarded-For": "bogus"})[1] == "seahub"
    age()
    assert call("GET", f"/api2/repo-tokens/?repos={repo}", device, headers=headers)[:2] == (200, "hono")
    assert device_row().endswith("\t1")
    age("wiped_at=UTC_TIMESTAMP()")
    before = sync_tokens()
    for path in (preview, unseen, STARS, f"/api2/repo-tokens/?repos={repo}", avatar(admin_id), "/api2/groups/"):
        result = call("GET", path, device, headers=headers)
        assert (*result[:2], result[3].get("X-Seafile-Wiped")) in ((401, "seahub", "true"), (401, "seahub", None)), result[:3]
        want = call("GET", path, device, True, headers=headers)
        assert (result[0], result[2], result[3].get("X-Seafile-Wiped")) == (want[0], want[2], want[3].get("X-Seafile-Wiped"))
    assert sync_tokens() == before
    age("wiped_at=NULL")
    log.info("device rows match after an address change; a wiped device gets Seahub's 401 and no token")

    # What the client sends: startup, then every timer.
    poll = ["/api2/repos/", unseen, STARS, avatar(admin_id), avatar(alice_id)]
    startup = ["/api2/server-info/", "/api2/account/info/", f"/api2/repos/{repo}/", f"/api2/repos/{repo}/download-info/",
               f"/api2/repo-tokens/?repos={repo}", *poll]

    def stable(path, body):
        text = json.dumps(body, sort_keys=True)
        if "token" in path or "download-info" in path:
            for value in ([body["token"]] if "token" in body else body.values()):
                text = text.replace(value, "TOKEN")
        return re.sub(r"(<time [^>]*>)[^<]*", r"\1", text)
    age(f"last_login_ip='{home}'")
    want = {path: stable(path, call("GET", path, device, True, headers=headers)[2]) for path in startup}

    shell('kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    wait_until("Gunicorn stopped", lambda: shell("pgrep -f seahub[.]wsgi >/dev/null || echo stopped", check=False) == "stopped",
               timeout=60, interval=1)
    for path in feeds[1::2]:
        assert call("GET", path, admin)[:2] == (200, "hono")
    assert call("GET", by_actor, alice)[:2] == (200, "hono")
    assert call("GET", preview, device, headers=headers)[:3] == (200, "hono", thumbnail[2])
    assert call("GET", "/api2/ping/", None, headers=QT)[:3] == (200, "seahub", "pong")  # no backend header on ping
    assert login(admin_id, headers, platform="mac", device_id="c" * 40, device_name="laptop", client_version="9.0.16",
                 platform_version="") == device
    age("last_login_ip='198.51.100.1', last_accessed=UTC_TIMESTAMP() - INTERVAL 9 HOUR")  # woke on another network
    for round_, requests in enumerate((startup, poll, poll)):
        for path in requests:
            result = call("GET", path, device, headers=headers)
            assert result[:2] == (200, "hono"), (path, result[:3])
            assert stable(path, result[2]) == want[path], (path, result[2], want[path])
        if round_:
            age()  # the next poll finds the device stale
    call("POST", STARS, device, data={"repo_id": repo, "path": "/dir"}, headers=headers)
    assert call("DELETE", unstar(repo, "/dir"), device, headers=headers)[:2] == (200, "hono")
    log.info("Gunicorn stopped: login, startup and two polls answered by Hono")

    before = sync_tokens(), stars()
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{admin_id}'")
    for path in poll[1:] + ["/api2/groups/", startup[4]]:
        assert call("GET", path, device, headers=headers)[0] in (502, 503), path
    assert call("POST", STARS, device, data={"repo_id": repo, "path": "/dir"}, headers=headers)[0] in (502, 503)
    assert call("DELETE", unstar(repo, "/photo.PNG"), device, headers=headers)[0] in (502, 503)
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{admin_id}'")
    db(f"DELETE FROM api2_tokenv2 WHERE `key`='{device}'")
    for path in poll + [startup[4]]:
        assert call("GET", path, device, headers=headers)[0] in (502, 503), path
    assert (sync_tokens(), stars()) == before
    log.info("disabled account and revoked token get nothing and change nothing")
    log.info("RESULT: PASS")
except Exception:
    log.info("%s", shell("ls -la /run/seafile-native; cat /run/seafile-public/settings.json; "
                         "tail -30 /opt/seafile/logs/seahub.log", check=False)[-4000:])
    log.info("%s", "\n".join(line for line in s.logs().splitlines() if "native" in line)[-1500:])
    raise
finally:
    teardown(run)
