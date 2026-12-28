"""Compare share and upload links with a password, a user scope or a logged-in visitor in Hono with Seahub.

Two browsers do the same, one through Hono and one through Seahub: status, headers, body, view counters, audit and
traffic events, session contents and the changed rows must match. Then come the attacks: guessed passwords, a session
used on another link, a password changed after unlocking, missing CSRF tokens, scopes without the visitor, disabled
accounts. Finally Gunicorn is stopped and protected links must still open, and still refuse.

  python3 tests/docker/check_protected_links.py IMAGE
"""

import base64
import json
import logging
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib

from native_server import Server, png as make_png, sh, teardown, wait_until  # noqa: E402
from check_fixes import multipart  # noqa: E402

log = logging.getLogger("check_protected_links")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148"
AXIOS = "application/json, text/plain, */*"
FORM = "application/x-www-form-urlencoded"
PASSWORD = "Pass word 1 & {x"
q = urllib.parse.quote

# Reads what seaf-server published since the last call, in place of the stopped seafevents.
POPPER = """
import json, os, sys
top = "/opt/seafile/seafile-server-latest"
sys.path[:0] = [top + "/seafile/lib/python3/site-packages", top + "/seahub/thirdpart"]
os.environ.setdefault("SEAFILE_CENTRAL_CONF_DIR", "/opt/seafile/conf")
os.environ.setdefault("SEAFILE_DATA_DIR", "/opt/seafile/seafile-data")
os.environ.setdefault("SEAFILE_CONF_DIR", "/opt/seafile/seafile-data")
os.environ.setdefault("SEAFILE_RPC_PIPE_PATH", top + "/runtime")
from seaserv import seafile_api
for line in sys.stdin:
    out = []
    for channel in ("seahub.audit", "seaf_server.stats"):
        while (event := seafile_api.pop_event(channel)):
            out.append([channel, json.loads(event["content"] if isinstance(event, dict) else event.content)])
    sys.stdout.write(json.dumps(out) + "\\n")
    sys.stdout.flush()
"""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


opener = urllib.request.build_opener(NoRedirect)


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb --default-character-set=utf8mb4 -uroot -p"$MYSQL_ROOT_PASSWORD" -NB seahub_db -e "$1"',
              "sh", statement)


def shell(command, check=True):
    return sh("docker", "exec", name, "sh", "-c", command, check=check)


def events():
    popper.stdin.write("\n")
    popper.stdin.flush()
    return json.loads(popper.stdout.readline())


def session(key):
    """The contents of a Django session, or None."""
    data = db(f"SELECT session_data FROM django_session WHERE session_key='{key}' AND expire_date > UTC_TIMESTAMP(6)") if key else ""
    if not data:
        return None
    payload = data.rsplit(":", 2)[0]
    raw = base64.urlsafe_b64decode(payload.lstrip(".") + "===")
    out = json.loads((zlib.decompress(raw) if payload.startswith(".") else raw).decode("latin-1"))
    if "sudo_expire_ts" in out:
        out["sudo_expire_ts"] = "TIME"
    return out


class Browser:
    """Keeps cookies like a browser. Hono only answers English-only visitors."""

    def __init__(self, seahub, cookies=None, ip="10.0.0.1"):
        self.seahub, self.jar, self.ip = seahub, dict(cookies or {}), ip

    def fetch(self, path, data=None, method=None, csrf="good", **headers):
        headers = {k.replace("_", "-"): v for k, v in headers.items() if v is not None}
        headers.setdefault("User-Agent", "visitor/1.0")
        headers["X-Forwarded-For"] = self.ip
        headers["Accept-Language"] = "xx, en;q=0.5" if self.seahub else headers.get("Accept-Language", "en-US,en;q=0.9")
        if self.jar:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar.items())
        token = {"good": self.jar.get("sfcsrftoken"), "wrong": "a" * 32}.get(csrf)
        if isinstance(data, dict):
            if token:
                data = {"csrfmiddlewaretoken": token, **data}
            data = urllib.parse.urlencode(data, doseq=True).encode()
            headers.setdefault("Content-Type", FORM)
        elif data is not None and token:
            headers["X-CSRFToken"] = token
        try:
            response = opener.open(urllib.request.Request(s.url + path, data, headers, method=method), timeout=60)
        except urllib.error.HTTPError as err:
            response = err
        body = response.read()
        for cookie in response.headers.get_all("Set-Cookie") or []:
            key, value = cookie.split(";")[0].split("=", 1)
            if "Max-Age=0" in cookie:
                self.jar.pop(key, None)
            else:
                self.jar[key] = value
        head = [(k.title(), v) for k, v in response.headers.items() if k.title() not in ("Date", "X-Seafile-Backend", "Content-Length")]
        return response.status, response.headers.get("X-Seafile-Backend", "seahub"), head, body

    def session(self):
        return session(self.jar.get("sessionid"))


def norm(result):
    """Hide what differs between two visits by design: random tokens and the cookie clock."""
    status, _, head, body = result
    text = body.decode()
    if any("application/json" in v for _, v in head):
        text = json.dumps(json.loads(text), sort_keys=True)
    text = re.sub(r'"[A-Za-z0-9]{64}"', "CSRF", text)
    text = json.dumps([status, sorted(f"{k}: {v}" for k, v in head)]) + "\n" + text
    text = re.sub(r"(sfcsrftoken|sessionid)=[A-Za-z0-9]{32}; expires=[^;]+", r"\1=X", text)
    text = re.sub(r"/files/[0-9a-f]{8}(-|\\u002D)[0-9a-f]{4}(-|\\u002D)[0-9a-f\\uD-]*/", "/files/TOKEN/", text)
    text = re.sub(r'"(zip_token|task_id)": ?"[0-9a-f-]{36}"', r'"\1":"TOKEN"', text)
    return re.sub(r"/upload-api/[0-9a-f-]{36}", "/upload-api/TOKEN", text)


def counts():
    rows = db("SELECT token, view_cnt FROM share_fileshare UNION ALL SELECT token, view_cnt FROM share_uploadlinkshare")
    return dict(row.split("\t") for row in rows.splitlines())


def notices():
    return db("SELECT id, to_user, msg_type, detail, seen, TIMESTAMPDIFF(MINUTE, timestamp, UTC_TIMESTAMP()) "
              "FROM notifications_usernotification ORDER BY id").splitlines()


def differ(path, got, want):
    if got != want:
        at = next((i for i, (x, y) in enumerate(zip(got, want)) if x != y), min(len(got), len(want)))
        raise AssertionError((path, "hono", got[max(0, at - 200):at + 200], "seahub", want[max(0, at - 200):at + 200]))


checked, pairs = {"hono": 0, "seahub": 0}, {"made": 0}


def compare(pair, path, backend="hono", status=None, data=None, prepare=None, **options):
    """Both browsers of a pair do the same. Returns Hono's answer and what the visit changed."""
    results, changes = [], []
    for browser in reversed(pair):
        if prepare:
            prepare()
        events()
        counted, noticed, sessions = counts(), notices(), int(db("SELECT COUNT(*) FROM django_session"))
        result = browser.fetch(path, data, **options)
        after = counts()
        changes.append(json.dumps({
            "views": {t: int(n) - int(counted[t]) for t, n in after.items() if n != counted[t]},
            "events": events(), "session": browser.session(), "cookies": sorted(browser.jar),
            "notices": [row.split("\t", 1)[1] for row in notices() if row not in noticed],
            "sessions": int(db("SELECT COUNT(*) FROM django_session")) - sessions,
        }, sort_keys=True, ensure_ascii=False))
        results.append(result)
    want, got = results
    assert got[1] == backend and want[1] == "seahub", (path, got[:2], want[:2], got[3][-300:])
    differ(path, norm(got), norm(want))
    differ(path, changes[1], changes[0])
    assert status is None or got[0] == status, (path, got[0], got[3][-300:])
    checked[backend] += 1
    change = json.loads(changes[1])
    log.info("%s %s %s -> %s views=%s events=%s", "parity  " if backend == "hono" else "fallback", "POST" if data is not None else "GET",
             path, got[0], list(change["views"].values()), [(e["msg_type"], e.get("user_name"), e.get("bytes")) for _, e in change["events"]])
    return got, change


def pair(cookies=None):
    """Two new visitors, or two sessions of one user. An address of their own keeps them below the request limits."""
    pairs["made"] += 1
    ip = f"10.1.{pairs['made'] // 256}.{pairs['made'] % 256}"
    return tuple(Browser(seahub, cookies() if cookies else None, ip) for seahub in (False, True))


def unlocked(token, password=PASSWORD, page="/d/{}/", cookies=None):
    both = pair(cookies)
    for browser in both:
        browser.fetch(page.format(token))
        result = browser.fetch(page.format(token), {"password": password, "token": token})
        assert result[0] == 200 and b"share-passwd-form" not in result[3], result[:2]
        assert result[1] == ("seahub" if browser.seahub else "hono")
    return both


def login(email, password=None):
    browser = Browser(False)
    browser.fetch("/accounts/login/")
    browser.fetch("/accounts/login/", {"login": email, "password": password or s.password, "next": "/"}, Referer=s.url + "/accounts/login/")
    assert "sessionid" in browser.jar, "login failed"
    return browser.jar


def call(method, path, data=None, token=None, kind=FORM):
    if isinstance(data, dict):
        data = urllib.parse.urlencode(data, doseq=True).encode()
    request = urllib.request.Request(s.url + path, data, {"Authorization": "Token " + (token or s.token), "Content-Type": kind}, method=method)
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read())


def link(repo, path, kind="share", token=None, **extra):
    return call("POST", f"/api/v2.1/{kind}-links/", {"repo_id": repo, "path": path, **extra}, token)["token"]


def variant(token, table="share_fileshare", **columns):
    """One link per folder and user is allowed, so the variants are copies of a real row."""
    new = uuid.uuid4().hex[:20]
    fields = ["username", "repo_id", "path", "ctime", "view_cnt", "password", "expire_date"]
    if table == "share_fileshare":
        fields += ["s_type", "permission", "user_scope", "authed_details"]
    db(f"INSERT INTO {table} (token, {', '.join(fields)}) SELECT '{new}', {', '.join(columns.get(f, f) for f in fields)} "
       f"FROM {table} WHERE token='{token}'")
    return new


def library(title, token=None):
    return call("POST", "/api2/repos/", {"name": title}, token)["repo_id"]


def put(url, files, parent="/"):
    body, ctype = multipart({"parent_dir": parent}, files)
    with urllib.request.urlopen(urllib.request.Request(url + "?ret-json=1", data=body, headers={"Content-Type": ctype}), timeout=60) as response:
        return json.loads(response.read())


def upload(repo, files, parent="/"):
    return put(s.api("GET", f"/api2/repos/{repo}/upload-link/?p={q(parent)}"), files, parent)


def mkdir(repo, path):
    s.api("POST", f"/api2/repos/{repo}/dir/?p={q(path)}", b"operation=mkdir", raw=True)


def user(email):
    call("PUT", f"/api2/accounts/{email}/", {"password": s.password, "email": email})
    token = s.api("POST", "/api2/auth-token/", urllib.parse.urlencode({"username": email, "password": s.password}).encode(), auth=False)["token"]
    return token, db(f"SELECT user FROM profile_profile WHERE contact_email='{email}'")


def tree(repo, path="/"):
    out = []
    for d in s.api("GET", f"/api2/repos/{repo}/dir/?p={q(path)}"):
        out.append((d["type"], path + d["name"], d["id"]))
        if d["type"] == "dir":
            out += tree(repo, path + d["name"] + "/")
    return sorted(out)


logging.basicConfig(level=logging.INFO, format="%(message)s")
popper = None
try:
    s.start()
    shell("pkill -STOP -f '[s]eafevents.main'")
    popper = subprocess.Popen(["docker", "exec", "-i", name, "python3", "-c", POPPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    repo = library("Li<b>'& {{h_token}}")
    owner = db(f"SELECT owner_id FROM seafile_db.RepoOwner WHERE repo_id='{repo}'")
    for folder in ("/shared", "/shared/sub <i>&'", "/shared/drop", "/private"):
        mkdir(repo, folder)
    text = "text <script>'\\ \u2028 é {{j_token}}\r\nend"
    upload(repo, [("a.png", make_png(300, 53)), ("b.png", make_png(200, 90)), ("doc.pdf", b"%PDF x"), ("n&1.txt", text.encode()),
                  ("read me.md", ("# " + text).encode()), ("data.bin", b"data"), ("empty.txt", b""), ("bom.txt", "\ufeffbom".encode()),
                  ("gbk.txt", "中文".encode("gbk")), ("code.py", b"print(1)\n"), ("long.txt", b"x" * (5 << 20)), ("huge.txt", b"x" * (31 << 20))], "/shared")
    upload(repo, [("deep.txt", b"deep"), ("deep.png", make_png(100, 10))], "/shared/sub <i>&'")
    upload(repo, [("secret.txt", b"secret")], "/private")
    db(f"INSERT INTO profile_profile (user, nickname, intro, lang_code, list_in_address_book) VALUES ('{owner}', '<b>\\'\"&{{{{j_token}}}}', '', 'en', 0) "
       f"ON DUPLICATE KEY UPDATE nickname=VALUES(nickname)")
    sh("docker", "exec", s.name + "-redis", "redis-cli", "FLUSHALL")
    member_token, member = user("member@example.invalid")
    other_token, other = user("other@example.invalid")
    accounts = {member: lambda: login("member@example.invalid"), other: lambda: login("other@example.invalid"), owner: lambda: login(s.email)}

    locked_dir = link(repo, "/shared/", password=PASSWORD)
    folder = variant(locked_dir, password="NULL")
    stored = db(f"SELECT password FROM share_fileshare WHERE token='{locked_dir}'")
    assert stored.startswith("aes$")
    second = variant(locked_dir)  # another link with the same password
    third = variant(locked_dir, permission="'view_download_upload'")
    viewing = variant(locked_dir, permission="'view_only'")
    files = {n: link(repo, "/shared/" + n, password=PASSWORD) for n in ("a.png", "doc.pdf", "n&1.txt", "read me.md", "data.bin")}
    drop = link(repo, "/shared/drop/", kind="upload", password=PASSWORD)

    # The password page of every view, for every kind of visitor.
    inner = q("/sub <i>&'/deep.txt")
    pages = [f"/d/{locked_dir}/", f"/d/{locked_dir}/?p=/drop&mode=grid", f"/d/{locked_dir}/files/?p={inner}", f"/d/{locked_dir}/files/?p=/n%261.txt&dl=1",
             f"/f/{files['a.png']}/", f"/f/{files['a.png']}/?dl=1", f"/f/{files['a.png']}/?raw=1", f"/u/d/{drop}/"]
    for cookies in (None, accounts[member], accounts[owner]):
        for path in pages:
            got, change = compare(pair(cookies), path, status=200)
            assert b"share-passwd-form" in got[3] and not change["views"] and not change["events"], path
    compare(pair(), pages[0], User_Agent=PHONE)
    log.info("password pages match")

    # Guessing: nothing is counted, recorded or remembered.
    for path in pages:
        both = pair()
        compare(both, path)
        for guess in ("wrong", "", PASSWORD.lower(), PASSWORD + " ", " " + PASSWORD, stored, stored[4:], "%", "é\u2028", "x" * 3000, None):
            got, change = compare(both, path, status=200, data={"password": guess, "token": "x"} if guess is not None else {"token": "x"})
            assert b"share-passwd-form" in got[3] and b'class="error"' in got[3], (path, guess)
            assert change["session"] is None and not change["views"] and not change["events"] and "sessionid" not in change["cookies"]
    both = pair(accounts[member])
    compare(both, pages[0], data={"password": "wrong"})
    log.info("wrong passwords refused")

    # CSRF: the right password with a missing or wrong token changes nothing.
    for path in pages:
        for csrf in ("none", "wrong"):
            both = pair()
            compare(both, path)
            got, change = compare(both, path, "seahub", 403, data={"password": PASSWORD}, csrf=csrf)
            assert change["session"] is None and not change["views"] and not change["sessions"], path
        got, change = compare(pair(), path, "seahub", 403, data={"password": PASSWORD}, csrf="none")
        assert change["session"] is None and not change["views"], path
    both = pair()
    compare(both, pages[0])
    compare(both, pages[0], "seahub", 403, data={"password": PASSWORD}, Origin="https://evil.test")
    both = pair(accounts[member])
    before = both[0].session()
    compare(both, pages[0], "seahub", 403, data={"password": PASSWORD}, csrf="none")
    assert both[0].session() == before
    log.info("missing and wrong CSRF tokens refused")

    # The right password opens each view at once, counts like Seahub and is remembered in a session.
    for path, status in zip(pages, (200, 200, 200, 302, 200, 302, 302, 200)):
        for cookies in (None, accounts[member], accounts[owner]):
            both = pair(cookies)
            compare(both, path)
            before = both[0].session()
            got, change = compare(both, path, status=status, data={"password": PASSWORD, "token": "ignored"})
            token = path.split("/")[-2 if path.startswith("/u/") else 2] if "files" not in path else locked_dir
            key = ("visited_ufs_" if path.startswith("/u/") else "visited_fs_") + token
            assert set(change["session"]) == {*(before or {}), key}, change["session"]
            ages = [int(db(f"SELECT TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), expire_date) FROM django_session WHERE session_key='{b.jar['sessionid']}'"))
                    for b in both]
            assert abs(ages[0] - ages[1]) < 30, ages
            # The next visit needs no password, and sends no new session cookie.
            got, change = compare(both, path, status=status)
            assert b"share-passwd-form" not in got[3] and not any(v.startswith("sessionid") for k, v in got[2] if k == "Set-Cookie")
            if cookies:
                assert both[0].fetch("/libraries/")[0] == 200, "the login was lost"
    log.info("correct passwords match")

    # Every call of an unlocked page, and the same calls while the link is locked.
    api = "/api/v2.1/share-links/{}/"
    for token, extra in ((locked_dir, []), (third, [api + "upload/?path=/drop"]), (viewing, [])):
        both = unlocked(token)
        calls = [api + "dirents/", api + "dirents/?thumbnail_size=48&path=" + q("/sub <i>&'"),
                 api + "repo-tags/", *extra]
        views = ["/d/{}/", "/d/{}/?p=/drop", "/d/{}/files/?p=/a.png", "/d/{}/files/?p=/n%261.txt", "/d/{}/files/?p=/read%20me.md",
                 "/d/{}/files/?p=/doc.pdf", "/d/{}/files/?p=/data.bin", f"/d/{{}}/files/?p={inner}"]
        if token != viewing:
            views += ["/d/{}/files/?p=/a.png&dl=1", "/d/{}/files/?p=/n%261.txt&raw=1"]
            calls += ["/api/v2.1/share-link-zip-task/?share_link_token={}&path=/drop"]
        for path in views:
            compare(both, path.format(token))
            assert b"share-passwd-form" in compare(pair(), path.format(token))[0][3], path
        for path in calls:
            compare(both, path.format(token), status=200, Accept=AXIOS)
            for stranger in (pair(), unlocked(second), pair(accounts[member])):
                compare(stranger, path.format(token), "seahub", 403, Accept=AXIOS)
        if token == viewing:
            compare(both, f"/d/{token}/files/?p=/a.png&dl=1", "seahub", 404)
            compare(both, f"/api/v2.1/share-link-zip-task/?share_link_token={token}&path=/drop", "seahub", 403)
        else:
            zipped = json.dumps({"token": token, "parent_dir": "/", "dirents": ["a.png", "drop"]}).encode()
            compare(both, "/api/v2.1/share-link-zip-task/", status=200, data=zipped, Content_Type="application/json")
            compare(pair(), "/api/v2.1/share-link-zip-task/", "seahub", 403, data=zipped, Content_Type="application/json")
    both = unlocked(files["a.png"], page="/f/{}/")
    for browser in both:
        got = browser.fetch(f"/thumbnail/{files['a.png']}/256/a.png")
        assert got[0] == 200 and got[3].startswith(b"\xff\xd8") and got[1] == ("seahub" if browser.seahub else "hono"), got[:2]
    for stranger in (pair(), unlocked(second)):
        for path in (f"/thumbnail/{files['a.png']}/256/a.png", f"/thumbnail/{locked_dir}/256/a.png"):
            got = stranger[0].fetch(path)
            assert got[1] == "seahub" and not got[3].startswith(b"\xff\xd8"), "a locked thumbnail was served"
    both = unlocked(drop, page="/u/d/{}/")
    compare(both, f"/api/v2.1/upload-links/{drop}/upload/", status=200, Accept=AXIOS)
    for stranger in (pair(), unlocked(locked_dir)):
        compare(stranger, f"/api/v2.1/upload-links/{drop}/upload/", "seahub", 403, Accept=AXIOS)
    log.info("unlocked links work, locked ones refuse")

    # The file server's own check of /f/{token}/.
    for title, token in files.items():
        for browser in unlocked(token, page="/f/{}/", cookies=accounts[member] if title == "a.png" else None):
            request = lambda jar: urllib.request.Request(s.url + f"/seafhttp/f/{token}/", headers={  # noqa: E731
                "Cookie": "; ".join(f"{k}={v}" for k, v in jar.items()), "User-Agent": "viewer/1.0"})
            events()
            assert urllib.request.urlopen(request(browser.jar), timeout=30).read()
            seen = [(e["msg_type"], e["user_name"], e["file_path"]) for c, e in events() if c == "seahub.audit"]
            assert seen == [("file-download-share-link", member if title == "a.png" else "", "/shared/" + title)], seen
        for stranger in (pair()[0], unlocked(second)[0]):
            try:
                urllib.request.urlopen(request(stranger.jar), timeout=30)
                raise AssertionError("the file server served a locked file")
            except urllib.error.HTTPError as err:
                assert err.code == 403, err.code

    # One session, one link: the same password on another link is asked for again, and both are kept.
    both = unlocked(locked_dir)
    got, _ = compare(both, f"/d/{second}/")
    assert b"share-passwd-form" in got[3], "a session opened another link"
    compare(both, f"/f/{files['a.png']}/")
    compare(both, f"/d/{second}/", data={"password": PASSWORD})
    assert len(both[0].session()) == 2
    for token in (locked_dir, second):
        assert b"share-passwd-form" not in compare(both, f"/d/{token}/")[0][3]
    # A forged, tampered or unknown session unlocks nothing.
    version = both[0].session()[f"visited_fs_{second}"]
    data = db(f"SELECT session_data FROM django_session WHERE session_key='{both[0].jar['sessionid']}'")
    key = "f" * 32
    forged = base64.urlsafe_b64encode(json.dumps({f"visited_fs_{locked_dir}": version, f"visited_fs_{third}": version}).encode()).decode().rstrip("=")
    db(f"INSERT INTO django_session (session_key, session_data, expire_date) VALUES ('{key}', '{forged}:{data.split(':', 1)[1]}', '2090-01-01')")
    for cookie in (key, "e" * 32, "short", ""):
        got = Browser(False, {"sessionid": cookie}).fetch(f"/d/{locked_dir}/")
        assert got[1] == "seahub" and b"share-passwd-form" in got[3], cookie
    # Django stored true here before it bound a session to the password.
    db(f"DELETE FROM django_session WHERE session_key='{key}'")
    log.info("sessions stay with their link")

    # A changed password locks the link again, for everybody and at once. Removing it opens the link.
    late = variant(locked_dir)
    both, logged = unlocked(late), unlocked(late, cookies=accounts[member])
    compare(both, f"/d/{late}/")
    new = variant(link(repo, "/shared/drop/", password="Another 1 pass"))
    db(f"UPDATE share_fileshare a JOIN share_fileshare b SET a.password=b.password WHERE a.token='{late}' AND b.token='{new}'")
    for visitors in (both, logged):
        for path in (f"/d/{late}/", f"/d/{late}/files/?p=/a.png", f"/d/{late}/files/?p=/a.png&dl=1"):
            assert b"share-passwd-form" in compare(visitors, path)[0][3], "an old password still opens the link"
        compare(visitors, api.format(late) + "dirents/", "seahub", 403)
        assert b"share-passwd-form" in compare(visitors, f"/d/{late}/", data={"password": PASSWORD})[0][3]
        compare(visitors, f"/d/{late}/", data={"password": "Another 1 pass"})
        compare(visitors, api.format(late) + "dirents/", status=200)
    db(f"UPDATE share_fileshare SET password=NULL WHERE token='{late}'")
    compare(both, f"/d/{late}/")
    compare(pair(), f"/d/{late}/")
    compare(pair(), f"/d/{variant(locked_dir, password=chr(39) + 'pbkdf2_sha256$1$x$y' + chr(39))}/", "seahub")
    # Expired and deleted links, and a disabled owner.
    past = "'2020-01-01 00:00:00'"
    for change_row, undo in ((f"UPDATE share_fileshare SET expire_date={past} WHERE token='{second}'", f"UPDATE share_fileshare SET expire_date=NULL WHERE token='{second}'"),
                             (f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{owner}'", f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{owner}'")):
        both, new_visitor = unlocked(second), pair()
        db(change_row)
        for visitors in (both, new_visitor):
            compare(visitors, f"/d/{second}/", "seahub")
            compare(visitors, f"/d/{second}/files/?p=/a.png", "seahub")
            got = visitors[0].fetch(api.format(second) + "dirents/")
            assert got[1] == "seahub", got[:2]
        compare(new_visitor, f"/d/{second}/", "seahub", data={"password": PASSWORD}, csrf="none")
        db(undo)
        compare(both, f"/d/{second}/")
    log.info("changed passwords, expiry and disabled owners take effect at once")

    # Logged-in visitors and the owner on links without a password.
    plain = {n: variant(t, password="NULL") for n, t in files.items()}
    plain_drop = variant(drop, "share_uploadlinkshare", password="NULL")
    both_perm = variant(folder, permission="'view_download_upload'")
    for who in (member, owner):
        both = pair(accounts[who])
        for path in (f"/d/{folder}/", f"/d/{both_perm}/?p=/drop&mode=grid", f"/u/d/{plain_drop}/", *(f"/f/{t}/" for t in plain.values()),
                     f"/f/{plain['a.png']}/?dl=1", f"/f/{plain['n&1.txt']}/?raw=1", f"/d/{folder}/files/?p=/a.png", f"/d/{folder}/files/?p=/n%261.txt",
                     f"/d/{folder}/files/?p=/data.bin&dl=1"):
            got, change = compare(both, path)
            assert all(e["user_name"] == who for c, e in change["events"] if c == "seahub.audit"), change["events"]
            if got[0] == 200:
                assert f'username: "{who.replace("-", chr(92) + "u002D")}"'.encode() in got[3], path
        for path in (api.format(folder) + "dirents/", api.format(folder) + "repo-tags/", api.format(both_perm) + "upload/?path=/drop",
                     f"/api/v2.1/upload-links/{plain_drop}/upload/", f"/api/v2.1/share-link-zip-task/?share_link_token={folder}&path=/drop"):
            compare(both, path, status=200, Accept=AXIOS)
        zipped = json.dumps({"token": folder, "parent_dir": "/", "dirents": ["a.png", "drop"]}).encode()
        compare(both, "/api/v2.1/share-link-zip-task/", status=200, data=zipped, Content_Type="application/json")
        for csrf in ("none", "wrong"):
            compare(both, "/api/v2.1/share-link-zip-task/", "seahub", 403, data=zipped, Content_Type="application/json", csrf=csrf)
    # A disabled account and a changed account password end the session everywhere.
    both = pair(accounts[other])
    compare(both, f"/d/{folder}/")
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{other}'")
    assert both[0].fetch(f"/d/{folder}/")[1] == "seahub"
    assert both[0].session() is None, "Seahub kept the session of a disabled user"
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{other}'")
    db("INSERT INTO notifications_notification (message, `primary`) VALUES ('hello', 1)")
    sh("docker", "exec", s.name + "-redis", "redis-cli", "FLUSHALL")
    for path in (f"/d/{folder}/", f"/d/{locked_dir}/"):
        got = pair(accounts[member])[0].fetch(path)
        assert got[1] == "seahub" and b"hello" in got[3], got[:2]
        compare(pair(), path)
    db("DELETE FROM notifications_notification")
    sh("docker", "exec", s.name + "-redis", "redis-cli", "FLUSHALL")
    log.info("logged-in visitors match")

    # Scopes: named users, and people named by email address.
    users = json.dumps({"authed_users": [member]}).replace('"', '\\"')
    emails = json.dumps({"authed_emails": ["m@example.invalid"]}).replace('"', '\\"')
    for password in ("NULL", "password"):
        named = variant(locked_dir, password=password, user_scope="'specific_users'", authed_details=f"'{users}'")
        named_file = variant(files["a.png"], password=password, user_scope="'specific_users'", authed_details=f"'{users}'")
        mailed = variant(locked_dir, password=password, user_scope="'specific_emails'", authed_details=f"'{emails}'")
        for path in (f"/d/{named}/", f"/d/{named}/files/?p=/a.png&dl=1", f"/f/{named_file}/", f"/f/{named_file}/?dl=1"):
            got, change = compare(pair(), path, status=302)
            assert "/accounts/login/?next=" in dict(got[2])["Location"] and not change["views"], path
            for who in (member, owner):
                compare(pair(accounts[who]), path)
            got, change = compare(pair(accounts[other]), path, "seahub")
            assert not change["views"] and b"a.png" not in got[3], path
        for visitors in (pair(), pair(accounts[other])):
            compare(visitors, api.format(named) + "dirents/", "seahub", 403)
            compare(visitors, f"/api/v2.1/share-link-zip-task/?share_link_token={named}&path=/drop", "seahub", 403)
            for token in (named, mailed):
                got = visitors[0].fetch(f"/thumbnail/{token}/256/a.png")
                assert got[1] == "seahub" and got[3] == b"", got
                got = visitors[0].fetch(f"/thumbnail/{token}/create/?path=/a.png")
                assert got[:2] == (403, "seahub"), got
            compare(visitors, f"/d/{mailed}/", "seahub")
            compare(visitors, api.format(mailed) + "dirents/", "seahub", 403)
        compare(pair(accounts[owner]), f"/d/{mailed}/")
        if password == "NULL":
            compare(pair(accounts[member]), api.format(named) + "dirents/", status=200)
            for browser in pair(accounts[member]):
                assert browser.fetch(f"/thumbnail/{named}/256/a.png")[3].startswith(b"\xff\xd8")
            compare(pair(accounts[owner]), api.format(mailed) + "dirents/", status=200)
        else:
            compare(pair(accounts[member]), api.format(named) + "dirents/", "seahub", 403)
            compare(unlocked(named, cookies=accounts[member]), api.format(named) + "dirents/", status=200)
            # The password alone is not enough, and neither is a session of somebody else.
            both = pair(accounts[other])
            both[0].fetch("/d/" + folder + "/")
            compare(both, f"/d/{named}/", "seahub", data={"password": PASSWORD})
            assert not any("visited" in k for k in both[0].session())
        # Removing the user from the list ends the access of a running session.
        both = pair(accounts[member]) if password == "NULL" else unlocked(named, cookies=accounts[member])
        compare(both, f"/d/{named}/")
        db(f"UPDATE share_fileshare SET authed_details='{{}}' WHERE token='{named}'")
        compare(both, f"/d/{named}/", "seahub")
        compare(both, api.format(named) + "dirents/", "seahub", 403)
    log.info("scopes match")

    # Text and Markdown, in file links and in folders.
    texts = {n: variant(plain["data.bin"], path=f"'/shared/{n}'") for n in ("n&1.txt", "read me.md", "empty.txt", "bom.txt", "code.py", "gbk.txt", "long.txt", "huge.txt")}
    for title, token in texts.items():
        backend = "seahub" if title in ("gbk.txt", "long.txt") else "hono"
        for cookies in (None, accounts[member]):
            compare(pair(cookies), f"/f/{token}/", backend, 200)
            compare(pair(cookies), f"/d/{folder}/files/?p=/{q(title)}", backend, 200)
        hidden = variant(token, permission="'view_only'")
        compare(pair(), f"/f/{hidden}/", backend, 200)
    compare(pair(), f"/d/{folder}/files/?p={inner}")
    compare(pair(), f"/f/{texts['code.py']}/?file_enc=gbk", "seahub")
    log.info("text pages match")

    # Creating a thumbnail. Both backends require the link password before creating a preview.
    for path in (f"/thumbnail/{folder}/create/?path=/a.png&size=77", f"/thumbnail/{folder}/create/?path={q(chr(47) + 'sub <i>&' + chr(39))}/deep.png",
                 f"/thumbnail/{plain['a.png']}/create/?path=/any%20name.png&size=78"):
        for prepare in (lambda: shell("rm -rf /opt/seafile/seahub-data/thumbnail/*"), None):
            _, change = compare(pair(), path, status=200, prepare=prepare, X_Requested_With="XMLHttpRequest" if prepare else None)
            assert bool(change["events"]) == bool(prepare), "rendering reads the image once"
        got = json.loads(pair()[0].fetch(path)[3])["encoded_thumbnail_src"]
        assert pair()[0].fetch("/" + got)[3].startswith(b"\xff\xd8"), got
    for path in ("path=/../private/x.png", "path=/none.png", "path=", "path=/doc.pdf&size=0", "path=/a.png&size=x", "path=/n%261.txt"):
        compare(pair(), f"/thumbnail/{folder}/create/?{path}", "seahub")
    assert pair()[0].fetch(f"/thumbnail/{locked_dir}/create/?path=/a.png")[:2] == (403, "seahub")
    unlocked(locked_dir)[1].fetch(f"/thumbnail/{locked_dir}/create/?path=/a.png")  # only the first one reads the image
    compare(unlocked(locked_dir), f"/thumbnail/{locked_dir}/create/?path=/a.png", status=200)

    # The owner's notice of an upload.
    done = api + "upload/done/"
    for token, visitors in ((both_perm, pair()), (third, unlocked(third)), (plain_drop, pair()), (drop, unlocked(drop, page="/u/d/{}/")),
                            (both_perm, pair(accounts[member]))):
        inside = "/shared" if token in (both_perm, third) else "/shared/drop"
        if inside == "/shared/drop":
            upload(repo, [("up é.txt", b"up")], "/shared/drop")
            notes = [{"file_path": "/shared/drop/up é.txt"}]
        else:
            notes = [{"file_path": "/shared/n&1.txt", "is_dir": "false"}, {"file_path": "/shared/sub <i>&'", "is_dir": "true"},
                     {"file_path": "/shared/drop/", "is_dir": "True"}]
        for note in notes:
            _, change = compare(visitors, done.format(token), status=200, data=json.dumps(note).encode(), Content_Type="application/json", Accept=AXIOS)
            assert len(change["notices"]) == 1, change
            form = multipart(note, [])
            compare(visitors, done.format(token), status=200, data=form[0], Content_Type=form[1])
        for note, status in (({"file_path": inside + "/missing"}, 404), ({}, 400), ({"file_path": "/private/secret.txt"}, None)):
            compare(visitors, done.format(token), "seahub", status, data=json.dumps(note).encode(), Content_Type="application/json")
    note = json.dumps({"file_path": "/shared/n&1.txt"}).encode()
    for token, visitors in ((folder, pair()), (third, pair()), (drop, pair()), (third, unlocked(second)), ("0123456789", pair())):
        _, change = compare(visitors, done.format(token), "seahub", data=note, Content_Type="application/json")
        assert not change["notices"], token
    compare(pair(accounts[member]), done.format(both_perm), "seahub", 403, data=note, Content_Type="application/json", csrf="none")

    # Saving shared files to one's own library.
    left, right = library("mine", member_token), library("mine", member_token)
    for target in (left, right):
        urllib.request.urlopen(urllib.request.Request(s.url + f"/api2/repos/{target}/dir/?p=/in", b"operation=mkdir",
                                                      {"Authorization": "Token " + member_token, "Content-Type": FORM}), timeout=30).read()
    admin_token = s.token

    def mine(target):
        s.token = member_token
        try:
            return tree(target)
        finally:
            s.token = admin_token

    def save(visitors, token, kind, backend="hono", status=200, csrf="good", dst=None, **fields):
        before, results = [mine(left), mine(right)], []
        for browser, target in zip(visitors, dst or (left, right)):
            form = urllib.parse.urlencode({"dst_repo_id": target, "dst_parent_dir": "/in/", **fields}, doseq=True).encode()
            results.append(browser.fetch(api.format(token) + f"save-{kind}-to-repo/", form, csrf=csrf, Content_Type=FORM, Accept=AXIOS))
        assert results[0][1] == backend, (token, kind, results[0][:2], results[0][3])
        differ((token, kind, fields), *(norm(r) for r in results))
        assert results[0][0] == status, (token, kind, fields, results[0])
        settle = lambda: (mine(left), mine(right))  # noqa: E731
        if status == 200:
            wait_until("copied", lambda: (lambda x: x[0] == x[1] and x[0] != before[0])(settle()), timeout=30, interval=1)
        else:
            assert settle() == tuple(before), (token, kind, "a refused request copied something")
        log.info("%s save %s %s -> %s", "parity  " if backend == "hono" else "fallback", kind, fields, results[0][0])

    guest = pair(accounts[member])
    for _ in range(2):  # The second copy gets another name.
        save(guest, plain["n&1.txt"], "file")
        save(guest, folder, "file", path="/sub <i>&'/deep.txt")
        save(guest, folder, "items", src_parent_dir="/", src_dirents=["a.png", "sub <i>&'"])
    save(unlocked(locked_dir, cookies=accounts[member]), locked_dir, "items", src_parent_dir="/sub <i>&'", src_dirents="deep.txt")
    save(guest, folder, "file", "seahub", 403, path="/../private/secret.txt")
    save(guest, folder, "items", "seahub", 403, src_parent_dir="/../private", src_dirents="secret.txt")
    save(guest, folder, "items", "seahub", 400, src_parent_dir="/", src_dirents="../private")
    save(guest, folder, "file", "seahub", 400)
    save(guest, folder, "items", "seahub", 400, src_parent_dir="/")
    save(guest, locked_dir, "file", "seahub", 403, path="/a.png")
    save(guest, variant(folder, permission="'view_only'"), "file", "seahub", 403, path="/a.png")
    save(guest, variant(folder, expire_date=past), "file", "seahub", 403, path="/a.png")
    save(guest, folder, "file", "seahub", 403, path="/a.png", dst=(repo, repo), dst_parent_dir="/")  # the visitor cannot write there
    save(pair(accounts[other]), folder, "file", "seahub", 403, path="/a.png")
    save(pair(), folder, "file", "seahub", 403, path="/a.png")
    for csrf in ("none", "wrong"):
        save(guest, folder, "file", "seahub", 403, csrf=csrf, path="/a.png")
        save(guest, folder, "items", "seahub", 403, csrf=csrf, src_parent_dir="/", src_dirents="a.png")
    log.info("thumbnails, upload notices and saved files match")

    # A failure after the first change is an error and not a second visit in Seahub.
    broken = pair()[0]
    broken.fetch(f"/d/{second}/")
    before, sessions = counts(), db("SELECT COUNT(*) FROM django_session")
    db("CREATE TRIGGER broken BEFORE INSERT ON django_session FOR EACH ROW SIGNAL SQLSTATE '45000'")
    got = broken.fetch(f"/d/{second}/", {"password": PASSWORD})
    db("DROP TRIGGER broken")
    assert (got[0], got[3]) == (500, b"Internal Server Error") and counts() == before and db("SELECT COUNT(*) FROM django_session") == sessions, got

    # Gunicorn stopped.
    guest = accounts[member]()
    shell('kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    stopped = "pgrep -f seahub[.]wsgi >/dev/null || echo stopped"
    wait_until("Gunicorn stopped", lambda: shell(stopped, check=False) == "stopped", timeout=25, interval=1)
    for cookies in (None, guest):
        visitor = Browser(False, cookies)
        before = counts()
        for path, data, status, wanted in (
                (f"/d/{locked_dir}/", None, 200, b"share-passwd-form"), (f"/d/{locked_dir}/", {"password": "no"}, 200, b"correct password"),
                (api.format(locked_dir) + "dirents/", None, 502, b""),
                (f"/d/{locked_dir}/", {"password": PASSWORD}, 200, b"dirPath"), (api.format(locked_dir) + "dirents/", None, 200, b"a.png"),
                (f"/d/{locked_dir}/files/?p=/n%261.txt", None, 200, b"\\u003Cscript"), (f"/d/{locked_dir}/files/?p=/a.png&dl=1", None, 302, b""),
                (f"/f/{files['read me.md']}/", None, 200, b"share-passwd-form"), (f"/f/{files['read me.md']}/", {"password": PASSWORD}, 200, b"fileContent"),
                (f"/seafhttp/f/{files['read me.md']}/", None, 200, b"# text"), (f"/u/d/{drop}/", {"password": PASSWORD}, 200, b"uploadLink"),
                (f"/api/v2.1/upload-links/{drop}/upload/", None, 200, b"upload_link"),
                (f"/api/v2.1/share-link-zip-task/?share_link_token={locked_dir}&path=/drop", None, 200, b"zip_token"),
                (done.format(drop), json.dumps({"file_path": "/shared/drop/up é.txt"}).encode(), 200, b"success"),
                (f"/d/{second}/", None, 200, b"share-passwd-form"), (f"/d/{second}/", {"password": PASSWORD, "csrfmiddlewaretoken": "x"}, 502, b"")):
            got = visitor.fetch(path, data, **({"Content_Type": "application/json"} if isinstance(data, bytes) else {}))
            assert got[0] == status and wanted in got[3], (path, got[:2], got[3][-300:])
        seen = {t: int(n) - int(before[t]) for t, n in counts().items() if n != before[t]}
        assert seen == {locked_dir: 1, files["read me.md"]: 1, drop: 1}, seen
    assert shell(stopped, check=False) == "stopped"
    log.info("Gunicorn stopped: protected links opened, refused and counted without Django")
    log.info("all protected link checks passed: %s", checked)
except Exception:
    log.error("\n".join(line for line in s.logs().splitlines() if "public" in line or "Error" in line)[-3000:])
    raise
finally:
    if popper:
        popper.kill()
    teardown(run)
