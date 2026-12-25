"""Compare the system admin panel in Hono with Seahub.

Reads run once through each. A write runs through Hono on one object and
through Seahub on its twin; the answers and every row that changed anywhere in
the databases must match. Everybody but current staff, staff with a lesser
role and forged requests must get nothing and change nothing on every route,
in Hono and in the Go service itself, and all of it must work with Gunicorn
stopped.

  python3 tests/docker/check_admin.py IMAGE

Requests with "Accept-Language: xx, en;q=0.5" or an extra cookie are the
reference: Hono leaves them to Seahub, and Django still renders English.
"""

import collections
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

log = logging.getLogger("check_admin")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
FORM = "application/x-www-form-urlencoded"
ADMIN = "/api/v2.1/admin/"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


direct = urllib.request.build_opener(NoRedirect)


def send(method, path, data=None, headers=None):
    request = urllib.request.Request(s.url + path, data=data, method=method, headers=headers or {})
    try:
        response = direct.open(request, timeout=90)
    except urllib.error.HTTPError as err:
        response = err
    return response, response.read()


def call(method, path, form=None, who=None, seahub=False, as_json=False, headers=None):
    """`who` is a token, "" for nobody, or a web session as (sessionid, csrf token). Return (status, backend, body)."""
    who = s.token if who is None else who
    if isinstance(who, tuple):
        head = {"Cookie": "sessionid=%s; sfcsrftoken=%s" % who, "Accept": "application/json, text/plain, */*",
                "Accept-Language": "xx, en;q=0.5" if seahub else "en-US,en;q=0.9", "X-CSRFToken": who[1]}
        if method != "GET":
            head["Origin"] = s.url
    else:
        head = {**({"Authorization": "Token " + who} if who else {}), **({"Cookie": "test=reference"} if seahub else {})}
    data = None
    if form is not None:
        data = (json.dumps(form) if as_json else urllib.parse.urlencode(form, doseq=True)).encode()
        head["Content-Type"] = "application/json" if as_json else FORM
    head = {k: v for k, v in {**head, **(headers or {})}.items() if v is not None}
    response, body = send(method, urllib.parse.quote(path, safe="/?&=%@+"), data, head)
    backend = "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub"
    return (response.status, backend,
            json.loads(body) if "json" in response.headers.get("Content-Type", "") else body.decode())


def seahub(method, path, form=None, who=None, **options):
    got = call(method, path, form, who, seahub=True, **options)
    assert got[0] < 300, (method, path, got)
    return got[2]


def url(path, **query):
    return path + ("?" + urllib.parse.urlencode(query) if query else "")


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 -NB seahub_db -e "$1"',
              "sh", statement)


def redis(*args):
    return sh("docker", "exec", s.name + "-redis", "redis-cli", *args)


def same(path, who=None, native=True, status=200):
    """A read must be equal in both, including the order of lists."""
    got, want = call("GET", path, who=who), call("GET", path, who=who, seahub=True)
    assert want[1] == "seahub" and got[1] == ("hono" if native else "seahub"), (path, got, want)
    assert (got[0], got[2]) == (want[0], want[2]) and status in (None, got[0]), (path, got, want)
    log.info("%s GET %s -> %s", "parity" if native else "fallback", path, got[0])
    return got[2]


def recent(column):
    return f"ABS(TIMESTAMPDIFF(SECOND, {column}, UTC_TIMESTAMP()))<900"


# Every table these endpoints touch, without ids and times.
TABLES = {
    "account": "email, is_staff, is_active, passwd='!' FROM ccnet_db.EmailUser",
    "role": "email, role FROM ccnet_db.UserRole",
    "group": "group_id, group_name, creator_name, parent_group_id FROM ccnet_db.`Group`",
    "member": "group_id, user_name, is_staff FROM ccnet_db.GroupUser",
    "structure": "group_id, path FROM ccnet_db.GroupStructure",
    "quota": "user, quota FROM seafile_db.UserQuota",
    "owner": "repo_id, owner_id FROM seafile_db.RepoOwner",
    "info": "repo_id, name, status FROM seafile_db.RepoInfo",
    "sync": "repo_id, email FROM seafile_db.RepoUserToken",
    "shared": "repo_id, from_email, to_email, permission FROM seafile_db.SharedRepo",
    "grouprepo": "repo_id, group_id, user_name, permission FROM seafile_db.RepoGroup",
    "public": "repo_id, permission FROM seafile_db.InnerPubRepo",
    "trash": "repo_id, repo_name, owner_id FROM seafile_db.RepoTrash",
    "virtual": "repo_id, origin_repo, path FROM seafile_db.VirtualRepo",
    "log": f"email, operation, detail, {recent('datetime')} FROM admin_log_adminlog",
    "profile": "user, nickname, intro, lang_code, login_id, contact_email, is_manually_set_contact_email, institution, list_in_address_book FROM profile_profile",
    "option": "email, option_key, option_val FROM options_useroptions",
    "token": "user FROM api2_token",
    "device": "user, platform, device_id, wiped_at IS NULL FROM api2_tokenv2",
    "link": "username, repo_id, path, s_type, permission FROM share_fileshare",
    "upload": "username, repo_id, path FROM share_uploadlinkshare",
    "extra": "repo_id, share_to, permission FROM share_extrasharepermission",
    "extragroup": "repo_id, group_id, permission FROM share_extragroupssharepermission",
    "custom": "repo_id, name FROM custom_share_permission",
    "social": "username, provider, uid FROM social_auth_usersocialauth",
    "login": "username FROM sysadmin_extra_userloginlog",
    "apitoken": "repo_id, app_name FROM repo_api_tokens",
    "autodelete": "repo_id, days FROM repo_auto_delete",
    "transfer": f"repo_id, org_id, from_user, `to`, operator, {recent('timestamp')} FROM RepoTransfer",
    "note": f"to_user, msg_type, detail, seen, {recent('timestamp')} FROM notifications_usernotification",
    "banner": "message, `primary` FROM notifications_notification",
    "sysnote": f"message, to_user, seen, {recent('created_at')} FROM notifications_sysusernotification",
    "activity": f"a.op_type, a.op_user, a.repo_id, a.path, a.detail, u.username, {recent('a.timestamp')} "
                "FROM Activity a LEFT JOIN UserActivity u ON u.activity_id=a.id",
    "adminrole": "email, role FROM role_permissions_adminrole",
    "setting": "constance_key, value FROM constance_config",
}


def snapshot():
    """The rows above, and how many rows each table of the three databases has, in case one was forgotten."""
    if not everything:
        everything.extend(f"{x[0]}.`{x[1]}`" for x in (r.split("\t") for r in db(
            """SELECT table_schema, table_name FROM information_schema.tables WHERE table_type='BASE TABLE'
            AND table_schema IN ('seahub_db', 'ccnet_db', 'seafile_db')""").splitlines()) if x[1] not in BACKGROUND)
    return collections.Counter(db(";".join([
        *(f"SELECT '{k}', {v}" for k, v in TABLES.items()), *(f"SELECT 'rows', '{t}', COUNT(*) FROM {t}" for t in everything)])).splitlines())


# Written by requests as such, or later by background jobs.
BACKGROUND = {"django_session", "base_userlastlogin", "UserActivityStat", "GarbageRepos", "RepoSize", "RepoFileCount", "FileHistory", "UserTrafficStat",
              "user_quota_usage", "org_quota_usage"}
everything = []


def quiet():
    """Wait for the activity rows that seafevents writes some time after a change to a library."""
    seen = None
    while seen != (seen := db("SELECT COUNT(*) FROM Activity")):
        time.sleep(1.5)


def norm(value, side):
    """Hide what differs between twins: their ids and names, and times."""
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False)
    for key, known in sorted(side.items(), key=lambda kv: -len(str(kv[1]))):
        text = re.sub(rf"(?<![\w-]){re.escape(str(known))}(?![\w-])", f"<{key}>", text)
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00", "TIME", text)


def changes(before, after, side):
    count = lambda x: {r.split("\t")[1]: int(r.split("\t")[2]) for r in x if r.startswith("rows\t")}  # noqa: E731
    old, new = count(before), count(after)
    return [*(f"{t} {new[t] - n:+}" for t, n in sorted(old.items()) if new[t] != n),
            *(sorted(norm("+" + r, side) for r in (after - before).elements() if not r.startswith("rows\t"))),
            *(sorted(norm("-" + r, side) for r in (before - after).elements() if not r.startswith("rows\t")))]


def twin(method, path, form, a, b, who=None, native=True, status=200, changed=True, learn=None, headers=None, as_json=False):
    """Send for `a` as usual and for `b` to Seahub, then compare the answers and all changed rows."""
    seen, answers = [], []
    for side, reference in ((a, False), (b, True)):
        if "libraries" in path:
            quiet()
        before = snapshot()
        fill = lambda v: v.format(**side) if isinstance(v, str) else [x.format(**side) for x in v]  # noqa: E731,B023
        got = call(method, ADMIN + fill(path), {k: fill(v) for k, v in form.items()} if form else form, who, reference, as_json, headers)
        if learn and got[0] < 300:
            learn(side, got[2])
        answers.append(got)
        if "libraries" in path:
            quiet()
        seen.append(changes(before, snapshot(), side))
    got, want = answers
    where = (method, path, form, got, want, "only Hono:", sorted(set(seen[0]) - set(seen[1])), "only Seahub:", sorted(set(seen[1]) - set(seen[0])))
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub", where
    assert got[0] == want[0] == status, where
    assert norm(got[2], a) == norm(want[2], b), where
    assert seen[0] == seen[1], where
    assert bool(seen[0]) == changed, where
    log.info("%s %s %s %s -> %s, %d rows", "parity" if native else "fallback", method, path, json.dumps(form, ensure_ascii=False), status, len(seen[0]))
    return got[2]


def refused(method, path, form, a, b, status, **options):
    return twin(method, path, form, a, b, native=False, status=status, changed=False, **options)


def login(email, password=None):
    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    browser.open(s.url + "/accounts/login/").read()
    csrf = next(c.value for c in jar if c.name == "sfcsrftoken")
    form = urllib.parse.urlencode({"csrfmiddlewaretoken": csrf, "login": email, "password": password or s.password, "next": "/"}).encode()
    browser.open(urllib.request.Request(s.url + "/accounts/login/", form, headers={"Referer": s.url + "/accounts/login/"})).read()
    found = {c.name: c.value for c in jar}
    return found["sessionid"], found["sfcsrftoken"]


def token(email, password=None, **device):
    data = urllib.parse.urlencode({"username": email, "password": password or s.password, **device}).encode()
    return s.api("POST", "/api2/auth-token/", data, auth=False)["token"]


def user(nick):
    """An account made by Seahub: its token, id and address."""
    email = nick + "@example.invalid"
    s.api("PUT", f"/api2/accounts/{email}/", urllib.parse.urlencode({"password": s.password, "email": email}).encode(),
          raw=True, headers={"Content-Type": FORM})
    key = token(email)
    return key, seahub("GET", "/api2/account/info/", who=key)["email"], email


def pair(nick):
    """Twin accounts with rows in every table that a deletion clears."""
    sides = []
    for letter in "ab":
        key, vid, email = user(nick + letter)
        sides.append({"key": key, "u": vid, "mail": email, "nick": nick + letter})
    return sides


def furnish(side):
    key, vid = side["key"], side["u"]
    repo = side["r"] = library(f"Own {side['nick']}", key)
    side["rn"] = f"Own {side['nick']}"
    seahub("POST", "/api/v2.1/share-links/", {"repo_id": repo, "path": "/"}, key)
    seahub("POST", "/api/v2.1/upload-links/", {"repo_id": repo, "path": "/"}, key)
    share(repo, bob[1], key)
    seahub("PUT", f"/api2/repos/{shared_lib}/dir/shared_items/?p=/", {"share_type": "user", "username": vid, "permission": "admin"})
    seahub("GET", f"/api2/repos/{repo}/download-info/", who=key)
    side["d"] = str(uuid.uuid4()).upper()
    token(side["mail"], platform="ios", device_id=side["d"], device_name="Phone", client_version="1", platform_version="1")
    db(f"""INSERT INTO repo_api_tokens (repo_id, app_name, token, generated_at, generated_by, last_access, permission)
          VALUES ('{repo}', 'app', SHA1('{repo}'), NOW(), '{vid}', NOW(), 'rw');
        INSERT INTO repo_auto_delete (repo_id, days) VALUES ('{repo}', 9);
        INSERT INTO options_useroptions (email, option_key, option_val) VALUES ('{vid}', 'custom', 'x');
        INSERT INTO sysadmin_extra_userloginlog (username, login_date, login_ip, login_success) VALUES ('{vid}', NOW(), '10.0.0.1', 1)""")
    return side


def library(title, who=None):
    return seahub("POST", "/api2/repos/", {"name": title}, who)["repo_id"]


def share(repo, to, who=None, permission="rw", path="/"):
    kind = {"share_type": "group", "group_id": to} if isinstance(to, int) else {"share_type": "user", "username": to}
    seahub("PUT", f"/api2/repos/{repo}/dir/shared_items/?p={path}", {**kind, "permission": permission}, who)


def group(title, owner=None):
    return seahub("POST", "/api/v2.1/groups/", {"name": title}, owner)["id"]


def upload(repo, file, data, who=None):
    link = seahub("GET", f"/api2/repos/{repo}/upload-link/?p=/", who=who)
    bound = uuid.uuid4().hex
    body = (f'--{bound}\r\nContent-Disposition: form-data; name="parent_dir"\r\n\r\n/\r\n--{bound}\r\n'
            f'Content-Disposition: form-data; name="file"; filename="{file}"\r\nContent-Type: text/plain\r\n\r\n').encode() + data + f"\r\n--{bound}--\r\n".encode()
    response, raw = send("POST", urllib.parse.urlparse(link).path, body, {"Content-Type": "multipart/form-data; boundary=" + bound})
    assert response.status == 200, raw


def page(path, session, reference=False):
    head = {"Cookie": "sessionid=%s; sfcsrftoken=%s" % session if session else "x=1", "Accept": "text/html,*/*;q=0.8",
            "Accept-Language": "xx, en;q=0.5" if reference else "en-US,en;q=0.9", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"}
    response, body = send("GET", path, None, head)
    html = re.sub(r'csrfToken: "[A-Za-z0-9]{64}"', "CSRF", body.decode())
    kept = {k: response.headers.get(k) for k in ("Content-Type", "Content-Language", "Location", "Vary", "Cache-Control")}
    kept["Set-Cookie"] = re.sub("expires=[^;]+; ", "", response.headers.get("Set-Cookie") or "")
    return response.status, "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub", kept, html


def same_page(path, session, native=True, status=200):
    got, want = page(path, session), page(path, session, True)
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub" and got[0] == want[0] == status, (path, got[:3], want[:3])
    assert got[2:] == want[2:], (path, got[2], want[2])
    log.info("%s page %s -> %s", "parity" if native else "fallback", path, status)
    return got[3]


def restart(settings):
    exported = "/run/seafile-public/web.json"
    sh("docker", "exec", name, "sh", "-c", f"printf '%s' \"$1\" >> /opt/seafile/conf/seahub_settings.py; rm -f {exported}; "
       "for i in 1 2 3; do /opt/seafile/seafile-server-latest/seahub.sh restart && exit; sleep 2; done; exit 1", "sh", settings)
    wait_until("web settings", lambda: sh("docker", "exec", name, "ls", exported), timeout=60, interval=1)
    wait_until("Seahub", lambda: call("GET", "/api2/account/info/", seahub=True)[0] == 200, timeout=60, interval=1)


def go(who, op, **args):
    """Ask the Go service directly, as Hono would for this account."""
    body = json.dumps({"user": who, "op": op, **args})
    return sh("docker", "exec", name, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--unix-socket", "/run/seafile-native/rpc.sock",
              "-X", "POST", "-d", body, "http://localhost/w/admin")


logging.basicConfig(level=logging.INFO, format="%(message)s")
logging.getLogger("disposable").setLevel(logging.WARNING)


def checks():
    global bob, shared_lib
    s.start()
    alice, bob, carol = (user(n) for n in ("alice", "bob", "carol"))
    me = seahub("GET", "/api2/account/info/")["email"]
    web, alice_web = login(s.email), login(alice[2])
    token(carol[2], platform="android", device_id="a1b2c3d4e5f60718", device_name="Pixel", client_version="3", platform_version="14")
    db(f"""UPDATE profile_profile SET nickname=' Änne \\"Q\\" ', login_id='annie_1' WHERE user='{carol[1]}';
        INSERT INTO social_auth_usersocialauth (username, provider, uid) VALUES ('{carol[1]}', 'test', 'c1')""")
    token(bob[2], platform="linux", device_id="d" * 40, device_name="Büro", client_version="9.0.1", platform_version="6")
    shared_lib, team = library("Shared ü"), group("Team ü", alice[0])
    upload(shared_lib, "note.txt", b"hello admin")
    seahub("POST", f"/api2/repos/{shared_lib}/dir/?p=/Sub", {"operation": "mkdir"})
    alice_lib = library("Alice's", alice[0])
    share(shared_lib, alice[1], permission="r")
    share(shared_lib, bob[1], path="/Sub")
    share(alice_lib, bob[1], alice[0])
    share(alice_lib, team, alice[0], "r")
    seahub("POST", f"/api/v2.1/groups/{team}/members/", {"email": bob[1]}, alice[0])
    file_link = seahub("POST", "/api/v2.1/share-links/", {"repo_id": shared_lib, "path": "/note.txt"})["token"]
    seahub("POST", "/api/v2.1/share-links/", {"repo_id": alice_lib, "path": "/", "expire_days": 5}, alice[0])
    upload_link = seahub("POST", "/api/v2.1/upload-links/", {"repo_id": shared_lib, "path": "/Sub"})["token"]
    seahub("POST", ADMIN + "sys-user-notifications/", {"msg": "Plain <b> ü", "username": alice[1]})
    gone = library("In trash", bob[0])
    seahub("DELETE", f"/api2/repos/{gone}/", who=bob[0])
    redis("FLUSHALL")

    # Accounts that lost what made them admins, with the token and session they still hold.
    former, disabled, auditor, late = user("former"), user("disabled"), user("auditor"), user("late")
    late_web = login(late[2])  # Not staff at its login, so without sudo mode.
    db(f"UPDATE ccnet_db.EmailUser SET is_staff=1 WHERE email IN ('{former[1]}', '{disabled[1]}', '{auditor[1]}', '{late[1]}')")
    former_web, disabled_web, auditor_web = login(former[2]), login(disabled[2]), login(auditor[2])
    assert all(call("GET", ADMIN + "users/", who=w)[:2] == (200, "hono") for w in (former[0], former_web, disabled[0], disabled_web, late[0]))
    db(f"""UPDATE ccnet_db.EmailUser SET is_staff=0 WHERE email='{former[1]}';
        UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{disabled[1]}';
        INSERT INTO role_permissions_adminrole (email, role) VALUES ('{auditor[1]}', 'audit_admin')""")

    # 1. The gate, on every route. The last column is the right an auditor lacks.
    U, L, G = f"users/{bob[1]}/", f"libraries/{alice_lib}/", f"groups/{team}/"
    note = db("SELECT id FROM notifications_sysusernotification")
    db("INSERT INTO notifications_notification (message, `primary`) VALUES ('Hidden', 0)")
    banner = db("SELECT id FROM notifications_notification")
    ROUTES = [
        ("GET", "sysinfo/", None, None), ("GET", "web-settings/", None, 1), ("GET", "devices/", None, 1),
        ("GET", "sys-notifications/", None, 1), ("GET", "sys-user-notifications/", None, None), ("GET", "share-links/", None, 1),
        ("GET", f"share-links/{file_link}/", None, 1), ("GET", "upload-links/", None, 1), ("GET", f"upload-links/{upload_link}/", None, 1),
        ("GET", "admin-users/", None, 1), ("GET", "users/", None, 1), ("GET", "users/?order_by=quota_usage", None, 1),
        ("GET", "search-user/?query=ali", None, 1), ("GET", U, None, 1),
        *(("GET", U + x + "/", None, 1) for x in ("groups", "share-links", "upload-links", "beshared-repos", "shared-repos", "shared-folders")),
        ("GET", "libraries/", None, 1), ("GET", "libraries/?name=ali", None, 1), ("GET", L, None, 1), ("GET", "search-library/?query=a", None, 1),
        ("GET", "trash-libraries/", None, 1), ("GET", "groups/", None, 1), ("GET", "groups/?name=Team", None, 1),
        ("GET", "search-group/?query=team", None, 1), ("GET", G + "members/", None, 1), ("GET", G + "libraries/", None, 1),
        ("POST", "user-list/", {"user_id_list": [bob[1]]}, None),
        ("DELETE", "devices/", {"platform": "linux", "device_id": "d" * 40, "user": bob[1]}, None),
        ("POST", "sys-notifications/", {"msg": "Hacked"}, 1), ("PUT", f"sys-notifications/{banner}/", None, 1), ("DELETE", f"sys-notifications/{banner}/", None, 1),
        ("POST", "sys-user-notifications/", {"msg": "Hacked", "username": bob[1]}, None), ("DELETE", f"sys-user-notifications/{note}/", None, None),
        ("DELETE", f"share-links/{file_link}/", None, 1), ("DELETE", f"upload-links/{upload_link}/", None, 1),
        ("POST", "users/", {"email": "evil@example.invalid", "password": "pw", "is_staff": "true"}, 1),
        ("PUT", U, {"is_staff": "true"}, 1), ("PUT", U, {"password": "stolen"}, 1), ("PUT", U + "reset-password/", None, 1), ("DELETE", U, None, 1),
        ("POST", "admin-users/batch/", {"email": bob[1]}, 1), ("POST", "users/batch/", {"email": bob[1], "operation": "delete-user"}, 1),
        ("POST", "libraries/", {"name": "Hacked"}, 1), ("PUT", L, {"name": "Hacked"}, 1), ("PUT", L, {"owner": bob[1]}, 1), ("DELETE", L, None, 1),
        ("PUT", f"trash-libraries/{gone}/", None, 1), ("DELETE", f"trash-libraries/{gone}/", None, 1), ("DELETE", "trash-libraries/", None, 1),
        ("POST", "groups/", {"group_name": "Hacked"}, 1), ("PUT", G, {"new_owner": bob[1]}, 1), ("PUT", G, {"name": "Hacked"}, 1), ("DELETE", G, None, 1),
        ("POST", G + "members/", {"email": carol[1]}, 1), ("PUT", G + f"members/{bob[1]}/", {"is_admin": "true"}, 1),
        ("DELETE", G + f"members/{bob[1]}/", None, 1), ("DELETE", G + f"libraries/{alice_lib}/", None, 1),
    ]
    everybody = {"nobody": "", "user token": alice[0], "user session": alice_web, "former staff token": former[0], "former staff session": former_web,
                 "disabled staff token": disabled[0], "disabled staff session": disabled_web, "auditor token": auditor[0], "auditor session": auditor_web}
    before = snapshot()

    def denied(label, method, path, form, who, headers=None):
        got = call(method, ADMIN + path, form, who, headers=headers, as_json="user_id_list" in (form or {}))
        assert got[1] == "seahub" and got[0] in (401, 403), (label, method, path, got)
        text = json.dumps(got[2])
        assert len(text) < 200 and not any(x in text for x in (alice[1], bob[1], carol[1], alice_lib, shared_lib, file_link)), (label, path, got)

    count = 0
    for label, who in everybody.items():
        for method, path, form, right in ROUTES:
            if right or "auditor" not in label:
                denied(label, method, path, form, who)
                count += 1
        assert snapshot() == before, label
        log.info("%s: denied everywhere, nothing changed", label)
    for label, headers in {"no CSRF token": {"X-CSRFToken": None}, "wrong CSRF token": {"X-CSRFToken": "b" * 32}, "other origin": {"Origin": "https://evil.test"},
                           "no CSRF cookie": {"Cookie": "sessionid=" + web[0]}}.items():
        for method, path, form, _ in ROUTES:
            if method != "GET":
                denied(label, method, path, form, web, headers)
                count += 1
        assert snapshot() == before, label
        log.info("%s: every write denied, nothing changed", label)
    # Roles with some of the rights: ask Seahub about something that does not exist, then try the real thing in Hono.
    for role in ("daily_admin", "system_admin"):
        db(f"UPDATE role_permissions_adminrole SET role='{role}' WHERE email='{auditor[1]}'")
        before, lacks = snapshot(), 0
        for method, path, form, _ in ROUTES:
            missing = path
            for real, fake in ((bob[1], "missing@example.invalid"), (alice_lib, str(uuid.UUID(int=0))), (gone, str(uuid.UUID(int=0))), (file_link, "abcdef"),
                               (upload_link, "abcdef"), (f"groups/{team}/", "groups/999999/"), (f"notifications/{banner}/", "notifications/999999/"),
                               (f"notifications/{note}/", "notifications/999999/")):
                missing = missing.replace(real, fake)
            if missing == "trash-libraries/" and method == "DELETE":
                missing += "?x"
                form = {"owner": "missing@example.invalid"}
            allowed = call(method, ADMIN + missing, {} if form and "owner" not in form else form, auditor_web, seahub=True)
            if allowed[0] == 403:
                denied(role, method, path, form, auditor_web)
                lacks += 1
            elif method == "GET" and "search-user" not in path:  # see the reads
                assert call(method, ADMIN + path, None, auditor_web)[:2] == (200, "hono"), (role, path)
        assert snapshot() == before and 0 < lacks < len(ROUTES), (role, lacks, snapshot() - before, before - snapshot())
        log.info("%s: refused on exactly the %d routes where Seahub refuses", role, lacks)
    db(f"UPDATE role_permissions_adminrole SET role='audit_admin' WHERE email='{auditor[1]}'")
    before = snapshot()
    # The token and session of an admin together, and a role that is not known, also belong to Seahub.
    assert call("GET", ADMIN + "users/", who=web, headers={"Authorization": "Token " + s.token})[1] == "seahub"
    db(f"UPDATE role_permissions_adminrole SET role='invented' WHERE email='{auditor[1]}'")
    denied("unknown role", "GET", "users/", None, auditor[0])
    db(f"UPDATE role_permissions_adminrole SET role='audit_admin' WHERE email='{auditor[1]}'")
    same(ADMIN + "sysinfo/", auditor[0])

    OPS = """check sysinfo superusers search-users users usage owned user-groups shared-in shared-out libraries search-libraries library trash groups
        search-groups group group-libraries targets user-add user-update user-quota user-delete unlink group-create group-rename group-transfer group-delete
        group-add group-check-add group-admin group-remove group-unshare library-create library-update library-delete library-public library-transfer
        library-moved trash-empty trash-restore trash-delete""".split()
    source = sh("sh", "-c", 'sed -n "/^func webAdminRead/,\\$p" "$1"', "sh", __file__.replace("tests/docker/check_admin.py", "fileserver/webapi_admin.go"))
    known = {op for line in re.findall(r"^\tcase (.+):$", source, re.M) for op in re.findall(r'"([^"]+)"', line)}
    assert known == set(OPS), known ^ set(OPS)
    args = dict(email=bob[1], emails=[bob[1]], group=team, repo=alice_lib, name="x", owner=bob[1], password="pw", staff=True, active=True, limit=10)
    for who in (alice[1], former[1], disabled[1], "", me.upper(), "missing@example.invalid"):
        assert {op: go(who, op, **args) for op in OPS} == dict.fromkeys(OPS, "503"), who
    assert go(me, "check") == "200" and go(me, "nonsense") == "503" and snapshot() == before
    log.info("GATE: %d HTTP denials on %d routes and %d denials in Go, nothing changed", count, len(ROUTES), 6 * len(OPS))

    # 2. Pages.
    PAGES = ["/sys/info/", "/sys/users/", "/sys/users/admins/", f"/sys/users/{bob[1]}/", f"/sys/users/{bob[1]}/groups/", "/sys/all-libraries/",
             f"/sys/libraries/{shared_lib}/Shared/Sub/", f"/sys/groups/{team}/members/", "/sys/web-settings/", "/sys/statistics/file/", "/sys/share-links/"]
    for path in PAGES:
        assert "is_default_admin:  true" in same_page(path, web)
    assert "is_default_admin:  false" in same_page("/sys/info/", auditor_web)
    same_page("/sys/users/?page=2", web)
    for session in (alice_web, former_web):
        same_page("/sys/users/", session, native=False, status=404)
    for session in (None, disabled_web):
        assert page("/sys/users/", session)[:2] == (302, "seahub") and "/accounts/login/" in page("/sys/users/", session)[2]["Location"]
    for path in PAGES[:5]:
        same_page(path, late_web, status=302)
        assert page(path, late_web)[2]["Location"] == "/sys/sudo/?next=" + urllib.parse.quote(path)
    same_page("/sys/users/?page=2", late_web, native=False, status=302)
    same_page("/sys/libraries/" + shared_lib + "/%C3%BC/", late_web, native=False, status=302)
    assert page("/sys/sudo/", late_web)[:2] == (200, "hono")
    # Seahub checks sudo mode for pages only.
    same(ADMIN + "users/", late_web)
    log.info("PAGES: shells, roles, sudo mode and denials match Seahub")

    # 3. Reads, with a token and with a session.
    # The address of an account without its own depends on what Seahub has cached.
    same(ADMIN + "search-user/?query=ali", native=False)
    db(f"INSERT INTO profile_profile (user, nickname, intro, contact_email, list_in_address_book, is_manually_set_contact_email) "
       f"VALUES ('{me}', '', '', 'chief@example.invalid', 0, 0)")
    redis("FLUSHALL")
    for who in (s.token, web):
        for path in [p for m, p, _, _ in ROUTES if m == "GET"]:
            same(ADMIN + path, who)
    for query in ({"page": 1, "per_page": 3}, {"page": 2, "per_page": 3}, {"page": 99}, {"is_active": 0}, {"is_active": 1}, {"role": "default"}, {"role": "guest"}):
        same(url(ADMIN + "users/", **query))
    for query in ({"direction": "asc"}, {"direction": "desc", "is_active": 1, "per_page": 4}, {"page": 2, "per_page": 4}, {"role": "default"}):
        same(url(ADMIN + "users/", order_by="quota_usage", **query))
    for query in ("example", "auth.local", "nne", "annie", "zzz", "%", "a_b"):
        same(url(ADMIN + "search-user/", query=query))
        for number in (1, 2, 3):
            same(url(ADMIN + "search-user/", query=query, page=number, per_page=3))
    for target in (me, alice[1], carol[1], disabled[1]):
        same(ADMIN + f"users/{target}/")
        for x in ("groups", "share-links", "upload-links", "beshared-repos", "shared-repos", "shared-folders"):
            same(ADMIN + f"users/{target}/{x}/")
    same(ADMIN + "users/missing@example.invalid/", native=False, status=404)
    for query in ({"per_page": 1}, {"page": 2, "per_page": 1}, {"order_by": "size"}, {"order_by": "file_count"}, {"owner": alice[1]}, {"name": "ü", "owner": me},
                  {"name": "nothing"}):
        same(url(ADMIN + "libraries/", **query))
    for query in ({"query": "SHARED"}, {"query": alice_lib[:4]}, {"query": "a", "per_page": 1}, {"query": "a", "page": 2, "per_page": 1}, {"query": "zz", "page": 3}):
        same(url(ADMIN + "search-library/", **query))
    same(url(ADMIN + "libraries/", order_by="bad"), native=False, status=400)
    same(url(ADMIN + "search-library/", query=""), native=False, status=400)
    same(ADMIN + f"libraries/{gone}/", native=False, status=404)
    for query in ({"owner": bob[1]}, {"owner": alice[1]}, {"per_page": 1}):
        same(url(ADMIN + "trash-libraries/", **query))
    for query in ({"per_page": 1}, {"name": "nope"}):
        same(url(ADMIN + "groups/", **query))
    same(url(ADMIN + G + "members/", page=2, per_page=1))
    same(ADMIN + "groups/999999/members/", native=False, status=404)
    for kind in ("share", "upload"):
        for query in ({"order_by": "ctime", "direction": "asc"}, {"order_by": "view_cnt", "per_page": 1}, {"page": 2, "per_page": 1}):
            same(url(ADMIN + kind + "-links/", **query))
        same(ADMIN + kind + "-links/abcdef/", native=False, status=404)
    for query in ({"platform": "desktop"}, {"platform": "mobile"}, {"per_page": 1}, {"platform": "x"}):
        same(url(ADMIN + "devices/", **query))
    same(ADMIN + "users/?page=x", native=False)
    for path in ("logs/login-logs/", "logs/file-access-logs/", "logs/file-update-logs/", "admin-logs/", "admin-role/?email=" + me):
        same(ADMIN + path, native=False, status=None)
    log.info("READS: all match Seahub")

    # 4. Users.
    def learn(side, body):
        side["new"] = body["email"]
    new = [{"mail": f"New{x}@example.invalid", "nick": f"New{x}", "l": f"login{x}"} for x in "AB"]
    twin("POST", "users/", {"email": "{mail}", "password": "first-pw", "name": " Nöw ", "login_id": "{l}", "quota_total": "7"}, *new, learn=learn)
    assert login(new[0]["mail"], "first-pw") and all(token(x["l"], "first-pw") for x in new)
    refused("POST", "users/", {"email": "{mail}", "password": "x"}, *new, status=400)
    refused("POST", "users/", {"email": "other@example.invalid", "password": "x", "login_id": "{l}"}, *new, status=400)
    for bad in ({"email": "bad", "password": "x"}, {"email": "ok@example.invalid"}, {"email": "ok@example.invalid", "password": "x", "is_staff": "maybe"},
                {"email": "ok@example.invalid", "password": "x", "name": "a/b"}, {"email": "ok@example.invalid", "password": "x", "quota_total": "-1"}):
        refused("POST", "users/", bad, *new, status=400)
    new2 = [{"mail": f"staff{x}@example.invalid", "nick": f"staff{x}"} for x in "AB"]
    twin("POST", "users/", {"email": "{mail}", "password": "first-pw", "is_staff": "true", "is_active": "false"}, *new2, who=web, learn=learn, as_json=True)
    USER = "users/{new}/"
    for form in ({"name": "Renamed ü"}, {"name": ""}, {"login_id": "{l}.x"}, {"contact_email": "{l}.mail@example.invalid"}, {"quota_total": "12"}, {"quota_total": "0"},
                 {"is_staff": "true"}, {"is_staff": "false"}):
        same(ADMIN + USER.format(**new[0]))
        twin("PUT", USER, form, *new, who=web)
        same(ADMIN + USER.format(**new[0]))
    twin("PUT", USER, {"password": "second-pw"}, *new)
    assert login("loginA.mail@example.invalid", "second-pw")
    refused("PUT", USER, {"login_id": "annie_1"}, *new, status=400)
    refused("PUT", USER, {"contact_email": "nonsense"}, *new, status=400)
    refused("PUT", USER, {"is_active": "nonsense"}, *new, status=400)
    refused("PUT", "users/missing@example.invalid/", {"name": "x"}, *new, status=404)

    old = [furnish(x) for x in pair("older")]
    same(ADMIN + f"users/{old[0]['u']}/shared-repos/")
    quiet()
    twin("PUT", "users/{u}/", {"is_active": "false"}, *old)
    assert call("GET", "/api2/account/info/", who=old[0]["key"])[0] == 401
    twin("PUT", "users/{u}/", {"is_active": "true", "keep_sharing": "true"}, *old)
    twin("PUT", "users/{u}/", {"is_active": "false", "keep_sharing": "false"}, *old, who=web)
    twin("PUT", "users/{u}/", {"is_active": "true"}, *old)

    passwords = []

    def hide(side, body):
        passwords.append(body["new_password"])
        side["pw"] = body["new_password"]
    twin("PUT", "users/{u}/reset-password/", None, *old, learn=hide)
    assert re.fullmatch("[A-Za-z0-9]{10}", passwords[0]) and all(token(x["mail"], x["pw"]) for x in old)
    # An account that signs in elsewhere is up to Seahub.
    assert call("PUT", ADMIN + f"users/{carol[1]}/reset-password/")[:2] == (200, "seahub")
    twin("POST", "admin-users/batch/", {"email": ["{u}", "missing@example.invalid"]}, *old)
    twin("POST", "users/batch/", {"email": ["{u}", "missing@example.invalid"], "operation": "set-quota", "quota_total": "3"}, *old, who=web)
    twin("PUT", "users/{u}/", {"is_staff": "false"}, *old)
    quiet()
    twin("DELETE", "users/{u}/", None, *old)
    assert call("GET", "/sys/users/", who=old[0]["key"])[1] == "seahub"
    refused("DELETE", "users/{u}/", None, *old, status=404)
    batch = [[furnish(x) for x in pair(n)] for n in ("batch", "second")]
    sides = [{**batch[0][i], **{k + "2": v for k, v in batch[1][i].items()}} for i in range(2)]
    quiet()
    twin("POST", "users/batch/", {"email": ["{u}", "{u2}", "missing@example.invalid"], "operation": "delete-user"}, *sides, who=web)
    refused("POST", "users/batch/", {"email": ["{new}"], "operation": "nonsense"}, *new, status=400)
    log.info("USERS: create, edit, disable, reset and delete match Seahub")

    # 5. Libraries.
    def learn_id(side, body):
        side["r"] = body["id"]
    libs = [{"n": "Made A"}, {"n": "Made B"}]
    twin("POST", "libraries/", {"name": "{n}", "owner": alice[1]}, *libs, learn=learn_id)
    mine = [{"n": "Mine A"}, {"n": "Mine B"}]
    twin("POST", "libraries/", {"name": "{n}"}, *mine, who=web, learn=learn_id)
    refused("POST", "libraries/", {"name": "a/b"}, *libs, status=400)
    refused("POST", "libraries/", {"name": "{n}", "owner": "missing@example.invalid"}, *libs, status=404)
    twin("PUT", "libraries/{r}/", {"status": "read-only"}, *libs)
    twin("PUT", "libraries/{r}/", {"status": "normal"}, *libs, who=web)
    for side in libs:
        side["n2"] = side["n"].replace("Made", "Renamed")
    twin("PUT", "libraries/{r}/", {"name": "{n2}"}, *libs)
    refused("PUT", "libraries/{r}/", {"status": "bad"}, *libs, status=400)
    refused("PUT", "libraries/{r}/", {"owner": alice[1]}, *libs, status=400)
    refused("PUT", "libraries/{r}/", {"owner": "missing@example.invalid"}, *libs, status=404)
    for side in libs:
        repo = side["r"]
        seahub("POST", f"/api2/repos/{repo}/dir/?p=/Sub", {"operation": "mkdir"}, alice[0])
        share(repo, bob[1], alice[0])
        share(repo, carol[1], alice[0], path="/Sub")
        share(repo, team, alice[0], "r")
        seahub("POST", "/api/v2.1/share-links/", {"repo_id": repo, "path": "/"}, alice[0])
        seahub("POST", "/api/v2.1/upload-links/", {"repo_id": repo, "path": "/"}, alice[0])
        seahub("GET", f"/api2/repos/{repo}/download-info/", who=alice[0])
        side["v"] = db(f"SELECT repo_id FROM seafile_db.VirtualRepo WHERE origin_repo='{repo}'")
        db(f"INSERT INTO seafile_db.InnerPubRepo (repo_id, permission) VALUES ('{repo}', 'r')")
    twin("PUT", "libraries/{r}/", {"owner": carol[1], "reshare": "true"}, *libs)
    twin("PUT", "libraries/{r}/", {"owner": bob[1]}, *libs, who=web)
    twin("DELETE", "libraries/{r}/", None, *libs)
    refused("PUT", "libraries/{r}/", {"name": "x"}, *libs, status=404)
    twin("PUT", "trash-libraries/{r}/", None, *libs)
    refused("PUT", "trash-libraries/{r}/", None, *libs, status=404)
    twin("DELETE", "libraries/{r}/", None, *libs, who=web)
    twin("DELETE", "trash-libraries/{r}/", None, *libs)
    twin("DELETE", "libraries/{r}/", None, *mine)
    for owner in ({"owner": bob[1]}, None):
        left = []
        for reference in (False, True):
            for who in (alice[0], bob[0]):
                seahub("DELETE", f"/api2/repos/{library('Waste', who)}/", who=who)
            got = call("DELETE", ADMIN + "trash-libraries/", owner, seahub=reference)
            assert got == (200, "seahub" if reference else "hono", {"success": True}), got
            left.append(sorted(re.sub(r"[0-9a-f-]{36}", "ID", r) for r in db("SELECT repo_id, repo_name, owner_id FROM seafile_db.RepoTrash").splitlines()))
            if not reference:
                db("DELETE FROM seafile_db.RepoTrash WHERE repo_name='Waste'")
        assert left[0] == left[1] and any("Waste" in x for x in left[0]) == bool(owner), left
    log.info("LIBRARIES: create, change, transfer, delete and trash match Seahub")

    # 6. Groups.
    def learn_group(side, body):
        side["g"] = body["id"]
    groups = [{"n": "Crew A"}, {"n": "Crew B"}]
    twin("POST", "groups/", {"group_name": "{n}", "group_owner": alice[1]}, *groups, status=201, learn=learn_group)
    refused("POST", "groups/", {"group_name": "{n}"}, *groups, status=400)
    refused("POST", "groups/", {"group_name": "a/b"}, *groups, status=400)
    refused("POST", "groups/", {"group_name": "Free", "group_owner": "missing@example.invalid"}, *groups, status=404)
    M = "groups/{g}/members/"
    twin("POST", M, {"email": [bob[1], carol[1], alice[1], "missing@example.invalid"]}, *groups)
    twin("PUT", M + bob[1] + "/", {"is_admin": "true"}, *groups, who=web)
    twin("PUT", M + bob[1] + "/", {"is_admin": "false"}, *groups)
    refused("PUT", M + bob[1] + "/", {"is_admin": "x"}, *groups, status=400)
    refused("PUT", M + late[1] + "/", {"is_admin": "true"}, *groups, status=400)
    for side in groups:
        share(alice_lib, side["g"], alice[0])
        same(ADMIN + f"groups/{side['g']}/libraries/")
    twin("DELETE", "groups/{g}/libraries/" + alice_lib + "/", None, *groups)
    twin("DELETE", M + carol[1] + "/", None, *groups, who=web)
    refused("DELETE", M + alice[1] + "/", None, *groups, status=403)
    twin("PUT", "groups/{g}/", {"new_owner": carol[1]}, *groups)
    refused("PUT", "groups/{g}/", {"new_owner": carol[1]}, *groups, status=400)
    for side in groups:
        side["n2"] = side["n"].replace("Crew", "Band")
    twin("PUT", "groups/{g}/", {"name": "{n2}"}, *groups, who=web)
    refused("PUT", "groups/{g}/", {"name": "Team ü"}, *groups, status=400)
    # Seahub acts for a group whose owner is disabled as well.
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{carol[1]}'")
    twin("POST", M, {"email": late[1]}, *groups)
    twin("DELETE", M + late[1] + "/", None, *groups)
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{carol[1]}'")
    db(";".join(f"INSERT INTO share_extragroupssharepermission (repo_id, group_id, permission) VALUES ('{alice_lib}', {x['g']}, 'admin')" for x in groups))
    twin("DELETE", "groups/{g}/", None, *groups)
    log.info("GROUPS: create, members, transfer, rename and delete match Seahub")

    # 7. Links, devices and notifications.
    for kind, path in (("share", "/note.txt"), ("upload", "/Sub")):
        tokens = []
        for i in range(2):
            repo = library(f"Links {i}")
            upload(repo, "note.txt", b"x")
            seahub("POST", f"/api2/repos/{repo}/dir/?p=/Sub", {"operation": "mkdir"})
            tokens.append({"r": repo, "t": seahub("POST", f"/api/v2.1/{kind}-links/", {"repo_id": repo, "path": path})["token"]})
        quiet()
        twin("DELETE", kind + "-links/{t}/", None, *tokens, who=web if kind == "share" else None)
        twin("DELETE", kind + "-links/{t}/", None, *tokens, native=False, changed=False)
    for wipe, platform, device in ((None, "linux", "a" * 40), ("true", "windows", "b" * 40), ("true", "ios", "E" * 36)):
        ends = [{"u": alice[1], "mail": alice[2]}, {"u": bob[1], "mail": bob[2]}]
        for x in ends:
            token(x["mail"], platform=platform, device_id=device, device_name="PC", client_version="9", platform_version="1")
            if platform != "ios":
                db(f"""INSERT INTO seafile_db.RepoUserToken (repo_id, email, token) VALUES ('{alice_lib}', '{x["u"]}', SHA1(UUID()));
                    INSERT INTO seafile_db.RepoTokenPeerInfo (token, peer_id, peer_ip, peer_name, sync_time)
                    SELECT token, '{device}', '10.0.0.1', 'PC', 1 FROM seafile_db.RepoUserToken ORDER BY id DESC LIMIT 1""")
        twin("DELETE", "devices/", {"platform": platform, "device_id": device, "user": "{u}", **({"wipe_device": wipe} if wipe else {})}, *ends)
    refused("DELETE", "devices/", {"platform": "linux", "device_id": "a" * 40}, {}, {}, status=400)

    def learn_note(side, body):
        side["i"] = body["notification"]["id"]
    notes = [{"m": "Note A"}, {"m": "Note B"}]
    twin("POST", "sys-user-notifications/", {"msg": "{m} <i>", "username": alice[1]}, *notes, learn=learn_note)
    twin("DELETE", "sys-user-notifications/{i}/", None, *notes, who=web)
    refused("DELETE", "sys-user-notifications/{i}/", None, *notes, status=404)
    twin("POST", "sys-user-notifications/", {"msg": "see www.example.com {m}", "username": alice[1]}, *notes, native=False, learn=learn_note)
    same(ADMIN + "sys-user-notifications/", native=False)
    twin("DELETE", "sys-user-notifications/{i}/", None, *notes)
    banners = [{"m": "Banner A"}, {"m": "Banner B"}]
    twin("POST", "sys-notifications/", {"msg": "{m}"}, *banners, who=web, learn=learn_note)
    twin("DELETE", "sys-notifications/{i}/", None, *banners)
    log.info("LINKS, DEVICES, NOTIFICATIONS: match Seahub")

    # 8. A changed web setting or a configured mail server hands the panel or its mails to Seahub.
    seahub("PUT", ADMIN + "web-settings/", {"ENABLE_SIGNUP": "1"})
    assert call("GET", ADMIN + "users/")[1] == "seahub" and page("/sys/info/", web)[1] == "seahub"
    restart("\nENABLE_SUDO_MODE = False\nEMAIL_HOST = '127.0.0.1'\nEMAIL_PORT = 9\n")
    same_page("/sys/users/", late_web)
    same(ADMIN + "web-settings/")
    mailed = [{"mail": f"mailed{x}@example.invalid", "nick": f"mailed{x}"} for x in "AB"]
    twin("POST", "users/", {"email": "{mail}", "password": "first-pw"}, *mailed, native=False, learn=learn)
    twin("PUT", USER, {"is_active": "true"}, *mailed, native=False, changed=False)
    assert call("PUT", ADMIN + USER.format(**mailed[0]) + "reset-password/")[1] == "seahub"
    twin("DELETE", USER, None, *mailed)
    log.info("SETTINGS: web settings, sudo mode and mail are respected")

    # 9. Without Django.
    restart("\ndel EMAIL_HOST, EMAIL_PORT\nENABLE_SUDO_MODE = True\n")
    lib, crew, account = library("Alone"), group("On its own", alice[0]), user("alone1")
    sh("docker", "exec", name, "sh", "-c", "kill -TERM $(cat /opt/seafile/pids/seahub.pid)")
    wait_until("Gunicorn stop", lambda: call("GET", ADMIN + "users/", seahub=True)[0] == 502, timeout=60, interval=1)
    for who in (s.token, web):
        for path in [p for m, p, _, _ in ROUTES if m == "GET"]:
            assert call("GET", ADMIN + path, who=who)[:2] == (200, "hono"), path
    assert page("/sys/users/", web)[:2] == (200, "hono")
    made = call("POST", ADMIN + "users/", {"email": "solo@example.invalid", "password": "solo-pw"})
    assert made[:2] == (200, "hono"), made
    for method, path, form in (("PUT", f"users/{made[2]['email']}/", {"name": "Solo"}), ("PUT", f"libraries/{lib}/", {"owner": made[2]["email"]}),
                               ("DELETE", f"libraries/{lib}/", None), ("POST", f"groups/{crew}/members/", {"email": made[2]["email"]}),
                               ("DELETE", f"groups/{crew}/", None), ("DELETE", f"users/{account[1]}/", None), ("DELETE", f"share-links/{file_link}/", None)):
        got = call(method, ADMIN + path, form, web)
        assert got[:2] == (200, "hono"), (method, path, got)
    before = snapshot()
    for who in (alice[0], former[0], former_web, disabled[0], ""):
        for method, path, form, _ in ROUTES:
            assert call(method, ADMIN + path, form, who)[:2] == (502, "seahub"), (method, path)
    assert snapshot() == before
    log.info("Gunicorn stopped, the admin panel still works and still refuses everybody else")
    log.info("ALL PASSED")


if __name__ == "__main__":
    try:
        checks()
    except Exception:
        lines = sh("sh", "-c", 'docker logs "$1" 2>&1', "sh", name).splitlines()  # Hono logs to stderr
        log.error("\n".join(line for line in lines if "native" in line or "failed" in line)[-3000:])
        raise
    finally:
        teardown(run)
