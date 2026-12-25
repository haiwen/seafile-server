"""Compare logout, groups, user lookup, devices and the own profile in Hono with Seahub.

Reads run once through each. Writes run through Hono on one group and through
Seahub on its twin; the answers and every row about the twins must match.
Denied, unusual and forged requests must be answered by Seahub and change
nothing extra, a failed write must never report success, and everything must
work with Gunicorn stopped.

  python3 tests/docker/check_accounts.py IMAGE

Requests with "Accept-Language: xx, en;q=0.5" or an extra cookie are the
reference: Hono leaves them to Seahub, and Django still renders English.
"""

import http.cookiejar
import json
import logging
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

from native_server import Server, png, sh, teardown, wait_until  # noqa: E402

log = logging.getLogger("check_accounts")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
FORM = "application/x-www-form-urlencoded"
GROUPS, GROUP, MEMBERS = "/api/v2.1/groups/", "/api/v2.1/groups/{}/", "/api/v2.1/groups/{}/members/"
BULK, LIBS, FIND = MEMBERS + "bulk/", GROUP + "libraries/", GROUP + "search-member/"
SEARCH, DEVICES, USER = "/api2/search-user/", "/api2/devices/", "/api/v2.1/user/"
LOGOUT = "/accounts/logout/"


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


direct = urllib.request.build_opener(Stay)


def send(method, path, data=None, headers=None):
    request = urllib.request.Request(s.url + path, data=data, method=method, headers=headers or {})
    try:
        response = direct.open(request, timeout=90)
    except urllib.error.HTTPError as err:
        response = err
    return response, response.read()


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
    response, body = send(method, path, data, head)
    backend = "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub"
    return (response.status, backend,
            json.loads(body) if "json" in response.headers.get("Content-Type", "") else body.decode())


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
    for _ in range(3):  # "3 seconds ago" may tick over in between
        got, want = call("GET", path, who=who), call("GET", path, who=who, seahub=True)
        if got[2] == want[2]:
            break
    assert want[1] == "seahub" and got[1] == ("hono" if native else "seahub"), (path, got, want)
    assert (got[0], got[2]) == (want[0], want[2]) and status in (None, got[0]), (path, got, want)
    log.info("%s GET %s -> %s", "parity" if native else "fallback", path, status)
    return got[2]


def norm(value, group):
    """Hide what differs between twins: ids, the letter in the name and times."""
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False)
    text = re.sub(rf"\b{group}\b", "GID", text)
    text = re.sub(r"Twin [AB]\b", "Twin X", text)
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00", "TIME", text)


def rows(group):
    recent = "ABS(TIMESTAMPDIFF(SECOND, timestamp, UTC_TIMESTAMP()))<900"
    return norm(db(f"""SELECT 'group', group_name, creator_name, parent_group_id FROM ccnet_db.`Group` WHERE group_id={group};
        SELECT 'member', user_name, is_staff FROM ccnet_db.GroupUser WHERE group_id={group} ORDER BY user_name;
        SELECT 'structure', path FROM ccnet_db.GroupStructure WHERE group_id={group};
        SELECT 'share', repo_id, user_name, permission FROM seafile_db.RepoGroup WHERE group_id={group} ORDER BY repo_id, user_name;
        SELECT 'admin', repo_id, permission FROM share_extragroupssharepermission WHERE group_id={group} ORDER BY repo_id;
        SELECT 'note', to_user, msg_type, detail, seen, {recent} FROM notifications_usernotification
          WHERE detail LIKE '%"group_id": {group}}}' ORDER BY to_user, id;
        SELECT 'audit', org_id, user, operator, operation, {recent} FROM group_member_audit WHERE group_id={group} ORDER BY user, id
        """), group)


def ordered(body):
    # The bulk endpoint walks a Python set.
    if isinstance(body, dict) and "failed" in body:
        return {k: sorted(v, key=lambda x: x["email"]) for k, v in body.items()}
    return body


def twin(method, path, form=None, who=None, status=200, native=True, changed=None, as_json=False, headers=None):
    """Send for A as usual and for B to Seahub, then compare the answers and the rows."""
    before = rows(a), rows(b)
    assert before[0] == before[1], before
    fill = lambda group, letter: ((path.replace("{}", str(group)), {  # noqa: E731
        k: v.replace("{}", letter) if isinstance(v, str) else v for k, v in form.items()} if form else form))
    got = call(method, *fill(a, "A"), who, False, as_json, headers)
    want = call(method, *fill(b, "B"), who, True, as_json, headers)
    where = (method, path, form, got, want)
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub", where
    assert got[0] == want[0] == status, where
    assert norm(ordered(got[2]), a) == norm(ordered(want[2]), b), where
    after = rows(a), rows(b)
    assert after[0] == after[1], (where, after)
    if changed is None:
        changed = method != "GET" and status < 300
    assert (after != before) == changed, (where, before, after)
    log.info("%s %s %s %s -> %s", "parity" if native else "fallback", method, path, json.dumps(form, ensure_ascii=False), status)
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


def token(email, **device):
    data = urllib.parse.urlencode({"username": email, "password": s.password, **device}).encode()
    return s.api("POST", "/api2/auth-token/", data, auth=False)["token"]


def user(nick):
    email = nick + "@example.invalid"
    s.api("PUT", f"/api2/accounts/{email}/", urllib.parse.urlencode({"password": s.password, "email": email}).encode(),
          raw=True, headers={"Content-Type": FORM})
    key = token(email)
    return key, call("GET", "/api2/account/info/", who=key)[2]["email"]


def set_avatar(who, shade):
    bound = uuid.uuid4().hex
    body = (f'--{bound}\r\nContent-Disposition: form-data; name="avatar"; filename="me.png"\r\n'
            f"Content-Type: image/png\r\n\r\n").encode() + png(300, shade) + f"\r\n--{bound}--\r\n".encode()
    response, raw = send("POST", "/api/v2.1/user-avatar/", body, {
        "Authorization": "Token " + who, "Content-Type": "multipart/form-data; boundary=" + bound})
    assert response.status == 200, raw


def restart(settings):
    exported = "/run/seafile-public/settings.json"
    sh("docker", "exec", name, "sh", "-c", f"printf '%s' \"$1\" >> /opt/seafile/conf/seahub_settings.py; rm {exported}; "
       "for i in 1 2 3; do /opt/seafile/seafile-server-latest/seahub.sh restart && exit; sleep 2; done; exit 1", "sh", settings)
    wait_until("Seahub settings", lambda: sh("docker", "exec", name, "ls", exported), timeout=60, interval=1)
    wait_until("Seahub", lambda: call("GET", "/api2/account/info/", seahub=True)[0] == 200, timeout=60, interval=1)


def leave(session, seahub=False, query="", method="GET", **headers):
    """Log a session out; None is a visitor without one. Return (status, backend, page, headers that matter)."""
    cookie = "sfcsrftoken=" + "a" * 32 if session is None else "sessionid=%s; sfcsrftoken=%s" % session
    head = {"Cookie": cookie, "Accept-Language": "xx, en;q=0.5" if seahub else "en-US,en;q=0.9",
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64)", **headers}
    response, body = send(method, LOGOUT + query, None, head)
    kept = {k: response.headers.get(k) for k in ("Content-Type", "Content-Language", "Cache-Control", "Location", "X-Frame-Options")}
    kept["Set-Cookie"] = response.headers.get_all("Set-Cookie")
    kept["Vary"] = sorted(v.strip() for v in (response.headers.get("Vary") or "").split(","))
    return response.status, "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub", body.decode(), kept


def sessions(*found):
    return [db(f"SELECT COUNT(*) FROM django_session WHERE session_key='{x[0]}'") == "1" for x in found]


logging.basicConfig(level=logging.INFO, format="%(message)s")
logging.getLogger("disposable").setLevel(logging.WARNING)
try:
    s.start()
    alice, bob, carol, dave, guest = (user(n) for n in ("alice", "bob", "carol", "dave", "guest"))
    me = call("GET", "/api2/account/info/")[2]["email"]
    web, alice_web = login(s.email), login("alice@example.invalid")
    db(f"""UPDATE profile_profile SET nickname=' Änne \\"Q\\" ', login_id='annie_1' WHERE user='{carol[1]}'""")
    redis("FLUSHALL")  # Seahub caches names
    set_avatar(bob[0], 40)

    notices = "/api/v2.1/admin/sys-notifications/"
    same(notices, web)
    same(notices, alice[0], native=False, status=403)
    assert call("POST", notices, {"msg": "denied"}, alice_web)[0] == 403
    assert call("POST", notices, {"msg": "denied"}, web, headers={"X-CSRFToken": None})[0] == 403
    db(f"INSERT INTO role_permissions_adminrole (email, role) VALUES ('{me}', 'audit_admin')")
    assert call("GET", notices)[1] == "seahub"
    db(f"DELETE FROM role_permissions_adminrole WHERE email='{me}'")
    for who in (s.token, web):
        made = call("POST", notices, {"msg": "Maintenance ü"}, who, as_json=True)
        assert made[:2] == (200, "hono"), made
        note = made[2]["notification"]
        assert same(notices, who)["notifications"][0] == note and not note["is_current"]
        path = notices + str(note["id"]) + "/"
        assert call("PUT", path, who=alice[0])[0] == 403
        assert call("PUT", path, who=who) == (200, "hono", {"notification": dict(note, is_current=True)})
        assert same(notices, who)["notifications"][0]["is_current"]
        assert call("DELETE", path, who=who) == (200, "hono", {"success": True})
        assert not same(notices, who)["notifications"]
    log.info("system notices match Seahub")

    # Logout. Each library password stored for the user must be gone afterwards.
    def locked(repo, who):
        return call("GET", f"/api/v2.1/repos/{repo}/", who=who, seahub=True)[2]["lib_need_decrypt"]

    def unlock(repo, who):
        got = call("POST", f"/api/v2.1/repos/{repo}/set-password/", {"password": "library-pw"}, who, seahub=True)
        assert got[0] == 200 and not locked(repo, who), got

    secret = [call("POST", "/api2/repos/", {"name": f"Secret {i}", "passwd": "library-pw"}, seahub=True)[2]["repo_id"] for i in range(2)]
    assert call("PUT", f"/api2/repos/{secret[1]}/dir/shared_items/", {"share_type": "user", "username": alice[1]})[0] == 200
    pages = []
    for seahub in (False, True):
        mine, other = login(s.email), login(s.email)
        for repo in secret:
            unlock(repo, s.token)
        unlock(secret[1], alice[0])
        got = leave(mine, seahub)
        assert got[1] == ("seahub" if seahub else "hono") and got[0] == 200, got
        assert sessions(mine, other) == [False, True], "only this session ends"
        assert all(locked(r, s.token) for r in secret) and not locked(secret[1], alice[0])
        assert call("GET", USER, who=mine)[0] == 403 and call("GET", USER, who=other)[0] == 200
        pages.append(got[:1] + got[2:])
    assert pages[0] == pages[1], pages
    assert len(pages[0][2]["Set-Cookie"]) == 2 and "Log in again" in pages[0][1], pages[0]
    # A visitor, and a phone.
    assert leave(None)[1] == "hono"
    for extra in ({}, {"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile"}):
        got, want = leave(None, **extra), leave(None, True, **extra)
        assert got[1] == "hono" and got[:1] + got[2:] == want[:1] + want[2:], (got, want)
    # Everything else is up to Seahub.
    for label, kwargs, status, gone in (
            ("next", {"query": "?next=/accounts/login/"}, 302, True), ("office", {"User-Agent": "x AscDesktopEditor y"}, 200, True),
            ("post without csrf", {"method": "POST"}, 403, False), ("messages", {"Cookie": None}, 200, True)):
        found = login(s.email)
        if label == "messages":
            kwargs = {"Cookie": "sessionid=%s; messages=x" % found[0]}
        got = leave(found, **kwargs)
        assert got[1] == "seahub" and got[0] == status and sessions(found) == [not gone], (label, got[0], got[3])
    stale = login(s.email)
    db(f"UPDATE django_session SET expire_date='2020-01-01' WHERE session_key='{stale[0]}'")
    assert leave(stale)[:2] == (200, "seahub") and leave(("a" * 32, "b" * 32))[:2] == (200, "seahub")
    off = login("dave@example.invalid")
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{dave[1]}'")
    assert leave(off)[1] == "seahub" and sessions(off) == [False]
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{dave[1]}'")
    broken = login(s.email)
    db("CREATE TRIGGER harness BEFORE DELETE ON django_session FOR EACH ROW SIGNAL SQLSTATE '45000'")
    assert leave(broken)[0] == 500 and sessions(broken) == [True]
    db("DROP TRIGGER harness")
    log.info("logout matches Seahub")

    # Groups. The twins only differ in one letter of the name.
    def group(title, owner, *members):
        gid = call("POST", GROUPS, {"name": title}, owner, True)[2]["id"]
        for m in members:
            assert call("POST", f"/api/v2.1/groups/{gid}/members/", {"email": m[1]}, owner, True)[0] == 201
        return gid

    db("ALTER TABLE ccnet_db.`Group` AUTO_INCREMENT=70001")  # ids that appear nowhere else
    a, b = (call("POST", GROUPS, {"name": f"  Twin {x} ü (1) "}, seahub=x == "B") for x in "AB")
    assert (a[0], a[1], b[1]) == (201, "hono", "seahub") and norm(a[2], a[2]["id"]) == norm(b[2], b[2]["id"]), (a, b)
    a, b = a[2]["id"], b[2]["id"]
    assert rows(a) == rows(b), (rows(a), rows(b))
    made = call("POST", GROUPS, {"name": "Web made"}, web)
    assert made[:2] == (201, "hono") and made[2]["admins"] == [me], made
    for bad in ("", "a/b", "Twin A ü (1)", "x" * 256, "a&b"):
        got = call("POST", GROUPS, {"name": bad})
        assert got[:2] == (400, "seahub"), got
    db(f"REPLACE INTO ccnet_db.UserRole (email, role) VALUES ('{guest[1]}', 'guest')")
    assert call("POST", GROUPS, {"name": "Guest"}, guest[0])[:2] == (403, "seahub")
    assert db("SELECT COUNT(*) FROM ccnet_db.`Group` WHERE group_name IN ('Guest', 'a/b', 'a&b')") == "0"

    # Members, one at a time and in bulk.
    twin("POST", MEMBERS, {"email": bob[1]}, status=201)
    twin("POST", MEMBERS, {"email": carol[1]}, status=201, who=web, as_json=True)
    refused("POST", MEMBERS, {"email": bob[1]}, status=400)
    refused("POST", MEMBERS, {"email": "nobody@example.invalid"}, status=404)
    refused("POST", MEMBERS, {"email": dave[1]}, who=bob[0])
    twin("PUT", MEMBERS + bob[1] + "/", {"is_admin": "True"}, who=web, as_json=True)
    result = twin("POST", BULK, {"emails": f"{alice[1]}, {bob[1].upper()};nobody@example.invalid\n{dave[1]},{carol[1]}"}, who=bob[0])
    assert len(result["success"]) == 2 and len(result["failed"]) == 3, result
    twin("POST", BULK, {"emails": carol[1]}, changed=False)
    twin("POST", BULK, {"emails": ""}, native=False, changed=False)
    twin("POST", BULK, {"emails": "who"}, native=False, changed=False)
    refused("POST", BULK, {"emails": guest[1]}, who=alice[0])
    for who in (s.token, web, bob[0], alice[0], alice_web):
        for query in ({}, {"page": 1, "per_page": 2}, {"page": 2, "per_page": 2}, {"page": 9}, {"is_admin": "true"}, {"is_admin": "false", "avatar_size": 64}):
            same(url(MEMBERS.replace("{}", str(a)), **query), who)
        assert any(m["login_id"] == "annie_1" and m["name"] == 'Änne "Q"' for m in same(MEMBERS.replace("{}", str(a)), who))
        for q in (alice[1][:4], "auth.local", "%", "none"):
            same(url(FIND.replace("{}", str(a)), q=q), who)
        same(MEMBERS.replace("{}", str(a)) + bob[1] + "/", who)
    roles = [m["role"] for m in same(MEMBERS.replace("{}", str(a)))]
    assert sorted(roles) == ["Admin", "Member", "Member", "Member", "Owner"], roles
    for path in (GROUP, MEMBERS, LIBS, FIND + "?q=a"):
        same(path.replace("{}", str(a)), guest[0], native=False, status=403)
        same(path.replace("{}", "99999"), native=False, status=404)
    same(MEMBERS.replace("{}", str(a)) + "?per_page=x", native=False)
    same(FIND.replace("{}", str(a)), native=False, status=400)
    log.info("members match Seahub")

    # Libraries of a group.
    def shared(title, owner, *targets, permission="r"):
        repo = call("POST", "/api2/repos/", {"name": title}, owner)[2]["repo_id"]
        for target in targets:
            got = call("PUT", f"/api2/repos/{repo}/dir/shared_items/", {"share_type": "group", "group_id": target, "permission": permission}, owner)
            assert got[0] == 200 and got[2]["success"], got
        return repo

    first, second, third = shared("First ü", s.token, a, b, permission="admin"), shared("Bob's", bob[0], a, b, permission="rw"), shared("Carol", carol[0], a, b)
    assert call("POST", f"/api2/repos/{first}/dir/?p=/docs", {"operation": "mkdir"})[0] == 201
    assert call("PUT", f"/api2/repos/{first}/dir/shared_items/?p=/docs", {"share_type": "group", "group_id": [a, b], "permission": "rw"})[0] == 200
    db(f"UPDATE seafile_db.RepoInfo SET update_time=update_time-86400*2 WHERE repo_id='{second}'; "
       f"INSERT INTO base_userstarredfiles (email, org_id, repo_id, path, is_dir) VALUES ('{alice[1]}', -1, '{second}', '/', 1); "
       f"INSERT INTO base_usermonitoredrepos (email, repo_id, timestamp) VALUES ('{alice[1]}', '{third}', UTC_TIMESTAMP())")
    for who in (s.token, web, alice[0], alice_web, bob[0], dave[0], guest[0]):
        same(GROUPS, who)
        same(GROUPS + "?with_repos=1", who)
        same(GROUPS + "?with_repos=0&avatar_size=36", who)
        if who != guest[0]:
            same(GROUP.replace("{}", str(a)), who)
            for query in ({}, {"page": 1, "per_page": 1}, {"page": 2, "per_page": 3}, {"page": 7}):
                same(url(LIBS.replace("{}", str(a)), **query), who)
        same("/api/v2.1/all-groups/", who)
        if who != guest[0]:
            for q in ("twin", "Ü", "WEB", "zzz"):
                same(url("/api/v2.1/search-group/", q=q), who)
    libs = same(LIBS.replace("{}", str(a)), alice[0])
    assert len(libs) == 4 and sum(r["is_admin"] for r in libs) == 1 and sum(r["starred"] for r in libs) == 1 and sum(r["monitored"] for r in libs) == 1, libs
    assert sum(len(g["repos"]) for g in same(GROUPS + "?with_repos=1", alice[0])) == 8
    same("/api/v2.1/search-group/?q=twin", guest[0], native=False, status=403)
    same("/api/v2.1/search-group/", native=False, status=400)
    same(GROUPS + "?with_repos=2", native=False, status=400)
    log.info("group reads match Seahub")

    # Rename. Seahub shows the cached name in other places.
    twin("PUT", GROUP, {"name": "Twin {} 团队"}, who=web, as_json=True)
    twin("PUT", GROUP, {"name": "Twin {} again"}, who=bob[0])
    for bad in ("a/b", "Web made", "x" * 256):
        refused("PUT", GROUP, {"name": bad}, status=400)
    refused("PUT", GROUP, {"name": "Twin {} no"}, who=alice[0])
    refused("PUT", GROUP, {}, status=200)  # an empty change is a read in Seahub
    redis("SET", f":1:GROUP_ID_{a}", "stale")
    twin("PUT", GROUP, {"name": "Twin {} final"})
    assert redis("EXISTS", f":1:GROUP_ID_{a}") in ("0", "(integer) 0")
    # Admins.
    twin("PUT", MEMBERS + dave[1] + "/", {"is_admin": "true"})
    twin("PUT", MEMBERS + dave[1] + "/", {"is_admin": "False"}, who=web, as_json=True)
    refused("PUT", MEMBERS + dave[1] + "/", {"is_admin": "x"}, status=400)
    refused("PUT", MEMBERS + dave[1] + "/", {"is_admin": "true"}, who=bob[0])
    refused("PUT", MEMBERS + guest[1] + "/", {"is_admin": "true"}, status=400)
    # Removing and leaving also withdraws what the member shared with the group.
    refused("DELETE", MEMBERS + me + "/", who=bob[0])
    refused("DELETE", MEMBERS + dave[1] + "/", who=alice[0])
    refused("DELETE", MEMBERS + guest[1] + "/", status=400)
    twin("PUT", MEMBERS + alice[1] + "/", {"is_admin": "true"})
    refused("DELETE", MEMBERS + alice[1] + "/", who=bob[0])
    assert third in rows(a)
    twin("DELETE", MEMBERS + carol[1] + "/", who=bob[0])
    assert third not in rows(a) and second in rows(a)
    twin("DELETE", MEMBERS + alice[1] + "/", who=web)
    twin("DELETE", MEMBERS + bob[1] + "/", who=bob[0])
    assert second not in rows(a)
    # Transfer, to a member and to somebody else, and leaving as the owner.
    twin("PUT", GROUP, {"owner": dave[1]}, who=web, as_json=True)
    refused("PUT", GROUP, {"owner": alice[1]})
    refused("PUT", GROUP, {"owner": dave[1]}, who=dave[0], status=400)
    refused("PUT", GROUP, {"owner": "bad"}, who=dave[0], status=400)
    twin("PUT", GROUP, {"owner": alice[1]}, who=dave[0])
    twin("DELETE", MEMBERS + alice[1] + "/", who=alice[0])
    twin("PUT", GROUP, {"owner": me}, who=alice[0])
    log.info("group writes match Seahub")

    # Forged and unusual requests. Hono refuses nothing itself.
    refused("DELETE", GROUP, who=dave[0])
    for headers in ({"X-CSRFToken": None}, {"X-CSRFToken": "a" * 32}, {"Origin": "https://evil.test"}):
        refused("PUT", GROUP, {"name": "Twin {} forged"}, who=web, headers=headers)
        refused("PUT", GROUP, {"owner": dave[1]}, who=web, headers=headers)
        refused("DELETE", GROUP, who=web, headers=headers)
        refused("POST", MEMBERS, {"email": bob[1]}, who=web, headers=headers)
        refused("POST", BULK, {"emails": bob[1]}, who=web, headers=headers)
        refused("PUT", MEMBERS + dave[1] + "/", {"is_admin": "true"}, who=web, headers=headers)
        refused("DELETE", MEMBERS + dave[1] + "/", who=web, headers=headers)
        count = db("SELECT COUNT(*) FROM ccnet_db.`Group`")
        assert call("POST", GROUPS, {"name": "Forged"}, web, headers=headers)[:2] == (403, "seahub")
        assert db("SELECT COUNT(*) FROM ccnet_db.`Group`") == count
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{dave[1]}'")
    off = ((GROUPS, "GET", None), (GROUP, "GET", None), (MEMBERS, "GET", None), (LIBS, "GET", None), (SEARCH + "?q=alice", "GET", None),
           (DEVICES, "GET", None), (USER, "GET", None), (USER, "PUT", {"name": "Ghost"}), (DEVICES, "DELETE", {"platform": "ios", "device_id": "x"}),
           ("/api/v2.1/user-list/", "POST", {"user_id_list": []}), ("/api/v2.1/user-list/", "POST", {"user_id_list": [bob[1]]}),
           ("/api/v2.1/all-groups/", "GET", None), (MEMBERS + dave[1] + "/", "DELETE", None))
    for path, method, form in off:
        refused(method, path, form, who=dave[0], as_json=True)
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{dave[1]}'")
    # Community Seahub lacks the quota RPC used by group details.
    unit = group("Unit", dave[0], carol)
    db(f"UPDATE ccnet_db.`Group` SET parent_group_id=-1 WHERE group_id={unit}; INSERT INTO ccnet_db.GroupStructure (group_id, path) VALUES ({unit}, '{unit}')")
    for path in (GROUPS, "/api/v2.1/all-groups/", GROUP.replace("{}", str(unit)), MEMBERS.replace("{}", str(unit)), LIBS.replace("{}", str(unit))):
        same(path, carol[0], native=path.endswith(("members/", "libraries/")), status=None)
    same("/api/v2.1/search-group/?q=unit", carol[0])
    got = call("POST", f"/api/v2.1/groups/{unit}/members/bulk/", {"emails": bob[1]}, dave[0])
    assert got[1] == "hono" and got[2]["success"], got
    assert call("DELETE", GROUP.replace("{}", str(unit)), who=dave[0])[1] == "seahub"
    db(f"DELETE FROM ccnet_db.`Group` WHERE group_id={unit}; DELETE FROM ccnet_db.GroupUser WHERE group_id={unit}; DELETE FROM ccnet_db.GroupStructure WHERE group_id={unit}")
    log.info("denials match Seahub")

    # A sync client loses a library with its membership at once.
    def sync(key):
        return send("GET", f"/seafhttp/repo/{first}/commit/{head}", headers={"Seafile-Repo-Token": key})[0].status

    for group_id in (a, b):
        call("POST", f"/api/v2.1/groups/{group_id}/members/", {"email": bob[1]}, seahub=True)
    db(f"DELETE FROM seafile_db.RepoGroup WHERE group_id={b} AND repo_id='{first}'")
    head = db(f"SELECT commit_id FROM seafile_db.Branch WHERE name='master' AND repo_id='{first}'")
    key = call("GET", f"/api2/repos/{first}/download-info/", who=bob[0])[2]["token"]
    assert sync(key) == 200
    assert call("DELETE", f"/api/v2.1/groups/{a}/members/{bob[1]}/")[:2] == (200, "hono")
    assert sync(key) == 403 and call("GET", f"/api2/repos/{first}/dir/?p=/", who=bob[0])[0] == 403
    call("DELETE", f"/api/v2.1/groups/{b}/members/{bob[1]}/", seahub=True)
    db(f"INSERT INTO seafile_db.RepoGroup (repo_id, group_id, user_name, permission) VALUES ('{first}', {b}, '{me}', 'rw')")

    # Failures after the first change are final.
    db(f"DELIMITER //\nCREATE TRIGGER ccnet_db.harness BEFORE INSERT ON ccnet_db.GroupUser FOR EACH ROW "
       f"BEGIN IF NEW.user_name='{bob[1]}' THEN SIGNAL SQLSTATE '45000'; END IF; END//")
    result = twin("POST", BULK, {"emails": f"{bob[1]},{carol[1]}"})
    assert result["failed"] == [{"email": bob[1], "error_msg": "Internal Server Error"}] and len(result["success"]) == 1, result
    got = call("POST", f"/api/v2.1/groups/{a}/members/", {"email": bob[1]})
    assert got[0] == 500 and bob[1] not in db(f"SELECT user_name FROM ccnet_db.GroupUser WHERE group_id={a}"), got
    db("DROP TRIGGER ccnet_db.harness; RENAME TABLE group_member_audit TO audit_away")
    got = call("DELETE", f"/api/v2.1/groups/{a}/members/{carol[1]}/")
    db("RENAME TABLE audit_away TO group_member_audit")
    assert got[0] == 500 and carol[1] not in db(f"SELECT user_name FROM ccnet_db.GroupUser WHERE group_id={a}"), got
    assert call("DELETE", f"/api/v2.1/groups/{b}/members/{carol[1]}/", seahub=True)[0] == 200
    db(f"DELETE FROM group_member_audit WHERE user='{carol[1]}'")
    log.info("failures are reported")

    # Deleting a group withdraws its shares.
    assert first in rows(a) and "admin" in rows(a)
    gone = a
    twin("DELETE", GROUP, who=web)
    assert "group" not in rows(a).split() and first not in rows(a)
    same(GROUP.replace("{}", str(gone)), native=False, status=404)
    assert call("DELETE", GROUP.replace("{}", str(made[2]["id"])))[:2] == (200, "hono")
    log.info("deleting groups matches Seahub")

    # Looking up users.
    many = [user(f"many{i:02}") for i in range(14)]
    db(f"UPDATE profile_profile SET nickname=CONCAT('Crowd ', id) WHERE contact_email LIKE 'many%'; UPDATE profile_profile SET nickname='100%_\\\\x' WHERE user='{dave[1]}'; "
       f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email IN ('{many[0][1]}', '{many[5][1]}')")
    redis("FLUSHALL")
    for who in (s.token, web, alice[0]):
        for q in ("alice", "ALICE@example", "example.invalid", "crowd", "Crowd", "änne", "anne", "annie_", "100%_\\", "%", "_", "\\", "auth.local",
                  bob[1], me, many[0][1], bob[1][:6], "zzz", "a b", "'"):
            same(url(SEARCH, q=q), who)
            same(url(SEARCH, q=q, include_self=0), who)
    assert len(same(SEARCH + "?q=crowd")["users"]) == 10 and same(url(SEARCH, q=bob[1]))["users"][0]["email"] == bob[1]
    same(url(SEARCH, q=bob[1].upper()), native=False)
    same(url(SEARCH, q="😀"), native=False, status=500)  # a collation error in Seahub
    same(SEARCH, native=False, status=400)
    same(SEARCH + "?q=alice", guest[0], native=False)
    for ids in ([], [bob[1], carol[1], bob[1]], ["nobody@example.invalid"], ["x"], [1, bob[1]], "x"):
        native = isinstance(ids, list) and "x" not in ids and 1 not in ids
        for who in (alice[0], alice_web):
            got, want = (call("POST", "/api/v2.1/user-list/", {"user_id_list": ids}, who, seahub, True) for seahub in (False, True))
            assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub" and got[::2] == want[::2], (ids, got, want)
    assert call("POST", "/api/v2.1/user-list/", {"user_id_list": []}, alice_web, as_json=True, headers={"X-CSRFToken": None})[:2] == (403, "seahub")
    log.info("user lookup matches Seahub")

    # Devices. Bob's are changed in Hono and Carol's in Seahub.
    def devices(who):
        return re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?", "TIME", db(
            f"SELECT platform, device_id, device_name, wiped_at, ABS(TIMESTAMPDIFF(SECOND, last_accessed, UTC_TIMESTAMP()))<60 "
            f"FROM api2_tokenv2 WHERE user='{who[1]}' ORDER BY platform, device_id"))

    phone, tablet, laptop, desk = "a1b2c3", "0f" * 8, "d" * 40, "e" * 40
    keys = {}
    for who, nick in ((bob, "bob"), (carol, "carol")):
        for platform, device in (("linux", laptop), ("android", phone), ("windows", desk), ("android", tablet)):
            keys[nick, device] = token(nick + "@example.invalid", platform=platform, device_id=device, device_name=platform + " ü",
                                       client_version="9.0.1", platform_version="1")
        for device in (laptop, desk):
            got = call("GET", f"/api2/repos/{first}/download-info/", who=s.token)
            assert got[0] == 200, got
            repo = shared("Device " + nick + device[0], who[0])
            synced = call("GET", f"/api2/repos/{repo}/download-info/", who=who[0])[2]["token"]
            db(f"INSERT INTO seafile_db.RepoTokenPeerInfo (token, peer_id, peer_ip, peer_name, sync_time) VALUES ('{synced}', '{device}', '1.1.1.1', 'x', 1)")
        same(DEVICES, who[0])
        db(f"UPDATE api2_tokenv2 SET last_accessed='2024-02-03 04:05:06' WHERE user='{who[1]}' AND device_id!='{laptop}'")
        assert len(same(DEVICES, login(nick + "@example.invalid"))) == 4
    assert same(DEVICES, alice[0]) == []
    web_bob, web_carol = login("bob@example.invalid"), login("carol@example.invalid")

    def tokens(who):
        return db(f"SELECT p.peer_id FROM seafile_db.RepoUserToken t JOIN seafile_db.RepoTokenPeerInfo p ON p.token=t.token WHERE t.email='{who[1]}' ORDER BY 1")

    assert devices(bob) == devices(carol) and tokens(bob) == tokens(carol) == f"{laptop}\n{desk}"
    for form, as_json, status, left in (({"platform": "android", "device_id": phone, "wipe_device": "false"}, True, 200, 3), ({"platform": "linux", "device_id": laptop}, False, 200, 2),
                                        ({"platform": "android", "device_id": tablet, "wipe_device": "true"}, True, 200, 2), ({"platform": "windows", "device_id": desk, "wipe_device": "true"}, False, 200, 2),
                                        ({"platform": "android", "device_id": "none"}, True, 200, 2)):
        for headers in ({"X-CSRFToken": None}, {"X-CSRFToken": "a" * 32}):
            before = devices(bob), tokens(bob)
            assert call("DELETE", DEVICES, form, web_bob, as_json=as_json, headers=headers)[:2] == (403, "seahub")
            assert (devices(bob), tokens(bob)) == before
        got, want = call("DELETE", DEVICES, form, web_bob, as_json=as_json), call("DELETE", DEVICES, form, web_carol, True, as_json)
        assert (got[0], got[1], want[1]) == (status, "hono", "seahub") and got[2] == want[2], (form, got, want)
        assert devices(bob) == devices(carol) and tokens(bob) == tokens(carol) and len(devices(bob).splitlines()) == left, (devices(bob), devices(carol))
    assert tokens(bob) == "" and call("GET", DEVICES, who=keys["bob", phone])[0] == 401
    for form in ({"platform": "", "device_id": "x"}, {"platform": "android"}, {"platform": "linux", "device_id": "short"}):
        got, want = call("DELETE", DEVICES, form, web_bob), call("DELETE", DEVICES, form, web_carol, True)
        assert got[1] == "seahub" and got[::2] == want[::2] and got[0] >= 400, (form, got, want)
    log.info("devices match Seahub")

    # The own profile.
    def stored(who):
        return db(f"SELECT nickname, intro, lang_code, login_id, institution, list_in_address_book, is_manually_set_contact_email FROM profile_profile WHERE user='{who[1]}'; "
                  f"SELECT department, telephone FROM profile_detailedprofile WHERE user='{who[1]}'")

    one, two = many[1], many[2]
    db(f"UPDATE profile_profile SET nickname='' WHERE user IN ('{one[1]}', '{two[1]}')")
    for who in (one[0], carol[0], alice_web):
        same(USER, who)
    web_one = login("many01@example.invalid")
    for form, native in (({"name": " Nëw \"N\" "}, True), ({"list_in_address_book": "true"}, True), ({"name": "  "}, True), ({}, None),
                         ({"telephone": "123"}, False), ({"name": "a/b"}, False), ({"name": "x" * 65}, False), ({"contact_email": "x@y.zz"}, False),
                         ({"list_in_address_book": "maybe"}, False), ({"list_in_address_book": "False", "name": "N2"}, True)):
        before = stored(one)
        for headers in ({"X-CSRFToken": None}, {"X-CSRFToken": "a" * 32}):
            assert call("PUT", USER, form, web_one, as_json=True, headers=headers)[:2] == (403, "seahub") and stored(one) == before
        got, want = call("PUT", USER, form, web_one, as_json=True), call("PUT", USER, form, two[0], True, True)
        pair = [json.dumps(x[2], sort_keys=True).replace(w[1], "ME").replace(f"many0{i}", "MANY") for i, (x, w) in enumerate(((got, one), (want, two)), 1)]
        assert (native is None or got[1] == ("hono" if native else "seahub")) and got[0] == want[0] and pair[0] == pair[1], (form, got, want)
        assert stored(one) == stored(two), (form, stored(one), stored(two))
        assert call("GET", "/api2/account/info/", who=one[0], seahub=True)[2]["name"] == call("GET", "/api2/account/info/", who=two[0], seahub=True)[2]["name"].replace("many02", "many01")
    db(f"INSERT INTO profile_detailedprofile (user, department, telephone) VALUES ('{one[1]}', 'D', ''), ('{two[1]}', 'D', '')")
    got, want = call("PUT", USER, {"telephone": " +49 1 "}, one[0]), call("PUT", USER, {"telephone": " +49 1 "}, two[0], True)
    assert got[:2] == (200, "hono") and got[2]["telephone"] == want[2]["telephone"] == "+49 1" and stored(one) == stored(two), (got, want)
    log.info("the own profile matches Seahub")

    # Settings.
    restart("\nENABLE_SHOW_LOGIN_ID_WHEN_SEARCH_USER = True\nENABLE_USER_SET_NAME = False\nLOGOUT_REDIRECT_URL = 'https://example.invalid/bye'\n"
            "ENABLED_ROLE_PERMISSIONS = {'default': {'can_add_group': False, 'can_use_global_address_book': False}}\n")
    assert "login_id" in same(SEARCH + "?q=annie_1", native=False)["users"][0]
    assert call("PUT", USER, {"name": "No"}, one[0])[:2] == (403, "seahub")
    assert call("POST", GROUPS, {"name": "No"}, alice[0])[:2] == (403, "seahub")
    same("/api/v2.1/search-group/?q=a", native=False, status=403)
    got = leave(login(s.email))
    assert (got[0], got[1], got[3]["Location"]) == (302, "seahub", "https://example.invalid/bye"), got
    restart("\nENABLE_SHOW_LOGIN_ID_WHEN_SEARCH_USER = False\nENABLE_USER_SET_NAME = True\nLOGOUT_REDIRECT_URL = None\nENABLED_ROLE_PERMISSIONS = {}\nCLOUD_MODE = True\n")
    same(SEARCH + "?q=alice", native=False)
    same(GROUPS, native=False)
    restart("\nCLOUD_MODE = False\nENABLE_ADDRESSBOOK_OPT_IN = True\n")
    assert call("GET", SEARCH + "?q=alice")[1] == "seahub"
    restart("\nENABLE_ADDRESSBOOK_OPT_IN = False\n")
    log.info("settings are respected")

    # Gunicorn stopped. Only Seahub creates a missing profile row.
    assert call("PUT", USER, {"name": "Root"}, seahub=True)[0] == 200
    for image in (bob[1], me):
        call("GET", url(SEARCH, q=image), seahub=True)
    web, bob_web = login(s.email), login("bob@example.invalid")
    unlock(secret[0], s.token)
    sh("docker", "exec", name, "sh", "-c", 'kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    stopped = lambda: sh("docker", "exec", name, "sh", "-c", "pgrep -f seahub[.]wsgi >/dev/null || echo stopped") == "stopped"  # noqa: E731
    wait_until("Gunicorn stopped", stopped, timeout=25, interval=1)

    def alone(method, path, form=None, who=None, status=200, **options):
        result = call(method, path, form, who, **options)
        assert result[:2] == (status, "hono"), (method, path, result)
        return result[2]

    for who in (s.token, web):
        note = alone("POST", notices, {"msg": "Offline"}, who)["notification"]
        path = notices + str(note["id"]) + "/"
        alone("PUT", path, who=who)
        assert alone("GET", notices, who=who)["notifications"] == [dict(note, is_current=True)]
        alone("DELETE", path, who=who)
        gid = str(alone("POST", GROUPS, {"name": "Alone"}, who, 201)["id"])
        there = MEMBERS.replace("{}", gid)
        alone("POST", there, {"email": bob[1]}, who, 201)
        assert len(alone("POST", there + "bulk/", {"emails": f"{carol[1]},{dave[1]}"}, who)["success"]) == 2
        assert alone("PUT", there + bob[1] + "/", {"is_admin": "true"}, who)["role"] == "Admin"
        assert len(alone("GET", there, who=bob[0])) == 4 and alone("GET", there + "?is_admin=true", who=who)
        alone("PUT", GROUP.replace("{}", gid), {"name": "Alone 2"}, bob_web, as_json=True)
        alone("DELETE", there + carol[1] + "/", who=bob_web)
        alone("DELETE", there + dave[1] + "/", who=dave[0])
        assert gid in json.dumps(alone("GET", GROUPS + "?with_repos=1", who=who)) and alone("GET", LIBS.replace("{}", gid), who=who) == []
        alone("GET", "/api/v2.1/search-group/?q=alone", who=who)
        assert alone("PUT", GROUP.replace("{}", gid), {"owner": bob[1]}, who)["owner"] == bob[1]
        assert call("DELETE", GROUP.replace("{}", gid), who=who)[0] == 502 and gid in json.dumps(alone("GET", GROUPS, who=who))
        assert call("DELETE", GROUP.replace("{}", gid), who=bob_web, headers={"X-CSRFToken": None})[0] == 502
        alone("DELETE", GROUP.replace("{}", gid), who=bob_web)
        alone("GET", SEARCH + "?q=alice", who=who)
        alone("GET", DEVICES, who=who)
        alone("PUT", USER, {"name": "Admin"}, who)
        assert alone("GET", USER, who=who)["name"] == "Admin"
    got = leave(web)
    assert got[:2] == (200, "hono") and got[2] == pages[0][1] and sessions(web, bob_web) == [False, True], got
    assert call("GET", GROUPS, who=web)[0] == 502
    fresh = login(s.email)  # and in again, without Django
    alone("GET", USER, who=fresh)
    assert leave(fresh)[1] == "hono" and stopped()
    log.info("Gunicorn stopped, accounts and groups still work")
    log.info("ALL PASSED")
except Exception:
    lines = sh("sh", "-c", 'docker logs "$1" 2>&1', "sh", name).splitlines()  # Hono logs to stderr
    log.error("\n".join(line for line in lines if "native" in line or "failed" in line)[-3000:])
    raise
finally:
    teardown(run)
