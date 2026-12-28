"""Compare failed logins, password changes, the settings page and client logins in Hono with Seahub.

Pages, cookies, counters and rows must match for twins, one served by each side.
Parallel guesses, chosen session ids, foreign redirects, disabled accounts and
forged requests must gain nothing, and everything must work with Gunicorn stopped.

  python3 tests/docker/check_signin.py IMAGE

Requests with "Accept-Language: xx, en;q=0.5" are the reference: Hono leaves
them to Seahub, and Django still renders English.
"""

import json
import logging
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie

from native_server import Server, png, sh, teardown, wait_until  # noqa: E402

log = logging.getLogger("check_signin")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
LOGIN, CHANGE, PROFILE = "/accounts/login/", "/accounts/password/change/", "/profile/"
INFO, WEBDAV, SESSION_TOKEN = "/api2/account/info/", "/api/v2.1/webdav-secret/", "/api/v2.1/auth-token-by-session/"
FORM = "application/x-www-form-urlencoded"
DESKTOP = "Mozilla/5.0 (X11; Linux x86_64)"
PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile"
CSRF = "a" * 32
NEW = "Changed-1-Password"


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


def page(method, path, form=None, session=None, seahub=False, csrf=CSRF, field=CSRF, ip="192.0.2.10", **headers):
    """A browser request. Return (status, backend, body, headers that matter, new cookies)."""
    cookie = "sfcsrftoken=" + csrf if csrf else "x=1"
    if session:
        cookie += "; sessionid=" + session
    head = {"Cookie": cookie, "Accept-Language": "xx, en;q=0.5" if seahub else "en-US,en;q=0.9", "X-Forwarded-For": ip,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "User-Agent": DESKTOP}
    data = None
    if form is not None:
        data = urllib.parse.urlencode({**({"csrfmiddlewaretoken": field} if field else {}), **form}).encode()
        head.update({"Content-Type": FORM, "Origin": s.url})
    head.update({k.replace("_", "-"): v for k, v in headers.items()})
    response, body = send(method, path, data, {k: v for k, v in head.items() if v is not None})
    kept = {k: response.headers.get(k) for k in ("Content-Type", "Content-Language", "Cache-Control", "Location", "X-Frame-Options")}
    if response.status == 302:
        kept.pop("Content-Type")  # an empty body
    kept["Vary"] = sorted(v.strip() for v in (response.headers.get("Vary") or "").split(",") if v.strip())
    cookies = {}
    for line in response.headers.get_all("Set-Cookie") or []:
        for key, morsel in SimpleCookie(line).items():
            cookies[key] = (morsel.value, sorted(k + "=" + str(v) for k, v in morsel.items() if v and k != "expires"))
    backend = "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub"
    return response.status, backend, body.decode(errors="replace"), kept, cookies


def plain(html):
    return re.sub(r"""((?:csrfmiddlewaretoken" value=|csrfToken: )["'])[A-Za-z0-9]{64}""", r"\1", html)


def equal(got, want, native=True, hidden=()):
    """Both answers agree. Values of session cookies differ; Seahub also gives visitors a session, which Hono does not."""
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub", (got[:2], got[3], want[:2], want[3])
    texts = [plain(x[2]) for x in (got, want)]
    for text in hidden:
        texts = [t.replace(text, "HIDDEN") for t in texts]
    assert got[0] == want[0] and got[3] == want[3], (got[0], got[3], want[0], want[3])
    assert texts[0] == texts[1], [x for x in zip(texts[0].splitlines(), texts[1].splitlines()) if x[0] != x[1]][:5]
    attributes = [{k: v[1] for k, v in x[4].items()} for x in (got, want)]
    if "sessionid" not in attributes[0]:
        attributes[1].pop("sessionid", None)
    assert attributes[0] == attributes[1], attributes


def call(method, path, form=None, who=None, seahub=False, as_json=False, **headers):
    """An API request with a token or a session id. Return (status, backend, body)."""
    who = who or s.token
    if len(who) == 32:
        head = {"Cookie": f"sessionid={who}; sfcsrftoken={CSRF}", "Accept": "application/json, text/plain, */*",
                "Accept-Language": "xx, en;q=0.5" if seahub else "en-US,en;q=0.9", "X-CSRFToken": CSRF, "Origin": s.url}
    else:
        head = {"Authorization": "Token " + who, **({"Cookie": "test=reference"} if seahub else {})}
    data = None
    if form is not None:
        data = (json.dumps(form) if as_json else urllib.parse.urlencode(form)).encode()
        head["Content-Type"] = "application/json" if as_json else FORM
    head.update({k.replace("_", "-"): v for k, v in headers.items()})
    response, body = send(method, path, data, {k: v for k, v in head.items() if v is not None})
    return (response.status, "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub",
            json.loads(body) if "json" in response.headers.get("Content-Type", "") else body.decode(errors="replace"))


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 -NB seahub_db -e "$1"',
              "sh", statement)


def redis(*args):
    return sh("docker", "exec", s.name + "-redis", "redis-cli", *args)


def attempts(who):
    return redis("GET", ":1:UserLoginAttempt_" + urllib.parse.quote(who))


def set_attempts(who, count):
    redis("SET", ":1:UserLoginAttempt_" + urllib.parse.quote(who), str(count), "EX", "600")


def forget():
    keys = redis("KEYS", ":1:UserLoginAttempt_*").split()
    if keys:
        redis("DEL", *keys)


def try_login(login, password, seahub=False, next_page="/", **options):
    return page("POST", LOGIN, {"login": login, "password": password, "next": next_page}, seahub=seahub, **options)


def signed_in(login, password=None, **options):
    """Sign in and return the session id."""
    got = try_login(login, password or s.password, **options)
    assert got[0] == 302 and "sessionid" in got[4], got[:4]
    return got[4]["sessionid"][0]


def logs(who, ip):
    return db(f"""SELECT username, login_ip, login_success, ABS(TIMESTAMPDIFF(SECOND, login_date, UTC_TIMESTAMP()))<60
        FROM sysadmin_extra_userloginlog WHERE username='{who}' AND login_ip='{ip}' ORDER BY id""")


def alive(*sessions):
    return [call("GET", INFO, who=x)[0] == 200 for x in sessions]


def stored(*sessions):
    return [db(f"SELECT COUNT(*) FROM django_session WHERE session_key='{x}'") == "1" for x in sessions]


def user(nick):
    """Create an account; return its contact email and internal name."""
    email = nick + "@example.invalid"
    s.api("PUT", f"/api2/accounts/{email}/", urllib.parse.urlencode({"password": s.password, "email": email}).encode(),
          raw=True, headers={"Content-Type": FORM})
    return email, db(f"SELECT user FROM profile_profile WHERE contact_email='{email}'")


def token(login, password=None, **device):
    data = urllib.parse.urlencode({"username": login, "password": password or s.password, **device}).encode()
    return s.api("POST", "/api2/auth-token/", data, auth=False)["token"]


def restart(settings):
    # The last export of the startup.
    exported = "/run/seafile-public/signin.json"
    sh("docker", "exec", name, "sh", "-c", f"printf '%s' \"$1\" >> /opt/seafile/conf/seahub_settings.py; rm {exported}; "
       "for i in 1 2 3; do /opt/seafile/seafile-server-latest/seahub.sh restart && exit; sleep 2; done; exit 1", "sh", settings)
    wait_until("Seahub settings", lambda: sh("docker", "exec", name, "ls", exported), timeout=60, interval=1)
    wait_until("Seahub", lambda: call("GET", INFO, seahub=True)[0] == 200, timeout=60, interval=1)


def check_failures():
    forget()
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{off[1]}'")
    db(f"REPLACE INTO ccnet_db.UserRole (email, role) VALUES ('{guest[1]}', 'guest')")
    kinds = {"contact email": alice[0], "internal name": alice[1], "login id": "annie_1", "nobody": "nobody@example.invalid",
             "role": guest[0], "disabled": off[0], "disabled, right password": off[0]}
    pages = {}
    for i, (label, who) in enumerate(kinds.items()):
        password = s.password if "right" in label else "wrong"
        results = []
        for seahub in (False, True):
            forget()
            ip = f"192.0.2.{20 + i}" if seahub else f"198.51.100.{20 + i}"
            got = [try_login(who, password, seahub, "/starred/", ip=ip, User_Agent=agent) for agent in (DESKTOP, PHONE)]
            keys = redis("KEYS", ":1:UserLoginAttempt_*").split()
            ttl = [int(redis("TTL", key)) for key in keys]
            results.append((got, sorted(k.replace(ip, "IP") for k in keys), attempts(who), attempts(ip),
                            all(800 < t <= 900 for t in ttl), logs(who, ip).replace(ip, "IP")))
        for got, want in zip(results[0][0], results[1][0]):
            equal(got, want)
            assert got[0] == 200 and "sessionid" not in got[4], got[:2]
        assert results[0][1:] == results[1][1:] and results[0][2:5] == ("2", "2", True), (label, results[0][1:], results[1][1:])
        assert results[0][5].count("\t0\t1") == 2, results[0][5]
        pages[label] = plain(results[0][0][0][2])
    assert len({pages[k] for k in ("contact email", "internal name", "login id", "nobody", "role")}) == 1
    assert "Incorrect email or password" in pages["nobody"] and "This account is inactive." in pages["disabled"]
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{off[1]}'")
    log.info("failed logins match Seahub: page, headers, counters, expiry and log")

    # A correct login clears what Seahub clears, and leaves what it leaves.
    for who in (alice[0], alice[1], "annie_1"):
        left = []
        for seahub in (False, True):
            forget()
            for key in (alice[0], alice[1], "annie_1", "192.0.2.40"):
                set_attempts(key, 2)
            got = try_login(who, s.password, seahub, ip="192.0.2.40")
            assert got[0] == 302 and got[1] == ("seahub" if seahub else "hono"), got[:4]
            left.append([attempts(key) for key in (alice[0], alice[1], "annie_1", "192.0.2.40")])
        assert left[0] == left[1] == ["2", "", "", ""], (who, left)
    forget()
    assert try_login(alice[0], s.password)[1] == "hono" and not redis("KEYS", ":1:UserLoginAttempt_*"), "an attempt stayed counted"
    # The right password of an account Hono does not sign in is not a failure either.
    got = try_login(guest[0], s.password)
    assert got[:2] == (302, "seahub") and not redis("KEYS", ":1:UserLoginAttempt_*"), got[:2]

    # One counter in both directions, up to the CAPTCHA.
    forget()
    seen = [try_login(alice[0], "wrong", seahub, ip=ip) for seahub, ip in
            ((False, "192.0.2.41"), (True, "192.0.2.42"), (False, "192.0.2.43"), (True, "192.0.2.44"), (False, "192.0.2.45"))]
    assert [x[1] for x in seen] == ["hono", "seahub", "hono", "seahub", "seahub"] and attempts(alice[0]) == "5", [x[1] for x in seen]
    assert ['name="captcha_1"' in x[2] for x in seen] == [False] * 4 + [True]
    refused = try_login(alice[0], s.password, ip="192.0.2.46")
    assert refused[:2] == (200, "seahub") and 'name="captcha_1"' in refused[2], "the CAPTCHA was skipped"
    forget()
    for i in range(4):  # different accounts from one address
        assert try_login(f"nobody{i}@example.invalid", "wrong")[1] == "hono"
    assert try_login(bob[0], "wrong")[1] == "seahub" and attempts("192.0.2.10") == "5"
    # The client login shares the counter of an account.
    forget()
    response, _ = send("POST", "/api2/auth-token/", urllib.parse.urlencode({"username": alice[1], "password": "wrong"}).encode(),
                       {"Content-Type": FORM, "X-Forwarded-For": "192.0.2.47"})
    assert response.status == 400 and attempts(alice[1]) == "1"
    assert try_login(alice[1], "wrong", ip="192.0.2.48")[1] == "hono" and attempts(alice[1]) == "2"
    log.info("counters are shared with Seahub in both directions")

    for spread in (False, True):
        forget()
        with ThreadPoolExecutor(24) as pool:
            got = list(pool.map(lambda i: try_login(alice[0], "wrong", ip=f"203.0.113.{i}" if spread else "192.0.2.50"), range(24)))
        backends = [x[1] for x in got]
        assert all(x[0] == 200 for x in got) and backends.count("hono") == 4, backends
        assert int(attempts(alice[0])) == 24, attempts(alice[0])
    log.info("24 parallel guesses: Hono checked 4, the others met Seahub's limit")
    forget()


def check_sessions():
    # Session fixation.
    visit = page("GET", LOGIN, seahub=True)
    known = visit[4]["sessionid"][0]
    assert stored(known) == [True]
    for chosen in (known, "f" * 32):
        assert try_login(alice[0], "wrong", session=chosen)[1] == "hono"
        got = try_login(alice[0], s.password, session=chosen)
        fresh = got[4]["sessionid"][0]
        assert got[:2] == (302, "hono") and fresh != chosen and stored(chosen, fresh) == [False, True], got[:4]
        assert alive(chosen, fresh) == [False, True]
    forget()
    other = signed_in(bob[0])
    got = try_login(alice[0], s.password, session=other)
    assert got[:2] == (302, "seahub") and call("GET", INFO, who=other)[2]["email"] == bob[1]
    for path in (LOGIN, LOGIN + "?next=/starred/"):
        equal(page("GET", path, session=other), page("GET", path, session=other, seahub=True))
    known = page("GET", LOGIN, seahub=True)[4]["sessionid"][0]
    equal(page("GET", LOGIN, session=known), page("GET", LOGIN, session=known, seahub=True))
    log.info("a session id chosen by somebody else never signs in")

    host = urllib.parse.urlsplit(s.url).netloc
    for target in ("//evil.invalid/", "/\\evil.invalid", "\\\\evil.invalid", "http://evil.invalid/", "https:evil.invalid", "///evil.invalid",
                   "http://%s@evil.invalid/" % host, "http://%s.evil.invalid/" % host, "javascript:alert(1)", "/\t/evil.invalid"):
        for got in (try_login(alice[0], s.password, next_page=target),
                    page("GET", LOGIN + "?" + urllib.parse.urlencode({"next": target}), session=other),
                    page("GET", "/client-login/?" + urllib.parse.urlencode({"next": target, "token": client_token(bob[1])}))):
            where = urllib.parse.urljoin(s.url, (got[3]["Location"] or "").replace("\\", "/"))
            assert got[0] == 302 and urllib.parse.urlsplit(where).netloc == host, (target, got[:2], got[3])
        got = page("GET", "/i18n/?lang=en", Referer=target.replace("\t", "%09"))
        assert got[0] == 302 and urllib.parse.urlsplit(urllib.parse.urljoin(s.url, got[3]["Location"])).netloc == host, (target, got[3])
    log.info("no redirect leaves the host")

    count = db("SELECT COUNT(*) FROM django_session")
    for options in ({"field": None}, {"field": "b" * 32}, {"csrf": None}, {"Origin": "http://evil.invalid"}):
        for password in (s.password, "wrong"):
            got = try_login(alice[0], password, **options)
            assert got[:2] == (403, "seahub") and "sessionid" not in got[4], (options, got[:2])
    assert db("SELECT COUNT(*) FROM django_session") == count and not redis("KEYS", ":1:UserLoginAttempt_*")
    log.info("logins without a valid CSRF token are refused and not counted")


def account_rows(uid):
    return db(f"""SELECT 'token', COUNT(*) FROM api2_token WHERE user='{uid}';
        SELECT 'device', COUNT(*) FROM api2_tokenv2 WHERE user='{uid}';
        SELECT 'sync', COUNT(*) FROM seafile_db.RepoUserToken WHERE email='{uid}';
        SELECT 'option', option_key, IF(option_key='default_repo', 'ID', option_val) FROM options_useroptions WHERE email='{uid}' ORDER BY option_key;
        SELECT 'account', is_staff, is_active, SUBSTRING_INDEX(passwd, "$", 2) FROM ccnet_db.EmailUser WHERE email='{uid}';""")


def secret_of(uid):
    return db(f"SELECT passwd FROM ccnet_db.EmailUser WHERE email='{uid}'")


def session_data(key):
    return json.loads(sh("docker", "exec", name, "python3", "-c", """
import base64, sys, zlib
value = sys.argv[1].rsplit(":", 2)[0]
raw = base64.urlsafe_b64decode(value.lstrip(".") + "=" * (-len(value.lstrip(".")) % 4))
print((zlib.decompress(raw) if value[0] == "." else raw).decode())
""", db(f"SELECT session_data FROM django_session WHERE session_key='{key}'")))


def change(session, old, new, again=None, seahub=False, **options):
    return page("POST", CHANGE, {"old_password": old, "new_password1": new, "new_password2": new if again is None else again},
                session, seahub, **options)


def check_password(forced):
    twins = []
    for seahub, who in ((False, user("twin-h" + str(forced)[0].lower())), (True, user("twin-s" + str(forced)[0].lower()))):
        api = token(who[0])
        device = token(who[0], platform="linux", device_id=uuid.uuid4().hex + "0" * 8, device_name="pc", client_version="9.0.0", platform_version="")
        repo = call("POST", "/api2/repos/", {"name": "Mine"}, api, seahub=True)[2]["repo_id"]
        assert call("GET", "/api2/repo-tokens/?repos=" + repo, who=device, seahub=True)[0] == 200
        # One token that a client has used and one that none has. A new password must withdraw both.
        db(f"INSERT INTO seafile_db.RepoTokenPeerInfo (token, peer_id, peer_ip, peer_name, sync_time, client_ver) SELECT token, '{'a' * 40}', '10.0.0.1', 'pc', 0, '9' FROM seafile_db.RepoUserToken WHERE email='{who[1]}' LIMIT 1")
        assert "sync\t2" in account_rows(who[1])
        other = signed_in(who[0])
        if forced:
            db(f"INSERT INTO options_useroptions (email, option_key, option_val) VALUES ('{who[1]}', 'force_passwd_change', '1')")
        remember = {"remember_me": "on"} if forced else {}
        got = page("POST", LOGIN, {"login": who[0], "password": s.password, "next": "/starred/", **remember}, seahub=seahub)
        assert got[1] == ("seahub" if seahub else "hono") and got[3]["Location"] == (CHANGE if forced else "/starred/"), got[:4]
        twins.append({"who": who, "api": api, "device": device, "repo": repo, "other": other, "login": got, "mine": got[4]["sessionid"][0], "seahub": seahub})
    equal(twins[0]["login"], twins[1]["login"])
    hidden = [t["who"][1] for t in twins]
    for t in twins:
        t["data"] = session_data(t["mine"])
    clean = lambda data: {k: v for k, v in data.items() if k not in ("_auth_user_name", "password_session_password_hash_key")}  # noqa: E731
    assert clean(twins[0]["data"]) == clean(twins[1]["data"]) and bool(twins[0]["data"].get("force_passwd_change")) == forced, twins
    one, two = twins
    if forced:
        for t in twins:
            for path in (PROFILE, "/"):
                got = page("GET", path, session=t["mine"])
                assert got[:2] == (302, "seahub") and got[3]["Location"] == CHANGE, (path, got[:4])
            # Seahub lets this page through and creates the default library.
            assert page("GET", "/libraries/", session=t["mine"])[:2] == (200, "seahub")

    for agent in (DESKTOP, PHONE):
        equal(page("GET", CHANGE, session=one["mine"], User_Agent=agent), page("GET", CHANGE, session=one["mine"], seahub=True, User_Agent=agent))
    equal(page("GET", CHANGE + "done/", session=one["mine"]), page("GET", CHANGE + "done/", session=one["mine"], seahub=True))
    before = account_rows(one["who"][1]), secret_of(one["who"][1]), session_data(one["mine"])
    for old in (s.password, "not-this-one"):
        for new, again in ((NEW, NEW), ("abc", "abc"), ("abc", "abd"), (NEW, NEW + "x"), ("12345678", "12345678")):
            if old == s.password and new == again == NEW:
                continue
            got = [change(one["mine"], old, new, again, seahub) for seahub in (False, True)]
            equal(*got)
            assert got[0][0] == 200 and "errorlist" in got[0][2], (old, new, again)
    for new in ("", "ünïcode-Password-1", " " + NEW):
        got = change(one["mine"], "not-this-one", new)
        assert got[:2] == (200, "seahub") and "errorlist" in got[2], (new, got[:2])
    for options in ({"field": None}, {"field": "b" * 32}, {"Origin": "http://evil.invalid"}):
        assert change(one["mine"], s.password, NEW, **options)[:2] == (403, "seahub"), options
    assert change(None, s.password, NEW)[:2] == (302, "seahub")
    assert (account_rows(one["who"][1]), secret_of(one["who"][1]), session_data(one["mine"])) == before, "a refused change changed something"

    done = [change(t["mine"], s.password, NEW, seahub=t["seahub"]) for t in twins]
    equal(*done, hidden=hidden)
    assert done[0][3]["Location"] == CHANGE + "done/" and done[0][4]["sessionid"][0] == one["mine"], done[0]
    rows = [account_rows(t["who"][1]) for t in twins]
    assert rows[0] == rows[1] and "token\t0\ndevice\t0\nsync\t0" in rows[0] and "force_passwd" not in rows[0], rows
    after = [session_data(t["mine"]) for t in twins]
    assert clean(after[0]) == clean(after[1]) and after[0].keys() == after[1].keys(), after
    expiry = [int(db(f"SELECT TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), expire_date) FROM django_session WHERE session_key='{t['mine']}'")) for t in twins]
    assert abs(expiry[0] - expiry[1]) < 60, expiry
    for t in twins:
        assert alive(t["mine"], t["other"]) == [True, False], "only this session lives"
        assert call("GET", INFO, who=t["api"])[0] == 401 and call("GET", INFO, who=t["device"])[0] == 401
        assert try_login(t["who"][0], s.password)[0] == 200 and try_login(t["who"][0], NEW)[:2] == (302, "hono")
        assert page("GET", CHANGE + "done/", session=t["mine"])[1] == "hono"
    forget()
    log.info("password change%s matches Seahub, other sessions and tokens end", " after a reset" if forced else "")


def check_password_failures():
    who = user("broken")
    mine = signed_in(who[0])
    token(who[0])
    before = secret_of(who[1])
    db("CREATE TRIGGER harness BEFORE DELETE ON api2_token FOR EACH ROW SIGNAL SQLSTATE '45000'")
    assert change(mine, s.password, NEW)[0] == 500 and secret_of(who[1]) == before and alive(mine) == [True]
    db("DROP TRIGGER harness")
    db("CREATE TRIGGER harness BEFORE UPDATE ON django_session FOR EACH ROW SIGNAL SQLSTATE '45000'")
    assert change(mine, s.password, NEW)[0] == 500 and secret_of(who[1]) != before and alive(mine) == [False]
    db("DROP TRIGGER harness")
    mine = signed_in(who[0], NEW)
    before = secret_of(who[1])
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{who[1]}'")
    assert change(mine, NEW, s.password)[1] == "seahub" and secret_of(who[1]) == before and stored(mine) == [False]
    log.info("a failed change reports 500, a disabled account changes nothing")


def option_rows(uid):
    return re.sub(r"(sha1\$)\S+", r"\1HASH", db(f"SELECT option_key, option_val FROM options_useroptions WHERE email='{uid}' ORDER BY option_key"))


def twin(method, path, form, first, second, uids, status=200, native=True, **options):
    """Send as one account to Hono and as its twin to Seahub; answers and options must match."""
    before = option_rows(uids[0])
    assert before == option_rows(uids[1])
    got, want = call(method, path, form, first, **options), call(method, path, form, second, seahub=True, **options)
    text = [json.dumps(x[2], sort_keys=True).replace(uid, "UID") for x, uid in zip((got, want), uids)]
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub" and got[0] == want[0] == status, (path, form, got, want)
    text = [re.sub(r"prefs-[ab]", "prefs", t) for t in text]
    assert text[0] == text[1], (form, text)
    after = option_rows(uids[0])
    assert after == option_rows(uids[1]), (path, form, after, option_rows(uids[1]))
    log.info("%s %s %s %s", "parity" if native else "fallback", method, path, json.dumps(form))
    return got[2], before != after


def check_settings():
    first, second = user("prefs-a"), user("prefs-b")
    uids = first[1], second[1]
    web, api = [signed_in(x[0]) for x in (first, second)], [token(x[0]) for x in (first, second)]

    def shown(session, **options):
        got, want = (page("GET", PROFILE, session=session, seahub=x, **options) for x in (False, True))
        equal(got, want)
        return got[2]

    admin = signed_in(s.email)
    assert "isSystemStaff:  true" in shown(admin) and "isSystemStaff:  false" in shown(web[0])
    shown(web[0], User_Agent=PHONE)
    db(f"UPDATE profile_profile SET nickname='</script>{{{{contact}}}}\\'\\\"' WHERE user='{uids[0]}'")
    redis("FLUSHALL")
    shown(web[0])
    db(f"UPDATE profile_profile SET nickname='' WHERE user='{uids[0]}'")
    redis("FLUSHALL")
    for form in ({"file_updates_email_interval": 3600, "collaborate_email_interval": 0}, {"file_updates_email_interval": 0},
                 {"file_updates_email_interval": "86400"}, {"collaborate_email_interval": "14400"}, {"collaborate_email_interval": -5},
                 {"file_updates_email_interval": -1, "collaborate_email_interval": 604800}, {}):
        _, changed = twin("PUT", INFO, form, *(web if len(form) != 1 else api), uids, as_json=len(form) != 1)
        assert changed == bool(form)
        shown(web[0])
    twin("PUT", INFO, {"file_updates_email_interval": "x"}, *web, uids, status=400, native=False)
    twin("PUT", INFO, {"name": "a/b"}, *web, uids, status=400, native=False)
    for secret, as_json in (("webdav-pw", True), ("Other 1", False), ("", True), ("x", True)):
        assert twin("PUT", WEBDAV, {"secret": secret}, *(web if as_json else api), uids, as_json=as_json)[1] == (secret != "Other 1")
        assert ("webdavPasswordSetted:  true" in shown(web[0])) == bool(secret)
        twin("GET", WEBDAV, None, *web, uids)
    saved = db(f"SELECT option_val FROM options_useroptions WHERE email='{uids[0]}' AND option_key='webdav_secret'")
    ok = sh("docker", "exec", name, "python3", "-c", "import hashlib,sys; a,b,c=sys.argv[1].split('$'); "
            "print(hashlib.pbkdf2_hmac(a,b'x',b.encode(),10000).hex()==c)", saved)
    assert ok == "True", saved
    for bad in ("x" * 30, "pässword"):
        twin("PUT", WEBDAV, {"secret": bad}, *web, uids, status=400, native=False, as_json=True)
    # What nobody may change with a forged request.
    before = option_rows(uids[0])
    for path, form in ((INFO, {"collaborate_email_interval": "1"}), (WEBDAV, {"secret": "forged"})):
        for headers in ({"X_CSRFToken": None}, {"X_CSRFToken": "b" * 32}, {"Origin": "http://evil.invalid"}):
            assert call("PUT", path, form, web[0], **headers)[:2] == (403, "seahub"), (path, headers)
    assert option_rows(uids[0]) == before
    # An uploaded picture appears once Seahub has scaled it.
    bound = uuid.uuid4().hex
    body = (f'--{bound}\r\nContent-Disposition: form-data; name="avatar"; filename="me.png"\r\nContent-Type: image/png\r\n\r\n').encode() + \
        png(300, 40) + f"\r\n--{bound}--\r\n".encode()
    response, raw = send("POST", "/api/v2.1/user-avatar/", body, {
        "Authorization": "Token " + api[0], "Content-Type": "multipart/form-data; boundary=" + bound})
    assert response.status == 200, raw
    page("GET", PROFILE, session=web[0], seahub=True)
    assert "/resized/" in shown(web[0])
    db("INSERT INTO notifications_notification (message, `primary`) VALUES ('hello', 1)")
    assert page("GET", PROFILE, session=web[0])[1] == page("GET", CHANGE, session=web[0])[1] == "seahub"
    db("DELETE FROM notifications_notification")
    redis("FLUSHALL")
    log.info("the settings page and what it saves match Seahub")

    # Language.
    for session in (None, web[0]):
        for lang, extra in (("de", {}), ("zh-cn", {"Referer": s.url + "/profile/?a=1#x"}), ("en", {"Referer": s.url + "/lib/%20/"})):
            results = []
            for seahub in (False, True):
                db(f"UPDATE profile_profile SET lang_code='fr' WHERE user='{uids[0]}'")
                redis("SET", ":1:NICKNAME_" + uids[0], "1")
                results.append((page("GET", "/i18n/?lang=" + lang, session=session, seahub=seahub, **extra),
                                db(f"SELECT lang_code, contact_email FROM profile_profile WHERE user='{uids[0]}'"), redis("EXISTS", ":1:NICKNAME_" + uids[0])))
            equal(results[0][0], results[1][0])
            assert results[0][1:] == results[1][1:] and results[0][0][4]["django_language"][0] == lang, results
            assert results[0][1].split("\t")[0] == (lang if session else "fr")
    redis("FLUSHALL")
    assert page("GET", "/i18n/?lang=xx", session=web[0])[1] == "seahub"
    log.info("the language setting matches Seahub")

    # The API token of a session.
    db(f"DELETE FROM api2_token WHERE user IN ('{uids[0]}', '{uids[1]}')")
    assert twin("GET", SESSION_TOKEN, None, *web, uids)[0] == {"token": ""}
    assert call("POST", SESSION_TOKEN, {}, web[0], X_CSRFToken=None)[:2] == (403, "seahub")
    keys = [call("POST", SESSION_TOKEN, {}, x, seahub=bool(i)) for i, x in enumerate(web)]
    assert [k[:2] for k in keys] == [(200, "hono"), (200, "seahub")] and re.fullmatch("[0-9a-f]{40}", keys[0][2]["token"]), keys
    for key, uid, x in zip(keys, uids, web):
        assert call("GET", INFO, who=key[2]["token"])[2]["email"] == uid and call("GET", SESSION_TOKEN, who=x)[2] == key[2]
    twin("POST", SESSION_TOKEN, {}, *web, uids, status=409, native=False)
    assert call("DELETE", SESSION_TOKEN, who=web[0], X_CSRFToken="b" * 32)[:2] == (403, "seahub")
    assert call("GET", SESSION_TOKEN, who=keys[0][2]["token"])[:2] in ((401, "seahub"), (403, "seahub"))
    twin("DELETE", SESSION_TOKEN, None, *web, uids)
    assert db(f"SELECT COUNT(*) FROM api2_token WHERE user IN ('{uids[0]}', '{uids[1]}')") == "0"
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{uids[0]}'")
    for method, path in (("GET", WEBDAV), ("PUT", WEBDAV), ("PUT", INFO), ("POST", SESSION_TOKEN)):
        assert call(method, path, {} if method != "GET" else None, web[0])[1] == "seahub"
    assert option_rows(uids[0]) == before and db(f"SELECT COUNT(*) FROM api2_token WHERE user='{uids[0]}'") == "0"
    log.info("the API token of a session matches Seahub, a disabled account is served nothing")


def client_token(uid, seconds=0):
    value = uuid.uuid4().hex
    db(f"INSERT INTO base_clientlogintoken (token, username, timestamp) VALUES ('{value}', '{uid}', UTC_TIMESTAMP(6) - INTERVAL {seconds} SECOND)")
    return value


def check_client_login():
    def left(value):
        return db(f"SELECT COUNT(*) FROM base_clientlogintoken WHERE token='{value}'")

    api = token(carol[0])
    made = [call("POST", "/api2/client-login/", None, api, seahub=x) for x in (False, True)]
    assert [m[:2] for m in made] == [(200, "hono"), (200, "seahub")] and all(re.fullmatch("[0-9a-f]{32}", m[2]["token"]) for m in made), made
    assert db(f"SELECT COUNT(*), MAX(ABS(TIMESTAMPDIFF(SECOND, timestamp, UTC_TIMESTAMP())))<20 FROM base_clientlogintoken WHERE username='{carol[1]}'") == "2\t1"
    for forced in (False, True):
        if forced:  # Seahub does not ask for a new password here.
            db(f"INSERT INTO options_useroptions (email, option_key, option_val) VALUES ('{carol[1]}', 'force_passwd_change', '1')")
        for uid, query in ((carol[1], {}), (carol[1], {"next": "/library/x/Döcs & more/?p=%2F"}), (me, {"next": s.url + "/starred/"})):
            answers, data = [], []
            for seahub in (False, True):
                value = client_token(uid)
                got = page("GET", "/client-login/?" + urllib.parse.urlencode({"token": value, **query}), seahub=seahub)
                assert left(value) == "0" and alive(got[4]["sessionid"][0]) == [True], got[:4]
                answers.append(got)
                data.append(session_data(got[4]["sessionid"][0]))
            equal(*answers)
            assert data[0] == data[1] and "sudo_expire_ts" not in data[0], data
    db(f"DELETE FROM options_useroptions WHERE email='{carol[1]}' AND option_key='force_passwd_change'")
    assert logs(carol[1], "192.0.2.10").endswith("\t1\t1")

    # Used, expired, unknown and foreign tokens.
    value = client_token(carol[1])
    path = "/client-login/?token=" + value
    with ThreadPoolExecutor(8) as pool:
        got = list(pool.map(lambda _: page("GET", path), range(8)))
    assert sum("sessionid" in x[4] and alive(x[4]["sessionid"][0]) == [True] for x in got) == 1, [x[:2] for x in got]
    for value in (client_token(carol[1], 40), client_token(carol[1], -40), "0" * 32, "short", client_token(carol[1]).upper()):
        got = page("GET", "/client-login/?token=" + value)
        assert got[:2] == (302, "seahub"), (value, got[:2])
        assert value.isupper() or "sessionid" not in got[4], value
    # A visitor's session never becomes the new one; somebody else's session ends.
    known = page("GET", LOGIN, seahub=True)[4]["sessionid"][0]
    other, mine = signed_in(bob[0]), signed_in(carol[0])
    for chosen in (known, other, "e" * 32):
        got = page("GET", "/client-login/?token=" + client_token(carol[1]), session=chosen)
        fresh = got[4]["sessionid"][0]
        assert got[:2] == (302, "hono") and fresh != chosen and stored(chosen) == [False] and alive(fresh) == [True], got[:4]
    for seahub in (False, True):
        value = client_token(carol[1])
        got = page("GET", "/client-login/?token=" + value, session=mine, seahub=seahub)
        assert got[0] == 302 and got[1] == ("seahub" if seahub else "hono") and not got[4] and left(value) == "0" and alive(mine) == [True], got[:4]
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{carol[1]}'")
    got = page("GET", "/client-login/?token=" + client_token(carol[1]))
    assert got[1] == "seahub" and ("sessionid" not in got[4] or alive(got[4]["sessionid"][0]) == [False]), got[:4]
    count = db("SELECT COUNT(*) FROM base_clientlogintoken")
    refused = [call("POST", "/api2/client-login/", None, api, seahub=x) for x in (False, True)]
    assert refused[0] == refused[1] and refused[0][0] in (401, 403) and refused[0][1] == "seahub", refused
    assert db("SELECT COUNT(*) FROM base_clientlogintoken") == count
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{carol[1]}'")
    log.info("client login tokens work once, for 30 seconds, and only for active accounts")


def check_freeze():
    """With freezing on and a limit of 3, the third failure still belongs to Seahub."""
    forget()
    who = user("frozen")
    assert try_login(who[0], "wrong", ip="192.0.2.60")[1] == "hono" and try_login(who[0], "wrong", ip="192.0.2.61")[1] == "hono"
    got = try_login(who[0], "wrong", ip="192.0.2.62")
    assert got[1] == "seahub" and "has been frozen" in got[2], got[:2]
    assert db(f"SELECT is_active FROM ccnet_db.EmailUser WHERE email='{who[1]}'") == "0"
    forget()
    got = try_login(who[0], s.password, ip="192.0.2.63")
    assert got[:2] == (200, "hono") and "This account is inactive." in got[2]
    forget()
    log.info("the attempt that freezes an account stays on Seahub")


def stopped():
    return sh("docker", "exec", name, "sh", "-c", "pgrep -x gunicorn >/dev/null || echo stopped") == "stopped"


logging.basicConfig(level=logging.INFO, format="%(message)s")
logging.getLogger("disposable").setLevel(logging.WARNING)
try:
    s.start()
    me = call("GET", INFO)[2]["email"]
    alice, bob, carol, off, guest = (user(n) for n in ("alice", "bob", "carol", "off", "guest"))
    db(f"UPDATE profile_profile SET login_id='annie_1' WHERE user='{alice[1]}'")
    check_failures()
    check_sessions()
    check_password(False)
    check_password(True)
    check_password_failures()
    check_client_login()
    assert call("GET", SESSION_TOKEN, who=signed_in(bob[0]))[:2] == (403, "seahub"), "off by default"
    restart("\nENABLE_GET_AUTH_TOKEN_BY_SESSION = True\nFREEZE_USER_ON_LOGIN_FAILED = True\nLOGIN_ATTEMPT_LIMIT = 3\n")
    check_settings()
    check_freeze()

    sh("docker", "exec", name, "sh", "-c", "pkill -x gunicorn || true; for i in $(seq 30); do pgrep -x gunicorn >/dev/null || exit 0; sleep 0.5; done; exit 1")
    assert stopped()
    bad = try_login(bob[0], "wrong")
    assert bad[:2] == (200, "hono") and "Incorrect email or password" in bad[2]
    mine = signed_in(bob[0])
    for path in (LOGIN, PROFILE, CHANGE, "/i18n/?lang=en"):
        assert page("GET", path, session=mine)[1] == "hono", path
    assert call("PUT", INFO, {"file_updates_email_interval": "3600"}, mine)[2]["file_updates_email_interval"] == 3600
    assert call("PUT", WEBDAV, {"secret": "webdav-pw"}, mine)[:2] == (200, "hono")
    assert change(mine, "not-this-one", NEW)[:2] == (200, "hono")
    assert change(mine, s.password, NEW)[3]["Location"] == CHANGE + "done/" and page("GET", CHANGE + "done/", session=mine)[1] == "hono"
    value = call("POST", "/api2/client-login/", None, token(bob[0], NEW))[2]["token"]
    fresh = page("GET", "/client-login/?token=" + value)[4]["sessionid"][0]
    assert alive(mine, fresh) == [True, True] and stopped()
    kept = secret_of(bob[1])  # Falling back starts Seahub, which refuses.
    forged = try_login(bob[0], NEW, field=None), change(mine, NEW, s.password, field="b" * 32)
    assert all(x[:2] == (403, "seahub") for x in forged) and secret_of(bob[1]) == kept, forged
    log.info("Gunicorn stopped, signing in and the account pages still work")
    log.info("ALL PASSED")
except Exception:
    lines = sh("sh", "-c", 'docker logs "$1" 2>&1', "sh", name).splitlines()  # Hono logs to stderr
    log.error("\n".join(line for line in lines if "native" in line or "failed" in line or "unavailable" in line)[-3000:])
    raise
finally:
    teardown(run)
