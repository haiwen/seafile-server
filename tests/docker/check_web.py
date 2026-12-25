"""Compare Hono's web app shell and cookie reads with Seahub on the same database.

Usage: python3 tests/docker/check_web.py IMAGE
Seahub is the reference: requests with "Accept-Language: xx, en;q=0.5" fall back
(Hono only answers English-only headers) and Django still renders English.
"""

import http.cookiejar
import json
import logging
import re
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from native_server import Server, png, sh, teardown, wait_until  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(message)s")
log = logging.getLogger("check_web")
run = uuid.uuid4().hex[:10]
REFERENCE = {"Accept-Language": "xx, en;q=0.5"}
CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
DESKTOP = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148"

s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "SEAHUB_IDLE_SECONDS": "5", "ENABLE_GO_FILESERVER": "true",
    "TIME_ZONE": "Etc/UTC",
})
name = s.name + "-seafile"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" -NB seahub_db -e "$1"', "sh", statement)


def login(email, password):
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    opener.open(s.url + "/accounts/login/").read()
    csrf = next(c.value for c in jar if c.name == "sfcsrftoken")
    form = urllib.parse.urlencode({"csrfmiddlewaretoken": csrf, "login": email,
                                   "password": password, "next": "/"}).encode()
    opener.open(urllib.request.Request(s.url + "/accounts/login/", form,
                                       headers={"Referer": s.url + "/accounts/login/"})).read()
    cookies = {c.name: c.value for c in jar}
    assert "sessionid" in cookies, "login failed"
    return f"sessionid={cookies['sessionid']}; sfcsrftoken={cookies['sfcsrftoken']}", cookies["sfcsrftoken"]


def submit(email, password, csrf, origin=None, remember=False, ip="192.0.2.75", field=None, query=""):
    data = urllib.parse.urlencode({"login": email, "password": password, "next": "/libraries/",
                                   "csrfmiddlewaretoken": field or csrf, "remember_me": "on" if remember else ""}).encode()
    headers = {"Cookie": "sfcsrftoken=" + csrf, "Origin": origin or s.url, "X-Forwarded-For": ip}
    req = urllib.request.Request(s.url + "/accounts/login/" + query, data, headers)
    try:
        response = urllib.request.build_opener(NoRedirect).open(req, timeout=60)
    except urllib.error.HTTPError as err:
        response = err
    response.read()
    return response.status, response.headers.get("X-Seafile-Backend"), response.headers


def get(path, cookie, extra=None, timings=None):
    """Return (status, backend, headers, body) without following redirects."""
    headers = {"Cookie": cookie, "User-Agent": DESKTOP, "Accept-Language": "en-US,en;q=0.9", **(extra or {})}
    opener = urllib.request.build_opener(NoRedirect)
    started = time.perf_counter()
    try:
        with opener.open(urllib.request.Request(s.url + path, headers=headers), timeout=60) as r:
            status, head, body = r.status, r.headers, r.read()
    except urllib.error.HTTPError as err:
        status, head, body = err.code, err.headers, err.read()
    if timings is not None:
        timings.append((time.perf_counter() - started) * 1000)
    return status, head.get("X-Seafile-Backend"), head, body


def unmask(token):
    return "".join(CHARS[(CHARS.index(c) - CHARS.index(m)) % 62] for m, c in zip(token[:32], token[32:]))


def shell_parity(path, cookie, secret, extra=None):
    status, backend, head, body = get(path, cookie, extra)
    ref = get(path, cookie, {**(extra or {}), **REFERENCE})
    assert status == ref[0] == 200 and backend == "hono" and ref[1] != "hono", (path, status, backend, ref[:2])
    html, expected = body.decode(), ref[3].decode()
    tokens = [re.search(r'csrfToken: "([A-Za-z0-9]{64})"', h).group(1) for h in (html, expected)]
    assert [unmask(t) for t in tokens] == [secret, secret], tokens
    assert html.replace(tokens[0], "") == expected.replace(tokens[1], ""), path
    for key in ("Content-Type", "Vary", "Content-Language"):
        assert head.get(key) == ref[2].get(key), (key, head.get(key), ref[2].get(key))
    strip = re.compile(r"expires=[^;]+; ")
    assert strip.sub("", head["Set-Cookie"]) == strip.sub("", ref[2]["Set-Cookie"]), head["Set-Cookie"]
    log.info("shell parity %s", path)


def json_parity(path, cookie):
    status, backend, _, body = get(path, cookie)
    ref = get(path, cookie, REFERENCE)
    assert status == ref[0] == 200 and backend == "hono" and ref[1] != "hono", (path, status, backend, ref[:2])
    value, expected = json.loads(body), json.loads(ref[3])
    if path.startswith("/api2/repos/?") or path == "/api2/repos/":
        for repo in value + expected:
            repo["mtime_relative"] = repo["mtime_relative"].split(" >")[0]
    assert value == expected, (path, value, expected)
    log.info("cookie read parity %s", path)
    return value


def not_hono(path, cookie, extra=None):
    status, backend, _, _ = get(path, cookie, extra)
    assert backend != "hono", (path, status)
    return status


def asleep():
    return sh("docker", "exec", name, "sh", "-c",
              "test ! -f /opt/seafile/pids/seahub.pid && ! pgrep -x gunicorn && echo stopped || true") == "stopped"


try:
    s.start()
    login_url = "/accounts/login/"
    for path, agent in ((login_url, DESKTOP), (login_url + "?next=/libraries/", PHONE)):
        got = get(path, "", {"User-Agent": agent})
        want = get(path, "", {**REFERENCE, "User-Agent": agent})
        assert got[:2] == (200, "hono") and want[:2] == (200, None), (got[:2], want[:2])
        pattern = rb'name="csrfmiddlewaretoken" value="([A-Za-z0-9]{64})"'
        token = re.search(pattern, got[3])[1].decode()
        secret = re.search(r"sfcsrftoken=([A-Za-z0-9]{32})", got[2]["Set-Cookie"])[1]
        assert unmask(token) == secret
        assert re.sub(pattern, b"", got[3]) == re.sub(pattern, b"", want[3])
        assert get(path, "sfcsrftoken=" + secret)[1] == "hono"
        for key in ("Content-Type", "Content-Language", "Cache-Control"):
            assert got[2].get(key) == want[2].get(key), (key, got[2].get(key), want[2].get(key))
    not_hono(login_url + "?next=//example.invalid/", "")
    ip = "192.0.2.53"
    sh("docker", "exec", s.name + "-redis", "redis-cli", "SETEX", ":1:UserLoginAttempt_" + ip, "60", "99")
    challenge = get(login_url, "", {"X-Forwarded-For": ip})
    assert challenge[1] != "hono" and b'name="captcha_1"' in challenge[3]
    log.info("anonymous login page and CAPTCHA fallback match")

    assert submit(s.email, s.password, secret, origin="https://other.invalid")[:2] == (403, None)
    assert submit(s.email, s.password, secret, field="!" * 32)[:2] == (403, None)
    assert submit(s.email, s.password, secret, ip=ip)[:2] == (200, None)
    assert submit(s.email, "incorrect", secret)[:2] == (200, "hono")
    assert submit(s.email, s.password, secret)[:2] == (302, "hono")  # clears the failed attempt
    before = int(db(f"SELECT COUNT(*) FROM sysadmin_extra_userloginlog WHERE username='{s.email}' AND login_success=1"))
    status, backend, head = submit(s.email, s.password, secret, remember=True, field=token)
    assert (status, backend) == (302, "hono"), (status, backend)
    assert head["Location"].endswith("/libraries/") and "Max-Age=604800" in head["Set-Cookie"]
    assert "HttpOnly" in head["Set-Cookie"] and "SameSite=Lax" in head["Set-Cookie"]
    remembered = head["Set-Cookie"].split(";")[0] + "; sfcsrftoken=" + secret
    assert int(db(f"SELECT COUNT(*) FROM sysadmin_extra_userloginlog WHERE username='{s.email}' AND login_success=1")) == before + 1
    assert db(f"SELECT COUNT(*) FROM base_userlastlogin WHERE username='{s.email}'") == "1"
    json_parity("/api2/account/info/", remembered)
    log.info("Django accepted the native remembered session, CSRF, counters and audit checks passed")
    admin, secret = login(s.email, s.password)
    repo = s.api("POST", "/api2/repos/", b"name=Docs")["repo_id"]
    s.upload(repo, "notes.txt", b"hello\n")
    s.upload(repo, "a + b.PNG", png(300, 27))
    s.api("POST", f"/api2/repos/{repo}/dir/?p=/sub", b"operation=mkdir", raw=True)
    for path in ("/", "/libraries/", "/my-libs/", "/starred/", "/groups/", "/my-libs/deleted/",
                 f"/library/{repo}/", f"/library/{repo}/Docs/", f"/library/{repo}/Docs/sub/"):
        shell_parity(path, admin, secret)
    shell_parity("/libraries/", admin, secret, {"User-Agent": PHONE})

    other, password = "reader@example.invalid", s.password
    s.api("PUT", f"/api2/accounts/{other}/", urllib.parse.urlencode({"password": password, "email": other}).encode(),
          raw=True, headers={"Content-Type": "application/x-www-form-urlencoded"})
    reader, reader_secret = login(other, password)
    # 13.x stores new users under a virtual id and keeps the address as contact email.
    uid = db(f"SELECT user FROM profile_profile WHERE contact_email='{other}'")
    shell_parity("/libraries/", reader, reader_secret)
    db(f"UPDATE profile_profile SET nickname='{{{{contact}}}}' WHERE user='{uid}'")
    sh("docker", "exec", s.name + "-redis", "redis-cli", "FLUSHALL")
    shell_parity("/libraries/", reader, reader_secret)
    log.info("staff and regular user shells match")

    for path in ("/api2/account/info/", "/api2/repos/", f"/api/v2.1/repos/{repo}/dir/?p=%2F",
                 f"/api/v2.1/repos/{repo}/dir/?p=%2Fsub&with_thumbnail=true",
                 f"/api2/repos/{repo}/file/detail/?p=/notes.txt", f"/api2/repos/{repo}/dir/?p=/"):
        json_parity(path, admin)
    previews = f"/api/v2.1/repos/{repo}/dir/?p=%2F&with_thumbnail=true"
    listing = json_parity(previews, admin)["dirent_list"]
    photo = next(e for e in listing if e["name"] == "a + b.PNG")
    assert "encoded_thumbnail_src" not in photo
    thumb = f"/thumbnail/{repo}/256/a%20%2B%20b.PNG"
    status, backend, _, generated = get(thumb, admin)
    assert status == 200 and backend == "hono" and generated.startswith(b"\xff\xd8")
    ref = get(thumb, admin, REFERENCE)
    assert ref[1] != "hono" and ref[3] == generated
    modified = ref[2]["Last-Modified"]
    for extra, expected in (({}, 200), ({"If-Modified-Since": modified}, 304),
                            ({"If-Modified-Since": "Sat, 01 Jan 2000 00:00:00 GMT"}, 200)):
        got = get(thumb, admin, extra)
        want = get(thumb, admin, {**REFERENCE, **extra})
        assert got[:2] == (expected, "hono") and want[0] == expected and got[3] == want[3], got[:2]
        for key in ("Content-Type", "Cache-Control", "Last-Modified", "Vary", "Content-Language"):
            assert got[2].get(key) == want[2].get(key), (key, got[2].get(key), want[2].get(key))
    for cookie in ("", "sessionid=" + "a" * 32, reader):
        denied = get(thumb, cookie)
        assert denied[1] != "hono" and denied[3] != generated
    shares = f"/api2/repos/{repo}/dir/shared_items/?p=/"
    s.api("PUT", shares, urllib.parse.urlencode({"share_type": "user", "permission": "r", "username": uid}).encode(),
          headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert get(thumb, reader)[1::2] == ("hono", generated)
    s.api("DELETE", shares + "&share_type=user&username=" + urllib.parse.quote(uid), raw=True)
    revoked = get(thumb, reader)
    assert revoked[1] != "hono" and revoked[3] != generated
    log.info("cached thumbnail bytes, revocation and conditional responses match")
    ajax = {"X-Requested-With": "XMLHttpRequest"}
    create = f"/thumbnail/{repo}/create/?path=%2Fa+%2B+b.PNG"
    for suffix in ("", "&size=256", "&size=0256"):
        got = get(create + suffix, admin, ajax)
        want = get(create + suffix, admin, {**REFERENCE, **ajax})
        assert got[:2] == (200, "hono") and want[1] != "hono" and got[3] == want[3], (got[:2], got[3], want[3])
        for key in ("Content-Type", "Vary", "Content-Language"):
            assert got[2].get(key) == want[2].get(key), (key, got[2].get(key), want[2].get(key))
    assert not_hono(create, admin) == 404
    assert not_hono(create, "", ajax) == 401
    assert not_hono(create, reader, ajax) == 403
    assert not_hono(create + "&size=x", admin, ajax) == 400
    miss = get(create + "&size=128", admin, ajax)
    assert miss[:2] == (200, "hono"), miss[:2]
    assert get(create + "&size=128", admin, ajax)[1::2] == ("hono", miss[3])

    cached = json_parity(previews + "&thumbnail_size=0256", admin)["dirent_list"]
    assert [e["encoded_thumbnail_src"] for e in cached if "encoded_thumbnail_src" in e] == [
        f"thumbnail/{repo}/256/a%20%2B%20b.PNG"]
    json_parity(previews, admin)
    json_parity(previews + "&thumbnail_size=512", admin)
    assert not_hono(previews + "&thumbnail_size=x", admin) == 400
    assert not_hono(previews, reader) == 403
    not_hono("/api2/auth/ping/", admin)

    # Fallbacks: other user's library, missing folder, bad session, foreign language.
    assert not_hono(f"/library/{repo}/Docs/", reader) == 200  # Seahub's permission error page
    assert not_hono(f"/library/{repo}/Docs/missing/", admin) == 200
    assert not_hono(f"/api/v2.1/repos/{repo}/dir/?p=%2F", reader) == 403
    assert not_hono("/libraries/", "sessionid=" + "a" * 32 + "; sfcsrftoken=" + secret) == 302
    not_hono("/libraries/", admin, {"Accept-Language": "fr"})
    not_hono("/libraries/", admin + "; django_language=de")
    log.info("permission, missing folder, invalid session and language fall back")

    # Gunicorn stays asleep while Hono serves shells and cookie reads.
    wait_until("Gunicorn stopped", asleep, timeout=30, interval=1)
    assert get(previews + "&thumbnail_size=256", admin)[1] == "hono"
    hit = get(thumb, admin)
    assert hit[:2] == (200, "hono") and hit[3] == generated
    assert get("/accounts/login/", "")[:2] == (200, "hono")
    assert get(create, admin, ajax)[:2] == (200, "hono")
    status, backend, head = submit(other, password, secret, query="?next=%2Flibraries%2F")
    assert (status, backend) == (302, "hono") and "Max-Age=86400" in head["Set-Cookie"], (status, backend)
    fresh = head["Set-Cookie"].split(";")[0] + "; sfcsrftoken=" + secret
    assert get("/api2/account/info/", fresh)[1] == "hono"
    samples = {"hono": [], "seahub": []}
    for i in range(20):
        assert get("/libraries/", admin, timings=samples["hono"])[1] == "hono"
        assert get(f"/api/v2.1/repos/{repo}/dir/?p=%2F", admin)[1] == "hono"
    assert asleep(), "a shell or cookie read woke Seahub"
    get("/libraries/", admin, REFERENCE)  # wake Gunicorn before timing it
    for i in range(20):
        get("/libraries/", admin, REFERENCE, timings=samples["seahub"])
    log.info("shell n=20 median_ms %s", {k: round(statistics.median(v), 2) for k, v in samples.items()})

    # Revocations: deactivated account, changed password, web setting change.
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{uid}'")
    not_hono("/libraries/", reader)
    not_hono("/api2/account/info/", reader)
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{uid}'")
    # Seahub dropped the session while the account was off, so it asks for a new login too.
    assert not_hono("/libraries/", reader) == 302
    reader, _ = login(other, password)
    assert get("/libraries/", reader)[1] == "hono"
    db(f"UPDATE ccnet_db.EmailUser SET passwd=CONCAT(passwd, 'x') WHERE email='{uid}'")
    not_hono("/libraries/", reader)
    db("INSERT INTO notifications_notification (message, `primary`) VALUES ('hello', 1)")
    not_hono("/libraries/", admin)
    db("DELETE FROM notifications_notification")
    assert get("/libraries/", admin)[1] == "hono"
    db("INSERT INTO constance_config (constance_key, value) VALUES ('SITE_TITLE', '\\\"Changed\\\"')")
    not_hono("/libraries/", admin)
    not_hono("/api2/account/info/", admin)
    log.info("deactivated, password change and settings change fall back; all checks passed")
finally:
    teardown(run)
