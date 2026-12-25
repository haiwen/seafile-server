"""Compare Hono password login (/api2/auth-token/) with Seahub, then stop Gunicorn and repeat."""

import json
import logging
import math
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from native_server import Server, sh, teardown, wait_until  # noqa: E402

log = logging.getLogger("check_auth")
run = uuid.uuid4().hex[:10]
idle = "--idle" in sys.argv
s = Server(
    sys.argv[1],
    run,
    "container",
    {
        "GUNICORN_CMD_ARGS": "--workers 1",
        "SEAHUB_IDLE_SECONDS": "5" if idle else "0",
        "ENABLE_GO_FILESERVER": "true",
    },
)
name = s.name + "-seafile"
DESKTOP = "a" * 40


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" -NB seahub_db -e "$1"', "sh", statement)


def attempts(user):
    key = ":1:UserLoginAttempt_" + urllib.parse.quote(user)
    return sh("docker", "exec", s.name + "-redis", "redis-cli", "GET", key)


def login(reference=False, headers=None, timings=None, **fields):
    """POST a login form. Each call gets its own client IP so the 60/min anon throttle never trips."""
    ip = f"10.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250}"
    request_headers = {"X-Forwarded-For": ip, **(headers or {})}
    if reference:
        request_headers["Cookie"] = "test=reference"
    request = urllib.request.Request(
        s.url + "/api2/auth-token/", urllib.parse.urlencode(fields).encode(), request_headers, method="POST")
    started = time.perf_counter()
    try:
        response = urllib.request.urlopen(request, timeout=120)
    except urllib.error.HTTPError as err:
        response = err
    with response:
        body = json.loads(response.read())
        if timings is not None:
            timings.append((time.perf_counter() - started) * 1000)
        return response.status, body, response.headers.get("X-Seafile-Backend") == "hono", response.headers


def same(native=True, **fields):
    """Run the request against Hono, then Seahub, and require identical status and JSON."""
    status, body, hono, _ = login(**fields)
    assert hono == native, (fields, status, body)
    reference = login(True, **fields)[:2]
    assert (status, body) == reference, (fields, (status, body), reference)
    return body


def device(user, platform, device_id):
    return db(f"SELECT `key`, device_name, client_version, platform_version, last_login_ip, wiped_at FROM api2_tokenv2 "
              f"WHERE user='{user}' AND platform='{platform}' AND device_id='{device_id}'")


def p95(values):
    return sorted(values)[math.ceil(len(values) * 0.95) - 1]


def asleep():
    return sh("docker", "exec", name, "sh", "-c",
              "test ! -f /opt/seafile/pids/seahub.pid && ! pgrep -x gunicorn && echo stopped || true") == "stopped"


try:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    s.start()
    admin = {"username": s.email, "password": s.password}
    other = "reader@example.invalid"
    s.api("PUT", f"/api2/accounts/{other}/", urllib.parse.urlencode({"password": s.password}).encode(), raw=True,
          headers={"Content-Type": "application/x-www-form-urlencoded"})
    reader = {"username": other, "password": s.password}
    # 13.x stores new users under a virtual id and keeps the address as contact email.
    uid = db(f"SELECT user FROM profile_profile WHERE contact_email='{other}'")

    # v1: Seahub created the admin token at startup, Hono returns the same row.
    assert same(**admin) == {"token": s.token}
    assert same(**reader)["token"] == db(f"SELECT `key` FROM api2_token WHERE user='{uid}'")
    db(f"DELETE FROM api2_token WHERE user='{uid}'")
    created = login(**reader)
    assert created[2] and created[1]["token"] == db(f"SELECT `key` FROM api2_token WHERE user='{uid}'")
    assert login(True, **reader)[1] == created[1]
    # Login by contact email and by login id, as Profile.convert_login_str_to_username does.
    db(f"UPDATE profile_profile SET login_id='reader-id' WHERE user='{uid}'")
    for alias in ("reader-id", uid, " READER@example.invalid "):
        assert same(username=alias, password=s.password) == created[1], alias
    log.info("v1 tokens match: contact email, login id, virtual id, trimmed mixed case")

    # Wrong password: same error, one shared Redis counter, no lockout without freeze.
    for fields in (dict(admin, password="wrong"), dict(username="nobody@example.invalid", password="x")):
        assert same(**fields) == {"non_field_errors": ["Unable to login with provided credentials."]}
    assert attempts(s.email) == "2", attempts(s.email)
    for _ in range(4):
        assert login(**dict(admin, password="wrong"))[:3] == (400, {"non_field_errors": [
            "Unable to login with provided credentials."]}, True)
    assert attempts(s.email) == "6" and same(**admin) == {"token": s.token}
    log.info("wrong password matches; one Redis counter for both backends; no lockout without freeze")

    # Disabled account: reported before the password is checked, by both backends.
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{uid}'")
    for fields in (reader, dict(reader, password="wrong"), dict(reader, username="reader-id")):
        assert same(**fields) == {"non_field_errors": ["User account is disabled."]}
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{uid}'")
    log.info("disabled account matches")

    # v2 device tokens: created, reused, updated, recreated after a wipe.
    mac = dict(admin, platform="mac", device_id=DESKTOP, device_name="laptop", client_version="9.0.X",
               platform_version="14.1")
    first = login(**mac)
    assert first[2] and first[1]["token"] not in (s.token, None)
    row = device(s.email, "mac", DESKTOP).split("\t")
    assert row[:5] == [first[1]["token"], "laptop", "9.0.x", "14.1", row[4]] and row[5] == "NULL", row
    assert same(**mac) == first[1]
    renamed = dict(mac, device_name="n" * 50)
    assert same(**renamed) == first[1] and device(s.email, "mac", DESKTOP).split("\t")[1] == "n" * 40
    db(f"UPDATE api2_tokenv2 SET wiped_at=UTC_TIMESTAMP() WHERE `key`='{first[1]['token']}'")
    fresh = login(**mac)
    assert fresh[2] and fresh[1]["token"] != first[1]["token"]
    assert db(f"SELECT COUNT(*) FROM api2_tokenv2 WHERE `key`='{first[1]['token']}'") == "0"
    phone = dict(reader, platform="android", device_id="0123456789abcdef", device_name="Pixel")
    ios = dict(reader, platform="ios", device_id="I" * 36, device_name="iPhone")
    assert login(**phone)[1] == login(True, **phone)[1] != login(**ios)[1] == login(True, **ios)[1]
    # Partial v2 fields, bad device ids and unknown platforms stay in Seahub with its own errors.
    for fields in (dict(admin, platform="mac"), dict(mac, device_id="short"), dict(mac, platform="beos")):
        same(native=False, **fields)
    log.info("v2 device tokens match: reuse, update, wipe, android, ios, fallbacks")

    # Throttle: the 61st request per client within a minute gets DRF's 429.
    fixed = {"X-Forwarded-For": "192.0.2.7"}
    codes = [login(headers=fixed, **admin)[0] for _ in range(61)]
    assert codes[:60] == [200] * 60 and codes[60] == 429, codes
    log.info("anonymous throttle at 60/min")

    # Admin web settings (constance rows): freeze after 3 failures. Seahub does the freezing attempt.
    assert s.api("PUT", "/api/v2.1/admin/web-settings/",
                 urllib.parse.urlencode({"LOGIN_ATTEMPT_LIMIT": "3", "FREEZE_USER_ON_LOGIN_FAILED": "1"}).encode(),
                 headers={"Content-Type": "application/x-www-form-urlencoded"})["LOGIN_ATTEMPT_LIMIT"] == 3
    sh("docker", "exec", s.name + "-redis", "redis-cli", "DEL",
       ":1:UserLoginAttempt_" + urllib.parse.quote(uid))
    wrong = dict(reader, password="wrong")
    assert login(**wrong)[2] and login(**wrong)[2]
    frozen = login(**wrong)
    assert not frozen[2] and frozen[1] == {"non_field_errors": [
        "This account has been frozen due to too many failed login attempts."]}, frozen
    assert db(f"SELECT is_active FROM ccnet_db.EmailUser WHERE email='{uid}'") == "0"
    assert same(**reader) == {"non_field_errors": ["User account is disabled."]}
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{uid}'")
    log.info("freeze via web settings: Hono counts, Seahub freezes on the limit")

    # 2FA enabled in web settings: users without a device stay native, users with one fall back.
    s.api("PUT", "/api/v2.1/admin/web-settings/", b"ENABLE_TWO_FACTOR_AUTH=1",
          headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert same(**admin) == {"token": s.token}
    db(f"INSERT INTO two_factor_totpdevice (user,name,confirmed,`key`,step,t0,digits,tolerance,drift,last_t) "
       f"VALUES ('{uid}','default',1,'{'0' * 40}',30,0,6,1,0,-1)")
    status, body, hono, headers = login(**reader)
    assert (status, hono, headers.get("X-Seafile-OTP")) == (400, False, "required"), (status, body, dict(headers))
    log.info("2FA user falls back to Seahub (X-Seafile-OTP: required)")

    s.api("PUT", "/api/v2.1/admin/web-settings/", b"FREEZE_USER_ON_LOGIN_FAILED=0",
          headers={"Content-Type": "application/x-www-form-urlencoded"})
    v1 = dict(admin)
    samples = {False: [], True: []}
    for i in range(12):
        for reference in (True, False) if i % 2 else (False, True):
            assert login(reference, timings=samples[reference], **v1)[1] == {"token": s.token}
    for backend, reference in (("hono", False), ("seahub", True)):
        values = sorted(samples[reference])
        log.info("v1 login %s n=%d median_ms=%.1f p95_ms=%.1f", backend, len(values),
                 statistics.median(values), p95(values))

    if not idle:
        sh("docker", "exec", name, "sh", "-c", 'kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    wait_until("Gunicorn stopped", asleep, timeout=25, interval=1)
    hono = []
    for _ in range(12):
        status, body, native, _ = login(timings=hono, **admin)
        assert (status, body, native) == (200, {"token": s.token}, True)
    assert login(**mac)[1] == fresh[1]
    assert login(**dict(admin, password="wrong"))[:3] == (400, {"non_field_errors": [
        "Unable to login with provided credentials."]}, True)
    assert asleep(), "a native login woke Gunicorn"
    log.info("Gunicorn stopped: v1, v2 and wrong-password logins served by Hono; cold v1 n=12 median_ms=%.1f "
             "p95_ms=%.1f", statistics.median(hono), p95(hono))

    # Seahub settings Hono cannot honor: IP allowlist, and database rows ignored without web settings.
    exported = "/run/seafile-public/settings.json"
    sh("docker", "exec", name, "sh", "-c", "printf '\\nENABLE_LIMIT_IPADDRESS = True\\nENABLE_SETTINGS_VIA_WEB = False\\n' "
       f">> /opt/seafile/conf/seahub_settings.py; rm {exported}; /opt/seafile/seafile-server-latest/seahub.sh restart")
    settings = json.loads(wait_until("settings export", lambda: sh("docker", "exec", name, "cat", exported), timeout=90))
    assert not settings["nativeReads"] and settings["login"]["keys"] == [], settings
    status, body, native, _ = login(**admin)
    assert status == 403 and not native, (status, body)
    log.info("IP allowlist keeps logins in Seahub (403)")
except Exception:
    print(s.logs()[-3000:])
    raise
finally:
    teardown(run)
