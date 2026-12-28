"""Compare admin statistics, sudo and web settings on CE, including with Gunicorn stopped."""
import base64
import logging
import pickle
import re
import urllib.parse

from check_admin import (ADMIN, FORM, call, db, login, name, page, run, s, same, send,
                         sh, teardown, user, wait_until)

log = logging.getLogger("admin_logs")
stats = ADMIN + "statistics/"
settings = ADMIN + "web-settings/"
period = "?start=2020-02-28%2009:00:00&end=2020-03-01%2012:00:00"
reports = [stats + key + "/" + period for key in ("file-operations", "total-storage", "active-users", "system-traffic")]
reports.append(stats + "system-user-traffic/?month=202002")


def sudo(session, password=None, reference=False, next_page="/sys/users/", csrf=None):
    head = {"Cookie": "sessionid=%s; sfcsrftoken=%s" % session, "Content-Type": FORM, "Origin": s.url,
            "Accept-Language": "xx, en;q=0.5" if reference else "en"}
    data = None if password is None else urllib.parse.urlencode(
        {"password": password, "csrfmiddlewaretoken": csrf or session[1]}).encode()
    res, body = send("GET" if data is None else "POST", "/sys/sudo/?next=" + urllib.parse.quote(next_page), data, head)
    return (res.status, res.headers.get("X-Seafile-Backend"), res.headers.get("Location"),
            re.sub('value="[a-zA-Z0-9]{64}"', "", body.decode()))


try:
    s.start()
    late = user("late")
    web = login(late[2])
    assert sudo(web)[0] == 404
    for path in reports:
        result = call("GET", path, who=late[0])
        assert result[0] == 403, (path, result)
    assert call("PUT", settings, {"SITE_TITLE": "denied"}, web)[0] == 403
    db(f"UPDATE ccnet_db.EmailUser SET is_staff=1 WHERE email='{late[1]}'")
    assert page("/sys/users/", web)[0] == 302
    for password in (None, "incorrect"):
        got, want = sudo(web, password), sudo(web, password, True)
        assert got[:2] == (200, "hono") and want[1] != "hono", (got[:3], want[:3])
        assert got[2:] == want[2:], (len(got[3]), len(want[3]))
    assert sudo(web, s.password, csrf="x" * 32)[0] == 403
    assert page("/sys/users/", web)[0] == 302
    assert sudo(web, s.password)[:3] == (302, "hono", "/sys/users/")
    assert page("/sys/users/", web, True)[0] == 200
    assert sudo(web, s.password, next_page="//outside.invalid")[2] == "/sys/info/"
    log.info("Sudo page, failed password, CSRF, safe redirect and Django session passed")
    db(f"""INSERT INTO FileOpsStat (timestamp, op_type, number, org_id) VALUES
        ('2020-02-28', 'Added', 3, -1), ('2020-02-28', 'Added', 4, -1), ('2020-03-01', 'Modified', 1, -1);
        INSERT INTO TotalStorageStat (timestamp, total_size, org_id) VALUES ('2020-02-28', 1, -1), ('2020-02-28 23:00:00', 9, -1);
        INSERT INTO UserActivityStat (timestamp, username, org_id) VALUES ('2020-02-28', 'same', -1), ('2020-02-28', 'same', -1);
        INSERT INTO SysTraffic (timestamp, op_type, size, org_id) VALUES ('2020-02-28', 'link-file-download', 123, -1);
        INSERT INTO MonthlyUserTraffic (timestamp, user, org_id, web_file_upload, web_file_download,
          link_file_upload, link_file_download, sync_file_upload, sync_file_download)
          VALUES ('2020-02-01', '{late[1]}', -1, 1, 2, 3, 4, 5, 6)""")
    for path in reports:
        same(path, web)
    same(stats + "system-metrics/")
    for key in ("admin-logs", "admin-login-logs", "logs/login-logs", "logs/file-access-logs", "logs/file-update-logs",
                "logs/share-permission-logs", "logs/repo-transfer-logs", "logs/group-member-audit"):
        same(ADMIN + key + "/", native=False, status=403)
    before = same(settings)
    assert call("PUT", settings, {"SHARE_LINK_PASSWORD_STRENGTH_LEVEL": "5"})[0] == 400
    assert call("GET", settings)[2] == before
    db(f"UPDATE ccnet_db.EmailUser SET is_staff=0 WHERE email='{late[1]}'")
    assert sudo(web)[0] == 404
    root = login(s.email)
    sh("docker", "exec", name, "sh", "-c", "kill -TERM $(cat /opt/seafile/pids/seahub.pid)")
    wait_until("Gunicorn stop", lambda: call("GET", settings, seahub=True)[0] == 502, timeout=60, interval=1)
    for path in reports:
        assert call("GET", path)[:2] == (200, "hono")
        assert call("GET", path, who=web)[0] == 502
    assert sudo(root, s.password)[:2] == (302, "hono")
    changes = {"SITE_TITLE": "Seafile ü", "ENABLE_SIGNUP": "1"}
    result = call("PUT", settings, changes, root)
    assert result[:2] == (200, "hono"), result[:2]
    for key, value in (("SITE_TITLE", "Seafile ü"), ("ENABLE_SIGNUP", 1)):
        assert db(f"SELECT value FROM constance_config WHERE constance_key='{key}'") == base64.b64encode(pickle.dumps(value, 2)).decode()
    assert call("GET", settings)[0] == 502
    log.info("Gunicorn stopped, settings persisted and stale export refused. ALL PASSED")
finally:
    teardown(run)
