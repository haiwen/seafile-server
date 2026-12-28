"""Exercise the Community endpoints on a pre-existing department tree."""
import json
import logging
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

from native_server import Server, sh, teardown, wait_until

logging.basicConfig(level=logging.INFO, format="%(message)s")
logging.getLogger("disposable").setLevel(logging.WARNING)
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
groups = "/api/v2.1/groups/"


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" -NB seahub_db -e "$1"', "sh", statement)


def call(user, path, method="GET", data=None, reference=False):
    headers = {"Authorization": "Token " + user[0]}
    if reference:
        headers["Cookie"] = "test=reference"
    request = urllib.request.Request(s.url + path, urllib.parse.urlencode(data).encode() if data else None, headers, method=method)
    try:
        response = urllib.request.urlopen(request, timeout=60)
    except urllib.error.HTTPError as exc:
        response = exc
    result = json.load(response) if "json" in response.headers.get("Content-Type", "") else None
    return response.status, response.headers.get("X-Seafile-Backend") == "hono", result


def same(user, path, status=200):
    for _ in range(3):
        got, want = call(user, path), call(user, path, reference=True)
        if got[2] == want[2]:
            break
    assert want[:2] == (status, False) and got == (status, status == 200, want[2]), (path, got, want)
    return got[2]


def account(nick):
    email = nick + "@example.invalid"
    s.api("PUT", f"/api2/accounts/{email}/", urllib.parse.urlencode({"password": s.password, "email": email}).encode(),
          raw=True, headers={"Content-Type": "application/x-www-form-urlencoded"})
    token = s.api("POST", "/api2/auth-token/", urllib.parse.urlencode({"username": email, "password": s.password}).encode(),
                  auth=False)["token"]
    return token, call((token,), "/api2/account/info/")[2]["email"]


try:
    s.start()
    system = (s.token,)
    parent, owner, junior, reader, outsider = map(account, ("parent", "owner", "junior", "reader", "outsider"))
    top, middle, leaf = [call(user, groups, "POST", {"name": title})[2]["id"]
                         for user, title in ((parent, "Top"), (owner, "Middle"), (junior, "Leaf"))]
    members = groups + f"{middle}/members/"
    children = groups + f"{leaf}/members/"
    address = f"/api/v2.1/address-book/departments/{middle}/members/"
    admin = f"/api/v2.1/admin/groups/{middle}/"
    repo = call(owner, "/api2/repos/", "POST", {"name": "Common"})[2]["repo_id"]
    api = f"/api2/repos/{repo}/"
    view = f"/api/v2.1/repos/{repo}/"
    limit = api + "history-limit/"
    assert call(owner, api + "dir/shared_items/", "PUT", {"share_type": "group", "group_id": middle, "permission": "rw"})[2]["success"]
    assert call(junior, children, "POST", {"email": reader[1]})[:2] == (201, True)
    # The Community server has no API for creating a department or assigning group quota.
    db(f"""UPDATE ccnet_db.`Group` SET parent_group_id=CASE group_id WHEN {top} THEN -1 WHEN {middle} THEN {top} ELSE {middle} END
          WHERE group_id IN ({top},{middle},{leaf});
        INSERT INTO ccnet_db.GroupStructure (group_id,path) VALUES ({top},'{top}'),({middle},'{top}, {middle}'),({leaf},'{top}, {middle}, {leaf}');
        UPDATE seafile_db.RepoOwner SET owner_id='{middle}@seafile_group' WHERE repo_id='{repo}';
        UPDATE seafile_db.RepoGroup SET user_name='{middle}@seafile_group' WHERE repo_id='{repo}'""")
    for path in ("/api/v2.1/admin/departments/", "/api/v2.1/address-book/departments/", groups):
        logging.info("Community reference %s %s", path, call(system if "admin" in path else owner, path, reference=True)[0])
    same(system, admin + "members/")
    same(system, admin + "libraries/")
    same(reader, admin + "members/", 403)
    same(outsider, address)
    same(outsider, members, 403)
    same(parent, members, 403)
    for user in (owner, junior, reader):
        same(user, members)
        same(user, members + reader[1] + "/")
        same(user, groups + f"{middle}/libraries/")
        same(user, "/api2/repos/?type=group")
        same(user, "/api/v2.1/repos/?type=group")
        info = same(user, view)
        assert info["is_admin"] == (user == owner) and info["owner_name"] == "Middle", info
        same(user, view + "history/")
        same(user, limit, 200 if user == owner else 403)
    logging.info("Inherited reads and direct admin rights match Seahub")
    items = api + "dir/shared_items/"
    assert same(reader, items) == []
    share = {"share_type": "user", "username": outsider[1], "permission": "r"}
    assert call(reader, items, "PUT", share)[:2] == (403, False)
    assert call(owner, items, "PUT", share)[:2] == (200, True)
    assert len(same(owner, items)) == 1
    same(outsider, "/api/v2.1/repos/?type=shared")
    same(outsider, "/api2/repos/?type=shared")
    assert call(owner, items + "?share_type=user&username=" + outsider[1], "DELETE")[:2] == (200, True)
    assert same(owner, items) == []
    same(outsider, view, 403)
    before = db(f"SELECT * FROM ccnet_db.GroupUser WHERE group_id={middle}")
    for user in (reader, parent, outsider):
        assert call(user, members, "POST", {"email": outsider[1]})[:2] == (403, False)
        assert call(user, limit, "PUT", {"keep_days": 5})[:2] == (403, False)
    assert call(owner, members, "POST", {"email": reader[1]})[:2] == (400, False)
    assert before == db(f"SELECT * FROM ccnet_db.GroupUser WHERE group_id={middle}")
    assert call(owner, limit, "PUT", {"keep_days": 7})[:2] == (200, True)
    assert same(owner, limit)["keep_days"] == 7
    assert call(owner, members + "bulk/", "POST", {"emails": outsider[1]})[2]["success"]
    assert not same(outsider, view)["is_admin"]
    assert call(system, admin + "members/" + outsider[1] + "/", "PUT", {"is_admin": "true"})[:2] == (200, True)
    assert same(outsider, view)["is_admin"]
    assert call(system, admin + "members/" + outsider[1] + "/", "DELETE")[:2] == (200, True)
    same(outsider, view, 403)
    assert db(f"SELECT COUNT(*) FROM ccnet_db.GroupUser WHERE group_id={middle} AND user_name='{outsider[1]}'") == "0"
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{reader[1]}'")
    for path in (members, address, view):
        assert call(reader, path)[:2] == (403, False)
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{reader[1]}'")
    sh("docker", "exec", name, "sh", "-c", 'kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    wait_until("Gunicorn stopped", lambda: sh("docker", "exec", name, "sh", "-c",
               "pgrep -f seahub[.]wsgi >/dev/null || echo stopped") == "stopped", timeout=25, interval=1)
    for path in (members, address, view, api + "dir/?p=/"):
        assert call(reader, path)[:2] == (200, True), path
    assert call(junior, children + reader[1] + "/", "DELETE")[:2] == (200, True)
    for path in (members, view, api + "dir/?p=/"):
        assert call(reader, path)[0] == 502, path
    logging.info("Gunicorn stopped, inherited access revoked immediately. ALL PASSED")
finally:
    teardown(run)
