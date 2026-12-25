"""Compare the mixed library list (GET /api2/repos/) in Hono with Seahub.

Several users own, share and receive libraries in every way the endpoint
reports. Each user's list must match Seahub for every filter, revoked access
must vanish at once, unsupported cases must reach Seahub, and everything must
still answer with Gunicorn stopped.

  python3 tests/docker/check_libraries.py IMAGE
"""

import json
import logging
import statistics
import sys
import time
import urllib.parse
import urllib.request
import uuid

from native_server import Server, sh, teardown, wait_until  # noqa: E402

log = logging.getLogger("check_libraries")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
FILTERS = ("", "?type=mine", "?type=shared", "?type=group", "?type=org", "?type=shared,group", "?type=org,%20mine",
           "?type=group,org,shared,mine", "?type=nothing", "?type=,", "?type=%20", "?type=&nameContains=SHARED",
           "?nameContains=caf%C3%89", "?type=shared&nameContains=sub", "?nameContains=zzz")


def api(user, method, path, form=None):
    """Seahub call as user; a dict or list of pairs is sent as a form."""
    request = urllib.request.Request(
        s.url + path, method=method, headers={"Authorization": "Token " + user["token"]},
        data=None if form is None else urllib.parse.urlencode(form).encode())
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read() or b"null")


def fetch(user, query="", seahub=False, extra=None, timings=None):
    """Return (backend, enable_encrypted_library header, libraries)."""
    headers = {"Authorization": "Token " + user["token"], **(extra or {})}
    if seahub:
        headers["Cookie"] = "test=reference"
    started = time.perf_counter()
    with urllib.request.urlopen(urllib.request.Request(s.url + "/api2/repos/" + query, headers=headers),
                                timeout=60) as response:
        body = response.read()
        head = response.headers
    if timings is not None:
        timings.append((time.perf_counter() - started) * 1000)
    return head.get("X-Seafile-Backend") or "seahub", head["enable_encrypted_library"], json.loads(body)


def parity(user, query="", backend="hono"):
    for attempt in range(4):  # a relative time may tick between the two requests
        got, want = fetch(user, query), fetch(user, query, seahub=True)
        assert (got[0], want[0]) == (backend, "seahub"), (user["name"], query, got[0], want[0])
        if got[1:] == want[1:]:
            return got[2]
    raise AssertionError((user["name"], query, got[1:], want[1:]))


def ids(user, query=""):
    return [r["id"] for r in parity(user, query)]


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 -NB seahub_db -e "$1"',
              "sh", statement)


def python(code):
    """Run code in the server container with seafile_api available."""
    base = "/opt/seafile/seafile-server-13.0.32"
    return sh("docker", "exec", "-e", f"PYTHONPATH={base}/seafile/lib/python3/site-packages:{base}/seahub/thirdpart",
              "-e", "SEAFILE_RPC_PIPE_PATH=/opt/seafile/seafile-server-13.0.32/runtime",
              "-e", "SEAFILE_DATA_DIR=/opt/seafile/seafile-data", "-e", "SEAFILE_CENTRAL_CONF_DIR=/opt/seafile/conf",
              name, "python3", "-c", "from seaserv import seafile_api\n" + code)


def logins(user):
    """Drain the statistics queue and count this user's login events."""
    out = python("while True:\n    e = seafile_api.pop_event('seahub.stats')\n    if not e: break\n    print(e['content'])")
    return sum("user-login" in line and user["email"] in line for line in out.splitlines())


def account(email, password=None, **profile):
    if password is None:
        password = s.password
        s.api("PUT", f"/api2/accounts/{email}/", urllib.parse.urlencode({"password": password, "email": email}).encode(),
              raw=True, headers={"Content-Type": "application/x-www-form-urlencoded"})
    user = {"name": email.split("@")[0], "token": s.api("POST", "/api2/auth-token/", urllib.parse.urlencode(
        {"username": email, "password": password}).encode(), auth=False)["token"]}
    user["email"] = api(user, "GET", "/api2/account/info/")["email"]
    if profile:
        api(user, "PUT", "/api/v2.1/user/", profile)
    return user


def library(user, title, **form):
    return api(user, "POST", "/api2/repos/", {"name": title, **form})["repo_id"]


def share(user, repo, permission, to, path="/"):
    target = {"share_type": "group", "group_id": to} if isinstance(to, int) else \
        {"share_type": "user", "username": to["email"]}
    result = api(user, "PUT", f"/api2/repos/{repo}/dir/shared_items/?p={path}", {**target, "permission": permission})
    assert len(result["success"]) == 1, result


def gunicorn_stopped():
    return sh("docker", "exec", name, "sh", "-c", "pgrep -f seahub[.]wsgi >/dev/null || echo stopped", check=False) == "stopped"


logging.basicConfig(level=logging.INFO, format="%(message)s")
try:
    s.start()
    admin = account(s.email, s.password)
    alice = account("alice@example.invalid", name="Alice Ünal")
    bob = account("bob@example.invalid")
    carol = account("carol@example.invalid")
    stranger = account("stranger@example.invalid")
    everyone = (admin, alice, bob, carol, stranger)

    group = api(admin, "POST", "/api/v2.1/groups/", {"name": "Team Ä"})["id"]
    other_group = api(bob, "POST", "/api/v2.1/groups/", {"name": "Bobs"})["id"]
    for owner, gid, member in ((admin, group, alice), (admin, group, bob), (bob, other_group, alice)):
        api(owner, "POST", f"/api/v2.1/groups/{gid}/members/", {"email": member["email"]})

    mine = library(alice, "Alice own")
    readonly, writable = library(admin, "Shared r"), library(bob, "shared CAFÉ")
    administered, encrypted = library(admin, "Shared admin"), library(admin, "Shared secret", passwd="secret password")
    parent, public = library(admin, "Parent"), library(admin, "Public")
    grouped, grouped_rw, everywhere = library(admin, "Grouped"), library(bob, "Grouped rw"), library(admin, "Everywhere")
    for path in ("/Shared sub", "/Group sub"):
        s.api("POST", f"/api2/repos/{parent}/dir/?p={urllib.parse.quote(path)}", b"operation=mkdir", raw=True)
    s.upload(readonly, "half.bin", b"h" * 1280)
    share(admin, readonly, "r", alice)
    share(bob, writable, "rw", alice)
    share(admin, administered, "admin", alice)
    share(admin, encrypted, "rw", alice)
    share(admin, parent, "r", alice, "/Shared%20sub")
    share(admin, grouped, "r", group)
    share(bob, grouped_rw, "admin", group)
    share(bob, grouped_rw, "r", other_group)
    share(admin, parent, "rw", group, "/Group%20sub")
    for target in (alice, group):
        share(admin, everywhere, "rw", target)
    for repo, permission in ((public, "r"), (everywhere, "rw")):
        api(admin, "PUT", f"/api2/shared-repos/{repo}/?share_type=public&permission={permission}")
    salted = python(f"print(seafile_api.create_repo('Salted', '', '{alice['email']}', 'secret password', enc_version=4))")
    wiki = python(f"print(seafile_api.create_repo('Wiki', '', '{admin['email']}'))")
    share(admin, wiki, "rw", alice)
    share(admin, wiki, "rw", group)
    db(f"UPDATE seafile_db.RepoInfo SET type='wiki' WHERE repo_id='{wiki}'")
    db(f"UPDATE profile_profile SET user=UPPER(user), nickname=' Bob B ' WHERE user='{bob['email']}'")
    db(f"INSERT INTO profile_profile (user, nickname, intro, contact_email, is_manually_set_contact_email, list_in_address_book)"
       f" SELECT '{bob['email'].upper()}', ' Bob B ', '', 'bob.contact@example.invalid', 0, 0"
       f" WHERE NOT EXISTS (SELECT 1 FROM profile_profile WHERE user='{bob['email']}')")
    sh("docker", "exec", s.name + "-redis", "redis-cli", "FLUSHALL")  # drop cached nicknames
    wait_until("library size computed", lambda: any(r["size"] == 1280 for r in fetch(alice, "?type=shared")[2]))

    # Ties keep the server's order, old libraries show a date and a lost modifier stays empty.
    for when, repos in ((1700000000, (readonly, writable, grouped)), (1700000001, (administered, grouped_rw))):
        db("UPDATE seafile_db.RepoInfo SET update_time=%d WHERE repo_id IN (%s)" % (when, ",".join(f"'{r}'" for r in repos)))
    db(f"UPDATE seafile_db.RepoInfo SET last_modifier='' WHERE repo_id='{encrypted}'")

    for user in everyone:
        for query in FILTERS:
            parity(user, query)
        log.info("parity %s, %d filters, %d libraries", user["name"], len(FILTERS), len(ids(user)))

    # The fixture must cover what it claims, whatever both backends agree on.
    shared = {r["id"]: r for r in parity(alice, "?type=shared")}
    virtual = [r for r in shared.values() if r["is_virtual"]]
    assert set(shared) == {readonly, writable, administered, encrypted, everywhere, virtual[0]["id"]}, shared
    assert virtual[0]["origin_repo_id"] == parent and virtual[0]["permission"] == "r", virtual
    assert [i for i, r in shared.items() if r["is_admin"]] == [administered], shared
    assert shared[readonly]["permission"] == "r" and shared[readonly]["size_formatted"] == "1.2\xa0KB"
    assert shared[writable]["owner_nickname"] == "Bob B", shared[writable]
    assert shared[encrypted]["encrypted"] and shared[encrypted]["modifier_name"] == ""
    groups = [(r["group_name"], r["name"], r["permission"]) for r in parity(alice, "?type=group")]
    assert sorted(groups) == [("Bobs", "Grouped rw", "r"), ("Team Ä", "Everywhere", "rw"), ("Team Ä", "Group sub", "rw"),
                              ("Team Ä", "Grouped", "r"), ("Team Ä", "Grouped rw", "rw")], groups
    owned = {r["id"]: r for r in parity(alice, "?type=mine")}
    # The server's list RPCs never load enc_version, so Seahub reports an empty salt here.
    assert mine in owned and owned[salted]["encrypted"] and owned[salted]["salt"] == "", owned
    assert {r["type"] for r in parity(alice)} == {"repo", "srepo", "grepo"}
    for user in everyone:
        assert set(ids(user, "?type=org")) == {public, everywhere}, user
    for user in (carol, stranger):
        assert not ids(user, "?type=shared,group") and set(ids(user)) - set(ids(user, "?type=mine")) == {public, everywhere}
    log.info("sections, permissions, admin flag, subfolder, salt and names are as set up")

    # Cases that must reach Seahub, and the unaffected filters that must not.
    shared_row = f"repo_id='{readonly}' AND to_email='{alice['email']}'"
    for column, value, restore in (("permission", "preview", "r"), ("from_email", "7@seafile_group", admin["email"])):
        db(f"UPDATE seafile_db.SharedRepo SET {column}='{value}' WHERE {shared_row}")
        listed = [r["id"] for r in parity(alice, "", "seahub")]
        assert (readonly in listed) == (column == "from_email")
        parity(alice, "?type=mine,group,org")
        db(f"UPDATE seafile_db.SharedRepo SET {column}='{restore}' WHERE {shared_row}")
    db(f"INSERT INTO ccnet_db.UserRole (email, role) VALUES ('{carol['email']}', 'guest')")
    assert not [r for r in parity(carol, "", "seahub") if r["id"] == public]
    parity(carol, "?type=mine,shared,group")
    db(f"DELETE FROM ccnet_db.UserRole WHERE email='{carol['email']}'")
    assert fetch(alice, extra={"Accept-Language": "de"})[0] == "seahub"
    log.info("preview permission, department owner, guest role and other languages fall back")

    # One login event per request, whether Hono answers or falls back.
    sh("docker", "exec", name, "pkill", "-STOP", "-f", "seafevents")
    for query, backend in (("", "hono"), ("?type=shared", "hono"), ("", "seahub")):
        db(f"UPDATE seafile_db.SharedRepo SET permission='{'preview' if backend == 'seahub' else 'r'}' WHERE {shared_row}")
        logins(alice)
        assert fetch(alice, query)[0] == backend
        assert logins(alice) == 1, (query, backend)
    db(f"UPDATE seafile_db.SharedRepo SET permission='r' WHERE {shared_row}")
    sh("docker", "exec", name, "pkill", "-CONT", "-f", "seafevents")
    log.info("exactly one user-login event on the native path and on fallback")

    samples = {False: [], True: []}
    for i in range(41):
        for seahub in ((False, True) if i % 2 else (True, False)):
            fetch(alice, seahub=seahub, timings=samples[seahub] if i else None)
    log.info("mixed list, %d libraries, n=40 median/p95 ms %s", len(ids(alice)), {
        "seahub" if k else "hono": (round(statistics.median(v), 2), round(statistics.quantiles(v, n=20)[18], 2))
        for k, v in samples.items()})

    # Revocations show in the very next answer.
    query = urllib.parse.urlencode({"p": "/", "share_type": "user", "username": alice["email"]})
    api(bob, "DELETE", f"/api2/repos/{writable}/dir/shared_items/?{query}")
    assert writable not in [r["id"] for r in fetch(alice)[2]] and writable not in ids(alice)
    api(admin, "DELETE", f"/api/v2.1/groups/{group}/members/{alice['email']}/")
    assert {r["group_name"] for r in fetch(alice, "?type=group")[2]} == {"Bobs"}
    assert grouped not in ids(alice)
    api(admin, "DELETE", f"/api2/shared-repos/{public}/?share_type=public")
    assert public not in [r["id"] for r in fetch(stranger)[2]] and public not in ids(stranger)
    api(bob, "DELETE", f"/api/v2.1/groups/{other_group}/")
    assert fetch(alice, "?type=group")[2] == [] == parity(alice, "?type=group")
    log.info("revoked share, removed member, unpublished library and deleted group vanish immediately")

    def stable(user, query):
        return [{**r, "mtime_relative": None} for r in fetch(user, query)[2]]
    before = {(user["name"], q): stable(user, q) for user in everyone for q in FILTERS}
    sh("docker", "exec", name, "sh", "-c", 'kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    wait_until("Gunicorn stopped", gunicorn_stopped, timeout=25, interval=1)
    for user in everyone:
        for q in FILTERS:
            assert fetch(user, q)[0] == "hono" and stable(user, q) == before[user["name"], q], (user["name"], q)
    db(f"DELETE FROM seafile_db.SharedRepo WHERE {shared_row}")
    offline = fetch(alice)
    assert offline[0] == "hono" and readonly not in [r["id"] for r in offline[2]]
    assert gunicorn_stopped()
    log.info("Gunicorn stopped, all lists still match; a share revoked meanwhile is gone")
    log.info("ALL PASSED")
except Exception:
    log.error("\n".join(line for line in s.logs().splitlines() if "native" in line or "Error" in line)[-2000:])
    raise
finally:
    teardown(run)
