"""Compare internal links, API tokens of a library, file comments and share information with Seahub.

Reads are asked of Hono and of Seahub on the same library and must be equal. Writes run through Hono on one library
and through Seahub on its twin; the answers and the rows must match. Denied, revoked and forged requests must change
nothing. Finally everything runs with Gunicorn stopped.

  python3 tests/docker/check_user_calls.py IMAGE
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

from native_server import Server, sh, teardown, wait_until  # noqa: E402
from check_fixes import multipart  # noqa: E402

log = logging.getLogger("check_user_calls")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
FORM = "application/x-www-form-urlencoded"
V = "/api/v2.1/repos/{}/"
q = urllib.parse.quote


def call(method, path, body=None, who=None, seahub=False, headers=None):
    """Return (status, backend, body). `who` is a token, or a (session, CSRF token) pair like the web app's."""
    who = who or s.token
    if isinstance(who, tuple):
        head = {"Cookie": "sessionid=%s; sfcsrftoken=%s" % who, "X-CSRFToken": who[1], "Accept": "application/json, text/plain, */*",
                "Accept-Language": "xx, en;q=0.5" if seahub else "en-US,en;q=0.9", "Origin": s.url}
    else:
        head = {"Authorization": "Token " + who, **({"Cookie": "test=reference"} if seahub else {})}
    data = None
    if isinstance(body, dict) and "json" in body:
        data, head["Content-Type"] = json.dumps(body["json"]).encode(), "application/json"
    elif isinstance(body, dict) and "multipart" in body:
        data, head["Content-Type"] = multipart(body["multipart"], [])
    elif body is not None:
        data, head["Content-Type"] = urllib.parse.urlencode(body, doseq=True).encode(), FORM
    head = {k: v for k, v in {**head, **(headers or {})}.items() if v is not None}
    request = urllib.request.Request(s.url + path, data=data, method=method, headers=head)
    try:
        response = urllib.request.urlopen(request, timeout=90)
    except urllib.error.HTTPError as err:
        response = err
    raw = response.read()
    backend = "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub"
    return (response.status, backend, json.loads(raw) if "json" in response.headers.get("Content-Type", "") else raw.decode("utf-8", "replace")[:200])


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 -NB seahub_db -e "$1"', "sh", statement)


def reference(method, path, body=None, status=200, **kwargs):
    got = call(method, path, body, seahub=True, **kwargs)
    assert got[:2] == (status, "seahub"), (path, got)
    return got[2]


def differences(got, want, at=""):
    """The parts of two JSON values that differ, for a readable failure."""
    if type(got) is type(want) and isinstance(got, (dict, list)) and len(got) == len(want):
        keys = got if isinstance(got, dict) else range(len(got))
        return [d for k in keys for d in (differences(got[k], want[k], f"{at}/{k}") if not isinstance(got, dict) or k in want else [(at, k)])]
    return [] if got == want else [(at, got, want)]


def same(path, who=None, status=200, native=None, quiet=False):
    """Both backends must give one answer about the same library."""
    got, want = call("GET", path, who=who), call("GET", path, who=who, seahub=True)
    native = status == 200 if native is None else native
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub", (path, got, want)
    assert got[0] == want[0] == status, (path, got, want)
    assert got[2] == want[2], (path, *differences(got[2], want[2]))
    if isinstance(got[2], dict):
        assert list(got[2]) == list(want[2]), (path, list(got[2]), list(want[2]))
    if not quiet:
        log.info("%s %s -> %s", "parity" if native else "fallback", path, status)
    return got[2]


def new(name, token=None):
    return reference("POST", "/api2/repos/", {"name": name}, who=token)["repo_id"]


def share(repo, user=None, group=None, permission="r", path="/"):
    body = {"share_type": "user", "username": user} if user else {"share_type": "group", "group_id": group}
    done = reference("PUT", f"/api2/repos/{repo}/dir/shared_items/?p={path}", {**body, "permission": permission})
    assert done["success"], done


def upload(repo, files, parent="/"):
    link = reference("GET", f"/api2/repos/{repo}/upload-link/?p={urllib.parse.quote(parent)}")
    data, kind = multipart({"parent_dir": parent}, files)
    urllib.request.urlopen(urllib.request.Request(link, data=data, headers={"Content-Type": kind}), timeout=60).read()


def user(email):
    s.api("PUT", f"/api2/accounts/{email}/", urllib.parse.urlencode({"password": s.password, "email": email}).encode(),
          raw=True, headers={"Content-Type": FORM})
    token = s.api("POST", "/api2/auth-token/", urllib.parse.urlencode(
        {"username": email, "password": s.password}).encode(), auth=False)["token"]
    return token, call("GET", "/api2/account/info/", who=token)[2]["email"]


def login(email):
    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    browser.open(s.url + "/accounts/login/").read()
    csrf = next(c.value for c in jar if c.name == "sfcsrftoken")
    form = urllib.parse.urlencode({"csrfmiddlewaretoken": csrf, "login": email, "password": s.password, "next": "/"}).encode()
    browser.open(urllib.request.Request(s.url + "/accounts/login/", form, headers={"Referer": s.url + "/accounts/login/"})).read()
    cookies = {c.name: c.value for c in jar}
    return cookies["sessionid"], cookies["sfcsrftoken"]


def rows():
    """The rows of all these calls, per library."""
    return db("""SELECT 'uuid', repo_id, LENGTH(uuid), parent_path, filename, is_dir, repo_id_parent_path_md5=MD5(CONCAT(repo_id, parent_path))
          FROM tags_fileuuidmap ORDER BY parent_path, filename, is_dir;
        SELECT 'token', repo_id, app_name, LENGTH(token), generated_by, permission, TIMESTAMPDIFF(MINUTE, generated_at, UTC_TIMESTAMP()),
          TIMESTAMPDIFF(MINUTE, last_access, UTC_TIMESTAMP()) FROM repo_api_tokens ORDER BY id;
        SELECT 'comment', m.repo_id, m.filename, c.author, c.comment, c.detail, c.resolved, TIMESTAMPDIFF(MINUTE, c.created_at, UTC_TIMESTAMP()),
          TIMESTAMPDIFF(MINUTE, c.updated_at, UTC_TIMESTAMP()) FROM base_filecomment c JOIN tags_fileuuidmap m ON m.uuid=c.uuid_id ORDER BY c.id;
        SELECT 'reply', m.repo_id, r.author, r.reply, r.type, TIMESTAMPDIFF(MINUTE, r.created_at, UTC_TIMESTAMP()),
          TIMESTAMPDIFF(MINUTE, r.updated_at, UTC_TIMESTAMP()), EXISTS(SELECT 1 FROM base_filecomment c WHERE c.id=r.comment_id AND c.uuid_id=m.uuid)
          FROM sdoc_comment_reply r JOIN tags_fileuuidmap m ON m.uuid=REPLACE(r.doc_uuid, '-', '') ORDER BY r.id;
        SELECT 'notice', m.repo_id, n.username, n.msg_type, n.detail, n.seen, TIMESTAMPDIFF(MINUTE, n.created_at, UTC_TIMESTAMP())
          FROM sdoc_notification n JOIN tags_fileuuidmap m ON m.uuid=REPLACE(n.doc_uuid, '-', '') ORDER BY n.id""").splitlines()


def state(repo):
    return [norm(row) for row in rows() if repo in row]


def norm(value):
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False)
    text = re.sub(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|\b[0-9a-f]{40}\b", "ID", text)
    text = re.sub(r'"(id|comment_id|reply_id)": \d+', r'"\1": 0', text)
    text = re.sub(r'"comment_id": "\d+"|comment not found: \d+', "COMMENT", text)
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00", "TIME", text)


def twin(method, path, body=None, status=200, native=True, changed=True, who=None, headers=None):
    """Run on `a` through Hono and on `b` in Seahub, then compare the answers and the rows."""
    before = rows()
    answers = []
    for repo in (a, b):
        target, data = path.format(repo, **ids[repo]), json.loads(json.dumps(body).replace("REPO", repo))
        answers.append(call(method, target, data, who=who, headers=headers, seahub=repo == b))
    got, want = answers
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub", (path, body, got, want)
    assert got[0] == want[0] == status, (path, body, got, want)
    assert norm(got[2]) == norm(want[2]), (path, body, *differences(got[2], want[2]))
    if native and isinstance(got[2], dict):
        assert list(got[2]) == list(want[2]), (path, list(got[2]), list(want[2]))
    assert state(a) == state(b), (path, body, [x for x in zip(state(a), state(b)) if x[0] != x[1]])
    assert (rows() != before) == changed, (path, body, "changed" if not changed else "unchanged")
    checked["hono" if native else "seahub"] += 1
    log.info("%s %s %s %s -> %s", "parity" if native else "fallback", method, path, str(body)[:100], status)
    return got[2], want[2]


def both(path, **kwargs):
    """The same read about each of the twins."""
    for repo in (a, b):
        same(path.format(repo, **ids[repo]), quiet=True, **kwargs)
        checked["seahub" if kwargs.get("status", 200) != 200 or kwargs.get("native") is False else "hono"] += 1
    log.info("%s %s", "reads match", path)


logging.basicConfig(level=logging.INFO, format="%(message)s")
logging.getLogger("disposable").setLevel(logging.WARNING)
checked = {"hono": 0, "seahub": 0}
try:
    s.start()
    reader, writer, stranger = (user(f"{n}@example.invalid") for n in ("reader", "writer", "stranger"))
    me = call("GET", "/api2/account/info/")[2]["email"]
    admin, reading = login(s.email), login("reader@example.invalid")
    db(f"INSERT INTO profile_profile (user, nickname, intro, lang_code, list_in_address_book) VALUES ('{me}', 'Mé \"<b>', '', 'en', 0) ON DUPLICATE KEY UPDATE nickname=VALUES(nickname)")
    sh("docker", "exec", s.name + "-redis", "redis-cli", "FLUSHALL")
    group = reference("POST", "/api/v2.1/groups/", {"name": "Team"}, 201)["id"]
    reference("POST", f"/api/v2.1/groups/{group}/members/", {"email": writer[1]}, 201)
    a, b = new("twin"), new("twin")
    ids = {a: {}, b: {}}
    for repo in (a, b):
        for path in ("/docs", "/caf%C3%A9%20x"):
            reference("POST", f"/api2/repos/{repo}/dir/?p={path}", {"operation": "mkdir"}, 201)
        upload(repo, [("a.txt", b"a" * 10), ("é b.md", b"# hi"), ("smile \U0001f600.txt", b"x")])
        upload(repo, [("a.txt", b"other")], "/docs")
        share(repo, user=reader[1])
        share(repo, group=group, permission="rw")
        share(repo, user=reader[1], path="/docs", permission="rw")
        share(repo, group=group, path="/docs")
    theirs = new("theirs", stranger[0])

    # Internal links.
    smart = "/api/v2.1/smart-link/?repo_id={}&path=%s&is_dir=%s"
    for path, folder in (("/a.txt", "false"), ("/docs/a.txt", "false"), ("/docs", "true"), ("/docs/", "True"), ("caf%C3%A9%20x", "true"),
                         ("//%C3%A9%20b.md", "FALSE")):
        got = twin("GET", smart % (path, folder), changed=path != "/docs/")
        twin("GET", smart % (path, folder), changed=False, who=reader[0])
        for repo, answer in zip((a, b), got):
            info = same(f"/api/v2.1/smart-links/{answer['smart_link_token']}/", quiet=True)
            assert info == {"repo_id": repo, "path": "/" + urllib.parse.unquote(path).strip("/"), "is_dir": folder.lower() == "true"}, info
            same(f"/api/v2.1/smart-links/{answer['smart_link_token']}/", who=reading, quiet=True)
            same(f"/api/v2.1/smart-links/{answer['smart_link_token']}/", who=stranger[0], status=403)
    for path, folder, status in (("/none", "false", 404), ("/docs", "false", 404), ("/a.txt", "true", 404), ("", "true", 400), ("/a.txt", "x", 400), ("/a.txt", "", 400)):
        twin("GET", smart % (path, folder), status=status, native=False, changed=False)
    twin("GET", smart % ("/a.txt", "false"), status=403, native=False, changed=False, who=stranger[0])
    call("GET", smart.format(a) % ("/a.txt", "false") + "&path=/docs")
    assert call("GET", f"/api/v2.1/smart-link/?repo_id={theirs}&path=/x&is_dir=false")[0] == 404
    same("/api/v2.1/smart-links/" + str(uuid.uuid4()) + "/", status=400)
    # A shared folder is a library of its own, filed under its origin.
    virtual = s.api("GET", f"/api2/repos/{a}/dir/sub_repo/?p=/docs&name=docs")["sub_repo_id"]
    same(f"/api/v2.1/smart-link/?repo_id={virtual}&path=/a.txt&is_dir=false", native=False)

    # With whom a library or folder is shared.
    for path in ("", "?path=/", "?path=/docs", "?path=/caf%C3%A9%20x"):
        for who in (s.token, reader[0], writer[0], reading):
            both(V + "share-info/" + path, who=who)
    both(V + "share-info/?path=/none", status=404)
    both(V + "share-info/", who=stranger[0], status=403)

    # API tokens, for the owner only.
    tokens = V + "repo-api-tokens/"
    both(tokens)
    for who in (s.token, admin):
        app = "app é" if who == s.token else "x.y"
        twin("POST", tokens, {"app_name": app}, who=who)
        twin("POST", tokens, {"app_name": app + "2", "permission": "r"}, who=who)
        twin("POST", tokens, {"json": {"app_name": app + "3", "permission": "rw"}}, who=who)
        twin("POST", tokens, {"app_name": app}, status=400, native=False, changed=False, who=who)
        db("UPDATE repo_api_tokens SET generated_at=generated_at - INTERVAL CEIL(id / 2) HOUR WHERE generated_at > UTC_TIMESTAMP() - INTERVAL 30 MINUTE")
        both(tokens, who=who)
        twin("PUT", tokens + q(app) + "/", {"permission": "r"}, who=who)
        twin("PUT", tokens + q(app) + "/", {"json": {"permission": "rw"}}, who=who)
        twin("DELETE", tokens + q(app + "2") + "/", who=who)
        twin("DELETE", tokens + q(app + "2") + "/", status=404, native=False, changed=False, who=who)
        twin("PUT", tokens + "none/", {"permission": "r"}, status=404, native=False, changed=False, who=who)
        for bad in ({"permission": "x"}, {}):
            twin("PUT", tokens + q(app) + "/", bad or {"a": ""}, status=400, native=False, changed=False, who=who)
        twin("POST", tokens, {"app_name": "n", "permission": "admin"}, status=400, native=False, changed=False, who=who)
        twin("POST", tokens, {"app_name": ""}, status=400, native=False, changed=False, who=who)
    for who in (reader[0], writer[0], stranger[0], reading):
        both(tokens, who=who, status=403)
        twin("POST", tokens, {"app_name": "evil"}, status=403, native=False, changed=False, who=who)
        twin("PUT", tokens + "x.y/", {"permission": "r"}, status=403, native=False, changed=False, who=who)
        twin("DELETE", tokens + "x.y/", status=403, native=False, changed=False, who=who)

    # File comments, with and without other participants.
    for repo in (a, b):
        ids[repo] = {k: reference("GET", smart.format(repo) % (p, "false"))["smart_link_token"] for k, p in (("f", "/a.txt"), ("g", "/%C3%A9%20b.md"))}
    comments = V + "file/{f}/comments/"
    both(comments)

    def add(path, body, key, **kwargs):
        for repo, answer in zip((a, b), twin("POST", path, body, **kwargs)):
            ids[repo][key] = answer["id"]

    add(comments, {"comment": " first é <b>\n\"q\" \\ "}, "one", who=reader[0])
    for repo in (a, b):
        reference("POST", f"/api/v2.1/repos/{repo}/file/participants/", {"json": {"path": "/a.txt", "emails": [reader[1]]}})
    add(comments, {"json": {"comment": "second\u2028 'x' é", "detail": '{"a": "é"}'}}, "two", who=admin)
    add(comments, {"comment": "third", "detail": "d", "author": "someone@example.invalid"}, "three", who=reading)
    add(V + "file/{g}/comments/", {"comment": "elsewhere"}, "other")
    add(comments, {"detail": "no text"}, "empty")
    one, two = comments + "{one}/", comments + "{two}/"
    add(one + "replies/", {"reply": "answer é", "type": "reply"}, "r1")
    add(one + "replies/", {"json": {"reply": "again"}}, "r2", who=reading)
    add(two + "replies/", {"reply": "to two", "type": "x"}, "r3", who=writer[0])
    for who in (s.token, reader[0], admin, reading):
        for query in ("", "?resolved=false", "?resolved=true", "?page=1", "?page=1&per_page=2", "?page=2&per_page=2", "?page=9&per_page=2",
                      "?resolved=false&page=2&per_page=1"):
            both(comments + query, who=who)
        for path in (one, two, one + "replies/", one + "replies/?page=1&per_page=1", one + "replies/?page=2&per_page=1", two + "replies/",
                     one + "replies/{r1}/", two + "replies/{r3}/"):
            both(path, who=who)
    twin("PUT", one, {"resolved": "true"}, who=reader[0])
    both(comments + "?resolved=true")
    twin("PUT", one, {"comment": "changed é"}, who=reading)
    twin("PUT", one, {"json": {"detail": "new", "resolved": "false"}}, who=admin)
    twin("PUT", one, {"comment": ""})
    twin("PUT", one, {"x": "y"}, changed=False)
    twin("PUT", one + "replies/{r1}/", {"reply": "edited \U0001f600"}, who=admin)
    both(one + "replies/")
    both(comments)
    twin("DELETE", one + "replies/{r2}/", who=reading)
    # Refused, and nothing changed.
    twin("POST", comments, {"json": {"comment": None}}, status=400, native=False, changed=False)
    twin("PUT", one, {"resolved": "maybe"}, status=400, native=False, changed=False)
    twin("PUT", one + "replies/{r1}/", {"x": "y"}, status=400, native=False, changed=False)
    for method, data in (("GET", None), ("PUT", {"comment": "x"}), ("DELETE", None)):
        twin(method, comments + "999999/", data, status=404 if method == "PUT" else 400, native=False, changed=False)
        twin(method, comments + "{other}/", data, status=404, native=False, changed=False)
        twin(method, two + "replies/{r1}/", data and {"reply": "x"}, status=404, native=False, changed=False)
        twin(method, one, data, status=403, native=False, changed=False, who=stranger[0])
    twin("POST", comments, {"comment": "x"}, status=403, native=False, changed=False, who=stranger[0])
    # The file must be of the library in the address, for every method and in Seahub too.
    foreign = f"/api/v2.1/repos/{theirs}/file/{ids[a]['f']}/comments/"
    for method, path, data in (("GET", "", None), ("POST", "", {"comment": "x"}), ("GET", "{one}/", None), ("PUT", "{one}/", {"comment": "x"}),
                               ("DELETE", "{one}/", None), ("GET", "{one}/replies/", None), ("POST", "{one}/replies/", {"reply": "x"}),
                               ("GET", "{one}/replies/{r1}/", None), ("PUT", "{one}/replies/{r1}/", {"reply": "x"}),
                               ("DELETE", "{one}/replies/{r1}/", None)):
        got = call(method, foreign + path.format(**ids[a]), data, who=stranger[0])
        assert got[:2] == (403, "seahub"), (method, path, got)
    both(comments)
    # A shared folder reaches the comments of its own files only.
    for path, status in (("/docs/a.txt", 200), ("/a.txt", 403)):
        found = call("GET", f"/api/v2.1/smart-link/?repo_id={a}&path={path}&is_dir=false")[2]["smart_link_token"]
        got = call("GET", f"/api/v2.1/repos/{virtual}/file/{found}/comments/")
        assert got[:2] == (status, "seahub"), (path, got)
    # Forged session writes.
    for bad in ({"X-CSRFToken": None}, {"X-CSRFToken": "f" * 32}, {"Origin": "https://evil.example.invalid"}):
        for method, path, data in (("POST", comments, {"comment": "x"}), ("PUT", one, {"comment": "x"}), ("DELETE", one, None),
                                   ("POST", one + "replies/", {"reply": "x"}), ("PUT", one + "replies/{r1}/", {"reply": "x"}),
                                   ("DELETE", one + "replies/{r1}/", None), ("POST", tokens, {"app_name": "x"}),
                                   ("PUT", tokens + "x.y/", {"permission": "r"}), ("DELETE", tokens + "x.y/", None)):
            twin(method, path, data, status=403, native=False, changed=False, who=admin, headers=bad)
    twin("DELETE", one, who=reader[0])
    assert db(f"SELECT COUNT(*) FROM sdoc_comment_reply WHERE comment_id={ids[a]['one']}") == "0"

    # Lost access, disabled accounts, and a failing database.
    for off, on in ((f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{reader[1]}'", f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{reader[1]}'"),
                    (f"DELETE FROM seafile_db.SharedRepo WHERE to_email='{reader[1]}'", None)):
        db(off)
        for path in (comments, two, V + "share-info/", smart % ("/a.txt", "false")):
            got = call("GET", path.format(a, **ids[a]), who=reader[0])
            assert got[0] in (401, 403) and got[1] == "seahub", (off, path, got)
        got = call("POST", comments.format(a, **ids[a]), {"comment": "x"}, who=reader[0])
        assert got[0] in (401, 403) and got[1] == "seahub", got
        if on:
            db(on)
            both(two, who=reader[0])
    db("CREATE TRIGGER broken BEFORE INSERT ON sdoc_notification FOR EACH ROW SIGNAL SQLSTATE '45000'")
    before = rows()
    got = call("POST", comments.format(a, **ids[a]), {"comment": "half"})
    db("DROP TRIGGER broken")
    assert got[:2] == (500, "seahub") and got[2] == {"error_msg": "Internal Server Error"} and rows() == before, got

    # Gunicorn stopped.
    sh("docker", "exec", name, "sh", "-c", 'kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    stopped = "pgrep -f seahub[.]wsgi >/dev/null || echo stopped"
    wait_until("Gunicorn stopped", lambda: sh("docker", "exec", name, "sh", "-c", stopped, check=False) == "stopped", timeout=25, interval=1)
    for method, path, data in (("GET", smart % ("/a.txt", "false"), None), ("GET", "/api/v2.1/smart-links/{f}/", None), ("GET", V + "share-info/", None),
                               ("POST", tokens, {"app_name": "offline"}), ("GET", tokens, None), ("PUT", tokens + "offline/", {"permission": "r"}),
                               ("DELETE", tokens + "offline/", None), ("POST", comments, {"comment": "offline"}), ("GET", comments, None),
                               ("PUT", two, {"resolved": "true"}), ("POST", two + "replies/", {"reply": "x"}), ("GET", two + "replies/", None),
                               ("PUT", two + "replies/{r3}/", {"reply": "y"}), ("DELETE", two + "replies/{r3}/", None), ("DELETE", two, None)):
        got = call(method, path.format(a, **ids[a]), data, who=admin)
        assert got[:2] == (200, "hono"), (method, path, got)
    assert call("GET", comments.format(a, **ids[a]), who=stranger[0])[0] == 502
    assert sh("docker", "exec", name, "sh", "-c", stopped, check=False) == "stopped"
    log.info("Gunicorn stopped: every call answered without Django")
    log.info("all user call checks passed: %s", checked)
except Exception:
    log.error("\n".join(line for line in s.logs().splitlines() if "Error" in line or "failed" in line or "unavailable" in line)[-3000:])
    raise
finally:
    teardown(run)
