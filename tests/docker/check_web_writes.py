"""Compare the web app's cookie-authenticated writes in Hono with Seahub.

Each write runs through Hono on one library and through Seahub on its twin, with
the headers the web app sends. Every CSRF and session attack must get Seahub's
verdict and change nothing. Finally Gunicorn is stopped: the writes must still
work and the attacks must still fail.

  python3 tests/docker/check_web_writes.py IMAGE

Requests with "Accept-Language: xx, en;q=0.5" are the reference: Hono only
answers English-only headers, and Django still renders English.
"""

import http.cookiejar
import json
import logging
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

from native_server import Server, sh, teardown, wait_until  # noqa: E402
from check_fixes import multipart  # noqa: E402

log = logging.getLogger("check_web_writes")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
CSRF = "X-CSRFToken"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


opener = urllib.request.build_opener(NoRedirect)


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" -NB seahub_db -e "$1"', "sh", statement)


def login(email, password=None):
    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    browser.open(s.url + "/accounts/login/").read()
    csrf = next(c.value for c in jar if c.name == "sfcsrftoken")
    form = urllib.parse.urlencode({"csrfmiddlewaretoken": csrf, "login": email,
                                   "password": password or s.password, "next": "/"}).encode()
    browser.open(urllib.request.Request(s.url + "/accounts/login/", form,
                                        headers={"Referer": s.url + "/accounts/login/"})).read()
    cookies = {c.name: c.value for c in jar}
    assert "sessionid" in cookies, "login failed"
    return cookies["sessionid"], cookies["sfcsrftoken"]


def jar(session):
    return "sessionid=%s; sfcsrftoken=%s" % session


def mask(secret):
    pad = "".join(secrets.choice(CHARS) for _ in secret)
    return pad + "".join(CHARS[(CHARS.index(a) + CHARS.index(b)) % 62] for a, b in zip(secret, pad))


def call(method, path, body=None, session=None, seahub=False, headers=None):
    """Send what the web app sends; a header set to None is left out. Return (status, backend, JSON, Location)."""
    session = session or admin
    head = {"Cookie": jar(session), "Accept": "application/json, text/plain, */*",
            "Accept-Language": "xx, en;q=0.5" if seahub else "en-US,en;q=0.9", CSRF: session[1]}
    if method != "GET":
        head["Origin"] = s.url
    data = None
    if isinstance(body, dict) and body.pop("json", False):
        data, head["Content-Type"] = json.dumps(body).encode(), "application/json"
    elif body is not None:
        data, head["Content-Type"] = multipart(body, [])
    head = {k: v for k, v in {**head, **(headers or {})}.items() if v is not None}
    request = urllib.request.Request(s.url + path, data=data, method=method, headers=head)
    try:
        response = opener.open(request, timeout=60)
    except urllib.error.HTTPError as err:
        response = err
    raw = response.read()
    backend = "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub"
    return (response.status, backend, json.loads(raw) if "json" in response.headers.get("Content-Type", "") else None,
            response.headers.get("Location"))


def tree(repo):
    listing = s.api("GET", f"/api/v2.1/repos/{repo}/dir/?p=/&recursive=1")["dirent_list"]
    return sorted((d["parent_dir"], d["name"], d["type"], d.get("size")) for d in listing)


def state():
    """Trees plus every Seahub row a file operation could add for the two libraries."""
    rows = db(f"""SELECT 'uuid', repo_id, parent_path, filename FROM tags_fileuuidmap WHERE repo_id IN ('{a}','{b}')
                  UNION ALL SELECT 'star', repo_id, path, email FROM base_userstarredfiles
                  UNION ALL SELECT 'comment', id, comment, author FROM base_filecomment""")
    split = {repo: sorted(r.replace(repo, "REPO") for r in rows.splitlines() if repo in r) for repo in (a, b)}
    return {repo: (tree(repo), split[repo]) for repo in (a, b)}


def fill(value, repo):
    return json.loads(json.dumps(value).replace("{}", repo).replace("{dst}", b if repo == a else a)) if value else value


def norm(result, repo):
    text = json.dumps(result[:1] + result[2:], sort_keys=True).replace(repo, "REPO")
    text = re.sub(r"/(upload|update)-(api|aj)/[0-9a-f-]{36}", r"/\1-\2/TOKEN", text)
    text = re.sub(r"/files/[0-9a-f-]{36}/", "/files/TOKEN/", text)
    text = re.sub(r'"commit_id": "[0-9a-f]{40}"', '"commit_id": "HEAD"', text)
    text = re.sub(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", "UUID", text)
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00", "TIME", text)


def twin(method, path, body=None, status=200, native=True, changed=True, **options):
    """Run on A as usual and on B in Seahub, then compare the answers and the resulting state."""
    before = state()
    heads = {r: s.api("GET", f"/api2/repos/{r}/")["head_commit_id"] for r in (a, b)}
    got = call(method, path.replace("{}", a), fill(body, a), **options)
    want = call(method, path.replace("{}", b), fill(body, b), seahub=True, **options)
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub", (path, body, got, want)
    assert norm(got, a) == norm(want, b), (path, body, got, want)
    assert got[0] == status, (path, body, got)
    for repo, result in ((a, got), (b, want)):
        if isinstance(result[2], dict) and "commit_id" in result[2]:
            assert result[2]["commit_id"] == heads[repo], (path, result, heads)
    after = state()
    assert after[a] == after[b], (path, body, after)
    assert (after != before) == changed, (path, body)
    log.info("%s %s %s %s -> %s", "parity" if native else "fallback", method, path, json.dumps(body, ensure_ascii=False), got[0])
    return got


def refused(label, headers=None, session=None, attempts=None):
    """Nothing may change, and Hono must have left the verdict to Seahub."""
    before, codes = state(), []
    for method, path, body in attempts or writes:
        results = [call(method, path.replace("{}", r), fill(body, r), session, seahub, headers)
                   for r, seahub in ((a, False), (b, True))]
        assert all(r[1] == "seahub" and r[0] in (401, 403, 404) for r in results), (label, path, results)
        assert results[0][0] == results[1][0] and norm(results[0], a) == norm(results[1], b), (label, path, results)
        codes.append((results[0][0], (results[0][2] or {}).get("detail")))
    assert state() == before, label
    log.info("refused %s: %s", label, sorted(set(codes), key=str))


def accepted(label, headers=None, session=None, body=None):
    twin("POST", "/api2/repos/{}/dir/?p=/ok", {"operation": "mkdir", **(body or {})}, 201, headers=headers, session=session)
    log.info("accepted %s", label)


def user(email):
    form = urllib.parse.urlencode({"password": s.password, "email": email}).encode()
    s.api("PUT", f"/api2/accounts/{email}/", form, raw=True, headers={"Content-Type": "application/x-www-form-urlencoded"})
    return db(f"SELECT user FROM profile_profile WHERE contact_email='{email}'"), login(email)


def upload(repo, files, parent="/", seahub=False):
    link = call("GET", f"/api2/repos/{repo}/upload-link/?p={urllib.parse.quote(parent)}&from=web", seahub=seahub)
    assert link[1] == ("seahub" if seahub else "hono") and "/upload-aj/" in link[2], link
    body, kind = multipart({"parent_dir": parent}, files)
    request = urllib.request.Request(link[2].replace("upload-aj", "upload-api"), data=body, headers={"Content-Type": kind})
    urllib.request.urlopen(request, timeout=60).read()


def stop():
    sh("docker", "exec", name, "sh", "-c", 'kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    wait_until("Gunicorn stopped", lambda: sh("docker", "exec", name, "sh", "-c",
               "pgrep -f seahub[.]wsgi >/dev/null || echo stopped", check=False) == "stopped", timeout=25, interval=1)


def configure(*lines):
    """Restart Seahub with these settings in place of the ones added before."""
    stop()
    sh("docker", "exec", name, "sh", "-c", r"""conf=/opt/seafile/conf/seahub_settings.py
sed -i '/# harness$/d' $conf && for line in "$@"; do printf '%s # harness\n' "$line" >> $conf; done
/opt/seafile/seafile-server-latest/seahub.sh start""", "sh", *lines)
    wait_until("Seahub restarted", lambda: call("GET", f"/api2/repos/{a}/dir/?p=/", seahub=True)[0] == 200, timeout=120, interval=1)


logging.basicConfig(level=logging.INFO, format="%(message)s")
try:
    s.start()
    admin = login(s.email)
    notices = "/api/v2.1/notifications/"
    db(f"INSERT INTO notifications_usernotification (to_user,msg_type,detail,timestamp,seen) "
       f"VALUES ('{s.email}','repo_share','{{}}',UTC_TIMESTAMP(),0)")
    for method in ("PUT", "DELETE"):
        assert call(method, notices, headers={CSRF: None})[0] == 403
    assert db(f"SELECT COUNT(*) FROM notifications_usernotification WHERE to_user='{s.email}' AND seen=0") == "1"
    assert call("PUT", notices)[:3] == (200, "hono", {"success": True})
    assert db(f"SELECT COUNT(*) FROM notifications_usernotification WHERE to_user='{s.email}' AND seen=0") == "0"
    a, b, c = (s.api("POST", "/api2/repos/", urllib.parse.urlencode({"name": "twin"}).encode())["repo_id"] for _ in range(3))
    DIR, FILE = "/api2/repos/{}/dir/?p=", "/api/v2.1/repos/{}/file/?p="
    DELETE, MOVE, COPY = ("/api/v2.1/repos/%s-item/" % op for op in ("batch-delete", "sync-batch-move", "sync-batch-copy"))

    def batch(names, dst=None, src="/", **extra):
        if dst is None:
            return {"json": True, "repo_id": "{}", "parent_dir": src, "dirents": names, **extra}
        return {"json": True, "src_repo_id": "{}", "src_parent_dir": src, "src_dirents": names,
                "dst_repo_id": "{}", "dst_parent_dir": dst, **extra}

    # Links and folders, as seafile-api.js calls them.
    for path in ("upload-link/?p=%2F&from=web", "update-link/?p=%2F"):
        twin("GET", "/api2/repos/{}/" + path, changed=False)
        twin("GET", "/api2/repos/{}/" + path, changed=False, headers={CSRF: None})  # reading needs no CSRF token
    for kind in ("upload", "update"):  # token-only views
        twin("GET", "/api2/repos/{}/" + kind + "-blks-link/", status=403, native=False, changed=False)
    for path in ("/docs", "/docs", "/caf%C3%A9%20x", "/docs/sub"):
        twin("POST", DIR + path, {"operation": "mkdir"}, 201)
    twin("POST", DIR + "/docs%20(1)", {"operation": "rename", "newname": "old"})
    twin("POST", DIR.replace("api2", "api/v2.1") + "/old", {"operation": "rename", "newname": "docs"})
    twin("DELETE", DIR.replace("api2", "api/v2.1") + "/docs%20(1)")
    for repo, seahub in ((a, False), (b, True)):
        upload(repo, [("a.txt", b"a"), ("é b.md", b"# hi"), ("pic.png", b"png"), ("report.docx", b"doc")], seahub=seahub)
        upload(repo, [("a.txt", b"other"), ("deep.txt", b"deep")], "/docs", seahub)
        upload(repo, [("big.txt", bytes(31 << 20))], "/docs/sub", seahub)
    assert state()[a] == state()[b]
    twin("GET", "/api2/repos/{}/file/?p=/a.txt&reuse=1", changed=False)
    listing = call("GET", f"/api/v2.1/repos/{a}/dir/?p=%2Fdocs&with_thumbnail=true")
    assert listing[:2] == (200, "hono"), listing[:2]  # with the Accept header of the web app
    twin("POST", "/api2/repos/{}/?op=rename", {"repo_name": "renamed"}, changed=False)

    # File create, rename and delete, over every kind of preview.
    for file in ("n.txt", "n.txt", "n.md", "n.png", "n.svg", "n.mp4", "n.mp3", "n.pdf", "n.xyz", "n.csv", "n.odt", "noext", ".hidden",
                 "constructor", "x.constructor", "N.MD", "docs/%C3%A9.py"):
        twin("POST", FILE + "/" + file, {"operation": "create", "is_draft": "undefined"})
    for old, new in (("n.txt", "r.md"), ("n.md", "r.xlsx"), ("r.xlsx", "r.sdoc"), ("r.sdoc", "r.exdraw"), ("r.exdraw", "r.md"),
                     ("%C3%A9%20b.md", "é.txt"), ("docs/sub/big.txt", "big.md"), ("docs/sub/big.md", "big.zip"), ("report.docx", "r.docx")):
        twin("POST", FILE + "/" + old, {"operation": "rename", "newname": new})
    for file in ("n.svg", "docs/%C3%A9.py"):
        twin("DELETE", FILE + "/" + file)
    # Templates, SeaDoc ids, errors and odd arguments belong to Seahub.
    for file in ("t.docx", "t.sdoc", "t.exdraw"):
        twin("POST", FILE + "/" + file, {"operation": "create"}, native=False)
    twin("DELETE", FILE + "/t.sdoc", native=False)
    twin("DELETE", FILE + "/missing.txt", native=False, changed=False)
    for path, form, status in (("/a.txt", {"operation": "rename", "newname": "a.txt"}, 400), ("/a.txt", {"operation": "rename", "newname": "x/y"}, 400),
                               ("/gone.txt", {"operation": "rename", "newname": "b"}, 404), ("/nowhere/a.txt", {"operation": "create"}, 404),
                               ("/a.txt", {"operation": "explode"}, 400)):
        twin("POST", FILE + path, form, status, native=False, changed=False)

    # Batches: collisions, folders, and one commit each.
    twin("POST", COPY, batch(["a.txt", "docs", "pic.png"], "/café x"))
    twin("POST", COPY, batch(["a.txt", "docs"], "/café x/"))  # both names are taken
    twin("POST", COPY, batch(["a.txt", "docs"], "/"))  # next to the originals
    twin("POST", MOVE, batch(["a.txt", "a (1).txt", "docs (1)"], "/café x"))
    twin("POST", MOVE, batch(["a (1) (1).txt", "docs"], "/", "/café x"))
    twin("POST", MOVE, batch(["a.txt"], "/docs/sub", "/docs/"))
    twin("DELETE", DELETE, batch(["a.txt", "docs (1)"], src="/café x"))
    twin("DELETE", DELETE, batch(["pic.png"]))
    kept = [n for p, n, *_ in tree(a) if p == "/"]
    twin("DELETE", DELETE, batch(["n.xyz", "docs (1)", "é.txt"]))
    assert sorted(set(kept) - {n for p, n, *_ in tree(a) if p == "/"}) == ["docs (1)", "n.xyz", "é.txt"], kept
    history = [[re.sub(r"[0-9a-f]{40}", "", h["description"]) for h in
                s.api("GET", f"/api/v2.1/repos/{r}/history/?per_page=100")["data"]] for r in (a, b)]
    assert history[0] == history[1] and any("and 2 more files" in d for d in history[0]), history
    twin("POST", DIR + "/x.sdoc", {"operation": "mkdir"}, 201)
    for path, body, changed in (
            (COPY, batch(["x.sdoc"], "/docs"), True),  # SeaDoc images
            (DELETE, batch(["missing", "n.pdf"]), True),  # Seahub deletes what exists
            (DELETE, batch(["missing"]), False), (DELETE, batch(["docs/deep.txt"]), False), (DELETE, batch(["", ".", ".."]), False),
            (COPY, batch(["n.csv"], "/", dst_repo_id=c), False)):
        twin("POST" if path != DELETE else "DELETE", path, body, native=False, changed=changed)
    for path, body, status in (
            # A missing source moves nothing and is an error (stock 13.0.32 answers success).
            (MOVE, batch(["n.csv", "missing"], "/docs"), 500), (MOVE, batch(["docs/deep.txt"], "/"), 500),
            (MOVE, batch(["docs"], "/docs/sub"), 500), (COPY, batch(["docs"], "/docs/sub"), 500),
            (COPY, batch(["n.csv"], "/nowhere"), 404), (MOVE, batch(["n.csv"], "/", "/nowhere"), 404),
            (DELETE, batch(["n.csv"], src="/nowhere"), 404), (DELETE, batch([]), 400), (MOVE, batch([], "/docs"), 400)):
        twin("POST" if path != DELETE else "DELETE", path, body, status, native=False, changed=False)
    twin("POST", MOVE, batch(["n.csv"], "/"), native=False)  # onto itself: Seahub renames it
    twin("DELETE", DELETE, batch(["n (1).csv"]))
    owner = s.api("GET", "/api2/account/info/")["email"]
    db(f"REPLACE INTO seafile_db.UserQuota (user, quota) VALUES ('{owner}', 1)")
    twin("POST", COPY, batch(["docs"], "/café x"), 500, native=False, changed=False)
    twin("GET", "/api2/repos/{}/upload-link/?p=%2F&from=web", status=443, native=False, changed=False)
    twin("POST", MOVE, batch(["n.png"], "/docs"))  # needs no space
    db(f"DELETE FROM seafile_db.UserQuota WHERE user='{owner}'")
    log.info("all web writes match Seahub")

    # CSRF. Each header set is tried on a form POST, JSON POSTs and a DELETE with and without a body.
    writes = [("POST", DIR + "/evil", {"operation": "mkdir"}), ("POST", FILE + "/evil.txt", {"operation": "create"}),
              ("POST", FILE + "/n.mp4", {"operation": "rename", "newname": "evil"}), ("DELETE", FILE + "/n.mp4", None),
              ("DELETE", DIR.replace("api2", "api/v2.1") + "/docs", None), ("DELETE", DELETE, batch(["docs", "n.mp4"])),
              ("POST", MOVE, batch(["n.mp4"], "/docs")), ("POST", COPY, batch(["n.mp4"], "/docs"))]
    reader_id, reader = user("reader@example.invalid")
    shared = [s.api("PUT", f"/api2/repos/{r}/dir/shared_items/?p=/", urllib.parse.urlencode(
        {"share_type": "user", "username": reader_id, "permission": "rw"}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"}) for r in (a, b)]
    assert all(len(r["success"]) == 1 for r in shared), shared
    second = login(s.email)
    secure = {"X-Forwarded-Proto": "https", "Origin": None}
    https, host = s.url.replace("http:", "https:"), s.url[7:]
    accepted("own token")
    accepted("masked token", {CSRF: mask(admin[1])})
    accepted("masked cookie", {"Cookie": jar((admin[0], mask(admin[1])))})
    accepted("form field", {CSRF: None}, body={"csrfmiddlewaretoken": mask(admin[1])})
    accepted("no Origin over HTTP", {"Origin": None})
    accepted("HTTPS with Origin", {"X-Forwarded-Proto": "https", "Origin": https})
    accepted("HTTPS with Referer", {**secure, "Referer": https + "/library/"})
    accepted("writable share", session=reader)
    refused("no token", {CSRF: None})
    refused("empty token", {CSRF: ""})
    refused("wrong token", {CSRF: "a" * 32})
    refused("wrong masked token", {CSRF: mask("a" * 32)})
    refused("short token", {CSRF: admin[1][:-1]})
    refused("token with other characters", {CSRF: admin[1][:-1] + "-"})
    refused("token of another user", {CSRF: reader[1]})
    refused("token of another session", {CSRF: second[1]})
    refused("no CSRF cookie", {"Cookie": "sessionid=" + admin[0]})
    refused("malformed CSRF cookie", {"Cookie": jar((admin[0], "short"))})
    refused("wrong form field, good header", attempts=[("POST", DIR + "/evil", {"operation": "mkdir", "csrfmiddlewaretoken": "a" * 32})])
    refused("token only in the JSON body", {CSRF: None}, attempts=[("POST", MOVE, batch(["n.mp4"], "/docs", csrfmiddlewaretoken=admin[1]))])
    refused("token only in the query", {CSRF: None}, attempts=[("POST", DIR + "/evil&csrfmiddlewaretoken=" + admin[1], {"operation": "mkdir"})])
    for origin in ("https://evil.test", "http://evil.test", "null", https, s.url + ".evil.test", s.url.rsplit(":", 1)[0]):
        refused("Origin " + origin, {"Origin": origin})
    refused("HTTPS with HTTP Origin", {"X-Forwarded-Proto": "https"})
    refused("HTTPS, foreign Origin, own Referer", {**secure, "Origin": "https://evil.test", "Referer": https + "/"})
    refused("HTTPS without Referer", secure)
    for referer in ("https://evil.test/", "https://evil.test/" + https, s.url + "/", f"https://{host}.evil.test/",
                    f"https://{host}@evil.test/", host, ""):
        refused("HTTPS with Referer " + repr(referer), {**secure, "Referer": referer})
    # Cookie duplicates: Django takes the last one and Hono leaves them alone.
    duplicate = {"Cookie": jar(admin) + "; sfcsrftoken=" + admin[1]}
    twin("POST", DIR + "/dup", {"operation": "mkdir"}, 201, native=False, headers=duplicate)
    refused("last CSRF cookie wrong", {"Cookie": jar(admin) + "; sfcsrftoken=" + "a" * 32})
    # Starring and deleting a library take a session too; sync tokens never do.
    STAR = "/api/v2.1/starred-items/"
    star = {"json": True, "repo_id": "{}", "path": "/docs"}
    twin("POST", STAR, star)
    twin("DELETE", STAR + "?repo_id={}&path=%2Fdocs")
    others = [("POST", STAR, star), ("DELETE", "/api/v2.1/repos/{}/", None), ("DELETE", "/api2/repos/{}/", None)]
    for label, headers in (("no token", {CSRF: None}), ("another session's token", {CSRF: second[1]}),
                           ("a foreign Origin", {"Origin": "https://evil.test"}), ("HTTPS without Referer", secure),
                           ("a forged session", {"Cookie": jar(("a" * 32, admin[1]))})):
        refused("star and library delete with " + label, headers, attempts=others)
    refused("library delete by another user", session=reader, attempts=others[1:])
    tokens = call("GET", f"/api2/repo-tokens/?repos={a}")
    assert tokens[:2] == (403, "seahub"), tokens
    for repo, seahub in [(s.api("POST", "/api2/repos/", b"name=spare")["repo_id"], flag) for flag in (False, True)]:
        gone = call("DELETE", f"/api/v2.1/repos/{repo}/", seahub=seahub)
        assert gone[:3] == (200, "seahub" if seahub else "hono", "success"), gone
        assert db(f"SELECT COUNT(*) FROM seafile_db.Repo WHERE repo_id='{repo}'") == "0"
        assert db(f"SELECT COUNT(*) FROM Activity WHERE repo_id='{repo}' AND op_type='delete'") == "1"
    log.info("CSRF verdicts match Seahub")

    # A token and a cookie together, and a token alone.
    both = {"Authorization": "Token " + s.token}
    twin("POST", DIR + "/both", {"operation": "mkdir"}, 201, native=False, headers={**both, CSRF: None, "Origin": "https://evil.test"})
    twin("POST", DIR + "/token", {"operation": "mkdir"}, 201, native=False, headers={**both, "Cookie": "a=b"})
    for path, body in ((FILE + "/token.txt", {"operation": "create"}), (COPY, batch(["token.txt"], "/docs"))):
        repos = [(a, None), (b, "a=b")]  # only the cookie sends B to Seahub
        got, want = (call("POST", path.replace("{}", r), fill(body, r), headers={**both, "Cookie": k, CSRF: None}) for r, k in repos)
        assert got[1] == "hono" and want[1] == "seahub" and norm(got, a) == norm(want, b), (got, want)
    refused("wrong token without cookie", {"Cookie": None, "Authorization": "Token " + "a" * 40})
    assert state()[a] == state()[b]

    # Sessions and accounts. The second session of a user proves which part was revoked.
    refused("no session", {"Cookie": "sfcsrftoken=" + admin[1]})
    refused("forged session", {"Cookie": jar(("a" * 32, admin[1]))})
    db(f"UPDATE seafile_db.SharedRepo SET permission='r' WHERE to_email='{reader_id}'")
    refused("read-only share", session=reader)
    twin("GET", "/api2/repos/{}/file/?p=/n.mp4&reuse=1", session=reader, changed=False)
    twin("GET", "/api2/repos/{}/upload-link/?p=%2F&from=web", status=403, native=False, changed=False, session=reader)
    db(f"DELETE FROM seafile_db.SharedRepo WHERE to_email='{reader_id}'")
    refused("revoked share", session=reader)
    for r in (a, b):
        s.api("PUT", f"/api2/repos/{r}/dir/shared_items/?p=/", urllib.parse.urlencode(
            {"share_type": "user", "username": reader_id, "permission": "rw"}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"})
    accepted("share restored", session=reader)
    db(f"UPDATE seafile_db.RepoInfo SET status=1 WHERE repo_id IN ('{a}','{b}')")
    refused("read-only library")
    db(f"UPDATE seafile_db.RepoInfo SET status=0 WHERE repo_id IN ('{a}','{b}')")
    db(f"UPDATE django_session SET expire_date=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE session_key='{second[0]}'")
    refused("expired session", session=second)
    third = login(s.email)
    accepted("fresh session", session=third)
    opener.open(urllib.request.Request(s.url + "/", headers={"Cookie": jar(third)})).read()
    try:
        opener.open(urllib.request.Request(s.url + "/accounts/logout/", headers={"Cookie": jar(third)}))
    except urllib.error.HTTPError as err:
        assert err.code == 302, err.code
    refused("logged-out session", session=third)
    accepted("other session after the logout")
    old = login("reader@example.invalid")
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{reader_id}'")
    refused("disabled account", session=reader)
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1, passwd=CONCAT(passwd, 'x') WHERE email='{reader_id}'")
    refused("changed password", session=old)
    log.info("session and account verdicts match Seahub")

    # Custom names and trusted origins from seahub_settings.py reach Hono after a restart.
    configure("CSRF_COOKIE_NAME = 'own_csrf'", "CSRF_HEADER_NAME = 'HTTP_X_OWN_CSRF'",
              "CSRF_TRUSTED_ORIGINS = ['https://good.test', 'https://*.wild.test']")
    own = {"Cookie": f"sessionid={admin[0]}; own_csrf={admin[1]}", CSRF: None, "X-Own-CSRF": mask(admin[1])}
    accepted("custom names", own)
    for origin in ("https://good.test", "https://a.wild.test", "https://wild.test"):
        accepted("trusted Origin " + origin, {**own, "Origin": origin})
        accepted("trusted Referer " + origin, {**own, **secure, "Referer": origin + "/page"})
    for origin in ("http://good.test", "https://good.test:444", "https://a.good.test", "https://evilwild.test", "https://a.wild.test.evil.test"):
        refused("untrusted Origin " + origin, {**own, "Origin": origin})
        refused("untrusted Referer " + origin, {**own, **secure, "Referer": origin + "/page"})
    refused("default names")
    refused("default header name", {**own, "X-Own-CSRF": None, CSRF: admin[1]})
    configure("ALLOWED_HOSTS = ['127.0.0.1']")
    twin("POST", "/api2/repos/{}/dir/?p=/hosts", {"operation": "mkdir"}, 201, native=False)
    configure()
    accepted("default settings again")
    log.info("custom CSRF settings match Seahub")

    # Gunicorn stopped: the writes work and the attacks still do not.
    stop()

    assert call("DELETE", notices)[:3] == (200, "hono", {"success": True})
    assert call("PUT", "/api/v2.1/all-notifications/")[:2] == (200, "hono")

    def listed():
        result = call("GET", f"/api/v2.1/repos/{a}/dir/?p=/&recursive=1")
        assert result[:2] == (200, "hono"), result
        return sorted(d["parent_dir"].rstrip("/") + "/" + d["name"] for d in result[2]["dirent_list"])

    before = listed()
    for headers in ({CSRF: None}, {CSRF: second[1]}, {"Origin": "https://evil.test"}, secure, {"Cookie": jar(second)}, {"Cookie": jar(old)}):
        for method, path, body in writes:
            result = call(method, path.replace("{}", a), fill(body, a), headers=headers)
            assert result[0] == 502 and result[1] == "seahub", (headers, path, result)
    assert listed() == before
    upload(a, [("offline.txt", b"offline")])
    for method, path, body, status in (
            ("POST", DIR + "/off", {"operation": "mkdir"}, 201), ("POST", DIR + "/off", {"operation": "rename", "newname": "o"}, 200),
            ("POST", FILE + "/o.md", {"operation": "create"}, 200), ("POST", FILE + "/o.md", {"operation": "rename", "newname": "o.txt"}, 200),
            ("POST", COPY, batch(["o.txt", "offline.txt"], "/o"), 200), ("POST", MOVE, batch(["o.txt"], "/o"), 200),
            ("DELETE", DELETE, batch(["offline.txt", "o (1).txt"], src="/o"), 200), ("DELETE", FILE + "/offline.txt", None, 200)):
        result = call(method, path.replace("{}", a), fill(body, a))
        assert result[:2] == (status, "hono"), (path, result)
    assert listed() == sorted([*before, "/o", "/o/o.txt"]), listed()
    assert sh("docker", "exec", name, "sh", "-c", "pgrep -f seahub[.]wsgi || echo stopped", check=False) == "stopped"
    log.info("Gunicorn stopped: web writes passed, attacks refused; all checks passed")
except Exception:
    log.error("\n".join(line for line in s.logs().splitlines() if "native" in line or "Error" in line)[-2000:])
    raise
finally:
    teardown(run)
