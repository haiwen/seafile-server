"""Compare the owner's side of share and upload links in Hono with Seahub.

Each change runs through Hono on one library and through Seahub on its twin, for
web sessions and API tokens. Answers and database rows must match. Then come other
users' links, CSRF, policies, concurrent requests and a run without Gunicorn.

  python3 tests/docker/check_links.py IMAGE

A second cookie or "Accept-Language: xx" sends the reference request to Seahub.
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
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from native_server import Server, sh, teardown, wait_until  # noqa: E402
from check_fixes import multipart  # noqa: E402

log = logging.getLogger("check_links")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
SHARE, UPLOAD, MULTI, OLD = "/api/v2.1/share-links/", "/api/v2.1/upload-links/", "/api/v2.1/multi-share-links/", "/api2/shared-links/"
FILE_LINK = "/api2/repos/{}/file/shared-link/"
TIME = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\+00:00)?")
UUID4 = re.compile(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{3}")  # its first 20 digits


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


opener = urllib.request.build_opener(NoRedirect)


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" --default-character-set=utf8mb4 -NB seahub_db -e "$1"', "sh", statement)


class User:
    """One account with both an API token and a web session."""

    def __init__(self, email, password=None):
        password = password or s.password
        self.token = s.api("POST", "/api2/auth-token/", urllib.parse.urlencode(
            {"username": email, "password": password}).encode(), auth=False)["token"]
        jar = http.cookiejar.CookieJar()
        browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        browser.open(s.url + "/accounts/login/").read()
        csrf = next(c.value for c in jar if c.name == "sfcsrftoken")
        form = urllib.parse.urlencode({"csrfmiddlewaretoken": csrf, "login": email, "password": password, "next": "/"}).encode()
        browser.open(urllib.request.Request(s.url + "/accounts/login/", form, headers={"Referer": s.url + "/accounts/login/"})).read()
        self.cookies = {c.name: c.value for c in jar}
        assert "sessionid" in self.cookies, "login failed"
        self.id = s.api("GET", "/api2/account/info/", auth=False, headers={"Authorization": "Token " + self.token})["email"]


def new_user(email):
    form = urllib.parse.urlencode({"password": s.password, "email": email}).encode()
    s.api("PUT", f"/api2/accounts/{email}/", form, raw=True, headers={"Content-Type": "application/x-www-form-urlencoded"})
    return User(email)


def call(method, path, body=None, who=None, web=False, seahub=False, headers=None):
    """body: a dict is sent as JSON, a list of pairs as a form. Return (status, backend, JSON, Location)."""
    who = who or owner
    if web:
        head = {"Cookie": "sessionid=%(sessionid)s; sfcsrftoken=%(sfcsrftoken)s" % who.cookies, "X-CSRFToken": who.cookies["sfcsrftoken"],
                "Accept": "application/json, text/plain, */*", "Accept-Language": "xx, en;q=0.5" if seahub else "en-US,en;q=0.9"}
        if method != "GET":
            head["Origin"] = s.url
    else:
        head = {"Authorization": "Token " + who.token, **({"Cookie": "test=reference"} if seahub else {})}
    data = None
    if isinstance(body, dict):
        data, head["Content-Type"] = json.dumps(body).encode(), "application/json"
    elif body is not None and web:
        data, head["Content-Type"] = multipart(dict(body), [])
    elif body is not None:
        data, head["Content-Type"] = urllib.parse.urlencode(dict(body)).encode(), "application/x-www-form-urlencoded"
    head = {k: v for k, v in {**head, **(headers or {})}.items() if v is not None}
    try:
        response = opener.open(urllib.request.Request(s.url + path, data=data, method=method, headers=head), timeout=60)
    except urllib.error.HTTPError as err:
        response = err
    raw, kind = response.read(), response.headers.get("Content-Type")
    backend = "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub"
    return response.status, backend, json.loads(raw) if raw and "json" in (kind or "") else raw[:0] or kind, response.headers.get("Location")


COLUMNS = {"share_fileshare": "id, username, repo_id, path, token, ctime, view_cnt, s_type, IFNULL(password,'-'), IFNULL(expire_date,'-'), "
                              "permission, IFNULL(authed_details,'NULL'), user_scope",
           "share_uploadlinkshare": "id, username, repo_id, path, token, ctime, view_cnt, IFNULL(password,'-'), IFNULL(expire_date,'-')"}


def rows(where="1=1"):
    return [[table, *line.split("\t")] for table, columns in COLUMNS.items()
            for line in db(f"SELECT {columns} FROM {table} WHERE {where} ORDER BY id").splitlines()]


def anonymous(value, repo):
    """Drop what twins never share: ids of libraries, folders and rows, and tokens. Keep times apart."""
    text = json.dumps(value, sort_keys=True).replace(repo, "REPO")
    text = re.sub(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", "OID", text)
    text = re.sub(r"(?<![0-9a-f])(?:[0-9a-f]{20}|[0-9a-f]{30})(?![0-9a-f])", "TOKEN", text)
    times = [datetime.fromisoformat(m.group()[:19].replace(" ", "T")) for m in TIME.finditer(text)]
    return TIME.sub("TIME", text), times


def equal(got, want, repos=("-", "-"), slack=20):
    (left, before), (right, after) = anonymous(got, repos[0]), anonymous(want, repos[1])
    start = next((i for i, (x, y) in enumerate(zip(left, right)) if x != y), 0)
    assert left == right, "\n" + left[max(0, start - 200):][:600] + "\n" + right[max(0, start - 200):][:600]
    assert len(before) == len(after) and all(abs(x - y) <= timedelta(seconds=slack) for x, y in zip(before, after)), (before, after)


def fill(value, repo):
    return json.loads(json.dumps(value).replace('"{}"', json.dumps(repo))) if value is not None else None


def twin(method, path, body=None, status=200, native=True, changed=True, tokens=None, pair=None, **options):
    """Hono on one library, Seahub on its twin. tokens holds the pair of links that {token} stands for."""
    pair = pair or (a, b)
    before, results = rows(), []
    for i, repo in enumerate(pair):
        def place(text):
            return text.replace("{token}", tokens[i]) if tokens else text
        results.append(call(method, place(path.replace("{}", repo)), json.loads(place(json.dumps(fill(body, repo)))), seahub=i == 1, **options))
    got, want = results
    label = (method, path, body, got, want)
    assert got[1] == ("hono" if native else "seahub") and want[1] == "seahub", label
    assert got[0] == want[0] == status, label
    equal([got[2], got[3]], [want[2], want[3]], pair)
    state = [[r[:1] + r[2:] for r in rows(f"repo_id='{repo}'")] for repo in pair]
    equal(*state, pair)
    assert (rows() != before) == changed, label
    log.info("%s %s %s %s -> %s", "parity" if native else "fallback", method, path, json.dumps(body, ensure_ascii=False)[:150], status)
    return got[2], want[2]


def both(maker, *args, **options):
    """Create on both twins and return the two tokens."""
    return tuple(link["token"] for link in maker("POST", *args, **options))


def same(path, **options):
    """One read through both backends."""
    got, want = (call("GET", path, seahub=flag, **options) for flag in (False, True))
    assert got[1] == "hono" and want[1] == "seahub" and got[0] == want[0] == 200 and got[2] == want[2], (path, got, want)
    log.info("parity GET %s (%s)", path, len(got[2]) if isinstance(got[2], (list, dict)) else got[2])
    return got[2]


def refused(label, attempts, codes=(400, 401, 403, 404), **options):
    """Seahub decides, both times alike, and no row changes."""
    before = rows()
    for method, path, body in attempts:
        got, want = (call(method, path, body, seahub=flag, **options) for flag in (False, True))
        assert got[1] == want[1] == "seahub" and got[0] == want[0] and got[0] in codes and got[2] == want[2], (label, path, got, want)
    assert rows() == before, label
    log.info("refused %s (%d requests)", label, len(attempts))


def upload(repo, files, parent="/"):
    link = s.api("GET", f"/api2/repos/{repo}/upload-link/?p=" + urllib.parse.quote(parent))
    body, kind = multipart({"parent_dir": parent}, files)
    urllib.request.urlopen(urllib.request.Request(link, data=body, headers={"Content-Type": kind}), timeout=60).read()


def library(label="twin", **more):
    return s.api("POST", "/api2/repos/", urllib.parse.urlencode({"name": label, **more}).encode())["repo_id"]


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
    wait_until("Seahub restarted", lambda: call("GET", UPLOAD, seahub=True)[0] == 200, timeout=120, interval=1)


def share(repos, user, permission, path="/"):
    for repo in repos:
        done = s.api("PUT", f"/api2/repos/{repo}/dir/shared_items/?p={path}", urllib.parse.urlencode(
            {"share_type": "user", "username": user.id, "permission": permission}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert len(done["success"]) == 1, done


def link(path="/a.txt", **more):
    return {"repo_id": "{}", "path": path, **more}


def iso(**delta):
    return (datetime.now(timezone(timedelta(hours=8))) + timedelta(**delta)).isoformat(timespec="seconds")


logging.basicConfig(level=logging.INFO, format="%(message)s")
try:
    s.start()
    owner = User(s.email)
    a, b = library(), library()
    for repo in (a, b):
        for folder in ("docs", "docs/sub", "Docs", "caf%C3%A9%20x", "gone", "%E6%97%A5"):
            s.api("POST", f"/api2/repos/{repo}/dir/?p=/{folder}", b"operation=mkdir")
        upload(repo, [("a.txt", b"a"), ("A.txt", b"A"), ("é b.md", b"# hi"), ("pic.png", b"png"), ("report.docx", b"doc"), ("noext", b"x"), ("empty.txt", b""),
                      ("big.txt", bytes(31 << 20))])
        upload(repo, [("deep.txt", b"deep"), ("lost.txt", b"lost")], "/docs")
    writer, reader, stranger = (new_user(f"{n}@example.invalid") for n in ("writer", "reader", "stranger"))
    share((a, b), writer, "rw")
    share((a, b), reader, "r")
    PASSWORD = "S3cret-~{pass"

    # Creating share links as the desktop client (token, form) and the web app (session, form or JSON) do.
    form = [("repo_id", "{}"), ("path", "/a.txt")]
    first = both(twin, SHARE, form)
    assert UUID4.fullmatch(first[0]), first
    twin("POST", SHARE, form, 400, native=False, changed=False)  # already exists
    twin("POST", SHARE, link("/A.txt"))  # another file, not the same link
    twin("POST", SHARE, [("repo_id", "{}"), ("path", "/é b.md"), ("password", PASSWORD), ("expiration_time", iso(days=5))])
    twin("POST", SHARE, [("path", "/docs"), ("repo_id", "{}"), ("permissions", '{"can_edit":false,"can_download":false,"can_upload":false}')], web=True)
    twin("POST", SHARE, link("/docs/sub/", password="", expire_days=3), web=True)  # an empty password still protects
    twin("POST", SHARE, link("/", permissions={"can_edit": False, "can_download": True, "can_upload": True}))
    twin("POST", SHARE, link("/empty.txt", permissions={"can_edit": True, "can_download": True}, expire_days="30"))
    twin("POST", SHARE, link("/docs/deep.txt", permissions={"can_edit": True, "can_download": False}), web=True)
    twin("POST", SHARE, link("/café x", user_scope="specific_users", emails=[writer.id, "nobody@example.invalid", reader.id]))
    twin("POST", SHARE, link("/noext", user_scope="all_users"))
    twin("POST", SHARE, link("/gone", user_scope="nonsense"))
    twin("POST", SHARE, link("/日"))
    for path in ("/pic.png", "/pic.png", "/docs", "/", "/docs/lost.txt"):  # the share dialog may add any number
        twin("POST", MULTI, link(path, user_scope="all_users", permissions={"can_edit": False, "can_download": True, "can_upload": False}), web=True)
    twin("POST", MULTI, link("/report.docx", password="x" * 48, user_scope="specific_users"))
    fixed = both(twin, MULTI, link("/big.txt", password=PASSWORD, expiration_time="2030-01-31T23:59:59.75+05:30", user_scope="specific_users",
                                   emails=[reader.id]), web=True)
    assert db(f"SELECT expire_date FROM share_fileshare WHERE token='{fixed[0]}'") == "2030-01-31 18:29:59"

    # Upload links. An existing one is returned as it is.
    ups = both(twin, UPLOAD, [("repo_id", "{}"), ("path", "/docs")])
    assert both(twin, UPLOAD, link("/docs/", password=PASSWORD), web=True, changed=False) == ups
    twin("POST", UPLOAD, [("path", "/docs/sub"), ("repo_id", "{}"), ("password", PASSWORD), ("expiration_time", iso(days=2))], web=True)
    twin("POST", UPLOAD, link("/", expire_days=7))
    twin("POST", UPLOAD, link("/gone"))
    twin("POST", UPLOAD, link("/café x"), who=writer)

    # Generated passwords differ, so compare the rest and then read them back.
    batch = [("path", "/docs/deep.txt"), ("repo_id", "{}"), ("number", "3"), ("auto_generate_password", "true"), ("expiration_time", iso(days=9))]
    pairs = [call("POST", MULTI + "batch/", fill(batch, r), web=True, seahub=r == b) for r in (a, b)]
    for r, result in zip((a, b), pairs):
        assert result[:2] == (200, "seahub" if r == b else "hono") and len(result[2]) == 3, result
        for item in result[2]:
            password = item.pop("password")
            assert call("GET", SHARE + item["token"] + "/", seahub=True)[2]["password"] == password and 5 <= len(password) <= 8, password
    equal(pairs[0][2], pairs[1][2], (a, b))
    db("DELETE FROM share_fileshare WHERE path='/docs/deep.txt' AND permission='view_download'")
    twin("POST", MULTI + "batch/", link("/docs", number=2, auto_generate_password="False"))
    log.info("creating links matches Seahub")

    # Refusals and unported options: Seahub answers, exactly once.
    for path, body, status in (
            (SHARE, link("/missing"), 404), (SHARE, link("docs"), 400), (SHARE, link(""), 400), (SHARE, {"path": "/"}, 400), (SHARE, {}, 400),
            (SHARE, {"repo_id": str(uuid.uuid4()), "path": "/"}, 404), (SHARE, link("/pic.png", password="short"), 400),
            (SHARE, link("/pic.png", password="Pässword-123"), 400), (SHARE, link("/pic.png", expire_days=1, expiration_time=iso(days=1)), 400),
            (SHARE, link("/pic.png", expire_days="0"), 400), (SHARE, link("/pic.png", expire_days="x"), 400), (SHARE, link("/pic.png", expiration_time="soon"), 400),
            (SHARE, link("/pic.png", permissions="{"), 400), (SHARE, link("/pic.png", permissions={"can_edit": True}), 403),
            (SHARE, link("/report.docx", permissions={"can_edit": True}), 403), (MULTI, link("/big.txt", permissions={"can_edit": True}), 403),
            (MULTI, link("/missing"), 404), (MULTI + "batch/", link("/", number=0, auto_generate_password="true"), 400),
            (MULTI + "batch/", link("/", number=201, auto_generate_password="true"), 400), (MULTI + "batch/", link("/", number=1), 400),
            (UPLOAD, link("/a.txt"), 404), (UPLOAD, link("/missing"), 404), (UPLOAD, link("/docs", expire_days=-1), 400)):
        twin("POST", path, body, status, native=False, changed=False)
    twin("GET", MULTI, status=405, native=False, changed=False)
    for who, body, status in ((reader, link("/pic.png", permissions={"can_edit": False, "can_download": True, "can_upload": True}), 403),
                              (stranger, link("/pic.png"), 403), (stranger, link("/docs"), 403)):
        twin("POST", SHARE, body, status, native=False, changed=False, who=who)
        twin("POST", UPLOAD, link("/docs"), 403, native=False, changed=False, who=who)
    sealed = library("locked", passwd=s.password), library("locked", passwd=s.password)
    twin("POST", SHARE, link("/"), 403, native=False, changed=False, pair=sealed)
    twin("POST", UPLOAD, link("/"), pair=sealed)  # Seahub refuses its visitors instead
    db(f"UPDATE seafile_db.RepoInfo SET status=1 WHERE repo_id IN ('{a}','{b}')")
    twin("POST", MULTI, link("/pic.png"))  # Seahub ignores a read-only status for share links
    twin("POST", UPLOAD, link("/日"), 403, native=False, changed=False)
    twin("PUT", SHARE + "{token}/", {"permissions": {"can_edit": True}}, 403, native=False, changed=False, tokens=first)
    db(f"UPDATE seafile_db.RepoInfo SET status=0 WHERE repo_id IN ('{a}','{b}')")
    log.info("refused and unported links match Seahub")

    # Reading, with links of deleted entries and libraries, expired links and foreign password formats.
    theirs = both(twin, SHARE, link("/a.txt", permissions={"can_edit": True}), who=writer)
    readers = both(twin, SHARE, link("/docs"), who=reader)
    lost = str(uuid.uuid4())
    for repo in (a, b):
        s.api("DELETE", f"/api2/repos/{repo}/dir/?p=/gone")
        s.api("DELETE", f"/api2/repos/{repo}/file/?p=/docs/lost.txt")
    db(f"""INSERT INTO share_fileshare (username, repo_id, path, token, ctime, view_cnt, s_type, password, expire_date, permission, authed_details, user_scope) VALUES
        ('{owner.id}', '{lost}', '/x.txt', '{'d' * 20}', UTC_TIMESTAMP(), 4, 'f', NULL, NULL, 'view_download', '', 'all_users'),
        ('{owner.id}', '{lost}', '/x/', '{'e' * 20}', UTC_TIMESTAMP(), 0, 'd', 'aes\\$broken', '2020-01-01', 'view_only', '', 'specific_emails');
        INSERT INTO share_uploadlinkshare (username, repo_id, path, token, ctime, view_cnt, password, expire_date) VALUES
        ('{owner.id}', '{lost}', '/x/', '{'f' * 20}', UTC_TIMESTAMP(), 1, 'pbkdf2_sha256\\$x', '2020-01-01')""")
    for web in (False, True):
        for who in (owner, writer, reader, stranger):
            for path in (SHARE, SHARE + "?page=1&per_page=1000", SHARE + "?page=2&per_page=5", SHARE + "?page=1&per_page=1", UPLOAD):
                same(path, who=who, web=web)
        assert len(same(SHARE + "?per_page=1000", web=web)) == int(db(f"SELECT COUNT(*) FROM share_fileshare WHERE username='{owner.id}'"))
        for q in ("", "&path=/docs", "&path=/docs/", "&path=/", "&path=/a.txt", "&path=/A.txt", "&path=/%C3%A9%20b.md", "&path=/caf%C3%A9%20x", "&path=/%E6%97%A5"):
            same(f"{SHARE}?repo_id={a}{q}&page=1&per_page=25", web=web)
        for q in ("", "&path=/docs", "&path=/docs/", "&path=/", "&path=/caf%C3%A9%20x"):
            same(f"{UPLOAD}?repo_id={a}{q}", web=web)
        for r in rows(f"username='{owner.id}'"):
            same((SHARE if r[0] == "share_fileshare" else UPLOAD) + r[5] + "/", web=web)
        for kind in ("share", "upload"):
            for q in ("", "?page=2&per_page=4", "?per_page=1000"):
                same(f"/api/v2.1/repos/{a}/{kind}-links/{q}", web=web)
    assert same(SHARE + theirs[0] + "/", who=writer)["can_edit"] is True
    for query in (f"?repo_id={a}&path=/missing", f"?repo_id={lost}", f"?repo_id={lost}&path=/x.txt"):
        refused("listing " + query, [("GET", SHARE + query, None), ("GET", UPLOAD + query, None)])
    log.info("reading links matches Seahub")

    # A shared subfolder is a virtual library with its own id.
    share((a, b), stranger, "rw", "/docs")
    views = tuple(db(f"SELECT repo_id FROM seafile_db.VirtualRepo WHERE origin_repo='{r}' AND path='/docs'") for r in (a, b))
    assert all(views), views
    twin("POST", SHARE, link("/deep.txt", permissions={"can_edit": True}), pair=views, who=stranger)
    twin("POST", SHARE, link("/sub"), pair=views, who=stranger)
    twin("POST", UPLOAD, link("/"), pair=views, who=stranger)
    for path in (f"{SHARE}?repo_id={views[0]}&path=/deep.txt", f"{SHARE}?repo_id={views[0]}", UPLOAD):
        same(path, who=stranger)
    before = call("GET", SHARE, who=stranger)
    assert before[:2] == (200, "seahub"), before  # files of two shared subfolders: Seahub's own mix-up
    log.info("shared subfolders match Seahub")

    # Changing links.
    one = SHARE + "{token}/"
    for body, web in (({"permissions": {"can_edit": True, "can_download": True}}, False), ([("permissions", '{"can_edit":false,"can_download":false}')], True),
                      ([("permissions", ""), ("expiration_time", iso(days=3))], True), ([("expiration_time", iso(days=-3))], True), ({"expire_days": 12}, False),
                      ({"user_scope": "specific_users"}, True), ({"user_scope": "all_users", "expire_days": "2", "permissions": {"can_edit": True, "can_download": False}}, False)):
        twin("PUT", one, body, tokens=first, web=web)
        same(SHARE + first[0] + "/")
    twin("PUT", one, {"user_scope": "nonsense"}, tokens=first, changed=False)
    twin("PUT", one, {"permissions": {"can_edit": False, "can_download": False}}, tokens=readers, who=reader)
    twin("PUT", one, {"permissions": {"can_edit": True}}, 403, tokens=readers, who=reader, native=False, changed=False)
    twin("PUT", one, {"expire_days": 1, "expiration_time": iso(days=1)}, 400, tokens=first, native=False, changed=False)
    twin("PUT", UPLOAD + "{token}/", [("expiration_time", iso(days=4))], tokens=ups, web=True)
    twin("PUT", UPLOAD + "{token}/", {"expire_days": 8}, tokens=ups)
    twin("PUT", UPLOAD + "{token}/", {}, tokens=ups, changed=False)
    twin("PUT", UPLOAD + "{token}/", {"expire_days": "x"}, 400, tokens=ups, native=False, changed=False)
    log.info("changing links matches Seahub")

    # A link made by Hono works for visitors, and Seahub accepts its password.
    open_link = same(f"{SHARE}?repo_id={a}&path=/pic.png")[0]
    assert urllib.request.urlopen(open_link["download_link"], timeout=30).read() == b"png"
    protected = same(f"{SHARE}?repo_id={a}&path=/%C3%A9%20b.md")[0]
    visitor = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar := http.cookiejar.CookieJar()))
    asked = visitor.open(protected["link"]).read().decode()
    field = re.search(r'csrfmiddlewaretoken" value="([^"]+)"', asked).group(1)
    for attempt, inside in (("wrong-password", False), (PASSWORD, True)):
        shown = visitor.open(urllib.request.Request(protected["link"], urllib.parse.urlencode(
            {"csrfmiddlewaretoken": field, "password": attempt}).encode(), headers={"Referer": protected["link"]})).read().decode()
        assert ("shared-file-view" in shown or "sharedToken" in shown) == inside, (attempt, shown[:3000])
    db(f"UPDATE share_fileshare SET view_cnt=0 WHERE repo_id IN ('{a}','{b}')")  # only one twin had visitors
    log.info("visitors can use the links")

    # Nobody reads or changes another user's link, with or without access to the library.
    victim = [t for t in (first[0], fixed[0], ups[0], theirs[0])]
    for thief in (stranger, reader):
        for web in (False, True):
            attempts = [(m, (UPLOAD if t == ups[0] else SHARE) + t + "/", {"expire_days": 1, "permissions": {"can_download": False}} if m == "PUT" else None)
                        for t in victim for m in ("GET", "PUT", "DELETE")]
            attempts += [("DELETE", f"/api/v2.1/repos/{a}/{k}-links/{t}/", None) for k, t in (("share", first[0]), ("upload", ups[0]))]
            attempts += [("GET", f"/api/v2.1/repos/{a}/{k}-links/", None) for k in ("share", "upload")]
            attempts += [("DELETE", OLD + "?t=" + t, None) for t in victim]
            refused("other user's links", attempts, who=thief, web=web)
    before = rows()
    for path, token in ((SHARE, first[0]), (UPLOAD, ups[0])):
        taken = call("DELETE", path, {"tokens": [token]}, who=stranger)
        assert taken[:2] == (200, "seahub") and len(taken[2]["failed"]) == 1 and not taken[2]["success"], taken
    assert rows() == before
    # The library's owner may remove links of others through the library, but not through the link itself.
    refused("a member's link", [(m, SHARE + theirs[0] + "/", None) for m in ("GET", "DELETE")])
    # CSRF.
    changes = [("POST", SHARE, fill(link("/docs/sub"), a)), ("POST", MULTI, fill(link(), a)), ("PUT", SHARE + first[0] + "/", {"expire_days": 1}),
               ("DELETE", SHARE + first[0] + "/", None), ("DELETE", SHARE, {"tokens": [first[0]]}), ("DELETE", UPLOAD + ups[0] + "/", None),
               ("DELETE", SHARE + "clean-invalid/", None), ("DELETE", OLD + "?t=" + first[0], None), ("PUT", FILE_LINK.replace("{}", a), {"p": "/A.txt"}),
               ("DELETE", f"/api/v2.1/repos/{a}/share-links/{first[0]}/", None)]
    for headers in ({"X-CSRFToken": None}, {"X-CSRFToken": "a" * 32}, {"X-CSRFToken": reader.cookies["sfcsrftoken"]}, {"Origin": "https://evil.test"}):
        refused("CSRF " + str(headers), changes, codes=(403,), web=True, headers=headers)
    refused("no login", changes, codes=(401, 403), headers={"Authorization": None})
    log.info("other users and forged requests are refused as in Seahub")

    # api2, for older clients.
    for body, who, web in (({"p": "/docs/sub"}, writer, False), ([("p", "/noext"), ("expire", "4"), ("password", PASSWORD)], writer, False),
                           ({"p": "/pic.png", "password": ""}, writer, True), ({"p": "/docs/sub", "share_type": "upload"}, writer, False),
                           ({"p": "/é b.md"}, reader, False), ({"p": "/"}, writer, False)):
        twin("PUT", FILE_LINK, body, 201, who=who, web=web)
        twin("PUT", FILE_LINK, body, 201, who=who, web=web, changed=False)  # the same link again
    for body, status in (({"p": "/missing"}, 400), ({}, 400), ({"p": "/", "share_type": "x"}, 400), ({"p": "/", "expire": "x"}, 400), ({"p": "/", "password": "abc"}, 400)):
        twin("PUT", FILE_LINK, body, status, native=False, changed=False, who=writer)
    twin("PUT", FILE_LINK, {"p": "/docs", "share_type": "upload"}, 403, native=False, changed=False, who=reader)
    for who in (writer, reader):
        for path in (OLD, "/api2/shared-upload-links/"):
            same(path, who=who)
    for where in ("share_fileshare", "share_uploadlinkshare"):
        gone = [db(f"SELECT token FROM {where} WHERE username='{writer.id}' AND repo_id='{r}' AND path='/docs/sub/'") for r in (a, b)]
        twin("DELETE", OLD + "?t={token}", tokens=gone, who=writer)
    log.info("api2 links match Seahub")

    # Deleting.
    db(f"INSERT INTO share_orgfileshare (org_id, file_share_id) SELECT 1, id FROM share_fileshare WHERE token IN ('{first[0]}','{first[1]}')")
    twin("DELETE", one, tokens=first, web=True)
    assert db("SELECT COUNT(*) FROM share_orgfileshare") == "0"
    twin("DELETE", one, tokens=first, changed=False)  # already gone is a success
    twin("DELETE", UPLOAD + "{token}/", tokens=ups)
    several = [db(f"SELECT token FROM share_fileshare WHERE username='{owner.id}' AND repo_id='{r}' AND path='/pic.png' ORDER BY id").split() for r in (a, b)]
    got, want = (call("DELETE", SHARE, {"tokens": [*tokens, "0" * 20]}, web=True, seahub=i == 1) for i, tokens in enumerate(several))
    assert got[1] == "hono" and want[1] == "seahub" and len(got[2]["success"]) == 4, (got, want)
    equal(got[2], want[2])
    equal(*[[r[:1] + r[2:] for r in rows(f"repo_id='{r}'")] for r in (a, b)], (a, b))
    twin("DELETE", "/api/v2.1/repos/{}/share-links/{token}/", tokens=theirs)
    twin("DELETE", "/api/v2.1/repos/{}/share-links/{token}/", status=404, tokens=theirs, native=False, changed=False)
    roots = [db(f"SELECT token FROM share_fileshare WHERE username='{owner.id}' AND repo_id='{r}' AND path='/' LIMIT 1") for r in (a, b)]
    db("INSERT INTO wiki_wiki (username, name, slug, repo_id, permission, created_at) VALUES "
       + ",".join(f"('{owner.id}', 'w', '{r}', '{r}', 'public', UTC_TIMESTAMP())" for r in (a, b)))
    twin("DELETE", one, status=400, tokens=roots, native=False, changed=False)
    twin("DELETE", "/api/v2.1/repos/{}/share-links/{token}/", status=400, tokens=roots, native=False, changed=False)
    db("DELETE FROM wiki_wiki")
    twin("DELETE", one, tokens=roots)
    before = rows()
    dead = set()
    for path in (SHARE, UPLOAD):  # one user owns both twins: restore the rows and let Seahub clean them too
        tables = "share_fileshare" if path == SHARE else "share_uploadlinkshare"
        db(f"CREATE TABLE kept AS SELECT * FROM {tables}")
        assert call("DELETE", path + "clean-invalid/", web=True)[:3] == (200, "hono", {"success": True})
        mine = rows()
        db(f"DELETE FROM {tables}; INSERT INTO {tables} SELECT * FROM kept; DROP TABLE kept")
        assert rows() != mine
        assert call("DELETE", path + "clean-invalid/", seahub=True)[:3] == (200, "seahub", {"success": True})
        assert rows() == mine
        dead |= {(r[0], r[4]) for r in before if r not in mine}
    assert {("share_fileshare", "/gone/"), ("share_fileshare", "/docs/lost.txt"), ("share_fileshare", "/x.txt"), ("share_uploadlinkshare", "/gone/")} <= dead, dead
    log.info("deleting and cleaning links match Seahub")

    # Two requests for one link make one link.
    for path, target in ((SHARE, "/pic.png"), (UPLOAD, "/docs")):
        table = "share_fileshare" if path == SHARE else "share_uploadlinkshare"
        with ThreadPoolExecutor(16) as pool:
            results = list(pool.map(lambda _: call("POST", path, fill(link(target), a)), range(16)))
        count = db(f"SELECT COUNT(*) FROM {table} WHERE repo_id='{a}' AND username='{owner.id}' AND path LIKE '{target}%' AND path NOT LIKE '/docs/_%'")
        assert count == "1", (count, results)
        good = [r for r in results if r[0] == 200]
        assert {r[2]["token"] for r in good} == {good[0][2]["token"]} and len(good) == (1 if path == SHARE else 16), results
        assert all(r[0] == 400 and r[1] == "seahub" for r in results if r not in good), results
    db(f"""DELETE FROM share_fileshare WHERE repo_id='{a}' AND path='/pic.png' AND username='{owner.id}';
        DELETE FROM share_uploadlinkshare WHERE repo_id='{a}' AND path='/docs/' AND username='{owner.id}'""")
    log.info("concurrent requests make one link")

    # A database error rolls the whole change back. Seahub, asked again, would delete the first link.
    doomed = [call("POST", MULTI, fill(link(p), a))[2]["token"] for p in ("/A.txt", "/noext")]
    db("""CREATE TRIGGER fail BEFORE DELETE ON share_fileshare FOR EACH ROW
        SET @fail = IF(OLD.path='/noext', (SELECT 1 UNION SELECT 2), 0)""")
    before = rows()
    failed = call("DELETE", SHARE, {"tokens": doomed})
    assert failed[0] == 500 and failed[2] == {"error_msg": "Internal Server Error"} and rows() == before, failed
    db("DROP TRIGGER fail")
    assert call("DELETE", SHARE, {"tokens": doomed})[:2] == (200, "hono")
    log.info("a failed change is final and leaves nothing behind")

    # Roles and accounts.
    kept = db(f"SELECT token FROM share_fileshare WHERE username='{writer.id}' AND repo_id='{a}' LIMIT 1")
    acts = [("POST", SHARE, fill(link("/docs/deep.txt"), a)), ("POST", UPLOAD, fill(link("/docs"), a)), ("GET", SHARE, None), ("GET", UPLOAD, None),
            ("DELETE", SHARE + kept + "/", None), ("DELETE", SHARE + "0" * 20 + "/", None), ("DELETE", SHARE, {"tokens": ["0" * 20]}),
            ("DELETE", SHARE + "clean-invalid/", None), ("PUT", SHARE + kept + "/", {"expire_days": 1}), ("PUT", FILE_LINK.replace("{}", a), {"p": "/docs/deep.txt"})]
    db(f"INSERT INTO ccnet_db.UserRole (email, role) VALUES ('{writer.id}', 'guest')")
    refused("guest role", acts, codes=(403,), who=writer)
    refused("guest role, session", acts, codes=(403,), who=writer, web=True)
    db("DELETE FROM ccnet_db.UserRole")
    same(SHARE, who=writer)
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{writer.id}'")
    more = [*acts, ("GET", OLD, None), ("GET", "/api2/shared-upload-links/", None), ("DELETE", OLD + "?t=" + kept, None)]
    refused("disabled account", more, codes=(401, 403), who=writer)
    refused("disabled account, session", more, codes=(401, 403), who=writer, web=True)
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{writer.id}'")
    same(SHARE, who=writer)
    db(f"DELETE FROM seafile_db.SharedRepo WHERE to_email='{writer.id}'")
    refused("revoked share", [acts[0], acts[1], acts[8], acts[9]], codes=(403,), who=writer)
    assert same(SHARE + kept + "/", who=writer)["token"] == kept  # still the creator's link
    twin("DELETE", one, tokens=[db(f"SELECT token FROM share_fileshare WHERE username='{writer.id}' AND repo_id='{r}' ORDER BY id LIMIT 1") for r in (a, b)], who=writer)
    log.info("roles and accounts match Seahub")

    # Policies: from the settings file after a restart, and from the web settings at once.
    configure("SHARE_LINK_EXPIRE_DAYS_MIN = 2", "SHARE_LINK_EXPIRE_DAYS_MAX = 10", "SHARE_LINK_EXPIRE_DAYS_DEFAULT = 6", "UPLOAD_LINK_EXPIRE_DAYS_MAX = 4",
              "UPLOAD_LINK_EXPIRE_DAYS_DEFAULT = 3", "SHARE_LINK_FORCE_USE_PASSWORD = True", "SHARE_LINK_PASSWORD_MIN_LENGTH = 6",
              "SHARE_LINK_PASSWORD_STRENGTH_LEVEL = 3", "SHARE_LINK_TOKEN_LENGTH = 30")
    good = "aB3456"
    for body in ({}, {"expire_days": 2}, {"expire_days": 10}, {"expiration_time": iso(days=3)}, {"expiration_time": iso(days=9)}):
        made = twin("POST", MULTI, link("/pic.png", password=good, **body))
        assert len(made[0]["token"]) == 30, made
    for body, status in (({}, 400), ({"password": "aB345"}, 400), ({"password": "ab3456"}, 400), ({"password": good, "expire_days": 1}, 400),
                         ({"password": good, "expire_days": 11}, 400), ({"password": good, "expiration_time": iso(days=1)}, 400),
                         ({"password": good, "expiration_time": iso(days=12)}, 400)):
        twin("POST", MULTI, link("/pic.png", **body), status, native=False, changed=False)
    twin("POST", MULTI + "batch/", link("/", number=1, auto_generate_password="false"), 400, native=False, changed=False)
    twin("POST", UPLOAD, link("/docs", password=good))
    twin("POST", UPLOAD, link("/日", password=good, expire_days=5), 400, native=False, changed=False)
    twin("PUT", FILE_LINK, {"p": "/A.txt"}, 201, changed=False)
    twin("PUT", FILE_LINK, {"p": "/docs/deep.txt"}, 201, changed=False)
    twin("PUT", FILE_LINK, {"p": "/docs/sub", "expire": 1}, 400, native=False, changed=False)
    configure()
    twin("POST", MULTI, link("/pic.png"))
    s.api("PUT", "/api/v2.1/admin/web-settings/", b"SHARE_LINK_FORCE_USE_PASSWORD=1", headers={"Content-Type": "application/x-www-form-urlencoded"})
    twin("POST", MULTI, link("/pic.png"), 400, native=False, changed=False)
    configure()
    twin("POST", MULTI, link("/pic.png"), 400, native=False, changed=False)
    twin("POST", MULTI, link("/pic.png", password=PASSWORD))
    s.api("PUT", "/api/v2.1/admin/web-settings/", b"SHARE_LINK_FORCE_USE_PASSWORD=0", headers={"Content-Type": "application/x-www-form-urlencoded"})
    configure("ENABLED_ROLE_PERMISSIONS = {'default': {'can_generate_share_link': False}}")
    twin("POST", MULTI, link("/pic.png"), 403, native=False, changed=False)
    twin("POST", UPLOAD, link("/日"))
    configure()
    modes = sh("docker", "exec", name, "sh", "-c", "stat -c '%a %n' /run/seafile-public/*.json; grep -c secret /run/seafile-public/settings.json || true").splitlines()
    assert modes == ["640 /run/seafile-public/files.json", "640 /run/seafile-public/public.json", "644 /run/seafile-public/settings.json", "640 /run/seafile-public/signin.json", "640 /run/seafile-public/web.json", "0"], modes
    log.info("link policies match Seahub")

    # A link to one folder must never be answered with the link of a similar name.
    for folder in ("Case", "case"):
        for repo in (a, b):
            s.api("POST", f"/api2/repos/{repo}/dir/?p=/{folder}", b"operation=mkdir")
        for kind in (SHARE, UPLOAD):
            assert all(made["path"] == f"/{folder}/" for made in twin("POST", kind, link("/" + folder)))

    # Gunicorn stopped.
    stop()

    def alone(method, path, body=None, **options):
        result = call(method, path, body, **options)
        assert result[1] == "hono" and result[0] in (200, 201), (path, result)
        return result[2]
    db(f"DELETE FROM share_fileshare WHERE repo_id='{a}' AND path='/pic.png'")
    for web in (False, True):
        token = alone("POST", SHARE, fill(link("/pic.png", password=PASSWORD), a), web=web)["token"]
        assert alone("GET", f"{SHARE}?repo_id={a}&path=/pic.png", web=web)[0]["token"] == token
        assert alone("PUT", f"{SHARE}{token}/", {"expire_days": 2}, web=web)["expire_date"]
        assert alone("GET", f"{SHARE}{token}/", web=web)["password"] == PASSWORD
        extra = alone("POST", MULTI, fill(link("/pic.png"), a), web=web)["token"]
        alone("DELETE", f"{SHARE}{extra}/", web=web)
        up = alone("POST", UPLOAD, fill(link("/docs/sub"), a), web=web)["token"]
        alone("PUT", f"{UPLOAD}{up}/", {"expire_days": 2}, web=web)
        alone("DELETE", UPLOAD, {"tokens": [up]}, web=web)
        for path in (SHARE, UPLOAD, f"/api/v2.1/repos/{a}/share-links/", f"/api/v2.1/repos/{a}/upload-links/"):
            alone("GET", path, web=web)
        before = rows()
        for method, path, body, options in (("GET", SHARE + token + "/", None, {"who": stranger}), ("DELETE", SHARE + token + "/", None, {"who": reader}),
                                            ("POST", SHARE, fill(link("/docs"), a), {"who": stranger}), ("DELETE", SHARE, {"tokens": [token]}, {"who": stranger}),
                                            ("DELETE", SHARE + token + "/", None, {"headers": {"X-CSRFToken": None} if web else {"Authorization": "Token " + "a" * 40}})):
            result = call(method, path, body, web=web, **options)
            assert result[:2] == (502, "seahub"), (path, result)
        assert rows() == before
        alone("DELETE", f"/api/v2.1/repos/{a}/share-links/{token}/", web=web)
        for path in (SHARE, UPLOAD):
            alone("DELETE", path + "clean-invalid/", web=web)
    alone("PUT", FILE_LINK.replace("{}", a), {"p": "/docs/sub"})
    alone("GET", OLD)
    alone("GET", "/api2/shared-upload-links/")
    assert sh("docker", "exec", name, "sh", "-c", "pgrep -f seahub[.]wsgi || echo stopped", check=False) == "stopped"
    # No password or token of a link in the logs.
    logs = sh("docker", "logs", name, check=False) + sh("docker", "exec", name, "sh", "-c", "cat /shared/seafile/logs/*.log", check=False)
    assert PASSWORD not in logs
    log.info("Gunicorn stopped: links passed; all checks passed")
except Exception:
    log.error("\n".join(line for line in s.logs().splitlines() if "native" in line or "link" in line or "Error" in line)[-2000:])
    raise
finally:
    teardown(run)
