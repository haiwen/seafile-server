"""Compare anonymous share and upload link visits in Hono with Seahub.

Every visit runs once through Hono and once through Seahub on the same link. Status, headers, body,
view counter and audit rows must match. Denied visits must be answered by Seahub and count the same.
Finally Gunicorn is stopped and plain links must still work, down to the file bytes.

  python3 tests/docker/check_public_links.py IMAGE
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

from native_server import Server, png as make_png, sh, teardown, wait_until  # noqa: E402
from check_fixes import multipart  # noqa: E402

log = logging.getLogger("check_public_links")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148"
AXIOS = "application/json, text/plain, */*"
q = urllib.parse.quote


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


opener = urllib.request.build_opener(NoRedirect)


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb --default-character-set=utf8mb4 -uroot -p"$MYSQL_ROOT_PASSWORD" -NB seahub_db -e "$1"',
              "sh", statement)


def shell(command, check=True):
    return sh("docker", "exec", name, "sh", "-c", command, check=check)


def visit(path, seahub=False, **headers):
    """Return (status, backend, headers, body). Hono only answers English-only visitors."""
    headers = {k.replace("_", "-"): v for k, v in headers.items()}
    headers.setdefault("User-Agent", "visitor/1.0")
    headers["Accept-Language"] = "xx, en;q=0.5" if seahub else headers.get("Accept-Language", "en-US,en;q=0.9")
    try:
        response = opener.open(urllib.request.Request(s.url + path, headers=headers), timeout=60)
    except urllib.error.HTTPError as err:
        response = err
    body = response.read()
    head = [(k.title(), v) for k, v in response.headers.items() if k.title() not in ("Date", "X-Seafile-Backend")]
    return response.status, response.headers.get("X-Seafile-Backend", "seahub"), head, body


def norm(result):
    """Hide what differs between two visits by design: random tokens and the cookie clock."""
    status, _, head, body = result
    text = body.decode()
    text = re.sub(r'"[A-Za-z0-9]{64}"', "CSRF", text)
    lines = sorted(f"{k}: {v}" for k, v in head if k != "Content-Length")
    out = json.dumps([status, lines]) + "\n"
    if any("application/json" in line for line in lines):
        text = json.dumps(json.loads(text), sort_keys=True)
    out += text
    out = re.sub(r"sfcsrftoken=[A-Za-z0-9]{32}; expires=[^;]+", "sfcsrftoken=X", out)
    out = re.sub(r"/files/[0-9a-f]{8}(-|\\u002D)[0-9a-f]{4}(-|\\u002D)[0-9a-f\\uD-]*/", "/files/TOKEN/", out)
    return re.sub(r"/upload-api/[0-9a-f-]{36}", "/upload-api/TOKEN", out)


def counts():
    rows = db("SELECT token, view_cnt FROM share_fileshare UNION ALL SELECT token, view_cnt FROM share_uploadlinkshare")
    return dict(row.split("\t") for row in rows.splitlines())


def counted(before):
    return {token: int(n) - int(before[token]) for token, n in counts().items() if n != before.get(token, n)}


pairs = []  # (path, agent of the Hono visit, agent of the Seahub visit)


def compare(path, backend, status=None, **headers):
    agents = [f"{headers.get('User_Agent', 'visitor')}/{len(pairs)}{side}" for side in "hs"]
    pairs.append((path, *agents))
    before = counts()
    ref = visit(path, seahub=True, **{**headers, "User_Agent": agents[1]})
    want, before = counted(before), counts()
    got = visit(path, **{**headers, "User_Agent": agents[0]})
    seen = counted(before)
    assert got[1] == backend and ref[1] == "seahub", (path, got[:2], ref[:2])
    a, b = norm(got), norm(ref)
    if a != b:
        at = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        raise AssertionError((path, "hono", a[max(0, at - 200):at + 200], "seahub", b[max(0, at - 200):at + 200]))
    assert seen == want, (path, seen, want)
    assert status is None or got[0] == status, (path, got[0])
    log.info("%s %s -> %s counts=%s", "parity  " if backend == "hono" else "fallback", path, got[0], list(want.values()))
    return got, want


def compare_audit():
    """Audit rows arrive late; the user agent tells which visit wrote them."""
    size = lambda: db("SELECT COUNT(*) FROM FileAudit")  # noqa: E731
    last = None
    while last != (last := size()):
        time.sleep(5)
    rows = {}
    for row in db("SELECT device, etype, user, ip, org_id, repo_id, file_path FROM FileAudit ORDER BY eid").split("\n"):
        device, rest = row.split("\t", 1)
        rows.setdefault(device, []).append(rest)
    for path, hono, seahub in pairs:
        assert rows.get(hono) == rows.get(seahub), (path, rows.get(hono), rows.get(seahub))
    log.info("audit rows match: %d visits, %d with an event", len(pairs), sum(hono in rows for _, hono, _ in pairs))
    return rows


def parity(path, status=200, **headers):
    return compare(path, "hono", status, **headers)


def falls_back(path, status=None, **headers):
    return compare(path, "seahub", status, **headers)


def link(repo, path, kind="share", token=None, **extra):
    form = {"repo_id": repo, "path": path, **extra}
    request = urllib.request.Request(s.url + f"/api/v2.1/{kind}-links/", urllib.parse.urlencode(form).encode(),
                                     headers={"Authorization": "Token " + (token or s.token)})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read())["token"]


def library(title, token=None):
    request = urllib.request.Request(s.url + "/api2/repos/", urllib.parse.urlencode({"name": title}).encode(),
                                     headers={"Authorization": "Token " + (token or s.token)})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read())["repo_id"]


def put(url, files, parent="/", **fields):
    body, ctype = multipart({"parent_dir": parent, **fields}, files)
    with urllib.request.urlopen(urllib.request.Request(url + "?ret-json=1", data=body,
                                                       headers={"Content-Type": ctype}), timeout=60) as response:
        return json.loads(response.read())


def upload(repo, files, parent="/"):
    return put(s.api("GET", f"/api2/repos/{repo}/upload-link/?p={q(parent)}"), files, parent)


def mkdir(repo, path):
    s.api("POST", f"/api2/repos/{repo}/dir/?p={q(path)}", b"operation=mkdir", raw=True)


def user(email):
    form = urllib.parse.urlencode({"password": s.password, "email": email}).encode()
    s.api("PUT", f"/api2/accounts/{email}/", form, raw=True, headers={"Content-Type": "application/x-www-form-urlencoded"})
    token = s.api("POST", "/api2/auth-token/", urllib.parse.urlencode(
        {"username": email, "password": s.password}).encode(), auth=False)["token"]
    return token, db(f"SELECT user FROM profile_profile WHERE contact_email='{email}'")


def restart_seahub(setting):
    shell(f"echo '{setting}' >> /opt/seafile/conf/seahub_settings.py; /opt/seafile/seafile-server-latest/seahub.sh restart",
          check=False)
    wait_until("Seahub restarted", lambda: visit("/accounts/login/", seahub=True)[0] == 200, timeout=90)


logging.basicConfig(level=logging.INFO, format="%(message)s")
try:
    s.start()
    shell("printf '\\n[AUDIT]\\nenabled = true\\n' >> /opt/seafile/conf/seafevents.conf; pkill -f '[s]eafevents.main'")
    wait_until("audit log enabled", lambda: shell("pgrep -f '[s]eafevents.main'") and (time.sleep(5) or True), timeout=60)

    # Names that would break out of HTML, a script string or the placeholder pass.
    nasty = ["<script>alert('x')<&.png", 'say "hi" & bye.pdf', "line\u2028sep\u2029.mp4", "{{j_token}}$&{{csrf}}.mp3",
             "back\\slash.png", "50%25 #1?.bin", "odd.a\\b", "café ü.PNG", "noext", ".hidden", "a.tar.gz"]
    repo = library("Li<b>'& {{h_token}}")
    for folder in ("/shared", "/shared/sub <i>&'", "/shared/sub <i>&'/deep", "/shared/empty", "/private"):
        mkdir(repo, folder)
    # The web app refuses quotes and backslashes in names, sync clients and uploads do not.
    upload(repo, [(n.replace("\\", "\\\\").replace('"', '\\"'), b"data " + n.encode()) for n in nasty], "/shared")
    upload(repo, [("b.PNG", b"b"), ("a.png", b"aa"), ("C.jpg", b"ccc"), ("clip.webm", b"v" * 5000), ("t.svg", b"<svg/>")],
           "/shared/sub <i>&'")
    upload(repo, [("root.pdf", b"%PDF root"), ("root.png", make_png(300, 53)), ("root.txt", b"text"), ("root.md", b"# md"),
                  ("root.docx", b"docx"), ("root.sdoc", b"{}")])
    upload(repo, [("secret.txt", b"secret")], "/private")
    names = {d["name"] for d in s.api("GET", f"/api2/repos/{repo}/dir/?p=/shared")}
    assert set(nasty) <= names, sorted(names)
    # A newline cannot be uploaded, but a display name can hold one.
    nick = "</script><script>alert(1)</script>\\'\"\\n\u2028&{{j_token}}"
    owner = db(f"SELECT owner_id FROM seafile_db.RepoOwner WHERE repo_id='{repo}'")
    db(f"INSERT INTO profile_profile (user, nickname, intro, lang_code, list_in_address_book) VALUES ('{owner}', '{nick}', '', 'en', 0) "
       f"ON DUPLICATE KEY UPDATE nickname=VALUES(nickname)")
    sh("docker", "exec", s.name + "-redis", "redis-cli", "FLUSHALL")

    shared = link(repo, "/shared/")
    root = link(repo, "/")
    # One link per folder and user is allowed, so the variants are copies of a real row.

    def variant(token, **columns):
        new = uuid.uuid4().hex[:20]
        fields = ["username", "repo_id", "path", "ctime", "view_cnt", "password", "expire_date"]
        table = "share_uploadlinkshare"
        if db(f"SELECT COUNT(*) FROM share_fileshare WHERE token='{token}'") == "1":
            table = "share_fileshare"
            fields += ["s_type", "permission", "user_scope", "authed_details"]
        values = [columns.get(f, f) for f in fields]
        db(f"INSERT INTO {table} (token, {', '.join(fields)}) SELECT '{new}', {', '.join(values)} FROM {table} WHERE token='{token}'")
        return new

    # Folder pages.
    page = parity(f"/d/{shared}/")[0][3].decode()
    assert "</script><script>alert" not in page and "sharedBy: '\\u003C/script" in page, "nickname not escaped"
    assert parity(f"/d/{shared}/?p=/")[1] == {shared: 1}
    inner = q("/sub <i>&'")
    assert parity(f"/d/{shared}/?p={inner}")[1] == {}
    parity(f"/d/{shared}/?p={inner}/deep/&mode=grid")
    parity(f"/d/{shared}/?mode=other", User_Agent=PHONE)
    parity(f"/d/{root}/")
    parity(f"/d/{root}/?p=/shared")
    only, both = variant(shared, permission="'view_only'"), variant(shared, permission="'view_download_upload'")
    assert "canDownload: false" in parity(f"/d/{only}/")[0][3].decode()
    assert "canUpload: true" in parity(f"/d/{both}/")[0][3].decode()
    jar = "sfcsrftoken=" + "a1B2" * 8
    got = parity(f"/d/{shared}/", Cookie=jar + "; other=1")[0]
    assert visit(f"/d/{shared}/", Cookie=jar + "; django_language=en")[1] == "hono"
    assert any(k == "Set-Cookie" and v.startswith(jar) for k, v in got[2]), got[2]
    fresh = [next(v for k, v in visit(f"/d/{shared}/")[2] if k == "Set-Cookie")[12:44] for _ in range(2)]
    assert fresh[0] != fresh[1], "CSRF cookie reused between visitors"
    log.info("folder pages match")

    # The JSON calls of that page.
    dirents = f"/api/v2.1/share-links/{shared}/dirents/"
    for query in ("", "?thumbnail_size=256&path=%2F", f"?path={inner}&thumbnail_size=512", f"?path={inner}/", "?path=empty",
                  f"?path={q(chr(115) + 'ub <i>&' + chr(39))}"):
        parity(dirents + query, Accept=AXIOS)
    parity(dirents, Cookie=jar)
    parity(f"/api/v2.1/share-links/{root}/dirents/?path=/")
    parity(f"/api/v2.1/share-links/{shared}/repo-tags/", Accept=AXIOS)
    listing = json.loads(visit(dirents)[3])["dirent_list"]
    # Rendered thumbnails are files named after the object id.
    image = next(d["file_name"] for d in listing if d.get("file_name", "").startswith("<script>"))
    oid = next(d["id"] for d in s.api("GET", f"/api2/repos/{repo}/dir/?p=/shared") if d["name"] == image)
    shell(f"d=$(readlink -f /opt/seafile/seafile-server-latest/seahub/seahub/../../../seahub-data/thumbnail); mkdir -p $d/256; touch $d/256/{oid}")
    assert b"encoded_thumbnail_src" in parity(dirents)[0][3], "thumbnail missing"
    tag = s.api("POST", f"/api/v2.1/repos/{repo}/repo-tags/", b"name=Red&color=%23ff0000",
                headers={"Content-Type": "application/x-www-form-urlencoded"})["repo_tag"]["repo_tag_id"]
    parity(f"/api/v2.1/share-links/{shared}/repo-tags/")
    s.api("POST", f"/api/v2.1/repos/{repo}/file-tags/", urllib.parse.urlencode(
        {"file_path": "/shared/noext", "repo_tag_id": tag}).encode(), headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert b"file_tags" in parity(dirents)[0][3], "tag missing"
    falls_back(f"/api/v2.1/share-links/{shared}/repo-tags/", 200)
    log.info("folder listings match")

    # Files in a shared folder: pages, downloads and raw redirects.
    files = f"/d/{shared}/files/?p="
    for title in sorted(nasty):
        (falls_back if title == "odd.a\\b" else parity)(files + q("/" + title), 200)
        parity(files + q("/" + title) + "&dl=1", 302)
        parity(files + q("/" + title) + "&raw=1", 302)
    for title in ("a.png", "b.PNG", "C.jpg", "clip.webm", "t.svg"):
        parity(files + inner + "/" + title)
    parity(files + "noext", 200)
    parity(f"/d/{root}/files/?p=/root.png")
    parity(f"/d/{root}/files/?p=/root.txt&dl=1", 302)
    parity(f"/d/{root}/files/?p=/root.docx&dl=1", 302)
    location = next(v for k, v in visit(files + "/noext&dl=1")[2] if k == "Location")
    assert urllib.request.urlopen(location, timeout=30).read() == b"data noext"
    single = {n: link(repo, "/" + n) for n in ("root.pdf", "root.png", "root.txt", "root.md", "root.docx", "root.sdoc")}
    odd = link(repo, "/shared/" + image)
    before = counts()
    image_url = f"/thumbnail/{root}/256/root.png"
    rendered = visit(image_url, seahub=True)[3]
    assert rendered.startswith(b"\xff\xd8")
    for url in (image_url, f"/thumbnail/{single['root.png']}/256/ignored.png"):
        got, ref = visit(url), visit(url, seahub=True)
        assert got[:2] == (200, "hono") and got[3] == ref[3] == rendered, got[:2]
        for key in ("Content-Type", "Last-Modified", "Cache-Control", "Vary"):
            assert dict(got[2]).get(key) == dict(ref[2]).get(key), (key, got[2], ref[2])
        assert visit(url, If_Modified_Since=dict(got[2])["Last-Modified"])[:2] == (304, "hono")
    assert not counted(before)
    assert visit(f"/thumbnail/{shared}/256/root.png")[3] != rendered
    for token in (single["root.pdf"], single["root.png"], odd):
        for suffix in ("", "?dl=1", "?raw=1", "?dl=0"):
            parity(f"/f/{token}/{suffix}", 302 if suffix in ("?dl=1", "?raw=1") else 200)
        hidden = variant(token, permission="'view_only'")
        parity(f"/f/{hidden}/")
        falls_back(f"/f/{hidden}/?dl=1", 404)
        falls_back(f"/f/{hidden}/?raw=1", 404)
    for title in ("root.txt", "root.md", "root.docx"):
        parity(f"/f/{single[title]}/?dl=1", 302)
        parity(f"/f/{single[title]}/?raw=1", 302)
        for path in (f"/f/{single[title]}/", f"/d/{root}/files/?p=/{title}"):
            parity(path, 200)
    restricted_doc = variant(single["root.docx"], permission="'view_only'")
    parity(f"/f/{restricted_doc}/")
    log.info("file pages and redirects match")

    # An oversized image and an unknown type of a view-only link hide every address.
    upload(repo, [("big.png", b"0" * (31 << 20))], "/shared")
    big = link(repo, "/shared/big.png")
    for token in (big, variant(big, permission="'view_only'")):
        assert b"surpasses" in parity(f"/f/{token}/")[0][3]
    for token in (shared, only):
        parity(f"/d/{token}/files/?p=/big.png")
        parity(f"/d/{token}/files/?p=/noext")
    for suffix in ("&dl=1", "&raw=1"):
        falls_back(f"/d/{only}/files/?p=/noext{suffix}", 404)
    s.api("DELETE", f"/api2/repos/{repo}/file/?p=/shared/big.png", raw=True)

    # The file server's own check of /f/{token}/, once with Hono and once with Seahub.
    for token in (single["root.pdf"], odd):
        pairs.append((token, f"file/{token}h", f"file/{token}s"))
        for agent, cookie in ((pairs[-1][1], jar), (pairs[-1][2], "sessionid=" + "a" * 32)):
            request = urllib.request.Request(s.url + f"/seafhttp/f/{token}/", headers={"Cookie": cookie, "User-Agent": agent})
            assert urllib.request.urlopen(request, timeout=30).read()
    # A view-only file is served only to the viewers that need this address.
    for title, status in (("root.pdf", 200), ("root.png", 403), ("root.docx", 403), ("root.txt", 403)):
        token = variant(single[title], permission="'view_only'")
        for cookie in (jar, "sessionid=" + "a" * 32):
            for suffix in ("", "?op=view"):
                try:
                    got = urllib.request.urlopen(urllib.request.Request(
                        s.url + f"/seafhttp/f/{token}/{suffix}", headers={"Cookie": cookie}), timeout=30).status
                except urllib.error.HTTPError as err:
                    got = err.code
                assert got == status, (title, cookie, suffix, got)
    events = compare_audit()
    assert len(events[pairs[-1][1]]) == 1, events[pairs[-1][1]]
    log.info("file server link check matches: %s", events[pairs[-1][1]])

    # Upload links.
    drop = link(repo, "/shared/empty/", kind="upload")
    drop_root = link(repo, "/", kind="upload")
    for token in (drop, drop_root):
        assert parity(f"/u/d/{token}/")[1] == {token: 1}
        address = json.loads(parity(f"/api/v2.1/upload-links/{token}/upload/", Accept=AXIOS)[0][3])["upload_link"]
    address = json.loads(visit(f"/api/v2.1/upload-links/{drop}/upload/")[3])["upload_link"]
    assert put(address, [("dropped.txt", b"dropped")], "/shared/empty/")[0]["name"] == "dropped.txt"
    try:
        put(address, [("escape.txt", b"x")], "/private/")
        raise AssertionError("an upload link reached another folder")
    except urllib.error.HTTPError as err:
        log.info("upload outside the folder refused with %s", err.code)
    parity(f"/api/v2.1/share-links/{both}/upload/?path=/empty")
    parity(f"/api/v2.1/share-links/{both}/upload/")
    falls_back(f"/api/v2.1/share-links/{shared}/upload/?path=/", 403)
    log.info("upload links match")

    # Everything that is not a plain link, and every visitor who may be someone.
    past, future = "'2020-01-01 00:00:00'", "'2090-01-01 00:00:00'"
    parity(f"/d/{variant(shared, expire_date=future)}/")
    pages = (("/d/{}/", shared), ("/d/{}/files/?p=/noext&dl=1", shared), ("/f/{}/?dl=1", single["root.png"]),
             ("/f/{}/", single["root.png"]), ("/u/d/{}/", drop), ("/api/v2.1/share-links/{}/dirents/", shared),
             ("/api/v2.1/upload-links/{}/upload/", drop))
    for path, token in pages:
        falls_back(path.format(variant(token, expire_date=past)))
        falls_back(path.format(variant(token, password="'pbkdf2$x'")))
        if token != drop:
            # Pages send an anonymous visitor to the login page.
            (falls_back if path.startswith("/api/") else parity)(path.format(variant(token, user_scope="'specific_users'")), 403 if path.startswith("/api/") else 302)
            falls_back(path.format(variant(token, user_scope="'specific_emails'", authed_details="'{}'")))
            falls_back(path.format(variant(token, permission="'edit_download'")))
        falls_back(path.format("0123456789abcdef0123"))
        falls_back(path.format(token), Cookie="sessionid=" + "a" * 32)
        assert visit(path.format(token), Cookie="django_language=de")[1] == "seahub"
    falls_back(f"/d/{single['root.png']}/")
    for path in ("/../private/secret.txt", "/%2e%2e/private/secret.txt", "/sub/../../private/secret.txt", "/..%2fprivate%2fsecret.txt",
                 "/./noext", "//noext/../noext", "/missing", "/empty", "/%00", "%2Fsub%2F..%2Fnoext", "..", ""):
        got = falls_back(files + path)[0]
        assert b"secret" not in got[3].replace(b"/private/secret.txt", b"").replace(b"secret.txt", b""), path
        falls_back(files + path + "&dl=1")
    for path in ("/..", "/../private", "/%2e%2e%2fprivate", "/sub/../..", "/empty/."):
        falls_back(f"/d/{shared}/?p={path}")
        got = falls_back(f"{dirents}?path={path}")[0]
        assert b"secret.txt" not in got[3], path
        falls_back(f"/api/v2.1/share-links/{both}/upload/?path={path}")
    falls_back(f"/d/{shared}/?p=/a&p=/empty")
    falls_back(f"{dirents}?thumbnail_size=x", 400)
    assert visit(f"/d/{shared}/", Authorization="Token " + s.token)[1] == "seahub"
    assert visit(f"/d/{shared}/", Accept_Language="de")[1] == "seahub"
    assert visit(f"/link/{single['root.png']}")[1] == "seahub", "the internal check is public"
    assert visit(f"//link/{single['root.png']}")[1] == "seahub", "the internal check is public"
    assert visit(f"/d/{shared}/../../link/{single['root.png']}")[1] == "seahub", "the internal check is public"
    log.info("protected links and odd paths answered by Seahub")

    # Losing access: every change applies to the next visit.
    member, uid = user("member@example.invalid")
    share = s.api("PUT", f"/api2/repos/{repo}/dir/shared_items/?p=/", urllib.parse.urlencode(
        {"share_type": "user", "username": uid, "permission": "rw"}).encode(), headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert len(share["success"]) == 1, share
    theirs, their_drop = link(repo, "/shared/", token=member), link(repo, "/shared/empty/", kind="upload", token=member)
    their_file = link(repo, "/root.png", token=member)
    visits = (f"/d/{theirs}/", f"/d/{theirs}/files/?p=/noext&dl=1", f"/f/{their_file}/", f"/f/{their_file}/?dl=1", f"/u/d/{their_drop}/",
              f"/api/v2.1/share-links/{theirs}/dirents/", f"/api/v2.1/upload-links/{their_drop}/upload/")

    def everywhere(check):
        for path in visits:
            check(path, None)

    everywhere(parity)
    for off, on in ((f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{uid}'", f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{uid}'"),
                    (f"UPDATE seafile_db.SharedRepo SET permission='r' WHERE repo_id='{repo}' AND to_email='{uid}'", None),
                    (f"DELETE FROM seafile_db.SharedRepo WHERE repo_id='{repo}' AND to_email='{uid}'", None)):
        db(off)
        if "permission='r'" in off:  # Reading still works, uploading does not.
            falls_back(f"/u/d/{their_drop}/")
            falls_back(f"/api/v2.1/upload-links/{their_drop}/upload/", 403)
            parity(f"/d/{theirs}/")
        else:
            everywhere(falls_back)
        if on:
            db(on)
            everywhere(parity)
    log.info("inactive, read-only and unshared owners answered by Seahub")

    # Libraries: encrypted and virtual ones stay in Seahub, deleted folders and libraries stop at once.
    virtual = s.api("GET", f"/api2/repos/{repo}/dir/sub_repo/?p=/shared&name=shared")["sub_repo_id"]
    odd_repo = variant(shared, repo_id=f"'{virtual}'", path="'/'")
    falls_back(f"/d/{odd_repo}/", 200)
    falls_back(f"/api/v2.1/share-links/{odd_repo}/dirents/", 200)
    locked = s.api("POST", "/api2/repos/", b"name=locked&passwd=" + s.password.encode())["repo_id"]
    falls_back(f"/d/{variant(root, repo_id=chr(39) + locked + chr(39))}/", 200)
    other = library("gone")
    upload(other, [("x.png", b"x")])
    mkdir(other, "/f")
    gone = [f"/d/{link(other, '/f/')}/", f"/f/{link(other, '/x.png')}/", f"/u/d/{link(other, '/f/', kind='upload')}/", f"/d/{link(other, '/')}/"]
    for path in gone:
        parity(path)
    s.api("DELETE", f"/api2/repos/{other}/dir/?p=/f", raw=True)
    falls_back(gone[0])
    s.api("DELETE", f"/api2/repos/{other}/", raw=True)
    for path in gone:
        assert falls_back(path)[0][1] == "seahub"

    # A deleted link, a full quota, a new logo and a changed web setting.
    late = variant(shared)
    parity(f"/d/{late}/")
    db(f"DELETE FROM share_fileshare WHERE token='{late}'")
    falls_back(f"/d/{late}/")
    db(f"INSERT INTO seafile_db.UserQuota (user, quota) VALUES ('{owner}', 1)")
    assert b"noQuota: true" in falls_back(f"/d/{shared}/")[0][3]
    db(f"DELETE FROM seafile_db.UserQuota WHERE user='{owner}'")
    shell("mkdir -p /opt/seafile/seafile-server-latest/seahub/media/custom && touch /opt/seafile/seafile-server-latest/seahub/media/custom/mylogo.png")
    assert b"custom/mylogo.png" in falls_back(f"/d/{shared}/")[0][3]
    shell("rm /opt/seafile/seafile-server-latest/seahub/media/custom/mylogo.png")
    parity(f"/d/{shared}/")

    # Anonymous throttling: 60 upload addresses a minute, shared by all visitors behind one address.
    ident = {"X_Forwarded_For": "203.0.113.9"}
    results = [visit(f"/api/v2.1/upload-links/{drop}/upload/", **ident) for _ in range(61)]
    assert [r[0] for r in results] == [200] * 60 + [429] and results[-1][1] == "hono", [r[:2] for r in results][-3:]
    assert b"Request was throttled. Expected available in" in results[-1][3]
    log.info("throttled like Seahub: %s", results[-1][3])

    # Once the counter may have moved, a failure is an error and not a second visit in Seahub.
    db("CREATE TRIGGER broken BEFORE UPDATE ON share_fileshare FOR EACH ROW SIGNAL SQLSTATE '45000'")
    for path in (f"/d/{shared}/", f"/f/{single['root.png']}/?dl=1"):
        got = visit(path, User_Agent="broken")
        assert (got[0], got[3]) == (500, b"Internal Server Error"), got
    db("DROP TRIGGER broken")
    assert "broken" not in compare_audit()

    # Gunicorn stopped: a plain link must not need Django at all.
    shell('kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    stopped = "pgrep -f seahub[.]wsgi >/dev/null || echo stopped"
    wait_until("Gunicorn stopped", lambda: shell(stopped, check=False) == "stopped", timeout=25, interval=1)
    assert visit(image_url)[1::2] == ("hono", rendered)
    assert visit(f"/f/{restricted_doc}/")[:2] == (200, "hono")
    pdf, png = single["root.pdf"], single["root.png"]
    before = counts()
    for path, status in ((f"/d/{root}/", 200), (f"/api/v2.1/share-links/{root}/dirents/", 200), (f"/d/{shared}/", 200),
                         (dirents, 200), (files + "/noext", 200), (files + "/noext&dl=1", 302), (files + "/noext&raw=1", 302),
                         (f"/f/{pdf}/", 200), (f"/f/{png}/", 200), (f"/f/{pdf}/?dl=1", 302), (f"/f/{png}/?raw=1", 302),
                         (f"/u/d/{drop}/", 200), (f"/api/v2.1/upload-links/{drop}/upload/", 200)):
        got = visit(path)
        assert got[:2] == (status, "hono"), (path, got[:2])
        if status == 302:
            location = next(v for k, v in got[2] if k == "Location")
            want = b"data noext" if "noext" in path else b"%PDF root" if pdf in path else make_png(300, 53)
            assert urllib.request.urlopen(location, timeout=30).read() == want, (path, location)
    seen = counted(before)
    assert seen == {root: 1, shared: 1, pdf: 2, png: 2, drop: 1}, seen
    address = json.loads(visit(f"/api/v2.1/share-links/{both}/upload/?path=/empty")[3])["upload_link"]
    assert put(address, [("offline.txt", b"offline")], "/shared/empty/")[0]["name"] == "offline.txt"
    assert visit(f"/d/{variant(shared, expire_date=past)}/")[0] == 502, "an expired link was served"
    assert shell(stopped, check=False) == "stopped"
    log.info("Gunicorn stopped: pages, listings, downloads and uploads answered without Django")

    # A site that requires login never reaches Hono.
    restart_seahub("SHARE_LINK_LOGIN_REQUIRED = True")
    falls_back(f"/d/{shared}/", 302)
    falls_back(dirents, 403)
    log.info("all public link checks passed")
except Exception:
    log.error("\n".join(line for line in s.logs().splitlines() if "public" in line or "Error" in line)[-3000:])
    raise
finally:
    teardown(run)
