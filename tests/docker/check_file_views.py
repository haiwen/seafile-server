"""Compare opening, downloading and zipping files in the web app with Seahub.

Twin libraries with the same files: each request runs through Hono on one and through Seahub
on the other. Status, headers, body, database rows and the published audit and traffic events
must match. Denied requests must be answered by Seahub and leave the same state. Finally
Gunicorn is stopped and every native request must still work, down to the file bytes.

  python3 tests/docker/check_file_views.py IMAGE

Requests with "Accept-Language: xx, en;q=0.5" are the reference: Hono only answers
English-only headers, and Django still renders English.
"""

import base64
import http.cookiejar
import io
import json
import logging
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor

from native_server import Server, png, sh, teardown, wait_until  # noqa: E402
from check_fixes import multipart  # noqa: E402

log = logging.getLogger("check_file_views")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"
PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148"
WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
q = urllib.parse.quote
FORM = {"Content-Type": "application/x-www-form-urlencoded"}

# Reads what seaf-server published since the last call, in place of the stopped seafevents.
POPPER = """
import json, os, sys
top = "/opt/seafile/seafile-server-latest"
sys.path[:0] = [top + "/seafile/lib/python3/site-packages", top + "/seahub/thirdpart"]
os.environ.setdefault("SEAFILE_CENTRAL_CONF_DIR", "/opt/seafile/conf")
os.environ.setdefault("SEAFILE_DATA_DIR", "/opt/seafile/seafile-data")
os.environ.setdefault("SEAFILE_CONF_DIR", "/opt/seafile/seafile-data")
os.environ.setdefault("SEAFILE_RPC_PIPE_PATH", top + "/runtime")
from seaserv import seafile_api
for line in sys.stdin:
    out = []
    for channel in ("seahub.audit", "seaf_server.stats"):
        while (event := seafile_api.pop_event(channel)):
            out.append([channel, json.loads(event["content"] if isinstance(event, dict) else event.content)])
    sys.stdout.write(json.dumps(out) + "\\n")
    sys.stdout.flush()
"""


IMAGES = """
import base64, io, json
from PIL import Image, ImageCms
from pillow_heif import register_heif_opener
register_heif_opener()
out = {}
def add(name, image, kind, **options):
    f = io.BytesIO()
    image.save(f, kind, **options)
    out[name] = base64.b64encode(f.getvalue()).decode()
bands = [Image.effect_noise((640, 400), 60), Image.linear_gradient("L").resize((640, 400)), Image.radial_gradient("L").resize((640, 400))]
rgb = Image.merge("RGB", bands)
rgba = rgb.copy(); rgba.putalpha(bands[1])
icc = ImageCms.ImageCmsProfile(ImageCms.createProfile("sRGB")).tobytes()
add("alpha.png", rgba, "PNG", icc_profile=icc)
add("palette.png", rgb.quantize(64), "PNG", transparency=3)
add("gray.png", bands[0], "PNG")
add("bits.png", bands[0].convert("1"), "PNG")
add("la.png", rgba.convert("LA"), "PNG")
add("deep.tif", bands[1].convert("I;16"), "TIFF")
add("small.png", rgb.resize((20, 10)), "PNG")
add("photo.jpg", rgb.resize((4000, 3000)), "JPEG", quality=90, icc_profile=icc)
add("cmyk.jpeg", rgb.convert("CMYK"), "JPEG")
for n in range(1, 9):
    exif = Image.Exif(); exif[0x0112] = n
    add(f"turn{n}.jpg", rgb, "JPEG", exif=exif)
add("moving.gif", rgb.quantize(32), "GIF", save_all=True, append_images=[bands[1].convert("P")], duration=50, loop=0)
add("plain.bmp", rgb, "BMP")
add("icon.ico", rgba, "ICO")
add("scan.tiff", rgb, "TIFF", compression="tiff_lzw")
add("web.webp", rgba, "WEBP")
add("wrong.PNG", rgb, "JPEG")
add("huge.png", Image.new("L", (9000, 9000)), "PNG")
add("real.heic", rgb, "HEIF")
out["heic.jpg"] = out["real.heic"]
print(json.dumps(out))
"""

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


def login(email):
    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    browser.open(s.url + "/accounts/login/").read()
    csrf = next(c.value for c in jar if c.name == "sfcsrftoken")
    form = urllib.parse.urlencode({"csrfmiddlewaretoken": csrf, "login": email, "password": s.password, "next": "/"}).encode()
    browser.open(urllib.request.Request(s.url + "/accounts/login/", form, headers={"Referer": s.url + "/accounts/login/"})).read()
    cookies = {c.name: c.value for c in jar}
    assert "sessionid" in cookies, "login failed"
    return f"sessionid={cookies['sessionid']}; sfcsrftoken={cookies['sfcsrftoken']}"


def events():
    popper.stdin.write("\n")
    popper.stdin.flush()
    return json.loads(popper.stdout.readline())


def visit(path, cookie, seahub=False, method="GET", data=None, **headers):
    """Return (status, backend, headers, body, events)."""
    headers = {k.replace("_", "-"): v for k, v in headers.items() if v is not None}
    headers.setdefault("User-Agent", "browser/1.0")
    headers.setdefault("X-Forwarded-For", "203.0.113.7")
    if cookie:
        headers["Cookie"] = cookie
    headers["Accept-Language"] = "xx, en;q=0.5" if seahub else headers.get("Accept-Language", "en-US,en;q=0.9")
    events()  # left by the preparation
    try:
        response = opener.open(urllib.request.Request(s.url + path, data, headers, method=method), timeout=60)
    except urllib.error.HTTPError as err:
        response = err
    body = response.read()
    hidden = ["Date", "X-Seafile-Backend"]
    if "/zip-task/" in path:
        hidden += ["Allow", "Content-Language", "Vary"]  # writes.ts sets its own for every route.
    head = [(k.title(), v) for k, v in response.headers.items() if k.title() not in hidden]
    return response.status, response.headers.get("X-Seafile-Backend", "seahub"), head, body, events()


def norm(result, repo, same=False):
    """Hide what differs by design: random tokens, the cookie clock and, between twins, ids and times."""
    status, _, head, body, published = result
    lines = sorted(f"{k}: {v}" for k, v in head if k not in ("Content-Length", "X-Content-Type-Options", "X-Frame-Options", "Cache-Control"))
    text = json.dumps([status, lines, published], ensure_ascii=False, sort_keys=True) + "\n" + body.decode()
    text = re.sub(r'"[A-Za-z0-9]{64}"', "CSRF", text)
    text = re.sub(r"sfcsrftoken=([A-Za-z0-9]{32}); expires=[^;]+", r"sfcsrftoken=\1", text)
    text = re.sub(r"/files/[0-9a-f]{8}(-|\\u002D)[0-9a-f]{4}(-|\\u002D)[0-9a-f\\uD-]*/", "/files/TOKEN/", text)
    text = re.sub(r"(messages=\w+):[\w-]+:[\w-]+", r"\1", text)  # signed with the time
    text = re.sub(r'"zip_token": ?"[0-9a-f-]{36}"', '"zip_token":"TOKEN"', text)
    if not same:
        if "commitID: '' || '" in text:
            head_id = db(f"SELECT commit_id FROM seafile_db.Branch WHERE repo_id='{repo}' AND name='master'")
            assert head_id and f"commitID: '' || '{head_id}'" in text
            text = text.replace(head_id, "HEAD")
        text = text.replace(repo, "REPO").replace(repo.replace("-", "\\u002D"), "REPO")
        text = text.replace(a, "ORIGIN").replace(b, "ORIGIN")  # of a shared folder
        text = re.sub(r"(fileUuid: ')[0-9a-f-]{36}", r"\1UUID", text)
        text = re.sub(r"(lastModificationTime: ')\d+", r"\1TIME", text)
    return text


def rows(repo):
    """Every Seahub row that opening a file may add or remove."""
    out = db(f"""SELECT 'uuid', repo_id_parent_path_md5=MD5(CONCAT(repo_id, parent_path)), parent_path, filename, is_dir
                   FROM tags_fileuuidmap WHERE repo_id='{repo}'
                 UNION ALL SELECT 'star', org_id, path, email, is_dir FROM base_userstarredfiles WHERE repo_id='{repo}'""")
    return sorted(out.splitlines())


def differ(path, got, want):
    if got != want:
        at = next((i for i, (x, y) in enumerate(zip(got, want)) if x != y), min(len(got), len(want)))
        raise AssertionError((path, "hono", got[max(0, at - 200):at + 200], "seahub", want[max(0, at - 200):at + 200]))


checked = {"hono": 0, "seahub": 0}


def compare(path, backend, status=None, cookie=None, twins=None, **options):
    cookie = admin if cookie is None else cookie
    left, right = twins or (a, b)
    data = options.pop("data", None)
    fill = lambda value, repo: value.replace(b"{}", repo.encode()) if isinstance(value, bytes) else value.replace("{}", repo)  # noqa: E731
    results = []
    for repo, seahub in ((left, False), (right, True)):
        results.append(visit(fill(path, repo), cookie, seahub, data=fill(data, repo) if data else data, **options))
    got, want = results
    assert got[1] == backend and want[1] == "seahub", (path, got[:2], want[:2])
    if backend == "seahub":  # Both bodies are Seahub's own, with fresh tokens.
        results = [(*r[:3], b"", r[4]) for r in results]
    differ(path, *[norm(r, repo) for r, repo in zip(results, (left, right))])
    assert rows(left) == rows(right), (path, rows(left), rows(right))
    assert status is None or got[0] == status, (path, got[0])
    if backend == "hono" and options.get("method", "GET") == "GET":
        # The same library again: ids and times included.
        again = visit(fill(path, left), cookie, True, **options)
        differ(path, norm(got, left, True), norm(again, left, True))
    checked[backend] += 1
    log.info("%s %s -> %s events=%s", "parity  " if backend == "hono" else "fallback", path, got[0],
             [(c, e["msg_type"], e.get("bytes")) for c, e in got[4]])
    return got


def parity(path, status=200, **options):
    return compare(path, "hono", status, **options)


def falls_back(path, status=None, **options):
    return compare(path, "seahub", status, **options)


def upload(repo, files, parent="/"):
    link = s.api("GET", f"/api2/repos/{repo}/upload-link/?p={q(parent)}")
    body, kind = multipart({"parent_dir": parent}, files)
    urllib.request.urlopen(urllib.request.Request(link + "?ret-json=1", data=body, headers={"Content-Type": kind}), timeout=120).read()


def both(call):
    return [call(repo) for repo in (a, b)]


def mkdir(repo, path):
    s.api("POST", f"/api2/repos/{repo}/dir/?p={q(path)}", b"operation=mkdir", raw=True)


def user(email):
    s.api("PUT", f"/api2/accounts/{email}/", urllib.parse.urlencode({"password": s.password, "email": email}).encode(), raw=True, headers=FORM)
    return db(f"SELECT user FROM profile_profile WHERE contact_email='{email}'"), login(email)


def library(title, **extra):
    return s.api("POST", "/api2/repos/", urllib.parse.urlencode({"name": title, **extra}).encode())["repo_id"]


def share(repo, uid, permission, path="/"):
    done = s.api("PUT", f"/api2/repos/{repo}/dir/shared_items/?p={q(path)}", urllib.parse.urlencode(
        {"share_type": "user", "username": uid, "permission": permission}).encode(), headers=FORM)
    assert len(done["success"]) == 1, done


def location(result):
    return next(v for k, v in result[2] if k == "Location")


def fetch(url, cookie=None, **headers):
    headers = {k.replace("_", "-"): v for k, v in headers.items()}
    try:
        response = opener.open(urllib.request.Request(url, headers={**({"Cookie": cookie} if cookie else {}), **headers}), timeout=60)
    except urllib.error.HTTPError as err:
        response = err
    return response.status, response.read()


def zip_form(names, parent="/", cookie=None, **fields):
    """The multipart form the web app sends, with its CSRF header."""
    boundary = uuid.uuid4().hex
    pairs = [("parent_dir", parent), *(("dirents", n) for n in names), *fields.items()]
    body = b"".join(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in pairs)
    csrf = re.search(r"sfcsrftoken=(\w+)", cookie or admin)[1]
    return {"method": "POST", "data": body + f"--{boundary}--\r\n".encode(), "Origin": s.url, "X_CSRFToken": csrf,
            "Content_Type": f"multipart/form-data; boundary={boundary}", "Accept": "application/json, text/plain, */*"}


def members(token):
    data = zipfile.ZipFile(io.BytesIO(fetch(f"{s.url}/seafhttp/zip/{token}")[1]))
    return {n: data.read(n) for n in data.namelist()}


logging.basicConfig(level=logging.INFO, format="%(message)s")
popper = None
try:
    s.start()
    shell("pkill -STOP -f '[s]eafevents.main'")
    popper = subprocess.Popen(["docker", "exec", "-i", name, "python3", "-c", POPPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    events()
    admin = login(s.email)
    a, b = library("Li<b>'& {{h_token}}"), library("Li<b>'& {{h_token}}")
    owner = db(f"SELECT owner_id FROM seafile_db.RepoOwner WHERE repo_id='{a}'")
    nick = "</script><script>alert(1)</script>\\'\"\\n\u2028&{{j_token}}"
    db(f"INSERT INTO profile_profile (user, nickname, intro, lang_code, list_in_address_book) VALUES ('{owner}', '{nick}', '', 'en', 0) "
       f"ON DUPLICATE KEY UPDATE nickname=VALUES(nickname)")
    sh("docker", "exec", s.name + "-redis", "redis-cli", "FLUSHALL")

    # Names that would break out of HTML, a script string or the placeholder pass.
    nasty = ["<script>alert('x')<&.png", 'say "hi" & bye.pdf', "line\u2028sep\u2029.mp4", "{{j_path}}$&{{csrf}}.mp3",
             "back\\slash.png", "50%25 #1?.bin", "odd.a'b", "café ü.PNG", "noext", ".hidden", "a.tar.gz", "note's `x`.txt", "read <me>.md"]
    sub = "/shared/sub <i>&'"
    text = "héllo \u2028</script>{{csrf}}$& `x`\r\n\t\\\x00\x1f\x7f end\n".encode()
    plain = {"a.txt": text, "bom.txt": b"\xef\xbb\xbfbom", "empty.txt": b"", "code.PY": b"print('x')\n", "page.html": b"<b>&amp;</b>",
             "gbk.txt": "中文内容测试".encode("gbk"), "latin.txt": b"caf\xe9 \xff\xfe", "doc.md": b"# md {{csrf}}", "x.docx": b"docx", "x.xlsx": b"x",
             "x.sdoc": b"{}", "x.exdraw": b"{}", "t.svg": b"<svg/>", "clip.webm": b"v" * 5000, "song.flac": b"f" * 300, "scan.psd": b"8BPS",
             "table.csv": b"a,b\n", "one.pdf": b"%PDF one", "book.epub": b"e"}
    for repo in (a, b):
        for folder in ("/shared", sub, "/empty", "/private", "/pics"):
            mkdir(repo, folder)
        upload(repo, [(n.replace("\\", "\\\\").replace('"', '\\"'), b"data " + n.encode()) for n in nasty], "/shared")
        upload(repo, [("b.PNG", b"b"), ("a.png", b"aa"), ("C.jpg", b"ccc"), ("z.txt", b"z")], sub)
        upload(repo, [("only.png", png(300, 53))], "/pics")
        upload(repo, [(n, d) for n, d in plain.items()])
        upload(repo, [("secret.txt", b"secret")], "/private")
    listing = {d["name"] for d in s.api("GET", f"/api2/repos/{a}/dir/?p=/shared")}
    assert set(nasty) <= listing, sorted(listing)
    events()

    # Downloads and raw redirects, then pages. Both create nothing or exactly one file id.
    for title in [f"/shared/{n}" for n in nasty] + [f"/{n}" for n in plain]:
        url = "/lib/{}/file" + q(title)
        if title.endswith(".sdoc"):
            falls_back(url + "?dl=1")  # Seahub redirects to its export, or fails without one.
        else:
            got = parity(url + "?dl=1", 302)
            assert location(got).endswith("/?op=download") and [e["msg_type"] for _, e in got[4]] == ["file-download-web"], got
            got = parity(url + "?raw=1", 302)
            assert fetch(location(got))[1] == plain.get(title[1:], b"data " + title[8:].encode()), title
            events()
        got = parity("/repo/{}/raw" + q(title), 302)
        page = falls_back if title.endswith((".sdoc", ".exdraw", "gbk.txt", "latin.txt", ".epub/")) else parity
        got = page(url, 200)
        assert b"<script>alert" not in got[3] and b"{{" not in got[3].replace(b"{{h_token}}", b"").replace(b"{{j_", b"").replace(b"{{csrf}}", b""), title
    assert "'\\u003C/script\\u003E\\u003Cscript\\u003Ealert(1)" in parity("/lib/{}/file/a.txt")[3].decode(), "nickname not escaped"
    log.info("names and types match")

    for title in ("a.png", "b.PNG", "C.jpg"):
        parity("/lib/{}/file" + q(f"{sub}/{title}"))
    assert b"previousImage: false" in parity("/lib/{}/file/pics/only.png")[3]
    for suffix in ("?mode=edit", "?mode=viewer", "?mode=plain", "?mode=other"):
        parity("/lib/{}/file/doc.md" + suffix)
        parity("/lib/{}/file/doc.md" + suffix, User_Agent=PHONE)
    for suffix in ("?file_enc=auto", "?file_enc=utf-8", "?dl=0", "?raw=0", "?dl=1&raw=1", "/", "/?dl=1"):
        parity("/lib/{}/file/a.txt" + suffix, None)
    for suffix in ("?file_enc=gbk", "?file_enc=ISO-8859-1", "?other=1", "?dl=1&dl=0"):
        falls_back("/lib/{}/file/a.txt" + suffix)
    falls_back("/lib/{}/file/one.pdf?edit_pdf=true")
    parity("/lib/{}/file/one.pdf", User_Agent=PHONE)
    parity("/lib/{}/file/one.pdf?dl=1", 302, User_Agent=None)
    parity("/repo/{}/raw//a.txt/", 302)
    for repo, path in ((a, "/a.txt"), (b, "/a.txt")):
        s.api("POST", "/api/v2.1/starred-items/", urllib.parse.urlencode({"repo_id": repo, "path": path}).encode(), headers=FORM)
    assert b"isStarred: true" in parity("/lib/{}/file/a.txt")[3]
    db(f"INSERT INTO base_userstarredfiles (email, org_id, repo_id, path, is_dir) SELECT email, org_id, repo_id, path, is_dir FROM base_userstarredfiles WHERE repo_id IN ('{a}','{b}')")
    falls_back("/lib/{}/file/a.txt")  # Seahub removes the duplicate star.
    parity("/lib/{}/file/a.txt")
    log.info("parameters and stars match")

    # Size limits: the native text page ends at 4 MiB, previews at 30 MiB.
    both(lambda repo: upload(repo, [("four.txt", b"4" * (4 << 20)), ("five.txt", b"5" * ((4 << 20) + 1)), ("big.txt", b"6" * ((30 << 20) + 1)),
                                    ("big.png", b"0" * ((30 << 20) + 1)), ("big.pdf", b"0" * ((30 << 20) + 1))]))
    events()
    parity("/lib/{}/file/four.txt")
    falls_back("/lib/{}/file/five.txt")
    for title in ("big.txt", "big.png"):
        got = parity(f"/lib/{{}}/file/{title}")
        assert b"surpasses" in got[3] and not got[4], got[4]
    parity("/lib/{}/file/big.pdf")
    both(lambda repo: [s.api("DELETE", f"/api2/repos/{repo}/file/?p=/{n}", raw=True) for n in ("four.txt", "five.txt", "big.txt", "big.png", "big.pdf")])

    # File history downloads name an object of the library.
    oid = next(d["id"] for d in s.api("GET", f"/api2/repos/{a}/dir/?p=/") if d["name"] == "a.txt")
    got = parity(f"/repo/{{}}/{oid}/download/?p=/a.txt", 302)
    assert fetch(location(got))[1] == text
    events()
    parity(f"/repo/{{}}/{oid}/download/?p=" + q("/gone/old name'.txt"), 302)
    falls_back(f"/repo/{{}}/{oid}/download/", 302)

    # The file server's own check of /repos/{id}/files/, with and without Seahub ("django_language" keeps Hono out).
    foreign = admin + "; django_language=de"
    for title, want in (("a.txt", text), ("shared/" + nasty[0], b"data " + nasty[0].encode()), ("one.pdf", b"%PDF one")):
        for headers in ({}, {"Range": "bytes=1-3"}, {"User_Agent": "viewer/2"}):
            seen = []
            for cookie in (admin, foreign):
                got = fetch(f"{s.url}/seafhttp/repos/{a}/files/{q(title)}/?op=download", cookie, **headers)
                assert got[1] == (want[1:4] if "Range" in headers else want), (title, got)
                seen.append(events())
            assert seen[0] == seen[1] and seen[0][0][1]["msg_type"] == "file-download-web", (title, seen)
    log.info("file server access check matches: %s", seen[0])

    # Another account: no access, a read-only share, a read-write share, a shared folder, revocation.
    uid, reader = user("reader@example.invalid")
    urls = ["/lib/{}/file/a.txt", "/lib/{}/file/a.txt?dl=1", "/lib/{}/file/a.txt?raw=1", "/repo/{}/raw/a.txt", f"/repo/{{}}/{oid}/download/?p=/a.txt",
            "/lib/{}/file/shared/noext", "/lib/{}/file/doc.md"]

    def reader_sees(check):
        for url in urls:
            got = check(url, None, cookie=reader)
            assert check is parity or b"h\\u00e9llo" not in got[3] and "/seafhttp/files/" not in str(got[2]), url
        status = fetch(f"{s.url}/seafhttp/repos/{a}/files/a.txt/?op=download", reader)
        assert (status[0] == 200) == (check is parity) and (status[1] == text) == (check is parity), status
        events()

    reader_sees(falls_back)
    both(lambda repo: share(repo, uid, "r"))
    reader_sees(parity)
    got = parity("/lib/{}/file/a.txt", cookie=reader)[3]
    assert b"canEditFile: false" in got and b"filePerm: 'r'" in got and b"isRepoAdmin: false" in got
    db(f"UPDATE seafile_db.SharedRepo SET permission='rw' WHERE to_email='{uid}'")
    assert b"canEditFile: true" in parity("/lib/{}/file/a.txt", cookie=reader)[3]
    db(f"UPDATE seafile_db.RepoInfo SET status=1 WHERE repo_id IN ('{a}','{b}')")
    assert b"filePerm: 'r'" in parity("/lib/{}/file/a.txt", cookie=reader)[3]
    db(f"UPDATE seafile_db.RepoInfo SET status=0 WHERE repo_id IN ('{a}','{b}')")
    db(f"INSERT INTO share_extrasharepermission (repo_id, share_to, permission) VALUES ('{a}', '{uid}', 'admin'), ('{b}', '{uid}', 'admin')")
    assert b"isRepoAdmin: true" in falls_back("/lib/{}/file/a.txt", cookie=reader)[3]
    db("DELETE FROM share_extrasharepermission")
    db(f"UPDATE ccnet_db.EmailUser SET is_active=0 WHERE email='{uid}'")
    for url in urls:
        got = visit(url.format(a), reader)
        assert got[1] == "seahub" and got[0] == 302 and "/accounts/login/" in location(got) and not got[4], (url, got[:2])
    assert fetch(f"{s.url}/seafhttp/repos/{a}/files/a.txt/?op=download", reader)[0] != 200
    db(f"UPDATE ccnet_db.EmailUser SET is_active=1 WHERE email='{uid}'")
    reader = login("reader@example.invalid")
    db(f"DELETE FROM seafile_db.SharedRepo WHERE to_email='{uid}'")
    reader_sees(falls_back)
    both(lambda repo: share(repo, uid, "r", "/shared"))
    virtual = [db(f"SELECT repo_id FROM seafile_db.VirtualRepo WHERE origin_repo='{repo}' AND path='/shared'") for repo in (a, b)]
    for url in ("/lib/{}/file/noext", "/lib/{}/file" + q("/sub <i>&'/z.txt"), "/lib/{}/file" + q("/sub <i>&'/a.png"), "/lib/{}/file/noext?dl=1", "/lib/{}/file/noext?raw=1"):
        parity(url, None, cookie=reader, twins=virtual)
        assert rows(a) == rows(b), url
    falls_back(f"/repo/{{}}/{oid}/download/?p=/a.txt", None, cookie=reader, twins=virtual)
    log.info("permissions, revocation, inactive accounts and shared folders match")

    # Sessions, paths and libraries that belong to Seahub.
    for url in urls:
        for cookie in ("sessionid=" + "a" * 32, reader.split(";")[0] + "x", "sfcsrftoken=" + "a" * 32):
            got = visit(url.format(a), cookie)
            assert got[1] == "seahub" and got[0] == 302 and "/accounts/login/" in location(got) and not got[4], (url, cookie, got[:2])
        assert visit(url.format(a), "")[1] == "seahub"
        assert visit(url.format(a), admin, Accept_Language="de")[1] == "seahub"
        assert visit(url.format(a), admin, Authorization="Token " + s.token)[1] == "seahub"
    for path in ("/missing.txt", "/shared", "/shared/../private/secret.txt", "/%2e%2e/a.txt", "/shared/..%2fprivate%2fsecret.txt", "/./a.txt", "/shared//noext",
                 "/%00", "/a.txt%00", "/%ff"):
        for prefix, suffix in (("/lib/{}/file", ""), ("/lib/{}/file", "?dl=1"), ("/repo/{}/raw", "")):
            got, _ = both(lambda repo: visit(prefix.format(repo) + path + suffix, admin))  # noqa: B023
            # Browsers resolve dot segments before sending; Bun does it for other clients, and Go checks the result.
            assert got[1] == "seahub" or path in ("/shared/../private/secret.txt", "/%2e%2e/a.txt", "/./a.txt"), (prefix + path, got[:2])
            events()
    for path in ("/session", "//session", "/lib/../session", f"/lib/{a}/file/../../../session", f"/lib/{a}/file/..\\..\\..\\session"):
        assert visit(path, admin)[1] == "seahub", "the internal check is public"
    locked = library("locked", passwd=s.password)
    s.api("POST", f"/api2/repos/{locked}/", urllib.parse.urlencode({"password": s.password}).encode(), raw=True, headers=FORM)
    upload(locked, [("a.txt", b"x")])
    for url in urls[:5]:
        assert visit(url.format(locked), admin)[1] == "seahub", url
    log.info("foreign sessions, odd paths and encrypted libraries answered by Seahub")

    # Zip downloads. Tokens may be used once, so the archives are read from fresh ones.
    task = "/api/v2.1/repos/{}/zip-task/"
    got = parity(task, **zip_form(["shared"]))
    assert members(json.loads(got[3])["zip_token"])["shared/noext"] == b"data noext"
    got = parity(task, **zip_form(["a.txt", "pics", "one.pdf"]), User_Agent=WINDOWS)
    assert set(members(json.loads(got[3])["zip_token"])) == {"a.txt", "pics/only.png", "one.pdf"}
    parity(task, **zip_form(["sub <i>&'"], "/shared/"), User_Agent=WINDOWS)
    parity(task, **zip_form(["sub <i>&'", "noext", "café ü.PNG"], "/shared"))
    got = parity(task, **zip_form([n for n in plain][:11]))
    assert [e["file_path"] for _, e in got[4]] == ["/"], got[4]
    assert len(parity(task, **zip_form([n for n in plain][:10]))[4]) == 10
    parity(task + "?parent_dir=/&dirents=shared")
    parity(task + "?parent_dir=/shared&dirents=noext&dirents=.hidden")
    for names, parent in ((["a.txt"], "/"), (["missing"], "/"), (["a.txt", "missing"], "/"), (["../private"], "/shared"), (["../private", "noext"], "/shared"),
                          (["pics/only.png", "a.txt"], "/"), ([".", "a.txt"], "/"), (["shared"], "/nowhere"), (["shared"], ""), ([], "/"), (["noext"], "/shared/../shared")):
        falls_back(task, **zip_form(names, parent))
    for bad in ({"X_CSRFToken": None}, {"X_CSRFToken": "b" * 32}, {"Origin": "https://evil.invalid"}):
        got = falls_back(task, 403, **{**zip_form(["shared"]), **bad})
        assert not got[4], got[4]
    falls_back(task, 403, cookie=reader, **zip_form(["shared"], cookie=reader))
    parity(task, cookie=reader, twins=virtual, **zip_form(["noext", ".hidden"], cookie=reader))
    token = {"cookie": "", "Authorization": "Token " + s.token}
    # Hono answers API tokens in every language, so compare with Seahub's answer to the cookie.
    url = task + "?parent_dir=/&dirents=shared"
    got, want = visit(url.format(a), **token), visit(url.format(b), admin, seahub=True)
    assert (got[1], want[1]) == ("hono", "seahub"), (got[:2], want[:2])
    differ(url, norm(got, a), norm(want, b))
    log.info("zip downloads match")

    # Zip downloads of visitors.
    links = {}
    for repo in (a, b):
        links[repo] = {path: s.api("POST", "/api/v2.1/share-links/", urllib.parse.urlencode({"repo_id": repo, "path": path}).encode(), headers=FORM)["token"]
                       for path in ("/", "/shared/", "/pics/")}
    events()

    def public(path, method, backend, status=None, /, **fields):
        """The throttle allows ten requests a minute for each address."""
        public.address = getattr(public, "address", 0) + 1
        results = []
        for repo, seahub in ((a, False), (b, True)):
            token, options = links[repo][path], {"Accept": "application/json, text/plain, */*", "X_Forwarded_For": f"198.51.100.{public.address}"}
            url = "/api/v2.1/share-link-zip-task/"
            if method == "GET":
                url += "?" + urllib.parse.urlencode({"share_link_token": token, **fields})
            else:
                options.update(method="POST", data=json.dumps({"token": token, **fields}).encode(), Content_Type="application/json")
            results.append(visit(url, "", seahub, **options))
        assert results[0][1] == backend and results[1][1] == "seahub", (path, fields, results[0][:2])
        if backend == "seahub":  # Errors name the link.
            results = [(*r[:3], b"", r[4]) for r in results]
        differ((path, fields), *[norm(r, repo) for r, repo in zip(results, (a, b))])
        assert status is None or results[0][0] == status, (path, fields, results[0])
        log.info("%s public zip %s %s %s -> %s", "parity  " if backend == "hono" else "fallback", method, path, fields, results[0][0])
        return results[0]

    got = public("/shared/", "GET", "hono", 200, path="/")
    assert members(json.loads(got[3])["zip_token"])["shared/noext"] == b"data noext"
    public("/shared/", "GET", "hono", 200, path="/sub <i>&'")
    public("/", "GET", "hono", 200, path="/")
    public("/", "GET", "hono", 200, path="/shared/")
    got = public("/shared/", "POST", "hono", 200, parent_dir="/", dirents=["noext", "sub <i>&'"])
    assert set(members(json.loads(got[3])["zip_token"])) >= {"noext", "sub <i>&'/z.txt"}
    public("/shared/", "POST", "hono", 200, dirents=[n for n in nasty])
    public("/", "POST", "hono", 200, parent_dir="/shared", dirents=["noext"])
    for fields in ({"path": "/.."}, {"path": "/../private"}, {"path": "/missing"}, {"path": ""}, {}):
        got = public("/shared/", "GET", "seahub", **fields)
    for fields in ({"dirents": ["../private"]}, {"dirents": ["missing"]}, {"dirents": ["noext", "missing"]}, {"dirents": ["noext", "../private"]}, {"dirents": []}, {"dirents": "noext"},
                   {"parent_dir": "/../private", "dirents": ["secret.txt"]}, {"parent_dir": "", "dirents": ["noext"]}):
        public("/shared/", "POST", "seahub", **fields)
    for change in ("password='pbkdf2$x'", "expire_date='2020-01-01'", "permission='view_only'", "user_scope='specific_users'"):
        db(f"UPDATE share_fileshare SET {change} WHERE path='/pics/'")
        public("/pics/", "GET", "seahub", path="/")
        public("/pics/", "POST", "seahub", dirents=["only.png"])
        db("UPDATE share_fileshare SET password=NULL, expire_date=NULL, permission='view_download', user_scope='all_users' WHERE path='/pics/'")
    public("/pics/", "GET", "hono", 200, path="/")
    url = f"/api/v2.1/share-link-zip-task/?share_link_token={links[a]['/pics/']}&path=/"
    limited = [visit(url, "", X_Forwarded_For="198.51.100.250") for _ in range(11)]
    assert [r[0] for r in limited] == [200] * 10 + [429] and limited[-1][1] == "hono", [r[:2] for r in limited]
    log.info("public zip downloads match")

    # Thumbnails: Hono creates one, then Seahub creates the same file again.
    images = json.loads(sh("docker", "exec", name, "python3", "-c", IMAGES))
    images = {n: base64.b64decode(d) for n, d in images.items()}
    images |= {"cut.jpg": images["turn1.jpg"][:900], "text.png": b"no image", "zero.png": b"", "heavy.png": b"0" * ((30 << 20) + 1),
               "v.svg": b'<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9"/>'}
    mkdir(a, "/thumbs")
    for title, data in images.items():
        upload(a, [(title, data)], "/thumbs")
    ids = {d["name"]: d["id"] for d in s.api("GET", f"/api2/repos/{a}/dir/?p=/thumbs")}
    cache = "/opt/seafile/seahub-data/thumbnail"

    def forget(title, size):
        shell(f"rm -f {cache}/{size}/{ids[title]}")

    def drawn(title, size=256, backend="hono", status=200):
        url, results = f"/thumbnail/{a}/{size}/thumbs/{q(title)}", []
        for seahub in (False, True):
            forget(title, size)
            got = visit(url, admin, seahub, If_Modified_Since="Fri, 01 Jan 2100 00:00:00 GMT")
            state = shell(f"cd {cache}/{size} 2>/dev/null && ls -A | grep {ids[title]}; stat -c '%a %u %g' {ids[title]}; md5sum < {ids[title]}", check=False)
            results.append((*got, state))
        got, want = results
        assert got[1] == backend and want[1] == "seahub", (title, got[:2], want[:2])
        assert (got[0], sorted(got[2]), got[3:]) == (want[0], sorted(want[2]), want[3:]), (title, [(r[0], r[2], len(r[3]), r[4:]) for r in results])
        assert got[0] == status, (title, got[0])
        log.info("%s thumbnail %s %s -> %s %s bytes %s", "parity  " if backend == "hono" else "fallback", title, size, got[0], len(got[3]), got[4])
        return got[3]

    broken = {"cut.jpg": 400, "text.png": 400, "zero.png": 400, "heavy.png": 400, "huge.png": 403, "v.svg": None, "real.heic": 200, "heic.jpg": 200}
    for title in images:
        if title not in broken:
            assert drawn(title)[:3] in (b"\x89PN", b"\xff\xd8\xff"), title
        elif broken[title]:
            drawn(title, backend="seahub", status=broken[title])
    for size in (1, 48, 1024):
        drawn("alpha.png", size)
        drawn("turn6.jpg", size)
    for title in ("alpha.png", "photo.jpg"):
        assert visit(f"/thumbnail/{a}/256/thumbs/{title}", admin, If_Modified_Since="Fri, 01 Jan 2100 00:00:00 GMT")[:2] == (304, "hono")
    log.info("thumbnail bytes, files, headers and events match")

    # Nobody creates one for a file they may not see, by any route.
    forget("photo.jpg", 256)
    link = s.api("POST", "/api/v2.1/share-links/", urllib.parse.urlencode({"repo_id": a, "path": "/thumbs/"}).encode(), headers=FORM)["token"]
    for path, options in ((f"/thumbnail/{a}/256/thumbs/photo.jpg", {"cookie": reader}), (f"/thumbnail/{a}/256/thumbs/photo.jpg", {"cookie": ""}),
                          (f"/thumbnail/{a}/create/?path=/thumbs/photo.jpg&size=256", {"cookie": reader, "X_Requested_With": "XMLHttpRequest"}),
                          (f"/thumbnail/{links[a]['/pics/']}/256/../thumbs/photo.jpg", {"cookie": ""})):
        got = visit(path, **options)
        assert got[1] == "seahub" and b"\xff\xd8" not in got[3], (path, got[:2])
    assert shell(f"ls {cache}/256/{ids['photo.jpg']}", check=False) == "", "a stranger created a thumbnail"
    want = drawn("photo.jpg")
    json_type = {"Accept": "application/json, text/plain, */*"}
    for path, options in ((f"/thumbnail/{link}/256/photo.jpg", {"cookie": ""}),
                          (f"/api2/repos/{a}/thumbnail/?p=/thumbs/photo.jpg&size=256", {"cookie": "", "Authorization": "Token " + s.token, **json_type})):
        forget("photo.jpg", 256)
        got = visit(path, **options)
        assert got[:2] == (200, "hono") and got[3] == want, (path, got[:2])
    forget("photo.jpg", 256)
    got = visit(f"/thumbnail/{a}/create/?path=/thumbs/photo.jpg&size=256", admin, X_Requested_With="XMLHttpRequest")
    assert got[:2] == (200, "hono") and json.loads(got[3]) == {"encoded_thumbnail_src": f"thumbnail/{a}/256/thumbs/photo.jpg"}, got
    log.info("all thumbnail routes create the same file, and only for permitted users")

    # A failure after the page is complete is an error, not a second visit in Seahub.
    upload(a, [("late.txt", b"late")])
    db("CREATE TRIGGER broken BEFORE INSERT ON tags_fileuuidmap FOR EACH ROW SIGNAL SQLSTATE '45000'")
    got = visit(f"/lib/{a}/file/late.txt", admin)
    assert (got[0], got[3], got[4]) == (500, b"Internal Server Error", []), got
    db("DROP TRIGGER broken")

    # A new logo changes the pages at once, a message for all users stays in Seahub.
    media = "/opt/seafile/seafile-server-latest/seahub/media/custom"
    shell(f"mkdir -p {media} && touch {media}/mylogo.png")
    assert b"custom/mylogo.png" in falls_back("/lib/{}/file/a.txt")[3]
    shell(f"rm {media}/mylogo.png")
    db("INSERT INTO notifications_notification (message, `primary`) VALUES ('hello', 1)")
    falls_back("/lib/{}/file/one.pdf")
    db("DELETE FROM notifications_notification")
    sh("docker", "exec", s.name + "-redis", "redis-cli", "FLUSHALL")

    # Gunicorn stopped: none of this may need Django.
    shell('kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    stopped = "pgrep -f seahub[.]wsgi >/dev/null || echo stopped"
    wait_until("Gunicorn stopped", lambda: shell(stopped, check=False) == "stopped", timeout=25, interval=1)
    before = rows(a)
    for path, status in (("/a.txt", 200), ("/late.txt", 200), ("/doc.md", 200), ("/one.pdf", 200), ("/t.svg", 200), ("/pics/only.png", 200),
                         ("/x.docx", 200), ("/x.xlsx", 200), ("/clip.webm", 200), ("/song.flac", 200), ("/shared/noext", 200), ("/a.txt?dl=1", 302), ("/a.txt?raw=1", 302)):
        got = visit(f"/lib/{a}/file{path}", admin)
        assert got[:2] == (status, "hono"), (path, got[:2])
        if status == 302:
            assert fetch(location(got), admin)[1] == text, path
            events()
    assert len(rows(a)) == len(before) + 1, "the new file id"
    assert fetch(location(visit(f"/repo/{a}/raw/one.pdf", admin)))[1] == b"%PDF one"
    assert fetch(location(visit(f"/repo/{a}/{oid}/download/?p=/a.txt", admin)))[1] == text
    assert fetch(f"{s.url}/seafhttp/repos/{a}/files/a.txt/?op=download", reader)[0] != 200, "a revoked reader got a file"
    got = visit(task.format(a), admin, **zip_form(["shared"]))
    assert got[1] == "hono" and members(json.loads(got[3])["zip_token"])["shared/noext"] == b"data noext"
    got = visit(url, "", X_Forwarded_For="198.51.100.251")
    assert got[1] == "hono" and set(members(json.loads(got[3])["zip_token"])) == {"pics/only.png"}
    assert visit(f"/lib/{a}/file/a.txt", reader)[0] == 502, "a revoked reader got a page"
    # A folder of new images, as a browser asks for it. The slowest must not reach the stopped Gunicorn either.
    titles = [n for n in images if n not in broken]
    with ThreadPoolExecutor(6) as pool:
        started = time.monotonic()
        seen = list(pool.map(lambda n: fetch(f"{s.url}/thumbnail/{a}/200/thumbs/{q(n)}", admin), titles))
    assert [r[0] for r in seen] == [200] * len(titles), [r[0] for r in seen]
    log.info("%d new thumbnails without Django in %.1f s", len(titles), time.monotonic() - started)
    assert visit(f"/thumbnail/{a}/199/thumbs/photo.jpg", reader)[0] == 502, "a stranger got a thumbnail"
    assert shell(f"find {cache} -name '.*' -type f", check=False) == "", "temporary files left"
    assert shell(stopped, check=False) == "stopped"
    log.info("Gunicorn stopped: pages, downloads and archives answered without Django")
    log.info("all file view checks passed: %s", checked)
except Exception:
    log.error("\n".join(line for line in s.logs().splitlines() if "view" in line or "Error" in line)[-3000:])
    raise
finally:
    if popper:
        popper.kill()
    teardown(run)
