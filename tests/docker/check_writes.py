"""Compare token-authenticated writes and transfer links in Hono with Seahub.

Each write runs through Hono on one library and through Seahub on its twin,
then the responses and resulting trees are compared. Denied requests must be
answered by Seahub with nothing changed. Finally Gunicorn is stopped and the
same operations must still work.

  python3 tests/docker/check_writes.py IMAGE [--benchmark]
"""

import json
import logging
import re
import statistics
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from native_server import Server, sh, teardown, wait_until  # noqa: E402
from check_fixes import multipart  # noqa: E402

log = logging.getLogger("check_writes")
run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {
    "GUNICORN_CMD_ARGS": "--workers 1", "ENABLE_GO_FILESERVER": "true", "SEAHUB_IDLE_SECONDS": "0"})
name = s.name + "-seafile"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


opener = urllib.request.build_opener(NoRedirect)
timings = {"hono": {}, "seahub": {}}


def call(method, path, form=None, seahub=False, token=None, label=None):
    """Return (status, backend, Location, oid, JSON body)."""
    headers = {"Authorization": "Token " + (token or s.token)}
    if seahub:
        headers["Cookie"] = "test=reference"
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(s.url + path, data=data, method=method, headers=headers)
    started = time.perf_counter()
    try:
        response = opener.open(request, timeout=60)
    except urllib.error.HTTPError as err:
        response = err
    body = response.read()
    backend = "hono" if response.headers.get("X-Seafile-Backend") == "hono" else "seahub"
    if label:
        timings[backend].setdefault(label, []).append((time.perf_counter() - started) * 1000)
    return (response.status, backend, response.headers.get("Location"), response.headers.get("oid"),
            json.loads(body) if "json" in response.headers.get("Content-Type", "") else None)


def norm(value, *pairs):
    text = json.dumps(value, sort_keys=True)
    for old, new in pairs:
        text = text.replace(old, new)
    text = re.sub(r"/(upload|update)(-blks)?-(api|aj)/[0-9a-f-]{36}", r"/\1\2-\3/TOKEN", text)
    text = re.sub(r"/files/[0-9a-f-]{36}/", "/files/TOKEN/", text)
    text = re.sub(r'"token": "[0-9a-f]{40}"', '"token": "SYNC"', text)
    text = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00", "TIME", text)
    return re.sub(r"(<time [^>]*>)[^<]*", r"\1", text)


def tree(repo, token=None):
    status, backend, *_, body = call("GET", f"/api/v2.1/repos/{repo}/dir/?p=/&recursive=1", seahub=True, token=token)
    assert status == 200 and backend == "seahub"
    return sorted((d["parent_dir"], d["name"], d["type"], d.get("size")) for d in body["dirent_list"])


def fill(form, repo):
    return form and {k: v.format(repo, dst=other[repo]) for k, v in form.items()}


def twin(method, template, form=None, expect=None, label=None):
    """Run on A via Hono and on B via Seahub; return Hono's result."""
    hono = call(method, template.format(a), fill(form, a), label=label)
    ref = call(method, template.format(b), fill(form, b), seahub=True, label=label)
    assert hono[1] == "hono" and ref[1] == "seahub", (template, hono, ref)
    if isinstance(ref[4], list):  # Listing ids hash mtimes, which the twins do not share.
        assert re.fullmatch("[0-9a-f]{40}", hono[3]), hono
        def listing(response):
            entries = []
            for entry in response[4]:
                if entry["type"] == "dir":
                    assert re.fullmatch("[0-9a-f]{40}", entry["id"]), entry
                    if entry["id"] != "0" * 40:
                        entry = dict(entry, id="DIR")
                entries.append(entry)
            return response[:3] + (None, entries)
        hono, ref = listing(hono), listing(ref)
    got, want = [re.sub(r'(mtime|_tag_id)": \d+', r'\1": 0', norm(
        x[:1] + x[2:], (a, "REPO"), (b, "REPO"), (other[a], "OTHER"), (other[b], "OTHER"))) for x in (hono, ref)]
    assert got == want, (template, got, want)
    if expect is not None:
        assert hono[0] == expect, hono
    assert tree(a) == tree(b), (template, tree(a), tree(b))
    assert tree(other[a]) == tree(other[b]), (template, tree(other[a]), tree(other[b]))
    log.info("parity %s %s %s -> %s", method, template, form or "", hono[0])
    return hono


def fallback(path, form, changed=False):
    """Seahub must answer, having acted exactly once if at all."""
    before = tree(a), tree(other[a])
    result = [call("POST", path.format(repo), fill(form, repo), seahub=repo == b) for repo in (a, b)]
    assert result[0][1] == "seahub" and result[0][0] == result[1][0], (path, form, result)
    assert (tree(a), tree(other[a])) == (tree(b), tree(other[b])), (path, form)
    assert ((tree(a), tree(other[a])) != before) == changed, (path, form)
    log.info("fallback %s %s -> %s", path, form, result[0][0])


def upload(link, files, parent="/"):
    body, ctype = multipart({"parent_dir": parent}, files)
    request = urllib.request.Request(link + "?ret-json=1", data=body, headers={"Content-Type": ctype})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read())


def denied(token, method, path, form=None):
    before = tree(a), tree(other[a])
    status, backend, *_ = call(method, path.format(a), fill(form, a), token=token)
    assert backend == "seahub" and status in (401, 403, 404), (path, form, status, backend)
    assert (tree(a), tree(other[a])) == before, path


def user(email):
    form = urllib.parse.urlencode({"password": s.password, "email": email}).encode()
    s.api("PUT", f"/api2/accounts/{email}/", form, raw=True,
          headers={"Content-Type": "application/x-www-form-urlencoded"})
    return s.api("POST", "/api2/auth-token/", urllib.parse.urlencode(
        {"username": email, "password": s.password}).encode(), auth=False)["token"]


def db(statement):
    return sh("docker", "exec", s.name + "-db", "sh", "-c",
              'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" -NB seahub_db -e "$1"', "sh", statement)


logging.basicConfig(level=logging.INFO, format="%(message)s")
try:
    s.start()
    a, b, a2, b2 = (s.api("POST", "/api2/repos/", urllib.parse.urlencode({"name": "twin"}).encode())["repo_id"]
                    for _ in range(4))
    other = {a: a2, b: b2}

    # Transfer links: each link must work, so upload the same files through both.
    for query in ("", "?p=/", "?from=web", "?replace=1"):
        twin("GET", "/api2/repos/{}/upload-link/" + query, expect=200)
    for kind in ("update-link", "upload-blks-link", "update-blks-link"):
        twin("GET", "/api2/repos/{}/" + kind + "/", expect=200)
    files = [("sample.txt", b"x" * 4096), ("café.md", b"# hi")]
    for repo, seahub in ((a, False), (b, True)):
        link = call("GET", f"/api2/repos/{repo}/upload-link/", seahub=seahub)[4]
        upload(link, files)
    twin("GET", "/api2/repos/{}/dir/?p=/", expect=200)  # reads still reach native.ts
    for query in ("?p=/sample.txt", "?p=/caf%C3%A9.md&reuse=1"):
        status, _, _, oid, link = twin("GET", "/api2/repos/{}/file/" + query, expect=200)
        assert oid and urllib.request.urlopen(link, timeout=30).read() in (b"x" * 4096, b"# hi")
    for path in (f"/api2/repos/{a}/", f"/api2/repos/{a}/download-info/"):
        got, want = (norm(call("GET", path, seahub=flag)[4]) for flag in (False, True))
        assert got == want, (got, want)

    # Writes on twin libraries.
    twin("POST", "/api2/repos/{}/dir/?p=/new%20dir", {"operation": "mkdir"}, 201)
    twin("POST", "/api2/repos/{}/dir/?p=/new%20dir/", {"operation": "mkdir"}, 201)  # becomes "new dir (1)"
    twin("POST", "/api/v2.1/repos/{}/dir/?p=/v21", {"operation": "mkdir"}, 200)
    twin("POST", "/api2/repos/{}/dir/?p=/new%20dir", {"operation": "rename", "newname": "v21"}, 200)
    twin("POST", "/api/v2.1/repos/{}/dir/?p=/v21", {"operation": "rename", "newname": "renamed.d"}, 200)
    twin("POST", "/api2/repos/{}/file/?p=/sample.txt", {"operation": "rename", "newname": "café.md"}, 301)
    for path in ("/empty.txt", "/empty.txt", "/renamed.d/a%20b.txt"):  # the second becomes "empty (1).txt"
        twin("POST", "/api2/repos/{}/file/?p=" + path, {"operation": "create"}, 201)
    twin("POST", "/api2/repos/{}/file/?p=/empty.txt&reloaddir=true", {"operation": "rename", "newname": "e.txt"}, 200)
    twin("POST", "/api2/repos/{}/file/?p=/renamed.d/c.md&reloaddir=true", {"operation": "create"}, 200)
    twin("POST", "/api2/repos/{}/dir/?p=/x&reloaddir=true", {"operation": "mkdir"}, 200)
    twin("POST", "/api2/repos/{}/dir/?p=/x&reloaddir=true", {"operation": "rename", "newname": "y"}, 200)
    twin("DELETE", "/api2/repos/{}/file/?p=/caf%C3%A9%20(1).md", expect=200)
    twin("DELETE", "/api2/repos/{}/dir/?p=/new%20dir%20(1)/", expect=200)
    head = {r: s.api("GET", f"/api2/repos/{r}/")["head_commit_id"] for r in (a, b)}
    hono = call("DELETE", f"/api/v2.1/repos/{a}/dir/?p=/renamed.d")
    ref = call("DELETE", f"/api/v2.1/repos/{b}/dir/?p=/renamed.d", seahub=True)
    assert hono[1] == "hono" and hono[4] == {"success": True, "commit_id": head[a]}, hono
    assert ref[4] == {"success": True, "commit_id": head[b]} and tree(a) == tree(b), ref
    twin("POST", "/api2/repos/{}/?op=rename", {"repo_name": "renamed twin"}, 200)
    assert s.api("GET", f"/api2/repos/{a}/")["name"] == "renamed twin"
    # Unported variants must reach Seahub untouched (on both twins to keep them equal).
    for path, form in (("/api/v2.1/repos/{}/dir/?p=/x&reloaddir=true", {"operation": "mkdir"}),
                       ("/api/v2.1/repos/{}/dir/?p=/z", {"operation": "mkdir", "create_parents": "true"})):
        for repo in (a, b):
            assert call("POST", path.format(repo), form)[1] == "seahub"
    assert tree(a) == tree(b)
    # mkdir with create_parents.
    make = "/api2/repos/{}/dir/?p="
    for path, value in (("/p/q/r", "true"), ("/p/q/r", "1"), ("/p/caf%C3%A9%20x/s/", "TRUE"), ("/p/q", "false"),
                        ("/p/u/v&reloaddir=true", "true"), ("/w&reloaddir=true", "1")):
        twin("POST", make + path, {"operation": "mkdir", "create_parents": value})
    fallback(make + "/e.txt/sub", {"operation": "mkdir", "create_parents": "true"})  # a file is in the way
    fallback(make + "/e.txt", {"operation": "mkdir", "create_parents": "true"})
    fallback(make + "/p/../up", {"operation": "mkdir", "create_parents": "true"})

    # Copy and move, inside a library and across libraries.
    for repo, seahub in ((a, False), (b, True)):
        for target, names in ((repo, ("n.txt", "m é.txt", "note.sdoc", "big.bin")), (other[repo], ("n.txt",))):
            link = call("GET", f"/api2/repos/{target}/upload-link/", seahub=seahub)[4]
            upload(link, [(n, n.encode() * (300000 if n == "big.bin" else 1)) for n in names])
        call("POST", f"/api2/repos/{other[repo]}/dir/?p=/in%20é".replace("é", "%C3%A9"), {"operation": "mkdir"},
             seahub=seahub)
    file, uni = "/api2/repos/{}/file/?p=", "/m%20%C3%A9.txt"
    for path, dst_repo, dst_dir in (("/n.txt", "{}", "/"), ("/n.txt", "{}", "/p"), ("/n.txt", "{}", "/p/"),
                                    ("/p/n.txt", "{}", "/"), ("/p/n.txt", "{}", "/p"), (uni, "{}", "/p/café x"),
                                    ("/n.txt", "{dst}", "/"), (uni, "{dst}", "/in é/"), ("/big.bin", "{dst}", "/"),
                                    ("/note.sdoc", "{}", "/p"), ("/note.sdoc", "{dst}", "/")):
        twin("POST", file + path, {"operation": "copy", "dst_repo": dst_repo, "dst_dir": dst_dir}, 200)
    for path, dst_repo, dst_dir in (("/n.txt", "{}", "/p"), ("/p/n.txt", "{}", "/p"), ("/p/n%20(1).txt", "{}", "/"),
                                    ("/p/n%20(2).txt", "{dst}", "/"), (uni, "{dst}", "/in é"), ("/big.bin", "{dst}", "/in é"),
                                    ("/note.sdoc", "{}", "/p/"), ("/p/note.sdoc", "{dst}", "/in é/")):
        twin("POST", file + path, {"operation": "move", "dst_repo": dst_repo, "dst_dir": dst_dir}, 301)
    moved = call("GET", f"/api2/repos/{a2}/file/?p=/in%20%C3%A9/big.bin")[4]
    assert urllib.request.urlopen(moved, timeout=30).read() == b"big.bin" * 300000

    # reloaddir lists the destination, including its tags.
    for repo, seahub in ((a, False), (b, True)):
        tag = call("POST", f"/api/v2.1/repos/{repo}/repo-tags/", {"name": "t", "color": "#fff"}, seahub=True)[4]
        tag = str(tag["repo_tag"]["repo_tag_id"])
        for path in ("/n (1).txt", "/p/note (1).sdoc"):
            result = call("POST", f"/api/v2.1/repos/{repo}/file-tags/", {"file_path": path, "repo_tag_id": tag}, seahub=True)
            assert result[0] == 201, result
    move = {"operation": "move", "dst_repo": "{}", "dst_dir": "/p"}
    listing = twin("POST", file + "/n%20(1)%20(1).txt&reloaddir=true", move, 200)[4]
    assert any(entry.get("file_tags") for entry in listing), listing
    twin("POST", file + "/p/n%20(1)%20(1).txt&reloaddir=TRUE", {**move, "dst_repo": "{dst}", "dst_dir": "/in é"}, 200)
    # Seahub lists a subfolder with the tags of the folder above it, so tagged folders stay there.
    fallback(file + "/p/tagged.txt&reloaddir=true", {"operation": "create"}, changed=True)
    fallback(make + "/p/tagged&reloaddir=true", {"operation": "mkdir", "create_parents": "1"}, changed=True)

    copy = {"operation": "copy", "dst_repo": "{}", "dst_dir": "/p"}
    fallback(file + "/e.txt&reloaddir=true", copy, changed=True)  # Seahub crashes after copying
    for path, form in (("/e.txt", {**move, "dst_dir": "/"}), ("/missing.txt", move), ("/missing.txt", copy),
                       ("/e.txt", {**move, "dst_dir": ""}), ("/e.txt", {**move, "dst_repo": ""}),
                       ("/e.txt", {**copy, "dst_dir": "/nowhere"}), ("/e.txt", {**copy, "dst_repo": str(uuid.uuid4())})):
        fallback(file + path, form)
    fallback(file + "/p/q", {**move, "dst_dir": "/"}, changed=True)  # a folder
    locked = s.api("POST", "/api2/repos/", urllib.parse.urlencode({"name": "locked", "passwd": s.password}).encode())
    assert locked["encrypted"], locked
    for form in (move, copy):
        fallback(file + "/e.txt", {**form, "dst_repo": locked["repo_id"], "dst_dir": "/"})
    owner = call("GET", "/api2/account/info/")[4]["email"]
    db(f"REPLACE INTO seafile_db.UserQuota (user, quota) VALUES ('{owner}', 1)")
    fallback(file + "/e.txt", copy)
    fallback(file + "/e.txt", {**move, "dst_repo": "{dst}", "dst_dir": "/"})
    twin("POST", file + "/e.txt", move, 301)  # needs no space
    db(f"DELETE FROM seafile_db.UserQuota WHERE user='{owner}'")
    twin("POST", file + "/p/e.txt", {**move, "dst_dir": "/"}, 301)
    for repo in (a, b):  # may take longer than the native write budget
        upload(call("GET", f"/api2/repos/{repo}/upload-link/", seahub=True)[4], [("huge.bin", bytes(101 << 20))])
    fallback(file + "/huge.bin", {**move, "dst_repo": "{dst}", "dst_dir": "/"}, changed=True)
    log.info("all writes match Seahub")

    # Denied: wrong user, read-only share, revoked token.
    reader = user("reader@example.invalid")
    stranger = user("stranger@example.invalid")
    shared = s.api("PUT", f"/api2/repos/{a}/dir/shared_items/?p=/", urllib.parse.urlencode(
        {"share_type": "user", "username": call("GET", "/api2/account/info/", token=reader)[4]["email"],
         "permission": "r"}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert len(shared["success"]) == 1, shared
    attempts = [("GET", "/api2/repos/{}/upload-link/", None), ("GET", "/api2/repos/{}/update-blks-link/", None),
                ("POST", "/api2/repos/{}/dir/?p=/denied", {"operation": "mkdir"}),
                ("POST", "/api2/repos/{}/file/?p=/caf%C3%A9.md", {"operation": "rename", "newname": "no"}),
                ("POST", "/api2/repos/{}/file/?p=/denied.txt", {"operation": "create"}),
                ("DELETE", "/api2/repos/{}/file/?p=/caf%C3%A9.md", None),
                ("DELETE", "/api/v2.1/repos/{}/dir/?p=/v21%20(1)", None),
                ("POST", "/api2/repos/{}/?op=rename", {"repo_name": "stolen"}),
                ("POST", make + "/denied/deep", {"operation": "mkdir", "create_parents": "true"}),
                ("POST", file + "/n%20(1).txt", move), ("POST", file + "/n%20(1).txt", copy),
                ("POST", file + "/n%20(1).txt", {**move, "dst_repo": "{dst}"}),
                ("POST", file + "/n%20(1).txt", {**copy, "dst_repo": "{dst}"})]
    for token in (reader, stranger):
        for method, path, form in attempts:
            denied(token, method, path, form)
        # A library of their own: writable, but neither a way into A nor out of it.
        own = call("POST", "/api2/repos/", {"name": "own"}, token=token)
        assert own[:2] == (200, "hono"), own
        own = own[4]["repo_id"]
        # The activity feed records the new library.
        assert db(f"SELECT COUNT(*) FROM Activity WHERE repo_id='{own}' AND op_type='create' AND obj_type='repo'") == "1"
        assert call("POST", f"/api2/repos/{own}/file/?p=/mine.txt", {"operation": "create"}, token=token)[1] == "hono"
        before = tree(own, token)
        for form in (move, copy):
            denied(token, "POST", f"/api2/repos/{own}/file/?p=/mine.txt", {**form, "dst_dir": "/"})
            assert tree(own, token) == before, form
        denied(token, "POST", file + "/n%20(1).txt", {**move, "dst_repo": own, "dst_dir": "/"})
        assert tree(own, token) == before
        take = {**copy, "dst_repo": own, "dst_dir": "/"}
        if token == stranger:
            denied(token, "POST", file + "/n%20(1).txt", take)
            assert tree(own, token) == before
        else:  # read permission is enough to copy out
            result = call("POST", f"/api2/repos/{a}/file/?p=/n%20(1).txt", take, token=token)
            assert result[:2] == (200, "hono") and len(tree(own, token)) == len(before) + 1, result
    # A read-only library: nothing in or out by move, but copies may leave.
    db(f"UPDATE seafile_db.RepoInfo SET status=1 WHERE repo_id='{a}'")
    for path, form in ((file + "/n%20(1).txt", {**move, "dst_repo": "{dst}", "dst_dir": "/"}), (file + "/n%20(1).txt", copy),
                       (f"/api2/repos/{a2}/file/?p=/n.txt", {**copy, "dst_repo": a}),
                       (f"/api2/repos/{a2}/file/?p=/n.txt", {**move, "dst_repo": a}),
                       (make + "/denied/deep", {"operation": "mkdir", "create_parents": "true"})):
        denied(None, "POST", path, form)
    result = call("POST", f"/api2/repos/{a}/file/?p=/n%20(1).txt", {**copy, "dst_repo": a2, "dst_dir": "/"})
    assert result[:2] == (200, "hono"), result
    db(f"UPDATE seafile_db.RepoInfo SET status=0 WHERE repo_id='{a}'")
    for path in ("/api2/repos/{}/file/?p=/caf%C3%A9.md", "/api2/repos/{}/download-info/"):
        assert call("GET", path.format(a), token=stranger)[0] == 403
    got, want = (norm(call("GET", f"/api2/repos/{a}/", token=reader, seahub=flag)[4]) for flag in (False, True))
    assert got == want and '"owner": "share"' in got and '"permission": "r"' in got, (got, want)
    status, backend, *_ = call("GET", f"/api2/repos/{a}/file/?p=/caf%C3%A9.md", token=reader)
    assert (status, backend) == (200, "hono")
    db(f"DELETE FROM api2_token WHERE `key`='{stranger}'")
    denied(stranger, "POST", "/api2/repos/{}/dir/?p=/denied", {"operation": "mkdir"})
    log.info("denied requests answered by Seahub, nothing changed")

    if "--benchmark" in sys.argv:
        for i in range(12):
            for seahub in ((False, True) if i % 2 else (True, False)):
                repo = b if seahub else a
                call("GET", f"/api2/repos/{repo}/upload-link/", seahub=seahub, label="upload-link")
                call("GET", f"/api2/repos/{repo}/file/?p=/caf%C3%A9.md", seahub=seahub, label="download-link")
                call("GET", f"/api2/repos/{repo}/download-info/", seahub=seahub, label="download-info")
                assert call("POST", f"/api2/repos/{repo}/dir/?p=/bench{i}", {"operation": "mkdir"},
                            seahub=seahub, label="mkdir")[0] == 201
                assert call("DELETE", f"/api2/repos/{repo}/dir/?p=/bench{i}", seahub=seahub,
                            label="delete dir")[0] == 200
        for label in timings["hono"]:
            log.info("%s n=%d median_ms hono=%.1f seahub=%.1f", label, len(timings["hono"][label]),
                     statistics.median(timings["hono"][label]), statistics.median(timings["seahub"][label]))
        assert tree(a) == tree(b), (tree(a), tree(b))

    # Gunicorn stopped: the same operations must not need Django.
    sh("docker", "exec", name, "sh", "-c", 'kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"')
    wait_until("Gunicorn stopped", lambda: sh("docker", "exec", name, "sh", "-c",
               "pgrep -f seahub[.]wsgi >/dev/null || echo stopped", check=False) == "stopped", timeout=25, interval=1)
    link = call("GET", f"/api2/repos/{a}/upload-link/")
    assert link[:2] == (200, "hono"), link
    upload(link[4], [("offline.txt", b"offline")])
    steps = [("GET", f"/api2/repos/{a}/file/?p=/offline.txt", None, 200),
             ("GET", f"/api2/repos/{a}/download-info/", None, 200),
             ("GET", f"/api2/repos/{a}/", None, 200),
             ("POST", f"/api2/repos/{a}/dir/?p=/offline", {"operation": "mkdir"}, 201),
             ("POST", f"/api2/repos/{a}/dir/?p=/offline", {"operation": "rename", "newname": "o2"}, 200),
             ("POST", f"/api2/repos/{a}/file/?p=/offline.txt", {"operation": "rename", "newname": "o.txt"}, 301),
             ("POST", f"/api2/repos/{a}/file/?p=/o3.txt", {"operation": "create"}, 201),
             ("POST", f"/api2/repos/{a}/dir/?p=/o4/deep", {"operation": "mkdir", "create_parents": "true"}, 201),
             ("POST", f"/api2/repos/{a}/file/?p=/o.txt", {"operation": "copy", "dst_repo": a, "dst_dir": "/o4"}, 200),
             ("POST", f"/api2/repos/{a}/file/?p=/o.txt", {"operation": "copy", "dst_repo": a2, "dst_dir": "/"}, 200),
             ("POST", f"/api2/repos/{a}/file/?p=/o4/o.txt", {"operation": "move", "dst_repo": a, "dst_dir": "/o4/deep"}, 301),
             ("POST", f"/api2/repos/{a}/file/?p=/o4/deep/o.txt&reloaddir=true",
              {"operation": "move", "dst_repo": a2, "dst_dir": "/in é"}, 200),
             ("DELETE", f"/api2/repos/{a}/file/?p=/o.txt", None, 200),
             ("DELETE", f"/api/v2.1/repos/{a}/dir/?p=/o2", None, 200)]
    for method, path, form, status in steps:
        result = call(method, path, form)
        assert result[:2] == (status, "hono"), (path, result)
    assert urllib.request.urlopen(call("GET", f"/api2/repos/{a}/file/?p=/caf%C3%A9.md")[4]).read() == b"# hi"
    # A write slower than Bun's default 10s idle limit still gets its answer.
    sh("docker", "exec", name, "pkill", "-STOP", "-x", "seaf-server")
    resume = threading.Timer(12, sh, ("docker", "exec", name, "pkill", "-CONT", "-x", "seaf-server"))
    resume.start()
    result = call("POST", f"/api2/repos/{a}/file/?p=/o3.txt", {"operation": "copy", "dst_repo": a, "dst_dir": "/o4"})
    resume.join()
    assert result[:2] == (200, "hono") and result[4]["obj_name"] == "o3.txt", result
    names = [d["name"] for d in call("GET", f"/api2/repos/{a}/dir/?p=/o4")[4]]
    assert names == ["deep", "o3.txt"], names
    assert sh("docker", "exec", name, "sh", "-c", "pgrep -f seahub[.]wsgi || echo stopped", check=False) == "stopped"
    log.info("Gunicorn stopped, all transfer links and writes passed")
except Exception:
    log.error("\n".join(line for line in s.logs().splitlines() if "native" in line or "Error" in line)[-2000:])
    raise
finally:
    teardown(run)
