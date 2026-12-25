"""Compare authenticated Hono reads with Seahub, then stop Gunicorn and repeat."""

import json
import statistics
import time
import concurrent.futures
import urllib.parse
import sys
import urllib.error
import urllib.request
import uuid

from native_server import Bench, sh, teardown, wait_until  # noqa: E402

run = uuid.uuid4().hex[:10]
idle = "--idle" in sys.argv


s = Bench(
    sys.argv[1],
    run,
    "container",
    {
        "GUNICORN_CMD_ARGS": "--workers 1",
        "MALLOC_ARENA_MAX": "2",
        "TIME_ZONE": "Etc/UTC",  # what a default install writes
        "SEAHUB_IDLE_SECONDS": "5" if idle else "0",
        "ENABLE_GO_FILESERVER": "true",
        "SEAFILE_GO_FS_CACHE_MAX_MB": "64",
    },
)
name = s.name + "-seafile"


def db(statement):
    return sh(
        "docker",
        "exec",
        s.name + "-db",
        "sh",
        "-c",
        'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" -NB seahub_db -e "$1"',
        "sh",
        statement,
    )


def read(path, reference=False, token=None, timings=None, extra=None, seen=None):
    headers = {"Authorization": "Token " + (s.token if token is None else token)}
    headers.update(extra or {})
    if reference:
        headers["Cookie"] = "test=reference"
    request = urllib.request.Request(s.url + path, headers=headers)
    started = time.perf_counter()
    with urllib.request.urlopen(request, timeout=120) as response:
        assert (response.headers.get("X-Seafile-Backend") == "hono") != reference, (
            path,
            response.headers,
        )
        body = response.read()
        if seen is not None:
            seen.update(response.headers)
        if timings is not None:
            timings.append((time.perf_counter() - started) * 1000)
        value = json.loads(body)
        if path.split("?")[0] == "/api2/repos/":
            for repo in value:
                # The two requests may straddle a second boundary.
                repo["mtime_relative"] = repo["mtime_relative"].split(" >")[0]
        return value


def compare_timings(path, expected):
    samples = {False: [], True: []}
    for i in range(20):
        for reference in (True, False) if i % 2 else (False, True):
            assert read(path, reference, timings=samples[reference]) == expected
    print(
        path,
        "n=20 median_ms/p95_ms",
        {
            backend: (
                round(statistics.median(samples[ref]), 2),
                round(statistics.quantiles(samples[ref], n=20)[18], 2),
            )
            for backend, ref in (("hono", False), ("seahub", True))
        },
    )


def backend(path, **extra):
    request = urllib.request.Request(
        s.url + path, headers={"Authorization": "Token " + s.token, **extra}
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.headers.get("X-Seafile-Backend")


def denied(path, token, offline=False):
    try:
        read(path, token=token)
    except urllib.error.HTTPError as err:
        assert err.code in ((401, 403, 502, 503) if offline else (401, 403)), err.code
        return
    raise AssertionError("unauthorized request succeeded")


try:
    print(s.name)
    s.start()
    repo = s.api("POST", "/api2/repos/", b"name=Test")["repo_id"]
    s.upload(repo, "sample", b"x" * 4096)
    s.api("POST", f"/api2/repos/{repo}/dir/?p=/nested", b"operation=mkdir", raw=True)
    from check_fixes import Checks

    assert (
        Checks(s).upload(
            repo,
            [("café.txt", b"nested"), ("notes.md", b"# Test"), ("file.docx", b"x"), ("table.csv", b"a,b")],
            parent_dir="/nested",
        )[0]
        == 200
    )
    history = f"/api/v2.1/repos/{repo}/file/new_history/?path=/sample&per_page=20"
    wait_until("history populated", lambda: s.api("GET", history)["data"])
    if "--benchmark" in sys.argv:
        checks = Checks(s)
        large = checks.new_repo("listings")
        files = [(f"f{i:05d}.txt", f"small {i}\n".encode()) for i in range(999)]
        assert checks.upload(large, files)[0] == 200
        for suffix in ("?recursive=1", ""):
            listing = f"/api2/repos/{large}/dir/{suffix}"
            reference = read(listing, True)
            assert len(reference) == len(files) and read(listing) == reference
            compare_timings(listing, reference)
    # Exercise both tables even on a fresh instance without file comments.
    db(f"""
        INSERT INTO base_userstarredfiles (email,org_id,repo_id,path,is_dir)
          VALUES ('{s.email}',-1,'{repo}','/sample',0);
        INSERT INTO tags_fileuuidmap (uuid,repo_id,repo_id_parent_path_md5,parent_path,filename,is_dir)
          SELECT REPLACE(UUID(),'-',''),'{repo}',MD5('{repo}/'),'/','sample',0
          WHERE NOT EXISTS (SELECT 1 FROM tags_fileuuidmap WHERE repo_id='{repo}' AND filename='sample');
        INSERT INTO base_filecomment (uuid_id,author,comment,created_at,updated_at,resolved,detail)
          SELECT uuid,'{s.email}','test',UTC_TIMESTAMP(),UTC_TIMESTAMP(),0,''
          FROM tags_fileuuidmap WHERE repo_id='{repo}' AND filename='sample';
    """)
    # Parity fixtures: a read-only library and a 1280-byte library (1.25 KB rounds half-even).
    fixtures = Checks(s)
    readonly = fixtures.new_repo("readonly")
    s.upload(readonly, "kept", b"r")
    s.api("POST", f"/api2/repos/{readonly}/dir/?p=/sub", b"operation=mkdir", raw=True)
    db(f"UPDATE seafile_db.RepoInfo SET status=1 WHERE repo_id='{readonly}'")
    sized = fixtures.new_repo("sized")
    s.upload(sized, "half", b"h" * 1280)
    wait_until(
        "library size computed",
        lambda: any(r["id"] == sized and r["size"] == 1280 for r in read("/api2/repos/", True)),
    )
    paths = [
        "/api2/auth/ping/",
        "/api2/account/info/",
        "/api2/repos/",
        "/api2/repos/?type=mine&nameContains=te",
        f"/api2/repos/{readonly}/dir/?p=/",
        f"/api2/repos/{readonly}/dir/?recursive=1",
        f"/api/v2.1/repos/{readonly}/dir/?p=/",
        history,
        f"/api2/repos/{repo}/file/detail/?p=/sample",
        f"/api2/repos/{repo}/file/detail/?p=/nested/notes.md",
        f"/api2/repos/{repo}/file/detail/?p=/nested/file.docx",
        f"/api2/repos/{repo}/file/detail/?p=/nested/table.csv",
        f"/api2/repos/{repo}/file/detail/?p=/nested/caf%C3%A9.txt",
        f"/api2/repos/{repo}/dir/metadata/",
        f"/api2/repos/{repo}/dir/metadata/?p=/nested/",
        f"/api2/repos/{repo}/file/metadata/?p=/sample",
        f"/api2/repos/{repo}/dir/?p=/",
        f"/api/v2.1/repos/{repo}/dir/?p=/",
        f"/api/v2.1/repos/{repo}/dir/?p=/nested",
        f"/api2/repos/{repo}/dir/?recursive=1",
        f"/api/v2.1/repos/{repo}/dir/?p=/&recursive=1&t=f",
        f"/api/v2.1/repos/{repo}/dir/?p=/nested&recursive=1",
        f"/api/v2.1/repos/{repo}/dir/?p=/&recursive=1&t=d",
    ]
    refs = {}
    for path in paths:
        refs[path] = read(path, True)
        actual = read(path)
        assert actual == refs[path], (path, actual, refs[path])
        print("parity", path)
    for listing, perm in ((f"/api2/repos/{readonly}/dir/?p=/", "rw"),
                          (f"/api2/repos/{readonly}/dir/?recursive=1", "r")):
        seen = [{}, {}]
        for reference in (True, False):
            read(listing, reference, seen=seen[reference])
        assert seen[0]["dir_perm"] == seen[1]["dir_perm"] == perm, (listing, seen)
    assert refs[f"/api/v2.1/repos/{readonly}/dir/?p=/"]["user_perm"] == "r"
    assert [r["size_formatted"] for r in refs["/api2/repos/"] if r["id"] == sized] == ["1.2\xa0KB"]
    assert backend("/api2/repos/", **{"Accept-Language": "en;q=0.1,fr"}) != "hono"
    assert backend("/api2/repos/", **{"Accept-Language": "en-US,en;q=0.9"}) == "hono"
    print("read-only dir_perm, half-even size and Accept-Language fallback match")
    sample = refs[f"/api2/repos/{repo}/file/detail/?p=/sample"]
    assert sample["starred"] and sample["comment_total"] == 1
    if "--benchmark" in sys.argv:
        for path in paths:
            compare_timings(path, refs[path])
    denied(history, "0" * 40)
    other = "reader@example.invalid"
    form = urllib.parse.urlencode({"password": s.password, "email": other}).encode()
    s.api(
        "PUT",
        f"/api2/accounts/{other}/",
        form,
        raw=True,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    token = s.api(
        "POST",
        "/api2/auth-token/",
        urllib.parse.urlencode({"username": other, "password": s.password}).encode(),
        auth=False,
    )["token"]
    denied(history, token)
    denied(paths[-1], token)
    for path in paths:
        if "/metadata/" in path or "/detail/" in path:
            denied(path, token)
    device = s.api(
        "POST",
        "/api2/auth-token/",
        urllib.parse.urlencode(
            dict(
                username=s.email,
                password=s.password,
                platform="mac",
                device_id="1" * 40,
                device_name="test",
            )
        ).encode(),
        auth=False,
    )["token"]
    assert device != s.token
    assert read(paths[0], token=device) == refs[paths[0]]
    db("UPDATE api2_tokenv2 SET last_accessed=UTC_TIMESTAMP() - INTERVAL 11 MINUTE")
    assert read(paths[0], token=device) == refs[paths[0]]
    assert (
        db(
            "SELECT COUNT(*) FROM api2_tokenv2 WHERE last_accessed > UTC_TIMESTAMP() - INTERVAL 1 MINUTE"
        )
        == "1"
    )
    db("UPDATE api2_tokenv2 SET wiped_at=UTC_TIMESTAMP()")
    denied(paths[0], device)
    print("device token accepted before wipe and denied after")
    db(
        "UPDATE api2_tokenv2 SET wiped_at=NULL, last_accessed=UTC_TIMESTAMP() - INTERVAL 11 MINUTE"
    )
    if not idle:
        sh(
            "docker",
            "exec",
            name,
            "sh",
            "-c",
            'kill -TERM "$(cat /opt/seafile/pids/seahub.pid)"',
        )

    def asleep():
        return (
            sh(
                "docker",
                "exec",
                name,
                "sh",
                "-c",
                "test ! -f /opt/seafile/pids/seahub.pid && ! pgrep -x gunicorn && echo stopped || true",
            )
            == "stopped"
        )

    wait_until("Gunicorn stopped", asleep, timeout=25, interval=1)
    assert read(paths[0], token=device) == refs[paths[0]]
    assert (
        db(
            "SELECT COUNT(*) FROM api2_tokenv2 WHERE last_accessed > UTC_TIMESTAMP() - INTERVAL 1 MINUTE"
        )
        == "1"
    )
    for path in paths:
        assert read(path) == refs[path], path
    if idle:
        sh(
            "docker",
            "exec",
            name,
            "sh",
            "-c",
            "pgrep -x seahub-idle >/dev/null && curl -fsS http://localhost/api2/ping/ && curl -fsS http://localhost/seafhttp/protocol-version",
        )
    print("Gunicorn stopped, all reads passed")
    assert asleep()
    print(
        sh(
            "docker",
            "stats",
            "--no-stream",
            "--format",
            "{{.Name}} {{.MemUsage}}",
            name,
            s.name + "-db",
            s.name + "-redis",
        )
    )
    if idle:
        start = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            pages = list(
                pool.map(
                    lambda _: s.api("GET", "/accounts/login/", auth=False, raw=True, headers={"Accept-Language": "xx, en;q=0.5"}),
                    range(4),
                )
            )
        assert all(b"password" in page for page in pages) and not asleep()
        print(
            "four concurrent cold login pages", round(time.monotonic() - start, 2), "s"
        )
        wait_until("second idle shutdown", asleep, timeout=25, interval=1)
        assert s._login() == s.token
        print("cold password login passed")
    db("UPDATE ccnet_db.EmailUser SET is_active=0")
    denied(history, s.token, offline=not idle)
    db("UPDATE ccnet_db.EmailUser SET is_active=1")
    assert read(history) == refs[history]
    db("DELETE FROM api2_token")
    denied(history, s.token, offline=not idle)
    print("disabled account and revoked token denied")
except Exception:
    print(
        sh(
            "docker",
            "exec",
            name,
            "sh",
            "-c",
            "ls -la /run/seafile-native; cat /run/seafile-public/settings.json",
            check=False,
        )
    )
    print(
        "\n".join(
            line
            for line in s.logs().splitlines()
            if "native read" in line or "Error:" in line
        )[-500:]
    )
    raise
finally:
    teardown(run)
