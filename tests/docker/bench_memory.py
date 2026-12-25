"""Disposable CE memory, HTTP latency and range checks. See docker/compose/low-memory.md."""

import argparse
import sys
import uuid
import time
import statistics
import concurrent.futures
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT.parent / "seafile/tests/disposable"))
from run import Server, sh, teardown, LABEL, wait_until  # noqa: E402
from check_fixes import Checks  # noqa: E402

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("image")
parser.add_argument("--low-memory", action="store_true")
parser.add_argument(
    "--webapi", action="store_true", help="check Hono and failure fallback"
)
opts = parser.parse_args()
mode = "1" if opts.low_memory else "base"


class Bench(Server):
    def _run(self, role, image, *args):
        # Anonymous volumes exclude database and library tmpfs pages from memory totals.
        if args and args[0] == "--tmpfs":
            args = ("-v", *args[1:])
        if role == "db" and mode != "base":
            args = (
                *args,
                "-v",
                f"{ROOT}/docker/compose/low-memory.cnf:/etc/mysql/conf.d/low-memory.cnf:ro",
            )
        sh(
            "docker",
            "run",
            "-d",
            "--name",
            self.name + "-" + role,
            "--label",
            LABEL + "=" + self.run_id,
            "--network",
            self.name,
            "--network-alias",
            role,
            *args,
            image,
        )


run = uuid.uuid4().hex[:10]
env = {"ENABLE_GO_FILESERVER": "true"}
if mode != "base":
    env.update(
        GUNICORN_CMD_ARGS="--workers " + mode,
        MALLOC_ARENA_MAX="2",
        SEAFILE_GO_FS_CACHE_MAX_MB="64",
    )
s = Bench(opts.image, run, "container", env)


def sample():
    print(
        sh(
            "docker",
            "stats",
            "--no-stream",
            "--format",
            "{{.Name}} {{.MemUsage}}",
            *[s.name + "-" + r for r in ["seafile", "db", "redis"]],
        )
    )
    print(
        sh(
            "docker",
            "exec",
            s.name + "-seafile",
            "sh",
            "-c",
            """for p in /proc/[0-9]*; do awk '/^Pss:/{print $2}' $p/smaps_rollup 2>/dev/null | grep . | while read size; do echo $size $(tr '\\0' ' ' <$p/cmdline | cut -c1-85); done; done | sort -rn | head -20""",
        )
    )


try:
    print(mode, run)
    s.start()

    def ping():
        t = time.monotonic()
        assert s.api("GET", "/api2/ping/", auth=False) == "pong"
        return (time.monotonic() - t) * 1000

    ping()
    print("anonymous ping median ms", statistics.median(ping() for _ in range(40)))
    if opts.webapi:
        print(
            sh(
                "docker",
                "exec",
                s.name + "-seafile",
                "curl",
                "-fsS",
                "http://127.0.0.1:8099/api2/ping/",
                "-H",
                "X-Real-IP: 127.0.0.1",
            )
        )
        assert s.api("GET", "/api2/auth/ping/") == "pong"
        assert s.api("GET", "/api2/ping/?format=json") == "pong"
    print("endpoint concurrency median_ms p95_ms")
    rid = s.api("POST", "/api2/repos/", b"name=test")["repo_id"]
    s.upload(rid, "sample", b"x" * 1048576)
    assert s.read(rid, "sample") == b"x" * 1048576

    def get(path):
        t = time.monotonic()
        s.api("GET", path, raw=True)
        return round((time.monotonic() - t) * 1000, 2)

    c = Checks(s)
    for i in range(20):
        assert c.upload(rid, [("sample", str(i).encode())], replace="1")[0] == 200
    hist = f"/api/v2.1/repos/{rid}/file/history/?path=/sample&limit=20"
    new = f"/api/v2.1/repos/{rid}/file/new_history/?path=/sample&per_page=20"
    # Rapid updates are coalesced by seafevents. Seed a full single-author page.
    wait_until("first event", lambda: s.api("GET", new)["data"])
    sql = f"""INSERT INTO FileHistory
 SELECT NULL,op_type,op_user,timestamp - INTERVAL seq SECOND,repo_id,commit_id,
 file_id,file_uuid,path,repo_id_path_md5,size,old_path
 FROM (SELECT * FROM FileHistory WHERE repo_id='{rid}' ORDER BY id DESC LIMIT 1) AS sample
 CROSS JOIN seq_1_to_20"""
    sh(
        "docker",
        "exec",
        s.name + "-db",
        "sh",
        "-c",
        'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" seahub_db -e "$1"',
        "sh",
        sql,
    )
    assert len(s.api("GET", new)["data"]) == 20
    for path in [
        hist,
        new,
        "/api2/repos/",
        f"/api2/repos/{rid}/file/detail/?p=/sample",
        "/accounts/login/",
    ]:
        if "history" in path:
            print(path, len(s.api("GET", path)["data"]))
        get(path)
        for n in [1, 4]:
            with concurrent.futures.ThreadPoolExecutor(n) as pool:
                a = sorted(pool.map(get, [path] * 40))
            print(path, n, statistics.median(a), a[37])
    print("indexed rows", len(s.api("GET", new)["data"]))
    time.sleep(6)
    sample()
    blob = os.urandom(12 << 20)
    s.upload(rid, "large", blob)
    for start, end in [
        (0, 0),
        (10, 20),
        (100, len(blob) - 23),
        (len(blob) - 1, len(blob) - 1),
    ]:
        link = s.api("GET", f"/api2/repos/{rid}/file/?p=/large&reuse=1")
        assert (
            s.api(
                "GET",
                link,
                auth=False,
                raw=True,
                headers={"Range": f"bytes={start}-{end}"},
            )
            == blob[start : end + 1]
        )
    print("range checks passed")
    time.sleep(8)
    sample()
    if opts.webapi:
        sh("docker", "exec", s.name + "-seafile", "sv", "down", "/etc/service/webapi")
        print("Seahub fallback ms", ping())
finally:
    teardown(run)
