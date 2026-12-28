"""Concurrent uploads, history reads, listings and optional real desktop syncs."""

import argparse
import json
import math
import os
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from native_server import Bench, sh, teardown, wait_until
from run import Daemon
from check_fixes import Checks

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("image")
parser.add_argument("--seconds", type=int, default=120)
parser.add_argument("--workers", type=int, default=2, help="parallel upload and download pairs")
parser.add_argument("--rows", type=int, default=100000)
parser.add_argument("--daemon", type=Path, help="run two isolated desktop clients as well")
parser.add_argument("--searpc", type=Path, help="directory containing pysearpc")
args = parser.parse_args()
if min(args.seconds, args.workers, args.rows) < 1 or bool(args.daemon) != bool(args.searpc):
    parser.error("use positive sizes and supply --daemon and --searpc together")

run = uuid.uuid4().hex[:10]
s = Bench(
    args.image,
    run,
    "container",
    {
        "GUNICORN_CMD_ARGS": "--workers 1",
        "MALLOC_ARENA_MAX": "2",
        "ENABLE_GO_FILESERVER": "true",
        "SEAFILE_GO_FS_CACHE_MAX_MB": "64",
        "SEAHUB_IDLE_SECONDS": "120",
    },
)


def clone(stack, repo):
    root = stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))
    client = Daemon(args.daemon, Path(root))
    stack.callback(client.stop)
    client.start()
    info = s.api("GET", f"/api2/repos/{repo}/download-info/")
    client.rpc.download(
        repo,
        info.get("repo_version", 1),
        info["repo_name"],
        str(client.work),
        info["token"],
        None,
        info.get("magic"),
        info["email"],
        info.get("random_key"),
        info.get("enc_version"),
        json.dumps({"server_url": s.url, "is_readonly": 0}),
    )
    return Path(
        wait_until(
            "clone",
            lambda: next((r.worktree for r in client.rpc.get_repo_list(-1, -1) if r.id == repo), None),
        )
    )


def transfer(repo, worktree):
    samples = []
    while time.monotonic() < deadline:
        name = f"{len(samples)}.bin"
        data = os.urandom(1024 * 1024)
        start = time.monotonic()
        if worktree:
            (worktree / name).write_bytes(data)
            wait_until("desktop upload", lambda: name in s.tree(repo), timeout=60, interval=1)
        else:
            s.upload(repo, name, data)
        assert s.read(repo, name) == data, name
        samples.append(time.monotonic() - start)
        time.sleep(0.5)
    assert len(s.tree(repo)) == len(samples)
    return samples


def reads(path, count):
    samples = []
    while time.monotonic() < deadline:
        start = time.monotonic()
        result = s.api("GET", path)
        assert len(result if isinstance(result, list) else result["data"]) == count
        samples.append(time.monotonic() - start)
        time.sleep(0.1)
    return samples


def memory():
    # Current cgroup charges include file cache. Sum concurrent samples, not separate peaks.
    values = []
    while time.monotonic() < deadline:
        values.append(
            sum(
                int(sh("docker", "exec", s.name + "-" + role, "cat", "/sys/fs/cgroup/memory.current"))
                for role in ("seafile", "db", "redis")
            )
        )
        time.sleep(1)
    print(f"Max sampled stack memory including cache: {max(values) / 2**20:.1f} MiB ({len(values)} samples)")


try:
    s.start()
    checks = Checks(s)
    repo = checks.repo
    s.upload(repo, "sample", b"history")
    history = f"/api/v2.1/repos/{repo}/file/new_history/?path=/sample&per_page=20"
    wait_until("history", lambda: s.api("GET", history)["data"])
    sh(
        "docker",
        "exec",
        s.name + "-db",
        "sh",
        "-c",
        'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" seahub_db -e "$1"',
        "sh",
        f"""INSERT INTO FileHistory
       SELECT NULL,op_type,op_user,timestamp - INTERVAL seq SECOND,
       repo_id,commit_id,file_id,file_uuid,path,repo_id_path_md5,size,old_path
       FROM (SELECT * FROM FileHistory WHERE repo_id='{repo}' LIMIT 1) AS sample
       CROSS JOIN seq_1_to_{args.rows}""",
    )
    assert checks.upload(repo, [(f"{i}.txt", b"sample") for i in range(999)])[0] == 200
    with ExitStack() as stack:
        jobs = [(f"upload-{i}", transfer, checks.new_repo(f"upload-{i}"), None) for i in range(args.workers)]
        if args.daemon:
            sys.path[:0] = [str(args.searpc), str(Path(__file__).resolve().parents[3] / "seafile/python")]
            for i in range(2):
                library = checks.new_repo(f"sync-{i}")
                jobs.append((f"sync-{i}", transfer, library, clone(stack, library)))
        jobs.extend(
            [
                ("listing", reads, f"/api2/repos/{repo}/dir/?recursive=1", 1000),
                ("history", reads, history, min(args.rows + 1, 20)),
            ]
        )
        print(f"Running {args.seconds}s with {args.rows} synthetic history rows", flush=True)
        with ThreadPoolExecutor(len(jobs) + 1) as pool:
            deadline = time.monotonic() + args.seconds
            monitor = pool.submit(memory)
            results = [(label, pool.submit(fn, *params)) for label, fn, *params in jobs]
            for label, future in results:
                samples = sorted(future.result())
                assert samples, label
                print(
                    f"{label} n={len(samples)} p95={samples[math.ceil(0.95 * len(samples)) - 1] * 1000:.1f} ms"
                )
            monitor.result()
finally:
    teardown(run)
