"""Running the server: health, trusted origins, logs, the library trash, and backup with restore."""
import gzip
import json
import logging
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from native_server import Server, sh, teardown, wait_until

logging.basicConfig(level=logging.INFO, format="%(message)s")
log = logging.getLogger("operations")
ORIGIN = "http://nas.example:8091"
shared = tempfile.TemporaryDirectory(prefix="seafdisp-", ignore_cleanup_errors=True)
backups = tempfile.TemporaryDirectory(prefix="seafdisp-", ignore_cleanup_errors=True)
run = uuid.uuid4().hex[:10]


class Stored(Server):
    def _run(self, role, image, *args):
        if role == "seafile":  # on the host, where backup.sh reads it
            args = ("-v", f"{shared.name}:/shared", *args[2:])
        super()._run(role, image, *args)


s = Stored(sys.argv[1], run, "container", {
    "ENABLE_GO_FILESERVER": "true", "SEAFILE_LOG_TO_STDOUT": "true",
    "CSRF_TRUSTED_ORIGINS": f"https://other.example, {ORIGIN}"})
box, database = s.name + "-seafile", s.name + "-db"


def db(query):
    return sh("docker", "exec", database, "sh", "-c",
              'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mariadb -uroot -N -e "$1"', "sh", query)


def health():
    try:
        with urllib.request.urlopen(s.url + "/healthz", timeout=15) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def sign_in(origin, language, password=None):
    class Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None
    opener = urllib.request.build_opener(Stay, urllib.request.HTTPCookieProcessor())
    head = {"Accept-Language": language, "Origin": origin}
    page = opener.open(urllib.request.Request(s.url + "/accounts/login/", headers=head)).read().decode()
    token = re.search(r'name="csrfmiddlewaretoken" value="(\w+)"', page).group(1)
    data = urllib.parse.urlencode({"login": s.email, "password": password or s.password, "csrfmiddlewaretoken": token}).encode()
    try:
        return opener.open(urllib.request.Request(s.url + "/accounts/login/", data, head)).status
    except urllib.error.HTTPError as e:
        return e.code


def ready():
    return s.api("GET", "/api2/repos/") is not None and health()[0] == 200


try:
    s.start()
    good = {"database": True, "cache": True, "files": True}
    assert wait_until("healthy", lambda: health()[0] == 200) and health() == (200, good), health()
    for role, key in (("redis", "cache"), ("db", "database")):
        sh("docker", "pause", f"{s.name}-{role}")
        time.sleep(6)  # an answer is kept for five seconds
        try:
            assert health() == (503, {**good, key: False}), (role, health())
        finally:
            sh("docker", "unpause", f"{s.name}-{role}")
        wait_until("recovery of " + role, lambda: health() == (200, good), timeout=60)
    sh("docker", "stop", s.name + "-redis")
    wait_until("stopped cache", lambda: health() == (503, {**good, "cache": False}), timeout=30)
    sh("docker", "start", s.name + "-redis")
    wait_until("recovery after a cache restart", lambda: health() == (200, good), timeout=60)
    # Hono counts failed sign-ins in Redis. Seahub never saw these requests.
    assert sign_in(s.url, "en") == 302 and sign_in(s.url, "en", "wrong") == 200
    try:
        s.api("POST", "/api2/auth-token/", urllib.parse.urlencode({"username": s.email, "password": "wrong"}).encode(), auth=False)
    except urllib.error.HTTPError as e:
        assert (e.code, e.headers["X-Seafile-Backend"]) == (400, "hono"), (e.code, e.headers)
    else:
        raise AssertionError("signed in with a wrong password")
    log.info("healthz tells a stuck database or cache apart and recovers")

    for language in ("en", "xx, en;q=0.5"):  # Hono, then Seahub
        assert sign_in(ORIGIN, language) == 302, language
        assert sign_in("http://evil.example", language) == 403, language
    log.info("CSRF_TRUSTED_ORIGINS is honoured by Hono and Seahub")

    output = subprocess.run(["docker", "logs", box], capture_output=True, text=True)
    output = output.stdout + output.stderr
    for name in ("seaf-server", "fileserver"):
        assert f"[{name}]" in output, (name, output[-3000:])
    log.info("docker logs shows the server and file server")

    old, recent, kept = (s.api("POST", "/api2/repos/", f"name={n}".encode())["repo_id"] for n in ("old", "recent", "kept"))
    for repo in (old, recent, kept):
        s.upload(repo, "note.txt", b"in " + repo.encode())
    for repo in (old, recent):
        s.api("DELETE", f"/api2/repos/{repo}/")
    db(f"UPDATE seafile_db.RepoTrash SET del_time=UNIX_TIMESTAMP()-31*86400 WHERE repo_id='{old}'")
    sh("docker", "restart", box)
    wait_until("restart", ready, timeout=300)
    wait_until("expired library left the trash", lambda: db("SELECT repo_id FROM seafile_db.GarbageRepos") == old, timeout=120)
    assert db("SELECT repo_id FROM seafile_db.RepoTrash") == recent
    gc = subprocess.run(["docker", "exec", box, "/scripts/gc.sh", "--rm-deleted"], capture_output=True, text=True)
    assert gc.returncode == 0 and "1 deleted libraries are still in the trash" in gc.stdout + gc.stderr, gc
    blocks = Path(shared.name) / "seafile/seafile-data/storage/blocks"
    assert not (blocks / old).exists() and (blocks / recent).exists()
    log.info("a restart empties the expired trash, GC removes it and reports the rest")

    script = Path(__file__).resolve().parents[2] / "docker/compose/backup.sh"
    env = {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", "HOME": str(Path.home()),
           "SEAFILE_CONTAINER": box, "SEAFILE_DB_CONTAINER": database}
    made = subprocess.run([script, shared.name, backups.name], env=env, capture_output=True, text=True)
    assert made.returncode == 0, made
    dump, = (Path(backups.name) / "databases").iterdir()
    assert dump.name.endswith(".sql.gz"), dump
    s.api("DELETE", f"/api2/repos/{kept}/")
    s.api("DELETE", f"/api/v2.1/admin/trash-libraries/{kept}/")
    sh("docker", "stop", box)
    subprocess.run(["docker", "exec", "-i", database, "sh", "-c", 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mariadb -uroot'],
                   input=gzip.decompress(dump.read_bytes()), check=True)
    sh("rm", "-rf", str(blocks / kept))
    sh("rsync", "-a", backups.name + "/data/", shared.name + "/seafile/")
    sh("docker", "start", box)
    wait_until("restored server", ready, timeout=300)
    assert s.read(kept, "note.txt") == b"in " + kept.encode()
    log.info("a backup of the running server restores a deleted library")
    log.info("all operations checks passed")
except BaseException:
    log.info(s.logs())
    raise
finally:
    teardown(run)
    shared.cleanup()
    backups.cleanup()
