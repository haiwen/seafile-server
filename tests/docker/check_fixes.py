#!/usr/bin/env python3
"""Run the fork's server fixes against a throwaway Seafile server in Docker.

Run it on both images to see that each check tells the bug apart from the fix:
  python3 tests/docker/check_fixes.py --image seafileltd/seafile-mc:13.0.32   # stock
  python3 tests/docker/check_fixes.py --image seafile-mc:13.0.32-fork        # this fork
Add --go-fileserver to test the Go fileserver instead of the default C one.
Reuses Server/teardown from the sibling seafile repo's tests/disposable/run.py.
"""
import argparse
import hashlib
import ipaddress
import json
import logging
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import uuid
from pathlib import Path

log = logging.getLogger("check_fixes")
DATA = "/shared/seafile/seafile-data"


def multipart(fields, files):
    b = uuid.uuid4().hex
    out = b"".join(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
                   for k, v in fields.items())
    for name, data in files:
        out += (f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n").encode() + data + b"\r\n"
    return out + f"--{b}--\r\n".encode(), f"multipart/form-data; boundary={b}"


class Checks:
    def __init__(self, srv):
        self.srv = srv
        self.tokens = {}
        self.repo = self.new_repo("checks")

    def new_repo(self, name):
        return self.srv.api("POST", "/api2/repos/", urllib.parse.urlencode({"name": name}).encode())["repo_id"]

    def upload(self, repo, files, **fields):
        """POST files to an upload link; returns (status, body)."""
        fields = {"parent_dir": "/", **fields}
        p = urllib.parse.quote(fields["parent_dir"])
        link = self.srv.api("GET", f"/api2/repos/{repo}/upload-link/?p={p}")  # a link is bound to one folder
        body, ctype = multipart(fields, files)
        try:
            return 200, self.srv.api("POST", link + "?ret-json=1", body, raw=True, headers={"Content-Type": ctype})
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def names(self, repo, path="/"):
        r = self.srv.api("GET", f"/api2/repos/{repo}/dir/?p={urllib.parse.quote(path)}")
        return {d["name"]: d["type"] for d in r}

    def exec(self, *cmd):
        return subprocess.run(["docker", "exec", f"{self.srv.name}-seafile", *cmd],
                              capture_output=True, text=True)

    def folder_kept_on_file_replace(self):
        """#3130: uploading file "docs" with replace=1 must not wipe folder "docs"."""
        self.srv.api("POST", f"/api2/repos/{self.repo}/dir/?p=/docs", b"operation=mkdir")
        status, body = self.upload(self.repo, [("inside.txt", b"keep me\n")], parent_dir="/docs")
        assert status == 200 and "inside.txt" in self.names(self.repo, "/docs"), f"setup upload {status} {body[:200]!r}"
        status, body = self.upload(self.repo, [("docs", b"a file\n")], replace="1")
        top = self.names(self.repo)
        assert top.get("docs") == "dir", f"folder gone, root is {top} (upload {status} {body[:200]!r})"
        assert "inside.txt" in self.names(self.repo, "/docs"), "folder kept but its content is gone"
        return f"folder kept with its content, file stored as {sorted(n for n in top if n.startswith('docs'))}"

    def long_name_upload(self):
        """#3127: a 250 byte file name must upload."""
        name = "n" * 246 + ".txt"
        status, body = self.upload(self.repo, [(name, b"long\n")])
        assert status == 200 and name in self.names(self.repo), f"upload {status}: {body[:200]!r}"
        return "250 byte name uploaded"

    def batch_collision(self):
        """An auto-numbered file must not be replaced later in the same request."""
        repo = self.new_repo("batch")
        self.srv.api("POST", f"/api2/repos/{repo}/dir/?p=/docs", b"operation=mkdir")
        status, body = self.upload(repo, [("docs", b"first"), ("docs (1)", b"second")], replace="1")
        assert status == 200, (status, body[:200])
        assert self.names(repo)["docs"] == "dir"
        assert self.srv.read(repo, "docs (1)") == b"second"
        assert self.srv.read(repo, "docs (2)") == b"first"
        return "directory and both files kept"

    def retry_final_chunk(self):
        """Reject a bad last chunk without losing the prefix or replacing the old file."""
        repo = self.new_repo("chunks")
        assert self.upload(repo, [("test.txt", b"old")])[0] == 200

        def send(chunk, span):
            link = self.srv.api("GET", f"/api2/repos/{repo}/update-link/?p=/")
            body, mime = multipart({"target_file": "/test.txt"}, [("test.txt", chunk)])
            headers = {"Content-Type": mime, "Content-Disposition": 'attachment; filename="test.txt"',
                       "Content-Range": f"bytes {span}/5"}
            try:
                self.srv.api("POST", link, body, raw=True, headers=headers)
                return 200
            except urllib.error.HTTPError as e:
                if span == "3-4":
                    assert b"Upload offset is invalid" in e.read()
                return e.code

        # A wrong offset takes priority over a simultaneous size mismatch.
        assert send(b"cde", "3-4") == 400
        assert send(b"ab", "0-1") == 200
        assert send(b"cde", "3-4") == 400
        for bad in (b"c", b"cdef"):
            assert send(bad, "2-4") == 400
            assert self.srv.read(repo, "test.txt") == b"old"
        assert send(b"cde", "2-4") == 200
        assert self.srv.read(repo, "test.txt") == b"abcde"
        return "short and oversized chunks refused, retry kept the prefix"

    def block_update_keeps_folder(self):
        """Follow a real block update link with a directory as the target."""
        repo = self.new_repo("blocks")
        self.srv.api("POST", f"/api2/repos/{repo}/dir/?p=/docs", b"operation=mkdir")
        assert self.upload(repo, [("seed", b"keep")], parent_dir="/docs")[0] == 200
        link = self.srv.api("GET", f"/api2/repos/{repo}/update-blks-link/?p=/")
        block = hashlib.sha1(b"keep").hexdigest()
        body, mime = multipart({"target_file": "/docs", "file_size": "4", "blockids": json.dumps([block])}, [])
        self.srv.api("POST", link + "?commitonly=1", body, raw=True, headers={"Content-Type": mime})
        assert self.srv.read(repo, "docs/seed") == b"keep"
        assert self.srv.read(repo, "docs (1)") == b"keep"
        return "block update kept the folder and stored the file beside it"

    def copy_respects_quota(self):
        """#3128: copying inside one library must not go past the quota."""
        repo = self.new_repo("quota")
        size = 3 * 1024 * 1024
        assert self.upload(repo, [("big.bin", os.urandom(size))])[0] == 200
        def usage():
            return self.srv.api("GET", "/api2/account/info/")["usage"] >= size
        deadline = time.time() + 120
        while not usage():  # repo size is computed in the background
            assert time.time() < deadline, "usage never caught up"
            time.sleep(2)
        email = urllib.parse.quote(self.srv.email)
        self.srv.api("PUT", f"/api/v2.1/admin/users/{email}/", b"quota_total=5")  # MB, below 2 copies
        payload = json.dumps({"src_repo_id": repo, "src_parent_dir": "/", "src_dirents": ["big.bin"],
                              "dst_repo_id": repo, "dst_parent_dir": "/dst"}).encode()
        self.srv.api("POST", f"/api2/repos/{repo}/dir/?p=/dst", b"operation=mkdir")
        try:
            self.srv.api("POST", "/api/v2.1/repos/sync-batch-copy-item/", payload,
                         headers={"Content-Type": "application/json"})
            copied = "big.bin" in self.names(repo, "/dst")
        except urllib.error.HTTPError as e:
            log.info("copy refused: %s %s", e.code, e.read()[:200])
            copied = False
        self.srv.api("PUT", f"/api/v2.1/admin/users/{email}/", b"quota_total=1000000")  # out of the way again
        assert not copied, "copy went through past the quota"
        return "copy refused over quota"

    def upload_survives_disconnect(self):
        """#3140: a fully sent upload must be saved even if the client hangs up."""
        name, data = "dropped.bin", os.urandom(64 * 1024 * 1024)
        link = urllib.parse.urlsplit(self.srv.api("GET", f"/api2/repos/{self.repo}/upload-link/"))
        body, ctype = multipart({"parent_dir": "/"}, [(name, data)])
        with socket.create_connection((link.hostname, link.port)) as s:
            s.sendall((f"POST {link.path}?ret-json=1 HTTP/1.1\r\nHost: {link.netloc}\r\n"
                       f"Content-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body)
        # closed right after the last byte, before any response
        deadline = time.time() + 60
        while time.time() < deadline:
            if name in self.names(self.repo):
                return "upload saved after client hung up"
            time.sleep(2)
        raise AssertionError("upload lost after client hung up")

    def gc_removes_deleted_library(self):
        """#3092: GC must remove all storage of a deleted library."""
        repo = self.new_repo("gc")
        assert self.upload(repo, [(f"f{i}.bin", os.urandom(2048)) for i in range(400)])[0] == 200
        self.srv.api("DELETE", f"/api2/repos/{repo}/")
        self.srv.api("DELETE", f"/api/v2.1/admin/trash-libraries/{repo}/")
        dirs = [f"{DATA}/storage/{k}/{repo}" for k in ("blocks", "fs", "commits")]
        before = self.exec("sh", "-c", f"find {' '.join(dirs)} -type f | wc -l").stdout.strip()
        gc = self.exec("sh", "-c", "cd /opt/seafile/seafile-server-latest/seafile && "
                       f"LD_LIBRARY_PATH=$PWD/lib bin/seafserv-gc -F /opt/seafile/conf -d {DATA} -r")
        log.info("gc exit %s, tail: %s", gc.returncode, (gc.stdout + gc.stderr)[-400:])
        left = self.exec("sh", "-c", f"ls -d {' '.join(dirs)} 2>/dev/null").stdout.split()
        assert int(before) > 400, f"expected stored objects before GC, found {before}"
        assert gc.returncode == 0 and not left, f"GC exit {gc.returncode}, left {left}"
        return f"{before} stored objects removed"

    def sync(self, repo, method, path, data=None):
        """One request of the desktop client's sync protocol; returns (status, body)."""
        if repo not in self.tokens:
            self.tokens[repo] = self.srv.api("GET", f"/api2/repos/{repo}/download-info/")["token"]
        try:
            return 200, self.srv.api(method, f"/seafhttp/repo/{repo}/{path}", data, auth=False, raw=True,
                                     headers={"Seafile-Repo-Token": self.tokens[repo]})
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def damaged_block_refused(self):
        """A block whose content does not match its ID must not be stored."""
        data = os.urandom(4096)
        path = f"block/{hashlib.sha1(data).hexdigest()}"
        status, _ = self.sync(self.repo, "PUT", path, data[:-1] + bytes([data[-1] ^ 1]))
        assert status == 400, f"damaged block answered {status}"
        assert self.sync(self.repo, "GET", path)[0] != 200, "damaged block was stored"
        assert self.sync(self.repo, "PUT", path, data)[0] == 200, "good block refused"
        assert self.sync(self.repo, "GET", path) == (200, data), "good block not readable"
        return "damaged block refused, good one stored"

    def edits_survive_password_change(self):
        """A client may upload edits made before a password change, but not replace the encryption settings."""
        repo = self.srv.api("POST", "/api2/repos/", b"name=locked&passwd=first-pass")["repo_id"]

        def head():
            commit = json.loads(self.sync(repo, "GET", "commit/HEAD")[1])["head_commit_id"]
            return json.loads(self.sync(repo, "GET", f"commit/{commit}")[1])

        def push(commit):
            commit = {**commit, "commit_id": secrets.token_hex(20)}
            status, body = self.sync(repo, "PUT", f"commit/{commit['commit_id']}", json.dumps(commit).encode())
            assert status == 200, f"commit upload answered {status}: {body[:200]!r}"
            return self.sync(repo, "PUT", f"commit/HEAD?head={commit['commit_id']}")[0]

        old = head()
        self.srv.api("PUT", f"/api/v2.1/repos/{repo}/set-password/",
                     b"operation=change-password&old_password=first-pass&new_password=second-pass")
        new = head()
        assert new["magic"] != old["magic"], "password was not changed"
        # The client's next commit still carries the settings it knew.
        status = push({**old, "parent_id": old["commit_id"]})
        assert status == 200, f"edit made before the password change answered {status}"
        merged = head()
        assert merged["commit_id"] != new["commit_id"], "edit was not merged"
        assert (merged["magic"], merged["key"]) == (new["magic"], new["key"]), "merge restored the old password"
        status = push({**merged, "parent_id": merged["commit_id"], "magic": old["magic"], "key": old["key"]})
        assert status != 200 and head()["commit_id"] == merged["commit_id"], f"new encryption settings accepted ({status})"
        return "old edit merged with the new password, foreign settings refused"

    def update_link_keeps_to_folder(self):
        """An update link for one folder must not change files in another one."""
        repo = self.new_repo("update-link")
        for d in ("/a", "/b"):
            self.srv.api("POST", f"/api2/repos/{repo}/dir/?p={d}", b"operation=mkdir")
            assert self.upload(repo, [("f.txt", b"old")], parent_dir=d)[0] == 200

        def update(op, target):
            link = self.srv.api("GET", f"/api2/repos/{repo}/update-link/?p=/a" + ("&from=web" if op == "aj" else ""))
            assert f"/update-{op}/" in link, link
            body, ctype = multipart({"target_file": target}, [("f.txt", b"new")])
            try:
                self.srv.api("POST", link, body, raw=True, headers={"Content-Type": ctype})
                return 200
            except urllib.error.HTTPError as e:
                return e.code

        ids = lambda: self.srv.api("GET", f"/api2/repos/{repo}/file/detail/?p=/b/f.txt")["id"]
        before = ids()
        for op in ("api", "aj"):
            status = update(op, "/b/f.txt")
            assert status == 403, f"update-{op} into another folder answered {status}"
        assert ids() == before, "file in another folder was changed"
        for op in ("api", "aj"):
            status = update(op, "/a/f.txt")
            assert status == 200, f"update-{op} in its own folder answered {status}"
        return "other folder refused, own folder updated"

    def db(self, statement):
        r = subprocess.run(["docker", "exec", f"{self.srv.name}-db", "sh", "-c",
                            'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mariadb -uroot -N -e "$1" seafile_db', "sh", statement],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        return r.stdout.strip()

    def repeat_sync_keeps_device_ip(self):
        """A device's second sync must store its address, not its client ID."""
        client = secrets.token_hex(20)
        for _ in range(2):
            status, body = self.sync(self.repo, "GET", f"permission-check/?op=upload&client_id={client}&client_name=pc&client_ver=9.0.0")
            assert status == 200, f"permission check answered {status}: {body[:200]!r}"
        ip = self.db(f"SELECT peer_ip FROM RepoTokenPeerInfo WHERE peer_id='{client}'")
        ipaddress.ip_address(ip)
        return f"address is {ip}"

    def restart_resumes_background_work(self):
        """Merges and size updates that were queued when the file server died run after its restart."""
        repo = self.new_repo("restart")
        self.srv.api("POST", f"/api2/repos/{repo}/dir/?p=/docs", b"operation=mkdir")
        shared = self.srv.api("GET", f"/api2/repos/{repo}/dir/sub_repo/?p=/docs&name=docs")["sub_repo_id"]

        def wait(what, done):
            deadline = time.time() + 90
            while not done():
                assert time.time() < deadline, what
                time.sleep(1)

        def sized():
            return self.db(f"SELECT s.size FROM RepoSize s JOIN Branch b ON b.repo_id=s.repo_id AND b.commit_id=s.head_id WHERE s.repo_id='{repo}'")

        head = self.db(f"SELECT commit_id FROM Branch WHERE repo_id='{shared}'")
        base = self.db(f"SELECT base_commit FROM VirtualRepo WHERE repo_id='{shared}'")
        assert self.upload(repo, [("f.txt", b"hello")], parent_dir="/docs")[0] == 200
        wait("upload never reached the shared folder", lambda: "f.txt" in self.names(shared))
        wait("size never computed", lambda: sized() == "5")

        # Put the database back to the moment before the background work.
        self.db(f"UPDATE Branch SET commit_id='{head}' WHERE repo_id='{shared}'; "
                f"UPDATE VirtualRepo SET base_commit='{base}' WHERE repo_id='{shared}'; "
                f"DELETE FROM RepoSize WHERE repo_id='{repo}'")
        assert "f.txt" not in self.names(shared), "setup did not undo the merge"
        assert self.exec("pkill", "-KILL", "-x", "fileserver").returncode == 0, "file server not running"
        wait("shared folder not merged after the restart", lambda: "f.txt" in self.names(shared))
        wait("size not computed after the restart", lambda: sized() == "5")
        return "merge and size update done after the restart"

    def filehistory_index(self):
        """Startup adds the FileHistory index the shipped SQL forgets."""
        r = self.exec("python3", "/scripts/ensure_indexes.py")
        out = r.stdout + r.stderr
        assert r.returncode == 0 and "already has an index" in out, out.strip()[-300:]
        return "FileHistory has an index on repo_id_path_md5"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", default="seafile-mc:13.0.32-fork")
    ap.add_argument("--harness", default=str(Path(__file__).resolve().parents[3] / "seafile/tests/disposable"))
    ap.add_argument("--go-fileserver", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    sys.path.insert(0, a.harness)
    from run import Server, teardown, wait_until

    run_id = secrets.token_hex(4)
    srv = Server(a.image, run_id, "container", {"ENABLE_GO_FILESERVER": "true"} if a.go_fileserver else None)
    results = {}
    try:
        srv.start()
        # Native token login can succeed before the admin endpoints are ready.
        wait_until("Seahub login page", lambda: srv.api("GET", "/accounts/login/", auth=False, raw=True, headers={"Accept-Language": "xx, en;q=0.5"}),
                   timeout=120, interval=1)
        checks = Checks(srv)
        for name in ("folder_kept_on_file_replace", "long_name_upload", "copy_respects_quota",
                     "batch_collision", "retry_final_chunk", "block_update_keeps_folder",
                     "upload_survives_disconnect", "gc_removes_deleted_library",
                     "damaged_block_refused", "edits_survive_password_change",
                     "update_link_keeps_to_folder", "filehistory_index", "repeat_sync_keeps_device_ip",
                     *(["restart_resumes_background_work"] if a.go_fileserver else [])):
            try:
                results[name] = ("PASS", getattr(checks, name)())
            except Exception as e:
                results[name] = ("FAIL", repr(e))
            log.info("%s %s: %s", results[name][0], name, results[name][1])
    except Exception:
        log.exception("server did not start")
        log.error("server log tail:\n%s", srv.logs())
    finally:
        teardown(run_id)
    failed = [n for n, (r, _) in results.items() if r != "PASS"]
    log.info("RESULT on %s (%s fileserver): %d passed, %d failed %s", a.image, "Go" if a.go_fileserver else "C", len(results) - len(failed), len(failed), failed)
    return 1 if failed or not results else 0


if __name__ == "__main__":
    sys.exit(main())
