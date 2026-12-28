"""Lose the response after a real library creation. nginx must not create it again."""

import sys
import urllib.error
import uuid

from native_server import Server, sh, teardown, wait_until

run = uuid.uuid4().hex[:10]
s = Server(sys.argv[1], run, "container", {"ENABLE_GO_FILESERVER": "true"})
name = s.name + "-seafile"

# Replace the native upstream inside this disposable container. Forward one
# request to the real library handler, then close without sending any headers.
proxy = """
import http.client
import http.server
from pathlib import Path

class Drop(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        conn = http.client.HTTPConnection('127.0.0.1', 8000, timeout=15)
        data = self.rfile.read(int(self.headers['Content-Length']))
        conn.request('POST', self.path, data, dict(self.headers))
        response = conn.getresponse()
        response.read()
        Path('/tmp/committed').write_text(str(response.status))

server = http.server.HTTPServer(('127.0.0.1', 8098), Drop)
Path('/tmp/ready').touch()
server.handle_request()
"""
try:
    s.start()
    sh("docker", "exec", name, "sv", "down", "/etc/service/webapi")
    sh("docker", "exec", "-d", name, "python3", "-c", proxy)
    wait_until("proxy", lambda: sh("docker", "exec", name, "stat", "/tmp/ready"), timeout=15)
    try:
        s.api("POST", "/api2/repos/", b"name=once")
    except urllib.error.HTTPError as e:
        assert e.code == 502, e.code
    else:
        raise AssertionError("gateway replayed a committed request")
    assert sh("docker", "exec", name, "cat", "/tmp/committed") in ("200", "201")
    repos = s.api("GET", "/api2/repos/", headers={"Cookie": "reference=1"})
    assert sum(r["name"] == "once" for r in repos) == 1
    print("Dropped response, exactly one library created")
finally:
    teardown(run)
