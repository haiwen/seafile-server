"""The token endpoint can be ready before Seahub accepts connections."""

import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "seafile/tests/disposable"))
from run import Server as BaseServer, sh, teardown, wait_until  # noqa: E402,F401


def png(side, shade):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = (b"\0" + bytes([shade, 80, 160]) * side) * side
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


class Server(BaseServer):
    def start(self):
        super().start()
        wait_until(
            "Seahub login page",
            lambda: self.api("GET", "/accounts/login/", auth=False, raw=True, headers={"Accept-Language": "xx, en;q=0.5"}),
            timeout=120,
            interval=1,
        )


class Bench(Server):
    def _run(self, role, image, *args):
        if args and args[0] == "--tmpfs":
            args = ("-v", *args[1:])
        if role == "db":
            cnf = Path(__file__).resolve().parents[2] / "docker/compose/low-memory.cnf"
            args = (*args, "-v", f"{cnf}:/etc/mysql/conf.d/low-memory.cnf:ro")
        super()._run(role, image, *args)
