"""Create one thumbnail with Seahub's own code but without Django: image on stdin, result on stdout.

The Go file server starts this as nobody. After any failure Seahub handles the request.
"""
import ast
import io
import resource
import sys
from pathlib import Path

SOURCE = Path("/opt/seafile/seafile-server-latest/seahub/seahub/thumbnail/utils.py")
NAMES = ("get_rotated_image", "_create_thumbnail_common")


def main():
    size, memory = int(sys.argv[1]), float(sys.argv[2])
    # If memory runs out, end this process and not the database.
    Path("/proc/self/oom_score_adj").write_text("1000")
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    from PIL import Image

    tree = ast.parse(SOURCE.read_text())
    tree.body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in NAMES]
    scope = {"Image": Image, "THUMBNAIL_IMAGE_ORIGINAL_SIZE_LIMIT": memory, "THUMBNAIL_EXTENSION": "jpeg"}
    exec(compile(tree, str(SOURCE), "exec"), scope)
    out = io.BytesIO()
    created, _ = scope["_create_thumbnail_common"](io.BytesIO(sys.stdin.buffer.read()), out, size)
    if not created:
        sys.exit(1)
    sys.stdout.buffer.write(out.getvalue())


main()
