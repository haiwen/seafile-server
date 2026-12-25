"""Keep the installed Seahub configuration, changing only process and socket ownership."""
from pathlib import Path

_source_file = Path("/opt/seafile/conf/gunicorn.conf.py")
exec(compile(_source_file.read_bytes(), str(_source_file), "exec"))
daemon = False
bind = "unix:/run/seafile-native/seahub.sock"
umask = 0o077
