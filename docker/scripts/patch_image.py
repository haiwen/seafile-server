#!/usr/bin/env python3
"""Patch the official image's startup scripts at build time. Fails the build if upstream changed them."""
import sys


def patch(path, old, new):
    s = open(path).read()
    if s.count(old) != 1:
        sys.exit(f"patch_image: expected exactly one match in {path} for {old!r}")
    s = s.replace(old, new)
    if path.endswith(".py"):
        compile(s, path, "exec")
    open(path, "w").write(s)


# Upstream runs start.py in the background and then idles forever, so a failed start
# (DB not ready, seaf-server crash) leaves a running container that serves nothing and
# never trips the compose restart policy. Exit with start.py instead.
patch("/scripts/enterpoint.sh",
      """while [ 1 ]; do
    sleep 60 &
    wait $!
done""",
      """START_PID=$!
wait $START_PID
code=$?
log "start.py exited with $code, stopping the container so the restart policy can recover it."
exit $(( code == 0 ? 1 : code ))""")

patch("/scripts/start.py",
      "    print('seafile server is running now.')\n",
      "    print('seafile server is running now.')\n"
      "    call('python3 /scripts/ensure_indexes.py', check_call=False)\n")

# The watcher loop kept a ~17 MiB (PSS) Python process alive. Run the same check in bash
# under the same PID, which enterpoint.sh waits on. [.] keeps pgrep from matching itself.
patch("/scripts/start.py",
      "        watch_controller()\n",
      "        sys.stdout.flush()\n"
      "        os.execv('/bin/bash', ['bash', '-c', \"r=0; while [ $r -lt 4 ]; do \"\n"
      "                 \"if pgrep -f 'seafile-monitor[.]sh' >/dev/null || pgrep -f '/scripts/gc[.]sh' >/dev/null; \"\n"
      "                 \"then r=0; else r=$((r+1)); fi; sleep 5; done; \"\n"
      "                 \"echo 'seafile monitor exited unexpectedly.'; exit 1\"])\n")

EVENTS = "/opt/seafile/seafile-server-13.0.32/pro/python/seafevents/"
# openpyxl (~23 MiB RSS) is only needed to export logs to Excel.
patch(EVENTS + "seafevent_server/utils.py", "\nimport openpyxl\n", "\n")
patch(EVENTS + "seafevent_server/utils.py",
      "        wb = openpyxl.Workbook(write_only=True)\n",
      "        import openpyxl\n        wb = openpyxl.Workbook(write_only=True)\n")

# seafevents starts a ~160 MiB Django command every 5 minutes (file updates) and every
# 30 minutes (notices). Skip it when the tables it reads show nothing to send.
patch(EVENTS + "utils/__init__.py", "\ndef run_and_wait(", '''
_pending_sessions = []


def has_pending_rows(query):
    """Return False only if query finds no rows. Errors run the command as before."""
    try:
        from sqlalchemy import text
        from seafevents.db import init_db_session_class
        if not _pending_sessions:
            _pending_sessions.append(init_db_session_class())
        with _pending_sessions[0]() as session:
            return session.execute(text(query)).first() is not None
    except Exception:
        logger.exception('pending check failed, running the command')
        return True


def run_and_wait(''')
patch(EVENTS + "tasks/file_updates_sender.py",
      "import get_python_executable, run_and_wait\n",
      "import get_python_executable, run_and_wait, has_pending_rows\n")
patch(EVENTS + "tasks/file_updates_sender.py",
      "                    run_and_wait(cmd, cwd=SEAHUB_DIR)\n",
      "                    if has_pending_rows(\"SELECT 1 FROM options_useroptions \"\n"
      "                                        \"WHERE option_key='file_updates_email_interval' LIMIT 1\"):\n"
      "                        run_and_wait(cmd, cwd=SEAHUB_DIR)\n")
# send_notices only reads unseen notices from the last hour; one day covers any time zone.
patch(EVENTS + "tasks/seahub_email_sender.py",
      "import get_python_executable, run, ",
      "import get_python_executable, run, has_pending_rows, ")
patch(EVENTS + "tasks/seahub_email_sender.py",
      "                    run(cmd, cwd=SEAHUB_DIR)\n",
      "                    if has_pending_rows(\"SELECT 1 FROM notifications_usernotification WHERE seen=0 \"\n"
      "                                        \"AND timestamp > NOW() - INTERVAL 1 DAY UNION ALL \"\n"
      "                                        \"SELECT 1 FROM sdoc_notification WHERE seen=0 \"\n"
      "                                        \"AND created_at > NOW() - INTERVAL 1 DAY LIMIT 1\"):\n"
      "                        run(cmd, cwd=SEAHUB_DIR)\n")
