"""Route public discovery requests to Hono. Fall back to the original Seahub proxy."""

from pathlib import Path

conf = Path("/etc/nginx/sites-enabled/seafile.nginx.conf")
source = conf.read_text()
start = source.index("    location / {")
end = source.index("\n    }", start) + len("\n    }")
fallback = (
    source[start:end]
    .replace("location / {", "location @seahub {")
    .replace("proxy_pass http://127.0.0.1:8000/;", "proxy_pass http://127.0.0.1:8000;")
)
if "proxy_pass http://127.0.0.1:8000;" not in fallback:
    raise ValueError("unexpected Seahub nginx proxy")
route = """
    location = /api2/ping/ {
        error_page 418 502 503 504 = @seahub;
        if ($request_method != GET) { return 418; }
        if ($http_authorization != "") { return 418; }
        if ($http_cookie != "") { return 418; }
        if ($args != "") { return 418; }
        proxy_intercept_errors on;
        proxy_pass_request_headers off;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Accept $http_accept;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_connect_timeout 1s;
        proxy_read_timeout 2s;
        proxy_pass http://127.0.0.1:8099;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
# The desktop client sends its token here. Seahub ignores it for this view and
# only checks HTTP Basic credentials.
route += route.replace("/api2/ping/", "/api2/server-info/").replace(
    'if ($http_authorization != "")', 'if ($http_authorization ~* "^basic")'
)
route += """
    location = /healthz {
        proxy_pass_request_headers off;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_connect_timeout 1s;
        proxy_read_timeout 5s;
        proxy_pass http://127.0.0.1:8093;
        access_log off;
    }
"""
# Transfer links, simple writes, sharing, shared links and the library list (writes.ts). It must precede
# the read location: it also matches dir/ and passes GETs through.
# Only an explicit handoff permits replay. A gateway error can follow a committed write.
route += r"""
    location ~ "^/(api2/((repos|default-repo|repo-tokens|shared-links|shared-upload-links)/|beshared-repos/[0-9a-f-]{36}/)|api2/repos/[0-9a-f-]{36}/((upload|update)(-blks)?-link/|download-info/|dir/(shared_items/)?|file/(shared-link/)?)?|api/v2\.1/((sdoc-)?notifications?/|all-notifications/|starred-items/|shared-repos/([0-9a-f-]{36}/)?|shared-folders/|shareable-groups/|repo-folder-share-info/|(share|upload)-links/(clean-invalid/|[0-9a-f]+/)?|multi-share-links/(batch/)?|repos/([0-9a-f-]{36}/((dir|file)/|(share|upload)-links/([0-9a-f]+/)?)?|batch-delete-item/|sync-batch-(move|copy)-item/)))$" {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        # A token or a cookie, never both. Hono checks the CSRF token of cookie writes.
        set $credentials "$http_authorization|$http_cookie";
        if ($credentials ~ "^(\|$|.+\|.)") { return 418; }
        client_max_body_size 0;
        proxy_intercept_errors on;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 60s;
        proxy_pass http://127.0.0.1:8098;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
# One library: its details, tags, trash and history, and transfers between libraries (library.ts, trash.ts).
route += r"""
    location ~ "^/(api/v2\.1/(repos/([0-9a-f-]{36}/(dir/detail/|repo-tags/([0-9]+/)?|file-tags/([0-9]+/)?|tagged-files/[0-9]+/|related-users/|file/participants/|auto-delete/|custom-share-permissions/|file-uploaded-bytes/|set-password/|trash/(revert-dirents/)?|trash2/(search/)?|history/|commits/[0-9a-f]{40}/(dir|revert)/)|async-batch-(move|copy)-item/)?|related-files/|recent-added-files/|deleted-repos/|copy-move-task/|query-copy-move-progress/)|api2/repos/[0-9a-f-]{36}/(history-limit|(file|dir)/revert)/)$" {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        set $credentials "$http_authorization|$http_cookie";
        if ($credentials ~ "^(\|$|.+\|.)") { return 418; }
        client_max_body_size 0;
        proxy_intercept_errors on;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 60s;
        proxy_pass http://127.0.0.1:8098;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
# Internal links, API tokens of a library, file comments and share information (user_calls.ts).
route += r"""
    location ~ "^/api/v2\.1/(smart-link/|smart-links/[0-9a-f-]{36}/|repos/[0-9a-f-]{36}/(share-info/|repo-api-tokens/([^/]+/)?|file/[0-9a-f-]{36}/comments/([0-9]+/(replies/([0-9]+/)?)?)?))$" {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        set $credentials "$http_authorization|$http_cookie";
        if ($credentials ~ "^(\|$|.+\|.)") { return 418; }
        client_max_body_size 0;
        proxy_intercept_errors on;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 60s;
        proxy_pass http://127.0.0.1:8098;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
route += r"""
    location ~ "^/(api/v2\.1/(activities|sys-user-notifications/unseen)|api2/(auth/ping|unseen_messages|groups|avatars/user/[^/]+/resized/[0-9]+)|api2/repos/[0-9a-f-]{36}/(dir|(dir|file)/metadata|file/detail|thumbnail)|api/v2\.1/repos/[0-9a-f-]{36}/(file/new_history|dir))/$" {
        error_page 418 502 503 504 = @seahub;
        if ($request_method != GET) { return 418; }
        client_max_body_size 0;
        proxy_intercept_errors on;
        proxy_pass_request_headers off;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Authorization $http_authorization;
        proxy_set_header Cookie $http_cookie;
        proxy_set_header Accept $http_accept;
        proxy_set_header Accept-Language $http_accept_language;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Seafile-Client-Version $http_x_seafile_client_version;
        proxy_set_header X-Seafile-Platform-Version $http_x_seafile_platform_version;
        proxy_connect_timeout 1s;
        proxy_read_timeout 4s;
        proxy_pass http://127.0.0.1:8098;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
# Password login (api2 tokens). Hono answers 418 for anything it does not port.
route += r"""
    location = /api2/auth-token/ {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        if ($request_method != POST) { return 418; }
        proxy_intercept_errors on;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 4s;
        proxy_pass http://127.0.0.1:8095;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
# Logout, groups, user lookup, devices and the own profile (accounts.ts, groups.ts).
route += r"""
    location ~ "^/(accounts/logout/|api2/(search-user|devices)/|api/v2\.1/(address-book/departments/[0-9]+/members|user|user-list|all-groups|search-group)/|api/v2\.1/groups/([0-9]+/((libraries|search-member|members|members/[^/]+)/)?)?)$" {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        set $credentials "$http_authorization|$http_cookie";
        if ($credentials ~ "^(\|$|.+\|.)") { return 418; }
        proxy_intercept_errors on;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 60s;
        proxy_pass http://127.0.0.1:8098;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
# The system admin panel (admin.ts, admin_users.ts).
route += r"""
    location ~ "^/api/v2\.1/admin/(sysinfo|web-settings|statistics/(file-operations|total-storage|active-users|system-traffic|system-user-traffic|system-metrics)|devices|sys-notifications(/[0-9]+)?|sys-user-notifications(/[0-9]+)?|(share|upload)-links(/[a-f0-9]+)?|admin-users(/batch)?|user-list|search-user|users(/batch|/[^/]+@[^/]+(/(reset-password|groups|share-links|upload-links|beshared-repos|shared-folders|shared-repos))?)?|(trash-)?libraries(/[0-9a-f-]{36})?|search-library|search-group|groups(/[0-9]+(/libraries(/[0-9a-f-]{36})?|/members(/[^/]+)?)?)?)/$" {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        set $credentials "$http_authorization|$http_cookie";
        if ($credentials ~ "^(\|$|.+\|.)") { return 418; }
        proxy_intercept_errors on;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 60s;
        proxy_pass http://127.0.0.1:8098;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
# Password change, settings page and what it saves, and login tokens of the desktop client (signin.ts).
route += r"""
    location ~ "^/(accounts/password/change/(done/)?|profile/|api2/(account/info|client-login)/|api/v2\.1/(webdav-secret|auth-token-by-session)/)$" {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        set $credentials "$http_authorization|$http_cookie";
        if ($credentials ~ "^(\|$|.+\|.)") { return 418; }
        proxy_intercept_errors on;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 60s;
        proxy_pass http://127.0.0.1:8098;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
    location ~ "^/(client-login|i18n)/$" {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        if ($request_method != GET) { return 418; }
        if ($http_authorization != "") { return 418; }
        proxy_intercept_errors on;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 60s;
        proxy_pass http://127.0.0.1:8098;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
# Logged-in web app pages (react_fake_view). Hono renders the exported shell.
route += r"""
    location ~ "^/(accounts/login|sys/sudo)/$" {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        if ($request_method !~ ^(GET|POST)$) { return 418; }
        proxy_intercept_errors on;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 60s;
        proxy_pass http://127.0.0.1:8097;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
    location ~ "^/thumbnail/[-0-9a-f]{36}/(create/|[0-9]+/.+)$" {
        error_page 418 502 503 504 = @seahub;
        if ($request_method != GET) { return 418; }
        if ($http_cookie = "") { return 418; }
        proxy_intercept_errors on;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host $http_host;
        proxy_connect_timeout 1s;
        proxy_read_timeout 30s;
        proxy_pass http://127.0.0.1:8097;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
    location ~ "^/(libraries/|my-libs/(deleted/)?|starred/|shared-libs/|groups/|group/[0-9]+/|activities/(all|mine)/|linked-devices/|share-admin-(libs|folders|share-links|upload-links)/|library/[-0-9a-f]{36}/.*|sys/(?!sudo/).+/)?$" {
        error_page 418 502 503 504 = @seahub;
        if ($request_method != GET) { return 418; }
        if ($http_cookie = "") { return 418; }
        proxy_intercept_errors on;
        proxy_pass_request_headers off;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Cookie $http_cookie;
        proxy_set_header Accept $http_accept;
        proxy_set_header Accept-Language $http_accept_language;
        proxy_set_header User-Agent $http_user_agent;
        proxy_connect_timeout 1s;
        proxy_read_timeout 4s;
        proxy_pass http://127.0.0.1:8097;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
# Visitors of share and upload links (public.ts). A lost response may follow a counted visit.
route += r"""
    location ~ "^/(thumbnail/[a-f0-9]+/(create/|[0-9]+/.+)|(f|d|u/d)/[a-f0-9]+/|d/[a-f0-9]+/files/|api/v2\.1/(share-links/[a-f0-9]+/(dirents|repo-tags|upload(/done)?|save-(file|items)-to-repo)|upload-links/[a-f0-9]+/upload)/)$" {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        if ($request_method !~ ^(GET|POST)$) { return 418; }
        client_max_body_size 0;
        proxy_intercept_errors on;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 60s;
        proxy_pass http://127.0.0.1:8094;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
# Files opened or downloaded in the web app (files.ts), and zip downloads (zip.ts).
route += r"""
    location ~ "^/(lib/[-0-9a-f]{36}/file/.+|repo/[-0-9a-f]{36}/(raw/.+|[0-9a-f]{40}/download/))$" {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        if ($request_method != GET) { return 418; }
        if ($http_cookie = "") { return 418; }
        proxy_intercept_errors on;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 60s;
        proxy_pass http://127.0.0.1:8091;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
"""
for path, port in (('~ "^/api/v2\\.1/repos/[-0-9a-f]{36}/zip-task/$"', 8098), ("= /api/v2.1/share-link-zip-task/", 8094)):
    route += """
    location %s {
        error_page 418 = @seahub;
        proxy_next_upstream off;
        if ($request_method !~ ^(GET|POST)$) { return 418; }
        # A token or a cookie, never both.
        set $credentials "$http_authorization|$http_cookie";
        if ($credentials ~ "^.+\\|.") { return 418; }
        client_max_body_size 0;
        proxy_intercept_errors on;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 1s;
        proxy_read_timeout 60s;
        proxy_pass http://127.0.0.1:%d;
        add_header Access-Control-Allow-Origin *;
        access_log /shared/seafile/logs/seahub.access.log seafileformat;
    }
""" % (path, port)
conf.write_text(source[:start] + route + fallback + "\n\n" + source[start:])

history = Path(
    "/opt/seafile/seafile-server-13.0.32/seahub/seahub/api2/endpoints/file_history.py"
)
source = history.read_text()
anchor = "        start = (page - 1) * per_page\n"
if source.count(anchor) != 1 or source.index(anchor) < source.index(
    "class NewFileHistoryView"
):
    raise ValueError("unexpected history view")
source = source.replace(
    anchor,
    """        from .history_bridge import history_page
        result = history_page(repo_id, path, page, per_page, history_limit)
        if result is not None:
            response = Response(result)
            response['X-Seafile-History'] = 'hono'
            return response

"""
    + anchor,
)
compile(source, str(history), "exec")
history.write_text(source)

wsgi = history.parents[2] / "wsgi.py"
with wsgi.open("a") as out:
    out.write("""
try:
    from seahub.export_settings import export_settings
    export_settings()
except Exception:
    import logging, pathlib
    # Never leave Hono on the previous policy.
    pathlib.Path("/run/seafile-public/settings.json").unlink(missing_ok=True)
    logging.getLogger(__name__).exception("Public settings unavailable, using Seahub")
""")
    out.write("""
try:
    from seahub.export_shell import export_shell
    export_shell()
except Exception:
    import logging, pathlib
    pathlib.Path("/run/seafile-public/web.json").unlink(missing_ok=True)
    logging.getLogger(__name__).exception("Web shell unavailable, using Seahub")
""")
    out.write("""
try:
    from seahub.export_public import export_public
    export_public()
except Exception:
    import logging, pathlib
    pathlib.Path("/run/seafile-public/public.json").unlink(missing_ok=True)
    logging.getLogger(__name__).exception("Public link pages unavailable, using Seahub")
""")
    out.write("""
try:
    from seahub.export_files import export_files
    export_files()
except Exception:
    import logging, pathlib
    pathlib.Path("/run/seafile-public/files.json").unlink(missing_ok=True)
    logging.getLogger(__name__).exception("File pages unavailable, using Seahub")
""")
    out.write("""
try:
    from seahub.export_signin import export_signin
    export_signin()
except Exception:
    import logging, pathlib
    pathlib.Path("/run/seafile-public/signin.json").unlink(missing_ok=True)
    logging.getLogger(__name__).exception("Account pages unavailable, using Seahub")
""")

# Create the directory before seafile.sh starts the Go fileserver. Only
# the file server can create the socket, and only webapi can connect.
start_script = Path("/scripts/start.py")
source = start_script.read_text()
marker = "    wait_for_mysql()"
if source.count(marker) != 1:
    raise ValueError("unexpected server startup")
start_script.write_text(
    source.replace(
        marker,
        """    import grp
    native_dir = '/run/seafile-native'
    os.makedirs(native_dir, mode=0o750, exist_ok=True)
    os.chown(native_dir, 8000 if os.getenv('NON_ROOT') == 'true' else 0,
             grp.getgrnam('webapi').gr_gid)
    os.chmod(native_dir, 0o2750)
    # A restarted container keeps /run: drop the exports until Seahub writes the current settings.
    for stale in ('settings.json', 'web.json', 'public.json', 'files.json', 'signin.json'):
        if os.path.exists('/run/seafile-public/' + stale):
            os.remove('/run/seafile-public/' + stale)
"""
        + marker,
    )
)

shell = history.parents[4] / "seahub.sh"
source = shell.read_text()
launch = '    $PYTHON $gunicorn_exe seahub.wsgi:application -c "${gunicorn_conf}" --preload &'
if source.count(launch) != 1:
    raise ValueError("unexpected Seahub launch")
shell.write_text(source.replace(launch, '''    if [[ "${SEAHUB_IDLE_SECONDS:-0}" != 0 ]]; then
        /opt/webapi/seahub-idle "$PYTHON" "$gunicorn_exe" seahub.wsgi:application -c /opt/webapi/foreground.py --preload &
    else
''' + launch + '''
    fi'''))
