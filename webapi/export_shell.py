"""Export the logged-in web app shell and session settings for Hono at Seahub startup.

The file is private to the webapi group because it holds SECRET_KEY, which Hono
needs to check Django session signatures and the session password hash.
"""

import grp
import hashlib
import json
import logging
import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile
from unittest import mock

from django.conf import settings
from django.contrib.sessions.backends.db import SessionStore
from django.db import connection, connections
from django.test import RequestFactory
from django.utils import translation

logger = logging.getLogger(__name__)
PLACEHOLDER = "webapishell@shellplaceholder.invalid"
# Hono reproduces exactly these middlewares; anything added (SSO, SAML) falls back.
MIDDLEWARE = (
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.locale.LocaleMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "seahub.auth.middleware.AuthenticationMiddleware",
    "seahub.base.middleware.BaseMiddleware",
    "seahub.base.middleware.InfobarMiddleware",
    "seahub.password_session.middleware.CheckPasswordHash",
    "seahub.base.middleware.ForcePasswdChangeMiddleware",
    "termsandconditions.middleware.TermsAndConditionsRedirectMiddleware",
    "seahub.two_factor.middleware.OTPMiddleware",
    "seahub.two_factor.middleware.ForceTwoFactorAuthMiddleware",
    "seahub.trusted_ip.middleware.LimitIpMiddleware",
    "seahub.organizations.middleware.RedirectMiddleware",
    "seahub.base.middleware.UserAgentMiddleWare",
)
DESKTOP = '<meta name="viewport" content="width=device-width, initial-scale=1" />'


def constance_hash():
    """Hono compares this with the live table and falls back on any web setting change."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT constance_key, value FROM constance_config ORDER BY constance_key")
        rows = cursor.fetchall()
    text = "\x01".join(key + "\x00" + ("\x02" if value is None else value) for key, value in rows)
    return hashlib.sha256(text.encode()).hexdigest()


def render_shell(staff, admin_role="", sudo=False):
    """The web app, or the admin panel as an admin of that role sees it."""
    from seahub import views
    from seahub.base.accounts import User
    from seahub.options.models import UserOptions

    user = User(PLACEHOLDER)
    user.is_staff, user.is_active, user.role, user.admin_role = staff, True, "", admin_role
    user.enc_password, user.source, user.org = "!", "DB", None
    request = RequestFactory().get("/libraries/")
    request.user, request.session = user, SessionStore()
    request.cloud_mode, request.is_mobile, request.is_tablet, request.cur_note = False, False, False, None
    request.LANGUAGE_CODE = "en"
    if admin_role:
        from seahub.views.sysadmin import sysadmin_react_fake_view
        request.session["sudo_expire_ts"] = float("inf")
    # Never create the guide library for the placeholder account.
    with translation.override("en"), mock.patch.object(
        UserOptions.objects, "is_user_guide_enabled", return_value=False
    ):
        if sudo:
            from seahub.views.sysadmin import sys_sudo_mode
            request.META["HTTP_HOST"] = "localhost"
            html = sys_sudo_mode(request).content.decode()
            html, count = re.subn(r'name="csrfmiddlewaretoken" value="[A-Za-z0-9]{64}"',
                                  'name="csrfmiddlewaretoken" value="{{csrf}}"', html)
            if count != 1 or html.count(DESKTOP) != 1 or PLACEHOLDER in html or "webapishell" in html:
                return None
            return html.replace(DESKTOP, "{{viewport}}")
        html = (sysadmin_react_fake_view if admin_role else views.react_fake_view)(request).content.decode()
    html, csrf = re.subn(r'csrfToken: "[A-Za-z0-9]{64}"', 'csrfToken: "{{csrf}}"', html)
    replacements = (
        (f'username: "{PLACEHOLDER}"', 'username: "{{username}}"'),
        (f'contactEmail: "{PLACEHOLDER}"', 'contactEmail: "{{contact}}"'),
        ('name: "webapishell"', 'name: "{{name}}"'),
        (DESKTOP, "{{viewport}}"),
    )
    for old, new in replacements:
        if html.count(old) != 1:
            raise ValueError("unexpected shell template: " + new)
        html = html.replace(old, new)
    if csrf != 1 or PLACEHOLDER in html or "webapishell" in html or "guideEnabled:  false ," not in html:
        raise ValueError("unexpected shell template")
    return html


def csrf_rules():
    """What Hono needs to repeat Django's CSRF check, or None to leave cookie writes to Seahub."""
    if (
        settings.USE_X_FORWARDED_HOST
        or settings.SECURE_PROXY_SSL_HEADER
        or settings.ALLOWED_HOSTS != ["*"]
        or not settings.CSRF_HEADER_NAME.startswith("HTTP_")
    ):
        return None
    return {
        "header": settings.CSRF_HEADER_NAME[5:].replace("_", "-"),
        "trustedOrigins": list(settings.CSRF_TRUSTED_ORIGINS),
        "cookieDomain": settings.CSRF_COOKIE_DOMAIN,
    }


def file_flags():
    """[can_preview, can_edit] by extension, below and above the preview limit; None depends on the library."""
    from types import SimpleNamespace
    from seahub.utils import FILEEXT_TYPE_MAP, get_conf_text_ext
    from seahub.views import file as views

    if views.ENABLE_MULTIPLE_OFFICE_SUITE:
        return None
    office = {*views.OFFICE_WEB_APP_FILE_EXTENSION, *views.ONLYOFFICE_FILE_EXTENSION}
    enabled = views.ENABLE_ONLYOFFICE or views.ENABLE_OFFICE_WEB_APP
    repo = SimpleNamespace(encrypted=False)
    return {
        ext: None if enabled and ext in office else [
            [bool(can("x." + ext, size, repo)[0]) for can in (views.can_preview_file, views.can_edit_file)]
            for size in (0, views.FILE_PREVIEW_MAX_SIZE + 1)
        ]
        for ext in {*FILEEXT_TYPE_MAP, *get_conf_text_ext(), *office}
    }


def export_shell():
    try:
        write_shell()
    finally:
        # Gunicorn preloads this module; never share a DB connection with workers.
        connections.close_all()


def write_shell():
    from constance import config
    from seahub.export_accounts import export_logout
    from seahub.export_admin import export_admin
    from seahub.export_login import export_login
    from seahub.export_session import export_session
    from seahub.onlyoffice.settings import ONLYOFFICE_DESKTOP_EDITOR_HTTP_USER_AGENT
    from seahub.utils import FILEEXT_TYPE_MAP
    from seahub.utils.file_types import IMAGE, PDF, VIDEO

    dest = Path("/run/seafile-public/web.json")
    ready = (
        settings.SESSION_ENGINE == "django.contrib.sessions.backends.db"
        and settings.SESSION_SERIALIZER == "django.contrib.sessions.serializers.JSONSerializer"
        and not settings.SECRET_KEY_FALLBACKS
        and not settings.CSRF_USE_SESSIONS
        and not settings.SESSION_SAVE_EVERY_REQUEST
        and not settings.CLOUD_MODE
        and not getattr(settings, "ENABLE_LIMIT_IPADDRESS", False)
        and not getattr(settings, "ENABLE_FORCE_2FA_TO_ALL_USERS", False)
        and not config.ENABLE_TWO_FACTOR_AUTH
        and not config.ENABLE_TERMS_AND_CONDITIONS
        and settings.SITE_ROOT == "/"
        # Session expiry is stored in local time and compared with UTC_TIMESTAMP.
        and settings.TIME_ZONE in ("UTC", "Etc/UTC")
        and tuple(settings.MIDDLEWARE) == MIDDLEWARE
    )
    video = getattr(settings, "ENABLE_VIDEO_THUMBNAIL", False)
    values = {
        "ready": ready,
        "secret": settings.SECRET_KEY,
        "constance": constance_hash(),
        "sessionCookie": settings.SESSION_COOKIE_NAME,
        "languageCookie": settings.LANGUAGE_COOKIE_NAME,
        "csrfCookie": settings.CSRF_COOKIE_NAME,
        "csrfAttributes": "".join(
            part
            for part in (
                f"; Domain={settings.CSRF_COOKIE_DOMAIN}" if settings.CSRF_COOKIE_DOMAIN else "",
                "; expires={expires}",
                "; HttpOnly" if settings.CSRF_COOKIE_HTTPONLY else "",
                f"; Max-Age={settings.CSRF_COOKIE_AGE}",
                f"; Path={settings.CSRF_COOKIE_PATH}",
                f"; SameSite={settings.CSRF_COOKIE_SAMESITE}" if settings.CSRF_COOKIE_SAMESITE else "",
                "; Secure" if settings.CSRF_COOKIE_SECURE else "",
            )
        ),
        "csrfAge": settings.CSRF_COOKIE_AGE,
        "csrf": csrf_rules(),
        "previewMax": settings.FILE_PREVIEW_MAX_SIZE,
        "fileFlags": file_flags(),
        "officeAgent": ONLYOFFICE_DESKTOP_EDITOR_HTTP_USER_AGENT,
        # Go opens only the standard cache root and serves the stock JPEG format.
        "cachedThumbnails": (
            os.path.realpath(settings.THUMBNAIL_ROOT) == os.path.realpath("/opt/seafile/seahub-data/thumbnail")
            and settings.THUMBNAIL_EXTENSION == "jpeg"
            and getattr(settings, "THUMBNAIL_CACHE_DAYS", 7) == 7
        ),
        "thumbnailDefaultSize": settings.THUMBNAIL_DEFAULT_SIZE,
        "thumbnailImages": sorted(ext for ext, kind in FILEEXT_TYPE_MAP.items() if kind == IMAGE),
        "thumbnailExtensions": sorted(
            ext for ext, kind in FILEEXT_TYPE_MAP.items()
            if kind in (IMAGE, PDF) or (kind == VIDEO and video)
        ),
        "session": export_session() if ready else None,
        "login": export_login() if ready else None,
        "logout": export_logout() if ready else None,
        "admin": export_admin(render_shell) if ready else None,
        "shell": {"false": render_shell(False), "true": render_shell(True)} if ready else None,
    }
    dest.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", dir=dest.parent, delete=False) as f:
        json.dump(values, f)
        os.fchmod(f.fileno(), 0o640)
        if os.geteuid() == 0:
            os.fchown(f.fileno(), -1, grp.getgrnam("webapi").gr_gid)
    os.replace(f.name, dest)
