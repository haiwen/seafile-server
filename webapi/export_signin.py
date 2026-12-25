"""Render the password and settings pages for Hono at Seahub startup, with the rules behind them."""

import grp
import json
import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile
from unittest import mock

from django.conf import settings
from django.contrib.sessions.backends.db import SessionStore
from django.db import connections
from django.test import RequestFactory
from django.utils import translation

from seahub.export_shell import DESKTOP, PLACEHOLDER

STRONG = "Aa1!Aa1!Aa1!Aa1!"
# What the visitor typed, by the name Hono gives the resulting errors.
NEW_PASSWORDS = {"ok": (STRONG, STRONG), "weak": ("a", "a"), "mismatch": (STRONG, STRONG + "x")}


def request_for(path, data=None, staff=False, **session):
    from seahub.base.accounts import User

    request = RequestFactory().get(path) if data is None else RequestFactory().post(path, data)
    request._dont_enforce_csrf_checks = True
    user = User(PLACEHOLDER)
    user.is_staff, user.is_active, user.role, user.admin_role = staff, True, "", ""
    user.enc_password, user.source, user.org = "x", "DB", None
    request.user, request.session = user, SessionStore()
    request.session.update(session)
    request.cloud_mode, request.is_mobile, request.is_tablet, request.cur_note = False, False, False, None
    request.LANGUAGE_CODE = "en"
    return request


def finish(response, csrf):
    html = response.content.decode()
    html, count = re.subn(r"""(csrfToken: |name="csrfmiddlewaretoken" value=)(["'])[A-Za-z0-9]{64}\2""", r"\1\2{{csrf}}\2", html)
    if response.status_code != 200 or count != csrf or html.count(DESKTOP) != 1 or "testserver" in html:
        raise ValueError("unexpected account page")
    return html.replace(DESKTOP, "{{viewport}}")


def password_pages():
    from seahub.auth import views
    from seahub.base.accounts import User

    pages = {}
    for forced in (False, True):
        flag = {"force_passwd_change": True} if forced else {}
        kind = "forced" if forced else "plain"
        pages[kind] = finish(views.password_change(request_for("/accounts/password/change/", **flag)), 1)
        for old in (True, False):
            for new, (first, second) in NEW_PASSWORDS.items():
                if old and new == "ok":
                    continue  # This one would change the password.
                data = {"old_password": "x", "new_password1": first, "new_password2": second}
                with mock.patch.object(User, "check_password", return_value=old), mock.patch.object(User, "save") as save:
                    page = views.password_change(request_for("/accounts/password/change/", data, **flag))
                if save.called:
                    raise ValueError("the password form accepted " + new)
                pages[f"{kind}-{'ok' if old else 'wrong'}-{new}"] = finish(page, 1)
    pages["done"] = finish(views.password_change_done(request_for("/accounts/password/change/done/")), 0)
    if any(PLACEHOLDER in page for page in pages.values()):
        raise ValueError("a password page depends on the user")
    return pages


def settings_page(staff):
    from seahub.profile.views import edit_profile

    html = finish(edit_profile(request_for("/profile/", staff=staff)), 2)
    for pattern, new, times in (
        (rf'username: "{PLACEHOLDER}"', 'username: "{{username}}"', 2),
        (rf'contactEmail: "{PLACEHOLDER}"', 'contactEmail: "{{contact}}"', 2),
        (r'name: "webapishell"', 'name: "{{name}}"', 1),
        (r"(            )avatarURL: '[^']+'", r"\1avatarURL: '{{avatar}}'", 1),
        (r"(\n  )avatarURL: '[^']+'", r"\1avatarURL: '{{avatarpath}}'", 1),
        (r"fileUpdatesEmailInterval: 0,", "fileUpdatesEmailInterval: {{updates}},", 1),
        (r"collaborateEmailInterval: 3600,", "collaborateEmailInterval: {{collaborate}},", 1),
        (r"webdavPasswordSetted:  false ", "webdavPasswordSetted:  {{webdav}} ", int(settings.ENABLE_WEBDAV_SECRET)),
    ):
        html, count = re.subn(pattern, new, html)
        if count != times:
            raise ValueError("unexpected settings page: " + new)
    if PLACEHOLDER in html or "webapishell" in html:
        raise ValueError("unexpected settings page")
    return html


def write_signin():
    from constance import config
    from seahub.dingtalk.settings import ENABLE_DINGTALK
    from seahub.export_public import custom_images
    from seahub.weixin.settings import ENABLE_WEIXIN
    from seahub.work_weixin.utils import work_weixin_oauth_check

    pages = settings.SITE_ROOT == "/" and not settings.DEBUG and not (
        config.ENABLE_TWO_FACTOR_AUTH or config.ENABLE_TERMS_AND_CONDITIONS or settings.CLOUD_MODE
        # These depend on the accounts a user has connected.
        or ENABLE_WEIXIN or ENABLE_DINGTALK or work_weixin_oauth_check() or not settings.ENABLE_SSO_USER_CHANGE_PASSWORD
        or any(getattr(settings, name, False) for name in ("ENABLE_LDAP", "ENABLE_OAUTH", "ENABLE_ADFS_LOGIN", "ENABLE_MULTI_ADFS"))
    )
    with translation.override("en"):
        values = {
            "custom": custom_images(),
            "languages": [code for code, _ in settings.LANGUAGES],
            "webdav": {"min": settings.WEBDAV_SECRET_MIN_LENGTH, "strength": settings.WEBDAV_SECRET_STRENGTH_LEVEL}
            if settings.ENABLE_WEBDAV_SECRET else None,
            "sessionToken": bool(settings.ENABLE_GET_AUTH_TOKEN_BY_SESSION),
            "strong": bool(config.USER_STRONG_PASSWORD_REQUIRED),
            "password": password_pages()
            if pages and settings.ENABLE_CHANGE_PASSWORD and not settings.ENABLE_USER_SET_CONTACT_EMAIL else None,
            "settings": {"false": settings_page(False), "true": settings_page(True)} if pages else None,
        }
    dest = Path("/run/seafile-public/signin.json")
    with NamedTemporaryFile(mode="w", dir=dest.parent, delete=False) as f:
        json.dump(values, f)
        os.fchmod(f.fileno(), 0o640)
        if os.geteuid() == 0:
            os.fchown(f.fileno(), -1, grp.getgrnam("webapi").gr_gid)
    os.replace(f.name, dest)


def export_signin():
    try:
        write_signin()
    finally:
        # Gunicorn preloads this module; never share a DB connection with workers.
        connections.close_all()
