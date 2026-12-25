"""Export the logged-in file pages for Hono at Seahub startup.

view_lib_file's templates are rendered with placeholders. Each one holds a quote,
so the rendered form tells whether the template escaped it for HTML ({{h_name}})
or with escapejs ({{j_name}}), and Hono applies the same.
"""

import grp
import json
import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile
from types import SimpleNamespace
from unittest import mock

from django.conf import settings
from django.contrib.sessions.backends.db import SessionStore
from django.db import connections
from django.shortcuts import render
from django.template.defaultfilters import filesizeformat
from django.test import RequestFactory
from django.utils import translation
from django.utils.translation import gettext as _

from seahub.export_public import custom_images, replace_once
from seahub.export_shell import DESKTOP

COMMON = ("Image", "SVG", "PDF", "Video", "Audio", "Unknown")
TEMPLATES = {
    **dict.fromkeys(COMMON, "common_file_view_react.html"), "Text": "text_file_view_react.html",
    "Document": "document_file_view_react.html", "SpreadSheet": "spreadsheet_file_view_react.html",
    "Markdown": "markdown_file_view_react.html", "Plain": "plain_markdown_file_view_react.html",
}


def P(name):
    return f"zq{name}'qz"


def mark(match):
    kind = {"&#x27;": "h", "\\u0027": "j"}.get(match[2])
    if not kind:
        raise ValueError("unescaped value in a file page: " + match[1])
    return "{{%s_%s}}" % (kind, match[1])


def render_page(kind, staff):
    from seahub.base import context_processors
    from seahub.base.accounts import User
    from seahub.base.templatetags import seahub_tags
    from seahub.views import file as views

    user = User(P("username"))
    user.is_staff, user.is_active, user.role, user.admin_role, user.org = staff, True, "", "", None
    request = RequestFactory().get("/", HTTP_HOST="placeholder.invalid")
    request.user, request.session = user, SessionStore()
    request.cloud_mode, request.is_mobile, request.is_tablet, request.cur_note = False, False, False, None
    request.LANGUAGE_CODE = "en"
    data = {
        "is_pro": False, "repo": SimpleNamespace(id=P("repo"), name=P("reponame"), head_cmmt_id=P("head"), encrypted=False),
        "is_repo_admin": True, "is_starred": True, "path": P("path"), "parent_dir": P("parent"), "filename": P("name"),
        "file_perm": P("perm"), "highlight_keyword": settings.HIGHLIGHT_KEYWORD, "enable_watermark": views.ENABLE_WATERMARK,
        "share_link_force_use_password": views.SHARE_LINK_FORCE_USE_PASSWORD,
        "share_link_password_min_length": views.SHARE_LINK_PASSWORD_MIN_LENGTH,
        "share_link_password_strength_level": views.SHARE_LINK_PASSWORD_STRENGTH_LEVEL,
        "share_link_expire_days_default": views.SHARE_LINK_EXPIRE_DAYS_DEFAULT,
        "share_link_expire_days_min": views.SHARE_LINK_EXPIRE_DAYS_MIN,
        "share_link_expire_days_max": views.SHARE_LINK_EXPIRE_DAYS_MAX,
        "can_download_file": True, "file_download_url": P("download"), "mobile_login": False,
        "file_locked": False, "locked_by_me": False, "can_lock_unlock_file": False,
        "latest_contributor": P("modifier"), "last_modified": P("modified"), "fileext": P("ext"),
        "filetype": "Markdown" if kind == "Plain" else kind, "file_uuid": P("uuid"), "raw_path": P("raw"), "err": P("err"),
        "can_edit_file": True, "file_enc": P("enc"), "file_content": P("content"), "img_prev": P("prev"), "img_next": P("next"),
        "enable_pdf_thumbnail": kind == "PDF" and settings.ENABLE_PDF_THUMBNAIL,
        "enable_video_thumbnail": kind == "Video" and settings.ENABLE_VIDEO_THUMBNAIL,
        "can_edit_pdf": False, "protocol": P("protocol"), "domain": P("domain"), "mode": P("mode"),
        "serviceUrl": views.get_service_url().rstrip("/"), "language_code": "en",
    }
    # The name filters read the cache first, so no profile of the placeholder user is needed.
    names = {P("username"): {"nick": P("nick"), "contact": P("contact")}, P("modifier"): {"nick": P("editor")}}
    prefixes = {seahub_tags.NICKNAME_CACHE_PREFIX: "nick", seahub_tags.CONTACT_CACHE_PREFIX: "contact"}
    with (
        mock.patch.object(seahub_tags, "get_profile_cache_key", lambda value, prefix: names[value][prefixes[prefix]]),
        mock.patch.object(seahub_tags, "cache", SimpleNamespace(get=lambda key: key)),
        mock.patch.object(context_processors, "api_avatar_url", return_value=(P("avatar"), False, None)),
    ):
        html = render(request, TEMPLATES[kind], data).content.decode()
    html = html.replace("zqpath%27qz", "{{quoted}}")
    html = re.sub(r"zq([a-z]+)(&#x27;|\\u0027|')qz", mark, html)
    html = replace_once(html, re.escape(DESKTOP), "{{viewport}}")
    if kind in ("Markdown", "Plain"):
        if "csrf" in html:
            raise ValueError("unexpected Markdown template")
    else:
        html = replace_once(html, r'csrfToken: "[A-Za-z0-9]{64}"', 'csrfToken: "{{csrf}}"')
        html = replace_once(html, "isSystemStaff:  %s ," % str(staff).lower(), "isSystemStaff:  {{staff}} ,")
        html = replace_once(html, "isStarred: true", "isStarred: {{starred}}")
        html = replace_once(html, "canEditFile: true", "canEditFile: {{canedit}}")
    if kind != "Plain":
        html = replace_once(html, "isRepoAdmin: true", "isRepoAdmin: {{repoadmin}}")
    if kind == "Image":
        html = replace_once(html, "'{{j_prev}}'", "{{prev}}")
        html = replace_once(html, "'{{j_next}}'", "{{next}}")
    return html


def file_page(kind):
    html, staff = (render_page(kind, value) for value in (False, True))
    if html != staff:
        raise ValueError("a file page depends on the staff flag: " + kind)
    return html


def file_types():
    """Type by extension. Hono serves the pages of the types above; None is an office suite's own page."""
    from seahub.utils import FILEEXT_TYPE_MAP, get_conf_text_ext, get_file_type_and_ext
    from seahub.views import file as views

    office = {
        *(views.OFFICE_WEB_APP_FILE_EXTENSION if views.ENABLE_OFFICE_WEB_APP else ()),
        *(views.ONLYOFFICE_FILE_EXTENSION if views.ENABLE_ONLYOFFICE else ()),
    }
    types = {ext: get_file_type_and_ext("x." + ext)[0] for ext in {*FILEEXT_TYPE_MAP, *get_conf_text_ext()}}
    # OnlyOffice can also edit PDF files.
    return {**{ext: None if office and kind == "PDF" else kind for ext, kind in types.items()}, **dict.fromkeys(office)}


def write_files():
    from seahub.views import file as views

    ready = (
        not views.ENABLE_MULTIPLE_OFFICE_SUITE
        and not views.ENABLE_THIRDPARTY_EDITOR
        and not getattr(settings, "ENABLE_CAD", False)
        and not settings.DEBUG
        and settings.SITE_ROOT == "/"
    )
    # Limits for fileserver/webapi_thumbnail.go. Hono checks the other thumbnail settings.
    values = {"ready": ready, "thumbnail": {
        "MaxBytes": settings.THUMBNAIL_IMAGE_SIZE_LIMIT * 1024 ** 2,
        "MaxMemory": settings.THUMBNAIL_IMAGE_ORIGINAL_SIZE_LIMIT,
    }}
    if ready:
        with translation.override("en"):
            values.update({
                "pages": {kind: file_page(kind) for kind in TEMPLATES},
                "tooBig": _("File size surpasses %s, can not be opened online.") % filesizeformat(views.FILE_PREVIEW_MAX_SIZE),
            })
        values.update({
            "types": file_types(), "previewMax": views.FILE_PREVIEW_MAX_SIZE, "custom": custom_images(),
            "oneTime": bool(settings.FILESERVER_TOKEN_ONCE_ONLY),
            "zipRate": settings.REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"].get("share_link_zip_task") == "10/minute",
        })
    dest = Path("/run/seafile-public/files.json")
    with NamedTemporaryFile(mode="w", dir=dest.parent, delete=False) as f:
        json.dump(values, f)
        os.fchmod(f.fileno(), 0o640)
        if os.geteuid() == 0:
            os.fchown(f.fileno(), -1, grp.getgrnam("webapi").gr_gid)
    os.replace(f.name, dest)


def export_files():
    try:
        write_files()
    finally:
        # Gunicorn preloads this module; never share a DB connection with workers.
        connections.close_all()
