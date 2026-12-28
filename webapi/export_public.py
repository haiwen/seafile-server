"""Export the share and upload link pages for Hono at Seahub startup.

Every value that depends on the link is rendered as a placeholder, then marked
{{h_name}} or {{j_name}} for the escaping Hono must apply: HTML or escapejs.
Lines that depend on whether the visitor is logged in become {{who0}}, {{who1}}...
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
from django.test import RequestFactory
from django.utils import translation
from django.utils.translation import gettext as _

from seahub.export_shell import DESKTOP, PLACEHOLDER

# The templates print these inside a script without escapejs.
HTML_ONLY = ("ext", "modified", "avatar", "download", "err", "repo", "token", "mode", "head", "photo")
TYPES = ("Image", "SVG", "PDF", "Video", "Audio", "Unknown", "Document", "SpreadSheet", "Text", "Markdown")
WHO = []  # [anonymous line, logged-in line]


def P(name):
    return f"zq{name}qz"


def render_as(template, data, member=False, staff=False):
    from seahub.auth.models import AnonymousUser
    from seahub.base import context_processors
    from seahub.base.accounts import User
    from seahub.base.templatetags import seahub_tags

    request = RequestFactory().get("/")
    request.user, request.session = AnonymousUser(), SessionStore()
    if member:
        request.user = User(P("visitor"))
        request.user.is_staff, request.user.is_active, request.user.role, request.user.admin_role = staff, True, "", ""
        # The views set it for anonymous visitors only.
        data = {key: value for key, value in data.items() if key != "logo_path"}
    request.user.org, request.cloud_mode, request.cur_note = None, False, None
    request.is_mobile, request.is_tablet, request.LANGUAGE_CODE = False, False, "en"
    if not member:
        return render(request, template, data).content.decode()
    # The name filters read the cache first, so no profile of the placeholder users is needed.
    names = {P("visitor"): {"nick": P("nick"), "contact": P("contact")}, P("owner"): {"nick": P("owner")}}
    prefixes = {seahub_tags.NICKNAME_CACHE_PREFIX: "nick", seahub_tags.CONTACT_CACHE_PREFIX: "contact"}
    with (
        mock.patch.object(seahub_tags, "get_profile_cache_key", lambda value, prefix: names[value][prefixes[prefix]]),
        mock.patch.object(seahub_tags, "cache", SimpleNamespace(get=lambda key: key)),
        mock.patch.object(context_processors, "api_avatar_url", return_value=(P("photo"), False, None)),
    ):
        return render(request, template, data).content.decode()


def render_page(template, data):
    html, member, staff = (mark_page(template, render_as(template, data, *who))
                           for who in ((), (True,), (True, True)))
    flag = "isSystemStaff:  %s ,"
    member = replace_once(member, flag % "false", flag % "{{staff}}")
    if member != replace_once(staff, flag % "true", flag % "{{staff}}"):
        raise ValueError("a link page depends on the staff flag: " + template)
    lines, others = html.split("\n"), member.split("\n")
    if len(lines) != len(others) or "{{who" in html:
        raise ValueError("unexpected link template: " + template)
    for i, pair in enumerate(zip(lines, others)):
        if pair[0] != pair[1]:
            if pair not in WHO:
                WHO.append(pair)
            lines[i] = "{{who%d}}" % WHO.index(pair)
    return "\n".join(lines)


def mark_page(template, html):
    html, csrf = re.subn(r'csrfToken: "[A-Za-z0-9]{64}"', 'csrfToken: "{{csrf}}"', html)
    if csrf != 1 or html.count(DESKTOP) != 1:
        raise ValueError("unexpected link template: " + template)
    html = html.replace(DESKTOP, "{{viewport}}")
    head = html.index("<script")

    def mark(match):
        kind = "h" if match.start() < head or match[1] in HTML_ONLY else "j"
        return "{{%s_%s}}" % (kind, match[1])

    return re.sub(r"zq([a-z]+)qz", mark, html)


def replace_once(html, pattern, new):
    html, count = re.subn(pattern, lambda _: new, html)
    if count != 1:
        raise ValueError("unexpected link template: " + new)
    return html


def folder_page(max_upload):
    from seahub.views import repo as views

    html = render_page("view_shared_dir_react.html", {
        "repo": SimpleNamespace(id=P("repo")), "token": P("token"), "path": P("path"), "username": P("owner"),
        "dir_name": P("name"), "dir_path": P("real"), "traffic_over_limit": False,
        "max_upload_file_size": max_upload, "no_quota": False,
        "permissions": {"can_download": True, "can_upload": True}, "mode": P("mode"), "thumbnail_size": P("thumb"),
        "dir_share_link": P("url"), "desc_for_ogp": _("Share link for %s.") % P("name"),
        "enable_share_link_report_abuse": views.ENABLE_SHARE_LINK_REPORT_ABUSE,
        "enable_video_thumbnail": views.ENABLE_VIDEO_THUMBNAIL, "enable_pdf_thumbnail": views.ENABLE_PDF_THUMBNAIL,
        "logo_path": logo(),
    })
    html = replace_once(html, "canDownload: true", "canDownload: {{j_candownload}}")
    return replace_once(html, "canUpload: true", "canUpload: {{j_canupload}}")


def upload_page(max_upload):
    from seahub.views import repo as views

    return render_page("view_shared_upload_link_react.html", {
        "repo": SimpleNamespace(id=P("repo")), "path": P("path"), "username": P("owner"), "dir_name": P("name"),
        "max_upload_file_size": max_upload, "no_quota": False,
        "uploadlink": SimpleNamespace(token=P("token"), repo_id=P("repo")),
        "enable_upload_folder": views.ENABLE_UPLOAD_FOLDER,
        "enable_resumable_fileupload": views.ENABLE_RESUMABLE_FILEUPLOAD,
        "max_number_of_files_for_fileupload": views.MAX_NUMBER_OF_FILES_FOR_FILEUPLOAD,
        "avatar_url": P("avatar"), "logo_path": logo(),
    })


def file_page(kind, can_download, in_folder):
    from seahub.views import file as views

    data = {
        "repo": SimpleNamespace(id=P("repo"), encrypted=False, head_cmmt_id=P("head")), "path": P("path"),
        "file_name": P("name"), "last_modified": P("modified"), "file_size": P("size"), "shared_token": P("token"),
        "fileext": P("ext"), "raw_path": P("raw"), "shared_by": P("owner"), "err": P("err"), "file_content": P("content"),
        "filetype": kind, "traffic_over_limit": False,
        "permissions": {"can_download": can_download, "can_edit": False}, "enable_watermark": views.ENABLE_WATERMARK,
        "file_share_link": P("url"), "desc_for_ogp": _("Share link for %s.") % P("name"),
        "icon_path_for_ogp": P("icon"), "enable_share_link_report_abuse": views.ENABLE_SHARE_LINK_REPORT_ABUSE,
        "logo_path": logo(),
    }
    if not in_folder:
        return render_page("shared_file_view_react.html", {**data, "shared_file_download_url": P("download")})
    return render_page("shared_file_view_react.html", {
        **data, "zipped": [(P("crumb"), P("crumbpath"))], "img_prev": P("prev"), "img_next": P("next")})


def password_page(member):
    """share_access_validation.html, which Seahub renders with a different action for each view."""
    template = "share_access_validation.html"

    def form(**data):
        html = render_as(template, {"token": "a1b2", "view_name": "view_shared_dir", **data}, member)
        return replace_once(html, r'(?<=name="csrfmiddlewaretoken" value=")[A-Za-z0-9]{64}(?=")', "{{csrf}}")

    error = '\n    <p class="error">' + P("err") + "</p>\n    "
    html = form(err_msg=P("err"))
    if html.count(error) != 1 or html.replace(error, "") != form(err_msg="") or P("photo") in html:
        raise ValueError("unexpected password template")
    html = replace_once(html.replace(error, "{{error}}"), 'action="/d/a1b2/"', 'action="{{h_action}}"')
    html = replace_once(html, 'value="a1b2"', 'value="{{h_token}}"')
    return replace_once(html, re.escape(DESKTOP), "{{viewport}}")


def logo():
    from seahub.utils import get_logo_path_by_user

    return get_logo_path_by_user(PLACEHOLDER)


def custom_images():
    """Uploaded logos appear without a restart, so Hono compares these with the disk."""
    names = (settings.CUSTOM_LOGO_PATH, settings.CUSTOM_FAVICON_PATH, settings.CUSTOM_LOGIN_BG_PATH)
    files = [os.path.normpath(os.path.join(settings.MEDIA_ROOT, name)) for name in names]
    return {file: os.path.exists(file) for file in files}


def file_kinds():
    """Type and preview error (below and above the size limit) by extension; "" is any other one."""
    from seahub.utils import FILEEXT_TYPE_MAP, get_conf_text_ext, get_file_type_and_ext
    from seahub.views import file as views

    office = {*views.OFFICE_WEB_APP_FILE_EXTENSION, *views.ONLYOFFICE_FILE_EXTENSION}
    enabled = views.ENABLE_ONLYOFFICE or views.ENABLE_OFFICE_WEB_APP
    repo = SimpleNamespace(encrypted=False)
    out = {}
    for ext in {"", *FILEEXT_TYPE_MAP, *get_conf_text_ext(), *office}:
        name = "x." + ext if ext else "x"
        kind = get_file_type_and_ext(name)[0]
        page = kind in TYPES and not (enabled and ext in office)
        out[ext] = {"type": kind, "page": page, "err": [
            str(error or "") if not can else "" for can, error in
            (views.can_preview_file(name, size, repo) for size in (0, views.FILE_PREVIEW_MAX_SIZE + 1))
        ] if page else None}
    return out


def write_public():
    from seaserv import seafile_api
    from seahub.base.templatetags.seahub_tags import FILEEXT_ICON_MAP

    rest = settings.REST_FRAMEWORK
    rates = rest["DEFAULT_THROTTLE_RATES"]
    ready = (
        not settings.SHARE_LINK_LOGIN_REQUIRED
        and not settings.ENABLE_MULTIPLE_OFFICE_SUITE
        and not settings.DEBUG
        and settings.SITE_ROOT == "/"
        and (rates["anon"], rates["user"]) == ("60/minute", "3000/minute")
        and rest.get("NUM_PROXIES") is None
        and not settings.REST_FRAMEWORK_THROTTING_WHITELIST
    )
    values = {"ready": ready}
    if ready:
        max_upload = seafile_api.get_server_config_int("fileserver", "max_upload_size")
        kinds = file_kinds()
        with translation.override("en"):
            pages = {"folder": folder_page(max_upload), "upload": upload_page(max_upload)}
            passwords = {"anonymous": password_page(False), "member": password_page(True)}
            for kind in TYPES:
                for can_download in (True, False):
                    for in_folder in (True, False):
                        pages[f"{kind} {can_download} {in_folder}".lower()] = file_page(kind, can_download, in_folder)
        # One breadcrumb of a file page; Hono repeats it.
        crumb = re.search(r"\n +list\.push\(\{[^}]*\{\{j_crumb\}\}[^}]*\{\{j_crumbpath\}\}'\s*\}\);\n +",
                          pages["unknown true true"])[0]
        for name in pages:
            if name.endswith(" true"):
                pages[name] = replace_once(pages[name], re.escape(crumb), "{{crumbs}}")
        values.update({
            "pages": {**pages, **passwords}, "who": WHO, "loginUrl": settings.LOGIN_URL, "crumb": crumb, "kinds": kinds, "icons": FILEEXT_ICON_MAP, "maxUpload": max_upload,
            "previewMax": settings.FILE_PREVIEW_MAX_SIZE, "custom": custom_images(),
            "thumbnailSizes": {"list": settings.THUMBNAIL_DEFAULT_SIZE, "grid": settings.THUMBNAIL_SIZE_FOR_GRID},
            "thumbnailTypes": ["Image", *(["Video"] if settings.ENABLE_VIDEO_THUMBNAIL else []),
                               *(["PDF"] if settings.ENABLE_PDF_THUMBNAIL else [])],
        })
    dest = Path("/run/seafile-public/public.json")
    with NamedTemporaryFile(mode="w", dir=dest.parent, delete=False) as f:
        json.dump(values, f)
        os.fchmod(f.fileno(), 0o640)
        if os.geteuid() == 0:
            os.fchown(f.fileno(), -1, grp.getgrnam("webapi").gr_gid)
    os.replace(f.name, dest)


def export_public():
    try:
        write_public()
    finally:
        # Gunicorn preloads this module; never share a DB connection with workers.
        connections.close_all()
