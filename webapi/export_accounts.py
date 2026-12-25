"""Rules for logout, groups and user lookup in Hono. None keeps the feature in Seahub."""

import logging

from django.conf import settings


def logout_page():
    """Render the page after a logout once, with the cookies it clears."""
    from django.contrib.sessions.backends.db import SessionStore
    from django.test import RequestFactory
    from django.utils import translation
    from seahub.auth import views
    from seahub.auth.models import AnonymousUser
    from seahub.export_public import custom_images
    from seahub.export_shell import DESKTOP

    if any(getattr(settings, name, None) for name in (
        "MULTI_TENANCY", "CLOUD_MODE", "ENABLE_SHIB_LOGIN", "ENABLE_KRB5_LOGIN", "ENABLE_ADFS_LOGIN", "ENABLE_MULTI_ADFS",
        "ENABLE_OAUTH", "ENABLE_CUSTOM_OAUTH", "ENABLE_CAS", "ENABLE_REMOTE_USER_AUTHENTICATION", "LOGOUT_REDIRECT_URL",
    )):
        return None
    request = RequestFactory().get("/accounts/logout/")
    request.user, request.session = AnonymousUser(), SessionStore()
    request.user.org, request.cloud_mode, request.cur_note = None, False, None
    request.is_mobile, request.is_tablet, request.LANGUAGE_CODE = False, False, "en"
    with translation.override("en"):
        response = views.logout(request, template_name="registration/logout.html")
    html = response.content.decode()
    if response.status_code != 200 or html.count(DESKTOP) != 1 or "{{" in html or "testserver" in html:
        return None
    anonymous = [cookie.OutputString() for cookie in response.cookies.values()]
    # What SessionMiddleware adds for an emptied session.
    response.cookies.clear()
    response.delete_cookie(settings.SESSION_COOKIE_NAME, path=settings.SESSION_COOKIE_PATH,
                           domain=settings.SESSION_COOKIE_DOMAIN, samesite=settings.SESSION_COOKIE_SAMESITE)
    return {
        "html": html.replace(DESKTOP, "{{viewport}}"),
        "anonymous": anonymous,
        "session": response.cookies[settings.SESSION_COOKIE_NAME].OutputString(),
        "custom": custom_images(),
    }


def export_logout():
    try:
        return logout_page()
    except Exception:
        logging.getLogger(__name__).exception("Logout stays in Seahub")
        return None


def account_settings(receivers):
    from django.db.models import signals
    from seahub.api2.endpoints import search_user
    from seahub.group.signals import add_user_to_group
    from seahub.profile.models import Profile
    from seahub.profile import settings as profile
    from seahub.role_permissions.settings import ENABLED_ROLE_PERMISSIONS
    from seahub.signals import group_member_audit

    if settings.CLOUD_MODE:
        return None
    roles = ENABLED_ROLE_PERMISSIONS.items()
    return {
        "addGroup": {role: bool(p["can_add_group"]) for role, p in roles},
        "addressBook": {role: bool(p["can_use_global_address_book"]) for role, p in roles},
        "members": receivers(add_user_to_group) == {"seahub.notifications.models.add_user_to_group_cb"}
        and receivers(group_member_audit) == {"seahub.base.models.add_group_invite_log"},
        "search": not (search_user.CUSTOM_SEARCH_USER or search_user.ENABLE_SEARCH_FROM_LDAP_DIRECTLY
                       or search_user.ENABLE_SHOW_LOGIN_ID_WHEN_SEARCH_USER or settings.ENABLE_ADDRESSBOOK_OPT_IN),
        "profile": bool(settings.ENABLE_UPDATE_USER_INFO and settings.ENABLE_USER_SET_NAME)
        and (profile.NICKNAME_CACHE_PREFIX, profile.CONTACT_CACHE_PREFIX) == ("NICKNAME_", "CONTACT_")
        and {r.__name__ for group in signals.post_save._live_receivers(Profile) for r in group} == {"update_profile_cache"}
        and not signals.pre_save.has_listeners(Profile),
    }
