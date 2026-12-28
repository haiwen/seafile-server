"""Rules and pages of the system admin panel for Hono. None keeps the whole panel in Seahub."""

import logging

from django.conf import settings


def admin_settings(render_shell):
    from constance import config, signals as events
    from picklefield.fields import get_default_protocol
    from django.db.models import signals
    from registration.signals import user_deleted
    from seahub import settings as defaults, utils
    from seahub.admin_log.signals import admin_operation
    from seahub.api2.endpoints.admin import users, web_settings
    from seahub.export_settings import receivers
    from seahub.group.signals import add_user_to_group
    from seahub.profile import settings as profile
    from seahub.profile.models import Profile
    from seahub.role_permissions.settings import ENABLED_ADMIN_ROLE_PERMISSIONS, ENABLED_ROLE_PERMISSIONS

    if (
        settings.CLOUD_MODE
        or settings.MULTI_TENANCY
        or getattr(settings, "MULTI_INSTITUTION", False)
        or receivers(admin_operation) != {"seahub.admin_log.models.admin_operation_cb"}
        or not {"default_admin", "audit_admin"} <= ENABLED_ADMIN_ROLE_PERMISSIONS.keys()
    ):
        return None
    profiles = (
        {r.__name__ for group in signals.post_save._live_receivers(Profile) for r in group} == {"update_profile_cache"}
        and not signals.pre_save.has_listeners(Profile)
        and (profile.NICKNAME_CACHE_PREFIX, profile.CONTACT_CACHE_PREFIX) == ("NICKNAME_", "CONTACT_")
    )
    return {
        "metrics": settings.SEAFEVENTS_SERVER_URL == "http://127.0.0.1:8889",
        "statistics": bool(utils.EVENTS_ENABLED and settings.TIME_ZONE in ("UTC", "Etc/UTC")),
        "sudoPage": render_shell(True, "default_admin", sudo=True),
        "writeSettings": list(settings.CONSTANCE_CONFIG) if (
            settings.ENABLE_SETTINGS_VIA_WEB and settings.CONSTANCE_ENABLED and
            settings.CONSTANCE_DATABASE_CACHE_BACKEND == "default" and
            not getattr(settings, "CONSTANCE_DATABASE_PREFIX", "") and
            get_default_protocol() == 2 and not events.config_updated.has_listeners(config)
        ) else None,
        "sudo": bool(settings.ENABLE_SUDO_MODE),
        "roles": {role: {name: bool(on) for name, on in perms.items()}
                  for role, perms in ENABLED_ADMIN_ROLE_PERMISSIONS.items()},
        "shell": {role: render_shell(True, role) for role in ENABLED_ADMIN_ROLE_PERMISSIONS},
        "url": utils.get_service_url().rstrip("/"),
        "sortUsers": bool(getattr(settings, "ALWAYS_SORT_USERS_BY_QUOTA_USAGE", False)),
        "mail": bool(utils.IS_EMAIL_CONFIGURED),
        "editUsers": profiles,
        "deleteUsers": receivers(user_deleted) == {
            "seahub.auth.models.user_deleted_cb", "seahub.sysadmin_extra.models.remove_login_log",
        },
        "resetPassword": users.INIT_PASSWD is defaults.genpassword and not any(
            getattr(settings, name, False) for name in ("ENABLE_OAUTH", "ENABLE_ADFS_LOGIN", "ENABLE_MULTI_ADFS")
        ) and bool(settings.ENABLE_CHANGE_PASSWORD),
        "forceChange": bool(config.FORCE_PASSWORD_CHANGE),
        "createRoles": {role: bool(p["can_add_repo"]) for role, p in ENABLED_ROLE_PERMISSIONS.items()},
        "createLibraries": not (settings.ENABLE_METADATA_MANAGEMENT and settings.ENABLE_METADATA_FOR_NEW_LIBRARY),
        "members": receivers(add_user_to_group) == {"seahub.notifications.models.add_user_to_group_cb"},
        "webSettings": {
            key: getattr(config, key)
            for key in (*web_settings.DIGIT_WEB_SETTINGS, *web_settings.STRING_WEB_SETTINGS)
        } if settings.ENABLE_SETTINGS_VIA_WEB else None,
    }


def export_admin(render_shell):
    try:
        return admin_settings(render_shell)
    except Exception:
        logging.getLogger(__name__).exception("The admin panel stays in Seahub")
        return None
