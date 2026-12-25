"""Only authorize the native success path for the known local login stack."""
import logging


def export_session():
    try:
        from constance import config
        from django.conf import settings
        from seahub.auth.signals import user_logged_in
        from seahub.base.accounts import User
        from seahub.password_session.handlers import PASSWORD_HASH_KEY
        from seahub.role_permissions.utils import get_enabled_role_permissions_by_role
        from seahub.utils import is_pro_version

        if (is_pro_version() or any(getattr(settings, key, False) for key in (
                'MULTI_TENANCY', 'CLOUD_MODE', 'ENABLE_SHIB_LOGIN', 'ENABLE_KRB5_LOGIN',
                'ENABLE_ADFS_LOGIN', 'ENABLE_MULTI_ADFS', 'ENABLE_OAUTH', 'ENABLE_CUSTOM_OAUTH',
                'ENABLE_CAS', 'ENABLE_REMOTE_USER_AUTHENTICATION', 'ENABLE_LDAP',
                'ACTIVATE_AFTER_FIRST_LOGIN', 'ENABLE_FORCE_2FA_TO_ALL_USERS',
                'ENABLE_LIMIT_IPADDRESS', 'SESSION_SAVE_EVERY_REQUEST', 'SESSION_EXPIRE_AT_BROWSER_CLOSE',
                'CSRF_USE_SESSIONS', 'SECRET_KEY_FALLBACKS'))
                or config.ENABLE_TWO_FACTOR_AUTH or config.ENABLE_TERMS_AND_CONDITIONS
                or tuple(settings.AUTHENTICATION_BACKENDS) != ('seahub.base.accounts.AuthBackend',)
                or settings.SESSION_ENGINE != 'django.contrib.sessions.backends.db'
                or settings.SESSION_SERIALIZER != 'django.contrib.sessions.serializers.JSONSerializer'
                or PASSWORD_HASH_KEY != 'password_session_password_hash_key'
                or settings.LOGIN_REDIRECT_URL != '/' or settings.SESSION_COOKIE_PATH != '/'
                or settings.SESSION_COOKIE_DOMAIN or not settings.SESSION_COOKIE_HTTPONLY
                or settings.SESSION_COOKIE_SAMESITE not in ('Lax', 'Strict', 'None')
                or settings.SESSION_COOKIE_NAME != 'sessionid'
                or get_enabled_role_permissions_by_role()['role_quota']):
            return None
        expected = {
            'seahub.base.models.update_last_login',
            'seahub.password_session.handlers.on_login',
            'seahub.sysadmin_extra.models.create_login_log',
            'seahub.two_factor.models._handle_auth_login',
        }
        if settings.ENABLE_SUDO_MODE:
            expected.add('seahub.base.sudo_mode.update_sudo_ts_when_login')
        receivers = [f'{fn.__module__}.{fn.__name__}'
                     for group in user_logged_in._live_receivers(User) for fn in group]
        if sorted(receivers) != sorted(expected):
            logging.getLogger(__name__).warning('Unsupported login receivers: %s', receivers)
            return None
        days, age = config.LOGIN_REMEMBER_DAYS, settings.SESSION_COOKIE_AGE
        if not (type(days) is int and 1 <= days <= 365 and type(age) is int and 0 < age <= 31536000):
            return None
        return {
            'age': age, 'rememberAge': days * 86400,
            'sudo': bool(settings.ENABLE_SUDO_MODE),
            'secure': bool(settings.SESSION_COOKIE_SECURE),
            'sameSite': settings.SESSION_COOKIE_SAMESITE,
        }
    except Exception:
        logging.getLogger(__name__).exception('Native browser session unavailable')
        return None
