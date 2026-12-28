"""Render the stock anonymous login form once, without persisting a session."""
import logging
import re
from datetime import datetime
from unittest import mock

from django.conf import settings
from django.contrib.sessions.backends.db import SessionStore
from django.test import RequestFactory
from django.utils import translation


def export_login():
    try:
        from constance import config
        from seahub.auth import views
        from seahub.auth.models import AnonymousUser
        from seahub.export_public import custom_images
        from seahub.export_shell import DESKTOP

        if any(getattr(settings, name, False) for name in (
            'MULTI_TENANCY', 'ENABLE_SHIB_LOGIN', 'ENABLE_KRB5_LOGIN', 'ENABLE_ADFS_LOGIN',
            'ENABLE_MULTI_ADFS', 'ENABLE_OAUTH', 'ENABLE_CUSTOM_OAUTH', 'ENABLE_CAS',
            'ENABLE_REMOTE_USER_AUTHENTICATION',
        )) or config.LOGIN_ATTEMPT_LIMIT < 1:
            return None
        request = RequestFactory().get('/accounts/login/')
        request.user, request.session = AnonymousUser(), SessionStore()
        request.user.org, request.cloud_mode, request.cur_note = None, False, None
        request.is_mobile, request.is_tablet, request.LANGUAGE_CODE = False, False, 'en'
        with translation.override('en'), mock.patch.object(views, 'get_login_failed_attempts', return_value=0):
            response = views.login(request)
        html = response.content.decode()
        if any(marker in html for marker in ("{{csrf}}", "{{next}}", "{{viewport}}")):
            return None
        html, count = re.subn(r'name="csrfmiddlewaretoken" value="[A-Za-z0-9]{64}"',
                              'name="csrfmiddlewaretoken" value="{{csrf}}"', html)
        target = 'name="next" value="/"'
        if (response.status_code != 200 or count != 1 or html.count(DESKTOP) != 1
                or html.count(target) != 1 or 'testserver' in html or 'id_captcha_0" name=' in html):
            return None
        return {
            'html': html.replace(DESKTOP, '{{viewport}}').replace(target, 'name="next" value="{{next}}"'),
            'month': datetime.now().month, 'custom': custom_images(),
            # Failed attempts replace this line.
            'errors': not settings.LOGIN_ERROR_DETAILS and html.count('<p class="error mt-2 hide"></p>') == 1,
            'limit': config.LOGIN_ATTEMPT_LIMIT, 'freeze': bool(config.FREEZE_USER_ON_LOGIN_FAILED),
        }
    except Exception:
        logging.getLogger(__name__).exception("Native login page unavailable")
        return None
