"""Send authorized history reads to Hono over a private Unix socket."""

import http.client
import json
import logging
import socket
from datetime import datetime
from urllib.parse import urlsplit

from seahub.avatar.templatetags.avatar_tags import api_avatar_url
from seahub.avatar.util import get_default_avatar_url
from seahub.utils import get_service_url
from seahub.utils.timeutils import current_timezone, utc_datetime_to_isoformat_timestr


class HistoryConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/run/seafile-webapi/history.sock")


def history_page(repo, path, page, count, days):
    if page < 1 or not 1 <= count <= 200:
        return None
    conn = HistoryConnection("localhost", timeout=2)
    try:
        url = urlsplit(get_service_url())
        body = json.dumps(
            dict(
                repo=repo,
                path=path,
                page=page,
                count=count,
                days=days,
                defaultAvatar=f"{url.scheme}://{url.netloc}" + get_default_avatar_url(),
            )
        )
        conn.request("POST", "/history", body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            return None
        result = json.load(response)
        avatars = {}
        for row in result["data"]:
            if row["creator_avatar_url"] is None:
                user = row["creator_email"]
                if user not in avatars:
                    avatars[user] = api_avatar_url(user)[0]
                row["creator_avatar_url"] = avatars[user]
            if str(current_timezone) not in ("UTC", "Etc/UTC"):
                dt = datetime.fromisoformat(row["ctime"]).replace(tzinfo=None)
                row["ctime"] = utc_datetime_to_isoformat_timestr(dt)
        return result
    except (OSError, http.client.HTTPException, ValueError, KeyError):
        logging.getLogger(__name__).warning("History service unavailable, using Seahub")
        return None
    finally:
        conn.close()
