"""How an app posts a refresh.

The request goes straight to the ``api`` endpoint in the cert being
refreshed. A redirect is a failed refresh, so this client does not
follow one.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect. The next URL is not requested."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


def opener():
    """An opener with no redirect handler."""

    return urllib.request.build_opener(_NoRedirect)


def post_json(url: str, body: object, timeout: float = 5.0) -> tuple[int, object]:
    """POST JSON. Return ``(status, parsed body)``. Do not follow redirects."""

    data = json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with opener().open(request, timeout=timeout) as response:
            status = response.status
            raw = response.read()
    except urllib.error.HTTPError as exc:
        status = exc.code
        raw = exc.read()
    if not raw:
        return status, None
    try:
        return status, json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        return status, raw.decode("utf-8", errors="replace")
