"""Talking to Proton's API: JSON over HTTPS, as Proton's own apps do.

A session is Proton's UID and two tokens. The access token runs out;
the refresh token gets a new pair, which is kept at once, since Proton
takes back the old one. Several Flash programs can run at the same
time, so getting a new pair happens under a lock, and whoever comes
second uses the pair the first one got.
"""

from __future__ import annotations

import json
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any, Optional

BASE_URL = "https://mail.proton.me/api"
# How this tells Proton which app it is. Proton's own apps send their
# name and version; other programs send "Other". A setting changes it.
APP_VERSION = "Other"
USER_AGENT = "FlashProton/0.1"
TIMEOUT = 30

# Proton's codes that mean something to act on.
OK_CODES = (1000, 1001)
HUMAN_VERIFICATION = 9001
WRONG_PASSWORD = 8002
APP_VERSION_BAD = 5003
APP_VERSION_MISSING = 5001
INVALID_REFRESH = 10013

VERIFY_URL = "https://verify.proton.me/"


class APIError(Exception):
    """Proton said no, or could not be reached."""

    def __init__(self, message: str, code: int = 0, status: int = 0,
                 details: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.details = details


class SessionGone(APIError):
    """The session is over: the user has to sign in again."""


class Client:
    """Requests to Proton, signed in or not."""

    def __init__(self, base: str = BASE_URL, app_version: str = APP_VERSION,
                 session: Optional[dict] = None,
                 refresh: Optional[Callable[[Client], None]] = None
                 ) -> None:
        self.base = base.rstrip("/")
        self.app_version = app_version or APP_VERSION
        # {"uid", "access", "refresh"} once signed in.
        self.session = session or {}
        # Called to get a new pair of tokens when the access token has
        # run out; it updates self.session (and keeps it).
        self._refresh = refresh
        self.context = ssl.create_default_context()

    def _headers(self, extra: Optional[dict]) -> dict:
        headers = {
            "x-pm-appversion": self.app_version,
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.protonmail.v1+json",
        }
        if self.session.get("uid"):
            headers["x-pm-uid"] = self.session["uid"]
        if self.session.get("access"):
            headers["Authorization"] = "Bearer " + self.session["access"]
        headers.update(extra or {})
        return {k: v for k, v in headers.items() if v}

    def call(self, method: str, path: str, body: Any = None,
             query: Optional[dict] = None, headers: Optional[dict] = None,
             raw: bool = False, retried: bool = False) -> Any:
        """The answer to METHOD PATH, as JSON (or bytes, if RAW)."""

        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode(query, doseq=True)
        data = None
        sent = self._headers(headers)
        if body is not None:
            data = json.dumps(body).encode()
            sent["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=sent,
                                         method=method)
        try:
            with urllib.request.urlopen(  # nosec B310 -- https, or a test
                    request, timeout=TIMEOUT,
                    context=self.context if url.startswith("https:")
                    else None) as answer:
                content = answer.read()
                status = answer.status
        except urllib.error.HTTPError as exc:
            content = exc.read()
            status = exc.code
            retry = exc.headers.get("Retry-After") if exc.headers else None
        except (TimeoutError, urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise APIError(f"Could not reach Proton: {reason}") from None
        else:
            retry = None

        if raw and 200 <= status < 300:
            return content
        try:
            found = json.loads(content.decode("utf-8")) if content else {}
        except ValueError:
            found = {}
        if not isinstance(found, dict):
            found = {}
        code = int(found.get("Code") or 0)

        if status == 401 and not retried and self._refresh and \
                self.session.get("refresh"):
            self._refresh(self)
            return self.call(method, path, body, query, headers, raw, True)
        if status in (429, 503) and not retried:
            wait = _seconds(retry)
            if wait is not None and wait <= 15:
                time.sleep(wait)
                return self.call(method, path, body, query, headers, raw,
                                 True)
        if 200 <= status < 300 and (not code or code in OK_CODES):
            return found
        message = str(found.get("Error") or "").strip() or \
            f"Proton answered {status}"
        if status == 401 or code == INVALID_REFRESH:
            raise SessionGone(message, code, status, found.get("Details"))
        raise APIError(message, code, status, found.get("Details"))

    def get(self, path: str, **query) -> Any:
        return self.call("GET", path, query=query or None)

    def post(self, path: str, body: Any = None, **kw) -> Any:
        return self.call("POST", path, body if body is not None else {}, **kw)

    def put(self, path: str, body: Any = None) -> Any:
        return self.call("PUT", path, body if body is not None else {})

    def delete(self, path: str) -> Any:
        return self.call("DELETE", path)

    # --- The session ---------------------------------------------------

    def refreshed(self) -> dict:
        """A new pair of tokens for this session, from Proton."""

        found = self.call("POST", "/auth/v4/refresh", {
            "UID": self.session.get("uid", ""),
            "RefreshToken": self.session.get("refresh", ""),
            "ResponseType": "token",
            "GrantType": "refresh_token",
            "RedirectURI": "https://protonmail.ch",
            "State": secrets.token_hex(16),
        }, headers={"Authorization": ""}, retried=True)
        return {
            "uid": found.get("UID") or self.session.get("uid", ""),
            "access": found.get("AccessToken", ""),
            "refresh": found.get("RefreshToken", ""),
        }


def _seconds(value: Optional[str]) -> Optional[float]:
    try:
        return max(0.0, float(value)) if value else None
    except ValueError:
        return None


def verification_link(details: Any) -> tuple[str, str, str]:
    """(the page to prove there is a person here, the token, its kinds)
    from a human verification answer's details."""

    details = details if isinstance(details, dict) else {}
    token = str(details.get("HumanVerificationToken") or "")
    methods = [str(m) for m in details.get("HumanVerificationMethods") or []
               if isinstance(m, str)]
    kinds = ",".join(methods) or "captcha"
    link = VERIFY_URL + "?" + urllib.parse.urlencode(
        {"methods": kinds, "token": token})
    return link, token, kinds
