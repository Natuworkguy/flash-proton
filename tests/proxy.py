"""A proxy in front of the fake Proton server, for what that server does
not do: sign in by email address, a code from an authenticator app, a
second (mailbox) password, and a check that a person is signing in."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CODE = "123456"
VERIFY_TOKEN = "verify-token-1"


class Proxy:
    def __init__(self, upstream: str, domain: str) -> None:
        self.upstream = upstream.rstrip("/")
        self.domain = domain
        self.two_factor = False
        self.two_passwords = False
        self.verify = False
        self.verified = False
        self.codes: list[str] = []
        self.seen: list[tuple[str, str]] = []
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def _answer(self, status: int, body: bytes, headers=()) -> None:
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _json(self, status: int, data: dict) -> None:
                self._answer(status, json.dumps(data).encode(),
                             [("Content-Type", "application/json")])

            def _forward(self, method: str) -> None:
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size) if size else None
                path = self.path.split("?")[0]
                proxy.seen.append((method, path))
                if path == "/__verified":
                    # The person finished the check in their browser.
                    proxy.verified = True
                    self._json(200, {"Code": 1000})
                    return
                if body and path in ("/auth/v4/info", "/auth/v4"):
                    data = json.loads(body)
                    name = str(data.get("Username") or "")
                    if name.endswith("@" + proxy.domain):
                        data["Username"] = name.rpartition("@")[0]
                    body = json.dumps(data).encode()
                    if proxy.verify and path == "/auth/v4/info":
                        token = self.headers.get(
                            "x-pm-human-verification-token")
                        if token != VERIFY_TOKEN or not proxy.verified:
                            self._json(422, {
                                "Code": 9001,
                                "Error": "Human verification required",
                                "Details": {
                                    "HumanVerificationToken": VERIFY_TOKEN,
                                    "HumanVerificationMethods": [
                                        "captcha", "email"]}})
                            return
                if path == "/auth/v4/2fa":
                    proxy.codes.append(json.loads(body or b"{}")
                                       .get("TwoFactorCode", ""))
                    if proxy.codes[-1] == CODE:
                        self._json(200, {"Code": 1000, "Scopes": []})
                    else:
                        self._json(422, {"Code": 8002,
                                         "Error": "Incorrect login "
                                                  "credentials"})
                    return
                headers = {k: v for k, v in self.headers.items()
                           if k.lower() not in ("host", "content-length")}
                request = urllib.request.Request(
                    proxy.upstream + self.path, data=body, headers=headers,
                    method=method)
                try:
                    with urllib.request.urlopen(request, timeout=30) as got:
                        status, content = got.status, got.read()
                        kept = list(got.headers.items())
                except urllib.error.HTTPError as exc:
                    status, content = exc.code, exc.read()
                    kept = list(exc.headers.items())
                if path == "/auth/v4" and status == 200:
                    data = json.loads(content)
                    if proxy.two_factor:
                        data["2FA"] = {"Enabled": 1}
                    if proxy.two_passwords:
                        data["PasswordMode"] = 2
                    content = json.dumps(data).encode()
                self._answer(status, content, [
                    (k, v) for k, v in kept
                    if k.lower() in ("content-type", "retry-after")])

            def do_GET(self) -> None:
                self._forward("GET")

            def do_POST(self) -> None:
                self._forward("POST")

            def do_PUT(self) -> None:
                self._forward("PUT")

            def do_DELETE(self) -> None:
                self._forward("DELETE")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
