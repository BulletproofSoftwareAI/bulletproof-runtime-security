"""Sign-in for a person with a browser.

Scripts send the service's token in a header. A browser cannot, so it gets a form: the same
token, sent once, opens a session that a cookie names. A session opens exactly what its token
opens, and nothing else about the header check changes.

The class below is the same in bulletproof-event-router, bulletproof-runtime-security and
bulletproof-docs-portal (in its app.py). Change it in all three. One difference: docs-portal has
no WebSocket, so its copy leaves out the last part, socket_ok and hold.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import os
import secrets
import time
from urllib.parse import parse_qs, urlsplit

from starlette.requests import HTTPConnection, Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.websockets import WebSocket, WebSocketDisconnect


def signin_enabled() -> bool:
    """On by default. Off with BROWSER_SIGNIN=0, and inside the bulletproofsoftware suite, which
    names each of its containers in BP_SERVICE: its front door has its own sign-in and passes no
    cookie on."""
    return os.environ.get("BROWSER_SIGNIN", "1") != "0" and not os.environ.get("BP_SERVICE")


# --- browser sign-in (the same in all three services) ---
class BrowserSignin:
    SESSION_SECONDS = 12 * 3600
    MAX_SESSIONS = 200
    MAX_FAILURES = 5          # wrong tokens from one address within FAILURE_WINDOW
    FAILURE_WINDOW = 300
    MAX_ADDRESSES = 1024      # when the table is full, the oldest entry goes
    MAX_BODY = 8192
    SOCKET_CHECK_SECONDS = 5  # an open WebSocket ends at most this long after its session

    SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
    # The form page runs no script, loads nothing and cannot be framed. Referrer-Policy is
    # same-origin: with no-referrer a browser sends "Origin: null" with the form.
    PAGE_HEADERS = {
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                                   "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        "Referrer-Policy": "same-origin",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    }

    def __init__(self, service: str, title: str, token_name: str, *, base: str = "",
                 enabled: bool = True) -> None:
        self.title, self.token_name, self.base, self.enabled = title, token_name, base, enabled
        # Cookies do not keep ports apart, so services on one host need different names.
        self.cookie = "bp_" + service.replace("-", "_") + "_session"
        self._key = secrets.token_bytes(32)
        self._sessions: dict[bytes, tuple[float, bytes]] = {}  # hash of id: (end, credential)
        self._failures: dict[str, list[float]] = {}            # address: times of wrong tokens

    def _digest(self, credential: bytes) -> bytes:
        return hmac.new(self._key, credential, hashlib.sha256).digest()

    # --- checks ---

    def _session_key(self, conn: HTTPConnection) -> bytes:
        return hashlib.sha256(conn.cookies.get(self.cookie, "").encode("utf-8", "replace")).digest()

    def signed_in(self, conn: HTTPConnection, expected: bytes) -> bool:
        """The request's cookie names a live session that was opened with ``expected``."""
        if not self.enabled or not expected:
            return False
        end, credential = self._sessions.get(self._session_key(conn), (0.0, b""))
        return time.time() < end and hmac.compare_digest(credential, self._digest(expected))

    @staticmethod
    def _https(conn: HTTPConnection) -> bool:
        forwarded = conn.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        return conn.url.scheme in ("https", "wss") or forwarded == "https"

    def same_origin(self, conn: HTTPConnection) -> bool:
        """The browser says that a page of this service sent the request."""
        site = conn.headers.get("sec-fetch-site")
        if site is not None:
            return site == "same-origin"
        try:
            origin = urlsplit(conn.headers.get("origin", ""))
        except ValueError:
            return False
        host = conn.headers.get("host", "")
        return (bool(host) and origin.scheme in ("http", "https")
                and origin.netloc.lower() == host.lower()
                and (origin.scheme == "https" or not self._https(conn)))

    def _wait(self, address: str) -> int:
        """Seconds until ``address`` may try again; 0 when it may now."""
        now = time.time()
        for known in list(self._failures):
            recent = [t for t in self._failures[known] if 0 <= now - t < self.FAILURE_WINDOW]
            if recent:
                self._failures[known] = recent
            else:
                del self._failures[known]
        times = self._failures.get(address, [])
        if len(times) >= self.MAX_FAILURES:
            return int(times[0] + self.FAILURE_WINDOW - now) + 1
        return 0

    # --- answers ---

    def _form(self, status: int, message: str = "", headers: dict[str, str] | None = None) -> Response:
        title, token_name = html.escape(self.title), html.escape(self.token_name)
        note = f'<p role="alert">{html.escape(message)}</p>' if message else ""
        return HTMLResponse(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in: {title}</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 24rem; margin: 15vh auto 0; padding: 0 1rem; }}
h1 {{ font-size: 1.25rem; }}
input, button {{ font: inherit; width: 100%; box-sizing: border-box; padding: .5rem; margin-top: .5rem; }}
[role=alert] {{ border-left: 4px solid #dc2626; padding-left: .75rem; }}
</style></head><body><main>
<h1>Sign in to {title}</h1>
{note}
<form method="post" action="{html.escape(self.base)}/signin">
<label for="token">Token (the value of <code>{token_name}</code>)</label>
<input id="token" name="token" type="password" autocomplete="current-password" required autofocus>
<button type="submit">Sign in</button>
</form></main></body></html>""", status_code=status, headers={**self.PAGE_HEADERS, **(headers or {})})

    def _set_cookie(self, request: Request, response: Response, value: str, max_age: int) -> Response:
        # A proxy may end TLS without saying so; then the page's own origin still tells.
        secure = self._https(request) or request.headers.get("origin", "").lower().startswith("https://")
        response.set_cookie(self.cookie, value, max_age=max_age, path=self.base or "/",
                            secure=secure, httponly=True, samesite="lax")
        return response

    def _redirect(self, path: str) -> Response:
        # The target never comes from the request.
        return RedirectResponse(self.base + path, status_code=303, headers={"Cache-Control": "no-store"})

    async def _sign_in(self, request: Request, expected: bytes) -> Response:
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > self.MAX_BODY:
                return self._form(413, "The form is too large.")
        # From here to the record of a wrong token nothing waits, so parallel tries all count.
        address = request.client.host if request.client else "unknown"
        wait = self._wait(address)
        if wait:
            return self._form(429, f"Too many wrong tokens. Try again in {wait} seconds.",
                              {"Retry-After": str(wait)})
        try:
            fields = parse_qs(body.decode("utf-8", "surrogateescape"), errors="surrogateescape",
                              max_num_fields=10)
            presented = fields.get("token", [""])[0].encode("utf-8", "surrogateescape")
        except ValueError:
            presented = b""
        if not presented or not hmac.compare_digest(self._digest(presented), self._digest(expected)):
            # A full table must not lock out an address without failures of its own.
            if address not in self._failures and len(self._failures) >= self.MAX_ADDRESSES:
                del self._failures[next(iter(self._failures))]  # the oldest
            self._failures.setdefault(address, []).append(time.time())
            return self._form(401, "That token is not right.")
        now = time.time()
        self._sessions = {k: v for k, v in self._sessions.items() if v[0] > now}
        self._sessions.pop(self._session_key(request), None)
        while len(self._sessions) >= self.MAX_SESSIONS:
            del self._sessions[next(iter(self._sessions))]  # the oldest
        session_id = secrets.token_urlsafe(32)
        self._sessions[hashlib.sha256(session_id.encode()).digest()] = (
            now + self.SESSION_SECONDS, self._digest(expected))
        return self._set_cookie(request, self._redirect("/"), session_id, self.SESSION_SECONDS)

    async def answer(self, request: Request, expected: bytes, call_next) -> Response:
        """Answer a request that carries no token header. ``expected`` is the token its route needs."""
        refused = JSONResponse({"detail": "Unauthorized"}, status_code=401)
        if not self.enabled:
            return refused
        path, signed_in = request.url.path, self.signed_in(request, expected)
        own_post = request.method == "POST" and path in ("/signin", "/signout")
        if (own_post or (signed_in and request.method not in self.SAFE_METHODS)) \
                and not self.same_origin(request):
            return JSONResponse({"detail": "The request did not come from a page of this service."},
                                status_code=403)
        if own_post and path == "/signin":
            return await self._sign_in(request, expected)
        if own_post:
            self._sessions.pop(self._session_key(request), None)
            return self._set_cookie(request, self._redirect("/signin"), "", 0)
        if path == "/signin" and request.method == "GET":
            return self._redirect("/") if signed_in else self._form(200)
        if signed_in:
            request.state.signed_in = True  # the page shows the sign-out button
            response = await call_next(request)
            response.headers["Cache-Control"] = "no-store"
            response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
            return response
        if request.method == "GET" and "text/html" in request.headers.get("accept", ""):
            return self._form(401)
        return refused

    # --- WebSocket ---

    def socket_ok(self, ws: WebSocket, expected: bytes) -> bool:
        return self.signed_in(ws, expected) and self.same_origin(ws)

    async def hold(self, ws: WebSocket, expected: bytes) -> None:
        """Read an accepted socket until the client leaves or its session ends."""
        receive = asyncio.ensure_future(ws.receive_text())
        try:
            while self.signed_in(ws, expected):
                done, _ = await asyncio.wait({receive}, timeout=self.SOCKET_CHECK_SECONDS)
                if done:
                    receive.result()  # raises WebSocketDisconnect when the client has left
                    receive = asyncio.ensure_future(ws.receive_text())
            await ws.close(code=1008, reason="Signed out")
        except WebSocketDisconnect:
            pass
        finally:
            receive.cancel()
# --- end of browser sign-in ---
