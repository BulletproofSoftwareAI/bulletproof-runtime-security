"""Browser sign-in: a person opens the page with the token, and nothing else gets easier.

Everything below "the same in all three services" is the same test in bulletproof-event-router,
bulletproof-runtime-security and bulletproof-docs-portal. Change it in all three.
"""
from __future__ import annotations

import importlib
import logging
import secrets
import time
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import main

TOKEN_NAME = "RUNTIME_SECURITY_ADMIN_TOKEN"
HEADER = "X-Security-Token"
COOKIE = "bp_runtime_security_session"
PAGE, PAGE_TEXT = "/", "Runtime Security"
DATA = "/api/security/sessions"                       # a GET that answers JSON
CHANGE = "/api/security/sessions/no-such-id/revoke"   # a POST that changes something
SOCKET = "/api/security/ws"


@pytest.fixture()
def start():
    """start(TOKEN, **env) -> (module that holds SIGNIN, app). Reloads app.main only: the other
    modules keep the throwaway databases that conftest.py gave them."""
    with pytest.MonkeyPatch.context() as env_patch:
        def _start(token, **env):
            for name in ("BROWSER_SIGNIN", "BP_SERVICE"):
                env_patch.delenv(name, raising=False)
            for name, value in {TOKEN_NAME: token, **env}.items():
                env_patch.setenv(name, value)
            importlib.reload(main)
            return main, main.app
        yield _start
    importlib.reload(main)


def set_token(module, monkeypatch, token):
    monkeypatch.setattr(module, "SECURITY_ADMIN_TOKEN", token)


# --- the same in all three services ---
TOKEN = secrets.token_hex(24)
WRONG = "wrong-" + secrets.token_hex(8)
HOST = "http://tool.test:8000"
SAME = {"Origin": HOST}
HTML = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}


@contextmanager
def browser(app, url=HOST, client=("192.0.2.1", 50000)):
    # No lifespan: background workers are not under test.
    yield TestClient(app, base_url=url, follow_redirects=False, client=client)


def sign_in(c, token=TOKEN, headers=SAME, path="/signin"):
    return c.post(path, data={"token": token}, headers=headers)


@pytest.fixture()
def tool(start):
    return start(TOKEN)


def test_a_person_signs_in_sees_the_page_and_signs_out(tool):
    with browser(tool[1]) as c:
        form = c.get(PAGE, headers=HTML)
        assert form.status_code == 401
        assert 'action="/signin"' in form.text and 'type="password"' in form.text
        r = sign_in(c)
        assert (r.status_code, r.headers["location"]) == (303, "/")
        page = c.get(PAGE, headers=HTML)
        assert page.status_code == 200 and PAGE_TEXT in page.text
        assert 'action="/signout"' in page.text
        assert page.headers["cache-control"] == "no-store"
        assert page.headers["x-frame-options"] == "SAMEORIGIN"
        assert page.headers.get("referrer-policy") != "no-referrer"  # it makes browsers send "Origin: null"
        assert c.get(DATA).status_code == 200
        kept = c.cookies[COOKIE]
        out = c.post("/signout", headers=SAME)
        assert (out.status_code, out.headers["location"]) == (303, "/signin")
        assert COOKIE not in c.cookies
        # The session is gone on the server too, not only in this browser.
        assert c.get(DATA, headers={"Cookie": f"{COOKIE}={kept}"}).status_code == 401


def test_the_cookie_is_http_only_same_site_and_secure_over_https(tool):
    with browser(tool[1]) as c:
        plain = sign_in(c).headers["set-cookie"]
        proxied = sign_in(c, headers={"Origin": "https://tool.test:8000", "X-Forwarded-Proto": "https"})
        silent_proxy = sign_in(c, headers={"Origin": "https://tool.test:8000"})
    with browser(tool[1], "https://tool.test") as c:
        direct = sign_in(c, headers={"Origin": "https://tool.test"}).headers["set-cookie"]
    for cookie in (plain, direct, proxied.headers["set-cookie"], silent_proxy.headers["set-cookie"]):
        assert "HttpOnly" in cookie and "samesite=lax" in cookie.lower() and "Path=/" in cookie
        assert "Domain" not in cookie and TOKEN not in cookie
    assert "Secure" not in plain
    for cookie in (direct, proxied.headers["set-cookie"], silent_proxy.headers["set-cookie"]):
        assert "Secure" in cookie


@pytest.mark.parametrize("headers", [
    {},
    {"Origin": "null"},
    {"Origin": "http://other.test"},
    {"Origin": "http://tool.test:9999"},
    {"Origin": "http://tool.test:8000.other.test"},
    {"Origin": HOST, "Sec-Fetch-Site": "cross-site"},
    {"Origin": HOST, "Sec-Fetch-Site": "same-site"},
    {"Origin": HOST, "Sec-Fetch-Site": "none"},
    {"Origin": HOST, "X-Forwarded-Proto": "https"},
], ids=["none", "null", "other", "other-port", "lookalike", "cross-site", "same-site", "no-page", "http-page"])
def test_a_changing_request_without_same_origin_proof_is_refused(tool, headers):
    with browser(tool[1]) as c:
        assert sign_in(c, headers=headers).status_code == 403
        assert COOKIE not in c.cookies
        assert sign_in(c).status_code == 303
        assert c.post(CHANGE, headers=headers).status_code == 403
        assert c.delete(CHANGE, headers=headers).status_code == 403
        assert c.post("/signout", headers=headers).status_code == 403
        assert c.get(DATA).status_code == 200  # still signed in


@pytest.mark.parametrize("headers", [SAME, {"Sec-Fetch-Site": "same-origin", "Origin": "null"}])
def test_a_changing_request_from_the_page_itself_passes_the_check(tool, headers):
    with browser(tool[1]) as c:
        sign_in(c)
        assert c.post(CHANGE, headers=headers).status_code not in (401, 403)


def test_wrong_tokens_are_limited_per_address_and_headers_are_not(tool):
    module, app = tool
    with browser(app) as c:
        for _ in range(module.SIGNIN.MAX_FAILURES):
            r = sign_in(c, WRONG)
            assert r.status_code == 401 and "set-cookie" not in r.headers and WRONG not in r.text
        locked = sign_in(c)  # the right token waits too
        assert locked.status_code == 429 and int(locked.headers["retry-after"]) > 0
        assert "set-cookie" not in locked.headers
        assert c.get(DATA, headers={HEADER: TOKEN}).status_code == 200
        for times in module.SIGNIN._failures.values():
            times[:] = [t - module.SIGNIN.FAILURE_WINDOW for t in times]
        assert sign_in(c).status_code == 303
    with browser(app, client=("192.0.2.2", 50000)) as c:
        assert sign_in(c).status_code == 303


def test_a_full_address_table_stays_bounded_and_locks_nobody_out(tool, monkeypatch):
    module, app = tool
    monkeypatch.setattr(module.SIGNIN, "MAX_ADDRESSES", 3)
    for n in range(1, 6):
        with browser(app, client=(f"192.0.2.{n}", 50000)) as c:
            assert sign_in(c, WRONG).status_code == 401
    assert list(module.SIGNIN._failures) == ["192.0.2.3", "192.0.2.4", "192.0.2.5"]  # the oldest went
    with browser(app, client=("192.0.2.9", 50000)) as c:
        assert sign_in(c).status_code == 303


def test_a_session_ends_when_the_token_changes_or_its_time_is_up(tool, monkeypatch):
    module, app = tool
    with browser(app) as c:
        sign_in(c)
        new = secrets.token_hex(24)
        with monkeypatch.context() as m:
            set_token(module, m, new)
            assert c.get(DATA).status_code == 401
        assert c.get(DATA).status_code == 200
        now, kept = time.time(), {"Cookie": f"{COOKIE}={c.cookies[COOKIE]}"}
        with monkeypatch.context() as m:
            m.setattr("time.time", lambda: now + module.SIGNIN.SESSION_SECONDS - 60)
            assert c.get(DATA, headers=kept).status_code == 200
            m.setattr("time.time", lambda: now + module.SIGNIN.SESSION_SECONDS + 1)
            # By hand: the client itself drops a cookie that is past its time.
            assert c.get(DATA, headers=kept).status_code == 401


def test_sessions_are_capped_and_the_oldest_goes(tool, monkeypatch):
    module, app = tool
    monkeypatch.setattr(module.SIGNIN, "MAX_SESSIONS", 2)
    cookies = []
    for _ in range(3):
        with browser(app) as c:
            sign_in(c)
            cookies.append(c.cookies[COOKIE])
    assert len(set(cookies)) == 3
    with browser(app) as c:
        assert [c.get(DATA, headers={"Cookie": f"{COOKIE}={v}"}).status_code for v in cookies] == [401, 200, 200]


def test_no_redirect_target_comes_from_the_request(tool):
    with browser(tool[1]) as c:
        for query in ("?next=//other.test", "?next=https://other.test/", "?redirect=//other.test"):
            r = c.post("/signin" + query, data={"token": TOKEN, "next": "//other.test"},
                       headers={**SAME, "Referer": "https://other.test/"})
            assert r.headers["location"] == "/"
            assert c.get("/signin" + query).headers["location"] == "/"
            assert c.post("/signout" + query, headers=SAME).headers["location"] == "/signin"


def test_the_token_is_in_no_url_page_or_log(tool, caplog):
    with browser(tool[1]) as c, caplog.at_level(logging.DEBUG):
        assert c.get(f"/signin?token={TOKEN}").status_code == 200  # a form, not a session
        caplog.clear()                                             # the test client logs its own URL
        bodies = [sign_in(c, WRONG).text, sign_in(c).text, c.get(PAGE, headers=HTML).text, c.get("/signin").text]
    for text in (*bodies, caplog.text):
        assert TOKEN not in text and WRONG not in text


def test_the_form_page_runs_nothing_and_cannot_be_framed(tool):
    with browser(tool[1]) as c:
        for r in (c.get(PAGE, headers=HTML), c.get("/signin"), sign_in(c, WRONG)):
            csp = r.headers["content-security-policy"]
            assert "default-src 'none'" in csp and "script-src" not in csp
            assert "form-action 'self'" in csp and "frame-ancestors 'none'" in csp
            assert r.headers["x-frame-options"] == "DENY"
            assert r.headers["cache-control"] == "no-store"
            assert r.headers["referrer-policy"] == "same-origin"


def test_scripts_get_the_same_answers_as_before(tool):
    with browser(tool[1]) as c:
        for headers in ({}, {HEADER: WRONG}, {"Authorization": f"Bearer {WRONG}"}, {HEADER: WRONG, **HTML}):
            r = c.get(DATA, headers=headers)
            assert (r.status_code, r.json()) == (401, {"detail": "Unauthorized"})
        # A header needs no Origin, also for a change, and a wrong one is not rescued by a session.
        for headers in ({HEADER: TOKEN}, {"Authorization": f"Bearer {TOKEN}"}):
            assert c.get(DATA, headers=headers).status_code == 200
            assert c.post(CHANGE, headers=headers).status_code not in (401, 403)
        assert 'action="/signout"' not in c.get(PAGE, headers={HEADER: TOKEN, **HTML}).text
        sign_in(c)
        assert c.get(DATA, headers={HEADER: WRONG}).status_code == 401


@pytest.mark.parametrize("env", [{"BROWSER_SIGNIN": "0"}, {"BP_SERVICE": "x"}], ids=["setting", "suite"])
def test_switched_off_a_browser_gets_the_old_answer(start, env):
    _, app = start(TOKEN, **env)
    with browser(app) as c:
        for r in (c.get(PAGE, headers=HTML), c.get("/signin", headers=HTML), sign_in(c)):
            assert (r.status_code, r.json()) == (401, {"detail": "Unauthorized"})
            assert "set-cookie" not in r.headers
        assert c.get(DATA, headers={HEADER: TOKEN}).status_code == 200


def test_without_a_configured_token_nobody_signs_in(start):
    _, app = start("")
    with browser(app) as c:
        for r in (c.get(PAGE, headers=HTML), c.get("/signin", headers=HTML), sign_in(c, "")):
            assert r.status_code == 503


@pytest.mark.parametrize("body", [b"", b"token=", b"other=1", b"\xff\xfe", b"token=%ff%fe", b"&".join([b"a=1"] * 50)])
def test_an_unusable_form_is_refused(tool, body):
    with browser(tool[1]) as c:
        r = c.post("/signin", content=body, headers=SAME)
        assert r.status_code == 401 and "set-cookie" not in r.headers
        assert c.post("/signin", content=b"token=" + b"x" * 9000, headers=SAME).status_code == 413


def test_a_token_with_other_letters_works(start):
    token = "s\u00e9same+&= " + TOKEN
    _, app = start(token)
    with browser(app) as c:
        assert sign_in(c, token).status_code == 303
        assert c.get(DATA).status_code == 200


@pytest.mark.skipif(SOCKET is None, reason="this service has no WebSocket")
def test_the_socket_takes_a_session_only_from_the_page_and_closes_with_it(tool):
    module, app = tool
    module.SIGNIN.SOCKET_CHECK_SECONDS = 0.05
    socket = HOST.replace("http", "ws", 1) + SOCKET  # a bare path would go to another host name
    with browser(app) as c:
        def refused(headers):
            with pytest.raises(WebSocketDisconnect) as e:
                with c.websocket_connect(socket, headers=headers):
                    pass
            return e.value.code
        assert refused(SAME) == 1008
        sign_in(c)
        for headers in ({}, {"Origin": "http://other.test"}, {**SAME, "Sec-Fetch-Site": "cross-site"}):
            assert refused(headers) == 1008
        with c.websocket_connect(socket, headers=SAME) as ws:
            ws.send_text("still here")
            assert c.post("/signout", headers=SAME).status_code == 303
            with pytest.raises(WebSocketDisconnect) as e:
                ws.receive_text()
            assert e.value.code == 1008
        with c.websocket_connect(socket, headers={HEADER: TOKEN}):
            pass  # the header needs no Origin
