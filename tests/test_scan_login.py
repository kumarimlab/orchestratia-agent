"""Logging a test user in inside the sandbox (hub plan 2D Task 5): a real local HTTP server plays the site; the client
connects to the pinned address with the site's Host."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest

from orchestratia_agent.scanning import web_login

HOST = "qa.example.com"
STATE = {}


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        c = self.headers.get("Cookie") or ""
        return dict(p.strip().split("=", 1) for p in c.split(";") if "=" in p).get("sid")

    def do_GET(self):
        STATE.setdefault("hosts", []).append(self.headers.get("Host"))
        STATE.setdefault("uas", []).append(self.headers.get("User-Agent"))
        if self.path == "/login":
            if STATE.get("login_redirect"):
                return self._send(302, headers=[("Location", STATE["login_redirect"])])
            form = STATE.get("form") or ('<form method="post" action="/session"><input type="hidden" name="csrf" '
                                         'value="tok123"><input name="email" type="email"><input name="pw" '
                                         'type="password"><button>go</button></form>')
            return self._send(200, form.encode(), [("Set-Cookie", "pre=1; Path=/"),
                                                   ("Set-Cookie", "old=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT")])
        if self.path == "/me":
            ok = (self._sid() == "good") or (STATE.get("bearer") and self.headers.get("Authorization") == "Bearer T0K")
            if STATE.get("check_open") or ok:
                return self._send(200, b"me")
            return self._send(302, headers=[("Location", "/login")])
        return self._send(404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode()
        if self.path == "/session":
            f = parse_qs(raw)
            STATE["form_post"] = f
            if f.get("email") == ["qa@x.io"] and f.get("pw") == ["pw-1"] and f.get("csrf") == ["tok123"] \
                    and "pre=1" in (self.headers.get("Cookie") or ""):
                return self._send(302, headers=[("Set-Cookie", "sid=good; HttpOnly"), ("Location", "/")])
            return self._send(401)
        if self.path == "/api/login":
            d = json.loads(raw)
            STATE["json_post"] = d
            if d == {"user": {"email": "qa@x.io"}, "password": "pw-1", "remember": True}:
                if STATE.get("bearer"):
                    return self._send(200, json.dumps({"data": {"token": "T0K"}}).encode(),
                                      [("Content-Type", "application/json")])
                return self._send(200, b"{}", [("Set-Cookie", "sid=good; Path=/")])
            return self._send(401)
        return self._send(404)


@pytest.fixture
def site():
    STATE.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://{HOST}:{srv.server_address[1]}"
    srv.shutdown()


FORM = {"kind": "form", "path": "/login", "username_field": None, "password_field": None}
JSONL = {"kind": "json", "path": "/api/login",
         "body": '{"user": {"email": "{username}"}, "password": "{password}", "remember": true}', "token": None}
CHECK = {"path": "/me", "status": 200}


def dl():
    return time.monotonic() + 10


def test_form_login_finds_fields_and_hidden_csrf(site):
    s = web_login.login(site, "127.0.0.1", FORM, CHECK, "qa@x.io", "pw-1", dl())
    assert s.cookies["sid"] == "good" and STATE["form_post"]["csrf"] == ["tok123"]
    assert set(STATE["hosts"]) == {HOST + ":" + site.rsplit(":", 1)[1]}          # Host is the site, never the IP
    assert set(STATE["uas"]) == {web_login.UA}                                    # R7: the UA ZAP will send too
    env = s.zap_env(HOST)
    assert env == {"ZAP_AUTH_HEADER": "Cookie", "ZAP_AUTH_HEADER_VALUE": "pre=1; sid=good", "ZAP_AUTH_HEADER_SITE": HOST}
    assert "good" in s.secrets()
    assert "old" not in s.cookies                                                  # M16: a past Expires deletes
    assert s.login_paths == ["/login", "/session"]                                 # R10: both excluded from the scan


def test_form_named_fields(site):
    s = web_login.login(site, "127.0.0.1", {**FORM, "username_field": "email", "password_field": "pw"}, CHECK,
                        "qa@x.io", "pw-1", dl())
    assert s.cookies["sid"] == "good"
    with pytest.raises(web_login.LoginFailed) as e:
        web_login.login(site, "127.0.0.1", {**FORM, "password_field": "nope"}, CHECK, "qa@x.io", "pw-1", dl())
    assert e.value.reason == "no_form"


def test_json_login_cookie_and_bearer(site):
    s = web_login.login(site, "127.0.0.1", JSONL, CHECK, "qa@x.io", "pw-1", dl())
    assert s.cookies["sid"] == "good" and s.token is None and s.login_paths == ["/api/login"]
    STATE["bearer"] = True
    s = web_login.login(site, "127.0.0.1", {**JSONL, "token": "data.token"}, CHECK, "qa@x.io", "pw-1", dl())
    assert s.token == "T0K" and s.zap_env(HOST)["ZAP_AUTH_HEADER_VALUE"] == "Bearer T0K"
    with pytest.raises(web_login.LoginFailed) as e:
        web_login.login(site, "127.0.0.1", {**JSONL, "token": "data.missing"}, CHECK, "qa@x.io", "pw-1", dl())
    assert e.value.reason == "no_token"


def test_render_body_never_interpolates_into_json_text():
    out = json.loads(web_login.render_body('{"e": "{username}", "p": "{password}"}', 'a"b', 'x\\"}, "admin": true'))
    assert out == {"e": 'a"b', "p": 'x\\"}, "admin": true'}


def test_wrong_password(site):
    with pytest.raises(web_login.LoginFailed) as e:
        web_login.login(site, "127.0.0.1", JSONL, CHECK, "qa@x.io", "bad", dl())
    assert e.value.reason == "login_failed" and e.value.status == 401


def test_check_open_is_refused(site):
    STATE["check_open"] = True                        # an SPA answering 200 everywhere (Review Focus 4)
    for login in (FORM, JSONL):
        with pytest.raises(web_login.LoginFailed) as e:
            web_login.login(site, "127.0.0.1", login, CHECK, "qa@x.io", "pw-1", dl())
        assert e.value.reason == "check_open"
    assert "form_post" not in STATE and "json_post" not in STATE           # refused before any password is sent


def test_form_offsite_get_and_redirects(site):
    STATE["form"] = ('<form method="post" action="https://evil.example/s"><input name="u" type="text">'
                     '<input type="password" name="p"></form>')
    with pytest.raises(web_login.LoginFailed) as e:
        web_login.login(site, "127.0.0.1", FORM, CHECK, "u", "p", dl())
    assert e.value.reason == "form_offsite"
    STATE["form"] = '<form method="get" action="/session"><input name="u"><input type="password" name="p"></form>'
    with pytest.raises(web_login.LoginFailed) as e:
        web_login.login(site, "127.0.0.1", FORM, CHECK, "u", "p", dl())
    assert e.value.reason == "form_get"
    STATE["form"] = "<html>no form here</html>"
    with pytest.raises(web_login.LoginFailed) as e:
        web_login.login(site, "127.0.0.1", FORM, CHECK, "u", "p", dl())
    assert e.value.reason == "no_form"
    STATE.pop("form")
    STATE["login_redirect"] = "https://sso.example.org/login"
    with pytest.raises(web_login.LoginFailed) as e:
        web_login.login(site, "127.0.0.1", FORM, CHECK, "u", "p", dl())
    assert e.value.reason == "redirect_offsite"


def test_still_logged_in(site):
    s = web_login.login(site, "127.0.0.1", JSONL, CHECK, "qa@x.io", "pw-1", dl())
    assert web_login.still_logged_in(site, "127.0.0.1", CHECK, s, dl()) == "ok"
    s.cookies["sid"] = "expired"
    assert web_login.still_logged_in(site, "127.0.0.1", CHECK, s, dl()) == "logged_out"
    # M5: a site that stops answering isn't "logged out"
    assert web_login.still_logged_in(f"http://{HOST}:9", "127.0.0.1", CHECK, s, dl()) == "unreachable"


def test_connect_failed_is_a_reason():
    with pytest.raises(web_login.LoginFailed) as e:
        web_login.login(f"http://{HOST}:9", "127.0.0.1", JSONL, CHECK, "u", "p", dl())
    assert e.value.reason == "connect_failed"


def test_host_header_brackets_ipv6():
    assert web_login.host_header("2001:db8::1", 443, "https") == "[2001:db8::1]"
    assert web_login.host_header("qa.example.com", 8443, "https") == "qa.example.com:8443"
    assert web_login.host_header("qa.example.com", 80, "http") == "qa.example.com"


def test_reasons_match_the_hub():
    assert web_login.REASONS == ("login_ok", "login_page", "no_form", "form_offsite", "form_get", "login_failed",
                                 "no_session", "no_token", "not_logged_in", "check_open", "logged_out",
                                 "redirect_offsite", "connect_failed", "tls_error", "timeout")
