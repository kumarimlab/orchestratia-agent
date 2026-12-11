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


# ── Task 6: credentials into the sandbox, login before ZAP, the session in ZAP, target.login ─────────────────────
import asyncio  # noqa: E402
import os  # noqa: E402

from orchestratia_agent.scanning import catalog, pack, runner as rn, sandbox, shim, web_scans  # noqa: E402
from tests.test_scan_web import (RID, WEB, _end_line, _fake_zap, _report_for_origin, _webrunner,  # noqa: E402,F401
                                 _whdr, _wmsg, web_env)

AUTH = {"label": "alice", "login": {"kind": "json", "path": "/api/login",
                                    "body": '{"e": "{username}", "p": "{password}"}', "token": None},
        "check": {"path": "/me", "status": 200}}
CREDS = {"username": "alice@x.io", "password": "pw-123456789012"}
# R2: the hub's grammar, the same vectors as backend/scripts/scan-identities-test.py
EXCLUDE_VECTORS = [("/logout", True), ("/a/b-c_d.e~f", True), ("delete", True), ("/", False), ("/x?y", False),
                   ("/a[1]", False), ("/löschen", False), ("/a'b", False), ("a b", False), ("x", False)]
ORIGIN = "https://qa.example.com"


def test_catalog_and_capability(monkeypatch):
    s = catalog.get("target.login")
    assert s.impact == "light" and s.network and s.tool == "orchestratia"
    monkeypatch.setattr(sandbox, "runner_current", lambda: (True, "ok"))
    pack._cap_cache["value"] = None
    assert pack._capability()["web_auth"] is True
    monkeypatch.setattr(sandbox, "runner_current", lambda: (False, "old"))
    assert pack._capability()["web_auth"] is False


@pytest.mark.parametrize("entry,good", EXCLUDE_VECTORS)
def test_exclude_grammar_matches_the_hub(entry, good):
    if good:
        assert web_scans.exclude_patterns(ORIGIN, [entry], False)
    else:
        with pytest.raises(ValueError):
            web_scans.exclude_patterns(ORIGIN, [entry], False)


def test_plan_excludes_paths_words_logout_and_login():
    plan = json.loads(web_scans.build_plan("passive", ORIGIN, ORIGIN + "/", "/w",
                                           exclude=["/account/delete", "billing", "/api/login"], auth=True))
    ex = plan["env"]["contexts"][0]["excludePaths"]
    assert "\\Qhttps://qa.example.com/account/delete\\E(?:[/?#].*)?" in ex           # R8: not /account/delete-help
    assert "\\Qhttps://qa.example.com/\\E.*\\Qbilling\\E.*" in ex                     # R8: a word never matches the host
    assert "\\Qhttps://qa.example.com/api/login\\E(?:[/?#].*)?" in ex                 # R10: the login itself
    for w in ("logout", "log-out", "log_out", "logoff", "signout", "sign-out", "sign_out"):
        assert f"\\Qhttps://qa.example.com/\\E.*\\Q{w}\\E.*" in ex
    plain = json.loads(web_scans.build_plan("passive", ORIGIN, ORIGIN + "/", "/w"))
    assert plain["env"]["contexts"][0]["excludePaths"] == []



def _java_re(p):
    """A ZAP (Java) pattern as a Python regex: \\Q…\\E quoted spans escaped; ZAP matches case-insensitively."""
    import re
    out, i = "", 0
    while i < len(p):
        if p.startswith("\\Q", i):
            j = p.index("\\E", i + 2)
            out += re.escape(p[i + 2:j])
            i = j + 2
        else:
            out += p[i]
            i += 1
    return re.compile(out, re.I)


def test_a_trailing_slash_still_excludes_what_is_under_it():
    pat = _java_re(web_scans.exclude_patterns(ORIGIN, ["/account/"], False)[0])          # final review C1
    assert pat.fullmatch(ORIGIN + "/account/delete") and pat.fullmatch(ORIGIN + "/account")
    assert not pat.fullmatch(ORIGIN + "/accounting")


def test_login_paths_of_any_shape_are_excluded_without_failing_the_run():
    """final review I1: the login path is the hub's (it may hold a query, %, [ ], a fragment); the agent adds it to the
    exclusions itself, so it is quoted as it is — never refused — and never the root or the start page."""
    pats = web_scans.exclude_patterns(ORIGIN, [], True, login_paths=["/login?next=%2F", "/", "/auth/[...nextauth]",
                                                                   "/x#y", "/start/"], start="/start/")
    res = [_java_re(p) for p in pats]
    hit = lambda u: any(r.fullmatch(ORIGIN + u) for r in res)                       # noqa: E731
    assert hit("/login") and hit("/login?next=%2F") and hit("/auth/[...nextauth]") and hit("/x")
    assert not hit("/") and not hit("/start/") and not hit("/home")


def test_web_main_with_a_login_path_outside_the_grammar(web_env, monkeypatch, capsys):
    _fake_login(monkeypatch, login_paths=("/login?next=%2F",))
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", _fake_zap(report_text=_report_for_origin()))
    with pytest.raises(shim.Done):
        shim.web_main(_ahdr(), catalog.get("web.passive"))
    _, end = _end_line(capsys)
    assert end["status"] == "done", end


def test_exclusions_match_what_they_name_and_never_the_site():
    word = _java_re(web_scans.exclude_patterns(ORIGIN, ["qa"], False)[0])
    assert not word.fullmatch(ORIGIN + "/") and not word.fullmatch(ORIGIN + "/home")    # R8: the host is never matched
    assert word.fullmatch(ORIGIN + "/reports/qa-1") and word.fullmatch(ORIGIN + "/x?QA=1")
    path = _java_re(web_scans.exclude_patterns(ORIGIN, ["/account/delete"], False)[0])
    for url, hit in (("/account/delete", True), ("/account/delete/", True), ("/account/delete?x=1", True),
                     ("/ACCOUNT/Delete", True), ("/account/delete-help", False), ("/account", False)):
        assert bool(path.fullmatch(ORIGIN + url)) is hit, url


def test_the_login_sends_zaps_own_user_agent():
    """R7: ZAP ignored a -config User-Agent in the 2D sandbox run and sent its built-in default, so the login sends
    that default instead; it is pinned with ZAP (the network add-on's ConnectionOptions.DEFAULT_DEFAULT_USER_AGENT)."""
    from orchestratia_agent.scanning import web_login
    assert shim.ZAP_VERSION == "zap 2.17.1"                                           # a ZAP bump revisits the UA
    assert web_login.UA == ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                            "Chrome/141.0.0.0 Safari/537.36")
    argv = web_scans.zap_argv("/j", "/z", "/w", "/w/plan.json", "/w/hosts", 20)
    assert not any("defaultUserAgent" in a for a in argv)                             # no override that ZAP ignores


def test_parse_visited_counts_redirects_only_logged_out():
    text = open(os.path.join(os.path.dirname(__file__), "fixtures", "scan", "zap-sites.yaml")).read()
    origin = "http://qa.example.test:18080"
    every = web_scans.parse_visited(text, origin)
    two_xx = web_scans.parse_visited(text, origin, ok_3xx=False)
    assert set(two_xx) < set(every)                                                   # R7: a 302 page isn't seen logged in


def test_auth_problem():
    good = {"token": "t" * 43, **AUTH}
    assert rn.auth_problem(good) is None
    for bad in ({**good, "token": "x"}, {**good, "login": {**AUTH["login"], "path": "https://e/x"}},
                {**good, "login": {**AUTH["login"], "body": '{"e": "u"}'}}, {**good, "check": {"path": "/", "status": 500}},
                {**good, "login": {"kind": "script", "path": "/x"}}, {**good, "label": 5}):
        assert rn.auth_problem(bad), bad


def _auth_runner(monkeypatch, tmp_path, posted, launched, creds=(200, CREDS), current=True):
    r = _webrunner(monkeypatch, tmp_path, posted, launched)

    async def fetch(path, body):
        posted.append((path, body))
        return creds
    r.hub.fetch = fetch
    monkeypatch.setattr(sandbox, "runner_current", lambda: (current, "ok" if current else "old"))
    return r


def _amsg(scan="web.passive", token="t" * 43, **kw):
    m = _wmsg(scan, web={**WEB, "mode": "active" if scan == "web.active" else "passive", "exclude": []}, **kw)
    return {**m, "auth": {"token": token, **AUTH}}


def _paths(posted):
    return [p for p, _ in posted if isinstance(p, str)]


def test_runner_fetches_credentials_before_the_ack(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _auth_runner(monkeypatch, tmp_path, posted, launched)
    asyncio.run(r.handle(_amsg()))
    paths = _paths(posted)
    assert paths.index(f"/server/security/runs/{RID}/credentials") < paths.index(f"/server/security/runs/{RID}/ack")
    hdr = [b for p, b in posted if p == "stdin"][0]
    assert hdr["auth"]["username"] == "alice@x.io" and hdr["auth"]["password"] == "pw-123456789012"
    assert "alice@x.io" in hdr["known"] and "pw-123456789012" in hdr["known"]
    ack = [b for p, b in posted if p == f"/server/security/runs/{RID}/ack"][0]
    assert "pw-" not in json.dumps(ack) and "refused" not in ack


def test_runner_refuses_when_credentials_are_refused(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _auth_runner(monkeypatch, tmp_path, posted, launched, creds=(403, None))
    asyncio.run(r.handle(_amsg()))
    ack = [b for p, b in posted if p == f"/server/security/runs/{RID}/ack"][0]
    assert "credentials" in ack["refused"] and not launched


def test_auth_run_refused_with_stale_runner_copy(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _auth_runner(monkeypatch, tmp_path, posted, launched, current=False)
    asyncio.run(r.handle(_amsg()))
    ack = [b for p, b in posted if p == f"/server/security/runs/{RID}/ack"][0]
    assert "out of date" in ack["refused"] and not launched                         # R7: never logged out by accident
    assert f"/server/security/runs/{RID}/credentials" not in _paths(posted)


def test_runner_refuses_an_exclusion_it_cant_apply(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _auth_runner(monkeypatch, tmp_path, posted, launched)
    m = _amsg()
    m["web"]["exclude"] = ["/api/users/[id]/delete"]
    asyncio.run(r.handle(m))
    ack = [b for p, b in posted if p == f"/server/security/runs/{RID}/ack"][0]
    assert "excluded path" in ack["refused"] and not launched                       # R2: never silently dropped


def test_runner_login_test_header(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _auth_runner(monkeypatch, tmp_path, posted, launched)
    m = _amsg("target.login")
    m.pop("limits"), m.pop("scan")
    asyncio.run(r.handle(m))
    hdr = [b for p, b in posted if p == "stdin"][0]
    assert hdr["scan_id"] == "target.login" and hdr["web"]["origin"] == ORIGIN and hdr["auth"]["password"]   # R4


def test_duplicate_scan_run_updates_the_token(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _auth_runner(monkeypatch, tmp_path, posted, launched)

    async def go():
        await r._web.acquire()                        # the first message waits for the web slot
        first = asyncio.ensure_future(r.handle(_amsg(token="a" * 43)))
        await asyncio.sleep(0.05)
        await r.handle(_amsg(token="b" * 43))         # housekeeping re-dispatched it with a fresh token (M1)
        r._web.release()
        await first
    asyncio.run(go())
    fetched = [b for p, b in posted if p == f"/server/security/runs/{RID}/credentials"]
    assert fetched == [{"token": "b" * 43}]


def _fake_login(monkeypatch, fail=None, still="ok", login_paths=("/api/login",)):
    web_login = shim.web_login                  # the shim's own import (installed layout), as tests patch target_scans

    def login(origin, address, login, check, u, p, deadline):
        if fail:
            raise web_login.LoginFailed(fail, 401)
        return web_login.Session({"sid": "SESSIONVALUE123"}, login_paths=login_paths)
    monkeypatch.setattr(web_login, "login", login)
    monkeypatch.setattr(web_login, "still_logged_in", lambda *a: still)


def _ahdr(scan="web.passive"):
    h = _whdr(scan, web={**WEB, "exclude": ["/account/delete"]})
    h["auth"] = {**AUTH, **CREDS}
    h["known"] = list(CREDS.values())
    return shim.clean_header(h)


def _zap_capture(seen, report_text=None):
    inner = _fake_zap(report_text=report_text if report_text is not None else _report_for_origin())

    def run(argv, deadline, env, log_path, grace=10):
        seen["env"], seen["plan"] = env, json.load(open(argv[argv.index("-autorun") + 1]))
        return inner(argv, deadline, env, log_path)
    return run


def test_web_main_logs_in_and_hands_zap_the_session(web_env, monkeypatch, capsys):
    seen = {}
    _fake_login(monkeypatch)
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", _zap_capture(seen))
    with pytest.raises(shim.Done):
        shim.web_main(_ahdr(), catalog.get("web.passive"))
    lines, end = _end_line(capsys)
    assert end["status"] == "done", end
    assert seen["env"]["ZAP_AUTH_HEADER"] == "Cookie" and seen["env"]["ZAP_AUTH_HEADER_SITE"] == "qa.example.com"
    ex = seen["plan"]["env"]["contexts"][0]["excludePaths"]
    assert "\\Qhttps://qa.example.com/api/login\\E(?:[/?#].*)?" in ex                  # R10
    assert "\\Qhttps://qa.example.com/account/delete\\E(?:[/?#].*)?" in ex
    meta = [x for x in lines if x.get("type") == "meta"][0]
    assert meta["login"] == {"ok": True, "reason": "login_ok", "status": None}


def test_web_main_masks_credentials_session_and_visited(web_env, monkeypatch, capsys):
    report = json.dumps({"site": [{"alerts": [{"pluginid": "10010", "alertRef": "10010", "riskcode": "2",
        "confidence": "2", "name": "n", "desc": "d", "count": "1", "instances": [{"uri": "https://qa.example.com/a",
        "method": "GET", "param": "", "evidence": "sid=SESSIONVALUE123 user alice@x.io pw-123456789012"}]}]}]})
    _fake_login(monkeypatch)

    def run(argv, deadline, env, log_path, grace=10):
        work = os.path.dirname(argv[argv.index("-autorun") + 1])
        open(os.path.join(work, "report.json"), "w").write(report)
        open(os.path.join(work, "sites.yaml"), "w").write(
            "- node: x\n  url: 'https://qa.example.com/u/alice@x.io/settings'\n  method: GET\n  statusCode: 200\n")
        return False, 0
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", run)
    with pytest.raises(shim.Done):
        shim.web_main(_ahdr(), catalog.get("web.passive"))
    out = capsys.readouterr().out
    assert "SESSIONVALUE123" not in out and "pw-123456789012" not in out and "alice@x.io" not in out


def test_web_main_fails_a_failed_login(web_env, monkeypatch, capsys):
    _fake_login(monkeypatch, fail="login_failed")
    with pytest.raises(shim.Done):
        shim.web_main(_ahdr(), catalog.get("web.passive"))
    lines, end = _end_line(capsys)
    assert end["status"] == "failed" and end["error"].startswith("could not log in as alice")
    assert [x for x in lines if x.get("type") == "meta"][0]["login"] == {"ok": False, "reason": "login_failed",
                                                                          "status": 401}


def test_web_main_logged_out_at_the_end(web_env, monkeypatch, capsys):
    _fake_login(monkeypatch, still="logged_out")
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", _fake_zap(report_text=_report_for_origin()))
    with pytest.raises(shim.Done):
        shim.web_main(_ahdr(), catalog.get("web.passive"))
    lines, end = _end_line(capsys)
    assert end["status"] == "failed" and "logged out during the scan" in end["error"]
    assert any(x.get("type") == "finding" for x in lines)                            # what it found still goes up
    assert [x for x in lines if x.get("type") == "meta"][0]["login"]["reason"] == "logged_out"


def test_web_main_unreachable_at_the_end_is_not_logged_out(web_env, monkeypatch, capsys):
    _fake_login(monkeypatch, still="unreachable")
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", _fake_zap(report_text=_report_for_origin()))
    with pytest.raises(shim.Done):
        shim.web_main(_ahdr(), catalog.get("web.passive"))
    lines, end = _end_line(capsys)
    assert end["status"] == "failed" and "stopped answering" in end["error"]          # M5
    assert [x for x in lines if x.get("type") == "meta"][0]["login"]["reason"] == "connect_failed"


def _lhdr():
    h = _ahdr()
    h["scan_id"] = "target.login"
    return h


def test_login_main_ok(web_env, monkeypatch, capsys):
    _fake_login(monkeypatch)
    with pytest.raises(shim.Done):
        shim.login_main(_lhdr())
    lines, end = _end_line(capsys)
    assert end["status"] == "done" and lines[0]["login"]["ok"] is True


def test_login_main_reports_a_failed_login_as_its_result(web_env, monkeypatch, capsys):
    _fake_login(monkeypatch, fail="check_open")
    with pytest.raises(shim.Done):
        shim.login_main(_lhdr())
    lines, end = _end_line(capsys)
    assert end["status"] == "done" and lines[0]["login"] == {"ok": False, "reason": "check_open", "status": 401}


def test_every_sibling_the_runner_copy_imports_ships_in_it():
    """The installed shim imports its siblings from the root-owned runner copy, which holds only RUNNER_FILES: a module
    missing there crashes every scan at import (found by the 2D sandbox run's staging)."""
    import ast
    here = os.path.dirname(shim.__file__)
    for mod in ("shim.py", "web_scans.py", "target_scans.py", "web_login.py"):
        tree = ast.parse(open(os.path.join(here, mod)).read())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if os.path.isfile(os.path.join(here, a.name + ".py")):
                        assert a.name + ".py" in sandbox.RUNNER_FILES, (mod, a.name)
