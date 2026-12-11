"""Logging a test user in before a web scan (hub plan 2D, spec §8.5), inside the sandbox: every request goes to the
pinned address with Host and SNI = the site, the certificate isn't checked (as ZAP), and no redirect leaves the
origin. Two typed logins: `form` posts the login page's own form (hidden fields such as a CSRF token included);
`json` posts the hub's JSON template with the values put in as JSON strings — never pasted into JSON text. The
session is the cookies the site set, or a bearer token read from the JSON answer; ZAP then sends it with every request
to the site through its core ZAP_AUTH_HEADER* variables (plan Ruling F), with the same User-Agent as here (R7)."""
import email.utils
import http.client
import json
import socket
import ssl
import time
import urllib.parse
from datetime import datetime, timezone
from html.parser import HTMLParser

BODY_MAX = 1024 * 1024
MAX_REDIRECTS = 3
REASONS = ("login_ok", "login_page", "no_form", "form_offsite", "form_get", "login_failed", "no_session", "no_token",
           "not_logged_in", "check_open", "logged_out", "redirect_offsite", "connect_failed", "tls_error", "timeout")
# R7: the login sends ZAP 2.17.1's own default User-Agent (its network add-on's DEFAULT_DEFAULT_USER_AGENT), so a
# session bound to the client's UA holds for every request ZAP sends; the 2D sandbox run showed ZAP ignores a -config
# override. Pinned with ZAP: a ZAP upgrade revisits it (tests/test_scan_login.py).
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/141.0.0.0 Safari/537.36")


class LoginFailed(Exception):
    def __init__(self, reason, status=None):
        super().__init__(reason)
        self.reason, self.status = reason, status


class Session:
    def __init__(self, cookies=None, token=None, login_paths=()):
        self.cookies, self.token = dict(cookies or {}), token
        self.login_paths = list(login_paths)          # R10: never scanned as this user (the login page and its post)

    def header(self):
        if self.token:
            return "Authorization", "Bearer " + self.token
        return "Cookie", "; ".join(f"{k}={v}" for k, v in sorted(self.cookies.items()))

    def secrets(self):
        return [v for v in [self.token, *self.cookies.values()] if v and len(v) >= 4]

    def zap_env(self, host):
        name, value = self.header()
        return {"ZAP_AUTH_HEADER": name, "ZAP_AUTH_HEADER_VALUE": value, "ZAP_AUTH_HEADER_SITE": host}


def _origin(url):
    u = urllib.parse.urlsplit(url)
    return u.scheme, (u.hostname or "").lower(), u.port or (443 if u.scheme == "https" else 80)


def host_header(host, port, scheme):
    h = f"[{host}]" if ":" in host else host                     # M6: an IPv6 literal is bracketed
    return h if port == (443 if scheme == "https" else 80) else f"{h}:{port}"


def _left(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise LoginFailed("timeout")
    return left


def request(origin, address, method, path, deadline, body=None, headers=None, cookies=None):
    """One request to the pinned address: (status, [(header, value)], body bytes)."""
    scheme, host, port = _origin(origin)
    try:
        sock = socket.create_connection((address, port), timeout=min(5, _left(deadline)))
    except LoginFailed:
        raise
    except OSError:
        raise LoginFailed("connect_failed")
    try:
        sock.settimeout(_left(deadline))
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            try:
                sock = ctx.wrap_socket(sock, server_hostname=None if ":" in host else host)
            except (ssl.SSLError, OSError):
                raise LoginFailed("tls_error")
        conn = http.client.HTTPConnection(address, port, timeout=_left(deadline))
        conn.sock = sock
        h = {"Host": host_header(host, port, scheme), "User-Agent": UA, "Accept": "*/*", "Connection": "close",
             **(headers or {})}
        if cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in sorted(cookies.items()))
        conn.request(method, path, body=body.encode() if isinstance(body, str) else body, headers=h)
        resp = conn.getresponse()
        data = resp.read(BODY_MAX)
        return resp.status, resp.getheaders(), data
    except LoginFailed:
        raise
    except socket.timeout:
        raise LoginFailed("timeout")
    except (OSError, http.client.HTTPException, UnicodeError, ValueError):
        raise LoginFailed("connect_failed")
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _expired(attrs):
    for a in attrs:
        k, _, v = a.strip().partition("=")
        k = k.strip().lower()
        if k == "max-age":
            try:
                if int(v.strip()) <= 0:
                    return True
            except ValueError:
                pass
        elif k == "expires":
            try:
                when = email.utils.parsedate_to_datetime(v.strip())
            except (TypeError, ValueError):
                continue
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            if when <= datetime.now(timezone.utc):         # M16: PHP's "deleted; Expires=<past>"
                return True
    return False


def _take_cookies(headers, jar):
    for k, v in headers:
        if k.lower() != "set-cookie":
            continue
        first, *attrs = v.split(";")
        if "=" not in first:
            continue
        name, value = (s.strip() for s in first.split("=", 1))
        if not name:
            continue
        if value == "" or _expired(attrs):
            jar.pop(name, None)
        else:
            jar[name] = value


def _location(headers):
    for k, v in headers:
        if k.lower() == "location":
            return v
    return None


def _same_origin(origin, url):
    return _origin(url) == _origin(origin)


def _path_of(url):
    u = urllib.parse.urlsplit(url)
    return (u.path or "/") + (f"?{u.query}" if u.query else "")


def _get_page(origin, address, path, deadline, jar):
    """GET with same-origin redirects (at most 3); an offsite redirect is a reason, never followed."""
    url = origin + path
    for _ in range(MAX_REDIRECTS + 1):
        status, headers, body = request(origin, address, "GET", _path_of(url), deadline, cookies=jar)
        _take_cookies(headers, jar)
        if status in (301, 302, 303, 307, 308) and _location(headers):
            url = urllib.parse.urljoin(url, _location(headers))
            if not _same_origin(origin, url):
                raise LoginFailed("redirect_offsite", status)
            continue
        return status, url, body
    raise LoginFailed("login_page")


class _Forms(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self._cur = [], None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
            self.forms.append(self._cur)
        elif tag == "input" and self._cur is not None:
            self._cur["inputs"].append((a.get("name", ""), a.get("type", "text").lower(), a.get("value", "")))

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def _form_body(html, page_url, origin, login, username, password):
    """(action path, urlencoded body) of the page's form that holds the password field."""
    p = _Forms()
    p.feed(html)
    for f in p.forms:
        names = [n for n, _, _ in f["inputs"]]
        pw = login.get("password_field") or next((n for n, t, _ in f["inputs"] if t == "password" and n), None)
        if not pw or pw not in names:
            continue
        user = login.get("username_field")
        if not user:
            before = [i for i in f["inputs"][:names.index(pw)]]
            user = next((n for n, t, _ in reversed(before) if t in ("email", "text", "") and n), None)
        if not user or user not in names:
            continue
        action = urllib.parse.urljoin(page_url, f["action"] or page_url)
        if not _same_origin(origin, action):
            raise LoginFailed("form_offsite")
        if f["method"] != "post":
            raise LoginFailed("form_get")
        fields = [(n, v) for n, t, v in f["inputs"] if n and n not in (pw, user)
                  and t not in ("submit", "button", "image", "file", "password", "checkbox", "radio")]
        fields += [(user, username), (pw, password)]
        return _path_of(action), urllib.parse.urlencode(fields)
    raise LoginFailed("no_form")


def render_body(template, username, password) -> str:
    def walk(n):
        if isinstance(n, dict):
            return {k: walk(v) for k, v in n.items()}
        if isinstance(n, list):
            return [walk(v) for v in n]
        if n == "{username}":
            return username
        if n == "{password}":
            return password
        return n
    return json.dumps(walk(json.loads(template)))


def _dig(data, path):
    for part in path.split("."):
        if not isinstance(data, dict) or part not in data:
            return None
        data = data[part]
    return data if isinstance(data, str) and data else None


def _check(origin, address, check, deadline, session=None):
    headers = {"Authorization": "Bearer " + session.token} if session and session.token else None
    cookies = session.cookies if session and not session.token else None
    status, _, _ = request(origin, address, "GET", check["path"], deadline, headers=headers, cookies=cookies)
    return status


def login(origin, address, login, check, username, password, deadline) -> Session:
    """Check page closed logged out, log in, check page open: the session, or LoginFailed with a REASONS code."""
    if _check(origin, address, check, deadline) == check["status"]:
        raise LoginFailed("check_open")                 # before any password is sent (Review Focus 4)
    jar, token, paths = {}, None, [login["path"]]
    if login["kind"] == "form":
        status, page_url, body = _get_page(origin, address, login["path"], deadline, jar)
        if not 200 <= status < 300:
            raise LoginFailed("login_page", status)
        path, form = _form_body(body.decode("utf-8", "replace"), page_url, origin, login, username, password)
        paths.append(path.split("?", 1)[0])
        status, headers, _ = request(origin, address, "POST", path, deadline, body=form, cookies=jar,
                                     headers={"Content-Type": "application/x-www-form-urlencoded",
                                              "Origin": origin, "Referer": page_url})
        _take_cookies(headers, jar)
    else:
        status, headers, data = request(origin, address, "POST", login["path"], deadline,
                                        body=render_body(login["body"], username, password),
                                        headers={"Content-Type": "application/json", "Accept": "application/json",
                                                 "Origin": origin})
        _take_cookies(headers, jar)
        if 200 <= status < 400 and login.get("token"):
            try:
                token = _dig(json.loads(data or b"{}"), login["token"])
            except ValueError:
                token = None
            if token is None:
                raise LoginFailed("no_token", status)
    if not 200 <= status < 400:
        raise LoginFailed("login_failed", status)
    session = Session(jar, token, list(dict.fromkeys(paths)))
    if not session.token and not session.cookies:
        raise LoginFailed("no_session", status)
    got = _check(origin, address, check, deadline, session)
    if got != check["status"]:
        raise LoginFailed("not_logged_in", got)
    return session


def still_logged_in(origin, address, check, session, deadline) -> str:
    """After the scan: "ok", "logged_out", or "unreachable" — a site that stopped answering isn't a lost
    session (review M5)."""
    try:
        return "ok" if _check(origin, address, check, deadline, session) == check["status"] else "logged_out"
    except LoginFailed:
        return "unreachable"
