"""Web scans with ZAP inside the sandbox (hub plan 2C-2 Task 6): the automation plan, the argv, the hosts file and
the report parser. Stdlib only; runs as the shim's helper. ZAP's own text never reaches the hub raw: findings are
built here from parsed fields. Nothing a target or the hub sends becomes code: the plan is json.dumps of typed
values (JSON is YAML), and the origin is quoted as a Java regex with \\Q…\\E."""
import html
import json
import os
import re
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:                                                                  # installed layout
    import masking, netpolicy  # noqa: E401
except ImportError:                                                   # package layout (tests)
    from orchestratia_agent.scanning import masking, netpolicy  # noqa: E401

WEB_RATE_CEILING = 50              # requests a second per run; no setting can exceed it (plan 2C-2)
MAX_PER_RULE = 50                  # distinct (method, path template, param) per rule; more and the rule is capped
MAX_ALERTS_PER_RULE = 1000         # ZAP's passive cap; a rule that reaches it stopped checking pages (R2-M3)
MAX_VISITED = 5000
SPIDER_MINUTES = 10
ACTIVE_MINUTES, ACTIVE_RULE_MINUTES = 60, 5
_SEVERITY = {"3": "high", "2": "medium", "1": "low", "0": "info"}
_SESSION_RULES = ("3",)            # session id in the URL: its evidence is the session value
_PII_RULES = ("10062",)            # a card number found in a response
_COOKIE = re.compile(r"^\s*(?:Set-)?Cookie:\s*([^=;\s]+)", re.I)
_TAGS = re.compile(r"<[^>]*>")
_URLS = re.compile(r"https?://[^\s<>\"']+")
_SEGS = ((re.compile(r"\d+"), "{n}"),
         (re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"), "{uuid}"),
         (re.compile(r"[0-9a-fA-F]{16,}"), "{hex}"),
         (re.compile(r"[A-Za-z0-9_\-]{24,}"), "{token}"))
_METHOD = re.compile(r"[A-Z]{1,10}")


def clamp_rate(limits):
    try:
        r = int((limits or {}).get("rate", WEB_RATE_CEILING))
    except (TypeError, ValueError, AttributeError):
        r = WEB_RATE_CEILING
    return max(1, min(WEB_RATE_CEILING, r))


def path_template(path):
    """The hub's scan_findings.path_template, verbatim: variable segments become placeholders."""
    path = (str(path or "/")).split("?", 1)[0].split("#", 1)[0] or "/"
    segs = [next((name for rx, name in _SEGS if rx.fullmatch(seg)), seg) for seg in path.split("/")]
    out = "/".join(segs)
    return (out if out.startswith("/") else "/" + out)[:512]


def web_path(path):
    """A path as reported: masked first (§10.2: tokens after /reset/, /invite/ …), then templated."""
    return path_template(masking.mask_cut(str(path or "/"), 2048))


def _split(url):
    try:
        u = urllib.parse.urlsplit(url)
        return u, u.port
    except ValueError:
        return None, None


_START_BAD = re.compile(r"[\s\"'<>\\^`{|}]|\$\{")


def origin_ok(origin, start, host):
    """The origin is exactly scheme://host[:port] for the run's host, and the start URL lies under it. The start
    URL holds no whitespace, quotes, pattern-only characters or ${…} (ZAP substitutes variables): final review M1."""
    if not all(isinstance(x, str) and x for x in (origin, start, host)) or "\\" in origin or len(start) > 2000:
        return False
    if _START_BAD.search(start):
        return False
    u, port = _split(origin)
    if u is None or u.scheme not in ("http", "https") or u.path or u.query or u.fragment or u.username or u.password:
        return False
    if (u.hostname or "").lower() != host.lower().strip("[]"):
        return False
    return start.startswith(origin + "/")


def under_origin(uri, origin):
    return isinstance(uri, str) and (uri == origin or uri.startswith(origin + "/") or uri.startswith(origin + "?"))


# hub plan 2D R2: the one grammar of an excluded path (the hub's scan_identities.EXCLUDE_PATH / EXCLUDE_WORD); an
# entry outside it refuses the run — never skipped, or an attack would hit a path the owner excluded
EXCLUDE_PATH = re.compile(r"/[A-Za-z0-9._~!$&()*+,;=:@%/-]{1,199}")
EXCLUDE_WORD = re.compile(r"[A-Za-z0-9_.~-]{2,60}")
MAX_EXCLUDES = 64                                   # the hub's 50, the login paths and the logout words
# Ruling A + review I8: a run as a test user never follows a logout link
AUTH_EXCLUDES = ("logout", "log-out", "log_out", "logoff", "signout", "sign-out", "sign_out")


def _login_pattern(origin, path, start_path):
    """The test user's own login path (R10), excluded as the hub gave it (final review I1): any query or fragment
    dropped, quoted as it is; None for the root or the start page, which would leave nothing to scan."""
    if not isinstance(path, str):
        return None
    p = path.split("#", 1)[0].split("?", 1)[0].rstrip("/")
    if not p.startswith("/") or "\\E" in p or any(ord(c) < 0x21 or ord(c) == 0x7f for c in p):
        return None
    if start_path == p or start_path.startswith(p + "/"):
        return None
    return "\\Q" + origin + p + "\\E(?:[/?#].*)?"


def exclude_patterns(origin, exclude, auth, login_paths=(), start="/"):
    """ZAP excludePaths (Java regexes, matched case-insensitively against the whole URL) from typed entries: a path
    excludes itself and what is under it, a word anything after the origin's "/" — never the host (R8). Raises
    ValueError on a hub entry outside the grammar; the test user's login paths are the agent's own and never refuse."""
    start_path = (start or "/").split("#", 1)[0].split("?", 1)[0]
    entries = list(exclude or []) + (list(AUTH_EXCLUDES) if auth else [])
    if len(entries) > MAX_EXCLUDES:
        raise ValueError("too many excluded paths")
    out = []
    for p in entries:
        if isinstance(p, str) and p.startswith("/"):
            p = p.rstrip("/")             # final review C1: a trailing "/" would match only itself, not what is under it
        if isinstance(p, str) and EXCLUDE_PATH.fullmatch(p):
            out.append("\\Q" + origin + p + "\\E(?:[/?#].*)?")
        elif isinstance(p, str) and EXCLUDE_WORD.fullmatch(p):
            out.append("\\Q" + origin + "/\\E.*\\Q" + p + "\\E.*")
        else:
            raise ValueError("an excluded path outside the grammar")
    for lp in login_paths or ():
        pat = _login_pattern(origin, lp, start_path)
        if pat:
            out.append(pat)
    return list(dict.fromkeys(out))


METADATA_RULE = 90034      # Cloud Metadata Potentially Exposed: sends other Host headers to the pinned address


def build_plan(mode, origin, start, work, ip_proved=True, exclude=(), auth=False, login_paths=()):
    if mode not in ("passive", "active"):
        raise ValueError("unknown web scan mode")
    active = mode == "active"
    jobs = [
        {"type": "passiveScan-config", "parameters": {"scanOnlyInScope": True, "maxAlertsPerRule": MAX_ALERTS_PER_RULE,
                                                      "enableTags": False, "disableAllRules": active}},
        {"type": "spider", "parameters": {"context": "target", "url": start, "maxDuration": SPIDER_MINUTES,
                                          "maxDepth": 5, "maxChildren": 50, "threadCount": 2, "processForm": True,
                                          "postForm": active, "parseGit": False, "parseSVNEntries": False,
                                          "parseRobotsTxt": True, "parseSitemapXml": True}},
        # wait until every fetched page is passively scanned: a wait cut short would leave pages unchecked that the
        # sites tree still lists as visited (final review C1); the unit's deadline bounds it, and fails the run
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 0}},
        # the pages fetched so far: before the attack, so attack variants never count as visited (R2-H3)
        {"type": "export", "parameters": {"type": "yaml", "source": "sitestree", "fileName": work + "/sites.yaml"}},
    ]
    if active:
        job = {"type": "activeScan", "parameters": {
            "context": "target", "maxRuleDurationInMins": ACTIVE_RULE_MINUTES, "maxScanDurationInMins": ACTIVE_MINUTES,
            "threadPerHost": 2, "delayInMs": 0, "handleAntiCSRFTokens": True, "injectPluginIdInHeader": True}}
        if not ip_proved:
            # hub plan 2C-2b (S9): only the site is proved, so the address may serve other tenants; this rule's other
            # Host headers would reach them. ZAP's automation framework reads policyDefinition beside parameters.
            job["policyDefinition"] = {"rules": [{"id": METADATA_RULE, "threshold": "off"}]}
        jobs.append(job)
    jobs.append({"type": "report", "parameters": {"template": "traditional-json", "reportDir": work,
                                                  "reportFile": "report.json"}})
    # ZAP adds each context URL to the scope as a pattern (url + ".*"): the origin root, never the start URL (M1)
    env = {"contexts": [{"name": "target", "urls": [origin + "/"], "includePaths": ["\\Q" + origin + "\\E(/.*)?"],
                         "excludePaths": exclude_patterns(origin, exclude, auth, login_paths,
                                                          urllib.parse.urlsplit(start).path or "/")}],
           "parameters": {"failOnError": True, "failOnWarning": False, "progressToStdout": False}}
    return json.dumps({"env": env, "jobs": jobs})


def hosts_file(host, address):
    """The JVM's only name source (-Djdk.net.hosts.file): the target host maps to the pinned address."""
    if netpolicy.check(address) != address or not netpolicy.host_ok(host, address):
        raise ValueError("refused host or address")
    return f"{address} {host}\n"


def zap_argv(java, zap_dir, work, plan_path, hosts_path, rate):
    rate = max(1, min(WEB_RATE_CEILING, int(rate)))
    rule = "network.ratelimit.rules.rule(0)."
    cfg = ["start.checkForUpdates=false", "start.checkAddonUpdates=false", "start.installAddonUpdates=false",
           "start.installScannerRules=false",
           # ZAP binds its main proxy even with -cmd and quits if it can't; port 0 isn't covered by the sandbox's
           # SocketBindDeny=any, and the unit's ingress filter keeps it unreachable (R2-H2, L4)
           "network.localServers.mainProxy.address=127.0.0.1", "network.localServers.mainProxy.port=0",
           "oast.callback.localaddr=127.0.0.1",
           rule + "description=orchestratia", rule + "enabled=true", rule + "matchStr=.*", rule + "regex=true",
           rule + f"reqsPerSec={rate}", rule + "groupBy=RULE",
           "database.recoverylog=false", "database.response.bodysize=1048576"]       # bounded disk (R2-M5)
    argv = [java, "-Xmx1280m", "-XX:+ExitOnOutOfMemoryError", "-XX:MaxDirectMemorySize=256m",
            "-XX:ReservedCodeCacheSize=128m", "-XX:-UsePerfData", "-Djava.awt.headless=true",
            "-Djava.io.tmpdir=" + work + "/tmp", "-Duser.home=" + work, "-Djdk.net.hosts.file=" + hosts_path,
            "-jar", os.path.join(zap_dir, "zap-2.17.1.jar"), "-cmd", "-silent", "-notel",
            "-installdir", zap_dir, "-dir", work + "/home"]
    for c in cfg:
        argv += ["-config", c]
    return argv + ["-autorun", plan_path]


def _text(s, n):
    s = html.unescape(_TAGS.sub(" ", str(s or "")))
    return " ".join(s.split())[:n]


def _evidence(rule, pluginid, ev):
    ev = str(ev or "")
    m = _COOKIE.match(ev)
    if m:
        return f"cookie {m.group(1)[:64]}"
    if pluginid in _SESSION_RULES:
        return "session value (masked)"
    if pluginid in _PII_RULES:
        return "card number (masked)"
    return ev[:2048]


def parse_report(text, origin, scan_id, version):
    """(findings, capped rule ids) from ZAP's traditional-json report: one finding per rule and (method, path
    template, param), only for instances under the origin."""
    try:
        data = json.loads(text)
        sites = data.get("site") if isinstance(data, dict) else None
    except (ValueError, TypeError):
        return [], []
    findings, capped = [], []
    for site in sites if isinstance(sites, list) else []:
        for a in (site.get("alerts") if isinstance(site, dict) else None) or []:
            if not isinstance(a, dict) or str(a.get("confidence")) == "0":
                continue
            sev = _SEVERITY.get(str(a.get("riskcode")))
            pid = str(a.get("pluginid") or "")
            ref = str(a.get("alertRef") or pid)
            if sev is None or not re.fullmatch(r"[0-9]{1,8}(-[0-9]{1,4})?", ref):
                continue
            rule = "zap:" + ref
            try:
                count = int(a.get("count") or 0)
            except (TypeError, ValueError):
                count = 0
            cwe = []
            try:
                if int(a.get("cweid") or 0) > 0:
                    cwe = [int(a["cweid"])]
            except (TypeError, ValueError):
                pass
            base = {"scan_id": scan_id, "rule_id": rule, "severity": sev, "title": _text(a.get("name") or a.get("alert"), 512),
                    "description": _text(a.get("desc"), 512),
                    "references": {"cwe": cwe, "cve": [], "urls": _URLS.findall(str(a.get("reference") or ""))[:20]},
                    "tool": "zap", "tool_version": version}
            keys = {}
            for inst in a.get("instances") or []:
                if not isinstance(inst, dict) or not under_origin(inst.get("uri"), origin):
                    continue
                method = inst.get("method") if isinstance(inst.get("method"), str) and _METHOD.fullmatch(inst["method"]) else "GET"
                key = (method, web_path(inst["uri"][len(origin):] or "/"), str(inst.get("param") or "")[:128])
                if key in keys:
                    continue
                if len(keys) >= MAX_PER_RULE:
                    capped.append(rule)
                    break
                keys[key] = _evidence(rule, pid, inst.get("evidence"))
            if count >= MAX_ALERTS_PER_RULE and rule not in capped:
                capped.append(rule)
            for (method, path, param), ev in keys.items():
                findings.append({**base, "location": {"kind": "url", "method": method, "url": path, "param": param},
                                 "evidence": ev})
    return findings, sorted(set(capped))


def _yaml_value(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1].replace("''", "'")
    if len(v) >= 2 and v[0] == v[-1] == '"':
        try:
            return json.loads(v)
        except ValueError:
            return None
    return v


def parse_visited(text, origin, ok_3xx=True):
    """"METHOD /path-template" of the pages ZAP fetched and got a real answer for, from its sites-tree YAML export:
    a node with a statusCode was requested (a parent node without one wasn't), and only 2xx/3xx counts — a 403/429
    from a firewall or a 5xx outage isn't a page the scan could check (final review I1/I2). None when there are too
    many to judge fixes by."""
    out, node = set(), {}

    def flush():
        url, method = node.get("url"), node.get("method") or "GET"
        try:
            status = int(node.get("statusCode") or 0)
        except ValueError:
            status = 0
        # hub plan 2D R7: logged in, a redirect is most likely to the login page — not a page checked as the user
        if url and 200 <= status < (400 if ok_3xx else 300) and under_origin(url, origin) and _METHOD.fullmatch(method):
            out.add(f"{method} {web_path(url[len(origin):] or '/')}")

    for line in str(text or "").splitlines():
        s = line.strip()
        if s.startswith("- node:"):
            flush()
            node = {}
        elif s.startswith("url:"):
            node["url"] = _yaml_value(s[4:])
        elif s.startswith("method:"):
            node["method"] = _yaml_value(s[len("method:"):])
        elif s.startswith("statusCode:"):
            node["statusCode"] = _yaml_value(s[len("statusCode:"):])
    flush()
    if len(out) > MAX_VISITED:
        return None
    return sorted(out)
