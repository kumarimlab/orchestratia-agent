"""Web scans with ZAP (hub plan 2C-2): the scanner pack (Task 5), the plan, argv and report parser (Task 6), and
running it in the sandbox (Task 7)."""
import io
import json
import os
import tarfile

import pytest

from orchestratia_agent.scanning import catalog, pack, sandbox

MANIFEST = json.load(open(pack.MANIFEST))
ZAP_KEEP = ["ascanrules-release-84.zap", "automation-beta-0.62.0.zap", "callhome-release-0.23.0.zap",
            "commonlib-release-1.44.0.zap", "database-alpha-0.9.0.zap", "exim-beta-0.22.0.zap",
            "formhandler-beta-6.8.0.zap", "network-beta-0.33.0.zap", "oast-beta-0.26.0.zap", "pscan-alpha-0.6.0.zap",
            "pscanrules-release-79.zap", "reports-release-0.46.0.zap", "retire-release-0.69.0.zap",
            "scanpolicies-alpha-0.8.0.zap", "spider-release-0.20.0.zap"]


# ── Task 5: the scanner pack ──────────────────────────────────────────────────────────────────────────────────
def test_manifest_pins_zap_and_the_jre():
    z = MANIFEST["tools"]["zap"]
    assert z["version"] == "2.17.1" and z["license"] == "Apache-2.0" and z["binary"] == "zap-2.17.1.jar"
    assert z["keep_plugins"] == ZAP_KEEP          # the closure of Ruling 7 plus callhome/network (R2-H1)
    assert not any(n.startswith(("quickstart", "invoke", "scripts", "hud", "selenium")) for n in z["keep_plugins"])
    for a in z["assets"].values():
        assert a["url"] == "https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Linux.tar.gz"
        assert a["sha256"] == "422ef5424c291a6ed7154894e83df3f4e6fbad511465c0ceaf0fc47b0eb24a58"
        assert a["archive"] == "tree.tar.gz"
    j = MANIFEST["tools"]["jre"]
    assert j["version"] == "17.0.21.1+2" and j["binary"] == "bin/java" and j["drop_links_under"] == ["legal/"]
    assert j["assets"]["x86_64"]["sha256"] == "5a092a0bc21de4c3d855480edd7945be9cfe157b38cdb84dac280511893bb009"
    assert j["assets"]["aarch64"]["sha256"] == "ed968eb2cde06ba38c3d957956cab7faced9181aaeebed4904f89e2e6efa8d11"
    assert MANIFEST["tools"]["testssl"]["skip"] == ["bin/"]


def test_catalog_web_entries():
    p, a = catalog.get("web.passive"), catalog.get("web.active")
    assert p.impact == "light" and a.impact == "attack" and p.network and a.network
    assert p.target == a.target == "url" and p.tool == a.tool == "zap"
    assert p.memory_max == a.memory_max == "2G" and p.timeout_s == 1800 and a.timeout_s == 5400
    assert {"web.passive", "web.active"} <= {s["id"] for s in catalog.public()}


def _tgz(path, members):
    with tarfile.open(path, "w:gz") as tf:
        for name, data, kind in members:
            ti = tarfile.TarInfo(name)
            if kind == "dir":
                ti.type, ti.mode = tarfile.DIRTYPE, 0o755
                tf.addfile(ti)
            elif kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, data
                tf.addfile(ti)
            else:
                ti.size, ti.mode = len(data), 0o644
                tf.addfile(ti, io.BytesIO(data))


def test_tree_keeps_only_listed_plugins(tmp_path):
    t = tmp_path / "zap.tgz"
    _tgz(t, [("ZAP_2.17.1/", b"", "dir"), ("ZAP_2.17.1/zap-2.17.1.jar", b"jar", "file"),
             ("ZAP_2.17.1/plugin/", b"", "dir"), ("ZAP_2.17.1/plugin/spider-release-0.20.0.zap", b"s", "file"),
             ("ZAP_2.17.1/plugin/quickstart-release-60.zap", b"q", "file")])
    out = tmp_path / "zap"
    pack.extract_tree(str(t), str(out), keep=["spider-release-0.20.0.zap"])
    assert (out / "plugin" / "spider-release-0.20.0.zap").exists() and not (out / "plugin" / "quickstart-release-60.zap").exists()
    with pytest.raises(pack.InstallError, match="missing"):
        pack.extract_tree(str(t), str(tmp_path / "zap2"), keep=["spider-release-0.20.0.zap", "network-beta-0.33.0.zap"])


def test_tree_drops_jre_legal_links_but_refuses_other_links(tmp_path):
    t = tmp_path / "jre.tgz"
    _tgz(t, [("jdk/", b"", "dir"), ("jdk/bin/", b"", "dir"), ("jdk/bin/java", b"elf", "file"),
             ("jdk/legal/java.base/LICENSE", b"gpl", "file"),
             ("jdk/legal/java.xml/LICENSE", "../java.base/LICENSE", "sym")])
    out = tmp_path / "jre"
    pack.extract_tree(str(t), str(out), drop_links_under=("legal/",))
    assert (out / "bin" / "java").exists() and (out / "legal" / "java.base" / "LICENSE").exists()
    assert not os.path.lexists(out / "legal" / "java.xml" / "LICENSE")
    t2 = tmp_path / "bad.tgz"
    _tgz(t2, [("jdk/", b"", "dir"), ("jdk/lib/evil", "/etc/passwd", "sym")])
    with pytest.raises(pack.InstallError):
        pack.extract_tree(str(t2), str(tmp_path / "bad"), drop_links_under=("legal/",))


def test_free_space(monkeypatch):
    monkeypatch.setattr(pack.shutil, "disk_usage", lambda p: (10**10, 9 * 10**9, 10**9))
    assert "1.2 GB" in (pack.free_space_problem("/opt") or "")
    monkeypatch.setattr(pack.shutil, "disk_usage", lambda p: (10**10, 10**9, 5 * 10**9))
    assert pack.free_space_problem("/opt") is None


def test_allow_attack_flag(tmp_path):
    runner = tmp_path / "runner"
    runner.mkdir()
    pack.set_allow_attack(True, runner_dir=str(runner))
    assert (runner / "allow_attack").read_text() == "1\n" and pack.allows_attack(runner_dir=str(runner))
    pack.set_allow_attack(False, runner_dir=str(runner))
    assert not (runner / "allow_attack").exists() and not pack.allows_attack(runner_dir=str(runner))


def test_sandbox_attack_allowed(tmp_path, monkeypatch):
    flag = tmp_path / "allow_attack"
    monkeypatch.setattr(sandbox, "ALLOW_ATTACK_PATH", str(flag))
    assert sandbox.attack_allowed() is False
    flag.write_text("1\n")
    assert sandbox.attack_allowed() is True
    flag.unlink()
    os.symlink("/dev/null", flag)
    assert sandbox.attack_allowed() is False
    assert "web_scans.py" in sandbox.RUNNER_FILES


def test_capability_advertises_web_scans(monkeypatch):
    st = {"tools": {}, "sandbox": {"ok": True, "reason": "ok"}, "osv_as_of": None, "runner_files": True}
    monkeypatch.setattr(pack, "status", lambda *a, **k: st)
    monkeypatch.setattr(pack.os.path, "isfile", lambda p: True)
    monkeypatch.setattr(pack, "testssl_problem", lambda: None)
    monkeypatch.setattr(pack, "integrity_problem", lambda *a, **k: None)
    monkeypatch.setattr(pack, "allows_private", lambda *a, **k: False)
    from orchestratia_agent.scanning import netpolicy
    monkeypatch.setattr(netpolicy, "local_addresses", lambda: [])
    monkeypatch.setattr(pack, "allows_attack", lambda *a, **k: False)
    st["tools"] = {"zap": "/z/zap-2.17.1.jar"}
    assert not {"web.passive", "web.active"} & set(pack._capability()["scans"])
    st["tools"] = {"zap": "/z/zap-2.17.1.jar", "jre": "/j/bin/java"}
    cap = pack._capability()
    assert "web.passive" in cap["scans"] and "web.active" not in cap["scans"] and cap["allow_attack"] is False
    monkeypatch.setattr(pack.sandbox, "runner_current", lambda: (True, "ok"))
    assert pack._capability()["attack_site_file"] is True              # hub plan 2C-2b (S11)
    monkeypatch.setattr(pack.sandbox, "runner_current", lambda: (False, "out of date"))
    assert pack._capability()["attack_site_file"] is False             # R9: a stale root-owned shim never gets one
    monkeypatch.setattr(pack, "allows_attack", lambda *a, **k: True)
    cap = pack._capability()
    assert "web.active" in cap["scans"] and cap["allow_attack"] is True
    monkeypatch.setattr(pack, "integrity_problem", lambda *a, **k: "jre isn't root-owned")
    assert not {"web.passive", "web.active"} & set(pack._capability()["scans"])


def test_integrity_walks_whole_trees_and_fails_closed(tmp_path, monkeypatch):
    tree = tmp_path / "zap" / "2.17.1"
    (tree / "plugin").mkdir(parents=True)
    (tree / "zap-2.17.1.jar").write_text("j")
    (tree / "plugin" / "a.zap").write_text("a")
    me = os.geteuid()
    runner = tmp_path / "runner"
    runner.mkdir()
    for f in sandbox.RUNNER_FILES:
        (runner / f).write_text("x")
    os.chmod(tmp_path, 0o755)
    assert pack.integrity_problem(str(runner), [str(tree / "zap-2.17.1.jar")], None, uids=(0, me),
                                  trees=[str(tree)]) is None
    os.chmod(tree / "plugin" / "a.zap", 0o666)
    assert "writable" in (pack.integrity_problem(str(runner), [], None, uids=(0, me), trees=[str(tree)]) or "")
    os.chmod(tree / "plugin" / "a.zap", 0o644)
    monkeypatch.setattr(pack, "MAX_TREE_ENTRIES", 2)
    assert "too many" in (pack.integrity_problem(str(runner), [], None, uids=(0, me), trees=[str(tree)]) or "")


@pytest.mark.skipif(not os.environ.get("ORC_SCAN_TARBALLS"), reason="set ORC_SCAN_TARBALLS to the cached real tarballs")
def test_install_real_tarballs(tmp_path, monkeypatch):
    """R2-M4: the installer against the real ZAP and JRE downloads (served from a local cache), then the run-time
    integrity check over what it installed."""
    cache = os.environ["ORC_SCAN_TARBALLS"]
    files = {MANIFEST["tools"]["zap"]["assets"]["x86_64"]["url"]: os.path.join(cache, "zap.tgz"),
             MANIFEST["tools"]["jre"]["assets"]["x86_64"]["url"]: os.path.join(cache, "jre.tgz")}
    man = {"manifest_version": 1, "tools": {k: MANIFEST["tools"][k] for k in ("zap", "jre")}}

    def fetch(url):
        with open(files[url], "rb") as src:
            return src.read()

    monkeypatch.setattr(pack.sandbox, "support", lambda: (True, "ok"))
    monkeypatch.setattr(pack, "is_hub_host", lambda: False)
    monkeypatch.setattr(pack, "sync_runner_files", lambda root: os.makedirs(os.path.join(root, "runner"), exist_ok=True))
    root = tmp_path / "scanners"
    monkeypatch.setattr(pack, "integrity_problem", lambda *a, **k: None)       # checked below with this uid trusted
    pack.install(root=str(root), manifest=man, arch="x86_64", fetch=fetch, require_root=False)
    zap = root / "zap" / "2.17.1"
    jre = root / "jre" / "17.0.21.1+2"
    assert (zap / "zap-2.17.1.jar").is_file() and (jre / "bin" / "java").is_file()
    assert sorted(os.listdir(zap / "plugin")) == ZAP_KEEP
    assert not any(os.path.islink(os.path.join(r, f)) for r, _, fs in os.walk(jre) for f in fs)
    monkeypatch.undo()
    for f in sandbox.RUNNER_FILES:
        (root / "runner" / f).write_text("x")
    os.chmod(tmp_path, 0o755)
    trees = pack.tool_trees(str(root), man)
    assert pack.integrity_problem(str(root / "runner"), [str(zap / "zap-2.17.1.jar"), str(jre / "bin" / "java")],
                                  None, uids=(0, os.geteuid()), trees=trees) is None


# ── Task 6: the plan, argv and report parser ──────────────────────────────────────────────────────────────────
from orchestratia_agent.scanning import web_scans as ws  # noqa: E402

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "scan")
ORIGIN = "http://qa.example.test:18080"
PATH_CASES = [("/invoices/42/pdf", "/invoices/{n}/pdf"), ("/u/3f2a6c1e-0b7d-4c5e-9f1a-2b3c4d5e6f70", "/u/{uuid}"),
              ("/reset/AbCdEfGhIjKlMnOpQrStUvWxYz012345", "/reset/{token}"), ("/a?b=1", "/a"), ("", "/"),
              ("/static/0123456789abcdef0123/app.js", "/static/{hex}/app.js"), ("/a/b/", "/a/b/"),
              ("/x#frag", "/x")]      # the hub's PATH_CASES (scan-web-runs-test.py), verbatim


@pytest.mark.parametrize("raw,want", PATH_CASES)
def test_path_template_matches_the_hub(raw, want):
    assert ws.path_template(raw) == want


def test_clamp_rate():
    assert ws.clamp_rate({"rate": 9999}) == 50 and ws.clamp_rate({"rate": 20}) == 20 and ws.clamp_rate({}) == 50
    assert ws.clamp_rate({"rate": "x"}) == 50 and ws.clamp_rate({"rate": 0}) == 1 and ws.clamp_rate(None) == 50


def test_origin_ok():
    assert ws.origin_ok("https://qa.example.com", "https://qa.example.com/", "qa.example.com")
    assert ws.origin_ok("https://qa.example.com:8443", "https://qa.example.com:8443/app/", "qa.example.com")
    assert ws.origin_ok("https://[2001:db8::5]", "https://[2001:db8::5]/", "2001:db8::5")
    assert not ws.origin_ok("https://evil.example", "https://evil.example/", "qa.example.com")
    assert not ws.origin_ok("javascript:alert(1)", "javascript:alert(1)/", "qa.example.com")
    assert not ws.origin_ok("https://qa.example.com", "https://qa.example.com.evil/", "qa.example.com")
    assert not ws.origin_ok("https://qa.example.com/x", "https://qa.example.com/x/", "qa.example.com")   # not an origin
    assert not ws.origin_ok("https://qa.example.com\\E.*\\Q", "https://qa.example.com\\E.*\\Q/", "qa.example.com")
    # final review M1: pattern and substitution characters in the start URL are refused
    for bad in ("https://qa.example.com/${HOME}", "https://qa.example.com/a b", "https://qa.example.com/a\"b",
                "https://qa.example.com/{x}", "https://qa.example.com/a|b", "https://qa.example.com/a^b"):
        assert not ws.origin_ok("https://qa.example.com", bad, "qa.example.com"), bad
    assert ws.origin_ok("https://qa.example.com", "https://qa.example.com/app(1)/?x=1", "qa.example.com")


def _jobs(plan):
    return {j["type"]: j for j in json.loads(plan)["jobs"]}, [j["type"] for j in json.loads(plan)["jobs"]]


def test_passive_plan_never_attacks():
    plan = ws.build_plan("passive", "https://qa.example.com", "https://qa.example.com/", "/w")
    jobs, order = _jobs(plan)
    assert "activeScan" not in jobs and "activeScan" not in plan
    assert jobs["spider"]["parameters"]["postForm"] is False and jobs["spider"]["parameters"]["maxDuration"] == 10
    assert jobs["passiveScan-config"]["parameters"]["disableAllRules"] is False
    assert jobs["passiveScan-config"]["parameters"]["maxAlertsPerRule"] == 1000
    ctx = json.loads(plan)["env"]["contexts"][0]
    assert ctx["includePaths"] == ["\\Qhttps://qa.example.com\\E(/.*)?"] and ctx["urls"] == ["https://qa.example.com/"]
    assert jobs["export"]["parameters"] == {"type": "yaml", "source": "sitestree", "fileName": "/w/sites.yaml"}
    assert order.index("export") == order.index("passiveScan-wait") + 1          # R2-H3
    assert jobs["report"]["parameters"]["template"] == "traditional-json"
    # final review C1: a passive wait that stops early leaves fetched pages unscanned; wait for the queue to drain
    assert jobs["passiveScan-wait"]["parameters"]["maxDuration"] == 0
    # final review M1: ZAP turns the context URL into a pattern (url + ".*"); give it the plain origin root
    assert ctx["urls"] == ["https://qa.example.com/"]
    plan2 = json.loads(ws.build_plan("passive", "https://qa.example.com", "https://qa.example.com/app/x", "/w"))
    assert plan2["env"]["contexts"][0]["urls"] == ["https://qa.example.com/"]
    assert {j["type"]: j for j in plan2["jobs"]}["spider"]["parameters"]["url"] == "https://qa.example.com/app/x"


def test_active_plan():
    jobs, order = _jobs(ws.build_plan("active", "https://qa.example.com", "https://qa.example.com/", "/w"))
    assert jobs["activeScan"]["parameters"]["maxScanDurationInMins"] == 60
    assert jobs["passiveScan-config"]["parameters"]["disableAllRules"] is True      # Ruling 3
    assert jobs["spider"]["parameters"]["postForm"] is True
    assert order.index("export") < order.index("activeScan")                      # attack URLs stay out (R2-H3)
    with pytest.raises(ValueError):
        ws.build_plan("attack", "https://qa.example.com", "https://qa.example.com/", "/w")


def test_hosts_file():
    assert ws.hosts_file("qa.example.com", "203.0.113.9") == "203.0.113.9 qa.example.com\n"
    assert ws.hosts_file("203.0.113.9", "203.0.113.9") == "203.0.113.9 203.0.113.9\n"
    for bad in ("a b", "x\nevil", "", "-x"):
        with pytest.raises(ValueError):
            ws.hosts_file(bad, "203.0.113.9")


def test_zap_argv():
    argv = ws.zap_argv("/j/bin/java", "/z", "/w", "/w/plan.json", "/w/hosts", 9999)
    s = " ".join(argv)
    assert argv[0] == "/j/bin/java" and "-cmd" in argv and "-silent" in argv and "-notel" in argv
    assert "network.ratelimit.rules.rule(0).reqsPerSec=50" in argv and "network.ratelimit.rules.rule(0).groupBy=RULE" in argv
    assert "network.localServers.mainProxy.port=0" in argv and "network.localServers.mainProxy.address=127.0.0.1" in argv
    assert "oast.callback.localaddr=127.0.0.1" in argv and "database.recoverylog=false" in argv
    assert "-XX:+ExitOnOutOfMemoryError" in argv and "-Xmx1280m" in argv and "-Djdk.net.hosts.file=/w/hosts" in argv
    assert argv[argv.index("-autorun") + 1] == "/w/plan.json" and argv[argv.index("-installdir") + 1] == "/z"
    assert not any(a in s for a in ("-quickurl", "-addonupdate", "-daemon", "-addoninstall"))


def _report():
    with open(os.path.join(FIX, "zap-report.json")) as f:
        return f.read()


def test_parse_report_real_fixture():
    findings, capped = ws.parse_report(_report(), ORIGIN, "web.passive", "zap 2.17.1")
    assert findings and capped == []
    rules = {f["rule_id"] for f in findings}
    assert {"zap:10202", "zap:10038-1", "zap:10010"} <= rules
    for f in findings:
        assert f["location"]["kind"] == "url" and f["location"]["url"].startswith("/") and "<" not in f["description"]
        assert f["scan_id"] == "web.passive" and f["severity"] in ("high", "medium", "low", "info")
    root = [f for f in findings if f["rule_id"] == "zap:10202" and f["location"]["url"] == "/"]
    assert root, "an instance on the bare origin (no trailing slash) or / counts (R2-L3)"
    cookie = [f for f in findings if f["rule_id"] == "zap:10010"]
    assert cookie and all(f["evidence"].startswith("cookie ") or f["evidence"] == "" for f in cookie)


def _alert(pid, uris, risk="2", conf="2", count=None, ev="e", ref=None):
    return {"pluginid": pid.split("-")[0], "alertRef": pid, "alert": "A", "name": "Name <b>x</b>", "riskcode": risk,
            "confidence": conf, "desc": "<p>Desc</p>", "reference": ref or "<p>https://owasp.org/x</p><p>ftp://no</p>",
            "cweid": "79", "wascid": "8", "count": str(count if count is not None else len(uris)),
            "instances": [{"uri": u, "method": "GET", "param": "", "attack": "", "evidence": ev} for u in uris]}


def _rep(alerts):
    return json.dumps({"site": [{"@name": ORIGIN, "alerts": alerts}]})


def test_parse_report_rules():
    text = _rep([_alert("40012", [ORIGIN + "/a/1", ORIGIN + "/a/2", ORIGIN + "/a/3?x=1", "http://evil.example/a/1"]),
                 _alert("10000", [ORIGIN + "/z"], conf="0"),
                 _alert("10001", [ORIGIN + f"/p{i}/x" for i in range(51)]),
                 _alert("10002", [ORIGIN + "/one"], count=1000),
                 _alert("10010", [ORIGIN + "/c"], ev="Set-Cookie: sid=abc123; Path=/"),
                 _alert("3", [ORIGIN + "/s"], ev="JSESSIONID=XYZ"),
                 _alert("10062", [ORIGIN + "/pii"], ev="4111111111111111"),
                 _alert("10003", [ORIGIN + "/r"], risk="3")])
    findings, capped = ws.parse_report(text, ORIGIN, "web.passive", "zap 2.17.1")
    by = {}
    for f in findings:
        by.setdefault(f["rule_id"], []).append(f)
    assert [f["location"]["url"] for f in by["zap:40012"]] == ["/a/{n}"]          # one template; other origin dropped
    assert "zap:10000" not in by                                                    # false positive skipped
    assert len(by["zap:10001"]) == 50 and "zap:10001" in capped                     # over 50 keys
    assert "zap:10002" in capped                                                     # count hit maxAlertsPerRule (R2-M3)
    assert by["zap:10010"][0]["evidence"] == "cookie sid"
    assert by["zap:3"][0]["evidence"] == "session value (masked)"
    assert by["zap:10062"][0]["evidence"] == "card number (masked)"
    assert by["zap:10003"][0]["severity"] == "high" and by["zap:40012"][0]["severity"] == "medium"
    f = by["zap:40012"][0]
    assert f["title"] == "Name x" and f["description"] == "Desc" and f["references"]["cwe"] == [79]
    assert f["references"]["urls"] == ["https://owasp.org/x"]


def test_parse_report_bad_input():
    assert ws.parse_report("not json", ORIGIN, "web.passive", "v") == ([], [])
    assert ws.parse_report(json.dumps({"site": "x"}), ORIGIN, "web.passive", "v") == ([], [])


def test_parse_visited_real_sites_tree():
    with open(os.path.join(FIX, "zap-sites.yaml")) as f:
        v = ws.parse_visited(f.read(), ORIGIN)
    assert v is not None and "GET /a/{n}" in v and "GET /" in v and "GET /search" in v and "GET /r" in v
    assert not any(e.endswith(" /a") for e in v)                # a parent node never requested (no statusCode)


def test_parse_visited_counts_only_real_answers():
    """final review I1/I2: the method is part of a visited page, and a 403/429/5xx answer isn't a visit."""
    tree = "- node: Sites\n  children:\n"
    for name, method, path, status in (("ok", "GET", "/ok", 200), ("moved", "GET", "/moved", 301),
                                       ("blocked", "GET", "/blocked", 403), ("slow", "GET", "/slow", 429),
                                       ("err", "GET", "/err", 500), ("form", "POST", "/form", 200)):
        tree += (f"  - node: {method}:{name}\n    url: {ORIGIN}{path}\n    method: {method}\n"
                 f"    statusCode: {status}\n")
    v = ws.parse_visited(tree, ORIGIN)
    assert v == ["GET /moved", "GET /ok", "POST /form"], v


def test_parse_visited_masks_and_caps(monkeypatch):
    tree = ("- node: Sites\n  children:\n  - node: GET:x\n    url: " + ORIGIN + "/invite/abcdefghij12\n"
            "    method: GET\n    statusCode: 200\n  - node: GET:y\n    url: 'http://other.example/y'\n"
            "    method: GET\n    statusCode: 200\n")
    v = ws.parse_visited(tree, ORIGIN)
    assert v is not None and not any("abcdefghij12" in p for p in v) and v and all(p.startswith("GET /invite/") for p in v)
    monkeypatch.setattr(ws, "MAX_VISITED", 0)
    assert ws.parse_visited(tree, ORIGIN) is None
    assert ws.parse_visited(":::not yaml", ORIGIN) in (None, [])


# ── Task 7: running ZAP in the sandbox; the web slot; the basic-TLS deadline ──────────────────────────────────
import asyncio  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import subprocess  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402

from orchestratia_agent.scanning import netpolicy, shim  # noqa: E402
from orchestratia_agent.scanning import runner as rn  # noqa: E402
from orchestratia_agent.scanning import target_scans as ts  # noqa: E402

RID = "11111111-2222-3333-4444-555555555555"
WEB = {"mode": "passive", "origin": "https://qa.example.com", "start": "https://qa.example.com/"}


def _whdr(scan="web.passive", web=None, tools=None):
    return {"scan_id": scan, "target": {"address": "93.184.215.14", "host": "qa.example.com", "port": None},
            "limits": {"rate": 20}, "scan": {"public": True}, "web": web or dict(WEB),
            "tools": tools if tools is not None else {"zap": "/bin/true", "jre": "/bin/true"}, "known": []}


def _end_line(capsys):
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    return lines, lines[-1]


def _fake_zap(rc=0, report=True, sites=True, sleep_out=False, report_text=None):
    def run(argv, deadline, env, log_path, grace=10):
        work = os.path.dirname(argv[argv.index("-autorun") + 1])
        if sleep_out:
            return True, None
        if report:
            with open(os.path.join(work, "report.json"), "w") as f:
                f.write(report_text if report_text is not None else open(os.path.join(FIX, "zap-report.json")).read())
        if sites:
            with open(os.path.join(work, "sites.yaml"), "w") as f:
                f.write(open(os.path.join(FIX, "zap-sites.yaml")).read()
                        .replace("http://qa.example.test:18080", "https://qa.example.com"))
        return False, rc
    return run


@pytest.fixture
def web_env(monkeypatch, tmp_path):
    monkeypatch.setattr(shim, "_pinning_enforced", lambda family: True)
    monkeypatch.setattr(shim, "_preflight", lambda *a, **k: True)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(shim.sandbox, "attack_allowed", lambda: True)
    shim.ended = False
    return tmp_path


def _report_for_origin():
    return open(os.path.join(FIX, "zap-report.json")).read().replace("http://qa.example.test:18080", "https://qa.example.com")


def test_web_main_done(web_env, monkeypatch, capsys):
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", _fake_zap(report_text=_report_for_origin()))
    with pytest.raises(shim.Done):
        shim.web_main(_whdr(), catalog.get("web.passive"))
    lines, end = _end_line(capsys)
    meta = [x for x in lines if x["type"] == "meta"][0]
    assert end["status"] == "done", end
    assert meta["tool_version"] == "zap 2.17.1" and meta["scope"]["reachable"] is True
    assert "GET /a/{n}" in meta["scope"]["visited"] and meta["scope"]["capped"] == []
    finds = [x["finding"] for x in lines if x["type"] == "finding"]
    assert finds and all(f["location"]["kind"] == "url" for f in finds)


@pytest.mark.parametrize("fake,why", [(dict(rc=1), "ZAP stopped with an error"),
                                      (dict(sleep_out=True), "ran out of time"),
                                      (dict(report=False), "report was missing")])
def test_web_main_failures_are_never_done(web_env, monkeypatch, capsys, fake, why):
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", _fake_zap(**fake))
    with pytest.raises(shim.Done):
        shim.web_main(_whdr(), catalog.get("web.passive"))
    _, end = _end_line(capsys)
    assert end["status"] == "failed" and why in end["error"], end


def test_web_main_exit_2_is_warnings_not_failure(web_env, monkeypatch, capsys):
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", _fake_zap(rc=2, report_text=_report_for_origin()))
    with pytest.raises(shim.Done):
        shim.web_main(_whdr(), catalog.get("web.passive"))
    assert _end_line(capsys)[1]["status"] == "done"


def test_web_main_refusals(web_env, monkeypatch, capsys):
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", _fake_zap())
    cases = [(_whdr(web={"mode": "passive", "origin": "https://evil.example", "start": "https://evil.example/"}),
              "web.passive", "web address"),
             (_whdr(web={**WEB, "mode": "active"}), "web.passive", "web address"),     # mode must match the scan
             (_whdr(tools={}), "web.passive", "ZAP isn't installed")]
    for hdr, scan, why in cases:
        shim.ended = False
        with pytest.raises(shim.Done):
            shim.web_main(hdr, catalog.get(scan))
        _, end = _end_line(capsys)
        assert end["status"] == "failed" and why in end["error"], (why, end)
    monkeypatch.setattr(shim.sandbox, "attack_allowed", lambda: False)
    shim.ended = False
    with pytest.raises(shim.Done):
        shim.web_main(_whdr("web.active", web={**WEB, "mode": "active"}), catalog.get("web.active"))
    _, end = _end_line(capsys)
    assert end["status"] == "failed" and "attack" in end["error"]
    monkeypatch.setattr(shim, "_preflight", lambda *a, **k: False)
    shim.ended = False
    with pytest.raises(shim.Done):
        shim.web_main(_whdr(), catalog.get("web.passive"))
    _, end = _end_line(capsys)
    assert end["status"] == "failed" and "didn't answer" in end["error"]


def test_web_main_writes_the_hosts_file_and_plan(web_env, monkeypatch, capsys):
    seen = {}

    def run(argv, deadline, env, log_path, grace=10):
        work = os.path.dirname(argv[argv.index("-autorun") + 1])
        seen["hosts"] = open(os.path.join(work, "hosts")).read()
        seen["plan"] = json.loads(open(argv[argv.index("-autorun") + 1]).read())
        seen["argv"] = argv
        seen["log"] = log_path
        return _fake_zap(report_text=_report_for_origin())(argv, deadline, env, log_path)
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", run)
    with pytest.raises(shim.Done):
        shim.web_main(_whdr(), catalog.get("web.passive"))
    assert seen["hosts"] == "93.184.215.14 qa.example.com\n"
    assert not any(j["type"] == "activeScan" for j in seen["plan"]["jobs"])
    assert "network.ratelimit.rules.rule(0).reqsPerSec=20" in seen["argv"]
    assert os.path.dirname(seen["log"]) == os.path.dirname(seen["argv"][seen["argv"].index("-autorun") + 1])


def test_run_to_deadline_keeps_tool_output_off_stdout(tmp_path, capfd):
    script = tmp_path / "noisy.sh"
    script.write_text('#!/bin/sh\necho junk-on-stdout\necho junk-on-stderr >&2\nexit 2\n')
    script.chmod(0o755)
    log = tmp_path / "zap.log"
    timed_out, rc = ts.run_to_deadline([str(script)], time.monotonic() + 5, {}, str(log))
    out = capfd.readouterr()
    assert rc == 2 and not timed_out and "junk" not in out.out and "junk-on-stdout" in log.read_text()
    slow = tmp_path / "slow.sh"
    slow.write_text("#!/bin/sh\nsleep 30\n")
    slow.chmod(0o755)
    t0 = time.monotonic()
    timed_out, rc = ts.run_to_deadline([str(slow)], time.monotonic() + 1, {}, str(log), grace=1)
    assert timed_out and time.monotonic() - t0 < 5


def test_clean_header_keeps_web_strings_only():
    hdr = shim.clean_header({"scan_id": "web.passive", "web": {"mode": "passive", "origin": "https://a.b",
                                                              "start": "https://a.b/", "x": 1}})
    assert hdr["web"] == {"mode": "passive", "origin": "https://a.b", "start": "https://a.b/", "ip_proved": None,
                          "site_file": None, "exclude": []}
    assert shim.clean_header({"scan_id": "x", "web": {"origin": 5}})["web"] == {
        "mode": None, "origin": None, "start": None, "ip_proved": None, "site_file": None, "exclude": []}
    got = shim.clean_header({"scan_id": "x", "web": {"exclude": ["/a", 5, None, "w"]}})["web"]
    assert got["exclude"] == ["/a", "w"]                       # hub plan 2D: strings only; the grammar is checked later
    got = shim.clean_header({"scan_id": "x", "web": {"ip_proved": "yes", "site_file": {"path": 5}}})["web"]
    assert got["ip_proved"] is None and got["site_file"] == {"path": None, "body": None}
    got = shim.clean_header({"scan_id": "x", "web": {"ip_proved": False, "site_file": {"path": "/p", "body": "b"}}})["web"]
    assert got["ip_proved"] is False and got["site_file"] == {"path": "/p", "body": "b"}


def _tls_server(tmp_path, respond=b"HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n"):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
                    "-days", "1", "-subj", "/CN=self.signed"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    sni = []

    def cb(sock, name, c):
        sni.append(name)
    ctx.sni_callback = cb

    def loop():
        for _ in range(4):
            try:
                c, _ = srv.accept()
                s = ctx.wrap_socket(c, server_side=True)
                s.recv(4096)
                s.sendall(respond)
                s.close()
            except OSError:
                return
    threading.Thread(target=loop, daemon=True).start()
    return srv, sni


def test_preflight_ignores_certificates_but_sends_sni(tmp_path):
    srv, sni = _tls_server(tmp_path)
    port = srv.getsockname()[1]
    assert shim._preflight("https", "127.0.0.1", "qa.example.com", port, time.monotonic() + 5) is True
    assert sni == ["qa.example.com"]
    srv.close()
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed = s.getsockname()[1]
    s.close()
    assert shim._preflight("https", "127.0.0.1", "qa.example.com", closed, time.monotonic() + 3) is False


def _webrunner(monkeypatch, tmp_path, posted, launched, lines=None, delay=0.0):
    class Hub:
        async def post(self, path, body):
            posted.append((path, body))
            return 200

    async def fake_launch(argv):
        launched.append(("start", time.monotonic()))
        await asyncio.sleep(delay)
        launched.append(("end", time.monotonic()))

        class P:
            def __init__(self):
                self.stdout = asyncio.StreamReader()
                self.stdout.feed_data(("\n".join(json.dumps(x) for x in (lines or [
                    {"type": "meta", "tool_version": "zap 2.17.1",
                     "scope": {"mode": "tool", "history": False, "reachable": True, "visited": ["/a/{n}"], "capped": []}},
                    {"type": "finding", "finding": {
                        "scan_id": "web.passive", "rule_id": "zap:10038-1", "severity": "medium", "title": "CSP",
                        "description": "d", "location": {"kind": "url", "method": "GET", "url": "/a/{n}", "param": ""},
                        "evidence": "", "references": {"cwe": [], "cve": [], "urls": []}, "tool": "zap",
                        "tool_version": "zap 2.17.1"}},
                    {"type": "end", "status": "done", "error": None}])) + "\n").encode())
                self.stdout.feed_eof()

                class In:
                    def write(self, b):
                        posted.append(("stdin", json.loads(b)))

                    async def drain(self):
                        return None

                    def close(self):
                        pass
                self.stdin, self.returncode = In(), 0

            async def wait(self):
                return 0
        return P()
    monkeypatch.setattr(netpolicy, "is_local", lambda a: False)
    monkeypatch.setattr(sandbox, "private_allowed", lambda: True)
    monkeypatch.setattr(sandbox, "attack_allowed", lambda: True)
    monkeypatch.setattr(rn, "_mem_available", lambda: 8 * 2 ** 30)
    monkeypatch.setattr(rn, "_disk_free", lambda: 50 * 10 ** 9)
    (tmp_path / "shim.py").write_text("")
    monkeypatch.setattr(rn.pack, "tool_paths", lambda: {"zap": "/opt/zap/zap-2.17.1.jar", "jre": "/opt/jre/bin/java"})
    monkeypatch.setattr(rn.pack, "tool_trees", lambda: ["/opt/zap", "/opt/jre"])
    monkeypatch.setattr(rn.pack, "integrity_problem", lambda *a, **k: None)
    rn._SWEEP_DONE.set()
    return rn.ScanRunner(Hub(), tc=None, launch=fake_launch, support=lambda: (True, "ok"),
                         stop=lambda rid: asyncio.sleep(0, True), sessions=lambda sid: None, runner_dir=str(tmp_path))


def _wmsg(scan="web.passive", web=None, rid=RID):
    return {"type": "scan_run", "run_id": rid, "scan_id": scan, "dispatched_at": time.time(),
            "target": {"address": "93.184.215.14", "host": "qa.example.com", "port": None},
            "limits": {"rate": 20}, "scan": {"tls_mode": "basic", "public": True},
            "web": web or dict(WEB, mode="active" if scan == "web.active" else "passive")}


def test_runner_web_path(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _webrunner(monkeypatch, tmp_path, posted, launched)
    asyncio.run(r.handle(_wmsg()))
    assert posted[0][0].endswith("/ack") and posted[0][1] == {}
    hdr = [b for p, b in posted if p == "stdin"][0]
    assert hdr["web"] == WEB and hdr["tools"]["zap"].endswith(".jar") and hdr["tools"]["jre"].endswith("/java")
    assert any(p.endswith("/findings") for p, _ in posted)
    done = [b for p, b in posted if p.endswith("/complete")][0]
    assert done["status"] == "done" and done["scope"]["visited"] == ["/a/{n}"] and done["scope"]["capped"] == []


@pytest.mark.parametrize("patch,why", [
    (("attack_allowed", False), "allow attack"),
    (("_mem_available", 1 * 2 ** 30), "2.5 GB of free memory"),
    (("_disk_free", 10 ** 9), "5 GB of free disk"),
])
def test_runner_web_refusals(monkeypatch, tmp_path, patch, why):
    posted, launched = [], []
    r = _webrunner(monkeypatch, tmp_path, posted, launched)
    name, value = patch
    monkeypatch.setattr(sandbox if name == "attack_allowed" else rn, name, lambda: value)
    asyncio.run(r.handle(_wmsg("web.active")))
    assert posted[0][0].endswith("/ack") and why in posted[0][1].get("refused", ""), posted[0]
    assert not launched


def test_runner_refuses_an_origin_on_another_host(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _webrunner(monkeypatch, tmp_path, posted, launched)
    asyncio.run(r.handle(_wmsg(web={"mode": "passive", "origin": "https://evil.example", "start": "https://evil.example/"})))
    assert "web address" in posted[0][1].get("refused", "") and not launched


def test_runner_one_web_scan_at_a_time(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _webrunner(monkeypatch, tmp_path, posted, launched, delay=0.3)

    async def both():
        await asyncio.gather(r.handle(_wmsg(rid=RID)), r.handle(_wmsg(rid=RID.replace("1", "9"))))
    asyncio.run(both())
    kinds = [k for k, _ in launched]
    assert kinds == ["start", "end", "start", "end"], launched


def test_validate_finding_and_scope_for_urls():
    f = rn.validate_finding({"scan_id": "web.passive", "rule_id": "zap:1", "severity": "low", "title": "t",
                             "description": "d", "location": {"kind": "url", "method": "get", "url": "/a",
                                                              "param": "q" * 300},
                             "evidence": "", "references": {"cwe": [], "cve": [], "urls": []}, "tool": "zap",
                             "tool_version": "v"})
    assert f["location"] == {"kind": "url", "method": "GET", "url": "/a", "param": "q" * 128}
    sc = rn._clean_scope({"mode": "tool", "history": False, "reachable": True, "visited": ["/a", 5], "capped": ["zap:1"]})
    assert sc["visited"] == ["/a"] and sc["capped"] == ["zap:1"]
    assert rn._clean_scope({"mode": "tool", "history": False, "visited": ["/x"] * 5001})["visited"] is None


def test_basic_tls_has_an_overall_deadline():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)                   # accepts (kernel backlog) and never answers: every handshake waits
    t0 = time.monotonic()
    with pytest.raises(ts.ScanFailed):
        ts.tls_basic("127.0.0.1", "qa.example.com", srv.getsockname()[1], version="orchestratia", timeout=10,
                     deadline_s=2)
    assert time.monotonic() - t0 < 4
    srv.close()


# ── hub plan 2C-2b: the site file and the cloud-metadata rule ──────────────────
def test_active_plan_metadata_rule_follows_the_ip_proof():
    jobs, _ = _jobs(ws.build_plan("active", "https://qa.example.com", "https://qa.example.com/", "/w", ip_proved=False))
    assert jobs["activeScan"]["policyDefinition"] == {"rules": [{"id": 90034, "threshold": "off"}]}
    assert "policyDefinition" not in jobs["activeScan"]["parameters"]
    jobs, _ = _jobs(ws.build_plan("active", "https://qa.example.com", "https://qa.example.com/", "/w", ip_proved=True))
    assert "policyDefinition" not in jobs["activeScan"]
    jobs, _ = _jobs(ws.build_plan("passive", "https://qa.example.com", "https://qa.example.com/", "/w", ip_proved=False))
    assert "activeScan" not in jobs


TOKEN = "t" * 43
SITE = {"path": f"/.well-known/orchestratia-verify/{TOKEN}", "body": f"{TOKEN}.{'b' * 43}"}


def _active(**web):
    return _whdr("web.active", web={**WEB, "mode": "active", **web})


def _zap_recorder(zap):
    def run(argv, deadline, env, log_path, grace=10):
        zap.append(json.loads(open(argv[argv.index("-autorun") + 1]).read()))
        return _fake_zap(report_text=_report_for_origin())(argv, deadline, env, log_path)
    return run


def test_web_main_rechecks_the_site_file_at_the_attack_origin(web_env, monkeypatch, capsys):
    zap, seen = [], []
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", _zap_recorder(zap))
    monkeypatch.setattr(shim, "verify_target", lambda t, v, **k: (seen.append((t, v, k)),
                                                                 shim._result(False, "token_mismatch", 200, "https"))[1])
    with pytest.raises(shim.Done):
        shim.web_main(_active(ip_proved=False, site_file=SITE), catalog.get("web.active"))
    _, end = _end_line(capsys)
    assert end["status"] == "failed" and shim.SITE_FILE_GONE in end["error"] and not zap
    t, v, k = seen[0]
    assert t == {"address": "93.184.215.14", "host": "qa.example.com", "port": 443} and v == SITE
    assert k["schemes"] == ("https",) and k["check_cert"] is False                  # R1: exactly where ZAP goes
    assert k["address_ok"]("93.184.215.14") and not k["address_ok"]("93.184.215.15")
    monkeypatch.setattr(shim, "verify_target", lambda t, v, **k: shim._result(True, "token_ok", 200, "https"))
    shim.ended = False
    with pytest.raises(shim.Done):
        shim.web_main(_active(ip_proved=False, site_file=SITE), catalog.get("web.active"))
    assert _end_line(capsys)[1]["status"] == "done"
    active = [j for j in zap[0]["jobs"] if j["type"] == "activeScan"][0]
    assert active["policyDefinition"]["rules"] == [{"id": 90034, "threshold": "off"}]


def test_web_main_rechecks_on_a_non_default_port(web_env, monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", _zap_recorder([]))
    monkeypatch.setattr(shim, "verify_target", lambda t, v, **k: seen.append((t, k)) or shim._result(True, "token_ok"))
    web = {"mode": "active", "origin": "http://qa.example.com:8080", "start": "http://qa.example.com:8080/"}
    with pytest.raises(shim.Done):
        shim.web_main(_whdr("web.active", web={**web, "ip_proved": False, "site_file": SITE}), catalog.get("web.active"))
    capsys.readouterr()
    assert seen[0][0]["port"] == 8080 and seen[0][1]["schemes"] == ("http",)


def test_web_main_attack_proof_rules(web_env, monkeypatch, capsys):
    zap, called = [], []
    monkeypatch.setattr(shim.target_scans, "run_to_deadline", _zap_recorder(zap))
    monkeypatch.setattr(shim, "verify_target", lambda *a, **k: called.append(a) or shim._result(True, "token_ok"))
    with pytest.raises(shim.Done):
        shim.web_main(_active(ip_proved=False), catalog.get("web.active"))
    _, end = _end_line(capsys)
    assert end["status"] == "failed" and "no proof" in end["error"] and not zap
    for web in ({"ip_proved": True}, {}):          # IP-proved, or an old hub that never says (plan Ruling 5)
        shim.ended = False
        with pytest.raises(shim.Done):
            shim.web_main(_active(**web), catalog.get("web.active"))
        assert _end_line(capsys)[1]["status"] == "done"
        assert "policyDefinition" not in [j for j in zap[-1]["jobs"] if j["type"] == "activeScan"][0]
    assert not called                              # no re-check without a site file


def test_runner_refuses_a_malformed_site_file(monkeypatch, tmp_path):
    for web, ok_ in (({"ip_proved": False, "site_file": {"path": "/etc/passwd", "body": "x"}}, False),
                     ({"ip_proved": "no", "site_file": SITE}, False),
                     ({"ip_proved": False, "site_file": SITE}, True)):
        posted, launched = [], []
        r = _webrunner(monkeypatch, tmp_path, posted, launched)
        asyncio.run(r.handle(_wmsg("web.active", web={**WEB, "mode": "active", **web})))
        refused = posted[0][1].get("refused", "")
        assert (refused == "") is ok_, (web, refused)
        if not ok_:
            assert "this runner refuses" in refused and not launched
