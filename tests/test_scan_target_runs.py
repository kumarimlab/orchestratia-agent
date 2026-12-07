"""Running and parsing target scans (hub plan 2C-1 Task 6): times, limits, private names, the pinning
self-test, naabu and testssl argv and parsing, partial results, and the basic TLS check (always with SNI)."""
import asyncio
import json
import os
import socket
import ssl
import subprocess
import threading
import time

import pytest

from orchestratia_agent.scanning import catalog, netpolicy, sandbox, shim, target_scans as ts
from orchestratia_agent.scanning import runner as rn

RID = "0" * 8 + "-0000-0000-0000-" + "0" * 12


# ── times and limits ────────────────────────────────────────────────────────────
def test_times():
    now = time.time()
    assert rn.times_problem({"dispatched_at": now - 30}, now) is None
    assert "start it again" in rn.times_problem({"dispatched_at": now - 1000}, now)
    assert "clock" in rn.times_problem({"dispatched_at": now + 600}, now)
    assert rn.times_problem({"dispatched_at": now + 120}, now) is None          # ±5 min skew is fine
    assert rn.times_problem({}, now) is not None


def test_rate_is_clamped_in_the_shim_argv():
    argv = ts.naabu_argv("/opt/naabu", "93.184.215.14", {"rate": 99999, "ports": "top1000"})
    assert argv[argv.index("-rate") + 1] == "300"
    argv = ts.naabu_argv("/opt/naabu", "93.184.215.14", {"rate": 75, "ports": "all"})
    assert argv[argv.index("-rate") + 1] == "75" and argv[argv.index("-p") + 1] == "1-65535"
    assert "-scan-type" in argv and argv[argv.index("-scan-type") + 1] == "c" and "-duc" in argv
    assert argv[argv.index("-host") + 1] == "93.184.215.14"
    assert not any(a.startswith("-") and a not in ts.NAABU_FLAGS for a in argv[1:] if a.startswith("-")), argv
    assert all(not a.startswith("-") or a in ts.NAABU_FLAGS for a in argv[1:])


def test_common_ports_are_ours_and_reported_exactly():
    ranges = ts.parse_ranges(ts.COMMON_PORTS)
    assert (1, 1024) in ranges and any(lo == 6379 for lo, _ in ranges) and any(lo == 27017 for lo, _ in ranges)
    assert ts.scanned_ports({"ports": "top1000"}) == ts.COMMON_PORTS
    assert ts.scanned_ports({"ports": "all"}) == "1-65535"
    assert ts.scanned_ports({"ports": "bogus"}) == ts.COMMON_PORTS


def test_ipv6_argv():
    a = ts.naabu_argv("/opt/naabu", "2a00:1450:4001:80b::200e", {"rate": 300, "ports": "top1000"})
    assert "-iv" in a and a[a.index("-iv") + 1] == "6"
    t = ts.testssl_argv("/opt/testssl/testssl.sh", "2a00:1450:4001:80b::200e", "2a00:1450:4001:80b::200e", 443, "/w/out.json")
    assert "-6" in t and t[-1] == "[2a00:1450:4001:80b::200e]:443"
    t = ts.testssl_argv("/opt/testssl/testssl.sh", "93.184.215.14", "qa.example.com", None, "/w/out.json")
    assert t[t.index("--ip") + 1] == "93.184.215.14" and t[-1] == "qa.example.com:443"
    for flag in ("--connect-timeout", "--openssl-timeout", "--nodns", "--quiet"):
        assert flag in t
    assert "--fast" not in t and "--parallel" not in t and "--openssl" in t
    assert t[t.index("--openssl") + 1] == ts.SYSTEM_OPENSSL


# ── private names ──────────────────────────────────────────────────────────────
def _ai(*addrs):
    return lambda host, port, **k: [(socket.AF_INET6 if ":" in a else socket.AF_INET, 1, 6, "", (a, 0)) for a in addrs]


@pytest.mark.parametrize("answers,ok", [(("10.0.4.17",), True), (("10.0.4.17", "10.0.4.18"), True),
                                        (("100.64.1.2",), True), (("fd12::1",), True),
                                        (("10.0.4.17", "8.8.8.8"), False), (("127.0.0.1",), False),
                                        (("169.254.169.254",), False), (("8.8.8.8",), False), ((), False)])
def test_resolve_private(answers, ok):
    addr, why = netpolicy.resolve_private("db.internal", resolver=_ai(*answers))
    assert (addr == answers[0]) if ok else (addr is None and why), (addr, why)


def test_resolve_private_refuses_bad_names():
    assert netpolicy.resolve_private("bad name", resolver=_ai("10.0.0.1"))[0] is None
    assert netpolicy.resolve_private("10.0.0.1", resolver=_ai("10.0.0.1"))[0] is None


def test_is_private_hub_matches_the_hub():
    for a, want in (("10.1.2.3", True), ("100.64.0.1", True), ("fd00::1", True), ("192.0.2.1", False),
                    ("198.18.0.1", False), ("2001:db8::1", False), ("8.8.8.8", False)):
        assert netpolicy.is_private_hub(a) is want, a


# ── allow-private: the runner box decides ─────────────────────────────────────
def test_network_refusal_needs_allow_private_for_private_addresses(monkeypatch, tmp_path):
    monkeypatch.setattr(sandbox, "parent_slice_allow", lambda: "")
    monkeypatch.setattr(netpolicy, "is_local", lambda a: False)
    monkeypatch.setattr(sandbox, "ALLOW_PRIVATE_PATH", str(tmp_path / "allow_private"))
    spec = catalog.get("net.ports")
    assert "private" in (sandbox.network_refusal(spec, "10.0.4.17") or "")
    assert sandbox.network_refusal(spec, "93.184.215.14") is None
    (tmp_path / "allow_private").write_text("1\n")
    assert sandbox.network_refusal(spec, "10.0.4.17") is None
    assert sandbox.network_refusal(spec, "169.254.169.254") is not None
    assert sandbox.network_refusal(catalog.get("target.verify"), "10.0.4.17") is not None   # verify: global only


@pytest.mark.skipif(not (os.path.exists(sandbox.SYSTEMCTL) and os.path.isdir("/run/systemd/system")),
                    reason="needs a systemd-booted machine")
def test_parent_slice_allow_reads_the_root_slice_for_real():
    # `-.slice` must reach systemctl as a unit, not an option: on prod every launch refused with "unknown"
    assert sandbox.parent_slice_allow() != "unknown"


def test_launcher_refusal_names_a_widened_parent_slice(monkeypatch):
    monkeypatch.setattr(sandbox, "parent_slice_allow", lambda: "unknown")
    why = asyncio.run(rn.ScanRunner._launcher_failure(77, network=True))
    assert "parent slice" in why and "unknown" in why
    assert asyncio.run(rn.ScanRunner._launcher_failure(77)) == rn.LAUNCHER_UNSAFE
    monkeypatch.setattr(sandbox, "parent_slice_allow", lambda: "")
    assert asyncio.run(rn.ScanRunner._launcher_failure(77, network=True)) == rn.LAUNCHER_UNSAFE


# ── naabu output ───────────────────────────────────────────────────────────────
def test_port_findings():
    lines = [json.dumps({"ip": "93.184.215.14", "port": p, "protocol": "tcp"}) for p in (22, 443, 6379)] + ["garbage", "{}"]
    ports = sorted({p for p in (ts.parse_naabu_line(x, "93.184.215.14") for x in lines) if p})
    assert ports == [22, 443, 6379]
    assert ts.parse_naabu_line(json.dumps({"ip": "1.2.3.4", "port": 80}), "93.184.215.14") is None   # not our address
    f = ts.port_findings(ports, public=True, version="2.7.0")
    rules = {(x["rule_id"], x["location"]["port"], x["severity"]) for x in f}
    assert ("naabu:open-port", 22, "info") in rules and ("naabu:exposed-service", 6379, "high") in rules
    assert not any(r == "naabu:exposed-service" and p == 22 for r, p, _ in rules)
    assert all(x["location"] == {"kind": "host", "port": x["location"]["port"], "protocol": "tcp"} for x in f)
    private = ts.port_findings(ports, public=False, version="2.7.0")
    assert not any(x["rule_id"] == "naabu:exposed-service" for x in private)
    for x in f:
        assert rn.validate_finding(x) is not None


# ── testssl output ─────────────────────────────────────────────────────────────
TESTSSL = [{"id": "SSLv3", "ip": "x/93.184.215.14", "port": "443", "severity": "HIGH", "finding": "offered", "cve": "CVE-2014-3566", "cwe": "CWE-310"},
           {"id": "TLS1_2", "ip": "x", "port": "443", "severity": "OK", "finding": "offered"},
           {"id": "cert_expirationStatus", "ip": "x", "port": "443", "severity": "CRITICAL", "finding": "expired"},
           {"id": "BEAST", "ip": "x", "port": "443", "severity": "LOW", "finding": "VULNERABLE", "cve": "CVE-2011-3389"},
           {"id": "scanTime", "ip": "x", "port": "443", "severity": "INFO", "finding": "12"}]


def test_testssl_parse_complete_and_truncated():
    text = json.dumps(TESTSSL)
    f = ts.parse_testssl(text, 443, "3.2.5")
    assert {x["rule_id"]: x["severity"] for x in f} == {"testssl:SSLv3": "high", "testssl:cert_expirationStatus": "critical",
                                                         "testssl:BEAST": "low"}
    assert next(x for x in f if x["rule_id"] == "testssl:SSLv3")["references"]["cve"] == ["CVE-2014-3566"]
    cut = text[:text.index('"BEAST"') - 3]                          # an array testssl never closed
    assert {x["rule_id"] for x in ts.parse_testssl(cut, 443, "3.2.5")} == {"testssl:SSLv3", "testssl:cert_expirationStatus"}
    assert ts.parse_testssl("", 443, "3.2.5") == []
    for x in f:
        assert rn.validate_finding(x) is not None


def test_tool_errors_never_reach_the_hub_raw():
    assert ts.exit_sentence("naabu", 1) == ts.exit_sentence("naabu", 2)
    assert "testssl" not in ts.exit_sentence("testssl", 245).lower() or "TLS" in ts.exit_sentence("testssl", 245)


# ── the shim: self-test, deadline ──────────────────────────────────────────────
def test_network_scans_require_the_pinning_self_test(monkeypatch, capsys):
    monkeypatch.setattr(shim, "_pinning_enforced", lambda family: False)
    hdr = {"scan_id": "net.ports", "target": {"address": "93.184.215.14", "host": "93.184.215.14", "port": None},
           "limits": {"rate": 300, "ports": "top1000"}, "scan": {"tls_mode": "full", "public": True},
           "tools": {"naabu": "/nonexistent"}, "known": []}
    shim.ended = False
    with pytest.raises(shim.Done):
        shim.target_main(hdr, catalog.get("net.ports"))
    out = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert out[-1]["status"] == "failed" and "pinning" in out[-1]["error"]


def test_stream_with_deadline_marks_partial(tmp_path):
    script = tmp_path / "slow.sh"
    script.write_text('#!/bin/sh\necho \'{"ip":"93.184.215.14","port":22}\'\nsleep 30\necho \'{"ip":"93.184.215.14","port":80}\'\n')
    script.chmod(0o755)
    lines, timed_out, rc = ts.stream_with_deadline([str(script)], time.monotonic() + 1.5, env={})
    assert timed_out and any('"port":22' in x for x in lines) and not any('"port":80' in x for x in lines)


def test_stream_returns_the_exit_code(tmp_path):
    script = tmp_path / "bad.sh"
    script.write_text("#!/bin/sh\nexit 3\n")
    script.chmod(0o755)
    lines, timed_out, rc = ts.stream_with_deadline([str(script)], time.monotonic() + 5, env={})
    assert rc == 3 and not timed_out


# ── C1: a failed scanner is never a clean "done" ───────────────────────────────
def _hdr(scan, mode="full"):
    return {"scan_id": scan, "target": {"address": "93.184.215.14", "host": "93.184.215.14", "port": None},
            "limits": {"rate": 300, "ports": "top1000"}, "scan": {"tls_mode": mode, "public": True},
            "tools": {"naabu": "/bin/true", "testssl": "/bin/true"}, "known": []}


def _end(capsys):
    return [json.loads(x) for x in capsys.readouterr().out.splitlines()][-1]


def test_naabu_crash_fails_the_run(monkeypatch, capsys):
    monkeypatch.setattr(shim, "_pinning_enforced", lambda family: True)
    # the shim imports its own copy of target_scans (installed layout): patch that one
    monkeypatch.setattr(shim.target_scans, "stream_with_deadline", lambda argv, deadline, env, grace=10: ([], False, 1))
    monkeypatch.setattr(shim.target_scans, "reachable_by_refusal", lambda a, **k: True)   # a live host RSTs port 1
    shim.ended = False
    with pytest.raises(shim.Done):
        shim.target_main(_hdr("net.ports"), catalog.get("net.ports"))
    end = _end(capsys)
    assert end["status"] == "failed" and end["error"] == ts.exit_sentence("naabu", 1)


def test_testssl_fatal_fails_the_run(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(shim, "_pinning_enforced", lambda family: True)
    fatal = [{"id": "scanProblem", "ip": "x", "port": "443", "severity": "FATAL", "finding": "Can't connect"}]

    def fake(argv, deadline, env, grace=10):
        with open(argv[argv.index("--jsonfile") + 1], "w") as fh:
            json.dump(fatal, fh)
        return [], False, 0
    monkeypatch.setattr(shim.target_scans, "stream_with_deadline", fake)
    shim.ended = False
    with pytest.raises(shim.Done):
        shim.target_main(_hdr("web.tls"), catalog.get("web.tls"))
    assert _end(capsys)["status"] == "failed"


def test_testssl_reachable_needs_a_handshake():
    assert ts.testssl_state(json.dumps([{"id": "scanProblem", "severity": "FATAL"}]), 0)[0] == "failed"
    assert ts.testssl_state(json.dumps([{"id": "service", "severity": "INFO", "finding": "HTTP"}]), 0) == ("ok", True)
    assert ts.testssl_state("", 0)[0] == "failed"
    assert ts.testssl_state(json.dumps([{"id": "service", "severity": "INFO"}]), 245)[0] == "failed"


# ── basic TLS: every ClientHello carries the SNI (§6.5 recording test) ─────────
@pytest.fixture()
def tls_server(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
                    "-days", "1", "-subj", "/CN=qa.example.com"], check=True, capture_output=True)
    seen = []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    ctx.sni_callback = lambda sock, name, c: seen.append(name)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.settimeout(2)
                    try:
                        data = s.recv(4096)
                        if data.startswith(b"GET"):
                            s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    except OSError:
                        pass
            except (ssl.SSLError, OSError):
                seen.append("<handshake failed>")
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    yield srv.getsockname()[1], seen
    stop.set()
    srv.close()


def test_basic_tls_always_sends_sni_and_reports(tls_server):
    port, seen = tls_server
    f, reachable = ts.tls_basic("127.0.0.1", "qa.example.com", port, version="orchestratia", timeout=3)
    assert reachable is True
    hellos = [s for s in seen if s != "<handshake failed>"]
    assert hellos and all(s == "qa.example.com" for s in hellos), seen
    rules = {x["rule_id"] for x in f}
    assert "tlsbasic:untrusted-chain" in rules and "tlsbasic:no-hsts" in rules, rules
    for x in f:
        assert rn.validate_finding(x) is not None


def test_basic_tls_refused_is_a_failure_not_clean():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                                     # nothing listens: refused
    with pytest.raises(ts.ScanFailed):
        ts.tls_basic("127.0.0.1", "qa.example.com", port, version="orchestratia", timeout=2)


def test_basic_tls_not_tls_is_a_failure(tmp_path):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def loop():
        for _ in range(8):
            try:
                c, _ = srv.accept()
                c.sendall(b"SSH-2.0-OpenSSH_9\r\n")
                c.close()
            except OSError:
                return
    threading.Thread(target=loop, daemon=True).start()
    with pytest.raises(ts.ScanFailed):
        ts.tls_basic("127.0.0.1", "qa.example.com", srv.getsockname()[1], version="orchestratia", timeout=2)
    srv.close()


def test_basic_tls_old_only_server_reports_no_tls12(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
                    "-days", "1", "-subj", "/CN=qa.example.com"], check=True, capture_output=True)
    import warnings
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def loop():
        for _ in range(12):
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(c, server_side=True) as s:
                    s.settimeout(1)
                    try:
                        s.recv(10)
                    except OSError:
                        pass
            except (ssl.SSLError, OSError):
                pass
    threading.Thread(target=loop, daemon=True).start()
    f, reachable = ts.tls_basic("127.0.0.1", "qa.example.com", srv.getsockname()[1], version="orchestratia", timeout=3)
    rules = {x["rule_id"] for x in f}
    assert reachable and "tlsbasic:no-tls12" in rules and "tlsbasic:tls10" in rules, rules
    srv.close()


# ── the runner's target path: slot, ack (with a resolved address), findings, complete ─────────────────────
class _Stdin:
    def write(self, b):
        pass

    async def drain(self):
        return None

    def close(self):
        pass


def _proc(lines):
    class P:
        def __init__(self):
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(("\n".join(json.dumps(x) for x in lines) + "\n").encode())
            self.stdout.feed_eof()
            self.stdin, self.returncode = _Stdin(), 0

        async def wait(self):
            return 0
    return P()


def _runner(monkeypatch, tmp_path, lines, posted, launched):
    class Hub:
        async def post(self, path, body):
            posted.append((path, body))
            return 200

    async def fake_launch(argv):
        launched.append(argv)
        return _proc(lines)
    monkeypatch.setattr(netpolicy, "is_local", lambda a: False)
    monkeypatch.setattr(sandbox, "private_allowed", lambda: True)
    (tmp_path / "shim.py").write_text("")                    # an installed pack whose files pass the check
    monkeypatch.setattr(rn.pack, "tool_paths", lambda: {"naabu": "/opt/naabu", "testssl": "/opt/testssl/testssl.sh"})
    monkeypatch.setattr(rn.pack, "integrity_problem", lambda *a, **k: None)
    rn._SWEEP_DONE.set()
    return rn.ScanRunner(Hub(), tc=None, launch=fake_launch, support=lambda: (True, "ok"),
                         stop=lambda rid: asyncio.sleep(0, True), sessions=lambda sid: None, runner_dir=str(tmp_path))


SCAN_LINES = [{"type": "meta", "tool_version": "naabu 2.7.0", "scope": {"mode": "tool", "history": False,
                                                                       "reachable": True, "ports": "1-1024"}},
              {"type": "finding", "finding": ts.port_findings([22], True, "2.7.0")[0]},
              {"type": "end", "status": "done", "error": None}]


def test_runner_target_path_posts_findings_and_scope(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _runner(monkeypatch, tmp_path, SCAN_LINES, posted, launched)
    msg = {"type": "scan_run", "run_id": RID, "scan_id": "net.ports", "dispatched_at": time.time(),
           "target": {"address": "93.184.215.14", "host": "93.184.215.14", "port": None},
           "limits": {"rate": 300, "ports": "top1000"}, "scan": {"tls_mode": "full", "public": True}}
    asyncio.run(r.handle(msg))
    paths = [p for p, _ in posted]
    assert paths[0].endswith("/ack") and posted[0][1] == {}
    assert any(p.endswith("/findings") for p in paths), paths
    done = [b for p, b in posted if p.endswith("/complete")][0]
    assert done["status"] == "done" and done["scope"] == {"mode": "tool", "history": False, "reachable": True,
                                                          "ports": "1-1024"}, done
    assert launched and launched[0][-1] == "93.184.215.14" or "IPAddressAllow=93.184.215.14" in " ".join(launched[0])


def test_runner_private_name_sends_the_address_in_the_ack(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _runner(monkeypatch, tmp_path, SCAN_LINES, posted, launched)
    monkeypatch.setattr(netpolicy, "resolve_private", lambda host: ("10.0.4.17", None))
    msg = {"type": "scan_run", "run_id": RID, "scan_id": "web.tls", "dispatched_at": time.time(),
           "target": {"address": None, "host": "db.internal", "port": 443},
           "limits": {"rate": 300, "ports": "top1000"}, "scan": {"tls_mode": "full", "public": False}}
    asyncio.run(r.handle(msg))
    assert posted[0][0].endswith("/ack") and posted[0][1] == {"address": "10.0.4.17"}


def test_runner_refuses_a_stale_run_after_acking(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _runner(monkeypatch, tmp_path, SCAN_LINES, posted, launched)
    msg = {"type": "scan_run", "run_id": RID, "scan_id": "net.ports", "dispatched_at": time.time() - 3600,
           "target": {"address": "93.184.215.14", "host": "93.184.215.14", "port": None},
           "limits": {"rate": 300, "ports": "top1000"}, "scan": {"tls_mode": "full", "public": True}}
    asyncio.run(r.handle(msg))
    assert posted[0][0].endswith("/ack") and "again" in posted[0][1]["refused"] and not launched
    assert not any(p.endswith("/complete") for p, _ in posted)          # the hub failed it from the ack


def test_runner_refuses_private_without_the_opt_in(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _runner(monkeypatch, tmp_path, SCAN_LINES, posted, launched)
    monkeypatch.setattr(sandbox, "private_allowed", lambda: False)
    msg = {"type": "scan_run", "run_id": RID, "scan_id": "net.ports", "dispatched_at": time.time(),
           "target": {"address": "10.0.4.17", "host": "10.0.4.17", "port": None},
           "limits": {"rate": 300, "ports": "top1000"}, "scan": {"tls_mode": "full", "public": False}}
    asyncio.run(r.handle(msg))
    assert posted[0][0].endswith("/ack") and "allow-private" in posted[0][1]["refused"] and not launched


# ── I2/I3/I6: keepalives, refusal reasons, the pack check ─────────────────────
def test_long_target_scan_sends_keepalives(monkeypatch, tmp_path):
    posted, launched, sent = [], [], []

    class SlowProc:
        def __init__(self):
            self.stdout = asyncio.StreamReader()
            self.stdin, self.returncode = _Stdin(), 0

            async def feed():
                await asyncio.sleep(0.35)
                self.stdout.feed_data((json.dumps({"type": "end", "status": "done", "error": None}) + "\n").encode())
                self.stdout.feed_eof()
            asyncio.ensure_future(feed())

        async def wait(self):
            return 0
    r = _runner(monkeypatch, tmp_path, [], posted, launched)

    async def fake_launch(argv):
        return SlowProc()

    async def send(msg):
        sent.append(msg)
    r.launch, r.send, r.keepalive_s = fake_launch, send, 0.1
    msg = {"type": "scan_run", "run_id": RID, "scan_id": "net.ports", "dispatched_at": time.time(),
           "target": {"address": "93.184.215.14", "host": "93.184.215.14", "port": None},
           "limits": {"rate": 300, "ports": "top1000"}, "scan": {"tls_mode": "full", "public": True}}
    asyncio.run(r.handle(msg))
    assert sum(1 for m in sent if m.get("type") == "scan_progress") >= 3, sent


def test_refusal_reason_goes_in_the_ack(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _runner(monkeypatch, tmp_path, SCAN_LINES, posted, launched)
    monkeypatch.setattr(netpolicy, "resolve_private", lambda host: (None, "db.internal resolves to 8.8.8.8, which a private target can't use"))
    msg = {"type": "scan_run", "run_id": RID, "scan_id": "web.tls", "dispatched_at": time.time(),
           "target": {"address": None, "host": "db.internal", "port": 443},
           "limits": {"rate": 300, "ports": "top1000"}, "scan": {"tls_mode": "full", "public": False}}
    asyncio.run(r.handle(msg))
    assert posted[0][0].endswith("/ack") and "8.8.8.8" in posted[0][1].get("refused", ""), posted
    assert not launched


def test_target_scan_checks_the_pack(monkeypatch, tmp_path):
    posted, launched = [], []
    r = _runner(monkeypatch, tmp_path, SCAN_LINES, posted, launched)
    monkeypatch.setattr(rn.pack, "integrity_problem", lambda *a, **k: "/opt/orchestratia/scanners/naabu is writable by group or others")
    monkeypatch.setattr(rn.pack, "tool_paths", lambda: {"naabu": "/opt/naabu"})
    msg = {"type": "scan_run", "run_id": RID, "scan_id": "net.ports", "dispatched_at": time.time(),
           "target": {"address": "93.184.215.14", "host": "93.184.215.14", "port": None},
           "limits": {"rate": 300, "ports": "top1000"}, "scan": {"tls_mode": "full", "public": True}}
    asyncio.run(r.handle(msg))
    assert not launched and "root-owned" in posted[0][1].get("refused", "") + str([b for p, b in posted if p.endswith("/complete")]), posted


def test_full_tls_runs_testssl_with_the_wrapper_beside_the_shim(monkeypatch, capsys):
    monkeypatch.setattr(shim, "_pinning_enforced", lambda family: True)
    seen = {}

    def fake(argv, deadline, env, grace=10):
        seen["argv"] = argv
        return [], False, 0
    monkeypatch.setattr(shim.target_scans, "stream_with_deadline", fake)
    shim.ended = False
    with pytest.raises(shim.Done):
        shim.target_main(_hdr("web.tls"), catalog.get("web.tls"))
    capsys.readouterr()
    a = seen["argv"]
    assert a[a.index("--openssl") + 1] == os.path.join(os.path.dirname(shim.__file__), "openssl-nx")
