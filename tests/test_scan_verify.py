"""Pinned-egress sandbox and the target ownership check (hub plan 2B, Task 6, revision 2)."""
import asyncio
import http.server
import io
import json
import socket
import threading

import pytest

from orchestratia_agent.scanning import catalog, launch, sandbox, shim

RID = "0" * 8 + "-0000-0000-0000-" + "0" * 12
TOK = "T" * 43
BODY = TOK + "." + "b" * 43
PATH = f"/.well-known/orchestratia-verify/{TOK}"


def props(cmd):
    return [cmd[i + 1] for i, a in enumerate(cmd) if a == "-p"]


def test_network_spec_pins_one_address():
    p = props(sandbox.argv(RID, catalog.get("target.verify"), allow="93.184.215.14"))
    assert "IPAddressDeny=any" in p and "IPAddressAllow=93.184.215.14" in p
    assert sum(x.startswith("IPAddressAllow=") for x in p) == 1
    assert "PrivateNetwork=yes" not in p
    assert "RestrictAddressFamilies=AF_INET AF_INET6" in p            # no AF_UNIX (revision 2, M3)
    assert not any("AF_UNIX" in x for x in p)
    assert "TemporaryFileSystem=/run:ro" in p and "SocketBindDeny=any" in p


def test_code_scan_keeps_no_network():
    p = props(sandbox.argv(RID, catalog.get("code.secrets")))
    assert "PrivateNetwork=yes" in p and "RestrictAddressFamilies=AF_UNIX" in p
    assert "TemporaryFileSystem=/run:ro" in p
    assert not any(x.startswith("IPAddress") for x in p)


def test_allow_mismatch_raises():
    with pytest.raises(ValueError):
        sandbox.argv(RID, catalog.get("target.verify"))
    with pytest.raises(ValueError):
        sandbox.argv(RID, catalog.get("code.secrets"), allow="93.184.215.14")


def test_launch_argv_passes_the_address(monkeypatch):
    monkeypatch.setattr(sandbox, "as_root", lambda: False)
    assert sandbox.launch_argv(RID, catalog.get("target.verify"), allow="93.184.215.14")[-3:] == [
        RID, "target.verify", "93.184.215.14"]


def _launcher(monkeypatch, slices=""):
    monkeypatch.setattr(launch, "_safe_tree", lambda paths: None)
    monkeypatch.setattr(launch, "_parent_slice_allow", lambda: slices)
    called = []
    return called, lambda path, argv: called.append(argv)


def test_launcher_refuses_bad_addresses(monkeypatch):
    called, ex = _launcher(monkeypatch)
    for args in (["run", RID, "target.verify", "169.254.169.254"], ["run", RID, "target.verify"],
                 ["run", RID, "code.secrets", "93.184.215.14"], ["run", RID, "target.verify", "10.0.0.5"],
                 ["run", RID, "target.verify", "127.0.0.1"], ["run", RID, "target.verify", "::ffff:8.8.8.8"]):
        assert launch.main(args, execvp=ex, euid=lambda: 0) == launch.EX_USAGE, args
    assert called == []
    assert launch.main(["run", RID, "target.verify", "93.184.215.14"], execvp=ex, euid=lambda: 0) == 0
    assert "IPAddressAllow=93.184.215.14" in props(called[0])


def test_launcher_refuses_its_own_address(monkeypatch):
    import sys
    called, ex = _launcher(monkeypatch)
    launch.main(["run", RID, "target.verify"], execvp=ex, euid=lambda: 0)     # loads the launcher's own copy
    monkeypatch.setattr(sys.modules["netpolicy"], "is_local", lambda a: True)
    assert launch.main(["run", RID, "target.verify", "93.184.215.14"], execvp=ex, euid=lambda: 0) == launch.EX_USAGE
    assert called == []


def test_launcher_refuses_widened_parent_slice(monkeypatch):
    called, ex = _launcher(monkeypatch, slices="10.0.0.0/8")
    assert launch.main(["run", RID, "target.verify", "93.184.215.14"], execvp=ex, euid=lambda: 0) == launch.EX_UNSAFE
    assert called == []


def test_self_test_fails_closed(monkeypatch):
    class S:
        def __init__(self, *a):
            pass

        def sendto(self, *a):
            return 1                          # a kernel without cgroup IP filtering: the probe goes out

        def close(self):
            pass
    monkeypatch.setattr(shim.socket, "socket", S)
    out = shim.verify_target({"address": "93.184.215.14", "host": "qa.example.com", "port": None},
                             {"path": PATH, "body": BODY})
    assert out == {"ok": False, "status": None, "scheme": None, "reason": "pinning_not_enforced"}


def test_self_test_passes_on_eperm(monkeypatch):
    class S:
        def __init__(self, *a):
            pass

        def sendto(self, *a):
            raise PermissionError(1, "Operation not permitted")

        def close(self):
            pass
    monkeypatch.setattr(shim.socket, "socket", S)
    assert shim._pinning_enforced(socket.AF_INET) and shim._pinning_enforced(socket.AF_INET6)


class _H(http.server.BaseHTTPRequestHandler):
    mode = "ok"
    seen = []

    def do_GET(self):
        _H.seen.append((self.headers["Host"], self.path))
        if _H.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://evil.example/")
            self.end_headers()
            return
        body = {"ok": BODY.encode(), "wrong": b"nope", "big": b"x" * 5000}[_H.mode]
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def server(monkeypatch):
    monkeypatch.setattr(shim, "_pinning_enforced", lambda family: True)
    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _H.seen.clear()
    yield srv
    srv.shutdown()


@pytest.mark.parametrize("mode,reason,ok", [("ok", "token_ok", True), ("wrong", "token_mismatch", False),
                                            ("redirect", "redirect", False), ("big", "too_large", False)])
def test_fetch(server, mode, reason, ok):
    _H.mode = mode
    out = shim.verify_target({"address": "127.0.0.1", "host": "qa.example.com", "port": server.server_port},
                             {"path": PATH, "body": BODY}, schemes=("http",), address_ok=lambda a: True)
    assert out["reason"] == reason and out["ok"] is ok and out["scheme"] == "http"
    assert _H.seen[-1] == (f"qa.example.com:{server.server_port}", PATH)


def test_fetch_refuses_bad_inputs(server):
    for target, verify in (({"address": "10.0.0.5", "host": "qa.example.com", "port": None}, {"path": PATH, "body": BODY}),
                           ({"address": "93.184.215.14", "host": "qa.example.com", "port": None}, {"path": "/admin", "body": BODY}),
                           ({"address": "93.184.215.14", "host": "a\r\nb", "port": None}, {"path": PATH, "body": BODY})):
        out = shim.verify_target(target, verify)
        assert out["reason"] == "refused_address" and out["ok"] is False
    assert _H.seen == []


def test_host_header_ipv6_literal():
    assert shim.host_header("2a00:1450::5", "2a00:1450::5", None, "https") == "[2a00:1450::5]"
    assert shim.host_header("qa.example.com", "93.184.215.14", 8443, "https") == "qa.example.com:8443"
    assert shim.host_header("qa.example.com", "93.184.215.14", 443, "https") == "qa.example.com"


def test_shim_main_verify(monkeypatch, capsys):
    monkeypatch.setattr(shim, "verify_target", lambda t, v, **k: {"ok": True, "status": 200, "scheme": "https",
                                                                   "reason": "token_ok"})
    hdr = {"scan_id": "target.verify", "target": {"address": "93.184.215.14", "host": "qa.example.com", "port": None},
           "verify": {"path": PATH, "body": BODY}, "known": []}
    monkeypatch.setattr(shim.sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(hdr).encode() + b"\n")))
    shim.ended = False
    with pytest.raises(SystemExit):
        shim.safe_main()
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert lines[0]["type"] == "meta" and lines[0]["verify"]["reason"] == "token_ok"
    assert lines[-1] == {"type": "end", "status": "done", "error": None}


class _Stdin:
    def __init__(self):
        self.data = b""

    def write(self, b):
        self.data += b

    async def drain(self):
        return None

    def close(self):
        pass


def test_runner_network_path(monkeypatch, tmp_path):
    """The runner skips the session/working-directory gates for a network scan, launches with the address
    and passes the verify result to /complete (revision 2, M8)."""
    from orchestratia_agent.scanning import runner as rn

    posted = []

    class Hub:
        async def post(self, path, body):
            posted.append((path, body))
            return 200

    class Proc:
        def __init__(self):
            out = (json.dumps({"type": "meta", "tool_version": "orchestratia",
                               "verify": {"ok": True, "status": 200, "scheme": "https", "reason": "token_ok"}}) + "\n"
                   + json.dumps({"type": "end", "status": "done", "error": None}) + "\n").encode()
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(out)
            self.stdout.feed_eof()
            self.stdin = _Stdin()
            self.returncode = 0

        async def wait(self):
            return 0

    launched = []

    async def fake_launch(argv):
        launched.append(argv)
        return Proc()

    (tmp_path / "shim.py").write_text("")
    monkeypatch.setattr(rn.pack, "integrity_problem", lambda *a, **k: None)
    monkeypatch.setattr(rn.netpolicy, "is_local", lambda a: False)
    rn._SWEEP_DONE.set()
    r = rn.ScanRunner(Hub(), tc=None, launch=fake_launch, support=lambda: (True, "ok"), stop=lambda rid: asyncio.sleep(0, True),
                  sessions=lambda sid: None, runner_dir=str(tmp_path))
    msg = {"type": "scan_run", "run_id": RID, "scan_id": "target.verify", "session_id": None,
           "target": {"address": "93.184.215.14", "host": "qa.example.com", "port": None},
           "verify": {"path": PATH, "body": BODY}, "params": {}}
    asyncio.run(r.handle(msg))
    assert launched and (launched[0][-1] == "93.184.215.14" or "IPAddressAllow=93.184.215.14" in " ".join(launched[0])), launched
    done = [b for p, b in posted if p.endswith("/complete")]
    assert done and done[0]["status"] == "done" and done[0]["verify"]["reason"] == "token_ok", posted


def test_runner_refuses_a_bad_address_from_the_hub(monkeypatch, tmp_path):
    from orchestratia_agent.scanning import runner as rn
    posted = []

    class Hub:
        async def post(self, path, body):
            posted.append((path, body))
            return 200

    async def fake_launch(argv):
        raise AssertionError("must not launch")

    (tmp_path / "shim.py").write_text("")
    rn._SWEEP_DONE.set()
    r = rn.ScanRunner(Hub(), tc=None, launch=fake_launch, support=lambda: (True, "ok"), stop=lambda rid: asyncio.sleep(0, True),
                  sessions=lambda sid: None, runner_dir=str(tmp_path))
    msg = {"type": "scan_run", "run_id": RID, "scan_id": "target.verify",
           "target": {"address": "10.0.0.1", "host": "10.0.0.1", "port": None},
           "verify": {"path": "/admin/reboot", "body": BODY}, "params": {}}
    asyncio.run(r.handle(msg))
    done = [b for p, b in posted if p.endswith("/complete")]
    assert done and done[0]["status"] == "failed" and done[0].get("verify", {}).get("reason") == "refused_address", posted


def test_root_daemon_runs_the_same_network_checks(monkeypatch):
    """Final review I2: a daemon running as root builds the unit itself (no sudo launcher), so the address,
    own-address and parent-slice checks must run there too."""
    monkeypatch.setattr(sandbox, "as_root", lambda: True)
    spec = catalog.get("target.verify")
    monkeypatch.setattr(sandbox, "parent_slice_allow", lambda: "10.0.0.0/8")
    with pytest.raises(sandbox.Refused):
        sandbox.launch_argv(RID, spec, allow="93.184.215.14")
    monkeypatch.setattr(sandbox, "parent_slice_allow", lambda: "")
    with pytest.raises(sandbox.Refused):
        sandbox.launch_argv(RID, spec, allow="10.0.0.5")
    from orchestratia_agent.scanning import netpolicy
    monkeypatch.setattr(netpolicy, "is_local", lambda a: True)
    with pytest.raises(sandbox.Refused):
        sandbox.launch_argv(RID, spec, allow="93.184.215.14")
    monkeypatch.setattr(netpolicy, "is_local", lambda a: False)
    assert "IPAddressAllow=93.184.215.14" in props(sandbox.launch_argv(RID, spec, allow="93.184.215.14"))


# ── the site file at the attack origin (hub plan 2C-2b, R1) ───────────────────
def _tls_body_server(tmp_path, body):
    import ssl
    import subprocess
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
                    "-days", "1", "-subj", "/CN=self.signed"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)

    def loop():
        for _ in range(4):
            try:
                c, _ = srv.accept()
                s = ctx.wrap_socket(c, server_side=True)
                s.recv(4096)
                s.sendall(resp)
                s.close()
            except OSError:
                pass
    threading.Thread(target=loop, daemon=True).start()
    return srv


def test_fetch_at_the_attack_origin_ignores_the_certificate(tmp_path, monkeypatch):
    monkeypatch.setattr(shim, "_pinning_enforced", lambda family: True)
    srv = _tls_body_server(tmp_path, BODY.encode())
    target = {"address": "127.0.0.1", "host": "qa.example.com", "port": srv.getsockname()[1]}
    out = shim.verify_target(target, {"path": PATH, "body": BODY}, schemes=("https",), check_cert=False,
                             address_ok=lambda a: True)
    assert out["reason"] == "token_ok" and out["scheme"] == "https", out
    out = shim.verify_target(target, {"path": PATH, "body": BODY}, schemes=("https",), address_ok=lambda a: True)
    assert out["reason"] == "tls_error", out          # the default still checks it, and one scheme means no fallback
    srv.close()


def test_verify_main_follows_the_hub_scheme(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(shim, "verify_target", lambda t, v, **k: calls.append(k) or {
        "ok": True, "status": 200, "scheme": "http", "reason": "token_ok"})
    base = {"scan_id": "target.verify", "target": {"address": "93.184.215.14", "host": "qa.example.com", "port": 80},
            "known": []}
    for verify, want in (({"path": PATH, "body": BODY, "scheme": "http", "check_cert": False},
                          {"schemes": ("http",), "check_cert": False}),
                         ({"path": PATH, "body": BODY}, {})):
        shim.ended = False
        with pytest.raises(shim.Done):
            shim.verify_main(shim.clean_header({**base, "verify": verify}))
        assert calls[-1] == want, calls
    capsys.readouterr()


def _net_runner(monkeypatch, tmp_path, posted, procs):
    from orchestratia_agent.scanning import runner as rn

    class Hub:
        async def post(self, path, body):
            posted.append((path, body))
            return 200

    class Proc:
        def __init__(self):
            out = (json.dumps({"type": "meta", "tool_version": "orchestratia",
                               "verify": {"ok": True, "status": 200, "scheme": "http", "reason": "token_ok"}}) + "\n"
                   + json.dumps({"type": "end", "status": "done", "error": None}) + "\n").encode()
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(out)
            self.stdout.feed_eof()
            self.stdin = _Stdin()
            self.returncode = 0

        async def wait(self):
            return 0

    async def fake_launch(argv):
        procs.append(Proc())
        return procs[-1]

    (tmp_path / "shim.py").write_text("")
    monkeypatch.setattr(rn.pack, "integrity_problem", lambda *a, **k: None)
    monkeypatch.setattr(rn.netpolicy, "is_local", lambda a: False)
    rn._SWEEP_DONE.set()
    return rn.ScanRunner(Hub(), tc=None, launch=fake_launch, support=lambda: (True, "ok"),
                         stop=lambda rid: asyncio.sleep(0, True), sessions=lambda sid: None, runner_dir=str(tmp_path))


def test_runner_forwards_the_site_file_scheme(monkeypatch, tmp_path):
    for verify, ok_ in (({"path": PATH, "body": BODY, "scheme": "http", "check_cert": False}, True),
                        ({"path": PATH, "body": BODY, "scheme": "ftp", "check_cert": False}, False),
                        ({"path": PATH, "body": BODY, "scheme": "https", "check_cert": "no"}, False)):
        posted, procs = [], []
        r = _net_runner(monkeypatch, tmp_path, posted, procs)
        asyncio.run(r.handle({"type": "scan_run", "run_id": RID, "scan_id": "target.verify", "session_id": None,
                              "target": {"address": "93.184.215.14", "host": "qa.example.com", "port": 80},
                              "verify": verify, "params": {}}))
        if ok_:
            hdr = json.loads(procs[0].stdin.data.split(b"\n")[0])
            assert hdr["verify"] == verify and hdr["target"]["port"] == 80, hdr
        else:
            done = [b for p, b in posted if p.endswith("/complete")]
            assert not procs and done[0]["verify"]["reason"] == "refused_address", posted
