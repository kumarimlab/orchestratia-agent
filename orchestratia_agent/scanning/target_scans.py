"""Target scans inside the sandbox (hub plan 2C-1 Task 6): naabu (open ports, TCP connect only), testssl.sh (full
TLS check, on addresses proved to be the owner's) and a basic TLS check of our own (always with SNI, no probes;
on addresses proved only by DNS). Stdlib only; runs as the shim's helper. Tool text never reaches the hub raw:
findings are built here from parsed fields, errors are fixed sentences."""
import ipaddress
import json
import os
import select
import signal
import socket
import ssl
import subprocess
import time

RATE_CEILING = 300                 # new connections a second per run; no setting can exceed it
SYSTEM_OPENSSL = "/usr/bin/openssl"
# Our own "common ports" set (well-known service ports are facts, not anyone's list): 1–1024 plus the
# usual admin, database, queue and web ports. Passed to naabu explicitly and reported back exactly, so the
# hub can tell which ports a scan really probed (plan 2C-1 R2-H5).
COMMON_PORTS = ("1-1024,1080,1194,1433,1434,1521,1723,1883,2049,2375,2376,2379,2380,3000,3128,3306,3389,4369,"
                "5000,5432,5601,5672,5900,5984,6000,6379,6443,7001,7474,8000,8008,8009,8080,8081,8086,8088,8443,"
                "8888,9000,9042,9090,9092,9200,9300,9418,10250,11211,15672,27017,28017,50000")
ALL_PORTS = "1-65535"
EXPOSED = {23: "Telnet", 445: "SMB", 1433: "SQL Server", 2375: "Docker API (no TLS)", 3306: "MySQL",
           3389: "Remote Desktop", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
           11211: "Memcached", 27017: "MongoDB"}
NAABU_FLAGS = {"-host", "-scan-type", "-p", "-rate", "-c", "-timeout", "-retries", "-json", "-silent", "-no-color",
               "-duc", "-stats=false", "-iv"}
_SEVERITY = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}


def _clip(s, n):
    s = "" if s is None else str(s)
    return "".join(ch if ch.isprintable() else " " for ch in s)[:n]


def parse_ranges(text):
    out = []
    for part in str(text).split(","):
        a, _, b = part.partition("-")
        out.append((int(a), int(b or a)))
    return out


def scanned_ports(limits):
    return ALL_PORTS if (limits or {}).get("ports") == "all" else COMMON_PORTS


def clamp_rate(limits):
    try:
        r = int((limits or {}).get("rate", RATE_CEILING))
    except (TypeError, ValueError):
        r = RATE_CEILING
    return max(1, min(RATE_CEILING, r))


def mode_deadline_s(limits):
    """The scan's own deadline (seconds) by mode; gentle (rate < ceiling) doubles it (plan 2C-1 R2-L2)."""
    base = 2400 if (limits or {}).get("ports") == "all" else 600
    return base * (2 if clamp_rate(limits) < RATE_CEILING else 1)


def _is_v6(address):
    return ":" in address


def naabu_argv(binary, address, limits):
    rate = clamp_rate(limits)
    argv = [binary, "-host", address, "-scan-type", "c", "-p", scanned_ports(limits), "-rate", str(rate),
            "-c", str(max(25, min(300, rate))), "-timeout", "1500", "-retries", "1", "-json", "-silent",
            "-no-color", "-duc", "-stats=false"]
    if _is_v6(address):
        argv += ["-iv", "6"]
    return argv


def parse_naabu_line(line, address):
    """The open port in one naabu JSON line, for our address only; else None."""
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict) or str(obj.get("ip") or obj.get("host") or "") != address:
        return None
    port = obj.get("port")
    if isinstance(port, dict):                    # some naabu versions nest {"Port": n, "Protocol": ...}
        port = port.get("Port") or port.get("port")
    return port if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536 else None


def _finding(scan, rule, sev, title, description, evidence, port, tool, version, cve=(), cwe=(), urls=()):
    return {"scan_id": scan, "rule_id": rule, "severity": sev, "title": _clip(title, 200),
            "description": _clip(description, 1000), "evidence": _clip(evidence, 1000),
            "location": {"kind": "host", "port": port, "protocol": "tcp"},
            "references": {"cwe": list(cwe)[:5], "cve": list(cve)[:10], "urls": list(urls)[:5]},
            "tool": tool, "tool_version": _clip(version, 40)}


def port_findings(ports, public, version):
    out = []
    for p in sorted(set(ports)):
        out.append(_finding("net.ports", "naabu:open-port", "info", f"Port {p}/tcp is open",
                            "This port accepted a TCP connection from the runner.", f"{p}/tcp open", p, "naabu", version))
        if public and p in EXPOSED:
            out.append(_finding("net.ports", "naabu:exposed-service", "high",
                                f"{EXPOSED[p]} ({p}/tcp) is reachable from the internet",
                                f"{EXPOSED[p]} is usually kept off the public internet: put it behind a firewall, "
                                "a VPN or a private network.", f"{p}/tcp open", p, "naabu", version))
    return out


def reachable_by_refusal(address, probe_port=1, timeout=3):
    """Did the address answer at all? A refused connection (RST) counts: something replied."""
    s = socket.socket(socket.AF_INET6 if _is_v6(address) else socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((address, probe_port))
        return True
    except ConnectionRefusedError:
        return True
    except OSError:
        return False
    finally:
        s.close()


class ScanFailed(Exception):
    """A target scan that didn't observe anything it can vouch for: a fixed sentence for the hub. Never a clean
    `done` — a clean run closes issues (final review C1)."""


def stream_with_deadline(argv, deadline, env, grace=10):
    """Run `argv`, collecting stdout lines until it exits or `deadline` (monotonic) passes; then SIGTERM, a
    grace period, SIGKILL. Returns (lines, timed_out, returncode). stderr is discarded: tool text never
    reaches the hub."""
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                         env=env, start_new_session=True)
    lines, buf, timed_out = [], b"", False
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            r, _, _ = select.select([p.stdout], [], [], min(left, 1.0))
            if r:
                chunk = os.read(p.stdout.fileno(), 65536)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    lines.append(line.decode("utf-8", "replace"))
                    if len(lines) > 200_000:
                        timed_out = True
                        break
            elif p.poll() is not None:
                break
    finally:
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGTERM)
                p.wait(grace)
            except (subprocess.TimeoutExpired, ProcessLookupError):
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                p.wait()
        if buf:
            lines.append(buf.decode("utf-8", "replace"))
    return lines, timed_out, p.wait()


def run_to_deadline(argv, deadline, env, log_path, grace=10):
    """Run `argv` with stdout and stderr in `log_path` (never the shim's stdout, the protocol channel) until it
    exits or `deadline` (monotonic) passes; then SIGTERM, a grace period, SIGKILL. Returns (timed_out, returncode);
    returncode is None when it was stopped. For ZAP (hub plan 2C-2), which writes its results to files."""
    with open(log_path, "wb") as log:
        p = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env,
                             start_new_session=True)
        while True:
            try:
                return False, p.wait(max(0.0, min(1.0, deadline - time.monotonic())) or 0.01)
            except subprocess.TimeoutExpired:
                if time.monotonic() >= deadline:
                    break
        try:
            os.killpg(p.pid, signal.SIGTERM)
            p.wait(grace)
        except (subprocess.TimeoutExpired, ProcessLookupError):
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
        return True, None


def testssl_argv(script, address, host, port, out_json, openssl=None):
    port = port or 443
    target = f"[{address}]:{port}" if host == address and _is_v6(address) else f"{host}:{port}"
    argv = [script, "--jsonfile", out_json, "--ip", address, "--nodns", "none", "--quiet", "--color", "0",
            "--warnings", "off", "--sneaky", "--connect-timeout", "10", "--openssl-timeout", "10",
            "--openssl", openssl or SYSTEM_OPENSSL]
    if _is_v6(address):
        argv.append("-6")
    return argv + [target]


def parse_testssl(text, port, version):
    """Findings for testssl entries LOW and above. Tolerates an array testssl never closed (it was stopped)."""
    out = []
    for it in _entries(text):
        sev = _SEVERITY.get(str(it.get("severity", "")).upper())
        rid = _clip(it.get("id"), 80)
        if not sev or not rid:
            continue
        cve = [c for c in str(it.get("cve") or "").split() if c.startswith("CVE-")]
        cwe = [c for c in str(it.get("cwe") or "").split() if c.startswith("CWE-")]
        out.append(_finding("web.tls", f"testssl:{rid}", sev, f"TLS: {rid} — {_clip(it.get('finding'), 120)}",
                            "Reported by testssl.sh.", it.get("finding"), port, "testssl.sh", version, cve, cwe))
    return out


_HANDSHAKE_IDS = {"service", "SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3", "cert_commonName", "cert"}


def _entries(text):
    text = (text or "").strip()
    try:
        items = json.loads(text)
    except ValueError:
        cut = text.rstrip().rstrip(",")
        end = cut.rfind("}")
        try:
            items = json.loads(cut[:end + 1] + "]") if end > 0 else []
        except ValueError:
            items = []
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


def testssl_state(text, rc):
    """("ok", True) when testssl really talked TLS to the address; else ("failed", sentence). testssl writes a
    FATAL `scanProblem` entry and exits 242–255 when it can't connect or hits an error (final review C1)."""
    items = _entries(text)
    if rc is not None and rc >= 242 or any(str(i.get("severity", "")).upper() == "FATAL" or i.get("id") == "scanProblem"
                                           for i in items):
        return "failed", "the TLS scanner couldn't complete its checks (no TLS handshake, or an error)"
    if not any(str(i.get("id")) in _HANDSHAKE_IDS for i in items):
        return "failed", "the TLS scanner didn't complete a TLS handshake with the address"
    return "ok", True


def exit_sentence(tool, code):
    if tool == "naabu":
        return "the port scanner stopped with an error"
    return "the TLS scanner stopped with an error (TLS check)"


# ── basic TLS: our own, always with SNI, nothing but normal handshakes and one GET ──────────────────────
_VERSIONS = [("TLSv1", "tls10", "medium", "TLS 1.0"), ("TLSv1_1", "tls11", "medium", "TLS 1.1")]


def _handshake(address, host, port, timeout, minimum=None, maximum=None, verify=True, legacy=False):
    import warnings
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    if legacy:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")       # OpenSSL 3 refuses TLS 1.0/1.1 at the default level
    with warnings.catch_warnings():               # probing TLS 1.0/1.1 on purpose: is the server still offering them
        warnings.simplefilter("ignore", DeprecationWarning)
        if minimum is not None:
            ctx.minimum_version = minimum
        if maximum is not None:
            ctx.maximum_version = maximum
    sock = socket.create_connection((address, port), timeout=timeout)
    try:
        return ctx.wrap_socket(sock, server_hostname=host)
    except BaseException:
        sock.close()
        raise


def _old_versions(address, host, port, timeout):
    """Which of TLS 1.0/1.1 the server still accepts (always with SNI). `timeout` is a number or a callable giving
    the time left for each handshake (tls_basic's overall deadline)."""
    found = []
    for name, rule, sev, words in _VERSIONS:
        v = getattr(ssl.TLSVersion, name, None)
        if v is None:
            continue
        try:
            t = timeout() if callable(timeout) else timeout
            _handshake(address, host, port, t, minimum=v, maximum=v, verify=False, legacy=True).close()
            found.append((rule, sev, words))
        except (ssl.SSLError, OSError, ValueError):
            pass
    return found


BASIC_DEADLINE_S = 120
OUT_OF_TIME = "the TLS check ran out of time"


def tls_basic(address, host, port, version, timeout=10, deadline_s=BASIC_DEADLINE_S):
    """(findings, reachable) for a DNS-proved address: what a browser would see for `host`. Every connection
    sends SNI = host; no probes, no handshake without the name (plan 2C-1 R2-H6). Raises ScanFailed when no
    TLS conversation happened at all: a closed port, silence, or no handshake in any version (final review
    I4) — never a clean result — and when the whole check takes longer than `deadline_s` (a server that drips
    its answers: hub plan 2C-2, minor b)."""
    port = port or 443
    findings = []
    deadline = time.monotonic() + deadline_s

    def left():
        rest = deadline - time.monotonic()
        if rest <= 0:
            raise ScanFailed(OUT_OF_TIME)
        return min(timeout, rest)

    def add(rule, sev, title, evidence, description):
        findings.append(_finding("web.tls", f"tlsbasic:{rule}", sev, title, description, evidence, port,
                                 "orchestratia", version))

    def add_old(found):
        for rule, sev, words in found:
            add(rule, sev, f"{words} is offered", words, "Old TLS versions are deprecated; offer only TLS 1.2 and 1.3.")
    try:
        s = _handshake(address, host, port, left())
        trusted = True
    except ssl.SSLCertVerificationError as e:
        trusted = False
        why = str(getattr(e, "verify_message", "") or "")
        if "hostname" in why.lower() or "match" in why.lower():
            add("name-mismatch", "high", f"The certificate isn't valid for {host}", why,
                "Browsers will warn visitors; issue a certificate that covers this name.")
        elif "expired" in why.lower():
            add("expired", "high", "The certificate has expired", why, "Renew the certificate.")
        else:
            add("untrusted-chain", "medium", "The certificate isn't trusted", why or "verification failed",
                "Browsers won't trust it: use a certificate from a public CA and send the full chain.")
        try:
            s = _handshake(address, host, port, left(), verify=False)
        except (ssl.SSLError, OSError):
            raise ScanFailed(f"no TLS handshake completed on port {port}") from None
    except ConnectionRefusedError:
        raise ScanFailed(f"nothing accepted a connection on port {port}") from None
    except (socket.timeout, TimeoutError):
        left()                                     # out of time overall: say that, not "didn't answer"
        raise ScanFailed(f"the address didn't answer on port {port}") from None
    except (ssl.SSLError, OSError):
        old = _old_versions(address, host, port, left)
        if not old:
            raise ScanFailed(f"no TLS handshake completed on port {port}") from None
        add("no-tls12", "high", "TLS 1.2 or newer isn't offered", ", ".join(w for _, _, w in old),
            "Enable TLS 1.2 and 1.3.")
        add_old(old)
        return findings, True
    try:
        proto = s.version() or ""
        if trusted:
            info = s.getpeercert()
            end = ssl.cert_time_to_seconds(info["notAfter"]) if info and info.get("notAfter") else None
            if end is not None and end - time.time() < 14 * 86400:
                add("expiring-14d", "medium", "The certificate expires within 14 days", info["notAfter"],
                    "Renew it before it expires.")
        try:
            s.settimeout(left())
            s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: orchestratia-tls/1\r\nConnection: close\r\n\r\n"
                      .encode("ascii"))
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 16384:
                s.settimeout(left())
                chunk = s.recv(4096)
                if not chunk:
                    break
                head += chunk
            if head.startswith(b"HTTP/") and b"strict-transport-security" not in head.lower():
                add("no-hsts", "low", "No HSTS header", "Strict-Transport-Security is missing",
                    "Send Strict-Transport-Security so browsers always use HTTPS.")
        except OSError:
            pass
        if proto not in ("TLSv1.2", "TLSv1.3"):
            add("no-tls12", "high", "TLS 1.2 or newer isn't offered", proto or "unknown", "Enable TLS 1.2 and 1.3.")
    finally:
        s.close()
    add_old(_old_versions(address, host, port, left))
    return findings, True


def is_public_address(address):
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False
