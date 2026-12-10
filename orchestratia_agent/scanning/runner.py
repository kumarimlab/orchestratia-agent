"""Handles scan_run / scan_cancel (spec §5, §7). The daemon only moves bytes: the
snapshot comes from dl-helper running AS THE SESSION'S USER, goes into the sandbox's
stdin, and JSON lines come back out, re-validated and re-masked before upload."""
import asyncio
import contextlib
import json
import logging
import os
import re
import shutil
import time

from . import catalog, masking, netpolicy, pack, sandbox, web_login, web_scans
from . import launch as launch_codes

log = logging.getLogger("orchestratia.scan")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_KEYS = ("scan_id", "rule_id", "severity", "title", "description", "location", "evidence", "references",
         "tool", "tool_version")
_REFUSALS = {"refused_root": "the session's directory is / — refusing to scan the whole server",
             "refused_home": "the session's directory is a home directory, or contains one — refusing to scan it",
             "not_found": "the session's directory no longer exists",
             "permission_denied": "the session's user can't read its directory",
             "not_dir": "the session's directory isn't a directory",
             "refused_cred": "the session's directory is inside a credentials folder — refusing to scan it",
             "refused_system": "the session's directory is a system or Orchestratia directory — refusing to scan it"}
CHUNK = 500
# Set once the startup sweep has finished (or been skipped): no sandbox launches before then.
_SWEEP_DONE = asyncio.Event()
MAX_FINDINGS = 5000
HEADER_TIMEOUT_S = 60
RUN_GRACE_S = 120
POST_RETRIES = 3
POST_BACKOFF_S = 1.0
MAX_EXCLUDES, MAX_EXCLUDE_LEN = 50, 128
BATCH_MAX_BYTES = int(3.5 * 1024 * 1024) - 1024     # protocol: each findings POST ≤ 4 MB
KEEPALIVE_S = 60                                      # hub fails a running run after 10 min without progress
OUT_OF_TIME = "the scan ran out of time"
LAUNCHER_REFUSED = ("the root scan launcher refused this scan; it is out of date or this scan is unknown to it — "
                    "run: sudo orchestratia scanners install")
LAUNCHER_UNSAFE = ("the root scan launcher refused to run: its files aren't root-owned and protected — "
                   "run: sudo orchestratia scanners install")
_END_STATUSES = ("done", "truncated", "failed", "timed_out")
_SCOPE_MODES = ("full", "change", "nothing_to_compare", "tool")
# The bytes the runner forwards from the snapshot helper: the helper's own caps plus tar overhead
# per entry. The helper runs as the session's uid, which can hijack its stdout (M3): never forward
# an unbounded stream, and fail a body that stops arriving instead of holding a scan slot.
SNAP_MAX_BYTES, SNAP_MAX_ENTRIES = 2 * 1024 ** 3, 200_000          # mirror dl_helper's caps
STREAM_MAX = SNAP_MAX_BYTES + SNAP_MAX_ENTRIES * 8192
BODY_STALL_S = 60
# The whole snapshot must arrive within this (None: half the scan's timeout). SIGSTOP/SIGCONT or a
# trickle resets the stall timer; this doesn't reset (N4).
SNAPSHOT_DEADLINE_S = None
SLOW = "the repository snapshot took too long to arrive"
NOT_LIVE = ("the session isn't running on this server; a standard-tier scan reads the repository as the "
            "agent's own user, so it needs the live session")
TOO_LARGE = "repository too large to scan"
STALLED = "the repository snapshot stopped arriving"
UNFINISHED = "the repository snapshot didn't finish"


class HubClient:
    def __init__(self, base_url, api_key, verify=True):
        self.base, self.key, self.verify = base_url.rstrip("/"), api_key, verify

    async def post(self, path, body):
        import httpx
        async with httpx.AsyncClient(timeout=60, verify=self.verify) as c:
            r = await c.post(f"{self.base}/api/v1{path}", json=body, headers={"X-API-Key": self.key})
            return r.status_code

    async def fetch(self, path, body):
        """POST and read a JSON answer: (status, dict or None). The one-time credentials fetch (hub plan 2D); the
        answer is never logged."""
        import httpx
        async with httpx.AsyncClient(timeout=30, verify=self.verify) as c:
            r = await c.post(f"{self.base}/api/v1{path}", json=body, headers={"X-API-Key": self.key})
            try:
                data = r.json() if r.status_code == 200 else None
            except ValueError:
                data = None
            return r.status_code, data if isinstance(data, dict) else None


def _mc(v, n):
    """Mask, THEN cut (cutting first can split a secret so no pattern recognises it)."""
    return masking.mask_cut(str(v), n)


def _strs(v, n, each):
    if not isinstance(v, list):
        return []
    return [_mc(x, each) for x in [x for x in v if isinstance(x, (str, int))][:n]]


def validate_finding(obj):
    if not isinstance(obj, dict) or set(obj) != set(_KEYS) or obj.get("severity") not in _SEVERITIES:
        return None
    loc, refs = obj.get("location"), obj.get("references")
    if not isinstance(loc, dict) or loc.get("kind") not in ("file", "host", "url") or not isinstance(refs, dict):
        return None
    out = {k: obj[k] for k in _KEYS}
    for k in ("scan_id", "rule_id", "title", "description", "tool", "tool_version"):
        out[k] = _mc(out[k] or "", 512)
    out["evidence"] = _mc(out["evidence"] or "", 2048)
    if loc.get("kind") == "host":
        # a target scan's finding: only the port comes from the sandbox; the hub fills host and address
        port = loc.get("port")
        out["location"] = {"kind": "host",
                           "port": port if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536 else None,
                           "protocol": "tcp"}
        out["references"] = {k: _strs(refs.get(k), 20, 512) for k in ("cwe", "cve", "urls")}
        return out
    if loc.get("kind") == "url":
        # a web scan's finding (hub plan 2C-2): the hub fills host and address and re-templates the path
        method = str(loc.get("method") or "GET").upper()
        out["location"] = {"kind": "url", "method": method if re.fullmatch(r"[A-Z]{1,10}", method) else "GET",
                           "url": _mc(loc.get("url") or "/", 512), "param": _mc(loc.get("param") or "", 128)}
        out["references"] = {k: _strs(refs.get(k), 20, 512) for k in ("cwe", "cve", "urls")}
        return out
    line = loc.get("line")
    out["location"] = {"kind": "file", "path": _mc(loc.get("path") or "", 512),
                       "line": line if isinstance(line, int) and not isinstance(line, bool) else None}
    out["references"] = {k: _strs(refs.get(k), 20, 512) for k in ("cwe", "cve", "urls")}
    return out


def _clean_scope(sc):
    """{"mode": full|change|nothing_to_compare|tool, "history": bool}, or None when unknown/invalid."""
    if isinstance(sc, dict) and sc.get("mode") in _SCOPE_MODES and isinstance(sc.get("history"), bool):
        out = {"mode": sc["mode"], "history": sc["history"]}
        if isinstance(sc.get("reachable"), bool):          # target scans (plan 2C-1)
            out["reachable"] = sc["reachable"]
        if isinstance(sc.get("ports"), str) and len(sc["ports"]) <= 8192:
            out["ports"] = sc["ports"]
        if "visited" in sc:                                  # web scans (hub plan 2C-2): None fixes nothing
            v = sc["visited"]
            out["visited"] = [_mc(p, 512) for p in v if isinstance(p, str)] \
                if isinstance(v, list) and len(v) <= web_scans.MAX_VISITED else None
        if "capped" in sc:
            c = sc["capped"]
            out["capped"] = [_mc(r, 120) for r in c if isinstance(r, str)] if isinstance(c, list) and len(c) <= 500 else None
        return out
    return None


def _clean_dropped(d):
    """{severity: count} for findings the sandbox dropped at its cap; anything else is ignored."""
    if not isinstance(d, dict):
        return {}
    return {k: v for k, v in d.items() if k in _SEVERITIES and isinstance(v, int) and not isinstance(v, bool)
            and 0 < v < 2 ** 31}


_VERIFY_REASONS = ("token_ok", "token_mismatch", "http_error", "tls_error", "connect_failed", "timeout", "redirect",
                   "too_large", "pinning_not_enforced", "refused_address")


def _clean_verify(v):
    """A target ownership check's result (hub plan 2B), or None."""
    if not isinstance(v, dict) or v.get("reason") not in _VERIFY_REASONS or not isinstance(v.get("ok"), bool):
        return None
    st = v.get("status")
    return {"ok": v["ok"] and v["reason"] == "token_ok", "reason": v["reason"],
            "status": st if isinstance(st, int) and not isinstance(st, bool) and 0 <= st <= 999 else None,
            "scheme": v.get("scheme") if v.get("scheme") in ("https", "http") else None}


def _clean_meta(meta):
    meta = meta if isinstance(meta, dict) else {}
    tv, asof, ms = meta.get("tool_version"), meta.get("data_as_of"), meta.get("manifests_scanned")
    return {"dropped": _clean_dropped(meta.get("dropped")),"tool_version": tv if isinstance(tv, str) and len(tv) <= 40 else "",
            "data_as_of": asof if isinstance(asof, str) and len(asof) <= 32 else None,
            "manifests_scanned": [_mc(m, 512) for m in ms if isinstance(m, str)][:200]
            if isinstance(ms, list) else [],
            "scope": _clean_scope(meta.get("scope")), "verify": _clean_verify(meta.get("verify")),
            "login": _clean_login(meta.get("login"))}


def _clean_login(v):
    """A login outcome from the sandbox (hub plan 2D): a fixed reason code and an HTTP status, nothing else."""
    if not isinstance(v, dict) or v.get("reason") not in web_login.REASONS or not isinstance(v.get("ok"), bool):
        return None
    st = v.get("status")
    return {"ok": v["ok"], "reason": v["reason"],
            "status": st if isinstance(st, int) and not isinstance(st, bool) and 0 <= st <= 999 else None}


TARGET_SCANS = ("net.ports", "web.tls", "web.passive", "web.active")
WEB_SCANS = ("web.passive", "web.active")
WEB_MEMORY = int(2.5 * 2 ** 30)            # ZAP's unit may use 2 GB; leave the box some (hub plan 2C-2)
WEB_DISK = 5 * 10 ** 9                     # ZAP stores every request and response under the unit's state dir


def _mem_available():
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _disk_free():
    p = sandbox.STATE_ROOT
    while not os.path.isdir(p) and p != os.sep:
        p = os.path.dirname(p)
    try:
        return shutil.disk_usage(p)[2]
    except OSError:
        return 0


_PATH_BAD = re.compile(r"[\s\"'<>\\^`{|}]|\$\{")
_FIELD = re.compile(r"[A-Za-z0-9_.:\[\]-]{1,64}")
_TOKEN_PATH = re.compile(r"[A-Za-z0-9_-]{1,64}(?:\.[A-Za-z0-9_-]{1,64}){0,4}")
LOGIN_REFUSED = "the hub sent a login this runner refuses"
OUT_OF_DATE_AUTH = ("this runner's scanner copy is out of date, so it can't log a test user in; its owner runs "
                    "sudo orchestratia scanners install")


def _login_path_ok(p):
    return (isinstance(p, str) and p.startswith("/") and not p.startswith("//") and len(p) <= 500
            and not _PATH_BAD.search(p) and all(0x21 <= ord(c) < 0x7f for c in p))


def auth_problem(auth):
    """The hub's typed login (plan 2D), re-checked here as the hub's scan_identities checks it; the reason or None."""
    if not isinstance(auth, dict):
        return LOGIN_REFUSED
    tok, label, login, check = auth.get("token"), auth.get("label"), auth.get("login"), auth.get("check")
    if not (isinstance(tok, str) and 20 <= len(tok) <= 100 and isinstance(label, str) and 0 < len(label) <= 60
            and isinstance(login, dict) and isinstance(check, dict)):
        return LOGIN_REFUSED
    st = check.get("status")
    if not (_login_path_ok(check.get("path")) and isinstance(st, int) and not isinstance(st, bool) and 200 <= st <= 399):
        return LOGIN_REFUSED
    if login.get("kind") not in ("form", "json") or not _login_path_ok(login.get("path")):
        return LOGIN_REFUSED
    if login["kind"] == "form":
        if not all(login.get(k) is None or (isinstance(login.get(k), str) and _FIELD.fullmatch(login[k]))
                   for k in ("username_field", "password_field")):
            return LOGIN_REFUSED
        return None
    body, token = login.get("body"), login.get("token")
    if token is not None and not (isinstance(token, str) and _TOKEN_PATH.fullmatch(token)):
        return LOGIN_REFUSED
    try:
        parsed = json.loads(body) if isinstance(body, str) and len(body) <= 2000 else None
    except ValueError:
        parsed = None
    seen = set()

    def walk(n):
        if isinstance(n, dict):
            for v in n.values():
                walk(v)
        elif isinstance(n, list):
            for v in n:
                walk(v)
        elif n in ("{username}", "{password}"):
            seen.add(n)
    walk(parsed)
    return None if isinstance(parsed, dict) and seen == {"{username}", "{password}"} else LOGIN_REFUSED


def _exclude_problem(web, auth):
    ex = web.get("exclude", [])
    if not isinstance(ex, list):
        return "the hub sent an excluded path this runner can't apply"
    try:
        web_scans.exclude_patterns(web.get("origin") or "", ex, auth)
    except ValueError:
        return "the hub sent an excluded path this runner can't apply"      # R2: never skipped
    return None


def login_problem(msg, target):
    """target.login (hub plan 2D): a typed login and a web origin on the target's host; no ZAP needed."""
    web = msg.get("web") if isinstance(msg.get("web"), dict) else {}
    if not web_scans.origin_ok(web.get("origin"), web.get("start"), target.get("host")):
        return "the hub sent a web address this runner refuses"
    if not isinstance(msg.get("auth"), dict):
        return "the hub sent no login to test"
    return auth_problem(msg["auth"])


def web_problem(msg, target, runner_dir, trusted_uids):
    """Why this runner won't start a web scan, or None (hub plan 2C-2 Task 7)."""
    web = msg.get("web") if isinstance(msg.get("web"), dict) else {}
    want = "active" if msg.get("scan_id") == "web.active" else "passive"
    if web.get("mode") != want or not web_scans.origin_ok(web.get("origin"), web.get("start"), target.get("host")):
        return "the hub sent a web address this runner refuses"
    auth = msg.get("auth")
    if auth is not None:
        why = auth_problem(auth)                    # review M7: only a reason returns early; the checks go on
        if why:
            return why
    why = _exclude_problem(web, auth is not None)
    if why:
        return why
    if "ip_proved" in web and not isinstance(web.get("ip_proved"), bool):
        return "the hub sent a web address this runner refuses"
    sf = web.get("site_file")
    if sf is not None and (want != "active" or not isinstance(sf, dict)
                           or not netpolicy.verify_ok(sf.get("path"), sf.get("body"))):
        return "the hub sent a site file this runner refuses"     # hub plan 2C-2b
    if want == "active" and not sandbox.attack_allowed():
        return ("this runner doesn't allow attack scans; its owner can allow them with "
                "sudo orchestratia scanners install --allow-attack")
    if _mem_available() < WEB_MEMORY:
        return "this runner doesn't have the 2.5 GB of free memory a web scan needs"
    if _disk_free() < WEB_DISK:
        return "this runner doesn't have the 5 GB of free disk a web scan needs"
    tools = pack.tool_paths()
    if not all(t in tools for t in pack.WEB_TOOLS):
        return "ZAP isn't installed on this server; its owner runs sudo orchestratia scanners install"
    bad = pack.integrity_problem(runner_dir, [tools[t] for t in pack.WEB_TOOLS], None, trusted_uids,
                                 trees=pack.tool_trees())
    if bad:
        log.error(f"scanner pack integrity check failed: {bad}")
        return "the scanner pack's files aren't root-owned and protected on this server"
    return None
STALE_AFTER_S, SKEW_S = 600, 300


def times_problem(msg, now=None):
    """Why a target scan must not run now, or None (plan 2C-1 R2-M11): sent over 10 minutes ago (it sat out an
    outage), or the clocks disagree by more than 5 minutes either way."""
    now = time.time() if now is None else now
    d = msg.get("dispatched_at")
    if not isinstance(d, (int, float)) or isinstance(d, bool):
        return "the hub didn't say when it sent this scan; update the hub"
    if d - now > SKEW_S:
        return "this server's clock is behind the hub's by over 5 minutes; check this server's clock"
    if now - d > STALE_AFTER_S + SKEW_S:
        return "this scan was sent over 10 minutes ago; start it again"
    return None


def _plain_error(e):
    """A reason a person can act on, never a bare exception name."""
    if type(e).__name__ == "PrivilegeError":
        if "unknown privilege tier" in str(e):
            return "the session's privilege tier isn't supported on this server"
        return "this project's restricted user isn't set up on this server"
    return f"the runner hit an internal error ({type(e).__name__})"


async def _default_launch(argv):
    return await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.PIPE,
                                                stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.DEVNULL, limit=1024 * 1024)


def helper_args(msg, deps_only):
    args = ["snap", "--cwd=" + msg["working_directory"]] + (["--deps-only"] if deps_only else [])
    ex = (msg.get("params") or {}).get("exclude")
    for e in (ex if isinstance(ex, list) else [])[:MAX_EXCLUDES]:
        args.append("--exclude=" + str(e)[:MAX_EXCLUDE_LEN])
    return args


def pin_to_session(msg, live):
    """The scan_run message with its identity pinned to the daemon's live session for session_id
    (L4): that session's directory, and its OS user as the floor. Private keys a hub might send are
    dropped. Without a live session (closed since) the hub's stored directory is used; dl-helper
    still refuses /, homes, credential, system and Orchestratia paths."""
    msg = {k: v for k, v in msg.items() if not str(k).startswith("_")}
    if live is not None:
        cwd = getattr(live, "working_dir", "") or ((getattr(getattr(live, "handle", None), "extra", None) or {}).get("cwd"))
        if cwd:
            msg["working_directory"] = cwd
        msg["_live"] = True
        msg["_session_run_as"] = (getattr(getattr(live, "handle", None), "extra", None) or {}).get("run_as")
    return msg


def snapshot_run_as(msg, tc, resolve=None):
    """The OS user dl-helper runs as: the live session's own user when it has one (a hub message
    can't widen it to the daemon's user), else the user the tier + project resolve to."""
    if msg.get("_live") and msg.get("_session_run_as"):
        return msg["_session_run_as"]
    if resolve is None:
        from orchestratia_agent import privilege
        resolve = privilege.resolve_user
    return resolve(msg.get("privilege_tier") or "standard", msg.get("project_id"), tc)


async def _default_snapshot(msg, tc, deps_only):
    """dl-helper snap as the session's OS user -> (header, async byte iterator, returncode(), stop()).

    The helper's stdout is one end of a socketpair, not a pipe: the helper runs as the session's
    uid, and any process of that uid could open a pipe through /proc/<pid>/fd/1 — even with the
    helper stopped at exec, before it can make itself non-dumpable — and write its own stream into
    the scan (M3). A socket can't be opened through /proc (ENXIO)."""
    import socket
    from orchestratia_agent.downloads import _stop, helper_argv
    run_as = snapshot_run_as(msg, tc)
    args = helper_args(msg, deps_only)
    ours, theirs = socket.socketpair()
    try:
        proc = await asyncio.create_subprocess_exec(*helper_argv(run_as, tc, args, msg["working_directory"]),
                                                    stdin=asyncio.subprocess.DEVNULL, stdout=theirs.fileno(),
                                                    stderr=asyncio.subprocess.DEVNULL, cwd="/")
    except BaseException:
        ours.close()
        raise
    finally:
        theirs.close()
    reader, writer = await asyncio.open_unix_connection(sock=ours, limit=1024 * 1024)

    async def stop():
        try:
            await _stop(proc)
        finally:
            writer.close()

    try:
        header = json.loads((await asyncio.wait_for(reader.readline(), HEADER_TIMEOUT_S)) or b"{}")
    except BaseException:
        await stop()
        raise

    async def body():
        while True:
            b = await reader.read(256 * 1024)
            if not b:
                break
            yield b
        await proc.wait()
    return header, body(), (lambda: proc.returncode), stop


class ScanRunner:
    def __init__(self, hub, tc, *, launch=None, snapshot=None, support=None, stop=None,
                 header_timeout=None, run_grace=None, post_backoff=None, runner_dir=None, feed_grace=5,
                 send=None, keepalive_s=None, clock=None, sessions=None, trusted_uids=(0,)):
        self.feed_grace = feed_grace
        self.hub, self.tc = hub, tc
        self.launch = launch or _default_launch
        self.snapshot = snapshot or _default_snapshot
        self.support = support or sandbox.support
        self.stop = stop or sandbox.stop
        self.header_timeout = HEADER_TIMEOUT_S if header_timeout is None else header_timeout
        self.run_grace = RUN_GRACE_S if run_grace is None else run_grace
        self.post_backoff = POST_BACKOFF_S if post_backoff is None else post_backoff
        self.runner_dir = runner_dir or sandbox.RUNNER_DIR
        # send(msg) -> awaitable: the daemon's websocket send, for scan_progress. Optional.
        self.send = send
        self.keepalive_s = KEEPALIVE_S if keepalive_s is None else keepalive_s
        self.clock = clock
        # sessions(session_id) -> the daemon's live session or None: pins the snapshot identity (L4).
        self.sessions = sessions
        # Owners the scanner tree may have: root only in production (tests pass their own uid).
        self.trusted_uids = tuple(trusted_uids)
        self.tasks = {}
        # Runs whose sandbox could not be stopped/removed: the id is never used again.
        self._unclean = set()
        self._other = asyncio.Semaphore(2)     # per runner, created inside the running loop
        self._web = asyncio.Semaphore(1)       # one ZAP at a time (hub plan 2C-2): it needs 2 GB
        self._latest_auth = {}                 # run id -> the newest `auth` a re-dispatch sent (hub plan 2D, M1)

    def _now(self):
        return self.clock() if self.clock is not None else asyncio.get_running_loop().time()

    async def _progress(self, rid, phase, message):
        """scan_progress over the websocket; a failure here never fails the run."""
        if self.send is None:
            return
        try:
            await self.send({"type": "scan_progress", "run_id": rid, "phase": phase,
                             "message": _mc(message, 200)})
        except Exception:
            log.debug(f"scan {rid}: could not send progress", exc_info=True)

    async def _keepalive(self, rid, state):
        while True:
            await asyncio.sleep(self.keepalive_s)
            await self._progress(rid, state["phase"], state["message"])

    async def _complete(self, rid, status, error=None, meta=None, dropped=None):
        try:
            meta = _clean_meta(meta)
            for k, v in (dropped or {}).items():          # the runner's own cap, on top of the sandbox's
                meta["dropped"][k] = meta["dropped"].get(k, 0) + v
            body = {"status": status, "tool_version": meta["tool_version"], "data_as_of": meta["data_as_of"],
                    "manifests_scanned": meta["manifests_scanned"], "scope": meta["scope"], "isolation": "systemd",
                    "error": _mc(error, 200) if error else None}
            if meta["dropped"]:
                body["dropped"] = meta["dropped"]           # findings not uploaded, per severity
            if meta["verify"] is not None:
                body["verify"] = meta["verify"]
            if meta["login"] is not None:
                body["login"] = meta["login"]
            await self.hub.post(f"/server/security/runs/{rid}/complete", body)
        except Exception:
            log.exception(f"scan {rid}: could not report completion ({status}) to the hub")

    async def _post_findings(self, rid, batch):
        for attempt in range(POST_RETRIES):
            try:
                if await self.hub.post(f"/server/security/runs/{rid}/findings", {"findings": batch}) == 200:
                    return True
            except Exception:
                log.warning(f"scan {rid}: findings upload raised (attempt {attempt + 1})", exc_info=True)
            if attempt + 1 < POST_RETRIES:
                await asyncio.sleep(self.post_backoff)
        return False

    async def handle(self, msg):
        rid = str(msg.get("run_id") or "")
        try:
            sandbox.unit_name(rid)
        except ValueError:
            log.warning("scan_run with a bad run id ignored")
            return
        if rid in self._unclean:
            log.error(f"scan {rid}: refused — this run's sandbox could not be cleaned up earlier")
            return
        if rid in self.tasks:
            if isinstance(msg.get("auth"), dict):
                self._latest_auth[rid] = msg["auth"]   # a re-dispatch's fresh token, for the waiting run (M1)
            log.warning(f"scan {rid}: duplicate scan_run ignored")
            return
        task = asyncio.current_task()
        self.tasks[rid] = task
        try:
            if str(msg.get("scan_id")) in TARGET_SCANS + ("target.login",):
                await self._handle_target(rid, msg)
                return
            await self._handle(rid, msg)
        finally:
            if self.tasks.get(rid) is task:
                self.tasks.pop(rid, None)
                self._latest_auth.pop(rid, None)

    async def _handle(self, rid, msg):
        try:
            if await self.hub.post(f"/server/security/runs/{rid}/ack", {}) != 200:
                log.info(f"scan {rid}: hub refused the ack; not running")
                return
        except Exception:
            log.exception(f"scan {rid}: ack failed")
            return
        dropped = {}
        status, error, meta = await self._outcome(rid, msg, dropped)
        # Stop the sandbox BEFORE reporting: a run is only complete once nothing of it is left.
        try:
            stopped = await self.stop(rid) is not False
        except Exception:
            log.exception(f"scan {rid}: sandbox stop failed")
            stopped = False
        if not stopped:
            log.error(f"scan {rid}: sandbox unit could not be fully stopped/removed; this run id is retired")
            self._unclean.add(rid)
            status, error = "failed", "the scan sandbox couldn't be cleaned up"
        await self._complete(rid, status, error, meta, dropped)

    async def _outcome(self, rid, msg, dropped=None):
        """Runs the scan; returns (status, error, meta) for /complete. Posts findings, never complete."""
        net_spec = catalog.get(str(msg.get("scan_id")))
        if net_spec is not None and net_spec.network:          # no session, no repository (plan 2B, M8)
            return await self._outcome_network(rid, msg, net_spec)
        live = None
        if self.sessions is not None:
            try:
                live = self.sessions(str(msg.get("session_id") or ""))
            except Exception:
                live = None
        msg = pin_to_session(msg, live)
        # L4: without the live session there is no identity to pin; a standard-tier snapshot would read
        # the hub's stored path as the daemon's own user. Only a restricted (project-user) read may fall back.
        if self.sessions is not None and live is None and (msg.get("privilege_tier") or "standard") != "restricted":
            return "failed", NOT_LIVE, None
        spec = catalog.get(str(msg.get("scan_id")))
        if spec is None:
            return "failed", f"unknown scan: {msg.get('scan_id')}", None
        try:
            ok, why = await asyncio.to_thread(self.support)
        except asyncio.CancelledError:
            return "cancelled", None, None
        if not ok:
            return "failed", f"this runner can't sandbox scans: {why}", None
        since = (msg.get("params") or {}).get("since")
        if since is not None and not _SHA.match(str(since)):
            return "failed", "the change base must be a full commit sha", None
        if not msg.get("working_directory"):
            return "failed", "the session has no working directory", None
        if not os.path.isfile(os.path.join(self.runner_dir, "shim.py")):
            return "failed", "the scanner pack isn't installed on this server", None
        # The runner files, the tool and the OSV data run in every tenant's sandbox: refuse a tree
        # anyone but root could have changed (L3).
        tool = pack.tool_paths().get(spec.tool) if spec.tool != "orchestratia" else None
        db = pack.osv_db()[0] if spec.deps_only else None
        why = await asyncio.to_thread(pack.integrity_problem, self.runner_dir, [tool] if tool else [], db,
                                      self.trusted_uids)
        if why:
            log.error(f"scan {rid}: scanner pack integrity check failed: {why}")
            return "failed", "the scanner pack's files aren't root-owned and protected on this server", None
        box = {}
        try:
            await _SWEEP_DONE.wait()
            async with self._other:
                return await asyncio.wait_for(self._run(rid, spec, msg, since, box, dropped),
                                              spec.timeout_s + self.run_grace)
        except asyncio.TimeoutError:
            return "timed_out", OUT_OF_TIME, box.get("meta")
        except asyncio.CancelledError:
            return "cancelled", None, box.get("meta")
        except Exception as e:
            log.exception(f"scan {rid} failed")
            return "failed", _plain_error(e), box.get("meta")

    async def _run(self, rid, spec, msg, since, box, dropped=None):
        dropped = {} if dropped is None else dropped
        helper_stop = None
        feeder = None
        keepalive = None
        state = {"phase": "snapshot", "message": "reading the repository"}
        try:
            await self._progress(rid, state["phase"], state["message"])
            try:
                snap = await asyncio.wait_for(self.snapshot(msg, self.tc, spec.deps_only), self.header_timeout)
            except asyncio.TimeoutError:
                return "failed", "the repository couldn't be read in time", None
            header, body, snap_rc = snap[:3]
            helper_stop = snap[3] if len(snap) > 3 else None
            if not header.get("ok"):
                return "failed", _REFUSALS.get(header.get("error"), "could not read the repository"), None
            db_path, as_of = pack.osv_db()
            hdr = {"scan_id": spec.id, "since": since, "tools": pack.tool_paths(), "osv_db": db_path,
                   "data_as_of": as_of, "known": []}
            started = self._now()
            cmd = sandbox.launch_argv(rid, spec)
            via_launcher = cmd[0] == "sudo"
            proc = await self.launch(cmd)
            state.update(phase="scanning", message=f"running {spec.id} in the sandbox")
            await self._progress(rid, state["phase"], state["message"])
            keepalive = asyncio.ensure_future(self._keepalive(rid, state))

            fed = {"error": None}

            deadline = asyncio.get_running_loop().time() + (
                SNAPSHOT_DEADLINE_S if SNAPSHOT_DEADLINE_S is not None else spec.timeout_s / 2)

            async def feed():
                sent, it = 0, body.__aiter__()
                try:
                    proc.stdin.write(json.dumps(hdr).encode() + b"\n")
                    while True:
                        left = deadline - asyncio.get_running_loop().time()
                        try:
                            chunk = await asyncio.wait_for(it.__anext__(), max(0.0, min(BODY_STALL_S, left)))
                        except StopAsyncIteration:
                            break
                        except asyncio.TimeoutError:
                            fed["error"] = SLOW if left <= BODY_STALL_S else STALLED
                            break
                        sent += len(chunk)
                        if sent > STREAM_MAX:
                            fed["error"] = TOO_LARGE
                            break
                        proc.stdin.write(chunk)
                        await proc.stdin.drain()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    proc.stdin.close()
            feeder = asyncio.ensure_future(feed())
            batch, batch_bytes, end, total, capped, uploaded = [], 0, None, 0, False, 0

            async def flush():
                nonlocal batch, batch_bytes, uploaded
                if not batch:
                    return True
                uploaded += len(batch)
                state.update(phase="uploading", message=f"uploading findings ({uploaded} so far)")
                await self._progress(rid, state["phase"], state["message"])
                good = await self._post_findings(rid, batch)
                batch, batch_bytes = [], 0
                return good

            async def snapshot_problem():
                """Why the snapshot can't be trusted as complete, or None: the feed failed, or the helper
                hasn't exited 0 (rc None = still running or stopped: the session can SIGSTOP its helper,
                after which sudo stops too and the stream may have been cut at a file boundary)."""
                if not feeder.done():
                    await asyncio.wait({feeder}, timeout=self.feed_grace)
                if fed["error"]:
                    return fed["error"]
                rc = snap_rc()
                if rc == 3:
                    return TOO_LARGE
                return None if rc == 0 else UNFINISHED

            checked = False
            any_output = False
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                any_output = True
                try:
                    obj = json.loads(line)
                except (ValueError, UnicodeDecodeError):
                    continue
                kind = obj.get("type") if isinstance(obj, dict) else None
                if kind == "finding" and not checked:
                    checked = True                   # the sandbox read all its input before finding anything
                    why = await snapshot_problem()
                    if why:
                        return "failed", why, box.get("meta")     # nothing uploaded from a partial snapshot
                if kind == "finding":
                    if total >= MAX_FINDINGS:
                        capped = True
                        sev = (obj.get("finding") or {}).get("severity") if isinstance(obj.get("finding"), dict) else None
                        if sev in _SEVERITIES:
                            dropped[sev] = dropped.get(sev, 0) + 1
                        continue                     # keep draining; upload nothing more
                    f = validate_finding(obj.get("finding"))
                    if f:
                        size = len(json.dumps(f).encode()) + 2      # upper bound for any JSON encoding
                        if batch and batch_bytes + size > BATCH_MAX_BYTES:
                            if not await flush():
                                return "failed", "couldn't upload findings to the hub", box.get("meta")
                        batch.append(f)
                        batch_bytes += size
                        total += 1
                        if len(batch) >= CHUNK and not await flush():
                            return "failed", "couldn't upload findings to the hub", box.get("meta")
                elif kind == "meta":
                    box["meta"] = obj
                elif kind == "end":
                    end = obj
            if not feeder.done():
                await asyncio.wait({feeder}, timeout=self.feed_grace)    # sandbox exited; don't wait on a stalled helper
            if not feeder.done():
                feeder.cancel()
            await asyncio.gather(feeder, return_exceptions=True)
            feeder = None
            try:
                await asyncio.wait_for(proc.wait(), 30)
            except asyncio.TimeoutError:
                pass
            if via_launcher and not any_output:
                why = await self._launcher_failure(proc.returncode)
                if why:
                    return "failed", why, box.get("meta")
            if not await flush():
                return "failed", "couldn't upload findings to the hub", box.get("meta")
            meta = box.get("meta")
            if fed["error"]:
                return "failed", fed["error"], meta
            rc = snap_rc()
            if rc == 3:
                return "failed", TOO_LARGE, meta
            if rc != 0:                               # killed, crashed, or never exited (stopped): never done
                return "failed", UNFINISHED, meta
            if end is None:
                if self._now() - started >= spec.timeout_s - 2:          # RuntimeMaxSec stopped the unit
                    return "timed_out", OUT_OF_TIME, meta
                if proc.returncode:
                    return "failed", "the scan stopped unexpectedly (it may have run out of memory)", meta
                return "failed", "the scan stopped without a result", meta
            status = end.get("status") if end.get("status") in _END_STATUSES else "failed"
            if capped and status == "done":
                status = "truncated"
            error = end.get("error")
            return status, (str(error) if error is not None else None), meta
        finally:
            if keepalive is not None:
                keepalive.cancel()
                await asyncio.gather(keepalive, return_exceptions=True)
            if feeder is not None and not feeder.done():
                feeder.cancel()
                await asyncio.gather(feeder, return_exceptions=True)
            if helper_stop is not None:
                try:
                    await helper_stop()
                except Exception:
                    log.exception(f"scan {rid}: could not stop the snapshot helper")

    async def _handle_target(self, rid, msg):
        """net.ports / web.tls (plan 2C-1): checks, then a slot, then the ack (carrying the address a private
        host name resolved to, for the hub to judge), then the scan. The slot comes before the ack so the hub
        never counts a run as running while it waits here (R2-H4)."""
        spec = catalog.get(str(msg.get("scan_id")))
        target = msg.get("target") if isinstance(msg.get("target"), dict) else {}
        address, ack, why = target.get("address"), {}, times_problem(msg)
        if why is None and address is None:
            address, why = await asyncio.to_thread(netpolicy.resolve_private, target.get("host"))
            if address:
                ack = {"address": address}
        if why is None and (netpolicy.check(address) != address or not netpolicy.host_ok(target.get("host"), address)):
            why = "the hub sent an address this runner refuses"
        if why is None and netpolicy.check(address, global_only=True) != address and not sandbox.private_allowed():
            why = ("this runner doesn't scan private addresses; its owner can allow it with "
                   "sudo orchestratia scanners install --allow-private")
        if why is None and await asyncio.to_thread(netpolicy.is_local, address):
            why = "that address belongs to this runner; use a runner-local target"
        if why is None and spec.id in WEB_SCANS:
            if not os.path.isfile(os.path.join(self.runner_dir, "shim.py")):
                why = "the scanner pack isn't installed on this server"
            else:
                why = await asyncio.to_thread(web_problem, msg, target, self.runner_dir, self.trusted_uids)
        elif why is None and spec.id == "target.login":
            if not os.path.isfile(os.path.join(self.runner_dir, "shim.py")):
                why = "the scanner pack isn't installed on this server"
            else:
                why = login_problem(msg, target)
            if why is None:
                # review M7: the shim receives a password; its files must be root-owned like target.verify's
                bad = await asyncio.to_thread(pack.integrity_problem, self.runner_dir, [], None, self.trusted_uids)
                if bad:
                    log.error(f"scan {rid}: scanner pack integrity check failed: {bad}")
                    why = "the scanner pack's files aren't root-owned and protected on this server"
        elif why is None:
            # the pack check code scans and target.verify make before every launch, here too (final review I6):
            # the tool itself (naabu, or the testssl tree) must be root-owned and protected
            tool = None if (spec.id == "web.tls" and (msg.get("scan") or {}).get("tls_mode") != "full") \
                else pack.tool_paths().get(spec.tool)
            if not os.path.isfile(os.path.join(self.runner_dir, "shim.py")):
                why = "the scanner pack isn't installed on this server"
            elif spec.id == "net.ports" or tool is not None or (msg.get("scan") or {}).get("tls_mode") == "full":
                if tool is None:
                    why = f"{spec.tool} isn't installed on this server; its owner runs sudo orchestratia scanners install"
                else:
                    bad = await asyncio.to_thread(pack.integrity_problem, self.runner_dir, [tool], None, self.trusted_uids)
                    if bad:
                        log.error(f"scan {rid}: scanner pack integrity check failed: {bad}")
                        why = "the scanner pack's files aren't root-owned and protected on this server"
        if why is None and isinstance(msg.get("auth"), dict) and not sandbox.runner_current()[0]:
            why = OUT_OF_DATE_AUTH                      # hub plan 2D R7: an old shim would drop the login
        if why is not None and not ack:
            ack = {"refused": why[:200]}               # the hub fails the run with the real reason (final review I3)
        meta, status = None, "failed"
        await _SWEEP_DONE.wait()
        async with contextlib.AsyncExitStack() as slots:
            if spec.id in WEB_SCANS:
                await slots.enter_async_context(self._web)        # the web slot first, then a general one
            await slots.enter_async_context(self._other)
            creds = None
            if why is None and isinstance(msg.get("auth"), dict):
                # D14 (hub plan 2D): the one-time token, traded while the run is still dispatched — before the ack.
                # A re-dispatch may have brought a fresher token while this run waited for its slot (review M1).
                token = (self._latest_auth.get(rid) or msg["auth"]).get("token")
                try:
                    st, creds = await self.hub.fetch(f"/server/security/runs/{rid}/credentials", {"token": token})
                except Exception:
                    st, creds = 0, None
                if st != 200 or not isinstance(creds, dict) or not all(
                        isinstance(creds.get(k), str) and 0 < len(creds[k]) <= 1024 for k in ("username", "password")):
                    why, creds = "the hub refused this runner the test user's credentials", None
                    ack = {"refused": why}
            try:
                if await self.hub.post(f"/server/security/runs/{rid}/ack", ack) != 200:
                    log.info(f"scan {rid}: hub refused the ack; not running")
                    return
            except Exception:
                log.exception(f"scan {rid}: ack failed")
                return
            if "refused" in ack:
                return                                  # the hub failed the run with our reason
            if why is None:
                why = times_problem(msg)                # waited for the slot: check again
            if why is None:
                try:
                    ok, swhy = await asyncio.to_thread(self.support)
                except asyncio.CancelledError:
                    ok, swhy = False, "cancelled"
                if not ok:
                    why = f"this runner can't sandbox scans: {swhy}"
            if why is None:
                hdr = {"scan_id": spec.id, "target": {"address": address, "host": target.get("host") or address,
                                                      "port": target.get("port")},
                       "limits": msg.get("limits") if isinstance(msg.get("limits"), dict) else {},
                       "scan": msg.get("scan") if isinstance(msg.get("scan"), dict) else {},
                       "web": msg.get("web") if spec.id in WEB_SCANS + ("target.login",)
                       and isinstance(msg.get("web"), dict) else None,                # R4: the login test too
                       "tools": pack.tool_paths(), "known": []}
                if creds is not None:
                    a = msg["auth"]
                    hdr["auth"] = {"label": a["label"], "login": a["login"], "check": a["check"],
                                   "username": creds["username"], "password": creds["password"]}
                    hdr["known"] = [creds["username"], creds["password"]]
                creds = None
                box = {}
                state = {"phase": "scanning", "message": f"running {spec.id} in the sandbox"}
                keepalive = asyncio.ensure_future(self._keepalive(rid, state))   # long scans (final review I2)
                try:
                    status, why, meta = await asyncio.wait_for(self._run_network(rid, spec, hdr, address, box),
                                                               spec.timeout_s + self.run_grace)
                except asyncio.TimeoutError:
                    status, why, meta = "timed_out", OUT_OF_TIME, box.get("meta")
                except asyncio.CancelledError:
                    status, why, meta = "cancelled", None, box.get("meta")
                except Exception as e:
                    log.exception(f"scan {rid} failed")
                    status, why, meta = "failed", _plain_error(e), box.get("meta")
                finally:
                    keepalive.cancel()
                    await asyncio.gather(keepalive, return_exceptions=True)
        try:
            stopped = await self.stop(rid) is not False
        except Exception:
            stopped = False
        if not stopped:
            self._unclean.add(rid)
            status, why = "failed", "the scan sandbox couldn't be cleaned up"
        await self._complete(rid, status, why, meta, {})

    async def _outcome_network(self, rid, msg, spec):
        """A scan pinned to one address (hub plan 2B: the target ownership check). Checked here as well as in
        the launcher and the sandbox: a compromised hub mustn't aim the runner at its own network."""
        target = msg.get("target") if isinstance(msg.get("target"), dict) else {}
        verify = msg.get("verify") if isinstance(msg.get("verify"), dict) else {}
        address = target.get("address")
        refused = {"verify": {"ok": False, "reason": "refused_address"}}
        if (netpolicy.check(address, global_only=spec.id == "target.verify") != address
                or not netpolicy.host_ok(target.get("host"), address)
                or (spec.id == "target.verify" and not netpolicy.verify_ok(verify.get("path"), verify.get("body")))):
            return "failed", "the hub sent an address or path this runner refuses", refused
        site = {}
        if "scheme" in verify or "check_cert" in verify:
            # a site file, fetched where the attack goes (hub plan 2C-2b R1): one scheme, a bool for the certificate
            if verify.get("scheme") not in ("https", "http") or not isinstance(verify.get("check_cert"), bool):
                return "failed", "the hub sent an address or path this runner refuses", refused
            site = {"scheme": verify["scheme"], "check_cert": verify["check_cert"]}
        if await asyncio.to_thread(netpolicy.is_local, address):
            return "failed", "that address belongs to this runner; use a runner-local target", refused
        try:
            ok, why = await asyncio.to_thread(self.support)
        except asyncio.CancelledError:
            return "cancelled", None, None
        if not ok:
            return "failed", f"this runner can't sandbox scans: {why}", None
        if not os.path.isfile(os.path.join(self.runner_dir, "shim.py")):
            return "failed", "the scanner pack isn't installed on this server", None
        why = await asyncio.to_thread(pack.integrity_problem, self.runner_dir, [], None, self.trusted_uids)
        if why:
            log.error(f"scan {rid}: scanner pack integrity check failed: {why}")
            return "failed", "the scanner pack's files aren't root-owned and protected on this server", None
        hdr = {"scan_id": spec.id, "target": {"address": address, "host": target.get("host"), "port": target.get("port")},
               "verify": {"path": verify.get("path"), "body": verify.get("body"), **site}, "known": []}
        box = {}
        try:
            await _SWEEP_DONE.wait()
            async with self._other:
                return await asyncio.wait_for(self._run_network(rid, spec, hdr, address, box),
                                              spec.timeout_s + self.run_grace)
        except asyncio.TimeoutError:
            return "timed_out", OUT_OF_TIME, box.get("meta")
        except asyncio.CancelledError:
            return "cancelled", None, box.get("meta")
        except Exception as e:
            log.exception(f"scan {rid} failed")
            return "failed", _plain_error(e), box.get("meta")

    async def _run_network(self, rid, spec, hdr, address, box):
        await self._progress(rid, "scanning", f"running {spec.id} in the sandbox")
        try:
            cmd = sandbox.launch_argv(rid, spec, allow=address)
        except sandbox.Refused as e:
            return "failed", str(e), {"verify": {"ok": False, "reason": "refused_address"}}
        via_launcher = cmd[0] == "sudo"
        proc = await self.launch(cmd)
        try:
            proc.stdin.write(json.dumps(hdr).encode() + b"\n")
            await proc.stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            proc.stdin.close()
        end, any_output, batch, posted = None, False, [], 0
        while True:
            line = await proc.stdout.readline()
            if not line:
                break
            any_output = True
            try:
                obj = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            kind = obj.get("type") if isinstance(obj, dict) else None
            if kind == "meta":
                box["meta"] = obj
            elif kind == "end":
                end = obj
            elif kind == "finding" and spec.id in TARGET_SCANS and len(batch) + posted < MAX_FINDINGS:
                f = validate_finding(obj.get("finding"))
                if f:
                    batch.append(f)
                    if len(batch) >= CHUNK:
                        if not await self._post_findings(rid, batch):
                            return "failed", "couldn't upload findings to the hub", box.get("meta")
                        posted += len(batch)
                        batch = []
        if batch and not await self._post_findings(rid, batch):
            return "failed", "couldn't upload findings to the hub", box.get("meta")
        try:
            await asyncio.wait_for(proc.wait(), 30)
        except asyncio.TimeoutError:
            pass
        if via_launcher and not any_output:
            why = await self._launcher_failure(proc.returncode, network=address is not None)
            if why:
                return "failed", why, box.get("meta")
        if end is None:
            return "failed", "the check stopped without a result", box.get("meta")
        status = end.get("status") if end.get("status") in _END_STATUSES else "failed"
        error = end.get("error")
        return status, (str(error) if error is not None else None), box.get("meta")

    @staticmethod
    async def _launcher_failure(rc, network=False):
        """Why the root launcher (run through sudo) never started the sandbox, or None. 64/77 are the
        launcher's own refusals (a network scan's 77 may be a widened parent slice, which this daemon can
        read itself); sudo itself exits 1, so rc 1 is blamed on it only while sudo -l agrees."""
        if rc == launch_codes.EX_USAGE:
            return LAUNCHER_REFUSED
        if rc == launch_codes.EX_UNSAFE:
            widened = await asyncio.to_thread(sandbox.parent_slice_allow) if network else ""
            if widened:
                return f"a parent slice allows extra addresses ({widened[:120]}); network scans refuse to run"
            return LAUNCHER_UNSAFE
        if rc == 1:
            ok_, why = await asyncio.to_thread(sandbox.launcher_ok, fresh=True)   # never the cached answer
            if not ok_:
                return why
        return None

    async def cancel(self, rid):
        t = self.tasks.get(rid)
        if t:
            t.cancel()


async def sweep_at_start():
    try:
        ok = (await asyncio.to_thread(sandbox.support))[0]
        if ok:
            n = await sandbox.sweep()
            if n:
                log.info(f"Stopped {n} leftover scan sandbox(es) from before the restart")
            if sandbox.as_root() and pack.tool_paths():
                pack.sync_runner_files()      # a non-root daemon can't write /opt: scanners install / update do
    except Exception:
        log.exception("scan sandbox sweep failed")
    finally:
        _SWEEP_DONE.set()
