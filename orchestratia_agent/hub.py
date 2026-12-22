"""Hub communication — HTTP registration, heartbeats, and WebSocket messaging."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import platform
import re
import ssl
import subprocess
import sys
import uuid
from typing import TYPE_CHECKING

import httpx
import websockets

from orchestratia_agent.config import persist_api_key
from orchestratia_agent.session import ManagedSession, get_session_backend
from orchestratia_agent.session_base import SessionBackend
from orchestratia_agent import privilege, session_env, upload_dirs
from orchestratia_agent.system import get_repos_info, get_system_info

if TYPE_CHECKING:
    from orchestratia_agent.main import DaemonState

log = logging.getLogger("orchestratia-agent")


def _session_tmux(session, args: list[str], timeout: int = 5):
    """Run a tmux command against a ManagedSession's tmux, as whoever owns it.

    A restricted session's tmux lives on a different per-user socket, so a bare
    `tmux` call here fails with "can't find pane" — and because subprocess.run
    does not raise on a non-zero exit, the caller logged success and the PTY
    fallback never fired. Task-trigger injection, note delivery and /esc were
    all silently dead for restricted sessions.

    Returns the CompletedProcess so callers can CHECK returncode.
    """
    import subprocess
    handle = getattr(session, "handle", None)
    extra = (getattr(handle, "extra", None) or {})
    run_as = extra.get("run_as")
    if run_as is None:
        argv = ["tmux"] + args
    else:
        argv = ["sudo", "-n", "-u", run_as, "-H",
                extra.get("tmux_path") or "tmux"] + args
    return subprocess.run(argv, capture_output=True, timeout=timeout)


def _git_baseline(working_dir: str) -> dict:
    """Git anchor for a starting session. Never raises into the spawn path."""
    try:
        from orchestratia_agent import git_changes as _gc
        return _gc.baseline(working_dir)
    except Exception:  # noqa: BLE001
        log.exception("git baseline failed")
        return {"is_repo": False}


def _priv_user_for(state, tier: str, project_id: str | None) -> str | None:
    """OS user for a tier+project, or None. Never raises into the spawn path.

    None for a restricted tier means the project is not provisioned; the caller
    treats that as "cannot deliver a confined session" and refuses rather than
    running unconfined.
    """
    try:
        return privilege.resolve_user(tier, project_id, _tier_config(state))
    except Exception:
        return None


def _editor_tier_from(msg: dict) -> str:
    """Pre-0.31 hubs never sent a tier and only offered the locked-down editor."""
    return "standard" if msg.get("privilege_tier") == "standard" else "restricted"


def _editor_capability() -> dict | None:
    """Advertise the zero-touch editor only where it can actually run (Linux amd64/arm64)."""
    from orchestratia_agent import code_server_install
    if platform.system() != "Linux":
        return None
    try:
        code_server_install.arch()
    except code_server_install.InstallError:
        return None
    return {"supported": True, "installed": code_server_install.installed(),
            "version": code_server_install.VERSION}


def _scanners_capability():
    try:
        from orchestratia_agent.scanning import pack
        return pack.capability()
    except Exception:
        return {"scans": [], "sandbox": {"ok": False, "reason": "scanner pack unavailable"}}


def _grants_capability() -> dict:
    """Linux: whether root's policy here allows elevated access grants (a file read, no sudo), so the hub can say
    when an elevated grant to this box gets no sudo. Elsewhere elevated grants don't go through that policy."""
    from orchestratia_agent import ssh_setup
    if not ssh_setup.HELPER_PLATFORM:
        return {}
    return {"grants": {"elevated_allowed": ssh_setup.elevated_allowed()}}


_SCAN_RUNNER = None


def _scan_runner(state):
    global _SCAN_RUNNER
    if _SCAN_RUNNER is None:
        from orchestratia_agent.scanning.runner import HubClient, ScanRunner
        from orchestratia_agent.tls import httpx_verify
        base = state.hub_url.replace("wss://", "https://").replace("ws://", "http://")
        if base.endswith("/ws/server"):
            base = base[: -len("/ws/server")]
        _SCAN_RUNNER = ScanRunner(HubClient(base, state.api_key, httpx_verify(state=state)), _tier_config(state),
                                  send=lambda msg: ws_send(state, msg),
                                  sessions=lambda sid: state.active_sessions.get(sid))
    return _SCAN_RUNNER


def _tier_config(state):
    """Tier config, resolving lazily if startup has not set it yet.

    register_with_hub runs on a code path that returns before normal startup,
    so this must never assume the daemon reached its main loop.
    """
    tc = getattr(state, "tier_config", None)
    if tc is None:
        tc = privilege.load_tier_config(getattr(state, "config", {}) or {})
    return tc


def get_machine_id() -> str:
    """Get a stable OS-level machine identifier.

    - Linux: /etc/machine-id (32 hex chars, unique per OS install)
    - macOS: IOPlatformUUID from IORegistry
    - Windows: MachineGuid from registry
    - Fallback: empty string (will always create a new server record)
    """
    if sys.platform == "linux":
        try:
            return open("/etc/machine-id").read().strip()
        except OSError:
            return ""
    elif sys.platform == "darwin":
        try:
            out = subprocess.check_output(
                ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                text=True, timeout=5,
            )
            for line in out.splitlines():
                if "IOPlatformUUID" in line:
                    # Format: "IOPlatformUUID" = "XXXXXXXX-XXXX-..."
                    return line.split("=", 1)[1].strip().strip('"')
        except Exception:
            pass
        return ""
    elif sys.platform == "win32":
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
            )
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
            winreg.CloseKey(key)
            return value
        except Exception:
            return ""
    return ""


def get_mac_address() -> str:
    """Get the primary MAC address as colon-separated hex."""
    node = uuid.getnode()
    return ":".join(f"{(node >> (8 * i)) & 0xFF:02x}" for i in reversed(range(6)))


async def ws_send(state: DaemonState, msg: dict) -> bool:
    """Send a message on the current WebSocket, silently dropping if disconnected."""
    ws = state.ws_connection
    if ws and not getattr(ws, "close_code", None):
        try:
            await ws.send(json.dumps(msg))
            return True
        except Exception:
            return False
    return False


async def register_with_hub(
    client: httpx.AsyncClient,
    state: DaemonState,
) -> str | None:
    """Register this server with the hub. Returns API key or None."""
    if state.config.get("api_key"):
        state.api_key = state.config["api_key"]
        log.info(f"Using configured API key: {state.api_key[:8]}...")
        return state.api_key

    reg_token = state.config.get("registration_token", "")
    if not reg_token:
        log.error(
            "No api_key and no registration_token in config. "
            "Get a registration token from the Orchestratia dashboard: "
            "Servers -> Register Server"
        )
        return None

    try:
        scanners = await asyncio.to_thread(_scanners_capability)      # systemctl + file reads: off the loop
        payload = {
            "name": state.config.get("server_name", platform.node()),
            "hostname": platform.node(),
            "ip": "0.0.0.0",
            "os": platform.system().lower(),
            "repos": get_repos_info(state.config),
            "system_info": get_system_info(),
            "registration_token": reg_token,
            "machine_id": get_machine_id(),
            "mac_address": get_mac_address(),
            "capabilities": privilege.merge_capabilities(
                state.config.get("capabilities"), _tier_config(state), _editor_capability()
            ) | {"scanners": scanners} | _grants_capability(),
        }

        resp = await client.post(
            f"{state.hub_url}/api/v1/servers/register",
            json=payload,
        )
        if resp.status_code == 401:
            detail = resp.json().get("detail", "Unknown error")
            log.error(f"Failed to register with hub at {state.hub_url}/api/v1/servers/register")
            log.error(f"  HTTP 401: {detail}")
            log.error(f"  Remediation:")
            log.error(f"    1. Check hub_url in config.yaml")
            log.error(f"    2. Verify network: curl -k {state.hub_url}/api/v1/health")
            log.error(f"    3. Ensure the registration token hasn't expired or been used")
            return None
        resp.raise_for_status()
        data = resp.json()
        state.api_key = data["api_key"]
        server_id = data.get("id")
        log.info(f"Registered with hub. Server ID: {server_id}, Key: {state.api_key[:8]}...")

        if state.config_path:
            persist_api_key(state.config_path, state.api_key)
        else:
            log.warning(f"SAVE THIS API KEY to your config.yaml: {state.api_key}")

        return state.api_key
    except httpx.HTTPStatusError as e:
        log.error(f"Failed to register with hub at {state.hub_url}/api/v1/servers/register")
        log.error(f"  HTTP {e.response.status_code}: {e.response.text[:200]}")
        return None
    except httpx.HTTPError as e:
        log.error(f"Failed to register with hub at {state.hub_url}/api/v1/servers/register")
        log.error(f"  Error: {e}")
        log.error(f"  Remediation:")
        log.error(f"    1. Check hub_url in config.yaml")
        log.error(f"    2. Verify network: curl -k {state.hub_url}/api/v1/health")
        return None


async def send_heartbeat(client: httpx.AsyncClient, state: DaemonState) -> bool:
    """Send a heartbeat with system stats to the hub."""
    try:
        scanners = await asyncio.to_thread(_scanners_capability)      # systemctl + file reads: off the loop
        resp = await client.post(
            f"{state.hub_url}/api/v1/servers/heartbeat",
            json={
                "system_info": get_system_info(),
                # Re-advertised every beat so `provision-tier` takes effect on
                # the next heartbeat rather than needing a re-registration.
                "capabilities": privilege.merge_capabilities(
                    state.config.get("capabilities"), _tier_config(state), _editor_capability()
                ) | {"scanners": scanners} | _grants_capability(),
            },
            headers={"X-API-Key": state.api_key},
        )
        resp.raise_for_status()
        return True
    except httpx.HTTPError as e:
        log.warning(f"Heartbeat failed: {e}")
        return False


# How long to wait for the hub's auth_ok. Generous: right after a hub restart or a network
# blip every agent reconnects at once and the hub answers slowly, and an attempt given up
# on too early only adds a retry to that load.
AUTH_REPLY_TIMEOUT = 15.0


async def _discard(ws) -> None:
    """Close an attempt we won't use, so the hub drops it too — it may already have
    authenticated it. Bounded: a hub that doesn't answer the close mustn't hold up the retry,
    and then the socket is dropped outright (a cancelled close leaves it open)."""
    try:
        await asyncio.wait_for(ws.close(), timeout=2)
    except Exception:
        transport = getattr(ws, "transport", None)
        if transport is not None:
            transport.abort()


async def connect_ws(state: DaemonState):
    """Connect to the hub's agent WebSocket."""
    from orchestratia_agent.tls import build_ssl_context
    ws_url = state.hub_url.replace("https://", "wss://").replace("http://", "ws://")
    ssl_ctx = build_ssl_context(state=state)

    target = f"{ws_url}/ws/server"
    log.debug(f"WebSocket connecting to {target}")

    ws = None
    try:
        ws = await websockets.connect(
            target,
            ssl=ssl_ctx if ws_url.startswith("wss") else None,
            ping_interval=30,
            ping_timeout=10,
            max_size=2**20,
        )
        await ws.send(json.dumps({"type": "auth", "api_key": state.api_key}))
        resp = json.loads(await asyncio.wait_for(ws.recv(), timeout=AUTH_REPLY_TIMEOUT))
        if resp.get("type") == "auth_ok":
            log.info("WebSocket connected and authenticated")
            return ws
        else:
            log.error(f"WebSocket auth failed: {resp}")
            await _discard(ws)
            return None
    except Exception as e:
        if ws is not None:
            await _discard(ws)
        log.warning(f"WebSocket connect failed to {target}")
        log.warning(f"  Error: {e.__class__.__name__}: {e}")
        log.debug(f"  SSL verify: disabled, event loop: {type(asyncio.get_event_loop()).__name__}")
        return None


async def heartbeat_loop(client: httpx.AsyncClient, state: DaemonState):
    """Send heartbeats every 30 seconds."""
    while state.running:
        await send_heartbeat(client, state)
        # Sleep in 1s increments so we can exit promptly
        for _ in range(30):
            if not state.running:
                return
            await asyncio.sleep(1)


def _upload_dest_dir() -> "Path":
    """Windows only: %USERPROFILE%\\Orchestratia\\uploads for legacy direct uploads.

    We deliberately avoid %TEMP% because it lives under AppData\\Local\\Temp (hidden
    by default in File Explorer, 8.3 short-names like ABHISH~1). Linux and macOS use
    the daemon user's private upload folder from upload_dirs instead.
    """
    import tempfile
    from pathlib import Path

    user_profile = os.environ.get("USERPROFILE")
    if user_profile:
        return Path(user_profile) / "Orchestratia" / "uploads"
    return Path(tempfile.gettempdir()) / "orchestratia-uploads"


def _legacy_part_name(upload_id: str) -> str:
    safe = re.sub(r"[^0-9A-Za-z_-]", "", upload_id)[:64] or uuid.uuid4().hex
    return f".orchestratia-legacy-{safe}.part"


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def _unlink_at(dfd: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=dfd)          # removes a symlink itself, never its target
    except (FileNotFoundError, IsADirectoryError, PermissionError):
        pass


async def _process_pending_upload(
    client: httpx.AsyncClient, state: DaemonState, item: dict
) -> None:
    """Fetch one queued legacy (<= 10 MB) upload into the daemon user's private upload
    folder and ack back to the hub.

    The folder comes from upload_dirs (owned by the daemon user, 0700, under a parent
    only root or the daemon can write) and is re-checked on its opened fd. The part is
    created O_EXCL|O_NOFOLLOW 0600 relative to that fd, and publish is a no-clobber
    link(): a planted symlink is never followed and no existing file is replaced.
    """
    from orchestratia_agent.dl_helper import candidate_names, valid_name

    upload_id = str(item.get("upload_id") or "")
    download_url = item.get("download_url") or ""
    expected_sha = item.get("sha256")
    if not upload_id or not download_url:
        return
    # Never trust the hub's path hint; only the base name is ever used.
    name = os.path.basename((item.get("filename") or "file").replace("\\", "/"))
    if not valid_name(name):
        await _ack_upload(client, state, upload_id, success=False, error="invalid file name")
        return
    url = f"{state.hub_url}{download_url}" if download_url.startswith("/") else download_url
    if sys.platform == "win32":
        await _process_pending_upload_windows(client, state, upload_id, name, url, expected_sha)
        return

    try:
        folder = upload_dirs.folder_for(None)
    except upload_dirs.UploadDirError as e:
        await _ack_upload(client, state, upload_id, success=False, error=f"upload folder unavailable: {e}")
        return
    try:
        dfd = os.open(folder, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW)
    except OSError as e:
        await _ack_upload(client, state, upload_id, success=False,
                          error=f"upload folder {folder} is not safe: {e.strerror}")
        return
    part = _legacy_part_name(upload_id)
    pfd = None
    try:
        s = os.fstat(dfd)
        if s.st_uid != os.geteuid() or s.st_mode & 0o022:
            await _ack_upload(client, state, upload_id, success=False,
                              error=f"upload folder {folder} is not safe (owner uid {s.st_uid}, "
                                    f"mode {oct(s.st_mode & 0o777)})")
            return
        _unlink_at(dfd, part)                # our own leftover from a crash, or a planted name
        pfd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        sha = hashlib.sha256()
        size = 0
        async with client.stream("GET", url, headers={"X-API-Key": state.api_key}) as resp:
            resp.raise_for_status()
            async for chunk in resp.aiter_bytes(64 * 1024):
                _write_all(pfd, chunk)
                sha.update(chunk)
                size += len(chunk)
        os.fsync(pfd)
        if expected_sha and sha.hexdigest() != expected_sha:
            await _ack_upload(client, state, upload_id, success=False, error="sha256 mismatch")
            return
        pst = os.fstat(pfd)
        published = None
        for cand in candidate_names(name):
            try:
                os.link(part, cand, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
            except FileExistsError:
                continue
            got = os.stat(cand, dir_fd=dfd, follow_symlinks=False)
            if (got.st_dev, got.st_ino) != (pst.st_dev, pst.st_ino):
                _unlink_at(dfd, cand)
                await _ack_upload(client, state, upload_id, success=False,
                                  error="upload folder changed during delivery")
                return
            published = cand
            break
        if published is None:
            await _ack_upload(client, state, upload_id, success=False, error="no free file name left")
            return
        dest = os.path.join(folder, published)
        log.info(f"Direct upload delivered: {published} ({size} B) → {dest}")
        await _ack_upload(client, state, upload_id, success=True, path=dest)
    except httpx.HTTPError as e:
        await _ack_upload(client, state, upload_id, success=False, error=f"download failed: {e}")
    except OSError as e:
        await _ack_upload(client, state, upload_id, success=False, error=f"write failed: {e}")
    finally:
        if pfd is not None:
            os.close(pfd)
        _unlink_at(dfd, part)                # after publish the file lives on under its name
        os.close(dfd)


async def _process_pending_upload_windows(client, state, upload_id: str, name: str, url: str,
                                          expected_sha: str | None) -> None:
    """Windows: the profile folder (not world-writable like /tmp); rename() there refuses
    to replace an existing file, which makes the publish no-clobber."""
    from orchestratia_agent.dl_helper import candidate_names

    dest_dir = _upload_dest_dir()
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        await _ack_upload(client, state, upload_id, success=False, error=f"mkdir failed: {e}")
        return
    tmp_path = dest_dir / _legacy_part_name(upload_id)
    try:
        sha = hashlib.sha256()
        size = 0
        async with client.stream("GET", url, headers={"X-API-Key": state.api_key}) as resp:
            resp.raise_for_status()
            with open(tmp_path, "wb") as f:
                async for chunk in resp.aiter_bytes(64 * 1024):
                    f.write(chunk)
                    sha.update(chunk)
                    size += len(chunk)
        if expected_sha and sha.hexdigest() != expected_sha:
            await _ack_upload(client, state, upload_id, success=False, error="sha256 mismatch")
            return
        for cand in candidate_names(name):
            try:
                os.rename(tmp_path, dest_dir / cand)
            except FileExistsError:
                continue
            dest = dest_dir / cand
            log.info(f"Direct upload delivered: {cand} ({size} B) → {dest}")
            await _ack_upload(client, state, upload_id, success=True, path=str(dest))
            return
        await _ack_upload(client, state, upload_id, success=False, error="no free file name left")
    except httpx.HTTPError as e:
        await _ack_upload(client, state, upload_id, success=False, error=f"download failed: {e}")
    except OSError as e:
        await _ack_upload(client, state, upload_id, success=False, error=f"write failed: {e}")
    finally:
        try:
            tmp_path.unlink()
        except OSError:
            pass


async def _ack_upload(
    client: httpx.AsyncClient,
    state: DaemonState,
    upload_id: str,
    success: bool,
    path: str | None = None,
    error: str | None = None,
) -> None:
    try:
        body: dict = {"success": success}
        if path:
            body["path"] = path
        if error:
            body["error"] = error
        resp = await client.post(
            f"{state.hub_url}/api/v1/server/files/{upload_id}/ack",
            json=body,
            headers={"X-API-Key": state.api_key},
        )
        resp.raise_for_status()
    except httpx.HTTPError as e:
        log.warning(f"Ack failed for upload {upload_id[:8]}: {e}")


# 10 MB cap (matches hub side). Agents reject larger files before upload.
_PULL_MAX_SIZE = 10 * 1024 * 1024


async def _process_pending_pull(
    client: httpx.AsyncClient, state: DaemonState, item: dict
) -> None:
    """Read a requested file from local disk and stream it back to the hub."""
    from pathlib import Path

    download_id = item.get("download_id") or ""
    raw_path = item.get("path") or ""
    if not download_id or not raw_path:
        return

    # Permissive path handling: expand ~, resolve, but refuse anything that
    # isn't an existing regular file the agent can read.
    try:
        p = Path(os.path.expanduser(raw_path)).resolve()
    except Exception as e:
        await _fail_pull(client, state, download_id, f"path resolution failed: {e}")
        return

    if not p.exists():
        await _fail_pull(client, state, download_id, f"file not found: {raw_path}")
        return
    if not p.is_file():
        await _fail_pull(client, state, download_id, f"not a regular file: {raw_path}")
        return

    try:
        size = p.stat().st_size
    except OSError as e:
        await _fail_pull(client, state, download_id, f"stat failed: {e}")
        return

    if size > _PULL_MAX_SIZE:
        await _fail_pull(
            client, state, download_id,
            f"file too large ({size} B > {_PULL_MAX_SIZE // (1024*1024)} MB cap)",
        )
        return

    try:
        with open(p, "rb") as f:
            files = {"file": (p.name, f, "application/octet-stream")}
            resp = await client.post(
                f"{state.hub_url}/api/v1/server/files/pulls/{download_id}/upload",
                files=files,
                headers={"X-API-Key": state.api_key},
                timeout=120,
            )
        if resp.status_code >= 400:
            await _fail_pull(client, state, download_id, f"upload rejected: {resp.status_code} {resp.text[:200]}")
            return
        log.info(f"Direct pull delivered: {p} ({size} B)")
    except httpx.HTTPError as e:
        await _fail_pull(client, state, download_id, f"upload failed: {e}")
    except OSError as e:
        await _fail_pull(client, state, download_id, f"read failed: {e}")


async def _fail_pull(
    client: httpx.AsyncClient,
    state: DaemonState,
    download_id: str,
    error: str,
) -> None:
    try:
        resp = await client.post(
            f"{state.hub_url}/api/v1/server/files/pulls/{download_id}/fail",
            json={"error": error},
            headers={"X-API-Key": state.api_key},
        )
        resp.raise_for_status()
    except httpx.HTTPError as e:
        log.warning(f"Pull-fail report failed for {download_id[:8]}: {e}")
    log.info(f"Direct pull failed: {error}")


async def pending_pulls_loop(client: httpx.AsyncClient, state: DaemonState):
    """Poll the hub for file-pull requests and stream the files back."""
    url = f"{state.hub_url}/api/v1/server/files/pulls/pending"
    headers = {"X-API-Key": state.api_key}

    while state.running:
        try:
            resp = await client.get(url, headers=headers, timeout=10)
            if resp.status_code == 200:
                items = resp.json() or []
                for item in items:
                    if not state.running:
                        return
                    await _process_pending_pull(client, state, item)
        except httpx.HTTPError as e:
            log.debug(f"pending_pulls poll failed: {e}")
        except Exception as e:
            log.warning(f"pending_pulls loop error: {e}")

        for _ in range(3):
            if not state.running:
                return
            await asyncio.sleep(1)


async def pending_uploads_loop(client: httpx.AsyncClient, state: DaemonState):
    """Poll the hub for pending direct uploads and download them to disk.

    Uses a 3s interval — fast enough for responsive UX, slow enough that
    load stays trivial. Each iteration fetches the pending list and
    processes entries serially (preserves order, avoids concurrent writes
    to the same destination).
    """
    url = f"{state.hub_url}/api/v1/server/files/pending"
    headers = {"X-API-Key": state.api_key}

    while state.running:
        try:
            resp = await client.get(url, headers=headers, timeout=10)
            if resp.status_code == 200:
                items = resp.json() or []
                for item in items:
                    if not state.running:
                        return
                    await _process_pending_upload(client, state, item)
        except httpx.HTTPError as e:
            log.debug(f"pending_uploads poll failed: {e}")
        except Exception as e:
            log.warning(f"pending_uploads loop error: {e}")

        # Sleep in 1s increments so we can exit promptly
        for _ in range(3):
            if not state.running:
                return
            await asyncio.sleep(1)


def _get_tmux_name(session: "ManagedSession") -> str | None:
    """Extract tmux session name from a ManagedSession."""
    tmux_name = getattr(session.handle, "tmux_name", None) if hasattr(session, "handle") else None
    if not tmux_name:
        tmux_name = getattr(session, "tmux_name", None)
    return tmux_name


def _inject_text(session: "ManagedSession", text: str, send_enter: bool = True):
    """Inject text into a session reliably.

    For tmux: uses send-keys -l (literal) for the text, then a separate
    send-keys Enter command. This prevents special character interpretation.
    For non-tmux: uses direct PTY write with \\r (not \\n).
    """
    import subprocess

    tmux_name = _get_tmux_name(session)

    if tmux_name and sys.platform != "win32":
        try:
            # Send text literally (no key interpretation)
            r = _session_tmux(session, ["send-keys", "-t", tmux_name, "-l", text])
            if r.returncode != 0:
                raise RuntimeError(
                    f"tmux send-keys failed: {r.stderr.decode(errors='replace').strip()}"
                )
            if send_enter:
                # Send Enter separately (as a named key, not literal)
                r = _session_tmux(session, ["send-keys", "-t", tmux_name, "Enter"])
                if r.returncode != 0:
                    raise RuntimeError(
                        f"tmux Enter failed: {r.stderr.decode(errors='replace').strip()}"
                    )
            log.debug(f"Injected text via tmux send-keys -l to {tmux_name}")
        except Exception as e:
            log.warning(f"tmux send-keys failed ({e}), falling back to PTY write")
            data = text.encode()
            if send_enter:
                data += b"\r"
            session.write_input(data)
    else:
        # Fallback: direct PTY write — use \r not \n
        data = text.encode()
        if send_enter:
            data += b"\r"
        session.write_input(data)


def _inject_escape(session: "ManagedSession"):
    """Send Escape key to a session."""
    import subprocess

    tmux_name = _get_tmux_name(session)

    if tmux_name and sys.platform != "win32":
        try:
            r = _session_tmux(session, ["send-keys", "-t", tmux_name, "Escape"])
            if r.returncode != 0:
                raise RuntimeError(
                    f"tmux Escape failed: {r.stderr.decode(errors='replace').strip()}"
                )
        except Exception as e:
            log.warning(f"tmux Escape failed ({e}), falling back to PTY write")
            session.write_input(b"\x1b")
    else:
        session.write_input(b"\x1b")


_BOX_TOP = "\u2554" + "\u2550" * 54 + "\u2557"
_BOX_BOTTOM = "\u255a" + "\u2550" * 54 + "\u255d"
_TERM_CTRL = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b.?|[\x00-\x1f\x7f-\x9f]")


def _box_text(value, n: int) -> str:
    """A pushed string as one plain line for a notification box: escape sequences and control characters
    (C0, C1 — line breaks included) dropped, then cut to n characters."""
    return _TERM_CTRL.sub("", value if isinstance(value, str) else "")[:n]


def _task_label(msg: dict, n: int) -> str:
    """How a notification box names a pushed task. The box is written to the session's pane — Claude's input — so
    a title the hub marks untrusted (a task filed from a security finding: scanner-derived text) is never written;
    the task key and "security finding" are."""
    if "title" in (msg.get("untrusted_fields") or []):
        ref = _box_text(msg.get("key"), 24) or "#" + _box_text(msg.get("task_id"), 8)
        return f"{ref} (security finding)"
    return '"' + _box_text(msg.get("title"), n) + '"'


def _pending_approval_notice(msg: dict) -> str:
    task_id = _box_text(msg.get("task_id"), 8)
    return (
        f"\r\n\033[38;2;212;114;47m{_BOX_TOP}\r\n"
        f"\u2551  ORCHESTRATIA: Task pending approval                 \u2551\r\n"
        f"\u2551  #{task_id}: {_task_label(msg, 40)}                     \r\n"
        f"\u2551  Waiting for admin to approve before starting...      \r\n"
        f"{_BOX_BOTTOM}\033[0m\r\n"
    )


def _rejected_notice(msg: dict) -> str:
    return (
        f"\r\n\033[38;2;220;50;50m{_BOX_TOP}\r\n"
        f"\u2551  ORCHESTRATIA: Task rejected by admin                 \u2551\r\n"
        f"\u2551  {_task_label(msg, 45)}                                       \r\n"
        f"\u2551  Reason: {_box_text(msg.get('reason') or 'No reason given', 40)}                                \r\n"
        f"{_BOX_BOTTOM}\033[0m\r\n"
    )


def _inject_task_trigger(state: "DaemonState", session: "ManagedSession", task_id: str):
    """Inject a user prompt into the session to trigger task pickup."""
    message = (
        "A new task has been assigned to you via Orchestratia. "
        "Please run `orchestratia task check` to see the details "
        "and begin working on it."
    )
    _inject_text(session, message, send_enter=True)
    log.info(f"Injected task trigger for task #{task_id[:8]}")


async def ws_receive_loop(ws, state: DaemonState):
    """Receive messages from hub and dispatch to session handlers."""
    backend = state.backend

    def _make_ws_sender(st: DaemonState):
        async def sender(msg: dict) -> bool:
            return await ws_send(st, msg)
        return sender

    def _on_session_close(session_id: str):
        session = state.active_sessions.pop(session_id, None)
        # A secret must not outlive the session it was issued for.
        _release_session_keys(state, session_id, session)
        # Trigger architecture scan if session had a working directory
        if session and hasattr(session, 'working_directory') and session.working_directory:
            project_id = getattr(session, 'project_id', '') or ''
            asyncio.create_task(_run_architecture_scan(
                state, session.working_directory, session_id, project_id, "session_closed",
            ))

    sender = _make_ws_sender(state)

    try:
        while state.running:
            raw = await ws.recv()
            msg = json.loads(raw)
            msg_type = msg.get("type")

            if msg_type == "session_start":
                session_id = msg.get("session_id")
                working_dir = msg.get("working_directory")
                cols = msg.get("cols", 120)
                rows = msg.get("rows", 40)
                project_id = msg.get("project_id")
                # Hub may supply explicit agent_type (used for folder pre-trust).
                agent_type = msg.get("agent_type")
                role = msg.get("role") or "worker"
                privilege_tier = msg.get("privilege_tier") or "standard"
                log.info(
                    f"Hub requests session start: {session_id[:8]} "
                    f"(agent_type={agent_type or 'auto'}, role={role}, "
                    f"tier={privilege_tier})"
                )

                try:
                    # NO SECRET GOES IN HERE. env_vars becomes `tmux
                    # new-session -e K=V`, i.e. argv, and /proc/<pid>/cmdline is
                    # world-readable with no hidepid — and a tmux server
                    # outlives the session it was started for, so anything put
                    # here leaks for the life of the server. A production API
                    # key sat readable by every local account for 14 weeks
                    # exactly this way.
                    #
                    # standard   -> since 0.35.0 its own session token goes to a
                    #               0600 file of the daemon user; only the PATH
                    #               travels in argv.
                    # restricted -> runs as a different user that cannot read
                    #               config.yaml, so its scoped token goes to a
                    #               0600 file ACL'd to that user, and only the
                    #               PATH travels in argv.
                    env_vars, key_file, delivered = session_env.session_env(
                        state.hub_url, session_id, privilege_tier, msg.get("session_token"),
                        (_priv_user_for(state, privilege_tier, project_id) or "")
                        if privilege_tier == "restricted" else "")
                    if not delivered:
                        log.error(
                            f"Refusing session {session_id[:8]}: could not "
                            f"deliver its scoped key without putting it in argv"
                        )
                        await ws_send(state, {
                            "type": "session_error",
                            "session_id": session_id,
                            "error": "could not deliver session credential securely",
                        })
                        continue

                    handle = backend.spawn(
                        session_id, working_dir, cols, rows,
                        env_vars=env_vars, project_id=project_id,
                        privilege_tier=privilege_tier,
                        tier_config=_tier_config(state),
                    )
                    if handle:
                        # Compute the resolved working_dir so fs operations
                        # sandbox correctly. backend.spawn may have fallen
                        # back to $HOME if the requested dir didn't exist.
                        # spawn() already resolved and AUTHORISED this. Re-deriving
                        # it here (with a $HOME fallback) would report a directory
                        # outside the granted workspaces for a restricted session.
                        resolved_cwd = (handle.extra or {}).get("cwd") or ""
                        if not resolved_cwd:
                            resolved_cwd = working_dir or os.path.expanduser("~")
                            if not os.path.isdir(resolved_cwd):
                                resolved_cwd = os.path.expanduser("~")
                        session = ManagedSession(
                            session_id, handle, backend, sender,
                            on_close=_on_session_close,
                            working_dir=resolved_cwd,
                        )
                        session.key_file = key_file
                        state.active_sessions[session_id] = session
                        await session.start_reader()

                        # Pre-trust the working dir so Claude Code launches
                        # keystroke-free (no folder-trust dialog).
                        try:
                            from orchestratia_agent.claude_trust import ensure_folder_trusted
                            ensure_folder_trusted(resolved_cwd, agent_type)
                        except Exception:
                            log.exception(
                                f"claude_trust: pre-trust failed for {session_id[:8]}"
                            )

                        await ws_send(state, {
                            "type": "session_started",
                            "session_id": session_id,
                            "pid": handle.pid,
                            "tmux_name": handle.tmux_name or "",
                            # Report the actual cwd the agent spawned with so
                            # the hub can populate sessions.working_directory
                            # if it was empty. Source of truth for the editor.
                            "working_dir": resolved_cwd,
                            # The tier actually honoured and the OS user it ran
                            # as — what happened, not what was asked for.
                            "privilege_tier": privilege_tier,
                            "run_as": (handle.extra or {}).get("run_as"),
                            # Anchor for "what changed during this session".
                            # Without it, a later diff cannot separate the
                            # agent's work from whatever was already there.
                            "git_baseline": _git_baseline(resolved_cwd),
                        })
                    else:
                        await ws_send(state, {
                            "type": "session_error",
                            "session_id": session_id,
                            "error": "Failed to spawn session",
                        })
                except Exception as e:
                    log.error(f"Session spawn crashed for {session_id[:8]}: {e}", exc_info=True)
                    await ws_send(state, {
                        "type": "session_error",
                        "session_id": session_id,
                        "error": f"Spawn exception: {e}",
                    })

            elif msg_type == "session_input":
                session_id = msg.get("session_id")
                b64_data = msg.get("data", "")
                session = state.active_sessions.get(session_id)
                if session and not session.closed and b64_data:
                    raw_bytes = base64.b64decode(b64_data)
                    log.debug(f"session_input: session={session_id[:8]}, bytes={repr(raw_bytes)}, closed={session.closed}")
                    session.write_input(raw_bytes)
                elif not session:
                    log.warning(f"session_input: session {session_id[:8]} not found in active_sessions")
                elif session.closed:
                    log.warning(f"session_input: session {session_id[:8]} is closed")

            elif msg_type == "session_resize":
                session_id = msg.get("session_id")
                cols = msg.get("cols", 120)
                rows = msg.get("rows", 40)
                session = state.active_sessions.get(session_id)
                if session and not session.closed:
                    session.resize(cols, rows)

            elif msg_type == "session_close":
                session_id = msg.get("session_id")
                session = state.active_sessions.get(session_id)
                if session and not session.closed:
                    log.info(f"Graceful close requested for session {session_id[:8]}")
                    session.close_graceful()

            elif msg_type == "session_kill":
                session_id = msg.get("session_id")
                session = state.active_sessions.get(session_id)
                if session and not session.closed:
                    log.info(f"Force kill requested for session {session_id[:8]}")
                    session.kill_force()

            elif msg_type == "session_recovered_ack":
                # Hub tells us the real UUID for an orphaned tmux session.
                # Re-key active_sessions so hub→daemon messages (session_input etc.) work.
                tmux_name = msg.get("tmux_name", "")
                real_id = msg.get("session_id", "")
                if tmux_name and real_id and tmux_name in state.active_sessions:
                    session = state.active_sessions.pop(tmux_name)
                    session.session_id = real_id
                    state.active_sessions[real_id] = session
                    log.info(f"Re-keyed orphaned session {tmux_name} → {real_id[:8]}")
                    # Now that the session has a real UUID, start the reader
                    # so output is tagged with the correct session_id.
                    if session.reader_task is None or session.reader_task.done():
                        await session.start_reader()
                        session.send_sigwinch()
                        log.info(f"Started reader for recovered session {real_id[:8]}")

            elif msg_type == "session_exit_copy_mode":
                session_id = msg.get("session_id")
                session = state.active_sessions.get(session_id)
                if session and not session.closed:
                    session.exit_copy_mode()

            elif msg_type == "capture_scrollback":
                session_id = msg.get("session_id")
                session = state.active_sessions.get(session_id)
                if session and not session.closed:
                    lines = session.capture_scrollback()
                    if lines is not None:
                        await ws_send(state, {
                            "type": "scrollback_captured",
                            "session_id": session_id,
                            "lines": lines,
                        })
                    else:
                        await ws_send(state, {
                            "type": "scrollback_captured",
                            "session_id": session_id,
                            "lines": [],
                            "error": "Could not capture scrollback",
                        })

            elif msg_type == "task_assigned":
                target_session_id = msg.get("session_id")
                task_id = msg.get("task_id", "")
                title = msg.get("title", "")
                from_name = msg.get("from_session_name", "Unknown")
                priority = msg.get("priority", "normal")
                pending_approval = msg.get("pending_approval", False)
                require_plan = msg.get("require_plan", False)

                session = state.active_sessions.get(target_session_id)
                if session and not session.closed:
                    if pending_approval:
                        # Show notification only — wait for admin approval. The box is written to the pane's
                        # input, so a title the hub marks untrusted is never in it (final review I4).
                        notification = _pending_approval_notice(msg)
                        session.write_notification(notification)
                        log.info(f"Task #{task_id[:8]} pending approval, notification shown in session {target_session_id[:8]}")
                    elif require_plan:
                        # Plan mode: tell the worker to analyze before executing
                        message = (
                            "A new task has been assigned to you via Orchestratia in PLAN MODE. "
                            "You must analyze the task and submit a plan before executing. "
                            "Please run `orchestratia task check` to see the details."
                        )
                        _inject_text(session, message, send_enter=True)
                        log.info(f"Task #{task_id[:8]} assigned in plan mode to session {target_session_id[:8]}")
                    else:
                        # Auto-trigger: inject user message into Claude session
                        _inject_task_trigger(state, session, task_id)
                        log.info(f"Auto-triggered task #{task_id[:8]} in session {target_session_id[:8]}")

            elif msg_type == "task_approved":
                session_id = msg.get("session_id")
                task_id = msg.get("task_id", "")
                session = state.active_sessions.get(session_id)
                if session and not session.closed:
                    _inject_task_trigger(state, session, task_id)
                    log.info(f"Task #{task_id[:8]} approved, triggered in session {session_id[:8]}")

            elif msg_type == "task_rejected":
                session_id = msg.get("session_id")  # orchestrator's session
                reason = msg.get("reason", "No reason given")
                title = msg.get("title", "Unknown")
                session = state.active_sessions.get(session_id)
                if session and not session.closed:
                    notification = _rejected_notice(msg)
                    session.write_notification(notification)
                    log.info(f"Task '{title}' rejected, notification sent to session {session_id[:8]}")

            elif msg_type == "intervention_response":
                session_id = msg.get("session_id")
                response = msg.get("response", "")
                task_id = msg.get("task_id", "")
                session = state.active_sessions.get(session_id) if session_id else None
                if session and not session.closed:
                    _inject_text(session, response, send_enter=True)
                    log.info(f"Injected intervention response into session {session_id[:8]}")

            elif msg_type == "task_note":
                session_id = msg.get("session_id")
                content = msg.get("content", "")
                urgent = msg.get("urgent", False)
                author = msg.get("author", "")
                task_id = msg.get("task_id", "")

                session = state.active_sessions.get(session_id) if session_id else None
                if session and not session.closed:
                    if urgent:
                        # Urgent: Esc + delay + inject (still PTY for now —
                        # MCP push is async on Claude's reasoning cadence,
                        # urgent notes want to interrupt the current TUI loop)
                        async def _urgent_note(s, c, a):
                            _inject_escape(s)
                            await asyncio.sleep(2)
                            message = f"URGENT NOTE from {a}: {c}"
                            _inject_text(s, message, send_enter=True)
                        asyncio.create_task(_urgent_note(session, content, author))
                        log.info(f"Urgent note injected into session {session_id[:8]}")
                    else:
                        # Non-urgent: queue for PTY delivery on next idle flush.
                        pending = state.pending_notes.setdefault(session_id, [])
                        pending.append({"content": content, "author": author})
                        log.info(f"Non-urgent note queued for session {session_id[:8]}")

            # Phase 3a: push-on-mention via the dependency graph. Same MCP
            # delivery semantics as `task_note` but flagged so the agent
            # can tell "upstream changed" from "new work for me".
            elif msg_type == "note_for_session":
                target_session_id = msg.get("target_session_id")
                content = msg.get("content", "")
                author = msg.get("author", "")
                mentioned_via = msg.get("mentioned_via", "")
                # Deliver via the PTY note queue. Prefix the body so the
                # receiving agent can tell context apart.
                session = state.active_sessions.get(target_session_id) if target_session_id else None
                if session and not session.closed:
                    pending = state.pending_notes.setdefault(target_session_id, [])
                    pending.append({
                        "content": (
                            f"[upstream] {content}" if mentioned_via == "dependency" else content
                        ),
                        "author": author or "hub",
                    })
                    log.info(
                        f"note_for_session queued for {target_session_id[:8]} "
                        f"(via={mentioned_via or 'direct'})"
                    )

            # Phase 3a: ask_agent → target session receives the question via
            # MCP. The intervention is already in the hub DB; the target
            # agent reads its inbox and replies via existing intervention
            # response tool, which the asker sees in its inbox.
            elif msg_type == "intervention_for_session":
                target_session_id = msg.get("target_session_id")
                question = msg.get("question", "")
                source = msg.get("source", "")
                # Surface the ask inline via the PTY so the agent sees it.
                session = state.active_sessions.get(target_session_id) if target_session_id else None
                if session and not session.closed:
                    pending = state.pending_notes.setdefault(target_session_id, [])
                    pending.append({
                        "content": f"[ask from {source or 'agent'}] {question}",
                        "author": "hub",
                    })
                    log.info(
                        f"intervention_for_session queued for {target_session_id[:8]} "
                        f"(source={source})"
                    )

            elif msg_type == "task_updated":
                session_id = msg.get("session_id")
                task_id = msg.get("task_id", "")
                session = state.active_sessions.get(session_id) if session_id else None
                if session and not session.closed:
                    async def _task_update_inject(s):
                        _inject_escape(s)
                        await asyncio.sleep(2)
                        message = (
                            "The task spec has been updated by the orchestrator. "
                            "Please run `orchestratia task check` to see the latest details."
                        )
                        _inject_text(s, message, send_enter=True)
                    asyncio.create_task(_task_update_inject(session))
                    log.info(f"Task update notification injected into session {session_id[:8]}")

            elif msg_type == "plan_approved":
                session_id = msg.get("session_id")
                task_id = msg.get("task_id", "")
                session = state.active_sessions.get(session_id) if session_id else None
                if session and not session.closed:
                    message = (
                        "Your plan has been approved. Proceed with execution. "
                        "Run `orchestratia task check` for the full task details."
                    )
                    _inject_text(session, message, send_enter=True)
                    log.info(f"Plan approved, injected into session {session_id[:8]}")

            elif msg_type == "plan_revision":
                session_id = msg.get("session_id")
                feedback = msg.get("feedback", "")
                task_id = msg.get("task_id", "")
                session = state.active_sessions.get(session_id) if session_id else None
                if session and not session.closed:
                    async def _plan_revision_inject(s, fb):
                        _inject_escape(s)
                        await asyncio.sleep(2)
                        message = (
                            f"Plan revision requested. Feedback: {fb} "
                            "Please run `orchestratia task check` to review and resubmit."
                        )
                        _inject_text(s, message, send_enter=True)
                    asyncio.create_task(_plan_revision_inject(session, feedback))
                    log.info(f"Plan revision injected into session {session_id[:8]}")

            elif msg_type == "code_review_fix_request":
                session_id = msg.get("session_id")
                task_id = msg.get("task_id", "")
                prompt = msg.get("prompt", "")
                attempt = msg.get("attempt", 1)
                max_retries = msg.get("max_retries", 2)
                score = msg.get("score", 0)
                session = state.active_sessions.get(session_id) if session_id else None
                if session and not session.closed:
                    async def _review_fix_inject(s, p):
                        _inject_escape(s)
                        await asyncio.sleep(2)
                        _inject_text(s, p, send_enter=True)
                    asyncio.create_task(_review_fix_inject(session, prompt))
                    log.info(
                        f"Code review fix request injected into session {session_id[:8]} "
                        f"(attempt {attempt}/{max_retries}, score={score})"
                    )
                else:
                    log.warning(
                        f"Code review fix request for task {task_id[:8]}: "
                        f"session {(session_id or 'none')[:8]} not found or closed"
                    )

            elif msg_type == "task_status_update":
                session_id = msg.get("session_id")
                task_id = msg.get("task_id", "")
                title = msg.get("title", "")
                status_label = msg.get("status_label", msg.get("status", ""))
                summary = msg.get("summary", "")
                session = state.active_sessions.get(session_id) if session_id else None
                if session and not session.closed:
                    parts = [f"Task '{title}' (#{task_id[:8]}) {status_label}."]
                    if summary:
                        parts.append(f"Summary: {summary}")
                    parts.append("Run `orchestratia task list` to see current status.")
                    message = " ".join(parts)

                    async def _status_update_inject(s, m):
                        _inject_escape(s)
                        await asyncio.sleep(2)
                        _inject_text(s, m, send_enter=True)
                    asyncio.create_task(_status_update_inject(session, message))
                    log.info(f"Task status update ({msg.get('status')}) injected into orchestrator session {session_id[:8]}")

            elif msg_type == "tunnel_open":
                from orchestratia_agent.tunnel import open_tunnel
                tunnel_id = msg.get("tunnel_id")
                target_host = msg.get("target_host", "127.0.0.1")
                target_port = msg.get("target_port", 22)
                if tunnel_id:
                    asyncio.create_task(open_tunnel(tunnel_id, target_host, target_port, sender))

            elif msg_type == "tunnel_data":
                tunnel_id = msg.get("tunnel_id")
                b64_data = msg.get("data", "")
                if tunnel_id and b64_data:
                    from orchestratia_agent import s2s_tunnel
                    if s2s_tunnel.owns(tunnel_id):
                        # S2S: data from hub → local TCP socket (source role)
                        await s2s_tunnel.write_data(tunnel_id, b64_data)
                    else:
                        # Regular tunnel (target role). An id we don't have at
                        # all is answered with tunnel_closed so the far end —
                        # source or target — drops its orphan.
                        from orchestratia_agent.tunnel import write_tunnel_data
                        await write_tunnel_data(tunnel_id, b64_data, sender)

            elif msg_type == "tunnel_ready":
                # Target confirmed TCP connection — unblock source relay
                tunnel_id = msg.get("tunnel_id")
                if tunnel_id:
                    from orchestratia_agent import s2s_tunnel
                    s2s_tunnel.mark_ready(tunnel_id)

            elif msg_type in ("tunnel_close", "tunnel_closed", "tunnel_error"):
                # Hub relays a close/refusal from the peer (tunnel_error: the hub
                # refused an s2s_tunnel_open, e.g. grant not active).
                tunnel_id = msg.get("tunnel_id")
                if tunnel_id:
                    from orchestratia_agent import s2s_tunnel
                    reason = msg.get("reason") or msg.get("error") or msg_type
                    if s2s_tunnel.owns(tunnel_id):
                        s2s_tunnel.handle_remote_close(tunnel_id, reason)
                    elif msg_type != "tunnel_error":
                        from orchestratia_agent.tunnel import close_tunnel
                        close_tunnel(tunnel_id)

            elif msg_type == "code_server_start":
                session_id = msg.get("session_id")
                project_id = msg.get("project_id")
                working_dir = msg.get("working_directory")
                relay_url = msg.get("relay_url") or state.config.get("relay_url")
                if session_id and project_id and working_dir and relay_url:
                    asyncio.create_task(_handle_code_server_start(
                        state, session_id, project_id, working_dir, relay_url,
                        _editor_tier_from(msg)))
                else:
                    log.warning("code_server_start missing fields (need session_id, "
                                "project_id, working_directory, relay_url)")
                    if session_id:
                        await ws_send(state, {"type": "editor_status", "session_id": session_id,
                                              "state": "error",
                                              "reason": "the hub sent an incomplete editor request"})

            elif msg_type == "code_server_stop":
                session_id = msg.get("session_id")
                if session_id:
                    asyncio.create_task(_handle_code_server_stop(
                        session_id, msg.get("project_id"), state))

            # ── SSH Access Grant Messages ──
            # All ssh_setup helpers are synchronous and shell out to
            # `sudo`. Calling them directly from this async receive loop
            # blocks the event loop, which causes `subprocess.run(...,
            # timeout=10)` inside them to time out spuriously even when
            # the underlying sudo command finished in milliseconds (the
            # pipe-reader threads and the asyncio selector compete for
            # event-loop time and the wait deadlocks). The fix is to run
            # them on the default thread executor — subprocess.run inside
            # a worker thread is the standard Python pattern.
            elif msg_type == "setup_ssh_access":
                await _target_grant_push(msg)

            elif msg_type == "revoke_ssh_access":
                await _revoke_target_grant(state, sender, msg.get("grant_id", ""))

            elif msg_type == "grant_ssh_access":
                await _source_grant_push(msg, sender)

            elif msg_type == "revoke_grant_access":
                await _source_grant_revoke(msg)

            elif msg_type == "git_changes":
                request_id = msg.get("request_id")
                if request_id:
                    asyncio.create_task(_handle_git_changes(state, sender, msg))

            elif msg_type == "download_stat":
                if msg.get("request_id"):
                    asyncio.create_task(_handle_download_stat(state, sender, msg))

            elif msg_type == "download_open":
                if msg.get("request_id") and msg.get("relay_url"):
                    from orchestratia_agent import downloads as _dl
                    from orchestratia_agent.tls import build_ssl_context
                    asyncio.create_task(_dl.open_download(
                        msg, _tier_config(state), state.api_key, build_ssl_context(state=state),
                        sessions=state.active_sessions))

            elif msg_type == "upload_prepare":
                if msg.get("request_id"):
                    asyncio.create_task(_handle_upload_prepare(state, sender, msg))

            elif msg_type == "upload_open":
                if msg.get("request_id") and msg.get("relay_url") and msg.get("upload_id"):
                    from orchestratia_agent import uploads as _ul
                    from orchestratia_agent.tls import build_ssl_context
                    asyncio.create_task(_ul.open_upload(
                        msg, _tier_config(state), state.api_key, build_ssl_context(state=state),
                        sessions=state.active_sessions))

            elif msg_type == "upload_cancel":
                if msg.get("upload_id"):
                    from orchestratia_agent import uploads as _ul
                    asyncio.create_task(_ul.cancel(msg, _tier_config(state), sessions=state.active_sessions))

            elif msg_type == "remote_exec":
                request_id = msg.get("request_id")
                command = msg.get("command", "")
                if request_id and command:
                    asyncio.create_task(_handle_remote_exec(
                        sender, request_id, command,
                        msg.get("privilege_tier") or "standard",
                        _tier_config(state),
                        msg.get("project_id"),
                    ))

            elif msg_type in ("fs_list_dir", "fs_read_file", "fs_write_file", "fs_stat"):
                # Editor side-panel filesystem ops. All scoped to the
                # session's working_dir via fs_handler safety checks.
                request_id = msg.get("request_id")
                session_id = msg.get("session_id")
                if request_id and session_id:
                    asyncio.create_task(_handle_fs_request(state, sender, msg_type, request_id, session_id, msg))

            # ── File Transfer Messages ──
            elif msg_type == "file_offer":
                from orchestratia_agent.file_transfer import handle_file_offer
                asyncio.create_task(handle_file_offer(msg, sender))

            elif msg_type == "file_send_start":
                from orchestratia_agent.file_transfer import send_file
                transfer_id = msg.get("transfer_id", "")
                file_path = msg.get("file_path", "")
                if transfer_id and file_path:
                    asyncio.create_task(send_file(file_path, transfer_id, sender))

            elif msg_type == "file_accepted":
                from orchestratia_agent.file_transfer import resolve_outbound
                transfer_id = msg.get("transfer_id", "")
                if transfer_id:
                    resolve_outbound(transfer_id, {"status": "accepted"})

            elif msg_type == "file_rejected":
                from orchestratia_agent.file_transfer import resolve_outbound
                transfer_id = msg.get("transfer_id", "")
                if transfer_id:
                    resolve_outbound(transfer_id, {
                        "status": "rejected",
                        "reason": msg.get("reason", ""),
                    })

            elif msg_type == "file_chunk":
                from orchestratia_agent.file_transfer import handle_file_chunk
                handle_file_chunk(msg)

            elif msg_type == "file_complete":
                from orchestratia_agent.file_transfer import handle_file_complete
                asyncio.create_task(handle_file_complete(msg, sender))

            elif msg_type == "file_ack":
                from orchestratia_agent.file_transfer import resolve_outbound
                transfer_id = msg.get("transfer_id", "")
                if transfer_id:
                    resolve_outbound(transfer_id, {
                        "status": "completed",
                        "sha256_verified": msg.get("sha256_verified", False),
                    })

            elif msg_type == "file_error":
                from orchestratia_agent.file_transfer import (
                    resolve_outbound,
                    _cleanup_incoming,
                )
                transfer_id = msg.get("transfer_id", "")
                if transfer_id:
                    resolve_outbound(transfer_id, {
                        "status": "failed",
                        "error": msg.get("error", "Unknown error"),
                    })
                    _cleanup_incoming(transfer_id)

            elif msg_type == "approval_rules_updated":
                log.info("Approval rules updated by hub, refreshing cache")
                asyncio.create_task(_refresh_rules_cache(state))

            elif msg_type == "scan_architecture":
                # On-demand scan requested by hub
                working_dir = msg.get("working_directory", "")
                session_id = msg.get("session_id", "")
                project_id = msg.get("project_id", "")
                if working_dir:
                    asyncio.create_task(_run_architecture_scan(
                        state, working_dir, session_id, project_id, "on_demand",
                    ))

            elif msg_type == "scan_run":
                asyncio.create_task(_scan_runner(state).handle(msg))

            elif msg_type == "scan_cancel":
                asyncio.create_task(_scan_runner(state).cancel(str(msg.get("run_id") or "")))

            elif msg_type == "pong":
                pass

    except websockets.exceptions.ConnectionClosed:
        log.warning("WebSocket connection closed by hub")
    except asyncio.CancelledError:
        pass
    except Exception as e:
        log.error(f"WebSocket receive error: {e}")


async def report_alive_sessions(state: DaemonState):
    """After WS reconnect, report alive sessions and discover orphaned sessions.

    Handles both tmux (Linux) and pty-host (Windows) session persistence.
    For tmux: orphaned sessions use tmux names (not UUIDs), so they go through
    session_recovered -> session_recovered_ack flow to get real UUIDs.
    For pty-host: session IDs are already UUIDs, so they can be reattached
    and reported directly.
    """
    backend = state.backend

    def _make_ws_sender(st: DaemonState):
        async def sender(msg: dict) -> bool:
            return await ws_send(st, msg)
        return sender

    def _on_session_close(session_id: str):
        state.active_sessions.pop(session_id, None)
        _release_session_keys(state, session_id, None)

    sender = _make_ws_sender(state)

    # 1. Check existing tracked sessions — try to reattach dead ones
    dead = []
    surviving_ids = backend.discover_surviving_sessions()
    is_pty_host = hasattr(backend, "_connected")  # PtyHostSessionBackend

    # Injected into recovered sessions. NO SECRET: `tmux setenv K V` puts the
    # value in that command's argv, and `tmux show-environment` then hands it to
    # anything that can reach the same tmux server. The API key used to be here
    # "in case it changed" — but the CLI reads config.yaml and lets it win over
    # the environment precisely so a rotated key is picked up without this.
    recovery_env = {
        "ORCHESTRATIA_HUB_URL": state.hub_url,
    }

    for sid, s in list(state.active_sessions.items()):
        if not s.is_alive():
            if s.tmux_name and s.tmux_name in surviving_ids:
                handle = backend.reattach(sid, s.tmux_name, 120, 40, env_vars=recovery_env)
                if handle:
                    # Recover working_dir for editor fs.* operations:
                    # prefer tmux pane cwd, fall back to /proc/{pid}/cwd.
                    rec_cwd = _tmux_pane_cwd(s.tmux_name) or _proc_cwd(handle.pid)
                    new_session = ManagedSession(
                        sid, handle, backend, sender,
                        on_close=_on_session_close,
                        working_dir=rec_cwd,
                    )
                    state.active_sessions[sid] = new_session
                    await new_session.start_reader()
                    log.info(f"Reattached to surviving tmux session {s.tmux_name} for {sid[:8]} (cwd={rec_cwd or 'unknown'})")
                    continue
            elif is_pty_host and sid in surviving_ids:
                handle = backend.reattach(sid, sid, 120, 40, env_vars=recovery_env)
                if handle:
                    rec_cwd = _proc_cwd(handle.pid)
                    new_session = ManagedSession(
                        sid, handle, backend, sender,
                        on_close=_on_session_close,
                        working_dir=rec_cwd,
                    )
                    state.active_sessions[sid] = new_session
                    await new_session.start_reader()
                    log.info(f"Reattached to surviving pty-host session {sid[:8]} (cwd={rec_cwd or 'unknown'})")
                    continue
            dead.append(sid)

    for sid in dead:
        session = state.active_sessions.pop(sid)
        session.closed = True
        backend.close_handle(session.handle)
        log.info(f"Cleaned up dead session {sid[:8]}")

    # 2. Discover orphaned sessions not tracked by us
    orphaned: set[str] = set()  # track keys reported via session_recovered
    tracked_ids = set(state.active_sessions.keys())
    tracked_tmux = {s.tmux_name for s in state.active_sessions.values() if s.tmux_name}

    for surviving_id in surviving_ids:
        if is_pty_host:
            # pty-host: session IDs are UUIDs — can reattach and report directly
            if surviving_id not in tracked_ids:
                log.info(f"Found orphaned pty-host session: {surviving_id[:8]}")
                handle = backend.reattach(surviving_id, surviving_id, 120, 40, env_vars=recovery_env)
                if handle:
                    rec_cwd = _proc_cwd(handle.pid)
                    new_session = ManagedSession(
                        surviving_id, handle, backend, sender,
                        on_close=_on_session_close,
                        working_dir=rec_cwd,
                    )
                    state.active_sessions[surviving_id] = new_session
                    # pty-host sessions already have UUID IDs — start reader immediately
                    await new_session.start_reader()
                    await ws_send(state, {
                        "type": "session_started",
                        "session_id": surviving_id,
                        "pid": handle.pid,
                        "recovered": True,
                        "tmux_name": "",
                        "working_dir": rec_cwd,
                    })
                    orphaned.add(surviving_id)
        else:
            # tmux: surviving_id is a tmux session name, not a UUID
            if surviving_id not in tracked_tmux:
                log.info(f"Found orphaned tmux session: {surviving_id}")
                handle = backend.reattach(surviving_id, surviving_id, 120, 40, env_vars=recovery_env)
                if handle:
                    rec_cwd = _tmux_pane_cwd(surviving_id) or _proc_cwd(handle.pid)
                    new_session = ManagedSession(
                        surviving_id, handle, backend, sender,
                        on_close=_on_session_close,
                        working_dir=rec_cwd,
                    )
                    state.active_sessions[surviving_id] = new_session
                    # Don't start reader yet — it would send output with tmux_name
                    # as session_id, which isn't a valid UUID.  The reader will be
                    # started in the session_recovered_ack handler after the hub
                    # tells us the real UUID.
                    await ws_send(state, {
                        "type": "session_recovered",
                        "tmux_name": surviving_id,
                        "pid": handle.pid,
                        "working_dir": rec_cwd,
                    })
                    orphaned.add(surviving_id)

    # 3. Report alive sessions (skip orphans — already reported above)
    alive = [sid for sid in state.active_sessions if sid not in orphaned]
    if alive:
        log.info(f"Reporting {len(alive)} alive session(s) to hub")
        for sid in alive:
            session = state.active_sessions[sid]
            await ws_send(state, {
                "type": "session_started",
                "session_id": sid,
                "pid": session.pid,
                "recovered": True,
                "tmux_name": session.tmux_name or "",
                "working_dir": getattr(session, "working_dir", ""),
            })
    # Ensure readers are running and trigger redraw for all recovered sessions.
    # Skip tmux orphans — their reader will start when session_recovered_ack
    # arrives with the real UUID.  pty-host orphans already have readers started.
    for sid, session in state.active_sessions.items():
        if sid in orphaned and not is_pty_host:
            continue
        if session.reader_task is None or session.reader_task.done():
            log.info(f"Restarting reader for session {sid[:8]}")
            await session.start_reader()
        session.send_sigwinch()

    # Restore SSH access grants after reconnect
    await _restore_grants(state, sender)


_revoke_reconciles: set = set()      # strong refs: a fire-and-forget task must not be garbage-collected mid-run

# Grant pushes and the reconcile's apply step are serialised by one lock, and every push bumps a generation. A
# reconcile notes the generation before it fetches its list and applies the list only if no push landed meanwhile:
# a list fetched before a push must never undo it (remove a key it just added, tear down a listener it just made).
_grant_sync = {"gen": 0, "lock": None, "loop": None}


def _grant_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    if _grant_sync["loop"] is not loop:          # one lock per event loop (tests run several loops)
        _grant_sync["lock"], _grant_sync["loop"] = asyncio.Lock(), loop
    return _grant_sync["lock"]


def _grant_generation() -> int:
    return _grant_sync["gen"]


async def _target_grant_push(msg: dict):
    """setup_ssh_access: add the grant's key (and, elevated, the rule where the policy allows it)."""
    from orchestratia_agent import ssh_setup as _ssh
    grant_id = msg.get("grant_id", "")
    pub_key = msg.get("ssh_public_key", "")
    priv_level = msg.get("privilege_level", "standard")
    if not (grant_id and pub_key):
        return
    async with _grant_lock():
        _grant_sync["gen"] += 1
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, _ssh.setup_authorized_key, pub_key, grant_id, priv_level)
        if priv_level == "elevated":
            await loop.run_in_executor(None, _ssh.setup_sudoers, priv_level)


async def _source_grant_push(msg: dict, sender):
    """grant_ssh_access (source role): store the private key, start the TCP listener."""
    from orchestratia_agent import ssh_setup as _ssh
    from orchestratia_agent import s2s_tunnel
    grant_id = msg.get("grant_id", "")
    priv_key = msg.get("ssh_private_key", "")
    bind_port = msg.get("local_bind_port", 0)
    target_port = msg.get("target_port", 22)
    if not (grant_id and priv_key and bind_port):
        return
    async with _grant_lock():
        _grant_sync["gen"] += 1
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, _ssh.store_private_key, grant_id, priv_key)
        await loop.run_in_executor(None, _ssh.clean_known_hosts, bind_port)
        asyncio.create_task(s2s_tunnel.setup_grant(grant_id, bind_port, target_port, sender))


async def _source_grant_revoke(msg: dict):
    """revoke_grant_access (source role): remove the private key, stop the listener."""
    from orchestratia_agent import ssh_setup as _ssh
    from orchestratia_agent import s2s_tunnel
    grant_id = msg.get("grant_id", "")
    if not grant_id:
        return
    async with _grant_lock():
        _grant_sync["gen"] += 1
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, _ssh.remove_private_key, grant_id)
        asyncio.create_task(s2s_tunnel.teardown_grant(grant_id))


async def _revoke_target_grant(state: DaemonState, sender, grant_id: str):
    """Target role: remove the revoked grant's key at once. On Linux elevated access follows the hub's list: a
    reconcile clears it only when no other live grant is elevated (the old unconditional removal took it from every
    remaining elevated grant). Elsewhere the old unconditional removal stays."""
    from orchestratia_agent import ssh_setup as _ssh
    if not grant_id:
        return
    async with _grant_lock():
        _grant_sync["gen"] += 1
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, _ssh.remove_authorized_key, grant_id)
        if not _ssh.HELPER_PLATFORM:
            await loop.run_in_executor(None, _ssh.remove_sudoers)
    if _ssh.HELPER_PLATFORM:
        task = asyncio.create_task(_reconcile_grants(state, sender))
        _revoke_reconciles.add(task)
        task.add_done_callback(_revoke_reconciles.discard)


async def _restore_grants(state: DaemonState, sender):
    """Compatibility wrapper — historical name, called from the WS reconnect
    path. Now just dispatches to the reconciling implementation."""
    await _reconcile_grants(state, sender)


# Reconciliation cadence — every 60s the daemon refetches authoritative
# grant state from the hub and converges local state to match. Catches
# missed WS pushes (grant_ssh_access / revoke_grant_access lost between
# the hub and the daemon's WS), which is the bug class that produced the
# stale-listener case on staging.kritis.io (2026-05-24). See
# orchestratia_agent/s2s_tunnel.py docstring for the symptom signature.
_GRANT_RECONCILE_INTERVAL = 60.0


async def _reconcile_grants(state: DaemonState, sender):
    """Fetch authoritative grant state from the hub and converge local state.

    Two-direction reconciliation:
      1. For grants the hub says we have but we don't (or where our
         port/key drifted) → setup_grant. setup_grant is itself idempotent
         and tears down conflicts on the port — see its docstring.
      2. For source-role grants we hold a listener for but the hub no
         longer lists → teardown_grant. This is the half that was missing
         before: WS push reliability was assumed, so a lost
         `revoke_grant_access` left a phantom listener forever.

    Target role: converge_target (ssh_setup) applies the hub's target grants
    through the root-owned grant helper, only for what changed. It runs only
    after an HTTP 200 list (any other answer returns early), and that list is
    authoritative: a tagged grant key the hub no longer lists is removed. A
    missed target revoke is NOT harmless once the source drops its private key:
    a source-side session may have copied that key, so the login would outlive
    the grant. Keys added by hand carry no orchestratia-grant tag and are never
    touched.
    """
    try:
        import httpx
        from orchestratia_agent.tls import httpx_verify

        fetched_at_gen = _grant_generation()     # a push after this makes the list we fetch stale
        async with httpx.AsyncClient(verify=httpx_verify(state=state)) as client:
            resp = await client.get(
                f"{state.hub_url}/api/v1/server/access-grants",
                headers={"X-API-Key": state.api_key},
                timeout=10,
            )
            if resp.status_code != 200:
                log.warning(f"Failed to fetch grants for reconcile: HTTP {resp.status_code}")
                return

            grants = resp.json() or []
            if not isinstance(grants, list) or not all(isinstance(g, dict) for g in grants):
                log.warning("Grant reconcile: the hub's answer isn't a grant list; nothing changed")
                return

        async with _grant_lock():
            if _grant_generation() != fetched_at_gen:
                log.info("Grant reconcile: a grant push landed while the list was being fetched; this list is "
                         "stale and is discarded (the next reconcile applies a fresh one)")
                return

            from orchestratia_agent.ssh_setup import converge_target, store_private_key, remove_private_key
            from orchestratia_agent import s2s_tunnel

            # Closes that couldn't be sent while the WS was down.
            await s2s_tunnel.flush_unsent_closes()

            # Run blocking ssh_setup calls in the default executor — see
            # the matching comment in ws_receive_loop. Calling them
            # synchronously here would block the WS handshake completion
            # and cause subprocess.run(timeout=10) inside them to
            # deadlock spuriously.
            loop = asyncio.get_running_loop()

            # Compute the diff between hub-authoritative state and our
            # local state BEFORE doing any work, so logging shows a clear
            # before/after even if individual setup/teardown ops fail.
            hub_source_grant_ids = {
                g["grant_id"] for g in grants if g["role"] == "source"
            }
            local_source_grant_ids = s2s_tunnel.active_grant_ids()
            stale_source_grants = local_source_grant_ids - hub_source_grant_ids

            # ── (2) Tear down phantom source-side listeners ───────────
            for stale_gid in stale_source_grants:
                log.warning(
                    f"Reconcile: tearing down phantom source listener for "
                    f"grant {stale_gid[:8]} (hub no longer lists it — "
                    f"likely a missed revoke push)"
                )
                await s2s_tunnel.teardown_grant(stale_gid)
                # Also remove the privkey so the source can't accidentally
                # still attempt outbound SSH if a tunnel listener is
                # recreated under the same grant id.
                try:
                    await loop.run_in_executor(None, remove_private_key, stale_gid)
                except Exception:
                    log.debug(f"Reconcile: privkey cleanup failed for {stale_gid[:8]}", exc_info=True)

            # ── (1) Set up / refresh grants from the hub ──────────────
            source_count = 0
            for g in grants:
                grant_id = g["grant_id"]
                role = g["role"]

                if role == "source":
                    priv_key = g.get("ssh_private_key", "")
                    bind_port = g.get("local_bind_port", 0)
                    target_port = g.get("target_port", 22)
                    if priv_key and bind_port:
                        await loop.run_in_executor(None, store_private_key, grant_id, priv_key)
                        # setup_grant is idempotent — safe to call every
                        # reconcile cycle. It re-creates the listener
                        # only when state actually drifted.
                        await s2s_tunnel.setup_grant(grant_id, bind_port, target_port, sender)
                        source_count += 1

            # Target role: one call; it uses sudo only for what changed (no change -> no sudo at all), and
            # elevated access follows this list (on while any target grant here is elevated).
            target_desired = {g["grant_id"]: (g.get("ssh_public_key", ""), g.get("privilege_level", "standard"))
                              for g in grants if g["role"] == "target" and g.get("ssh_public_key")}
            target_calls = await loop.run_in_executor(None, converge_target, target_desired)
            target_count = len(target_desired)

            # Log only when something actually happened — reconcile runs
            # on a 60s timer and would otherwise flood the journal.
            if source_count or target_calls or stale_source_grants:
                log.info(
                    f"Reconciled: {source_count} source + {target_count} target grants active; "
                    f"{len(stale_source_grants)} stale source grants torn down. "
                    f"Live tunnels: {s2s_tunnel.active_grants_snapshot()}"
                )

    except Exception as e:
        log.warning(f"Grant reconcile failed: {e}")


async def grant_reconcile_loop(state: DaemonState, sender_factory):
    """Periodic reconciler. sender_factory returns the current ws_send
    bound to whatever WS connection is live (it can change across
    reconnects). Sleeps gracefully across `state.running=False`."""
    while state.running:
        try:
            await asyncio.sleep(_GRANT_RECONCILE_INTERVAL)
            if not state.running:
                break
            # Don't run reconcile if WS is currently down — the WS
            # reconnect path will run _restore_grants itself.
            if state.ws_connection is None:
                continue
            await _reconcile_grants(state, sender_factory())
        except asyncio.CancelledError:
            break
        except Exception:
            log.exception("grant_reconcile_loop iteration crashed")


# ── Approval rules cache + permission log flush ──────────────────


def _get_rules_cache_path(state: DaemonState = None) -> str:
    """Return path to the local rules cache file.

    Fixed filename — previously keyed by md5(api_key)[:12] which broke
    on API-key rotation (e.g. re-registering via the installer): the
    daemon loaded the new key, wrote its cache to a different filename
    than the hook read from. Stable filename means hook and daemon
    always agree regardless of rotation state.
    """
    tmp_dir = os.environ.get("TMPDIR", os.environ.get("TEMP", os.environ.get("TMP", "/tmp")))
    return os.path.join(tmp_dir, "orchestratia-rules.json")


def _get_permlog_path(state: DaemonState = None) -> str:
    """Return path to the local permission log file. See _get_rules_cache_path."""
    tmp_dir = os.environ.get("TMPDIR", os.environ.get("TEMP", os.environ.get("TMP", "/tmp")))
    return os.path.join(tmp_dir, "orchestratia-permlog.jsonl")


async def _refresh_rules_cache(state: DaemonState):
    """Fetch approval rules from hub and write to local cache file."""
    try:
        import httpx
        hub_url = state.hub_url.replace("wss://", "https://").replace("ws://", "http://")
        if hub_url.endswith("/ws/server"):
            hub_url = hub_url[: -len("/ws/server")]
        url = f"{hub_url}/api/v1/server/approval-rules"

        from orchestratia_agent.tls import httpx_verify
        async with httpx.AsyncClient(timeout=10, verify=httpx_verify(state=state)) as client:
            resp = await client.get(url, headers={"X-API-Key": state.api_key})
            if resp.status_code == 200:
                rules = resp.json()
                cache_path = _get_rules_cache_path(state)
                with open(cache_path, "w") as f:
                    json.dump(rules, f)
                log.info(f"Refreshed approval rules cache: {len(rules)} rules → {cache_path}")
            else:
                log.warning(f"Failed to fetch approval rules: HTTP {resp.status_code}")
    except Exception as e:
        log.warning(f"Failed to refresh approval rules cache: {e}")


async def permlog_flush_loop(state: DaemonState):
    """Periodically flush permission log entries to the hub API."""
    while state.running:
        await asyncio.sleep(5)
        log_path = _get_permlog_path(state)
        try:
            if not os.path.exists(log_path):
                continue
            with open(log_path, "r") as f:
                lines = f.readlines()
            if not lines:
                continue

            # Truncate the file immediately to avoid re-sending
            with open(log_path, "w") as f:
                pass

            # Parse log entries
            entries = []
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

            if not entries:
                continue

            # POST to hub
            import httpx
            hub_url = state.hub_url.replace("wss://", "https://").replace("ws://", "http://")
            if hub_url.endswith("/ws/server"):
                hub_url = hub_url[: -len("/ws/server")]
            url = f"{hub_url}/api/v1/server/permissions/log"

            from orchestratia_agent.tls import httpx_verify
            async with httpx.AsyncClient(timeout=10, verify=httpx_verify(state=state)) as client:
                resp = await client.post(
                    url,
                    headers={"X-API-Key": state.api_key, "Content-Type": "application/json"},
                    json={"entries": entries},
                )
                if resp.status_code == 201:
                    log.debug(f"Flushed {len(entries)} permission log entries to hub")
                else:
                    log.warning(f"Permission log flush failed: HTTP {resp.status_code}")
        except Exception as e:
            log.debug(f"Permission log flush error: {e}")


async def ws_connection_loop(state: DaemonState):
    """Maintain the WebSocket connection with automatic reconnection."""
    backoff = 1

    while state.running:
        ws = await connect_ws(state)
        if ws:
            state.ws_connection = ws
            backoff = 1
            await report_alive_sessions(state)
            # Fetch approval rules on connect (non-blocking)
            asyncio.create_task(_refresh_rules_cache(state))
            await ws_receive_loop(ws, state)
            state.ws_connection = None
            log.info("WebSocket disconnected, will reconnect...")
        else:
            log.warning(f"WebSocket connect failed, retrying in {backoff}s...")

        if not state.running:
            break

        await asyncio.sleep(backoff)
        backoff = min(backoff * 2, 30)


def _tmux_pane_cwd(tmux_name: str, run_as: str | None = None) -> str:
    """Query tmux for the active pane's current working directory.

    Recovered sessions don't carry their original spawn-time cwd through
    a daemon restart. Without it, the editor's fs.* operations fail with
    session_not_found. tmux tracks pane cwd in its own state, so we can
    pull it back at reattach time. Returns "" on any failure.
    """
    if not tmux_name:
        return ""
    try:
        argv = ["tmux", "display-message", "-p", "-t", tmux_name,
                "#{pane_current_path}"]
        if run_as is not None:
            # A restricted session's tmux lives on a different per-user socket.
            argv = ["sudo", "-n", "-u", run_as, "-H"] + argv
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=2,
        )
        if result.returncode == 0:
            cwd = result.stdout.strip()
            if cwd and os.path.isdir(cwd):
                return cwd
    except (subprocess.TimeoutExpired, OSError, FileNotFoundError):
        pass
    return ""


def _proc_cwd(pid: int) -> str:
    """Read /proc/{pid}/cwd on Linux — fallback for non-tmux recoveries.

    Works for both POSIX backend (when not using tmux) and pty-host children.
    Returns "" on Windows or any failure.
    """
    if not pid or pid <= 0:
        return ""
    try:
        cwd = os.readlink(f"/proc/{pid}/cwd")
        if cwd and os.path.isdir(cwd):
            return cwd
    except (OSError, FileNotFoundError):
        pass
    return ""


async def _handle_fs_request(state: DaemonState, sender, msg_type: str, request_id: str, session_id: str, msg: dict):
    """Dispatch a filesystem operation for the editor side panel.

    Resolution order for the filesystem sandbox root:
      1. msg["working_dir"]  — the hub's stored sessions.working_directory.
         This is the source of truth: bulletproof across daemon restarts,
         machine reboots, and platform differences (no /proc, no tmux
         needed on Windows).
      2. session.working_dir — agent's local state, populated at spawn
         time or recovered from tmux pane info / /proc. Only used as a
         fallback for sessions where the hub hasn't backfilled yet.

    The agent still independently validates the path exists and is a
    directory before any operation — a malicious hub message cannot
    list / unless / actually exists as a real dir (which it always
    does, so this is more about catching bugs than security).
    """
    from orchestratia_agent import fs_handler

    result_type = f"{msg_type}_result"
    session = state.active_sessions.get(session_id)

    if not session:
        await sender({
            "type": result_type,
            "request_id": request_id,
            "ok": False,
            "error": "session_not_found",
        })
        return

    explicit_root = (msg.get("root") or "").strip()
    hub_cwd = (msg.get("working_dir") or "").strip()
    local_cwd = getattr(session, "working_dir", "") or ""

    # Resolution order:
    #   1. msg["root"] — user explicitly navigated outside working_dir
    #      (e.g. browsing /tmp). Must be absolute + an existing directory.
    #      OS user permissions enforce the actual access boundary; we just
    #      validate it's a real path before handing it to fs_handler.
    #   2. msg["working_dir"] — hub-authoritative session root
    #   3. session.working_dir — agent-local fallback
    if explicit_root and os.path.isabs(explicit_root) and os.path.isdir(explicit_root):
        root = explicit_root
    elif hub_cwd and os.path.isdir(hub_cwd):
        root = hub_cwd
    elif local_cwd and os.path.isdir(local_cwd):
        root = local_cwd
    else:
        await sender({
            "type": result_type,
            "request_id": request_id,
            "ok": False,
            "error": "working_dir_unset",
        })
        return

    # If the hub didn't have a cwd yet but we resolved one locally, mirror
    # it back so the hub can backfill sessions.working_directory. Only do
    # this for project-scope requests (no explicit_root) so user navigation
    # away from the project doesn't accidentally re-root the session.
    if not explicit_root and not hub_cwd and root == local_cwd:
        asyncio.create_task(sender({
            "type": "session_working_dir",
            "session_id": session_id,
            "working_dir": local_cwd,
        }))

    rel_path = msg.get("path", "")

    try:
        loop = asyncio.get_running_loop()
        if msg_type == "fs_list_dir":
            result = await loop.run_in_executor(None, fs_handler.list_dir, root, rel_path)
        elif msg_type == "fs_read_file":
            result = await loop.run_in_executor(None, fs_handler.read_file, root, rel_path)
        elif msg_type == "fs_write_file":
            content = msg.get("content", "")
            expected_sha256 = msg.get("expected_sha256")
            result = await loop.run_in_executor(
                None, fs_handler.write_file, root, rel_path, content, expected_sha256,
            )
        elif msg_type == "fs_stat":
            result = await loop.run_in_executor(None, fs_handler.stat, root, rel_path)
        else:
            result = {"ok": False, "error": "unknown_op"}
    except Exception as e:
        log.error(f"fs_handler {msg_type} crashed: {e}", exc_info=True)
        result = {"ok": False, "error": "internal_error"}

    response = {"type": result_type, "request_id": request_id, **result}
    await sender(response)


# Editor session_id -> (workspace, run_as). Needed at close to diff against the baseline;
# the stop message carries only ids.
_editor_workspaces: dict[str, tuple] = {}
_editor_reaper_task = None


def _ensure_editor_reaper(state: DaemonState):
    """Start the idle reaper once, lazily (first editor open)."""
    global _editor_reaper_task
    if _editor_reaper_task is None or _editor_reaper_task.done():
        _editor_reaper_task = asyncio.create_task(_editor_reaper_loop(state))


async def _editor_reaper_loop(state: DaemonState):
    """Stop code-servers idle past the threshold and drop their relay bridges.

    Idle is activity-based (code_server.reap_idle) — a presence check would never
    fire because code-server holds its WS open."""
    from orchestratia_agent import code_server, relay_client
    while getattr(state, "running", True):
        await asyncio.sleep(60)
        try:
            for sid in code_server.reap_idle(code_server.running_sessions()):
                await _handle_code_server_stop(sid, None, state)
                await ws_send(state, {"type": "editor_status", "session_id": sid,
                                      "state": "stopped", "reason": "idle"})
                log.info("editor idle-stopped: session %s", sid[:8])
        except Exception:
            log.exception("editor reaper error")


# Editor starts still in progress, and those the hub stopped before they finished.
# A stop can arrive while a start is downloading or waiting for code-server to
# listen, when there is nothing registered yet for it to stop; without this the start
# carried on and left an editor running for a session that no longer existed.
_editor_starts: set[str] = set()
_editor_starts_stopped: set[str] = set()


class _EditorStartStopped(Exception):
    """The hub stopped this editor while it was starting."""


def _raise_if_stopped(session_id: str) -> None:
    if session_id in _editor_starts_stopped:
        raise _EditorStartStopped(session_id)


async def _handle_code_server_start(state: DaemonState, session_id: str,
                                    project_id: str, working_dir: str, relay_url: str,
                                    tier: str = "restricted"):
    """Start code-server for an editor session and bridge it to the relay tier.

    Every outcome is reported to the hub as `editor_status` — a refusal that is only
    logged leaves the session in `starting` and the user watching a spinner. The one
    exception is a start the hub stopped midway: that session is already closed, so
    the start is abandoned quietly. Its process (if any) and evidence entry were
    already released by the stop handler, which runs before the start notices."""
    _editor_starts.add(session_id)
    try:
        await _run_code_server_start(state, session_id, project_id, working_dir, relay_url, tier)
    except _EditorStartStopped:
        log.info("editor start for %s abandoned: the session was stopped", session_id[:8])
    finally:
        _editor_starts.discard(session_id)
        _editor_starts_stopped.discard(session_id)


async def _run_code_server_start(state: DaemonState, session_id: str, project_id: str,
                                 working_dir: str, relay_url: str, tier: str):
    from orchestratia_agent import code_server, code_server_install, relay_client, privilege

    async def status(st: str, reason: str = "") -> None:
        await ws_send(state, {"type": "editor_status", "session_id": session_id,
                              "state": st, "reason": reason})

    tc = _tier_config(state)
    try:
        if tier == "standard" and not code_server_install.installed():
            await status("preparing", "Preparing the editor (first time on this server)")
            await asyncio.get_running_loop().run_in_executor(None, code_server_install.ensure)
        _raise_if_stopped(session_id)
        port = code_server.start(session_id, project_id, working_dir, tier, tc,
                                 hub_url=getattr(state, "hub_url", "") or "")
        await _wait_until_serving(session_id, status)
    except _EditorStartStopped:
        raise
    except code_server_install.InstallError as e:
        _raise_if_stopped(session_id)
        log.error("editor install failed for %s: %s", session_id[:8], e.reason)
        await status("error", e.reason)
        return
    except (code_server.EditorStartError, privilege.PrivilegeError) as e:
        # A stop mid-wait kills the process, which surfaces here as "exited".
        _raise_if_stopped(session_id)
        log.error("code_server_start refused for %s: %s", session_id[:8], e)
        code_server.stop(session_id)
        await status("error", str(e))
        return
    except Exception as e:  # noqa: BLE001 — any failure must reach the user
        log.exception("code_server_start failed for %s", session_id[:8])
        code_server.stop(session_id)
        await status("error", f"could not start the editor: {e}")
        return
    # An editor has no PTY recording, so its audit evidence is the git diff it
    # leaves behind. Capture the BEFORE state now; the hub stores it write-once.
    # Run as the project user: git in a workspace we do not own can execute
    # repo-controlled code, which is the whole point of the tier.
    # code_server.start() resolves the project user internally, so resolve it
    # again here rather than assume a name: git must run AS that user, not as the
    # daemon — a workspace we do not own can execute repo-controlled code, which
    # is the entire reason the tier exists.
    editor_user = None
    if tier != "standard":
        try:
            editor_user = privilege.resolve_user("restricted", project_id, tc)
        except Exception:  # noqa: BLE001
            editor_user = None
    working_dir = os.path.expanduser(working_dir)
    _editor_workspaces[session_id] = (working_dir, editor_user)
    try:
        from orchestratia_agent import git_changes
        base = await asyncio.get_running_loop().run_in_executor(
            None, lambda: git_changes.baseline(working_dir, editor_user))
        sent_ok = await ws_send(state, {"type": "editor_evidence",
                                        "session_id": session_id,
                                        "git_baseline": base})
        log.info("editor baseline for %s: repo=%s sent=%s",
                 session_id[:8], base.get("is_repo"), sent_ok)
    except Exception as e:  # noqa: BLE001
        log.warning("editor baseline failed for session %s: %s", session_id[:8], e)
    _raise_if_stopped(session_id)          # the baseline above can take a while
    _ensure_editor_reaper(state)
    from orchestratia_agent.tls import build_ssl_context
    ssl_ctx = build_ssl_context(state=state)
    relay_client.connect(
        session_id, relay_url, state.api_key, port,
        on_activity=lambda: code_server.note_activity(session_id),
        ssl_ctx=ssl_ctx,
    )
    log.info("editor started: session %s project %s (%s) -> relay", session_id[:8], project_id[:12], tier)
    await status("ready")


# The dashboard gives up on a start it hears nothing about for 20s, so a slow start
# says so well before that.
SLOW_START_NOTICE_S = 5.0


async def _wait_until_serving(session_id: str, status) -> None:
    """Block until code-server accepts connections; raise EditorStartError if it
    exits first or never does. See code_server.check_serving."""
    from orchestratia_agent import code_server
    loop = asyncio.get_running_loop()
    started = loop.time()
    told = False
    while not code_server.check_serving(session_id):
        _raise_if_stopped(session_id)
        waited = loop.time() - started
        if waited >= code_server.STARTUP_TIMEOUT:
            raise code_server.EditorStartError(
                f"the editor did not start within {int(code_server.STARTUP_TIMEOUT)}s")
        if not told and waited >= SLOW_START_NOTICE_S:
            await status("preparing", "Starting the editor…")
            told = True
        await asyncio.sleep(0.1)


async def _handle_code_server_stop(session_id: str, project_id: str | None,
                                   state=None):
    """Tear down one editor session's relay bridge; stop code-server when the
    project has no more live editor sessions."""
    from orchestratia_agent import code_server, relay_client

    if session_id in _editor_starts:
        _editor_starts_stopped.add(session_id)   # the start abandons itself; see above

    # Snapshot the diff BEFORE tearing anything down — this is the session's only
    # audit evidence, and a close frequently happens with nobody watching
    # (idle-stop, grant expiry, revocation), so it has to be pushed rather than
    # waited for.
    ws = _editor_workspaces.pop(session_id, None)
    if ws and state is not None:
        workspace, run_as = ws
        try:
            from orchestratia_agent import git_changes
            changes = await asyncio.get_running_loop().run_in_executor(
                None, lambda: git_changes.collect(workspace, "", run_as))
            sent_ok = await ws_send(state, {"type": "editor_evidence",
                                            "session_id": session_id,
                                            "git_changes": changes})
            log.info("editor diff for %s: files=%d sent=%s", session_id[:8],
                     len(changes.get("files") or []), sent_ok)
        except Exception as e:  # noqa: BLE001
            log.warning("editor diff failed for session %s: %s", session_id[:8], e)

    await relay_client.disconnect(session_id)
    code_server.stop(session_id)   # the process stops once no other session uses it


async def _handle_download_stat(state: DaemonState, sender, msg: dict):
    """Preflight for a download: stat the path AS the session user."""
    from orchestratia_agent import downloads as _dl
    try:
        result = await _dl.stat_request(msg, _tier_config(state), sessions=state.active_sessions)
    except Exception as e:  # noqa: BLE001
        log.exception("download_stat failed")
        result = {"ok": False, "error": "invalid", "detail": type(e).__name__}
    await sender({"type": "download_stat_result", "request_id": msg.get("request_id"), **result})


async def _handle_upload_prepare(state: DaemonState, sender, msg: dict):
    """Preflight for an upload: folder, name and free space checked AS the session user."""
    from orchestratia_agent import uploads as _ul
    try:
        result = await _ul.prepare_request(msg, _tier_config(state), sessions=state.active_sessions)
    except Exception as e:  # noqa: BLE001
        log.exception("upload_prepare failed")
        result = {"ok": False, "error": "invalid", "detail": type(e).__name__}
    await sender({"type": "upload_prepare_result", "request_id": msg.get("request_id"), **result})


async def _handle_git_changes(state: DaemonState, sender, msg: dict):
    """Collect what changed in a session's working directory.

    Runs in a thread: git on a large repo can take seconds and the daemon's
    event loop also carries every terminal's output. Blocking it here would
    stall every session on the box to answer one review request.
    """
    request_id = msg.get("request_id")
    session_id = msg.get("session_id") or ""
    since = msg.get("since") or ""
    working_dir = msg.get("working_dir") or ""

    # Prefer the hub's stored working_directory; fall back to what spawn
    # authorised. Never guess — a wrong path silently reports "no changes",
    # which reads as "the agent did nothing".
    sess = state.active_sessions.get(session_id)
    handle = getattr(sess, "handle", None)
    extra = getattr(handle, "extra", None) or {}
    if not working_dir:
        working_dir = extra.get("cwd", "") or ""

    # Run git AS the user the session actually spawned as (None for standard).
    # Reading the stored run_as — rather than re-resolving from tier/project —
    # guarantees the review runs as the SAME contained user the agent works as,
    # with no chance of drift. A missing handle falls back to None, where the
    # in-process git hardening (v0.28.2) still applies.
    run_as = extra.get("run_as")

    try:
        from orchestratia_agent import git_changes as _gc
        result = await asyncio.get_event_loop().run_in_executor(
            None, lambda: _gc.collect(working_dir, since, run_as)
        )
    except Exception as e:  # noqa: BLE001
        log.exception(f"git_changes failed for {session_id[:8]}")
        result = {"is_repo": False, "error": f"{type(e).__name__}: {e}"}

    await sender({
        "type": "git_changes_result",
        "request_id": request_id,
        "session_id": session_id,
        "changes": result,
    })


async def _handle_remote_exec(sender, request_id: str, command: str,
                              privilege_tier: str = "standard",
                              tier_config=None, project_id: str | None = None):
    """Execute a command and return the result via WS.

    Runs at the TARGET SESSION'S tier AND project. Previously every remote_exec
    ran as the daemon user regardless of which session it belonged to, so a
    confined session could obtain an unconfined shell through the hub — the
    kernel enforcement held right up until this one call. A restricted tier now
    resolves the session's own project user; an unprovisioned project is refused.
    """
    from orchestratia_agent import privilege as _priv

    tc = tier_config or _priv.load_tier_config({})
    try:
        run_as = _priv.resolve_user(privilege_tier, project_id, tc)
    except _priv.PrivilegeError as e:
        await sender({
            "type": "remote_exec_result", "request_id": request_id,
            "exit_code": 126, "stdout": "", "stderr": str(e),
        })
        return

    try:
        if run_as is None:
            proc = await asyncio.create_subprocess_shell(
                command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        else:
            # No shell in the DAEMON's context. Hand the command string to a
            # shell running as the restricted user instead, so the confinement
            # covers this path too.
            proc = await asyncio.create_subprocess_exec(
                *_priv.sudo_prefix(run_as, tc), "/bin/sh", "-c", command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
        await sender({
            "type": "remote_exec_result",
            "request_id": request_id,
            "exit_code": proc.returncode,
            "stdout": stdout.decode(errors="replace"),
            "stderr": stderr.decode(errors="replace"),
        })
    except asyncio.TimeoutError:
        await sender({
            "type": "remote_exec_result",
            "request_id": request_id,
            "exit_code": -1,
            "stdout": "",
            "stderr": "Command timed out (120s)",
        })
    except Exception as e:
        await sender({
            "type": "remote_exec_result",
            "request_id": request_id,
            "exit_code": -1,
            "stdout": "",
            "stderr": str(e),
        })


def _release_session_keys(state, session_id: str, session) -> None:
    """Delete a session's credential files because the session ENDED.

    Not while the daemon is stopping: a graceful stop cancels every reader without killing the tmux
    sessions, and the reader's finally still runs _on_close. Those sessions survive the restart and
    their ORCHESTRATIA_*_FILE paths must stay valid, so a stopping daemon deletes nothing."""
    if not state.running:
        return
    session_env.clear_session_key(getattr(session, "key_file", None))
    session_env.clear_session_keys_for(session_id)


async def cleanup_sessions(state: DaemonState):
    """Cleanup on daemon shutdown.

    Persistent sessions (tmux on Linux, pty-host on Windows) are
    intentionally LEFT ALIVE so they survive daemon restarts.  On next
    startup, report_alive_sessions() will discover and reattach to them.
    Only non-persistent (plain PTY / direct ConPTY) sessions are
    terminated, since they cannot outlive the daemon anyway.
    """
    # Every stop path (signal, crash, anything that cleans up) marks the daemon as stopping BEFORE the
    # readers are cancelled: their finally blocks must not delete the key files of surviving sessions.
    state.running = False
    # Close all active tunnels (regular + S2S)
    from orchestratia_agent.tunnel import close_all_tunnels
    close_all_tunnels()
    from orchestratia_agent import s2s_tunnel
    await s2s_tunnel.close_all()

    backend = state.backend
    persistent = backend.supports_persistence()
    for session_id, session in list(state.active_sessions.items()):
        if session.reader_task:
            session.reader_task.cancel()
        if session.tmux_name:
            log.info(f"Detaching from tmux session {session.tmux_name} ({session_id[:8]})")
            backend.close_handle(session.handle)
            # Do NOT kill the tmux session — let it survive for recovery
        elif persistent and session.handle.extra.get("pty_host"):
            log.info(f"Detaching from pty-host session ({session_id[:8]})")
            backend.close_handle(session.handle)
            # Do NOT kill the pty-host session — let it survive for recovery
        else:
            log.info(f"Closing plain session {session_id[:8]}")
            session.close_graceful()
    state.active_sessions.clear()


async def _run_architecture_scan(
    state,
    working_directory: str,
    session_id: str,
    project_id: str,
    triggered_by: str,
):
    """Run codebase scanner in executor thread and send results to hub."""
    try:
        from orchestratia_agent.codebase_scanner import CodebaseScanner
        import os

        if not os.path.isdir(working_directory):
            log.warning(f"Scanner: working directory not found: {working_directory}")
            return

        log.info(f"Scanner: starting {triggered_by} scan of {working_directory}")

        loop = asyncio.get_event_loop()
        scanner = CodebaseScanner(working_directory)
        snapshot = await loop.run_in_executor(None, scanner.scan)

        # Add context
        snapshot["triggered_by"] = triggered_by
        snapshot["session_id"] = session_id
        snapshot["project_id"] = project_id

        # Send to hub
        await ws_send(state, {
            "type": "architecture_snapshot",
            "session_id": session_id,
            "project_id": project_id,
            "snapshot": snapshot,
        })

        log.info(
            f"Scanner: {triggered_by} scan complete — "
            f"score={snapshot['health']['score']} ({snapshot['health']['grade']}), "
            f"sent to hub"
        )
    except Exception as e:
        log.warning(f"Scanner: scan failed — {e}")
