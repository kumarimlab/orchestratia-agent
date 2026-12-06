"""Target scans in the scanner pack (hub plan 2C-1 Tasks 5–6): naabu and testssl.sh, how they are installed and
checked, the private-address opt-in, and the catalog entries."""
import io
import json
import os
import tarfile
import zipfile

import pytest

from orchestratia_agent.scanning import catalog, pack

MANIFEST = json.load(open(pack.MANIFEST))


def test_manifest_pins_the_tools():
    n = MANIFEST["tools"]["naabu"]
    assert n["version"] == "2.7.0" and n["license"] == "MIT"
    assert n["assets"]["x86_64"]["url"].endswith("/v2.7.0/naabu_2.7.0_linux_amd64.zip")
    assert n["assets"]["x86_64"]["sha256"] == "0cc77c0ca32d2f519ffbaa7665bb0e7c88c40753ab22f03551d453a1a823e9f0"
    assert n["assets"]["aarch64"]["sha256"] == "e88af9bbfd777e2ffab6f84696747ba74de98fafeda882c078d158a610dbd86e"
    assert all(a["archive"] == "zip" for a in n["assets"].values())
    t = MANIFEST["tools"]["testssl"]
    assert t["version"] == "3.2.5" and t["license"].startswith("GPL-2.0")
    assert t["binary"] == "testssl.sh" and all(a["archive"] == "tree.tar.gz" for a in t["assets"].values())
    assert t["assets"]["x86_64"]["sha256"] == "23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779"


def test_catalog_entries():
    p, t = catalog.get("net.ports"), catalog.get("web.tls")
    assert p.impact == t.impact == "light" and p.network and t.network
    assert p.tool == "naabu" and t.tool == "testssl"
    assert {s["id"] for s in catalog.public()} >= {"net.ports", "web.tls"}


def test_elf_check_accepts_a_glibc_binary_with_few_libraries():
    why = pack.elf_problem("/bin/true", allowed={"libc.so.6"})
    assert why is None, why
    assert pack.elf_problem("/bin/true", allowed=set()) is not None          # needs libc, which isn't allowed


def test_elf_check_refuses_non_elf_and_musl(tmp_path):
    f = tmp_path / "x"
    f.write_bytes(b"#!/bin/sh\necho hi\n")
    assert pack.elf_problem(str(f), allowed={"libc.so.6"}) is not None
    assert "interpreter" in (pack.elf_problem("/bin/true", allowed={"libc.so.6"}, interpreters=("/lib/ld-musl-x86_64.so.1",)) or "")


def _zip(path, members):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members:
            z.writestr(name, data)


def test_zip_extracts_only_the_named_binary(tmp_path):
    z = tmp_path / "a.zip"
    _zip(z, [("README.md", b"r"), ("naabu", b"\x7fELF...")])
    out = tmp_path / "bin"
    pack.extract_zip_member(str(z), "naabu", str(out))
    assert out.read_bytes() == b"\x7fELF..."
    with pytest.raises(pack.InstallError):
        pack.extract_zip_member(str(z), "missing", str(tmp_path / "m"))


def test_zip_refuses_a_traversal_name(tmp_path):
    z = tmp_path / "b.zip"
    _zip(z, [("../naabu", b"x")])
    with pytest.raises(pack.InstallError):
        pack.extract_zip_member(str(z), "../naabu", str(tmp_path / "out"))


def _tgz(path, members):
    with tarfile.open(path, "w:gz") as tf:
        for name, data, kind in members:
            ti = tarfile.TarInfo(name)
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, data
                tf.addfile(ti)
            else:
                ti.size = len(data)
                ti.mode = 0o755 if name.endswith(".sh") else 0o644
                tf.addfile(ti, io.BytesIO(data))


def test_tree_strips_the_top_dir_and_skips_bundled_binaries(tmp_path):
    t = tmp_path / "t.tar.gz"
    _tgz(t, [("testssl.sh-3.2.5/", b"", "dir"), ("testssl.sh-3.2.5/testssl.sh", b"#!/bin/bash\n", "file"),
             ("testssl.sh-3.2.5/etc/ca.pem", b"pem", "file"), ("testssl.sh-3.2.5/bin/openssl.Linux.x86_64", b"old", "file")])
    out = tmp_path / "tree"
    pack.extract_tree(str(t), str(out), skip=("bin/",))
    assert (out / "testssl.sh").read_bytes() == b"#!/bin/bash\n" and (out / "etc" / "ca.pem").exists()
    assert not (out / "bin").exists()


def test_tree_refuses_links_and_escapes(tmp_path):
    for members in ([("x/", b"", "dir"), ("x/evil", "/etc/passwd", "sym")],
                    [("x/", b"", "dir"), ("x/../../evil", b"x", "file")]):
        t = tmp_path / "bad.tar.gz"
        _tgz(t, members)
        with pytest.raises(pack.InstallError):
            pack.extract_tree(str(t), str(tmp_path / "out-bad"), skip=())


def test_allow_private_flag(tmp_path):
    runner = tmp_path / "runner"
    runner.mkdir()
    pack.set_allow_private(True, runner_dir=str(runner))
    assert (runner / "allow_private").read_text() == "1\n" and pack.allows_private(runner_dir=str(runner))
    pack.set_allow_private(False, runner_dir=str(runner))
    assert not (runner / "allow_private").exists() and not pack.allows_private(runner_dir=str(runner))


def test_testssl_prerequisites(monkeypatch):
    monkeypatch.setattr(pack.shutil, "which", lambda name: None if name == "hexdump" else f"/usr/bin/{name}")
    monkeypatch.setattr(pack, "_openssl_major", lambda: 3)
    assert "hexdump" in (pack.testssl_problem() or "")
    monkeypatch.setattr(pack.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert pack.testssl_problem() is None
    monkeypatch.setattr(pack, "_openssl_major", lambda: 1)
    assert "OpenSSL 3" in (pack.testssl_problem() or "")


# ── testssl's openssl capability probes in the sandbox (real run 2026-12-06) ────────────────────────────────
NX = os.path.join(os.path.dirname(pack.MANIFEST), "openssl-nx")


def test_testssl_gets_the_nx_wrapper():
    from orchestratia_agent.scanning import target_scans as ts
    argv = ts.testssl_argv("/t/testssl.sh", "203.0.113.9", "qa.example.com", 443, "/tmp/o.json", openssl="/r/openssl-nx")
    assert argv[argv.index("--openssl") + 1] == "/r/openssl-nx"


def test_nx_wrapper_is_a_runner_file():
    from orchestratia_agent.scanning import launch, sandbox
    assert "openssl-nx" in sandbox.RUNNER_FILES and "openssl-nx" in launch._CHECKED
    assert "openssl-nx" in sandbox.RUNNER_EXECUTABLES and os.access(NX, os.X_OK)


def test_nx_wrapper_sends_bare_s_client_to_invalid():
    """s_client with no address defaults to localhost:4433, which the sandbox drops silently (270 s per probe);
    the wrapper points it at the reserved name invalid., which fails at once."""
    import subprocess
    import time
    t0 = time.monotonic()
    out = subprocess.run([NX, "s_client"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    text = out.stdout + out.stderr
    assert time.monotonic() - t0 < 20 and "4433" not in text and "BIO_lookup" in text, text
    v = subprocess.run([NX, "version"], capture_output=True, text=True, timeout=20).stdout
    assert v.startswith("OpenSSL ")
