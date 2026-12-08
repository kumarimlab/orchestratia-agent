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
