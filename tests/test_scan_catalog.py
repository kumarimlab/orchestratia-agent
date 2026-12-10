#!/usr/bin/env python3
"""Scan catalog (spec §6): Phase 1 code scans, honest descriptions, nothing else.

Run:  python3 tests/test_scan_catalog.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from orchestratia_agent.scanning import catalog  # noqa: E402

results = []


def ok(n, c, d=""):
    results.append(bool(c))
    print(f"[{'PASS' if c else 'FAIL'}] {n}" + (f" — {d}" if d else ""))


CODE = {"code.secrets", "code.deps", "code.agent"}
ok("the code scans, the target scans and the ownership check",
   set(catalog.CATALOG) == CODE | {"net.ports", "web.tls", "web.passive", "web.active", "target.verify", "target.login"},
   sorted(catalog.CATALOG))
ok("code scans are impact none, target repo, no network",
   all(catalog.get(i).impact == "none" and catalog.get(i).target == "repo" and not catalog.get(i).network for i in CODE))
v = catalog.get("target.verify")
ok("the ownership check is light, one host, pinned network", v.impact == "light" and v.target == "host_port" and v.network)
ok("code.deps streams manifests only", catalog.get("code.deps").deps_only is True)
ok("code.secrets and code.agent need git history",
   catalog.get("code.secrets").needs_git and catalog.get("code.agent").needs_git)
ok("unknown id → None", catalog.get("api.active") is None)
d = catalog.describe("code.secrets")
ok("describe states impact plainly and the tool", "reads files only" in d.lower() and "gitleaks" in d, d)
ok("describe of an unknown scan says so", "unknown scan" in catalog.describe("nope").lower())
pub = catalog.public()
ok("public form omits limits and the ownership check", all("timeout_s" not in p and "memory_max" not in p for p in pub)
   and {p["id"] for p in pub} == CODE | {"net.ports", "web.tls", "web.passive", "web.active"})

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if results and all(results) else 1)
