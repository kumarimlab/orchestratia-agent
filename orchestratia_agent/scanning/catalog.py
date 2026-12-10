"""The scan catalog (spec §6). Stdlib only. The hub keeps the POLICY half; this file
says what each scan is and how to run it. Phase 1: code scans only."""
from dataclasses import asdict, dataclass

CATALOG_VERSION = "1"
_IMPACT_WORDS = {"none": "Reads files only. Sends nothing anywhere and changes nothing.",
                 "light": "Sends normal requests to the target. Never sends attack payloads.",
                 "attack": "Sends attack payloads; creates junk data; may crash the app."}


@dataclass(frozen=True)
class ScanSpec:
    id: str
    title: str
    checks: tuple[str, ...]
    impact: str
    target: str
    tool: str
    timeout_s: int
    memory_max: str
    typical: str
    deps_only: bool = False
    needs_git: bool = False
    network: bool = False          # pinned egress to exactly one address (plan 2B); else no network at all


CATALOG = {s.id: s for s in (
    ScanSpec("code.secrets", "Secrets in code and history",
             ("API keys, tokens and passwords in files", "the same in git history"),
             "none", "repo", "gitleaks", 900, "2G", "under 1 min", needs_git=True),
    ScanSpec("code.deps", "Vulnerable dependencies",
             ("known CVEs in packages from manifests and lockfiles (offline database)",),
             "none", "repo", "osv-scanner", 600, "1G", "under 1 min", deps_only=True),
    ScanSpec("code.agent", "AI-agent shortcuts",
             ("suppressions without a reason", "skipped or focused tests", "removed assertions or tests",
              "placeholders left in", "removed CI steps", "edits to agent-steering files", "hidden Unicode"),
             "none", "repo", "orchestratia", 300, "512M", "under 1 min", needs_git=True),
    ScanSpec("net.ports", "Open ports",
             ("open TCP ports among the top 1000 (the owner may ask for all 65535)",
              "admin and database services reachable from the internet"),
             "light", "host", "naabu", 4800, "512M", "1–10 min", network=True),
    ScanSpec("web.tls", "TLS configuration",
             ("protocol versions and ciphers offered", "certificate validity, name and chain",
              "known TLS weaknesses, on addresses proved to be yours (basic checks only on a DNS-proved address)"),
             "light", "host_port", "testssl", 900, "512M", "1–3 min", network=True),
    ScanSpec("web.passive", "Website, passive",
             ("security headers and cookie flags", "information leaks and error pages",
              "outdated JavaScript libraries", "mixed content"),
             "light", "url", "zap", 1800, "2G", "5–15 min", network=True),
    ScanSpec("web.active", "Website attack scan",
             ("injection (SQL, command, template)", "cross-site scripting", "path traversal and file inclusion",
              "server-side request forgery and other active checks"),
             "attack", "url", "zap", 5400, "2G", "20–75 min", network=True),
    ScanSpec("target.verify", "Address ownership check",
             ("serves this target's key at /.well-known/orchestratia-verify/<token>",),
             "light", "host_port", "orchestratia", 30, "128M", "seconds", network=True),
    # hub plan 2D: a test user's login, checked from the sandbox (three requests, no ZAP)
    ScanSpec("target.login", "Test user login",
             ("logs a test user in and opens the logged-in check page",),
             "light", "url", "orchestratia", 60, "128M", "seconds", network=True),
)}


def get(scan_id: str):
    return CATALOG.get(scan_id)


def describe(scan_id: str) -> str:
    s = CATALOG.get(scan_id)
    if s is None:
        return f"Unknown scan: {scan_id}"
    lines = [f"{s.id}   {s.title} ({s.tool})", "  Checks:  " + "; ".join(s.checks),
             f"  Impact:  {_IMPACT_WORDS[s.impact]}",
             "  Needs:   " + ("one verified address of a target" if s.network else "a session's repository"),
             f"  Takes:   {s.typical} (stops after {s.timeout_s // 60} min)"]
    return "\n".join(lines)


def public() -> list:
    """What `orchestratia scan list` shows. The target ownership check is the hub's, not a scan anyone runs."""
    return [{k: v for k, v in asdict(s).items() if k not in ("timeout_s", "memory_max")}
            for s in CATALOG.values() if not s.id.startswith("target.")]
