"""Which address a network scan sandbox may be pinned to — the runner's and the root launcher's own check,
whatever the hub sent (hub spec 2026-11-16 §8.4; plan 2B Task 6). Stdlib only: the launcher imports it as
root from the root-owned runner directory.

Only a canonical IP literal passes (str(ip_address(t)) == t): no legacy spellings, no zone ids, no padding,
so nothing odd reaches a systemd property. IPv6 forms that embed an IPv4 address (mapped, compatible,
NAT64, 6to4, Teredo) are refused outright rather than unwrapped."""
import ipaddress
import re
import socket

_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_6TO4 = ipaddress.ip_network("2002::/16")
_TEREDO = ipaddress.ip_network("2001::/32")
_COMPAT = ipaddress.ip_network("::/96")
_LINK_LOCAL = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fe80::/10"))
_METADATA = frozenset(ipaddress.ip_address(a) for a in ("fd00:ec2::254", "100.100.100.200", "168.63.129.16"))
_ZERO = ipaddress.ip_network("0.0.0.0/8")
_BROADCAST = ipaddress.ip_address("255.255.255.255")
_TOKEN = r"[A-Za-z0-9_-]{43}"
_PATH = re.compile(rf"/\.well-known/orchestratia-verify/({_TOKEN})")
_BODY = re.compile(rf"({_TOKEN})\.{_TOKEN}")
_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")


def _parse(text):
    if not isinstance(text, str) or not text or "%" in text or "/" in text:
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return ip if str(ip) == text else None


def check(text, *, global_only=False):
    """The address, unchanged, if a sandbox may be pinned to it; else None."""
    ip = _parse(text)
    if ip is None:
        return None
    if ip.version == 6 and (ip.ipv4_mapped is not None or ip in _NAT64 or ip in _NAT64_LOCAL or ip in _6TO4
                            or ip in _TEREDO or ip in _COMPAT):
        return None
    if (ip in _METADATA or any(ip.version == n.version and ip in n for n in _LINK_LOCAL) or ip.is_loopback
            or ip.is_unspecified or (ip.version == 4 and ip in _ZERO) or ip.is_multicast or ip == _BROADCAST
            or ip.is_reserved):
        return None
    if global_only and not ip.is_global:
        return None
    return text


def is_local(text):
    """True when this machine owns `text` (a throwaway socket can bind to it). A runner never scans itself
    through a network target; that's what a runner-local target is for."""
    ip = _parse(text)
    if ip is None:
        return False
    s = socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((text, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


def verify_ok(path, body):
    """An ownership check may only fetch /.well-known/orchestratia-verify/<token> and expect
    <token>.<43 chars>, with the same token in both."""
    if not isinstance(path, str) or not isinstance(body, str):
        return False
    p, b = _PATH.fullmatch(path), _BODY.fullmatch(body)
    return bool(p and b and p.group(1) == b.group(1))


def host_ok(host, address):
    """The Host header: the address literal itself, or a plain DNS name (never an IP other than the address)."""
    if not isinstance(host, str) or not host or len(host) > 253:
        return False
    if host == address:
        return True
    if _parse(host) is not None:
        return False
    labels = host.split(".")
    return len(labels) >= 2 and not labels[-1].isdigit() and all(_LABEL.fullmatch(lab) for lab in labels)


def local_addresses(limit=64):
    """Interface addresses of this machine (not loopback or link-local), reported to the hub so it can refuse
    a target that is the runner itself."""
    out = []
    try:
        with open("/proc/net/if_inet6") as fh:
            for line in fh:
                parts = line.split()
                if parts:
                    ip = ipaddress.ip_address(":".join(parts[0][i:i + 4] for i in range(0, 32, 4)))
                    if not (ip.is_loopback or ip.is_link_local):
                        out.append(str(ip))
    except (OSError, ValueError):
        pass
    try:
        with open("/proc/net/fib_trie") as fh:
            lines = fh.read().splitlines()
        for i, line in enumerate(lines):
            if "/32 host LOCAL" in line and i:
                cand = lines[i - 1].split()[-1]
                ip = ipaddress.ip_address(cand)
                if not (ip.is_loopback or ip.is_link_local) and str(ip) not in out:
                    out.append(str(ip))
    except (OSError, ValueError, IndexError):
        pass
    return out[:limit]


# The hub's private ranges (scan_netpolicy._PRIVATE), not ipaddress.is_private: Python counts test-nets as private
# and CGNAT/Tailscale (100.64/10) as not (plan 2C-1 R2-H2).
_HUB_PRIVATE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                       "fc00::/7", "100.64.0.0/10"))


def is_private_hub(text):
    ip = _parse(text)
    return ip is not None and any(ip.version == n.version and ip in n for n in _HUB_PRIVATE)


def resolve_private(host, resolver=socket.getaddrinfo):
    """(address, None) when every address `host` resolves to here is private and allowed; the first one is the
    one to scan. Else (None, why). The hub judges the answer again at ack (plan 2C-1 R2-H2)."""
    if not isinstance(host, str) or _parse(host) is not None or not host_ok(host, None):
        return None, "the target's host name isn't valid"
    try:
        answers = resolver(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return None, f"{host} doesn't resolve on this runner"
    addrs = []
    for ai in answers:
        a = str(ai[4][0]).split("%")[0]
        if a not in addrs:
            addrs.append(a)
    if not addrs:
        return None, f"{host} doesn't resolve on this runner"
    bad = [a for a in addrs if check(a) != a or not is_private_hub(a)]
    if bad:
        return None, f"{host} resolves to {', '.join(bad[:4])}, which a private target can't use"
    return addrs[0], None
