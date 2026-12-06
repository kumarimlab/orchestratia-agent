"""The launcher's and runner's own address check (hub plan 2B, Task 6): a compromised hub can't make a
runner reach loopback, metadata, its own addresses or — for ownership checks — anything but a global address."""
import pytest

from orchestratia_agent.scanning import netpolicy


@pytest.mark.parametrize("text", ["93.184.215.14", "8.8.8.8", "2a00:1450:4001:80b::200e"])
def test_global_allowed(text):
    assert netpolicy.check(text, global_only=True) == text


@pytest.mark.parametrize("text", ["10.0.4.17", "192.168.1.2", "100.64.0.1", "fd12::1"])
def test_private_only_without_global_only(text):
    assert netpolicy.check(text) == text
    assert netpolicy.check(text, global_only=True) is None


@pytest.mark.parametrize("text", [
    "127.0.0.1", "::1", "169.254.169.254", "fe80::1", "fd00:ec2::254", "100.100.100.200", "168.63.129.16",
    "0.0.0.0", "0.1.2.3", "::", "224.0.0.1", "ff02::1", "255.255.255.255",
    "::ffff:169.254.169.254", "::ffff:8.8.8.8", "64:ff9b::a9fe:a9fe", "64:ff9b::808:808", "2002:a9fe:a9fe::",
    "::8.8.8.8", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    "2130706433", "0177.0.0.1", "127.1", "93.184.215.14 ", " 93.184.215.14", "1.2.3.4/32", "2001:db8::1%1",
    "2A00:1450::1", "", "x", None, 7])
def test_refused(text):
    assert netpolicy.check(text) is None
    assert netpolicy.check(text, global_only=True) is None


def test_verify_path_and_body():
    tok = "A" * 43
    assert netpolicy.verify_ok(f"/.well-known/orchestratia-verify/{tok}", f"{tok}.{'b' * 43}")
    assert not netpolicy.verify_ok(f"/.well-known/orchestratia-verify/{tok}", f"{'C' * 43}.{'b' * 43}")
    assert not netpolicy.verify_ok(f"/admin/reboot?{tok}", f"{tok}.{'b' * 43}")
    assert not netpolicy.verify_ok(f"/.well-known/orchestratia-verify/{tok}/../x", f"{tok}.{'b' * 43}")
    assert not netpolicy.verify_ok(f"/.well-known/orchestratia-verify/{tok}", f"{tok}.{'b' * 42}")
    assert not netpolicy.verify_ok(None, None)


@pytest.mark.parametrize("host,address,ok", [
    ("qa.example.com", "93.184.215.14", True), ("93.184.215.14", "93.184.215.14", True),
    ("8.8.8.8", "93.184.215.14", False), ("qa example.com", "93.184.215.14", False),
    ("qa.example.com\r\nX: y", "93.184.215.14", False), ("localhost", "93.184.215.14", False), ("", "93.184.215.14", False)])
def test_host(host, address, ok):
    assert netpolicy.host_ok(host, address) is ok


def test_is_local():
    assert netpolicy.is_local("127.0.0.1")
    assert not netpolicy.is_local("93.184.215.14")
