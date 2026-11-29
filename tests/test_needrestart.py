#!/usr/bin/env python3
"""apt's needrestart must not restart the agent (2026-11-29: three unattended-upgrade runs restarted it three times
in three minutes on a customer box, and every restart drops every terminal for a moment). secure-install writes a
needrestart override when needrestart is installed; the agent picks up new libraries at its next update or reboot.

Dependency-free — run directly:  python3 tests/test_needrestart.py
"""
import os
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from orchestratia_agent import secure_install as si  # noqa: E402

results = []


def ok(n, c, d=""):
    results.append(bool(c))
    print(f"[{'PASS' if c else 'FAIL'}] {n}" + (f" — {d}" if d else ""))


with tempfile.TemporaryDirectory() as root:
    # needrestart not installed: nothing written, nothing created
    absent = os.path.join(root, "absent")
    line = si.keep_needrestart_off("svc", None, needrestart_dir=absent)
    ok("needrestart not installed: says so, writes nothing", "not installed" in line and not os.path.exists(absent), line)

    # installed without conf.d: the drop-in folder is created, the file written
    nr = os.path.join(root, "needrestart")
    os.makedirs(nr)
    line = si.keep_needrestart_off("svc", None, needrestart_dir=nr)
    conf = os.path.join(nr, "conf.d", "orchestratia-agent.conf")
    ok("installed: drop-in written", os.path.isfile(conf), line)
    st = os.stat(conf)
    ok("drop-in is 0644, never group/world writable", stat.S_IMODE(st.st_mode) == 0o644, oct(st.st_mode))
    text = open(conf).read()
    ok("drop-in marks the agent's unit as never restarted",
       "$nrconf{override_rc}->{qr(^orchestratia-agent)} = 0;" in text, text)
    ok("the line says what it did", "needrestart" in line and "won't restart" in line, line)

    # idempotent, and a hand-edited copy is put back
    with open(conf, "a") as f:
        f.write("$nrconf{override_rc}->{qr(^orchestratia-agent)} = 1;\n")
    si.keep_needrestart_off("svc", None, needrestart_dir=nr)
    ok("rewritten on every run (an edited copy is replaced)", open(conf).read() == text)

    # a symlink planted at the target is replaced, never followed
    victim = os.path.join(root, "victim")
    open(victim, "w").write("keep\n")
    os.unlink(conf)
    os.symlink(victim, conf)
    si.keep_needrestart_off("svc", None, needrestart_dir=nr)
    ok("a symlink at the target is replaced, not written through",
       not os.path.islink(conf) and open(victim).read() == "keep\n")

    # needrestart (Perl) reads it the way its own config does, and the rule matches the unit
    perl = shutil.which("perl")
    if perl:
        prog = ('our %nrconf = (override_rc => {qr(^dbus) => 0}); do $ARGV[0]; die $@ if $@; '
                'my ($k) = grep { "orchestratia-agent.service" =~ $_ } keys %{$nrconf{override_rc}}; '
                'print defined $k ? "match=$nrconf{override_rc}{$k}" : "nomatch"; '
                'print " dbus=" . (exists $nrconf{override_rc}{qr(^dbus)} ? 1 : 0);')
        out = subprocess.run([perl, "-e", prog, conf], capture_output=True, text=True)
        ok("Perl parses it; orchestratia-agent.service → 0; the defaults stay", out.stdout.strip() == "match=0 dbus=1",
           out.stdout + out.stderr)
    else:
        ok("perl available for the parse check", False, "no perl on this host")

ok("it runs in secure-install's default steps, after the trees, never stopping the run",
   si.keep_needrestart_off in si.DEFAULT_STEPS
   and si.DEFAULT_STEPS.index(si.keep_needrestart_off) > si.DEFAULT_STEPS.index(si.secure_trees)
   and getattr(si.keep_needrestart_off, "continue_on_error", False))

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if results and all(results) else 1)
