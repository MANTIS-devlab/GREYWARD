"""Run as root, only in a disposable, disconnected Fedora GREYWARD VM."""
import os
from pathlib import Path
import subprocess
import sys
import dbus
from dbus.mainloop.glib import DBusGMainLoop

sys.path.insert(0, "/usr/lib/greyward-security-context")
from greyward_security_context.network_firewall import Firewall
from greyward_security_context.network_rules import PolicyStore, normalize
from greyward_security_context.network_rule_transactions import RuleManager

if not __debug__ or os.getuid() or sys.argv[1:] not in (["interrupt"], ["check"]):
    sys.exit("Specify interrupt or check as root in the isolated QA guest")
if (subprocess.getoutput("systemd-detect-virt --vm") not in {"kvm", "qemu"}
        or not Path("/root/greyward-disposable-firewall-test").is_file()):
    sys.exit("Requires an explicitly marked disposable QA VM")

base = Path("/root/firewall-cut")
DBusGMainLoop(set_as_default=True)
fw = Firewall(dbus.SystemBus())
store = PolicyStore(base / "policy.json", anchor=base / "checkpoint")
manager = RuleManager(store, fw)
if sys.argv[1] == "interrupt":
    rule = normalize(dict(provider="incoming", zone="public", ports="65431",
                          source="192.0.2.50", action="allow", lifetime="permanent"), 1000)
    entries = fw.capture([], [rule])
    assert {e["plane"] for e in entries} == {"runtime", "permanent"}
    assert not any(e["present"] for e in entries)
    base.mkdir(mode=0o700)
    store.path.write_text('{"rules":[]}')
    with store.locked() as policy:
        policy["rules"] = [rule]
        fw.replace([], [rule])
        assert fw.observe([rule])[rule["id"]] == "LOADED"
        saved = store.write(policy, policy["revision"])
        revoke = fw.capture([rule], [])
        assert all(e["present"] for e in revoke)
        saved["firewall_pending"] = {"native_before": revoke}
        store.write(saved, saved["revision"])
        # Cut after the first real permanent removal, before runtime removal.
        native = next(e for e in revoke if e["plane"] == "permanent")
        fw.permanent("public").removeRichRule(native["rule"], timeout=5)
        assert native["rule"] in fw.runtime.getRichRules("public", timeout=5)
        print("INTERRUPTED", flush=True)
        os._exit(73)
else:
    for _ in range(2):
        manager.recover()
        persisted = PolicyStore(store.path, anchor=store.anchor).read()
        assert "firewall_pending" not in persisted
        rule, = persisted["rules"]
        assert not rule["enabled"] and rule["id"] in persisted["paused_after_interruption"]
        entries = fw.capture([], [dict(rule, enabled=True)])
        assert {e["plane"] for e in entries} == {"runtime", "permanent"}
        for entry in entries:
            assert not entry["present"], entry["plane"]
    print("REVOKED", persisted["revision"])
