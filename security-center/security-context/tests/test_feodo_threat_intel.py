import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from greyward_security_context import feodo

try:
    from greyward_security_context.control_plane import NetworkState, select_policy_rule
except ModuleNotFoundError as error:
    if error.name in {"grpc", "dbus", "gi"}:
        NetworkState = None
    else:
        raise


class FeodoSnapshotTests(unittest.TestCase):
    def test_missing_snapshot_is_initializing_not_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / "missing-feodo-snapshot.json"
            with patch("greyward_security_context.feodo.SNAPSHOT_PATH", snapshot):
                value = feodo.load_snapshot()
            self.assertEqual(value["state"], "INITIALIZING")
            self.assertIsNone(value["last_successful_update"])

    def test_normalizes_exact_ip_port_and_accepts_empty_feed(self):
        self.assertEqual(
            feodo.normalize_feed([{"ip_address": "203.0.113.10", "port": 443, "malware": "QakBot"}]),
            [{"ip": "203.0.113.10", "port": 443, "malware": "QakBot"}],
        )
        self.assertEqual(feodo.normalize_feed([]), [])
        with self.assertRaises(ValueError):
            feodo.normalize_feed([{"ip_address": "not-an-ip", "port": 443}])
        with self.assertRaises(ValueError):
            feodo.normalize_feed([{"ip_address": "203.0.113.10", "port": 0}])

    def test_failure_preserves_last_known_good_and_empty_is_success(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "feodo-snapshot.json"
            path.write_text(json.dumps({
                "schema": feodo.SNAPSHOT_SCHEMA,
                "provider": feodo.FEODO_PROVIDER,
                "state": "READY",
                "last_successful_update": datetime.now(timezone.utc).isoformat(),
                "indicators": [{"ip": "203.0.113.10", "port": 443, "malware": "QakBot"}],
            }), encoding="utf-8")
            previous = json.loads(path.read_text())["last_successful_update"]
            connection = SimpleNamespace(dst_ip="203.0.113.10", dst_port=443)
            def offline():
                raise OSError("offline")
            with patch.object(feodo, "SNAPSHOT_PATH", path):
                for fetch in (offline, lambda: b"bad", lambda: b'[{"port":false}]'):
                    retained = feodo.update_feed(fetch, path)
                    self.assertEqual(retained["state"], "READY")
                    self.assertEqual(retained["last_successful_update"], previous)
                    self.assertTrue(feodo.threat_status({})["last_error"])
                    self.assertIsNotNone(feodo.matching_indicator(connection))
                old = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
                path.write_text(json.dumps({**retained, "last_successful_update": old}))
                self.assertEqual(feodo.update_feed(offline, path)["state"], "STALE")
                self.assertIsNone(feodo.matching_indicator(connection))
                self.assertEqual(feodo.threat_status({})["state"], "STALE")
            empty = feodo.update_feed(lambda: b"[]", path)
            self.assertEqual(empty["state"], "EMPTY")
            self.assertEqual(empty["indicator_count"], 0)
            self.assertIsNone(empty["error"])
            self.assertEqual(feodo.update_feed(offline, path)["state"], "EMPTY")
            self.assertIsNone(feodo.matching_indicator(connection, feodo._load_snapshot_from(path)))

    def test_bad_cache_no_success_or_partial_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            initial = feodo.update_feed(lambda: b'[{"ip_address":"203.0.113.10","port":443}]', path)
            for broken in (b"\xff", b"{", json.dumps({**initial, "indicator_count": 2}).encode(),
                           json.dumps({**initial, "provider": "wrong"}).encode(),
                           json.dumps({**initial, "indicators": [{}]}).encode()):
                path.write_bytes(broken)
                result = feodo.update_feed(lambda: b"bad", path)
                self.assertFalse(feodo.snapshot_usable(result))
                with patch.object(feodo, "update_feed", return_value=result):
                    self.assertEqual(feodo.main(), 1)
            self.assertEqual(feodo.update_feed(lambda: b"[]", path)["state"], "EMPTY")


    def test_expired_snapshot_is_neither_used_nor_reported_ready(self):
        address = "203.0.113.10"
        connection = SimpleNamespace(dst_ip=address, dst_port=443)
        snapshot = {"state": "READY", "indicators": [{"ip": address, "port": 443}]}
        for seconds in (-10, feodo.MAX_SNAPSHOT_AGE_SECONDS + 10):
            snapshot["last_successful_update"] = (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()
            self.assertIsNone(feodo.matching_indicator(connection, snapshot))
            with patch.object(feodo, "load_snapshot", return_value=snapshot):
                self.assertEqual(feodo.threat_status({})["state"], "STALE")


@unittest.skipIf(NetworkState is None, "OpenSnitch runtime dependencies are unavailable on this host")
class FeodoPolicyTests(unittest.TestCase):
    def connection(self, path="/usr/bin/example-app"):
        return SimpleNamespace(process_path=path, user_id=1000, dst_host="c2.example", dst_ip="203.0.113.10", dst_port=443, protocol="tcp")

    def event(self, event_id):
        return {
            "event_id": event_id,
            "application": "Example App",
            "decision": "BLOCKED",
            "destination": {"ip": "203.0.113.10", "port": 443},
            "threat": {"ip": "203.0.113.10", "port": 443, "malware": "QakBot"},
        }

    def test_writer_death_between_renames_and_replayed_policy(self):
        import os
        import subprocess
        import sys
        from greyward_security_context import control_plane, network_rules
        if not hasattr(os, 'getuid') or os.getuid():
            self.skipTest("Requires trusted policy directory")
        # A separate writer dies immediately after a real rename, before
        # directory sync or cleanup. Keep the decision reader warm throughout.
        child = """
import os, sys
from pathlib import Path
from greyward_security_context.network_rules import PolicyStore
store = PolicyStore(Path(sys.argv[1]), anchor=Path(sys.argv[2]))
remaining = int(sys.argv[3])
rename = os.replace
def interrupt(*args, **kwargs):
    global remaining
    rename(*args, **kwargs)
    remaining -= 1
    if remaining == 0:
        os._exit(77)
os.replace = interrupt
with store.locked() as policy:
    store.write(dict(policy, default_action='deny'), 0)
"""
        for step in range(1, 6):
            with self.subTest(step=step), tempfile.TemporaryDirectory(dir="/root") as tmp:
                primary = Path(tmp)/"policy.json"
                anchor = Path(tmp)/"checkpoint.json"
                primary.write_text('{"rules":[]}')
                with patch.object(control_plane, "POLICY_PATH", primary), patch.object(
                        network_rules, "POLICY_PATH", primary), patch.object(
                        network_rules, "NETWORK_CHECKPOINT", anchor), patch.object(
                        control_plane, "_POLICY_STORES", {}):
                    cold = lambda: network_rules.PolicyStore(primary)
                    self.assertTrue(cold().seed_recovery())
                    decision = lambda: select_policy_rule(self.connection())[0]
                    self.assertEqual(decision(), "allow")
                    previous = primary.read_bytes()
                    result = subprocess.run([sys.executable, "-c", child, primary, anchor, str(step)], timeout=8)
                    self.assertEqual(result.returncode, 77)
                    # Only the first rename precedes the durable intent.
                    self.assertEqual(decision(), "allow" if step == 1 else "deny")
                    if step == 2:
                        with self.assertRaises(network_rules.PolicyError):
                            cold().seed_recovery()
                    else:
                        self.assertTrue(cold().seed_recovery())
                    if step >= 3:
                        self.assertEqual(cold().read()["revision"], 1)
                        primary.write_bytes(previous)
                        self.assertEqual(decision(), "deny")
                        self.assertTrue(control_plane.load_policy()["policy_error"])

    def test_explicit_tiers_threat_beats_normal_allow_and_exception_wins(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / "opensnitch-policy.json"
            snapshot = root / "feodo-snapshot.json"
            policy.write_text(json.dumps({
                "default_action": "allow", "default_duration": "once", "interactive_prompts": False,
                "dns_policy": {"enforce": True, "ports": [53, 853]},
                "threat_intel": {"enabled": True, "provider": "feodo-recommended"},
                "rules": [{"path": "/usr/bin/example-app", "ip": "203.0.113.10", "port": 443, "action": "allow", "duration": "always"}],
            }), encoding="utf-8")
            snapshot.write_text(json.dumps({
                "schema": feodo.SNAPSHOT_SCHEMA, "provider": feodo.FEODO_PROVIDER, "state": "READY",
                "last_successful_update": datetime.now(timezone.utc).isoformat(), "indicators": [{"ip": "203.0.113.10", "port": 443, "malware": "QakBot"}],
            }), encoding="utf-8")
            with patch("greyward_security_context.control_plane.POLICY_PATH", policy), patch("greyward_security_context.feodo.SNAPSHOT_PATH", snapshot):
                action, _, selected = select_policy_rule(self.connection())
                self.assertEqual(action, "deny")
                feodo.update_feed(lambda: b"bad", snapshot)
                action, _, selected = select_policy_rule(self.connection())
                self.assertEqual((action, selected["tier"], selected["malware"]), ("deny", "THREAT", "QakBot"))
                policy.write_text(json.dumps({
                    "default_action": "allow", "default_duration": "once", "interactive_prompts": False,
                    "dns_policy": {"enforce": True, "ports": [53, 853]},
                    "threat_intel": {"enabled": True, "provider": "feodo-recommended"},
                    "rules": [{"path": "/usr/bin/example-app", "ip": "203.0.113.10", "port": 443, "action": "allow", "duration": "always", "tier": "THREAT_EXCEPTION"}],
                }), encoding="utf-8")
                action, _, selected = select_policy_rule(self.connection())
                # A legacy, unscoped exception cannot survive an upgrade.
                self.assertEqual((action, selected["tier"]), ("deny", "THREAT"))
                from greyward_security_context.network_rules import PolicyStore
                from greyward_security_context.network_rule_transactions import RuleManager
                manager = RuleManager(PolicyStore(policy))
                command = {'operation':'threat_exception', 'rule':{
                    'path':'/usr/bin/bash','action':'allow','ip':'203.0.113.10','port':443}}
                from greyward_security_context.network_rules import PolicyError
                with self.assertRaises(PolicyError):
                    manager.prepare(1000,dict(provider='application',revision=0,commands=[command]))
                command['rule']['path'] = '/usr/bin/curl'
                with patch('greyward_security_context.network_rules.grant_generation', return_value='a'*64), \
                     patch('greyward_security_context.network_rule_transactions.grant_generation', return_value='a'*64):
                    preview = manager.prepare(1000,dict(provider='application',revision=0,commands=[command]))
                    manager.apply(1000,preview['transaction'],lambda *_:None)
                    conn = self.connection('/usr/bin/curl')
                    action, _, selected = select_policy_rule(conn)
                    self.assertEqual((action, selected["tier"]), ("allow", "THREAT_EXCEPTION"))
                    conn.user_id = 1001
                    self.assertEqual(select_policy_rule(conn)[0], 'deny')
                    conn.user_id = 1000
                    with patch('greyward_security_context.network_rules.boot_id',return_value='new-boot'):
                        self.assertEqual(select_policy_rule(conn)[0], 'deny')
                self.assertEqual(select_policy_rule(conn)[0], 'deny')
                action, _, selected = select_policy_rule(self.connection("/usr/bin/other-app"))
                self.assertEqual((action, selected["tier"]), ("deny", "THREAT"))

    def test_threat_activity_is_coalesced_but_retries_remain_visible(self):
        state = NetworkState()
        connection = self.connection()
        threat = {"tier": "THREAT", "ip": "203.0.113.10", "port": 443, "malware": "QakBot", "indicator_id": "203.0.113.10:443"}
        state._record(connection, "deny", "greyward-policy", "2026-09-06T10:00:00Z", "GREYWARD Feodo known malicious C2", threat)
        state._record(connection, "deny", "opensnitch-statistics", "2026-09-06T10:00:01Z", "GREYWARD Feodo known malicious C2")
        state._record(connection, "deny", "greyward-policy", "2026-09-06T10:01:00Z", "GREYWARD Feodo known malicious C2", threat)
        self.assertEqual(len(state.activity), 2)
        self.assertEqual(state.activity[-1]["threat"]["malware"], "QakBot")

    def test_disabled_threat_protection_leaves_normal_allow_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / "opensnitch-policy.json"
            snapshot = root / "feodo-snapshot.json"
            policy.write_text(json.dumps({
                "default_action": "allow", "default_duration": "once", "interactive_prompts": False,
                "dns_policy": {"enforce": True, "ports": [53, 853]},
                "threat_intel": {"enabled": False, "provider": "feodo-recommended"},
                "rules": [{"path": "/usr/bin/example-app", "ip": "203.0.113.10", "port": 443, "action": "allow", "duration": "always"}],
            }), encoding="utf-8")
            snapshot.write_text(json.dumps({
                "schema": feodo.SNAPSHOT_SCHEMA, "provider": feodo.FEODO_PROVIDER, "state": "READY",
                "last_successful_update": datetime.now(timezone.utc).isoformat(), "indicators": [{"ip": "203.0.113.10", "port": 443}],
            }), encoding="utf-8")
            with patch("greyward_security_context.control_plane.POLICY_PATH", policy), patch("greyward_security_context.feodo.SNAPSHOT_PATH", snapshot):
                action, _duration, selected = select_policy_rule(self.connection())
        self.assertEqual(action, "allow")
        self.assertEqual(selected["path"], "/usr/bin/example-app")



if __name__ == "__main__":
    unittest.main()
