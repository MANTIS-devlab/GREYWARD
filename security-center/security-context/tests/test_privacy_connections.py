"""Local-only fixture. No network, system settings or real authorization."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from greyward_security_context.privacy_connections import activity, temporary_address


class Connections(unittest.TestCase):
    def test_exact_host_time_window_identity_and_no_raw_events(self):
        now = datetime.now(timezone.utc)
        event = {"destination": {"host": "API.BeaconDB.net.", "port": 443},
                 "occurred_at": now.isoformat(), "decision": "ALLOWED",
                 "executable": "/usr/libexec/geoclue", "pid": 9144}
        sample = {"generated_at": now.isoformat(), "opensnitch": {"state": "OPERATING"},
                  "activity": [event]}
        value = activity(sample, now)
        self.assertEqual(value["state"], "current")
        self.assertEqual(value["last"]["location"]["decision"], "ALLOWED")
        self.assertNotIn("9144", json.dumps(value))
        self.assertNotIn("geoclue", json.dumps(value))
        for changes in ({"destination": {"host": "api.beacondb.net.other"}},
                        {"executable": "/usr/bin/browser"}, {"decision": "UNKNOWN"},
                        {"occurred_at": (now - timedelta(minutes=31)).isoformat()},
                        {"occurred_at": "bad"}, {"occurred_at": None}):
            sample["activity"] = [{**event, **changes}]
            self.assertEqual(activity(sample, now)["last"], {})
        sample["activity"] = [event, {**event, "decision": "BLOCKED",
                                    "occurred_at": (now - timedelta(seconds=2)).isoformat()}]
        self.assertEqual(activity(sample, now)["last"]["location"]["decision"], "ALLOWED")
        self.assertEqual(activity(sample, now + timedelta(minutes=4))["state"], "stale")
        self.assertEqual(activity({}, now)["state"], "unavailable")

    def test_global_ipv6_on_one_link(self):
        with TemporaryDirectory() as root:
            table = Path(root) / "if_inet6"
            for flag, result in [("01", True), ("00", False), ("21", False), ("41", False)]:
                table.write_text(f"ip 01 40 00 {flag} eth0\nip 02 40 00 01 other\n")
                self.assertIs(temporary_address("eth0", table), result)
            self.assertIsNone(temporary_address("en0", table))
            table.unlink()
            self.assertIsNone(temporary_address("eth0", table))


class CountryChoice(unittest.TestCase):
    def setUp(self):
        try:
            from greyward_security_context import secure_dns_reconciler as dns
        except ModuleNotFoundError as e:
            if e.name in ("dbus", "gi"):
                self.skipTest("requires Fedora D-Bus")
            raise
        self.dns = dns
        root = Path(self.enterContext(TemporaryDirectory()))
        self.marker = root / "pause"
        self.enterContext(patch.object(dns, "COUNTRY_PAUSE", self.marker))
        self.enterContext(patch.object(dns, "READ_ONLY_MARKER", root / "readonly"))
        self.service = object.__new__(dns.SecureDnsService)
        self.service.reviewing = False

    def request(self, selection, approve=True):
        replies = []
        def check(sender, action, msg, done):
            self.assertEqual(action, "org.greyward.NetworkRules1.country")
            self.assertIn("all users", msg)
            done(approve)
        with patch.object(self.service, "_challenge", check):
            self.service.SetCountryRefresh(selection, replies.append, None, sender=":1.9")
        return json.loads(replies[0])

    def test_cancel_readback_pause_and_resume(self):
        self.assertFalse(self.request("pause", False)["ok"])
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.request("other")["ok"])
        self.assertTrue(self.request("pause")["ok"])
        self.assertTrue(self.marker.exists())
        state = json.loads(self.service.GetCountryRefresh())
        self.assertFalse(state["enabled"])
        self.assertFalse(state["writable"])
        self.assertFalse(self.request("pause")["ok"])
        self.assertTrue(self.request("resume")["ok"])
        self.assertFalse(self.marker.exists())

    def test_race_and_failed_writes(self):
        original = self.dns._country_setting()
        self.marker.touch()
        with self.assertRaises(OSError):
            self.dns._save_country_setting(original, False)
        self.marker.unlink()
        with patch.object(self.dns, "_write", side_effect=OSError):
            self.assertFalse(self.request("pause")["ok"])
        self.dns.READ_ONLY_MARKER.touch()
        self.assertFalse(self.request("pause")["ok"])
        self.assertFalse(self.marker.exists())


class OptionalDefaults(unittest.TestCase):
    def setUp(self):
        import runpy
        self.options = runpy.run_path(str(Path(__file__).parents[1] / "bin/greyward-privacy-options"))
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_idempotent_reversal_and_failed_validation(self):
        for feature in ("discovery", "spread"):
            for enable in (True, True, False, False):
                self.options["stage"](self.root, feature, enable, lambda: None)
                for name in self.options["templates"](feature):
                    self.assertEqual((self.root / name).exists(), enable)
            with self.assertRaises(RuntimeError):
                self.options["stage"](self.root, feature, True, self.failed)
            for name in self.options["templates"](feature):
                self.assertFalse((self.root / name).exists())

    @staticmethod
    def failed():
        raise RuntimeError()

    def test_preserve_local_override(self):
        name = next(iter(self.options["templates"]("spread")))
        path = self.root / name
        path.parent.mkdir(parents=True)
        path.write_text("custom")
        with self.assertRaises(ValueError):
            self.options["stage"](self.root, "spread", False, lambda: None)
        self.assertEqual(path.read_text(), "custom")

    def test_vpn_reconnect_samples_never_include_destinations(self):
        links = [{"ifname": "eth0", "addr_info": [{"local": "192.168.1.3"}]}]
        vpn = {"ifname": "proton0", "addr_info": [{"local": "10.0.0.2"}]}
        flow = "0 0 10.0.0.2:40001 1.1.1.1:443"
        direct = "0 0 192.168.1.3:40001 1.1.1.1:443"
        for tunnel, rows, key in [(False, direct, "other"), (True, flow, "tunnel"),
                                  (False, flow, "unknown"), (True, direct, "other")]:
            with patch("subprocess.check_output", side_effect=[json.dumps(links + ([vpn] if tunnel else [])), rows]):
                active, counters = self.options["sockets"]("proton0")
            self.assertEqual(active, tunnel)
            self.assertEqual(counters[key], 1)
            self.assertNotIn("1.1.1.1", str(counters))
