import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

import sys

sys.path.insert(0, str(Path(__file__).parents[1]))

from greyward_security_context import update_center


class UpdateHistoryTests(unittest.TestCase):
    def test_essential_pci_scan_ignores_nonessential_and_unbound_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            display = root / "pci-display"
            display.mkdir()
            (display / "class").write_text("0x030000\n", encoding="utf-8")
            (display / "modalias").write_text("pci:v00008086d00001234sv*sd*bc03sc00i00\n", encoding="utf-8")
            (display / "vendor").write_text("0x8086\n", encoding="utf-8")
            (display / "device").write_text("0x1234\n", encoding="utf-8")
            other = root / "pci-other"
            other.mkdir()
            (other / "class").write_text("0x0c0330\n", encoding="utf-8")

            (display / "label").write_bytes(b"Graphics \xff")
            devices = update_center.essential_pci_devices(root)

        self.assertEqual([item["sysfs_name"] for item in devices], ["pci-display"])
        self.assertEqual(devices[0]["modalias"], "pci:v00008086d00001234sv*sd*bc03sc00i00")

    def test_driver_record_uses_only_a_non_debug_uninstalled_provider(self):
        device = {
            "sysfs_name": "pci-display",
            "class_code": "0x030000",
            "modalias": "pci:v00008086d00001234sv*sd*bc03sc00i00",
            "vendor": "0x8086",
            "device": "0x1234",
            "label": None,
        }
        with (
            patch.object(update_center, "essential_pci_devices", return_value=[device]),
            patch.object(update_center, "dnf5_driver_candidates", return_value=(
                [{"name": "kernel-debug-modules", "evr": "1", "arch": "x86_64", "repo_id": "fedora", "full_nevra": "debug"},
                 {"name": "kernel-modules", "evr": "2", "arch": "x86_64", "repo_id": "updates", "full_nevra": "normal"}],
                None,
            )),
        ):
            records, errors = update_center.essential_driver_records({})

        self.assertEqual(errors, [])
        self.assertEqual(records[0]["metadata"]["package_name"], "kernel-modules")
        self.assertTrue(records[0]["update_available"])
        self.assertEqual(records[0]["metadata"]["resolution"], "AVAILABLE")

    def test_driver_inventory_failure_does_not_turn_into_an_install(self):
        with patch.object(update_center, "dnf5_driver_candidates") as lookup:
            records, errors = update_center.essential_driver_records(None)
            self.assertTrue(errors)
            self.assertFalse(records)
            lookup.assert_not_called()

    def test_duplicate_ports_get_one_lookup_and_a_single_package(self):
        devices = [{"sysfs_name": f"port-{n}", "modalias": "pci:abc"} for n in range(3)]
        with (patch.object(update_center, "essential_pci_devices", return_value=devices),
              patch.object(update_center, "dnf5_driver_candidates",
                           return_value=([{"name":"kernel-modules-extra"}], None)) as lookup):
            records, errors = update_center.essential_driver_records({})
            self.assertFalse(errors)
            self.assertEqual(len(records), 3)
            self.assertEqual(update_center.essential_driver_package_names(records), ["kernel-modules-extra"])
            lookup.assert_called_once_with("pci:abc")

    def test_excluded_tuple_stays_held_even_if_metadata_matches(self):
        row = dict(name="labwc", evr="1-1", arch="x86_64", repo_id="fedora")
        with (patch("greyward_security_context.dms_compatibility.constraints", return_value={"labwc":"1-1"}),
              patch.object(update_center.shutil,"which",return_value="/usr/bin/dnf5"),
              patch.object(update_center,"dnf5_daemon_upgrades",return_value=[row,dict(row,name="qt6-qtbase")]),
              patch.object(update_center,"installed_rpm_versions",return_value={}),
              patch.object(update_center,"essential_driver_records",return_value=([],[])) as scan,
              patch.object(update_center,"compatibility_plan",return_value=[]),
              patch.object(update_center,"run_json",return_value=([],None))):
            _, records = update_center.dnf5()
            self.assertEqual({r["name"]:r["metadata"]["hold_source"] for r in records},
                             {"labwc":"DESKTOP","qt6-qtbase":"DNF5"})
            self.assertTrue(all(r["metadata"]["compatibility_hold"] and not r["update_available"] for r in records))
            self.assertFalse(records[0]["update_available"])
            scan.assert_called_once()

    def test_driver_record_does_not_reinstall_a_matching_installed_package(self):
        device = {"sysfs_name": "pci-network", "class_code": "0x020000", "modalias": "pci:test", "vendor": None, "device": None, "label": None}
        with (
            patch.object(update_center, "essential_pci_devices", return_value=[device]),
            patch.object(update_center, "dnf5_driver_candidates", return_value=([{"name": "kernel-modules", "evr": "2", "arch": "x86_64", "repo_id": "updates", "full_nevra": "normal"}], None)),
        ):
            records, _errors = update_center.essential_driver_records({("kernel-modules", "x86_64"): "2"})

        self.assertFalse(records[0]["update_available"])
        self.assertEqual(records[0]["metadata"]["resolution"], "UNRESOLVED")

    def test_system_provider_selection_matches_the_booted_host(self):
        with patch.object(update_center, "is_ostree_host", return_value=False):
            name, collector = update_center.selected_system_provider()
        self.assertEqual(name, "DNF5")
        self.assertIs(collector, update_center.dnf5)

        with patch.object(update_center, "is_ostree_host", return_value=True):
            name, collector = update_center.selected_system_provider()
        self.assertEqual(name, "rpm-ostree")
        self.assertIs(collector, update_center.rpm_ostree)

    def test_snapshot_exposes_only_the_selected_system_provider(self):
        timestamp = datetime(2026, 9, 1, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            previous_path = Path(directory) / "previous-records.json"
            with (
                patch.object(update_center, "selected_system_provider", return_value=("DNF5", lambda: ({"state": "AVAILABLE"}, []))),
                patch.object(update_center, "flatpak", return_value=({"state": "AVAILABLE"}, [])),
                patch.object(update_center, "fwupd", return_value=({"state": "AVAILABLE"}, [])),
                patch.object(update_center, "freshclam", return_value=({"state": "AVAILABLE"}, [])),
                patch.object(update_center, "load_previous_records", return_value=[]),
                patch.object(update_center, "update_history", return_value=[]),
                patch.object(update_center, "previous_records_path", return_value=previous_path),
                patch.object(update_center, "now", return_value=timestamp),
            ):
                value = update_center.snapshot()

        self.assertEqual(set(value["providers"]), {"DNF5", "Flatpak", "fwupd", "freshclam/ClamAV"})
        self.assertNotIn("rpm-ostree", value["providers"])

    def test_provider_json_failure_is_not_treated_as_valid_data(self):
        completed = SimpleNamespace(returncode=1, stdout='{"updates": []}', stderr="provider failed")
        with patch.object(update_center.subprocess, "run", return_value=completed), patch.object(update_center.shutil, "which", return_value="/usr/bin/provider"):
            payload, error = update_center.run_json(["provider", "--json"])

        self.assertIsNone(payload)
        self.assertIn("provider failed", error)

    def test_flatpak_update_query_failure_is_degraded_and_not_available_zero(self):
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(argv)
            if "remote-ls" in argv:
                return SimpleNamespace(returncode=1, stdout="", stderr="remote unavailable")
            return SimpleNamespace(returncode=0, stdout="org.example.App\tExample\t1\tflathub\tx86_64\tstable\truntime\t123456789abc\n", stderr="")

        with patch.object(update_center.shutil, "which", return_value="/usr/bin/flatpak"), patch.object(update_center.subprocess, "run", side_effect=fake_run):
            health, records = update_center.flatpak()

        self.assertEqual(health["state"], "DEGRADED")
        self.assertIn("remote unavailable", health["reason"])
        self.assertEqual(len(records), 2)
        self.assertTrue(all(record["update_available"] is False for record in records))
        self.assertTrue(any("remote-ls" in call for call in calls))

    def test_resolved_goal_with_warnings_excludes_skips_and_replacements(self):
        new = dict(name='mailcraft', arch='x86_64', evr='0.18.0-1', repo_id='greyward-mailcraft')
        blocked = dict(new, name='qt6-qtbase', repo_id='updates')
        other = dict(new, evr='0.19.0-1')
        upgrade = ('Package', 'Upgrade', 'User', {}, new)
        items = [upgrade, ('Package', 'Replaced', '', {}, other), ('Skipped', '', '', {}, blocked)]
        selected = update_center.goal_packages(items, 1)
        self.assertEqual(selected, [upgrade])
        update_center.mark_unscheduled([new, blocked, other], selected)
        self.assertNotIn('solver_hold', new)
        self.assertTrue(blocked['solver_hold'] and other['solver_hold'])
        for result in (2, 99):
            with self.assertRaises(update_center.ResolutionError):
                update_center.goal_packages(items, result)

    def test_advisories_are_scoped_to_the_exact_package(self):
        rows = [{"name":name, "evr":"1-2.fc45", "arch":"x86_64"} for name in ("lib", "other-lib")]
        notice = {"nevra":"other-lib-1-2.fc45.x86_64", "type":"security"}
        for advisories, expected in (([notice], "AVAILABLE"), (None, "DEGRADED")):
            with (
                patch("greyward_security_context.dms_compatibility.constraints", return_value={}),
                patch.object(update_center.shutil,"which",return_value="/usr/bin/dnf5"),
                patch.object(update_center,"dnf5_daemon_upgrades",return_value=rows),
                patch.object(update_center,"installed_rpm_versions",return_value={}),
                patch.object(update_center,"essential_driver_records",return_value=([],[])),
                patch.object(update_center,"run_json",side_effect=[(advisories,None),([],None)]),
            ):
                health, records = update_center.dnf5()
                self.assertEqual(health["state"],expected)
                self.assertEqual(records[0]["security_relevance"],"UNKNOWN")
                self.assertEqual(records[1]["security_relevance"],"SECURITY_FIX" if advisories else "UNKNOWN")

    def test_flatpak_successful_empty_update_query_is_available(self):
        def fake_run(argv, **kwargs):
            listing = "org.example.App\tExample\t1\tflathub\tx86_64\tstable\truntime\t123456789abc\n"
            return SimpleNamespace(returncode=0, stdout=listing if "list" in argv else "", stderr="")

        with patch.object(update_center.shutil, "which", return_value="/usr/bin/flatpak"), patch.object(update_center.subprocess, "run", side_effect=fake_run):
            health, records = update_center.flatpak()

        self.assertEqual(health["state"], "AVAILABLE")
        self.assertEqual(len(records), 2)
        self.assertTrue(all(record["update_available"] is False for record in records))

    def test_flatpak_inventory_failure_or_incomplete_rows_degrade_coverage(self):
        def row(index):
            return f"org.example.App{index}\tExample\t1\tflathub\tx86_64\tstable\truntime\t123456789abc\n"

        for count, failed, malformed in ((0, True, False), (0, False, True),
                                         (257, False, False), (513, False, False)):
            def fake_run(argv, **kwargs):
                if "remote-ls" in argv:
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                text = "incomplete\n" if malformed else "".join(row(i) for i in range(count))
                return SimpleNamespace(returncode=int(failed), stdout=text, stderr="")

            with self.subTest(count=count, failed=failed, malformed=malformed), \
                    patch.object(update_center.shutil, "which", return_value="/usr/bin/flatpak"), \
                    patch.object(update_center.subprocess, "run", side_effect=fake_run):
                health, records = update_center.flatpak()
                self.assertEqual(health["state"], "DEGRADED")
                self.assertIsNone(health["last_successful_at"])
                self.assertLessEqual(len(records), 512)

    def test_flatpak_updates_use_full_installed_ref(self):
        stable = "org.example.App\tExample\t1\tflathub\tx86_64\tstable\truntime\t123456789abc\n"
        beta = stable.replace("stable", "beta")

        def fake_run(argv, **kwargs):
            rows = stable + beta if "list" in argv else beta.replace("123456789abc", "bbbbbbbbbbbb")
            return SimpleNamespace(returncode=0, stdout=rows if "--user" in argv else "", stderr="")

        with patch.object(update_center.shutil, "which", return_value="/usr/bin/flatpak"), \
                patch.object(update_center.subprocess, "run", side_effect=fake_run):
            health, records = update_center.flatpak()
        self.assertEqual(health["state"], "AVAILABLE")
        self.assertEqual(len({record["id"] for record in records}), 2)
        self.assertEqual([record["update_available"] for record in records], [False, True])

    def test_flatpak_runtime_only_rebuild_and_missing_origins(self):
        row = "org.example.Platform\tExample\t\tflathub\tx86_64\t50\t\t0123456789ab\n"
        for target in ("fedcba987654", "0123456789ab", "broken", "wrong-origin"):
            def query(argv, **kwargs):
                self.assertIn("--all", argv)
                if "--user" in argv:
                    return "", None
                if "list" in argv:
                    return row, None
                self.assertEqual(argv[-2:], ["--", "flathub"])
                result = row.replace("0123456789ab", target)
                if target == "wrong-origin":
                    result = row.replace("flathub", "other").replace("0123456789ab", "fedcba987654")
                return result, None
            with self.subTest(target=target), patch.object(update_center.shutil, "which", return_value="/usr/bin/flatpak"), \
                    patch.object(update_center, "run_text", side_effect=query):
                health, records = update_center.flatpak()
                expected = target == "fedcba987654"
                self.assertEqual(health["state"], "AVAILABLE" if expected else "DEGRADED")
                self.assertEqual(records[0]["update_available"], expected)
                if expected:
                    self.assertEqual(records[0]["available_version"], "50 · fedcba987654")

    def test_flatpak_origin_budget_is_shared(self):
        rows = "org.example.App\tExample\t1\tfirst\tx86_64\tstable\truntime\t123456789abc\n"
        rows += rows.replace("first", "second").replace("App", "Two")
        with patch.object(update_center.shutil, "which", return_value="/usr/bin/flatpak"), \
                patch.object(update_center.time, "monotonic", side_effect=[0, 1, 15, 16]), \
                patch.object(update_center, "run_text", side_effect=[(rows, None), ("", None), ("", None)]) as query:
            health, records = update_center.flatpak()
        self.assertEqual(len(records), 2)
        self.assertEqual(health["state"], "DEGRADED")
        self.assertIn("timed out", health["reason"])
        self.assertEqual(query.call_args_list[1].kwargs["timeout"], update_center.COMMAND_TIMEOUT - 1)

    def test_dnf5_live_empty_object_and_contradictory_status(self):
        for code, payload in [(0, {}), (0, {"upgrades": []})]:
            self.assertEqual(update_center.dnf_upgrade_rows(payload, code), [])
        for code, payload in [(100, {}), (100, {"upgrades":[]}), (0, {"other":[]}),
                              (0, {"upgrades":[{"name":"rpm"}, None]}), (1, {})]:
            with self.assertRaises(ValueError):
                update_center.dnf_upgrade_rows(payload, code)

    def test_dnf_check_upgrade_exit_100_is_accepted(self):
        completed = SimpleNamespace(returncode=100, stdout='{"upgrades": []}', stderr="")
        with patch.object(update_center.subprocess, "run", return_value=completed), patch.object(update_center.shutil, "which", return_value="/usr/bin/dnf5"):
            payload, error = update_center.run_json(["dnf5", "check-upgrade", "--json"], accepted_returncodes=(0, 100))

        self.assertEqual(payload, {"upgrades": []})
        self.assertIsNone(error)

    def test_fresh_signed_repository_fallback_does_not_require_a_tty(self):
        from greyward_security_context import dms_compatibility
        queries = []

        def first_use(argv, **kwargs):
            queries.append(argv)
            if "--assumeyes" not in argv and "history" not in argv:
                return SimpleNamespace(returncode=1, stdout="", stderr="Signing key not found; Is this ok [y/N]:")
            value = '{"upgrades": []}' if "check-upgrade" in argv else "[]"
            return SimpleNamespace(returncode=0, stdout=value, stderr="")

        with (
            patch.object(dms_compatibility, "constraints", return_value={}),
            patch.object(update_center, "dnf5_daemon_upgrades", side_effect=RuntimeError("Native daemon unavailable")),
            patch.object(update_center.subprocess, "run", side_effect=first_use),
            patch.object(update_center.shutil, "which", return_value="/usr/bin/dnf5"),
            patch.object(update_center, "installed_rpm_versions", return_value={}),
            patch.object(update_center, "essential_driver_records", return_value=([], [])),
        ):
            health, records = update_center.dnf5()
        self.assertEqual(health["state"], "AVAILABLE")
        self.assertTrue(records)
        self.assertTrue(all(item["update_available"] is False for item in records))
        self.assertTrue(queries)
        self.assertTrue(all(set(argv) & {"check-upgrade", "updateinfo", "history"} for argv in queries))
        self.assertFalse(any(set(argv) & {"install", "upgrade", "do", "reboot", "--nogpgcheck"} for argv in queries))

    def test_fwupd_urgency_does_not_infer_a_reboot_requirement(self):
        payload = {"Devices": [{"DeviceId": "device-1", "Name": "Device", "Version": "1", "Releases": [{"Version": "2", "IsUrgent": True}]}]}
        with patch.object(update_center, "run_json", return_value=(payload, None)), patch.object(update_center.shutil, "which", return_value="/usr/bin/fwupdmgr"):
            _health, records = update_center.fwupd()

        self.assertEqual(records[0]["reboot_required"], "UNKNOWN")
        self.assertTrue(records[0]["metadata"]["urgent"])

    def test_history_normalizes_identity_versions_and_keeps_unknown_result_honest(self):
        previous = [{
            "id": "system.dnf5.kernel.x86_64",
            "current_version": "6.14.7-200.fc44",
        }]
        records = [{
            "id": "system.dnf5.kernel.x86_64",
            "identity": "kernel",
            "category": "system",
            "name": "kernel",
            "provider": "DNF5",
            "source": "updates",
            "current_version": "6.14.7-201.fc44.x86_64",
            "observed_at": "2026-09-01T10:00:00Z",
            "metadata": {"arch": "x86_64"},
        }]
        with tempfile.TemporaryDirectory() as directory:
            history_file = Path(directory) / "history.json"
            with patch.object(update_center, "history_path", return_value=history_file):
                history = update_center.update_history(previous, records)

        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["identity"], "kernel")
        self.assertEqual(history[0]["previous_version"], "6.14.7-200.fc44")
        self.assertEqual(history[0]["new_version"], "6.14.7-201.fc44")
        self.assertEqual(history[0]["result"], "UNKNOWN")
        self.assertEqual(history[0]["timestamp"], "2026-09-01T10:00:00Z")
        self.assertEqual(history[0]["provider"], "DNF5")

    def test_completed_upgrade_disappears_from_catalog_but_stays_in_history(self):
        tx = {"id": 9, "status": "Ok", "user_id": 0, "end_time": 1797334063,
              "packages": [{"action": "Upgrade", "nevra": "gw-center-0:1-169.fc45.x86_64"},
                           {"action": "Replaced", "nevra": "gw-center-0:1-168.fc45.x86_64"},
                           {"action": "Replaced", "nevra": "unrelated-0:1-1.fc45.x86_64"}]}
        with tempfile.TemporaryDirectory() as directory, patch.object(
                update_center, "history_path", return_value=Path(directory)/"history.json"), patch.object(
                update_center, "run_json", return_value=([tx], None)):
            for _ in range(2):
                result = update_center.update_history([], [], update_center._dnf_changes())
                self.assertEqual(len(result), 1)
                self.assertEqual(result[0]["new_version"], "0:1-169.fc45")
                self.assertEqual(result[0]["result"], "SUCCESS")
            tx["status"] = "Error"
            self.assertFalse(list(update_center._dnf_changes()))
            tx.update(status="Ok", user_id=1000)
            self.assertFalse(list(update_center._dnf_changes()))
            tx.update(user_id=0)
            tx["packages"].append(tx["packages"][1])
            self.assertFalse(list(update_center._dnf_changes()))

    def test_history_does_not_create_a_transition_from_first_observation(self):
        record = {
            "id": "application.flatpak.user.org.example.App",
            "identity": "org.example.App",
            "category": "application",
            "name": "Example App",
            "provider": "Flatpak",
            "current_version": "1.2",
            "observed_at": "2026-09-01T10:00:00Z",
            "metadata": {"app_id": "org.example.App"},
        }
        with tempfile.TemporaryDirectory() as directory:
            history_file = Path(directory) / "history.json"
            with patch.object(update_center, "history_path", return_value=history_file):
                history = update_center.update_history([], [record])
        self.assertEqual(history, [])


if __name__ == "__main__":
    unittest.main()
