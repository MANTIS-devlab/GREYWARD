"""Maintenance gates use native completed transactions, never checks."""
import unittest
from unittest.mock import patch

from greyward_security_context import update_window as clock
from greyward_security_context import update_center as center
from greyward_security_context.security_notices import update_notices
from datetime import datetime, timezone

NOW = 1797441357
CMD = ("/usr/bin/dnf5 upgrade --offline --assumeyes --comment=greyward-operation-dnf5-135 "
       "--exclude=dms-greeter,labwc,quickshell,uwsm --setopt=timeout=12 --setopt=retries=2")
TX = dict(command_line=CMD, end_time=NOW, actions=["Install", "Upgrade"], status="Ok", altered_count=62)


class WindowTests(unittest.TestCase):
    def test_cli_fallback_cannot_bypass_solver(self):
        row = dict(name="qt6-qtbase", arch="x86_64", repository="updates", evr="6.12.1-1.fc45")
        with (patch("greyward_security_context.dms_compatibility.constraints", return_value={"quickshell"}),
              patch.object(center.shutil, "which", return_value="/usr/bin/dnf5"),
              patch.object(center, "installed_rpm_versions", return_value={}),
              patch.object(center, "essential_driver_records", return_value=([], [])),
              patch.object(center, "dnf5_daemon_upgrades", side_effect=RuntimeError),
              patch.object(center, "run_json", side_effect=[([row], None), ([row], None), ([], None)]),
              patch.object(center, "compatibility_plan", side_effect=[TimeoutError(), []])):
            health, rows = center.dnf5()
            self.assertEqual((health["state"], rows), ("DEGRADED", []))
            health, rows = center.dnf5()
            self.assertEqual(health["state"], "AVAILABLE")
            self.assertTrue(rows[0]["metadata"]["compatibility_hold"])
            self.assertFalse(rows[0]["update_available"])

    def test_all_supported_desktop_profiles_survive_switching_release(self):
        from greyward_security_context import dms_compatibility as policy
        for profile in (policy.NAMES, policy.DUX_NAMES):
            with patch.object(policy, "constraints", return_value=dict.fromkeys(profile, "1")):
                options = policy.dnf_options()
            for verb in ("upgrade", 'do --action=upgrade "*" --action=install driver'):
                tx = dict(TX, command_line=f"dnf5 {verb} --offline {options[0]} --setopt=retries=2")
                for elapsed, state in ((86399, "QUIET"), (86400, "NOTIFY"), (259200, "REVIEW")):
                    self.assertEqual(clock.classify([tx], NOW + elapsed), state)
        for arg in ("qt6-qtbase", "quickshell", "kernel*", "labwc,labwc"):
            self.assertFalse(clock.system_upgrade(f"dnf5 upgrade --exclude={arg}"))
            self.assertFalse(clock.system_upgrade(f"{CMD} --exclude={arg}"))
        self.assertFalse(clock.system_upgrade(f"{CMD} {options[0]}"))

    def test_deadlines_and_local_updates(self):
        for elapsed, expected in [(0, "QUIET"), (86399, "QUIET"), (86400, "NOTIFY"),
                                  (259199, "NOTIFY"), (259200, "REVIEW")]:
            other = dict(TX, command_line="dnf5 -y upgrade /tmp/local.rpm", end_time=NOW+elapsed)
            self.assertEqual(clock.classify([other, TX], NOW + elapsed), expected)

    def test_only_completed_system_upgrade_counts(self):
        for bad in [dict(status="Error"), dict(end_time=NOW+1), dict(altered_count=0),
                    dict(command_line="dnf5 upgrade --exclude=kernel"), dict(actions=["Install"]),
                    dict(command_line="dnf5 check-upgrade"), dict(command_line="dnf5 -y upgrade vlc"),
                    dict(command_line="dnf5 --disable-repo=* upgrade /tmp/file.rpm")]:
            self.assertEqual(clock.classify([None, {}, dict(TX, **bad)], NOW), "UNKNOWN")
        with patch.object(clock.subprocess, "run", side_effect=OSError):
            self.assertEqual(clock.window(), "UNKNOWN")
        self.assertTrue(clock.system_upgrade(
            '/usr/bin/dnf5 do --offline --assumeyes --action=upgrade "*" --action=install driver'))
        self.assertTrue(clock.system_upgrade("dnf upgrade -y"))

    def test_notification_timing_and_hold(self):
        stamp = datetime.fromtimestamp(NOW, timezone.utc).isoformat()
        provider = dict(state="AVAILABLE", last_successful_at=stamp)
        record = dict(provider="DNF5", provider_health=provider, observed_at=stamp,
                      security_relevance="SECURITY_FIX")
        snap = dict(schema=center.SCHEMA, providers={"DNF5": provider}, generated_at=stamp)
        for held in (True, False):
            snap["records"] = [dict(record, update_available=not held, metadata={"compatibility_hold": held})]
            for state in ("QUIET", "NOTIFY", "REVIEW"):
                notices = update_notices(dict(snap, update_window=state), NOW, "boot")
                self.assertEqual(bool(notices), state != "QUIET")
                if notices:
                    self.assertEqual(notices[0]['reminder_seconds'], clock.DAY)
                    self.assertEqual("waiting" in notices[0]["detail"], held)

    def test_regular_updates_do_not_alert_on_holds_or_stale_data(self):
        stamp = datetime.fromtimestamp(NOW, timezone.utc).isoformat()
        provider = dict(state="AVAILABLE", last_successful_at=stamp)
        record = dict(provider="DNF5", provider_health=provider, observed_at=stamp,
                      category="system", update_available=True)
        snap = dict(schema=center.SCHEMA, providers={"DNF5": provider}, generated_at=stamp,
                    records=[record], update_window="NOTIFY")
        self.assertEqual(update_notices(snap, NOW, "boot")[0]["title"], "System updates available")
        self.assertFalse(update_notices(dict(snap, update_window="QUIET"), NOW, "boot"))
        self.assertFalse(update_notices(snap, NOW + 901, "boot"))
        record.update(metadata={"compatibility_hold": True}, update_available=False)
        self.assertFalse(update_notices(dict(snap, update_window="REVIEW"), NOW, "boot"))

    def test_selected_package_wins(self):
        row = dict(name="qt6-qtbase", arch="x86_64", evr="6.11.2-4.fc45")
        high = dict(row, evr="6.12.1-1.fc45", solver_hold=True)
        for rows in ([high, row], [row, high]):
            self.assertEqual(center._upgrade_candidates(rows), [row])

    def test_superseded_security_fixes(self):
        try:
            import rpm
        except ImportError:
            self.skipTest("Requires Fedora RPM bindings")
        fix = dict(type="security")
        notices = [("1:6.11.2-4.fc45", fix)]
        for current, target, result in [("1:6.11.2-3.fc45", "1:6.12.1-1.fc45", [fix]),
                                        ("1:6.11.2-4.fc45", "1:6.12.1-1.fc45", []),
                                        ("0:6.11.2-3.fc45", "0:6.12.1-1.fc45", [])]:
            self.assertEqual(center._applicable_advisories(notices, current, target), result)
        older = dict(name="qs", arch="x86_64", evr="0.3.2-9.fc45", solver_hold=True)
        newer = dict(older, evr="0.3.2-10.fc45")
        self.assertEqual(center._upgrade_candidates([newer, older]), [newer])
