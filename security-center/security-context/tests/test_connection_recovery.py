"""Recovery must never trade away user policy or fabricate restart readiness."""
from pathlib import Path
import runpy
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

BIN = Path(__file__).parents[1] / "bin"


class VPNRecovery(unittest.TestCase):
    def setUp(self):
        scope = runpy.run_path(str(BIN / 'greyward-vpn-recovery'))
        self.recover = scope["recover"]
        self.first = scope["Link"](17, "volatile", "one", "1.1.1.1", 443, 0, 0, 148)
        self.writes = []
        self.enterContext(patch.object(scope["time"], "sleep", lambda _: None))

    def exercise(self, change=None):
        state = self.first
        def read():
            nonlocal state
            state = state._replace(sent=state.sent + 444)
            return state
        def change_port(_, port):
            nonlocal state
            self.writes.append(port)
            state = state._replace(port=port, **(change or {}))
        with patch.dict(self.recover.__globals__, read_link=read, set_port=change_port):
            self.recover()

    def test_idle_healthy_and_disappeared_are_untouched(self):
        for state in [None, self.first, self.first._replace(handshake=2), self.first._replace(received=1)]:
            setter = Mock()
            with patch.dict(self.recover.__globals__, read_link=lambda: state, set_port=setter):
                self.recover()
                setter.assert_not_called()

    def test_restore_after_exhaustion(self):
        self.exercise()
        self.assertEqual(self.writes, [51820, 500, 443])

    def test_stop_after_authenticated_reply_or_replacement(self):
        for change in (dict(handshake=1), dict(index=18), dict(profile="replacement"),
                       dict(peer="other"), dict(address="8.8.8.8")):
            self.writes.clear()
            self.exercise(change)
            self.assertEqual(self.writes, [51820])

    def test_only_volatile_provider_connections(self):
        ns = self.recover.__globals__
        for path in ("/etc/NetworkManager/system-connections/ProtonVPN custom.nmconnection",
                     "/run/NetworkManager/system-connections/other.nmconnection"):
            command = Mock(return_value="a" * 36 + ":wireguard:proton0:" + path)
            with patch.object(ns["socket"], "if_nametoindex", return_value=1), patch.dict(ns, command=command):
                self.assertIsNone(ns["read_link"]())
                self.assertEqual(command.call_count, 1)


class UpdateRecovery(unittest.TestCase):
    def test_only_verified_marker_survives_flatpak_timeout(self):
        for dnf_failed in (False, True):
            scope = runpy.run_path(str(BIN / "greyward-update-action"))
            apply = scope["apply"]
            events = []
            marker = [1,2,3,4,5,6]
            update = Mock(side_effect=subprocess.TimeoutExpired("flatpak", 5))
            def record(event, **kwargs):
                events.append((event, kwargs))
            def prepare(*args):
                return (1, False, None) if dnf_failed else (0, False, marker)
            with (patch.dict(apply.__globals__, update_claimed=lambda: False, run=update,
                             repository_problem=lambda: None,
                             load_recovery_create=lambda: lambda *_: dict(id="point",status="valid"),
                             prepare_dnf=prepare, emit=record),
                  patch("greyward_security_context.update_center.offline_marker_identity",return_value=marker)):
                apply(SimpleNamespace(operation_id="dnf5-123", driver_package=[], system=True, system_flatpak=True))
            update.assert_called_once()
            self.assertEqual(events[-1][0], "complete")
            self.assertEqual(events[-1][1]["restart_marker"], None if dnf_failed else marker)
            self.assertEqual([x["state"] for x in events[-1][1]["provider_results"]],
                             ["DEGRADED" if dnf_failed else "SUCCESS","DEGRADED"])

    def test_another_claim_during_checkpoint_stops_the_plan(self):
        apply = runpy.run_path(str(BIN / "greyward-update-action"))["apply"]
        prepare = Mock()
        with patch.dict(apply.__globals__, update_claimed=Mock(side_effect=[False, True]),
                        repository_problem=lambda: None, prepare_dnf=prepare, emit=Mock(),
                        load_recovery_create=lambda: lambda *_: dict(id="point",status="valid")):
            with self.assertRaisesRegex(RuntimeError, "recovery point"):
                apply(SimpleNamespace(operation_id="dnf5-123", driver_package=[], system=True, system_flatpak=True))
        prepare.assert_not_called()

    def test_metadata_timeout_has_no_checkpoint_or_restart_and_applications_continue(self):
        scope = runpy.run_path(str(BIN / "greyward-update-action"))
        apply = scope["apply"]
        events = []
        def run(cmd, *, timeout):
            if "makecache" in cmd:
                self.assertEqual(timeout, 120)
                raise subprocess.TimeoutExpired(cmd, timeout)
            self.assertEqual(cmd, [scope["FLATPAK"], "update", "--system", "--noninteractive"])
            return SimpleNamespace(returncode=0)
        def record(event, **kwargs):
            events.append((event, kwargs))
        def unexpected(*_):
            self.fail("unexpected recovery point or offline transaction")
        with patch.dict(apply.__globals__, update_claimed=lambda: False, run=run,
                        load_recovery_create=unexpected, prepare_dnf=unexpected, emit=record):
            apply(SimpleNamespace(operation_id="dnf5-123", driver_package=[], system=True, system_flatpak=True))
        self.assertEqual(events[-1][0], "complete")
        self.assertIsNone(events[-1][1]["restart_marker"])
        self.assertEqual([x["state"] for x in events[-1][1]["provider_results"]], ["DEGRADED","SUCCESS"])
        self.assertEqual([x["phase"] for kind,x in events if kind=="phase"], ["RESOLVING","UPDATING_APPLICATIONS"])
