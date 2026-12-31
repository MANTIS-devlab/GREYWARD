import importlib
import importlib.machinery
import sys
import types
import os
import time
import tempfile
import json
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock


sys.path.insert(0, str(Path(__file__).parents[1]))


class FakeDictionary(dict):
    def __init__(self, values=None, signature=None):
        super().__init__(values or {})
        self.signature = signature


class FakeDbusException(Exception):
    pass


def load_update_center_bus():
    """Import the D-Bus service with the small API surface this unit test needs."""
    names = (
        "dbus",
        "dbus.service",
        "dbus.mainloop",
        "dbus.mainloop.glib",
        "gi",
        "gi.repository",
        "greyward_security_context.update_center",
        "greyward_security_context.update_center_bus",
    )
    missing = object()
    previous = {name: sys.modules.get(name, missing) for name in names}
    # Replacing sys.modules alone leaves "from package import module"
    # bound to the stub after this fixture returns.
    package = importlib.import_module("greyward_security_context")
    attributes = {key: vars(package).get(key, missing) for key in ("update_center", "update_center_bus")}
    dbus = types.ModuleType("dbus")
    dbus.Boolean = bool
    dbus.Dictionary = FakeDictionary
    dbus.DBusException = FakeDbusException
    dbus.SystemBus = lambda: None
    service = types.ModuleType("dbus.service")
    service.Object = object
    service.method = lambda *args, **kwargs: lambda function: function
    mainloop = types.ModuleType("dbus.mainloop")
    glib = types.ModuleType("dbus.mainloop.glib")
    glib.DBusGMainLoop = lambda *args, **kwargs: None
    dbus.service = service
    dbus.mainloop = mainloop
    mainloop.glib = glib
    gi = types.ModuleType("gi")
    repository = types.ModuleType("gi.repository")
    repository.GLib = types.SimpleNamespace()
    gi.repository = repository
    sys.modules.update({
        "dbus": dbus,
        "dbus.service": service,
        "dbus.mainloop": mainloop,
        "dbus.mainloop.glib": glib,
        "gi": gi,
        "gi.repository": repository,
    })
    try:
        sys.modules.pop("greyward_security_context.update_center_bus", None)
        sys.modules.pop("greyward_security_context.update_center", None)
        return importlib.import_module("greyward_security_context.update_center_bus")
    finally:
        for name, value in previous.items():
            if value is missing:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = value
        for key, value in attributes.items():
            if value is missing:
                vars(package).pop(key, None)
            else:
                setattr(package, key, value)


update_center_bus = load_update_center_bus()


class FakeSession:
    def __init__(self):
        self.calls = []

    def upgrade(self, packages, options, **kwargs):
        self.calls.append(("upgrade", packages, options, kwargs))

    def install(self, packages, options, **kwargs):
        self.calls.append(("install", packages, options, kwargs))

    def resolve(self, options, **kwargs):
        self.calls.append(("resolve", options, kwargs))
        return ([{"name": "kernel", "action": "upgrade"}], 0)

    def do_transaction(self, options, **kwargs):
        self.calls.append(("do_transaction", options, kwargs))

    def schedule_for_next_boot(self, options, **kwargs):
        self.calls.append(("schedule_for_next_boot", options, kwargs))
        return True, ""


class FakeRoot:
    def __init__(self):
        self.options = None

    def open_session(self, options, **kwargs):
        self.options = options
        return "/org/rpm/dnf/v0/session/1"


class FakePrivilegedProcess:
    def __init__(self, lines, returncode=0):
        reader, writer = os.pipe()
        self.stdout = os.fdopen(reader, "rb")
        with os.fdopen(writer, "wb") as stream:
            stream.write("".join(lines).encode())
        self.returncode = returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.returncode = -9


class UpdateCenterBusTests(unittest.TestCase):
    def update_helper(self):
        loader = importlib.machinery.SourceFileLoader("update_worker_test", str(Path(__file__).parents[1] / "bin" / "greyward-update-action"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        loader.exec_module(helper)
        return helper

    def test_update_worker_rejects_an_ordinary_uid_before_dispatch(self):
        helper = self.update_helper()
        with patch.object(helper.os, "geteuid", return_value=1001, create=True), patch.object(helper.subprocess, "run") as run:
            self.assertEqual(helper.main(["check", "--operation-id", "dnf5-123"]), 1)
        run.assert_not_called()

    def test_changed_device_withdraws_driver_before_checkpoint(self):
        helper = self.update_helper()
        args = types.SimpleNamespace(operation_id="dnf5-123", system=True, system_flatpak=False,
                                     driver_package=["kernel-modules-extra"])
        with (patch.object(helper, "update_claimed", return_value=False),
              patch.object(helper, "repository_problem", return_value=None),
              patch("greyward_security_context.update_center.essential_driver_package_names", return_value=[]),
              patch.object(helper, "load_recovery_create") as create,
              patch.object(helper, "prepare_dnf") as prepare, patch.object(helper, "emit") as emit):
            self.assertEqual(helper.apply(args), 0)
            self.assertEqual(emit.call_args.kwargs["provider_results"][0]["state"], "DEGRADED")
            prepare.assert_not_called()
            create.assert_not_called()

    def test_large_provider_diagnostics_are_never_worker_events(self):
        from io import StringIO
        helper = self.update_helper()
        line = json.dumps(dict(greyward_update_event="complete"))
        for code in (0, 1):
            result = types.SimpleNamespace(returncode=code, stdout="." * 100000 + "\n" + line, stderr=line)
            with (patch.object(helper.subprocess, "run", return_value=result),
                  patch.object(sys, "stderr", new_callable=StringIO) as diagnostics):
                self.assertIs(helper.run(["dnf5"], timeout=1), result)
            messages = diagnostics.getvalue().splitlines()
            self.assertEqual(bool(messages), bool(code))
            self.assertTrue(all(m.startswith("Provider: ") and len(m) < 500 for m in messages))

    def test_authenticated_handoff_executes_only_the_fixed_provider_plan(self):
        helper = self.update_helper()
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.makefile.return_value.__enter__.return_value = iter(['{"greyward_update_event":"worker_exit","status":0}\n'])
        with patch.object(helper.os, "geteuid", return_value=0, create=True), patch.object(helper.socket, "socket", return_value=connection), patch.object(helper.socket, "AF_UNIX", 1, create=True):
            self.assertEqual(helper.main(["apply", "--operation-id", "dnf5-123", "--system", "--driver-package", "kernel-modules-extra"]), 0)
        connection.connect.assert_called_once_with(helper.WORKER_SOCKET)
        self.assertEqual(json.loads(connection.sendall.call_args.args[0]), ["apply", "--operation-id", "dnf5-123", "--system", "--driver-package", "kernel-modules-extra"])

    def test_recovery_handoff_accepts_only_the_desktop_operations(self):
        from greyward_security_context import recovery
        helper = self.update_helper()
        point = "20261215T092219Z-47b2b4b5"
        peer = MagicMock()
        peer.__enter__.return_value = peer
        peer.getsockopt.return_value = helper.struct.pack("3i", 123, 0, 1000)
        channel = peer.makefile.return_value.__enter__.return_value

        def send(args):
            channel.readline.return_value = (json.dumps(["recovery", *args]) + "\n").encode()
            return helper.main(["serve"])

        with patch.object(helper.os, "geteuid", return_value=0, create=True), \
                patch.object(helper.os, "getppid", return_value=1), \
                patch.object(helper.socket, "fromfd", return_value=peer, create=True), \
                patch.object(helper.socket, "SO_PEERCRED", 17, create=True), \
                patch.object(helper.socket, "AF_UNIX", 1, create=True), \
                patch.object(recovery, "command_line", return_value=0) as execute:
            for args in (["review-restore", point], ["cleanup"], ["create", "--reason", "manual"]):
                self.assertEqual(send(args), 0)
                execute.assert_called_with(args)
            for args in ([], ["review-restore", "../outside"], ["review-restore", point, "--worker"],
                         ["create", "--reason", "pre-update"], ["associate"], ["restore", point]):
                with self.assertRaises((RuntimeError, ValueError)):
                    send(args)
            peer.getsockopt.return_value = helper.struct.pack("3i", 123, 1000, 1000)
            with self.assertRaises(RuntimeError):
                send(["cleanup"])
            self.assertEqual(execute.call_count, 3)

    def test_root_worker_rejects_an_unprivileged_socket_peer(self):
        helper = self.update_helper()
        peer = MagicMock()
        peer.__enter__.return_value = peer
        peer.getsockopt.return_value = helper.struct.pack('3i', 42, 1001, 1001)
        with patch.object(helper.os, "geteuid", return_value=0, create=True), patch.object(helper.os, "getppid", return_value=1), patch.object(helper.socket, "fromfd", return_value=peer), patch.object(helper.socket, "AF_UNIX", 1, create=True), patch.object(helper.socket, "SO_PEERCRED", 17, create=True):
            with self.assertRaisesRegex(RuntimeError, "root peer"):
                helper.main(['serve'])

    def test_root_in_ordinary_domain_cannot_invoke_the_internal_worker(self):
        helper = self.update_helper()
        with patch.object(helper.os, "geteuid", return_value=0, create=True), patch.object(helper.os, "getppid", return_value=1), patch.object(helper.Path, "read_text", return_value="greyward_guard_u:greyward_guard_r:greyward_guard_t:s0"), patch.object(helper, "apply") as apply:
            self.assertEqual(helper.main(["apply", "--worker", "--operation-id", "dnf5-123", "--system"]), 1)
        apply.assert_not_called()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        state = patch.object(update_center_bus, "TRANSACTION_PATH", Path(temporary.name) / "transaction.json")
        state.start()
        self.addCleanup(state.stop)
        events = patch.object(update_center_bus, "record_event")
        events.start()
        self.addCleanup(events.stop)
        update_center_bus._transaction = update_center_bus.default_transaction()
        update_center_bus._native_session = None
        update_center_bus._native_session_path = None
        update_center_bus._native_root = None
        update_center_bus._native_bus = None

    def tearDown(self):
        update_center_bus._native_session = None
        update_center_bus._native_session_path = None
        update_center_bus._native_root = None
        update_center_bus._native_bus = None

    def test_independent_application_review_survives_rejected_rpm_goal(self):
        u = update_center_bus
        for category, expected in (("application", "RESOLVED"), ("system", "FAILED")):
            records = [{"category": category, "update_available": True}]
            with (patch.object(u, "native_session"),
                  patch.object(u, "resolve_native_goal", return_value=(None, "Rejected")),
                  patch.object(u, "collect_snapshot", return_value={"records": records}),
                  patch.object(u, "close_native_session") as close,
                  patch.object(u, "run_privileged_update") as mutate):
                u.resolve_worker()
                self.assertEqual(u.transaction_copy()["phase"], expected)
                close.assert_called_once()
                mutate.assert_not_called()

    def test_native_session_uses_a_typed_empty_options_dictionary(self):
        root = FakeRoot()
        bus = types.SimpleNamespace(get_object=lambda name, path: root if path == update_center_bus.DNF_ROOT else object())
        with patch.object(update_center_bus.dbus, "SystemBus", return_value=bus), patch.object(update_center_bus, "register_progress_signals"), patch.object(update_center_bus.dms_compatibility, "constraints", return_value={}):
            update_center_bus.native_session()
        self.assertIsInstance(root.options, FakeDictionary)
        self.assertEqual(root.options.signature, "sv")
        self.assertEqual(dict(root.options), {})

    def test_restart_does_not_keep_an_unowned_resolver_active(self):
        value = update_center_bus.default_transaction()
        value.update(phase="RESOLVING", boot_id="same-boot", id="interrupted-check")
        update_center_bus.TRANSACTION_PATH.write_text(json.dumps(value))
        with patch.object(update_center_bus, "current_boot_id", return_value="same-boot"):
            result = update_center_bus.load_transaction()
        self.assertEqual(result["phase"], "FAILED")
        self.assertEqual(result["id"], "interrupted-check")
        self.assertFalse(result["cancellable"])

    def test_startup_reconciles_each_active_phase_in_the_same_boot(self):
        service = update_center_bus
        marker = {"transaction": "staged"}
        for phase in service.ACTIVE_PHASES:
            for verified in (False, True):
                with self.subTest(phase=phase, verified=verified):
                    value = dict(service.default_transaction(), phase=phase, boot_id="same-boot",
                                 id="staged-id", operation="apply_all", restart_marker=marker,
                                 restart_required="REQUIRED", provider_results=[{"provider": "DNF5", "state": "SUCCESS"}])
                    service.TRANSACTION_PATH.write_text(json.dumps(value))
                    with patch.object(service, "current_boot_id", return_value="same-boot"), \
                         patch.object(service, "offline_marker_identity", return_value=marker if verified else None):
                        actual = service.load_transaction()
                    expected = "READY_TO_RESTART" if verified else "FAILED"
                    self.assertEqual(actual["phase"], expected)
                    self.assertEqual(json.loads(service.TRANSACTION_PATH.read_text())["phase"], expected)

    def test_failed_flatpak_readback_is_not_verified_success(self):
        service = update_center_bus
        readback = {"providers": {"Flatpak": {"state": "DEGRADED"}}, "records": []}
        with patch.object(service, "snapshot", return_value=readback), \
             patch.object(service, "cache_snapshot"), patch.object(service, "request_snapshot_refresh"), \
             patch.object(service, "transaction_copy", return_value={}), \
             patch.object(service, "set_transaction", side_effect=lambda **value: value):
            result = service.run_optional_provider_updates(
                {"records": []}, initial_results=[{"provider": "Flatpak (system)", "state": "SUCCESS"}])
        flatpak = result["provider_results"][0]
        self.assertEqual(flatpak["execution"], "SUCCESS")
        self.assertEqual(flatpak["verification"], "UNAVAILABLE")
        self.assertEqual(flatpak["state"], "DEGRADED")

    def test_flatpak_success_needs_every_reviewed_ref_after_update(self):
        service = update_center_bus
        metadata = dict(scope="system", app_id="org.example.App", arch="x86_64",
                        branch="stable", remote="flathub", active_commit="aaaaaaaabbbb", target_commit="ffffffffffff")
        before = dict(category="application", metadata=metadata, update_available=True)
        after = {**before, "update_available": False}
        for change in (None, {}, {"branch": "beta"}, {"remote": "other"}, {"arch": "i386"},
                       {"active_commit": "aaaaaaaabbbb"}, {"active_commit": None}):
            rows = [] if change is None else [{**after, "metadata": {**metadata, "active_commit": metadata["target_commit"], "target_commit": None, **change}}]
            readback = {"providers": {"Flatpak": {"state": "AVAILABLE"}}, "records": rows}
            with self.subTest(change=change), patch.object(service, "snapshot", return_value=readback), \
                    patch.object(service, "cache_snapshot"), patch.object(service, "request_snapshot_refresh"), \
                    patch.object(service, "transaction_copy", return_value={}), \
                    patch.object(service, "set_transaction", side_effect=lambda **value: value):
                result = service.run_optional_provider_updates(
                    {"records": [before]}, initial_results=[{"provider": "Flatpak (system)", "state": "SUCCESS"}])
                row = result["provider_results"][0]
                self.assertEqual(row["verification"], "VERIFIED" if change == {} else "UNAVAILABLE")
                self.assertEqual(row["state"], "SUCCESS" if change == {} else "DEGRADED")

    def test_failed_refresh_withdraws_stale_records_and_provider_status(self):
        service = update_center_bus
        old = {"providers": {"DNF5": {"state": "AVAILABLE"}}, "records": [{"update_available": True}]}
        with patch.object(service, "_last_snapshot", old), patch.object(service, "_snapshot_refreshing", True), \
                patch.object(service, "_snapshot_refreshed_at", 0), patch.object(service, "load_history", return_value=[]), \
                patch.object(service, "transaction_copy", return_value={}), \
                patch.object(service, "snapshot", side_effect=RuntimeError("timeout")):
            service.refresh_snapshot_worker()
            value = service.read_snapshot()
            self.assertFalse(value["snapshot_refreshing"])
            self.assertEqual(value["records"], [])
            self.assertEqual(value["snapshot_error"], "timeout")
            providers = json.loads(service.UpdateCenter.GetProviderStatus(None))
            self.assertEqual({row["state"] for row in providers.values()}, {"DEGRADED"})

    def test_background_refresh_cannot_overwrite_apply_readback(self):
        service = update_center_bus
        started = service.threading.Event()
        resume = service.threading.Event()

        def slow_query():
            started.set()
            resume.wait(2)
            return {"generation": "before"}

        def query():
            return slow_query() if service.threading.current_thread() is worker else {"generation": "after"}

        with patch.object(service, "_last_snapshot", None), patch.object(service, "_snapshot_refreshing", True), \
                patch.object(service, "_snapshot_refreshed_at", 0), patch.object(service, "transaction_copy", return_value={}), \
                patch.object(service, "snapshot", side_effect=query):
            worker = service.threading.Thread(target=service.refresh_snapshot_worker)
            worker.start()
            try:
                self.assertTrue(started.wait(2))
                self.assertTrue(service._collection_lock.locked())
                self.assertTrue(service.read_snapshot()["snapshot_refreshing"])
            finally:
                resume.set()
                worker.join(2)
            self.assertFalse(worker.is_alive())
            service.collect_snapshot()
            self.assertEqual(service.read_snapshot()["generation"], "after")

    def test_native_resolver_excludes_the_same_desktop_tuple_as_apply(self):
        root = FakeRoot()
        bus = types.SimpleNamespace(get_object=lambda name, path: root if path == update_center_bus.DNF_ROOT else object())
        held = {name: "test-1" for name in ("quickshell", "labwc", "uwsm", "dms-greeter")}
        with patch.object(update_center_bus.dbus, "SystemBus", return_value=bus), patch.object(update_center_bus, "register_progress_signals"), patch.object(update_center_bus.dms_compatibility, "constraints", return_value=held):
            update_center_bus.native_session()
        self.assertEqual(root.options["config"].signature, "ss")
        self.assertEqual(root.options["config"]["excludepkgs"], "dms-greeter,labwc,quickshell,uwsm")

    def test_invalid_desktop_policy_cannot_reuse_a_cached_session(self):
        update_center_bus._native_session = object()
        with patch.object(update_center_bus.dms_compatibility, "constraints", side_effect=ValueError("Invalid policy")):
            with self.assertRaises(ValueError):
                update_center_bus.native_session()

    def test_cli_resolver_passes_desktop_exclusions_to_dnf(self):
        completed = types.SimpleNamespace(returncode=0, stdout='{"upgrades": []}')
        with patch.object(update_center_bus.shutil, "which", return_value="/usr/bin/dnf5"), patch.object(update_center_bus.subprocess, "run", return_value=completed) as run, patch.object(update_center_bus, "essential_driver_package_names", return_value=[]), patch.object(update_center_bus.dms_compatibility, "dnf_options", return_value=["--exclude=quickshell"]):
            self.assertEqual(update_center_bus.cli_upgrade_items(), [])
            completed.stdout = '{}'
            self.assertEqual(update_center_bus.cli_upgrade_items(), [])
            completed.returncode = 100
            with self.assertRaises(RuntimeError):
                update_center_bus.cli_upgrade_items()
        self.assertEqual(run.call_args.args[0], ["dnf5", "--assumeyes", "check-upgrade", "--json", "--exclude=quickshell"])

    def test_pending_snapshot_uses_only_the_selected_system_provider(self):
        with patch.object(update_center_bus, "selected_system_provider", return_value=("DNF5", None)):
            value = update_center_bus.pending_snapshot()

        self.assertEqual(set(value["providers"]), {"DNF5", "Flatpak", "fwupd", "freshclam/ClamAV"})
        self.assertNotIn("rpm-ostree", value["providers"])

    def test_apply_uses_one_privileged_transaction_for_system_providers(self):
        data = {
            "records": [
                {"provider": "DNF5", "category": "system", "update_available": True,
                 "metadata": {"driver_support": True, "package_name": "kernel-modules-extra"}},
                {"provider": "Flatpak", "category": "application", "update_available": True, "metadata": {"scope": "system"}},
                {"provider": "fwupd", "category": "firmware", "update_available": True, "metadata": {}},
            ],
            "providers": {},
        }
        completion = {
            "recovery_point": {"id": "recovery-test", "status": "valid"},
            "provider_results": [{"provider": "DNF5", "state": "SUCCESS"}],
        }
        with (
            patch.object(update_center_bus, "snapshot", return_value=data),
            patch.object(update_center_bus, "cache_snapshot"),
            patch.object(update_center_bus, "selected_system_provider", return_value=("DNF5", None)),
            patch.object(update_center_bus, "transaction_copy", return_value={"id": "dnf5-test"}),
            patch.object(update_center_bus, "set_transaction", side_effect=lambda **values: values),
            patch.object(update_center_bus, "run_privileged_update", return_value=completion) as privileged,
            patch.object(update_center_bus, "run_optional_provider_updates", return_value={"phase": "READY_TO_RESTART"}) as optional,
        ):
            value = update_center_bus.apply_all_worker()

        self.assertEqual(value["phase"], "READY_TO_RESTART")
        privileged.assert_called_once_with(
            "dnf5-test", system=True, system_flatpak=True,
            driver_packages=["kernel-modules-extra"],
        )
        optional.assert_called_once()

    def test_recovery_polkit_rule_does_not_require_the_user_service_pid_to_be_active(self):
        rule = (Path(__file__).parents[1] / "polkit" / "49-greyward-recovery.rules").read_text(encoding="utf-8")

        self.assertIn('subject.isInGroup("wheel")', rule)
        self.assertIn('action.id === "org.freedesktop.policykit.exec"', rule)
        self.assertIn('action.lookup("program")', rule)
        self.assertIn('/usr/libexec/greyward-recovery-point', rule)
        self.assertIn('/usr/libexec/greyward-update-action', rule)
        self.assertNotIn("subject.local", rule)
        self.assertNotIn("subject.active", rule)

    def test_update_helper_is_bound_to_one_self_authentication_policy(self):
        policy = (Path(__file__).parents[1] / "polkit" / "org.greyward.Update1.policy").read_text(encoding="utf-8")
        rule = (Path(__file__).parents[1] / "polkit" / "49-greyward-recovery.rules").read_text(encoding="utf-8")

        self.assertIn("/usr/libexec/greyward-update-action", policy)
        self.assertIn("<allow_active>auth_self</allow_active>", policy)
        self.assertIn('action.id === "org.greyward.Update1.apply"', rule)
        self.assertNotIn("auth_self_keep", policy)
        self.assertNotIn("polkit.Result.YES", rule)

    @unittest.skipUnless(os.name == "posix", "native update client pipe")
    def test_silent_and_partial_client_stalls_have_a_real_deadline(self):
        for chunk in ("", "partial"):
            started = time.monotonic()
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                update_center_bus.run_privileged_action(
                    [sys.executable, "-c", f"import time;print({chunk!r},end='',flush=True);time.sleep(5)"], 0.3)
            self.assertLess(time.monotonic()-started, 3)
            self.assertIsNone(update_center_bus._cli_process)

    def test_provider_event_survives_client_death_but_never_manufactures_readiness(self):
        u = update_center_bus
        marker = [1,2,3,4,5,6]
        for live in (marker, None, [3,2,1]):
            saved = dict(u.default_transaction(), operation="apply_all", phase="PREPARING_RESTART",
                         id="dnf5-12", boot_id="initial")
            event = dict(greyward_update_event="provider", provider="DNF5",
                         state="SUCCESS", restart_marker=marker)
            client = FakePrivilegedProcess([json.dumps(event)], returncode=1)
            with (patch.object(u.subprocess, "Popen", return_value=client),
                  patch.object(u, "transaction_copy", return_value=saved),
                  patch.object(u, "set_transaction", side_effect=saved.update),
                  patch.object(u, "current_boot_id", return_value="initial"),
                  patch.object(u, "offline_marker_identity", return_value=live)):
                with self.assertRaises(RuntimeError):
                    u.run_privileged_action(["pkexec"], 2)
                self.assertEqual(u.reconcile_transaction(saved)["phase"],
                                 "READY_TO_RESTART" if live == marker else "FAILED")

    def test_privileged_update_uses_one_pkexec_and_streams_safe_phases(self):
        process = FakePrivilegedProcess([
            '{"greyward_update_event":"phase","phase":"CHECKPOINTING","message":"Creating a recovery point."}\n',
            '{"greyward_update_event":"recovery","recovery_point":{"id":"point-1","status":"valid"}}\n',
            '{"greyward_update_event":"complete","provider_results":[]}\n',
        ])
        transitions = []
        with (
            patch.object(update_center_bus.Path, "exists", return_value=True),
            patch.object(update_center_bus.subprocess, "Popen", return_value=process) as popen,
            patch.object(update_center_bus, "set_transaction", side_effect=lambda **values: transitions.append(values) or values),
            patch.object(update_center_bus, "transaction_copy", return_value={"provider_results": []}),
        ):
            result = update_center_bus.run_privileged_update(
                "dnf5-123", system=True, system_flatpak=True,
                driver_packages=["kernel-modules-extra"],
            )

        self.assertEqual(result["provider_results"], [])
        command = popen.call_args.args[0]
        self.assertEqual(command[:3], [update_center_bus.POLKIT_EXEC, update_center_bus.UPDATE_HELPER, "apply"])
        self.assertEqual(command.count(update_center_bus.POLKIT_EXEC), 1)
        self.assertIn("--system", command)
        self.assertIn("--system-flatpak", command)
        self.assertIn("CHECKPOINTING", [value.get("phase") for value in transitions])
        self.assertIn("VALID", [value.get("recovery_point_status") for value in transitions])

    def test_interrupted_transaction_is_reset_after_a_reboot(self):
        with patch.object(update_center_bus, "current_boot_id", return_value="new-boot"):
            value = update_center_bus.reconcile_transaction({
                "phase": "PREPARING_RESTART",
                "boot_id": "old-boot",
                "finished_at": None,
            })

        self.assertEqual(value["phase"], "FAILED")
        self.assertFalse(value["cancellable"])
        self.assertIn("interrupted", value["error"])

    def test_new_boot_without_provider_evidence_cannot_report_success(self):
        with patch.object(update_center_bus, "current_boot_id", return_value="new-boot"):
            value = update_center_bus.reconcile_transaction({
                "phase": "READY_TO_RESTART",
                "boot_id": "old-boot",
                "updated_at": update_center_bus.stamp(),
            })

        self.assertEqual(value["phase"], "FAILED")
        self.assertIn("missing", value["details"])

    def test_ready_dnf_transaction_requires_successful_post_reboot_history(self):
        transaction = {
            "phase": "READY_TO_RESTART",
            "boot_id": "old-boot",
            "started_at": "2026-09-06T16:12:42Z",
            "updated_at": "2026-09-06T16:20:00Z",
            "provider_results": [{"provider": "DNF5", "state": "SUCCESS"}],
        }
        with (
            patch.object(update_center_bus, "current_boot_id", return_value="new-boot"),
            patch.object(update_center_bus, "dnf_offline_history_result", return_value={"id": 70, "status": "Ok"}),
        ):
            value = update_center_bus.reconcile_transaction(transaction)

        self.assertEqual(value["phase"], "COMPLETE")
        self.assertIn("transaction 70", value["details"])

    def test_exact_maintenance_replay_repairs_only_missing_receipt(self):
        service = update_center_bus
        cmd = ("dnf5 -y --no-plugins --cacheonly upgrade --offline "
               "--comment=greyward-operation-dnf5-123 7zip-26.07-1.fc45.x86_64 kernel-core-6.1-1.fc45.x86_64")
        row = dict(id=110, user_id=0, command_line=cmd, start_time=1000, end_time=1001, status="Ok")
        tx = dict(id="dnf5-123", phase="FAILED", operation="scheduled", restart_marker=[1, 2, 3],
                  started_at="1970-01-01T00:16:40Z", finished_at="1970-01-01T00:16:42Z",
                  provider_results=[dict(provider="DNF5", state="SUCCESS")],
                  details="DNF5 post-restart history status: missing.",
                  error="DNF5 history did not confirm this exact offline operation.")
        result = types.SimpleNamespace(returncode=0, stdout=json.dumps([row]))
        with patch.object(service.subprocess, "run", return_value=result):
            repaired = service.reconcile_transaction(dict(tx))
            self.assertEqual(repaired["phase"], "COMPLETE")
            self.assertIn("110", repaired["details"])
            self.assertEqual(repaired["finished_at"], tx["finished_at"])
            self.assertEqual(service.reconcile_transaction({**tx, "details": "failed"})["phase"], "FAILED")
            for changes in (dict(command_line=cmd.replace("upgrade", "remove")), dict(user_id=1000),
                            dict(command_line=cmd.replace("123", "1234")), dict(end_time=1003),
                            dict(command_line=cmd + " --allowerasing"), dict(status="Error"),
                            dict(command_line=cmd.replace("dnf5 -y", "/tmp/dnf5 -y"))):
                result.stdout = json.dumps([{**row, **changes}])
                self.assertEqual(service.reconcile_transaction(dict(tx)), tx)

    def test_recheck_only_the_reviewed_schedule(self):
        service = update_center_bus
        ready = dict(id="dnf5-1", phase="READY_TO_RESTART", restart_required="REQUIRED",
                     restart_marker=[1, 2, 3], operation="apply_all")
        with (patch.object(service, "visible_transaction", return_value=ready),
              patch.object(service, "native_restart_verified", return_value=True) as matches,
              patch.object(service.threading, "Thread") as thread):
            self.assertEqual(service.start_operation("resolve"), ready)
            self.assertTrue(service.start_operation("recheck", "dnf5-2")["error"])
            matches.return_value = False
            self.assertTrue(service.start_operation("recheck", "dnf5-1")["error"])
            thread.assert_not_called()
            matches.return_value = True
            self.assertEqual(service.start_operation("recheck", "dnf5-1")["phase"], "AUTHENTICATING")
            thread.assert_called_once_with(target=service.recheck_worker, args=(ready,), daemon=True)

    def test_recheck_cancel_outage_and_fresh_snapshot(self):
        b = update_center_bus
        ready = dict(id="dnf5-1", phase="READY_TO_RESTART", restart_marker=[1, 2, 3],
                     restart_required="REQUIRED", operation="apply_all")
        with (patch.object(b, "run_privileged_action") as helper,
              patch.object(b, "native_restart_verified", return_value=True),
              patch.object(b, "collect_snapshot") as snapshot,
              patch.object(b, "resolve_worker") as resolve,
              patch.object(b, "offline_marker_identity", return_value=None)):
            for exc in (b.AuthorizationCancelled(), RuntimeError("offline")):
                helper.side_effect = exc
                b.set_transaction(**ready)
                b.recheck_worker(ready)
                self.assertEqual(b.transaction_copy()["phase"], "READY_TO_RESTART")
                self.assertEqual(b.transaction_copy()["restart_marker"], [1, 2, 3])
                self.assertEqual(bool(b.transaction_copy()["error"]), type(exc) is RuntimeError)
                snapshot.assert_not_called()
            helper.side_effect = None
            helper.return_value = {"discarded": "dnf5-1"}
            b.recheck_worker(ready)
            self.assertIsNone(b.transaction_copy()["restart_marker"])
            self.assertNotEqual(b.transaction_copy()["id"], ready["id"])
            snapshot.assert_called_once()
            resolve.assert_called_once()

    def test_recheck_worker_refuses_outage_or_owner_change_before_clean(self):
        path = Path(__file__).parents[1] / "bin" / "greyward-update-action"
        loader = importlib.machinery.SourceFileLoader("greyward_recheck", str(path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        with (patch.object(helper, "run") as run, patch.object(helper, "emit") as emit,
              patch.object(helper, "update_claimed", return_value=False),
              patch("greyward_security_context.update_center.offline_marker_identity", return_value=[1]) as marker,
              patch("greyward_security_context.update_center.scheduled_update", return_value=("dnf5-1", "now")),
              patch("greyward_security_context.offline_integrity.operation", return_value=("dnf5-1", {})),
              patch("greyward_security_context.offline_integrity.verify_boot") as verify):
            with self.assertRaises(RuntimeError):
                helper.recheck_prepared("dnf5-2")
            run.assert_not_called()
            run.return_value.returncode = 1
            with self.assertRaises(RuntimeError):
                helper.recheck_prepared("dnf5-1")
            self.assertIn("--refresh", run.call_args.args[0])
            self.assertEqual(run.call_count, 1)
            verify.assert_not_called()
            run.return_value.returncode = 0
            marker.side_effect = [[1], [2]]
            with self.assertRaises(RuntimeError):
                helper.recheck_prepared("dnf5-1")
            self.assertEqual(run.call_count, 2)
            marker.side_effect = None
            self.assertEqual(helper.recheck_prepared("dnf5-1"), 0)
            self.assertEqual(run.call_args.args[0], [helper.DNF, "offline", "clean", "--assumeyes"])
            emit.assert_called_with("complete", discarded="dnf5-1")

    def test_dnf_post_reboot_history_matches_only_an_offline_update(self):
        token = "--comment=greyward-operation-dnf5-123"
        records = [
            {"id": 71, "user_id": 0, "command_line": f"/usr/bin/dnf5 upgrade --offline {token}", "start_time": 1000, "status": "Ok"},
            {"id": 72, "user_id": 0, "command_line": "/usr/bin/dnf5 upgrade --offline --comment=greyward-operation-dnf5-456", "start_time": 1001, "status": "Ok"},
            {"id": 73, "user_id": 0, "command_line": f"/usr/bin/dnf5 upgrade --offline {token}", "start_time": 999, "status": "Ok"},
            {"id": 74, "user_id": 0, "command_line": f"/usr/bin/dnf5 upgrade {token}", "start_time": 1001, "status": "Ok"},
        ]

        def lookup():
            return update_center_bus.dnf_offline_history_result("dnf5-123", "1970-01-01T00:16:40Z")

        completed = types.SimpleNamespace(returncode=0, stdout=json.dumps(records))
        with patch.object(update_center_bus.subprocess, "run", return_value=completed) as run:
            self.assertEqual(lookup()["id"], 71)
            self.assertEqual(run.call_args.args[0], [update_center_bus.DNF_CLI, "history", "list", "--json"])
            self.assertEqual(run.call_args.kwargs["timeout"], 30)
            for change in ({"user_id": False}, {"user_id": 0.0}, {"start_time": "1000"},
                           {"start_time": 1000.5}, {"command_line": ["dnf5"]}, {"id": True}):
                with self.subTest(change=change):
                    completed.stdout = json.dumps([{**records[0], **change}])
                    self.assertIsNone(lookup())
            completed.stdout = json.dumps(records[1:])
            self.assertIsNone(lookup())
            completed.stdout = json.dumps(records + [{**records[0], "id": 75}])
            self.assertIsNone(lookup())


    def test_restarting_dnf_transaction_uses_the_same_post_reboot_verification(self):
        transaction = {
            "phase": "RESTARTING",
            "boot_id": "old-boot",
            "started_at": "2026-09-06T16:12:42Z",
            "updated_at": "2026-09-06T16:20:00Z",
            "provider_results": [{"provider": "DNF5", "state": "SUCCESS"}],
        }
        with (
            patch.object(update_center_bus, "current_boot_id", return_value="new-boot"),
            patch.object(update_center_bus, "dnf_offline_history_result", return_value={"id": 71, "status": "Ok"}),
        ):
            value = update_center_bus.reconcile_transaction(transaction)

        self.assertEqual(value["phase"], "COMPLETE")
        self.assertIn("transaction 71", value["details"])

    def test_restarting_without_a_new_boot_does_not_become_false_success(self):
        transaction = {
            "phase": "RESTARTING",
            "boot_id": "same-boot",
            "started_at": "2026-09-06T16:12:42Z",
            "updated_at": "2026-09-06T15:00:00Z",
            "provider_results": [{"provider": "DNF5", "state": "SUCCESS"}],
        }
        with (
            patch.object(update_center_bus, "current_boot_id", return_value="same-boot"),
            patch.object(update_center_bus.time, "time", return_value=1788714000),
        ):
            value = update_center_bus.reconcile_transaction(transaction)

        self.assertEqual(value["phase"], "FAILED")
        self.assertEqual(value["restart_required"], "UNKNOWN")
        self.assertIn("did not restart", value["error"])

    def test_ready_dnf_transaction_surfaces_missing_post_reboot_history(self):
        transaction = {
            "phase": "READY_TO_RESTART",
            "boot_id": "old-boot",
            "started_at": "2026-09-06T16:12:42Z",
            "updated_at": "2026-09-06T16:20:00Z",
            "provider_results": [{"provider": "DNF5", "state": "SUCCESS"}],
        }
        with (
            patch.object(update_center_bus, "current_boot_id", return_value="new-boot"),
            patch.object(update_center_bus, "dnf_offline_history_result", return_value=None),
        ):
            value = update_center_bus.reconcile_transaction(transaction)

        self.assertEqual(value["phase"], "FAILED")
        self.assertIn("did not confirm", value["error"])
        self.assertIn("missing", value["details"])

    def test_new_resolve_operation_clears_stale_transaction_feedback(self):
        previous = dict(update_center_bus._transaction)
        try:
            update_center_bus._transaction.update({
                "id": "dnf5-old",
                "phase": "FAILED",
                "progress": 71,
                "current_item": "Old package",
                "error": "Old error",
                "details": "Old details",
                "provider_results": [{"provider": "DNF5", "state": "DEGRADED"}],
                "downloaded": 7,
                "download_total": 10,
                "processed": 4,
                "total": 9,
                "restart_required": "REQUIRED",
            })
            with (
                patch.object(update_center_bus, "new_operation_id", return_value="dnf5-new"),
                patch.object(update_center_bus, "save_transaction"),
                patch.object(update_center_bus, "record_event"),
                patch.object(update_center_bus, "current_boot_id", return_value="boot-test"),
                patch.object(update_center_bus.threading, "Thread") as thread,
            ):
                value = update_center_bus.start_operation("resolve")

            self.assertEqual(value["id"], "dnf5-new")
            self.assertEqual(value["phase"], "RESOLVING")
            self.assertIsNone(value["error"])
            self.assertIsNone(value["details"])
            self.assertEqual(value["provider_results"], [])
            self.assertEqual(value["downloaded"], 0)
            self.assertEqual(value["processed"], 0)
            self.assertEqual(value["restart_required"], "UNKNOWN")
            thread.return_value.start.assert_called_once_with()
        finally:
            update_center_bus._transaction.clear()
            update_center_bus._transaction.update(previous)

    def test_terminal_transaction_clears_stale_progress_and_busy_state(self):
        previous = dict(update_center_bus._transaction)
        try:
            update_center_bus._transaction.update({
                "id": "dnf5-terminal-test",
                "phase": "INSTALLING",
                "progress": 87,
                "current_item": "Updating kernel.",
                "cancellable": False,
            })
            with patch.object(update_center_bus, "save_transaction"), patch.object(update_center_bus, "record_event"), patch.object(update_center_bus, "current_boot_id", return_value="boot-test"):
                value = update_center_bus.set_transaction(phase="COMPLETE", summary={"packages": 1})
            self.assertIsNone(value["progress"])
            self.assertIsNone(value["current_item"])
            self.assertFalse(value["cancellable"])
        finally:
            update_center_bus._transaction.clear()
            update_center_bus._transaction.update(previous)

    def test_apply_all_runs_provider_updates_when_dnf_has_no_updates(self):
        provider_result = {"phase": "COMPLETE", "provider_results": []}
        data = {"records": [], "providers": {}}
        with patch.object(update_center_bus, "snapshot", return_value=data), patch.object(update_center_bus, "cache_snapshot"), patch.object(update_center_bus, "selected_system_provider", return_value=("DNF5", None)), patch.object(update_center_bus, "run_optional_provider_updates", return_value=provider_result) as run_optional, patch.object(update_center_bus, "run_privileged_update") as privileged:
            value = update_center_bus.apply_all_worker()

        run_optional.assert_called_once_with(data, initial_results=[], privileged_plan={"system": False, "system_flatpak": False})
        privileged.assert_not_called()
        self.assertEqual(value, provider_result)

    def test_update_all_is_resolve_only_and_cannot_start_provider_mutations(self):
        service = object.__new__(update_center_bus.UpdateCenter)
        with patch.object(update_center_bus, "start_operation", return_value={"operation": "resolve"}) as start:
            value = service.UpdateAll()

        start.assert_called_once_with("resolve")
        self.assertIn('"operation":"resolve"', str(value))

    def test_packagekit_yields_only_without_transactions(self):
        loader = importlib.machinery.SourceFileLoader("greyward_update_action",
            str(Path(__file__).parents[1] / "bin" / "greyward-update-action"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        unit = ("NeedDaemonReload=no\nLoadState=loaded\nDropInPaths=/usr/lib/systemd/system/"
                "packagekit.service.d/60-greyward-offline.conf\nActiveState=")
        with (patch.object(Path, "is_file", return_value=True),
              patch.object(helper.time, "sleep"),
              patch.object(helper.subprocess, "check_output") as show,
              patch.object(helper.subprocess, "run") as call):
            show.return_value = unit + "active"
            call.return_value = types.SimpleNamespace(returncode=0, stdout="ao 1 /transaction")
            with self.assertRaisesRegex(RuntimeError, "busy"):
                helper.yield_packagekit()
            call.assert_called_once()
            self.assertEqual(call.call_args.args[0][-1], "GetTransactionList")
            show.return_value = "ActiveState=inactive"
            with self.assertRaisesRegex(RuntimeError, "guard"):
                helper.yield_packagekit()
            show.side_effect = [unit + "active", unit + "inactive"]
            call.return_value.stdout = "ao 0"
            helper.yield_packagekit()
            self.assertEqual(call.call_args.args[0][-1], "SuggestDaemonQuit")

    def test_dnf_helper_retries_without_only_the_unavailable_optional_codec_repo(self):
        helper_path = Path(__file__).parents[1] / "bin" / "greyward-update-action"
        loader = importlib.machinery.SourceFileLoader("greyward_update_action", str(helper_path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        failed = types.SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="Cannot download mozilla-openh264: all mirrors were tried",
        )
        succeeded = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        placeholder = types.SimpleNamespace(returncode=0)
        status = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        scheduled = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        with (
            patch.object(helper.subprocess, "run", side_effect=[failed, placeholder, succeeded, status, scheduled]) as run,
            patch("greyward_security_context.offline_integrity.prepare"),
            patch.object(helper, "offline_restart_is_scheduled", return_value=[1, 2, 3]),
            patch('greyward_security_context.dms_compatibility.constraints', return_value={name: 'test-1' for name in ('dms-greeter', 'labwc', 'quickshell', 'uwsm')}),
        ):
            self.assertEqual(helper.prepare_dnf([], "dnf5-123"), (0, True, [1, 2, 3]))

        self.assertEqual(run.call_args_list[2].args[0][-1], "--disablerepo=fedora-cisco-openh264")
        self.assertEqual(run.call_args_list[0].kwargs["timeout"], helper.PROVIDER_TIMEOUT)
        self.assertEqual(run.call_args_list[1].kwargs["timeout"], helper.RPM_QUERY_TIMEOUT)
        self.assertGreater(run.call_args_list[2].kwargs["timeout"], 0)
        self.assertLessEqual(run.call_args_list[2].kwargs["timeout"], helper.PROVIDER_TIMEOUT)
        self.assertEqual(run.call_args_list[4].kwargs["env"]["DNF_SYSTEM_UPGRADE_NO_REBOOT"], "1")

    def test_dnf_helper_installs_only_validated_driver_packages_in_same_prepare(self):
        helper_path = Path(__file__).parents[1] / "bin" / "greyward-update-action"
        loader = importlib.machinery.SourceFileLoader("greyward_update_action_driver", str(helper_path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        transaction = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        status = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        scheduled = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        with (
            patch.object(helper, "run", side_effect=[transaction, status, scheduled]) as run,
            patch("greyward_security_context.offline_integrity.prepare"),
            patch.object(helper, "offline_restart_is_scheduled", return_value=[1, 2, 3]),
            patch('greyward_security_context.dms_compatibility.constraints', return_value={name: 'test-1' for name in ('dms-greeter', 'labwc', 'quickshell', 'uwsm')}),
        ):
            self.assertEqual(helper.prepare_dnf(["kernel-modules-extra"], "dnf5-123"), (0, False, [1, 2, 3]))

        self.assertEqual(
            run.call_args_list[0].args[0],
            [
                helper.DNF, "do", "--offline", "--assumeyes",
                "--action=upgrade", "*",
                "--action=install", "kernel-modules-extra",
                "--comment=greyward-operation-dnf5-123",
                "--exclude=dms-greeter,labwc,quickshell,uwsm",
                "--setopt=timeout=12", "--setopt=retries=2",
            ],
        )
        self.assertEqual(run.call_args_list[1].args[0], [helper.DNF, "offline-upgrade", "status"])
        self.assertEqual(run.call_args_list[2].args[0], [helper.DNF, "offline", "reboot", "--assumeyes"])
        self.assertEqual(run.call_args_list[2].kwargs["extra_env"], {"DNF_SYSTEM_UPGRADE_NO_REBOOT": "1"})

    def test_dnf_helper_fails_when_the_offline_boot_target_was_not_scheduled(self):
        helper_path = Path(__file__).parents[1] / "bin" / "greyward-update-action"
        loader = importlib.machinery.SourceFileLoader("greyward_update_action_schedule", str(helper_path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        completed = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        with (
            patch.object(helper, "run", return_value=completed),
            patch("greyward_security_context.offline_integrity.prepare"),
            patch("greyward_security_context.dms_compatibility.dnf_options", return_value=[]),
            patch.object(helper, "offline_restart_is_scheduled", return_value=False),
        ):
            self.assertEqual(helper.prepare_dnf([], "dnf5-123"), (1, False, None))

    def test_dnf_helper_rejects_untrusted_driver_package_arguments(self):
        helper_path = Path(__file__).parents[1] / "bin" / "greyward-update-action"
        loader = importlib.machinery.SourceFileLoader("greyward_update_action_validation", str(helper_path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        with self.assertRaises(ValueError):
            helper.validate_driver_packages(["kernel-modules-extra;rm"])

    def test_restart_needs_ready_transaction_current_boot_and_matching_marker(self):
        service = update_center_bus
        ready = {**service.default_transaction(), "phase": "READY_TO_RESTART", "id": "dnf5-1",
                 "operation": "apply_all", "boot_id": "boot-a", "restart_required": "REQUIRED",
                 "provider_results": [{"provider": "DNF5", "state": "SUCCESS"}],
                 "restart_marker": [1, 2, 3], "started_at": "unchanged"}
        for phase, boot, marker in (("COMPLETE", "boot-a", [1, 2, 3]),
                                    ("READY_TO_RESTART", "boot-b", [1, 2, 3]),
                                    ("READY_TO_RESTART", "boot-a", None),
                                    ("READY_TO_RESTART", "boot-a", [1, 2, 4]),
                                    ("READY_TO_RESTART", "boot-a", [1, 2, 3])):
            current = {**ready, "phase": phase}
            with self.subTest(phase=phase, boot=boot, marker=marker), \
                 patch.object(service, "transaction_copy", return_value=current), \
                 patch.object(service, "current_boot_id", return_value=boot), \
                 patch.object(service, "offline_marker_identity", return_value=marker), \
                 patch.object(service, "set_transaction", side_effect=lambda **kw: {**current, **kw}), \
                 patch.object(service.threading, "Thread") as worker:
                result = service.start_operation("reboot")
                if phase == "READY_TO_RESTART" and boot == "boot-a" and marker == [1, 2, 3]:
                    self.assertEqual(result["phase"], "RESTARTING")
                    self.assertEqual(result["started_at"], "unchanged")
                    worker.assert_called_once_with(target=service.restart_worker, args=("dnf5-1",), daemon=True)
                else:
                    self.assertEqual(result["error"], service.RESTART_NOT_READY)
                    worker.assert_not_called()

    def test_shell_knows_every_active_worker_phase(self):
        from greyward_security_context.shell_summary import ACTIVE_UPDATE_PHASES
        self.assertEqual(update_center_bus.ACTIVE_PHASES, ACTIVE_UPDATE_PHASES)

    def test_unreachable_repository_is_terminal_without_another_foreground_lookup(self):
        service = update_center_bus
        current = {**service.default_transaction(), "phase": "RESOLVING", "id": "dnf5-1"}
        failure = {"provider": "DNF5", "state": "DEGRADED", "reason": "Source timed out."}
        with patch.object(service, "transaction_copy", return_value=current), \
             patch.object(service, "request_snapshot_refresh"), \
             patch.object(service, "collect_snapshot") as check, \
             patch.object(service, "set_transaction", side_effect=lambda **kw: {**current, **kw}):
            result = service.run_optional_provider_updates({}, [failure])
        check.assert_not_called()
        self.assertEqual(result["phase"], "FAILED")
        self.assertEqual(result["error"], failure["reason"])
        self.assertNotEqual(result["restart_required"], "REQUIRED")

    def test_unavailable_optional_snapshot_does_not_hide_verified_dnf_restart(self):
        service = update_center_bus
        current = {**service.default_transaction(), "phase": "PREPARING_RESTART", "id": "dnf5-1",
                   "operation": "apply_all", "boot_id": "boot-a", "restart_required": "REQUIRED",
                   "restart_marker": [1, 2, 3]}
        with patch.object(service, "transaction_copy", return_value=current), \
             patch.object(service, "current_boot_id", return_value="boot-a"), \
             patch.object(service, "offline_marker_identity", return_value=[1, 2, 3]), \
             patch.object(service, "snapshot", side_effect=RuntimeError("optional readback failed")), \
             patch.object(service, "request_snapshot_refresh"), \
             patch.object(service, "set_transaction", side_effect=lambda **kw: {**current, **kw}):
            result = service.run_optional_provider_updates({}, [{"provider": "DNF5", "state": "SUCCESS"}])
        self.assertEqual(result["phase"], "READY_TO_RESTART")

    def test_restart_worker_rechecks_marker_after_request(self):
        service = update_center_bus
        current = {**service.default_transaction(), "phase": "RESTARTING", "id": "dnf5-1",
                   "operation": "apply_all", "boot_id": "boot-a", "restart_required": "REQUIRED",
                   "provider_results": [{"provider": "DNF5", "state": "SUCCESS"}],
                   "restart_marker": [1, 2, 3]}
        for marker in (None, [1, 2, 3]):
            with patch.object(service, "transaction_copy", return_value=current), \
                 patch.object(service, "current_boot_id", return_value="boot-a"), \
                 patch.object(service, "offline_marker_identity", return_value=marker), \
                 patch.object(service, "set_transaction") as save, \
                 patch.object(service.dbus, "SystemBus") as system:
                service.restart_worker("dnf5-1")
                reboot = system.return_value.get_object.return_value.Reboot
                if marker is None:
                    reboot.assert_not_called()
                    self.assertEqual(save.call_args.kwargs["phase"], "FAILED")
                else:
                    reboot.assert_called_once()

    def test_update_helper_creates_recovery_before_preparing_dnf(self):
        helper_path = Path(__file__).parents[1] / "bin" / "greyward-update-action"
        loader = importlib.machinery.SourceFileLoader("greyward_update_action_order", str(helper_path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        order = []
        create = lambda reason, operation_id: order.append(("recovery", reason, operation_id)) or {"id": "point-1", "status": "valid"}
        prepare = lambda packages, operation_id: order.append(("dnf", packages, operation_id)) or (0, False, [1, 2, 3])
        args = types.SimpleNamespace(operation_id="dnf5-123", system=True, system_flatpak=False, firmware=False, driver_package=["kernel-modules-extra"])
        with patch.object(helper, "PREPARATION_LOCK", update_center_bus.TRANSACTION_PATH.with_name("prepare.lock")), \
             patch.object(helper, "SYSTEM_UPDATE_LINK", update_center_bus.TRANSACTION_PATH.with_name("system-update")), \
             patch.object(helper, "repository_problem", return_value=None), \
             patch("greyward_security_context.update_center.essential_driver_package_names", return_value=["kernel-modules-extra"]), \
             patch.object(helper, "load_recovery_create", return_value=create), \
             patch.object(helper, "prepare_dnf", side_effect=prepare), \
             patch("greyward_security_context.update_center.offline_marker_identity", return_value=[1, 2, 3]), \
             patch.object(helper, "emit") as emit:
            self.assertEqual(helper.apply(args), 0)
            self.assertEqual(emit.call_args.kwargs["restart_marker"], [1, 2, 3])

        self.assertEqual(order, [("recovery", "pre-update", "dnf5-123"), ("dnf", ["kernel-modules-extra"], "dnf5-123")])


class UnattendedRestart(unittest.TestCase):
    def setUp(self):
        from greyward_security_context import update_center as provider
        self.provider = provider
        self.service = update_center_bus
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.receipt = self.root / "ready"
        self.marker = [1, 23, 24, 5, 6, 789]
        self.enterContext(patch.object(provider, "SCHEDULE", self.receipt))
        self.enterContext(patch.multiple(self.service, TRANSACTION_PATH=self.root/"state",
                                         _transaction=self.service.default_transaction()))
        self.live = self.enterContext(patch.object(self.service, "offline_marker_identity", return_value=self.marker))

    def test_root_receipt_never_authorizes_cross_boot_or_replaced_marker(self):
        self.provider.publish_schedule("dnf5-123", self.marker)
        self.assertEqual(self.receipt.stat().st_mode & 0o777, 0o644)
        boot = self.service.current_boot_id()
        read = self.provider.scheduled_update
        self.assertIsNone(read("old", self.marker))
        self.assertIsNone(read(boot, [1, 99]))
        self.receipt.chmod(0o666)
        self.assertIsNone(read(boot, self.marker))
        self.receipt.chmod(0o644)
        self.receipt.rename(self.root/"untrusted")
        self.receipt.symlink_to("untrusted")
        self.assertIsNone(read(boot, self.marker))
        self.receipt.unlink()
        self.receipt.write_text("x" * 2048)
        self.assertIsNone(read(boot, self.marker))

    @unittest.skipUnless(getattr(os, "getuid", lambda:1)() == 0, "root ownership check")
    def test_automatic_schedule_adopted_once_and_cancelled(self):
        s = self.service
        self.provider.publish_schedule("dnf5-123", self.marker)
        with patch.object(s, "save_transaction", wraps=s.save_transaction) as persist:
            value = s.visible_transaction()
            self.assertEqual(value["phase"], "READY_TO_RESTART")
            self.assertEqual(s.load_transaction()["id"], "dnf5-123")
            self.assertEqual(s.visible_transaction(), value)
            persist.assert_called_once()
        with patch.object(s.threading, "Thread") as thread:
            self.assertEqual(s.start_operation("apply_all"), value)
            self.live.return_value = None
            self.assertEqual(s.visible_transaction()["phase"], "FAILED")
            self.assertEqual(s.start_operation("reboot")["error"], s.RESTART_NOT_READY)
            thread.assert_not_called()

    @unittest.skipUnless(getattr(os, "getuid", lambda:1)() == 0, "root ownership check")
    def test_adoption_respects_busy_session_and_old_restart_request(self):
        s = self.service
        self.provider.publish_schedule("dnf5-123", self.marker)
        s._transaction.update(phase="AUTHENTICATING")
        self.assertEqual(s.visible_transaction()["phase"], "AUTHENTICATING")
        s._transaction.update(phase="FAILED")
        self.assertEqual(s.visible_transaction()["id"], "dnf5-123")
        self.live.return_value = [2,3,7,9,1,1]
        self.provider.publish_schedule("dnf5-456", self.live.return_value)
        with patch.object(s.threading, "Thread") as thread:
            self.assertEqual(s.start_operation("reboot")["error"], s.RESTART_NOT_READY)
            thread.assert_not_called()
            self.assertEqual(s.visible_transaction()["id"], "dnf5-456")
            self.assertEqual(s.start_operation("reboot")["phase"], "RESTARTING")
            thread.assert_called_once_with(target=s.restart_worker, args=("dnf5-456",), daemon=True)


class LiveSchedule(unittest.TestCase):
    def test_external_clean_while_online(self):
        value = {"phase": "READY_TO_RESTART", "restart_marker": [1], "restart_required": "REQUIRED"}
        with patch.object(update_center_bus, "_transaction", value), patch.object(
                update_center_bus, "offline_marker_identity", return_value=None):
            observed = update_center_bus.visible_transaction()
            self.assertEqual(observed["phase"], "FAILED")
            self.assertIsNone(observed["restart_marker"])
            self.assertEqual(value["phase"], "READY_TO_RESTART")

    def test_status_sync_failure_preserves_restart_identity(self):
        value = {"phase":"READY_TO_RESTART", "restart_marker":[1]}
        with patch("greyward_security_context.durable.publish_json", side_effect=OSError("read only")):
            update_center_bus.persist_transaction(value)
        self.assertEqual(value["persistence"], "UNAVAILABLE")
        self.assertEqual(value["restart_marker"], [1])
        self.assertEqual(value["phase"], "READY_TO_RESTART")

    def test_malformed_provider_history_cannot_confirm_completion(self):
        result = update_center_bus.reconcile_completed_restart({"provider_results":42})
        self.assertEqual(result["phase"], "FAILED")

    def test_only_dismissal_before_provider_activity_means_cancelled(self):
        for status, lines, error in (
                (126, [], update_center_bus.AuthorizationCancelled),
                (127, [], RuntimeError),
                (126, ['{"greyward_update_event":"complete"}'], RuntimeError)):
            with patch.object(update_center_bus.subprocess, "Popen") as factory:
                factory.return_value = FakePrivilegedProcess(lines, status)
                with self.assertRaises(RuntimeError) as raised:
                    update_center_bus.run_privileged_action(["pkexec"], 5)
                self.assertIs(type(raised.exception), error)


if __name__ == "__main__":
    unittest.main()
