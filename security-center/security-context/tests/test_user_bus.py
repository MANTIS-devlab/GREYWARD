import tempfile
import unittest
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from greyward_security_context.application_security import SCHEMA as APPLICATION_SECURITY_SCHEMA

try:
    import greyward_security_context.user_bus as user_bus
except ModuleNotFoundError as error:
    if error.name == "gi" or str(error.name or "").startswith("dbus"):
        user_bus = None
    else:
        raise


@unittest.skipIf(user_bus is None, "Security Context runtime dependencies are unavailable on this host")
class UsbSummaryTests(unittest.TestCase):
    def test_inventory_reuse_is_limited_to_shell_and_invalidated_on_change(self):
        usb = object.__new__(user_bus.UsbContext)
        usb.adapter = Mock()
        usb.adapter.list_devices.return_value = [{"name": "A"}]
        with patch.object(user_bus.time, "monotonic") as clock:
            for tick in range(0, 60, 2):
                clock.return_value = tick
                self.assertIsNone(usb.devices(background=True)[1])
            self.assertEqual(usb.adapter.list_devices.call_count, 6)
            usb.devices()
            self.assertEqual(usb.adapter.list_devices.call_count, 7)
            usb.invalidate_devices()
            usb.adapter.list_devices.side_effect = user_bus.UsbGuardError("offline")
            self.assertEqual(usb.devices(background=True), ([], "offline"))
            clock.return_value = 60
            usb.adapter.list_devices.side_effect = lambda: usb.invalidate_devices() or [{"name": "old"}]
            self.assertEqual(usb.devices(background=True)[0], [])
            usb.adapter.list_devices.side_effect = None
            usb.adapter.list_devices.return_value = []
            self.assertEqual(usb.devices(background=True), ([], None))

    def test_shell_never_confirms_install_on_boot_or_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'transaction.json'
            with patch.object(user_bus, "TRANSACTION_PATH", path):
                for phase in ("READY_TO_RESTART", "RESTARTING"):
                    path.write_text(json.dumps(dict(phase=phase, boot_id="older",
                        updated_at="2000-01-01T00:00:00Z", restart_required="REQUIRED")))
                    self.assertEqual(user_bus._update_transaction()["phase"], "FAILED")

    def test_host_flow_snapshot_uses_the_canonical_history_and_counts_unknowns(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            store = user_bus.TelemetryStore(folder / "sample.sqlite")
            status_path = folder / "status.json"
            status_path.write_text(json.dumps({"state": "OPERATING", "at": user_bus.stamp(user_bus.now()), "missed": 0}))
            value = user_bus.telemetry_event(component="network-flow", source="conntrack", category="NETWORK",
                                              event_type="TRACKED_FLOW", action="OBSERVE", outcome="UNKNOWN",
                                              decision="UNKNOWN", details={"direction": "FORWARDED"})
            store.record(value)
            with patch.object(user_bus, "FLOW_STATUS_PATH", status_path), \
                    patch.object(user_bus, "user_store", return_value=store), \
                    patch.object(user_bus, "network_summary", return_value={"activity": []}), \
                    patch.object(user_bus, "assess_network", side_effect=lambda rows: rows):
                result = user_bus.unified_network_activity(0, 120)
                self.assertEqual(result["state"], "DEGRADED")
                current = user_bus.stamp(user_bus.now()+user_bus.dt.timedelta(seconds=15))
                user_bus.network_summary.return_value.update(opensnitch={"state":"OPERATING"}, fresh_until=current)
                self.assertEqual(user_bus.unified_network_activity(0,120)["state"], "OPERATING")
                user_bus.network_summary.return_value["fresh_until"]="2020-01-01T00:00:00Z"
                self.assertEqual(user_bus.unified_network_activity(0,120)["state"], "DEGRADED")
                user_bus.network_summary.return_value["fresh_until"]=current
                for missed in (1, False, None):
                    status_path.write_text(json.dumps({"state": "OPERATING", "at": user_bus.stamp(user_bus.now()), "missed": missed}))
                    gap = user_bus.unified_network_activity(0,120)
                    self.assertTrue(gap["gap"])
                    self.assertEqual(gap["state"], "DEGRADED")
                status_path.write_text("[]")
                self.assertEqual(user_bus.unified_network_activity(0,120)["state"], "DEGRADED")
            self.assertTrue(result["unified_snapshot"])
            self.assertEqual(result["summary"]["unknown"], 1)
            self.assertEqual(result["events"][0]["event_id"], value["event_id"])

    def test_network_delta_advances_only_through_delivered_events(self):
        events = [{"sequence": i, "event_id": str(i)} for i in range(700, 100, -1)]
        snapshot = {"schema": user_bus.NETWORK_SCHEMA, "activity": events,
                    "opensnitch": {"state": "OPERATING"}, "activity_next_sequence": 700}
        with patch.object(user_bus, "network_summary", return_value=snapshot), \
             patch.object(user_bus, "_with_network_location", side_effect=lambda item: item), \
             patch.object(user_bus, "assess_network", side_effect=lambda selected, **_: selected):
            first = user_bus.network_activity(100, 256)
            second = user_bus.network_activity(first["next_sequence"], 256)
            third = user_bus.network_activity(second["next_sequence"], 256)
            self.assertTrue(first["has_more"] and second["has_more"])
            self.assertFalse(third["has_more"])
            self.assertEqual([first["next_sequence"], second["next_sequence"], third["next_sequence"]],
                             [356, 612, 700])
            self.assertEqual(sorted(e["sequence"] for part in (first, second, third) for e in part["events"]),
                             list(range(101, 701)))
            self.assertTrue(user_bus.network_activity(80)["gap"])
            self.assertTrue(user_bus.network_activity(701)["gap"])

    def test_shell_collection_compares_vpn_at_completion_without_renewing_posture(self):
        import datetime as dt
        sample = dt.datetime(2026, 8, 24, 12, 0, tzinfo=dt.timezone.utc)
        summary = {"state": "PROTECTED", "fresh_until": "2026-08-24T12:02:00Z"}
        context = SimpleNamespace(GetSummary=lambda: json.dumps(summary))
        dns = {"schema": "greyward.secure-dns/v1", "generated_at": "2026-08-24T12:00:02Z",
               "effective_policy": "VPNOwned", "vpn_links": ["synthetic0"]}
        with patch.object(user_bus, 'now', side_effect=[sample, sample + dt.timedelta(seconds=3)]), \
             patch.object(user_bus, 'network_summary', return_value={}), \
             patch.object(user_bus, '_profile_call', return_value={}), \
             patch.object(user_bus, 'user_store'), \
             patch.object(user_bus, 'build_security_digest', return_value={}), \
             patch.object(user_bus, 'secure_dns_state', return_value=dns), \
             patch.object(user_bus, '_update_transaction', return_value={}), \
             patch.object(user_bus, '_write_shell_summary_cache'):
            value = json.loads(user_bus.SecurityContext.GetShellSummary(context))
        self.assertEqual(value['vpn']['state'], 'ACTIVE')
        self.assertEqual(value['fresh_until'], '2026-08-24T12:00:30Z')

    def test_other_provider_failure_preserves_private_network_sample(self):
        context = Mock()
        context.GetSummary.side_effect = OSError("down")
        private = {"port_requests": [{"ref": "sample-only"}]}
        with patch.object(user_bus, "network_summary", return_value=private) as read, \
                patch.object(user_bus, "_profile_call", side_effect=OSError("profile unavailable")), \
                patch.object(user_bus, "_write_shell_summary_cache"):
            summary, network = user_bus.SecurityContext.shell_sample(context)
            read.assert_called_once()
            self.assertIs(network, private)
            self.assertNotIn("sample-only", summary)

    def test_dbus_thread_support_precedes_service_observer_construction(self):
        import greyward_security_context.session10_bus as session10
        for module, constructor in [(user_bus, 'SecurityContext'), (session10, 'Session10SecurityContext')]:
            with self.subTest(entrypoint=module.__name__):
                events = []
                with patch.object(module.dbus.mainloop.glib, 'threads_init', side_effect=lambda: events.append('threads')), \
                     patch.object(module.dbus.mainloop.glib, 'DBusGMainLoop'), \
                     patch.object(module.dbus, 'SessionBus'), patch.object(module.dbus.service, 'BusName'), \
                     patch.object(module, 'UsbContext', side_effect=lambda: events.append('usb')), \
                     patch.object(module, 'SensorContext'), patch.object(module, constructor), \
                     patch.object(module.GLib, 'MainLoop'):
                    module.main()
                self.assertEqual(events, ['threads', 'usb'])

    def test_safe_open_start_is_not_success_and_later_failure_replaces_it(self):
        context = object.__new__(user_bus.SecurityContext)
        context.usb = SimpleNamespace(events=[], telemetry=None)
        context.safe_open_processes = {}
        context.application_workflows = object()
        context._application_actor = lambda sender: (1002, 10, 123)
        outcomes = []
        context._record_file_security_event = lambda event, action, outcome, *args: outcomes.append(outcome)
        process = object()
        with patch.object(user_bus, "launch_safe_open", return_value=(process, Path("/synthetic/document.txt"))), patch.object(user_bus, "monitor_safe_open") as monitor:
            result = json.loads(context.SafeOpen("/synthetic/document.txt"))
            self.assertEqual(result["state"], "LAUNCHED")
            self.assertIn("Session protection remains separately reported", result["detail"])
            self.assertEqual(context.usb.events[0]["title"], "Safe Open starting")
            monitor.call_args.args[1](1)
        self.assertEqual(len(context.usb.events), 1)
        self.assertEqual(context.usb.events[0]["title"], "Safe Open context failed")
        self.assertEqual(context.safe_open_processes, {})
        self.assertEqual(outcomes, ["STARTED", "FAILURE"])

    def test_invalid_safe_open_input_keeps_its_typed_refusal(self):
        context = object.__new__(user_bus.SecurityContext)
        context.usb = SimpleNamespace(events=[], telemetry=None)
        context.application_workflows = object()
        context._application_actor = lambda sender: (1002, 10, 123)
        context._record_file_security_event = lambda *args, **kwargs: None
        with patch.object(user_bus, "launch_safe_open", side_effect=user_bus.SafeOpenError("Invalid selected file")):
            result = json.loads(context.SafeOpen("bad\0path"))
        self.assertFalse(result["ok"])
        self.assertEqual(result["state"], "FAILED")
        self.assertNotIn("file_ref", context.usb.events[0])

    def test_live_devices_remain_distinct_when_local_history_fails(self):
        context = object.__new__(user_bus.UsbContext)
        def unavailable(_observations):
            raise OSError("history is read-only")
        context.telemetry = SimpleNamespace(
            list_devices=lambda: {"devices": []}, sync_devices=unavailable)
        devices = [{"name": "Same name", "state": "BLOCK", "authorized": False,
                    "device_class": "EXTERNAL_INPUT", "connection_ref": key * 32}
                   for key in ("a", "b")]
        result = context.device_overview(devices)
        self.assertEqual([item["reference"] for item in result["live_devices"]],
                         ["a" * 32, "b" * 32])
        summary = user_bus.device_summary(result, user_bus.now())
        self.assertEqual(summary["connected_external"], 2)
        self.assertIsNone(summary["new_unknown_count"])
        self.assertEqual(summary["source_state"], "UNAVAILABLE")
        failed = context.device_overview([], "Device service unavailable")
        self.assertNotIn("live_devices", failed)
        self.assertIsNone(user_bus.device_summary(failed, user_bus.now())["connected_external"])

    def test_summary_reuses_the_usbguard_snapshot_for_device_overview(self):
        context = object.__new__(user_bus.UsbContext)
        calls = []

        class Adapter:
            def list_devices(self):
                calls.append(True)
                return []

        context.adapter = Adapter()
        context.events = []
        context.blocked = set()
        context.telemetry = SimpleNamespace(
            list_devices=lambda: {"devices": []},
            sync_devices=lambda observations: {"devices": []},
        )

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(user_bus, "STATE_PATH", Path(directory) / "missing-summary.json"):
                context.summary()

        self.assertEqual(len(calls), 1)


@unittest.skipIf(user_bus is None, "Security Context runtime dependencies are unavailable on this host")
class BoundedProbeCacheTests(unittest.TestCase):
    def test_local_history_forwarding_keeps_unavailable_distinct_from_empty(self):
        context = object.__new__(user_bus.SecurityContext)
        empty = {"schema": user_bus.local_activity.SCHEMA, "state": "AVAILABLE", "items": []}
        with patch.object(user_bus.local_activity, "read", return_value=empty):
            self.assertEqual(json.loads(context.GetLocalActivity()), empty)
        with patch.object(user_bus.local_activity, "read", side_effect=user_bus.TelemetryError("unavailable")):
            self.assertIsNone(json.loads(context.GetLocalActivity())["items"])
        with patch.object(user_bus.local_activity, "record", return_value=empty) as writer:
            self.assertEqual(json.loads(context.RecordLocalActivity('{"fixed":"metadata"}')), empty)
            writer.assert_called_once_with('{"fixed":"metadata"}')
        with patch.object(user_bus.local_activity, "clear", side_effect=user_bus.TelemetryError("failed readback")):
            self.assertEqual(json.loads(context.ClearLocalActivity())["state"], "UNAVAILABLE")

    def test_application_read_adapter_preserves_typed_arguments_and_unavailable_state(self):
        context = object.__new__(user_bus.SecurityContext)
        unavailable = {"schema": APPLICATION_SECURITY_SCHEMA,
                       "source_state": {"state": "UNAVAILABLE", "reason": "BROKER_UNAVAILABLE"}, "projection": None}
        reference = "installation_" + "a" * 64
        with patch.object(user_bus, "ApplicationSecurityReads") as factory:
            factory.return_value.coverage.return_value = unavailable
            factory.return_value.applications.return_value = unavailable
            factory.return_value.application.return_value = unavailable
            self.assertEqual(json.loads(context.GetApplicationCoverage()), unavailable)
            self.assertEqual(json.loads(context.ListApplications(10, True, 2, reference)), unavailable)
            factory.return_value.applications.assert_called_once_with(10, True, 2, reference)
            self.assertEqual(json.loads(context.GetApplication(reference)), unavailable)
            factory.return_value.application.assert_called_once_with(reference)
            factory.return_value.application.side_effect = user_bus.ApplicationReadError("INVALID_REQUEST")
            self.assertIsNone(json.loads(context.GetApplication("../secret"))["projection"])

    def test_journal_survives_local_failure_without_widening_filters(self):
        filters = {"scope":"SECURITY","limit":60}
        proof = {"state":"AVAILABLE","events":[{"event_id":"case","category":"FILE_SECURITY",
                 "provenance":{"state":"JOURNAL_BACKED"}}]}
        with patch.object(user_bus,"user_store",side_effect=user_bus.TelemetryError("offline")), \
                patch.object(user_bus,"history_evidence",return_value=proof) as read:
            result = user_bus.telemetry_query(filters)
            self.assertEqual(result["source_state"]["state"],"UNAVAILABLE")
            self.assertEqual(result["journal_state"],"AVAILABLE")
            self.assertEqual(result["events"],proof["events"])
            for key in ("cursor","severity","operation_id","boot_id","session_id","source","assessment"):
                self.assertEqual(user_bus.telemetry_query(dict(filters,**{key:"filtered"}))["events"],[])
            read.assert_called_once()

    def test_local_record_cannot_inherit_proof_on_outage(self):
        row = dict(event_id="case",category="FILE_SECURITY",provenance={"state":"JOURNAL_BACKED"})
        with patch.object(user_bus,"history_evidence",return_value={"state":"UNAVAILABLE"}):
            result=user_bus.attach_history_evidence(dict(events=[row]),dict(scope="SECURITY"))
        self.assertEqual(result["journal_state"],"UNAVAILABLE")
        self.assertEqual(result["events"][0]["provenance"]["state"],"EVIDENCE_UNAVAILABLE")

    def test_history_reads_do_not_import_or_mutate_storage(self):
        store = SimpleNamespace(
            query=lambda filters, **options: {"read_only": options["read_only"], "events": []},
            related=lambda identity, limit, **options: {"read_only": options["read_only"], "events": []},
        )
        with patch.object(user_bus, "user_store", return_value=store), \
                patch.object(user_bus, "import_root_spool", side_effect=AssertionError("Read attempted import")):
            self.assertTrue(user_bus.telemetry_query('{}')["read_only"])
            self.assertTrue(user_bus.telemetry_related('{"event_id":"event"}')["read_only"])
            self.assertEqual(user_bus.telemetry_related('{}')["source_state"]["state"], "UNAVAILABLE")

    def test_history_reconciliation_migrates_only_the_existing_store(self):
        calls = []
        store = SimpleNamespace(reconcile_findings=lambda: calls.append("migrate") or {"complete": True, "processed": 0},
                                reconcile_network_verdicts=lambda: None, reconcile_network_duplicates=lambda *_: 0)
        with patch.object(user_bus, "user_store", return_value=store), \
                patch.object(user_bus, "INBOUND_SPOOL_PATH", Mock(stat=Mock(side_effect=FileNotFoundError))), \
                patch.object(user_bus, "FLOW_SPOOL_PATH", Mock(stat=Mock(side_effect=FileNotFoundError))), \
                patch.object(user_bus, "import_root_spool", side_effect=lambda selected,*args,**kwargs: calls.append("import") or {}), \
                patch.object(user_bus.local_activity, "migrate", return_value={"complete": True, "processed": 0}):
            context = object.__new__(user_bus.SecurityContext)
            self.assertEqual(context.reconcile_history()["state"], "AVAILABLE")
        self.assertEqual(calls, ["import", "migrate", "import", "import"])

    def test_explicit_invalidation_clears_all_mutable_state_caches(self):
        context = object.__new__(user_bus.SecurityContext)
        context._summary_cache = "cached-summary"
        context._summary_cache_at = 123.0
        context._summary_cache_lock = user_bus.threading.Lock()
        previous_posture = user_bus._AUTHORITATIVE_POSTURE_CACHE
        previous_network = user_bus._NETWORK_HEALTH_CACHE
        try:
            user_bus._AUTHORITATIVE_POSTURE_CACHE = (123.0, {"state": "PROTECTED"})
            user_bus._NETWORK_HEALTH_CACHE = (123.0, (True, True))
            context._invalidate_caches()
            self.assertIsNone(context._summary_cache)
            self.assertEqual(0.0, context._summary_cache_at)
            self.assertIsNone(user_bus._AUTHORITATIVE_POSTURE_CACHE)
            self.assertIsNone(user_bus._NETWORK_HEALTH_CACHE)
        finally:
            user_bus._AUTHORITATIVE_POSTURE_CACHE = previous_posture
            user_bus._NETWORK_HEALTH_CACHE = previous_network

    def test_shared_checks_keep_center_posture_despite_detail_transport_failure(self):
        checks = [{"check_id": "devices.usbguard.posture", "state": "PROTECTED", "accepted_deviation": True}]
        canonical = {"state": "PROTECTED", "review_count": 0, "unavailable_count": 1,
                     "attention_count": 1, "detail": "Shared evaluator", "checks": checks}
        value = {"state": "UNAVAILABLE", "live_states": [{"kind": "USB", "state": "UNAVAILABLE"}],
                 "review_count": 3, "unavailable_count": 3}
        with patch.object(user_bus, "authoritative_posture", return_value=canonical):
            result = user_bus.apply_authoritative_posture(value)
        self.assertEqual(result["state"], "PROTECTED")
        self.assertEqual(result["evaluated_checks"], checks)
        self.assertEqual(result["review_count"], 0)
        self.assertEqual(result["unavailable_count"], 1)
        self.assertEqual(result["live_states"][0]["state"], "UNAVAILABLE")

    def test_native_snapshot_rejects_stale_inconsistent_or_foreign_evidence(self):
        current = user_bus.now()
        stamp = user_bus.stamp
        checks = [dict(check_id="system.test", state="PROTECTED",
                       requiredness="REQUIRED", accepted_deviation=False)]
        meta = dict(boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                    check_count=1, schema="greyward.protection.snapshot/v2", evaluator="2",
                    fresh_until=stamp(current + user_bus.dt.timedelta(seconds=2)))
        def read(**changes):
            payload=dict(schema="greyward.security.posture/v1", checks=checks, assessment=meta,
                         posture=dict(evaluated_at=stamp(current), state="PROTECTED"),
                         metrics=dict(unavailable=0, review_needed=0))
            return user_bus._validated_posture(json.dumps({**payload, **changes}), current)
        self.assertEqual(read()["fresh_until"], meta["fresh_until"])
        for bad in (dict(assessment=dict(meta, boot_id="other")),
                    dict(assessment=dict(meta, fresh_until=stamp(current))),
                    dict(checks=[dict(checks[0],state="UNKNOWN")]),
                    dict(checks=[dict(checks[0],accepted_deviation=True)]),
                    dict(checks=[]),dict(checks=checks*2),dict(metrics=dict(unavailable=0,review_needed=True))):
            with self.assertRaises(ValueError):
                read(**bad)

    def test_authoritative_posture_reuses_a_recent_result(self):
        previous = user_bus._AUTHORITATIVE_POSTURE_CACHE
        try:
            user_bus._AUTHORITATIVE_POSTURE_CACHE = None
            result = SimpleNamespace(
                stdout=json.dumps(
                    {
                        "schema": "greyward.security.posture/v1",
                        "checks": [{"check_id": "test", "state":"PROTECTED","requiredness":"REQUIRED","accepted_deviation":False}],
                        "posture": {"state": "PROTECTED", "evaluated_at": user_bus.stamp(user_bus.now())},
                        "metrics": {"review_needed": 0, "unavailable": 0},
                    }
                )
            )
            with patch.object(user_bus.subprocess, "run", return_value=result) as run:
                first = user_bus.authoritative_posture()
                second = user_bus.authoritative_posture()

            self.assertEqual(first["state"], "PROTECTED")
            self.assertEqual(first, second)
            run.assert_called_once()
        finally:
            user_bus._AUTHORITATIVE_POSTURE_CACHE = previous

    def test_network_service_health_reuses_service_and_socket_probes(self):
        previous = user_bus._NETWORK_HEALTH_CACHE
        try:
            user_bus._NETWORK_HEALTH_CACHE = None
            with patch.object(user_bus, "_service_active", side_effect=[True, True]) as probe, \
                 patch.object(user_bus, "_opensnitch_control_connected", return_value=True) as connected:
                first = user_bus._network_service_health()
                second = user_bus._network_service_health()

            self.assertEqual((True, True, True), first)
            self.assertEqual(first, second)
            self.assertEqual(2, probe.call_count)
            connected.assert_called_once()
        finally:
            user_bus._NETWORK_HEALTH_CACHE = previous

    def test_open_snitch_socket_probe_requires_an_established_peer(self):
        output = """u_str LISTEN 0 4096 /run/greyward-opensnitch/control-plane.sock 21255 * 0
u_str ESTAB 0 0 /run/greyward-opensnitch/control-plane.sock 16082 * 22710
"""
        result = SimpleNamespace(returncode=0, stdout=output)
        with patch.object(user_bus.subprocess, "run", return_value=result) as run:
            self.assertTrue(user_bus._opensnitch_control_connected())
        self.assertEqual(["/usr/bin/ss", "-xan"], run.call_args.args[0])

        result.stdout = output.replace("u_str ESTAB", "u_str LISTEN")
        with patch.object(user_bus.subprocess, "run", return_value=result):
            self.assertFalse(user_bus._opensnitch_control_connected())

    def test_network_service_health_refuses_missing_daemon_socket(self):
        previous = user_bus._NETWORK_HEALTH_CACHE
        try:
            user_bus._NETWORK_HEALTH_CACHE = None
            with patch.object(user_bus, "_service_active", return_value=True), \
                 patch.object(user_bus, "_opensnitch_control_connected", return_value=False):
                self.assertEqual((True, True, False), user_bus._network_service_health())
        finally:
            user_bus._NETWORK_HEALTH_CACHE = previous


if __name__ == "__main__":
    unittest.main()
