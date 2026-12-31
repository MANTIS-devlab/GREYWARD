import copy
import threading
import unittest
from unittest.mock import Mock, patch
try:
    from greyward_security_context.shell_runtime import ShellRuntime
except ModuleNotFoundError:
    ShellRuntime = None


@unittest.skipIf(ShellRuntime is None, 'Session runtime requires Fedora D-Bus and GLib')
class OperationTests(unittest.TestCase):
    def test_signal_burst_coalesces_one_idle_callback_without_losing_dirty_state(self):
        runtime = object.__new__(ShellRuntime)
        runtime.active = True
        runtime.dirty = False
        runtime.invalidate_pending = False
        runtime.tick = Mock()
        runtime.service = Mock()
        with patch('greyward_security_context.shell_runtime.GLib.idle_add') as schedule:
            for _ in range(20): runtime.invalidate()
            self.assertTrue(runtime.service.usb.invalidate_devices.called)
            schedule.assert_called_once()
            self.assertTrue(runtime.dirty)
            runtime._tick_once()
            self.assertFalse(runtime.invalidate_pending)
            runtime.tick.assert_called_once()
            runtime.invalidate()
            self.assertEqual(schedule.call_count, 2)

    def test_review_clears_the_raw_finding_and_delivery_only_for_the_reviewed_evidence(self):
        from greyward_security_context.intelligence_notices import incident_notices
        case_id, rev = 'incident-'+'a'*24, 'b'*32
        case = {'id':case_id, 'review_revision':rev, 'state':'ACTIVE', 'classification':'SUSPICIOUS','score':35}
        fresh = {'schema':'greyward.intelligence/v1', 'sensor':{'state':'ACTIVE'},
                 'incidents':[case], 'events':[{'incident_id':case_id}]}
        first, = incident_notices(fresh)
        other = dict(first, id='behavioral:incident-'+'c'*24, incident_ref='incident-'+'c'*24)
        usb = dict(self.runtime.snapshot['items'][0],severity='ACTION')
        previous = {'items':[usb], 'notices':[first,other], 'revision':7, 'posture':'PROTECTED',
                    'fresh_until':'original','notification_items':[first,other,usb]}
        runtime=self.runtime
        runtime.snapshot=copy.deepcopy(previous)
        runtime.running=True
        for rejected in (dict(fresh,events=[]),dict(fresh,incidents=[]),
                         dict(fresh,sensor={'state':'UNAVAILABLE'}),dict(fresh,incidents=[dict(case,review_revision='d'*32)])):
            self.assertNotEqual(runtime.mark_reviewed(case_id,rev,rejected),'REVIEWED')
            self.assertEqual(previous,runtime.snapshot)
        self.assertEqual(runtime.mark_reviewed(case_id,rev,fresh),'REVIEWED')
        runtime.service.ShellSummaryChanged.assert_called_once_with(8)
        runtime.router.reconcile.assert_called_once()
        self.assertTrue(runtime.running)
        self.assertEqual(runtime.snapshot['fresh_until'],'original')
        self.assertEqual(runtime.snapshot['posture'],'PROTECTED')
        self.assertEqual(runtime.snapshot['notices'],[other])
        self.assertCountEqual(runtime.snapshot['notification_items'],[other,usb])
        runtime._publish(copy.deepcopy(previous),False)
        self.assertEqual(runtime.snapshot['notices'],[other])
        view=runtime.reviews.annotate(copy.deepcopy(fresh))
        self.assertTrue(view['incidents'][0]['reviewed'])
        self.assertEqual(view['events'],fresh['events'])
        self.assertFalse(incident_notices(view))
        case.update(score=80,classification='HIGH_THREAT',review_revision='e'*32)
        new, = incident_notices(runtime.reviews.annotate(fresh))
        self.assertEqual(new['severity'],'CRITICAL')
        self.assertEqual(runtime.reviews.pending([new]),[new])

    def test_background_reconciliation_precedes_read_projection(self):
        runtime = self.runtime
        runtime.dirty = True
        runtime.last_full = 0
        runtime.shell, runtime.files, runtime.network = {}, {}, {}
        calls = []
        runtime.service.reconcile_history.side_effect = lambda: calls.append("ingest")
        runtime.service.shell_sample.side_effect = lambda: calls.append("project") or ('{}', {"policy_revision": 7})
        runtime.service.GetFileSecuritySummary.return_value = '{}'
        runtime.service.privacy_snapshot.return_value = {}
        runtime.service.usb.devices.return_value = ([], None)
        runtime.router.records = {}
        with patch('greyward_security_context.user_bus.network_summary', return_value={}), \
                patch('greyward_security_context.shell_runtime.build_experience', return_value={}), \
                patch('greyward_security_context.shell_runtime.GLib.idle_add'):
            runtime._collect()
        self.assertEqual(calls, ["ingest", "project"])
        self.assertEqual(runtime.network, {"policy_revision": 7})
        runtime.service.usb.devices.assert_called_once_with(background=True)
        runtime.service.privacy_snapshot.assert_called_once_with(([], None))

    def setUp(self):
        self.runtime = object.__new__(ShellRuntime)
        from greyward_security_context.intelligence_notices import IncidentReviews
        self.runtime.reviews = IncidentReviews()
        self.runtime.active = True
        self.runtime.lock = threading.Lock()
        self.runtime.operations = {}
        self.runtime.snapshot = {'revision': 1, 'items': [{'id': 'usb:ref', 'connection_ref': 'ref', 'title': 'Test', 'actions': [{'id': 'trust_once'}]}],
                                 'notification_items': [{'id': 'usb:ref', 'connection_ref': 'ref', 'title': 'Test', 'actions': [{'id': 'trust_once'}]}]}
        self.runtime.invalidate = Mock()
        self.runtime.service = Mock()
        self.runtime.router = Mock()
        self.runtime.router.eligible_items.side_effect = lambda items: items
        self.runtime.bus = Mock()
        self.runtime.update_snapshot = {}
        self.runtime.boot_id = 'test-boot'
        self.runtime._read_updates = Mock()
        self.runtime.notice_preferences = Mock()
        self.runtime.notice_preferences.read.return_value = {'sensor_start': False}
        self.runtime.sensor_starts = Mock()
        self.runtime.sensor_starts.collect.return_value = []
        self.runtime.running = False

    def test_file_change_does_not_invalidate_unrelated_posture(self):
        runtime = self.runtime
        runtime.dirty = False
        runtime.files_dirty = False
        runtime.invalidate_pending = False
        with patch('greyward_security_context.shell_runtime.GLib.idle_add') as schedule:
            runtime.invalidate_files()
        self.assertTrue(runtime.files_dirty)
        self.assertFalse(runtime.dirty)
        runtime.service._invalidate_caches.assert_not_called()
        schedule.assert_called_once()

    def test_headless_instance_never_schedules_collection(self):
        runtime = self.runtime
        runtime.active = False
        with patch('greyward_security_context.shell_runtime.threading.Thread') as thread:
            runtime.tick()
        thread.assert_not_called()

    def test_display_lease_renewal_does_not_change_revision_or_notifications(self):
        self.runtime.snapshot.update(fresh_until='expired', display_fresh_until='old')
        value = copy.deepcopy(self.runtime.snapshot)
        value.update(display_fresh_until='renewed')
        self.runtime._publish(value, False)
        self.assertEqual(self.runtime.snapshot['revision'], 1)
        self.assertEqual(self.runtime.snapshot['display_fresh_until'], 'renewed')
        self.runtime.service.ShellSummaryChanged.assert_not_called()
        self.runtime.router.reconcile.assert_not_called()

    def test_metadata_checks_are_spaced_but_ready_transaction_is_read_promptly(self):
        import json
        proxy = Mock()
        proxy.GetSnapshot.return_value = json.dumps({'schema':'org.greyward.update/v1', 'snapshot_refreshing': True})
        proxy.GetTransactionStatus.return_value = json.dumps({'phase': 'READY_TO_RESTART'})
        runtime = self.runtime
        runtime.next_update_check = 0
        # Call the real method; the collection test separately mocks it.
        with patch('greyward_security_context.shell_runtime.dbus.Interface', return_value=proxy), \
                patch('greyward_security_context.shell_runtime.time.monotonic', return_value=100):
            ShellRuntime._read_updates(runtime)
        self.assertEqual(runtime.next_update_check, 1000)
        self.assertEqual(proxy.GetSnapshot.call_count, 1)
        proxy.GetSnapshot.return_value = json.dumps({'schema':'org.greyward.update/v1', 'snapshot_refreshing': False})
        with patch('greyward_security_context.shell_runtime.dbus.Interface', return_value=proxy), \
                patch('greyward_security_context.shell_runtime.time.monotonic', return_value=110):
            ShellRuntime._read_updates(runtime)
        with patch('greyward_security_context.shell_runtime.dbus.Interface', return_value=proxy), \
                patch('greyward_security_context.shell_runtime.time.monotonic', return_value=120):
            ShellRuntime._read_updates(runtime)
        self.assertEqual(proxy.GetSnapshot.call_count, 2)
        proxy.GetTransactionStatus.assert_called_once()
        self.assertEqual(runtime.update_snapshot['transaction']['phase'], 'READY_TO_RESTART')

    def test_slow_refresh_and_restart_after_transport_loss(self):
        import dbus
        import json
        from greyward_security_context.security_notices import update_notices
        runtime = self.runtime
        runtime.next_update_check = 0
        ready = dict(phase="READY_TO_RESTART", restart_required="REQUIRED", boot_id="boot",
                     id="dnf5-1", operation="apply", restart_marker=[123],
                     provider_results=[dict(provider="DNF5", state="SUCCESS")])
        snap = dict(schema="org.greyward.update/v1", records=[{}])
        proxy = Mock()
        proxy.GetSnapshot.side_effect = [json.dumps(dict(snap, snapshot_refreshing=True)),
                                         json.dumps(snap), json.dumps(dict(snap, transaction=ready))]
        proxy.GetTransactionStatus.side_effect = [dbus.DBusException("restart"), '{"phase":"COMPLETE"}']
        with patch("greyward_security_context.shell_runtime.dbus.Interface", return_value=proxy), \
                patch("greyward_security_context.shell_runtime.time.monotonic", side_effect=[100, 170, 180, 190, 200]), \
                patch("greyward_security_context.security_notices.offline_marker_identity", return_value=[123]):
            ShellRuntime._read_updates(runtime)
            ShellRuntime._read_updates(runtime)
            self.assertEqual(proxy.GetSnapshot.call_count, 2)
            ShellRuntime._read_updates(runtime)
            self.assertFalse(runtime.update_snapshot)
            ShellRuntime._read_updates(runtime)
            notices = update_notices(runtime.update_snapshot, 190, "boot")
            self.assertEqual([n["id"] for n in notices], ["updates-restart"])
            self.assertFalse(update_notices(runtime.update_snapshot, 190, "different-boot"))
            ShellRuntime._read_updates(runtime)
            self.assertNotIn("records", runtime.update_snapshot)
            self.assertEqual(runtime.next_update_check, 0)

    def test_widget_and_native_notifications_receive_the_same_eligible_items(self):
        live = [
            {'id': 'usb:ref', 'severity': 'ACTION'},
            {'id': 'firewall-unavailable', 'severity': 'WARNING'},
        ]
        eligible = [live[0]]
        self.runtime.router.eligible_items.side_effect = None
        self.runtime.router.eligible_items.return_value = eligible
        value = {'revision': 1, 'items': live, 'label': 'Review needed'}

        self.runtime._publish(value, True)

        self.assertIs(self.runtime.snapshot['notification_items'], eligible)
        self.runtime.router.eligible_items.assert_called_once_with(live)
        self.runtime.router.reconcile.assert_called_once_with(eligible)
        self.runtime.service.ShellSummaryChanged.assert_called_once_with(self.runtime.snapshot['revision'])

    def test_usb_approval_requires_the_active_desktop_session(self):
        result = self.runtime.trust('0' * 32, 'always')
        self.assertFalse(result['ok'])
        self.assertEqual(result['state'], 'SESSION_REQUIRED')
        self.assertIn('background request cannot show the USB approval prompt', result['detail'])
        self.assertIn('Trust always in the GREYWARD taskbar', result['detail'])

    def test_unsupported_usb_action_is_refused(self):
        self.assertFalse(self.runtime.trust('0' * 32, 'arbitrary')['ok'])
