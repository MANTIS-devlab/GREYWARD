"""Lifecycle coordinator inside the existing unprivileged session service."""
import copy
import json
import threading
import time
import logging
from pathlib import Path

import dbus
from gi.repository import GLib

from .notification_router import NotificationRouter, open_route
from .intelligence_client import snapshot as intelligence_snapshot
from .intelligence_notices import IncidentReviews, incident_notices
from .port_events import notices as port_notices
from .shell_experience import build_experience, RANK
from .usbguard import USB_SERVICE, DEVICES_INTERFACE
from .update_center import SCHEMA as UPDATE_SCHEMA
from .security_notices import NoticePreferences, SensorStarts, update_notices


class ShellRuntime:
    def __init__(self, service, bus, *, active=True):
        self.service = service
        self.lock = threading.Lock()
        self.bus = bus
        self.active = active
        self.operations = {}
        self.snapshot = {"schema": "greyward.security.experience/v1", "revision": 0, "posture": "UNAVAILABLE", "label": "Connecting", "reason": "Reading security status", "severity": "INFO", "items": [], "activity": [], "details": []}
        self.running = False
        self.dirty = True
        self.invalidate_pending = False
        self.last_full = 0
        self.shell, self.files, self.network = {}, {}, {}
        self.router = NotificationRouter(bus, self.dispatch)
        self.reviews = IncidentReviews()
        system = dbus.SystemBus()
        self.notice_preferences = NoticePreferences()
        self.sensor_starts = SensorStarts()
        self.update_snapshot = {}
        self.next_update_check = 0
        self.boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        if not active:
            self.snapshot['reason'] = 'No eligible graphical session; background collectors are inactive.'
            self.timer = None
            return
        for member in ('DevicePresenceChanged', 'DevicePolicyChanged', 'DevicePolicyApplied'):
            system.add_signal_receiver(self.invalidate, signal_name=member, dbus_interface=DEVICES_INTERFACE, bus_name=USB_SERVICE)
        system.add_signal_receiver(self.invalidate, signal_name='NameOwnerChanged', dbus_interface='org.freedesktop.DBus', arg0=USB_SERVICE)
        system.add_signal_receiver(self.invalidate_files, signal_name='FileSecurityChanged', dbus_interface='systems.mantis.greyward.ClamAvScan1', bus_name='systems.mantis.greyward.ClamAvScan1')
        self.files_dirty = True
        self.timer = GLib.timeout_add_seconds(2, self.tick)
        self.tick()

    def invalidate(self, *args):
        if not self.active:
            return
        self.service.usb.invalidate_devices()
        self.dirty = True
        if not getattr(self, 'invalidate_pending', False):
            self.invalidate_pending = True
            GLib.idle_add(self._tick_once)

    def invalidate_files(self, *args):
        # Scan completion never invalidates firmware, package or network evidence.
        self.files_dirty = True
        if self.active and not self.invalidate_pending:
            self.invalidate_pending = True
            GLib.idle_add(self._tick_once)

    def _tick_once(self):
        self.invalidate_pending = False
        self.tick()
        return False

    def read(self):
        with self.lock: return copy.deepcopy(self.snapshot)

    def tick(self):
        if not self.active:
            return True
        if not self.running:
            self.running = True
            threading.Thread(target=self._collect, daemon=True).start()
        return True

    def _collect(self):
        try:
            invalidated = self.dirty
            full = invalidated or time.monotonic() - self.last_full >= 10
            self.dirty = False
            if invalidated:
                # Cache locks may be held by a bounded provider read. Never
                # wait for them in a D-Bus action or provider-signal callback.
                self.service._invalidate_caches()
            if full:
                workflows = getattr(self.service, 'application_workflows', None)
                if workflows is not None:
                    workflows.reconcile_access_events()
                self.service.reconcile_history()
                encoded, self.network = self.service.shell_sample()
                self.shell = json.loads(encoded)
                self._read_updates()
                self.last_full = time.monotonic()
            if full or getattr(self, 'files_dirty', True):
                self.files_dirty = False
                self.files = json.loads(self.service.GetFileSecuritySummary())
            devices, error = self.service.usb.devices(background=True)
            capsule = self.service.privacy_snapshot((devices, error))
            connected = {x.get('connection_ref') for x in devices} if not error else None
            for ref, op in tuple(self.operations.items()):
                if connected is not None and ref not in connected:
                    self.operations.pop(ref, None)
                elif op.get('expires_at', float('inf')) < time.monotonic():
                    self.operations.pop(ref, None)
                elif op.get('state') == 'INDETERMINATE' and connected is not None:
                    device = next(x for x in devices if x.get('connection_ref') == ref)
                    if device.get('authorized') and (op.get('mode') == 'once' or device.get('trusted')):
                        op.update(state='COMPLETE', detail='Device permission confirmed.', expires_at=time.monotonic() + 5)
            previous = self.read().get('items', []) or [record.get('item', {}) for record in self.router.records.values()]
            workflows = getattr(self.service, 'application_workflows', None)
            blocks = workflows.recent_access_blocks() if workflows is not None else []
            value = build_experience(self.shell, capsule, devices, error, self.files, self.network, self.operations, previous, blocks)
            notices = update_notices(self.update_snapshot, time.time(), self.boot_id)
            evidence = intelligence_snapshot({'limit':16, 'channel':'NETWORK'})
            notices.extend(incident_notices(self.reviews.annotate(evidence)))
            notices.extend(port_notices(evidence.get('listeners', []), self.network))
            notices.extend(self.sensor_starts.collect(capsule, self.notice_preferences.read()['sensor_start'], time.monotonic()))
            # Informational starts/updates do not change protection posture.
            value['notices'] = notices
            value['operations'] = [{k: v for k, v in op.items() if k != 'expires_at'} for op in self.operations.values()]
            GLib.idle_add(self._publish, value, full)
        except Exception:
            logging.exception('Security shell collection failed')
            # Preserve the last confirmed snapshot only until its own deadline.
            # A failed provider does not fabricate a resolved condition.
            GLib.idle_add(self._failed)

    def _read_updates(self):
        # One request per full collection. Follow an in-flight check even
        # on slow links; the service coalesces reads of that same operation.
        current = time.monotonic()
        try:
            proxy = dbus.Interface(self.bus.get_object('org.greyward.Update1', '/org/greyward/Update1'), 'org.greyward.Update1')
            if current >= self.next_update_check or self.update_snapshot.get('snapshot_refreshing'):
                snapshot = json.loads(str(proxy.GetSnapshot(timeout=3)))
                if (not isinstance(snapshot, dict) or snapshot.get('schema') != UPDATE_SCHEMA
                        or not isinstance(snapshot.get('transaction', {}), dict)):
                    raise ValueError('Invalid update snapshot')
                self.update_snapshot = snapshot
                self.next_update_check = current + 900
            else:
                transaction = json.loads(str(proxy.GetTransactionStatus(timeout=3)))
                if not isinstance(transaction, dict):
                    raise ValueError('Invalid update transaction')
                previous = self.update_snapshot.get('transaction') or {}
                self.update_snapshot['transaction'] = transaction
                if (transaction.get('phase') in ('COMPLETE', 'CANCELLED', 'FAILED')
                        and any(previous.get(k) != transaction.get(k) for k in ('id', 'phase'))):
                    # A pre-install offer is no longer evidence after completion.
                    self.update_snapshot.pop('records', None)
                    self.next_update_check = 0
        except (dbus.DBusException, ValueError):
            # A bare transaction cannot restore the versioned snapshot.
            # Reacquire it on the next normal tick, never spin in this call.
            self.update_snapshot = {}
            self.next_update_check = 0

    def _failed(self):
        self.running = False
        self.dirty = True
        return False

    def mark_reviewed(self, case_id, revision, evidence):
        state = self.reviews.mark(case_id, revision, evidence)
        if state == 'REVIEWED':
            # Reconcile the raw finding, card and native delivery together.
            # Do not refresh freshness timestamps or the protection assessment.
            self._publish(self.read(), False, release_collector=False)
        return state

    def _publish(self, value, heartbeat, release_collector=True):
        # A collection started before a click can still arrive afterwards.
        if value.get('notices'):
            value['notices'] = self.reviews.pending(value['notices'])
        # One server-side gate drives both the DMS alert surface and native
        # notifications. Keep the full live items in the presentation so
        # posture stays current while short warning flaps remain quiet.
        combined = value.get('items', []) + value.get('notices', [])
        notification_items = self.router.eligible_items(sorted(combined, key=lambda entry: RANK.get(entry.get('severity'), 4)))
        value['notification_items'] = notification_items
        with self.lock:
            old = {k: v for k, v in self.snapshot.items() if k not in {'revision', 'fresh_until', 'display_fresh_until'}}
            shape = {k: v for k, v in value.items() if k not in {'revision', 'fresh_until', 'display_fresh_until'}}
            changed = old != shape
            value['revision'] = self.snapshot.get('revision', 0) + int(changed)
            self.snapshot = value
        try:
            if changed or heartbeat or self.router.pending is True:
                # A popup can arrive before Notify returns its ID. Signal only
                # after the native ID and the live view have been paired.
                try:
                    self.router.reconcile(notification_items)
                except Exception:
                    logging.exception("Desktop notification delivery interrupted")
                self.service.ShellSummaryChanged(value['revision'])
        finally:
            if release_collector:
                self.running = False
        return False

    def trust(self, reference, mode):
        if mode not in {'once', 'always'}:
            return {'ok': False, 'state': 'INVALID', 'detail': 'Unknown trust action.'}
        return {'ok': False, 'state': 'SESSION_REQUIRED',
                'detail': 'This background request cannot show the USB approval prompt. Use Trust once or Trust always in the GREYWARD taskbar; the device remains blocked until approved.'}

    def dispatch(self, current, selected):
        if selected == 'open':
            if current.get('kind') == 'port-request':
                open_route('port-review', current.get('review_ref'))
                return
            open_route(current.get('route', 'overview'), current.get('incident_ref') or current.get('resource_ref'))
