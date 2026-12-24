"""Session-local transitions; no audio/video, media contents."""
import datetime as dt
import hashlib
import json
import os
import threading
from pathlib import Path

from .shell_experience import item
from .update_center import restart_matches, offline_marker_identity

DAY = 86400


def mapping(value):
    return value if isinstance(value, dict) else {}


def recent(value, current, seconds=900):
    try:
        parsed = dt.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            return False
        observed = parsed.timestamp()
        return 0 <= current - observed <= seconds
    except (ValueError, TypeError, OverflowError):
        return False


class NoticePreferences:
    def __init__(self, path=None):
        self.path = path or Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config')) / 'greyward/security-notifications.json'
        self.lock = threading.Lock()

    def read(self):
        with self.lock:
            try:
                value = json.loads(self.path.read_text(encoding='utf-8'))
                enabled = isinstance(value, dict) and value.get('sensor_start') is True
            except FileNotFoundError:
                enabled = True  # No preference yet. Keep an explicit opt-out across upgrades.
            except (OSError, ValueError):
                enabled = False
        return {'sensor_start': enabled}

    def set_sensor_start(self, enabled):
        if type(enabled) is not bool:
            raise ValueError('sensor_start must be a boolean')
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix('.tmp')
            temporary.write_text(json.dumps({'sensor_start': enabled}), encoding='utf-8')
            temporary.chmod(0o600)
            os.replace(temporary, self.path)
        return self.read()


class SensorStarts:
    def __init__(self):
        self.active = None
        self.pending = {}
        self.sequence = 0

    def collect(self, capsule, enabled, current):
        signals = [s for s in capsule.get('signals', [])[:64] if s.get('category') == 'ACTIVE_SENSOR']
        # Loss of the observation source is not a stop/start transition.
        if not signals or any(s.get('state') not in {'ACTIVE', 'INACTIVE'} for s in signals):
            self.pending.clear()
            return []
        active = {str(s['signal_id']): s for s in signals if s.get('category') == 'ACTIVE_SENSOR' and s.get('state') == 'ACTIVE' and s.get('signal_id')}
        started = set(active) - self.active if self.active is not None else set()
        self.active = set(active)
        self.pending = {k: v for k, v in self.pending.items() if k in active and v[0] > current}
        if not enabled:
            self.pending.clear()
            return []
        for key in sorted(started):
            self.sequence += 1
            camera = key.startswith('camera')
            label = 'Camera' if camera else 'Microphone'
            app = str(active[key].get('application') or 'Unidentified application')[:120]
            identity = hashlib.sha256(key.encode()).hexdigest()[:20]
            self.pending[key] = (current + 35, item(f'sensor-start:{identity}:{self.sequence}', 'sensor-start', 'INFO',
                label + ' started', app + ' is using your ' + label.lower() + '.', 'privacy', application=app, sensor='camera' if camera else 'microphone'))
        return [v[1] for v in self.pending.values()]


def update_notices(snapshot, current, boot_id):
    """Require fresh, successful provider evidence, not a check-button response."""
    if not isinstance(snapshot, dict) or snapshot.get('schema') != 'org.greyward.update/v1':
        return []
    notices = []
    transaction = mapping(snapshot.get('transaction'))
    if transaction.get('phase') == 'READY_TO_RESTART' and restart_matches(transaction, boot_id, offline_marker_identity()):
        notices.append(item('updates-restart', 'update-notice', 'INFO', 'Restart required',
            'Update Center has prepared updates. Restart when convenient to finish installing them.', 'updates', reminder_seconds=DAY))
    if snapshot.get('snapshot_refreshing') or not recent(snapshot.get('generated_at'), current) or snapshot.get('snapshot_error'):
        return notices
    if transaction.get('phase') not in {None, 'IDLE', 'COMPLETE', 'FAILED', 'CANCELLED'}:
        return notices
    count = held = ordinary = 0
    records = snapshot.get('records')
    if not isinstance(records, list):
        return notices
    providers = mapping(snapshot.get('providers'))
    for record in records[:10000]:
        if not isinstance(record, dict):
            continue
        provider = mapping(providers.get(record.get('provider')))
        health = mapping(record.get('provider_health'))
        system = record.get('provider') == 'DNF5'
        # Neither a system upgrade nor a desktop hold dismisses independent
        # firmware notices, failed operations or a prepared restart.
        if system and snapshot.get('update_window') == 'QUIET':
            continue
        deferred = mapping(record.get('metadata')).get('compatibility_hold') is True
        pending = record.get('update_available') is True and not deferred
        waiting = system and deferred and record.get('update_available') is False
        if ((pending or waiting)
                and provider.get('state') == 'AVAILABLE' and health.get('state') == 'AVAILABLE'
                and recent(provider.get('last_successful_at'), current)
                and recent(record.get('observed_at'), current)):
            if record.get('security_relevance') == 'SECURITY_FIX':
                if waiting:
                    held += 1
                else:
                    count += 1
            elif (pending and system and record.get('category') == 'system'
                  and snapshot.get('update_window') in ('NOTIFY', 'REVIEW')):
                ordinary += 1
    if count or held:
        title = 'Security updates available' if count else 'Security updates deferred'
        detail = f'{count} security update(s) available. ' if count else ''
        if held:
            detail += f'{held} waiting for compatible versions.'
        notices.append(item('updates-security', 'update-notice', 'INFO', title,
                            detail.strip(), 'updates', reminder_seconds=DAY))
    elif ordinary:
        # Share the daily quota with security updates instead of stacking popups.
        notices.append(item('updates-security', 'update-notice', 'INFO', 'System updates available',
                            f'{ordinary} system update(s) available in Security Center.',
                            'updates', reminder_seconds=DAY))
    return notices
