#!/usr/bin/python3
"""Existing root network boundary: typed, reviewed, freshly authenticated edits."""
import concurrent.futures
import datetime as dt
import grp
import json
import logging
import os
import pwd
import re
import stat
from pathlib import Path
import threading
import time

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

from greyward_security_context.network_rules import POLICY_PATH, MAX_BYTES, PolicyError, PolicyStore, rule_id, policy_digest
from greyward_security_context.network_rule_transactions import RuleManager
from greyward_security_context.network_firewall import Firewall
from greyward_security_context.port_events import recent
from greyward_security_context.network_merge import current_engine
from greyward_security_context.desktop_authority import DesktopAuthority

BUS_NAME = "systems.mantis.greyward.OpenSnitchPolicy1"
OBJECT_PATH = "/systems/mantis/greyward/OpenSnitchPolicy1"
ACTION = "org.greyward.NetworkRules1.manage"


def resolve_executable(path):
    resolved = Path(path).resolve(strict=True)
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
        raise PolicyError('Choose an installed executable file.')
    return str(resolved)


def decode(payload):
    if not isinstance(payload, str) or len(payload.encode()) > MAX_BYTES or "\x00" in payload:
        raise PolicyError("Network request exceeds its size limit.")
    value = json.loads(payload)
    if not isinstance(value, dict):
        raise PolicyError("A structured network request is required.")
    return value


def failure(error):
    return json.dumps({"ok": False, "state": "REFUSED", "detail": str(error)[:500]})


def legacy_remove_id(value):
    if not isinstance(value, str) or len(value) != 29 or not re.fullmatch(r'greyward-[a-f0-9]{20}', value):
        raise PolicyError('A bounded GREYWARD rule identifier is required.')
    return value


def engine_projection():
    with Path('/run/greyward-security-context/network-protection.json').open('rb') as stream:
        info = os.fstat(stream.fileno())
        raw = stream.read(8 * 1024 * 1024 + 1)
    if info.st_uid != 0 or info.st_mode & 0o022 or len(raw) > 8 * 1024 * 1024:
        raise PolicyError('The network engine projection is not trusted or exceeds its limit.')
    value = json.loads(raw)
    if not isinstance(value, dict) or not isinstance(value.get('opensnitch'), dict):
        raise PolicyError('Invalid network engine status.')
    return value, info.st_mtime


class OpenSnitchPolicy(DesktopAuthority, dbus.service.Object):
    def __init__(self, bus):
        super().__init__(bus, OBJECT_PATH)
        self.bus = bus
        # Keep lazy firewalld proxies even when its D-Bus name is not present
        # yet.  The daemon may start just after this service during boot.
        self.manager = RuleManager(PolicyStore(POLICY_PATH), Firewall(bus), resolve_executable, self.engine_ready)
        self.workers = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        self.slots = threading.BoundedSemaphore(2)
        self.authorizations = {}
        self.reconciliation = None
        self.reconcile()
        GLib.timeout_add_seconds(60, self.reconcile)

    def reconcile(self):
        # One recovery worker. Keep the bus responsive during late firewalld startup.
        if self.reconciliation is None or self.reconciliation.done():
            self.reconciliation = self.workers.submit(self.check_copy)
        return True

    def check_copy(self):
        store = self.manager.store
        try:
            if store.read().get('firewall_pending'):
                self.manager.recover()
            if not store.seed_recovery():
                raise PolicyError('Policy recovery unavailable.')
        except Exception:
            store.backup_error = 'Network policy recovery unavailable.'
            logging.exception("Network policy verification failed. Will retry.")

    def engine_live_since(self):
        manager = dbus.Interface(self.bus.get_object('org.freedesktop.systemd1', '/org/freedesktop/systemd1'), 'org.freedesktop.systemd1.Manager')
        started = 0
        for name in ('greyward-opensnitch-control-plane.service', 'opensnitch.service'):
            path = manager.GetUnit(name, timeout=3)
            props = dbus.Interface(self.bus.get_object('org.freedesktop.systemd1', path), 'org.freedesktop.DBus.Properties')
            if str(props.Get('org.freedesktop.systemd1.Unit', 'ActiveState', timeout=3)) != 'active' or int(props.Get('org.freedesktop.systemd1.Service', 'MainPID', timeout=3)) <= 1:
                raise PolicyError('The application connection engine is unavailable.')
            if name == 'greyward-opensnitch-control-plane.service':
                started = int(props.Get('org.freedesktop.systemd1.Service', 'ExecMainStartTimestamp', timeout=3)) / 1_000_000
        if not started:
            raise PolicyError('The engine generation could not be verified.')
        return started

    def engine_ready(self):
        projection, modified = engine_projection()
        if projection.get('policy_error') or projection.get('rules_schema') != 'greyward.network.rules/v2' or projection.get('opensnitch', {}).get('state') not in ('OPERATING', 'DEGRADED'):
            raise PolicyError('The matching network engine is unavailable or has not confirmed the new rule contract. No rules were changed.')
        # OpenSnitch sends no Ping when it has no changed statistics. A stale
        # activity timestamp is not a dead decision provider. Bind the schema
        # acknowledgement to the current live service instance instead. Listing
        # still requires fresh evidence to claim Loaded/Observed.
        if modified < self.engine_live_since() or not projection.get('opensnitch', {}).get('last_seen'):
            raise PolicyError('The current engine generation has not acknowledged this rule contract.')
        return projection

    def authorize(self, sender, uid, token, transaction):
        changed = transaction['changes']
        summaries = []
        for change in changed[:8]:
            rule = change['rule']
            if change["operation"] == "restore order":
                summaries.append(f"Restore {transaction['provider']} rule order and membership.")
                continue
            if change["operation"] in ("enable", "disable", "restore") and set(rule) == {"name"}:
                summaries.append(f"{change['operation'].capitalize()} system-wide {rule['name']}.")
                continue
            target = rule.get('path') or rule.get('service') or rule.get('name') or str(rule.get('ports', []))
            destinations = rule.get('destinations') or rule.get('source') or rule.get('ip') or 'any destination'
            scope = 'all users' if rule.get('uid') is None else f"user {rule['uid']}"
            summaries.append(f"{change['operation']} {rule.get('action', '')}: {target} — {destinations} — {rule.get('protocols', 'any protocol')} ports {rule.get('ports') or rule.get('port') or 'any'} — {scope} — {rule.get('lifetime', 'permanent')}")
        message = f"Apply {transaction['provider']} network policy changes?\n" + '\n'.join(summaries)
        if len(changed) > 8:
            message += f"\nAnd {len(changed) - 8} more reviewed changes."
        if not changed:
            message += '\nChange system-wide threat blocking.'
        details = {'polkit.message': message[:3500], 'greyward.transaction': token,
                   'greyward.policy_revision': str(transaction['before']['revision'])}
        self.authenticate(sender, uid, token, ACTION, details, self.engine_ready)

    def dispatch(self, payload, sender, reply, error, legacy=None):
        if not self.slots.acquire(blocking=False):
            reply(failure('Another network review is being authenticated. Retry when it completes.'))
            return
        def work():
            try:
                uid = self.peer(sender, True)
                self.engine_ready()
                value = decode(str(payload)) if legacy != 'remove' else {'id': legacy_remove_id(payload)}
                if legacy:
                    revision = self.manager.store.read()['revision']
                    if legacy == 'remove':
                        commands = [{'operation': 'delete', 'id': value['id']}]
                    elif legacy == 'threat-setting':
                        commands = [{'operation': 'threat_settings', 'enabled': value['enabled']}]
                    elif legacy == 'threat-exception':
                        destination = value.get('destination') or {}
                        if value.get('action') != 'allow' or destination.get('host') or value.get('duration', 'always') != 'always':
                            raise PolicyError('A threat exception must allow an exact IP and port.')
                        commands = [{'operation': 'threat_exception', 'rule': {'path': value.get('application'), 'action': 'allow', 'ip': destination.get('ip'), 'port': destination.get('port')}}]
                    else:
                        destination = value.get('destination') or {}
                        if value.get('action') not in ('allow', 'deny', 'block', 'reject'):
                            raise PolicyError('Unsupported network action.')
                        duration = value.get('duration', 'always')
                        if duration == 'once':
                            raise PolicyError('Allow once requires a live pending request; use the rule editor for temporary rules.')
                        lifetime = 'boot' if duration in ('until_restart', 'until restart') else 'permanent'
                        if duration not in ('always', 'until_restart', 'until restart'):
                            raise PolicyError('Unsupported legacy duration.')
                        rule = {'path': value.get('application'), 'name': value.get('name') or 'Application connection rule',
                                'action': 'allow' if value.get('action') == 'allow' else 'deny', 'lifetime': lifetime,
                                'ports': [destination['port']] if destination.get('port') else [],
                                'destinations': [{'kind': key, 'value': destination[key]} for key in ('host', 'ip') if destination.get(key)]}
                        if destination.get('host') and destination.get('ip'):
                            rule['required_host'] = destination['host']
                            rule['destinations'] = [{'kind': 'ip', 'value': destination['ip']}]
                        # Legacy Allow is still an ordinary rule. Only the
                        # explicit reviewed DNS-exception operation may opt out.
                        commands = [{'operation': 'upsert', 'rule': rule}]
                    preview = self.manager.prepare(uid, {'provider': 'application', 'revision': revision, 'commands': commands})
                    value = {'transaction': preview['transaction']}
                token = value.get('transaction')
                if not isinstance(token, str):
                    raise PolicyError('A reviewed transaction is required.')
                result = self.manager.apply(uid, token, lambda t, prepared: self.authorize(sender, uid, t, prepared))
                response = json.dumps(result)
            except Exception as exception:
                response = failure(exception)
            finally:
                self.slots.release()
            GLib.idle_add(lambda: (reply(response), False)[1])
        self.workers.submit(work)

    @dbus.service.method(BUS_NAME, in_signature='', out_signature='s', sender_keyword='sender')
    def GetFirewallState(self, sender=None):
        # firewalld protects Properties.Get(state) with CONFIG authorization.
        # Read it here as the existing system authority, never as a desktop
        # collector. No caller-selected property, mutation or interactive auth.
        self.peer(sender)
        try:
            obj = Firewall._object(self.bus, '/org/fedoraproject/FirewallD1')
            props = dbus.Interface(obj, 'org.freedesktop.DBus.Properties')
            state = str(props.Get('org.fedoraproject.FirewallD1', 'state', timeout=2))
            return 'running' if state == 'RUNNING' else 'not-running'
        except dbus.DBusException:
            return 'unavailable'

    @dbus.service.method(BUS_NAME, in_signature='', out_signature='s', sender_keyword='sender')
    def GetPolicySummary(self, sender=None):
        try:
            uid = self.peer(sender)
            policy = self.manager.store.read()
        except (PolicyError, dbus.DBusException):
            return json.dumps({'ok': False, 'state': 'UNAVAILABLE',
                               'recovery_degraded': bool(self.manager.store.error)})
        requests = []
        evidence = {}
        state = 'DEGRADED' if self.manager.store.error else 'UNAVAILABLE'
        try:
            projection = self.engine_ready()
            # Standard accounts cannot read the wheel-only projection directly.
            requests = recent(projection.get('port_requests', []), uid)
            if self.manager.store.error or self.manager.store.backup_error or projection.get('policy_error'):
                state = 'DEGRADED'
            else:
                fresh = current_engine(projection, dt.datetime.now(dt.timezone.utc))
                same_revision = (projection.get('policy_revision') == policy['revision']
                                 and projection.get('policy_digest') == policy_digest(policy))
                state = 'LOADED' if fresh and same_revision else 'STALE'
                if state == 'LOADED':
                    # Supply the original lease without exposing wheel-only activity.
                    evidence = {k: projection[k] for k in ('generated_at', 'fresh_until')}
        except (PolicyError, OSError, ValueError, KeyError, TypeError, dbus.DBusException):
            pass
        return json.dumps({'ok': True, 'state': state, 'port_requests': requests, **evidence,
                           'default_action': policy['default_action'],
                           'custom_rules': len(policy['rules']),
                           'recovery_degraded': bool(self.manager.store.error or self.manager.store.backup_error)})

    @dbus.service.method(BUS_NAME, in_signature='s', out_signature='s', sender_keyword='sender')
    def GetRules(self, payload, sender=None):
        try:
            uid = self.peer(sender)
            try:
                self.peer(sender, admin=True)
                can_view_all = True
            except PolicyError:
                can_view_all = False
            result = self.manager.listing(uid, decode(str(payload)), can_view_all=can_view_all)
            digest = result.pop('_digest', None)
            result['applications'] = []
            try:
                projection = self.engine_ready()
                result['applications'] = [{'path': a.get('executable'), 'name': a.get('application')}
                                          for a in projection.get('applications', [])[:256] if can_view_all and a.get('executable')]
                fresh = current_engine(projection, dt.datetime.now(dt.timezone.utc))
                loaded = (fresh and digest and projection.get('policy_digest') == digest
                          and projection.get('policy_revision') == result['revision']
                          and not self.manager.store.error and not self.manager.store.backup_error)
                for rule in result['rules']:
                    if rule['provider'] == 'application' and rule['state'] == 'SAVED' and loaded:
                        rule['state'] = 'LOADED'
                        observed = projection.get('policy_matches', {}).get(rule['id'], {})
                        if observed.get('version') == rule.get('updated_at') and observed.get('decisions', 0) > 0:
                            rule.update(state='OBSERVED', observed=observed)
            except (OSError, ValueError, KeyError, TypeError, dbus.DBusException) as exception:
                result['capabilities']['edit'] = False
                result['detail'] = str(exception)[:240]
            return json.dumps(result)
        except Exception as exception:
            return failure(exception)

    @dbus.service.method(BUS_NAME, in_signature='s', out_signature='s', sender_keyword='sender')
    def Preview(self, payload, sender=None):
        try:
            self.engine_ready()
            return json.dumps(self.manager.prepare(self.peer(sender, True), decode(str(payload))))
        except Exception as exception:
            return failure(exception)

    @dbus.service.method(BUS_NAME, in_signature='s', out_signature='s', sender_keyword='sender', async_callbacks=('reply', 'error'))
    def Apply(self, payload, reply, error, sender=None):
        self.dispatch(payload, sender, reply, error)

    @dbus.service.method(BUS_NAME, in_signature='s', out_signature='s', sender_keyword='sender')
    def Cancel(self, payload, sender=None):
        try:
            token = decode(str(payload)).get('transaction')
            result = self.manager.cancel(self.peer(sender, True), token)
            authority = self.authorizations.get(token)
            if authority is not None:
                try:
                    authority.CancelCheckAuthorization(token, timeout=3)
                except dbus.DBusException:
                    pass
            return json.dumps(result)
        except Exception as exception:
            return failure(exception)

    @dbus.service.method(BUS_NAME, in_signature='s', out_signature='s', sender_keyword='sender', async_callbacks=('reply', 'error'))
    def SetRule(self, payload, reply, error, sender=None):
        self.dispatch(payload, sender, reply, error, 'rule')

    @dbus.service.method(BUS_NAME, in_signature='s', out_signature='s', sender_keyword='sender', async_callbacks=('reply', 'error'))
    def SetThreatException(self, payload, reply, error, sender=None):
        self.dispatch(payload, sender, reply, error, 'threat-exception')

    @dbus.service.method(BUS_NAME, in_signature='s', out_signature='s', sender_keyword='sender', async_callbacks=('reply', 'error'))
    def SetThreatIntelEnabled(self, payload, reply, error, sender=None):
        # Legacy callers send a JSON boolean, not an object.
        try:
            enabled = json.loads(str(payload))
            if not isinstance(enabled, bool):
                raise PolicyError('Enablement must be boolean.')
        except (ValueError, TypeError) as exception:
            reply(failure(exception))
            return
        self.dispatch(json.dumps({'enabled': enabled}), sender, reply, error, 'threat-setting')

    @dbus.service.method(BUS_NAME, in_signature='s', out_signature='s', sender_keyword='sender', async_callbacks=('reply', 'error'))
    def RemoveRule(self, payload, reply, error, sender=None):
        self.dispatch(payload, sender, reply, error, 'remove')

    @dbus.service.method(BUS_NAME, in_signature='', out_signature='s', sender_keyword='sender')
    def ListRules(self, sender=None):
        try:
            self.peer(sender, admin=True)
            rows = []
            for rule in self.manager.store.read()['rules']:
                destination = {'host': rule.get('required_host'), 'ip': rule.get('ip'), 'port': rule.get('port')}
                rows.append({'id': rule_id(rule), 'name': rule['name'], 'action': rule['action'].upper(),
                             'source': 'GREYWARD', 'mutable': True, 'enabled': rule.get('enabled', True),
                             'duration': rule.get('lifetime', 'always').upper(), 'tier': rule.get('tier', 'GREYWARD'),
                             'scope': {'application': rule.get('path'), 'destination': destination}})
            return json.dumps({'ok': True, 'rules': rows})
        except Exception as exception:
            return failure(exception)


def main():
    if os.geteuid() != 0:
        raise SystemExit('greyward-opensnitch-policy must run as root')
    dbus.mainloop.glib.threads_init()
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()
    name = dbus.service.BusName(BUS_NAME, bus=bus)
    service = OpenSnitchPolicy(bus)
    GLib.MainLoop().run()


if __name__ == '__main__':
    main()
