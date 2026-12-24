#!/usr/bin/python3
"""Root-only OpenSnitch v1.8.0 control plane.

The service deliberately owns only the daemon gRPC boundary and a bounded,
redacted Security Context handoff. It never imports OpenSnitch UI code.
"""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import logging
import os
import stat
import time
import tempfile
import threading
import uuid
from concurrent import futures
from pathlib import Path

import grpc
import asyncio

from greyward_security_context.proto.v1_8_0 import ui_pb2
from greyward_security_context.proto.v1_8_0 import ui_pb2_grpc
from greyward_security_context.telemetry import event as telemetry_event
from greyward_security_context.network_flows import flow_key
from greyward_security_context.telemetry import record_event
from greyward_security_context.port_events import outbound_event
from greyward_security_context.network_location import country_resolution_for_destination
from greyward_security_context.feodo import matching_indicator, threat_status
from greyward_security_context.process_identity import instance_key, event_time
from greyward_security_context.network_rules import PolicyStore, PolicyError, matches as rule_matches, rule_id, lifecycle, policy_digest

try:
    import grp
except ImportError:  # pragma: no cover - Windows source/test host
    grp = None

PROTOCOL_VERSION = "1.8.0"
SCHEMA = "greyward.security.context/v1"
MAX_EVENTS = 64
MAX_NETWORK_ACTIVITY = 4096
NETWORK_ACTIVITY_RETENTION_SECONDS = 30 * 60
MAX_NETWORK_RULES = 128
NETWORK_STALE_SECONDS = 30
DNS_POLICY_PORTS = (53, 853)
DNS_PROVIDER_ADDRESSES = {
    "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
    "76.76.2.2", "76.76.10.2", "2606:1a40::2", "2606:1a40:1::2",
    "94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
}
LOCAL_RESOLVER_ADDRESSES = frozenset({"127.0.0.53", "127.0.0.54", "::1"})
SOCKET_PATH = Path("/run/greyward-opensnitch/control-plane.sock")
STATE_PATH = Path("/run/greyward-security-context/opensnitch-summary.json")
NETWORK_STATE_PATH = Path("/run/greyward-security-context/network-protection.json")
POLICY_PATH = Path("/etc/greyward/opensnitch-policy.json")
SECURITY_CONTEXT_RUNTIME_DIR = Path("/run/greyward-security-context")


def _wheel_gid():
    if grp is None:
        return None
    try:
        return grp.getgrnam("wheel").gr_gid
    except (KeyError, OSError):
        return None


def _secure_projection(path):
    return path.parent == SECURITY_CONTEXT_RUNTIME_DIR and path.name in {
        "network-protection.json",
        "opensnitch-summary.json",
    }


def _chown_wheel(path):
    wheel_gid = _wheel_gid()
    chown = getattr(os, "chown", None)
    if wheel_gid is not None and callable(chown):
        try:
            chown(path, 0, wheel_gid)
        except OSError:
            pass


def now():
    return dt.datetime.now(dt.timezone.utc)


def iso(value):
    return value.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def bounded(value, maximum):
    return "".join(character for character in str(value) if character.isprintable())[:maximum]


def atomic_json(path, value, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    projection = _secure_projection(path)
    os.chmod(path.parent, 0o750 if path.parent in {SOCKET_PATH.parent, SECURITY_CONTEXT_RUNTIME_DIR} else 0o755)
    if projection:
        _chown_wheel(path.parent)
    descriptor, temporary = tempfile.mkstemp(prefix=".new-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(value, sort_keys=True, separators=(",", ":")))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o640 if projection else mode)
        if projection:
            _chown_wheel(temporary)
        os.replace(temporary, path)
        if projection:
            os.chmod(path, 0o640)
            _chown_wheel(path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def default_policy():
    return {
        "default_action": "allow",
        "default_duration": "once",
        "interactive_prompts": False,
        "dns_policy": {"enforce": True, "ports": list(DNS_POLICY_PORTS)},
        "threat_intel": {"enabled": True, "provider": "feodo-recommended"},
        "rules": [],
    }


_POLICY_STORES = {}


def load_policy():
    key = str(POLICY_PATH)
    store = _POLICY_STORES.setdefault(key, PolicyStore(POLICY_PATH))
    try:
        return store.read(copy_result=False)
    except PolicyError as error:
        # No valid policy is not permission to silently discard user denials.
        policy = default_policy()
        policy.update(default_action="deny", policy_error=str(error))
        return policy


def _clean(value, maximum=160):
    return "".join(character for character in str(value or "") if character.isprintable())[:maximum]


def _application_name(path):
    value = _clean(path, 240)
    if not value:
        return "Unknown application"
    return Path(value).name or value


def _active_vpn_dns_addresses():
    """Use one live NetworkManager snapshot per decision, never a cached allow."""
    try:
        import dbus
    except ImportError:
        return set()
    try:
        manager = dbus.SystemBus().get_object(
            "org.freedesktop.NetworkManager", "/org/freedesktop", introspect=False)
        objects = manager.GetManagedObjects(
            dbus_interface="org.freedesktop.DBus.ObjectManager", timeout=0.75)
    except (dbus.DBusException, OSError):
        return set()

    namespace = "org.freedesktop.NetworkManager."
    addresses = set()
    for interfaces in objects.values():
        device = interfaces.get(namespace + "Device", {})
        # NM_DEVICE_STATE_ACTIVATED, NM_DEVICE_TYPE_TUN (incl. TAP) or WIREGUARD.
        if device.get("State") != 100 or device.get("DeviceType") not in (16, 29):
            continue
        for family in (4, 6):
            path = device.get(f"Ip{family}Config")
            props = objects.get(path, {}).get(namespace + f"IP{family}Config", {})
            # IP4Config exposes address strings. IP6Config uses packed octets.
            for server in props.get("NameserverData" if family == 4 else "Nameservers", ()):
                try:
                    address = (ipaddress.IPv4Address(str(server["address"])) if family == 4
                               else ipaddress.IPv6Address(bytes(server)))
                except (KeyError, ValueError, TypeError):
                    continue
                addresses.add(str(address))
    return addresses


def _active_private_dns_addresses():
    # The root-owned split-scope snapshot is checked against live resolve1
    # routing and the strict public scope. Never authorize an app or a stale
    # DHCP address from a saved UI value.
    try:
        import dbus
    except ImportError:
        return set()
    try:
        from greyward_security_context.secure_dns_split import active_private_addresses
        return active_private_addresses(dbus.SystemBus())
    except (ImportError, dbus.DBusException, OSError, ValueError, KeyError):
        return set()


def _active_network_default_dns_addresses():
    """Honor the explicit typed opt-out only for resolved's observed servers."""
    try:
        import dbus
    except ImportError:
        return set()
    try:
        from greyward_security_context import secure_dns_reconciler as dns
        policy = dns._policy()
        if not isinstance(policy, dict) or policy.get('desired_policy') != 'NetworkDefault':
            return set()
        bus = dbus.SystemBus()
        addresses = set()
        for device in dns._active_devices(bus):
            props = dns._link(bus, device['ifindex'])
            addresses.update(str(ipaddress.ip_address(bytes(item[1]))) for item in dns._dns_ex(props))
        return addresses
    except (ImportError, dbus.DBusException, OSError, ValueError, KeyError):
        return set()


def _destination(connection):
    host = _clean(getattr(connection, "dst_host", ""), 160)
    address = _clean(getattr(connection, "dst_ip", ""), 64)
    country = country_resolution_for_destination(address, host)
    return {
        "host": host or None,
        "ip": address or None,
        "port": int(getattr(connection, "dst_port", 0) or 0),
        "country_code": country["country_code"] or None,
        "country_confidence": country["confidence"],
        "country_converged": country["converged"],
        "country_source_count": country["source_count"],
        "country_source": country["source"],
        "country_availability": country.get("availability", "UNKNOWN"),
        "country_sources": country.get("sources", []),
    }


def _decision(action):
    action = str(action or "").lower()
    if action == "allow":
        return "ALLOWED"
    if action in ("deny", "reject"):
        return "BLOCKED"
    return "UNKNOWN"


class NetworkState:
    """Bounded, redacted OpenSnitch state for the unprivileged user boundary."""

    def __init__(self):
        self.connected = False
        self.version = ""
        self.last_seen = None
        # Only the gRPC event loop renews this lease. File writes and policy
        # refreshes cannot revive a stalled listener.
        self._stream = None
        self._stream_seen = None
        self._last_write = None
        self.stats = {}
        self.rules = []
        self._activity_lock = threading.RLock()
        self.port_requests = {}
        self._events = {}
        self._flows = {}
        self.activity_session_id = "network-" + uuid.uuid4().hex[:16]
        self.next_activity_sequence = 0
        self.activity_retained_at = {}
        self.policy_matches = {}
        self.policy_match_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._pending_activity = threading.Event()

    @property
    def activity(self):
        with self._activity_lock:
            return list(self._events.values())

    @staticmethod
    def _flow(event):
        dest = event["destination"]
        return (event["connection_key"], event["executable"], event["decision"],
                dest["host"], dest["ip"], dest["port"], event["protocol"],
                event["pid"], event["actor_uid"])

    def _discard(self, event_id):
        entry = self._events.pop(event_id)
        self.activity_retained_at.pop(event_id)
        key = self._flow(entry)
        group = self._flows[key]
        group.remove(event_id)
        if not group:
            del self._flows[key]

    def _record(self, connection, action="", source="opensnitch", occurred_at=None, rule_name="", threat=None):
        process_path = _clean(getattr(connection, "process_path", ""), 240)
        destination = _destination(connection)
        decision = _decision(action)
        # Do not round a decision down to before its process was born.
        timestamp = occurred_at or now().isoformat().replace("+00:00", "Z")
        parsed_time=event_time(timestamp)
        if parsed_time is not None: timestamp=dt.datetime.fromtimestamp(parsed_time,dt.timezone.utc).isoformat().replace('+00:00','Z')
        process_id=int(getattr(connection,'process_id',0) or 0)
        process_key=instance_key(process_id,occurred_at=timestamp,expected_uid=getattr(connection,'user_id',None))
        actor_uid=int(getattr(connection,"user_id",0))
        protocol=_clean(getattr(connection,"protocol",""),24).lower() or None
        flow="|".join((str(actor_uid),str(process_id),str(protocol),_clean(getattr(connection,"src_ip",""),64),str(getattr(connection,"src_port",0)),destination["ip"] or "",str(destination["port"])))
        connection_key=hashlib.sha256(flow.encode()).hexdigest()[:40]
        identity = "|".join((connection_key,str(actor_uid),str(process_id),str(protocol),process_path, destination["host"] or "", destination["ip"] or "", str(destination["port"]), decision, timestamp))
        event_id = "network-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
        event = {
            "event_id": event_id,
            "process_key": process_key,
            "pid": process_id or None,
            "actor_uid": actor_uid,
            "connection_key": connection_key,
            "occurred_at": timestamp,
            "application": _application_name(process_path),
            "executable": process_path or None,
            "destination": destination,
            "protocol": protocol,
            "decision": decision,
            "rule_name": _clean(rule_name, 160) or None,
            "source": source,
        }
        # Merge only exact flows. Never copy a key to another event.
        with self._activity_lock:
            retained = now()
            self._prune_activity(retained)
            key = self._flow(event)
            matching = []
            if source in {"greyward-policy","opensnitch-statistics"} and parsed_time is not None:
                for candidate in self._flows.get(key, ()):
                    prior = self._events[candidate]
                    prior_key = prior.get("process_key")
                    if prior_key and process_key and prior_key != process_key:
                        continue
                    when = event_time(prior["occurred_at"])
                    if when is not None and abs(parsed_time - when) <= 15:
                        matching.append(prior)
            if source == "greyward-policy" and any(item["source"] == "opensnitch-statistics" for item in matching):
                return
            if source == "opensnitch-statistics":
                # A whole-second daemon sample often predates process birth.
                # Preserve the original live verdict when a unique, fully
                # specified TCP flow confirms it within that exact second.
                if (len(matching) == 1 and not process_key and protocol in ("tcp", "tcp6")
                        and getattr(connection, "src_ip", "") and getattr(connection, "src_port", 0)
                        and destination["ip"] and destination["port"] and parsed_time.is_integer()):
                    prior = matching[0]
                    if (prior["source"] == "greyward-policy" and prior.get("process_key")
                            and 0 <= event_time(prior["occurred_at"]) - parsed_time < 1):
                        return
                for item in matching:
                    if item["source"] == "greyward-policy":
                        threat = threat or item.get("threat")
                        self._discard(item["event_id"])
            if event_id in self._events:
                return
            if isinstance(threat, dict):
                event["threat"] = {
                    "provider": "feodo-recommended",
                    "ip": destination["ip"],
                    "port": destination["port"],
                    "malware": _clean(threat.get("malware"), 96) or None,
                    "indicator_id": _clean(threat.get("indicator_id"), 96) or None,
                }
            self.next_activity_sequence += 1
            event["sequence"] = self.next_activity_sequence
            if len(self._events) >= MAX_NETWORK_ACTIVITY:
                self._discard(next(iter(self._events)))
            self._events[event_id] = event
            self._flows.setdefault(key, set()).add(event_id)
            self.activity_retained_at[event_id] = retained
        # The live buffer remains the fast UI working set.  Persist only the
        # approved redacted projection for historical investigation.
        telemetry_destination = {key: destination[key] for key in ("host", "ip", "port")}
        record_event(telemetry_event(
            event_id=event_id,
            occurred_at=timestamp,
            component="opensnitch-control-plane",
            source=source,
            category="NETWORK",
            event_type="CONNECTION_ATTEMPT",
            action="CONNECT",
            outcome=decision,
            severity="NOTICE" if decision == "BLOCKED" else "INFO",
            assessment="NOTEWORTHY" if decision == "BLOCKED" else "NORMAL",
            session_id=self.activity_session_id,
            application=event["application"],
            destination=telemetry_destination,
            protocol=event["protocol"],
            port=destination["port"],
            decision=decision,
            correlation={"session_id": self.activity_session_id},
            details={"rule_name": event["rule_name"], "network_event_type": "CONNECTION_ATTEMPT", "process_key": process_key,
                     "pid": process_id or None, "connection_key": connection_key, "direction": "OUTBOUND",
                     "flow_key": flow_key(protocol, getattr(connection, "src_ip", ""), getattr(connection, "src_port", None),
                                          destination["ip"], destination["port"])},
            quality={"source_state": "AVAILABLE", "attribution": "EXACT" if process_path else "UNKNOWN", "confidence": "EXACT" if process_path else "UNKNOWN"},
            relations=[],
            retention_class="investigation",
        ))

    def _prune_activity(self, retained=None):
        with self._activity_lock:
            current = retained or now()
            cutoff = current - dt.timedelta(seconds=NETWORK_ACTIVITY_RETENTION_SECONDS)
            if self._events and self.activity_retained_at[next(reversed(self._events))] > current:
                # Old sequence numbers no longer designate a continuous time window.
                self._events.clear()
                self._flows.clear()
                self.activity_retained_at.clear()
                self.activity_session_id = "network-" + uuid.uuid4().hex[:16]
            while self._events and self.activity_retained_at[next(iter(self._events))] < cutoff:
                self._discard(next(iter(self._events)))

    def pinged(self, stats):
        self.connected = True
        self.version = _clean(getattr(stats, "daemon_version", ""), 32)
        self.last_seen = now()
        self.stats = {
            "connections": int(getattr(stats, "connections", 0) or 0),
            "accepted": int(getattr(stats, "accepted", 0) or 0),
            "dropped": int(getattr(stats, "dropped", 0) or 0),
            "rule_hits": int(getattr(stats, "rule_hits", 0) or 0),
            "rule_misses": int(getattr(stats, "rule_misses", 0) or 0),
            "rules": int(getattr(stats, "rules", 0) or 0),
        }
        for event in getattr(stats, "events", []):
            connection = getattr(event, "connection", None)
            if connection is None or not getattr(connection, "process_path", ""):
                continue
            rule = getattr(event, "rule", None)
            action = getattr(rule, "action", "") if rule is not None else ""
            occurred_at = _clean(getattr(event, "time", ""), 64) or iso(now())
            self._record(connection, action, "opensnitch-statistics", occurred_at, getattr(rule, "name", "") if rule else "")

    def subscribed(self, config):
        self.connected = True
        self.version = _clean(getattr(config, "version", ""), 32)
        self.last_seen = now()
        self.rules = [
            self._rule(rule, "GREYWARD_DAEMON" if str(getattr(rule, "name", "")).startswith("greyward-") else "OPENSNITCH")
            for rule in getattr(config, "rules", [])
        ]
        self.rules = [rule for rule in self.rules if rule is not None][-MAX_NETWORK_RULES:]

    def _rule(self, rule, source):
        name = _clean(getattr(rule, "name", ""), 160)
        action = str(getattr(rule, "action", "") or "").lower()
        if action not in ("allow", "deny", "reject"):
            return None
        operator = getattr(rule, "operator", None)
        operand = _clean(getattr(operator, "operand", "") if operator else "", 40)
        data = _clean(getattr(operator, "data", "") if operator else "", 240)
        scope = {"application": data if operand == "process.path" else None, "destination": None}
        if operand == "list" and operator is not None:
            destination = {"host": None, "ip": None, "port": None}
            for child in getattr(operator, "list", []):
                child_operand = _clean(getattr(child, "operand", ""), 40)
                child_data = _clean(getattr(child, "data", ""), 240)
                if child_operand == "process.path":
                    scope["application"] = child_data
                elif child_operand == "dest.host":
                    destination["host"] = child_data
                elif child_operand == "dest.ip":
                    destination["ip"] = child_data
                elif child_operand == "dest.port":
                    destination["port"] = int(child_data) if child_data.isdigit() else None
            scope["destination"] = destination if any(destination.values()) else None
        return {
            "id": "rule-" + hashlib.sha256((name or data or action).encode("utf-8")).hexdigest()[:20],
            "name": name or "Unnamed rule",
            "source": source,
            "action": "ALLOW" if action == "allow" else "BLOCK",
            "duration": _clean(getattr(rule, "duration", ""), 32).upper().replace(" ", "_"),
            "enabled": bool(getattr(rule, "enabled", True)),
            "scope": scope,
            "mutable": source == "GREYWARD",
        }

    def stream_sample(self, token, *, opening=False):
        with self._activity_lock:
            if opening:
                self._stream = token
            if token is not self._stream:
                return False
            self._stream_seen = now()
            return self.connected and (not self._last_write or
                (self._stream_seen - self._last_write).total_seconds() >= NETWORK_STALE_SECONDS // 3)

    def stream_closed(self, token):
        with self._activity_lock:
            if self._stream is not token:
                return False
            self._stream = self._stream_seen = None
            self.connected = False
            return True

    def snapshot(self):
        with self._activity_lock:
            return self._snapshot_locked()

    def _snapshot_locked(self):
        self._prune_activity()
        current = now()
        seen = self.last_seen
        if seen and self._stream_seen:
            seen = max(seen, self._stream_seen)
        if not self.connected or seen is None:
            state = "UNAVAILABLE"
            detail = "OpenSnitch application protection is unavailable."
        elif not 0 <= (current - seen).total_seconds() < NETWORK_STALE_SECONDS:
            state = "DEGRADED"
            detail = "OpenSnitch has not reported a fresh heartbeat. Recent activity may be stale."
        else:
            state = "OPERATING"
            detail = "OpenSnitch application interception is operating."
        apps = {}
        for event in self.activity:
            key = event["executable"] or event["application"]
            app = apps.setdefault(key, {"application": event["application"], "executable": event["executable"], "allowed": 0, "blocked": 0, "unknown": 0, "last_seen": event["occurred_at"], "destinations": []})
            decision_key = {"ALLOWED": "allowed", "BLOCKED": "blocked"}.get(event["decision"], "unknown")
            app[decision_key] += 1
            app["last_seen"] = max(app["last_seen"], event["occurred_at"])
            destination = event["destination"].get("host") or event["destination"].get("ip")
            if destination and destination not in app["destinations"]:
                app["destinations"].append(destination)
                app["destinations"] = app["destinations"][-8:]
        policy = load_policy()
        if policy.get("policy_error") or getattr(_POLICY_STORES.get(str(POLICY_PATH)), "error", None):
            state, detail = "UNAVAILABLE", "Cannot confirm current application policy."
        policy_rules = []
        for item in policy["rules"]:
            if not isinstance(item, dict) or not item.get("path"):
                continue
            action = item.get("action")
            if action not in ("allow", "deny", "reject"):
                continue
            policy_rules.append({
                "id": rule_id(item),
                "name": _clean(item.get("name") or f"GREYWARD {_application_name(item['path'])}", 160),
                "source": "GREYWARD",
                "action": "ALLOW" if action == "allow" else "BLOCK",
                "duration": _clean(item.get("duration", "always"), 32).upper().replace(" ", "_"),
                "enabled": lifecycle(item) == "SAVED",
                "expires_at": item.get("expires_at"),
                "scope": {"application": _clean(item["path"], 240), "destination": {"host": _clean(item.get("host"), 160) or None, "ip": _clean(item.get("ip"), 64) or None, "port": int(item.get("port", 0) or 0)} if item.get("host") or item.get("ip") or item.get("port") else None},
                "mutable": True,
                "tier": item.get("tier", "GREYWARD"),
            })
        activity_summary = self.activity_summary()
        threat = threat_status(policy, self.activity)
        threat["exceptions"] = [
            item for item in policy_rules if item.get("tier") == "THREAT_EXCEPTION"
        ]
        capability_available = state == "OPERATING"
        return {
            "schema": "greyward.security.network/v1",
            "generated_at": iso(current),
            "policy_revision": policy.get("revision"),
            "policy_digest": policy_digest(policy),
            "rules_schema": "greyward.network.rules/v2",
            "policy_matches": dict(self.policy_matches),
            "policy_error": policy.get("policy_error") or getattr(_POLICY_STORES.get(str(POLICY_PATH)), "error", None),
            "fresh_until": iso(current + dt.timedelta(seconds=NETWORK_STALE_SECONDS)),
            "opensnitch": {
                "state": state,
                "detail": detail,
                "version": self.version or None,
                "last_seen": iso(seen) if seen else None,
                "stats": self.stats,
                "health": {
                    "state": "IDLE" if state == "OPERATING" and not self.activity else ("ACTIVE" if state == "OPERATING" else state),
                    "daemon": "ACTIVE" if self.connected else "INACTIVE",
                    "control_plane": "ACTIVE",
                    "event_stream": "EMPTY" if not self.activity else "OBSERVED",
                    "freshness": "FRESH" if state == "OPERATING" else "STALE",
                    "healthy": state == "OPERATING",
                    "detail": "Link ready; no application traffic has been observed yet." if state == "OPERATING" and not self.activity else detail,
                },
                "capabilities": {
                    "installed": True,
                    "activity": capability_available,
                    "rules": capability_available,
                    "rule_mutation": "TYPED_POLICY" if capability_available else "UNAVAILABLE",
                    "interactive_prompts": "DEFERRED",
                },
            },
            "applications": list(apps.values()),
            "activity": list(reversed(self.activity)),
            "port_requests": list(reversed(self.port_requests.values())),
            "activity_session_id": self.activity_session_id,
            "activity_next_sequence": self.next_activity_sequence,
            "activity_summary": activity_summary,
            "threat_intel": threat,
            "rules": (policy_rules + self.rules)[-MAX_NETWORK_RULES:],
        }

    def activity_summary(self):
        self._prune_activity()
        current = now().replace(second=0, microsecond=0)
        first_bucket = current - dt.timedelta(minutes=29)
        buckets = []
        for index in range(30):
            buckets.append({
                "started_at": iso(first_bucket + dt.timedelta(minutes=index)),
                "total": 0,
                "allowed": 0,
                "blocked": 0,
                "unknown": 0,
            })
        counts = {"total": 0, "allowed": 0, "blocked": 0, "unknown": 0}
        for event in self.activity:
            decision = event.get("decision", "UNKNOWN")
            key = {"ALLOWED": "allowed", "BLOCKED": "blocked"}.get(decision, "unknown")
            counts["total"] += 1
            counts[key] += 1
            retained_at = self.activity_retained_at.get(event.get("event_id"))
            if retained_at is None:
                continue
            bucket_index = int((retained_at.replace(second=0, microsecond=0) - first_bucket).total_seconds() // 60)
            if 0 <= bucket_index < len(buckets):
                buckets[bucket_index]["total"] += 1
                buckets[bucket_index][key] += 1
        counts["window_seconds"] = NETWORK_ACTIVITY_RETENTION_SECONDS
        counts["buckets"] = buckets
        return counts

    def activity_response(self, since_sequence=0, limit=256):
        from greyward_security_context.network_merge import activity_page
        snapshot = self.snapshot()
        _, selected, cursor, reset, gap, more = activity_page(snapshot, since_sequence, limit)
        return {
            "schema": "greyward.security.network.activity/v1",
            "state": snapshot["opensnitch"]["state"],
            "detail": snapshot["opensnitch"]["detail"],
            "session_id": self.activity_session_id,
            "generated_at": snapshot["generated_at"],
            "fresh_until": snapshot["fresh_until"],
            "next_sequence": cursor,
            "gap": gap,
            "has_more": more,
            "reset": reset,
            "summary": snapshot["activity_summary"],
            "rule_mutation": snapshot["opensnitch"]["capabilities"].get("rule_mutation", "UNAVAILABLE"),
            "events": selected,
        }

    def request_activity_write(self):
        # The journal already has the event. Never serialize the whole UI
        # history on the packet worker or debounce indefinitely during bursts.
        self._pending_activity.set()

    def follow_policy(self):
        # One stat per idle interval. Never refresh the daemon heartbeat on
        # a configuration change. Failure cannot stop AskRule decisions.
        previous = None
        retry = 3
        while True:
            dirty = self._pending_activity.wait(3)
            if dirty:
                time.sleep(0.35)
                # Clear before snapshotting. New requests during a write
                # schedule another pass, including the last one in a burst.
                self._pending_activity.clear()
            try:
                info = POLICY_PATH.stat()
                store = _POLICY_STORES.setdefault(str(POLICY_PATH), PolicyStore(POLICY_PATH))
                signature = (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size, store._anchor_signature())
            except (OSError, PolicyError):
                signature = ()
            if dirty or signature != previous:
                try:
                    self.write()
                except Exception:
                    logging.exception("Cannot publish network status")
                    self._pending_activity.set()
                    time.sleep(retry)
                    retry = min(60, retry * 2)
                    continue
                retry = 3
                previous = signature

    def write(self):
        with self._write_lock:
            started = now()
            atomic_json(NETWORK_STATE_PATH, self.snapshot(), 0o640)
            self._last_write = started


def select_policy_rule(connection):
    policy = load_policy()
    process_path = connection.process_path
    destination = _destination(connection)

    def matches(rule, exact_application=False):
        if not isinstance(rule, dict):
            return False
        if exact_application:
            return (
                rule.get("path") == process_path
                and rule.get("action") == "allow"
                and rule.get("ip") == destination["ip"]
                and int(rule.get("port", 0) or 0) == destination["port"]
                and bool(destination["ip"])
                and bool(destination["port"])
                and (rule.get("uid") is None or rule["uid"] == getattr(connection, "user_id", None))
            )
        if rule.get("path") not in {process_path, "*"}:
            return False
        if rule.get("host") and rule.get("host") != destination["host"]:
            return False
        if rule.get("ip") and rule.get("ip") != destination["ip"]:
            return False
        if rule.get("port") and int(rule.get("port")) != destination["port"]:
            return False
        return True

    # Tier 1: only the dedicated Security Center false-positive action can
    # bypass a Feodo indicator. Ordinary application allow rules remain below
    # the threat tier and cannot silently weaken it.
    threat_exception = None
    for rule in policy["rules"]:
        if isinstance(rule, dict) and rule.get("tier") == "THREAT_EXCEPTION" and matches(rule, exact_application=True) and lifecycle(rule) == "SAVED":
            threat_exception = rule
            break

    # Tier 2: exact Feodo IP+port match. The snapshot is GREYWARD-owned and
    # is read by the existing AskRule path; OpenSnitch still enforces it.
    threat_config = policy.get("threat_intel", {})
    indicator = matching_indicator(connection) if threat_config.get("enabled", True) is True and threat_exception is None else None
    if indicator:
        indicator["tier"] = "THREAT"
        indicator["path"] = "*"
        indicator["action"] = "deny"
        indicator["duration"] = "always"
        indicator["name"] = "GREYWARD Feodo known malicious C2"
        indicator["indicator_id"] = f"{indicator.get('ip')}:{indicator.get('port')}"
        return "deny", "always", indicator

    # The reviewed list order is authoritative within the user tier. Generic
    # allows cannot override managed DNS; an explicit DNS-port exception is
    # required, while user denies remain effective on those ports.
    candidates = [item for item in policy["rules"]
                  if isinstance(item, dict) and item.get("provider") == "application"]
    for rule in candidates:
        if not rule_matches(rule, connection):
            continue
        action = rule["action"]
        dns_port = int(getattr(connection, "dst_port", 0) or 0) in DNS_POLICY_PORTS
        explicit_dns = rule.get("dns_exception") is True
        if dns_port and action == "allow" and not explicit_dns:
            continue
        return action, "once", rule
    dns_policy = policy.get("dns_policy", {})
    port = int(getattr(connection, "dst_port", 0) or 0)
    if dns_policy.get("enforce") is True and port in DNS_POLICY_PORTS:
        destination_ip = str(getattr(connection, "dst_ip", "") or "")
        if port == 53 and destination_ip in LOCAL_RESOLVER_ADDRESSES:
            # Applications talk to the local resolved stub; only
            # systemd-resolved is allowed to leave the machine for DNS.
            return "allow", "always", {"path": "*", "ip": destination_ip, "port": port, "name": "GREYWARD local resolver stub"}
        # systemd-resolved is the only built-in upstream client allowed to
        # reach the managed provider set. Applications must use the local
        # stub; their direct UDP/TCP DNS is denied unless an app rule above
        # explicitly grants a DNS bypass.
        if (
            process_path == "/usr/lib/systemd/systemd-resolved"
            and port == 853
            and str(getattr(connection, "dst_ip", "")) in DNS_PROVIDER_ADDRESSES
        ):
            return "allow", "always", {"path": process_path, "port": port, "name": "GREYWARD managed resolver upstream"}
        if (
            process_path == "/usr/lib/systemd/systemd-resolved"
            and port == 53
            and destination_ip in _active_vpn_dns_addresses()
        ):
            return "allow", "always", {"path": process_path, "ip": destination_ip, "port": port, "name": "GREYWARD active VPN resolver upstream"}
        if process_path == "/usr/lib/systemd/systemd-resolved" and destination_ip in _active_private_dns_addresses():
            return "allow", "always", {"path": process_path, "ip": destination_ip, "port": port, "name": "GREYWARD private-domain resolver upstream"}
        if process_path == "/usr/lib/systemd/systemd-resolved" and destination_ip in _active_network_default_dns_addresses():
            return "allow", "always", {"path": process_path, "ip": destination_ip, "port": port, "name": "GREYWARD explicit Network Default resolver upstream"}
        return "deny", "always", {"path": "*", "port": port, "name": "GREYWARD deny direct DNS outside managed resolver"}
    return policy["default_action"], policy["default_duration"], threat_exception


class SecurityContextStore:
    def __init__(self):
        self.events = []
        self.network = NetworkState()
        self.daemon_connected = False
        self.daemon_version = ""
        self.last_seen = now()
        self.write()

    def write(self, *, defer_activity=False):
        timestamp = now()
        review_count = len(self.events)
        policy = load_policy()
        if policy.get("policy_error") or getattr(_POLICY_STORES.get(str(POLICY_PATH)), "error", None):
            state = "UNAVAILABLE"
            live_states = [{"kind": "REVIEW NEEDED", "state": state,
                            "detail": "Cannot confirm current application policy.", "observed_at": iso(timestamp)}]
        elif review_count:
            live_states = [{
                "kind": "REVIEW NEEDED",
                "state": "REVIEW NEEDED",
                "detail": "OpenSnitch blocked one or more application connections.",
                "observed_at": iso(timestamp),
            }]
            state = "REVIEW NEEDED"
        else:
            live_states = [{
                "kind": "PROTECTED",
                "state": "SECURE" if self.daemon_connected else "UNAVAILABLE",
                "detail": "OpenSnitch control plane is connected." if self.daemon_connected else "OpenSnitch control plane has not connected.",
                "observed_at": iso(timestamp),
            }]
            state = "SECURE" if self.daemon_connected else "UNAVAILABLE"
        summary = {
            "schema": SCHEMA,
            "state": state,
            "generated_at": iso(timestamp),
            "fresh_until": iso(timestamp + dt.timedelta(minutes=2)),
            "review_count": review_count,
            "live_states": live_states,
            "recent_events": self.events[-MAX_EVENTS:],
        }
        atomic_json(STATE_PATH, summary, 0o640)
        if defer_activity:
            self.network.request_activity_write()
        else:
            self.network.write()

    def subscribed(self, config):
        self.daemon_connected = True
        self.daemon_version = bounded(config.version, 32)
        self.last_seen = now()
        self.network.subscribed(config)
        self.write()

    def pinged(self, stats):
        self.daemon_connected = True
        self.daemon_version = bounded(stats.daemon_version, 32)
        self.last_seen = now()
        self.network.pinged(stats)
        self.write()

    def blocked(self, connection, selected=None):
        try:
            row = outbound_event(connection, selected, self.network.activity_session_id)
            if row:
                with self.network._activity_lock:
                    requests = self.network.port_requests
                    requests.pop(row['ref'], None)
                    requests[row['ref']] = row
                    if len(requests) > 64:
                        requests.pop(next(iter(requests)))
        except Exception:
            logging.exception("Could not present a blocked connection")
        destination = bounded(connection.dst_host or connection.dst_ip or "unknown destination", 160)
        process_path = bounded(connection.process_path or "unknown application", 160)
        event_key = "|".join((process_path, destination, str(connection.dst_port)))
        event_id = "opensnitch-" + hashlib.sha256(event_key.encode("utf-8")).hexdigest()[:24]
        occurred_at = iso(now())
        for event in reversed(self.events):
            if event["event_id"] == event_id:
                event["occurred_at"] = occurred_at
                break
        else:
            threat = selected if isinstance(selected, dict) and selected.get("tier") == "THREAT" else None
            event = {
                "event_id": event_id,
                "kind": "NETWORK_THREAT_BLOCKED" if threat else "APP_CONNECTION_BLOCKED",
                "notification": "AGGREGATABLE",
                "occurred_at": occurred_at,
                "title": "Application connection blocked",
                "detail": bounded(f"{process_path} was blocked from connecting to {destination}:{connection.dst_port}.", 320),
                "source": "opensnitch/v1.8.0",
            }
            if threat:
                event["threat"] = {"provider": "feodo-recommended", "ip": connection.dst_ip, "port": int(connection.dst_port), "malware": threat.get("malware"), "indicator_id": threat.get("indicator_id")}
            self.events.append(event)
            self.events = self.events[-MAX_EVENTS:]
        threat = selected if isinstance(selected, dict) and selected.get("tier") == "THREAT" else None
        self.network._record(connection, "deny", "greyward-policy", rule_name=threat.get("name", "") if threat else "", threat=threat)
        self.write(defer_activity=True)


class ControlPlane(ui_pb2_grpc.UIServicer):
    def __init__(self, store):
        self.store = store

    def Ping(self, request, context):
        self.store.pinged(request.stats)
        return ui_pb2.PingReply(id=request.id)

    def Subscribe(self, request, context):
        self.store.subscribed(request)
        return request

    def AskRule(self, request, context):
        action, duration, selected = select_policy_rule(request)
        # A real decision is direct daemon evidence, even between stats RPCs.
        self.store.network.last_seen = now()
        if selected and selected.get('id'):
            with self.store.network.policy_match_lock:
                key = selected['id']
                observed = self.store.network.policy_matches.get(key, {})
                if observed.get('version') != selected.get('updated_at'):
                    observed = {'version': selected.get('updated_at'), 'decisions': 0}
                observed.update(decisions=observed['decisions'] + 1, last_seen=iso(now()))
                self.store.network.policy_matches[key] = observed
                if len(self.store.network.policy_matches) > 1024:
                    self.store.network.policy_matches.pop(next(iter(self.store.network.policy_matches)))
        if action in ("deny", "reject"):
            self.store.blocked(request, selected)
        else:
            self.store.network._record(request, action, "greyward-policy", rule_name=selected.get("name", "") if selected else "", threat=selected if selected and selected.get("tier") == "THREAT" else None)
            self.store.network.request_activity_write()
        operators = []
        for operand, data in (("process.path", request.process_path),
                              ("user.id", str(request.user_id)),
                              ("dest.ip", request.dst_ip),
                              ("dest.port", str(request.dst_port)),
                              ("source.port", str(request.src_port)),
                              ("protocol", request.protocol)):
            if data:
                operators.append(ui_pb2.Operator(type="simple", operand=operand, data=data))
        if len(operators) > 1:
            operator = ui_pb2.Operator(type="list", operand="list", list=operators)
        elif operators:
            operator = operators[0]
        else:
            operator = ui_pb2.Operator(type="simple", operand="true", data="")
        name_seed = json.dumps(selected or {"action": action}, sort_keys=True)
        digest = hashlib.sha256(name_seed.encode("utf-8")).hexdigest()[:12]
        # GREYWARD persistence lives in the validated policy file. Return a
        # one-shot daemon decision so removing that policy cannot leave an
        # independently persisted OpenSnitch rule behind.
        effective_duration = "once"
        return ui_pb2.Rule(
            name=f"greyward-{action}-{digest}",
            description="GREYWARD typed application-network decision",
            enabled=True,
            precedence=True,
            action=action,
            duration=effective_duration,
            operator=operator,
        )

    async def Notifications(self, request_iterator, context):
        # A long-lived OpenSnitch stream must not occupy a policy worker.
        # OpenSnitch 1.8 holds this stream throughout the subscription but
        # can suppress statistics when idle. Observe the live RPC itself.
        network = self.store.network
        token = object()
        async def sample():
            opening = True
            while not context.done():
                if network.stream_sample(token, opening=opening):
                    await asyncio.to_thread(network.write)
                opening = False
                await asyncio.sleep(NETWORK_STALE_SECONDS // 3)

        async with asyncio.TaskGroup() as group:
            monitor = group.create_task(sample())
            try:
                async for _reply in request_iterator:
                    await asyncio.to_thread(self.store.write)
            finally:
                monitor.cancel()
                if network.stream_closed(token):
                    await asyncio.to_thread(network.write)

    def PostAlert(self, request, context):
        return ui_pb2.MsgResponse(id=request.id)


def serve():
    if os.geteuid() != 0:
        raise SystemExit("greyward-opensnitch-control-plane must run as root")
    os.umask(0o077)
    SOCKET_PATH.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(SOCKET_PATH.parent, 0o750)
    try:
        mode = os.lstat(SOCKET_PATH).st_mode
        if stat.S_ISSOCK(mode):
            SOCKET_PATH.unlink()
        else:
            raise RuntimeError(f"refusing non-socket path: {SOCKET_PATH}")
    except FileNotFoundError:
        pass
    with futures.ThreadPoolExecutor(max_workers=4) as workers:
        asyncio.run(serve_requests(SecurityContextStore(), workers))


async def serve_requests(store, workers):
    # Keep synchronous policy decisions off the event loop. gRPC's synchronous
    # completion queue wakes every millisecond on the Fedora 45 runtime.
    asyncio.get_running_loop().set_default_executor(workers)
    # Bound half-open connections even when no events flow. The daemon
    # already holds a permanent notification stream on the root-only socket.
    server = grpc.aio.server(migration_thread_pool=workers, options=(
        ("grpc.keepalive_time_ms", 15000), ("grpc.keepalive_timeout_ms", 6000),
        ("grpc.http2.max_pings_without_data", 0)))
    ui_pb2_grpc.add_UIServicer_to_server(ControlPlane(store), server)
    if server.add_insecure_port("unix:" + str(SOCKET_PATH)) != 1:
        raise RuntimeError("unable to bind OpenSnitch control socket")
    await server.start()
    os.chmod(SOCKET_PATH, 0o600)
    from systemd.daemon import notify
    threading.Thread(target=store.network.follow_policy, daemon=True, name="policy-readback").start()
    notify("READY=1")
    await server.wait_for_termination()


def _cli_policy_call(member, payload):
    if os.geteuid() != 0:
        raise SystemExit("root is required to change OpenSnitch policy")
    import dbus
    result = dbus.SystemBus().call_blocking(
        "systems.mantis.greyward.OpenSnitchPolicy1", "/systems/mantis/greyward/OpenSnitchPolicy1",
        "systems.mantis.greyward.OpenSnitchPolicy1", member, "s", (payload,), timeout=120)
    value = json.loads(str(result))
    if value.get("ok") is not True:
        raise SystemExit(value.get("detail", "Network policy was refused"))
    return value


def set_rule(arguments):
    destination = {key: value for key, value in (("host", arguments.host), ("ip", arguments.ip), ("port", arguments.port)) if value}
    return _cli_policy_call("SetRule", json.dumps({"application": arguments.path, "action": arguments.action,
        "duration": arguments.duration, "name": arguments.name, "destination": destination}))


def remove_rule(arguments):
    return _cli_policy_call("RemoveRule", arguments.rule_id)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve")
    rule = commands.add_parser("set-rule")
    rule.add_argument("--path", required=True)
    rule.add_argument("--action", choices=("allow", "deny", "reject"), required=True)
    rule.add_argument("--duration", choices=("once", "until restart", "always"), default="always")
    rule.add_argument("--host")
    rule.add_argument("--ip")
    rule.add_argument("--port", type=int)
    rule.add_argument("--name")
    remove = commands.add_parser("remove-rule")
    remove.add_argument("--rule-id", required=True)
    arguments = parser.parse_args()
    if arguments.command == "serve":
        serve()
    elif arguments.command == "remove-rule":
        remove_rule(arguments)
    else:
        set_rule(arguments)


if __name__ == "__main__":
    main()
