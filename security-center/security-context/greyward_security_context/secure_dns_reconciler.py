#!/usr/bin/python3
"""Transactional per-link Secure DNS state reconciler.

NetworkManager remains the source of connection/VPN/split-DNS metadata. The
reconciler never edits persistent resolver configuration or NetworkManager
profiles. Site-private links use a reversible runtime public scope inside the
same resolver; simple links retain the per-link provider implementation.
"""
import datetime as dt
import ipaddress
import json
import logging
import secrets
import os
import socket
import sys
import threading
import time
from pathlib import Path

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib
from greyward_security_context.desktop_authority import DesktopAuthority, PolicyError
from greyward_security_context.durable import publish_json as _write, sync_directory

BUS_NAME = "systems.mantis.greyward.SecureDns1"
OBJECT_PATH = "/systems/mantis/greyward/SecureDns1"
POLICY_PATH = Path("/var/lib/greyward/secure-dns/policy.json")
CHECKPOINT = Path("/var/lib/greyward/dns-continuity/current.json")
SNAPSHOT_PATH = Path("/run/greyward-secure-dns/managed-link.json")
READ_ONLY_MARKER = Path("/etc/greyward/secure-dns-read-only")
MODES = {"Automatic", "Privacy", "NetworkDefault"}
PROVIDER_ORDER = ("quad9", "controld", "adguard")
PROVIDERS = {
    "quad9": {
        "label": "Quad9",
        "sni": "dns.quad9.net",
        "addresses": ("9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"),
    },
    # Control D's public p2 endpoint is its Ads & Tracking profile. It is a
    # stable free endpoint and, unlike account profiles, needs no secret.
    "controld": {
        "label": "Control D",
        "sni": "p2.freedns.controld.com",
        "addresses": ("76.76.2.2", "76.76.10.2", "2606:1a40::2", "2606:1a40:1::2"),
    },
    "adguard": {
        "label": "AdGuard Public",
        "sni": "dns.adguard-dns.com",
        "addresses": ("94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"),
    },
}
DBUS_CALL_TIMEOUT = 8


def _stamp():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _read(path, fallback):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else fallback
    except (OSError, json.JSONDecodeError):
        return fallback


def _read_policy(path):
    if path.is_symlink():
        raise ValueError("Invalid DNS policy path")
    with path.open("rb") as source:
        raw = source.read(16385)
    if len(raw) > 16384:
        raise ValueError("Oversized DNS policy")
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict) or value.get("desired_policy") not in tuple(MODES):
        raise ValueError("Invalid resolver policy")
    order = value.get("provider_order", list(PROVIDER_ORDER))
    provider = value.get("provider", "quad9")
    if (not isinstance(order, list) or not all(isinstance(item, str) and item in PROVIDERS for item in order)
            or len(set(order)) != len(order) or provider not in PROVIDER_ORDER):
        raise ValueError("Invalid DNS provider")
    value["provider_order"] = [provider] + [item for item in dict.fromkeys(order + list(PROVIDER_ORDER)) if item != provider]
    value["provider"] = provider
    return value


def _policy():
    # The independent record is the single commit point. Never adopt a
    # tagged replica if the authoritative copy disappeared.
    try:
        try:
            current = _read_policy(CHECKPOINT)
            if current.get("continuity") != "dns-v1":
                return None
            return current
        except FileNotFoundError:
            pass
        try:
            legacy = _read_policy(POLICY_PATH)
            return legacy if "continuity" not in legacy else None
        except FileNotFoundError:
            return {"desired_policy": "Automatic", "provider": "quad9",
                    "provider_order": list(PROVIDER_ORDER), "custom": None}
    except (OSError, ValueError, RecursionError):
        return None


def _reconcile_copy(policy):
    if not policy or not _mutation_enabled():
        return "UNKNOWN"
    try:
        if "continuity" not in policy:
            # First enrollment. Require durable commit before tagging the mirror.
            tagged = {**policy, "continuity": "dns-v1"}
            _write(CHECKPOINT, tagged)
            policy.update(tagged)
        if _read_policy(CHECKPOINT) != policy:
            return "DEGRADED"
        try:
            if _read_policy(POLICY_PATH) == policy:
                return "CURRENT"
        except (FileNotFoundError, ValueError, RecursionError):
            pass
        _write(POLICY_PATH, policy, 0o640)
        if _read_policy(POLICY_PATH) != policy:
            return "DEGRADED"
        logging.info("Restored DNS policy mirror from current checkpoint")
        return "REPAIRED"
    except (ValueError, RecursionError, OSError):
        logging.exception("Cannot verify DNS policy continuity")
        return "DEGRADED"


def _props(bus, service, path, interface):
    return dbus.Interface(bus.get_object(service, path), "org.freedesktop.DBus.Properties").GetAll(interface, timeout=DBUS_CALL_TIMEOUT)


def _active_devices(bus):
    manager = bus.get_object("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager")
    devices = []
    for path in dbus.Interface(manager, "org.freedesktop.NetworkManager").GetDevices(timeout=DBUS_CALL_TIMEOUT):
        props = _props(bus, "org.freedesktop.NetworkManager", str(path), "org.freedesktop.NetworkManager.Device")
        if int(props.get("State", 0)) != 100:
            continue
        interface = str(props.get("Interface", ""))
        if not interface or interface == "lo":
            continue
        # NetworkManager NMDeviceType.TUN and WIREGUARD. A chosen name is
        # neither necessary nor sufficient evidence that a link is a tunnel.
        device_type = int(props.get("DeviceType", 0))
        devices.append({"interface": interface, "ifindex": socket.if_nametoindex(interface), "vpn": device_type in (16, 29)})
    return devices


def _link(bus, ifindex):
    manager = bus.get_object("org.freedesktop.resolve1", "/org/freedesktop/resolve1")
    path = str(dbus.Interface(manager, "org.freedesktop.resolve1.Manager").GetLink(ifindex, timeout=DBUS_CALL_TIMEOUT))
    return _props(bus, "org.freedesktop.resolve1", path, "org.freedesktop.resolve1.Link")


def _domains(props):
    result = []
    for item in props.get("Domains", []):
        try:
            if len(item) == 2:
                result.append(str(item[0]))
        except (TypeError, ValueError):
            pass
    return result


def _server(props):
    current = props.get("CurrentDNSServerEx")
    try:
        family, address, port, name = current
        text = str(ipaddress.ip_address(bytes(address)))
        return {"address": text, "port": int(port), "name": str(name), "family": int(family)}
    except (TypeError, ValueError, OSError):
        return None


def _transport(props, vpn):
    if vpn:
        return "VPNTunnel"
    value = str(props.get("DNSOverTLS", "")).lower()
    return "DoT" if value in {"yes", "true"} else "Plain"


def _mutation_enabled():
    return not READ_ONLY_MARKER.is_file()


def _resolved_link(bus, ifindex):
    manager = bus.get_object("org.freedesktop.resolve1", "/org/freedesktop/resolve1")
    path = str(dbus.Interface(manager, "org.freedesktop.resolve1.Manager").GetLink(ifindex))
    return path, _props(bus, "org.freedesktop.resolve1", path, "org.freedesktop.resolve1.Link")


def _dns_ex(props):
    result = []
    for item in props.get("DNSEx", []):
        try:
            if len(item) == 4:
                result.append([int(item[0]), [int(byte) for byte in item[1]], int(item[2]), str(item[3])])
        except (TypeError, ValueError):
            pass
    return result


def _provider_dns(provider):
    entries = []
    for text in provider["addresses"]:
        address = ipaddress.ip_address(text)
        entries.append((dbus.Int32(2 if address.version == 4 else 10), dbus.Array([dbus.Byte(byte) for byte in address.packed], signature="y"), dbus.UInt16(853), dbus.String(provider["sni"])))
    return dbus.Array(entries, signature="(iayqs)")


def _snapshot(ifindex, props):
    return {"ifindex": int(ifindex), "dns_ex": _dns_ex(props), "dns_over_tls": str(props.get("DNSOverTLS", "")), "dnssec": str(props.get("DNSSEC", "")), "default_route": bool(props.get("DefaultRoute", True)), "domains": []}


def _managed(props, provider):
    expected = {(2 if ipaddress.ip_address(address).version == 4 else 10, tuple(ipaddress.ip_address(address).packed), provider["sni"]) for address in provider["addresses"]}
    # resolve1 currently reports the DoT port as zero in DNSEx while the
    # DNSOverTLS property carries the transport policy, so the port is not a
    # stable ownership discriminator here.
    actual = {(int(item[0]), tuple(int(byte) for byte in item[1]), str(item[3])) for item in props.get("DNSEx", [])}
    return actual == expected and str(props.get("DNSOverTLS", "")).lower() in {"yes", "true"} and str(props.get("DNSSEC", "")).lower() in {"yes", "true"}


def _apply_link(bus, ifindex, provider):
    manager = dbus.Interface(bus.get_object("org.freedesktop.resolve1", "/org/freedesktop/resolve1"), "org.freedesktop.resolve1.Manager")
    manager.SetLinkDNSEx(ifindex, _provider_dns(provider), timeout=DBUS_CALL_TIMEOUT)
    manager.SetLinkDNSOverTLS(ifindex, "yes", timeout=DBUS_CALL_TIMEOUT)
    manager.SetLinkDNSSEC(ifindex, "yes", timeout=DBUS_CALL_TIMEOUT)


def _managed_provider(props):
    for key, provider in PROVIDERS.items():
        if _managed(props, provider):
            return key
    return None


def _restore_link(bus, snapshot, provider=None):
    if not snapshot or "ifindex" not in snapshot:
        return False
    path, current = _resolved_link(bus, int(snapshot["ifindex"]))
    if provider is not None and not _managed(current, provider):
        return False
    if provider is None and _managed_provider(current) is None:
        return False
    link = dbus.Interface(bus.get_object("org.freedesktop.resolve1", path), "org.freedesktop.resolve1.Link")
    dns = [(dbus.Int32(item[0]), dbus.Array([dbus.Byte(byte) for byte in item[1]], signature="y"), dbus.UInt16(item[2]), dbus.String(item[3])) for item in snapshot.get("dns_ex", [])]
    link.SetDNSEx(dbus.Array(dns, signature="(iayqs)"), timeout=DBUS_CALL_TIMEOUT)
    link.SetDNSOverTLS(str(snapshot.get("dns_over_tls", "")), timeout=DBUS_CALL_TIMEOUT)
    link.SetDNSSEC(str(snapshot.get("dnssec", "")), timeout=DBUS_CALL_TIMEOUT)
    link.SetDefaultRoute(bool(snapshot.get("default_route", True)), timeout=DBUS_CALL_TIMEOUT)
    return True


def _revert_managed_link(bus, ifindex, provider=None):
    path, current = _resolved_link(bus, int(ifindex))
    if provider is not None and not _managed(current, provider):
        return False
    if provider is None and _managed_provider(current) is None:
        return False
    dbus.Interface(bus.get_object("org.freedesktop.resolve1", path), "org.freedesktop.resolve1.Link").Revert(timeout=DBUS_CALL_TIMEOUT)
    return True


def _matches_provider(props, provider):
    server = _server(props)
    if not server:
        return False
    return (_managed(props, provider) and server["name"] == provider["sni"]
            and server["address"] in provider["addresses"] and server["port"] in (0, 853))


def _probe(bus, ifindex):
    if ifindex == 0:
        from greyward_security_context.secure_dns_split import _global
        props = _global(bus)
    else:
        _, props = _resolved_link(bus, ifindex)
    encrypted = str(props.get("DNSOverTLS", "")).lower() in {"yes", "true"}
    validated = str(props.get("DNSSEC", "")).lower() in {"yes", "true"}
    manager = dbus.Interface(bus.get_object("org.freedesktop.resolve1", "/org/freedesktop/resolve1"), "org.freedesktop.resolve1.Manager")
    try:
        # Exclude cached/synthetic answers. Require measured confidential and
        # authenticated network data, rather than configuration alone.
        result = manager.ResolveHostname(ifindex, "example.com", socket.AF_UNSPEC,
                                         dbus.UInt64((1 << 11) | (1 << 12)), timeout=DBUS_CALL_TIMEOUT)
        flags = int(result[2])
        if not result[0] or not flags & (1 << 18) or not flags & (1 << 9) or not flags & (1 << 23):
            return encrypted, validated, "ResolverValidationFailed"
        return encrypted, validated, None
    except dbus.DBusException as error:
        return encrypted, validated, str(error.get_dbus_name() or error)[:160]


def _vpn_route_observed(bus, index, props):
    """Exclude competing root routes, including links outside NetworkManager."""
    try:
        table = _props(bus, "org.freedesktop.resolve1", "/org/freedesktop/resolve1",
                       "org.freedesktop.resolve1.Manager")
        servers = {int(row[0]) for row in table["DNSEx"]}
        roots = {int(i) for i, domain, _ in table["Domains"] if str(domain) == "."}
        if index not in servers:
            return False
        if "." in _domains(props):
            return roots == {index}
        # Without a root route, other default-route servers can also receive
        # public queries. A single tunnel is not sufficient proof of ownership.
        return bool(props.get("DefaultRoute")) and not roots and servers == {index}
    except (dbus.DBusException, TypeError, KeyError, ValueError, IndexError, OSError):
        return False


def _probe_order(policy, previous, interface, props, scope=None):
    """Probe a healthy fallback in place. Never use cached success as evidence."""
    order = policy["provider_order"]
    if not previous or previous.get("effective_policy") != "SecureProvider":
        return order
    key = previous.get("provider")
    if (key not in order or previous.get("link") != interface
            or previous.get("public_scope") != scope
            or previous.get("configured_provider") != policy["provider"]
            or previous.get("provider_order") != order
            or not _managed(props, PROVIDERS[key])):
        return order
    return [key, *(item for item in order if item != key)]


def _state(bus=None, policy=None, previous=None):
    if policy is None:
        policy = _policy()
    if policy is None:
        return _unavailable("PolicyUnreadable")
    desired = policy["desired_policy"]
    base = {"schema": "greyward.secure-dns/v1", "generated_at": _stamp(), "desired_policy": desired, "effective_policy": "Disconnected", "effective_owner": "None", "effective_transport": "None", "provider": None, "configured_provider": policy["provider"], "provider_order": policy["provider_order"], "dns_enforcement": "MANAGED_DNS_PORTS", "encryption": "Unknown", "validation": "Unknown", "degradation_reason": "NoActiveLink", "link": None, "vpn_links": [], "route_domains": [], "resolver": None, "last_successful_reconciliation": None, "runtime_mutation": "ENABLED" if _mutation_enabled() else "DISABLED_READ_ONLY"}
    if bus is None:
        bus = dbus.SystemBus()
    devices = _active_devices(bus)
    from greyward_security_context import secure_dns_split as split
    if not devices:
        if _mutation_enabled():
            split.restore(bus)
        return base
    vpn = [item for item in devices if item["vpn"]]
    base["vpn_links"] = [item["interface"] for item in vpn]
    primary = vpn[0] if vpn else devices[0]
    base["link"] = primary["interface"]
    props = _link(bus, primary["ifindex"])
    domains = _domains(props)
    split_eligible = (not vpn and len(devices) == 1 and domains and "." not in domains
                      and _dns_ex(props) and not _managed_provider(props))
    if _mutation_enabled() and (desired == "NetworkDefault" or not split_eligible):
        split.restore(bus)
        props = _link(bus, primary["ifindex"])
    base["route_domains"] = _domains(props)
    base["resolver"] = _server(props)
    if vpn:
        # A VPN may carry private subnets only, have no DNS server or be
        # one of several tunnels. Preserve it without assigning public DNS.
        base.update(tunnel_detected=True, encryption_verification="UNKNOWN",
                    kill_switch_verification="UNKNOWN", leak_protection_verification="UNKNOWN",
                    dns_owner_observed="UNKNOWN")
        if (len(vpn) != 1 or not base["resolver"] or
                not _vpn_route_observed(bus, primary["ifindex"], props)):
            base.update(effective_policy="Unavailable", degradation_reason="VpnDnsUnconfirmed")
            return base
        base.update({
            "effective_policy": "VPNOwned", "effective_owner": "VPN",
            "effective_transport": "VPNTunnel", "encryption": "Unknown",
            "validation": "Unknown", "dns_owner_observed": "VPN",
            "routing_observed": {"link": primary["interface"],
                                 "route_domains": base["route_domains"],
                                 "default_route": bool(props.get("DefaultRoute", False))},
            "degradation_reason": None,
            "last_successful_reconciliation": _stamp(),
        })
        return base
    if _mutation_enabled() and desired in {"Automatic", "Privacy"} and split_eligible:
        return split.reconcile(bus, primary, props, base, policy, previous)
    provider = PROVIDERS[policy["provider"]]
    selected_provider = None
    snapshot = _read(SNAPSHOT_PATH, {})
    if _mutation_enabled() and desired == "NetworkDefault" and snapshot and int(snapshot.get("ifindex", -1)) == int(primary["ifindex"]):
        if _restore_link(bus, snapshot):
            try: SNAPSHOT_PATH.unlink()
            except FileNotFoundError: pass
            props = _link(bus, primary["ifindex"])
    if _mutation_enabled() and desired == "NetworkDefault" and _managed_provider(props):
        if _revert_managed_link(bus, primary["ifindex"]):
            try: SNAPSHOT_PATH.unlink()
            except FileNotFoundError: pass
            props = _link(bus, primary["ifindex"])
    mutation_error = None
    if _mutation_enabled() and desired in {"Automatic", "Privacy"} and not base["route_domains"] and len(devices) == 1:
        if not _managed_provider(props) and not snapshot:
            _write(SNAPSHOT_PATH, _snapshot(primary["ifindex"], props), 0o600)
        for provider_key in _probe_order(policy, previous, primary["interface"], props):
            candidate = PROVIDERS[provider_key]
            try:
                if not _managed(props, candidate):
                    _apply_link(bus, primary["ifindex"], candidate)
                    props = _link(bus, primary["ifindex"])
                encrypted, validated, probe_error = _probe(bus, primary["ifindex"])
                props = _link(bus, primary["ifindex"])
                if not probe_error and encrypted and validated and _matches_provider(props, candidate):
                    selected_provider = provider_key
                    provider = candidate
                    mutation_error = None
                    break
                mutation_error = probe_error or "ResolverValidationFailed"
            except (dbus.DBusException, OSError, ValueError, KeyError) as error:
                mutation_error = str(error)[:160]
        if selected_provider:
            base["provider"] = selected_provider
    encrypted = str(props.get("DNSOverTLS", "")).lower() in {"yes", "true"}
    validated = str(props.get("DNSSEC", "")).lower() in {"yes", "true"}
    base["resolver"] = _server(props)
    base["route_domains"] = _domains(props)
    if mutation_error and desired == "Automatic":
        restored = False
        try:
            snapshot_value = _read(SNAPSHOT_PATH, {})
            restored = _restore_link(bus, snapshot_value)
            if not restored:
                current_props = _link(bus, primary["ifindex"])
                if _managed_provider(current_props):
                    restored = _revert_managed_link(bus, primary["ifindex"])
        except (dbus.DBusException, OSError, ValueError, KeyError):
            restored = False
        if restored:
            try: SNAPSHOT_PATH.unlink()
            except FileNotFoundError: pass
        # The managed profile is fail-closed. Restoring the old link snapshot
        # prevents a stale GREYWARD override from surviving, while OpenSnitch's
        # DNS policy blocks direct plaintext/alternate DNS until a provider is
        # healthy again. We must not report this as a usable network fallback.
        base.update({"effective_policy": "Unavailable", "effective_owner": "None", "effective_transport": "None", "encryption": "Unavailable", "validation": "Unavailable", "degradation_reason": "AllProvidersUnavailable"})
    elif mutation_error:
        base.update({"effective_policy": "Unavailable", "effective_owner": "None", "effective_transport": "None", "encryption": "Unavailable", "validation": "Unavailable", "degradation_reason": "ResolverUnreachable"})
    elif desired == "NetworkDefault" and not base["resolver"]:
        base.update(effective_policy="Unavailable", degradation_reason="ResolverUnreachable")
    elif desired == "NetworkDefault":
        base.update({"effective_policy": "NetworkDefault", "effective_owner": "Network", "effective_transport": _transport(props, False), "encryption": "Enabled" if encrypted else "Not guaranteed", "validation": "Enabled" if validated else "Not guaranteed", "degradation_reason": None if encrypted or validated else "NetworkDnsOnly", "last_successful_reconciliation": _stamp()})
    elif desired in {"Automatic", "Privacy"} and (len(devices) > 1 or base["route_domains"]):
        base.update({"effective_policy": "Unavailable", "effective_owner": "None", "effective_transport": "None", "encryption": "Unavailable", "validation": "Unavailable", "degradation_reason": "SplitDnsAmbiguous"})
    elif encrypted and validated and selected_provider and _matches_provider(props, provider):
        base.update({"effective_policy": "SecureProvider", "effective_owner": "Greyward", "effective_transport": "DoT", "encryption": "Enabled", "validation": "Enabled", "degradation_reason": None, "last_successful_reconciliation": _stamp()})
    elif desired == "Automatic":
        base.update({"effective_policy": "Unavailable", "effective_owner": "None", "effective_transport": "None", "encryption": "Unavailable", "validation": "Unavailable", "degradation_reason": "DoTUnavailable"})
    else:
        base.update({"effective_policy": "Unavailable", "effective_owner": "None", "effective_transport": "None", "encryption": "Unavailable", "validation": "Unavailable", "degradation_reason": "ResolverUnreachable"})
    return base


def _unavailable(reason):
    return {"schema": "greyward.secure-dns/v1", "generated_at": _stamp(),
            "effective_policy": "Unavailable", "effective_owner": "None", "effective_transport": "None",
            "encryption": "Unknown", "validation": "Unknown", "degradation_reason": reason}


COUNTRY_PAUSE = Path("/var/lib/greyward/secure-dns/pause-country-downloads")


def _country_setting():
    # Keep this independent marker in the existing confined policy directory.
    # The systemd condition tests existence. A missing state directory means
    # a mixed upgrade, not a verified preference.
    COUNTRY_PAUSE.parent.stat()
    try:
        info = COUNTRY_PAUSE.lstat()
        return False, info.st_ino, info.st_ctime_ns
    except FileNotFoundError:
        return True, 0, 0


def _save_country_setting(before, enabled):
    if _country_setting() != before or not _mutation_enabled():
        raise OSError("Review the current preference again.")
    if enabled:
        COUNTRY_PAUSE.unlink()
        sync_directory(COUNTRY_PAUSE.parent)
    else:
        _write(COUNTRY_PAUSE, {"paused": True})
    if _country_setting()[0] != enabled:
        raise OSError("Preference could not be verified.")


class SecureDnsService(DesktopAuthority, dbus.service.Object):
    def __init__(self, bus):
        super().__init__(bus, OBJECT_PATH)
        self.bus = bus
        self.authorizations = {}
        self.reviewing = False
        self.continuity = "UNKNOWN"
        self._refresh_source = None
        self._refresh_running = False
        self._refresh_pending = False
        self._policy_generation = 0
        self._observed_at = None
        self._current_policy = _policy()
        self._runtime_mutation = "ENABLED" if _mutation_enabled() else "DISABLED_READ_ONLY"
        self.state = _unavailable("ReconciliationPending")
        nm = "org.freedesktop.NetworkManager"
        for interface, signal in ((nm, "StateChanged"), (f"{nm}.Device", "StateChanged")):
            bus.add_signal_receiver(self._schedule_refresh, signal_name=signal,
                                    dbus_interface=interface, bus_name=nm)
        for interface in (nm, f"{nm}.IP4Config", f"{nm}.IP6Config"):
            bus.add_signal_receiver(self._schedule_refresh, signal_name="PropertiesChanged",
                                    dbus_interface="org.freedesktop.DBus.Properties", bus_name=nm, arg0=interface)
        # Ignore resolve1 link property changes generated by our own writes.
        # A provider restart is actionable; the periodic pass covers drift.
        for name in (nm, "org.freedesktop.resolve1"):
            bus.add_signal_receiver(self._schedule_refresh, signal_name="NameOwnerChanged",
                                    dbus_interface="org.freedesktop.DBus", bus_name="org.freedesktop.DBus", arg0=name)
        self._schedule_refresh()
        GLib.timeout_add_seconds(30, self._periodic_refresh)

    def _periodic_refresh(self):
        self._schedule_refresh()
        return True

    def _schedule_refresh(self, *args):
        if self._refresh_running:
            self._refresh_pending = True
        elif self._refresh_source is None:
            self._refresh_source = GLib.timeout_add(250, self._scheduled_refresh)

    def _scheduled_refresh(self):
        self._refresh_source = None
        policy = _policy()
        self.continuity = _reconcile_copy(policy)
        if policy != self._current_policy:
            self._policy_generation += 1
            self.state = _unavailable("ReconciliationPending")
            self._observed_at = None
        self._current_policy = policy
        if self._current_policy is None:
            self._finish_refresh(self._policy_generation, _unavailable("PolicyUnreadable"))
            return False
        self._refresh_running = True
        threading.Thread(target=self._reconcile, args=(self._policy_generation, self._current_policy.copy(),
                                                       self.state.copy()), daemon=True).start()
        return False

    def _reconcile(self, generation, policy, previous):
        try:
            bus = dbus.SystemBus(private=True, mainloop=dbus.mainloop.NULL_MAIN_LOOP)
            try:
                value = _state(bus, policy, previous)
            finally:
                bus.close()
        except (dbus.DBusException, OSError, ValueError, RuntimeError):
            value = _unavailable("ResolverUnreachable")
        except Exception:
            logging.exception("Unexpected Secure DNS reconciliation failure")
            value = _unavailable("ResolverUnreachable")
        GLib.idle_add(self._finish_refresh, generation, value)

    def _finish_refresh(self, generation, value):
        self._refresh_running = False
        if generation == self._policy_generation:
            self.state = value
            self._runtime_mutation = value.get("runtime_mutation", self._runtime_mutation)
            self._observed_at = time.monotonic()
        if self._refresh_pending:
            self._refresh_pending = False
            self._schedule_refresh()
        return False

    def _cached_state(self):
        if self._current_policy is None:
            return _unavailable("PolicyUnreadable")
        value = self.state
        if self._observed_at is not None and time.monotonic() - self._observed_at > 90:
            value = _unavailable("ObservationStale")
        return {**value, **{key: self._current_policy[key] for key in ("desired_policy", "provider_order")},
                "configured_provider": self._current_policy["provider"], "continuity": self.continuity,
                "runtime_mutation": self._runtime_mutation}

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def GetState(self):
        return json.dumps(self._cached_state(), sort_keys=True, separators=(",", ":"))

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s", sender_keyword="sender")
    def GetCountryRefresh(self, sender=None):
        try:
            self.peer(sender, True)
            writable = _mutation_enabled()
        except (PolicyError, dbus.DBusException, KeyError, OSError):
            writable = False
        try:
            return json.dumps({"enabled": _country_setting()[0], "writable": writable})
        except OSError:
            return "{}"

    @dbus.service.method(BUS_NAME, in_signature="s", out_signature="s",
                         sender_keyword="sender", async_callbacks=("reply", "error"))
    def SetCountryRefresh(self, selection, reply, error, sender=None):
        def refused():
            reply(json.dumps({"ok": False, "state": "REFUSED"}))

        if self.reviewing or not _mutation_enabled() or selection not in ("pause", "resume"):
            return refused()
        try:
            before = _country_setting()
        except OSError:
            return refused()
        enabled = selection == "resume"
        if enabled == before[0]:
            return refused()
        verb = "Resume" if enabled else "Pause"
        prompt = f"{verb} automatic DB-IP country database downloads for all users?"
        self.reviewing = True

        def finish(approved):
            self.reviewing = False
            if not approved:
                return refused()
            try:
                _save_country_setting(before, enabled)
            except OSError:
                return refused()
            logging.info("Automatic country downloads enabled=%s", enabled)
            reply(json.dumps({"ok": True, "enabled": enabled}))

        self._challenge(sender, "org.greyward.NetworkRules1.country", prompt, finish)

    def _challenge(self, sender, action, prompt, finish):
        token = secrets.token_hex(16)

        def work():
            approved = False
            try:
                uid = self.peer(sender, True)
                self.authenticate(sender, uid, token, action,
                                  {"polkit.message": prompt, "greyward.transaction": token},
                                  lambda: None)
                approved = True
            except (PolicyError, dbus.DBusException, KeyError, OSError):
                pass
            finally:
                GLib.idle_add(finish, approved)

        try:
            threading.Thread(target=work, daemon=True).start()
        except RuntimeError:
            finish(False)

    def _change_policy(self, key, selection):
        if not _mutation_enabled():
            return json.dumps({"ok": False, "state": "READ_ONLY", "detail": "Secure DNS configuration is read-only in this runtime; no change was saved.", "result": self._cached_state()}, sort_keys=True, separators=(",", ":"))
        current = _policy()
        if current is None or current != self._current_policy:
            self._schedule_refresh()
            return json.dumps({"ok": False, "state": "UNAVAILABLE", "detail": "DNS policy changed or is unreadable. Refresh before retrying."})
        value = {**current, key: selection}
        try:
            if key == "provider":
                value["provider_order"] = [selection] + [item for item in current["provider_order"] if item != selection]
            value["continuity"] = "dns-v1"
            _write(CHECKPOINT, value)
            if _policy() != value:
                raise OSError("DNS checkpoint verification failed")
            self.continuity = _reconcile_copy(value)
        except OSError:
            self._current_policy = _policy()
            self._policy_generation += 1
            self.state = _unavailable("PolicySyncFailed")
            self._schedule_refresh()
            return json.dumps({"ok": False, "state": "UNAVAILABLE", "detail": "Could not confirm the saved DNS policy. Refresh before retrying."})
        self._current_policy = value
        self._policy_generation += 1
        self.state = _unavailable("ReconciliationPending")
        self._observed_at = None
        self._schedule_refresh()
        return json.dumps({"ok": True, "state": "SAVED", "result": self._cached_state()}, sort_keys=True, separators=(",", ":"))

    def _review(self, key, selection, sender, reply):
        def refused(message):
            reply(json.dumps({"ok": False, "state": "REFUSED", "detail": message}))

        if selection not in (MODES if key == "desired_policy" else PROVIDERS):
            return refused("Unsupported DNS setting.")
        if self.reviewing or not self._current_policy or not _mutation_enabled():
            return refused("DNS policy is busy or unavailable. Refresh before retrying.")
        before = self._current_policy.copy()
        generation = self._policy_generation
        mode = selection if key == "desired_policy" else before["desired_policy"]
        provider = selection if key == "provider" else before["provider"]
        message = f"Change system DNS to {mode} (preferred resolver: {PROVIDERS[provider]['label']})?"
        if mode == "NetworkDefault":
            message += " The network may supply an unencrypted resolver."
        self.reviewing = True

        def finish(approved):
            self.reviewing = False
            if not approved:
                return refused("Authentication was cancelled or refused.")
            if generation != self._policy_generation or _policy() != before:
                return refused("DNS policy changed during authentication. Review it again.")
            reply(self._change_policy(key, selection))
            return False

        self._challenge(sender, "org.greyward.NetworkRules1.dns", message, finish)

    @dbus.service.method(BUS_NAME, in_signature="s", out_signature="s",
                         sender_keyword="sender", async_callbacks=("reply", "error"))
    def SetMode(self, mode, reply, error, sender=None):
        self._review("desired_policy", str(mode), sender, reply)

    @dbus.service.method(BUS_NAME, in_signature="s", out_signature="s",
                         sender_keyword="sender", async_callbacks=("reply", "error"))
    def SetProvider(self, provider, reply, error, sender=None):
        self._review("provider", str(provider).lower(), sender, reply)

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def RetrySecureDns(self):
        self._schedule_refresh()
        return json.dumps({"ok": True, "state": "QUEUED", "result": self._cached_state()}, sort_keys=True, separators=(",", ":"))


def restore_runtime():
    from greyward_security_context import secure_dns_split as split
    bus = dbus.SystemBus()
    split.restore(bus)
    snapshot = _read(SNAPSHOT_PATH, {})
    if not snapshot:
        return
    restored = False
    try:
        restored = _restore_link(bus, snapshot)
        if not restored:
            restored = _revert_managed_link(bus, int(snapshot.get("ifindex", -1)))
    except (dbus.DBusException, OSError, ValueError, KeyError):
        restored = False
    if restored:
        try:
            SNAPSHOT_PATH.unlink()
        except FileNotFoundError:
            pass


def main():
    if os.geteuid() != 0:
        raise SystemExit("greyward-secure-dns must run as root")
    dbus.mainloop.glib.threads_init()
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    if len(sys.argv) > 1 and sys.argv[1] == "--restore":
        restore_runtime()
        return
    bus = dbus.SystemBus()
    name = dbus.service.BusName(BUS_NAME, bus=bus)
    service = SecureDnsService(bus)
    GLib.MainLoop().run()


if __name__ == "__main__":
    main()
