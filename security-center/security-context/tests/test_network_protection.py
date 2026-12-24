import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch


try:
    from greyward_security_context.control_plane import NetworkState, _active_vpn_dns_addresses, select_policy_rule
    import greyward_security_context.user_bus as user_bus
except ModuleNotFoundError as error:  # Fedora package dependencies are not present on the Windows authoring host.
    if error.name in {"grpc", "dbus", "gi"}:
        NetworkState = None
    else:
        raise


@unittest.skipIf(NetworkState is None, "OpenSnitch runtime dependencies are unavailable on this host")
class NetworkProtectionTests(unittest.TestCase):
    def test_queue_owner_survives_provider_restart_and_refuses_undecided_traffic(self):
        import runpy
        root = Path(__file__).parents[1]
        unit = (root / "systemd/10-greyward-control-plane.conf").read_text()
        self.assertIn("Wants=greyward-opensnitch-control-plane.service", unit)
        self.assertIn("ExecStart=/usr/bin/opensnitchd --workers 1 --config-file", unit)
        self.assertNotRegex(unit, r"(?m)^(Requires|PartOf|BindsTo)=")
        with tempfile.TemporaryDirectory() as work:
            source, dest = Path(work)/"vendor.json", Path(work)/"live.json"
            vendor = {"DefaultAction":"allow", "DefaultDuration":"always",
                      "InterceptUnknown":False, "FwOptions":{"QueueBypass":True, "other":17}}
            source.write_text(json.dumps(vendor))
            real = Path
            paths = {"/etc/opensnitchd/default-config.json":source,
                     "/run/greyward-opensnitch/daemon-config.json":dest}
            with patch("pathlib.Path", side_effect=lambda path: paths.get(path,real(path))):
                runpy.run_path(str(root / "greyward_opensnitch_daemon_configure.py"))
            self.assertEqual(json.loads(source.read_text()), vendor)
            live = json.loads(dest.read_text())
            self.assertEqual((live["DefaultAction"], live["DefaultDuration"]), ("deny","once"))
            self.assertEqual(live["FwOptions"], {"QueueBypass":False, "other":17})
            self.assertTrue(live["InterceptUnknown"])


    def test_policy_upgrade_preserves_rules_and_defers_coupled_engine_activation(self):
        spec = (Path(__file__).parents[2] / 'packaging/greyward-security-context.spec').read_text(encoding='utf-8')
        self.assertIn('%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/greyward/opensnitch-policy.json', spec)
        self.assertIn('%systemd_postun greyward-opensnitch-control-plane.service', spec)
        self.assertNotIn('%systemd_postun_with_restart greyward-opensnitch-control-plane.service', spec)

    def test_threat_policy_mutation_requires_explicit_wheel_bus_authorization(self):
        config = Path(__file__).parents[1] / "dbus" / "systems.mantis.greyward.OpenSnitchPolicy1.conf"
        text = config.read_text(encoding="utf-8")
        self.assertIn('<policy group="wheel"><allow send_destination="systems.mantis.greyward.OpenSnitchPolicy1" send_interface="systems.mantis.greyward.OpenSnitchPolicy1"/></policy>', text)
        default_policy = text.split('<policy context="default">', 1)[1].split('</policy>', 1)[0]
        self.assertIn('send_member="Introspect"', default_policy)
        self.assertIn('send_member="GetPolicySummary"', default_policy)
        self.assertNotIn('send_member="ListRules"', default_policy)
        self.assertIn('send_member="SetRule"', default_policy)
        self.assertIn('send_member="SetThreatException"', default_policy)
        self.assertIn('send_member="SetThreatIntelEnabled"', default_policy)

    def test_secure_dns_policy_allows_introspection_but_denies_mutation(self):
        config = Path(__file__).parents[1] / "dbus" / "systems.mantis.greyward.SecureDns1.conf"
        default_policy = config.read_text(encoding="utf-8").split('<policy context="default">', 1)[1].split('</policy>', 1)[0]
        self.assertIn('send_member="Introspect"', default_policy)
        self.assertIn('send_member="GetState"', default_policy)
        for member in ("SetMode", "SetProvider", "RetrySecureDns"):
            self.assertIn(f'send_member="{member}"', default_policy)

    def test_managed_dns_denies_direct_app_queries_and_allows_scoped_exception(self):
        connection = SimpleNamespace(process_path="/usr/bin/example-app", dst_host="1.1.1.1", dst_ip="1.1.1.1", dst_port=53, protocol="udp")
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "opensnitch-policy.json"
            policy.write_text(json.dumps({
                "default_action": "allow",
                "default_duration": "once",
                "interactive_prompts": False,
                "dns_policy": {"enforce": True, "ports": [53, 853]},
                "rules": [],
            }), encoding="utf-8")
            with patch("greyward_security_context.control_plane.POLICY_PATH", policy):
                action, _duration, selected = select_policy_rule(connection)
                self.assertEqual(action, "deny")
                self.assertEqual(selected["path"], "*")
                policy.write_text(json.dumps({
                    "default_action": "allow",
                    "default_duration": "once",
                    "interactive_prompts": False,
                    "dns_policy": {"enforce": True, "ports": [53, 853]},
                    "rules": [{"path": "/usr/bin/example-app", "port": 53, "action": "allow", "duration": "always"}],
                }), encoding="utf-8")
                action, _duration, selected = select_policy_rule(connection)
        self.assertEqual(action, "allow")
        self.assertEqual(selected["path"], "/usr/bin/example-app")

    def test_local_resolver_stub_is_allowed_without_upstream_dns_bypass(self):
        connection = SimpleNamespace(
            process_path="/usr/bin/brave",
            dst_host="safebrowsing.brave.com",
            dst_ip="127.0.0.53",
            dst_port=53,
            protocol="udp",
        )
        action, _duration, selected = select_policy_rule(connection)
        self.assertEqual(action, "allow")
        self.assertEqual(selected["name"], "GREYWARD local resolver stub")

    def test_threat_exception_cannot_also_bypass_managed_dns(self):
        connection = SimpleNamespace(process_path='/usr/bin/example', user_id=1001,
                                     dst_ip='203.0.113.5', dst_host='', dst_port=53, protocol='udp')
        policy = {'default_action': 'allow', 'default_duration': 'once',
                  'dns_policy': {'enforce': True, 'ports': [53, 853]},
                  'rules': [{'tier': 'THREAT_EXCEPTION', 'path': '/usr/bin/example',
                             'uid': 1001, 'action': 'allow', 'ip': '203.0.113.5', 'port': 53}]}
        with patch('greyward_security_context.control_plane.load_policy', return_value=policy):
            action, _, selected = select_policy_rule(connection)
        self.assertEqual(action, 'deny')
        self.assertIn('deny direct DNS', selected['name'])

    def test_vpn_dns_exception_requires_active_vpn_dns_server(self):
        connection = SimpleNamespace(
            process_path="/usr/lib/systemd/systemd-resolved",
            dst_host="vpn-dns",
            dst_ip="10.2.0.1",
            dst_port=53,
            protocol="udp",
        )
        policy = {"default_action": "allow", "default_duration": "once",
                  "interactive_prompts": False,
                  "dns_policy": {"enforce": True, "ports": [53, 853]},
                  "threat_intel": {"enabled": False}, "rules": []}
        with patch("greyward_security_context.control_plane._active_vpn_dns_addresses", return_value=set()), \
             patch("greyward_security_context.control_plane._active_private_dns_addresses", return_value=set()), \
             patch("greyward_security_context.control_plane._active_network_default_dns_addresses", return_value=set()), \
             patch("greyward_security_context.control_plane.load_policy", return_value=policy):
            action, _duration, selected = select_policy_rule(connection)
        self.assertEqual(action, "deny")
        self.assertEqual(selected["name"], "GREYWARD deny direct DNS outside managed resolver")

        with patch("greyward_security_context.control_plane._active_vpn_dns_addresses", return_value={"10.2.0.1"}), \
             patch("greyward_security_context.control_plane._active_private_dns_addresses", return_value=set()), \
             patch("greyward_security_context.control_plane._active_network_default_dns_addresses", return_value=set()), \
             patch("greyward_security_context.control_plane.load_policy", return_value=policy):
            action, _duration, selected = select_policy_rule(connection)
            connection.process_path = "/tmp/systemd-resolved"
            self.assertEqual(select_policy_rule(connection)[0], "deny")
        self.assertEqual(action, "allow")
        self.assertEqual(selected["name"], "GREYWARD active VPN resolver upstream")

    def test_vpn_dns_exception_does_not_allow_unrelated_dns_server(self):
        connection = SimpleNamespace(
            process_path="/usr/lib/systemd/systemd-resolved",
            dst_host="unrelated-dns",
            dst_ip="1.1.1.1",
            dst_port=53,
            protocol="udp",
        )
        with patch("greyward_security_context.control_plane._active_vpn_dns_addresses", return_value={"10.2.0.1"}):
            action, _duration, selected = select_policy_rule(connection)
        self.assertEqual(action, "deny")
        self.assertEqual(selected["name"], "GREYWARD deny direct DNS outside managed resolver")

    def test_private_dns_exception_is_scoped_to_resolved_and_live_destination(self):
        with patch("greyward_security_context.control_plane._active_vpn_dns_addresses", return_value=set()), \
             patch("greyward_security_context.control_plane._active_private_dns_addresses", return_value={"192.168.1.1"}):
            for process, address, expected in (("/usr/lib/systemd/systemd-resolved", "192.168.1.1", "allow"),
                                               ("/usr/lib/systemd/systemd-resolved", "1.1.1.1", "deny"),
                                               ("/usr/bin/example-app", "192.168.1.1", "deny")):
                connection = SimpleNamespace(process_path=process, dst_host="local-dns", dst_ip=address, dst_port=53, protocol="udp")
                self.assertEqual(select_policy_rule(connection)[0], expected)

    def test_vpn_dns_transition_with_unreadable_checkpoint_returns_valid_decisions(self):
        from greyward_security_context import control_plane, secure_dns_reconciler as dns
        request = SimpleNamespace(process_path="/usr/lib/systemd/systemd-resolved", user_id=193,
                                  dst_host="", dst_ip="10.2.0.1", dst_port=53, src_port=41122, protocol="udp")
        policy = {"default_action": "allow", "default_duration": "once", "rules": [],
                  "dns_policy": {"enforce": True}, "threat_intel": {"enabled": False}}
        store = Mock()
        plane = control_plane.ControlPlane(store)
        with (patch.object(control_plane, "load_policy", return_value=policy),
              patch.object(control_plane, "_active_private_dns_addresses", return_value=set()),
              patch.object(control_plane, "_active_vpn_dns_addresses",
                           side_effect=[{request.dst_ip}, set(), {request.dst_ip}]),
              patch.object(dns, "_policy", return_value=None),
              patch.object(dns, "_active_devices") as devices):
            for expected in ("allow", "deny", "allow"):
                rule = plane.AskRule(request, None)
                self.assertEqual((rule.enabled, rule.action, rule.duration), (True, expected, "once"))
            devices.assert_not_called()
            store.blocked.assert_called_once()
            store.network.write.assert_not_called()
            self.assertEqual(store.network.request_activity_write.call_count, 2)

    def test_network_default_exception_requires_explicit_intent_and_live_servers(self):
        from greyward_security_context import control_plane, secure_dns_reconciler as dns
        with patch.object(dns, '_policy', return_value={'desired_policy': 'Automatic'}), patch.object(dns, '_active_devices') as devices:
            self.assertEqual(control_plane._active_network_default_dns_addresses(), set())
            devices.assert_not_called()
        with patch.object(dns, '_policy', return_value={'desired_policy': 'Privacy'}):
            self.assertEqual(control_plane._active_network_default_dns_addresses(), set())
        with patch.object(dns, '_policy', return_value={'desired_policy': 'NetworkDefault'}), \
             patch.object(dns.dbus, 'SystemBus', return_value=Mock()), \
             patch.object(dns, '_active_devices', return_value=[{'ifindex': 2}]), \
             patch.object(dns, '_link', return_value={'DNSEx': [(2, [192, 168, 1, 1], 0, '')]}):
            self.assertEqual(control_plane._active_network_default_dns_addresses(), {'192.168.1.1'})

    def test_network_default_admission_never_authorizes_app_or_unrelated_server(self):
        with patch('greyward_security_context.control_plane._active_vpn_dns_addresses', return_value=set()), \
             patch('greyward_security_context.control_plane._active_private_dns_addresses', return_value=set()), \
             patch('greyward_security_context.control_plane._active_network_default_dns_addresses', return_value={'192.168.1.1'}):
            for process, address, expected in (('/usr/lib/systemd/systemd-resolved', '192.168.1.1', 'allow'),
                                               ('/usr/lib/systemd/systemd-resolved', '1.1.1.1', 'deny'),
                                               ('/usr/bin/example-app', '192.168.1.1', 'deny')):
                connection = SimpleNamespace(process_path=process, dst_host='network-dns', dst_ip=address, dst_port=53, protocol='udp')
                self.assertEqual(select_policy_rule(connection)[0], expected)

    def test_vpn_dns_from_single_live_snapshot_without_stale_grants(self):
        import dbus
        import ipaddress
        ns = "org.freedesktop.NetworkManager."
        def snapshot(kind, state):
            return {
                "/device": {ns + "Device": {"State": state, "DeviceType": kind,
                                             "Ip4Config": "/four", "Ip6Config": "/six"}},
                "/four": {ns + "IP4Config": {"NameserverData": [
                    {"address": "10.2.0.1"}, {}, {"address": "bad"}]}},
                "/six": {ns + "IP6Config": {"Nameservers": [
                    list(ipaddress.ip_address("2a07:b944::2:1").packed), [1, 2]]}},
                "/other": {ns + "IP4Config": {"NameserverData": [{"address": "192.168.1.1"}]}},
            }
        with patch.object(dbus, "SystemBus") as bus:
            read = bus.return_value.get_object.return_value.GetManagedObjects
            read.side_effect = [snapshot(29, 100), snapshot(16, 100), snapshot(29, 110),
                                snapshot(1, 100), {}, dbus.DBusException("unavailable")]
            for index in range(6):
                expected = {"10.2.0.1", "2a07:b944::2:1"} if index < 2 else set()
                self.assertEqual(_active_vpn_dns_addresses(), expected)
            self.assertEqual(read.call_count, 6)

    def test_status_bursts_coalesce_and_retry_without_losing_trailing_update(self):
        from greyward_security_context import control_plane as plane
        network = NetworkState()
        for _ in range(50):
            network.request_activity_write()
        def publish():
            self.assertFalse(network._pending_activity.is_set())
            if writer.call_count == 1:
                raise OSError("transient projection failure")
            if writer.call_count == 2:
                network.request_activity_write()
        with (patch.object(network, "write", side_effect=publish) as writer,
              patch.object(plane.time, "sleep"),
              patch.object(network._pending_activity, "wait",
                           side_effect=[True, True, True, False, StopIteration]),
              self.assertLogs(level="ERROR"), self.assertRaises(StopIteration)):
            network.follow_policy()
        self.assertEqual(writer.call_count, 3)
        self.assertFalse(network._pending_activity.is_set())

    def test_ping_normalizes_application_destination_and_decision(self):
        policy_dir = tempfile.TemporaryDirectory()
        self.addCleanup(policy_dir.cleanup)
        policy = Path(policy_dir.name)/"policy.json"
        policy.write_text('{"rules":[]}')
        self.enterContext(patch("greyward_security_context.control_plane.POLICY_PATH", policy))
        connection = SimpleNamespace(
            process_path="/usr/bin/curl",
            dst_host="example.test",
            dst_ip="192.0.2.10",
            dst_port=443,
            protocol="tcp",
        )
        event = SimpleNamespace(
            connection=connection,
            rule=SimpleNamespace(action="allow", name="curl-allow"),
            time="2026-08-24T12:00:00Z",
        )
        stats = SimpleNamespace(
            daemon_version="1.8.0",
            connections=1,
            accepted=1,
            dropped=0,
            rule_hits=1,
            rule_misses=0,
            rules=1,
            events=[event],
        )
        state = NetworkState()
        state.pinged(stats)
        snapshot = state.snapshot()
        self.assertEqual(snapshot["opensnitch"]["state"], "OPERATING")
        self.assertEqual(snapshot["activity"][0]["decision"], "ALLOWED")
        self.assertEqual(snapshot["activity"][0]["application"], "curl")
        self.assertEqual(snapshot["activity"][0]["destination"]["host"], "example.test")

    def test_missing_policy_is_unavailable_even_with_heartbeat(self):
        state = NetworkState()
        state.connected = True
        state.last_seen = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as tmp, patch(
                "greyward_security_context.control_plane.POLICY_PATH", Path(tmp)/"absent"):
            snap = state.snapshot()
            self.assertTrue(snap["policy_error"])
            self.assertFalse(snap["opensnitch"]["health"]["healthy"])

    def test_idle_link_is_operating_without_activity(self):
        policy_dir = tempfile.TemporaryDirectory()
        self.addCleanup(policy_dir.cleanup)
        policy = Path(policy_dir.name)/"policy.json"
        policy.write_text('{"rules":[]}')
        self.enterContext(patch("greyward_security_context.control_plane.POLICY_PATH", policy))
        state = NetworkState()
        state.connected = True
        state.last_seen = datetime.now(timezone.utc)
        snapshot = state.snapshot()
        self.assertEqual(snapshot["opensnitch"]["state"], "OPERATING")
        self.assertEqual(snapshot["opensnitch"]["health"]["state"], "IDLE")
        self.assertEqual(snapshot["opensnitch"]["health"]["event_stream"], "EMPTY")

    def test_stream_liveness_does_not_invent_events_or_survive_loss(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / 'policy.json'
            policy.write_text('{"rules":[]}')
            self.enterContext(patch("greyward_security_context.control_plane.POLICY_PATH", policy))
            state = NetworkState()
            first, second = object(), object()
            state.connected = True
            state.last_seen = datetime.now(timezone.utc) - timedelta(minutes=5)
            self.assertTrue(state.stream_sample(first, opening=True))
            self.assertEqual(state.snapshot()["opensnitch"]["health"]["state"], "IDLE")
            state._stream_seen = state.last_seen
            self.assertEqual(state.snapshot()["opensnitch"]["state"], "DEGRADED")
            state.stream_sample(second, opening=True)
            self.assertFalse(state.stream_closed(first))
            self.assertFalse(state.stream_sample(first))
            self.assertEqual(state.snapshot()["opensnitch"]["state"], "OPERATING")
            self.assertTrue(state.stream_closed(second))
            self.assertFalse(state.stream_sample(second))
            self.assertEqual(state.snapshot()["opensnitch"]["state"], "UNAVAILABLE")
            self.assertFalse(state.activity)

    def test_stale_heartbeat_is_degraded_not_secure(self):
        policy_dir = tempfile.TemporaryDirectory()
        self.addCleanup(policy_dir.cleanup)
        policy = Path(policy_dir.name)/"policy.json"
        policy.write_text('{"rules":[]}')
        self.enterContext(patch("greyward_security_context.control_plane.POLICY_PATH", policy))
        state = NetworkState()
        state.connected = True
        state.last_seen = datetime.now(timezone.utc) - timedelta(minutes=5)
        snapshot = state.snapshot()
        self.assertEqual(snapshot["opensnitch"]["state"], "DEGRADED")
        self.assertTrue(snapshot["opensnitch"]["capabilities"]["installed"])
        self.assertFalse(snapshot["opensnitch"]["capabilities"]["activity"])
        self.assertFalse(snapshot["opensnitch"]["health"]["healthy"])

    def read_projection(self, data, *, connected=True, policy="LOADED"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "network-protection.json"
            if isinstance(data, Exception):
                path = Mock(read_text=Mock(side_effect=data))
            else:
                path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
            with patch.object(user_bus, "NETWORK_STATE_PATH", path), \
                 patch.object(user_bus, "_network_service_health", return_value=(True, True, connected)), \
                 patch.object(user_bus.dbus, "SystemBus") as bus:
                lease = self.projection()
                bus.return_value.call_blocking.return_value = json.dumps({
                    "ok": True, "state": policy, "recovery_degraded": False,
                    "generated_at": lease["generated_at"], "fresh_until": lease["fresh_until"]})
                return user_bus.network_summary()

    def projection(self, age=0, **changes):
        issued = user_bus.now() - timedelta(seconds=age)
        snapshot = {
            "schema": user_bus.NETWORK_SCHEMA,
            "generated_at": user_bus.stamp(issued),
            "fresh_until": user_bus.stamp(issued + timedelta(seconds=30)),
            "opensnitch": {"state": "OPERATING", "last_seen": user_bus.stamp(issued)},
        }
        snapshot.update(changes)
        return snapshot

    def test_expired_evidence_is_never_revived_by_a_live_socket(self):
        for age in (31, 60, 300):
            for connected in (False, True):
                with self.subTest(age=age, connected=connected):
                    sample = self.projection(age)
                    before = sample["fresh_until"]
                    snapshot = self.read_projection(sample, connected=connected, policy="STALE")
                    op = snapshot["opensnitch"]
                    self.assertEqual(op["state"], "DEGRADED" if connected or age < 120 else "UNAVAILABLE")
                    self.assertEqual(snapshot["fresh_until"], before)
                    self.assertFalse(op["health"]["healthy"])
                    self.assertEqual(op["health"]["freshness"], "STALE")
                    self.assertEqual(op["capabilities"]["rule_mutation"], "UNAVAILABLE")
        self.assertEqual(self.read_projection(self.projection())["opensnitch"]["state"], "OPERATING")

    def test_disconnected_or_unverified_engine_cannot_be_promoted(self):
        for sample in (self.projection(policy_error="recovery"),
                       self.projection(opensnitch={"state":"DEGRADED"}),
                       self.projection(opensnitch={"state":"UNAVAILABLE"}),
                       self.projection(opensnitch={"state":"OPERATING","last_seen":"invalid"}),
                       self.projection(opensnitch={"state":"OPERATING","last_seen":user_bus.stamp(user_bus.now()-timedelta(minutes=5))}),
                       self.projection(age=-120), self.projection(fresh_until=user_bus.stamp(user_bus.now())),
                       self.projection(fresh_until="2099-01-01T00:00:00Z"),
                       self.projection(generated_at="2026-10-10T01:02:03")):
            with self.subTest(sample=sample):
                op = self.read_projection(sample)["opensnitch"]
                self.assertNotEqual(op["state"], "OPERATING")
                self.assertFalse(op["health"]["healthy"])
                self.assertFalse(op["capabilities"]["rules"])
        for policy in ("STALE", "DEGRADED"):
            self.assertEqual(self.read_projection(self.projection(), policy=policy)["opensnitch"]["state"], "DEGRADED")

    def test_stale_status_disables_decisions_and_retains_historical_blocks(self):
        import os, time
        threat = {"state":"READY", "enabled":True, "exceptions":[{"id":"stale"}],
                  "recent_blocked_connections":[{"event_id":"past"}]}
        row = {"uid":os.getuid(), "stamp":time.monotonic(), "ref":"request"}
        for age in (0, 100, 0):
            snapshot = self.read_projection(self.projection(age, threat_intel=threat, port_requests=[row]))
            self.assertEqual(snapshot["threat_intel"]["state"], "ERROR" if age else "READY")
            self.assertEqual(snapshot["port_requests"], [] if age else [row])
            self.assertEqual(snapshot["threat_intel"]["recent_blocked_connections"], [{"event_id":"past"}])
            self.assertEqual(snapshot["threat_intel"]["exceptions"], [] if age else [{"id":"stale"}])

    def test_quiet_link_and_newest_decision_in_busy_window(self):
        events = [{"occurred_at": user_bus.stamp(user_bus.now()-timedelta(minutes=4))}] * 300
        idle = self.read_projection(self.projection(activity=events))["opensnitch"]
        self.assertEqual(idle["state"], "OPERATING")
        self.assertEqual(idle["health"]["state"], "IDLE")
        events.insert(0, {"occurred_at":user_bus.stamp(user_bus.now())})
        live = self.read_projection(self.projection(activity=events))["opensnitch"]
        self.assertEqual(live["health"]["state"], "ACTIVE")
        self.assertEqual(live["health"]["event_stream"], "OBSERVED")

    def test_invalid_network_snapshot_and_restricted_account_are_distinct(self):
        for sample in (b"\xff", b"{", b"[]", self.projection(opensnitch={"health":[]}),
                       self.projection(activity=[{"destination":1}]), self.projection(port_requests=None),
                       self.projection(rules=False), self.projection(activity_next_sequence="bad"),
                       FileNotFoundError()):
            with self.subTest(sample=sample):
                result = self.read_projection(sample)
                self.assertEqual(result["opensnitch"]["state"], "UNAVAILABLE")
                self.assertFalse(result["opensnitch"]["capabilities"]["activity"])
        restricted = self.read_projection(PermissionError())
        self.assertEqual(restricted["opensnitch"]["state"], "OPERATING")
        self.assertEqual(restricted["activity"], [])
        self.assertEqual(restricted["fresh_until"], restricted["policy"]["fresh_until"])
        self.assertGreater(restricted["fresh_until"], user_bus.stamp(user_bus.now()))
        self.assertFalse(restricted["opensnitch"]["capabilities"]["activity"])
        with patch.object(user_bus, "network_summary", return_value=restricted):
            self.assertEqual(user_bus.network_activity()["state"], "UNAVAILABLE")
        self.assertEqual(self.read_projection(PermissionError(), policy="STALE")["opensnitch"]["state"], "UNAVAILABLE")

    def test_usb_poll_cannot_renew_expired_network_summary(self):
        context = Mock(events=[])
        context.devices.return_value = ([], None)
        with patch.object(user_bus, "STATE_PATH") as path:
            for age in (10, 121):
                issued = user_bus.now() - timedelta(seconds=age)
                expiry = user_bus.stamp(issued+timedelta(seconds=120))
                path.read_text.return_value = json.dumps({
                    "schema":user_bus.SCHEMA, "state":"SECURE","generated_at":user_bus.stamp(issued),
                    "fresh_until":expiry, "review_count":0, "recent_events":[], "live_states":[]})
                result = user_bus.UsbContext.summary(context)
                if age == 10:
                    self.assertEqual(result["fresh_until"], expiry)
                else:
                    self.assertEqual(result["state"], "UNAVAILABLE")
                    self.assertLessEqual(result["fresh_until"], user_bus.stamp(user_bus.now()))
            path.read_text.return_value = '{"live_states":null}'
            self.assertEqual(user_bus.UsbContext.summary(context)["state"], "UNAVAILABLE")

    def test_policy_projection_is_bounded_and_separate_from_upstream_rules(self):
        state = NetworkState()
        state.connected = True
        state.last_seen = datetime.now(timezone.utc)
        state.rules = [{
            "id": "rule-upstream",
            "name": "upstream",
            "source": "OPENSNITCH",
            "action": "ALLOW",
            "duration": "ALWAYS",
            "enabled": True,
            "scope": {"application": "/usr/bin/curl", "destination": None},
            "mutable": False,
        }]
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "opensnitch-policy.json"
            policy.write_text(json.dumps({"default_action": "allow", "default_duration": "once", "rules": [{"path": "/usr/bin/python3", "action": "deny", "duration": "always"}]}), encoding="utf-8")
            with patch("greyward_security_context.control_plane.POLICY_PATH", policy):
                rules = state.snapshot()["rules"]
        self.assertTrue(any(item["source"] == "GREYWARD" and item["mutable"] for item in rules))
        self.assertTrue(any(item["source"] == "OPENSNITCH" and not item["mutable"] for item in rules))

    def test_activity_response_returns_initial_batch_and_incremental_delta(self):
        state = NetworkState()
        for index in range(2):
            state._record(SimpleNamespace(
                process_path="/usr/bin/curl",
                dst_host=f"example-{index}.test",
                dst_ip="192.0.2.10",
                dst_port=443,
                protocol="tcp",
            ), "allow")
        initial = state.activity_response(0, 256)
        self.assertTrue(initial["reset"])
        self.assertEqual(len(initial["events"]), 2)
        cursor = initial["next_sequence"]
        state._record(SimpleNamespace(
            process_path="/usr/bin/python3",
            dst_host="updates.example.test",
            dst_ip="192.0.2.11",
            dst_port=443,
            protocol="tcp",
        ), "deny")
        delta = state.activity_response(cursor, 256)
        self.assertFalse(delta["reset"])
        self.assertEqual(len(delta["events"]), 1)
        self.assertEqual(delta["events"][0]["decision"], "BLOCKED")
        self.assertEqual(delta["summary"]["blocked"], 1)

    def test_parallel_flow_updates_preserve_cursor_and_indexes(self):
        from concurrent.futures import ThreadPoolExecutor
        from greyward_security_context import control_plane as plane
        state = NetworkState()
        def add(i):
            state._record(SimpleNamespace(process_path="/usr/bin/test", process_id=0,
                          dst_host="unit.test", dst_ip="192.0.2.10", dst_port=i,
                          protocol="tcp"), "deny")
        with patch.object(plane, "record_event"), patch.object(plane, "MAX_NETWORK_ACTIVITY", 64):
            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(add, range(1, 101)))
        self.assertEqual(len(state.activity), 64)
        self.assertEqual(set(state._events), set(state.activity_retained_at))
        self.assertEqual(set(state._events), set().union(*state._flows.values()))
        page = state.activity_response(36, 10)
        self.assertTrue(page["has_more"])
        self.assertEqual(page["next_sequence"], 46)
        self.assertEqual([e["sequence"] for e in page["events"]], list(range(46,36,-1)))
        self.assertTrue(state.activity_response(101, 10)["gap"])

    def test_activity_retention_is_bounded(self):
        state = NetworkState()
        for index in range(4100):
            state._record(SimpleNamespace(
                process_path="/usr/bin/curl",
                dst_host=f"example-{index}.test",
                dst_ip="192.0.2.10",
                dst_port=443,
                protocol="tcp",
            ), "allow")
        snapshot = state.snapshot()
        self.assertEqual(len(snapshot["activity"]), 4096)
        self.assertEqual(snapshot["activity_summary"]["total"], 4096)
        self.assertEqual(len(snapshot["activity_summary"]["buckets"]), 30)

    def test_secure_dns_no_reply_or_invalid_schema_never_reuses_cache(self):
        for result in (None, {"effective_policy":"SecureProvider", "encryption":"Enabled"}):
            with patch.object(user_bus, "_secure_dns_call", return_value=result):
                snapshot = user_bus.secure_dns_state()
            self.assertEqual(snapshot["effective_policy"], "Unavailable")
            self.assertEqual(snapshot["runtime_mutation"], "DISABLED_READ_ONLY")
            self.assertEqual(snapshot["degradation_reason"], "ServiceUnavailable")

    def test_security_context_native_dbus_proxies_are_typed_and_bounded(self):
        source = (Path(__file__).parents[1] / "greyward_security_context" / "user_bus.py").read_text(encoding="utf-8")
        self.assertNotIn('["gdbus", "call", "--system"', source)
        self.assertIn("DBUS_CALL_TIMEOUT=8", source)
        self.assertIn("timeout=DBUS_CALL_TIMEOUT", source)
        self.assertIn("timeout=FILE_SECURITY_DBUS_TIMEOUT", source)

    def test_unavailable_network_keeps_installed_capability_separate_from_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "missing-network.json"
            with patch.object(user_bus, "NETWORK_STATE_PATH", state_path), patch.object(user_bus, "_service_active", return_value=False), patch.object(user_bus, "_NETWORK_HEALTH_CACHE", None), patch.object(user_bus.shutil, "which", return_value="/usr/bin/opensnitchd"):
                snapshot = user_bus.network_summary()
        self.assertEqual(snapshot["opensnitch"]["state"], "UNAVAILABLE")
        self.assertTrue(snapshot["opensnitch"]["capabilities"]["installed"])
        self.assertFalse(snapshot["opensnitch"]["capabilities"]["activity"])


if __name__ == "__main__":
    unittest.main()
