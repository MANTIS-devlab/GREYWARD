import json
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))

try:
    from greyward_security_context.secure_dns_reconciler import PROVIDERS, _managed
except ModuleNotFoundError as error:
    if str(error.name or "").startswith(("dbus", "gi")):
        PROVIDERS = None
        _managed = None
    else:
        raise


@unittest.skipIf(_managed is None, "resolve1 runtime dependencies are unavailable on this host")
class SecureDnsOwnershipTests(unittest.TestCase):
    def test_status_reads_cache_and_coalesces_only_provider_triggers(self):
        from greyward_security_context import secure_dns_reconciler as dns
        bus = Mock()
        with patch.object(dns.dbus.service.Object, '__init__', return_value=None), \
             patch.object(dns.GLib, 'timeout_add', return_value=1) as schedule, \
             patch.object(dns.GLib, 'timeout_add_seconds'), \
             patch.object(dns, '_state') as reconcile, patch.object(dns, '_write') as write, \
             patch.object(dns.time, 'monotonic', return_value=20) as clock:
            service = dns.SecureDnsService(bus)
            for _ in range(10):
                self.assertEqual(json.loads(service.GetState())['degradation_reason'], 'ReconciliationPending')
            schedule.assert_called_once()
            reconcile.assert_not_called()
            write.assert_not_called()
            for call in bus.add_signal_receiver.call_args_list:
                self.assertIn(call.kwargs['bus_name'], ('org.freedesktop.NetworkManager', 'org.freedesktop.DBus'))
                if call.kwargs['signal_name'] == 'PropertiesChanged':
                    self.assertIn('arg0', call.kwargs)
            service._refresh_source = None
            service._refresh_running = True
            for _ in range(20):
                service._schedule_refresh()
            schedule.assert_called_once()
            service._finish_refresh(service._policy_generation, {'effective_policy': 'SecureProvider'})
            self.assertEqual(schedule.call_count, 2)
            self.assertEqual(json.loads(service.GetState())['effective_policy'], 'SecureProvider')
            write.assert_not_called()
            clock.return_value = 115
            self.assertEqual(json.loads(service.GetState())['degradation_reason'], 'ObservationStale')
            write.assert_not_called()
            reconcile.assert_not_called()

    def test_unreadable_policy_never_mutates_or_claims_automatic_and_recovers(self):
        from greyward_security_context import secure_dns_reconciler as dns
        with (tempfile.TemporaryDirectory() as root,
              patch.object(dns, "POLICY_PATH", Path(root)/"policy.json"),
              patch.object(dns, "CHECKPOINT", Path(root)/"checkpoint.json"),
              patch.object(dns.dbus.service.Object, "__init__", return_value=None),
              patch.object(dns.GLib, "timeout_add", return_value=1),
              patch.object(dns.GLib, "timeout_add_seconds"),
              patch.object(dns, "_mutation_enabled", return_value=True),
              patch.object(dns.threading, "Thread") as worker):
            self.assertEqual(dns._policy()["desired_policy"], "Automatic")
            for raw in (b"{", b"[]", b'{"desired_policy":"Privacy","provider":[]}', b"x"*16385):
                dns.POLICY_PATH.write_bytes(raw)
                service = dns.SecureDnsService(Mock())
                service._scheduled_refresh()
                self.assertEqual(json.loads(service.GetState())["degradation_reason"], "PolicyUnreadable")
                self.assertFalse(json.loads(service._change_policy("desired_policy", "NetworkDefault"))["ok"])
                self.assertEqual(dns.POLICY_PATH.read_bytes(), raw)
            worker.assert_not_called()
            dns._write(dns.POLICY_PATH, {"desired_policy":"Privacy", "provider":"controld"}, 0o640)
            service._scheduled_refresh()
            worker.assert_called_once()
            self.assertEqual(json.loads(service.GetState())["desired_policy"], "Privacy")
            with patch.object(dns, "_write", side_effect=OSError("disk full")):
                self.assertFalse(json.loads(service._change_policy("desired_policy", "NetworkDefault"))["ok"])
                self.assertEqual(dns._policy()["desired_policy"], "Privacy")

    def test_checkpoint_survives_mirror_rollback_corruption_and_loss(self):
        from greyward_security_context import secure_dns_reconciler as dns
        with (tempfile.TemporaryDirectory() as root,
              patch.object(dns, "POLICY_PATH", Path(root)/"policy.json"),
              patch.object(dns, "CHECKPOINT", Path(root)/"checkpoint.json"),
              patch.object(dns, "_mutation_enabled", return_value=True)):
            dns._write(dns.POLICY_PATH, {"desired_policy":"Privacy", "provider":"controld"})
            self.assertEqual(dns._reconcile_copy(dns._policy()), "REPAIRED")
            authority = dns.CHECKPOINT.read_bytes()
            # Simulate root rollback to an older, less restrictive preference.
            dns._write(dns.POLICY_PATH, {"desired_policy":"NetworkDefault"})
            self.assertEqual(dns._policy()["desired_policy"], "Privacy")
            with patch.object(dns, "_write", side_effect=OSError("read-only")):
                self.assertEqual(dns._reconcile_copy(dns._policy()), "DEGRADED")
            self.assertEqual(dns.CHECKPOINT.read_bytes(), authority)
            self.assertEqual(dns._reconcile_copy(dns._policy()), "REPAIRED")
            self.assertEqual(dns._reconcile_copy(dns._policy()), "CURRENT")
            dns.CHECKPOINT.write_bytes(b"{")
            self.assertIsNone(dns._policy())
            dns.CHECKPOINT.unlink()
            self.assertIsNone(dns._policy())

    def state_fixture(self, domains, devices=None, probe_error=None, repeated=False):
        from greyward_security_context import secure_dns_reconciler as dns
        props = {'DNSEx': [(2, [172, 26, 144, 1], 0, '')],
                 'CurrentDNSServerEx': (2, [172, 26, 144, 1], 0, ''),
                 'DNSOverTLS': 'no', 'DNSSEC': 'no', 'Domains': domains, 'DefaultRoute': True}
        manager = Mock()
        def apply_dns(ifindex, entries, **kwargs):
            props['DNSEx'] = entries
            props['CurrentDNSServerEx'] = entries[0]
        manager.SetLinkDNSEx.side_effect = apply_dns
        manager.SetLinkDNSOverTLS.side_effect = lambda i, value, **kw: props.update(DNSOverTLS=value)
        manager.SetLinkDNSSEC.side_effect = lambda i, value, **kw: props.update(DNSSEC=value)
        manager.SetLinkDomains.side_effect = lambda i, value, **kw: props.update(Domains=value)
        device = {'interface': 'eth0', 'ifindex': 2, 'vpn': False}
        with tempfile.TemporaryDirectory() as temporary, \
             patch.object(dns, 'SNAPSHOT_PATH', Path(temporary) / 'snapshot.json'), \
             patch.object(dns.dbus, 'SystemBus', return_value=Mock()), \
             patch.object(dns.dbus, 'Interface', return_value=manager), \
             patch.object(dns, '_policy', return_value={'desired_policy': 'Automatic', 'provider': 'quad9', 'provider_order': list(PROVIDERS)}), \
             patch.object(dns, '_active_devices', return_value=devices or [device]), \
             patch.object(dns, '_mutation_enabled', return_value=True), \
             patch('greyward_security_context.secure_dns_split.restore'), \
             patch.object(dns, '_link', side_effect=lambda *args: props), \
             patch.object(dns, '_props', return_value={'DNSEx': [(4, *props['DNSEx'][0])],
                                                       'Domains': [(4, *row) for row in domains]}), \
             patch.object(dns, '_read', return_value={}), \
             patch.object(dns, '_write') as write, \
             patch.object(dns, '_probe', return_value=(True, True, probe_error)), \
             patch.object(dns, '_restore_link', return_value=True):
            if repeated:
                with patch.object(dns, '_probe', side_effect=[
                    (False, False, 'unreachable'), (True, True, None),
                    (True, True, None), (True, True, None),
                    (False, False, 'unreachable'), (True, True, None)
                ]) as probe:
                    value = dns._state()
                    self.assertEqual(value['provider'], list(PROVIDERS)[1])
                    manager.reset_mock()
                    for _ in range(2):
                        value = dns._state(previous=value)
                        self.assertEqual(value['provider'], list(PROVIDERS)[1])
                    manager.SetLinkDNSEx.assert_not_called()
                    self.assertEqual(probe.call_count, 4)
                    value = dns._state(previous=value)
                    manager.SetLinkDNSEx.assert_called_once()
                    self.assertEqual(probe.call_count, 6)
            else:
                value = dns._state()
        return value, props, manager, write

    def test_fallback_is_revalidated_without_rewriting_a_healthy_link(self):
        value, props, _, _ = self.state_fixture([], repeated=True)
        self.assertEqual(value['provider'], 'quad9')
        self.assertEqual(value['effective_policy'], 'SecureProvider')
        from greyward_security_context import secure_dns_reconciler as dns
        family, address, _, name = props['CurrentDNSServerEx']
        for ip, port, sni in (([1, 1, 1, 1], 853, name), (address, 53, name), (address, 853, 'other')):
            props['CurrentDNSServerEx'] = (family, ip, port, sni)
            self.assertFalse(dns._matches_provider(props, PROVIDERS['quad9']))

    def test_public_link_reconciles_to_verified_provider(self):
        value, props, manager, write = self.state_fixture([])
        self.assertEqual(value['effective_policy'], 'SecureProvider')
        self.assertEqual(value['effective_transport'], 'DoT')
        self.assertIsNone(value['degradation_reason'])
        self.assertEqual(value['resolver']['name'], 'dns.quad9.net')
        self.assertEqual(list(props['Domains']), [])
        self.assertEqual(write.call_args.args[1]['domains'], [])
        manager.SetLinkDomains.assert_not_called()

    def test_private_routes_multiple_links_and_vpn_are_not_overridden(self):
        for domains in ([('.', False)], [('.', True)]):
            value, props, manager, write = self.state_fixture(domains)
            self.assertEqual(value['degradation_reason'], 'SplitDnsAmbiguous')
            manager.SetLinkDNSEx.assert_not_called()
            write.assert_not_called()
        for devices, expected in (([{'interface': 'eth0', 'ifindex': 2, 'vpn': False}, {'interface': 'eth1', 'ifindex': 3, 'vpn': False}], 'Unavailable'),
                                  ([{'interface': 'tun0', 'ifindex': 4, 'vpn': True}], 'VPNOwned')):
            value, props, manager, write = self.state_fixture([('mshome.net', False)], devices)
            self.assertEqual(value['effective_policy'], expected)
            manager.SetLinkDNSEx.assert_not_called()

    def test_ordinary_local_domains_use_separate_public_scope(self):
        for domain in ('mshome.net', 'home.arpa', 'corp.example'):
            for route_only in (False, True):
                with patch('greyward_security_context.secure_dns_split.reconcile', return_value={'effective_policy': 'SecureProvider'}) as reconcile:
                    value, props, manager, write = self.state_fixture([(domain, route_only)])
                self.assertEqual(value['effective_policy'], 'SecureProvider')
                reconcile.assert_called_once()
                self.assertEqual(props['Domains'], [(domain, route_only)])
                manager.SetLinkDNSEx.assert_not_called()

    def test_probe_requires_authenticated_confidential_network_answer(self):
        from greyward_security_context import secure_dns_reconciler as dns
        manager = Mock()
        props = {'DNSOverTLS': 'yes', 'DNSSEC': 'yes'}
        with patch.object(dns, '_resolved_link', return_value=('/link/2', props)), patch.object(dns.dbus, 'Interface', return_value=manager):
            for flags in (0, (1 << 9) | (1 << 18), (1 << 23) | (1 << 9), (1 << 23) | (1 << 18)):
                manager.ResolveHostname.return_value = ([(2, 2, [1, 2, 3, 4])], 'example.com', flags)
                self.assertEqual(dns._probe(Mock(), 2)[2], 'ResolverValidationFailed')
            manager.ResolveHostname.return_value = ([(2, 2, [1, 2, 3, 4])], 'example.com', (1 << 9) | (1 << 18) | (1 << 23))
            self.assertIsNone(dns._probe(Mock(), 2)[2])

    def test_provider_failure_never_claims_secure(self):
        value, props, manager, write = self.state_fixture([], probe_error='TimedOut')
        self.assertEqual(value['effective_policy'], 'Unavailable')
        self.assertEqual(value['degradation_reason'], 'AllProvidersUnavailable')

    def test_default_provider_chain_is_ordered_and_encrypted(self):
        self.assertEqual(tuple(PROVIDERS), ("quad9", "controld", "adguard"))
        self.assertEqual(PROVIDERS["quad9"]["sni"], "dns.quad9.net")
        self.assertEqual(PROVIDERS["controld"]["sni"], "p2.freedns.controld.com")
        self.assertEqual(PROVIDERS["adguard"]["sni"], "dns.adguard-dns.com")
        self.assertTrue(all(len(PROVIDERS[key]["addresses"]) >= 2 for key in PROVIDERS))

    def test_competing_dns_routes_are_not_owned_by_the_tunnel(self):
        from greyward_security_context import secure_dns_reconciler as dns
        table = {"DNSEx": [(4,), (0,), (7,)], "Domains": []}
        props = {"DefaultRoute": True}
        with patch.object(dns, "_props", return_value=table):
            self.assertFalse(dns._vpn_route_observed(None, 4, props))
            props["Domains"] = [(".", True)]
            table["Domains"] = [(4, ".", True), (7, ".", True)]
            self.assertFalse(dns._vpn_route_observed(None, 4, props))
            table["Domains"][1] = (7, "lab.test", True)
            self.assertTrue(dns._vpn_route_observed(None, 4, props))
            table["DNSEx"] = []
            self.assertFalse(dns._vpn_route_observed(None, 4, props))

    def test_vpn_scope_requires_resolver_and_public_routing(self):
        from greyward_security_context import secure_dns_reconciler as dns
        tunnel = {"interface":"prtnqa", "ifindex":4, "vpn":True}
        for links in ([tunnel], [tunnel, dict(tunnel, ifindex=5)]):
            with patch.object(dns, "_server", return_value=None if len(links)==1 else {"address":"10.0.0.1"}):
                result, _, manager, _ = self.state_fixture([], devices=links)
            self.assertTrue(result["tunnel_detected"])
            self.assertEqual(result["degradation_reason"], "VpnDnsUnconfirmed")
            self.assertEqual(result["dns_owner_observed"], "UNKNOWN")
            manager.SetLinkDNSEx.assert_not_called()

    def test_vpn_ownership_does_not_claim_unmeasured_guarantees(self):
        value, _, _, _ = self.state_fixture([], devices=[{'interface':'tun0', 'ifindex':4, 'vpn':True}])
        self.assertEqual(value['effective_owner'], 'VPN')
        self.assertEqual(value['effective_transport'], 'VPNTunnel')
        self.assertTrue(value['tunnel_detected'])
        self.assertEqual(value['encryption'], 'Unknown')
        self.assertEqual(value['validation'], 'Unknown')
        for key in ('encryption_verification', 'kill_switch_verification', 'leak_protection_verification'):
            self.assertEqual(value[key], 'UNKNOWN')

    def test_resolve1_zero_port_does_not_hide_greyward_ownership(self):
        provider = PROVIDERS["quad9"]
        props = {
            "DNSEx": [
                (2, [9, 9, 9, 9], 0, "dns.quad9.net"),
                (2, [149, 112, 112, 112], 0, "dns.quad9.net"),
                (10, list(bytes.fromhex("262000fe0000000000000000000000fe")), 0, "dns.quad9.net"),
                (10, list(bytes.fromhex("262000fe000000000000000000000009")), 0, "dns.quad9.net"),
            ],
            "DNSOverTLS": "yes",
            "DNSSEC": "yes",
        }
        self.assertTrue(_managed(props, provider))

    def test_plain_or_mismatched_link_is_not_owned(self):
        provider = PROVIDERS["quad9"]
        props = {"DNSEx": [(2, [1, 1, 1, 1], 0, "")], "DNSOverTLS": "no", "DNSSEC": "no"}
        self.assertFalse(_managed(props, provider))


if __name__ == "__main__":
    unittest.main()
