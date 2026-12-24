import datetime as dt
import unittest
from greyward_security_context.shell_experience import build_experience


class ShellExperienceTests(unittest.TestCase):
    def test_island_has_typed_evidence_and_no_guessed_progress(self):
        for progress in (0, 64.5, 100, -1, 200, True, float('nan'), '20%'):
            view = self.render(shell={'vpn': {'state':'ACTIVE'}, 'update': {'active':True, 'progress':progress}},
                               files={'active_scan':{'files_inspected':123}},
                               capsule={'signals':[dict(category='SCREEN_SHARE', state='ACTIVE', signal_id='screen:1')]})
            rows = {r['kind']:r for r in view['activity']}
            self.assertEqual(rows['screen']['route'], 'privacy')
            self.assertEqual(rows['vpn']['route'], 'network')
            self.assertIn('123', rows['scan']['detail'])
            self.assertEqual(rows['update']['progress'], progress if progress in (0,64.5,100) else None)
        self.assertNotIn('vpn',{r['kind'] for r in self.render()['activity']})

    def test_dns_idle_is_quiet_only_for_a_current_no_link_observation(self):
        from greyward_security_context.privacy_capsule import dns_signal
        idle = dict(schema='greyward.secure-dns/v1', desired_policy='Automatic', continuity='CURRENT',
                    effective_policy='Disconnected', effective_owner='None', link=None, resolver=None,
                    vpn_links=[], degradation_reason='NoActiveLink')
        def warning(**overrides):
            signal = dict(category='DEGRADED_PROTECTION', **dns_signal({**idle, **overrides}))
            view = self.render(capsule={'signals': [signal]})
            return any(row['id'] == 'secure-dns' for row in view['items'])
        self.assertFalse(warning())
        self.assertFalse(warning(continuity='REPAIRED', desired_policy='Privacy'))
        for change in (dict(degradation_reason='ObservationStale'), dict(continuity='UNKNOWN'),
                       dict(link='wlan0'), dict(vpn_links=['wg0']), dict(resolver={'port': 53}),
                       dict(effective_policy='Unavailable'), dict(effective_policy='FutureMode'),
                       dict(continuity='DEGRADED'), dict(tunnel_detected=True)):
            with self.subTest(change=change):
                self.assertTrue(warning(**change))
        self.assertEqual(dns_signal({})['state'], 'DEGRADED')
        self.assertTrue(warning(effective_policy='NetworkDefault', effective_owner='Network',
                                link='eth0', degradation_reason='NetworkDnsOnly'))
        self.assertFalse(warning(effective_policy='NetworkDefault', effective_owner='Network',
                                 desired_policy='NetworkDefault', link='eth0', degradation_reason='NetworkDnsOnly'))
        provider = dict(effective_policy='SecureProvider', effective_owner='Greyward', encryption='Enabled',
                        validation='Enabled', link='wlan0', degradation_reason=None)
        self.assertFalse(warning(**provider))
        self.assertTrue(warning(**{**provider, 'validation': 'Unknown'}))
        vpn = dict(effective_policy='VPNOwned', effective_owner='VPN', vpn_links=['wg0'], link='wg0',
                   dns_owner_observed='VPN', degradation_reason=None)
        self.assertFalse(warning(**vpn))
        self.assertTrue(warning(**{**vpn, 'degradation_reason': 'VpnDnsUnconfirmed'}))

    def test_successful_background_scans_stay_silent_but_threats_remain_actionable(self):
        latest = {'operation_id': 'arrival', 'state': 'COMPLETED',
                  'ended_at': dt.datetime.now(dt.timezone.utc).isoformat(),
                  'scope': {'background': True}, 'detection_count': 0}
        value = self.render(files={'state':'AVAILABLE', 'latest_scan': latest})
        self.assertFalse(any(item['id'].startswith('scan-result:') for item in value['items']))
        value = self.render(files={'state':'AVAILABLE', 'latest_scan': latest,
            'detections':[{'detection_id':'fixture','state':'DETECTED','original_path':'/fixture/test'}]})
        self.assertTrue(any(item['id']=='detection:fixture' for item in value['items']))

    def test_vpn_is_secondary_typed_information_and_never_changes_protection(self):
        for state in ("ACTIVE", "OFF", "UNAVAILABLE", "invented"):
            value = self.render(shell={"posture": {"state": "PROTECTED"}, "vpn": {"state": state}})
            vpn = next(row for row in value["details"] if row["label"] == "VPN")
            self.assertEqual(vpn["state"], state if state in {"ACTIVE", "OFF"} else "UNAVAILABLE")
            self.assertEqual(value["label"], "Protected")
            self.assertEqual(value["items"], [])

    def test_trusted_device_clears_only_its_own_approval_notice(self):
        blocked = [self.device(connection_ref='hub'), self.device(connection_ref='camera')]
        previous = self.render(devices=blocked)['items']
        current = [self.device(connection_ref='hub', state='ALLOW', authorized=True, trusted=True), blocked[1]]
        value = self.render(devices=current, previous_items=previous)
        self.assertEqual([i['id'] for i in value['items'] if i['kind'] == 'usb'], ['usb:camera'])
        self.assertTrue(any(i['id'] == 'usb:hub' and i['detail'] == 'Device rule matched' for i in value['activity']))

    def test_sensitive_denial_review_targets_resource_without_allow_action(self):
        reference = 'resource_' + 'a' * 64
        value = self.render(access_blocks=[{'resource_ref': reference, 'count': 2, 'action': 'WRITE',
                                           'process_name': 'python3'}])
        block = next(item for item in value['items'] if item['kind'] == 'application-security')
        self.assertEqual(block['route'], 'protected-data')
        self.assertEqual(block['resource_ref'], reference)
        self.assertIn('python3', block['detail'])
        self.assertIn('write', block['detail'])
        self.assertNotIn('application', block)
        self.assertEqual([action['id'] for action in block['actions']], ['open', 'dismiss'])

    def test_shared_center_checks_and_current_file_status_prevent_duplicate_warnings(self):
        checks = [{"check_id": "network.active-connection", "state": "SECURE"},
                  {"check_id": "devices.usbguard.posture", "state": "PROTECTED", "accepted_deviation": True}]
        value = self.render(shell={"posture": {"state": "PROTECTED"}, "evaluated_checks": checks,
                                   "firewall": {"state": "UNAVAILABLE"}, "malware": {"state": "UNAVAILABLE"}},
                            usb_error="Detailed device read unavailable",
                            files={"state": "AVAILABLE", "clamav": {"status": "CURRENT"}})
        self.assertEqual(value["items"], [])
        self.assertEqual(value["label"], "Protected")
        self.assertIn({"label": "Device protection", "value": "Reviewed exception"}, value["details"])

    def test_shared_check_failure_routes_to_existing_review_and_missing_check_is_not_success(self):
        value = self.render(shell={"evaluated_checks": [
            {"check_id": "network.active-connection", "state": "REVIEW_NEEDED"}]})
        self.assertEqual({item["id"] for item in value["items"]}, {"firewall-unavailable", "usb-unavailable"})
        self.assertTrue(all(item["route"] == "evidence" for item in value["items"]))
        self.assertTrue(all(item["check_id"] for item in value["items"]))

    def test_flapping_posture_warnings_keep_live_status_and_defer_attention(self):
        value = self.render(
            shell={"evaluated_checks": [
                {"check_id": "network.active-connection", "state": "REVIEW_NEEDED"},
                {"check_id": "devices.usbguard.posture", "state": "UNAVAILABLE"},
            ]},
            capsule={"signals": [{"signal_id": "secure-dns", "category": "DEGRADED_PROTECTION", "state": "DEGRADED"}]},
        )
        warnings = {entry["id"]: entry for entry in value["items"]}
        self.assertEqual(set(warnings), {"secure-dns", "firewall-unavailable", "usb-unavailable"})
        self.assertTrue(all(entry["notification_stability_seconds"] == 30 for entry in warnings.values()))
        self.assertEqual(value["severity"], "WARNING")

    def test_fallback_firewall_and_device_warnings_also_declare_stability(self):
        value = self.render(shell={"firewall": {"state": "UNAVAILABLE"}}, usb_error="provider offline")
        warnings = {entry["id"]: entry for entry in value["items"]}
        self.assertEqual(set(warnings), {"firewall-unavailable", "usb-unavailable"})
        self.assertTrue(all(entry["notification_stability_seconds"] == 30 for entry in warnings.values()))

    def test_file_security_failure_is_not_hidden_by_positive_system_posture(self):
        value = self.render(shell={"posture": {"state": "PROTECTED"}, "malware": {"state": "CURRENT"}},
                            files={"state": "AVAILABLE", "clamav": {"status": "OUTDATED", "detail": "Definitions expired"}})
        self.assertEqual(value["items"][0]["id"], "definitions")
        self.assertEqual(value["items"][0]["detail"], "Definitions expired")
        self.assertEqual(value["label"], "Review needed")

    def test_initial_definition_download_is_visible_without_false_protected_claim(self):
        value = self.render(shell={'posture': {'state': 'SECURE'}, 'malware': {'state': 'INITIALIZING'}})
        self.assertEqual(value['items'], [])
        self.assertEqual(value['label'], 'Preparing protection')
        self.assertEqual(value['activity'][0]['route'], 'files')
        self.assertIn('not yet confirmed', value['activity'][0]['detail'])
        value = self.render(shell={'posture': {'state': 'SECURE'}, 'malware': {'state': 'INITIALIZING'},
                                   'notification_events': [{'event_id': 'persistence-change', 'title': 'Startup changed'}]})
        self.assertEqual(value['items'][0]['severity'], 'INFO')
        self.assertEqual(value['label'], 'Preparing protection')
        for state in ('UNAVAILABLE', 'OUTDATED', 'UPDATING'):
            value = self.render(shell={'posture': {'state': 'SECURE'}, 'malware': {'state': state}})
            self.assertEqual(value['items'][0]['id'], 'definitions')
            self.assertEqual(value['severity'], 'WARNING')

    def render(self, **kwargs):
        values = dict(shell={'posture': {'state': 'SECURE'}}, capsule={}, devices=[], usb_error=None, files={}, network={})
        values.update(kwargs)
        return build_experience(**values)

    def device(self, **kwargs):
        return dict({'connection_ref': 'attachment-1', 'name': 'Storage', 'state': 'BLOCK', 'can_persist': True, 'device_class': 'EXTERNAL_STORAGE'}, **kwargs)

    def test_negative_display_lease_never_renews_action_evidence(self):
        import datetime as dt
        now = dt.datetime(2026, 10, 8, 12, 0, tzinfo=dt.timezone.utc)
        deadline = "2026-10-08T11:59:59Z"
        value = self.render(shell={"posture": {"state": "UNAVAILABLE"}, "fresh_until": deadline,
                                  "capabilities": {"privacy_profile_change": False}},
                            usb_error="Provider cannot be read", now_value=now)
        self.assertEqual(value['fresh_until'], deadline)
        self.assertEqual(value['display_fresh_until'], "2026-10-08T12:00:30Z")
        self.assertEqual(value['posture'], 'UNAVAILABLE')
        self.assertNotEqual(value['label'], 'Protected')
        self.assertFalse(value['capabilities']['privacy_profile_change'])
        self.assertTrue(any(item['id'] == 'usb-unavailable' for item in value['items']))

    def test_positive_display_uses_original_evidence_expiry(self):
        import datetime as dt
        now = dt.datetime(2026, 10, 8, 12, 0, tzinfo=dt.timezone.utc)
        deadline = "2026-10-08T12:00:15Z"
        value = self.render(shell={"posture": {"state": "PROTECTED"}, "fresh_until": deadline}, now_value=now)
        self.assertEqual(value['display_fresh_until'], deadline)
        self.assertEqual(value['fresh_until'], deadline)

    def test_confirmed_status_survives_bounded_collection_gap_without_extending_actions(self):
        import datetime as dt
        now = dt.datetime(2026, 10, 8, 12, 0, tzinfo=dt.timezone.utc)
        deadline = "2026-10-08T12:00:05Z"
        value = self.render(shell={"posture": {"state": "PROTECTED"}, "fresh_until": deadline}, now_value=now)
        self.assertEqual(value['display_fresh_until'], "2026-10-08T12:00:12Z")
        self.assertEqual(value['fresh_until'], deadline)

    def test_missing_and_unknown_sources_remain_reviewable(self):
        records = [{'detection_id': 'gone', 'state': 'DETECTED', 'source_status': 'MISSING'},
                   {'detection_id': 'unknown', 'state': 'DETECTED', 'source_status': 'UNKNOWN'}]
        value = self.render(files={'detections': records})
        ids = [item['id'] for item in value['items']]
        self.assertIn('detection:gone', ids)
        self.assertIn('detection:unknown', ids)

    def test_normal_is_compact_and_does_not_invent_activity(self):
        value = self.render()
        self.assertEqual((value['label'], value['items'], value['activity']), ('Protected', [], []))

    def test_confirmed_denial_is_context_with_review_and_dismiss_only(self):
        value = self.render(access_blocks=[{'resource_ref': 'resource_' + 'a' * 64, 'count': 3}])
        block = value['items'][0]
        self.assertEqual(block['title'], 'Sensitive access blocked')
        self.assertEqual(block['severity'], 'INFO')
        self.assertEqual([a['id'] for a in block['actions']], ['open', 'dismiss'])
        self.assertEqual(block['route'], 'protected-data')
        self.assertIn('identity is unknown', block['detail'])

    def test_sensor_activity_does_not_raise_severity(self):
        value = self.render(capsule={'signals': [{'signal_id': 'microphone:1', 'category': 'ACTIVE_SENSOR', 'state': 'ACTIVE', 'application': 'Recorder'}]})
        self.assertEqual(value['severity'], 'INFO')
        self.assertEqual(value['activity'][0]['detail'], 'Recorder')
        self.assertEqual(value['items'], [])

    def test_usb_lifetime_and_supported_actions(self):
        value = self.render(devices=[self.device()])
        self.assertEqual([a['id'] for a in value['items'][0]['actions']], ['trust_once', 'trust_always'])
        allowed = {**self.device(), 'state': 'ALLOW', 'authorized': True, 'trusted': False}
        value = self.render(devices=[allowed])
        self.assertEqual(value['items'], [])
        self.assertEqual(value['activity'][0]['detail'], 'Allowed now')
        self.assertEqual(self.render(devices=[{**allowed, 'device_class': 'INTERNAL_OR_UNSUPPORTED'}])['activity'][0]['kind'], 'usb')
        self.assertEqual(self.render(devices=[])['activity'], [])
        blocked = {**self.device(), 'can_persist': False}
        self.assertEqual(len(self.render(devices=[blocked])['items'][0]['actions']), 1)

    def test_simultaneous_microphones_group_without_losing_attribution(self):
        signal = {'category': 'ACTIVE_SENSOR', 'state': 'ACTIVE'}
        value = self.render(capsule={'signals': [{**signal, 'signal_id': 'microphone:1', 'application': 'Recorder'}, {**signal, 'signal_id': 'microphone:2', 'application': 'Meeting'}]})
        self.assertEqual(len(value['activity']), 1)
        self.assertEqual(value['activity'][0]['members'], ['Recorder', 'Meeting'])
        self.assertEqual(value['items'], [])

    def test_controller_and_provider_failure_are_not_devices(self):
        self.assertEqual(self.render(devices=[self.device(controller=True)])['items'], [])
        value = self.render(usb_error='offline')
        self.assertEqual(value['items'][0]['id'], 'usb-unavailable')
        self.assertEqual(value['items'][0]['actions'], [])

    def test_operation_hides_mutation_until_readback(self):
        for state in ['PENDING', 'VERIFYING', 'INDETERMINATE']:
            value = self.render(devices=[self.device()], operations={'attachment-1': {'state': state, 'detail': 'Waiting'}})
            self.assertEqual(value['items'][0]['actions'], [])
            self.assertEqual(value['items'][0]['detail'], 'Waiting')

    def test_provider_loss_preserves_last_warning_without_action_or_false_resolution(self):
        previous = self.render(devices=[self.device()], files={'detections': [{'detection_id': 'd1', 'state': 'DETECTED'}]})['items']
        unknown = self.render(usb_error='offline', files={'state': 'UNAVAILABLE'}, previous_items=previous)
        retained = [entry for entry in unknown['items'] if entry.get('stale')]
        self.assertEqual(len(retained), 2)
        self.assertTrue(all(not entry['actions'] for entry in retained))
        self.assertEqual(self.render(previous_items=retained)['items'], [])

    def test_informational_outcome_does_not_claim_protection_failure(self):
        value = self.render(shell={'posture': {'state': 'SECURE'}, 'notification_events': [{'event_id': 'persistence-change', 'title': 'Startup changed'}]})
        self.assertEqual(value['severity'], 'INFO')
        self.assertEqual(value['reason'], 'Protection is operating')

    def test_firewall_loss_and_recovery(self):
        value = self.render(shell={'firewall': {'state': 'UNAVAILABLE'}})
        self.assertEqual(value['items'][0]['id'], 'firewall-unavailable')
        self.assertEqual(self.render(shell={'firewall': {'state': 'PUBLIC'}})['items'], [])

    def test_initial_threat_feed_does_not_raise_attention(self):
        value = self.render(network={'threat_intel': {'enabled': True, 'state': 'INITIALIZING'}})
        self.assertEqual(value['items'], [])

    def test_priority_preserves_privacy_and_resolution(self):
        args = dict(devices=[self.device()], files={'detections': [{'detection_id': 'd1', 'state': 'DETECTED', 'original_path': '/home/test/sample'}]}, network={'threat_intel': {'enabled': True, 'state': 'ERROR'}}, capsule={'signals': [{'signal_id': 'camera:1', 'category': 'ACTIVE_SENSOR', 'state': 'ACTIVE'}]})
        value = self.render(**args)
        self.assertEqual([x['severity'] for x in value['items']], ['CRITICAL', 'ACTION', 'WARNING'])
        self.assertEqual(value['activity'][0]['kind'], 'camera')
        args['files']['detections'][0]['state'] = 'QUARANTINED'
        self.assertEqual(self.render(**args)['severity'], 'ACTION')

    def test_contained_network_threat_is_bounded_and_aggregated(self):
        event = {'decision': 'BLOCKED', 'threat': {'ip': '192.0.2.1'}, 'application': 'Test', 'occurred_at': dt.datetime.now(dt.timezone.utc).isoformat()}
        value = self.render(network={'activity': [event, event]})
        self.assertEqual(len(value['items']), 1)
        self.assertEqual(value['items'][0]['severity'], 'WARNING')
        event['occurred_at'] = '2000-01-01T00:00:00Z'
        self.assertEqual(self.render(network={'activity': [event]})['items'], [])
