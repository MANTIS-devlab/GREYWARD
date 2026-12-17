import unittest
from unittest.mock import Mock, patch, mock_open
try:
    from greyward_security_context.usbguard import parse_rule, UsbGuardAdapter
except ModuleNotFoundError:
    parse_rule = None


@unittest.skipIf(parse_rule is None, 'USBGuard D-Bus adapter requires Fedora dependencies')
class UsbGuardTests(unittest.TestCase):
    def test_parent_hash_is_not_a_device_identity(self):
        from greyward_security_context.usbguard import persistent_rule_is_narrow
        own = 'block id 214b:7260 hash "device-hash" parent-hash "controller-hash" via-port "3-2"'
        self.assertEqual(parse_rule(own)['stable_material'], 'device-hash')
        self.assertTrue(persistent_rule_is_narrow(own))
        parent_only = 'block id 214b:7260 parent-hash "controller-hash" via-port "3-2"'
        self.assertFalse(parse_rule(parent_only)['stable_identity'])
        self.assertFalse(persistent_rule_is_narrow(parent_only))

    def test_enrolled_projection_has_no_direct_fallback(self):
        import json
        from greyward_security_context.usbguard import UsbGuardError
        bus=Mock()
        method=bus.get_object.return_value.get_dbus_method.return_value
        method.return_value=json.dumps({'schema':'greyward.device-projection/v1','devices':[]})
        adapter=UsbGuardAdapter(bus)
        adapter.method=Mock(side_effect=AssertionError('Ordinary USBGuard access is forbidden'))
        with patch('os.getuid',return_value=1001), patch('builtins.open',mock_open(read_data='greyward_guard_u:greyward_guard_r:greyward_guard_t:s0')):
            self.assertEqual(adapter.list_devices(),[])
            method.return_value='{}'
            with self.assertRaises(UsbGuardError): adapter.list_devices()
        adapter.method.assert_not_called()
    def test_mutation_requests_upstream_interactive_authorization(self):
        try:
            import dbus.lowlevel
        except ModuleNotFoundError:
            self.skipTest('Real D-Bus message type requires Fedora')
        bus = Mock()
        bus.send_message_with_reply_and_block.return_value.get_args_list.return_value = [4]
        adapter = UsbGuardAdapter(bus)
        bus.get_name_owner.return_value = ':1.23'
        adapter.list_devices = Mock(return_value=[dict(connection_ref='a'*32, device_id='42', state='BLOCK')])
        self.assertEqual(adapter.approve('a'*32, '42', False), 4)
        message, timeout = bus.send_message_with_reply_and_block.call_args.args
        self.assertTrue(message.get_allow_interactive_authorization())
        self.assertEqual(message.get_destination(), ':1.23')
        self.assertEqual(message.get_member(), 'applyDevicePolicy')
        self.assertEqual(message.get_args_list(), [42, 0, False])
        self.assertEqual(timeout, 120)

    def test_daemon_restart_during_approval_refuses_the_recycled_id(self):
        from greyward_security_context.usbguard import UsbGuardError
        bus = Mock()
        adapter = UsbGuardAdapter(bus)
        bus.get_name_owner.side_effect = [':1.23', ':1.29']
        adapter.list_devices = Mock(return_value=[dict(connection_ref='a'*32, device_id='42', state='BLOCK')])
        with self.assertRaises(UsbGuardError):
            adapter.approve('a'*32, '42', False)
        bus.send_message_with_reply_and_block.assert_not_called()

    def test_pluggable_input_is_visible_while_blocked_and_after_approval(self):
        tablet = 'id 0627:0001 name "QEMU USB Tablet" via-port "1-1" with-interface 03:00:00'
        for state in ('block', 'allow'):
            self.assertEqual(parse_rule(state + ' ' + tablet + ' with-connect-type "unknown"')['device_class'], 'EXTERNAL_INPUT')
        self.assertEqual(parse_rule('allow ' + tablet + ' with-connect-type "hardwired"')['device_class'], 'INTERNAL_OR_UNSUPPORTED')

    def test_unquoted_and_composite_interfaces(self):
        base = 'allow id 1234:5678 name "Device" hash "stable" via-port "1-2" '
        self.assertEqual(parse_rule(base + 'with-interface 08:06:50')['device_class'], 'EXTERNAL_STORAGE')
        self.assertEqual(parse_rule(base + 'with-interface { 03:00:00 08:06:50 }')['device_class'], 'EXTERNAL_STORAGE')
        self.assertTrue(parse_rule(base.replace('1-2', 'usb1') + 'with-interface 09:00:00')['controller'])
        self.assertFalse(parse_rule(base)['controller'])

    @patch('greyward_security_context.usbguard.os.getuid', return_value=0)
    def test_upstream_policy_matching_and_attachment_reference(self, _uid):
        bus = Mock()
        bus.get_name_owner.return_value = ':1.4'
        adapter = UsbGuardAdapter(bus)
        listing = Mock(return_value=[(42, 'allow id 1234:5678 hash "stable" via-port "1-2" with-interface 08:06:50')])
        policy = Mock(return_value=[(7, 'allow id 1234:5678 hash "stable"')])
        adapter.method = lambda path, interface, name: listing if name == 'listDevices' else policy
        one = adapter.list_devices()[0]
        self.assertTrue(one['trusted'])
        allowed = listing.return_value
        listing.return_value = [(42, allowed[0][1].replace('allow ', 'block '))]
        self.assertFalse(adapter.list_devices()[0]['trusted'])
        listing.return_value = allowed
        self.assertIn('match id 1234:5678 hash "stable"', [x.args[0] for x in listing.call_args_list])
        bus.get_name_owner.return_value = ':1.5'
        self.assertNotEqual(adapter.list_devices()[0]['connection_ref'], one['connection_ref'])
        policy.return_value = []
        temporary = adapter.list_devices()[0]
        self.assertTrue(temporary['authorized'])
        self.assertFalse(temporary['trusted'])

    def test_device_names_cannot_supply_rule_syntax(self):
        for name in ['id 1234:5678', 'with-interface 03:00:00', 'hub controller internal',
                     r'flash \"hash \"fake\"', 'with-connect-type hardwired']:
            item = parse_rule(f'block name "{name}" via-port "3-1" with-interface 08:06:50')
            self.assertFalse(item['specific_id'])
            self.assertFalse(item['stable_identity'])
            self.assertEqual(item['features'], ['storage'])
            self.assertIsNone(item['stable_material'])
        self.assertEqual(parse_rule('block name "Internal hub" via-port "1-3" with-interface ff:01:02')['device_class'], 'EXTERNAL_UNKNOWN')

    def test_connection_projection_keeps_composite_devices_and_duplicates(self):
        from greyward_security_context.usbguard import live_inventory
        rule = 'block id 1234:5678 via-port "1-1" with-interface { 08:06:50 03:00:00 03:00:01 02:06:00 }'
        item = dict(parse_rule(rule), authorized=False, connection_ref='a'*32)
        live = live_inventory([item, dict(item, connection_ref='b'*32)])
        self.assertEqual(len(live), 2)
        self.assertEqual(live[0]['features'], ['storage','input','network'])
        self.assertEqual(live[0]['access'], 'BLOCKED')
        self.assertNotEqual(live[0]['reference'], live[1]['reference'])
        self.assertNotIn('attachment', live[0])
        self.assertNotIn('stable_material', live[0])

    @patch('greyward_security_context.usbguard.os.getuid', return_value=0)
    def test_general_rule_is_not_device_trust_and_inventory_races_fail_closed(self, _uid):
        from greyward_security_context.usbguard import UsbGuardError
        adapter = UsbGuardAdapter(Mock())
        adapter.bus.get_name_owner.return_value = ':1.23'
        device = (2,'allow id 1234:5678 serial "private-serial" via-port "1-1" with-interface 08:06:50')
        listing = Mock(return_value=[device])
        policy = Mock(return_value=[(3,'allow with-interface 08:06:50')])
        adapter.method = lambda path, interface, name: listing if name == 'listDevices' else policy
        item = adapter.list_devices()[0]
        self.assertTrue(item['authorized'])
        self.assertFalse(item['trusted'])
        self.assertEqual(item['access_scope'], 'GENERAL_RULE')
        self.assertNotIn('private-serial', str(item))
        policy.return_value=[(4,'allow id 1234:5678 serial "private-serial"')]
        listing.side_effect=[[device],[device],[]]
        with self.assertRaises(UsbGuardError):
            adapter.list_devices()
