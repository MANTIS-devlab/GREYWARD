"""Narrow USBGuard adapter. Enforcement and persistent policy remain upstream."""
import hashlib
import json
import os
import re
import dbus

USB_SERVICE = 'org.usbguard1'
DEVICES_PATH = '/org/usbguard1/Devices'
POLICY_PATH = '/org/usbguard1/Policy'
DEVICES_INTERFACE = 'org.usbguard.Devices1'
POLICY_INTERFACE = 'org.usbguard.Policy1'
ALLOW = 0
DEVICE_ID = re.compile(r'^[1-9][0-9]{0,9}$')
DEVICE_IDENTIFIER = re.compile(r'\bid\s+([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\b')
# Mask all quoted values before looking for syntax. Product names and serial
# strings come from the peripheral and may contain rule-like text.
QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
ATTR = re.compile(r'(?:^|\s)(name|serial|hash|via-port|with-connect-type)\s+(@\d+@)(?=\s|$)')
INTERFACE = re.compile(r'(?:^|\s)with-interface\s+(\{[^}]*\}|\S+)')
CLASS = {
    '01': 'audio', '02': 'network', '03': 'input', '06': 'media',
    '07': 'printer', '08': 'storage', '09': 'hub', '0a': 'network',
    '0b': 'card', '0e': 'camera', 'e0': 'wireless', 'ff': 'vendor',
}


def _attributes(value):
    quoted = {}
    def mask(match):
        key = f'@{len(quoted)}@'
        quoted[key] = match[0][1:-1]
        return key
    masked = QUOTED.sub(mask, value)
    if '"' in masked or '@' in QUOTED.sub('', value):
        raise UsbGuardError('The USB device description is inconsistent.', 'INDETERMINATE')
    attrs = {}
    for key, token in ATTR.findall(masked):
        if key in attrs:
            raise UsbGuardError('The USB device description is ambiguous.', 'INDETERMINATE')
        attrs[key] = quoted[token]
    interfaces = INTERFACE.search(masked)
    source = interfaces[1] if interfaces else ''
    classes = re.findall(r'\b([0-9a-f]{2}):[0-9a-f*]{2}:[0-9a-f*]{2}', quoted.get(source, source).lower())
    return attrs, DEVICE_IDENTIFIER.search(masked), classes

DBUS_CALL_TIMEOUT = 8

class UsbGuardError(RuntimeError):
    def __init__(self, detail, state='FAILED'):
        super().__init__(detail)
        self.state = state


def parse_rule(rule):
    value = str(rule)
    attrs, identifier, classes = _attributes(value)
    features = list(dict.fromkeys(CLASS.get(code, 'other') for code in classes))
    if '08' in classes: device_class = 'EXTERNAL_STORAGE'
    elif '06' in classes: device_class = 'EXTERNAL_MEDIA'
    elif '0e' in classes: device_class = 'EXTERNAL_CAMERA'
    elif 'network' in features: device_class = 'EXTERNAL_NETWORK'
    # USBGuard can block a mouse or keyboard before the desktop sees it.
    # Retain those devices in both history and the live approval projection.
    elif ('03' in classes and re.fullmatch(r'[0-9]+-[0-9]+(?:[.][0-9]+)*', attrs.get('via-port', ''))
          and attrs.get('with-connect-type') != 'hardwired'):
        device_class = 'EXTERNAL_INPUT'
    elif attrs.get('with-connect-type') == 'hardwired' or attrs.get('via-port', '').startswith('usb'): device_class = 'INTERNAL_OR_UNSUPPORTED'
    else: device_class = 'EXTERNAL_UNKNOWN' if attrs.get('via-port') else 'UNKNOWN'
    stable = attrs.get('serial') or attrs.get('hash')
    return {'state': value.split(maxsplit=1)[0].upper() if value else 'UNKNOWN',
            'name': ''.join(c for c in attrs.get('name', '') if c.isprintable())[:80].strip() or 'USB device',
            'attachment': value.partition(' ')[2],
            'specific_id': bool(identifier), 'stable_identity': bool(stable and stable.strip()),
            'stable_material': stable, 'features': features,
            'vendor_id': identifier.group(1).split(':')[0] if identifier else None,
            'product_id': identifier.group(1).split(':')[1] if identifier else None,
            'interface': classes[0] if classes else None, 'device_class': device_class,
            'controller': attrs.get('via-port', '').startswith('usb')}


def persistent_rule_is_narrow(rule):
    parsed = parse_rule(rule)
    return parsed['specific_id'] and parsed['stable_identity']


def connection_reference(owner, device_id, parsed):
    # Exclude only the allow/block target. Device attributes must survive review.
    value = f"{owner}:{int(device_id)}:{parsed['attachment']}"
    return hashlib.sha256(value.encode()).hexdigest()[:32]


def live_inventory(devices):
    """Project current connections separately from the local history database."""
    output = []
    for item in devices:
        if item.get('controller') or not str(item.get('device_class')).startswith('EXTERNAL_'):
            continue
        state = item.get('state')
        scope = item.get('access_scope')
        access = 'UNKNOWN'
        if state in ('BLOCK', 'REJECT') and item.get('authorized') is False:
            access = 'BLOCKED' if state == 'BLOCK' else 'REJECTED'
        elif state == 'ALLOW' and item.get('authorized') is True:
            if scope in ('DEVICE_RULE', 'GENERAL_RULE', 'CURRENT'):
                access = scope
        output.append({'name': item.get('name') or 'USB device',
                       'features': item.get('features', []), 'access': access,
                       'reference': item.get('connection_ref') if access == 'BLOCKED' else None,
                       'can_persist': access == 'BLOCKED' and item.get('can_persist') is True})
    return output


class UsbGuardAdapter:
    def __init__(self, bus=None):
        self.bus = bus or dbus.SystemBus()
        self._policy_cache = None

    def method(self, path, interface, name):
        return self.bus.get_object(USB_SERVICE, path).get_dbus_method(name, interface)

    def authorized_call(self, owner, path, interface, name, signature, args):
        # dbus-python's proxy does not set ALLOW_INTERACTIVE_AUTHORIZATION.
        # USBGuard only asks its existing Polkit authority when this flag is set.
        from dbus.lowlevel import MethodCallMessage
        message = MethodCallMessage(destination=owner, path=path, interface=interface, method=name)
        message.set_allow_interactive_authorization(True)
        message.append(*args, signature=signature)
        reply = self.bus.send_message_with_reply_and_block(message, 120)
        values = reply.get_args_list()
        return values[0] if values else None

    def list_devices(self):
        # Enrolled ordinary subjects have no direct USBGuard access. The fixed
        # system projection reads authoritative state; mutations keep their
        # existing typed authorization boundary. Missing projection is failure.
        if os.getuid() != 0:
            try:
                with open('/proc/self/attr/current', encoding='ascii') as context:
                    enrolled = context.read().startswith('greyward_guard_u:')
            except OSError:
                enrolled = False
            if enrolled:
                try:
                    proxy = self.bus.get_object('systems.mantis.greyward.ApplicationSecurity1', '/systems/mantis/greyward/ApplicationSecurity1', introspect=False)
                    value = json.loads(str(proxy.get_dbus_method('GetDeviceProtection', 'systems.mantis.greyward.ApplicationSecurity1')(timeout=6)))
                    if value.get('schema') != 'greyward.device-projection/v1' or not isinstance(value.get('devices'), list):
                        raise ValueError('Invalid device projection')
                    return value['devices']
                except (dbus.DBusException, ValueError, TypeError) as error:
                    raise UsbGuardError('USBGuard device state is unavailable.') from error
        try:
            owner = str(self.bus.get_name_owner(USB_SERVICE))
            listing = self.method(DEVICES_PATH, DEVICES_INTERFACE, 'listDevices')
            devices = listing('match', timeout=DBUS_CALL_TIMEOUT)
            rules = self.method(POLICY_PATH, POLICY_INTERFACE, 'listRules')('', timeout=DBUS_CALL_TIMEOUT)
            # Ask USBGuard to match rules. String equality fails for policy rules
            # omitting instance-only attributes or using set expressions.
            cache_key = (owner, tuple((int(i), str(r)) for i, r in devices), tuple((int(i), str(r)) for i, r in rules))
            if self._policy_cache and self._policy_cache[0] == cache_key:
                access = self._policy_cache[1]
            else:
                access, decided = {}, set()
                for _, rule in rules:
                    target, _, attributes = str(rule).partition(' ')
                    if target not in {'allow', 'block', 'reject'}:
                        continue
                    matched = {str(int(i)) for i, _ in listing('match ' + attributes, timeout=DBUS_CALL_TIMEOUT)} - decided
                    if target == 'allow' and matched:
                        scope = 'DEVICE_RULE' if persistent_rule_is_narrow(rule) else 'GENERAL_RULE'
                        access.update(dict.fromkeys(matched, scope))
                    decided.update(matched)
                    if len(decided) == len(devices):
                        break
                # Matching is a sequence of live calls. Never combine one
                # attachment snapshot with matches from a different one.
                after = listing('match', timeout=DBUS_CALL_TIMEOUT)
                current = self.method(POLICY_PATH, POLICY_INTERFACE, 'listRules')('', timeout=DBUS_CALL_TIMEOUT)
                if (list(devices) != list(after) or list(rules) != list(current)):
                    raise UsbGuardError('USB policy or devices changed. Refresh to review.', 'STALE')
                self._policy_cache = (cache_key, access)
            if str(self.bus.get_name_owner(USB_SERVICE)) != owner:
                raise UsbGuardError('USBGuard restarted. Refresh the device list.', 'STALE')
        except dbus.DBusException as error:
            raise UsbGuardError('USBGuard device state is unavailable.') from error
        output = []
        for device_id, rule in devices:
            parsed = parse_rule(rule)
            reference = connection_reference(owner, device_id, parsed)
            scope = access.get(str(int(device_id)), 'CURRENT') if parsed['state'] == 'ALLOW' else None
            # Keep raw peripheral serials and descriptor hashes inside this reader.
            stable = parsed['stable_material']
            digest = hashlib.sha256(('usb-v2:' + stable).encode()).hexdigest() if stable else None
            output.append({'device_id': str(int(device_id)), 'connection_ref': reference,
                           'name': parsed['name'], 'state': parsed['state'],
                           'authorized': parsed['state'] == 'ALLOW',
                           'trusted': scope == 'DEVICE_RULE', 'access_scope': scope,
                           'features': parsed['features'], 'controller': parsed['controller'],
                           'can_persist': parsed['specific_id'] and parsed['stable_identity'], 'device_class': parsed['device_class'],
                           'identity_metadata': {'stable_id': digest, 'vendor_id': parsed['vendor_id'],
                                                 'product_id': parsed['product_id'], 'interface': parsed['interface'],
                                                 'device_class': parsed['device_class']}})
        return output

    def approve(self, reference, device_id, permanent):
        """Re-read the projection and address the exact daemon that issued the ID."""
        if not DEVICE_ID.fullmatch(str(device_id)) or int(device_id) > 0xffffffff:
            raise UsbGuardError('Invalid USBGuard device reference.')
        try:
            owner = str(self.bus.get_name_owner(USB_SERVICE))
            current = next((item for item in self.list_devices()
                            if item.get('connection_ref') == reference
                            and item.get('device_id') == str(device_id)), None)
            if (not current or current.get('controller') or current.get('state') not in {'BLOCK', 'REJECT'}
                    or (permanent and not current.get('can_persist'))
                    or str(self.bus.get_name_owner(USB_SERVICE)) != owner):
                raise UsbGuardError('Device changed. Refresh and review it again.', 'STALE')
            return int(self.authorized_call(owner, DEVICES_PATH, DEVICES_INTERFACE, 'applyDevicePolicy', 'uub',
                (dbus.UInt32(int(device_id)), dbus.UInt32(ALLOW), dbus.Boolean(permanent))))
        except dbus.DBusException as error:
            name = error.get_dbus_name()
            if 'NoReply' in name or 'Timeout' in name:
                raise UsbGuardError('Authorization timed out; checking device state.', 'INDETERMINATE') from error
            if 'Cancel' in name or 'Dismiss' in name:
                raise UsbGuardError('Authorization was cancelled.', 'CANCELLED') from error
            if 'ServiceUnknown' in name or 'Disconnected' in name:
                raise UsbGuardError('USBGuard is unavailable.', 'UNAVAILABLE') from error
            raise UsbGuardError('USBGuard did not authorize the device change.', 'DENIED') from error
