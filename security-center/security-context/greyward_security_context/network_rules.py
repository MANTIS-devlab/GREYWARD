"""Canonical bounded network rule model, matching and revisioned policy storage.

The OpenSnitch control plane and the authenticated editor share this module.
It contains no UI, transport, command execution or provider authorization.
"""
import contextlib
import copy
import hashlib
import ipaddress
import json
import math
import os
import re
import stat
import tempfile
import threading
import time
import uuid
from pathlib import Path

from .process_identity import grant_generation
from .durable import publish_json, sync_directory

MAX_RULES = 1024
MAX_BYTES = 1024 * 1024
SCHEMA = "greyward.network.rules/v2"
POLICY_PATH = Path('/etc/greyward/opensnitch-policy.json')
_LOCK = threading.RLock()


class PolicyError(ValueError):
    pass


class ContinuityConflict(PolicyError):
    """Two readable authorities disagree. Do not overwrite either."""


def boot_id():
    try:
        return Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    except OSError:
        return None


def text(value, maximum=160):
    if not isinstance(value, str) or len(value) > maximum or any(not c.isprintable() for c in value):
        raise PolicyError('Text contains unsupported characters or exceeds its limit.')
    return value.strip()


def rule_id(rule):
    return rule.get('id') or 'greyward-' + hashlib.sha256(
        json.dumps(rule, sort_keys=True).encode()).hexdigest()[:20]


def host_name(value):
    value = text(value, 253).rstrip('.').lower()
    try:
        value = value.encode('idna').decode('ascii')
    except UnicodeError as error:
        raise PolicyError('Invalid hostname.') from error
    if not value or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in value.split('.')):
        raise PolicyError('Enter a hostname without a URL, wildcard or path.')
    return value


def port_ranges(value):
    if isinstance(value, str):
        value = [part.strip() for part in value.split(',') if part.strip()]
    if not isinstance(value, list) or len(value) > 32:
        raise PolicyError('Use at most 32 ports or ranges.')
    ranges = []
    for part in value:
        if isinstance(part, list) and len(part) == 2:
            parts = part
        else:
            parts = str(part).split('-')
        try:
            if len(parts) not in (1, 2) or any(isinstance(p, bool) for p in parts):
                raise ValueError()
            if any(not re.fullmatch(r'\d{1,5}', str(p).strip()) for p in parts):
                raise ValueError()
            start, end = int(parts[0]), int(parts[-1])
        except (ValueError, TypeError) as error:
            raise PolicyError('Ports must be numbers or ranges, such as 443, 8000-8010.') from error
        if not 1 <= start <= end <= 65535:
            raise PolicyError('Ports must be between 1 and 65535, in ascending order.')
        ranges.append([start, end])
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1][1] = max(end, merged[-1][1])
        else:
            merged.append([start, end])
    return merged


def normalize(value, actor_uid, *, existing=None, current_time=None, current_boot=None):
    if not isinstance(value, dict):
        raise PolicyError('A structured rule is required.')
    if isinstance(actor_uid, bool) or not isinstance(actor_uid, int) or not 0 <= actor_uid < 2 ** 32 - 1:
        raise PolicyError('Invalid user identity.')
    now = time.time() if current_time is None else current_time
    current_boot = boot_id() if current_boot is None else current_boot
    provider = value.get('provider', 'application')
    if provider not in ('application', 'incoming'):
        raise PolicyError('Unknown rule provider.')
    action = value.get('action', 'deny')
    if action not in ('allow', 'deny'):
        raise PolicyError('Choose Allow or Block.')
    family = value.get('family', 'any')
    if family not in ('any', 'ipv4', 'ipv6'):
        raise PolicyError('Unsupported address family.')
    protocols = value.get('protocols', ['tcp', 'udp'])
    if not isinstance(protocols, list) or not protocols or any(p not in ('tcp', 'udp', 'any') for p in protocols) or ('any' in protocols and len(protocols) != 1):
        raise PolicyError('Choose TCP, UDP or both.')
    lifetime = value.get('lifetime', 'permanent')
    if lifetime not in ('permanent', 'boot', '15m', '1h'):
        raise PolicyError('Unsupported rule lifetime.')
    if lifetime == 'boot' and not current_boot and not (existing or {}).get('boot_id'):
        raise PolicyError('The boot identity is unavailable.')
    enabled = value.get('enabled', True)
    if not isinstance(enabled, bool):
        raise PolicyError('Enabled must be boolean.')
    identifier = (existing or {}).get('id') or value.get('id') or 'greyward-' + uuid.uuid4().hex[:20]
    if not isinstance(identifier, str) or not re.fullmatch(r'greyward-[a-f0-9]{20}', identifier):
        raise PolicyError('Invalid rule identifier.')
    result = {
        'id': identifier, 'provider': provider, 'name': text(value.get('name') or 'Network rule'),
        'description': text(value.get('description', ''), 500), 'action': action,
        'enabled': enabled, 'family': family, 'protocols': sorted(set(protocols)),
        'ports': port_ranges(value.get('ports', [])), 'lifetime': lifetime,
        'created_at': (existing or {}).get('created_at', now), 'updated_at': now,
        'expires_at': None, 'boot_id': ((existing or {}).get('boot_id', current_boot)
                                     if lifetime == 'boot' and not value.get('renew', False)
                                     else current_boot if lifetime == 'boot' else None),
    }
    if lifetime in ('15m', '1h'):
        if existing and existing.get('lifetime') == lifetime and not value.get('renew', False):
            result['expires_at'] = existing.get('expires_at')
            if provider == 'application' and action == 'allow' and 'lease' in existing:
                result['lease'] = existing['lease']
        else:
            seconds = 900 if lifetime == '15m' else 3600
            result['expires_at'] = now + seconds
            if provider == 'application' and action == 'allow':
                result['lease'] = grant_lease(seconds, current_boot, now)
    for stamp in ('created_at', 'updated_at', 'expires_at'):
        number = result[stamp]
        if number is None and stamp == 'expires_at' and lifetime not in ('15m', '1h'):
            continue
        if isinstance(number, bool) or not isinstance(number, (int, float)) or not math.isfinite(number) or number < 0:
            raise PolicyError('Invalid rule timestamp.')
    if provider == 'application':
        path = text(value.get('path', ''), 4096)
        if path != value.get('path'):
            raise PolicyError('An executable path cannot be shortened or trimmed.')
        if (existing and action == 'allow' and existing.get('path') == path
                and 'host_generation' in existing):
            fingerprint = existing['host_generation']
            if path == '*' or not isinstance(fingerprint, str) or not re.fullmatch('[0-9a-f]{64}', fingerprint):
                raise PolicyError('Invalid executable generation.')
            result['host_generation'] = fingerprint
        if (not path.startswith('/') and not (path == '*' and value.get('all_applications') is True)) or '..' in Path(path).parts or path.startswith('/app/'):
            raise PolicyError('Use a host executable path; ambiguous Flatpak sandbox paths are unsupported.')
        scope = value.get('scope', 'user')
        if scope not in ('user', 'system'):
            raise PolicyError('Unsupported user scope.')
        result.update(path=path, uid=None if scope == 'system' else int(actor_uid), scope=scope, destinations=[])
        if path == '*':
            result['all_applications'] = True
        if value.get('required_host'):
            result['required_host'] = host_name(value['required_host'])
        destinations = value.get('destinations', [])
        if not isinstance(destinations, list) or len(destinations) > 32:
            raise PolicyError('Use at most 32 destinations.')
        for destination in destinations:
            if not isinstance(destination, dict):
                raise PolicyError('Invalid destination.')
            kind, address = destination.get('kind'), text(destination.get('value'), 253)
            try:
                if kind in ('host', 'domain'):
                    address = host_name(address)
                elif kind == 'ip':
                    address = str(ipaddress.ip_address(address))
                elif kind == 'network':
                    address = str(ipaddress.ip_network(address, strict=False))
                else:
                    raise PolicyError('Unsupported destination type.')
            except (ValueError, TypeError) as error:
                raise PolicyError('Invalid destination address.') from error
            item = {'kind': kind, 'value': address}
            if item not in result['destinations']:
                result['destinations'].append(item)
        if value.get('dns_exception'):
            if action != 'allow' or path == '*' or not result['ports'] or any(a != b or a not in (53, 853) for a, b in result['ports']):
                raise PolicyError('A DNS exception requires a specific executable and exact DNS ports.')
            result['dns_exception'] = True
    else:
        if 'any' in result['protocols']:
            raise PolicyError('Incoming custom ports require TCP or UDP.')
        zone = text(value.get('zone', ''), 80)
        service = text(value.get('service', ''), 80)
        if not re.fullmatch(r'[a-zA-Z0-9_-]+', zone):
            raise PolicyError('Choose an installed firewall zone.')
        if service and not re.fullmatch(r'[a-zA-Z0-9_-]+', service):
            raise PolicyError('Choose an installed firewall service.')
        if bool(service) == bool(result['ports']):
            raise PolicyError('Choose either a service or custom ports.')
        if service and result['protocols'] != ['tcp', 'udp']:
            raise PolicyError('Installed services use their own protocols; select custom ports to restrict TCP or UDP.')
        source = text(value.get('source', ''), 80)
        if source:
            try:
                source = str(ipaddress.ip_network(source, strict=False))
            except ValueError as error:
                raise PolicyError('Invalid source address or subnet.') from error
            source_family = 'ipv4' if ipaddress.ip_network(source).version == 4 else 'ipv6'
            if family not in ('any', source_family):
                raise PolicyError('The source and address family disagree.')
            result['family'] = source_family
        result.update(zone=zone, service=service, source=source, scope='system')
    return result


def grant_lease(seconds, current_boot, now):
    if not current_boot:
        raise PolicyError('Cannot establish this boot for a temporary permission.')
    return {'boot': current_boot, 'start': time.clock_gettime(time.CLOCK_BOOTTIME),
            'issued': now, 'seconds': seconds}


def grant_state(rule, now, boot):
    lease = rule.get('lease')
    seconds = {'15m': 900, '1h': 3600}.get(rule.get('lifetime'))
    if (not seconds or not isinstance(lease, dict) or lease.get('seconds') != seconds
            or not all(type(lease.get(k)) in (int, float) and 0 <= lease[k] <= 1e12
                       for k in ('issued', 'start'))
            or lease['issued'] + seconds != rule.get('expires_at')):
        return 'REVIEW_REQUIRED'
    elapsed = time.clock_gettime(time.CLOCK_BOOTTIME) - lease['start']
    if (not boot or lease.get('boot') != boot or not 0 <= elapsed < seconds
            or not lease['issued'] <= now < rule['expires_at']):
        return 'EXPIRED'
    return 'SAVED'


def lifecycle(rule, *, current_time=None, current_boot=None):
    if not rule.get('enabled', True):
        return 'DISABLED'
    current_time = time.time() if current_time is None else current_time
    if rule.get('review_required'):
        return 'REVIEW_REQUIRED'
    exception = rule.get('tier') == 'THREAT_EXCEPTION'
    if exception or (rule.get('action') == 'allow' and rule.get('provider') == 'application'
                     and rule.get('lifetime') in ('15m', '1h')):
        state = grant_state(rule, current_time, current_boot if current_boot is not None else boot_id())
        if state != 'SAVED':
            return state
        if exception and (type(rule.get('uid')) is not int or not 1000 <= rule['uid'] < 65534
                          or not rule.get('host_generation')
                          or grant_generation(rule.get('path')) != rule['host_generation']):
            return 'REVIEW_REQUIRED'
    if (not exception and rule.get('host_generation')
            and grant_generation(rule.get('path')) != rule['host_generation']):
        return 'REVIEW_REQUIRED'
    if rule.get('expires_at') is not None and current_time >= rule['expires_at']:
        return 'EXPIRED'
    if rule.get('lifetime') == 'boot' and rule.get('boot_id') != (current_boot or boot_id()):
        return 'EXPIRED'
    return 'SAVED'


def matches(rule, connection, *, current_time=None, current_boot=None):
    if rule.get('provider') != 'application' or rule.get('tier'):
        return False
    if rule['path'] not in ('*', getattr(connection, 'process_path', '')):
        return False
    if rule.get('uid') is not None and rule['uid'] != getattr(connection, 'user_id', None):
        return False
    if lifecycle(rule, current_time=current_time, current_boot=current_boot) != 'SAVED':
        return False
    protocol = str(getattr(connection, 'protocol', '')).lower().removesuffix('6')
    if 'any' not in rule['protocols'] and protocol not in rule['protocols']:
        return False
    try:
        address = ipaddress.ip_address(getattr(connection, 'dst_ip', ''))
    except ValueError:
        address = None
    if rule['family'] != 'any' and (address is None or rule['family'] != ('ipv4' if address.version == 4 else 'ipv6')):
        return False
    if rule['ports'] and not any(a <= int(getattr(connection, 'dst_port', 0)) <= b for a, b in rule['ports']):
        return False
    host = str(getattr(connection, 'dst_host', '')).rstrip('.').lower()
    if rule.get('required_host') and host != rule['required_host']:
        return False
    if not rule['destinations']:
        return True
    for destination in rule['destinations']:
        kind, value = destination['kind'], destination['value']
        if kind == 'host' and host == value:
            return True
        if kind == 'domain' and (host == value or host.endswith('.' + value)):
            return True
        if kind == 'ip' and address is not None and address == ipaddress.ip_address(value):
            return True
        if kind == 'network' and address is not None and address in ipaddress.ip_network(value):
            return True
    return False


def migrate(policy):
    if not isinstance(policy, dict) or not isinstance(policy.get('rules', []), list) or any(not isinstance(r, dict) for r in policy.get('rules', [])):
        raise PolicyError('Invalid network policy.')
    if 'schema' in policy and policy['schema'] != SCHEMA:
        raise PolicyError('Unsupported policy version. Update the policy reader before editing.')
    if 'schema' not in policy and ('revision' in policy or any('provider' in r for r in policy.get('rules', []))):
        raise PolicyError('Incomplete network policy version.')
    result = copy.deepcopy(policy)
    result.setdefault('default_action', 'allow')
    result.setdefault('default_duration', 'once')
    result.setdefault('interactive_prompts', False)
    result.setdefault('dns_policy', {'enforce': True, 'ports': [53, 853]})
    result.setdefault('threat_intel', {'enabled': True, 'provider': 'feodo-recommended'})
    if result.get('default_action', 'allow') not in ('allow', 'deny', 'reject'):
        raise PolicyError('Invalid default action.')
    if result.get('dns_policy', {'enforce': True, 'ports': [53, 853]}) != {'enforce': True, 'ports': [53, 853]}:
        raise PolicyError('Managed DNS policy is invalid.')
    intel = result['threat_intel']
    if (not isinstance(intel, dict) or type(intel.get('enabled')) is not bool
            or intel.get('provider', 'feodo-recommended') != 'feodo-recommended'):
        raise PolicyError('Invalid threat intelligence configuration.')
    if result['default_duration'] != 'once' or type(result['interactive_prompts']) is not bool:
        raise PolicyError('Invalid decision defaults.')
    paused = result.get('paused_after_interruption', [])
    if not isinstance(paused, list) or len(paused) > MAX_RULES or any(not isinstance(i, str) for i in paused):
        raise PolicyError('Invalid recovery marker.')
    if result.get('schema') == SCHEMA:
        if isinstance(result.get('revision'), bool) or not isinstance(result.get('revision'), int) or result['revision'] < 0:
            raise PolicyError('Invalid policy revision.')
        identifiers = []
        for item in result['rules']:
            if item.get('tier') == 'THREAT_EXCEPTION':
                if 'provider' in item or item.get('action') != 'allow' or not item.get('path', '').startswith('/') or not 1 <= int(item.get('port', 0)) <= 65535:
                    raise PolicyError('Invalid threat exception.')
                ipaddress.ip_address(item.get('ip'))
                identifiers.append(rule_id(item))
                continue
            normalized = normalize(item, item.get('uid') or 0, existing=item, current_time=item.get('updated_at', time.time()))
            if normalized != item:
                raise PolicyError('Stored network rule is not canonical.')
            identifiers.append(item['id'])
        if len(set(identifiers)) != len(identifiers):
            raise PolicyError('Duplicate rule identifiers.')
    else:
        legacy = result.get('rules', [])
        legacy = sorted(legacy, key=lambda r: (r.get('path') != '*', bool(r.get('host') or r.get('ip') or r.get('port'))), reverse=True)
        rules = []
        for item in legacy:
            if item.get('tier') == 'THREAT_EXCEPTION':
                rules.append(dict(item, id=rule_id(item)))
                continue
            destinations = []
            for key, kind in (('host', 'host'), ('ip', 'ip')):
                if item.get(key):
                    destinations.append({'kind': kind, 'value': item[key]})
            if item.get('host') and item.get('ip'):
                destinations = [{'kind': 'ip', 'value': item['ip']}]
            migrated = normalize({'id': rule_id(item), 'path': item.get('path'), 'name': item.get('name') or 'Migrated network rule',
                                  'action': 'allow' if item.get('action') == 'allow' else 'deny', 'scope': 'system',
                                  'all_applications': item.get('path') == '*',
                                  'protocols': ['any'],
                                  'dns_exception': item.get('action') == 'allow' and item.get('port') in (53, 853),
                                  'required_host': item.get('host') if item.get('ip') else None,
                                  'ports': [item['port']] if item.get('port') else [], 'destinations': destinations}, 0, current_time=0)
            if item.get('duration', 'always') != 'always':
                migrated['enabled'] = migrated['action'] != 'allow'
                migrated['description'] = 'Legacy temporary scope: choose a new lifetime before enabling.'
            rules.append(migrated)
        result.update(schema=SCHEMA, revision=0, rules=rules)
    if len(result['rules']) > MAX_RULES:
        raise PolicyError('The policy limit is 1,024 rules; no existing rule was removed.')
    return result


def policy_digest(policy):
    """Compare normalized content within a revision, including restored files."""
    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


NETWORK_CHECKPOINT = Path('/var/lib/greyward/network-continuity/current.json')


class PolicyStore:
    def __init__(self, path, *, anchor=None):
        self.path = Path(path)
        # A separate tmpfiles subvolume survives a root snapshot rollback.
        # Only the writer has a writable mount. Do not copy permissions here.
        self.anchor = (NETWORK_CHECKPOINT
                       if self.path == POLICY_PATH else anchor)
        self.last_good = None
        self.error = None
        self.signature = None
        self.backup_error = None

    def verify_checkpoint(self, policy):
        # Recovery must never settle an interrupted write or bootstrap trust.
        before = self._anchor_signature()
        if not before or policy.get('firewall_pending'):
            raise PolicyError('No settled checkpoint.')
        self._accept(policy, recovery=True)
        if before != self._anchor_signature():
            raise PolicyError('Checkpoint changed during review.')

    def _anchor_signature(self):
        if self.anchor is None:
            return None
        try:
            info = self.anchor.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o077 or info.st_size > 512:
            raise PolicyError('Untrusted network continuity record.')
        return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size

    def _accept(self, policy, *, recovery=False):
        if self.anchor is None:
            return
        if self._anchor_signature() is None:
            if policy.get('continuity') or recovery:
                raise PolicyError('Missing network continuity record.')
            return
        record = json.loads(self.anchor.read_bytes())
        if (not isinstance(record, dict) or set(record) != {'schema', 'current', 'pending'}
                or record['schema'] != 1):
            raise PolicyError('Unreadable network continuity record.')
        digest = policy_digest(policy)
        pending = record['pending']
        # A pending write may already have committed a revocation. A
        # restored old primary cannot prove the rename never happened.
        expected = pending if pending is not None else record['current']
        if (recovery and pending is not None) or digest != expected:
            raise ContinuityConflict('Network policy differs from the last verified transaction. Review required.')

    @staticmethod
    def _encode(policy):
        return (json.dumps(policy, sort_keys=True, separators=(',', ':')) + '\n').encode()

    def _recovery_bytes(self, policy):
        # Keep the regular policy shape for older readers. Only copies from
        # the invalidation-before-commit protocol qualify for cold recovery.
        return self._encode(dict(policy, recovery_sha256=hashlib.sha256(self._encode(policy)).hexdigest()))

    def _recovery(self):
        with self.path.with_suffix('.last-good.json').open('rb') as stream:
            raw = stream.read(MAX_BYTES + 129)
        if len(raw) > MAX_BYTES + 128:
            raise PolicyError('Oversized recovery policy.')
        value = json.loads(raw)
        checksum = value.pop('recovery_sha256', None) if isinstance(value, dict) else None
        if not checksum or checksum != hashlib.sha256(self._encode(value)).hexdigest():
            raise PolicyError('Unverified or interrupted policy recovery copy.')
        return migrate(value)

    def _anchor(self, policy, pending=None):
        if self.anchor is None:
            return
        directory = self.anchor.parent
        for parent in (directory, *directory.parents):
            info = parent.lstat()
            if info.st_uid or info.st_mode & 0o022 or not stat.S_ISDIR(info.st_mode):
                raise PolicyError('Unsafe network continuity directory.')
        value = {'schema': 1, 'current': policy_digest(policy),
                 'pending': policy_digest(pending) if pending else None}
        if self._anchor_signature() and json.loads(self.anchor.read_bytes()) == value:
            if self.backup_error:
                sync_directory(directory)
            return
        publish_json(self.anchor, value)
        if self._anchor_signature() is None or json.loads(self.anchor.read_bytes()) != value:
            raise PolicyError('Network continuity readback failed.')

    def read(self, copy_result=True):
        with _LOCK:
            try:
                info = self.path.stat()
                signature = (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size, self._anchor_signature())
                if self.last_good is not None and self.signature == signature and self.error is None:
                    return copy.deepcopy(self.last_good) if copy_result else self.last_good
                with self.path.open('rb') as stream:
                    data = stream.read(MAX_BYTES + 1)
                if len(data) > MAX_BYTES:
                    raise PolicyError('Network policy exceeds its size limit.')
                decoded = json.loads(data)
                if not isinstance(decoded, dict) or 'rules' not in decoded or 'recovery_sha256' in decoded:
                    raise PolicyError('Invalid primary policy.')
                policy = migrate(decoded)
                self._accept(policy)
                self.last_good, self.error = copy.deepcopy(policy), None
                self.signature = signature
                return policy
            except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError) as error:
                self.error = str(error)
                # A warm reader may have missed a revocation. Never resurrect
                # its private cache when a newer commit is indeterminate.
                self.signature = self.last_good = None
                if isinstance(error, ContinuityConflict):
                    raise
                try:
                    backup = self._recovery()
                    self._accept(backup, recovery=True)
                    return backup
                except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError) as backup_error:
                    raise PolicyError('Network policy unavailable; no verified recovery copy.') from backup_error

    @contextlib.contextmanager
    def locked(self):
        with _LOCK:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(self.path) + '.lock', os.O_CREAT | os.O_RDWR, 0o600)
            try:
                if os.name == 'posix':
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX)
                yield self.read()
            finally:
                os.close(fd)

    def write(self, policy, expected_revision):
        previous = self.read()
        if self.error:
            raise PolicyError('Policy recovery is read-only. Repair the primary before editing.')
        if previous['revision'] != expected_revision:
            raise PolicyError('Policy changed. Review the current rules before applying again.')
        candidate = migrate(policy)
        candidate['revision'] = expected_revision + 1
        if self.anchor is not None:
            candidate['continuity'] = 1
        data = (json.dumps(candidate, sort_keys=True, separators=(',', ':')) + '\n').encode()
        if len(data) > MAX_BYTES:
            raise PolicyError('Policy exceeds its size limit; no rules were changed.')
        backup = self.path.with_suffix('.last-good.json')
        # Invalidate the previous grants durably BEFORE committing a revocation.
        self.backup_error = 'Recovery verification pending.'
        self._replace(backup, b'')
        self._sync_directory()
        self._anchor(previous, candidate)
        self._replace(self.path, data)
        self.last_good = copy.deepcopy(candidate)
        self.signature = None
        try:
            self._sync_directory()
            self._anchor(candidate)
            self._replace(backup, self._recovery_bytes(candidate))
            self._sync_directory()
            if self._recovery() != candidate:
                raise OSError('Recovery verification failed')
        except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
            # The primary rename is visible. Returning an unapplied result
            # here would let callers roll providers back against new policy.
            self.backup_error = 'Policy saved, but its recovery copy could not be refreshed durably.'
        else:
            self.backup_error = None
        return candidate

    def seed_recovery(self):
        with self.locked() as policy:
            if self.error is not None:
                # Restore only a separately witnessed committed generation.
                # Never reconstruct native firewall changes from a journal.
                if self.anchor is None or policy.get('firewall_pending'):
                    return False
                self._accept(policy, recovery=True)
                self._replace(self.path, self._encode(policy))
                self._sync_directory()
                if self.read() != policy or self.error:
                    return False
            backup = self.path.with_suffix('.last-good.json')
            try:
                self._anchor(policy)
            except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
                self.backup_error = 'Network continuity checkpoint could not be verified.'
                return False
            try:
                if self._recovery() == policy:
                    if self.backup_error:
                        self._sync_directory()
                    self.backup_error = None
                    return True
            except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
                pass
            try:
                self._replace(backup, self._recovery_bytes(policy))
                self._sync_directory()
                if self._recovery() != policy:
                    raise OSError('Recovery verification failed')
            except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
                self.backup_error = 'The policy recovery copy could not be verified.'
                return False
            self.backup_error = None
            return True

    @staticmethod
    def _replace(target, content):
        fd, temporary = tempfile.mkstemp(prefix='.network-', dir=target.parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporary)

    def _sync_directory(self):
        fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
