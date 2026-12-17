"""Reviewed outbound deny only. Never infer authority from a risk score."""
import ipaddress
import re
import time
from pathlib import Path

from . import intelligence_client
from .network_rules import PolicyError
from .process_identity import event_time, generation, grant_generation, shared_runtime

WINDOW = 600


def file_link(node, parent, uid):
    """Only suggest an owner scan. Never use a pathname as proof of bytes."""
    for role, source in (('EXECUTABLE', node), ('PARENT', parent)):
        if (not source or source.get('actual_uid') != uid or source.get('uid') != uid
                or source.get('identity_conflict') or not source.get('process_key')):
            continue
        path = source['binary']
        if (path.startswith('/home/') and str(Path(path)) == path
                and '..' not in Path(path).parts and not path.endswith(' (deleted)')):
            return {'role': role, 'path': path}
    return None


def eligible(event, uid):
    when = event_time(event.get('occurred_at'))
    return (type(uid) is int and 1000 <= uid < 65534 and uid == event.get('uid') == event.get('euid')
            and event.get('source') == 'TETRAGON_KERNEL' and event.get('attribution') == 'EXACT_EXEC_ID'
            and when is not None and 0 <= time.time() - when <= WINDOW
            and re.fullmatch('incident-[0-9a-f]{24}', event.get('incident_id') or '')
            and re.fullmatch('[0-9a-f]{40}', event.get('process_key') or ''))


def endpoint(event):
    destination = event.get('destination')
    if event.get('kind') != 'process_kprobe' or not isinstance(destination, dict):
        return None
    port = destination.get('port')
    ip = destination.get('ip')
    if type(port) is not int or not 1 <= port <= 65535 or not isinstance(ip, str) or '%' in ip:
        return None
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if address.is_global and not address.is_multicast:
        return {'ip': str(address), 'port': port}
    return None


def incomplete_socket(event):
    return (event.get('channel') == 'NETWORK' or event.get('destination') is not None) and not endpoint(event)


def target(event):
    path = event.get('binary')
    if not isinstance(path, str) or (event.get('runtime_identity') or {}).get('kind') in {'SANDBOX_HINT', 'SCRIPT_PATH', 'DEPLOYMENT_PATH'}:
        return None
    if incomplete_socket(event):
        return None  # An incomplete socket must never widen to every destination.
    if shared_runtime(path):
        return generation(path) if endpoint(event) else None
    return grant_generation(path)


def capture(event, boot, launch_generation):
    if eligible(event, event['uid']):
        fingerprint = target(event)
        if fingerprint and fingerprint == launch_generation:
            event.update(review_version=2, host_generation=fingerprint, observation_boot=boot,
                         observed_uptime=time.clock_gettime(time.CLOCK_BOOTTIME))


def reviewable(event, uid, boot):
    return bool(not incomplete_socket(event) and event.get('review_version') == 2 and event.get('host_generation') and eligible(event, uid)
                and event.get('observation_boot') == boot
                and 0 <= time.clock_gettime(time.CLOCK_BOOTTIME) - event.get('observed_uptime', -WINDOW-1) <= WINDOW)


def verify(event, uid):
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if not reviewable(event, uid, boot) or event['host_generation'] != target(event):
        raise PolicyError('Incident evidence expired or the executable changed. Review current activity.')


def resolve(uid, identifier):
    if not isinstance(identifier, str) or not re.fullmatch('behavior-[0-9a-f]{32}', identifier):
        raise PolicyError('Choose an observed incident.')
    value = intelligence_client.snapshot({'response_event': identifier, 'owner_uid': uid}).get('response_event')
    if not isinstance(value, dict) or value.get('event_id') != identifier:
        raise PolicyError('Incident evidence unavailable. No rule was changed.')
    verify(value, uid)
    return value
