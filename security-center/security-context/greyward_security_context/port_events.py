"""Small, account-scoped port observations. A notice is never permission."""
import hashlib
import ipaddress
import json
import os
import re
import time
from pathlib import Path

from .notice_copy import local
from .process_identity import grant_generation

WINDOW = 300
QBIT = "/app/bin/qbittorrent"


def block_title(bind):
    return (local("Listening port blocked", "Port d’écoute bloqué") if bind else
            local("Outgoing connection blocked", "Connexion sortante bloquée"))


def reference(*fields):
    return "port-" + hashlib.sha256(json.dumps(fields).encode()).hexdigest()[:32]


def listening_event(avc, syscall):
    """Only join kernel audit records for the same failed bind."""
    if not (avc.get('_TRANSPORT') == syscall.get('_TRANSPORT') == 'audit'
            and str(avc.get('_AUDIT_TYPE')) == '1400' and str(syscall.get('_AUDIT_TYPE')) == '1300'
            and avc.get('_BOOT_ID') and avc['_BOOT_ID'] == syscall.get('_BOOT_ID')
            and avc.get('_AUDIT_ID') and avc['_AUDIT_ID'] == syscall.get('_AUDIT_ID')
            and avc.get('_PID') and avc['_PID'] == syscall.get('_PID')
            and str(avc.get('_AUDIT_FIELD_PERMISSIVE')) == '0'
            and syscall.get('_AUDIT_FIELD_SUCCESS') == 'no'
            and str(syscall.get('_AUDIT_FIELD_EXIT')) == '-13'
            and str(syscall.get('_AUDIT_FIELD_SYSCALL')) == '49'
            and syscall.get('_AUDIT_FIELD_ARCH') == 'c000003e'
            and re.match(r'^AVC avc:\s+denied\s+\{ name_bind \}', str(avc.get('MESSAGE','')))
            and str(syscall.get('_UID')) == str(syscall.get('_AUDIT_LOGINUID')) == str(syscall.get('_EUID'))):
        return None
    proto = {'tcp_socket':'tcp', 'udp_socket':'udp'}.get(avc.get('_AUDIT_FIELD_TCLASS'))
    path = syscall.get('_EXE', '')
    try:
        uid, port = int(syscall['_UID']), int(avc['_AUDIT_FIELD_SRC'])
        stamp = avc['__MONOTONIC_TIMESTAMP'].timestamp.total_seconds()
    except (KeyError, ValueError, TypeError, AttributeError):
        return None
    if not (proto and 1000 <= uid < 65534 and 0 < port <= 65535
            and isinstance(path, str) and path.startswith('/') and len(path) <= 512 and path.isprintable()):
        return None
    return dict(ref=reference(str(avc['_BOOT_ID']), uid, path, proto, port, 'bind'), uid=uid,
                kind='bind', path=path, protocol=proto, port=port, stamp=stamp)


def read_listeners():
    from systemd import journal
    rows = {}
    joined = set()
    cutoff = time.monotonic() - WINDOW
    with journal.Reader(flags=journal.LOCAL_ONLY | journal.SYSTEM) as reader:
        reader.this_boot()
        reader.add_match(_TRANSPORT='audit', _AUDIT_TYPE='1400', _AUDIT_FIELD_PERMISSIVE='0')
        reader.add_match(_AUDIT_FIELD_TCLASS='tcp_socket')
        reader.add_match(_AUDIT_FIELD_TCLASS='udp_socket')
        reader.seek_tail()
        for _ in range(64):
            avc = reader.get_previous()
            if not avc or avc['__MONOTONIC_TIMESTAMP'].timestamp.total_seconds() < cutoff:
                break
            if 'name_bind' not in str(avc.get('MESSAGE','')) or not avc.get('_AUDIT_ID'):
                continue
            signature = (avc.get('_PID'), avc.get('_AUDIT_FIELD_TCLASS'), avc.get('_AUDIT_FIELD_SRC'))
            if signature in joined:
                continue
            with journal.Reader(flags=journal.LOCAL_ONLY | journal.SYSTEM) as peer:
                peer.this_boot()
                peer.add_match(_TRANSPORT='audit', _AUDIT_TYPE='1300', _AUDIT_ID=str(avc['_AUDIT_ID']))
                peer.seek_tail()
                row = listening_event(avc, peer.get_previous())
            if row:
                rows.setdefault(row['ref'], row)
                joined.add(signature)
            if len(rows) >= 16:
                break
    return list(rows.values())


def outbound_event(request, selected, boot):
    uid, port = request.user_id, request.dst_port
    proto = str(request.protocol).lower().removesuffix('6')
    path = str(request.process_path)
    if (not 1000 <= uid < 65534 or not 1 <= port <= 65535 or proto not in ('tcp','udp')
            or not path.startswith('/') or not path.isprintable() or len(path) > 512
            or (selected or {}).get('tier') == 'THREAT'):
        return None
    try:
        ip = str(ipaddress.ip_address(request.dst_ip))
        if '%' in ip:
            return None
    except ValueError:
        return None
    # A shared interpreter or /app/bin name cannot identify one application.
    # Never supersede managed DNS, incident containment or system-wide rules.
    generation = None
    own_rule = (selected and selected.get("provider") == "application"
                and selected.get("lifetime") == "permanent" and selected.get("uid") == uid
                and selected.get("path") == path and selected.get("action") == "deny")
    managed = (bool(selected) and not own_rule) or port in (53, 853)
    if not managed:
        generation = grant_generation(path)
    return dict(ref=reference(boot, uid, path, proto, ip, port, generation), kind='connect',
                uid=uid, path=path, ip=ip, protocol=proto, port=port,
                stamp=time.monotonic(), generation=generation,
                managed=managed, rule_id=(selected or {}).get('id'))


def recent(rows, uid):
    now = time.monotonic()
    return [row for row in rows if isinstance(row, dict) and row.get('uid') == uid and
            type(row.get('stamp')) in (int, float) and
            0 <= now - row.get('stamp', -WINDOW) < WINDOW]


def notices(listeners, network):
    from .shell_experience import item, action
    result = []
    seen = set()
    for row in recent(listeners + network.get('port_requests', []), os.getuid()):
        name = 'qBittorrent' if row['path'] == QBIT else Path(row['path']).name[:65]
        bind = row['kind'] == 'bind'
        label = f"{row['protocol'].upper()} {row['port']}"
        group = (row['kind'], row['path'], row['protocol'], row['port'])
        if group in seen:
            continue
        seen.add(group)
        detail = (local(f"SELinux stopped {name} from listening on {label}. Review an alternative port.",
                        f"SELinux a empêché {name} d’écouter sur {label}. Choisissez un autre port.")
                  if bind else local(f"{name} could not reach {row['ip']} on {label}.",
                                     f"{name} n’a pas pu joindre {row['ip']} sur {label}."))
        title = block_title(bind)
        result.append(item(row['ref'], 'port-request', 'WARNING', title, detail, 'network',
                           [action('open', local("Review port", "Examiner le port") if bind else local("Review access", "Examiner l’accès")),
                            action('dismiss', local("Keep blocked", "Maintenir le blocage"))], application=name,
                           review_ref=row['ref'], timeout_ms=45000))
        if len(result) == 6:
            break
    return result


def reviewed_rule(projection, uid, ref, policy):
    """Derive every grant field from root evidence, never notification text."""
    from .network_rules import PolicyError, policy_digest, matches
    from types import SimpleNamespace
    source = next((r for r in recent(projection.get('port_requests', []), uid)
                   if r['ref'] == ref and r['kind'] == 'connect'), None)
    if (not source or not source.get('generation') or source.get('managed')
            or source['port'] in (53, 853) or source['protocol'] not in ('tcp', 'udp')
            or projection.get('opensnitch', {}).get('state') != 'OPERATING'
            or projection.get('policy_digest') != policy_digest(policy)
            or grant_generation(source['path']) != source['generation']):
        raise PolicyError('This request is no longer eligible. Retry the connection to review it again.')
    connection = SimpleNamespace(process_path=source['path'], user_id=uid, protocol=source['protocol'],
                                 dst_ip=source['ip'], dst_port=source['port'], dst_host='')
    matching = next((rule for rule in policy['rules'] if matches(rule, connection)), None)
    if matching:
        if (matching.get('id') != source.get('rule_id') or matching.get('uid') != uid
                or matching.get('lifetime') != 'permanent' or matching.get('action') != 'deny'
                or matching.get('path') != source['path']):
            raise PolicyError('The blocking rule changed. Review it in Network security.')
    elif source.get('rule_id') or policy.get('default_action') != 'deny':
        raise PolicyError('The original block no longer applies.')
    return {'path':source['path'], 'action':'allow', 'lifetime':'15m', 'scope':'user',
            'protocols':[source['protocol']], 'ports':[source['port']],
            'destinations':[{'kind':'ip','value':source['ip']}],
            'name':'Temporary access for ' + Path(source['path']).name[:55],
            'description':ref}
