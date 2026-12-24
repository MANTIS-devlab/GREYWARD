"""Decorate firewall decisions without replacing their outcome or guessing process identity."""
import copy
import re
import time
from . import intelligence_client, feodo
from .intelligence import network_assessment, WINDOW
from .process_identity import event_time
from .network_patterns import evaluate
_cache={}

def process_key(event):
    details = event.get("details")
    key = event.get("process_key") or (details.get("process_key") if isinstance(details, dict) else None)
    if isinstance(key, str) and re.fullmatch("[0-9a-f]{40}", key):
        return key
    return None


def evidence_at(event, rows, timestamps=None):
    """Match the latest exact instance observation available at connection time."""
    key = process_key(event)
    when = event_time(event.get("occurred_at"))
    if not key or when is None or not isinstance(rows, list):
        return None
    latest = None
    ambiguous = False
    for row in rows:
        if not isinstance(row, dict) or row.get("process_key") != key:
            continue
        if row.get("source") != "TETRAGON_KERNEL" or row.get("attribution") != "EXACT_EXEC_ID":
            continue
        if event.get("actor_uid") is not None and row.get("uid") != event["actor_uid"]:
            continue
        raw = row.get("occurred_at")
        if not isinstance(raw, str):
            continue
        if timestamps is None:
            at = event_time(raw)
        else:
            if raw not in timestamps:
                timestamps[raw] = event_time(raw)
            at = timestamps[raw]
        if at is None or not 0 <= when - at <= WINDOW:
            continue
        if latest is None or at > latest[0]:
            latest = (at, row)
            ambiguous = False
        elif at == latest[0] and any(row.get(k) != latest[1].get(k)
                                    for k in ('binary', 'exec_id', 'event_id')):
            ambiguous = True
    if not latest or ambiguous:
        return None
    # execve retains the PID and birth ticks. Never fall back to an older
    # observation after seeing a conflicting executable on this instance.
    if event.get("executable") and latest[1].get("binary") != event["executable"]:
        return None
    return latest[1]


def decorate(events, observations=None, context_partial=False):
    patterns=evaluate(observations if observations is not None else events)
    keys=tuple(sorted({key for event in events if (key := process_key(event))}))[:64]
    now=time.monotonic()
    cached=_cache.get(keys)
    if cached and now-cached[0]<5: value=cached[1]
    else:
        # A pre-upgrade provider ignores the view and still honors limit.
        value=intelligence_client.snapshot({'view':'process_assessments','process_keys':list(keys),'limit':1})
        _cache.clear();_cache[keys]=(now,value)
    reputation=feodo.load_snapshot()
    # Build once per page. The decision provider still evaluates its own feed.
    index = None
    if feodo.snapshot_usable(reputation):
        index = {(entry['ip'],entry['port']) for entry in reputation.get('indicators', [])
                 if isinstance(entry,dict) and isinstance(entry.get('ip'),str)
                 and type(entry.get('port')) is int}
    result=[]
    timestamps = {}  # Only for this page, never across boots or clock changes.
    for item in events:
        event=copy.deepcopy(item)
        key = process_key(event)
        observed = (value.get('process_assessments') or {}).get(key, [])
        process = evidence_at(event, observed, timestamps)
        destination=event.get('destination') or {}
        if isinstance(event.get('threat'), dict) and event['threat'].get('provider') == 'feodo-recommended':
            event.pop('threat')
        event['behavioral']=network_assessment(event,process,value.get('sensor'),reputation,patterns.get(event.get('event_id')), indicator_index=index)
        assessment = event['behavioral']
        if assessment.get('indicator_match'):
            event['threat']={'provider':'feodo-recommended','ip':destination.get('ip')}
        if process and assessment.get('coverage', {}).get('process') == 'KERNEL_PROCESS_INSTANCE':
            assessment['process_observed_at'] = process['occurred_at']
            if (event.get('actor_uid') == process.get('uid')
                    and event.get('executable') == process.get('binary')
                    and value.get('sensor', {}).get('state') == 'ACTIVE'):
                if process.get('runtime_identity'):
                    assessment['runtime_identity'] = process['runtime_identity']
                # A process may have many sockets. Never review a different
                # destination from the one selected in Network Activity.
                peer = process.get('destination')
                same_peer = peer is None or (isinstance(peer, dict)
                    and peer.get('ip') == destination.get('ip')
                    and peer.get('port') == destination.get('port'))
                if process.get('review_available') and same_peer:
                    assessment['response'] = {k: process.get(k) for k in ('event_id', 'occurred_at', 'binary', 'destination')}
                if process.get('file_link'):
                    assessment['file_link'] = dict(process['file_link'], event_id=process['event_id'])
        assessment['context_partial'] = bool(context_partial or (key and key not in keys))
        event['behavioral']['sensor_state']=(value.get('sensor') or {}).get('state','UNAVAILABLE')
        event['behavioral']['sensor_detail']=(value.get('sensor') or {}).get('detail','')
        event['behavioral']['historical_gaps']=(value.get('sensor') or {}).get('dropped',0)
        result.append(event)
    return result
