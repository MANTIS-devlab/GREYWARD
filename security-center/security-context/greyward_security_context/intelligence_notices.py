"""Read-only correlation notices through the existing DMS publisher."""
import re
import threading

from .incident_response import endpoint
from .shell_experience import item

class IncidentReviews:
    """Receipts belong to this session only. Lost state must surface the alert again."""
    def __init__(self):
        self._lock = threading.Lock()
        self._receipts = {}

    def mark(self, case_id, revision, snapshot):
        if not (re.fullmatch(r'incident-[0-9a-f]{24}', case_id)
                and re.fullmatch(r'[0-9a-f]{32}', revision)):
            return 'INVALID'
        if (snapshot.get('schema') != 'greyward.intelligence/v1'
                or snapshot.get('sensor', {}).get('state') not in ('ACTIVE', 'DEGRADED')):
            return 'UNAVAILABLE'
        cases = snapshot.get('incidents') or []
        if (len(cases) != 1 or cases[0].get('id') != case_id
                or cases[0].get('review_revision') != revision
                or cases[0].get('classification') not in ('SUSPICIOUS', 'HIGH_THREAT')
                or not any(e.get('incident_id') == case_id for e in snapshot.get('events', []))):
            return 'CHANGED'
        with self._lock:
            self._receipts.pop(case_id, None)
            self._receipts[case_id] = revision
            if len(self._receipts) > 256:
                self._receipts.pop(next(iter(self._receipts)))
        return 'REVIEWED'

    def annotate(self, snapshot):
        with self._lock:
            for case in snapshot.get('incidents', []):
                case['reviewed'] = bool(case.get('review_revision')) and (
                    self._receipts.get(case.get('id')) == case['review_revision'])
        return snapshot

    def pending(self, notices):
        with self._lock:
            return [n for n in notices if not (
                n.get('kind') == 'behavioral' and n.get('review_revision')
                and self._receipts.get(n.get('incident_ref')) == n['review_revision'])]


def incident_notices(snapshot, enabled=True):
    if not enabled:return []
    if snapshot.get('sensor',{}).get('state')=='STARTING':return [] # initial probes are not a failure alert
    if snapshot.get('sensor',{}).get('state') not in {'ACTIVE','DEGRADED'}:
        return [item('intelligence-unavailable','provider','WARNING','Behavioral observation unavailable','The local sensor cannot confirm behavioral coverage. Existing security controls are separate.','history',notification_stability_seconds=30)]
    # Match only an exact, currently reviewable socket observation. The policy
    # service independently resolves its owner and executable at preview/apply.
    candidates = {}
    if snapshot['sensor']['state'] == 'ACTIVE':
        for event in snapshot.get('events', []):
            if (event.get('review_available') is not True or not endpoint(event)
                    or not re.fullmatch(r'behavior-[0-9a-f]{32}', event.get('event_id') or '')):
                continue
            candidates.setdefault(event.get('incident_id'), event['event_id'])
    notices=[]
    for incident in snapshot.get('incidents',[]):
        if incident.get('reviewed') is True:continue
        if incident.get('state')!='ACTIVE' or incident.get('classification') not in {'SUSPICIOUS','HIGH_THREAT'}:continue
        score=incident.get('score')
        if not isinstance(score,int) or not 35<=score<=100:continue
        critical=incident['classification']=='HIGH_THREAT'
        reasons=[f.get('explanation','') for f in incident.get('factors',[]) if f.get('points',0)>=15]
        detail=f"{incident.get('application','Process')} · {incident.get('confidence','UNKNOWN')} confidence. " + (reasons[-1] if reasons else 'Review the observed evidence.')
        route='history'
        value=item('behavioral:'+incident['id'],'behavioral','CRITICAL' if critical else 'WARNING',
            f'{score}/100 · '+('High behavioral threat' if critical else 'Suspicious behavior'),detail+' No behavioral block was performed.',route)
        value.update(review_revision=incident.get('review_revision'), application=str(incident.get("application") or "")[:100],
            actions=[{"id": "open", "label": "Review incident"}], incident_ref=incident['id'],behavioral_score=score,behavioral_class=incident['classification'],
            icon='greyward-intelligence-'+str(score),notification_detail=detail+' Policy outcome: not established by this sensor. No behavioral block was performed.')
        if incident['id'] in candidates:
            value['network_event_ref'] = candidates[incident['id']]
        notices.append(value)
    # Recent quiet entries must not hide an older active high threat.
    notices.sort(key=lambda row: row['severity'] != 'CRITICAL')
    notices = notices[:16]
    if snapshot['sensor']['state']=='DEGRADED':
        notices.append(item('intelligence-degraded','provider','WARNING','Behavioral monitoring is limited',
            'Some activity may be missing. Review sensor health in Security History.','history',
            notification_stability_seconds=60))
    return notices
