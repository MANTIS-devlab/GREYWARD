"""Bounded execution/export round-trip probes, independent of risk scoring."""
from collections import OrderedDict

class ProbeTracker:
    MAX_AGE = 40

    def __init__(self):
        self.pending = OrderedDict()
        self.verified_at = None
        self.latency = None
        self.matches = 0
        self.sent = 0
        self.reset()

    def reset(self):
        self.pending.clear()
        self.verified_at = self.latency = None
        self.last_match = self.consecutive = 0

    def confirmed(self, now):
        return self.consecutive >= 2 and self.status(now)['probe_state'] == 'VERIFIED'


    def issue(self, pid, now):
        self.sent += 1
        self.pending.pop(pid, None)
        self.pending[pid] = (now, self.sent)
        while self.pending and (len(self.pending) > 8 or now-next(iter(self.pending.values()))[0] > self.MAX_AGE):
            self.pending.popitem(last=False)

    def observe(self, raw, now):
        process = (raw.get('process_exec') or {}).get('process') or {}
        pid = process.get('pid')
        if pid not in self.pending or process.get('uid') != 0 or process.get('binary') != '/usr/bin/true':
            return False
        sent, sequence = self.pending[pid]
        if not 0 <= now-sent <= self.MAX_AGE or sequence <= self.last_match:
            return False
        # A retained record for a reused PID is not a fresh probe response.
        from .process_identity import event_time
        import time
        observed = event_time(raw.get('time'))
        if observed is None or abs((time.time()-now+sent)-observed) > 5:
            return False
        self.pending.pop(pid)
        # Count consecutive issued probes, independent of reader ticks and batches.
        extends = (self.verified_at is not None and 0 <= now-self.verified_at <= self.MAX_AGE
                   and sequence == self.last_match + 1)
        self.consecutive = self.consecutive + 1 if extends else 1
        self.last_match = sequence
        self.verified_at = now
        self.latency = max(0, now-sent)
        self.matches += 1
        return True

    def status(self, now):
        fresh = self.verified_at is not None and 0 <= now-self.verified_at <= self.MAX_AGE
        return {'probe_state': 'VERIFIED' if fresh else 'PENDING' if self.sent < 2 else 'MISSING',
                'probe_matches': self.matches, 'probe_sent': self.sent,
                'probe_latency_seconds': round(self.latency, 3) if self.latency is not None else None}
