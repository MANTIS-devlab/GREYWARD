"""Run with each checkout's security-context on PYTHONPATH. No live providers."""
import datetime as dt
import json
import resource
import statistics
import time

from greyward_security_context import network_intelligence as network

now = dt.datetime.now(dt.timezone.utc)
events = [
    dict(event_id=str(i), source="opensnitch-statistics", decision="ALLOWED",
         occurred_at=(now + dt.timedelta(seconds=i/10)).isoformat(),
         protocol="tcp", executable="/usr/bin/test-client", actor_uid=1000,
         process_key=f"{i % 64:040x}", destination=dict(ip="192.0.2.1", port=443))
    for i in range(120)
]
observations = {
    item["process_key"]: [dict(uid=1000, process_key=item["process_key"],
        binary=item["executable"], exec_id=str(index), event_id=str(index),
        source="TETRAGON_KERNEL", attribution="EXACT_EXEC_ID",
        score=index, occurred_at=(now - dt.timedelta(seconds=index)).isoformat())
        for index in range(8)] for item in events
}
network.intelligence_client.snapshot = lambda request: {
    "sensor":{"state":"ACTIVE"}, "process_assessments":observations}
for size in (0, 1024):
    feed = {"state":"READY" if size else "UNAVAILABLE", "last_successful_update":now.isoformat(),
            "indicators":[{"ip":f"198.18.{i//256}.{i%256}", "port":443} for i in range(size)]}
    network.feodo.load_snapshot = lambda: feed
    samples = []
    for _ in range(55):
        start = time.process_time_ns()
        rows = network.decorate(events)
        assert len(rows) == len(events)
        samples.append((time.process_time_ns()-start)/1e6)
    samples = samples[5:]
    print(json.dumps(dict(indicators=size,page_cpu_ms=round(statistics.median(samples), 3),
                          p95_ms=round(sorted(samples)[47], 3),
                          peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)))
