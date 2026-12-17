"""Run with python3 -I inside the disposable qualification guest only."""
from collections import Counter
from pathlib import Path
import json
import re
import subprocess
import time


def output(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()


def snapshot(groups):
    cpu = memory = 0
    threads = set()
    for path in groups:
        cpu += int((path / "cpu.stat").read_text().split()[1])
        memory += int((path / "memory.current").read_text())
        threads.update((path / "cgroup.threads").read_text().split())
    return cpu, memory, threads


def storage():
    return sum(int(row.split()[0]) for row in output(
        "du", "-sB1", "--exclude=*recovery*", "/var/lib/greyward", "/var/log/journal").splitlines())


def sample(seconds=30):
    units = output("systemctl", "list-units", "--plain", "--no-legend",
                   "--state=running", "greyward-*.service").splitlines()
    groups = [Path("/sys/fs/cgroup/system.slice") / row.split()[0] for row in units]
    trace = Path("/sys/kernel/tracing/instances/greyward-qualification")
    trace.mkdir()
    try:
        wake = trace / "events/sched/sched_wakeup"
        (trace / "tracing_on").write_text("0")
        (trace / "buffer_size_kb").write_text("4096")
        size = storage()
        cpu, memory, tids = snapshot(groups)
        if not tids:
            raise RuntimeError("No service threads")
        (wake / "enable").write_text("1")
        start = time.monotonic()
        (trace / "tracing_on").write_text("1")
        time.sleep(seconds)
        (trace / "tracing_on").write_text("0")
        elapsed = time.monotonic() - start
        end, mem, after = snapshot(groups)
        delta = storage() - size
        stats = [p.read_text() for p in (trace / "per_cpu").glob("cpu*/stats")]
        if not stats or any(re.search(r"(?:overrun|dropped events):\s*[1-9]", s) for s in stats):
            raise RuntimeError("Trace incomplete")
        hits = re.findall(r"sched_wakeup: .*? pid=(\d+) ", (trace / "trace").read_text())
        if not hits:
            raise RuntimeError("Missing scheduler evidence")
        counts = Counter(hits)
        by_service = {path.name: round(sum(counts[t] for t in
                      (path / "cgroup.threads").read_text().split()) / elapsed, 2)
                      for path in groups}
        return dict(by_service=by_service, units=len(units), threads=len(tids), churn=len(tids ^ after),
                    wakeups_s=round(sum(t in tids for t in hits) / elapsed, 2),
                    cpu_pct=round((end-cpu) / (10000*elapsed), 3),
                    memory_bytes=(mem + memory)//2, growth_bytes=delta)
    finally:
        trace.rmdir()


if __name__ == "__main__":
    print(json.dumps(sample()))
