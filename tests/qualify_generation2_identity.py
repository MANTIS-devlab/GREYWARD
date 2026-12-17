#!/usr/bin/python3 -I
"""Qualify installed execution projections without starting a desktop session.

Reads only new sensor records and replays the test children's exec events
through an isolated instance of the installed evaluator. Never exports raw
events. Deployment checks inspect system Flatpak files without running them.
"""
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import time
import tempfile

sys.path.insert(0, "/usr/lib/greyward-security-context")
from greyward_security_context import intelligence, process_identity as identity


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def project(sensor, commands, account, database):
    harness = intelligence.Intelligence(database)
    children = {}
    seen = {}
    try:
        for name, cmd in commands.items():
            task = subprocess.Popen(cmd, cwd="/", env={"HOME": "/nonexistent", "PATH": "/usr/bin",
                                    "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    user=account.pw_uid, group=account.pw_gid, extra_groups=[])
            children[task.pid] = (name, task)
        end = time.monotonic() + 8
        pending = b""
        while time.monotonic() < end and len(seen) < len(children):
            line = sensor.readline(262144)
            if not line:
                time.sleep(0.06)
                continue
            pending += line
            require(len(pending) <= 262144, "unbounded sensor record")
            if not line.endswith(b"\n"):
                continue
            event = json.loads(pending)
            pending = b""
            process = event.get("process_exec", {}).get("process", {})
            pid = process.get("pid")
            if pid not in children or process.get("uid") != account.pw_uid:
                continue
            name, _ = children[pid]
            require(not ({"arguments", "cwd", "environment"} & process.keys()), "unexpected private fields")
            result = harness.ingest(event)
            require(result and result["attribution"] == "EXACT_EXEC_ID", name)
            projected = result.get("runtime_identity", {}).get("kind", "HOST")
            require(projected in {
                "native": {"HOST"}, "interpreter": {"SHARED_RUNTIME"},
                "script": {"SCRIPT_PATH", "SHARED_RUNTIME"}, "launcher": {"SANDBOX_HINT"},
            }[name], (name, projected))
            if name == "native":
                require(identity.grant_generation(process["binary"]) and result.get("process_key"),
                        "live native process was not bound")
            else:
                require(not identity.grant_generation(process["binary"]), "unsafe grant")
            seen[name] = projected
        require(seen.keys() == commands.keys(), sorted(commands.keys() - seen.keys()))
        for name, task in children.values():
            require(task.wait(timeout=6) == 0, name)
        return seen
    finally:
        for _, task in children.values():
            if task.poll() is None:
                task.kill()
                task.wait()
        harness.db.close()


def deployments():
    inventory = subprocess.check_output(
        ["/usr/bin/flatpak", "list", "--system", "--app", "--columns=application,arch,branch,active"],
        text=True, timeout=15, cwd="/", env={"LC_ALL": "C", "PATH": "/usr/bin"})
    verified = 0
    for line in inventory.splitlines():
        app, arch, branch, revision = line.split()
        ref = Path("/var/lib/flatpak/app") / app / arch / branch
        commit = os.readlink(ref / "active")
        require(len(revision) >= 12 and commit.startswith(revision), "deployment changed")
        target = next((str(path) for path in sorted((ref / commit / "files/bin").iterdir())
                       if identity._owned_image(str(path))), None)
        require(target, "no suitable active deployment executable")
        node = {"flatpak_scope": app}
        identity.observe_execution(target, node, {}, intelligence.stamp())
        result = identity.observed_runtime(target, node)
        require(result["kind"] == "DEPLOYMENT_PATH" and result["revision"] == commit
                and result["scope"] == app and not identity.grant_generation(target), "deployment projection")
        conflicting = {"flatpak_scope": "org.example.Unrelated"}
        identity.observe_execution(target, conflicting, {}, intelligence.stamp())
        require(identity.observed_runtime(target, conflicting)["kind"] == "SANDBOX_HINT",
                "conflicting scope promoted")
        verified += 1
    require(verified > 0, "system deployment fixture required")
    return verified


def main():
    require(os.geteuid() == 0 and sys.flags.isolated, "run with python3 -I as root")
    account = pwd.getpwuid(1000)
    commands = {"native": ["/usr/bin/sleep", "4"],
                "interpreter": ["/usr/bin/python3", "-I", "-V"],
                "launcher": ["/usr/bin/flatpak", "--version"],
                "script": ["/usr/bin/firewall-cmd", "--help"]}
    with open("/var/lib/greyward/intelligence/sensor/events.jsonl", "rb") as sensor:
        sensor.seek(0, os.SEEK_END)
        with tempfile.TemporaryDirectory(dir="/run", prefix="gw-exec-qa-") as work:
            seen = project(sensor, commands, account, Path(work) / "scratch.sqlite")
    print(json.dumps({"observations": seen, "installed_deployments": deployments()}))


if __name__ == "__main__":
    main()
