"""Compare installed policy writer semantics in a disposable root namespace.

Expose one version's security-context on PYTHONPATH. Uses a new directory
under /root for each scenario. Never calls a live provider or uses host policy.
"""
import json
from pathlib import Path
import tempfile

from greyward_security_context.network_rules import PolicyError, PolicyStore


def observe(store):
    try:
        return store.read()["default_action"]
    except PolicyError:
        return "refused"


def exercise(directory, mode):
    path = directory / "policy.json"
    backup = path.with_suffix(".last-good.json")
    witnessed = hasattr(PolicyStore, "verify_checkpoint")

    def open_store():
        return PolicyStore(path, anchor=directory / "checkpoint") if witnessed else PolicyStore(path)

    path.write_text('{"rules":[],"default_action":"allow"}')
    writer = open_store()
    writer.seed_recovery()
    previous = path.read_bytes(), backup.read_bytes()
    warm = open_store()
    assert observe(warm) == "allow"
    class Interrupted(Exception):
        pass

    if mode == "interrupted":
        replace = writer._replace

        def interrupt_after_rename(target, content):
            replace(target, content)
            if target == path:
                raise Interrupted

        writer._replace = interrupt_after_rename
    try:
        with writer.locked() as policy:
            writer.write(dict(policy, default_action="deny"), policy["revision"])
    except Interrupted:
        assert mode == "interrupted"
    else:
        assert mode != "interrupted"
    assert observe(open_store()) == "deny"
    if mode in ("replay", "interrupted"):
        path.write_bytes(previous[0])
        backup.write_bytes(previous[1])
    else:
        path.write_bytes(b"{")
        if mode == "both_damaged":
            backup.write_bytes(b"{")
    cold = open_store()
    result = {"warm": observe(warm), "cold": observe(cold)}
    try:
        cold.seed_recovery()
    except PolicyError:
        pass
    fresh = open_store()
    result["after_restart"] = observe(fresh)
    result["primary_repaired"] = result["after_restart"] == "deny" and not fresh.error
    if witnessed:
        expected = "deny" if mode == "primary_damaged" else "refused"
        assert result == dict(warm=expected, cold=expected, after_restart=expected,
                              primary_repaired=(expected == "deny")), result
    return result


if __name__ == "__main__":
    for scenario in ("primary_damaged", "both_damaged", "replay", "interrupted"):
        with tempfile.TemporaryDirectory(dir="/root") as root:
            print(json.dumps({scenario: exercise(Path(root), scenario)}))
