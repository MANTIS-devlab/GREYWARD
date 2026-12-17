#!/usr/bin/python3 -I
"""Read-only installed acceptance after a quiescent migration or reboot.

Run as root with python3 -I. The optional --vpn-test queries only lab.test
in the isolated DNS peer fixture. Without it no external DNS query is issued.
--release checks a default installation with automatic updates enabled.
--require-worker additionally requires the on-demand folder authority to be
running. Neither flag activates it or modifies policies.
"""
import argparse
import socket
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, "/usr/lib/greyward-security-context")
from greyward_security_context import intelligence, network_rules, recovery


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=45).stdout.strip()


def state(name, method):
    service = "systems.mantis.greyward." + name
    raw = run("/usr/bin/busctl", "--auto-start=no", "--json=short", "call",
              service, "/" + service.replace(".", "/"), service, method)
    return json.loads(json.loads(raw)["data"][0])


def vpn_answer(dns):
    try:
        return _resolve_vpn(dns)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return False


def _resolve_vpn(dns):
    if dns.get("effective_policy") != "VPNOwned" or not dns.get("link"):
        return False
    # Ask normal routing, not a link-pinned query. Require a live network
    # answer for the reserved name on the same link as the VPN observation.
    index = socket.if_nametoindex(dns["link"])
    raw = run("/usr/bin/busctl", "--auto-start=no", "--json=short", "call",
              "org.freedesktop.resolve1", "/org/freedesktop/resolve1",
              "org.freedesktop.resolve1.Manager", "ResolveHostname", "isit",
              "0", "lab.test", str(socket.AF_INET), str((1 << 11) | (1 << 12)))
    answers, canonical, flags = json.loads(raw)["data"]
    return (canonical == "lab.test" and bool(flags & (1 << 23))
            and answers == [[index, socket.AF_INET, [192, 0, 2, 17]]]
            and socket.if_nametoindex(dns["link"]) == index)


PROVIDERS = {"greyward-" + name + ".service" for name in (
    "application-security-workflows", "clamav-scan", "history-evidence",
    "intelligence-provider", "opensnitch-policy", "opensnitch-control-plane",
    "secure-dns", "intelligence-sensor",
)}
FOLDER = "greyward-folders.service"
INTERLOCK = ("/usr/bin/flock -s -n /run/lock/greyward-offline-prepare.lock "
             "/usr/bin/test ! /system-update -ef /usr/lib/sysimage/libdnf5/offline")


def unit(name, *fields):
    raw = run("/usr/bin/systemctl", "show", "--all", name, "--property",
              ",".join(("LoadState", "NeedDaemonReload", "ActiveState", *fields)))
    return dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)


def loaded(info):
    return info.get("LoadState") == "loaded" and info.get("NeedDaemonReload") == "no"


def folder_worker(info):
    pid = int(info["MainPID"])
    if info["ActiveState"] == "inactive" and pid == 0 and info["Result"] == "success":
        return "idle"
    if info["ActiveState"] != "active" or pid <= 1:
        return "unverified"
    process = Path("/proc") / str(pid)
    status = dict(line.split(":", 1) for line in (process / "status").read_text().splitlines())
    if ((process / "exe").readlink() == Path("/usr/libexec/greyward-folders")
            and (process / "attr/current").read_bytes().rstrip(b"\0\n")
            == b"system_u:system_r:greyward_folders_t:s0"
            and status["NoNewPrivs"].strip() == "1" and status["Seccomp"].strip() == "2"
            and all(int(status[k], 16) == 12 for k in ("CapEff", "CapPrm", "CapBnd"))
            and int(status["CapAmb"], 16) == 0
            and unit(FOLDER, "MainPID")["MainPID"] == info["MainPID"]):
        return "verified"
    return "unverified"


def release_checks(require_worker):
    seat = "greyward-seat-upgrade.service"
    auth = "greyward-sync-auth-dbus.service"
    greeter = unit("greetd.service", "Requires", "After")
    recovery = "greyward-login-recovery.service"
    upgrade = unit(seat, "Result", "Before", "ExecStart", "OnFailure")
    sync = unit(auth, "Result", "OnFailure", "ExecMainStartTimestampMonotonic")
    notice = unit(recovery, "TTYPath", "StandardOutput")
    timer = unit("greyward-auto-update.timer", "SubState", "UnitFileState", "NextElapseUSecRealtime")
    pk = unit("packagekit.service", "ExecCondition")
    root = Path("/var/lib/greyward/application-security/installation")
    folder = unit(FOLDER, "MainPID", "Result", "BusName", "CapabilityBoundingSet", "ProtectSystem",
                  "NoNewPrivileges", "PrivateNetwork", "MemoryDenyWriteExecute", "RestrictAddressFamilies")
    worker = folder_worker(folder)
    pk_absent = (pk["LoadState"] == "not-found" and pk["ActiveState"] == "inactive"
                 and not Path("/usr/libexec/packagekitd").exists())
    checks = {
        "seat_order": (all(loaded(item) for item in (upgrade, sync, greeter, notice))
                       and all(recovery in item["OnFailure"].split() for item in (upgrade, sync))
                       and notice["StandardOutput"] == "tty" and notice["TTYPath"] == "/dev/tty1"
                       and all({seat, auth} <= set(greeter[k].split()) for k in ("Requires", "After"))
                       and {auth, "greetd.service"} <= set(upgrade["Before"].split())
                       and "argv[]=/usr/libexec/greyward-migrate-protected-dms-shell --pending-upgrade ;"
                       in upgrade["ExecStart"]),
        "seat_settled": (sync["Result"] == upgrade["Result"] == "success"
                         and int(sync.get("ExecMainStartTimestampMonotonic") or 0) > 0
                         and (root / "transaction.json").is_file()
                         and not any(p.exists() or p.is_symlink() for p in (
                             Path("/usr/lib/greyward/.dms-migration-work"),
                             Path("/usr/lib/greyward/.application-security.greyward-publish")))
                         and not {p.name for p in root.iterdir()} & {
                             ".seat-upgrade.json", ".seat-publication.json", ".auth-dbus-sync.json"}),
        "offline_guard": pk_absent or (loaded(pk) and
                         f"argv[]={INTERLOCK} ; ignore_errors=no ;" in pk["ExecCondition"]),
        # Running the RPM trial under the signing directory's private umask
        # can leave DNF advisory data unreadable after a successful install.
        "desktop_dnf_state": all(
            path.is_file() and not path.is_symlink() and path.stat().st_uid == 0
            and path.stat().st_mode & 0o777 == 0o644
            for path in (Path("/usr/lib/sysimage/libdnf5") / (name + ".toml")
                         for name in ("packages", "groups", "environments", "modules", "system", "nevras"))),
        "automatic_checks": (loaded(timer) and timer["UnitFileState"] == "enabled"
                             and timer["ActiveState"] == "active" and timer["SubState"] == "waiting"
                             and timer["NextElapseUSecRealtime"] not in ("", "n/a", "0")),
        "folder_unit": (loaded(folder) and folder["BusName"] == "systems.mantis.greyward.Folders1"
                        and folder["NoNewPrivileges"] == folder["PrivateNetwork"]
                        == folder["MemoryDenyWriteExecute"] == "yes"
                        and folder["ProtectSystem"] == "strict"
                        and folder["RestrictAddressFamilies"] == "AF_UNIX"
                        and set(folder["CapabilityBoundingSet"].split())
                        == {"cap_dac_read_search", "cap_fowner"}),
        "folder_lifecycle": worker == "verified" or (worker == "idle" and not require_worker),
    }
    return checks, {"folder_worker": worker, "packagekit_present": not pk_absent}


def inspect(vpn_test=False, release=False, require_worker=False):
    report = json.loads(run("/usr/libexec/greyward-runtime-boundary-check", "--extended", "--report"))
    services = {row["unit"]: row for row in report["services"]}
    sensor = services["greyward-intelligence-sensor.service"]
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    links = intelligence.attested_policy_links(sensor.get("pid", 0), boot)
    dns = state("SecureDns1", "GetState")
    engine = state("OpenSnitchPolicy1", "GetPolicySummary")
    policy = network_rules.PolicyStore(network_rules.POLICY_PATH)
    policy.verify_checkpoint(policy.read())
    fallback = json.loads(Path("/run/greyward-opensnitch/daemon-config.json").read_text())
    checks = {
        "fallback_config": (fallback.get("DefaultAction") == "deny"
                            and fallback.get("DefaultDuration") == "once"
                            and fallback.get("FwOptions", {}).get("QueueBypass") is False
                            and fallback.get("InterceptUnknown") is True),
        "confinement": (report["all_domains_verified"] is True and PROVIDERS <= services.keys()
                        and len(services) == len(report["services"])),
        "sensor_startup": links == {"persistence": True, "outbound": True},
        "network_daemon": run("/usr/bin/systemctl", "is-active", "opensnitch.service") == "active",
        "network_policy": engine.get("ok") is True and not engine.get("recovery_degraded")
                          and engine.get("state") == "LOADED",
        "dns_copy": dns.get("continuity") in ("CURRENT", "REPAIRED"),
        "dns_observation": bool(dns.get("resolver")) and (
            dns.get("effective_policy") == "NetworkDefault"
            or (dns.get("effective_policy") == "SecureProvider" and dns.get("encryption") == "Enabled"
                and dns.get("validation") == "Enabled")
            or (dns.get("effective_policy") == "VPNOwned" and dns.get("dns_owner_observed") == "VPN"
                and dns.get("tunnel_detected") is True)),
        "encrypted_checkpoints": all(recovery._checkpoint_volume(path.parent)
                                     for path in (policy.anchor, recovery.DNS_CHECKPOINT)),
    }
    details = {}
    if release or require_worker:
        extra, details = release_checks(require_worker)
        checks.update(extra)
    if vpn_test:
        checks["vpn_dns_answer"] = vpn_answer(dns)
    return {**details, "ok": all(checks.values()), "checks": checks, "domains_failed": report["unverified_domains"],
            "network_state": engine.get("state"), "resolver_state": dns.get("effective_policy")}


if __name__ == "__main__":
    try:
        parser = argparse.ArgumentParser()
        parser.add_argument("--vpn-test", action="store_true")
        parser.add_argument("--release", action="store_true")
        parser.add_argument("--require-worker", action="store_true")
        result = inspect(**vars(parser.parse_args()))
    except (OSError, KeyError, ValueError, TypeError, IndexError, recovery.RecoveryError,
            subprocess.SubprocessError) as error:
        result = {"ok": False, "error": str(error)[:300]}
    print(json.dumps(result, sort_keys=True))
    raise SystemExit(0 if result["ok"] else 1)
