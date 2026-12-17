#!/usr/bin/env python3
"""Run --check-desktop as the desktop user for a read-only online check.

Run --helper PATH INSIDE Bazaar Flatpak for the isolated regression suite.

Uses private session buses, a Unix-socket-only GTK Broadway display and
disposable cache/config/data directories. It requires gtk4-broadwayd and network
access for the patched case. No app installation, host-policy
change or active-instance restart is performed. This is not an ISO acceptance.
"""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import shutil
import subprocess
import sys
import tempfile
import time

from gi.repository import GLib


@contextmanager
def private_display(env):
    # Preserve the Flatpak runtime namespace (including its certificate broker).
    # Use a unique Broadway display and a private Unix HTTP socket, never the
    # real compositor or a TCP listener.
    with tempfile.TemporaryDirectory(prefix="gw-bz-") as temporary:
        runtime = Path(GLib.get_user_runtime_dir())
        prior_sockets = set(runtime.glob("broadway*.socket"))
        display = ":" + str(1000 + secrets.randbelow(50000))
        env = {**env, "GDK_BACKEND": "broadway", "BROADWAY_DISPLAY": display}
        backend = subprocess.Popen(
            ["gtk4-broadwayd", "--unixsocket=" + str(Path(temporary) / "http.sock"), display],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        try:
            deadline = time.monotonic() + 5
            while not (set(runtime.glob("broadway*.socket")) - prior_sockets):
                if backend.poll() is not None:
                    raise AssertionError("private display failed: " + backend.communicate()[0])
                if time.monotonic() >= deadline:
                    raise AssertionError("private display socket did not become ready")
                time.sleep(0.05)
            yield env
        finally:
            backend.terminate()
            try:
                backend.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                backend.kill()
                backend.communicate()


def check_desktop(core):
    """Match Explore references to real AppStream groups after a desktop launch."""
    if os.geteuid() == 0:
        raise SystemExit("Run the desktop check as the graphical user.")
    def read_variant(name, signature):
        data = (core / name).read_bytes()
        value = GLib.Variant.new_from_bytes(GLib.VariantType.new(signature), GLib.Bytes.new(data), False)
        if not value.is_normal_form():
            raise SystemExit(f"Invalid Bazaar cache for {name}")
        return value

    explore = read_variant("flathub-cache", "a{sv}").unpack()
    categories = explore["categories"]
    listed = [app for category in categories for app in category.get("applications", [])]
    groups = read_variant("groups-cache", "aa{sv}")
    indexed = set()
    for i in range(groups.n_children()):
        group = groups.get_child_value(i)
        app_id = group.lookup_value("id", GLib.VariantType.new("s"))
        if app_id and group.lookup_value("title", GLib.VariantType.new("s")):
            indexed.add(app_id.get_string())
    available = len(indexed.intersection(listed))
    print(json.dumps({"day": explore["for-day"], "categories": len(categories),
                      "entries": len(listed), "unique": len(set(listed)), "indexed": available}))
    if not available or explore["for-day"] != time.strftime("%Y-%m-%d"):
        raise SystemExit("Online Explore is stale or no catalogue entry has local metadata")


def cache_state(path):
    if not path.is_file():
        return None
    raw = path.read_bytes()
    value = GLib.Variant.new_from_bytes(
        GLib.VariantType.new("a{sv}"), GLib.Bytes.new(raw), False
    )
    assert value.is_normal_form(), "invalid serialized Explore state"
    state = value.unpack()
    return {"date": state["for-day"], "categories": len(state["categories"]),
            "applications": sum(len(c.get("applications", ())) for c in state["categories"]),
            "sha256": hashlib.sha256(raw).hexdigest()}


def run_case(root, helper, name, seed=None):
    case = root / name
    for subdir in ("cache", "config", "data"):
        (case / subdir).mkdir(parents=True, mode=0o700)
    cache = case / "cache/io.github.kolunmi.Bazaar/core/flathub-cache"
    if seed is not None:
        # Preserve Bazaar's cache-version marker and related metadata as well
        # as Explore. Copying only Explore makes upstream discard the cache
        # as incompatible, independently of the GREYWARD startup check.
        shutil.copytree(seed, case / "cache", dirs_exist_ok=True)
    env = {**os.environ, "XDG_CACHE_HOME": str(case / "cache"),
           "XDG_CONFIG_HOME": str(case / "config"), "XDG_DATA_HOME": str(case / "data"),
           "GSETTINGS_BACKEND": "keyfile", "G_MESSAGES_DEBUG": "BAZAAR::FLATHUB"}
    # The preflight and the real application share only this scratch backend.
    child = """import os,subprocess,sys,time
subprocess.run(['gsettings','set','io.github.kolunmi.Bazaar','last-refresh-time',str(int(time.time()))],check=True)
if sys.argv[1] == '-':
    os.execvp('bazaar-daemon',['bazaar-daemon','--no-window-refresh'])
os.execvp('sh',['sh',sys.argv[1],'--no-window-refresh'])
"""
    started = time.monotonic()
    with private_display(env) as env:
        process = subprocess.Popen(
            ["dbus-run-session", "--", "python3", "-c", child, str(helper) if helper else "-"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            start_new_session=True,
        )
        try:
            log = process.communicate(timeout=90)[0]
        except subprocess.TimeoutExpired:
            # Only the new test process group, never the user's Bazaar/desktop.
            os.killpg(process.pid, signal.SIGTERM)
            log = process.communicate(timeout=5)[0]
            raise AssertionError(f"scratch case timed out: {name}\n{log[-4000:]}")
    assert process.returncode == 0, log[-4000:]
    state = cache_state(cache)
    result = {"case": name, "seconds": round(time.monotonic() - started, 3),
              "sync_started": "Syncing with flathub for day:" in log,
              "sync_done": "Done syncing flathub state" in log, "state": state}
    print(json.dumps(result), flush=True)
    if name == "after" and not result["sync_done"]:
        print(log[-7000:], file=sys.stderr, flush=True)
    return result, cache.read_bytes() if cache.exists() else None


def run_recovery_case(root, helper, seed, *, delayed=False, desktop=False):
    name = "desktop" if desktop else "delayed" if delayed else "running"
    case = root / name
    for subdir in ("cache", "config", "data"):
        (case / subdir).mkdir(parents=True, mode=0o700)
    cache = case / "cache/io.github.kolunmi.Bazaar/core/flathub-cache"
    shutil.copytree(seed, case / "cache", dirs_exist_ok=True)
    cache.unlink()
    env = {**os.environ, "XDG_CACHE_HOME": str(case / "cache"),
           "XDG_CONFIG_HOME": str(case / "config"), "XDG_DATA_HOME": str(case / "data"),
           "GSETTINGS_BACKEND": "keyfile", "G_MESSAGES_DEBUG": "BAZAAR::FLATHUB"}
    if desktop:
        # Match the environment inherited by scope launches from DMS.
        env.update(http_proxy="http://127.0.0.1:9", HTTP_PROXY="http://127.0.0.1:9",
                   NO_PROXY="localhost,127.0.0.1,::1", no_proxy="localhost,127.0.0.1,::1")
    child = """
import os
from pathlib import Path
import subprocess
import sys
import time

cache = Path(sys.argv[2])
delayed = sys.argv[3] == 'delayed'
subprocess.run(['gsettings', 'set', 'io.github.kolunmi.Bazaar',
                'last-refresh-time', str(int(time.time()))], check=True)
# The application may bootstrap itself, or delegate to the launcher. Exercise
# both a forwarded launch and a primary starting with a delayed settings write.
if sys.argv[3] == 'desktop':
    curated = Path(sys.argv[1]).with_name('greyward-privacy.yaml')
    args = ['--extra-curated-config', str(curated)] if curated.is_file() else []
    daemon = subprocess.Popen(['sh', sys.argv[1], *args])
elif delayed:
    shim = Path(sys.argv[4]) / 'gsettings'
    shim.write_text('#!/bin/sh\\nexit 0\\n')
    shim.chmod(0o700)
    daemon = subprocess.Popen(['sh', sys.argv[1]],
                              env={**os.environ, 'PATH': str(shim.parent) + ':' + os.environ['PATH']})
else:
    daemon = subprocess.Popen(['bazaar-daemon'])
try:
    check_owner = ['gdbus', 'call', '--session', '--timeout', '1',
                   '--dest', 'org.freedesktop.DBus',
                   '--object-path', '/org/freedesktop/DBus',
                   '--method', 'org.freedesktop.DBus.NameHasOwner',
                   'io.github.kolunmi.Bazaar']
    deadline = time.monotonic() + 15
    while subprocess.check_output(check_owner, text=True).strip() != '(true,)':
        assert daemon.poll() is None, 'initial daemon exited'
        assert time.monotonic() < deadline, 'initial daemon did not claim its bus name'
        time.sleep(.1)
    if sys.argv[3] == 'running':
        time.sleep(2)
        subprocess.run(['sh', sys.argv[1]], check=True, timeout=10)
    deadline = time.monotonic() + 150
    while not cache.is_file() or b'applications' not in cache.read_bytes():
        assert daemon.poll() is None, 'daemon was restarted'
        assert time.monotonic() < deadline, 'recovery did not fill Explore'
        time.sleep(.1)
finally:
    daemon.terminate()
    daemon.wait(timeout=5)
"""
    # A descendant retaining stdout must not turn a completed run into
    # a pipe-EOF timeout. The child still enforces the real cache deadline.
    with private_display(env) as env, tempfile.TemporaryFile(mode="w+") as output:
        process = subprocess.run(
            ["dbus-run-session", "--", "python3", "-c", child,
             str(helper), str(cache), name, str(case)],
            env=env, stdout=output, stderr=subprocess.STDOUT, text=True,
            timeout=200,
        )
        output.seek(0)
        assert process.returncode == 0, output.read()[-6000:]
    state = cache_state(cache)
    assert state and state["applications"] > 0, state
    print(json.dumps({"case": name, "state": state}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--helper", type=Path)
    mode.add_argument("--check-desktop", action="store_true")
    args = parser.parse_args()
    if args.check_desktop:
        app_id = "io.github.kolunmi.Bazaar"
        return check_desktop(Path.home() / ".var/app" / app_id / "cache" / app_id / "core")
    helper = args.helper.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="greyward-explore-native-",
                                     dir=GLib.get_user_cache_dir()) as temporary:
        root = Path(temporary)
        before, _ = run_case(root, None, "before")
        # --no-window-refresh is a forced refresh on newer Bazaar. Record the
        # baseline without requiring the historical 0.9.7 regression.
        if before["state"]:
            assert before["state"]["applications"] > 0
        after, saved = run_case(root, helper, "after")
        assert after["sync_done"] and after["state"]["applications"] > 0, after
        warm, unchanged = run_case(root, helper, "warm", root / "after/cache")
        assert warm["state"] and warm["state"]["applications"] > 0, warm
        if not warm["sync_started"]:
            assert unchanged == saved, warm
        run_recovery_case(root, helper, root / "after/cache", desktop=True)
        run_recovery_case(root, helper, root / "after/cache")
        run_recovery_case(root, helper, root / "after/cache", delayed=True)
    print("BAZAAR_EXPLORE_NATIVE=PASS", flush=True)


if __name__ == "__main__":
    main()
