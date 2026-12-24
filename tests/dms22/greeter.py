#!/usr/bin/python3
"""Exercise the real greeter with private Wayland, a fake greetd and no host seat."""
import base64
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

# Inject into a private copy only. Never log the contents of either input field.
PROBE = """
    Timer {
        interval: 180
        running: true
        repeat: true
        property int tick: 0
        onTriggered: {
            ++tick;
            const mode = Quickshell.env("QA_MODE");
            if (tick === 3)
                console.warn("QA display", root.screenName, root.isPrimaryScreen);
            if (tick === 4 && !root.isPrimaryScreen) {
                GreeterState.username = "test-qa";
                GreeterState.showPasswordInput = true;
                inputField.text = "sam";
                revealButton.clicked();
            }
            if (tick === 5 && root.isPrimaryScreen) {
                inputField.cursorPosition = inputField.text.length;
                inputField.insertText("ple");
            }
            if (tick === 6) {
                const expected = mode === "retry" ? Image.Error : (mode === "stale" ? Image.Null : Image.Ready);
                if (qaAvatar.imageStatus === expected && (mode !== "saved" || qaAvatar.qaAnimated))
                    console.warn("QA avatar", root.screenName);
                if (GreeterState.hasSecurityKey === (mode === "manual") && !GreeterState.hasFaceAuth
                        && GreeterState.hasModule("pam_unix.so")
                        && GreeterState.hasFingerprint === (mode === "fallback"))
                    console.warn("QA stack", root.screenName);
            }
            if (tick === 6 && inputField.text === "sample")
                console.warn("QA mirrored", root.screenName);
            if (tick === 7 && !root.isPrimaryScreen)
                root.returnToUserPicker();
            if (tick === 8 && !inputField.parent.showPassword && inputField.text === "")
                console.warn("QA cleared", root.screenName);
            if (tick === 9 && !root.isPrimaryScreen) {
                GreeterState.username = "test-qa";
                GreeterState.showPasswordInput = true;
                if (mode === "manual")
                    sessionDropdown.valueChanged("QA alternative");
                inputField.text = mode === "fallback" ? "sam" : "sample";
                root.startAuthSession(mode !== "fallback");
            }
            if (tick === 14 && mode === "retry" && root.authDisplayMessage && !inputField.text)
                console.warn("QA rejected", root.screenName);
            if (tick === 16 && root.isPrimaryScreen && (mode === "retry" || mode === "fallback")) {
                if (mode === "retry")
                    inputField.text = "sample";
                else
                    inputField.insertText("ple");
                root.startAuthSession(true);
            }
        }
    }
"""


def exercise(mode):
    # This process has no access to the host bus, home, devices or greetd socket.
    server = socket.socket(socket.AF_UNIX)
    server.bind(os.environ["GREETD_SOCK"])
    server.listen(1)
    server.settimeout(7)
    with open("/tmp/events", "wb") as log:
        proc = subprocess.Popen(["dms-greeter", "qs", "-p", "/qa"],
                                stdout=log, stderr=subprocess.STDOUT)
    calls = []
    with server, server.accept()[0] as client, client.makefile("rb") as stream:
        client.settimeout(7)
        while True:
            size, = struct.unpack("=I", stream.read(4))
            req = json.loads(stream.read(size))
            op = req["type"]
            calls.append(op)
            reply = {"type": "success"}
            if op == "create_session":
                assert req["username"] == "test-qa"
                if mode == "fallback":
                    time.sleep(.45)
                if mode == "replug":
                    subprocess.run(["wlr-randr", "--output", "HEADLESS-1", "--off",
                                    "--output", "HEADLESS-2", "--off"], check=True)
                    time.sleep(.35)
                    subprocess.run(["wlr-randr", "--output", "HEADLESS-2", "--on",
                                    "--output", "HEADLESS-1", "--on"], check=True)
                    time.sleep(.35)
                reply = dict(type="auth_message", auth_message_type="secret", auth_message="Password:")
            elif op == "post_auth_message_response":
                assert req["response"] == "sample", "incomplete or duplicated input"
                if mode == "retry" and calls.count(op) == 1:
                    reply = dict(type="error", error_type="auth_error", description="Authentication failed")
            elif op == "start_session":
                expected = "/usr/bin/false" if mode in ("saved", "manual") else "/usr/local/libexec/greyward-start-labwc"
                assert req["cmd"] == [expected], req["cmd"]
            else:
                assert op == "cancel_session"
            data = json.dumps(reply).encode()
            client.sendall(struct.pack("=I", len(data)) + data)
            if op == "start_session" or (op == "cancel_session" and mode == "missing"):
                break  # Only acknowledge the request. Never execute a session.
    if mode == "missing":
        proc.terminate()
        proc.wait(timeout=5)
        assert calls == ["create_session", "post_auth_message_response", "cancel_session"], calls
        print(mode, "OK")
        return
    assert proc.wait(timeout=5) == 0
    pair = ["create_session", "post_auth_message_response"]
    assert calls == (pair + ["cancel_session"] if mode == "retry" else []) + pair + ["start_session"], calls
    log = Path("/tmp/events").read_text()
    assert not any(e in log for e in ("TypeError", "ReferenceError", "Binding loop detected"))
    readers = Path("/tmp/readers")
    assert (readers.read_text().splitlines() if readers.exists() else []) == (
        ["probe"] if mode in ("fallback", "replug") else [])
    displays = [line for line in log.splitlines() if "QA display" in line]
    assert len(displays) >= 2 and sum(line.endswith("true") for line in displays[:2]) == 1, displays
    if mode != "replug":
        assert len(displays) == 2, displays
    for output in ("HEADLESS-1", "HEADLESS-2"):
        for check in (["mirrored", "cleared", "avatar", "stack"] + (["rejected"] if mode == "retry" else [])):
            assert "QA " + check + " " + output in log, (check, output)
    print(mode, "OK")


def run():
    root = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory() as work:
        ui = Path(work) / "ui"
        shutil.copytree(root / "environment/production/dms-greeter-ui", ui)
        content = ui / "Modules/Greetd/GreeterContent.qml"
        avatar = ui / "DankCommon/Widgets/DankCircularImage.qml"
        avatar.write_text(avatar.read_text().replace("id: root", "id: root\n    readonly property bool qaAnimated: avatar.frameCount > 1 && avatar.playing", 1))
        content.write_text(content.read_text().replace("DankCircularImage {", "DankCircularImage { id: qaAvatar", 1).rstrip().removesuffix("}") + PROBE + "}\n")
        # Tiny static and animated avatars with no file extension, like .face.
        fixtures = Path(work) / "fixtures"
        fixtures.mkdir(mode=0o755)
        fixtures.chmod(0o755)
        (fixtures / "still").write_bytes(base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAMAAAADCAIAAADZSiLoAAAAF0lEQVR4nGM8cOAAAwMDAwMDEwMMIFgAP3gCRhRdzCQAAAAASUVORK5CYII="))
        (fixtures / "animated").write_bytes(base64.b64decode("R0lGODlhAwADAIEAAMDAwAAAAAAAAAAAACH/C05FVFNDQVBFMi4wAwEAAAAh+QQAGAAAACwAAAAAAwADAAAIBwABCBw4MCAAIfkEARgAAQAsAAAAAAMAAwCB/wAAAAAAAAAAAAAACAcAAQgcODAgADs="))
        vendor = fixtures / "vendor"
        vendor.mkdir()
        vendor.chmod(0o755)
        (vendor / "greetd").write_text("auth substack system-auth\nsession include login\n")
        for path in fixtures.rglob("*"):
            if path.is_file():
                path.chmod(0o644)
        entries = Path(work) / "entries"
        entries.mkdir()
        shutil.copy(root / "environment/session/greyward-labwc.desktop", entries)
        (entries / "alternative.desktop").write_text("[Desktop Entry]\nName=QA alternative\nExec=/usr/bin/false\n")
        for path in [ui, entries, *ui.rglob("*"), *entries.iterdir()]:
            path.chmod(0o755 if path.is_dir() else 0o644)
        for mode in ("fresh", "retry", "fallback", "saved", "manual", "stale", "replug", "missing"):
            if mode == "missing":
                (entries / "greyward-labwc.desktop").unlink()
            subprocess.run([
                "bwrap", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-net",
                "--die-with-parent", "--new-session", "--ro-bind", "/usr", "/usr",
                "--ro-bind", "/etc", "/etc", "--symlink", "usr/bin", "/bin",
                "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/lib", "/lib",
                "--ro-bind", str(fixtures), "/fixtures",
                "--ro-bind", str(vendor), "/usr/lib/pam.d", "--perms", "1777", "--tmpfs", "/etc/pam.d",
                "--ro-bind", str(ui), "/qa", "--ro-bind", str(entries), "/usr/share/wayland-sessions",
                "--ro-bind", str(Path(__file__).resolve()), "/test.py",
                "--proc", "/proc", "--dev", "/dev", "--perms", "1777", "--tmpfs", "/dev/shm",
                "--tmpfs", "/run", "--perms", "1777", "--tmpfs", "/tmp", "--chdir", "/tmp",
                "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "QA_MODE", mode,
                "setpriv", "--reuid=nobody", "--regid=nobody", "--clear-groups", "--no-new-privs",
                "bash", "-ec", r"""
                export HOME=/tmp/home XDG_RUNTIME_DIR=/tmp/runtime LANG=C.UTF-8
                export GREETD_SOCK=/tmp/mock.sock DMS_GREET_CFG_DIR=/tmp/cfg QS_DISABLE_FILE_WATCHER=1
                export WLR_BACKENDS=headless WLR_HEADLESS_OUTPUTS=2 WLR_RENDERER=pixman
                export QT_QPA_PLATFORM=wayland QT_QUICK_BACKEND=software
                mkdir -m700 "$HOME" "$XDG_RUNTIME_DIR" /tmp/lab
                mkdir -p /tmp/cfg/.local/state /tmp/bin '/tmp/QA $User #1'
                printf '%s\n' '#!/bin/sh' 'echo "test-qa:x:1500:1500:QA:/tmp/QA \$User #1:/bin/bash"' >/tmp/bin/getent
                chmod +x /tmp/bin/getent
                cat >/tmp/bin/gdbus <<'GDBUS'
#!/bin/sh
echo probe >>/tmp/readers
if [ "$QA_MODE" = fallback ]; then
    echo "([objectpath '/test'],)"
else
    echo "(@ao [],)"
fi
GDBUS
                chmod +x /tmp/bin/gdbus
                export PATH="/tmp/bin:$PATH"
                case "$QA_MODE" in
                    retry) echo invalid >'/tmp/QA $User #1/.face' ;;
                    stale) ;;
                    saved) cp /fixtures/animated '/tmp/QA $User #1/.face' ;;
                    *) cp /fixtures/still '/tmp/QA $User #1/.face' ;;
                esac
                printf 'auth required pam_unix.so\n' >/etc/pam.d/system-auth
                printf 'auth sufficient pam_howdy.so\n' >/etc/pam.d/login
                if [[ $QA_MODE == fallback || $QA_MODE == replug ]];then
                    echo 'auth sufficient pam_fprintd.so' >>/etc/pam.d/system-auth
                fi
                if [[ $QA_MODE == manual ]];then
                    printf 'auth include system-auth\nauth optional pam_u2f.so\n' >/etc/pam.d/greetd
                fi
                if [[ $QA_MODE == saved || $QA_MODE == stale ]];then
                    entry=alternative
                    if [[ $QA_MODE == stale ]];then entry=gone;fi
                    printf '{"lastSessionId":"/usr/share/wayland-sessions/%s.desktop"}' "$entry" >/tmp/cfg/.local/state/memory.json
                fi
                echo '<labwc_config/>' >/tmp/lab/rc.xml
                labwc -C /tmp/lab >/tmp/lab.log 2>&1 &
                export WAYLAND_DISPLAY=wayland-0
                for i in {1..100}; do test ! -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" || break; sleep .05; done
                exec dbus-run-session -- python3 -IB /test.py --inside
                """], check=True, timeout=22)


if __name__ == "__main__":
    if sys.argv[1:] == ["--inside"] and os.getuid() == 65534 and os.getenv("GREETD_SOCK") == "/tmp/mock.sock":
        exercise(os.environ["QA_MODE"])
    elif not sys.argv[1:] and os.geteuid() == 0:
        run()
    else:
        sys.exit("Run in a Fedora qualification guest as root")
