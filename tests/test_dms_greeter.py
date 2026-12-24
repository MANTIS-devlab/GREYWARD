"""Source contracts for the GREYWARD multi-display greeter."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "environment/production/dms-greeter-ui"


class DmsGreeterSource(unittest.TestCase):
    def test_dux_greeter_resolves_one_packaged_private_runtime(self):
        import posixpath
        alias = '/usr/lib/dms-greeter/libdux-qt-runtime.so.0'
        enrollment = (ROOT / 'packaging/greyward-enrollment/greyward-enrollment.spec').read_text()
        cards = (ROOT / 'packaging/greyward-dms/evolution/review.spec').read_text()
        self.assertIn('Requires: ' + alias, enrollment.splitlines())
        self.assertIn(posixpath.dirname(alias), cards.split('%files\n', 1)[1].splitlines())
        link, = [line for line in cards.splitlines() if line.startswith('ln -s ') and line.endswith(alias)]
        relative = link.split()[2]
        self.assertFalse(posixpath.isabs(relative))
        target = posixpath.normpath(posixpath.join(posixpath.dirname(alias), relative))
        self.assertIn(posixpath.dirname(posixpath.dirname(target)), cards.split('%files\n', 1)[1].splitlines())
        acceptance = (ROOT / 'environment/production/production-acceptance.sh').read_text()
        self.assertIn(alias + ' -ef ' + target, acceptance)
        self.assertIn('/usr/bin/dms-greeter qs --version', acceptance)

    def test_single_user_wrong_name_can_return_to_editable_username_entry(self):
        content = (UI / "Modules/Greetd/GreeterContent.qml").read_text()
        recovery = content.split("function returnToUserPicker() {", 1)[1].split("function selectUser", 1)[0]
        self.assertNotIn("if (!root.pickerAvailable)\n            return;", recovery)
        self.assertIn("root.manualUsernameEntry = true;", recovery)
        self.assertIn("Qt.callLater(() => inputField.forceActiveFocus());", recovery)
        self.assertIn('I18n.tr("Change username")', content)
        self.assertIn("activeFocusOnTab: true", content)
        self.assertIn("Accessible.role: Accessible.Button", content)

    def test_greeter_creates_one_surface_for_each_wayland_screen(self):
        surface = (UI / "Modules/Greetd/GreeterSurface.qml").read_text()
        self.assertIn("Variants {", surface)
        self.assertIn("model: Quickshell.screens", surface)
        self.assertIn("screen: modelData", surface)
        self.assertIn("GreeterContent {", surface)

    def test_session_metrics_use_nonvisual_instantiator_delegate(self):
        content = (UI / "Modules/Greetd/GreeterContent.qml").read_text()
        self.assertIn("Instantiator {\n                id: sessionMetricsInstantiator", content)
        self.assertIn("sessionMetricsInstantiator.objectAt(i)", content)
        self.assertNotIn("sessionMetricsRepeater", content)

    @unittest.skipUnless(os.name == "posix", "requires POSIX device nodes")
    def test_late_card_defers_only_the_graphical_launch(self):
        wrapper = (ROOT / "environment/production/greyward-start-dms-greeter").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"renderD128").symlink_to("/dev/null")
            (root/"card0").touch()
            # Isolate the card gate. A render node and a regular file must not
            # start the compositor. Introduce a character device on retry six.
            script = wrapper.split("# The greeter owns")[0].replace("/dev/dri/", '"$devices"/')
            script = script.replace("/usr/bin/sleep", "delay_probe")
            stub = """delay_probe() {
  echo "$1"
  tries=$((tries+1))
  if [ "$tries" -eq 6 ]; then ln -s /dev/null "$devices/card1"; fi
  if [ "$tries" -gt 6 ]; then exit 1; fi
}
tries=0
devices=$1
"""
            for expected in (["1","2","4","8","8","8"], []):
                result = subprocess.run(["sh", "-c", stub + script, "test", str(root)],
                                        capture_output=True, text=True, timeout=3, check=True)
                self.assertEqual(result.stdout.splitlines(), expected)
                self.assertEqual(result.stderr.count("Waiting for a graphics device"), int(bool(expected)))

    @unittest.skipUnless(os.name == "posix" and os.environ.get("GREYWARD_SESSION_RPM"),
                         "requires built session RPM")
    def test_reject_stale_display_launchers_in_installer(self):
        source = (ROOT / "environment/image/build.sh").read_text()
        block = source.split("# BEGIN display launcher contract", 1)[1].split("# END display launcher contract", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, session_rpm=os.environ["GREYWARD_SESSION_RPM"], session=tmp, production=tmp)
            paths = [ROOT / "environment/production/greyward-start-dms-greeter",
                     ROOT / "environment/session/greyward-display-reprobe"]
            for path in paths:
                (Path(tmp)/path.name).write_bytes(path.read_bytes())
            def check():
                return subprocess.run(["bash", "-euo", "pipefail", "-c", block],
                                      env=env, capture_output=True, timeout=8)
            self.assertEqual(check().returncode, 0)
            for path in paths:
                candidate = Path(tmp)/path.name
                candidate.write_bytes(b"old")
                refused = check()
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(path.name.encode(), refused.stderr)
                candidate.write_bytes(path.read_bytes())

    def test_session_builder_and_cache_cover_the_greeter_and_portals(self):
        build = (ROOT / "packaging/greyward-session/build.sh").read_text()
        cache = (ROOT / "environment/image/build-components.py").read_text()
        for source in build.split("greyward-session.tar.gz\"", 1)[1].splitlines()[0].split():
            self.assertIn(repr(source), cache.split("'session': [", 1)[1].split("]", 1)[0])
        self.assertIn("greyward-start-dms-greeter", build)

    def test_physical_greeter_uses_validated_gles_renderer_even_with_old_overrides(self):
        wrapper = (ROOT / "environment/production/greyward-start-dms-greeter").read_text()
        self.assertIn('if [ "$software_renderer" = true ]; then', wrapper)
        self.assertIn("export WLR_RENDERER=pixman", wrapper)
        self.assertIn("export WLR_RENDERER=gles2", wrapper)
        self.assertIn("export WLR_NO_HARDWARE_CURSORS=1", wrapper)
        self.assertIn("export WLR_DRM_NO_MODIFIERS=1", wrapper)
        self.assertIn("else\n  # Match the renderer", wrapper)
        for variable in ("WLR_RENDERER_ALLOW_SOFTWARE", "LIBGL_ALWAYS_SOFTWARE",
                         "QT_QUICK_BACKEND", "QSG_RHI_BACKEND", "QT_OPENGL"):
            self.assertIn(variable, wrapper.split("else", 1)[1])
        self.assertIn('exec /usr/bin/dms-greeter "$@"', wrapper)

    def test_production_installs_and_selects_the_reviewed_external_ui(self):
        provision = (ROOT / "environment/production/provision.sh").read_text()
        builder = (ROOT / "environment/image/build.sh").read_text()
        acceptance = (ROOT / "environment/production/production-acceptance.sh").read_text()
        self.assertIn("$production/dms-greeter-ui/shell.qml", builder)
        self.assertIn('cp -a "$production/dms-greeter-ui" "$output/dms-greeter-ui"', builder)
        self.assertIn("--shell-dir /usr/share/greyward/dms-greeter-ui", provision)
        self.assertIn("greyward-start-dms-greeter", provision)
        self.assertIn("dms-greeter-ui", acceptance)
        self.assertIn("GREYWARD physical greeter does not select the validated GLES2 renderer", acceptance)
        self.assertIn("Change username", (UI / "Modules/Greetd/GreeterContent.qml").read_text())


if __name__ == "__main__":
    unittest.main()
