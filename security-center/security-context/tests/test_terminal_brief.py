import importlib.util
import json
import os
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch


PRODUCTION = Path(__file__).resolve().parents[3] / "environment" / "production"
SPEC = importlib.util.spec_from_file_location("terminal", PRODUCTION / "zsh/greyward-terminal-brief.py")
brief = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(brief)


class TerminalBriefTests(unittest.TestCase):
    def setUp(self):
        now = datetime.now(timezone.utc)
        self.value = {
            "schema": "greyward.security.shell/v1",
            "freshness": "FRESH",
            "generated_at": now.isoformat(),
            "fresh_until": (now + timedelta(seconds=30)).isoformat(),
            "posture": {"state": "PROTECTED"},
            "network": {"state": "OPERATING"},
            "secure_dns": {"state": "SECUREPROVIDER", "available": True},
            "malware": {"state": "CURRENT"},
            "usb": {"state": "CLEAR"},
        }

    def test_release_from_installed_manifest_and_running_fedora(self):
        manifest = PRODUCTION / "manifest.json"
        version = json.loads(manifest.read_text())["release"]["version"]
        with patch.object(brief, "RELEASE", manifest), patch.object(
            brief.platform, "freedesktop_os_release", return_value={"ID": "fedora", "VERSION_ID": "47"}
        ):
            output = brief.render(self.value, color=False)
        for text in ("MANTIS SYSTEM", "GREYWARD  " + version, "Fedora Linux 47", "Security Center",
                     "Protected", "Operating", "Secure provider", "Current", "Clear", "Kernel", "Memory"):
            self.assertIn(text, output)
        self.assertIn(brief.MARK[2], output)
        self.assertTrue(output.isascii())
        self.assertNotIn("\033", output)

    def test_unavailable_or_expired_never_shows_old_protection(self):
        for changes in ({"fresh_until": "2000-01-01T00:00:00Z"}, {"freshness": "STALE"},
                        {"freshness": "UNAVAILABLE"}, {"schema": "unknown"}, {"generated_at": None},
                        {"fresh_until": "2099-01-01T00:00:00Z"}, {"posture": []}):
            output = brief.render({**self.value, **changes}, color=False)
            self.assertRegex(output, r"Security Center +(Stale|Unavailable)")
            self.assertNotIn("Protected", output)
            self.assertNotIn("Operating", output)

    def test_observed_domain_dns_is_scoped(self):
        for available, label in ((True, "Domain via VPN"), (False, "Unavailable")):
            self.value["secure_dns"] = {"state":"SPLITVPN", "available":available}
            self.assertRegex(brief.render(self.value, color=False), "DNS +" + label)

    def test_no_terminal_escape_from_payload_or_hostname(self):
        self.value["network"]["state"] = "\033[2Jmalicious"
        self.value["secure_dns"]["available"] = False
        with patch.object(brief.platform, "node", return_value="\033[2Jhost"):
            output = brief.render(self.value, color=False)
        self.assertNotIn("\033", output)
        self.assertNotIn("malicious", output)
        self.assertRegex(output, "Network +Unavailable")
        self.assertRegex(output, "DNS +Unavailable")

    def test_session_cache_rejects_bad_inputs_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, XDG_RUNTIME_DIR=directory):
            path = Path(directory) / brief.SUMMARY
            with patch.object(brief, "RELEASE", path):
                self.assertEqual(brief._release(), "unknown")
            self.assertEqual(brief._summary(), {})
            for value in (b"{", b"\xff", b" " * 65536 + b"{}"):
                path.write_bytes(value)
                self.assertEqual(brief._summary(), {})
            path.write_text(json.dumps(self.value))
            path.chmod(0o600)
            self.assertEqual(brief._summary(), self.value)
            info = list(path.stat())
            info[0] |= 0o022
            with patch.object(brief.os, "fstat", return_value=os.stat_result(info)):
                self.assertEqual(brief._summary(), {})
            target = path.rename(path.with_suffix(".old"))
            try:
                path.symlink_to(target)
            except OSError:
                self.skipTest("Test volume has no symbolic links")
            self.assertEqual(brief._summary(), {})
            path.unlink()
            os.mkfifo(path)
            self.assertEqual(brief._summary(), {})

    def test_resizing_preserves_warnings_and_fits(self):
        self.value["posture"]["state"] = "REVIEW NEEDED"
        self.value["malware"]["state"] = "THREAT"
        self.value["usb"]["state"] = "BLOCKED"
        for width in range(20, 130):
            output = brief.render(self.value, color=True, width=width)
            plain = re.sub(r"\033\[[0-9;]*m", "", output)
            self.assertLess(max(map(len, plain.splitlines())), width)
            self.assertIn("Threat", plain)
            self.assertIn("Blocked", plain)
            self.assertIn("Review needed", plain)
            if width >= 21:
                self.assertIn(brief.MARK[2] if width >= 71 else brief.SMALL[2], plain)

    def test_sample_age_and_shell_deadline_are_distinct(self):
        now = datetime.now(timezone.utc)
        self.value["generated_at"] = (now - timedelta(seconds=42)).isoformat()
        self.value["fresh_until"] = (now + timedelta(seconds=11)).isoformat()
        self.assertIn("Protected", brief.render(self.value, color=False))
        for key, offset in (("generated_at", -61), ("generated_at", 20),
                            ("fresh_until", 31), ("fresh_until", -1)):
            with self.subTest(field=key, offset=offset):
                item = dict(self.value, **{key: (now + timedelta(seconds=offset)).isoformat()})
                plain = brief.render(item, color=False)
                self.assertIn("Stale", plain)
                self.assertNotIn("Protected", plain)

    def test_graphite_rendering_fits_and_resets_colours(self):
        self.value["posture"]["state"] = "REVIEW NEEDED"
        self.value["malware"]["state"] = "THREAT"
        self.value["usb"]["state"] = "BLOCKED"
        self.value["network"]["state"] = "\033]0;spoof\a"
        for width in range(20, 131):
            for height in (16, 29):
                styled = brief.render(self.value, width=width, height=height, truecolor=True)
                plain = re.sub(r"\033\[[0-9;]*m", "", styled)
                self.assertLess(max(map(len, plain.splitlines())), width)
                self.assertNotIn("\033", plain)
                self.assertNotIn("spoof", plain)
                for text in ("Review needed", "Threat", "Blocked", "Unavailable"):
                    self.assertIn(text, plain)
                if width >= 60:
                    self.assertIn("Kernel", plain)
                    self.assertIn("\033[49;38;2;", styled)
                    self.assertNotIn("\033[7;", styled)
                for line in styled.splitlines():
                    if "\033" in line:
                        self.assertTrue(line.endswith("\033[0m"))
        self.assertTrue(brief.render(self.value, color=False, truecolor=True).isascii())

    def test_vte_logo_keeps_each_exterior_cell_transparent(self):
        # Resolve the diagonals independently from the renderer. The triangle
        # on each outside edge must be ink over the default window background.
        import unicodedata
        for tiles, line in zip(brief._FACETS, brief._facets(), strict=True):
            for tile in tiles.split():
                if tile == "0":
                    self.assertTrue(line.startswith("   "))
                    line = line[3:]
                    continue
                run, end, line = line.partition("\033[0m")
                self.assertTrue(end)
                style, glyphs = run.split("m")
                self.assertEqual(len(glyphs), 3)
                if "0" in tile:
                    upper = tile.endswith("0")
                    face = int(tile[0] if upper else tile[2])
                    self.assertEqual(style, "\033[49;38;2;" + brief._FACES[face])
                    for char in glyphs:
                        self.assertTrue(unicodedata.name(char).startswith(
                            "UPPER " if upper else "LOWER "))
                else:
                    self.assertTrue(style.startswith("\033[48;2;"))
            self.assertEqual(line, "")

    def test_initial_vte_layout_survives_saved_width(self):
        # The first PTY reports 80 columns while Black Box is mapping.
        # A 620 px client at the default font subsequently fits 57.
        with patch.object(brief, "_release", return_value="0.6.6 Cicada"), \
                patch.object(brief, "_fedora", return_value="45"), \
                patch.object(brief.platform, "release", return_value="7.3.11-300.fc45.x86_64"), \
                patch.object(brief.platform, "node", return_value="greyward"), \
                patch.dict(os.environ, {"SHELL": "/usr/bin/zsh"}):
            styled = brief.render(self.value, width=80, height=24, truecolor=True)
        plain = re.sub(r"\033\[[0-9;]*m", "", styled)
        self.assertLess(max(map(len, plain.splitlines())), 57)
        for text in ("Fedora Linux 45", "7.3.11-300.fc45.x86_64", "zsh on greyward"):
            self.assertIn(text, plain)

    def test_plain_tty_fallback_and_silent_redirection(self):
        import io

        class Tty(io.StringIO):
            encoding = "utf-8"

            def isatty(self):
                return True

        for vte, term, rich in (("8403", "xterm-256color", True), ("8300", "xterm", False),
                                ("8403", "dumb", False), ("", "screen", False),
                                ("not-a-version", "xterm", False)):
            with self.subTest(vte=vte, term=term), patch.dict(
                os.environ, {"TERM": term, "COLORTERM": "truecolor", "VTE_VERSION": vte}, clear=True
            ), patch.object(brief, "_summary", return_value=self.value), patch.object(
                brief.shutil, "get_terminal_size", return_value=(100, 25)
            ), patch.object(brief.sys, "stdout", Tty()) as out:
                brief.main()
                self.assertEqual("\033[49;38;2;" in out.getvalue(), rich)
                if term == "dumb":
                    self.assertTrue(out.getvalue().isascii())
                    self.assertNotIn("\033", out.getvalue())
        with patch.object(brief.sys, "stdout", io.StringIO()) as out, patch.object(brief, "_summary") as read:
            brief.main()
            self.assertFalse(out.getvalue())
            read.assert_not_called()
