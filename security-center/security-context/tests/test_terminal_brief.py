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
