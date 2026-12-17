"""Private publisher checks, without a network or signing key."""
from pathlib import Path
import runpy
import socket
import ssl
import urllib.error
from io import BytesIO
import tempfile
import unittest
from unittest.mock import patch
import json

SRC = Path(__file__).resolve().parents[1] / 'packaging/greyward-mailcraft'
host = runpy.run_path(str(SRC / 'build-host-refresh.py'))
recipe = runpy.run_path(str(SRC / 'repository.py'))


class HostPublication(unittest.TestCase):
    def test_rejects_replaced_release_and_prerelease(self):
        for prerelease, tag in [(True, 'v1.0.0'), (False, 'v2.0.0')]:
            meta = dict(tag_name=tag, draft=False, prerelease=prerelease,
                        html_url='https://github.com/UCSLabs/mailcraft/releases/tag/v1.0.0')
            def fetch(url, limit, stream):
                stream.write(json.dumps(meta).encode())
            with self.assertRaises(ValueError):
                host['latest'](dict(recipe, fetch=fetch))

    def test_transient_dns_and_cut_download_retry_from_the_start(self):
        outcomes = [urllib.error.URLError(socket.gaierror(socket.EAI_AGAIN, "DNS")),
                    ConnectionResetError(), None]
        def transfer(url, limit, sink):
            result = outcomes.pop(0)
            if result:
                sink.write(b"partial artifact")
                raise result
            sink.write(b"whole")
        stream = BytesIO()
        with patch.dict(recipe["fetch"].__globals__, _download=transfer), patch("time.sleep") as pause:
            recipe["fetch"]("https://github.com/", 32, stream)
        self.assertEqual(pause.call_count, 2)
        self.assertEqual(stream.getvalue(), b"whole")

    def test_never_retry_invalid_tls_metadata_or_unbounded_outage(self):
        for error, attempts in [(urllib.error.URLError(ssl.SSLCertVerificationError()), 1),
                                (ValueError("size"), 1),
                                (urllib.error.HTTPError("url", 403, "denied", {}, None), 1),
                                (urllib.error.HTTPError("url", 503, "busy", {"Retry-After":"120"}, None), 1),
                                (urllib.error.HTTPError("url", 503, "busy", None, None), 3),
                                (TimeoutError(), 3)]:
            with self.subTest(error=error), patch("time.sleep") as pause, \
                    patch("urllib.request.build_opener") as factory:
                factory.return_value.open.side_effect = error
                with self.assertRaises(type(error)):
                    recipe["fetch"]("https://github.com/", 128, BytesIO())
                self.assertEqual(pause.call_count, attempts - 1)

    def test_interrupted_switch_preserves_previous_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old, new = root / 'first', root / 'second'
            old.mkdir()
            new.mkdir()
            host['publish'](root, old)
            with patch('os.replace', side_effect=OSError('interrupted')):
                with self.assertRaises(OSError):
                    host['publish'](root, new)
            self.assertEqual((root / 'signed').resolve(), old)
            host['publish'](root, new)
            self.assertEqual((root / 'signed').resolve(), new)
            self.assertTrue(old.is_dir())
