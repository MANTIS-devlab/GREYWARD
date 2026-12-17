#!/usr/bin/env python3
"""Opt-in inside Bazaar Flatpak. Exercise recovery beyond both old retries.

Use the native fixture's disposable display, session bus and catalogue. Reject
Flathub HTTPS connections for 85 seconds on loopback, then relay TLS untouched.
No credentials, host network policy changes or external listening sockets.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import runpy
import select
import socket
import sys
import tempfile
import threading
import time


class FlathubGate(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        if self.path not in ("flathub.org:443", "dl.flathub.org:443"):
            self.send_error(403)
            return
        elapsed = time.monotonic() - self.server.started
        if elapsed < 85:
            if not self.server.failed.is_set():
                print("Simulating unreachable Flathub", flush=True)
            self.server.failed.set()
            self.send_response_only(503)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            return
        self.close_connection = True
        with socket.create_connection((self.path.split(":")[0], 443), 12) as remote:
            if not self.server.restored.is_set():
                print("Flathub reachable again", round(elapsed, 1), flush=True)
            self.server.restored.set()
            self.send_response_only(200)
            self.end_headers()
            streams = (remote, self.connection)
            while True:
                ready = select.select(streams, [], [], 20)[0]
                if not ready:
                    return
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    target = self.connection if source is remote else remote
                    target.sendall(data)


def main(helper):
    native = runpy.run_path(str(Path(__file__).with_name("bazaar-explore-native.py")))
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        native["run_case"](root, helper, "after")
        with ThreadingHTTPServer(("127.0.0.1", 0), FlathubGate) as gate:
            gate.failed = threading.Event()
            gate.restored = threading.Event()
            proxy = f"http://127.0.0.1:{gate.server_port}"
            os.environ.update(https_proxy=proxy, http_proxy=proxy, HTTPS_PROXY=proxy,
                              HTTP_PROXY=proxy, no_proxy="", NO_PROXY="")
            gate.started = time.monotonic()
            threading.Thread(target=gate.serve_forever, daemon=True).start()
            try:
                native["run_recovery_case"](root, helper, root / "after/cache", delayed=True)
                assert gate.failed.is_set() and gate.restored.is_set(), "fault not exercised"
                print("BAZAAR_OUTAGE_RECOVERED_SECONDS", round(time.monotonic() - gate.started, 1))
            finally:
                gate.shutdown()


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
