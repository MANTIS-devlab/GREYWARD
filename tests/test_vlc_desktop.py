"""Fedora 45 VLC desktop integration and isolation contracts."""
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PLAYER = ROOT / 'environment/production/greyward-vlc'


class VideoDesktop(unittest.TestCase):
    def test_build_and_defaults(self):
        image = (ROOT / 'environment/image/build.sh').read_text()
        provision = (ROOT / 'environment/production/provision.sh').read_text()
        for package in 'vlc vlc-plugin-ffmpeg vlc-plugin-pulseaudio vlc-plugin-pipewire vlc-plugins-extra xwayland-satellite'.split():
            self.assertIn(package, image)
        self.assertIn('"$production/greyward-vlc"', image)
        self.assertIn('install -Dm0755 "$stage/greyward-vlc"', provision)
        self.assertIn('/usr/local/share/applications/vlc.desktop', provision)
        defaults = (ROOT / 'environment/flatpak/mimeapps.list').read_text().splitlines()
        for mime in ('video/mp4', 'video/x-matroska', 'video/webm'):
            self.assertEqual(defaults.count(mime + '=vlc.desktop;'), 1)

    def test_private_display_and_argument_boundaries(self):
        import tempfile
        with tempfile.TemporaryDirectory() as runtime, patch.dict('os.environ', {
                'XDG_RUNTIME_DIR':runtime, 'WAYLAND_DISPLAY':'wayland-0'}), \
                patch('socket.socket') as sock, patch('subprocess.Popen') as popen, \
                patch('subprocess.call') as client:
            args = ['--started-from-file', 'file:///home/test/one%20two.mp4']
            sock.return_value.__enter__.return_value.fileno.return_value = 19
            server = popen.return_value.__enter__.return_value
            server.poll.return_value = None
            client.return_value = 0
            self.assertEqual(runpy.run_path(str(PLAYER))['play'](args), 0)
            cmd = popen.call_args.args[0]
            self.assertIn('-auth', cmd)
            self.assertNotIn('-ac', cmd)
            self.assertIn('-listenfd', cmd)
            self.assertEqual(popen.call_args.kwargs['pass_fds'], (19,))
            self.assertEqual(client.call_args.args[0][-2:], args)
            self.assertNotIn('WAYLAND_DISPLAY', client.call_args.kwargs['env'])
            server.terminate.assert_called_once()
            self.assertEqual(list(Path(runtime).iterdir()), [])
