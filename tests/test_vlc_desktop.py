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
            player = client.call_args.args[0]
            self.assertEqual(player[-2:], args)
            self.assertFalse(any(arg.startswith('--demux') for arg in player[:-len(args)]))
            self.assertNotIn('WAYLAND_DISPLAY', client.call_args.kwargs['env'])
            server.terminate.assert_called_once()
            self.assertEqual(list(Path(runtime).iterdir()), [])

    def test_scoped_signed_codecs(self):
        import configparser
        import hashlib
        import tempfile
        offline = runpy.run_path(str(ROOT / 'environment/image/build-offline.py'))
        media = ROOT / 'environment/production/media'
        key, repo = offline['MEDIA_KEY'], offline['MEDIA_REPO']
        build = (ROOT / 'environment/image/build.sh').read_text()
        self.assertIn(hashlib.sha256((media / key).read_bytes()).hexdigest(), build)
        self.assertIn('ffmpeg-free libavcodec-freeworld vlc-plugins-freeworld', build)
        with tempfile.TemporaryDirectory() as tmp:
            configs, future, keys = (Path(tmp) / s for s in ('build', 'future', 'keys'))
            for folder in (configs, future, keys):
                folder.mkdir()
            offline['prepare_media_repositories'](media, configs, future, keys)
            self.assertEqual((future / repo).read_bytes(), (media / repo).read_bytes())
            self.assertEqual((keys / key).read_bytes(), (media / key).read_bytes())
            for directory in (configs, future):
                parsed = configparser.ConfigParser(interpolation=None)
                parsed.read(directory / repo)
                self.assertEqual(set(parsed.sections()), {'greyward-codecs', 'greyward-codecs-updates'})
                for section in parsed.sections():
                    options = parsed[section]
                    self.assertTrue(options.getboolean('gpgcheck'))
                    self.assertEqual(options.getboolean('skip_if_unavailable'), directory == future)
                    self.assertTrue(options['metalink'].startswith('https://mirrors.rpmfusion.org/metalink?repo=free-'))
                    self.assertEqual(set(options['includepkgs'].split(',')), offline['MEDIA_PACKAGES'])
                    self.assertEqual(options['gpgkey'], (keys / key).resolve().as_uri() if directory == configs
                                     else f'file:///etc/pki/rpm-gpg/{key}')
            packages = Path(tmp) / 'packages'
            packages.mkdir()
            with self.assertRaisesRegex(ValueError, 'incomplete media'):
                offline['verify_signatures'](packages, [], Path(tmp))
            rpms = {packages / (name + '-1.x86_64.rpm') for name in offline['MEDIA_PACKAGES']}
            base = packages / 'fedora-base.rpm'
            for path in rpms | {base, keys / 'fedora.gpg'}:
                path.touch()
            inv = {name + '.x86_64': [] for name in offline['MEDIA_PACKAGES']}
            from unittest.mock import Mock
            verify = Mock()
            with patch.dict(offline['verify_signatures'].__globals__,
                            rpm_inventory=Mock(return_value=inv), verify_signed_group=verify):
                offline['verify_signatures'](packages, [], Path(tmp))
            verify.assert_any_call(rpms, [keys / key])
            verify.assert_any_call({base}, [keys / 'fedora.gpg'])
            self.assertEqual(verify.call_count, 2)
