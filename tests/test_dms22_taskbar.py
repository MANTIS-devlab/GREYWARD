"""Ordinary-session layout contract. Fixtures never start or modify a real desktop."""
from copy import deepcopy
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
SESSION = PROJECT/'environment/session'
EVOLUTION = PROJECT/'packaging/greyward-dms/evolution'
DEFAULTS = json.loads((SESSION/'dms-2.0-defaults/experience.json').read_text())
DEFAULT_BAR = DEFAULTS['appearance']['barConfigs'][0]


@unittest.skipUnless(shutil.which('patch'), 'requires patch')
class TaskbarMigration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        helper = root/'usr/libexec/greyward-dms-cards-state'
        helper.parent.mkdir(parents=True)
        shutil.copyfile(SESSION/'greyward-dms-state-migrate', helper)
        subprocess.run(['patch', '--batch', '-s', '-p1', '--fuzz=0', '-i', str(EVOLUTION/'layout.patch')],
                       cwd=root, check=True)
        self.migrate = runpy.run_path(str(helper))['migrate']
        self.config = root/'config/dms'
        self.config.mkdir(parents=True)
        self.prefs = self.config/'settings.json'
        self.state = root/'state/dms'
        self.backup = self.state/'greyward-taskbar-v1.json'

    def apply(self):
        self.migrate(self.config, self.state, self.config.parent/'cache', self.config.parent/'extensions',
                     'v2.2.1-4', experience=deepcopy(DEFAULTS), protected_authentication=True)
        return json.loads(self.prefs.read_text())

    def test_new_account_has_the_same_launcher_and_visible_identity(self):
        user = self.apply()
        bar = user['barConfigs'][0]
        self.assertEqual(bar['leftWidgets'][0], DEFAULT_BAR['leftWidgets'][0])
        self.assertEqual(bar['leftWidgets'][0]['launcherLogoSizeOffset'], 36)
        self.assertEqual(bar['leftWidgets'][-1]['id'], 'appsDock')
        self.assertEqual([w['size'] for w in bar['leftWidgets'] if w['id'] == 'spacer'], [19, 16])
        self.assertEqual([w['greywardCompactSize'] for w in bar['leftWidgets'] if w['id'] == 'spacer'], [3, 4])
        ids = [w['id'] for w in bar['rightWidgets']]
        self.assertEqual(ids.count('separator'), 1)
        self.assertEqual(ids[ids.index('greywardPublicIp')+1], 'separator')
        self.assertEqual([x['id'] for x in bar['centerWidgets']], ['idleInhibitor', 'clock', 'greywardSecure'])
        right = {entry['id']: entry for entry in bar['rightWidgets']}
        self.assertEqual(right['greywardPublicIp']['overflowMode'], 'bar')
        self.assertNotIn('network_speed_monitor', ids)
        self.assertNotIn('greywardNetworkTraffic', ids)
        self.assertTrue(bar['connectedPopouts'])
        self.assertFalse(user['floatingWindowTitleBars'])
        self.assertTrue(user['lockBeforeSuspend'])
        self.assertEqual(user['customPowerActionLock'], '/usr/bin/greyward-guard lock')
        self.assertFalse((self.state/'plugins/greywardPublicIp_state.json').exists())
        self.assertEqual(self.apply(), user)

    def test_hover_only_migrates_an_untouched_strip_once(self):
        user = self.apply()
        after = user['barConfigs']
        self.assertEqual(after[0]['leftWidgets'][-1]['appsDockEnlargePercentage'], 112)
        old = deepcopy(after)
        old[0]['leftWidgets'][-1]['appsDockEnlargePercentage'] = 140
        snapshot = self.state/'greyward-taskbar-v3.json'
        self.assertEqual(json.loads(snapshot.read_text()), {'barConfigs': old})
        marker = self.config/'.greyward-bar-v4'
        marker.unlink()
        self.assertEqual(self.apply(), user)
        self.assertEqual(json.loads(snapshot.read_text()), {'barConfigs': old})
        # A user can still select the previous size after migration.
        user['barConfigs'] = old
        self.prefs.write_text(json.dumps(user))
        self.assertEqual(self.apply(), user)
        marker.unlink()
        snapshot.unlink()
        old[0]['leftWidgets'][-1]['appsDockEnlargePercentage'] = 120
        self.prefs.write_text(json.dumps(user))
        self.assertEqual(self.apply(), user)
        self.assertFalse(snapshot.exists())

    def test_custom_layouts_outputs_privacy_and_post_migration_edits_survive(self):
        stock = deepcopy(DEFAULT_BAR)
        stock['screenPreferences'] = ['DP-2']
        stock['leftWidgets'][2]['showWorkspaceName'] = True
        custom = dict(deepcopy(DEFAULT_BAR), name='My layout', position=0)
        original = dict(barConfigs=[stock, custom], floatingWindowTitleBars=True)
        self.prefs.write_text(json.dumps(original))
        self.state.mkdir(parents=True)
        session = self.state/'session.json'
        session.write_text('{"barPinnedApps":["custom-app"]}')
        plugins = self.config/'plugin_settings.json'
        plugins.write_text('{"greywardPublicIp":{"enabled":false}}')
        user = self.apply()
        bar = user['barConfigs'][0]
        self.assertEqual(bar['leftWidgets'], stock['leftWidgets'])
        self.assertEqual(bar['screenPreferences'], ['DP-2'])
        self.assertEqual(user['barConfigs'][1], custom)
        self.assertEqual(json.loads(self.backup.read_text()), original)
        self.assertTrue(user['floatingWindowTitleBars'])
        self.assertFalse(json.loads(plugins.read_text())['greywardPublicIp']['enabled'])
        self.assertEqual(json.loads(session.read_text())['barPinnedApps'], ['custom-app'])
        user['barConfigs'][0] = deepcopy(DEFAULT_BAR)
        self.prefs.write_text(json.dumps(user))
        self.assertEqual(self.apply(), user)

    def test_existing_graphite_bars_migrate_per_section_and_keep_manual_edits(self):
        v2 = {'barConfigs': [deepcopy(DEFAULT_BAR)]}
        self.migrate.__globals__['refine_bar'](v2, deepcopy(DEFAULTS))
        left, right = v2['barConfigs'][0], deepcopy(v2['barConfigs'][0])
        left['screenPreferences'] = ['DP-2']
        left['rightWidgets'].append({'id': 'weather'})
        right['leftWidgets'][1]['size'] = 27
        right['id'] = 'another'
        right['screenPreferences'] = ['DP-3']
        v2['barConfigs'].append(right)
        self.prefs.write_text(json.dumps(v2))
        (self.config/'.greyward-bar-v2').write_text('{}')
        updated = self.apply()
        a, b = updated['barConfigs']
        self.assertEqual(a['leftWidgets'][0], left['leftWidgets'][0])
        self.assertEqual(a['leftWidgets'][1]['size'], 19)
        self.assertEqual(a['rightWidgets'], left['rightWidgets'])
        self.assertEqual(b['leftWidgets'], right['leftWidgets'])
        self.assertEqual(b['rightWidgets'][1], {'id': 'separator'})
        self.assertEqual(b['screenPreferences'], ['DP-3'])
        restore = self.state/'greyward-taskbar-v2.json'
        self.assertEqual(json.loads(restore.read_text())['barConfigs'], [left, right])
        self.assertFalse(self.backup.exists())
        self.prefs.write_text(json.dumps(v2))
        self.assertEqual(self.apply()['barConfigs'], [left, right])

    def test_interrupted_spacing_upgrade_keeps_exact_v2_restore_point(self):
        write = self.migrate.__globals__['atomic_json']
        def interrupt(path, data):
            if path.name == '.greyward-bar-v3':
                raise OSError('fixture: interrupted before v3 marker')
            write(path, data)
        with patch.dict(self.migrate.__globals__, atomic_json=interrupt):
            with self.assertRaises(OSError):
                self.apply()
        backup = self.state/'greyward-taskbar-v2.json'
        saved = backup.read_bytes()
        self.assertEqual(json.loads(saved)['barConfigs'][0]['leftWidgets'][1]['size'], 3)
        expected = json.loads(self.prefs.read_text())
        self.assertEqual(self.apply(), expected)
        self.assertEqual(backup.read_bytes(), saved)
        self.assertTrue((self.config/'.greyward-bar-v3').is_file())

    def test_interruption_never_replaces_the_restore_point(self):
        self.prefs.write_text(json.dumps({'barConfigs': [DEFAULT_BAR]}))
        original = self.migrate.__globals__['atomic_json']

        def interrupted(path, data):
            if path.name == '.greyward-bar-v2':
                raise OSError('fixture: interrupted after settings rename')
            original(path, data)

        with patch.dict(self.migrate.__globals__, atomic_json=interrupted):
            with self.assertRaises(OSError):
                self.apply()
        self.assertEqual(json.loads(self.backup.read_text()), {'barConfigs': [DEFAULT_BAR]})
        expected = json.loads(self.prefs.read_text())
        self.assertEqual(self.apply(), expected)
        self.assertEqual(json.loads(self.backup.read_text()), {'barConfigs': [DEFAULT_BAR]})


class GraphiteRail(unittest.TestCase):
    def test_graphite_uses_native_opacity_for_the_main_bar_only(self):
        self.assertFalse(DEFAULT_BAR['followInterfaceStyle'])
        self.assertEqual(DEFAULT_BAR['transparency'], 0.55)
        self.assertEqual(DEFAULTS['appearance']['popupTransparency'], 0.82)

    def test_graphite_does_not_change_tone_on_popout_attachment(self):
        # The floating rail uses QML. Opening an attached drawer gives the
        # shared outline to a fragment shader, which uses 8-bit RGB stops.
        patch = (EVOLUTION/'frost.patch').read_text()
        qml = patch.split('+++ b/quickshell/Modules/DBar/BarSurface.qml', 1)[1].split('--- a/', 1)[0]
        shader = patch.split('vec3 rail = ', 1)[1].split('float r = ', 1)[0]
        colours = [tuple(bytes.fromhex(c)) for c in re.findall(
            r'Qt.alpha\("#([0-9a-f]{6})", body\.color\.a\)', qml)]
        glsl = [tuple(map(int, c)) for c in re.findall(
            r'vec3\((\d+)\.,(\d+)\.,(\d+)\.\)', shader)]
        self.assertEqual(len(colours), 4)
        self.assertEqual(glsl, colours)
        # Over black the body should read as dark graphite, even just
        # below the silver rim. Measure the composited 8-bit luma.
        for r, g, b in colours[1:]:
            self.assertLessEqual(DEFAULT_BAR['transparency'] * (.2126*r + .7152*g + .0722*b), 26)
        self.assertIn('mix(surface.a, max(surface.a, .85), join)', patch)
        stops = [float(p) for p in re.findall(r'position: ([0-9.]+);', qml)]
        spans = [float(p) for p in re.findall(r'/(\.\d+), 0\., 1\.', shader)]
        self.assertEqual(spans, [round(b-a, 4) for a,b in zip(stops, stops[1:])])


@unittest.skipUnless(shutil.which('patch') and shutil.which('node'), 'requires patch and Node')
class NetworkIdentity(unittest.TestCase):
    def test_disconnect_vpn_and_stale_callbacks(self):
        # Exercise the plugin functions directly, with no network or user state.
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)/'plugins/greywardPublicIp'
            folder.mkdir(parents=True)
            widget = folder/'PublicIpWidget.qml'
            shutil.copyfile(SESSION/'dms-fedora45-plugins/greywardPublicIp/PublicIpWidget.qml', widget)
            header = '--- a/plugins/greywardPublicIp/PublicIpWidget.qml\n'
            content = (EVOLUTION/'presentation.patch').read_text()
            self.assertEqual(content.count(header), 1)
            diff = header + content.split(header, 1)[1].split('\n--- ', 1)[0].rstrip('\n') + '\n'
            subprocess.run(['patch', '-s', '-p1', '--batch', '--fuzz=0'], cwd=work, input=diff,
                           text=True, check=True)
            source = widget.read_text()
        local = source[source.index('    function chooseLocalAddress('):source.index('    property string networkSnapshot:')]
        routes = source[source.index('    function routeSnapshot('):source.index('    Timer {', source.index('    function routeSnapshot('))]
        callbacks = source[source.index('    function fetchFallback('):source.index('    function chooseLocalAddress(')]
        apply = source[source.index('    function applyIdentity('):source.index('    function requestProvider(')]
        subprocess.run(['node', '-'], check=True, text=True, input=local + routes + callbacks + apply + """
const assert = require("node:assert/strict");
const DMSNetworkService = {networkAvailable:true, networkStatus:"connected", vpnActive:[]};
let networkSnapshot = "";
let scheduled = 0;
const routes = [], providers = [];
const Proc = {runCommand(op, command, done) { routes.push(done); }};
const networkRefreshTimer = {restart() { scheduled++; }};
const initialFetchTimer = {stop() {}}, transientRetryTimer = {stop() {}};
const root = {
    runtimeOwner:true, stateInitialized:true, publicLookupEnabled:true, routeGeneration:0,
    requestInFlight:false, requestGeneration:0, primaryBackoffUntil:0, fallbackBackoffUntil:0,
    requestProvider(provider, endpoint, done) { providers.push(done); },
    processCommandId(op) { return op; }, publishRuntimeState(){}, isPublicAddress(ip) { return !!ip; },
    chooseLocalAddress, refreshLocalAddress, routeSnapshot, applyIdentity, fetchFallback,
};
scheduleNetworkRefresh();
assert.equal(scheduled, 1);
fetchPublicIdentity();
DMSNetworkService.wifiSignalStrength = 67;
scheduleNetworkRefresh();
assert.equal(scheduled, 1);
DMSNetworkService.vpnActive = [{uuid:"example",device:"wg0",state:"activated"}];
scheduleNetworkRefresh();
assert.equal(scheduled, 2);
fetchPublicIdentity();
routes[1]('[{"prefsrc":"10.1.1.1"}]', 0);
providers[1]({identity:{ip:"2001:db8::11",countryCode:"CH"}});
routes[0]('[{"prefsrc":"10.1.1.3"}]', 0);
providers[0]({identity:{ip:"192.0.2.1",countryCode:"US"}});
assert.equal(root.localAddress, "10.1.1.1");
assert.equal(root.publicIp, "2001:db8::11");
assert.equal(root.countryCode, "CH");
assert.equal(root.publicState, "AVAILABLE");
DMSNetworkService.networkStatus = "disconnected";
DMSNetworkService.vpnActive = [];
scheduleNetworkRefresh();
assert.equal(root.localAddress, "");
assert.equal(root.publicIp, "");
assert.equal(root.countryCode, "");
routes[2]("[]", 0);
routes[3]("127.0.0.1 ::1 fe80::1", 0);
assert.equal(root.localAddress, "");
root.publicLookupEnabled = false;
DMSNetworkService.networkStatus = "connected";
scheduleNetworkRefresh();
fetchPublicIdentity();
assert.equal(scheduled, 3);
assert.equal(providers.length, 2);
""")


@unittest.skipUnless(shutil.which('patch') and shutil.which('node'), 'requires patch and Node')
class SecurityActivityLabels(unittest.TestCase):
    def test_only_localize_known_activity_fields(self):
        target = 'plugins/greywardSecure/SecureWidget.qml'
        with tempfile.TemporaryDirectory() as work:
            widget = Path(work)/target
            widget.parent.mkdir(parents=True)
            shutil.copyfile(SESSION/'dms-fedora45-plugins/greywardSecure/SecureWidget.qml', widget)
            for layer in ('client', 'presentation', 'graphite'):
                source = (EVOLUTION/(layer+'.patch')).read_text()
                section = source[source.index('--- a/'+target+'\n'):]
                section = section.split('\n--- a/', 1)[0].rstrip('\n')+'\n'
                subprocess.run(['patch', '-s', '-p1', '--batch', '--fuzz=0'], cwd=work,
                               input=section, text=True, check=True)
            source = widget.read_text()
        start = source.index('    function activityTitle(')
        end = source.index('    function refreshSummary()', start)
        subprocess.run(['node', '-'], check=True, text=True, input=source[start:end] + """
const assert = require("node:assert/strict");
let french = true;
const device = {kind: 'usb', title: 'Camera in use', detail: 'Device rule matched'};
assert.equal(activityTitle(device), device.title);
assert.equal(activityDetail(device), 'Autorisé par une règle dédiée');
const sensor = {kind: 'camera', title: 'Camera in use', detail: 'Device rule matched'};
assert.equal(activityTitle(sensor), 'Caméra utilisée');
assert.equal(activityDetail(sensor), sensor.detail);
const unknown = {kind: 'camera', title: 'Camera unavailable', detail: '<untrusted name>'};
assert.equal(activityTitle(unknown), unknown.title);
assert.equal(activityDetail(unknown), unknown.detail);
french = false;
for (const row of [device, sensor, unknown]) {
    assert.equal(activityTitle(row), row.title);
    assert.equal(activityDetail(row), row.detail);
}
""")
