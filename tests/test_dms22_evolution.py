"""Exercise the same account migrator as the ordinary systemd user unit."""
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SESSION = ROOT / 'environment/session'
migrate = runpy.run_path(str(SESSION/'greyward-dms-state-migrate'))['migrate']
DEFAULT = json.loads((SESSION/'dms-2.0-defaults/experience.json').read_text())


class ClassicLayout(unittest.TestCase):
    def test_restore_after_interruption_retains_current_lock_policy_and_user_plugins(self):
        from unittest.mock import patch
        module = runpy.run_path(str(SESSION/'greyward-dms-state-migrate'))
        with tempfile.TemporaryDirectory() as temp:
            roots = {k:Path(temp)/k for k in ('config','state','data','cache')}
            config, state, cache = [roots[k]/'dms' for k in ('config','state','cache')]
            config.mkdir(parents=True)
            prefs = config/'settings.json'
            old = [{'id':'my-bar','centerWidgets':[{'id':'clock'}]}]
            prefs.write_text(json.dumps(dict(barConfigs=old, customPowerActionLock='untrusted')))
            plugins = config/'plugin_settings.json'
            plugins.write_text('{"greywardSecure":{"enabled":false}}')
            release = 'v2.2.1-1'
            with patch('subprocess.run',side_effect=OSError('interrupted')):
                with self.assertRaises(OSError):
                    module['directory_migration'](roots,release,Path('/bin/true'))
            backup = module['directory_migration'](roots,release,Path('/bin/true'))
            self.assertEqual((backup/'config/dms/settings.json').read_bytes(),prefs.read_bytes())
            migrate(config,state,cache,Path(temp)/'system',release,experience=DEFAULT,
                    protected_authentication=True)
            current = json.loads(prefs.read_text())
            current.update(fontFamily='Retained')
            current['barConfigs'][0]['centerWidgets'].append({'id':'greywardSecure'})
            prefs.write_text(json.dumps(current))
            for _ in range(2):
                module['restore_layout'](config,state)
                self.assertEqual(json.loads(prefs.read_text()),dict(current, barConfigs=old))
            self.assertEqual(json.loads(prefs.read_text())['customPowerActionLock'],'/usr/bin/greyward-guard lock')
            self.assertFalse(json.loads(plugins.read_text())['greywardSecure']['enabled'])
            self.assertEqual(json.loads((backup/'before-layout-restore.json').read_text())['barConfigs'],
                             current['barConfigs'])
            with self.assertRaises(ValueError):
                module['directory_migration'](dict(roots,data=Path(temp)/'other'),release,Path('/bin/true'))


    def test_previous_trial_recovers_only_the_bar_without_a_companion(self):
        module = runpy.run_path(str(SESSION/'greyward-dms-state-migrate'))
        with tempfile.TemporaryDirectory() as temp:
            roots = {k:Path(temp)/k for k in ('config','state','data','cache')}
            config, state, cache = [roots[k]/'dms' for k in ('config','state','cache')]
            config.mkdir(parents=True)
            prefs = config/'settings.json'
            old = [dict(id='my-bar', centerWidgets=['clock','greywardSecure'], position=1)]
            prefs.write_text(json.dumps(dict(barConfigs=old, customPowerActionLock='untrusted')))
            module['directory_migration'](roots,'v2.2.1-2',Path('/bin/true'))
            (config/'.greyward-island-v1').write_text('{"release":"v2.2.1-2"}')
            prefs.write_text(json.dumps(dict(barConfigs=[dict(id='my-bar',centerWidgets=[dict(id='island')])],
                                             fontFamily='Current')))
            for _ in range(2):
                migrate(config,state,cache,Path(temp)/'system','v2.2.1-3',
                        experience=DEFAULT,protected_authentication=True)
                actual = json.loads(prefs.read_text())
                self.assertEqual(actual['barConfigs'], old)
                self.assertEqual(actual['customPowerActionLock'], '/usr/bin/greyward-guard lock')
                self.assertEqual(actual['fontFamily'], 'Current')
                (config/'.greyward-cards-v1').unlink()

    def test_notice_companion_removed_without_resetting_personal_layout(self):
        with tempfile.TemporaryDirectory() as temp:
            config,state,cache = [Path(temp)/k/'dms' for k in ('config','state','cache')]
            config.mkdir(parents=True)
            keep = dict(id='personal',centerWidgets=['clock','greywardSecure'],position=1)
            prefs = config/'settings.json'
            prefs.write_text(json.dumps(dict(barConfigs=[keep,dict(id='greyward-notices',dot=True)])))
            (config/'.greyward-notices-v1').write_text('{"release":"v2.2.1-3"}')
            for _ in range(2):
                migrate(config,state,cache,Path(temp)/'system','v2.2.1-4',
                        experience=DEFAULT,protected_authentication=True)
                self.assertEqual(json.loads(prefs.read_text())['barConfigs'], [keep])

    def test_existing_desktop_backup_first_run_and_next_upgrade(self):
        with tempfile.TemporaryDirectory() as temp:
            config, state, cache = [Path(temp)/p/'dms' for p in ('config','state','cache')]
            config.mkdir(parents=True)
            state.mkdir(parents=True)
            plugin = config/'plugins/greywardSecure'
            plugin.mkdir(parents=True)
            (plugin/'custom.qml').write_text('custom')
            settings = config/'settings.json'
            personal = dict(configVersion=42, customFont='Inter', barConfigs=[
                dict(id='left', screenPreferences=['DP-1']), dict(id='right',screenPreferences=['HDMI-A-1'])])
            settings.write_text(json.dumps(personal))
            session = state/'session.json'
            session.write_text('{"configVersion":7,"barPinnedApps":[],"wallpaperPath":"night.png"}')
            args = (config, state, cache, Path(temp)/'system')
            restore = migrate(*args,'v2.2.1-1',experience=DEFAULT,protected_authentication=True)
            self.assertEqual(json.loads((restore/'config/settings.json').read_text()),personal)
            first = json.loads(settings.read_text())
            self.assertEqual(first['configVersion'],42)
            self.assertEqual(first['customFont'],'Inter')
            self.assertEqual(first['barConfigs'],personal['barConfigs'])
            self.assertEqual(first['customPowerActionLock'],'/usr/bin/greyward-guard lock')
            first['barConfigs'][0]['centerWidgets'] = []
            settings.write_text(json.dumps(first))
            for release in ['v2.2.1-1','v2.2.1-2']:
                migrate(*args,release,experience=DEFAULT,protected_authentication=True)
                self.assertEqual(json.loads(settings.read_text()),first)
            self.assertEqual((plugin/'custom.qml').read_text(),'custom')
            self.assertEqual(json.loads(session.read_text()),dict(configVersion=7,barPinnedApps=[],wallpaperPath="night.png"))


class ProtectedSource(unittest.TestCase):
    def test_authentication_input_is_independently_pinned(self):
        import hashlib
        from unittest.mock import patch
        verify = runpy.run_path(str(ROOT/'packaging/greyward-dms/verify.py'))
        source = verify['verify_authentication_source']
        with tempfile.TemporaryDirectory() as temp, patch.dict(source.__globals__,{'trusted':lambda *args:None}):
            base = Path(temp)
            auth = base/verify['AUTH_SOURCE']
            (auth/'shell').mkdir(parents=True)
            (auth/'bin').mkdir()
            (auth/'bin/dms').write_bytes(b'protected backend')
            (auth/'shell/shell.qml').write_bytes(b'authentication only')
            def sha(path):
                return hashlib.sha256(path.read_bytes()).hexdigest()
            manifest = auth/'release.json'
            packages = dict(quickshell='qs', labwc='labwc', greeter='greeter', uwsm='uwsm')
            manifest.write_text(json.dumps(dict(schema='greyward.dms-release/v1',
                releaseId=auth.name,dms=dict(tag='v2.0.0'),compatibility=packages,
                binarySha256=sha(auth/'bin/dms'),shellFiles={'shell.qml':sha(auth/'shell/shell.qml')})))
            receipt = dict(authenticationReceiptSha256=sha(manifest),compatibility=packages)
            self.assertEqual(source(base,receipt,set()),auth)
            with self.assertRaises(ValueError):
                source(base,{**receipt,'compatibility':dict(packages,quickshell='unreviewed')},set())
            (auth/'shell/shell.qml').write_bytes(b'ordinary shell')
            with self.assertRaises(ValueError):
                source(base,receipt,set())
            manifest.write_text('{}')
            with self.assertRaises(ValueError):
                source(base,receipt,set())


class ShellNavigation(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node") and shutil.which("patch"), "requires Node and patch")
    def test_patched_client_restores_before_focus_and_still_routes_on_failure(self):
        evolution = ROOT / "packaging/greyward-dms/evolution"
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            for layer in ("dms-2.0-plugins", "dms-fedora45-plugins"):
                shutil.copytree(SESSION / layer, work / "plugins", dirs_exist_ok=True)
            runpy.run_path(str(evolution / "build.py"))["patch"](work, evolution / "client.patch")
            plugin = work / "plugins/greywardSecure"
            source = (plugin / "SecurityClient.qml").read_text()
            launcher = (plugin / "SecurityLauncher.qml").read_text()
        helpers = source[source.index("    function activateSecurityCenterWindow("):
                         source.index("    function finishSecurityCenterLaunch(")]
        route = source[source.index("    function openRoute("):source.index("    function openSecurityCenter(")]
        execute = launcher[launcher.index("    function executeItem("):launcher.rindex("}")]
        subprocess.run(["node", "-"], check=True, input=helpers + route + execute + """
const assert = require("node:assert/strict");
const calls = [];
const ToplevelManager = {toplevels: {values: [
  {appId: "unrelated", activate() { assert.fail(); }},
  {appId: "greyward-security-center", minimized: true,
   activate() { assert.equal(this.minimized, false); calls.push("focus"); }}
]}};
const Quickshell = {execDetached(args) { calls.push(args); }};
const incident = "incident-" + "7".repeat(24);
const launcher = "/usr/bin/greyward-security-center-route";
openRoute("history", incident);
assert.deepEqual(calls, ["focus", [launcher, "history", incident]]);
findSecurityCenterWindow().activate = () => { throw Error("window closed"); };
openRoute("files");
ToplevelManager.toplevels.values = [];
const routes = [{action: "network"}];
let pluginService = {pluginDaemonInstances: {greywardSecure: {openRoute: r => calls.push(r)}}};
executeItem({action: "unknown"});
executeItem({action: "network"});
pluginService = null;
executeItem({action: "network"});
assert.deepEqual(calls.slice(2), [[launcher, "files"], "network", [launcher, "network"]]);
""", text=True)
