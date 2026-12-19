"""Ordinary-account migration on a disposable desktop with the packaged DMS CLI."""
import json
from pathlib import Path
import runpy

migration = runpy.run_path('/session/greyward-dms-state-migrate')
experience = json.loads(Path('/session/dms-2.0-defaults/experience.json').read_text())
roots = {name: Path.home()/base for name,base in
         [('state','.local/state'),('config','.config'),('data','.local/share'),('cache','.cache')]}
config = roots['config']/'dms'
config.mkdir(parents=True)
settings = config/'settings.json'
settings.write_text(json.dumps(dict(experience['appearance'], configVersion=42, weatherEnabled=False,
                                    currentThemeName='custom', currentThemeCategory='generic',
                                    customThemeFile='/usr/share/greyward/dms/greyward-obsidian.json',
                                    useAutoLocation=False, updaterNotify=True)))
original = settings.read_bytes()
session = roots['state']/'dms/session.json'
session.parent.mkdir(parents=True)
session.write_text('{"configVersion":7,"barPinnedApps":[]}')
# A user plugin with a colliding name must survive but must not be loaded.
local = config/'plugins/greywardSecure'
local.mkdir(parents=True)
(local/'plugin.json').write_text('{"id":"greywardSecure","version":"99.0.0","type":"daemon"}')
for release in ['v2.2.1-1','v2.2.1-1','v2.2.1-2']:
    backup = migration['directory_migration'](roots, release, Path('/candidate/bin/dms'))
    if release.endswith('-1'):
        assert (backup/'config/dms/settings.json').read_bytes() == original
    migration['migrate'](config, session.parent, roots['cache']/'dms',
                         Path('/etc/xdg/quickshell/dms-plugins'),release,
                         protected_authentication=True,experience=experience)
assert json.loads(session.read_text())['barPinnedApps'] == []
assert (local/'plugin.json').is_file()
assert json.loads(settings.read_text())['barConfigs'] == experience['appearance']['barConfigs']
