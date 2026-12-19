#!/usr/bin/python3
"""Build a parallel ordinary desktop for an explicitly authorized physical trial."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import build

REVISION = 'v2.2.1-4'
BASE = Path('/usr/lib/greyward/dms') / REVISION
SELECTOR = '/usr/share/greyward/dms-cards/release'
VERIFY = '/usr/libexec/greyward-dms-cards-verify'
PLUGIN_DIR = '/etc/xdg/quickshell/dms-plugins'
SESSION = build.ENV/'session'


def adapt(src, dst, replacements, mode=0o755):
    text = src.read_text()
    for old, new in replacements.items():
        if old not in text:
            raise ValueError(f'Unrecognized input {src}: {old}')
        text = text.replace(old, new)
    dst.write_text(text)
    dst.chmod(mode)


def prepare(candidate, dest):
    subprocess.run([sys.executable, '-IB', build.PROJECT/'tests/dms22/inventory.py', candidate], check=True)
    root = dest / BASE.relative_to('/')
    files = dest / 'usr/libexec'
    files.mkdir(parents=True)
    shutil.copytree(candidate, root)
    manifest = root/'release.json'
    receipt = json.loads(manifest.read_text())
    # DMS watches one system directory. Leave the enrolled 2.0 plugins
    # untouched and bind this renderer to the trial's own verified files.
    plugin = root/'shell/Services/PluginService.qml'
    plugin_path = str(BASE/'plugins')
    adapt(plugin, plugin, {PLUGIN_DIR:plugin_path}, 0o644)
    receipt['shellFiles'] = build.inventory(root/'shell')
    receipt['releaseId'] = REVISION
    receipt['qualificationReceiptSha256'] = build.digest(candidate/'release.json')
    receipt['acceptance'] = dict(releaseAccepted=False, pending=receipt['activation']['pending'])
    receipt['activation'] = dict(scope='physical-migration-test', eligible=True, pending=[])
    manifest.write_text(json.dumps(receipt, sort_keys=True, indent=2)+'\n')
    selector = dest/SELECTOR.lstrip('/')
    selector.parent.mkdir(parents=True)
    selector.write_text(REVISION+'\n')
    policy = dest/'usr/share/dms/cli-policy.json'
    policy.parent.mkdir(parents=True)
    (root/'cli-policy.json').rename(policy)
    paths = {'/etc/greyward/dms-release':SELECTOR, PLUGIN_DIR:plugin_path}
    adapt(build.HERE.parent/'verify.py', files/Path(VERIFY).name, paths)
    verifier = {'/usr/libexec/greyward-dms-verify':VERIFY}
    adapt(SESSION/'greyward-dms-state-migrate', files/'greyward-dms-cards-state', paths | verifier)
    adapt(SESSION/'greyward-dms-session-migrate', files/'greyward-dms-cards-migrate',
          {'/usr/local/libexec/greyward-dms-state-migrate':'/usr/libexec/greyward-dms-cards-state'})
    adapt(SESSION/'greyward-dms', files/'greyward-dms-cards',verifier)
    adapt(SESSION/'greyward-dms-runtime-check', files/'greyward-dms-cards-check',
          verifier | {'/usr/local/bin/greyward-dms':'/usr/libexec/greyward-dms-cards'})
    # Import unchanged modules from the installed provider. Leave the system
    # bus, authorization agent and protected session executables intact.
    context = root/'context/greyward_security_context'
    context.mkdir(parents=True)
    (context/'__init__.py').write_text("__path__.append('/usr/lib/greyward-security-context/greyward_security_context')\n")
    for module in ('shell_runtime','notification_router','intelligence_notices','shell_experience'):
        src = build.PROJECT/'security-center/security-context/greyward_security_context'/(module+'.py')
        shutil.copyfile(src,context/src.name)
    templates = selector.parent
    (templates/'greyward-desktop-icons.conf').write_text("""[Service]
ExecStartPre=
ExecStartPre=/usr/libexec/greyward-dms-cards-check --desktop-only --wait 30
""")
    (templates/'greyward-security-context-user.conf').write_text(f"""[Service]
ExecStart=
ExecStart=/usr/bin/python3 -IB -c "import sys; sys.path.insert(0,'{BASE}/context'); from greyward_security_context.session10_bus import main; main()"
""")
    (templates/'greyward-dms.conf').write_text("""[Service]
ExecStartPre=
ExecStartPre=/usr/libexec/greyward-dms-cards-verify --authentication
ExecStartPre=/usr/libexec/greyward-dms-cards-migrate
ExecStart=
ExecStart=/usr/libexec/greyward-dms-cards run --session
ExecStartPost=
ExecStartPost=/usr/libexec/greyward-dms-cards-check --desktop-only --wait 30
Environment=DMS_DISABLE_POLKIT=1
UnsetEnvironment=HTTP_PROXY http_proxy NO_PROXY no_proxy
""")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate',type=Path)
    parser.add_argument('dest',type=Path)
    args = parser.parse_args()
    prepare(args.candidate,args.dest)
