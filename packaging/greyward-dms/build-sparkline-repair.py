#!/usr/bin/env python3
"""Build a closed protected-shell repair from a manifest-locked predecessor RPM.

Preserve the audited executables. Accept only the renderer repair or the
matched Fedora 45 security cards and monitor recovery changes. A new protected generation and
quiescent receipt migration are required. Normal full source builds still use
build.sh and the same exact-preimage patch in the canonical manifest.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import shutil

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('dms_assemble',ROOT/'packaging/greyward-dms/assemble.py')
assemble=importlib.util.module_from_spec(spec);spec.loader.exec_module(assemble)
NAME='DCommon/Widgets/DSparkline.qml'
OLD='        preferredRendererType: Shape.CurveRenderer'
NEW="""        // Qt 6.11.2 CurveRenderer crashes on valid sampled chart fills.
        // Keep GPU rendering, isolating the fallback to these small graphs.
        preferredRendererType: Shape.GeometryRenderer
        layer.enabled: true
        layer.samples: 4"""

def update_cards(payload, runtime, receipt, manifest, original):
    """The protected shell consumes one hook. No plugin runs on the auth seat."""
    if (manifest["releaseId"] != "v2.0.0-12" or receipt["releaseId"] != "v2.0.0-9"
            or manifest["build"]["fedora"] != 45 or original != manifest["previousFirstPartyFiles"]
            or original != receipt["firstPartySources"]):
        raise ValueError("Unexpected card update base")
    plugins = payload / "etc/xdg/quickshell/dms-plugins"
    roots = [ROOT / manifest["firstPartyDirectory"], ROOT / "environment/session/dms-fedora45-plugins"]
    sources = {p.relative_to(root).as_posix():p for root in roots for p in root.rglob("*") if p.is_file()}
    hashes = {name:assemble.sha(source) for name,source in sources.items()}
    changed = {name for name in hashes if original.get(name) != hashes[name]}
    if (set(original) != set(sources) or hashes != manifest["firstPartySources"]
            or changed != {"greywardSecure/SecurityClient.qml", "greywardSecure/SecurityNotice.qml"}):
        raise ValueError("Unreviewed security plugin change")
    for name in changed:
        shutil.copyfile(sources[name], plugins / name)
    receipt["firstPartyFiles"] = hashes
    asset = "assets/greyward-settings.svg"
    settings = ROOT / "environment/session/dms-2.0" / asset
    if (assemble.sha(settings) != assemble.sha(ROOT / "branding/source/greyward-settings.svg")
            or manifest["shellAdditions"]["files"] != dict(receipt["shellAdditions"]["files"], **{asset:assemble.sha(settings)})):
        raise ValueError("Unreviewed shell addition")
    shutil.copyfile(settings, runtime / "shell" / asset)


def prepare(payload,m):
    cards = "cardUpdate" in m["build"]
    pin=m["build"]["cardUpdate" if cards else "sparklineRepair"]
    before=pin['baseReleaseId'];after=m['releaseId']
    if not all(re.fullmatch(r'v2\.0\.0-[1-9][0-9]*',v) for v in (before,after)) or before==after or pin['requiresProtectedMigration'] is not True:
        raise ValueError('Repair needs distinct protected generations and quiescent migration')
    runtime=payload/'usr/lib/greyward/dms'/before
    receipt=json.loads((runtime/'release.json').read_text())
    if receipt['releaseId']!=before:raise ValueError('Predecessor generation mismatch')
    for key in ('dms','dankCommon','dankgo','inputs','compatibility'):
        if receipt.get(key)!=m.get(key):raise ValueError('Unreviewed source change: '+key)
    if receipt['patches']!=m['patches'][:(-2 if cards else -1)]:raise ValueError('Unexpected patch history')
    files,digest=assemble.tree_receipt(runtime/'shell')
    if files!=receipt['shellFiles'] or digest!=pin['baseShellSha256']:raise ValueError('Predecessor shell mismatch')
    actual={p.relative_to(payload/'etc/xdg/quickshell/dms-plugins').as_posix():assemble.sha(p) for p in (payload/'etc/xdg/quickshell/dms-plugins').rglob('*') if p.is_file()}
    if receipt['firstPartyFiles'] != actual:
        raise ValueError('Predecessor plugin receipt mismatch')
    if cards:
        update_cards(payload, runtime, receipt, m, actual)
    elif actual != m['firstPartySources'] or receipt['firstPartySources'] != actual or receipt['shellAdditions'] != m['shellAdditions']:
        raise ValueError('Plugin change outside repair')
    for key,path in [('binarySha256',runtime/'bin/dms'),('usbguardApprovalSha256',payload/'usr/libexec/greyward-usbguard-approval'),('usbguardAuthApprovalSha256',payload/'usr/libexec/greyward-usbguard-auth-approval')]:
        if assemble.sha(path)!=receipt[key] or receipt[key]!=pin['executables'][key]:raise ValueError('Executable drift: '+key)
    patch=m['patches'][-1];source=ROOT/m['patchDirectory']/patch['file']
    if cards:
        changes = {
            "greyward-security-cards.patch": ["Modules/Notifications/Popup/NotificationPopup.qml"],
            "greyward-screen-return.patch": ["Common/ShellLayout.qml", "Modules/DBar/DBarBody.qml", "ShellCore.qml", "Common/OutputModel.js", "Modules/Settings/DisplayConfig/DisplayConfigState.qml", "Common/DeferredAction.qml"],
        }
        for item, (name, paths) in zip(m["patches"][-2:], changes.items(), strict=True):
            source = ROOT / m["patchDirectory"] / name
            if (item["file"] != name or item["preimages"] != {path: files[path] for path in paths}
                    or assemble.sha(source) != item["sha256"]
                    or assemble.apply_exact(runtime / "shell", source.read_text()) != paths):
                raise ValueError(f"Unexpected shell patch: {name}")
    else:
        if patch['file']!='greyward-sparkline-renderer.patch' or patch['preimages']!={NAME:files[NAME]} or assemble.sha(source)!=patch['sha256']:raise ValueError('Unexpected repair patch')
        original=(runtime/'shell'/NAME).read_text()
        if original.count(OLD)!=1:raise ValueError('Renderer preimage changed')
        if assemble.apply_exact(runtime/'shell',source.read_text())!=[NAME] or (runtime/'shell'/NAME).read_text()!=original.replace(OLD,NEW,1):raise ValueError('Repair exceeds renderer-only change')
    files,digest=assemble.tree_receipt(runtime/'shell')
    if digest!=m['shell']['sha256']:raise ValueError('Repaired shell mismatch')
    receipt.update(m);receipt['shellFiles']=files
    (runtime/'release.json').write_text(json.dumps(receipt,indent=2)+'\n')
    runtime.rename(runtime.with_name(after))
    selector=payload/'etc/greyward/dms-release'
    if selector.read_text().strip()!=before:raise ValueError('Unexpected selector')
    selector.write_text(after+'\n')
    launcher=payload/'usr/bin/dms'
    if not launcher.is_symlink() or str(launcher.readlink())!='/usr/lib/greyward/dms/'+before+'/bin/dms':raise ValueError('Unexpected DMS entrypoint')
    launcher.unlink();launcher.symlink_to('/usr/lib/greyward/dms/'+after+'/bin/dms')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fedora45', action='store_true')
    parser.add_argument('base_rpm',type=Path);parser.add_argument('output',type=Path);args=parser.parse_args()
    if os.getuid()==0:parser.error('Use an unprivileged builder')
    name = 'dms-fedora45-release.json' if args.fedora45 else 'dms-2.0-candidate.json'
    m=json.loads((ROOT/'environment/production'/name).read_text())
    pin=m['build']['cardUpdate' if args.fedora45 else 'sparklineRepair']
    if assemble.sha(args.base_rpm)!=pin['baseRpmSha256']:parser.error('Predecessor artifact mismatch')
    if subprocess.check_output(['rpm','-qp','--scripts',str(args.base_rpm)],text=True).strip():parser.error('Unexpected scriptlets')
    args.output.mkdir();out=args.output.resolve()
    for name in ('BUILD','BUILDROOT','RPMS','SOURCES','SPECS','SRPMS','tmp'):(out/name).mkdir()
    payload=out/'SOURCES/payload';payload.mkdir()
    stream=subprocess.Popen(['rpm2cpio',str(args.base_rpm.resolve())],stdout=subprocess.PIPE)
    try:subprocess.run(['cpio','-idm','--quiet','--no-absolute-filenames'],cwd=payload,stdin=stream.stdout,check=True)
    finally:stream.stdout.close()
    if stream.wait():raise ValueError('RPM extraction failed')
    prepare(payload,m)
    requirements=subprocess.check_output(['rpm','-qp','--requires',str(args.base_rpm)],text=True).splitlines()
    requirements=[r for r in requirements if not r.startswith(('rpmlib(','config('))]
    version,generation=m['releaseId'][1:].rsplit('-',1)
    content=f"""%global __os_install_post %{{nil}}
Name: greyward-dms
Version: {version}
Release: {generation}%{{?dist}}
Summary: GREYWARD desktop with a verified shell update
License: GPL-3.0-only AND MIT
AutoReqProv: no
"""+''.join('Requires: '+v+'\n' for v in requirements)+"""%description
Manifest-locked executables, plugins and protected shell. Requires protected-profile migration.
%prep
%build
%install
mkdir -p %{buildroot}
cp -a %{_sourcedir}/payload/. %{buildroot}/
%files
%defattr(-,root,root,-)
%config /etc/greyward/dms-release
/usr/bin/dms
/usr/libexec/greyward-dms-verify
/usr/libexec/greyward-usbguard-approval
/usr/libexec/greyward-usbguard-auth-approval
/etc/xdg/quickshell/dms-plugins
"""+'/usr/lib/greyward/dms/'+m['releaseId']+'\n'
    path=out/'SPECS/greyward-dms.spec';path.write_text(content)
    subprocess.run(['rpmbuild','--define','_topdir '+str(out),'--define','_tmppath '+str(out/'tmp'),'-bb',str(path)],check=True)

if __name__=='__main__':main()
