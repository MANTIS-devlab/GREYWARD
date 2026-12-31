#!/usr/bin/python3
"""Offline 0.6.6 qualification build. Output has no selector or install hooks."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[2]
ENV = PROJECT/'environment'
ID = 'v2.2.2-1'
SOURCE = '7b1436f3b6170b71e182be2a9810514e9c14c3bdd59638035a808a2f7f583d4e'
VENDOR = '1b8f1736e449746bc2b89dd546ca3f3318ea6e6fb75d54dccb4720a57d6f8976'
PREDECESSOR_RECEIPT_SHA256 = '58f9edc961a094cf449b9a6c344a42978a30ee0c7b097c644df8f353aa767fc5'
CARRY = ('desktop-shortcuts', 'grouped-minimize', 'sparkline-renderer', 'wlr-output-readiness')
# DNF and the login verifier must consume one reviewed Qt tuple.
def qt_dependencies(spec):
    result = {}
    for line in spec.splitlines():
        if not line.startswith('Requires: qt6-'):
            continue
        _, name, op, version = line.split()
        if op != '=' or name in result or '%' in version:
            raise ValueError(f'Expected a unique exact Qt dependency: {line}')
        result[name] = version
    if not result:
        raise ValueError('Missing Qt runtime requirements')
    return result


QT = qt_dependencies((HERE / 'review.spec').read_text())


def digest(path):
    with path.open('rb') as data:
        return hashlib.file_digest(data, 'sha256').hexdigest()


def inventory(root):
    paths = list(root.rglob('*'))
    if any(p.is_symlink() for p in paths):
        raise ValueError('Unexpected alias in build tree')
    return {p.relative_to(root).as_posix():digest(p) for p in sorted(paths) if p.is_file()}


def unpack(path, expected, dest):
    if digest(path) != expected:
        raise ValueError(f'Archive changed: {path.name}')
    with tarfile.open(path) as archive:
        archive.extractall(dest, filter='data')


def patch(root, source, strip=1):
    with source.open('rb') as stream:
        subprocess.run(['patch','--batch','--forward','--fuzz=0','--no-backup-if-mismatch',
                        '-p'+str(strip)], stdin=stream, cwd=root, check=True)


def prepare(inputs, work):
    unpack(inputs/'dms-source.tar.gz', SOURCE, work/'src')
    unpack(inputs/'dms-cli-2.2.2.tar.gz', VENDOR, work/'vendor')
    src = work/'src/DankMaterialShell-2.2.2'
    vendored = work/'vendor/dms-cli-2.2.2'
    if inventory(src/'core') != {k:v for k,v in inventory(vendored).items() if not k.startswith('vendor/')}:
        raise ValueError('Release and vendor sources disagree')
    (vendored/'vendor').rename(src/'core/vendor')
    for name in ('location','location-demand','shell','brightness'):
        patch(src, HERE/(name+'.patch'))
    base = json.loads((ENV/'production/dms-fedora45-release.json').read_text())
    for name in CARRY:
        source = ENV/'patches/dms-2.0'/('greyward-'+name+'.patch')
        if not any(row['file']==source.name and row['sha256']==digest(source) for row in base['patches']):
            raise ValueError('Unreviewed predecessor patch')
        patch(src/'quickshell', source, 3)
    for layer in ('dms-2.0-plugins','dms-fedora45-plugins'):
        shutil.copytree(ENV/'session'/layer,src/'plugins',dirs_exist_ok=True)
    patch(src, HERE/'client.patch')
    patch(src, HERE/'presentation.patch')
    patch(src, HERE/'panels.patch')
    patch(src, HERE/'graphite.patch')
    patch(src, HERE/'frost.patch')
    # Both files are part of the signed ordinary shell inventory. Compile only
    # at image/package build time, with the same Qt toolchain as Dux.
    shaders = src/'quickshell/Shaders'
    for name in ('bar_chrome', 'greyward_horizon'):
        subprocess.run(['/usr/lib64/qt6/bin/qsb', '--glsl', '100 es,120,150',
                        '-o', shaders/'qsb'/f'{name}.frag.qsb', shaders/'frag'/f'{name}.frag'],
                       check=True)
    manifests = list((src/'plugins').glob('*/plugin.json'))
    if len(manifests) != 7:
        raise ValueError('Unexpected plugin inventory')
    for path in manifests:
        plugin=json.loads(path.read_text())
        if plugin['id'] != path.parent.name or plugin['requires_dms'] != '=2.0.0':
            raise ValueError('Unexpected plugin predecessor')
        plugin['requires_dms']='=2.2.2'
        path.write_text(json.dumps(plugin,indent=2)+'\n')
    return src


def build(src, work, jobs):
    subprocess.run(['cmake','-S',src/'dux-qt-runtime','-B',work/'qt','-GNinja',
                    '-DCMAKE_SKIP_RPATH=ON','-DCMAKE_BUILD_TYPE=Release','-DCRASH_HANDLER=OFF','-DDISTRIBUTOR=GREYWARD',
                    '-DGIT_REVISION=46e7e9d2','-DCMAKE_CXX_FLAGS_RELEASE=-O1 -DNDEBUG'],check=True)
    subprocess.run(['cmake','--build',work/'qt','--parallel',str(jobs)],check=True)
    env=dict(os.environ, CGO_ENABLED='0', GOTOOLCHAIN='local', GOPROXY='off', GOMAXPROCS=str(jobs))
    shutil.copyfile(HERE/'demand_test.go', src/'core/internal/server/location/demand_test.go')
    shutil.copyfile(HERE/'geoclue_bus_test.go', src/'core/internal/geolocation/geoclue_bus_test.go')
    env['GREYWARD_TEST_PRIVATE_BUS']='1'
    subprocess.run(['dbus-run-session','--','go','test','-count=1','-mod=vendor','-tags','distro_binary',
                    './internal/server/location','./internal/geolocation'],
                   cwd=src/'core',env=env,check=True)
    subprocess.run(['go','build','-mod=vendor','-trimpath','-tags','distro_binary',
                    '-ldflags=-s -w -X main.Version=2.2.2','-o',work/'dms','./cmd/dms'],
                   cwd=src/'core',env=env,check=True)


def stage(src, work, predecessor):
    if digest(predecessor) != PREDECESSOR_RECEIPT_SHA256:
        raise ValueError('Unreviewed protected authentication predecessor')
    previous=json.loads(predecessor.read_text())
    dest=work/'payload'
    (dest/'bin').mkdir(parents=True)
    shutil.copyfile(work/'dms',dest/'bin/dms')
    (dest/'bin/dms').chmod(0o755)
    qt=dest/'bin/libdux-qt-runtime.so.0'
    shutil.copyfile(work/'qt/src/libdux-qt-runtime.so.0',qt)
    shutil.copytree(src/'quickshell',dest/'shell')
    shutil.copytree(src/'plugins',dest/'plugins')
    shutil.copyfile(HERE/'cli-policy.json',dest/'cli-policy.json')
    for name in ('LICENSE','dux-qt-runtime/LICENSE','dux-qt-runtime/LICENSE-GPL'):
        shutil.copyfile(src/name,dest/name.replace('/','-'))
    receipt={
        'schema':'greyward.dms-release/v1','releaseId':ID,
        'dms':{'tag':'v2.2.2','apiVersion':47,'settingsConfigVersion':55},
        'inputs':{'source':SOURCE,'vendor':VENDOR},'authenticationReceiptSha256':PREDECESSOR_RECEIPT_SHA256,
        'compatibility':{**previous['compatibility'],**QT},
        'previousFirstPartyFiles':previous['firstPartyFiles'],
        'usbguardApprovalSha256':previous['usbguardApprovalSha256'],
        'usbguardAuthApprovalSha256':previous['usbguardAuthApprovalSha256'],
        'policySha256':digest(dest/'cli-policy.json'),'binarySha256':digest(dest/'bin/dms'),
        'runtimeSha256':digest(qt),'shellFiles':inventory(dest/'shell'),
        'firstPartyFiles':inventory(dest/'plugins'),
        'activation':{'eligible':False,'pending':['protected-login','authorization','output-loss',
                                                  'upgrade-and-rollback','performance','soak']}}
    (dest/'release.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    return dest


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs',type=Path)
    parser.add_argument('work',type=Path)
    parser.add_argument('--jobs',type=int,default=3,choices=range(1,17))
    args=parser.parse_args()
    work=args.work.resolve()
    work.mkdir()
    src=prepare(args.inputs,work)
    build(src,work,args.jobs)
    stage(src,work,args.inputs/'authentication-release.json')
