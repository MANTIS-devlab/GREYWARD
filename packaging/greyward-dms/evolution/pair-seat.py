#!/usr/bin/python3
"""Pair the 0.6.5 protected seat with the 2.2.2 greeter, offline.

Rebuild protected Labwc and pair the reviewed session and UWSM receipt.
Keep the rest of the approved non-experimental seat payload identical.
"""
import argparse
import json
import os
import hashlib
from pathlib import Path
import subprocess as sp

PINS = {
    'greyward-dms-2.0.0-14.2.fc45.x86_64.rpm':
        'b99234d2044e59f060d7f86583a0646e17e17cd637bcd0d1f035581bdd7d857a',
    'greyward-application-enrollment-0.1.0-140.fc45.x86_64.rpm':
        'e1913d058857cc45a5224f8ad70b71a5509b479ffb2ab563b8347edaa931cbc6',
}
RECEIPT = '/usr/lib/greyward/dms/v2.0.0-14/release.json'
OLD = '14c422383eb101dd5040c5851e5163476e4d05d3f15daa42ed9e66402ff375e8'


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def query(rpm, fmt):
    return sp.check_output(['rpm', '-qp', '--qf', fmt, rpm], text=True)


def inventory(rpm):
    rows = query(rpm, '[%{FILENAMES}\t%{FILEMODES}\t%{FILEFLAGS}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\t%{FILELINKTOS}\t%{FILEDIGESTS}\n]')
    return dict(row.split('\t', 1) for row in rows.splitlines())


def rebuild_compositor(src, out):
    source = src / 'labwc-0.20.4-source.tar.gz'
    directory = Path(__file__).resolve().parents[2] / 'greyward-enrollment'
    patches = [directory / ('labwc-' + name + '.patch') for name in ('protected-020', 'zero-outputs', 'focus-edge', 'frost-020')]
    if [sha(item) for item in (source, *patches)] != [
            'b55e7c89e3713d5f8b2abbdc89b3f6bf9908cd8c4defbb9695cce5635261c96d',
            'e34e0b797d8969b3920aa862a0a5528148f8cefa19b35bea7bbd86a73b9c0492',
            'd4a49e11a03284d2298dd8cd7bb9eeebff9d4646bfbbb27df45c3b5ba6857dd9',
            'f867e8d90bdaef5ec03984a68158abfb412a828644ab80504b190c7c7028cedc',
            '41b5839582d526f47b227638babbe2d0253926245a3cb0b55200e716815a13da']:
        raise ValueError('Unreviewed compositor source')
    work = out / 'compositor'
    work.mkdir()
    def run(*cmd, **opts):
        sp.run(cmd, check=True, cwd=work, **opts)
    run('tar', '-xf', source, '--strip-components=1')
    for item in patches:
        with item.open('rb') as f:
            run('patch', '--batch', '--fuzz=0', '-p1', stdin=f)
    env = os.environ.copy()
    for name, macro, flags in [('CFLAGS', 'build_cflags', ' -fPIE'), ('LDFLAGS', 'build_ldflags', ' -pie -Wl,-z,now,-z,relro')]:
        line = sp.check_output(['rpm', '-E', '%{' + macro + '}'], text=True).strip()
        if not line.startswith('-'):
            raise RuntimeError('Fedora build flags unavailable')
        env[name] = line + flags
    run('meson', 'setup', 'build', '--buildtype=release', '--wrap-mode=nofallback', '-Dman-pages=disabled',
        '-Dtest=enabled', '-Dxwayland=disabled', env=env)
    run('ninja', '-C', 'build', '-j2')
    run('meson', 'test', '-C', 'build', '--no-rebuild', '--print-errorlogs')
    binary = work / 'build/labwc'
    run('strip', '--strip-debug', binary)
    return binary, dict(labwcCommit='269df4552fafdf47d6da2e324822002ab0254f34', labwcSourceSha256=sha(source),
                        labwcSha256=sha(binary), protectedPatchSha256=sha(patches[0]), zeroOutputsPatchSha256=sha(patches[1]),
                        focusEdgePatchSha256=sha(patches[2]), frostPatchSha256=sha(patches[3]))


def refresh_seat(src, out, tree, before):
    binary, hashes = rebuild_compositor(src, out)
    exe = tree / 'usr/libexec/greyward-protected-labwc'
    receipt = tree / 'usr/share/greyward-application-security/enrollment/inputs.json'
    migration = tree / 'usr/libexec/greyward-migrate-protected-dms-shell'
    if sha(migration) != '3d703cc79b4e207037fb2758faec401bfe9eef6d7ba66e56758ed6e9acd765a3':
        raise ValueError('Unexpected desktop migrator')
    # Keep one implementation of the guarded, reversible theme migration.
    # The protected authentication payload and its original build receipt stay intact.
    updated = (Path(__file__).resolve().parents[2] / 'greyward-enrollment/migrate-dms-shell.py').read_text()
    compile(updated, str(migration), 'exec')
    for path, data in [(exe, binary.read_bytes()), (migration, updated.encode()),
                       (receipt, (json.dumps(dict(schema='greyward.enrollment-inputs/v1', **hashes), indent=2)+'\n').encode())]:
        key = '/' + path.relative_to(tree).as_posix()
        mode = path.stat().st_mode & 0o777
        path.chmod(0o600)
        path.write_bytes(data)
        path.chmod(mode)
        before[key] = before[key].rsplit('\t', 1)[0] + '\t' + sha(path)


def pair(src, out):
    if any(sha(src / name) != checksum for name, checksum in PINS.items()):
        raise ValueError('Unreviewed predecessor')
    out.mkdir()
    for name in PINS:
        rpm = src / name
        pkg, version, license_id, summary = query(rpm, '%{NAME}\n%{VERSION}\n%{LICENSE}\n%{SUMMARY}').splitlines()
        auth = pkg == 'greyward-dms'
        release = '14.4' if auth else '140.3.1'
        base = out / pkg
        tree = base / 'tree'
        tree.mkdir(parents=True)
        with sp.Popen(['rpm2cpio', rpm], stdout=sp.PIPE) as archive:
            sp.run(['cpio', '--quiet', '-idm', '--no-absolute-filenames'], stdin=archive.stdout, cwd=tree, check=True)
            if archive.wait():
                raise RuntimeError('Invalid payload')
        before = inventory(rpm)
        files = []
        for path, attrs in before.items():
            mode, flags = attrs.split('\t')[:2]
            flag = {'0': '', '1': '%config ', '128': '%license '}[flags]
            files.append(('%dir ' if int(mode) & 0o170000 == 0o040000 else '') + flag + '"' + path + '"')
        if auth:
            manifest = tree / RECEIPT[1:]
            if sha(manifest) != OLD:
                raise ValueError('Unexpected protected receipt')
            text = manifest.read_text()
            for a, b in [('"rpmRelease": "14.2"', '"rpmRelease": "14.4"'),
                         ('0.24.3-1.fc45', '0.28.0-1.fc45'),
                         ('"session": "0.1.0-55"', '"session": "0.1.0-55.3"'),
                         ('1:2.2.1-1.fc45', '1:2.2.2-1.fc45'),
                         ('greyward-dms-2.0.0-14.2.fc45', 'greyward-dms-2.0.0-14.4.fc45'),
                         ('"enrollment": "0.1.0-136"', '"enrollment": "0.1.0-140.2"'),
                         ('"applicationSecurity": "0.1.0-106"', '"applicationSecurity": "0.1.0-109"'),
                         ('"files": "1.3.1-14"', '"files": "1.5.1-6"')]:
                if text.count(a) != 1:
                    raise ValueError(a)
                text = text.replace(a, b)
            manifest.write_text(text)
            (out / 'authentication-release.json').write_text(text)
        pre = query(rpm, '%{PREIN}')
        if not auth:
            refresh_seat(src, out, tree, before)
            if pre.count('140.fc45') != 1:
                raise ValueError('Unexpected enrollment transaction')
            pre = pre.replace('140.fc45', release + '.fc45')
            (base / 'pre').write_text(pre)
        requires = sp.check_output(['rpm', '-qp', '--requires', rpm], text=True).splitlines()
        deps = []
        for dep in requires:
            if dep.startswith(('rpmlib(', 'config(', 'lib', 'rtld(', '/bin/sh', '/usr/bin/python3')):
                continue
            value = dep.replace('uwsm = 0.24.3-1.', 'uwsm = 0.28.0-1.').replace('dms-greeter = 1:2.2.1-', 'dms-greeter = 1:2.2.2-').replace('greyward-dms = 2.0.0-14.2.', 'greyward-dms = 2.0.0-14.4.')
            deps.append(('Requires(pre): ' if dep == 'python3-rpm' else 'Requires: ') + value)
        spec = base / 'pair.spec'
        spec.write_text('\n'.join([
            'Name: '+pkg, 'Version: '+version, 'Release: '+release+'.fc45', 'License: '+license_id, 'Summary: '+summary,
            *deps, '%global debug_package %{nil}', '%global __os_install_post %{nil}',
            '%description', summary, '%install', 'mkdir -p %{buildroot}', 'cp -a "%{_topdir}/tree/." "%{buildroot}/"',
            '' if auth else '%pre -f %{_topdir}/pre', '%files', *files, '']))
        sp.run(['rpmbuild', '-bb', '--define', '_topdir '+str(base), str(spec)], check=True)
        result, = base.glob('RPMS/*/*.rpm')
        after = inventory(result)
        if auth:
            before[RECEIPT] = before[RECEIPT].removesuffix(OLD) + sha(manifest)
        if before != after or query(result, '%{PREIN}') != pre:
            raise ValueError(('Payload drift', [key for key in before.keys() | after.keys() if before.get(key) != after.get(key)][:4]))
        print(pkg, 'verified', len(after))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path)
    parser.add_argument('out', type=Path)
    args = parser.parse_args()
    pair(args.inputs.resolve(), args.out.resolve())
