#!/usr/bin/env python3
"""Build/reuse reviewed component RPMs, leaving existing builders in charge."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def fingerprint(paths, toolchain):
    files = sorted({p for root in paths for p in ([root] if root.is_file() else root.rglob('*'))
                    if p.is_file() and not any(part in {'target', 'node_modules', '.git', '__pycache__'} for part in p.relative_to(REPO).parts)
                    and p.suffix != '.pyc'})
    items = [(p.relative_to(REPO).as_posix(), digest(p)) for p in files]
    return hashlib.sha256(json.dumps([items, toolchain], separators=(',', ':')).encode()).hexdigest()


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, **kwargs)


def nevra(path):
    return run('rpm', '-qp', '--qf', '%{NEVRA}', path, capture_output=True, text=True).stdout


def dms_package_identity(manifest):
    version, generation = manifest['releaseId'].removeprefix('v').rsplit('-', 1)
    revision = manifest.get('build', {}).get('rpmRelease', generation)
    if not isinstance(revision, str) or not re.fullmatch(re.escape(generation) + r'(?:\.[1-9][0-9]*)?', revision):
        raise SystemExit('Invalid DMS package-only revision')
    return 'greyward-dms-' + version + '-' + revision


def dms_build_command(repo, dms_inputs, output, builder, privileged_caller=False):
    # HTTP fixtures need loopback, never host networking. The only root action
    # inside the new network namespace precedes the unprivileged build.
    command = ['unshare', '--net', 'sh', '-eu', '-c',
               'ip link set dev lo up; exec "$@"', 'greyward-isolated-build',
               'runuser', '-u', builder, '--']
    if not privileged_caller:
        command = ['sudo', '-n', *command]
    return [*command, 'bash', repo/'packaging/greyward-dms/build.sh', dms_inputs, output]


def security_build_command(repo, source, output, builder, cargo_target, build_parent):
    return ['runuser', '-u', builder, '--', 'env',
            f'GREYWARD_SECURITY_CENTER_SOURCE={source}',
            f'GREYWARD_SECURITY_CENTER_OUTPUT={output}',
            f'GREYWARD_CARGO_TARGET_DIR={cargo_target}',
            f'GREYWARD_RPMBUILD_PARENT={build_parent}',
            'bash', repo/'environment/development/build-security-center.sh']


def chown_build_tree(path, account, root):
    path = Path(path)
    resolved = path.resolve()
    root = Path(root).resolve()
    if path.is_symlink() or not resolved.is_relative_to(root) or resolved in {Path('/'), Path.home()}:
        raise SystemExit('Refusing unsafe privileged build directory: ' + str(path))
    if not resolved.exists():
        resolved.mkdir(parents=True, mode=0o700)
    paths = [resolved]
    for directory, names, files in os.walk(resolved, followlinks=False):
        parent = Path(directory)
        for name in names + files:
            child = parent / name
            if child.is_symlink():
                raise SystemExit('Refusing symlink in privileged build directory: ' + str(child))
            paths.append(child)
    for item in paths:
        os.chown(item, account.pw_uid, account.pw_gid)


def publish(path, text):
    # The component lock serializes writers. Readers must see complete files
    # even if a build host loses power during publication.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(text.encode())
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(temporary, path)
            descriptor = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            temporary.unlink(missing_ok=True)


def artifacts(entry):
    return {p.relative_to(entry).as_posix(): p for p in entry.rglob('*.rpm')
            if 'SRPMS' not in p.relative_to(entry).parts and '-debug' not in p.name}


def measure(entry, name, key):
    rpms = artifacts(entry)
    files = {**rpms, **{p.relative_to(entry).as_posix(): p
                       for p in entry.rglob('security-center-build-manifest.tsv')}}
    if not rpms or any(p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(entry)
                       for p in files.values()):
        raise SystemExit('Corrupt cached component: ' + name)
    return {'component': name, 'input_sha256': key,
            'files': {k: digest(v) for k, v in files.items()},
            'packages': {k: nevra(v) for k, v in rpms.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--dms-inputs', type=Path, required=True)
    parser.add_argument('--builder-user', help='Unprivileged account for DMS and Security Center builds when the component builder runs as root.')
    parser.add_argument('--only', default='dms,security,session,branding')
    args = parser.parse_args()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=True)
    import fcntl
    lock = (output / '.lock').open('a'); fcntl.flock(lock, fcntl.LOCK_EX)
    inputs = {'dms': ['packaging/greyward-dms', 'environment/production/dms-release.json',
                       'environment/patches/dms', 'environment/session/greyward-dms',
                       'environment/session/dankmaterialshell/plugins'],
              'security': ['security-center', 'environment/development/build-security-center.sh'],
              'session': ['packaging/greyward-session', 'environment/session',
                          'environment/production/greyward-start-dms-greeter',
                          'environment/flatpak/labwc-portals.conf',
                          'environment/flatpak/greyward-portal-backends.conf',
                          'environment/production/greyward-start-labwc',
                          'environment/production/labwc-autostart', 'environment/production/labwc-environment'],
              'branding': ['packaging/greyward-branding', 'branding',
                           'environment/production/desktop-entry-overrides/org.gnome.Loupe.desktop',
                           'environment/flatpak/software-runtime.desktop']}
    # Never carry forward components that --only did not verify in this run.
    results = {}
    for name in args.only.split(','):
        if name not in inputs: parser.error('Unknown component: ' + name)
        # Session is independently packaged. Its build host may lack the UI
        # and Go SDKs, and upgrading them does not change the session RPM.
        tools = (('python3', 'rpm-build', 'selinux-policy-devel') if name == 'session' else
                 ('rust', 'cargo', 'golang', 'python3', 'rpm-build', 'webkit2gtk4.1-devel'))
        toolchain = run('rpm', '-q', '--qf', '%{NEVRA}\n', *tools,
                        capture_output=True, text=True).stdout
        key = fingerprint([REPO / p for p in inputs[name]], toolchain)
        entry = output / name / key; receipt_path = entry / 'receipt.json'
        started = time.monotonic()
        if entry.is_symlink() or entry.parent.is_symlink() or receipt_path.is_symlink():
            raise SystemExit('Unsafe component cache: ' + name)
        # Refuse known identity reuse before compiling. A changed downstream
        # input/toolchain needs a new package revision, even in development.
        specs = [REPO / 'security-center/packaging/greyward-security-center.spec', REPO / 'security-center/packaging/greyward-security-context.spec'] if name == 'security' else [REPO / {'dms':'packaging/greyward-dms/greyward-dms.spec', 'session':'packaging/greyward-session/greyward-session.spec', 'branding':'packaging/greyward-branding/SPECS/greyward-branding.spec'}[name]]
        identities = []
        for spec in specs:
            if name == 'dms':
                m=json.loads((REPO / 'environment/production/dms-release.json').read_text())
                identity=dms_package_identity(m)
            else:
                text=spec.read_text(); fields={k:re.search(r'^'+k+r':\s*(\S+)',text,re.M)[1] for k in ('Name','Version','Release')}
                identity='-'.join(fields.values()).replace('%{?dist}','')
            claim=output / 'identities' / identity
            if claim.exists() and claim.read_text().strip() != key:
                raise SystemExit('Increment package revision; changed input reuses ' + identity)
            identities.append(claim)
        if receipt_path.is_file():
            try:
                receipt = json.loads(receipt_path.read_text())
            except (ValueError, RecursionError):
                raise SystemExit('Corrupt cached component: ' + name)
            expected = measure(entry, name, key)
            if not isinstance(receipt, dict) or any(receipt.get(k) != v for k, v in expected.items()):
                raise SystemExit('Corrupt cached component: ' + name)
            for claim in identities:
                if not claim.exists():
                    claim.parent.mkdir(exist_ok=True)
                    publish(claim, key+'\n')
            results[name] = dict(receipt, reused=True)
            continue
        if entry.exists():
            # A build interrupted before its receipt is never an input. Keep
            # the evidence outside the next build rather than merging trees.
            retained = Path(tempfile.mkdtemp(prefix='.incomplete-', dir=entry.parent))
            entry.rename(retained/'build')
            print('Retained incomplete build at', retained, file=sys.stderr)
        entry.mkdir(parents=True)
        if name == 'dms':
            import pwd
            if os.geteuid() == 0:
                if not args.builder_user:
                    raise SystemExit('Root-run DMS builds require --builder-user so rpmbuild does not run as root.')
                try:
                    account = pwd.getpwnam(args.builder_user)
                except KeyError as error:
                    raise SystemExit('Unknown DMS builder account: ' + args.builder_user) from error
                if account.pw_uid == 0:
                    raise SystemExit('DMS RPM builds must use an unprivileged builder account.')
                os.chown(entry, account.pw_uid, account.pw_gid)
                user = args.builder_user
                privileged_caller = True
            else:
                user = pwd.getpwuid(os.getuid()).pw_name
                if args.builder_user and args.builder_user != user:
                    raise SystemExit('A non-root caller may build only as its own account.')
                privileged_caller = False
            run(*dms_build_command(REPO, args.dms_inputs.resolve(), entry/'build', user, privileged_caller))
        elif name == 'session':
            run('bash', REPO/'packaging/greyward-session/build.sh', entry/'build')
        elif name == 'security':
            env=dict(os.environ, GREYWARD_SECURITY_CENTER_SOURCE=str(REPO/'security-center'), GREYWARD_SECURITY_CENTER_OUTPUT=str(entry/'rpms'))
            if os.geteuid() == 0:
                import pwd
                if not args.builder_user:
                    raise SystemExit('Root-run Security Center builds require --builder-user so Rust tests do not run as root.')
                try:
                    account = pwd.getpwnam(args.builder_user)
                except KeyError as error:
                    raise SystemExit('Unknown Security Center builder account: ' + args.builder_user) from error
                if account.pw_uid == 0:
                    raise SystemExit('Security Center RPM builds must use an unprivileged builder account.')
                os.chown(entry, account.pw_uid, account.pw_gid)
                cargo_target = Path(env.get('GREYWARD_CARGO_TARGET_DIR', str(Path.home()/'.cache/greyward/package-cargo-target')))
                build_parent = Path(env.get('GREYWARD_RPMBUILD_PARENT', str(Path.home()/'.cache/greyward-build')))
                chown_build_tree(cargo_target, account, output.parent)
                chown_build_tree(build_parent, account, output.parent)
                run(*security_build_command(REPO, REPO/'security-center', entry/'rpms', args.builder_user,
                                            cargo_target, build_parent))
            else:
                if args.builder_user:
                    import pwd
                    account = pwd.getpwnam(args.builder_user)
                    if account.pw_uid != os.geteuid():
                        raise SystemExit('A non-root caller may build Security Center only as its own account.')
                run('bash', REPO/'environment/development/build-security-center.sh', env=env)
        else:
            build=entry/'build'
            for folder in ('BUILD','BUILDROOT','SOURCES','SPECS','RPMS','SRPMS'): (build/folder).mkdir(parents=True, exist_ok=True)
            shutil.copytree(REPO/'packaging/greyward-branding/SOURCES', build/'SOURCES', dirs_exist_ok=True)
            for source in ('branding/generated/boot/greyward-symbol-256.png','branding/source/greyward-symbol.svg',
                           'branding/source/greyward-software.svg', 'branding/source/greyward-image-viewer.svg',
                           'branding/source/greyward-settings.svg', 'branding/source/greyward-screenshot.svg',
                           'branding/source/greyward-terminal.svg',
                           'branding/source/greyward-mailcraft.svg',
                           'branding/source/greyward-sheets.svg',
                           'branding/source/greyward-writer.svg',
                           'branding/source/greyward-slides.svg',
                           'branding/source/greyward-pdf.svg',
                           'environment/production/desktop-entry-overrides/org.gnome.Loupe.desktop',
                           'environment/flatpak/software-runtime.desktop'):
                shutil.copyfile(REPO/source, build/'SOURCES'/Path(source).name)
            spec=REPO/'packaging/greyward-branding/SPECS/greyward-branding.spec'
            run('rpmbuild','--define','_topdir '+str(build),'-bb',spec)
        if fingerprint([REPO / p for p in inputs[name]], toolchain) != key:
            raise SystemExit('Component inputs changed during build: ' + name)
        receipt = measure(entry, name, key)
        receipt['build_seconds'] = time.monotonic() - started
        for claim in identities:
            claim.parent.mkdir(exist_ok=True)
            publish(claim, key+'\n')
        publish(receipt_path, json.dumps(receipt, indent=2)+'\n')
        results[name]=dict(receipt,reused=False)
    publish(output/'selected-components.json', json.dumps(results, indent=2)+'\n')
    print(json.dumps(results,indent=2))


if __name__ == '__main__': main()
