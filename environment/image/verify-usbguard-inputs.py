#!/usr/bin/env python3
"""Refuse stale protected-session and USB approval inputs before ISO staging."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess


SOURCES = {
    'connectivity': {
        **{'security-center/security-context/bin/' + name: '/usr/libexec/' + name
           for name in ('greyward-vpn-recovery', 'greyward-update-action', 'greyward-auto-update')},
        'security-center/security-context/bin/90-greyward-vpn':
            '/usr/lib/NetworkManager/dispatcher.d/90-greyward-vpn',
        **{'security-center/security-context/systemd/' + name: '/usr/lib/systemd/system/' + name
           for name in ('greyward-auto-update.service', 'greyward-vpn-recovery.service')},
        'security-center/security-context/systemd/10-greyward-control-plane.conf':
            '/usr/lib/systemd/system/opensnitch.service.d/10-greyward-control-plane.conf',
        **{'security-center/security-context/greyward_security_context/' + name:
           '/usr/lib/greyward-security-context/greyward_security_context/' + name
           for name in ('update_center_bus.py', 'update_center.py', 'offline_integrity.py',
                        'shell_summary.py', 'shell_experience.py', 'privacy_capsule.py', 'user_bus.py')},
        'security-center/security-context/systemd/10-greyward-offline-integrity.conf':
            '/usr/lib/systemd/system/dnf5-offline-transaction.service.d/10-greyward-offline-integrity.conf',
    },
    'startup-f45': {
        'packaging/greyward-enrollment/20-greyward-protected-login.conf':
            '/usr/lib/systemd/system/greetd.service.d/20-greyward-protected-login.conf',
        **{'packaging/greyward-enrollment/' + name: '/usr/lib/systemd/system/' + name
           for name in ('greyward-seat-upgrade.service', 'greyward-sync-auth-dbus.service',
                        'greyward-login-recovery.service')},
        'packaging/greyward-enrollment/enroll.py': '/usr/libexec/greyward-enrollment',
        'packaging/greyward-enrollment/sync-auth-dbus.py': '/usr/libexec/greyward-sync-auth-dbus',
        'packaging/greyward-enrollment/migrate-dms-shell.py': '/usr/libexec/greyward-migrate-protected-dms-shell',
    },
    'desktop-session': {
        'environment/session/greyward_oauth_callback.cil': '/usr/share/selinux/packages/greyward_oauth_callback.cil',
        'environment/session/greyward-desktop-defaults': '/usr/local/libexec/greyward-desktop-defaults',
        'environment/session/greyward-display-reprobe': '/usr/local/libexec/greyward-display-reprobe',
        'environment/session/greyward-display-reprobe.service': '/usr/lib/systemd/system/greyward-display-reprobe.service',
        'environment/session/70-greyward-display-reprobe.rules': '/usr/lib/udev/rules.d/70-greyward-display-reprobe.rules',
        'environment/session/greyward-desktop-defaults.conf': '/usr/lib/systemd/user/greyward-desktop-icons.service.d/10-default-shortcuts.conf',
        'environment/session/greyward-dms-session-migrate': '/usr/local/libexec/greyward-dms-session-migrate',
    },
    'screenshot-enrollment': {
        'packaging/greyward-enrollment/migrate-screenshot.py':
            '/usr/libexec/greyward-migrate-screenshot',
        'security-center/packaging/application-security/desktop/labwc-screenshot.patch':
            '/usr/share/greyward-application-security/enrollment/patches/labwc-screenshot.patch',
        'security-center/packaging/application-security/desktop/labwc-session-lock-output-focus.patch':
            '/usr/share/greyward-application-security/enrollment/patches/labwc-session-lock-output-focus.patch',
        **{'environment/production/selinux/greyward-application-display.' + suffix:
           '/usr/share/greyward-application-security/enrollment/policy/greyward_application_display.' + suffix
           for suffix in ('te', 'fc')},
    },
    'screenshot-session': {
        'environment/session/greyward-screenshot': '/usr/local/libexec/greyward-screenshot',
        'environment/session/greyward-screenshot.desktop': '/usr/local/share/applications/org.gnome.Screenshot.desktop',
    },
    # A live policy-only repair is not present in an imported Enrollment RPM.
    'flatpak-session': {
        'environment/production/selinux/greyward-application-session.' + suffix:
            '/usr/share/greyward-application-security/enrollment/policy/greyward_application_session.' + suffix
        for suffix in ('te', 'fc')
    },
    # Required for both source builds and installed-RPM imports: a migrated
    # desktop can work while the same RPM's fresh-enrollment generator is stale.
    'ordinary-role': {
        'security-center/packaging/application-security/desktop/prepare.py':
            '/usr/share/greyward-application-security/desktop/prepare.py',
        'security-center/packaging/application-security/desktop/ordinary-policy.py':
            '/usr/share/greyward-application-security/desktop/ordinary-policy.py',
        'security-center/packaging/application-security/desktop/verify.py':
            '/usr/share/greyward-application-security/desktop/verify.py',
    },
    'dms': {'packaging/greyward-dms/verify.py': '/usr/libexec/greyward-dms-verify'},
    'context': {
        'security-center/security-context/bin/greyward-runtime-boundary-check':
            '/usr/libexec/greyward-runtime-boundary-check',
        **{'security-center/security-context/greyward_security_context/' + name:
           '/usr/lib/greyward-security-context/greyward_security_context/' + name
           for name in ('network_location.py', 'geoip_update.py', 'user_bus.py', 'intelligence.py',
                        'network_patterns.py', 'network_intelligence.py', 'sensor_health.py',
                        'intelligence_service.py', 'process_identity.py')},
        'security-center/security-context/systemd/greyward-history-evidence.service':
            '/usr/lib/systemd/system/greyward-history-evidence.service',
        **{'security-center/security-context/greyward_security_context/' + name:
           '/usr/lib/greyward-security-context/greyward_security_context/' + name
           for name in ('history_evidence.py', 'control_plane.py', 'network_merge.py',
                        'recovery.py', 'file_security.py')},
        'security-center/security-context/bin/greyward-geoip-update': '/usr/libexec/greyward-geoip-update',
        **{'security-center/security-context/systemd/greyward-geoip-update.' + suffix:
           '/usr/lib/systemd/system/greyward-geoip-update.' + suffix for suffix in ('service', 'timer')},
        'security-center/security-context/config/greyward-geoip.sysusers': '/usr/lib/sysusers.d/greyward-geoip.conf',
        'security-center/security-context/greyward_security_context/usbguard.py':
            '/usr/lib/greyward-security-context/greyward_security_context/usbguard.py',
        'security-center/security-context/greyward_security_context/usbguard_session.py':
            '/usr/lib/greyward-security-context/greyward_security_context/usbguard_session.py',
    },
    'application-security': {
        'security-center/packaging/application-security/greyward-application-security-workflows.service':
            '/usr/lib/systemd/system/greyward-application-security-workflows.service',
        'security-center/packaging/application-security/authentication/assemble.py':
            '/usr/share/greyward-application-security/authentication/assemble.py',
        'security-center/data/greyward-security-status.svg':
            '/usr/share/greyward-application-security/authentication/greyward-security-status.svg',
        'security-center/data/greyward-symbol.svg':
            '/usr/share/greyward-application-security/authentication/greyward-symbol.svg',
        'security-center/packaging/application-security/desktop/materialize.py':
            '/usr/share/greyward-application-security/desktop/materialize.py',
    },
    'enrollment': {
        'environment/production/selinux/greyward-application-services.te':
            '/usr/share/greyward-application-security/enrollment/policy/greyward_application_services.te',
        'packaging/greyward-enrollment/runtime-boundary.cil':
            '/usr/share/greyward-application-security/enrollment/policy/runtime-boundary.cil',
        'environment/production/selinux/greyward-application-services.fc':
            '/usr/share/greyward-application-security/enrollment/policy/greyward_application_services.fc',
        'packaging/greyward-enrollment/dbus-service-contexts.conf':
            '/usr/share/greyward-application-security/enrollment/policy/dbus-service-contexts.conf',
        'packaging/greyward-enrollment/enroll.py': '/usr/libexec/greyward-enrollment',
        'packaging/greyward-enrollment/migrate-dms-shell.py': '/usr/libexec/greyward-migrate-protected-dms-shell',
        **{'environment/production/selinux/' + name: '/usr/share/greyward-application-security/enrollment/policy/' + name.replace('-', '_')
           for name in ('greyward-application-usbguard-approval.te', 'greyward-application-usbguard-approval.fc',
                        'greyward-application-auth.te', 'greyward-application-auth.fc')},
    },
}


def rpm_file(package, installed_path):
    producer = subprocess.Popen(['rpm2cpio', str(package)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        result = subprocess.run(['cpio', '-i', '--quiet', '--to-stdout', '.' + installed_path],
                                stdin=producer.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        producer.stdout.close()
        _, error = producer.communicate(timeout=60)
        if result.returncode or producer.returncode:
            raise ValueError('Cannot inspect RPM payload: ' + installed_path)
        return result.stdout
    finally:
        if producer.poll() is None:
            producer.kill()
            producer.communicate()


def normalized(value):
    return value.replace(b'\r\n', b'\n')


def verify(repo, package, kind, read=rpm_file, manifest=None):
    for source, installed in SOURCES[kind].items():
        expected = (repo / source).read_bytes()
        actual = read(package, installed)
        # Fedora's brp-mangle-shebangs resolves /bin/sh to /usr/bin/sh.
        # Permit exactly that native packaging transformation, not body drift.
        if installed == '/usr/libexec/greyward-geoip-update':
            expected = normalized(expected).replace(b'#!/bin/sh\n', b'#!/usr/bin/sh\n', 1)
            actual = normalized(actual).replace(b'#!/bin/sh\n', b'#!/usr/bin/sh\n', 1)
        if not actual or normalized(actual) != normalized(expected):
            raise ValueError('Stale or missing security payload, rebuild ' + kind + ': ' + installed)
    if kind == 'screenshot-enrollment':
        receipt = json.loads(read(package, '/usr/share/greyward-application-security/enrollment/inputs.json'))
        prepare = runpy.run_path(str(repo / 'security-center/packaging/application-security/desktop/prepare.py'))
        try:
            _, digest = prepare['parse_compositor_receipt'](receipt)
        except RuntimeError as error:
            raise ValueError(str(error)) from error
        if hashlib.sha256(read(package, '/usr/libexec/greyward-protected-labwc')).hexdigest() != digest:
            raise ValueError('Protected compositor binary differs from enrollment receipt')
        if receipt.get("labwcCommit") == prepare["LABWC_0204"]:
            # 0.20.4 combines capture and lock focus in the protected patch.
            for field, part in (("protectedPatchSha256", "protected-020"),
                                ("zeroOutputsPatchSha256", "zero-outputs"),
                                ("focusEdgePatchSha256", "focus-edge"),
                                ("frostPatchSha256", "frost-020")):
                patch = repo / "packaging/greyward-enrollment" / f"labwc-{part}.patch"
                if receipt[field] != hashlib.sha256(normalized(patch.read_bytes())).hexdigest():
                    raise ValueError("Stale protected compositor patch: " + part)
        else:
            source = repo / 'security-center/packaging/application-security/desktop/labwc-screenshot.patch'
            if receipt.get('screenshotPatchSha256') != hashlib.sha256(normalized(source.read_bytes())).hexdigest():
                raise ValueError('Stale or missing screenshot compositor source receipt')
            focus = repo / 'security-center/packaging/application-security/desktop/labwc-session-lock-output-focus.patch'
            if receipt.get('lockFocusPatchSha256') != hashlib.sha256(normalized(focus.read_bytes())).hexdigest():
                raise ValueError('Stale or missing protected lock focus source receipt')
    if kind == 'application-security':
        release = json.loads((manifest or repo / 'environment/production/dms-release.json').read_text())['releaseId']
        settings = json.loads((repo / 'environment/session/dankmaterialshell/settings.json').read_text())
        materializer = runpy.run_path(str(repo / 'security-center/packaging/application-security/desktop/materialize.py'))
        try:
            materializer['preflight'](release, settings)
        except RuntimeError as error:
            raise ValueError(f'Protected authentication rejected the selected DMS release {release}') from error
    if kind == 'dms':
        release = json.loads((manifest or repo / 'environment/production/dms-release.json').read_text())['releaseId']
        receipt = json.loads(read(package, '/usr/lib/greyward/dms/' + release + '/release.json'))
        for key, source in [('usbguardApprovalSourceSha256', 'usbguard-approval.go'),
                            ('usbguardAuthApprovalSourceSha256', 'usbguard-approval-execute.go')]:
            # Older reviewed builds recorded CRLF checkout bytes. Bind the
            # receipt to exactly the canonical LF or CRLF representation;
            # neither missing evidence nor actual source drift is accepted.
            content = normalized((repo / 'packaging/greyward-dms' / source).read_bytes())
            expected = {hashlib.sha256(value).hexdigest() for value in
                        (content, content.replace(b'\n', b'\r\n'))}
            if receipt.get(key) not in expected:
                raise ValueError('Stale or missing USB approval helper source receipt: ' + key)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--rpm', type=Path, required=True)
    parser.add_argument('--kind', choices=sorted(SOURCES), required=True)
    parser.add_argument('--dms-manifest', type=Path)
    args = parser.parse_args()
    verify(args.repo, args.rpm, args.kind, manifest=args.dms_manifest)
    print('Verified packaged security inputs for ' + args.kind)
