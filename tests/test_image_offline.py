"""Standalone media failure and network-boundary regression tests."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("offline", ROOT / "environment/image/build-offline.py")
offline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(offline)


class OfflineTests(unittest.TestCase):
    def test_desktop_runtime_check_precedes_factory_shortcuts(self):
        # A later ExecStartPre= reset erases the factory defaults command.
        env = ROOT / "environment"
        provision = (env / "production/provision.sh").read_text()
        acceptance = (env / "production/production-acceptance.sh").read_text()
        prefix = "/etc/systemd/user/$unit.service.d/"
        selection = provision.split(prefix, 1)[1].split('"', 1)[0]
        self.assertIn(prefix + selection, acceptance)
        spec = (ROOT / "packaging/greyward-session/greyward-session.spec").read_text()
        seed = spec.split("greyward-desktop-icons.service.d/", 1)[1].splitlines()[0]
        self.assertLess(selection, seed)
        self.assertIn("ExecStartPre=/usr/local/libexec/greyward-desktop-defaults",
                      (env / "session/greyward-desktop-defaults.conf").read_text())

    @unittest.skipUnless(os.name != 'nt' and os.environ.get('GREYWARD_SESSION_RPM') and shutil.which('cpio'),
                         'Explicit built Session RPM visual closure')
    def test_built_session_visual_contract_rejects_stale_theme_and_overview(self):
        import shlex
        source = (ROOT / 'environment/image/build.sh').read_text()
        reader = source.split('# BEGIN candidate visual payload contract', 1)[1].split('# END candidate visual payload contract', 1)[0]
        package = os.environ['GREYWARD_SESSION_RPM']
        with tempfile.TemporaryDirectory() as directory:
            session = Path(directory)
            for name in ('dankmaterialshell/greyward-obsidian.json', 'dms-2.0-defaults/experience.json'):
                destination = session / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes((ROOT / 'environment/session' / name).read_bytes())
            script = 'set -euo pipefail\nsession_rpm=' + shlex.quote(package) + '\n' + reader
            env = dict(os.environ, session=str(session))
            result = subprocess.run(['bash', '-c', script], env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            for name in ('dankmaterialshell/greyward-obsidian.json', 'dms-2.0-defaults/experience.json'):
                destination = session / name
                original = destination.read_bytes()
                destination.write_bytes(b'stale visual defaults\n')
                result = subprocess.run(['bash', '-c', script], env=env, text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('stale or missing visual defaults', result.stderr)
                destination.write_bytes(original)

    @unittest.skipUnless(os.name != 'nt' and shutil.which('bash'), 'Native Bash contract reader')
    def test_package_contract_accepts_crlf_but_rejects_missing_payload(self):
        source = (ROOT / 'environment/image/build.sh').read_text()
        reader = source.split("  while IFS='|' read -r package path; do", 1)[1].split(
            '  cp -a "$security_build_manifest"', 1)[0]
        reader = "while IFS='|' read -r package path; do" + reader
        with tempfile.TemporaryDirectory() as directory:
            contract = Path(directory) / 'security-center-contract.tsv'
            script = '''set -euo pipefail
center_rpm=center
context_rpm=context
rpm_query() {
  case "$2" in
    center) printf '/usr/bin/fixture\\n' ;;
    context) printf '/usr/libexec/fixture-context\\n' ;;
    *) return 1 ;;
  esac
}
''' + reader
            for missing in (False, True):
                content = 'greyward-security-center|/usr/bin/fixture\r\ngreyward-security-context|/usr/libexec/fixture-context\r\n'
                if missing:
                    content = content.replace('/usr/bin/fixture', '/usr/bin/missing')
                contract.write_bytes(content.encode())
                result = subprocess.run(['bash', '-c', script], capture_output=True, text=True,
                                        env={**os.environ, 'production': directory})
                self.assertEqual(result.returncode == 0, not missing, result.stderr)

    def test_local_flathub_descriptor_is_url_and_key_pinned(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'flathub.flatpakrepo'
            destination = Path(temporary) / 'offline/flathub.flatpakrepo'
            destination.parent.mkdir()
            key = 'test signing key'
            source.write_text(
                '[Flatpak Repo]\n'
                f'Url={offline.FLATHUB_REPO_URL}\n'
                f'GPGKey={key}\n',
                encoding='utf-8',
            )
            expected_key_hash = hashlib.sha256(key.encode()).hexdigest()
            with patch.dict(offline.os.environ, {'GREYWARD_FLATHUB_REPO_FILE': str(source)}), \
                 patch.object(offline, 'FLATHUB_REPO_GPG_KEY_SHA256', expected_key_hash), \
                 patch.object(offline, 'download') as download:
                offline.prepare_flathub_repo(destination)
                self.assertEqual(destination.read_bytes(), source.read_bytes())
                download.assert_not_called()

            source.write_text('[Flatpak Repo]\nUrl=https://untrusted.invalid/\nGPGKey=test signing key\n')
            with patch.dict(offline.os.environ, {'GREYWARD_FLATHUB_REPO_FILE': str(source)}), \
                 patch.object(offline, 'FLATHUB_REPO_GPG_KEY_SHA256', expected_key_hash):
                with self.assertRaisesRegex(ValueError, 'URL'):
                    offline.prepare_flathub_repo(destination)

    def test_explicit_flatpak_seed_rejects_changed_bytes_or_selected_commit(self):
        with tempfile.TemporaryDirectory() as temporary:
            seed = Path(temporary)
            ref = 'app/example.App/x86_64/stable'
            commit = 'a' * 64
            path = seed / '.ostree/repo/refs/heads' / ref
            path.parent.mkdir(parents=True)
            path.write_text(commit + '\n')
            baseline = {'flatpaks': {'example.App': {'ref': ref, 'commit': commit}}}
            receipt = {'schema': 'greyward.flatpak-seed/v1', **baseline,
                       'files': {path.relative_to(seed).as_posix(): offline.digest(path)}}
            (seed / 'seed.json').write_text(json.dumps(receipt))
            offline.verify_flatpak_seed(seed, baseline)
            path.write_text('b' * 64 + '\n')
            with self.assertRaisesRegex(ValueError, 'checksum'):
                offline.verify_flatpak_seed(seed, baseline)
            receipt['files'][path.relative_to(seed).as_posix()] = offline.digest(path)
            (seed / 'seed.json').write_text(json.dumps(receipt))
            with self.assertRaisesRegex(ValueError, 'selected commit'):
                offline.verify_flatpak_seed(seed, baseline)

    def test_changed_pin_format_fails_instead_of_using_latest(self):
        with self.assertRaises(ValueError):
            offline.pinned("DMS_VERSION=latest", "DMS_VERSION")

    def test_canonical_desktop_pins_are_readable(self):
        manifest = json.loads((ROOT / "environment/production/dms-release.json").read_text())
        self.assertEqual(manifest["schema"], "greyward.dms-release/v1")
        for item in manifest["inputs"].values():
            self.assertRegex(item["sha256"], r"^[a-f0-9]{64}$")
        self.assertRegex(manifest["dms"]["tag"], r"^v\d+\.\d+\.\d+$")

    def test_duplicate_rpm_identity_is_rejected(self):
        with patch.object(offline, "run", return_value="pkg.x86_64|0|1|1"):
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                offline.rpm_inventory([Path("a.rpm"), Path("b.rpm")])

    def test_installer_solver_includes_implicit_core_and_efi_tools(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(offline, "run") as run:
            offline.verify_installer_repository(Path(temp) / "repo", Path(temp) / "empty-root")
            args = run.call_args.args
            self.assertEqual(args[:3], ("unshare", "--net", "dnf5"))
            self.assertIn("--setopt=optional_metadata_types=filelists", args)
            self.assertIn("@core", args)
            self.assertIn("grub2-tools-extra", args)
            self.assertIn("mtools", args)
            self.assertIn("grubby", args)
            self.assertIn("nvme-cli", args)
            self.assertIn("--downloadonly", args)

    def test_networked_builder_resolution_is_ipv4_pinned(self):
        source = (ROOT / "environment/image/build-offline.py").read_text()
        self.assertIn('run("curl", "--ipv4"', source)
        self.assertIn('"--setopt=ip_resolve=4"', source)

    def test_iso_composer_reexecutes_with_noninteractive_sudo(self):
        source = (ROOT / "environment/image/build-iso.sh").read_text()
        self.assertIn('sudo -n env "GREYWARD_ISO_WORK_ROOT=$work_root"', source)
        self.assertIn('"GREYWARD_ACQUISITION_CACHE=${GREYWARD_ACQUISITION_CACHE:-$work_root/.greyward-acquisition-cache}" bash "$0" "$@"', source)
        self.assertIn('"GREYWARD_FLATHUB_REPO_FILE=${GREYWARD_FLATHUB_REPO_FILE:-}"', source)

    def test_both_repositories_retain_group_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            stage = Path(temp) / "stage"
            target = stage / "offline"
            (target / "rpm/Packages").mkdir(parents=True)
            (stage / "rpms").mkdir()
            calls = []
            inventory = {"package%d.noarch" % i: ["0", "1", "1"] for i in range(100)}
            local = {"greyward-branding.noarch": ["0", "1", "26"],
                     "greyward-security-center.x86_64": ["0", "1", "156"]}
            inventory.update(local)
            with patch.object(offline, "rpm_inventory", side_effect=[inventory, local]), \
                 patch.object(offline, "check_floors"), patch.object(offline, "verify_signatures"), \
                 patch.object(offline, "verify_installer_repository"), \
                 patch.object(offline, "run", side_effect=lambda *args: calls.append(args)):
                offline.verify_rpms(stage, Path(temp), target, {'fedora': '45'})
            self.assertIn(("createrepo_c", "--groupfile", target / "comps.xml", target / "rpm"), calls)
            packages = (target / "installer-packages.ks").read_text().splitlines()
            self.assertIn("greyward-branding.noarch", packages)
            self.assertNotIn("greyward-security-center.x86_64", packages)
        compose = (ROOT / "environment/image/build-iso.sh").read_text()
        self.assertIn('--groupfile "$iso_tree/greyward/production/offline/comps.xml"', compose)
        self.assertIn('--location-prefix greyward/production/offline/rpm', compose)
        self.assertNotIn('--location-prefix greyward/production/offline/rpm/Packages', compose)
        self.assertIn('--verify-media-repo "$iso_tree"', compose)

    def test_core_keeps_fedora_packages_but_omits_production_exclusions(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "comps.xml"
            path.write_text('<comps><group><id>core</id><packagelist>'
                            '<packagereq type="mandatory">bash</packagereq>'
                            '<packagereq type="default">openssh-server</packagereq>'
                            '</packagelist></group></comps>')
            offline.prune_excluded_group_packages(path)
            group = offline.ET.parse(path).find('group')
            self.assertEqual(group.findtext('id'), 'core')
            self.assertEqual([p.text for p in group.findall('packagelist/packagereq')], ['bash'])

    def test_flatpak_cache_is_separate_from_host(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "isolated"
            env = offline.flatpak_env(path)
            for key in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
                        "FLATPAK_SYSTEM_DIR", "FLATPAK_SYSTEM_CACHE_DIR", "FLATPAK_USER_DIR"):
                self.assertTrue(Path(env[key]).is_relative_to(path))

    def test_create_usb_repo_is_promoted_to_a_summarized_local_remote(self):
        source = (ROOT / "environment/image/build-offline.py").read_text()
        self.assertIn("prepare_sideload_repo(repo, refs)", source)
        self.assertIn('"flatpak", "build-update-repo"', source)
        install = (ROOT / "environment/production/install-offline-flatpaks.sh").read_text()
        self.assertIn('--no-gpg-verify', install)
        self.assertIn('flathub "${refs[@]}"', install)
        self.assertIn('--gpg-verify --enable flathub', install)
        self.assertIn('--show-origin', install)
        self.assertNotIn('flatpak remote-delete', install)
        self.assertNotIn('--commit=', install)

    def test_offline_validation_cannot_silently_use_network(self):
        source = (ROOT / "environment/production/provision-firstboot.sh").read_text()
        self.assertIn("GREYWARD_OFFLINE_INSTALL=1", source)
        provision = (ROOT / "environment/production/provision.sh").read_text()
        self.assertIn("unshare --net -- /usr/bin/dnf", provision)
        self.assertIn("--setopt=optional_metadata_types=filelists", provision)
        self.assertIn('unshare --net -- bash "$stage/install-offline-flatpaks.sh"', provision)
        self.assertNotIn("nm-online", source)
        self.assertIn("preflight_check 'staged offline manifest'", source)

    def test_offline_flatpak_install_does_not_pull_from_remote(self):
        source = (ROOT / "environment/production/install-offline-flatpaks.sh").read_text()
        self.assertIn("--sideload-repo=", source)
        self.assertIn("unshare --net", (ROOT / "environment/production/provision.sh").read_text())
        self.assertIn('--no-gpg-verify --url="$offline_uri" --enable flathub', source)
        self.assertIn('--url="$online_uri" --gpg-verify --enable flathub', source)

    @unittest.skipUnless(os.name != 'nt' and shutil.which('bash'), 'Native final-media helper guard')
    def test_final_media_rejects_retired_or_modified_flatpak_helper(self):
        builder = (ROOT / 'environment/image/build-iso.sh').read_text()
        function = 'verify_flatpak_helper() {' + builder.split('verify_flatpak_helper() {', 1)[1].split('\n}\n', 1)[0] + '\n}\n'
        self.assertIn('verify_flatpak_helper "$repo_root/environment/production/install-offline-flatpaks.sh"', builder)
        current = (ROOT / 'environment/production/install-offline-flatpaks.sh').read_bytes().replace(b'\r\n', b'\n')
        with tempfile.TemporaryDirectory() as temporary:
            canonical, embedded = (Path(temporary) / name for name in ('canonical', 'embedded'))
            canonical.write_bytes(current.replace(b'\n', b'\r\n'))
            for candidate, expected in [
                    (current, 0),
                    (b'#!/bin/bash\nflatpak remote-modify "$scope" --disable flathub\n', 1),
                    (current.replace(b'trap restore_flathub EXIT', b'# restoration missing'), 1),
                    (current.replace(b'--gpg-verify --enable flathub', b'--no-gpg-verify --enable flathub'), 1)]:
                embedded.write_bytes(candidate)
                result = subprocess.run(['bash', '-c', function + 'verify_flatpak_helper "$1" "$2"',
                                         'fixture', str(canonical), str(embedded)], capture_output=True, text=True)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_first_boot_enables_security_context_user_service(self):
        source = (ROOT / "environment/production/provision.sh").read_text()
        self.assertIn("systemctl --global enable greyward-security-context-user.service", source)
        self.assertNotIn('install -D -m 0644 \"$stage/security-context/', source)
        self.assertIn('rpm -qf /usr/lib/systemd/user/greyward-security-context-user.service', source)

    @unittest.skipUnless(shutil.which("bash"), "requires Bash")
    def test_only_enabled_freshclam_dns_retry_is_deferred(self):
        script = ROOT / "environment/production/production-acceptance.sh"
        with tempfile.TemporaryDirectory() as tmp:
            ctl = Path(tmp) / 'systemctl'
            started = Path(tmp) / 'started'
            ctl.write_text("""#!/bin/sh
case "$1" in
  is-enabled) exit "$ENABLED" ;;
  show) if test -f "$STARTED"; then echo "$AFTER"; else echo "$STATE"; fi ;;
  start) test "$2" = clamav-freshclam.service || exit 3
         echo start >>"$STARTED"; exit "$RC" ;;
  is-active) test "$AFTER" = 'SubState=running' ;;
  *) exit 1 ;;
esac
""")
            ctl.chmod(0o755)
            def run(state, enabled=0, after='', rc=1, starts=0):
                started.unlink(missing_ok=True)
                result = subprocess.run(['bash', str(script), '--freshclam-dns-retry'],
                    env=dict(os.environ, PATH=tmp + os.pathsep + os.environ['PATH'],
                             STATE=state, ENABLED=str(enabled), STARTED=str(started),
                             AFTER=after, RC=str(rc)), capture_output=True, timeout=15)
                self.assertEqual(started.read_text().splitlines() if started.exists() else [],
                                 ['start'] * starts)
                return result.returncode
            state = ("ActiveState=activating\nSubState=auto-restart\nResult=exit-code\n"
                     "Restart=on-failure\nRestartUSec=2min\nExecStartPre={ path=/usr/bin/sh ; "
                     "argv[]=getent ahosts database.clamav.net || echo FreshClam mirror DNS unavailable"
                     " ; code=exited ; status=1 }")
            self.assertEqual(run(state), 0)
            self.assertNotEqual(run(state, 1), 0)
            reloaded = state.replace('code=exited ; status=1', 'code=(null) ; status=0/0')
            # A daemon reload clears the status. The short-lived mirror check
            # can also disappear from invocation-indexed journal queries.
            self.assertEqual(run(reloaded, after=state, starts=1), 0)
            self.assertEqual(run(reloaded, after='SubState=running', rc=0, starts=1), 0)
            self.assertNotEqual(run(reloaded, after=reloaded, starts=1), 0)
            self.assertNotEqual(run(reloaded, after=state, rc=124, starts=1), 0)
            self.assertNotEqual(run(reloaded, after=state.replace('status=1', 'status=0'), starts=1), 0)
            self.assertNotEqual(run(reloaded, enabled=1, after=state), 0)
            self.assertNotEqual(run(reloaded.replace('getent', 'false'), after=state), 0)
            self.assertNotEqual(run(reloaded.replace('auto-restart', 'failed'), after=state), 0)
            for original, invalid in [('status=1', 'status=0'), ('auto-restart', 'dead'),
                                      ('exit-code', 'signal'), ('getent', 'other'),
                                      ('on-failure', 'no'), ('2min', 'infinity')]:
                self.assertNotEqual(run(state.replace(original, invalid)), 0, original)

    def test_firstboot_starts_security_provider_services_before_acceptance(self):
        provision = (ROOT / "environment/production/provision.sh").read_text()
        acceptance = (ROOT / "environment/production/production-acceptance.sh").read_text()
        self.assertIn("required_services=(", provision)
        for service in ("NetworkManager", "greyward-opensnitch-control-plane", "opensnitch", "greyward-secure-dns", "usbguard-dbus"):
            self.assertIn(service, provision)
        self.assertIn('systemctl enable --now "$required_service"', provision)
        self.assertIn('systemctl status --no-pager --full "$required_service"', provision)
        self.assertIn('systemctl is-active --quiet "$provider_service"', acceptance)

    def test_wireless_firmware_families_are_selected_verified_and_required_offline(self):
        production_packages = (ROOT / "environment/production/packages.txt").read_text()
        acceptance = (ROOT / "environment/production/production-acceptance.sh").read_text()
        builder = (ROOT / "environment/image/build-offline.py").read_text()
        stage_validator = (ROOT / "environment/image/validate-production-stage.sh").read_text()
        expected = {
            "linux-firmware",
            "iwlwifi-mvm-firmware",
            "iwlbluetooth-firmware",
            "iwlwifi-dvm-firmware",
            "iwlegacy-firmware",
            "realtek-firmware",
            "mt7xxx-firmware",
            "atheros-firmware",
            "brcmfmac-firmware",
            "libertas-firmware",
            "nxpwireless-firmware",
            "tiwilink-firmware",
        }
        selected = {
            line.strip() for line in production_packages.splitlines()
            if line.strip() and not line.lstrip().startswith("#") and line.strip().endswith("-firmware")
        }
        self.assertEqual(expected, selected)
        self.assertIn("kernel-modules-extra", builder)
        self.assertIn("selection = [p for p in lines(stage / 'packages.txt')", builder)
        self.assertIn('--downloadonly', builder)
        self.assertIn('verify_signatures(packages, staged, offline)', builder)
        self.assertIn('%packages --exclude-weakdeps', builder)
        self.assertIn('firmware_manifest=/usr/lib/greyward/installer/production/packages.txt', acceptance)
        self.assertIn('rpm -q "$firmware_package"', acceptance)
        self.assertIn('offline/installer-packages.ks', stage_validator)
        self.assertIn('"$package.noarch"', stage_validator)

    def test_hardware_conditional_bluetooth_does_not_fail_vm_provisioning(self):
        provision = (ROOT / "environment/production/provision.sh").read_text()
        self.assertIn(
            'if [[ "$required_service" == bluetooth && ! -d /sys/class/bluetooth ]]; then',
            provision,
        )
        self.assertIn(
            "Skipping conditionally applicable production service: bluetooth",
            provision,
        )

    def test_installer_gates_alternate_login_routes_until_enrollment_is_complete(self):
        installer = (ROOT / "environment/image/installer.ks.tmpl").read_text()
        acceptance = (ROOT / "environment/production/production-acceptance.sh").read_text()
        gate_units = (
            "greetd.service", "display-manager.service", "gdm.service",
            "sddm.service", "lightdm.service", "initial-setup.service",
            "initial-setup-reconfiguration.service", "gnome-initial-setup.service",
            "gnome-initial-setup-first-login.service",
            "gnome-initial-setup-copy-worker.service", "user@.service",
        )
        self.assertIn("rm -f /mnt/sysroot/etc/greyward-production-complete", installer)
        self.assertIn("/usr/lib/systemd/system/multi-user.target /mnt/sysroot/etc/systemd/system/default.target", installer)
        self.assertNotIn("/usr/lib/systemd/system/graphical.target /mnt/sysroot/etc/systemd/system/default.target", installer)
        self.assertIn("greyward-production-install-gate.conf", installer)
        self.assertIn("ConditionPathExists=/etc/greyward-production-complete", installer)
        self.assertIn('if [[ "$require_marker" == false ]]; then', acceptance)
        self.assertIn("greyward-production-install-gate.conf", acceptance)
        self.assertIn('systemctl get-default)" = multi-user.target', acceptance)
        for unit in gate_units:
            self.assertIn(unit, installer)
            self.assertIn(unit, acceptance)

    def test_firstboot_persists_the_failed_phase_and_greeter_readiness(self):
        provision = (ROOT / "environment/production/provision.sh").read_text()
        firstboot = (ROOT / "environment/production/provision-firstboot.sh").read_text()
        acceptance = (ROOT / "environment/production/production-acceptance.sh").read_text()
        status = (ROOT / "environment/production/firstboot-status.sh").read_text()
        self.assertIn("provision-current-phase.txt", provision)
        self.assertIn("provision-failure.txt", provision)
        self.assertIn("BASH_COMMAND", provision)
        self.assertIn("pgrep -u greeter -x 'qs|quickshell'", firstboot)
        self.assertIn("pgrep -u greeter -x labwc", firstboot)
        self.assertIn("greetd-failure.txt", firstboot)
        self.assertIn("finalizer entered; validating staged inputs", firstboot)
        self.assertIn("GREYWARD_FIRSTBOOT_FINALIZE=1", firstboot)
        self.assertIn("systemctl set-default multi-user.target", firstboot)
        self.assertIn("report_enrollment_workloads", firstboot)
        self.assertIn("stop_idle_installer_user_managers", firstboot)
        self.assertIn("refusing enrollment cleanup", firstboot)
        self.assertIn("/proc/[0-9]*", firstboot)
        self.assertIn("process=%s", firstboot)
        self.assertIn("deferring interactive shell setup", provision)
        self.assertIn("configuring the interactive shell", firstboot)
        self.assertLess(
            firstboot.index("/usr/libexec/greyward-enrollment prepare"),
            firstboot.index("/usr/local/libexec/greyward-configure-zsh"),
        )
        self.assertLess(
            firstboot.index("/usr/local/libexec/greyward-configure-zsh"),
            firstboot.index("timeout --foreground 10m"),
        )
        self.assertLess(
            firstboot.index("--pre-marker"),
            firstboot.index("systemctl set-default graphical.target"),
        )
        self.assertIn("timeout --foreground 10m", firstboot)
        self.assertIn("timeout --foreground 120s systemctl start greetd.service", firstboot)
        self.assertIn("timeout --foreground 120s systemctl enable --now", provision)
        self.assertIn("timeout --foreground 30s systemctl is-active", provision)
        self.assertIn('keyboard_helper=/usr/share/greyward-application-security/desktop/keyboard_config.py', provision)
        self.assertIn('/usr/bin/python3 -I "$keyboard_helper" --write-installed', provision)
        self.assertIn('XKB_DEFAULT_MODEL=$XKB_DEFAULT_MODEL XKB_DEFAULT_LAYOUT=$XKB_DEFAULT_LAYOUT', provision)
        self.assertIn('/usr/bin/python3 -I /usr/share/greyward-application-security/desktop/keyboard_config.py \\\n  --verify-installed', acceptance)
        self.assertNotIn("WLR_DRM_DEVICES=", provision)
        self.assertIn("XDG_CONFIG_HOME=/var/cache/dms-greeter/.config", provision)
        self.assertIn("not inherited by this separate session", provision)
        self.assertIn('/usr/share/greyward-application-security/desktop/keyboard_config.py', acceptance)
        self.assertIn('--verify-installed', acceptance)
        self.assertIn('greyward-start-labwc', provision)
        self.assertIn('greyward-start-labwc', (ROOT / "environment/image/build.sh").read_text())
        self.assertIn('Exec=/usr/local/libexec/greyward-start-labwc', (ROOT / "environment/session/greyward-labwc.desktop").read_text())
        launcher = (ROOT / "environment/production/greyward-start-labwc").read_text()
        self.assertIn('/sys/class/dmi/id/sys_vendor', launcher)
        self.assertIn("grep -Eiq 'vmware|hyper-?v|virtual machine'", launcher)
        self.assertIn("grep -Eiq '^(0x)?(15ad|1414)$'", launcher)
        self.assertIn('/dev/dri/renderD*', launcher)
        self.assertIn('has_render_node=false', launcher)
        self.assertIn('export WLR_RENDERER=pixman', launcher)
        self.assertIn('exec uwsm start -D Labwc:GREYWARD labwc', launcher)
        self.assertNotIn("/usr/libexec/greyward-dms-greeter", provision)
        self.assertNotIn('test -r "$stage/greyward-dms-greeter"', provision)
        self.assertNotIn("greetd-renderer.conf", provision)
        self.assertIn('"$stage/labwc-environment"', provision)
        self.assertIn("GREYWARD acceptance:", acceptance)
        self.assertIn("last check:", acceptance)
        self.assertIn("provision-current-phase.txt", status)
        self.assertIn("tail -n 20", status)
        self.assertGreater(
            firstboot.index('rm -f "$pending"'),
            firstboot.index('if [[ "$greeter_ready" != true ]]'),
        )
        self.assertGreater(
            firstboot.index('rm -rf "$stage"'),
            firstboot.index('if [[ "$greeter_ready" != true ]]'),
        )

    def test_image_stage_does_not_overwrite_package_owned_security_context_unit(self):
        source = (ROOT / "environment/image/build.sh").read_text()
        self.assertIn('security_context_unit="$repo_root/security-center/security-context/systemd/greyward-security-context-user.service"', source)
        self.assertNotIn('cp -a "$security_context_unit" "$output/security-context/"', source)

    def test_security_context_read_activation_remains_headless_without_ssh_autostart(self):
        source = (ROOT / "security-center/security-context/systemd/greyward-security-context-user.service").read_text()
        self.assertNotIn("ConditionEnvironment=WAYLAND_DISPLAY", source)
        self.assertIn("WantedBy=graphical-session.target", source)
        self.assertNotIn("WantedBy=default.target", source)
        self.assertIn("ConditionUser=!root", source)

    def test_secure_dns_allows_read_only_state_to_security_context(self):
        source = (ROOT / "security-center/security-context/dbus/systems.mantis.greyward.SecureDns1.conf").read_text()
        self.assertIn('send_interface="org.freedesktop.DBus.Introspectable"', source)
        self.assertIn('send_member="GetState"', source)
        for member in ("SetMode", "SetProvider", "RetrySecureDns"):
            self.assertRegex(
                source,
                rf'<deny\s+send_destination="systems\.mantis\.greyward\.SecureDns1"'
                rf'[^>]*send_member="{member}"\s*/>',
            )

    def test_production_zsh_config_replaces_anaconda_shell_files(self):
        source = (ROOT / "environment/production/configure-zsh.sh").read_text()
        self.assertIn('IFS=: read -r _ _ target_uid target_gid _ target_home _', source)
        self.assertIn('/usr/bin/setpriv --reuid="$target_uid" --regid="$target_gid" --init-groups', source)
        self.assertNotIn('runuser -u "$target_user"', source)
        self.assertIn('test -x /usr/bin/setpriv', source)
        self.assertIn('install -o "$target_user" -g "$target_group" -m 0644 \\\n  /usr/share/greyward/zsh/zshrc "$target_home/.zshrc"', source)
        self.assertIn('install -o "$target_user" -g "$target_group" -m 0644 \\\n  /usr/share/greyward/zsh/p10k.zsh "$target_home/.p10k.zsh"', source)

    def test_offline_zsh_reuses_pinned_local_branch(self):
        source = (ROOT / "environment/production/configure-zsh.sh").read_text()
        self.assertIn("refs/heads/greyward", source)
        self.assertIn('rev-parse HEAD)" == "$ref"', source)

    def test_installer_has_only_local_source(self):
        source = (ROOT / "environment/image/installer.ks.tmpl").read_text()
        self.assertIn("\ncdrom\n", source)
        self.assertNotRegex(source, r"(?m)^(url|repo) ")
        self.assertNotIn("--activate", source)
        self.assertIn("offline/installer-packages.ks", source)

    def test_stager_uses_the_canonical_installer_template(self):
        source = (ROOT / "environment/image/build.sh").read_text()
        self.assertIn('kickstart="$repo_root/environment/image/installer.ks.tmpl"', source)
        self.assertIn('"$output/installer.ks.tmpl"', source)
        self.assertNotIn("environment/http/greyward.ks.tmpl", source)

    def test_installer_boot_theme_rebuild_targets_installed_kernels(self):
        source = (ROOT / "environment/image/installer.ks.tmpl").read_text()
        theme = "chroot /mnt/sysroot /usr/bin/plymouth-set-default-theme greyward"
        rebuild = "chroot /mnt/sysroot /usr/bin/dracut --regenerate-all --force"
        self.assertNotIn("plymouth-set-default-theme -R", source)
        self.assertLess(source.index(theme), source.index(rebuild))
        self.assertIn('Anaconda did not install the staged branding RPM', source)
        self.assertNotIn('--replacepkgs', source)
        self.assertIn("%post --nochroot --erroronfail", source)

    def test_installer_holds_kms_console_until_enrollment(self):
        installer = (ROOT / 'environment/image/installer.ks.tmpl').read_text()
        provision = (ROOT / 'environment/production/provision.sh').read_text()
        unit = (ROOT / 'environment/production/firstboot-status.service').read_text()
        self.assertIn('for login_template in getty@ serial-getty@ kmsconvt@; do', installer)
        self.assertIn('ConditionPathExists=!/var/lib/greyward/installer/production-pending', installer)
        self.assertIn('kmsconvt@tty1.service', unit.partition('Before=')[2].splitlines()[0])
        for source in (installer, provision):
            self.assertIn('ln -sfn ../greyward-firstboot-status.service', source)
            self.assertNotIn('ln -sfn ../firstboot-status.service', source)

    def test_composed_media_has_a_verified_native_checksum(self):
        source = (ROOT / 'environment/image/build-iso.sh').read_text()
        self.assertNotIn('--no-md5sum', source)
        self.assertIn('checkisomd5 --verbose "$publication/image.iso"', source)
        self.assertLess(source.index('checkisomd5 --verbose'), source.index('# Inspect the embedded payload'))

    def test_installer_records_and_confirms_the_post_install_reboot_handoff(self):
        installer = (ROOT / "environment/image/installer.ks.tmpl").read_text()
        firstboot = (ROOT / "environment/production/provision-firstboot.sh").read_text()
        self.assertIn("bootloader --timeout=5", installer)
        self.assertIn("reboot --eject", installer)
        self.assertIn("anaconda-reboot-requested", installer)
        self.assertIn("reboot_requested=/var/lib/greyward/installer/anaconda-reboot-requested", firstboot)
        self.assertIn("anaconda-firstboot-entered", firstboot)

    def test_greeter_uses_the_canonical_desktop_wallpaper_before_each_start(self):
        provision = (ROOT / "environment/production/provision.sh").read_text()
        acceptance = (ROOT / "environment/production/production-acceptance.sh").read_text()
        helper = (ROOT / "environment/production/greyward-sync-greeter-wallpaper").read_text()
        builder = (ROOT / "environment/image/build.sh").read_text()
        self.assertIn("greyward-sync-greeter-wallpaper", provision)
        self.assertIn("greyward-wallpaper-black-art-4k.jpg", helper)
        self.assertIn("desktop_wallpaper=/usr/share/backgrounds/greyward/greyward-wallpaper-2109-4k.jpg", provision)
        self.assertEqual(provision.count('ln -s "$desktop_wallpaper" '), 2)
        self.assertIn("greeter_wallpaper_override.jpg", helper)
        self.assertIn("ExecStartPre=/usr/local/libexec/greyward-sync-greeter-wallpaper", provision)
        self.assertIn("greyward-wallpaper-black-art-4k.jpg", acceptance)
        self.assertIn("test -s /usr/share/backgrounds/greyward/greyward-wallpaper-2109-4k.jpg", acceptance)
        self.assertIn("cmp -s /usr/share/backgrounds/greyward/greyward-wallpaper-black-art-4k.jpg", acceptance)
        self.assertIn("greyward-sync-greeter-wallpaper", builder)

    def test_payload_is_checked_at_copy_and_first_boot_boundaries(self):
        installer = (ROOT / "environment/image/installer.ks.tmpl").read_text()
        firstboot = (ROOT / "environment/production/provision-firstboot.sh").read_text()
        builder = (ROOT / "environment/image/build-iso.sh").read_text()
        self.assertIn("sha256sum --quiet -c payload.sha256", installer)
        self.assertIn("greyward-payload-check.log", installer)
        self.assertIn("media_root", installer)
        self.assertIn("payload copy did not create", installer)
        self.assertIn("temporary_media_mount", installer)
        self.assertIn("target_stage=/mnt/sysroot/usr/lib/greyward/installer/production", installer)
        self.assertNotIn("target_stage=/mnt/sysroot/var/lib/greyward/installer/production", installer)
        self.assertIn("install -d -m 0755 /mnt/sysroot/var/lib/greyward/installer", installer)
        self.assertIn("touch /mnt/sysroot/var/lib/greyward/installer/production-pending", installer)
        self.assertIn("stage=/usr/lib/greyward/installer/production", firstboot)
        self.assertIn("sha256sum --quiet -c payload.sha256", firstboot)
        self.assertIn("payload-check.txt", firstboot)
        self.assertIn("payload-copy", builder)

    def test_fresh_anaconda_install_skips_duplicate_rpm_resolution_only_with_marker(self):
        installer = (ROOT / "environment/image/installer.ks.tmpl").read_text()
        provision = (ROOT / "environment/production/provision.sh").read_text()
        marker = "anaconda-package-closure-installed"
        self.assertIn(marker, installer)
        self.assertIn(marker, provision)
        self.assertIn("missing_packages=()", provision)
        self.assertIn("rpm -q \"$package\"", provision)
        self.assertIn("dnf -y --refresh upgrade", provision)
        self.assertIn("if [[ \"$anaconda_closure_ready\" != true ]]", provision)
        self.assertIn('dnf -y install "${branding_rpms[0]}" "${security_rpms[@]}"', provision)

    def test_closure_accepts_fedora_freshclam_provider_only_for_virtual_name(self):
        provision = (ROOT / 'environment/production/provision.sh').read_text()
        probe = provision[provision.index('    missing_packages=()'):]
        probe = probe[:probe.index('    if (( ${#missing_packages[@]}')]
        script = """
rpm() {
  case "$*" in
    '-q --whatprovides clamav-update') return "$PROVIDER" ;;
    '-q --whatprovides greyward-session') return 0 ;;
    '-q clamd') return 0 ;;
    *) return 1 ;;
  esac
}
packages=(clamav-update clamd greyward-session)
""" + probe + 'echo "${missing_packages[*]}"'
        for status, expected in ((0, 'greyward-session'), (1, 'clamav-update greyward-session')):
            actual = subprocess.check_output(['bash', '-ec', script], text=True,
                                            env=dict(os.environ, PROVIDER=str(status)))
            self.assertEqual(actual.strip(), expected)

    def test_final_payload_closure_is_checked_against_provisioner_contract(self):
        validator = (ROOT / "environment/image/validate-production-stage.sh").read_text()
        builder = (ROOT / "environment/image/build-iso.sh").read_text()
        self.assertIn('payload.sha256', validator)
        self.assertIn('require_file', validator)
        self.assertIn('provisioner', validator)
        self.assertIn('stage_validator', builder)
        self.assertIn('publication/production', builder)
        self.assertLess(
            builder.index('python3 "$repo_root/environment/image/build-offline.py" --stage'),
            builder.index('bash "$stage_validator" "$stage/production"'),
        )
        self.assertLess(
            builder.index('find . -type f ! -name payload.sha256'),
            builder.index('bash "$stage_validator" "$stage/production"'),
        )

    def test_vmware_validator_checks_embedded_installer_copy_boundary(self):
        validator = (ROOT / "tools/greyward-dev/validate-vmware-iso.py").read_text()
        self.assertIn('read_iso_path("/INSTALLER.KS;1")', validator)
        self.assertIn('media_root', validator)
        self.assertIn('payload copy did not create', validator)
        self.assertIn('target_stage=/mnt/sysroot/usr/lib/greyward/installer/production', validator)
        self.assertIn('still stages production under the variable /var mount', validator)
        self.assertIn('obsolete single-path production copy', validator)

    def test_iso_builder_syntax_check_normalizes_windows_line_endings(self):
        builder = (ROOT / "environment/image/build-iso.sh").read_text()
        self.assertIn("tr -d '\\r' < \"$path\" | bash -n", builder)
        self.assertNotIn('bash -n "$repo_root/environment/production/provision.sh"', builder)

    def test_baseline_excludes_retired_desktop_packages_from_floor_checks(self):
        baseline = (ROOT / "environment/image/baseline.py").read_text()
        offline = (ROOT / "environment/image/build-offline.py").read_text()
        self.assertIn('"kitty-kitten"', baseline)
        self.assertIn('"tabby"', baseline)
        self.assertIn('OMITTED_RPM_NAMES', offline)
        for name in ('obs-studio', 'qterminal', 'pcmanfm-qt'):
            self.assertIn('"' + name + '"', baseline)

    def test_retired_applications_cannot_reenter_resolved_image_payload(self):
        for name in ('obs-studio', 'obs-studio-plugin-browser', 'qterminal', 'pcmanfm-qt'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'Excluded application'):
                offline.reject_excluded_packages({name + '.x86_64': ['0','1','1']})
        offline.reject_excluded_packages({'greyward-files.x86_64': ['0','1','1']})
        self.assertNotIn('org.kde.haruna', (ROOT/'environment/flatpak/default-applications.list').read_text())
        self.assertNotIn('org.kde.haruna', (ROOT/'environment/flatpak/mimeapps.list').read_text())

    def test_vmware_candidate_preflight_refuses_persistent_iso_boot(self):
        private_harness = ROOT / "tools/greyward-dev/validate-vmware-candidate.ps1"
        iso_checker = (ROOT / "tools/greyward-dev/validate-vmware-iso.py").read_text()
        self.assertIn('pycdlib', iso_checker)
        self.assertIn('Rock Ridge', iso_checker)
        if private_harness.exists():
            source = private_harness.read_text()
            self.assertIn('bios.bootOrder', source)
            self.assertIn('sata0:1.fileName', source)
            self.assertIn('vmrun.exe', source)
        else:
            policy = json.loads((ROOT / 'tools/publication-policy.json').read_text())
            self.assertIn('tools/greyward-dev/*.ps1', policy['excludedPaths'])

    def test_dms_installer_has_no_download_fallback(self):
        source = (ROOT / "environment/production/install-dms.sh").read_text()
        self.assertIn('test -f "$rpm_file"', source)
        self.assertNotIn("curl", source)
        self.assertNotIn("releases/latest", source)
        self.assertIn('rpm -Uvh --replacepkgs "$rpm_file"', source)

    def test_selected_dms_release_retains_rpm_identity(self):
        # A first login may succeed with an altered mtime. The next protected
        # seat upgrade verifies the complete package before allowing login.
        source = (ROOT / 'environment/production/install-dms.sh').read_text()
        block = source[source.index('if [[ "${GREYWARD_DMS_ACTIVATE'):source.index('\n/usr/libexec/greyward-dms-verify')]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, 'dms-release')
            value = b'v2.0.0-14\n'
            digest = hashlib.sha256(value).hexdigest()
            script = """
                set -euo pipefail
                GREYWARD_DMS_ACTIVATE=1
                release=v2.0.0-14
                rpm() {
                    case "$1" in
                        -q) printf '%s\\t1797602103\\t%s\\n' "$testdir/dms-release" "$expected";;
                        -V) test "$*" = '-V --noscripts greyward-dms';;
                        *) return 1;;
                    esac
                }
            """ + block.replace('/etc/greyward', '$testdir')
            def activate(expected):
                return subprocess.run(['bash', '-c', script], capture_output=True,
                                      env=dict(os.environ, testdir=temp, expected=expected))
            for initial in (None, b'previous\n', value):
                if initial:
                    path.write_bytes(initial)
                result = activate(digest)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(path.read_bytes(), value)
                self.assertEqual(path.stat().st_mtime, 1797602103)
                self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            path.write_bytes(b'prior\n')
            for invalid in ('', '0' * 64):
                self.assertNotEqual(activate(invalid).returncode, 0)
                self.assertEqual(path.read_bytes(), b'prior\n')
                self.assertEqual(list(path.parent.iterdir()), [path])

    def test_iso_staging_rejects_stale_session_display_payload(self):
        unit = (ROOT / "environment/session/greyward-dms.service").read_text()
        stager = (ROOT / "environment/image/build.sh").read_text()
        self.assertEqual(unit.count("Environment=WAYLAND_DISPLAY=wayland-0"), 1)
        self.assertIn("session_unit_path='./usr/lib/systemd/user/greyward-dms.service'", stager)
        self.assertIn('rpm2cpio "$session_rpm" | cpio -i --quiet --to-stdout "$session_unit_path" | cmp -s - "$session/greyward-dms.service"', stager)
        self.assertIn("session_migration_path='./usr/local/libexec/greyward-dms-state-migrate'", stager)
        self.assertIn('rpm2cpio "$session_rpm" | cpio -i --quiet --to-stdout "$session_migration_path" | cmp -s - "$session/greyward-dms-state-migrate"', stager)
        self.assertIn("session_monitors_path='./usr/share/greyward/defaults/dankmaterialshell/monitors.json'", stager)
        self.assertIn('rpm2cpio "$session_rpm" | cpio -i --quiet --to-stdout "$session_monitors_path" | cmp -s - "$session/dankmaterialshell/monitors.json"', stager)
        self.assertIn("rebuild it from this checkout before ISO staging", stager)

    def test_iso_staging_rejects_stale_enrollment_runtime_payload(self):
        stager = (ROOT / "environment/image/build.sh").read_text()
        spec = (ROOT / "packaging/greyward-enrollment/greyward-enrollment.spec").read_text()
        self.assertIn("enrollment_runtime_path='./usr/libexec/greyward-enrollment'", stager)
        self.assertIn(
            'rpm2cpio "$enrollment_rpm" | cpio -i --quiet --to-stdout "$enrollment_runtime_path" | cmp -s - "$repo_root/packaging/greyward-enrollment/enroll.py"',
            stager,
        )
        self.assertIn("rebuild it from this checkout before ISO staging", stager)
        appsec_source = ROOT / "security-center/packaging/application-security/greyward-application-security-experimental.spec"
        appsec_spec = appsec_source.read_text()
        def numeric_release(value):
            # Fedora maintenance builds may carry a dotted release (e.g. 140.1).
            return tuple(int(part) for part in value.split("."))

        def release(content):
            field = next(line.split()[1] for line in content.splitlines() if line.startswith("Release:"))
            return field.split("%", 1)[0]

        candidate = json.loads((ROOT / "environment/production/dms-fedora45-release.json").read_text())
        # Keep the pre-recovery floor independent of the current candidate.
        self.assertGreater(numeric_release(release(spec)), (126,))
        packages = candidate["candidatePackages"]
        # The signed DMS build records the initial companions. Current
        # maintenance RPMs can advance independently without changing the
        # protected shell digest. Their exact installed identities are checked
        # against the composed RPM headers in production-acceptance.sh.
        identity = runpy.run_path(str(ROOT / "environment/image/build-components.py"))["dms_package_identity"]
        self.assertEqual(packages["dms"], identity(candidate) + ".fc45.x86_64")
        with self.assertRaises(SystemExit):
            identity({**candidate, "build": {"rpmRelease": "9999.bad"}})
        for key, text in (
            ("enrollment", spec), ("applicationSecurity", appsec_spec),
            ("files", (ROOT / "packaging/greyward-files/greyward-files.spec").read_text()),
            ("securityCenter", (ROOT / "security-center/packaging/greyward-security-center.spec").read_text()),
            ("securityContext", (ROOT / "security-center/packaging/greyward-security-context.spec").read_text()),
        ):
            version = next(line.split()[1] for line in text.splitlines() if line.startswith("Version:"))
            start_version, start_release = packages[key].rsplit("-", 1)
            self.assertEqual(version, start_version, key)
            self.assertGreaterEqual(numeric_release(release(text)), numeric_release(start_release), key)
        acceptance = (ROOT / "environment/production/production-acceptance.sh").read_text()
        self.assertIn('test "$actual_header" = "$expected_header"', acceptance)
        self.assertIn(f"Requires: greyward-application-security-experimental = 0.1.0-{release(appsec_spec)}%{{?dist}}", spec)

    def test_files_is_a_first_party_offline_package_and_desktop_default(self):
        builder = (ROOT / "environment/image/build.sh").read_text()
        iso_builder = (ROOT / "environment/image/build-iso.sh").read_text()
        provision = (ROOT / "environment/production/provision.sh").read_text()
        validator = (ROOT / "environment/image/validate-production-stage.sh").read_text()
        packages = (ROOT / "environment/production/packages.txt").read_text()
        mimeapps = (ROOT / "environment/flatpak/mimeapps.list").read_text()
        session_defaults = (ROOT / "environment/session/greyward-dms-session-migrate").read_text()

        self.assertIn("--files-rpm", builder)
        self.assertIn("./usr/share/greyward/files/source.json|/usr/share/greyward/files/source.json", builder)
        self.assertIn('source_file="$repo_root/packaging/greyward-files/source.json"', builder)
        self.assertIn("--files-rpm", iso_builder)
        self.assertIn("greyward-files", validator)
        self.assertIn('"${files_rpms[0]}"', provision)
        self.assertIn("greyward-desktop-icons.service", provision)
        self.assertNotIn("pcmanfm-qt", packages)
        self.assertNotIn("obs-studio", packages)
        self.assertIn("nautilus", packages)
        self.assertIn("inode/directory=io.github.lgse.Strata.desktop;", mimeapps)
        self.assertIn('io.github.lgse.Strata', session_defaults)
        self.assertIn('org.gnome.Nautilus', session_defaults)


if __name__ == "__main__":
    unittest.main()
