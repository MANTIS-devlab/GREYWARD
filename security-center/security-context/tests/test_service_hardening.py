import unittest
from pathlib import Path


ROOT = Path(__file__).parents[1]


class ServiceHardeningTests(unittest.TestCase):
    def test_observers_cannot_modify_policy(self):
        for name in ('opensnitch-control-plane', 'intelligence-provider'):
            unit = (ROOT / 'systemd' / f'greyward-{name}.service').read_text()
            self.assertIn('ProtectSystem=strict', unit)
            self.assertIn('RestrictNamespaces=yes', unit)
            self.assertIn('MemoryDenyWriteExecute=yes', unit)
            for line in unit.splitlines():
                if line.startswith('ReadWritePaths='):
                    self.assertNotIn('/etc', line)

    def test_scanner_upgrade_does_not_schedule_network_restarts(self):
        spec = (ROOT.parent / 'packaging' / 'greyward-security-context.spec').read_text()
        for unit in ('greyward-secure-dns.service', 'greyward-opensnitch-policy.service',
                     'greyward-update-worker.socket'):
            self.assertIn('%systemd_postun ' + unit, spec)
            self.assertNotIn('%systemd_postun_with_restart ' + unit, spec)

    def test_graphical_collectors_do_not_autostart_for_root_ssh(self):
        for unit in ('greyward-security-context-user.service', 'greyward-update-center.service'):
            text = (ROOT / 'systemd' / unit).read_text()
            self.assertIn('ConditionUser=!root', text)
            self.assertIn('WantedBy=graphical-session.target', text)
            self.assertNotIn('WantedBy=default.target', text)

    def test_root_services_keep_only_operation_specific_capabilities(self):
        expected = {
            "greyward-opensnitch-control-plane.service": "CapabilityBoundingSet=CAP_CHOWN",
            "greyward-opensnitch-policy.service": "CapabilityBoundingSet=\n",
            "greyward-secure-dns.service": "CapabilityBoundingSet=\n",
            "greyward-clamav-scan.service": "CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
        }
        for unit, capability in expected.items():
            text = (ROOT / "systemd" / unit).read_text(encoding="utf-8")
            self.assertIn(capability, text, unit)
            for setting in (
                "NoNewPrivileges=yes",
                "PrivateDevices=yes",
                "PrivateTmp=yes",
                "ProtectKernelModules=yes",
                "ProtectKernelTunables=yes",
                "RestrictNamespaces=yes",
                "RestrictSUIDSGID=yes",
                "SystemCallArchitectures=native",
                "RestrictAddressFamilies=AF_UNIX",
            ):
                self.assertIn(setting, text, f"{unit}: {setting}")

    def test_clamav_runtime_is_not_world_writable_or_world_readable_by_default(self):
        text = (ROOT / "systemd" / "greyward-clamav-scan.service").read_text(encoding="utf-8")
        self.assertIn("RuntimeDirectoryMode=0711", text)
        persistent = {path for line in text.splitlines() if line.startswith("ReadWritePaths=")
                      for path in line.partition("=")[2].split() if path.startswith("/var/")}
        self.assertEqual(persistent, {"/var/lib/greyward/telemetry", "/var/lib/greyward/quarantine"})
        directories = (ROOT / 'tmpfiles.d/greyward-file-security.conf').read_text()
        for path in persistent:
            self.assertIn("d " + path + " ", directories)
        self.assertIn("UMask=0077", text)

    def test_secure_dns_state_directory_is_private(self):
        text = (ROOT / "systemd" / "greyward-secure-dns.service").read_text(encoding="utf-8")
        self.assertIn("RuntimeDirectoryMode=0700", text)


if __name__ == "__main__":
    unittest.main()
