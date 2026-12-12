"""Review and install one currently offered, release-identified fwupd update."""
import hashlib
import json
import re

REVIEW_ID = re.compile(r"[a-f0-9]{64}")


def native():
    import gi
    gi.require_version("Fwupd", "2.0")
    from gi.repository import Fwupd, GLib
    return Fwupd, GLib, Fwupd.Client.new()


def offers(api, glib, client):
    for device in client.get_devices():
        if not device.has_flag(api.DeviceFlags.UPDATABLE):
            continue
        unsupported = (api.DeviceFlags.NEEDS_BOOTLOADER, api.DeviceFlags.INSTALL_ALL_RELEASES,
                       api.DeviceFlags.WILDCARD_INSTALL, api.DeviceFlags.AFFECTS_FDE)
        if any(device.has_flag(flag) for flag in unsupported):
            continue
        try:
            releases = client.get_upgrades(device.get_id())
        except glib.Error as error:
            if any(error.matches(api.error_quark(), code) for code in (api.Error.NOTHING_TO_DO, api.Error.NOT_SUPPORTED)):
                continue
            raise
        for release in releases:
            checksums = sorted(value for value in (release.get_checksums() or []) if REVIEW_ID.fullmatch(value))
            remote = release.get_remote_id()
            current = device.get_version()
            target = release.get_version()
            if not (checksums and remote and current and target and release.has_flag(api.ReleaseFlags.TRUSTED_METADATA)):
                continue
            if release.has_flag(api.ReleaseFlags.IS_ALTERNATE_BRANCH) or release.has_flag(api.ReleaseFlags.BLOCKED_APPROVAL):
                continue
            restart = bool(device.has_flag(api.DeviceFlags.NEEDS_REBOOT))
            shutdown = bool(device.has_flag(api.DeviceFlags.NEEDS_SHUTDOWN))
            ac = bool(device.has_flag(api.DeviceFlags.REQUIRE_AC))
            identity = [device.get_id(), current, target, remote, release.get_branch(),
                        release.get_id(), checksums, restart, shutdown, ac]
            digest = hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
            yield ({
                "id": digest, "name": device.get_name(), "current_version": current, "target_version": target,
                "restart": restart, "shutdown": shutdown, "ac_power": ac,
            }, device, release)


def review():
    return [entry for entry, _, _ in offers(*native())]


def install(review_id, provider=None):
    if not REVIEW_ID.fullmatch(review_id):
        raise ValueError("Invalid reviewed firmware identity.")
    api, glib, client = provider or native()
    choices = [(entry, device, release) for entry, device, release in offers(api, glib, client)
               if entry["id"] == review_id]
    if len(choices) != 1:
        raise RuntimeError("The firmware offer changed. Review the current offer and authorize it again.")
    entry, device, release = choices[0]
    if not client.install_release(device, release, api.InstallFlags.NONE, api.ClientDownloadFlags.NONE):
        raise RuntimeError("fwupd did not report a successful install.")
    try:
        updated = next((item for item in client.get_devices() if item.get_id() == device.get_id()), device)
    except glib.Error:
        updated = device
    if entry["shutdown"] or updated.has_flag(api.DeviceFlags.NEEDS_SHUTDOWN):
        return "Firmware staged. Shut down the computer to complete the update."
    if entry["restart"] or updated.has_flag(api.DeviceFlags.NEEDS_REBOOT):
        return "Firmware staged. Restart the computer to complete the update."
    return "fwupd completed the reviewed firmware update."
