//! Read the mount point field only. A mapping name is not evidence of encryption.
use crate::facts::EncryptionState;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

fn mount<'a>(table: &'a str, target: &str) -> Option<(&'a str, &'a str, &'a str)> {
    let mut rows = table
        .lines()
        .filter(|row| row.split_ascii_whitespace().nth(4) == Some(target));
    let row = rows.next()?;
    if rows.next().is_some() {
        return None;
    }
    let (left, right) = row.split_once(" - ")?;
    let mut fields = right.split_ascii_whitespace();
    Some((
        left.split_ascii_whitespace().nth(2)?,
        fields.next()?,
        fields.next()?,
    ))
}

fn only_child(path: &Path) -> Option<PathBuf> {
    let mut entries = fs::read_dir(path).ok()?;
    let item = entries.next()?.ok()?.path();
    entries.next().is_none().then_some(item)
}

// Btrfs uses anonymous device numbers in mountinfo. A single mapped
// member proves nothing about a second or missing member.
fn single_member(volumes: &Path, device: &Path) -> Option<()> {
    for entry in fs::read_dir(volumes).ok()? {
        let volume = entry.ok()?.path();
        let Some(member) = only_child(&volume.join("devices")) else {
            continue;
        };
        if member.canonicalize().ok()? != device {
            continue;
        }
        let info = only_child(&volume.join("devinfo"))?;
        for key in ["missing", "replace_target"] {
            if fs::read_to_string(info.join(key)).ok()?.trim() != "0" {
                return None;
            }
        }
        return Some(());
    }
    None
}

fn block_state(device: &Path) -> Option<EncryptionState> {
    if device.join("dm").try_exists().ok()? {
        return luks_state(&fs::read_to_string(device.join("dm/uuid")).ok()?);
    }
    plain_state(device)
}

fn luks_state(uuid: &str) -> Option<EncryptionState> {
    let (kind, rest) = uuid.trim().split_once('-')?;
    let (format, id) = rest.split_once('-')?;
    let (uuid, _) = id.split_once('-')?;
    (kind == "CRYPT"
        && matches!(format, "LUKS1" | "LUKS2")
        && uuid.len() == 32
        && uuid.bytes().all(|b| b.is_ascii_hexdigit()))
    .then_some(EncryptionState::Encrypted)
}

fn plain_state(device: &Path) -> Option<EncryptionState> {
    // Virtual devices (including loop images and stacked volumes) can
    // have a separate backing layer whose status is unknown here.
    if device.starts_with("/sys/devices/virtual") || !device.starts_with("/sys/devices") {
        return None;
    }
    let disk = if device.join("partition").try_exists().ok()? {
        device.parent()?
    } else {
        device
    };
    fs::read_dir(disk.join("slaves"))
        .ok()?
        .next()
        .is_none()
        .then_some(EncryptionState::Plain)
}

fn mounted_device(table: &str, target: &str) -> Option<EncryptionState> {
    let (number, kind, source) = mount(table, target)?;
    if !matches!(kind, "btrfs" | "ext4" | "xfs") || !source.starts_with("/dev/") {
        return None;
    }
    let path = Path::new(source).canonicalize().ok()?;
    if !path.starts_with("/dev") {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if !meta.file_type().is_block_device() {
        return None;
    }
    let dev = meta.rdev();
    let actual = format!("{}:{}", rustix::fs::major(dev), rustix::fs::minor(dev));
    let device = Path::new("/sys/dev/block")
        .join(&actual)
        .canonicalize()
        .ok()?;
    if kind == "btrfs" {
        single_member(Path::new("/sys/fs/btrfs"), &device)?;
    } else if number != actual {
        return None;
    }
    block_state(&device)
}

pub(crate) fn mount_state(target: &str) -> EncryptionState {
    fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .and_then(|table| mounted_device(&table, target))
        .unwrap_or(EncryptionState::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_uses_only_exact_visible_target() {
        let table =
            "1 0 0:7 / /proc rw - proc proc rw\n2 1 0:9 /@ / rw - btrfs /dev/mapper/not-crypt rw\n";
        assert_eq!(
            mount(table, "/"),
            Some(("0:9", "btrfs", "/dev/mapper/not-crypt"))
        );
        assert_eq!(mount(table, "/home"), None);
        assert_eq!(mount(&table.repeat(2), "/"), None);
        assert_eq!(
            mounted_device("1 0 0:9 / / rw - overlay crypt rw", "/"),
            None
        );
    }

    #[test]
    fn require_luks_uuid_and_never_trust_the_device_name() {
        for name in [
            "crypt",
            "LVM-crypt",
            "CRYPT-PLAIN-aaaa-name",
            "CRYPT-LUKS2-abc-bad",
        ] {
            assert_eq!(luks_state(name), None);
        }
        for kind in ["LUKS1", "LUKS2"] {
            assert_eq!(
                luks_state(&format!("CRYPT-{kind}-{}-root", "a".repeat(32))),
                Some(EncryptionState::Encrypted)
            );
        }
        assert_eq!(
            block_state(Path::new("/sys/devices/virtual/block/loop9999")),
            None
        );
    }
}
