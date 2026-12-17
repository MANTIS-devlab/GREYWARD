#![allow(clippy::missing_errors_doc)]
use crate::facts::{NetworkFacts, TrustZone};
use dbus::arg::{PropMap, Variant};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum TrustZoneError {
    #[error("unsupported trust zone")]
    UnsupportedZone,
    #[error("active connection or zone changed; refresh and review the connection")]
    StateChanged,
    #[error("network authorization or zone change failed")]
    CommandFailed,
    #[error("verification failed")]
    VerificationFailed,
}
pub fn change_active_trust_zone(
    interface: &str,
    profile_uuid: &str,
    expected: TrustZone,
    target: TrustZone,
) -> Result<TrustZone, TrustZoneError> {
    if !interface
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(TrustZoneError::CommandFailed);
    }
    if matches!(target, TrustZone::Unknown) || matches!(expected, TrustZone::Unknown) {
        return Err(TrustZoneError::UnsupportedZone);
    }
    let current = crate::adapters::collect_network_facts();
    if !matches_snapshot(&current, interface, profile_uuid, expected) {
        return Err(TrustZoneError::StateChanged);
    }
    let zone = target
        .firewall_name()
        .ok_or(TrustZoneError::UnsupportedZone)?;
    apply_runtime_zone(interface, profile_uuid, zone)?;
    // NetworkManager hands off to firewalld asynchronously. Never retry
    // the mutation or apply a rollback to a replacement connection.
    let started = Instant::now();
    loop {
        let verified = crate::adapters::collect_network_facts();
        if matches_snapshot(&verified, interface, profile_uuid, target) {
            return Ok(verified.trust_zone);
        }
        if !matches_snapshot(&verified, interface, profile_uuid, expected)
            || started.elapsed() >= Duration::from_millis(400)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(TrustZoneError::VerificationFailed)
}

fn matches_snapshot(facts: &NetworkFacts, interface: &str, uuid: &str, zone: TrustZone) -> bool {
    !interface.is_empty()
        && !uuid.is_empty()
        && facts.interface.as_deref() == Some(interface)
        && facts.profile_uuid.as_deref() == Some(uuid)
        && facts.trust_zone == zone
}

type AppliedSettings = HashMap<String, PropMap>;

fn prepare_zone(
    settings: &mut AppliedSettings,
    version: u64,
    uuid: &str,
    zone: &str,
) -> Result<(), TrustZoneError> {
    let connection = settings
        .get_mut("connection")
        .ok_or(TrustZoneError::StateChanged)?;
    let applied = connection.get("uuid").and_then(|v| v.0.as_str());
    if version == 0 || uuid.is_empty() || applied != Some(uuid) {
        return Err(TrustZoneError::StateChanged);
    }
    connection.insert("zone".into(), Variant(Box::new(zone.to_owned())));
    Ok(())
}

fn apply_runtime_zone(interface: &str, uuid: &str, zone: &str) -> Result<(), TrustZoneError> {
    const NM: &str = "org.freedesktop.NetworkManager";
    const DEVICE: &str = "org.freedesktop.NetworkManager.Device";
    const PRESERVE_EXTERNAL_IP: u32 = 1;
    let bus =
        dbus::blocking::Connection::new_system().map_err(|_| TrustZoneError::CommandFailed)?;
    let manager = bus.with_proxy(
        NM,
        "/org/freedesktop/NetworkManager",
        Duration::from_secs(3),
    );
    let (path,): (dbus::Path<'static>,) = manager
        .method_call(NM, "GetDeviceByIpIface", (interface,))
        .map_err(|_| TrustZoneError::StateChanged)?;
    let device = bus.with_proxy(NM, path.clone(), Duration::from_secs(3));
    let (mut settings, version): (AppliedSettings, u64) = device
        .method_call(DEVICE, "GetAppliedConnection", (0_u32,))
        .map_err(|_| TrustZoneError::StateChanged)?;
    prepare_zone(&mut settings, version, uuid, zone)?;
    // NetworkManager enforces the nonzero version through authorization.
    // Never fall back to an interface-only command on a profile switch.
    bus.with_proxy(NM, path, Duration::from_secs(10))
        .method_call(DEVICE, "Reapply", (settings, version, PRESERVE_EXTERNAL_IP))
        .map_err(|_| TrustZoneError::CommandFailed)
}
pub fn rollback_active_trust_zone(
    interface: &str,
    profile_uuid: &str,
    expected: TrustZone,
    target: TrustZone,
) -> Result<TrustZone, TrustZoneError> {
    change_active_trust_zone(interface, profile_uuid, expected, target)
}
impl TrustZone {
    pub(crate) fn firewall_name(self) -> Option<&'static str> {
        Some(match self {
            Self::Public => "public",
            Self::Trusted => "trusted",
            Self::Home => "home",
            Self::Work => "work",
            Self::Drop => "drop",
            Self::Block => "block",
            Self::External => "external",
            Self::Dmz => "dmz",
            Self::Unknown => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_profile_switch_on_the_same_interface_or_changed_zone() {
        let facts = NetworkFacts {
            interface: Some("wlan0".into()),
            profile_uuid: Some("guest".into()),
            active_connection: Some("Wi-Fi".into()),
            connection_type: None,
            disconnected: false,
            firewall: crate::facts::FirewallState::Available,
            trust_zone: TrustZone::Public,
        };
        assert!(matches_snapshot(
            &facts,
            "wlan0",
            "guest",
            TrustZone::Public
        ));
        assert!(!matches_snapshot(
            &facts,
            "wlan0",
            "office",
            TrustZone::Public
        ));
        assert!(!matches_snapshot(
            &facts,
            "wlan1",
            "guest",
            TrustZone::Public
        ));
        assert!(!matches_snapshot(&facts, "wlan0", "guest", TrustZone::Home));
    }

    #[test]
    fn reapply_requires_the_reviewed_profile_and_a_nonzero_version() {
        let mut connection = PropMap::new();
        connection.insert("uuid".into(), Variant(Box::new("office".to_owned())));
        let mut settings = AppliedSettings::from([("connection".into(), connection)]);
        for (version, profile) in [(0, "office"), (5, "guest"), (5, "")] {
            assert!(matches!(
                prepare_zone(&mut settings, version, profile, "trusted"),
                Err(TrustZoneError::StateChanged)
            ));
            assert!(!settings["connection"].contains_key("zone"));
        }
        prepare_zone(&mut settings, 5, "office", "trusted").unwrap();
        assert_eq!(settings["connection"]["zone"].0.as_str(), Some("trusted"));
        assert_eq!(settings["connection"]["uuid"].0.as_str(), Some("office"));
    }
}
