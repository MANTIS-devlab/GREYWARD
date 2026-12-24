//! Fixed local-session admission through the existing root broker.
use crate::{ExecutionHandle, PolicyStore, StoreError};
use std::process::{Command, Stdio};

pub(crate) const START_SECONDS: u64 = 20;

pub(crate) fn verified(uid: u32) -> bool {
    verified_mode(uid, "verified")
}

pub(crate) fn locked(uid: u32) -> bool {
    verified_mode(uid, "locked")
}

pub(crate) fn unlocked(uid: u32) -> bool {
    verified_mode(uid, "unlocked")
}

// PID 1 starts the fixed readback with its own sandbox. The workflow
// broker needs no read access to authentication files or input state.
pub(crate) fn readback() -> Command {
    let mut command = Command::new("/usr/bin/timeout");
    command
        .env_clear()
        .args([
            "--kill-after=1",
            "5",
            "/usr/bin/systemd-run",
            "--quiet",
            "--wait",
            "--collect",
            "--no-ask-password",
            "-p",
            "RuntimeMaxSec=4s",
            "-p",
            "TimeoutStopSec=1s",
            "-p",
            "NoNewPrivileges=yes",
            "-p",
            "ProtectSystem=strict",
            "-p",
            "ProtectHome=yes",
            "-p",
            "PrivateTmp=yes",
            "-p",
            "PrivateNetwork=yes",
            "-p",
            "ProtectKernelTunables=yes",
            "-p",
            "ReadWritePaths=/sys/fs/selinux/access",
            "-p",
            "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE",
            "-p",
            "SystemCallFilter=~ptrace process_vm_readv process_vm_writev pidfd_getfd",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn verified_mode(uid: u32, mode: &str) -> bool {
    readback()
        .args([
            "--",
            "/usr/bin/python3",
            "-I",
            "/usr/lib/greyward/application-security/desktop/verify.py",
            "--systemd-check",
        ])
        .arg(format!("{uid}-{mode}"))
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

pub(crate) fn lock(actor: &ExecutionHandle) -> Result<(), StoreError> {
    actor
        .revalidate()
        .map_err(|_| StoreError::InvalidPolicyIntent)?;
    let store = PolicyStore::open_system()?;
    let _binding =
        crate::enrollment::ProviderBinding::production(&store, actor.identity().owner_uid)?;
    let status = Command::new("/usr/bin/timeout")
        .env_clear()
        .args([
            "--kill-after=1",
            "4",
            "/usr/bin/python3",
            "-I",
            "/usr/lib/greyward/application-security/desktop/session.py",
            "--lock",
        ])
        .arg(actor.identity().owner_uid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(StoreError::InvalidPolicyIntent);
    }
    actor
        .revalidate()
        .map_err(|_| StoreError::InvalidPolicyIntent)
}

pub(crate) fn start(actor: &ExecutionHandle) -> Result<(), StoreError> {
    actor
        .revalidate()
        .map_err(|_| StoreError::InvalidPolicyIntent)?;
    let store = PolicyStore::open_system()?;
    let _binding =
        crate::enrollment::ProviderBinding::production(&store, actor.identity().owner_uid)?;
    let id = actor.identity();
    if id.selinux_context != crate::enrollment::ProviderBinding::subject_context() {
        return Err(StoreError::InvalidPolicyIntent);
    }
    // Only kernel-bound numeric identity is forwarded. The fixed helper checks
    // the actual logind leader/seat/scope and the immutable prepared generation.
    let status = Command::new("/usr/bin/timeout")
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin")
        .args([
            "--kill-after=1",
            &START_SECONDS.to_string(),
            "/usr/bin/systemd-run",
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "--no-ask-password",
            "-p",
            "NoNewPrivileges=no",
            "-p",
            "RuntimeMaxSec=18",
            "-p",
            "TimeoutStopSec=2",
            "--",
            "/usr/bin/python3",
            "-I",
            "/usr/lib/greyward/application-security/desktop/session.py",
            "--start",
        ])
        .arg(id.owner_uid.to_string())
        .arg(id.pid.to_string())
        .arg(id.start_ticks.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()?;
    actor
        .revalidate()
        .map_err(|_| StoreError::InvalidPolicyIntent)?;
    if !status.success() {
        return Err(StoreError::InvalidPolicyIntent);
    }
    Ok(())
}
