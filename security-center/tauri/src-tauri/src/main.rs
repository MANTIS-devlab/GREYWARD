#[cfg(target_os = "linux")]
fn inherited_display_dir(key: &str, value: &str) -> bool {
    match key {
        "XDG_DATA_HOME" => value == "/usr/lib/greyward/application-security/desktop/labwc",
        "XDG_CACHE_HOME" => value
            .strip_prefix("/run/greyward-application-security/display-cache-")
            .is_some_and(|uid| !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit())),
        _ => false,
    }
}

fn main() {
    // Compositor shortcuts can pass their private, read-only data directory
    // through the terminal. Tauri creates WebKit storage before setup runs.
    // Re-enter this same binary once with normal user storage, never changing
    // the compositor, sandbox, unrelated overrides or protected config.
    #[cfg(target_os = "linux")]
    {
        use std::{env, os::unix::process::CommandExt, process::Command};
        let inherited = ["XDG_DATA_HOME", "XDG_CACHE_HOME"]
            .into_iter()
            .filter(|key| env::var(key).is_ok_and(|value| inherited_display_dir(key, &value)));
        let mut command = Command::new("/proc/self/exe");
        let mut restart = false;
        for key in inherited {
            command.env_remove(key);
            restart = true;
        }
        if restart {
            let error = command.args(env::args_os().skip(1)).exec();
            eprintln!("Cannot start Security Center with desktop storage: {error}");
            std::process::exit(1);
        }
    }
    greyward_security_center_lib::run_cli_or_gui();
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn only_compositor_storage_is_reset() {
    assert!(inherited_display_dir(
        "XDG_DATA_HOME",
        "/usr/lib/greyward/application-security/desktop/labwc"
    ));
    let cache = "/run/greyward-application-security/display-cache-1000";
    assert!(inherited_display_dir("XDG_CACHE_HOME", cache));
    assert!(!inherited_display_dir(
        "XDG_CACHE_HOME",
        &format!("{cache}/other")
    ));
    assert!(!inherited_display_dir("XDG_CONFIG_HOME", cache));
    assert!(!inherited_display_dir("XDG_DATA_HOME", "/mnt/custom"));
}
