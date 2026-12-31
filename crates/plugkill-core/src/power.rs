#[cfg(any(target_os = "linux", test))]
use crate::sysfs::read_sysfs_attr;
#[cfg(any(target_os = "linux", test))]
use log::warn;
use std::fmt;
#[cfg(any(target_os = "linux", test))]
use std::fs;
#[cfg(any(target_os = "linux", test))]
use std::path::Path;

/// The power state of the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerState {
    /// AC power is connected.
    Ac,
    /// Running on battery only.
    Battery,
    /// Could not determine power state.
    Unknown,
}

impl fmt::Display for PowerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PowerState::Ac => write!(f, "AC"),
            PowerState::Battery => write!(f, "battery"),
            PowerState::Unknown => write!(f, "unknown"),
        }
    }
}

/// Read the current power state.
pub fn read_power_state() -> PowerState {
    #[cfg(target_os = "linux")]
    {
        read_power_state_from(Path::new("/sys/class/power_supply"))
    }
    #[cfg(target_os = "freebsd")]
    {
        parse_acline(crate::platform_freebsd::sysctl_int("hw.acpi.acline"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        PowerState::Unknown
    }
}

/// Whether this machine has an AC supply plugkill can read, and so can see
/// the charger come out. Unknown targets cannot.
pub fn reports_mains_supply() -> bool {
    #[cfg(target_os = "linux")]
    {
        reports_mains_supply_from(Path::new("/sys/class/power_supply"))
    }
    #[cfg(target_os = "freebsd")]
    {
        crate::platform_freebsd::sysctl_int("hw.acpi.acline").is_some()
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        false
    }
}

/// Whether a `Mains` supply exists under a given sysfs root, whatever its
/// `online` reads. A directory that cannot be read has none.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn reports_mains_supply_from(sysfs_root: &Path) -> bool {
    let entries = match fs::read_dir(sysfs_root) {
        Ok(e) => e,
        Err(_) => return false,
    };
    for entry in entries.flatten() {
        let dev_path = entry.path();
        if let Ok(Some(supply_type)) = read_sysfs_attr(&dev_path.join("type"))
            && supply_type == "Mains"
        {
            return true;
        }
    }
    false
}

/// Map `hw.acpi.acline` (1 = AC, 0 = battery, absent = desktop/VM) to a state.
#[cfg(any(target_os = "freebsd", test))]
fn parse_acline(acline: Option<i64>) -> PowerState {
    match acline {
        Some(1) => PowerState::Ac,
        Some(0) => PowerState::Battery,
        _ => PowerState::Unknown,
    }
}

/// The power state under a given sysfs root. Split out so a test can point
/// it at a tree it wrote.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_power_state_from(sysfs_root: &Path) -> PowerState {
    let entries = match fs::read_dir(sysfs_root) {
        Ok(e) => e,
        Err(e) => {
            warn!(
                "cannot read power sysfs directory {}: {e}",
                sysfs_root.display()
            );
            return PowerState::Unknown;
        }
    };

    let mut found_mains = false;
    let mut battery_says_ac = false;

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!("error reading power sysfs directory entry: {e}");
                continue;
            }
        };

        let dev_path = entry.path();

        let supply_type = match read_sysfs_attr(&dev_path.join("type")) {
            Ok(Some(t)) => t,
            _ => continue,
        };

        if supply_type == "Mains" {
            found_mains = true;
            if let Ok(Some(online)) = read_sysfs_attr(&dev_path.join("online"))
                && online == "1"
            {
                return PowerState::Ac;
            }
        } else if supply_type == "Battery" {
            // Battery status only stands in for a missing Mains supply, and a
            // peripheral's battery (scope Device) says nothing about AC.
            let peripheral = matches!(
                read_sysfs_attr(&dev_path.join("scope")),
                Ok(Some(scope)) if scope == "Device"
            );
            if !peripheral
                && let Ok(Some(status)) = read_sysfs_attr(&dev_path.join("status"))
                && (status == "Charging" || status == "Full")
            {
                battery_says_ac = true;
            }
        }
    }

    if found_mains {
        PowerState::Battery
    } else if battery_says_ac {
        PowerState::Ac
    } else {
        // No mains entry: could be a desktop or VM without battery info
        PowerState::Unknown
    }
}

/// Whether a graphical session is locked, used by the `require_locked` policy.
///
/// `None` means undeterminable: on FreeBSD there is no logind, so the policy
/// treats lock state as unknown.
pub fn is_session_locked() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        is_session_locked_linux()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
static SESSION_LOCK_DBUS: crate::lid::BoundedRead =
    crate::lid::BoundedRead::new("session lock state from logind", crate::lid::LOGIND_TIMEOUT);

/// The whole read, one call per session included, gets `LOGIND_TIMEOUT`.
/// Running out of it reads as undeterminable.
#[cfg(target_os = "linux")]
fn is_session_locked_linux() -> Option<bool> {
    SESSION_LOCK_DBUS.run(is_session_locked_dbus).flatten()
}

/// `Some(true)` if any graphical logind session has `LockedHint == true`,
/// `Some(false)` if all are unlocked, `None` on D-Bus errors.
#[cfg(target_os = "linux")]
fn is_session_locked_dbus() -> Option<bool> {
    use zbus::zvariant::{OwnedObjectPath, OwnedValue};

    let conn = match crate::lid::logind_connection() {
        Ok(c) => c,
        Err(e) => {
            warn!("failed to connect to system D-Bus: {e}");
            return None;
        }
    };

    let reply = conn.call_method(
        Some("org.freedesktop.login1"),
        "/org/freedesktop/login1",
        Some("org.freedesktop.login1.Manager"),
        "ListSessions",
        &(),
    );

    let reply = match reply {
        Ok(r) => r,
        Err(e) => {
            warn!("failed to list logind sessions: {e}");
            return None;
        }
    };

    // ListSessions returns array of (session_id, uid, user_name, seat_id, object_path)
    let sessions: Vec<(String, u32, String, String, OwnedObjectPath)> =
        match reply.body().deserialize() {
            Ok(s) => s,
            Err(e) => {
                warn!("failed to deserialize logind sessions: {e}");
                return None;
            }
        };

    let mut found_graphical = false;

    for (session_id, _uid, _user, _seat, path) in &sessions {
        // Only graphical sessions matter here
        let type_reply = conn.call_method(
            Some("org.freedesktop.login1"),
            path.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.login1.Session", "Type"),
        );

        let session_type: String = match type_reply
            .ok()
            .and_then(|r| r.body().deserialize::<OwnedValue>().ok())
            .and_then(|v| String::try_from(v).ok())
        {
            Some(t) => t,
            None => continue,
        };

        if session_type != "wayland" && session_type != "x11" {
            continue;
        }

        found_graphical = true;

        let lock_reply = conn.call_method(
            Some("org.freedesktop.login1"),
            path.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.login1.Session", "LockedHint"),
        );

        match lock_reply
            .ok()
            .and_then(|r| r.body().deserialize::<OwnedValue>().ok())
            .and_then(|v| bool::try_from(v).ok())
        {
            Some(true) => {
                return Some(true);
            }
            Some(false) => {}
            None => {
                warn!("failed to read LockedHint for session {session_id}");
            }
        }
    }

    if found_graphical {
        Some(false)
    } else {
        // No graphical sessions found, so lock state is undeterminable
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn create_power_supply(dir: &Path, name: &str, attrs: &[(&str, &str)]) {
        let dev = dir.join(name);
        fs::create_dir(&dev).unwrap();
        for (attr, val) in attrs {
            let mut f = fs::File::create(dev.join(attr)).unwrap();
            writeln!(f, "{val}").unwrap();
        }
    }

    #[test]
    fn test_power_state_ac() {
        let dir = tempfile::tempdir().unwrap();
        create_power_supply(dir.path(), "AC0", &[("type", "Mains"), ("online", "1")]);
        create_power_supply(
            dir.path(),
            "BAT0",
            &[("type", "Battery"), ("status", "Charging")],
        );
        assert_eq!(read_power_state_from(dir.path()), PowerState::Ac);
    }

    #[test]
    fn test_power_state_battery() {
        let dir = tempfile::tempdir().unwrap();
        create_power_supply(dir.path(), "AC0", &[("type", "Mains"), ("online", "0")]);
        create_power_supply(
            dir.path(),
            "BAT0",
            &[("type", "Battery"), ("status", "Discharging")],
        );
        assert_eq!(read_power_state_from(dir.path()), PowerState::Battery);
    }

    #[test]
    fn test_power_state_unknown() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_power_state_from(dir.path()), PowerState::Unknown);
    }

    #[test]
    fn test_power_state_no_mains_charging() {
        // Only battery entry reporting "Charging" → AC detected via battery status
        let dir = tempfile::tempdir().unwrap();
        create_power_supply(
            dir.path(),
            "BAT0",
            &[("type", "Battery"), ("status", "Charging")],
        );
        assert_eq!(read_power_state_from(dir.path()), PowerState::Ac);
    }

    #[test]
    fn test_power_state_no_mains_discharging() {
        // Only battery entry reporting "Discharging" → no mains found → Unknown
        let dir = tempfile::tempdir().unwrap();
        create_power_supply(
            dir.path(),
            "BAT0",
            &[("type", "Battery"), ("status", "Discharging")],
        );
        assert_eq!(read_power_state_from(dir.path()), PowerState::Unknown);
    }

    #[test]
    fn test_power_state_mains_decides_over_battery_status() {
        // A battery can report Charging or Full with the cable out: some
        // firmware does, and so does a peripheral's battery.
        let dir = tempfile::tempdir().unwrap();
        create_power_supply(dir.path(), "AC0", &[("type", "Mains"), ("online", "0")]);
        create_power_supply(
            dir.path(),
            "BAT0",
            &[("type", "Battery"), ("status", "Full")],
        );
        create_power_supply(
            dir.path(),
            "hidpp_battery_0",
            &[
                ("type", "Battery"),
                ("scope", "Device"),
                ("status", "Charging"),
            ],
        );
        assert_eq!(read_power_state_from(dir.path()), PowerState::Battery);
    }

    #[test]
    fn test_power_state_device_scope_battery_is_not_ac() {
        // No Mains supply and only a charging mouse: nothing is known about AC.
        let dir = tempfile::tempdir().unwrap();
        create_power_supply(
            dir.path(),
            "hidpp_battery_0",
            &[
                ("type", "Battery"),
                ("scope", "Device"),
                ("status", "Charging"),
            ],
        );
        assert_eq!(read_power_state_from(dir.path()), PowerState::Unknown);

        create_power_supply(
            dir.path(),
            "BAT0",
            &[("type", "Battery"), ("scope", "System"), ("status", "Full")],
        );
        assert_eq!(read_power_state_from(dir.path()), PowerState::Ac);
    }

    #[test]
    fn test_power_state_nonexistent_dir() {
        assert_eq!(
            read_power_state_from(Path::new("/nonexistent/power_supply")),
            PowerState::Unknown
        );
    }

    #[test]
    fn test_reports_mains_supply_from() {
        for online in ["1", "0"] {
            let dir = tempfile::tempdir().unwrap();
            create_power_supply(dir.path(), "AC0", &[("type", "Mains"), ("online", online)]);
            assert!(
                reports_mains_supply_from(dir.path()),
                "Mains online {online}"
            );
        }

        for status in ["Charging", "Discharging"] {
            let dir = tempfile::tempdir().unwrap();
            create_power_supply(
                dir.path(),
                "BAT0",
                &[("type", "Battery"), ("status", status)],
            );
            assert!(!reports_mains_supply_from(dir.path()), "battery {status}");
        }

        let dir = tempfile::tempdir().unwrap();
        create_power_supply(dir.path(), "usb0", &[("type", "USB"), ("online", "1")]);
        create_power_supply(
            dir.path(),
            "BAT0",
            &[("type", "Battery"), ("status", "Charging")],
        );
        assert!(!reports_mains_supply_from(dir.path()), "USB supply");

        let empty = tempfile::tempdir().unwrap();
        assert!(!reports_mains_supply_from(empty.path()), "empty directory");
        assert!(
            !reports_mains_supply_from(Path::new("/nonexistent/power_supply")),
            "missing directory"
        );
    }

    #[test]
    fn test_parse_acline() {
        assert_eq!(parse_acline(Some(1)), PowerState::Ac);
        assert_eq!(parse_acline(Some(0)), PowerState::Battery);
        assert_eq!(parse_acline(None), PowerState::Unknown);
        assert_eq!(parse_acline(Some(42)), PowerState::Unknown);
    }

    #[test]
    fn test_lock_detection_graceful_failure() {
        // In test environment, D-Bus system bus may not be available
        // is_session_locked should return None gracefully
        let result = is_session_locked();
        // We can't assert a specific value since it depends on the test environment,
        // but it must not panic
        assert!(result.is_none() || result.is_some());
    }
}
