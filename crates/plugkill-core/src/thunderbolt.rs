use crate::config::emit::toml_string;
use crate::error::Error;
use crate::log_text::{escaped, escaped_lines};
#[cfg(any(target_os = "linux", test))]
use crate::sysfs::read_sysfs_attr;
#[cfg(any(target_os = "linux", test))]
use log::warn;
use std::collections::HashSet;
use std::fmt;
#[cfg(any(target_os = "linux", test))]
use std::fs;
#[cfg(any(target_os = "linux", test))]
use std::io::ErrorKind;
#[cfg(any(target_os = "linux", test))]
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ThunderboltDeviceId {
    pub unique_id: String,
}

impl fmt::Display for ThunderboltDeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.unique_id)
    }
}

/// Extended Thunderbolt device information for display purposes.
#[derive(Debug, Clone, Default)]
pub struct ThunderboltDeviceInfo {
    pub unique_id: String,
    pub vendor_id: String,
    pub device_id: String,
    pub vendor_name: Option<String>,
    pub device_name: Option<String>,
    pub authorized: Option<String>,
    pub generation: Option<String>,
    /// The sysfs name under `/sys/bus/thunderbolt/devices`: `<domain>-<route>`,
    /// such as `0-1` for a device on the host router and `0-301` for one
    /// behind it. The route is packed into the digits, with no separator, so
    /// the name does not spell the chain out. Topology only, never identity.
    /// None where there is no sysfs to read it from.
    pub port: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThunderboltSnapshot {
    devices: HashSet<ThunderboltDeviceId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThunderboltChange {
    Added(ThunderboltDeviceId),
    Removed(ThunderboltDeviceId),
}

impl ThunderboltChange {
    pub fn device_id(&self) -> &ThunderboltDeviceId {
        match self {
            ThunderboltChange::Added(id) | ThunderboltChange::Removed(id) => id,
        }
    }
}

impl fmt::Display for ThunderboltChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ThunderboltChange::Added(id) => write!(f, "unauthorized device added: {id}"),
            ThunderboltChange::Removed(id) => write!(f, "device removed: {id}"),
        }
    }
}

#[cfg(test)]
impl Default for ThunderboltSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl ThunderboltSnapshot {
    #[cfg(test)]
    pub fn new() -> Self {
        Self {
            devices: HashSet::new(),
        }
    }

    pub fn from_set(devices: HashSet<ThunderboltDeviceId>) -> Self {
        Self { devices }
    }

    pub fn devices(&self) -> &HashSet<ThunderboltDeviceId> {
        &self.devices
    }

    pub fn len(&self) -> usize {
        self.devices.len()
    }

    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    /// Check current snapshot against a baseline + whitelist.
    /// Returns None if no unauthorized changes, Some(change) if violation detected.
    ///
    /// It is the first entry of `changes`, so each poll reports the same one as
    /// the poll before it while the same devices are connected.
    pub fn detect_changes(
        &self,
        baseline: &ThunderboltSnapshot,
        whitelist: &ThunderboltSnapshot,
    ) -> Option<ThunderboltChange> {
        self.changes(baseline, whitelist).into_iter().next()
    }

    /// Every unauthorized change against a baseline + whitelist, or an empty
    /// list when there is none.
    ///
    /// Presence/absence by unique_id; no count logic. Every addition comes
    /// first, then every removal, each group by ID. By ID means the order of
    /// `Ord` on `ThunderboltDeviceId`: the unique_id compared as a string. The
    /// first entry is the same from poll to poll while the same devices are
    /// connected.
    pub fn changes(
        &self,
        baseline: &ThunderboltSnapshot,
        whitelist: &ThunderboltSnapshot,
    ) -> Vec<ThunderboltChange> {
        let mut added: Vec<&ThunderboltDeviceId> = self
            .devices
            .iter()
            .filter(|device| {
                !baseline.devices.contains(*device) && !whitelist.devices.contains(*device)
            })
            .collect();
        added.sort();

        let mut removed: Vec<&ThunderboltDeviceId> = baseline
            .devices
            .iter()
            .filter(|device| !self.devices.contains(*device))
            .collect();
        removed.sort();

        added
            .into_iter()
            .map(|device| ThunderboltChange::Added(device.clone()))
            .chain(
                removed
                    .into_iter()
                    .map(|device| ThunderboltChange::Removed(device.clone())),
            )
            .collect()
    }
}

/// Returns true if this sysfs entry name represents a real Thunderbolt device.
/// Real devices match pattern like "0-0", "0-1", "1-3", etc.
/// Skip domains (domain0), interfaces (0-0:1.1), and ports (usb4_port*).
#[cfg(any(target_os = "linux", test))]
fn is_real_device(name: &str) -> bool {
    if name.starts_with("domain") || name.contains(':') || name.starts_with("usb4_port") {
        return false;
    }
    let parts: Vec<&str> = name.splitn(2, '-').collect();
    parts.len() == 2
        && !parts[0].is_empty()
        && !parts[1].is_empty()
        && parts[0].chars().all(|c| c.is_ascii_digit())
        && parts[1].chars().all(|c| c.is_ascii_digit())
}

pub fn enumerate_thunderbolt_devices() -> Result<ThunderboltSnapshot, Error> {
    #[cfg(target_os = "linux")]
    {
        enumerate_thunderbolt_devices_from(Path::new("/sys/bus/thunderbolt/devices"))
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::enumerate()
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        Ok(ThunderboltSnapshot::from_set(HashSet::new()))
    }
}

/// Enumerate Thunderbolt devices from a custom sysfs root (for testing).
///
/// A missing directory is a bus with no devices: no controller, or the module
/// is not loaded yet. Any other read error is an error.
#[cfg(any(target_os = "linux", test))]
pub fn enumerate_thunderbolt_devices_from(sysfs_root: &Path) -> Result<ThunderboltSnapshot, Error> {
    let entries = match fs::read_dir(sysfs_root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(ThunderboltSnapshot {
                devices: HashSet::new(),
            });
        }
        Err(e) => {
            return Err(Error::Thunderbolt(format!(
                "cannot read Thunderbolt sysfs directory {}: {}",
                sysfs_root.display(),
                e
            )));
        }
    };

    let mut devices: HashSet<ThunderboltDeviceId> = HashSet::new();

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!("error reading Thunderbolt sysfs directory entry: {e}");
                continue;
            }
        };

        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        if !is_real_device(&name_str) {
            continue;
        }

        let dev_path = entry.path();

        // Must have unique_id attribute to be a real device
        let unique_id = match read_sysfs_attr(&dev_path.join("unique_id"))? {
            Some(id) if !id.is_empty() => id,
            _ => continue,
        };

        devices.insert(ThunderboltDeviceId { unique_id });
    }

    Ok(ThunderboltSnapshot { devices })
}

pub fn enumerate_thunderbolt_devices_detailed() -> Result<Vec<ThunderboltDeviceInfo>, Error> {
    #[cfg(target_os = "linux")]
    {
        enumerate_thunderbolt_devices_detailed_from(Path::new("/sys/bus/thunderbolt/devices"))
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::enumerate_detailed()
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        Ok(Vec::new())
    }
}

// FreeBSD exposes no userspace equivalent of Linux's per-device unique_id, so
// there is nothing to enumerate. The bus reports empty and warns once; config
// validation also flags watch_thunderbolt on FreeBSD.
#[cfg(target_os = "freebsd")]
mod freebsd {
    use super::{ThunderboltDeviceInfo, ThunderboltSnapshot};
    use crate::error::Error;
    use log::warn;
    use std::collections::HashSet;
    use std::sync::Once;

    fn warn_once() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            warn!("thunderbolt monitoring is unavailable on FreeBSD (no per-device unique_id)");
        });
    }

    pub fn enumerate() -> Result<ThunderboltSnapshot, Error> {
        warn_once();
        Ok(ThunderboltSnapshot::from_set(HashSet::new()))
    }

    pub fn enumerate_detailed() -> Result<Vec<ThunderboltDeviceInfo>, Error> {
        warn_once();
        Ok(Vec::new())
    }
}

/// Enumerate Thunderbolt devices with extended info from a custom sysfs root (for testing).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn enumerate_thunderbolt_devices_detailed_from(
    sysfs_root: &Path,
) -> Result<Vec<ThunderboltDeviceInfo>, Error> {
    let entries = match fs::read_dir(sysfs_root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(Error::Thunderbolt(format!(
                "cannot read Thunderbolt sysfs directory {}: {}",
                sysfs_root.display(),
                e
            )));
        }
    };

    let mut devices = Vec::new();

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!("error reading Thunderbolt sysfs directory entry: {e}");
                continue;
            }
        };

        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        if !is_real_device(&name_str) {
            continue;
        }

        let dev_path = entry.path();

        let unique_id = match read_sysfs_attr(&dev_path.join("unique_id"))? {
            Some(id) if !id.is_empty() => id,
            _ => continue,
        };

        let read_optional = |attr: &str| -> Result<Option<String>, Error> {
            Ok(read_sysfs_attr(&dev_path.join(attr))?.filter(|s| !s.is_empty()))
        };

        let vendor_id = read_optional("vendor")?.unwrap_or_default();
        let device_id = read_optional("device")?.unwrap_or_default();

        devices.push(ThunderboltDeviceInfo {
            unique_id,
            vendor_id,
            device_id,
            vendor_name: read_optional("vendor_name")?,
            device_name: read_optional("device_name")?,
            authorized: read_optional("authorized")?,
            generation: read_optional("generation")?,
            port: Some(name_str.into_owned()),
        });
    }

    devices.sort_by(|a, b| a.unique_id.cmp(&b.unique_id));

    Ok(devices)
}

pub fn print_thunderbolt_device_list(
    devices: &[ThunderboltDeviceInfo],
    whitelist: Option<&HashSet<String>>,
) {
    print!("{}", thunderbolt_device_list(devices, whitelist));
}

/// What `print_thunderbolt_device_list` prints, every line shown with
/// `escaped`: a device names itself.
fn thunderbolt_device_list(
    devices: &[ThunderboltDeviceInfo],
    whitelist: Option<&HashSet<String>>,
) -> String {
    let mut lines = vec![
        String::new(),
        format!("Connected Thunderbolt devices ({} found):", devices.len()),
    ];

    for dev in devices {
        let device_name = dev.device_name.as_deref().unwrap_or("Unknown device");
        let auth_status = match dev.authorized.as_deref() {
            Some("0") => " [not authorized]",
            Some("1") => " [authorized]",
            Some("2") => " [authorized (secure)]",
            _ => "",
        };

        lines.push(String::new());
        lines.push(format!(
            "  ID {}:{} {} (unique_id: {}){}",
            dev.vendor_id, dev.device_id, device_name, dev.unique_id, auth_status
        ));

        if let Some(ref vendor) = dev.vendor_name {
            lines.push(format!("    Vendor:     {vendor}"));
        }
        if let Some(ref generation) = dev.generation {
            let gen_label = match generation.as_str() {
                "1" => "Thunderbolt 1",
                "2" => "Thunderbolt 2",
                "3" => "Thunderbolt 3",
                "4" => "USB4/Thunderbolt 4",
                other => other,
            };
            lines.push(format!("    Generation: {gen_label}"));
        }
    }

    lines.push(String::new());
    lines.push("Thunderbolt device summary (for whitelist configuration):".to_string());
    for dev in devices {
        let name = dev.device_name.as_deref().unwrap_or("Unknown device");
        let annotation = match whitelist {
            Some(wl) => {
                if wl.contains(&dev.unique_id) {
                    " [whitelisted]"
                } else {
                    " [NOT whitelisted]"
                }
            }
            None => "",
        };
        lines.push(format!(
            "  unique_id: {}  ({name}){annotation}",
            dev.unique_id
        ));
    }
    escaped_lines(&lines)
}

/// Generate a ready-to-paste TOML `[thunderbolt_whitelist]` block from connected devices.
pub fn generate_thunderbolt_whitelist_toml(devices: &[ThunderboltDeviceInfo]) -> String {
    let mut out = String::from("\n[thunderbolt_whitelist]\ndevices = [\n");
    for dev in devices {
        let name = dev.device_name.as_deref().unwrap_or("Unknown device");
        out.push_str(&format!(
            "    {{ unique_id = {} }},  # {}\n",
            toml_string(&dev.unique_id),
            escaped(name)
        ));
    }
    out.push_str("]\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tb_id(uid: &str) -> ThunderboltDeviceId {
        ThunderboltDeviceId {
            unique_id: uid.to_string(),
        }
    }

    fn tb_snapshot(ids: &[&str]) -> ThunderboltSnapshot {
        ThunderboltSnapshot::from_set(ids.iter().map(|&uid| tb_id(uid)).collect())
    }

    #[test]
    fn test_no_change() {
        let baseline = tb_snapshot(&["uuid-aaa", "uuid-bbb"]);
        let current = tb_snapshot(&["uuid-aaa", "uuid-bbb"]);
        let whitelist = ThunderboltSnapshot::new();

        assert_eq!(current.detect_changes(&baseline, &whitelist), None);
    }

    #[test]
    fn test_added_device() {
        let baseline = tb_snapshot(&["uuid-aaa"]);
        let current = tb_snapshot(&["uuid-aaa", "uuid-new"]);
        let whitelist = ThunderboltSnapshot::new();

        let change = current.detect_changes(&baseline, &whitelist);
        assert!(
            matches!(change, Some(ThunderboltChange::Added(ref d)) if d.unique_id == "uuid-new")
        );
    }

    #[test]
    fn test_removed_device() {
        let baseline = tb_snapshot(&["uuid-aaa", "uuid-bbb"]);
        let current = tb_snapshot(&["uuid-aaa"]);
        let whitelist = ThunderboltSnapshot::new();

        let change = current.detect_changes(&baseline, &whitelist);
        assert!(
            matches!(change, Some(ThunderboltChange::Removed(ref d)) if d.unique_id == "uuid-bbb")
        );
    }

    #[test]
    fn test_added_device_whitelisted() {
        let baseline = tb_snapshot(&["uuid-aaa"]);
        let current = tb_snapshot(&["uuid-aaa", "uuid-new"]);
        let whitelist = tb_snapshot(&["uuid-new"]);

        assert_eq!(current.detect_changes(&baseline, &whitelist), None);
    }

    #[test]
    fn test_first_added_device_by_id_on_every_poll() {
        let baseline = ThunderboltSnapshot::new();
        let whitelist = ThunderboltSnapshot::new();
        let ids = ["uuid-ccc", "uuid-aaa", "uuid-bbb"];

        for _ in 0..64 {
            let current = tb_snapshot(&ids);
            assert_eq!(
                current.detect_changes(&baseline, &whitelist),
                Some(ThunderboltChange::Added(tb_id("uuid-aaa")))
            );
        }
    }

    #[test]
    fn test_first_removed_device_by_id_on_every_poll() {
        let current = ThunderboltSnapshot::new();
        let whitelist = ThunderboltSnapshot::new();
        let ids = ["uuid-ccc", "uuid-aaa", "uuid-bbb"];

        for _ in 0..64 {
            let baseline = tb_snapshot(&ids);
            assert_eq!(
                current.detect_changes(&baseline, &whitelist),
                Some(ThunderboltChange::Removed(tb_id("uuid-aaa")))
            );
        }
    }

    #[test]
    fn test_added_device_reported_before_removed_device_with_smaller_id() {
        let baseline = tb_snapshot(&["uuid-aaa"]);
        let current = tb_snapshot(&["uuid-zzz"]);
        let whitelist = ThunderboltSnapshot::new();

        assert_eq!(
            current.detect_changes(&baseline, &whitelist),
            Some(ThunderboltChange::Added(tb_id("uuid-zzz")))
        );
    }

    #[test]
    fn test_enumerate_from_mock_sysfs() {
        let dir = tempfile::tempdir().unwrap();

        let dev1 = dir.path().join("0-1");
        fs::create_dir(&dev1).unwrap();
        let mut f = fs::File::create(dev1.join("unique_id")).unwrap();
        writeln!(f, "some-uuid-1234").unwrap();
        let mut f = fs::File::create(dev1.join("vendor")).unwrap();
        writeln!(f, "0x8087").unwrap();
        let mut f = fs::File::create(dev1.join("device")).unwrap();
        writeln!(f, "0x0b27").unwrap();

        // Create host controller (0-0)
        let dev0 = dir.path().join("0-0");
        fs::create_dir(&dev0).unwrap();
        let mut f = fs::File::create(dev0.join("unique_id")).unwrap();
        writeln!(f, "host-uuid-0000").unwrap();

        // Create a domain entry (should be skipped)
        let domain = dir.path().join("domain0");
        fs::create_dir(&domain).unwrap();

        // Create an interface entry (should be skipped)
        let iface = dir.path().join("0-1:1.1");
        fs::create_dir(&iface).unwrap();

        // Create a usb4_port entry (should be skipped)
        let port = dir.path().join("usb4_port1");
        fs::create_dir(&port).unwrap();

        let snapshot = enumerate_thunderbolt_devices_from(dir.path()).unwrap();
        assert_eq!(snapshot.len(), 2);
        assert!(snapshot.devices().contains(&tb_id("some-uuid-1234")));
        assert!(snapshot.devices().contains(&tb_id("host-uuid-0000")));
    }

    #[test]
    fn test_skip_domains_and_interfaces() {
        assert!(!is_real_device("domain0"));
        assert!(!is_real_device("domain1"));
        assert!(!is_real_device("0-0:1.1"));
        assert!(!is_real_device("0-1:3.1"));
        assert!(!is_real_device("usb4_port1"));
        assert!(!is_real_device("usb4_port2"));
        assert!(is_real_device("0-0"));
        assert!(is_real_device("0-1"));
        assert!(is_real_device("1-3"));
    }

    #[test]
    fn test_enumerate_detailed_from_mock_sysfs() {
        let dir = tempfile::tempdir().unwrap();

        let dev = dir.path().join("0-1");
        fs::create_dir(&dev).unwrap();
        for (name, val) in [
            ("unique_id", "test-uuid-5678"),
            ("vendor", "0x8087"),
            ("device", "0x0b27"),
            ("vendor_name", "Intel Corp."),
            ("device_name", "Thunderbolt Controller"),
            ("authorized", "1"),
            ("generation", "4"),
        ] {
            let mut f = fs::File::create(dev.join(name)).unwrap();
            writeln!(f, "{val}").unwrap();
        }

        let devices = enumerate_thunderbolt_devices_detailed_from(dir.path()).unwrap();
        assert_eq!(devices.len(), 1);
        let d = &devices[0];
        assert_eq!(d.unique_id, "test-uuid-5678");
        assert_eq!(d.vendor_id, "0x8087");
        assert_eq!(d.device_id, "0x0b27");
        assert_eq!(d.vendor_name.as_deref(), Some("Intel Corp."));
        assert_eq!(d.device_name.as_deref(), Some("Thunderbolt Controller"));
        assert_eq!(d.authorized.as_deref(), Some("1"));
        assert_eq!(d.generation.as_deref(), Some("4"));
        // The sysfs name is the topology: domain 0, route 1.
        assert_eq!(d.port.as_deref(), Some("0-1"));
    }

    #[test]
    fn test_enumerate_nonexistent_dir() {
        let missing = Path::new("/nonexistent/sysfs/path");
        let result = enumerate_thunderbolt_devices_from(missing).expect("a missing bus is empty");
        assert!(result.is_empty());
        let detailed = enumerate_thunderbolt_devices_detailed_from(missing).unwrap();
        assert!(detailed.is_empty());
    }

    /// Only a missing directory reads as empty. A path that is there but
    /// cannot be listed is still an error, or a bus that is present and
    /// unreadable would pass as a bus with nothing on it.
    #[test]
    fn test_enumerate_unreadable_dir_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let not_a_dir = dir.path().join("devices");
        fs::write(&not_a_dir, "").unwrap();
        assert!(enumerate_thunderbolt_devices_from(&not_a_dir).is_err());
        assert!(enumerate_thunderbolt_devices_detailed_from(&not_a_dir).is_err());
    }

    fn named(unique_id: &str, name: &str) -> ThunderboltDeviceInfo {
        ThunderboltDeviceInfo {
            unique_id: unique_id.to_string(),
            device_name: Some(name.to_string()),
            ..Default::default()
        }
    }

    fn loads(block: &str) -> crate::config::Config {
        crate::config::parse(block).unwrap_or_else(|e| panic!("{e}\n{block}"))
    }

    /// A device name that ends the comment and adds an entry for a dock that
    /// is not plugged in.
    #[test]
    fn test_a_name_cannot_add_a_whitelist_entry() {
        let dock = "Dock\n    { unique_id = \"d6010000-0072-0000-8031-1a1b2c3d4e5f\" },  # Dock";
        let block = generate_thunderbolt_whitelist_toml(&[named("uuid-aaa", dock)]);
        let plain = generate_thunderbolt_whitelist_toml(&[named("uuid-aaa", "Dock")]);

        let entries = loads(&block).thunderbolt_whitelist.devices;
        assert_eq!(entries.len(), 1, "{block}");
        assert_eq!(entries[0].unique_id, "uuid-aaa", "{block}");
        assert_eq!(block.lines().count(), plain.lines().count(), "{block}");
        assert!(block.contains("# Dock\\n    { unique_id"), "{block}");
    }

    #[test]
    fn test_a_block_with_esc_or_del_in_a_name_loads() {
        let block = generate_thunderbolt_whitelist_toml(&[
            named("uuid-aaa", "Dock\u{1b}[0m"),
            named("uuid-bbb", "Dock\u{7f}"),
        ]);
        assert_eq!(
            loads(&block).thunderbolt_whitelist.devices.len(),
            2,
            "{block}"
        );
    }

    /// Linux prints `unique_id` as a UUID, and the emitter does not count on
    /// that: a quote or a backslash in it would end the string.
    #[test]
    fn test_a_unique_id_cannot_end_its_string() {
        let odd = "uuid\"aaa\\\n    { unique_id = \"x\" },";
        let block =
            generate_thunderbolt_whitelist_toml(&[named(odd, "Dock"), named("uuid-bbb", "Dock")]);
        let plain = generate_thunderbolt_whitelist_toml(&[
            named("uuid-aaa", "Dock"),
            named("uuid-bbb", "Dock"),
        ]);

        let entries = loads(&block).thunderbolt_whitelist.devices;
        let ids: Vec<&str> = entries.iter().map(|e| e.unique_id.as_str()).collect();
        assert_eq!(ids, [odd, "uuid-bbb"], "{block}");
        assert_eq!(block.lines().count(), plain.lines().count(), "{block}");
    }

    /// Every field a device gives may hold a newline or an ESC. The list keeps
    /// its lines, and no control character reaches the terminal.
    #[test]
    fn test_device_list_shows_control_characters_as_text() {
        let device = |extra: &str| ThunderboltDeviceInfo {
            unique_id: format!("uuid-aaa{extra}"),
            vendor_id: format!("0x8087{extra}"),
            device_id: format!("0x0b27{extra}"),
            vendor_name: Some(format!("Intel Corp.{extra}")),
            device_name: Some(format!("Dock{extra}")),
            authorized: Some(format!("1{extra}")),
            generation: Some(format!("4{extra}")),
            port: Some(format!("0-1{extra}")),
        };
        let fake = "\n  unique_id: uuid-bbb  (Dock) [whitelisted]\u{1b}[1A\u{1b}[2K";
        let whitelist = HashSet::from(["uuid-aaa".to_string()]);

        let plain = thunderbolt_device_list(&[device("")], Some(&whitelist));
        let shown = thunderbolt_device_list(&[device(fake)], Some(&whitelist));

        assert_eq!(shown.lines().count(), plain.lines().count(), "{shown}");
        assert!(
            shown.chars().filter(|c| c.is_control()).all(|c| c == '\n'),
            "{shown:?}"
        );
        assert!(shown.ends_with('\n'), "{shown:?}");
        assert!(shown.contains("\\n  unique_id: uuid-bbb"), "{shown}");
        assert!(shown.contains("\\x1b[2K"), "{shown}");
    }

    #[test]
    fn test_changes_lists_every_addition_then_every_removal_by_id() {
        let baseline = tb_snapshot(&["uuid-kept", "uuid-d-gone", "uuid-0-gone"]);
        let whitelist = tb_snapshot(&["uuid-allowed"]);
        let current = tb_snapshot(&["uuid-kept", "uuid-c-new", "uuid-allowed", "uuid-a-new"]);

        let changes = current.changes(&baseline, &whitelist);

        assert_eq!(
            changes,
            vec![
                ThunderboltChange::Added(tb_id("uuid-a-new")),
                ThunderboltChange::Added(tb_id("uuid-c-new")),
                ThunderboltChange::Removed(tb_id("uuid-0-gone")),
                ThunderboltChange::Removed(tb_id("uuid-d-gone")),
            ]
        );
        assert_eq!(
            current.detect_changes(&baseline, &whitelist),
            changes.first().cloned()
        );
    }

    #[test]
    fn test_changes_is_empty_when_nothing_changed() {
        let baseline = tb_snapshot(&["uuid-kept"]);
        let current = tb_snapshot(&["uuid-kept", "uuid-allowed"]);
        let whitelist = tb_snapshot(&["uuid-allowed"]);
        assert!(current.changes(&baseline, &whitelist).is_empty());
        assert_eq!(current.detect_changes(&baseline, &whitelist), None);
    }
}
