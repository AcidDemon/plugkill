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
pub struct SdCardDeviceId {
    pub serial: String,
}

impl fmt::Display for SdCardDeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.serial)
    }
}

/// Extended SD/MMC card information for display purposes.
#[derive(Debug, Clone, Default)]
pub struct SdCardDeviceInfo {
    pub serial: String,
    pub name: Option<String>,
    pub card_type: Option<String>,
    pub cid: Option<String>,
    pub manfid: Option<String>,
    pub oemid: Option<String>,
    pub date: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdCardSnapshot {
    devices: HashSet<SdCardDeviceId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdCardChange {
    Added(SdCardDeviceId),
    Removed(SdCardDeviceId),
}

impl SdCardChange {
    pub fn device_id(&self) -> &SdCardDeviceId {
        match self {
            SdCardChange::Added(id) | SdCardChange::Removed(id) => id,
        }
    }
}

impl fmt::Display for SdCardChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SdCardChange::Added(id) => write!(f, "unauthorized device added: {id}"),
            SdCardChange::Removed(id) => write!(f, "device removed: {id}"),
        }
    }
}

#[cfg(test)]
impl Default for SdCardSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl SdCardSnapshot {
    #[cfg(test)]
    pub fn new() -> Self {
        Self {
            devices: HashSet::new(),
        }
    }

    pub fn from_set(devices: HashSet<SdCardDeviceId>) -> Self {
        Self { devices }
    }

    pub fn devices(&self) -> &HashSet<SdCardDeviceId> {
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
    /// It is the first entry of `changes`, so each poll reports the same one as
    /// the poll before it while the same devices are connected.
    pub fn detect_changes(
        &self,
        baseline: &SdCardSnapshot,
        whitelist: &SdCardSnapshot,
    ) -> Option<SdCardChange> {
        self.changes(baseline, whitelist).into_iter().next()
    }

    /// Every unauthorized change against a baseline + whitelist, or an empty
    /// list when there is none.
    ///
    /// Every addition comes first, then every removal, each group by ID. By ID
    /// means the order of `Ord` on `SdCardDeviceId`: the serial compared as a
    /// string. The first entry is the same from poll to poll while the same
    /// devices are connected.
    pub fn changes(
        &self,
        baseline: &SdCardSnapshot,
        whitelist: &SdCardSnapshot,
    ) -> Vec<SdCardChange> {
        let mut added: Vec<&SdCardDeviceId> = self
            .devices
            .iter()
            .filter(|device| {
                !baseline.devices.contains(*device) && !whitelist.devices.contains(*device)
            })
            .collect();
        added.sort();

        let mut removed: Vec<&SdCardDeviceId> = baseline
            .devices
            .iter()
            .filter(|device| !self.devices.contains(*device))
            .collect();
        removed.sort();

        added
            .into_iter()
            .map(|device| SdCardChange::Added(device.clone()))
            .chain(
                removed
                    .into_iter()
                    .map(|device| SdCardChange::Removed(device.clone())),
            )
            .collect()
    }
}

/// Returns true if this sysfs entry name represents an MMC card device.
/// MMC card entries look like "mmc0:0001" (host:address).
#[cfg(any(target_os = "linux", test))]
fn is_mmc_card(name: &str) -> bool {
    name.starts_with("mmc") && name.contains(':')
}

pub fn enumerate_sdcard_devices() -> Result<SdCardSnapshot, Error> {
    #[cfg(target_os = "linux")]
    {
        enumerate_sdcard_devices_from(Path::new("/sys/bus/mmc/devices"))
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::enumerate()
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        Ok(SdCardSnapshot::from_set(HashSet::new()))
    }
}

/// Pull a card serial from an mmcsd newbus pnpinfo string (space-separated
/// `key=value` tokens). Returns None when no serial field is present.
#[cfg(any(target_os = "freebsd", test))]
fn parse_mmcsd_pnpinfo(pnpinfo: &str) -> Option<String> {
    pnpinfo
        .split_whitespace()
        .find_map(|tok| {
            let (k, v) = tok.split_once('=')?;
            matches!(k, "sn" | "serial" | "SN").then(|| v.trim_matches('"').to_string())
        })
        .filter(|s| !s.is_empty())
}

/// Enumerate SD/MMC cards from a custom sysfs root (for testing).
///
/// A missing directory is a bus with no cards: no MMC controller, or its
/// driver is not loaded yet. Any other read error is an error.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn enumerate_sdcard_devices_from(sysfs_root: &Path) -> Result<SdCardSnapshot, Error> {
    let entries = match fs::read_dir(sysfs_root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(SdCardSnapshot {
                devices: HashSet::new(),
            });
        }
        Err(e) => {
            return Err(Error::SdCard(format!(
                "cannot read MMC sysfs directory {}: {}",
                sysfs_root.display(),
                e
            )));
        }
    };

    let mut devices: HashSet<SdCardDeviceId> = HashSet::new();

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!("error reading MMC sysfs directory entry: {e}");
                continue;
            }
        };

        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        if !is_mmc_card(&name_str) {
            continue;
        }

        let dev_path = entry.path();

        // Must have a type attribute to be a real card
        if read_sysfs_attr(&dev_path.join("type"))?.is_none() {
            continue;
        }

        let serial = match read_sysfs_attr(&dev_path.join("serial"))? {
            Some(s) if !s.is_empty() => s,
            _ => continue,
        };

        devices.insert(SdCardDeviceId { serial });
    }

    Ok(SdCardSnapshot { devices })
}

pub fn enumerate_sdcard_devices_detailed() -> Result<Vec<SdCardDeviceInfo>, Error> {
    #[cfg(target_os = "linux")]
    {
        enumerate_sdcard_devices_detailed_from(Path::new("/sys/bus/mmc/devices"))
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

// FreeBSD has no /sys/bus/mmc. Cards are enumerated from /dev/mmcsdN nodes and
// keyed by the CID serial number pulled from dev.mmcsd.N.%pnpinfo.
//
// The exact pnpinfo field name is unverified without an SD card on a
// FreeBSD box. If parse_mmcsd_pnpinfo returns None the card falls back to a
// device-node key and warns once, so whitelist-by-serial stays stable only once
// the real field is confirmed. Fix the token match in parse_mmcsd_pnpinfo then.
#[cfg(target_os = "freebsd")]
mod freebsd {
    use super::{SdCardDeviceId, SdCardDeviceInfo, SdCardSnapshot, parse_mmcsd_pnpinfo};
    use crate::error::Error;
    use crate::platform_freebsd::sysctl_string;
    use log::warn;
    use std::collections::HashSet;
    use std::sync::Once;

    /// Whole-card device units under /dev (mmcsdN, excluding slices mmcsdNsM).
    fn mmcsd_units() -> Vec<u32> {
        let mut units = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/dev") {
            for entry in rd.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if let Some(rest) = name.strip_prefix("mmcsd")
                    && !rest.is_empty()
                    && rest.chars().all(|c| c.is_ascii_digit())
                    && let Ok(n) = rest.parse::<u32>()
                {
                    units.push(n);
                }
            }
        }
        units.sort_unstable();
        units.dedup();
        units
    }

    fn card_serial(n: u32) -> Option<String> {
        let pnp = sysctl_string(&format!("dev.mmcsd.{n}.%pnpinfo"))?;
        parse_mmcsd_pnpinfo(&pnp)
    }

    fn warn_fallback() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            warn!(
                "could not read an SD card serial from dev.mmcsd.*.%pnpinfo; \
                 falling back to device-node identity (whitelist-by-serial unstable)"
            );
        });
    }

    fn serial_for(n: u32) -> String {
        card_serial(n).unwrap_or_else(|| {
            warn_fallback();
            format!("mmcsd{n}")
        })
    }

    pub fn enumerate() -> Result<SdCardSnapshot, Error> {
        let mut devices = HashSet::new();
        for n in mmcsd_units() {
            devices.insert(SdCardDeviceId {
                serial: serial_for(n),
            });
        }
        Ok(SdCardSnapshot::from_set(devices))
    }

    pub fn enumerate_detailed() -> Result<Vec<SdCardDeviceInfo>, Error> {
        let mut out = Vec::new();
        for n in mmcsd_units() {
            out.push(SdCardDeviceInfo {
                serial: serial_for(n),
                name: Some(format!("mmcsd{n}")),
                card_type: sysctl_string(&format!("dev.mmcsd.{n}.%desc")),
                cid: None,
                manfid: None,
                oemid: None,
                date: None,
            });
        }
        out.sort_by(|a, b| a.serial.cmp(&b.serial));
        Ok(out)
    }
}

/// Enumerate SD/MMC cards with extended info from a custom sysfs root (for testing).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn enumerate_sdcard_devices_detailed_from(
    sysfs_root: &Path,
) -> Result<Vec<SdCardDeviceInfo>, Error> {
    let entries = match fs::read_dir(sysfs_root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(Error::SdCard(format!(
                "cannot read MMC sysfs directory {}: {}",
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
                warn!("error reading MMC sysfs directory entry: {e}");
                continue;
            }
        };

        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        if !is_mmc_card(&name_str) {
            continue;
        }

        let dev_path = entry.path();

        let card_type = read_sysfs_attr(&dev_path.join("type"))?;
        if card_type.is_none() {
            continue;
        }

        let serial = match read_sysfs_attr(&dev_path.join("serial"))? {
            Some(s) if !s.is_empty() => s,
            _ => continue,
        };

        let read_optional = |attr: &str| -> Result<Option<String>, Error> {
            Ok(read_sysfs_attr(&dev_path.join(attr))?.filter(|s| !s.is_empty()))
        };

        devices.push(SdCardDeviceInfo {
            serial,
            name: read_optional("name")?,
            card_type,
            cid: read_optional("cid")?,
            manfid: read_optional("manfid")?,
            oemid: read_optional("oemid")?,
            date: read_optional("date")?,
        });
    }

    devices.sort_by(|a, b| a.serial.cmp(&b.serial));

    Ok(devices)
}

pub fn print_sdcard_device_list(devices: &[SdCardDeviceInfo], whitelist: Option<&HashSet<String>>) {
    print!("{}", sdcard_device_list(devices, whitelist));
}

/// What `print_sdcard_device_list` prints, every line shown with `escaped`: a
/// card names itself.
fn sdcard_device_list(devices: &[SdCardDeviceInfo], whitelist: Option<&HashSet<String>>) -> String {
    let mut lines = vec![
        String::new(),
        format!("Connected SD/MMC cards ({} found):", devices.len()),
    ];

    for dev in devices {
        let card_name = dev.name.as_deref().unwrap_or("Unknown card");
        let card_type = dev.card_type.as_deref().unwrap_or("?");

        lines.push(String::new());
        lines.push(format!(
            "  {card_name} ({card_type}) serial: {}",
            dev.serial
        ));

        if let Some(ref cid) = dev.cid {
            lines.push(format!("    CID:    {cid}"));
        }
        if let Some(ref manfid) = dev.manfid {
            lines.push(format!("    Manfid: {manfid}"));
        }
        if let Some(ref oemid) = dev.oemid {
            lines.push(format!("    OEM ID: {oemid}"));
        }
        if let Some(ref date) = dev.date {
            lines.push(format!("    Date:   {date}"));
        }
    }

    lines.push(String::new());
    lines.push("SD/MMC card summary (for whitelist configuration):".to_string());
    for dev in devices {
        let name = dev.name.as_deref().unwrap_or("Unknown card");
        let card_type = dev.card_type.as_deref().unwrap_or("?");
        let annotation = match whitelist {
            Some(wl) => {
                if wl.contains(&dev.serial) {
                    " [whitelisted]"
                } else {
                    " [NOT whitelisted]"
                }
            }
            None => "",
        };
        lines.push(format!(
            "  serial: {}  ({name}, {card_type}){annotation}",
            dev.serial
        ));
    }
    escaped_lines(&lines)
}

/// Generate a ready-to-paste TOML `[sdcard_whitelist]` block from connected cards.
pub fn generate_sdcard_whitelist_toml(devices: &[SdCardDeviceInfo]) -> String {
    let mut out = String::from("\n[sdcard_whitelist]\ndevices = [\n");
    for dev in devices {
        let name = dev.name.as_deref().unwrap_or("Unknown card");
        let card_type = dev.card_type.as_deref().unwrap_or("?");
        out.push_str(&format!(
            "    {{ serial = {} }},  # {} ({})\n",
            toml_string(&dev.serial),
            escaped(name),
            escaped(card_type)
        ));
    }
    out.push_str("]\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn sd_id(serial: &str) -> SdCardDeviceId {
        SdCardDeviceId {
            serial: serial.to_string(),
        }
    }

    fn sd_snapshot(serials: &[&str]) -> SdCardSnapshot {
        SdCardSnapshot::from_set(serials.iter().map(|&s| sd_id(s)).collect())
    }

    #[test]
    fn test_no_change() {
        let baseline = sd_snapshot(&["0x12345678", "0xabcdef01"]);
        let current = sd_snapshot(&["0x12345678", "0xabcdef01"]);
        let whitelist = SdCardSnapshot::new();

        assert_eq!(current.detect_changes(&baseline, &whitelist), None);
    }

    #[test]
    fn test_added_device() {
        let baseline = sd_snapshot(&["0x12345678"]);
        let current = sd_snapshot(&["0x12345678", "0xdeadbeef"]);
        let whitelist = SdCardSnapshot::new();

        let change = current.detect_changes(&baseline, &whitelist);
        assert!(matches!(change, Some(SdCardChange::Added(ref d)) if d.serial == "0xdeadbeef"));
    }

    #[test]
    fn test_removed_device() {
        let baseline = sd_snapshot(&["0x12345678", "0xabcdef01"]);
        let current = sd_snapshot(&["0x12345678"]);
        let whitelist = SdCardSnapshot::new();

        let change = current.detect_changes(&baseline, &whitelist);
        assert!(matches!(change, Some(SdCardChange::Removed(ref d)) if d.serial == "0xabcdef01"));
    }

    #[test]
    fn test_added_device_whitelisted() {
        let baseline = sd_snapshot(&["0x12345678"]);
        let current = sd_snapshot(&["0x12345678", "0xdeadbeef"]);
        let whitelist = sd_snapshot(&["0xdeadbeef"]);

        assert_eq!(current.detect_changes(&baseline, &whitelist), None);
    }

    #[test]
    fn test_first_added_device_by_id_on_every_poll() {
        let baseline = SdCardSnapshot::new();
        let whitelist = SdCardSnapshot::new();
        let serials = ["0xcccccccc", "0x11111111", "0x88888888"];

        for _ in 0..64 {
            let current = sd_snapshot(&serials);
            assert_eq!(
                current.detect_changes(&baseline, &whitelist),
                Some(SdCardChange::Added(sd_id("0x11111111")))
            );
        }
    }

    #[test]
    fn test_first_removed_device_by_id_on_every_poll() {
        let current = SdCardSnapshot::new();
        let whitelist = SdCardSnapshot::new();
        let serials = ["0xcccccccc", "0x11111111", "0x88888888"];

        for _ in 0..64 {
            let baseline = sd_snapshot(&serials);
            assert_eq!(
                current.detect_changes(&baseline, &whitelist),
                Some(SdCardChange::Removed(sd_id("0x11111111")))
            );
        }
    }

    #[test]
    fn test_added_device_reported_before_removed_device_with_smaller_id() {
        let baseline = sd_snapshot(&["0x11111111"]);
        let current = sd_snapshot(&["0xffffffff"]);
        let whitelist = SdCardSnapshot::new();

        assert_eq!(
            current.detect_changes(&baseline, &whitelist),
            Some(SdCardChange::Added(sd_id("0xffffffff")))
        );
    }

    #[test]
    fn test_enumerate_from_mock_sysfs() {
        let dir = tempfile::tempdir().unwrap();

        let dev1 = dir.path().join("mmc0:0001");
        fs::create_dir(&dev1).unwrap();
        let mut f = fs::File::create(dev1.join("type")).unwrap();
        writeln!(f, "SD").unwrap();
        let mut f = fs::File::create(dev1.join("serial")).unwrap();
        writeln!(f, "0x12345678").unwrap();

        let dev2 = dir.path().join("mmc1:0001");
        fs::create_dir(&dev2).unwrap();
        let mut f = fs::File::create(dev2.join("type")).unwrap();
        writeln!(f, "MMC").unwrap();
        let mut f = fs::File::create(dev2.join("serial")).unwrap();
        writeln!(f, "0xabcdef01").unwrap();

        // Create an entry without type attr (should be skipped)
        let notype = dir.path().join("mmc2:0001");
        fs::create_dir(&notype).unwrap();
        let mut f = fs::File::create(notype.join("serial")).unwrap();
        writeln!(f, "0x99999999").unwrap();

        // Create non-mmc entry (should be skipped)
        let other = dir.path().join("something-else");
        fs::create_dir(&other).unwrap();

        let snapshot = enumerate_sdcard_devices_from(dir.path()).unwrap();
        assert_eq!(snapshot.len(), 2);
        assert!(snapshot.devices().contains(&sd_id("0x12345678")));
        assert!(snapshot.devices().contains(&sd_id("0xabcdef01")));
    }

    #[test]
    fn test_skip_non_card_entries() {
        assert!(is_mmc_card("mmc0:0001"));
        assert!(is_mmc_card("mmc1:0001"));
        assert!(!is_mmc_card("something-else"));
        assert!(!is_mmc_card("mmc0"));
        assert!(!is_mmc_card("usb1-1"));
    }

    #[test]
    fn test_enumerate_detailed_from_mock_sysfs() {
        let dir = tempfile::tempdir().unwrap();

        let dev = dir.path().join("mmc0:0001");
        fs::create_dir(&dev).unwrap();
        for (name, val) in [
            ("type", "SD"),
            ("serial", "0x12345678"),
            ("name", "SD32G"),
            ("cid", "03534453333247800123456700015600"),
            ("manfid", "0x000003"),
            ("oemid", "0x5344"),
            ("date", "01/2024"),
        ] {
            let mut f = fs::File::create(dev.join(name)).unwrap();
            writeln!(f, "{val}").unwrap();
        }

        let devices = enumerate_sdcard_devices_detailed_from(dir.path()).unwrap();
        assert_eq!(devices.len(), 1);
        let d = &devices[0];
        assert_eq!(d.serial, "0x12345678");
        assert_eq!(d.name.as_deref(), Some("SD32G"));
        assert_eq!(d.card_type.as_deref(), Some("SD"));
        assert_eq!(d.manfid.as_deref(), Some("0x000003"));
        assert_eq!(d.date.as_deref(), Some("01/2024"));
    }

    #[test]
    fn test_enumerate_nonexistent_dir() {
        let missing = Path::new("/nonexistent/sysfs/path");
        let result = enumerate_sdcard_devices_from(missing).expect("a missing bus is empty");
        assert!(result.is_empty());
        let detailed = enumerate_sdcard_devices_detailed_from(missing).unwrap();
        assert!(detailed.is_empty());
    }

    /// A bus directory that disappears reads as a bus with no cards and not
    /// as an enumeration failure: a violation against a baseline that had a
    /// card, nothing against an empty one.
    #[test]
    fn test_a_bus_directory_that_disappears_reads_as_no_cards() {
        let dir = tempfile::tempdir().unwrap();
        let bus = dir.path().join("devices");
        let card = bus.join("mmc0:0001");
        fs::create_dir_all(&card).unwrap();
        fs::write(card.join("type"), "SD\n").unwrap();
        fs::write(card.join("serial"), "0x12345678\n").unwrap();
        let with_card = enumerate_sdcard_devices_from(&bus).unwrap();
        assert_eq!(with_card, sd_snapshot(&["0x12345678"]));

        fs::remove_dir_all(&bus).unwrap();
        let current = enumerate_sdcard_devices_from(&bus).expect("a missing bus is not an error");
        let whitelist = SdCardSnapshot::new();

        assert_eq!(
            current.detect_changes(&with_card, &whitelist),
            Some(SdCardChange::Removed(sd_id("0x12345678")))
        );
        assert_eq!(
            current.detect_changes(&SdCardSnapshot::new(), &whitelist),
            None
        );
    }

    /// Only a missing directory reads as empty; one that cannot be listed is
    /// still an error.
    #[test]
    fn test_enumerate_unreadable_dir_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let not_a_dir = dir.path().join("devices");
        fs::write(&not_a_dir, "").unwrap();
        assert!(enumerate_sdcard_devices_from(&not_a_dir).is_err());
        assert!(enumerate_sdcard_devices_detailed_from(&not_a_dir).is_err());
    }

    #[test]
    fn test_parse_mmcsd_pnpinfo() {
        assert_eq!(
            parse_mmcsd_pnpinfo("vendor=0x0000 sn=0x12345678 hwrev=0x8"),
            Some("0x12345678".to_string())
        );
        assert_eq!(
            parse_mmcsd_pnpinfo("serial=\"abc123\" oem=0x5344"),
            Some("abc123".to_string())
        );
        assert_eq!(parse_mmcsd_pnpinfo("vendor=0x0000 hwrev=0x8"), None);
        assert_eq!(parse_mmcsd_pnpinfo(""), None);
    }

    fn card(serial: &str, name: &str, card_type: &str) -> SdCardDeviceInfo {
        SdCardDeviceInfo {
            serial: serial.to_string(),
            name: Some(name.to_string()),
            card_type: Some(card_type.to_string()),
            ..Default::default()
        }
    }

    fn loads(block: &str) -> crate::config::Config {
        crate::config::parse(block).unwrap_or_else(|e| panic!("{e}\n{block}"))
    }

    /// The name and the type of a card each end the comment and add an entry
    /// for a card that is not in the slot.
    #[test]
    fn test_a_name_cannot_add_a_whitelist_entry() {
        let name = "SD32G\n    { serial = \"0xdeadbeef\" },  # SanDisk";
        let card_type = "SD\n    { serial = \"0xcafef00d\" },";
        let block = generate_sdcard_whitelist_toml(&[card("0x12345678", name, card_type)]);
        let plain = generate_sdcard_whitelist_toml(&[card("0x12345678", "SD32G", "SD")]);

        let entries = loads(&block).sdcard_whitelist.devices;
        assert_eq!(entries.len(), 1, "{block}");
        assert_eq!(entries[0].serial, "0x12345678", "{block}");
        assert_eq!(block.lines().count(), plain.lines().count(), "{block}");
        assert!(block.contains("# SD32G\\n    { serial"), "{block}");
        assert!(block.contains("(SD\\n    { serial"), "{block}");
    }

    #[test]
    fn test_a_block_with_esc_or_del_in_a_name_loads() {
        let block = generate_sdcard_whitelist_toml(&[
            card("0x12345678", "SD32G\u{1b}[0m", "SD"),
            card("0xabcdef01", "SD64G", "SD\u{7f}"),
        ]);
        assert_eq!(loads(&block).sdcard_whitelist.devices.len(), 2, "{block}");
    }

    /// FreeBSD takes the serial from the pnpinfo of the card as it stands, so a
    /// quote or a backslash in it would end the string.
    #[test]
    fn test_a_serial_cannot_end_its_string() {
        let odd = "0x1234\"5678\\\n    { serial = \"x\" },";
        let block = generate_sdcard_whitelist_toml(&[
            card(odd, "SD32G", "SD"),
            card("0xabcdef01", "SD64G", "SD"),
        ]);
        let plain = generate_sdcard_whitelist_toml(&[
            card("0x12345678", "SD32G", "SD"),
            card("0xabcdef01", "SD64G", "SD"),
        ]);

        let entries = loads(&block).sdcard_whitelist.devices;
        let serials: Vec<&str> = entries.iter().map(|e| e.serial.as_str()).collect();
        assert_eq!(serials, [odd, "0xabcdef01"], "{block}");
        assert_eq!(block.lines().count(), plain.lines().count(), "{block}");
    }

    /// Every field a card gives may hold a newline or an ESC. The list keeps
    /// its lines, and no control character reaches the terminal.
    #[test]
    fn test_device_list_shows_control_characters_as_text() {
        let device = |extra: &str| SdCardDeviceInfo {
            serial: format!("0x12345678{extra}"),
            name: Some(format!("SD32G{extra}")),
            card_type: Some(format!("SD{extra}")),
            cid: Some(format!("0353445333324780{extra}")),
            manfid: Some(format!("0x000003{extra}")),
            oemid: Some(format!("0x5344{extra}")),
            date: Some(format!("01/2024{extra}")),
        };
        let fake = "\n  serial: 0xdeadbeef  (SD64G, SD) [whitelisted]\u{1b}[1A\u{1b}[2K";
        let whitelist = HashSet::from(["0x12345678".to_string()]);

        let plain = sdcard_device_list(&[device("")], Some(&whitelist));
        let shown = sdcard_device_list(&[device(fake)], Some(&whitelist));

        assert_eq!(shown.lines().count(), plain.lines().count(), "{shown}");
        assert!(
            shown.chars().filter(|c| c.is_control()).all(|c| c == '\n'),
            "{shown:?}"
        );
        assert!(shown.ends_with('\n'), "{shown:?}");
        assert!(shown.contains("\\n  serial: 0xdeadbeef"), "{shown}");
        assert!(shown.contains("\\x1b[2K"), "{shown}");
    }

    #[test]
    fn test_changes_lists_every_addition_then_every_removal_by_id() {
        let baseline = sd_snapshot(&["0xkept", "0xd0ne", "0x0001"]);
        let whitelist = sd_snapshot(&["0xa11owed"]);
        let current = sd_snapshot(&["0xkept", "0xc0de", "0xa11owed", "0xabba"]);

        let changes = current.changes(&baseline, &whitelist);

        assert_eq!(
            changes,
            vec![
                SdCardChange::Added(sd_id("0xabba")),
                SdCardChange::Added(sd_id("0xc0de")),
                SdCardChange::Removed(sd_id("0x0001")),
                SdCardChange::Removed(sd_id("0xd0ne")),
            ]
        );
        assert_eq!(
            current.detect_changes(&baseline, &whitelist),
            changes.first().cloned()
        );
    }

    #[test]
    fn test_changes_is_empty_when_nothing_changed() {
        let baseline = sd_snapshot(&["0xkept"]);
        let current = sd_snapshot(&["0xkept", "0xa11owed"]);
        let whitelist = sd_snapshot(&["0xa11owed"]);
        assert!(current.changes(&baseline, &whitelist).is_empty());
        assert_eq!(current.detect_changes(&baseline, &whitelist), None);
    }
}
