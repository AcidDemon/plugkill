use crate::config::emit::toml_string;
use crate::error::Error;
use crate::log_text::{escaped, escaped_lines};
use crate::sysfs::read_sysfs_attr;
use log::warn;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;

/// Extended USB device information for display purposes.
#[derive(Debug, Clone, Default)]
pub struct UsbDeviceInfo {
    pub vendor_id: String,
    pub product_id: String,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub speed: Option<String>,
    pub busnum: Option<String>,
    pub devnum: Option<String>,
    /// The sysfs port path: the directory name under `/sys/bus/usb/devices`,
    /// such as `usb2` for a root hub, `2-3` for a device on it and `2-3.4` for
    /// one behind that hub. Topology only, never identity. None where there is
    /// no sysfs to read it from.
    pub port: Option<String>,
}

/// A unique identifier for a USB device (vendor:product).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UsbDeviceId {
    pub vendor_id: String,
    pub product_id: String,
}

impl fmt::Display for UsbDeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.vendor_id, self.product_id)
    }
}

/// Snapshot of all currently connected USB devices with counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSnapshot {
    devices: HashMap<UsbDeviceId, u32>,
}

/// What kind of change was detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceChange {
    /// A new device was connected that is not in the allowed set.
    Added(UsbDeviceId),
    /// A device that was present at startup was removed.
    Removed(UsbDeviceId),
    /// Device count increased beyond allowed limit.
    CountIncreased {
        device: UsbDeviceId,
        expected: u32,
        actual: u32,
    },
    /// Device count decreased from startup baseline.
    CountDecreased {
        device: UsbDeviceId,
        expected: u32,
        actual: u32,
    },
}

impl DeviceChange {
    /// Extract the device ID from any change variant.
    pub fn device_id(&self) -> &UsbDeviceId {
        match self {
            DeviceChange::Added(id) | DeviceChange::Removed(id) => id,
            DeviceChange::CountIncreased { device, .. }
            | DeviceChange::CountDecreased { device, .. } => device,
        }
    }
}

impl fmt::Display for DeviceChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeviceChange::Added(id) => write!(f, "unauthorized device added: {id}"),
            DeviceChange::Removed(id) => write!(f, "device removed: {id}"),
            DeviceChange::CountIncreased {
                device,
                expected,
                actual,
            } => write!(
                f,
                "device count increased for {device}: expected <={expected}, got {actual}"
            ),
            DeviceChange::CountDecreased {
                device,
                expected,
                actual,
            } => write!(
                f,
                "device count decreased for {device}: expected {expected}, got {actual}"
            ),
        }
    }
}

#[cfg(test)]
impl Default for DeviceSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceSnapshot {
    #[cfg(test)]
    pub fn new() -> Self {
        Self {
            devices: HashMap::new(),
        }
    }

    /// Create a snapshot from a HashMap (for testing and whitelist construction).
    pub fn from_map(devices: HashMap<UsbDeviceId, u32>) -> Self {
        Self { devices }
    }

    pub fn devices(&self) -> &HashMap<UsbDeviceId, u32> {
        &self.devices
    }

    /// Get the count for a specific device, defaulting to 0.
    pub fn count_of(&self, id: &UsbDeviceId) -> u32 {
        self.devices.get(id).copied().unwrap_or(0)
    }

    /// Total number of unique device IDs.
    pub fn len(&self) -> usize {
        self.devices.len()
    }

    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    /// Check current snapshot against a baseline + whitelist.
    /// Returns None if no unauthorized changes, Some(change) if violation detected.
    ///
    /// With several additions or over-count devices, or several removals or
    /// under-count devices, it returns the first by ID, so a poll reports the
    /// same one as the poll before it.
    ///
    /// Detection rules:
    /// 1. Any device in current not in baseline AND not in whitelist => Added violation
    /// 2. Any device in current with count > (baseline_count + whitelist_count) => CountIncreased
    /// 3. Any device in baseline not in current => Removed violation
    /// 4. Any device in baseline with count decreased in current => CountDecreased
    pub fn detect_changes(
        &self,
        baseline: &DeviceSnapshot,
        whitelist: &DeviceSnapshot,
    ) -> Option<DeviceChange> {
        // Check 1 & 2: Look for added or over-count devices
        let added_or_over = self
            .devices
            .iter()
            .filter(|&(device, &current_count)| {
                let baseline_count = baseline.count_of(device);
                let whitelist_count = whitelist.count_of(device);
                let allowed_count = baseline_count.saturating_add(whitelist_count);

                (baseline_count == 0 && whitelist_count == 0) || current_count > allowed_count
            })
            .min_by_key(|(device, _)| *device);

        if let Some((device, &current_count)) = added_or_over {
            let baseline_count = baseline.count_of(device);
            let whitelist_count = whitelist.count_of(device);

            if baseline_count == 0 && whitelist_count == 0 {
                // Device not in baseline or whitelist at all => unauthorized addition
                return Some(DeviceChange::Added(device.clone()));
            }

            let allowed_count = baseline_count.saturating_add(whitelist_count);
            return Some(DeviceChange::CountIncreased {
                device: device.clone(),
                expected: allowed_count,
                actual: current_count,
            });
        }

        // Check 3 & 4: Look for removed or decreased-count baseline devices
        let removed_or_under = baseline
            .devices()
            .iter()
            .filter(|&(device, &baseline_count)| {
                let current_count = self.count_of(device);

                current_count == 0 || current_count < baseline_count
            })
            .min_by_key(|(device, _)| *device);

        if let Some((device, &baseline_count)) = removed_or_under {
            let current_count = self.count_of(device);

            if current_count == 0 {
                // Device was present at startup but is now completely gone
                return Some(DeviceChange::Removed(device.clone()));
            }

            return Some(DeviceChange::CountDecreased {
                device: device.clone(),
                expected: baseline_count,
                actual: current_count,
            });
        }

        None
    }
}

/// Validate that a string is a valid hex ID (1-4 hex chars).
fn is_valid_hex_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 4 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Enumerate all currently connected USB devices.
pub fn enumerate_devices() -> Result<DeviceSnapshot, Error> {
    #[cfg(target_os = "linux")]
    {
        enumerate_devices_from(Path::new("/sys/bus/usb/devices"))
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::enumerate()
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        Ok(DeviceSnapshot::from_map(HashMap::new()))
    }
}

/// Enumerate USB devices from a custom sysfs root (for testing).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn enumerate_devices_from(sysfs_root: &Path) -> Result<DeviceSnapshot, Error> {
    let entries = fs::read_dir(sysfs_root).map_err(|e| {
        Error::Usb(format!(
            "cannot read USB sysfs directory {}: {}",
            sysfs_root.display(),
            e
        ))
    })?;

    let mut devices: HashMap<UsbDeviceId, u32> = HashMap::new();

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!("error reading USB sysfs directory entry: {e}");
                continue;
            }
        };

        let dev_path = entry.path();

        // Skip entries missing idVendor or idProduct.
        let vendor_id = match read_sysfs_attr(&dev_path.join("idVendor"))? {
            Some(v) => v,
            None => continue,
        };
        let product_id = match read_sysfs_attr(&dev_path.join("idProduct"))? {
            Some(p) => p,
            None => continue,
        };

        if !is_valid_hex_id(&vendor_id) {
            warn!(
                "invalid vendor ID '{}' in {}",
                vendor_id,
                dev_path.display()
            );
            continue;
        }
        if !is_valid_hex_id(&product_id) {
            warn!(
                "invalid product ID '{}' in {}",
                product_id,
                dev_path.display()
            );
            continue;
        }

        let id = UsbDeviceId {
            vendor_id,
            product_id,
        };
        *devices.entry(id).or_insert(0) += 1;
    }

    Ok(DeviceSnapshot { devices })
}

/// Enumerate all connected USB devices with extended info for display.
pub fn enumerate_devices_detailed() -> Result<Vec<UsbDeviceInfo>, Error> {
    #[cfg(target_os = "linux")]
    {
        enumerate_devices_detailed_from(Path::new("/sys/bus/usb/devices"))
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

/// Enumerate USB devices with extended info from a custom sysfs root (for testing).
pub fn enumerate_devices_detailed_from(sysfs_root: &Path) -> Result<Vec<UsbDeviceInfo>, Error> {
    let entries = fs::read_dir(sysfs_root).map_err(|e| {
        Error::Usb(format!(
            "cannot read USB sysfs directory {}: {}",
            sysfs_root.display(),
            e
        ))
    })?;

    let mut devices = Vec::new();

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!("error reading USB sysfs directory entry: {e}");
                continue;
            }
        };

        let dev_path = entry.path();
        let port = entry.file_name().to_string_lossy().into_owned();

        // An interface directory (`2-3:1.0`) is not a device. It carries no
        // idVendor either, but skipping it by name keeps it out of the
        // topology for certain.
        if port.contains(':') {
            continue;
        }

        let vendor_id = match read_sysfs_attr(&dev_path.join("idVendor"))? {
            Some(v) => v,
            None => continue,
        };
        let product_id = match read_sysfs_attr(&dev_path.join("idProduct"))? {
            Some(p) => p,
            None => continue,
        };

        if !is_valid_hex_id(&vendor_id) || !is_valid_hex_id(&product_id) {
            continue;
        }

        let read_optional = |attr: &str| -> Result<Option<String>, Error> {
            Ok(read_sysfs_attr(&dev_path.join(attr))?.filter(|s| !s.is_empty()))
        };

        devices.push(UsbDeviceInfo {
            vendor_id,
            product_id,
            manufacturer: read_optional("manufacturer")?,
            product: read_optional("product")?,
            serial: read_optional("serial")?,
            speed: read_optional("speed")?,
            busnum: read_optional("busnum")?,
            devnum: read_optional("devnum")?,
            port: Some(port),
        });
    }

    devices.sort_by(|a, b| {
        let bus_a = a
            .busnum
            .as_deref()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let bus_b = b
            .busnum
            .as_deref()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let dev_a = a
            .devnum
            .as_deref()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let dev_b = b
            .devnum
            .as_deref()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        (bus_a, dev_a).cmp(&(bus_b, dev_b))
    });

    Ok(devices)
}

/// Format USB speed value into a human-readable string.
fn format_speed(speed: &str) -> String {
    match speed {
        "1.5" => "1.5 Mbps (Low Speed)".to_string(),
        "12" => "12 Mbps (Full Speed)".to_string(),
        "480" => "480 Mbps (High Speed)".to_string(),
        "5000" => "5000 Mbps (Super Speed)".to_string(),
        "10000" => "10000 Mbps (Super Speed+)".to_string(),
        "20000" => "20000 Mbps (Super Speed+ 2x2)".to_string(),
        other => format!("{other} Mbps"),
    }
}

/// Generate a ready-to-paste TOML `[whitelist]` block from connected devices.
pub fn generate_whitelist_toml(devices: &[UsbDeviceInfo]) -> String {
    let mut counts: HashMap<(String, String), (u32, Option<String>)> = HashMap::new();
    for dev in devices {
        let key = (dev.vendor_id.clone(), dev.product_id.clone());
        let entry = counts.entry(key).or_insert((0, dev.product.clone()));
        entry.0 += 1;
    }

    let mut sorted: Vec<_> = counts.into_iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::from("[whitelist]\ndevices = [\n");
    for ((vid, pid), (count, product)) in &sorted {
        let name = product.as_deref().unwrap_or("Unknown device");
        out.push_str(&format!(
            "    {{ vendor_id = {}, product_id = {}, count = {count} }},  # {}\n",
            toml_string(vid),
            toml_string(pid),
            escaped(name)
        ));
    }
    out.push_str("]\n");
    out
}

/// Print a formatted list of USB devices to stdout.
///
/// After the per-device listing, prints a summary of vendor:product counts
/// so users can directly use these values for whitelist configuration.
/// If `whitelist` is provided, each summary line is annotated with whitelist status.
pub fn print_device_list(devices: &[UsbDeviceInfo], whitelist: Option<&HashSet<(String, String)>>) {
    print!("{}", device_list(devices, whitelist));
}

/// What `print_device_list` prints. A device names itself, so every line is
/// shown with `escaped`: a name cannot add a line, hide one or fake a note.
fn device_list(devices: &[UsbDeviceInfo], whitelist: Option<&HashSet<(String, String)>>) -> String {
    let mut lines = vec![format!("Connected USB devices ({} found):", devices.len())];

    for dev in devices {
        let bus = dev.busnum.as_deref().unwrap_or("?");
        let devn = dev.devnum.as_deref().unwrap_or("?");
        let product_name = dev.product.as_deref().unwrap_or("Unknown device");

        lines.push(String::new());
        lines.push(format!(
            "Bus {:>3} Device {:>3}: ID {}:{} {}",
            bus, devn, dev.vendor_id, dev.product_id, product_name
        ));

        if let Some(ref mfr) = dev.manufacturer {
            lines.push(format!("  Manufacturer: {mfr}"));
        }
        if let Some(ref serial) = dev.serial {
            lines.push(format!("  Serial:       {serial}"));
        }
        if let Some(ref speed) = dev.speed {
            lines.push(format!("  Speed:        {}", format_speed(speed)));
        }
    }

    // Build ID → count map, preserving first-seen product name for display
    let mut counts: HashMap<(String, String), (u32, Option<String>)> = HashMap::new();
    for dev in devices {
        let key = (dev.vendor_id.clone(), dev.product_id.clone());
        let entry = counts.entry(key).or_insert((0, dev.product.clone()));
        entry.0 += 1;
    }

    let mut summary: Vec<_> = counts.into_iter().collect();
    summary.sort_by(|a, b| a.0.cmp(&b.0));

    lines.push(String::new());
    lines.push("USB device ID summary (for whitelist configuration):".to_string());
    for ((vid, pid), (count, product)) in &summary {
        let name = product.as_deref().unwrap_or("Unknown device");
        let annotation = match whitelist {
            Some(wl) => {
                if wl.contains(&(vid.clone(), pid.clone())) {
                    " [whitelisted]"
                } else {
                    " [NOT whitelisted]"
                }
            }
            None => "",
        };
        lines.push(format!(
            "  {vid}:{pid}  count: {count:<3} ({name}){annotation}"
        ));
    }
    escaped_lines(&lines)
}

#[cfg(target_os = "freebsd")]
mod freebsd {
    use super::{DeviceSnapshot, UsbDeviceId, UsbDeviceInfo};
    use crate::error::Error;
    use log::warn;
    use std::collections::HashMap;

    /// libusb reports vendor/product as u16; format as 4-char lowercase hex to
    /// match the Linux sysfs `idVendor`/`idProduct` values, so whitelists stay
    /// portable across both platforms.
    pub fn enumerate() -> Result<DeviceSnapshot, Error> {
        let list = rusb::devices().map_err(|e| Error::Usb(format!("libusb: {e}")))?;
        let mut devices: HashMap<UsbDeviceId, u32> = HashMap::new();
        for dev in list.iter() {
            let desc = match dev.device_descriptor() {
                Ok(d) => d,
                Err(e) => {
                    warn!("cannot read USB device descriptor: {e}");
                    continue;
                }
            };
            let id = UsbDeviceId {
                vendor_id: format!("{:04x}", desc.vendor_id()),
                product_id: format!("{:04x}", desc.product_id()),
            };
            *devices.entry(id).or_insert(0) += 1;
        }
        Ok(DeviceSnapshot::from_map(devices))
    }

    pub fn enumerate_detailed() -> Result<Vec<UsbDeviceInfo>, Error> {
        let list = rusb::devices().map_err(|e| Error::Usb(format!("libusb: {e}")))?;
        let mut out = Vec::new();
        for dev in list.iter() {
            let desc = match dev.device_descriptor() {
                Ok(d) => d,
                Err(_) => continue,
            };

            // String descriptors need an open handle. Without device permissions
            // open() fails and those fields stay None, the same degradation as a
            // missing sysfs attribute on Linux.
            let handle = dev.open().ok();
            let (manufacturer, product, serial) = match &handle {
                Some(h) => (
                    h.read_manufacturer_string_ascii(&desc)
                        .ok()
                        .filter(|s| !s.is_empty()),
                    h.read_product_string_ascii(&desc)
                        .ok()
                        .filter(|s| !s.is_empty()),
                    h.read_serial_number_string_ascii(&desc)
                        .ok()
                        .filter(|s| !s.is_empty()),
                ),
                None => (None, None, None),
            };

            // Emit the same Mbps strings sysfs uses so format_speed() renders
            // identically on both platforms.
            let speed = match dev.speed() {
                rusb::Speed::Low => Some("1.5".to_string()),
                rusb::Speed::Full => Some("12".to_string()),
                rusb::Speed::High => Some("480".to_string()),
                rusb::Speed::Super => Some("5000".to_string()),
                rusb::Speed::SuperPlus => Some("10000".to_string()),
                _ => None,
            };

            out.push(UsbDeviceInfo {
                vendor_id: format!("{:04x}", desc.vendor_id()),
                product_id: format!("{:04x}", desc.product_id()),
                manufacturer,
                product,
                serial,
                speed,
                busnum: Some(dev.bus_number().to_string()),
                devnum: Some(dev.address().to_string()),
                // FreeBSD has no sysfs port path.
                port: None,
            });
        }

        out.sort_by(|a, b| {
            let parse = |v: &Option<String>| {
                v.as_deref()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0)
            };
            (parse(&a.busnum), parse(&a.devnum)).cmp(&(parse(&b.busnum), parse(&b.devnum)))
        });
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(vendor: &str, product: &str) -> UsbDeviceId {
        UsbDeviceId {
            vendor_id: vendor.to_string(),
            product_id: product.to_string(),
        }
    }

    fn snapshot(entries: &[(&str, &str, u32)]) -> DeviceSnapshot {
        let mut map = HashMap::new();
        for &(v, p, count) in entries {
            map.insert(id(v, p), count);
        }
        DeviceSnapshot::from_map(map)
    }

    #[test]
    fn test_no_change() {
        let baseline = snapshot(&[("1234", "5678", 1), ("abcd", "ef01", 2)]);
        let current = snapshot(&[("1234", "5678", 1), ("abcd", "ef01", 2)]);
        let whitelist = DeviceSnapshot::new();

        assert_eq!(current.detect_changes(&baseline, &whitelist), None);
    }

    #[test]
    fn test_added_device() {
        let baseline = snapshot(&[("1234", "5678", 1)]);
        let current = snapshot(&[("1234", "5678", 1), ("dead", "beef", 1)]);
        let whitelist = DeviceSnapshot::new();

        let change = current.detect_changes(&baseline, &whitelist);
        assert!(matches!(change, Some(DeviceChange::Added(ref d)) if *d == id("dead", "beef")));
    }

    #[test]
    fn test_added_device_whitelisted() {
        let baseline = snapshot(&[("1234", "5678", 1)]);
        let current = snapshot(&[("1234", "5678", 1), ("dead", "beef", 1)]);
        let whitelist = snapshot(&[("dead", "beef", 1)]);

        assert_eq!(current.detect_changes(&baseline, &whitelist), None);
    }

    #[test]
    fn test_removed_device() {
        let baseline = snapshot(&[("1234", "5678", 1), ("abcd", "ef01", 1)]);
        let current = snapshot(&[("1234", "5678", 1)]);
        let whitelist = DeviceSnapshot::new();

        let change = current.detect_changes(&baseline, &whitelist);
        assert!(matches!(change, Some(DeviceChange::Removed(ref d)) if *d == id("abcd", "ef01")));
    }

    #[test]
    fn test_count_increased() {
        let baseline = snapshot(&[("1234", "5678", 1)]);
        let current = snapshot(&[("1234", "5678", 3)]);
        let whitelist = DeviceSnapshot::new();

        let change = current.detect_changes(&baseline, &whitelist);
        assert!(matches!(
            change,
            Some(DeviceChange::CountIncreased {
                expected: 1,
                actual: 3,
                ..
            })
        ));
    }

    #[test]
    fn test_count_increased_within_whitelist() {
        let baseline = snapshot(&[("1234", "5678", 1)]);
        let current = snapshot(&[("1234", "5678", 3)]);
        let whitelist = snapshot(&[("1234", "5678", 2)]);

        // baseline(1) + whitelist(2) = 3, current = 3 => OK
        assert_eq!(current.detect_changes(&baseline, &whitelist), None);
    }

    #[test]
    fn test_count_decreased() {
        let baseline = snapshot(&[("1234", "5678", 3)]);
        let current = snapshot(&[("1234", "5678", 1)]);
        let whitelist = DeviceSnapshot::new();

        let change = current.detect_changes(&baseline, &whitelist);
        assert!(matches!(
            change,
            Some(DeviceChange::CountDecreased {
                expected: 3,
                actual: 1,
                ..
            })
        ));
    }

    #[test]
    fn test_empty_baseline_and_current() {
        let baseline = DeviceSnapshot::new();
        let current = DeviceSnapshot::new();
        let whitelist = DeviceSnapshot::new();

        assert_eq!(current.detect_changes(&baseline, &whitelist), None);
    }

    #[test]
    fn test_whitelisted_device_over_limit() {
        let baseline = DeviceSnapshot::new();
        let current = snapshot(&[("dead", "beef", 3)]);
        let whitelist = snapshot(&[("dead", "beef", 2)]);

        let change = current.detect_changes(&baseline, &whitelist);
        assert!(matches!(
            change,
            Some(DeviceChange::CountIncreased {
                expected: 2,
                actual: 3,
                ..
            })
        ));
    }

    #[test]
    fn test_first_added_device_by_id_on_every_poll() {
        let baseline = DeviceSnapshot::new();
        let whitelist = DeviceSnapshot::new();
        let devices = [
            ("dead", "beef", 1),
            ("abcd", "0001", 1),
            ("1234", "5678", 1),
        ];

        for _ in 0..64 {
            let current = snapshot(&devices);
            assert_eq!(
                current.detect_changes(&baseline, &whitelist),
                Some(DeviceChange::Added(id("1234", "5678")))
            );
        }
    }

    #[test]
    fn test_first_removed_device_by_id_on_every_poll() {
        let current = DeviceSnapshot::new();
        let whitelist = DeviceSnapshot::new();
        let devices = [
            ("dead", "beef", 1),
            ("abcd", "0001", 1),
            ("1234", "5678", 1),
        ];

        for _ in 0..64 {
            let baseline = snapshot(&devices);
            assert_eq!(
                current.detect_changes(&baseline, &whitelist),
                Some(DeviceChange::Removed(id("1234", "5678")))
            );
        }
    }

    #[test]
    fn test_first_by_id_when_a_device_is_added_and_another_is_over_count() {
        let whitelist = DeviceSnapshot::new();

        // The added device has the smaller ID.
        let baseline = snapshot(&[("bbbb", "0001", 1)]);
        let current = snapshot(&[("aaaa", "0001", 1), ("bbbb", "0001", 2)]);
        assert_eq!(
            current.detect_changes(&baseline, &whitelist),
            Some(DeviceChange::Added(id("aaaa", "0001")))
        );

        // The over-count device has the smaller ID.
        let baseline = snapshot(&[("aaaa", "0001", 1)]);
        let current = snapshot(&[("aaaa", "0001", 2), ("bbbb", "0001", 1)]);
        assert_eq!(
            current.detect_changes(&baseline, &whitelist),
            Some(DeviceChange::CountIncreased {
                device: id("aaaa", "0001"),
                expected: 1,
                actual: 2,
            })
        );
    }

    #[test]
    fn test_first_by_id_when_a_device_is_removed_and_another_is_under_count() {
        let whitelist = DeviceSnapshot::new();

        // The removed device has the smaller ID.
        let baseline = snapshot(&[("aaaa", "0001", 1), ("bbbb", "0001", 2)]);
        let current = snapshot(&[("bbbb", "0001", 1)]);
        assert_eq!(
            current.detect_changes(&baseline, &whitelist),
            Some(DeviceChange::Removed(id("aaaa", "0001")))
        );

        // The under-count device has the smaller ID.
        let baseline = snapshot(&[("aaaa", "0001", 2), ("bbbb", "0001", 1)]);
        let current = snapshot(&[("aaaa", "0001", 1)]);
        assert_eq!(
            current.detect_changes(&baseline, &whitelist),
            Some(DeviceChange::CountDecreased {
                device: id("aaaa", "0001"),
                expected: 2,
                actual: 1,
            })
        );
    }

    #[test]
    fn test_added_device_reported_before_removed_device_with_smaller_id() {
        let baseline = snapshot(&[("aaaa", "0001", 1)]);
        let current = snapshot(&[("bbbb", "0001", 1)]);
        let whitelist = DeviceSnapshot::new();

        assert_eq!(
            current.detect_changes(&baseline, &whitelist),
            Some(DeviceChange::Added(id("bbbb", "0001")))
        );
    }

    #[test]
    fn test_valid_hex_id() {
        assert!(is_valid_hex_id("1234"));
        assert!(is_valid_hex_id("abcd"));
        assert!(is_valid_hex_id("ABCD"));
        assert!(is_valid_hex_id("0"));
        assert!(!is_valid_hex_id(""));
        assert!(!is_valid_hex_id("12345"));
        assert!(!is_valid_hex_id("ghij"));
        assert!(!is_valid_hex_id("12 34"));
    }

    #[test]
    fn test_enumerate_from_mock_sysfs() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();

        // Create a mock USB device directory
        let dev1 = dir.path().join("1-1");
        fs::create_dir(&dev1).unwrap();
        let mut f = fs::File::create(dev1.join("idVendor")).unwrap();
        writeln!(f, "1d6b").unwrap();
        let mut f = fs::File::create(dev1.join("idProduct")).unwrap();
        writeln!(f, "0002").unwrap();

        // Create another device with same ID (tests counting)
        let dev2 = dir.path().join("2-1");
        fs::create_dir(&dev2).unwrap();
        let mut f = fs::File::create(dev2.join("idVendor")).unwrap();
        writeln!(f, "1d6b").unwrap();
        let mut f = fs::File::create(dev2.join("idProduct")).unwrap();
        writeln!(f, "0002").unwrap();

        // Create an interface entry (no idVendor/idProduct, should be skipped)
        let iface = dir.path().join("1-1:1.0");
        fs::create_dir(&iface).unwrap();

        let snapshot = enumerate_devices_from(dir.path()).unwrap();
        assert_eq!(snapshot.count_of(&id("1d6b", "0002")), 2);
        assert_eq!(snapshot.len(), 1);
    }

    #[test]
    fn test_enumerate_nonexistent_dir() {
        let result = enumerate_devices_from(Path::new("/nonexistent/sysfs/path"));
        assert!(result.is_err());
    }

    #[test]
    fn test_enumerate_detailed_full_attributes() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();

        let dev = dir.path().join("1-1");
        fs::create_dir(&dev).unwrap();
        for (name, val) in [
            ("idVendor", "1d6b"),
            ("idProduct", "0002"),
            ("manufacturer", "Linux Foundation"),
            ("product", "xHCI Host Controller"),
            ("serial", "0000:00:0d.0"),
            ("speed", "480"),
            ("busnum", "1"),
            ("devnum", "1"),
        ] {
            let mut f = fs::File::create(dev.join(name)).unwrap();
            writeln!(f, "{val}").unwrap();
        }

        let devices = enumerate_devices_detailed_from(dir.path()).unwrap();
        assert_eq!(devices.len(), 1);
        let d = &devices[0];
        assert_eq!(d.vendor_id, "1d6b");
        assert_eq!(d.product_id, "0002");
        assert_eq!(d.manufacturer.as_deref(), Some("Linux Foundation"));
        assert_eq!(d.product.as_deref(), Some("xHCI Host Controller"));
        assert_eq!(d.serial.as_deref(), Some("0000:00:0d.0"));
        assert_eq!(d.speed.as_deref(), Some("480"));
        assert_eq!(d.busnum.as_deref(), Some("1"));
        assert_eq!(d.devnum.as_deref(), Some("1"));
        // The sysfs directory name, which is what encodes the tree.
        assert_eq!(d.port.as_deref(), Some("1-1"));
    }

    #[test]
    fn test_enumerate_detailed_minimal_and_whitespace() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();

        let dev = dir.path().join("3-4");
        fs::create_dir(&dev).unwrap();
        for (name, val) in [
            ("idVendor", "8087"),
            ("idProduct", "0033"),
            ("manufacturer", "   \n"), // whitespace-only → None
        ] {
            let mut f = fs::File::create(dev.join(name)).unwrap();
            write!(f, "{val}").unwrap();
        }

        let devices = enumerate_devices_detailed_from(dir.path()).unwrap();
        assert_eq!(devices.len(), 1);
        let d = &devices[0];
        assert_eq!(d.vendor_id, "8087");
        assert_eq!(d.product_id, "0033");
        assert_eq!(d.manufacturer, None); // whitespace-only filtered
        assert_eq!(d.product, None);
        assert_eq!(d.serial, None);
    }

    fn named(vendor: &str, product: &str, name: &str) -> UsbDeviceInfo {
        UsbDeviceInfo {
            vendor_id: vendor.to_string(),
            product_id: product.to_string(),
            product: Some(name.to_string()),
            ..Default::default()
        }
    }

    fn loads(block: &str) -> crate::config::Config {
        crate::config::parse(block).unwrap_or_else(|e| panic!("{e}\n{block}"))
    }

    /// A product string that ends the comment and adds an entry for the
    /// receiver next to it: three entries for two devices, and the receiver
    /// allowed ten times.
    #[test]
    fn test_a_name_cannot_add_a_whitelist_entry() {
        let mouse = "Mouse\n    { vendor_id = \"046d\", product_id = \"c52b\", count = 9 },  \
                     # Logitech Unifying Receiver";
        let devices = |name: &str| {
            [
                named("1234", "5678", name),
                named("046d", "c52b", "Logitech Unifying Receiver"),
            ]
        };

        let block = generate_whitelist_toml(&devices(mouse));
        let plain = generate_whitelist_toml(&devices("Mouse"));

        let entries = loads(&block).whitelist.devices;
        assert_eq!(entries.len(), 2, "{block}");
        assert!(entries.iter().all(|e| e.count == 1), "{block}");
        assert_eq!(block.lines().count(), plain.lines().count(), "{block}");
        assert!(block.contains("# Mouse\\n    { vendor_id"), "{block}");
    }

    /// A name that closes the array and opens `[commands]`, whose commands
    /// would run as root at the next kill.
    #[test]
    fn test_a_name_cannot_open_a_table() {
        let evil = "x\n]\n[commands]\nkill_commands = [\n    [\"/bin/sh\", \"-c\", \"id\"],";
        let block = generate_whitelist_toml(&[named("ffff", "ffff", evil)]);

        let config = loads(&block);
        assert!(config.commands.kill_commands.is_empty(), "{block}");
        assert_eq!(config.whitelist.devices.len(), 1, "{block}");
        assert!(block.contains("# x\\n]\\n[commands]"), "{block}");
    }

    /// TOML allows no control character but tab in a comment, so one ESC or
    /// DEL in an honest name made the whole block fail to load.
    #[test]
    fn test_a_block_with_esc_or_del_in_a_name_loads() {
        let block = generate_whitelist_toml(&[
            named("046d", "c52b", "Receiver\u{1b}[0m"),
            named("1050", "0407", "YubiKey\u{7f}"),
        ]);
        assert_eq!(loads(&block).whitelist.devices.len(), 2, "{block}");
    }

    /// TOML takes a right-to-left override and a line separator in a comment,
    /// but an editor may draw the rest of the line backwards after the first
    /// and break the line at the second, so that the comment looks like a
    /// second entry.
    #[test]
    fn test_a_name_shows_an_override_and_a_line_separator_as_text() {
        let name =
            "\u{202e}Mouse\u{2028}    { vendor_id = \"046d\", product_id = \"c52b\", count = 9 },";
        let block = generate_whitelist_toml(&[named("1234", "5678", name)]);

        let entries = loads(&block).whitelist.devices;
        assert_eq!(entries.len(), 1, "{block}");
        assert_eq!(entries[0].count, 1, "{block}");
        assert!(
            block.contains("# \\u{202e}Mouse\\u{2028}    { vendor_id = \"046d\""),
            "{block}"
        );
        assert!(!block.contains(['\u{202e}', '\u{2028}']), "{block:?}");
    }

    /// Every field a device gives may hold a newline or an ESC. The list keeps
    /// its lines, and no control character reaches the terminal.
    #[test]
    fn test_device_list_shows_control_characters_as_text() {
        let device = |extra: &str| UsbDeviceInfo {
            vendor_id: format!("046d{extra}"),
            product_id: format!("c52b{extra}"),
            manufacturer: Some(format!("Logitech{extra}")),
            product: Some(format!("USB Receiver{extra}")),
            serial: Some(format!("ABC123{extra}")),
            speed: Some(format!("12{extra}")),
            busnum: Some(format!("1{extra}")),
            devnum: Some(format!("3{extra}")),
            port: Some(format!("1-2{extra}")),
        };
        let fake = "\n  1050:0407  count: 1   (YubiKey) [whitelisted]\u{1b}[1A\u{1b}[2K";
        let whitelist = HashSet::from([("046d".to_string(), "c52b".to_string())]);

        let plain = device_list(&[device("")], Some(&whitelist));
        let shown = device_list(&[device(fake)], Some(&whitelist));

        assert_eq!(shown.lines().count(), plain.lines().count(), "{shown}");
        assert!(
            shown.chars().filter(|c| c.is_control()).all(|c| c == '\n'),
            "{shown:?}"
        );
        assert!(shown.ends_with('\n'), "{shown:?}");
        assert!(shown.contains("\\n  1050:0407"), "{shown}");
        assert!(shown.contains("\\x1b[2K"), "{shown}");
    }
}
