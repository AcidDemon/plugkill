//! Runtime allowances: devices the daemon accepts for this uptime only.
//!
//! An allowance names one device on one bus, the same identity the config
//! whitelist for that bus already matches on, so the daemon can consult it at
//! the point it consults the config and there is no second acceptance path.
//! The daemon saves the table in its state file, so a crash keeps it, and
//! removes that file at a deliberate stop, which starts with an empty table.
//! Spec A1, A2, A5.
//!
//! Nothing here reads the clock. Matching and sweeping take `now` from the
//! caller, which keeps expiry testable without sleeping.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use crate::clock::BootInstant;
use crate::edid::EdidId;
use crate::persist::MAX_ALLOWANCES;
use crate::sdcard::SdCardDeviceId;
use crate::thunderbolt::ThunderboltDeviceId;
use crate::usb::UsbDeviceId;

/// The identity of one allowed device, per bus, exactly as that bus matches.
/// Power, network and lid are absent on purpose: they are events with nothing
/// to identify. Spec A2, A3.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DeviceRef {
    Usb(UsbDeviceId),
    Thunderbolt(ThunderboltDeviceId),
    SdCard(SdCardDeviceId),
    /// PCI selector, `0000:01:00.0` on Linux and `pci0:1:0:0` on FreeBSD.
    Pci(String),
    /// The monitor, never the connector it is plugged into. Spec A2a.
    Display(EdidId),
}

impl DeviceRef {
    /// Bus prefix, matching the keys in `ipc::BUSES` without `_watching`.
    pub fn bus(&self) -> &'static str {
        match self {
            Self::Usb(_) => "usb",
            Self::Thunderbolt(_) => "thunderbolt",
            Self::SdCard(_) => "sdcard",
            Self::Pci(_) => "pci",
            Self::Display(_) => "display",
        }
    }

    /// The selector form, `<bus>:<identity>`. Round trips through `parse`.
    pub fn selector(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for DeviceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usb(id) => write!(f, "usb:{id}"),
            Self::Thunderbolt(id) => write!(f, "thunderbolt:{id}"),
            Self::SdCard(id) => write!(f, "sdcard:{id}"),
            Self::Pci(sel) => write!(f, "pci:{sel}"),
            Self::Display(id) => write!(f, "display:{}", id.selector()),
        }
    }
}

/// A USB id as sysfs reports it: up to four hex digits, lowercase. Selectors
/// typed by a person may be uppercase, so normalise rather than refuse.
fn usb_hex(part: &str, what: &str) -> Result<String, String> {
    if part.is_empty() || part.len() > 4 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("'{part}' is not a USB {what} id"));
    }
    Ok(part.to_ascii_lowercase())
}

impl FromStr for DeviceRef {
    type Err = String;

    /// Parse a selector. The pci and display identities contain colons of their
    /// own, so the bus prefix is split off first and the rest is handed to that
    /// bus. Spec D3.
    fn from_str(s: &str) -> Result<Self, String> {
        let Some((bus, rest)) = s.split_once(':') else {
            return Err(format!("selector '{s}' is not <bus>:<identity>"));
        };
        match bus {
            "usb" => {
                let Some((v, p)) = rest.split_once(':') else {
                    return Err(format!("'{s}' is not usb:<vendor>:<product>"));
                };
                Ok(Self::Usb(UsbDeviceId {
                    vendor_id: usb_hex(v, "vendor")?,
                    product_id: usb_hex(p, "product")?,
                }))
            }
            "thunderbolt" if !rest.is_empty() => Ok(Self::Thunderbolt(ThunderboltDeviceId {
                unique_id: rest.to_string(),
            })),
            "sdcard" if !rest.is_empty() => Ok(Self::SdCard(SdCardDeviceId {
                serial: rest.to_string(),
            })),
            "pci" => {
                let selector = rest.to_ascii_lowercase();
                if crate::pci::is_full_selector(&selector) {
                    Ok(Self::Pci(selector))
                } else {
                    Err(format!(
                        "'{rest}' is not a PCI selector like 0000:01:00.0 or pci0:1:0:0"
                    ))
                }
            }
            "display" => parse_display(rest).map(Self::Display),
            "power" | "network" | "lid" => Err(format!(
                "{bus} violations are events rather than devices, so there is nothing to allow; \
                 use disarm for them"
            )),
            "thunderbolt" | "sdcard" => Err(format!("selector '{s}' has no identity")),
            other => Err(format!("unknown bus '{other}' in selector '{s}'")),
        }
    }
}

/// `SAM:772d:811021873`, or `SAM:772d` when the monitor reports serial 0.
/// The name is not part of identity, so a parsed id carries none. Spec A2a.
fn parse_display(rest: &str) -> Result<EdidId, String> {
    let mut parts = rest.split(':');
    let mfg = parts.next().unwrap_or_default();
    if mfg.len() != 3 || !mfg.chars().all(|c| c.is_ascii_uppercase()) {
        return Err(format!("'{mfg}' is not a three letter manufacturer code"));
    }
    let product = parts
        .next()
        .and_then(|p| u16::from_str_radix(p, 16).ok())
        .ok_or_else(|| format!("'{rest}' has no hex product code"))?;
    let serial = match parts.next() {
        Some(s) => Some(
            s.parse::<u32>()
                .map_err(|_| format!("'{s}' is not a monitor serial"))?,
        ),
        None => None,
    };
    if parts.next().is_some() {
        return Err(format!("'{rest}' has more fields than a display identity"));
    }
    Ok(EdidId {
        mfg: mfg.to_string(),
        product,
        serial,
        name: String::new(),
    })
}

/// How an allowance came to exist. Spec A1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    /// Admitted through a pairing window.
    Paired,
    /// Promoted from the last recorded violation.
    Promoted,
}

impl Grant {
    /// The wire form used in status responses. Spec D2.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Paired => "paired",
            Self::Promoted => "promoted",
        }
    }
}

impl fmt::Display for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One allowed device. No expiry by default: a timer running out on a kill
/// switch would power the machine off with the device still plugged in, and the
/// in memory table already bounds an allowance to one uptime. Spec C1, C2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowance {
    pub id: DeviceRef,
    pub expires_at: Option<BootInstant>,
    pub granted_by: Grant,
    pub granted_at: BootInstant,
    /// Friendly name when the daemon knew one when it granted this.
    pub name: Option<String>,
    /// Set once the approaching-expiry warning has been logged. Spec C2.
    pub warned: bool,
}

impl Allowance {
    /// Refuses a `ttl` whose deadline the clock cannot hold, where `now + ttl`
    /// would panic.
    pub fn new(
        id: DeviceRef,
        granted_by: Grant,
        now: BootInstant,
        ttl: Option<Duration>,
    ) -> Result<Self, String> {
        let expires_at = ttl
            .map(|d| {
                now.checked_add(d)
                    .ok_or_else(|| format!("an expiry of {}s is out of range", d.as_secs()))
            })
            .transpose()?;
        Ok(Self {
            id,
            expires_at,
            granted_by,
            granted_at: now,
            name: None,
            warned: false,
        })
    }

    pub fn with_name(mut self, name: Option<String>) -> Self {
        self.name = name;
        self
    }

    pub fn is_active(&self, now: BootInstant) -> bool {
        self.expires_at.is_none_or(|e| e > now)
    }

    pub fn age(&self, now: BootInstant) -> Duration {
        now.saturating_duration_since(self.granted_at)
    }

    pub fn expires_in(&self, now: BootInstant) -> Option<Duration> {
        self.expires_at.map(|e| e.saturating_duration_since(now))
    }
}

/// `AllowanceTable::add` refused a new device: the table is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableFull;

impl fmt::Display for TableFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the allowance table is full: it holds {MAX_ALLOWANCES}, the most the saved state \
             can carry; revoke one first"
        )
    }
}

impl std::error::Error for TableFull {}

/// The daemon's allowance table.
// ponytail: a Vec, scanned linearly. A table holds a handful of entries; if it
// ever holds thousands, key it by DeviceRef in a HashMap.
#[derive(Debug, Default)]
pub struct AllowanceTable {
    entries: Vec<Allowance>,
}

impl AllowanceTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one, replacing any existing allowance for the same device and
    /// returning what it replaced. A new device is refused once the table
    /// holds `MAX_ALLOWANCES`, the most the state file can save. A device that
    /// is already in the table is always replaced.
    pub fn add(&mut self, allowance: Allowance) -> Result<Option<Allowance>, TableFull> {
        let at = self.entries.iter().position(|a| a.id == allowance.id);
        if at.is_none() && self.is_full() {
            return Err(TableFull);
        }
        let old = at.map(|i| self.entries.remove(i));
        self.entries.push(allowance);
        Ok(old)
    }

    /// Whether `add` refuses a new device.
    pub fn is_full(&self) -> bool {
        self.entries.len() >= MAX_ALLOWANCES
    }

    /// Drop the allowance for one device. Spec C6.
    pub fn remove(&mut self, id: &DeviceRef) -> Option<Allowance> {
        let at = self.entries.iter().position(|a| &a.id == id)?;
        Some(self.entries.remove(at))
    }

    /// Drop every allowance, returning how many went. Spec C6.
    pub fn clear(&mut self) -> usize {
        std::mem::take(&mut self.entries).len()
    }

    /// Drop expired entries and hand them back so the caller can log them.
    pub fn sweep(&mut self, now: BootInstant) -> Vec<Allowance> {
        let (keep, dropped) = std::mem::take(&mut self.entries)
            .into_iter()
            .partition(|a| a.is_active(now));
        self.entries = keep;
        dropped
    }

    /// Every entry, expired ones included.
    pub fn iter(&self) -> impl Iterator<Item = &Allowance> {
        self.entries.iter()
    }

    /// Entries that have not expired at `now`.
    pub fn active(&self, now: BootInstant) -> impl Iterator<Item = &Allowance> {
        self.entries.iter().filter(move |a| a.is_active(now))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entries whose expiry is within `ahead` and that have not been warned
    /// about yet, flagged as warned so each one warns once. Spec C2.
    pub fn due_to_warn(&mut self, now: BootInstant, ahead: Duration) -> Vec<(String, Duration)> {
        let mut due = Vec::new();
        for a in &mut self.entries {
            if let Some(left) = a.expires_in(now)
                && !a.warned
                && left <= ahead
            {
                a.warned = true;
                due.push((a.id.selector(), left));
            }
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> DeviceRef {
        s.parse().expect("selector should parse")
    }

    /// What the daemon builds out of the table before it matches. Matching
    /// lives in the daemon, so the table is only asserted on what it hands out.
    fn active(table: &AllowanceTable, now: BootInstant) -> Vec<DeviceRef> {
        table.active(now).map(|a| a.id.clone()).collect()
    }

    fn edid(mfg: &str, product: u16, serial: Option<u32>) -> EdidId {
        EdidId {
            mfg: mfg.to_string(),
            product,
            serial,
            name: String::new(),
        }
    }

    fn grant(id: DeviceRef, by: Grant, now: BootInstant, ttl: Option<Duration>) -> Allowance {
        Allowance::new(id, by, now, ttl).expect("expiry fits on the clock")
    }

    fn after(t: BootInstant, secs: u64) -> BootInstant {
        t.checked_add(Duration::from_secs(secs)).unwrap()
    }

    /// A machine suspended for two hours with a ten minute allowance: the
    /// monotonic clock did not move, the boot clock did, and the boot clock
    /// is the one the table goes by.
    #[test]
    fn test_an_allowance_expires_on_boot_time_across_a_suspend() {
        let mono_before = std::time::Instant::now();
        let t0 = BootInstant::now();
        let mut table = AllowanceTable::new();
        table
            .add(grant(
                r("usb:1d6b:0002"),
                Grant::Paired,
                t0,
                Some(Duration::from_secs(600)),
            ))
            .unwrap();

        let resumed = after(t0, 7200);
        assert!(mono_before.elapsed() < Duration::from_secs(600));
        assert!(active(&table, resumed).is_empty());
        assert_eq!(table.sweep(resumed).len(), 1);
    }

    #[test]
    fn test_an_expiry_past_the_end_of_the_clock_is_refused() {
        let t0 = BootInstant::now();
        assert!(
            Allowance::new(r("usb:1d6b:0002"), Grant::Paired, t0, Some(Duration::MAX)).is_err()
        );
    }

    #[test]
    fn test_selectors_round_trip_on_every_bus() {
        for s in [
            "usb:1d6b:0002",
            "thunderbolt:0040-0c08-c4c1-a7f3-0000-0000-0000-0000",
            "sdcard:0x0000ba5e",
            "pci:0000:01:00.0",
            "display:SAM:772d:811021873",
            "display:TMA:2064",
        ] {
            assert_eq!(r(s).selector(), s, "round trip of {s}");
        }
    }

    #[test]
    fn test_pci_selector_keeps_its_own_colons() {
        assert_eq!(r("pci:0000:01:00.0"), DeviceRef::Pci("0000:01:00.0".into()));
        assert_eq!(r("pci:0000:01:00.0").bus(), "pci");
    }

    /// The selectors `enumerate_pci` hands the pairing window: a VMD domain on
    /// Linux and the `pciconf -l` form on FreeBSD.
    #[test]
    fn test_every_enumerated_pci_form_round_trips() {
        for sel in ["10000:e0:1d.0", "pci0:1:0:0", "pci0:255:31:7", "pci1:0:2:1"] {
            let s = format!("pci:{sel}");
            assert_eq!(r(&s), DeviceRef::Pci(sel.into()), "{s}");
            assert_eq!(r(&s).selector(), s, "round trip of {s}");
        }
    }

    /// The lowest and highest field values `pciconf -l` can print, including
    /// an ARI function above 7 at slot 0.
    #[test]
    fn test_freebsd_pci_selector_round_trips_the_enumerated_range() {
        for sel in [
            "pci0:0:0:0",
            "pci0:255:31:7",
            "pci0:0:0:255",
            "pci0:1:0:10",
            "pci65535:255:31:7",
        ] {
            let s = format!("pci:{sel}");
            assert_eq!(r(&s), DeviceRef::Pci(sel.into()), "{s}");
            assert_eq!(r(&s).selector(), s, "round trip of {s}");
        }
    }

    #[test]
    fn test_freebsd_pci_selector_refuses_values_enumeration_never_prints() {
        for sel in [
            "pci00:1:0:0",
            "pci0:01:0:0",
            "pci0:1:00:0",
            "pci0:1:0:00",
            "pci0:256:0:0",
            "pci0:0:32:0",
            "pci0:0:0:256",
            "pci0:1:1:8",
            "pci65536:0:0:0",
        ] {
            let s = format!("pci:{sel}");
            assert!(s.parse::<DeviceRef>().is_err(), "'{s}' should be refused");
        }
    }

    #[test]
    fn test_pci_selector_accepts_a_long_vmd_domain() {
        assert_eq!(
            r("pci:10000:01:00.0"),
            DeviceRef::Pci("10000:01:00.0".into())
        );
    }

    #[test]
    fn test_pci_selector_is_normalised_to_sysfs_case() {
        for (typed, sel) in [
            ("pci:0000:0A:00.0", "0000:0a:00.0"),
            ("pci:FFFF:0a:1F.7", "ffff:0a:1f.7"),
        ] {
            assert_eq!(r(typed), DeviceRef::Pci(sel.into()), "{typed}");
            assert_eq!(r(typed).selector(), format!("pci:{sel}"), "{typed}");
        }
    }

    #[test]
    fn test_linux_pci_function_above_seven_is_refused() {
        for s in ["pci:0000:01:00.8", "pci:0000:01:00.f"] {
            assert!(s.parse::<DeviceRef>().is_err(), "'{s}' should be refused");
        }
    }

    #[test]
    fn test_pci_parser_accepts_exactly_the_selectors_split_ignore_matches_exactly() {
        for sel in [
            "0000:01:00.0",
            "10000:e0:1d.0",
            "ffffffff:ff:1f.7",
            "pci0:0:0:0",
            "pci0:255:31:7",
            "pci0:0:0:255",
            "pci0:1:0:10",
            "pci65535:255:31:7",
            "0000:0a:00.0",
            "ffff:0a:1f.7",
            "123456789:01:00.0",
            "0000:01:00.8",
            "0000:01:00.f",
            "pci00:1:0:0",
            "pci0:256:0:0",
            "pci0:0:32:0",
            "pci0:0:0:256",
            "pci0:1:1:8",
            "pci65536:0:0:0",
            "0000:01:00",
            "pci0:2:0",
        ] {
            let parsed = format!("pci:{sel}").parse::<DeviceRef>();
            let (_, exact) = crate::pci::split_ignore(&[sel.to_string()]);
            assert_eq!(
                parsed.is_ok(),
                exact.contains(sel),
                "parser and split_ignore disagree on '{sel}'"
            );
            if let Ok(id) = parsed {
                assert_eq!(id, DeviceRef::Pci(sel.to_string()), "{sel}");
            }
        }
    }

    #[test]
    fn test_display_without_serial_parses_and_prints_short() {
        let d = r("display:TMA:2064");
        assert_eq!(d, DeviceRef::Display(edid("TMA", 0x2064, None)));
        assert_eq!(d.selector(), "display:TMA:2064");
    }

    #[test]
    fn test_usb_ids_are_normalised_to_sysfs_case() {
        assert_eq!(r("usb:1D6B:00A2").selector(), "usb:1d6b:00a2");
    }

    /// Spec A3: these are events, not devices.
    #[test]
    fn test_event_buses_are_refused_and_point_at_disarm() {
        for bus in ["power", "network", "lid"] {
            let err = format!("{bus}:anything").parse::<DeviceRef>().unwrap_err();
            assert!(err.contains("events"), "{bus}: {err}");
            assert!(err.contains("disarm"), "{bus}: {err}");
        }
    }

    #[test]
    fn test_malformed_selectors_are_refused() {
        for s in [
            "",
            "usb",
            "usb:1d6b",
            "usb:zzzz:0002",
            "usb:1d6b:00002",
            "thunderbolt:",
            "sdcard:",
            "pci:01:00.0",
            "pci:0000:01:00.x",
            "pci:000:01:00.0",
            "pci:123456789:01:00.0",
            "pci:0000:01:00.00",
            "pci:pci0:1:0",
            "pci:pci0:1:0:0:0",
            "pci:pci0:1:0:a",
            "pci:pci:1:0:0",
            "pci:pci0:1000:0:0",
            "pci:pci0:1:1:10",
            "display:SAMSUNG:772d",
            "display:SAM",
            "display:SAM:772d:811021873:extra",
            "display:SAM:772d:notaserial",
            "keyboard:a",
        ] {
            assert!(s.parse::<DeviceRef>().is_err(), "'{s}' should be refused");
        }
    }

    #[test]
    fn test_sweep_drops_expired_and_reports_them() {
        let t0 = BootInstant::now();
        let mut table = AllowanceTable::new();
        table
            .add(grant(
                r("usb:1d6b:0002"),
                Grant::Paired,
                t0,
                Some(Duration::from_secs(60)),
            ))
            .unwrap();
        table
            .add(grant(r("sdcard:abc"), Grant::Promoted, t0, None))
            .unwrap();

        let later = after(t0, 61);
        assert!(active(&table, after(t0, 59)).contains(&r("usb:1d6b:0002")));
        assert!(
            !active(&table, later).contains(&r("usb:1d6b:0002")),
            "expired before sweep too"
        );

        let dropped = table.sweep(later);
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].id.selector(), "usb:1d6b:0002");
        assert_eq!(table.len(), 1);
        assert!(
            active(&table, later).contains(&r("sdcard:abc")),
            "no expiry means no drop"
        );
    }

    /// W9: the daemon builds allowances with its state lock held, so an
    /// expiry the clock cannot hold must be an error and not a panic.
    #[test]
    fn test_an_expiry_the_clock_cannot_hold_is_an_error() {
        let error = Allowance::new(
            r("usb:1d6b:0002"),
            Grant::Promoted,
            BootInstant::now(),
            Some(Duration::from_secs(u64::MAX)),
        )
        .expect_err("an expiry past the end of the clock is refused");
        assert!(error.contains("out of range"), "{error}");
    }

    /// C2: the deadline is warned about once, not on every poll.
    #[test]
    fn test_an_approaching_expiry_warns_once() {
        let t0 = BootInstant::now();
        let mut table = AllowanceTable::new();
        table
            .add(grant(
                r("usb:1d6b:0002"),
                Grant::Paired,
                t0,
                Some(Duration::from_secs(90)),
            ))
            .unwrap();
        table
            .add(grant(r("sdcard:abc"), Grant::Promoted, t0, None))
            .unwrap();

        let ahead = Duration::from_secs(60);
        assert!(
            table.due_to_warn(t0, ahead).is_empty(),
            "90s out is not approaching"
        );

        let close = after(t0, 31);
        let due = table.due_to_warn(close, ahead);
        assert_eq!(due.len(), 1, "only the timed one warns: {due:?}");
        assert_eq!(due[0].0, "usb:1d6b:0002");
        assert_eq!(due[0].1.as_secs(), 59);

        assert!(
            table.due_to_warn(close, ahead).is_empty(),
            "a warned allowance must not warn again on every poll"
        );
    }

    #[test]
    fn test_add_replaces_and_remove_takes_one() {
        let t0 = BootInstant::now();
        let mut table = AllowanceTable::new();
        table
            .add(grant(r("usb:1d6b:0002"), Grant::Paired, t0, None))
            .unwrap();
        let old = table
            .add(grant(r("usb:1d6b:0002"), Grant::Promoted, t0, None))
            .unwrap();
        assert_eq!(old.map(|a| a.granted_by), Some(Grant::Paired));
        assert_eq!(table.len(), 1);

        assert!(table.remove(&r("usb:dead:beef")).is_none());
        assert!(table.remove(&r("usb:1d6b:0002")).is_some());
        assert!(table.is_empty());
        assert_eq!(table.clear(), 0);
    }

    /// The 257th device is refused and the table keeps its 256. A device
    /// already in the table still replaces its old allowance.
    #[test]
    fn test_a_full_table_refuses_a_new_device_and_replaces_an_old_one() {
        let t0 = BootInstant::now();
        let mut table = AllowanceTable::new();
        let pci = |i: usize| r(&format!("pci:0000:{:02x}:{:02x}.0", i / 32, i % 32));
        for i in 0..MAX_ALLOWANCES {
            table.add(grant(pci(i), Grant::Paired, t0, None)).unwrap();
        }
        assert_eq!(table.len(), 256);
        assert!(table.is_full());

        let refused = table
            .add(grant(r("usb:1d6b:0002"), Grant::Promoted, t0, None))
            .unwrap_err();
        assert!(refused.to_string().contains("256"), "{refused}");
        assert_eq!(table.len(), 256);
        assert!(table.iter().all(|a| a.id != r("usb:1d6b:0002")));

        let old = table
            .add(grant(pci(7), Grant::Promoted, t0, None))
            .expect("a device already in the table is replaced");
        assert_eq!(old.map(|a| a.granted_by), Some(Grant::Paired));
        assert_eq!(table.len(), 256);
    }

    /// Spec G11: identity, not port.
    #[test]
    fn test_display_matches_the_monitor_not_the_connector() {
        let t0 = BootInstant::now();
        let mut table = AllowanceTable::new();
        table
            .add(grant(
                r("display:SAM:772d:811021873"),
                Grant::Paired,
                t0,
                None,
            ))
            .unwrap();

        // The same panel, read from another port: same EDID, different name
        // padding, still allowed.
        let mut moved = edid("SAM", 0x772d, Some(811_021_873));
        moved.name = "Odyssey G93SD".into();
        let live = active(&table, t0);
        assert!(live.contains(&DeviceRef::Display(moved)));

        // A different monitor, the same model with a different serial, and a
        // serial-less panel against a serialled allowance.
        for other in [
            edid("DEL", 0x4321, Some(7)),
            edid("SAM", 0x772d, Some(1)),
            edid("SAM", 0x772d, None),
        ] {
            assert!(!live.contains(&DeviceRef::Display(other)));
        }
    }
}
