//! The state file: everything that decides between "accepted" and
//! "violation", as JSON.
//!
//! `SavedState` is the plain form the daemon converts to and from. The wire
//! structs below are what goes into the file. Every one of them refuses
//! unknown fields, and every list and string in them has a limit, so that what
//! the writer accepts the loader can read back.

use super::{BootId, PersistError, check_written, cut, open_for_load, remove_file, replace_file};
use crate::allowances::{Allowance, DeviceRef, Grant};
use crate::clock::BootInstant;
use crate::display::{DisplayConnector, DisplaySnapshot};
use crate::edid::EdidId;
use crate::lid::LidState;
use crate::network::{LinkState, NetworkSnapshot};
use crate::pci::PciSnapshot;
use crate::power::PowerState;
use crate::sdcard::{SdCardDeviceId, SdCardSnapshot};
use crate::state::{DaemonMode, DeviceNames};
use crate::thunderbolt::{ThunderboltDeviceId, ThunderboltSnapshot};
use crate::usb::{DeviceSnapshot, UsbDeviceId};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::time::Duration;

pub const STATE_FILE_NAME: &str = "state.json";
pub const STATE_VERSION: u32 = 2;

/// Allowances in the table.
pub const MAX_ALLOWANCES: usize = 256;
/// Entries in one bus's baseline, and in one bus's map of device names.
pub const MAX_BASELINE_ENTRIES: usize = 512;
/// Entries in `[pci] ignore`, `[display] ignore` and `[network] interfaces`.
pub const MAX_SETTING_ENTRIES: usize = 256;
/// Bytes in a string that identifies a device, an interface or a connector.
/// Never cut: a state with a longer one is not written.
pub const MAX_ID_LEN: usize = 64;
/// Bytes in an allowance selector, `<bus>:<identity>`.
pub const MAX_SELECTOR_LEN: usize = 80;
/// Bytes in a name that is only shown. A longer one is cut.
pub const MAX_NAME_LEN: usize = 128;

/// A JSON string of `n` bytes at most: quotes, and six bytes for each byte
/// that is a control character written as `\u00XX`.
const fn json_str(n: usize) -> usize {
    2 + 6 * n
}

/// The field names, punctuation and numbers of one list entry. The longest
/// entry without its strings, an allowance with two times in it, is under 200.
const ENTRY: usize = 256;

/// Everything outside the lists: the field names, the boot id, the times and
/// the flags. Under 1 KiB in practice.
const FIXED: usize = 4096;

pub const MAX_STATE_FILE_SIZE: u64 = (FIXED
    // USB baseline: vendor, product, count.
    + MAX_BASELINE_ENTRIES * (2 * json_str(MAX_ID_LEN) + ENTRY)
    // Thunderbolt, SD card, PCI and network baselines: one identity each.
    + 4 * MAX_BASELINE_ENTRIES * (json_str(MAX_ID_LEN) + ENTRY)
    // Display baseline: connector, manufacturer and monitor name.
    + MAX_BASELINE_ENTRIES * (2 * json_str(MAX_ID_LEN) + json_str(MAX_NAME_LEN) + ENTRY)
    // USB names: vendor, product, name.
    + MAX_BASELINE_ENTRIES * (2 * json_str(MAX_ID_LEN) + json_str(MAX_NAME_LEN) + ENTRY)
    // Thunderbolt and SD card names: identity, name.
    + 2 * MAX_BASELINE_ENTRIES * (json_str(MAX_ID_LEN) + json_str(MAX_NAME_LEN) + ENTRY)
    + MAX_ALLOWANCES * (json_str(MAX_SELECTOR_LEN) + json_str(MAX_NAME_LEN) + ENTRY)
    // The three settings lists, one comma each.
    + 3 * MAX_SETTING_ENTRIES * (json_str(MAX_ID_LEN) + 1))
    as u64;

/// One bus: whether it is watched, and its baseline if it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusState<B> {
    pub watched: bool,
    pub baseline: Option<B>,
}

/// The eight buses, each with the settings its baseline was taken under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedBuses {
    pub usb: BusState<DeviceSnapshot>,
    pub thunderbolt: BusState<ThunderboltSnapshot>,
    pub sdcard: BusState<SdCardSnapshot>,
    pub power: BusState<PowerState>,
    pub network: BusState<NetworkSnapshot>,
    /// `[network] interfaces`.
    pub network_interfaces: Vec<String>,
    pub lid: BusState<LidState>,
    pub pci: BusState<PciSnapshot>,
    /// `[pci] ignore`.
    pub pci_ignore: Vec<String>,
    pub display: BusState<DisplaySnapshot>,
    /// `[display] ignore`.
    pub display_ignore: Vec<String>,
}

/// An open pairing window: its end, and the expiry it hands a device it
/// admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedPairing {
    pub until: BootInstant,
    pub ttl: Option<Duration>,
}

/// A network grace period that started while the machine was suspending and
/// waits for the end of that suspend to start again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedNetworkHold {
    /// The number of the suspend it waits for.
    pub suspend: u64,
    /// The monotonic clock at that suspend's first `PrepareForSleep(true)`.
    pub awake_at_signal: Duration,
    /// How far the boot clock was ahead of the monotonic clock at that
    /// suspend's latest `PrepareForSleep(true)`.
    pub slept_at_signal: Duration,
}

/// What the state file holds. The version is not a field: the writer puts in
/// `STATE_VERSION` and the loader refuses any other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedState {
    /// `None` where the platform has no boot id (FreeBSD).
    pub boot_id: Option<BootId>,
    pub written_at: BootInstant,
    /// How far the boot clock was ahead of the monotonic clock at the write.
    /// It grows only while the machine sleeps.
    pub slept_at_write: Duration,
    pub buses: SavedBuses,
    pub names: DeviceNames,
    pub allowances: Vec<Allowance>,
    pub pairing: Option<SavedPairing>,
    pub armed: bool,
    pub disarm_until: Option<BootInstant>,
    /// Armed, and the new baseline not taken yet.
    pub rebaseline_pending: bool,
    pub mode: DaemonMode,
    pub learn_until: Option<BootInstant>,
    pub power_unplug_at: Option<BootInstant>,
    pub network_link_down_at: Option<BootInstant>,
    /// Only together with `network_link_down_at`.
    pub network_hold: Option<SavedNetworkHold>,
    pub lid_close_at: Option<BootInstant>,
    pub power_trigger_once_fired: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    version: u32,
    boot_id: Option<String>,
    written_at: WireTime,
    slept_at_write: WireTime,
    buses: WireBuses,
    names: WireNames,
    allowances: Vec<WireAllowance>,
    pairing: Option<WirePairing>,
    armed: bool,
    disarm_until: Option<WireTime>,
    rebaseline_pending: bool,
    mode: WireMode,
    learn_until: Option<WireTime>,
    power_unplug_at: Option<WireTime>,
    network_link_down_at: Option<WireTime>,
    network_hold: Option<WireNetworkHold>,
    lid_close_at: Option<WireTime>,
    power_trigger_once_fired: bool,
}

/// A `Duration`, or a `BootInstant` as its reading, over its whole range.
#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct WireTime {
    secs: u64,
    nanos: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBus<B> {
    watched: bool,
    baseline: Option<B>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBuses {
    usb: WireBus<Vec<WireUsb>>,
    thunderbolt: WireBus<Vec<String>>,
    sdcard: WireBus<Vec<String>>,
    power: WireBus<WirePower>,
    network: WireBus<Vec<WireLink>>,
    network_interfaces: Vec<String>,
    lid: WireBus<WireLid>,
    pci: WireBus<Vec<String>>,
    pci_ignore: Vec<String>,
    display: WireBus<WireDisplay>,
    display_ignore: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireUsb {
    vendor_id: String,
    product_id: String,
    count: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireLink {
    interface: String,
    state: WireLinkState,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum WireLinkState {
    Up,
    Down,
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum WirePower {
    Ac,
    Battery,
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum WireLid {
    Open,
    Closed,
    Unknown,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDisplay {
    connectors: Vec<WireConnector>,
    opaque_generation: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireConnector {
    connector: String,
    connected: bool,
    edid: Option<WireEdid>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEdid {
    mfg: String,
    product: u16,
    serial: Option<u32>,
    name: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireNames {
    usb: Vec<WireUsbName>,
    thunderbolt: Vec<WireIdName>,
    sdcard: Vec<WireIdName>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireUsbName {
    vendor_id: String,
    product_id: String,
    name: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireIdName {
    id: String,
    name: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAllowance {
    selector: String,
    expires_at: Option<WireTime>,
    granted_by: WireGrant,
    granted_at: WireTime,
    name: Option<String>,
    warned: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum WireGrant {
    Paired,
    Promoted,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum WireMode {
    Enforce,
    Learn,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireNetworkHold {
    suspend: u64,
    awake_at_signal: WireTime,
    slept_at_signal: WireTime,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePairing {
    until: WireTime,
    ttl: Option<WireTime>,
}

/// The state as the bytes of a state file. Refuses a list or an identifying
/// string over its limit, and cuts a shown name to `MAX_NAME_LEN`.
pub fn encode_state(state: &SavedState) -> Result<Vec<u8>, PersistError> {
    let wire = to_wire(state)?;
    let bytes = serde_json::to_vec(&wire)
        .map_err(|e| PersistError::NotWritable(format!("serialising failed: {e}")))?;
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if size > MAX_STATE_FILE_SIZE {
        return Err(PersistError::NotWritable(format!(
            "{size} bytes, over the limit of {MAX_STATE_FILE_SIZE}"
        )));
    }
    Ok(bytes)
}

/// The bytes of a state file as a state, with the checks of the file itself
/// against the running boot and `now` on the boot clock. Never panics.
pub fn decode_state(
    bytes: &[u8],
    boot_id: Option<&BootId>,
    now: BootInstant,
) -> Result<SavedState, PersistError> {
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if size > MAX_STATE_FILE_SIZE {
        return Err(PersistError::TooLarge {
            size,
            max: MAX_STATE_FILE_SIZE,
        });
    }
    // The version first, so a file of another version reads as that rather
    // than as whatever field it has that this version does not.
    #[derive(Deserialize)]
    struct Probe {
        version: Option<u64>,
    }
    let probe: Probe = serde_json::from_slice(bytes).map_err(malformed)?;
    match probe.version {
        None => return Err(PersistError::MissingVersion),
        Some(v) if v != u64::from(STATE_VERSION) => return Err(PersistError::WrongVersion(v)),
        Some(_) => {}
    }
    let wire: Wire = serde_json::from_slice(bytes).map_err(malformed)?;
    let state = from_wire(wire)?;
    check_written(state.boot_id.as_ref(), state.written_at, boot_id, now)?;
    Ok(state)
}

/// Write the state file in `dir`, replacing the old one in one step. One
/// writer at a time, see [`super::replace_file`].
pub fn save_state(dir: &Path, state: &SavedState) -> Result<(), PersistError> {
    let bytes = encode_state(state)?;
    replace_file(dir, STATE_FILE_NAME, &bytes)?;
    Ok(())
}

/// Load the state file in `dir`. `None` when there is none. The file has to
/// belong to `owner`, which is root for the daemon.
pub fn load_state(
    dir: &Path,
    owner: u32,
    boot_id: Option<&BootId>,
    now: BootInstant,
) -> Result<Option<SavedState>, PersistError> {
    match open_for_load(&dir.join(STATE_FILE_NAME), owner, MAX_STATE_FILE_SIZE)? {
        None => Ok(None),
        Some(bytes) => decode_state(&bytes, boot_id, now).map(Some),
    }
}

pub fn remove_state(dir: &Path) -> io::Result<()> {
    remove_file(dir, STATE_FILE_NAME)
}

fn malformed(e: serde_json::Error) -> PersistError {
    PersistError::Malformed(e.to_string())
}

fn bad(why: String) -> PersistError {
    PersistError::Malformed(why)
}

fn not_writable(why: String) -> PersistError {
    PersistError::NotWritable(why)
}

// ---- writing ----

fn put_id(what: &str, s: &str) -> Result<String, PersistError> {
    if s.len() > MAX_ID_LEN {
        return Err(not_writable(format!(
            "{what} {:?} is {} bytes, over the limit of {MAX_ID_LEN}",
            cut(s, 24),
            s.len()
        )));
    }
    Ok(s.to_owned())
}

fn put_count(what: &str, n: usize, max: usize) -> Result<(), PersistError> {
    if n > max {
        return Err(not_writable(format!(
            "{n} entries in {what}, over the limit of {max}"
        )));
    }
    Ok(())
}

fn put_ids(what: &str, list: &[String], max: usize) -> Result<Vec<String>, PersistError> {
    put_count(what, list.len(), max)?;
    list.iter().map(|s| put_id(what, s)).collect()
}

/// A set of identities, sorted so the same state gives the same bytes.
fn put_id_set<'a>(
    what: &str,
    ids: impl ExactSizeIterator<Item = &'a str>,
) -> Result<Vec<String>, PersistError> {
    put_count(what, ids.len(), MAX_BASELINE_ENTRIES)?;
    let mut out = ids
        .map(|s| put_id(what, s))
        .collect::<Result<Vec<_>, _>>()?;
    out.sort();
    Ok(out)
}

fn put_name(s: &str) -> String {
    cut(s, MAX_NAME_LEN).to_owned()
}

fn put_time(t: BootInstant) -> WireTime {
    put_duration(t.to_duration())
}

fn put_duration(d: Duration) -> WireTime {
    WireTime {
        secs: d.as_secs(),
        nanos: d.subsec_nanos(),
    }
}

fn put_bus<B, W>(
    bus: &BusState<B>,
    f: impl FnOnce(&B) -> Result<W, PersistError>,
) -> Result<WireBus<W>, PersistError> {
    Ok(WireBus {
        watched: bus.watched,
        baseline: bus.baseline.as_ref().map(f).transpose()?,
    })
}

/// The first start time later than `written_at`, by name. A grace period
/// counts from its start, so a start in the future would put off the kill
/// until then. The ends may be later: `disarm_until`, `learn_until`, the end of
/// a pairing window and `expires_at`.
fn start_after_written(s: &SavedState) -> Option<String> {
    let late = |t: Option<BootInstant>| t.is_some_and(|t| t > s.written_at);
    if late(s.power_unplug_at) {
        return Some("power_unplug_at".to_owned());
    }
    if late(s.network_link_down_at) {
        return Some("network_link_down_at".to_owned());
    }
    if late(s.lid_close_at) {
        return Some("lid_close_at".to_owned());
    }
    s.allowances
        .iter()
        .find(|a| a.granted_at > s.written_at)
        .map(|a| {
            format!(
                "the granted_at of allowance {:?}",
                cut(&a.id.selector(), 24)
            )
        })
}

/// A mark of a network grace period that has none.
fn hold_without_start(s: &SavedState) -> bool {
    s.network_hold.is_some() && s.network_link_down_at.is_none()
}

const HOLD_WITHOUT_START: &str = "network_hold without network_link_down_at";

fn to_wire(s: &SavedState) -> Result<Wire, PersistError> {
    if let Some(what) = start_after_written(s) {
        return Err(not_writable(format!("{what} is later than written_at")));
    }
    if hold_without_start(s) {
        return Err(not_writable(HOLD_WITHOUT_START.to_owned()));
    }
    let b = &s.buses;
    let buses = WireBuses {
        usb: put_bus(&b.usb, |snap| {
            put_count("the USB baseline", snap.len(), MAX_BASELINE_ENTRIES)?;
            let mut out = snap
                .devices()
                .iter()
                .map(|(id, &count)| {
                    Ok(WireUsb {
                        vendor_id: put_id("USB vendor id", &id.vendor_id)?,
                        product_id: put_id("USB product id", &id.product_id)?,
                        count,
                    })
                })
                .collect::<Result<Vec<_>, PersistError>>()?;
            out.sort_by(|a, b| (&a.vendor_id, &a.product_id).cmp(&(&b.vendor_id, &b.product_id)));
            Ok(out)
        })?,
        thunderbolt: put_bus(&b.thunderbolt, |snap| {
            put_id_set(
                "the Thunderbolt baseline",
                snap.devices().iter().map(|d| d.unique_id.as_str()),
            )
        })?,
        sdcard: put_bus(&b.sdcard, |snap| {
            put_id_set(
                "the SD card baseline",
                snap.devices().iter().map(|d| d.serial.as_str()),
            )
        })?,
        power: put_bus(&b.power, |p| Ok(power_to_wire(*p)))?,
        network: put_bus(&b.network, |snap| {
            put_count(
                "the network baseline",
                snap.interfaces().len(),
                MAX_BASELINE_ENTRIES,
            )?;
            let mut out = snap
                .interfaces()
                .iter()
                .map(|(name, &state)| {
                    Ok(WireLink {
                        interface: put_id("network interface", name)?,
                        state: link_to_wire(state),
                    })
                })
                .collect::<Result<Vec<_>, PersistError>>()?;
            out.sort_by(|a, b| a.interface.cmp(&b.interface));
            Ok(out)
        })?,
        network_interfaces: put_ids(
            "[network] interfaces",
            &b.network_interfaces,
            MAX_SETTING_ENTRIES,
        )?,
        lid: put_bus(&b.lid, |l| Ok(lid_to_wire(*l)))?,
        pci: put_bus(&b.pci, |snap| {
            put_id_set(
                "the PCI baseline",
                snap.devices().iter().map(String::as_str),
            )
        })?,
        pci_ignore: put_ids("[pci] ignore", &b.pci_ignore, MAX_SETTING_ENTRIES)?,
        display: put_bus(&b.display, put_display)?,
        display_ignore: put_ids("[display] ignore", &b.display_ignore, MAX_SETTING_ENTRIES)?,
    };
    Ok(Wire {
        version: STATE_VERSION,
        boot_id: s.boot_id.map(|id| id.to_string()),
        written_at: put_time(s.written_at),
        slept_at_write: put_duration(s.slept_at_write),
        buses,
        names: put_names(&s.names)?,
        allowances: put_allowances(&s.allowances)?,
        pairing: s.pairing.map(|p| WirePairing {
            until: put_time(p.until),
            ttl: p.ttl.map(put_duration),
        }),
        armed: s.armed,
        disarm_until: s.disarm_until.map(put_time),
        rebaseline_pending: s.rebaseline_pending,
        mode: match s.mode {
            DaemonMode::Enforce => WireMode::Enforce,
            DaemonMode::Learn => WireMode::Learn,
        },
        learn_until: s.learn_until.map(put_time),
        power_unplug_at: s.power_unplug_at.map(put_time),
        network_link_down_at: s.network_link_down_at.map(put_time),
        network_hold: s.network_hold.map(|h| WireNetworkHold {
            suspend: h.suspend,
            awake_at_signal: put_duration(h.awake_at_signal),
            slept_at_signal: put_duration(h.slept_at_signal),
        }),
        lid_close_at: s.lid_close_at.map(put_time),
        power_trigger_once_fired: s.power_trigger_once_fired,
    })
}

/// The connectors in the order of the snapshot. The loader wants them sorted
/// by name, which `DisplaySnapshot::from_connectors` gives, so a snapshot that
/// is not is refused here rather than there. A name can appear more than once:
/// on Linux `card0-DP-1` and `card1-DP-1` are both `DP-1`.
fn put_display(snap: &DisplaySnapshot) -> Result<WireDisplay, PersistError> {
    put_count(
        "the display baseline",
        snap.connectors.len(),
        MAX_BASELINE_ENTRIES,
    )?;
    if !sorted_by_name(snap.connectors.iter().map(|c| c.connector.as_str())) {
        return Err(not_writable(
            "the display connectors are not sorted by name".to_owned(),
        ));
    }
    let connectors = snap
        .connectors
        .iter()
        .map(|c| {
            Ok(WireConnector {
                connector: put_id("display connector", &c.connector)?,
                connected: c.connected,
                edid: c
                    .edid
                    .as_ref()
                    .map(|e| {
                        Ok::<_, PersistError>(WireEdid {
                            mfg: put_id("monitor manufacturer", &e.mfg)?,
                            product: e.product,
                            serial: e.serial,
                            name: put_name(&e.name),
                        })
                    })
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, PersistError>>()?;
    Ok(WireDisplay {
        connectors,
        opaque_generation: snap.opaque_generation,
    })
}

fn put_names(n: &DeviceNames) -> Result<WireNames, PersistError> {
    put_count("the USB names", n.usb.len(), MAX_BASELINE_ENTRIES)?;
    put_count(
        "the Thunderbolt names",
        n.thunderbolt.len(),
        MAX_BASELINE_ENTRIES,
    )?;
    put_count("the SD card names", n.sdcard.len(), MAX_BASELINE_ENTRIES)?;
    let mut usb = n
        .usb
        .iter()
        .map(|((v, p), name)| {
            Ok(WireUsbName {
                vendor_id: put_id("USB vendor id", v)?,
                product_id: put_id("USB product id", p)?,
                name: put_name(name),
            })
        })
        .collect::<Result<Vec<_>, PersistError>>()?;
    usb.sort_by(|a, b| (&a.vendor_id, &a.product_id).cmp(&(&b.vendor_id, &b.product_id)));
    let id_names = |what: &str, map: &HashMap<String, String>| {
        let mut out = map
            .iter()
            .map(|(id, name)| {
                Ok(WireIdName {
                    id: put_id(what, id)?,
                    name: put_name(name),
                })
            })
            .collect::<Result<Vec<_>, PersistError>>()?;
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok::<_, PersistError>(out)
    };
    Ok(WireNames {
        usb,
        thunderbolt: id_names("Thunderbolt id", &n.thunderbolt)?,
        sdcard: id_names("SD card serial", &n.sdcard)?,
    })
}

/// Each allowance by its selector, in the order of the table. The selector has
/// to parse back to the same device, or the loader would refuse the file.
fn put_allowances(list: &[Allowance]) -> Result<Vec<WireAllowance>, PersistError> {
    put_count("the allowances", list.len(), MAX_ALLOWANCES)?;
    let mut seen = HashSet::new();
    list.iter()
        .map(|a| {
            let selector = a.id.selector();
            if selector.len() > MAX_SELECTOR_LEN {
                return Err(not_writable(format!(
                    "allowance {:?} is {} bytes, over the limit of {MAX_SELECTOR_LEN}",
                    cut(&selector, 24),
                    selector.len()
                )));
            }
            match selector.parse::<DeviceRef>() {
                Ok(back) if back == a.id && back.selector() == selector => {}
                _ => {
                    return Err(not_writable(format!(
                        "allowance {:?} does not read back as the same device",
                        cut(&selector, 24)
                    )));
                }
            }
            if !seen.insert(selector.clone()) {
                return Err(not_writable(format!(
                    "allowance {:?} is in the table twice",
                    cut(&selector, 24)
                )));
            }
            Ok(WireAllowance {
                selector,
                expires_at: a.expires_at.map(put_time),
                granted_by: match a.granted_by {
                    Grant::Paired => WireGrant::Paired,
                    Grant::Promoted => WireGrant::Promoted,
                },
                granted_at: put_time(a.granted_at),
                name: a.name.as_deref().map(put_name),
                warned: a.warned,
            })
        })
        .collect()
}

fn sorted_by_name<'a>(mut names: impl Iterator<Item = &'a str>) -> bool {
    let Some(mut prev) = names.next() else {
        return true;
    };
    for name in names {
        if name < prev {
            return false;
        }
        prev = name;
    }
    true
}

fn power_to_wire(p: PowerState) -> WirePower {
    match p {
        PowerState::Ac => WirePower::Ac,
        PowerState::Battery => WirePower::Battery,
        PowerState::Unknown => WirePower::Unknown,
    }
}

fn lid_to_wire(l: LidState) -> WireLid {
    match l {
        LidState::Open => WireLid::Open,
        LidState::Closed => WireLid::Closed,
        LidState::Unknown => WireLid::Unknown,
    }
}

fn link_to_wire(l: LinkState) -> WireLinkState {
    match l {
        LinkState::Up => WireLinkState::Up,
        LinkState::Down => WireLinkState::Down,
        LinkState::Unknown => WireLinkState::Unknown,
    }
}

// ---- loading ----

fn get_id(what: &str, s: String) -> Result<String, PersistError> {
    if s.len() > MAX_ID_LEN {
        return Err(bad(format!("{what} over {MAX_ID_LEN} bytes")));
    }
    Ok(s)
}

fn get_name(s: String) -> Result<String, PersistError> {
    if s.len() > MAX_NAME_LEN {
        return Err(bad(format!("a name over {MAX_NAME_LEN} bytes")));
    }
    Ok(s)
}

fn get_count<T>(what: &str, list: &[T], max: usize) -> Result<(), PersistError> {
    if list.len() > max {
        return Err(bad(format!("{} entries in {what}, over {max}", list.len())));
    }
    Ok(())
}

fn get_ids(what: &str, list: Vec<String>, max: usize) -> Result<Vec<String>, PersistError> {
    get_count(what, &list, max)?;
    list.into_iter().map(|s| get_id(what, s)).collect()
}

fn get_id_set(what: &str, list: Vec<String>) -> Result<HashSet<String>, PersistError> {
    get_count(what, &list, MAX_BASELINE_ENTRIES)?;
    let mut out = HashSet::with_capacity(list.len());
    for s in list {
        let s = get_id(what, s)?;
        if !out.insert(s) {
            return Err(bad(format!("an entry twice in {what}")));
        }
    }
    Ok(out)
}

fn get_duration(t: WireTime) -> Result<Duration, PersistError> {
    if t.nanos >= 1_000_000_000 {
        return Err(bad(format!("{} nanoseconds in a time", t.nanos)));
    }
    Ok(Duration::new(t.secs, t.nanos))
}

fn get_time(t: WireTime) -> Result<BootInstant, PersistError> {
    get_duration(t).map(BootInstant::from_duration)
}

fn get_opt_time(t: Option<WireTime>) -> Result<Option<BootInstant>, PersistError> {
    t.map(get_time).transpose()
}

fn get_bus<W, B>(
    bus: WireBus<W>,
    f: impl FnOnce(W) -> Result<B, PersistError>,
) -> Result<BusState<B>, PersistError> {
    Ok(BusState {
        watched: bus.watched,
        baseline: bus.baseline.map(f).transpose()?,
    })
}

fn from_wire(w: Wire) -> Result<SavedState, PersistError> {
    let boot_id = w
        .boot_id
        .map(|s| BootId::parse(&s).ok_or_else(|| bad("the boot id is not one".to_owned())))
        .transpose()?;
    let b = w.buses;
    let buses = SavedBuses {
        usb: get_bus(b.usb, |list| {
            get_count("the USB baseline", &list, MAX_BASELINE_ENTRIES)?;
            let mut map = HashMap::with_capacity(list.len());
            for d in list {
                let id = UsbDeviceId {
                    vendor_id: get_id("USB vendor id", d.vendor_id)?,
                    product_id: get_id("USB product id", d.product_id)?,
                };
                if map.insert(id, d.count).is_some() {
                    return Err(bad("a device twice in the USB baseline".to_owned()));
                }
            }
            Ok(DeviceSnapshot::from_map(map))
        })?,
        thunderbolt: get_bus(b.thunderbolt, |list| {
            let set = get_id_set("the Thunderbolt baseline", list)?;
            Ok(ThunderboltSnapshot::from_set(
                set.into_iter()
                    .map(|unique_id| ThunderboltDeviceId { unique_id })
                    .collect(),
            ))
        })?,
        sdcard: get_bus(b.sdcard, |list| {
            let set = get_id_set("the SD card baseline", list)?;
            Ok(SdCardSnapshot::from_set(
                set.into_iter()
                    .map(|serial| SdCardDeviceId { serial })
                    .collect(),
            ))
        })?,
        power: get_bus(b.power, |p| {
            Ok(match p {
                WirePower::Ac => PowerState::Ac,
                WirePower::Battery => PowerState::Battery,
                WirePower::Unknown => PowerState::Unknown,
            })
        })?,
        network: get_bus(b.network, |list| {
            get_count("the network baseline", &list, MAX_BASELINE_ENTRIES)?;
            let mut map = HashMap::with_capacity(list.len());
            for l in list {
                let state = match l.state {
                    WireLinkState::Up => LinkState::Up,
                    WireLinkState::Down => LinkState::Down,
                    WireLinkState::Unknown => LinkState::Unknown,
                };
                if map
                    .insert(get_id("network interface", l.interface)?, state)
                    .is_some()
                {
                    return Err(bad("an interface twice in the network baseline".to_owned()));
                }
            }
            Ok(NetworkSnapshot::from_map(map))
        })?,
        network_interfaces: get_ids(
            "[network] interfaces",
            b.network_interfaces,
            MAX_SETTING_ENTRIES,
        )?,
        lid: get_bus(b.lid, |l| {
            Ok(match l {
                WireLid::Open => LidState::Open,
                WireLid::Closed => LidState::Closed,
                WireLid::Unknown => LidState::Unknown,
            })
        })?,
        pci: get_bus(b.pci, |list| {
            Ok(PciSnapshot::from_set(get_id_set("the PCI baseline", list)?))
        })?,
        pci_ignore: get_ids("[pci] ignore", b.pci_ignore, MAX_SETTING_ENTRIES)?,
        display: get_bus(b.display, get_display)?,
        display_ignore: get_ids("[display] ignore", b.display_ignore, MAX_SETTING_ENTRIES)?,
    };
    let state = SavedState {
        boot_id,
        written_at: get_time(w.written_at)?,
        slept_at_write: get_duration(w.slept_at_write)?,
        buses,
        names: get_names(w.names)?,
        allowances: get_allowances(w.allowances)?,
        pairing: w
            .pairing
            .map(|p| {
                Ok::<_, PersistError>(SavedPairing {
                    until: get_time(p.until)?,
                    ttl: p.ttl.map(get_duration).transpose()?,
                })
            })
            .transpose()?,
        armed: w.armed,
        disarm_until: get_opt_time(w.disarm_until)?,
        rebaseline_pending: w.rebaseline_pending,
        mode: match w.mode {
            WireMode::Enforce => DaemonMode::Enforce,
            WireMode::Learn => DaemonMode::Learn,
        },
        learn_until: get_opt_time(w.learn_until)?,
        power_unplug_at: get_opt_time(w.power_unplug_at)?,
        network_link_down_at: get_opt_time(w.network_link_down_at)?,
        network_hold: w
            .network_hold
            .map(|h| {
                Ok::<_, PersistError>(SavedNetworkHold {
                    suspend: h.suspend,
                    awake_at_signal: get_duration(h.awake_at_signal)?,
                    slept_at_signal: get_duration(h.slept_at_signal)?,
                })
            })
            .transpose()?,
        lid_close_at: get_opt_time(w.lid_close_at)?,
        power_trigger_once_fired: w.power_trigger_once_fired,
    };
    if let Some(what) = start_after_written(&state) {
        return Err(bad(format!("{what} is later than written_at")));
    }
    if hold_without_start(&state) {
        return Err(bad(HOLD_WITHOUT_START.to_owned()));
    }
    Ok(state)
}

fn get_display(d: WireDisplay) -> Result<DisplaySnapshot, PersistError> {
    get_count("the display baseline", &d.connectors, MAX_BASELINE_ENTRIES)?;
    if !sorted_by_name(d.connectors.iter().map(|c| c.connector.as_str())) {
        return Err(bad(
            "the display connectors are not sorted by name".to_owned()
        ));
    }
    let connectors = d
        .connectors
        .into_iter()
        .map(|c| {
            Ok(DisplayConnector {
                connector: get_id("display connector", c.connector)?,
                connected: c.connected,
                edid: c
                    .edid
                    .map(|e| {
                        Ok::<_, PersistError>(EdidId {
                            mfg: get_id("monitor manufacturer", e.mfg)?,
                            product: e.product,
                            serial: e.serial,
                            name: get_name(e.name)?,
                        })
                    })
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, PersistError>>()?;
    Ok(DisplaySnapshot {
        connectors,
        opaque_generation: d.opaque_generation,
    })
}

fn get_names(w: WireNames) -> Result<DeviceNames, PersistError> {
    get_count("the USB names", &w.usb, MAX_BASELINE_ENTRIES)?;
    get_count(
        "the Thunderbolt names",
        &w.thunderbolt,
        MAX_BASELINE_ENTRIES,
    )?;
    get_count("the SD card names", &w.sdcard, MAX_BASELINE_ENTRIES)?;
    let mut usb = HashMap::with_capacity(w.usb.len());
    for n in w.usb {
        let key = (
            get_id("USB vendor id", n.vendor_id)?,
            get_id("USB product id", n.product_id)?,
        );
        if usb.insert(key, get_name(n.name)?).is_some() {
            return Err(bad("a device twice in the USB names".to_owned()));
        }
    }
    let id_names = |what: &str, list: Vec<WireIdName>| {
        let mut map = HashMap::with_capacity(list.len());
        for n in list {
            if map.insert(get_id(what, n.id)?, get_name(n.name)?).is_some() {
                return Err(bad(format!("a {what} twice in the names")));
            }
        }
        Ok(map)
    };
    Ok(DeviceNames {
        usb,
        thunderbolt: id_names("Thunderbolt id", w.thunderbolt)?,
        sdcard: id_names("SD card serial", w.sdcard)?,
    })
}

fn get_allowances(list: Vec<WireAllowance>) -> Result<Vec<Allowance>, PersistError> {
    get_count("the allowances", &list, MAX_ALLOWANCES)?;
    let mut seen = HashSet::with_capacity(list.len());
    list.into_iter()
        .map(|a| {
            if a.selector.len() > MAX_SELECTOR_LEN {
                return Err(bad(format!("an allowance over {MAX_SELECTOR_LEN} bytes")));
            }
            let id = a.selector.parse::<DeviceRef>().map_err(bad)?;
            // The writer only puts in a selector that reads back as itself.
            if id.selector() != a.selector {
                return Err(bad(format!(
                    "allowance {:?} is not in its own form",
                    cut(&a.selector, 24)
                )));
            }
            if !seen.insert(a.selector) {
                return Err(bad("an allowance twice".to_owned()));
            }
            Ok(Allowance {
                id,
                expires_at: get_opt_time(a.expires_at)?,
                granted_by: match a.granted_by {
                    WireGrant::Paired => Grant::Paired,
                    WireGrant::Promoted => Grant::Promoted,
                },
                granted_at: get_time(a.granted_at)?,
                name: a.name.map(get_name).transpose()?,
                warned: a.warned,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;
    use serde_json::Value;
    use std::fs;

    const NOW: u64 = 1_000_000;

    fn now() -> BootInstant {
        at(NOW)
    }

    fn decode(bytes: &[u8]) -> Result<SavedState, PersistError> {
        decode_state(bytes, Some(&boot_id(7)), now())
    }

    fn usb(v: &str, p: &str) -> UsbDeviceId {
        UsbDeviceId {
            vendor_id: v.to_owned(),
            product_id: p.to_owned(),
        }
    }

    fn edid(mfg: &str, name: &str) -> EdidId {
        EdidId {
            mfg: mfg.to_owned(),
            product: 0x772d,
            serial: Some(811_021_873),
            name: name.to_owned(),
        }
    }

    fn allowance(selector: &str, name: Option<&str>) -> Allowance {
        Allowance {
            id: selector.parse().unwrap(),
            expires_at: Some(at(NOW + 3600)),
            granted_by: Grant::Paired,
            granted_at: at(NOW - 10),
            name: name.map(str::to_owned),
            warned: true,
        }
    }

    /// Every list filled and every option set, so that every wire struct
    /// shows up in the file.
    fn full_state() -> SavedState {
        let mut names = DeviceNames::default();
        names
            .usb
            .insert(("046d".into(), "c52b".into()), "Unifying Receiver".into());
        names
            .thunderbolt
            .insert("d6010000-0072-6f10-a3a1-0f1d7c823122".into(), "Dock".into());
        names.sdcard.insert("0x1234abcd".into(), "SD64G".into());
        SavedState {
            boot_id: Some(boot_id(7)),
            written_at: at(NOW - 1),
            slept_at_write: Duration::new(7200, 5),
            buses: SavedBuses {
                usb: BusState {
                    watched: true,
                    baseline: Some(DeviceSnapshot::from_map(HashMap::from([
                        (usb("046d", "c52b"), 1),
                        (usb("1d6b", "0002"), 3),
                    ]))),
                },
                thunderbolt: BusState {
                    watched: true,
                    baseline: Some(ThunderboltSnapshot::from_set(HashSet::from([
                        ThunderboltDeviceId {
                            unique_id: "d6010000-0072-6f10-a3a1-0f1d7c823122".into(),
                        },
                    ]))),
                },
                sdcard: BusState {
                    watched: true,
                    baseline: Some(SdCardSnapshot::from_set(HashSet::from([SdCardDeviceId {
                        serial: "0x1234abcd".into(),
                    }]))),
                },
                power: BusState {
                    watched: true,
                    baseline: Some(PowerState::Battery),
                },
                network: BusState {
                    watched: true,
                    baseline: Some(NetworkSnapshot::from_map(HashMap::from([
                        ("eth0".into(), LinkState::Up),
                        ("wlan0".into(), LinkState::Down),
                        ("usb0".into(), LinkState::Unknown),
                    ]))),
                },
                network_interfaces: vec!["eth0".into(), "wlan0".into()],
                lid: BusState {
                    watched: true,
                    baseline: Some(LidState::Closed),
                },
                pci: BusState {
                    watched: true,
                    baseline: Some(PciSnapshot::from_set(HashSet::from([
                        "0000:00:02.0".into(),
                        "0000:01:00.0".into(),
                    ]))),
                },
                pci_ignore: vec!["0000:3a:00".into()],
                display: BusState {
                    watched: true,
                    baseline: Some(DisplaySnapshot {
                        connectors: vec![
                            DisplayConnector {
                                connector: "card0-DP-1".into(),
                                connected: true,
                                edid: Some(edid("SAM", "LS27A800U")),
                            },
                            DisplayConnector {
                                connector: "card0-eDP-1".into(),
                                connected: false,
                                edid: None,
                            },
                        ],
                        opaque_generation: Some(4),
                    }),
                },
                display_ignore: vec!["eDP".into()],
            },
            names,
            allowances: vec![
                allowance("usb:046d:c52b", Some("Unifying Receiver")),
                Allowance {
                    expires_at: None,
                    granted_by: Grant::Promoted,
                    name: None,
                    warned: false,
                    ..allowance("display:SAM:772d:811021873", None)
                },
                allowance("thunderbolt:d6010000-0072-6f10-a3a1-0f1d7c823122", None),
                allowance("sdcard:0x1234abcd", None),
                allowance("pci:0000:01:00.0", None),
            ],
            pairing: Some(SavedPairing {
                until: at(NOW + 60),
                ttl: Some(Duration::new(3600, 5)),
            }),
            armed: false,
            disarm_until: Some(at(NOW + 120)),
            rebaseline_pending: true,
            mode: DaemonMode::Learn,
            learn_until: Some(at(NOW + 900)),
            power_unplug_at: Some(at(NOW - 3)),
            network_link_down_at: Some(at(NOW - 2)),
            network_hold: Some(SavedNetworkHold {
                suspend: 4,
                awake_at_signal: Duration::new(NOW - 7300, 1),
                slept_at_signal: Duration::new(7199, 999_999_999),
            }),
            lid_close_at: Some(BootInstant::from_duration(Duration::new(
                NOW - 2,
                999_999_999,
            ))),
            power_trigger_once_fired: true,
        }
    }

    /// What a first start after a boot has: nothing.
    fn empty_state() -> SavedState {
        SavedState {
            boot_id: None,
            written_at: at(0),
            slept_at_write: Duration::ZERO,
            buses: SavedBuses {
                usb: BusState {
                    watched: false,
                    baseline: None,
                },
                thunderbolt: BusState {
                    watched: false,
                    baseline: None,
                },
                sdcard: BusState {
                    watched: false,
                    baseline: None,
                },
                power: BusState {
                    watched: false,
                    baseline: None,
                },
                network: BusState {
                    watched: false,
                    baseline: None,
                },
                network_interfaces: vec![],
                lid: BusState {
                    watched: false,
                    baseline: None,
                },
                pci: BusState {
                    watched: false,
                    baseline: None,
                },
                pci_ignore: vec![],
                display: BusState {
                    watched: false,
                    baseline: None,
                },
                display_ignore: vec![],
            },
            names: DeviceNames::default(),
            allowances: vec![],
            pairing: None,
            armed: true,
            disarm_until: None,
            rebaseline_pending: false,
            mode: DaemonMode::Enforce,
            learn_until: None,
            power_unplug_at: None,
            network_link_down_at: None,
            network_hold: None,
            lid_close_at: None,
            power_trigger_once_fired: false,
        }
    }

    /// A string of exactly `len` bytes, unique by `i`, made of the byte that
    /// JSON writes longest: a control character becomes six bytes.
    fn worst(i: usize, len: usize) -> String {
        let head = format!("{i:05}");
        let mut s = head.clone();
        s.push_str(&"\u{1}".repeat(len - head.len()));
        s
    }

    /// Every list at its limit and every string at its limit, in the worst
    /// case for the size of the file.
    fn max_state() -> SavedState {
        let n = MAX_BASELINE_ENTRIES;
        let mut s = full_state();
        let id = |i| worst(i, MAX_ID_LEN);
        let name = |i| worst(i, MAX_NAME_LEN);
        s.buses.usb.baseline = Some(DeviceSnapshot::from_map(
            (0..n)
                .map(|i| {
                    (
                        UsbDeviceId {
                            vendor_id: id(i),
                            product_id: id(i),
                        },
                        u32::MAX,
                    )
                })
                .collect(),
        ));
        s.buses.thunderbolt.baseline = Some(ThunderboltSnapshot::from_set(
            (0..n)
                .map(|i| ThunderboltDeviceId { unique_id: id(i) })
                .collect(),
        ));
        s.buses.sdcard.baseline = Some(SdCardSnapshot::from_set(
            (0..n).map(|i| SdCardDeviceId { serial: id(i) }).collect(),
        ));
        s.buses.network.baseline = Some(NetworkSnapshot::from_map(
            (0..n).map(|i| (id(i), LinkState::Unknown)).collect(),
        ));
        s.buses.pci.baseline = Some(PciSnapshot::from_set((0..n).map(id).collect()));
        s.buses.display.baseline = Some(DisplaySnapshot {
            connectors: (0..n)
                .map(|i| DisplayConnector {
                    connector: id(i),
                    connected: true,
                    edid: Some(EdidId {
                        mfg: id(i),
                        product: u16::MAX,
                        serial: Some(u32::MAX),
                        name: name(i),
                    }),
                })
                .collect(),
            opaque_generation: Some(u64::MAX),
        });
        let m = MAX_SETTING_ENTRIES;
        s.buses.network_interfaces = (0..m).map(id).collect();
        s.buses.pci_ignore = (0..m).map(id).collect();
        s.buses.display_ignore = (0..m).map(id).collect();
        s.names = DeviceNames {
            usb: (0..n).map(|i| ((id(i), id(i)), name(i))).collect(),
            thunderbolt: (0..n).map(|i| (id(i), name(i))).collect(),
            sdcard: (0..n).map(|i| (id(i), name(i))).collect(),
        };
        let far = BootInstant::from_duration(Duration::new(u64::MAX, 999_999_999));
        s.allowances = (0..MAX_ALLOWANCES)
            .map(|i| Allowance {
                id: DeviceRef::Thunderbolt(ThunderboltDeviceId {
                    unique_id: worst(i, MAX_SELECTOR_LEN - "thunderbolt:".len()),
                }),
                expires_at: Some(far),
                granted_by: Grant::Promoted,
                granted_at: s.written_at,
                name: Some(name(i)),
                warned: false,
            })
            .collect();
        s
    }

    fn assert_round_trip(state: &SavedState, boot: Option<&BootId>) {
        let bytes = encode_state(state).unwrap();
        let back = decode_state(&bytes, boot, now()).unwrap();
        assert_eq!(&back, state);
        // EdidId compares without its name, so compare the bytes as well.
        assert_eq!(encode_state(&back).unwrap(), bytes);
    }

    #[test]
    fn test_a_full_state_loads_back_equal() {
        assert_round_trip(&full_state(), Some(&boot_id(7)));
    }

    #[test]
    fn test_an_empty_state_without_boot_id_loads_back_equal() {
        assert_round_trip(&empty_state(), None);
    }

    #[test]
    fn test_the_same_state_gives_the_same_bytes() {
        assert_eq!(
            encode_state(&full_state()).unwrap(),
            encode_state(&full_state().clone()).unwrap()
        );
    }

    #[test]
    fn test_a_state_with_everything_at_its_limit_loads_back_equal_within_the_size_limit() {
        let state = max_state();
        let bytes = encode_state(&state).unwrap();
        let size = u64::try_from(bytes.len()).unwrap();
        assert!(
            size <= MAX_STATE_FILE_SIZE,
            "{size} over {MAX_STATE_FILE_SIZE}"
        );
        // The limit follows from the lists, so the worst case comes near it.
        assert!(
            size > MAX_STATE_FILE_SIZE / 2,
            "{size} of {MAX_STATE_FILE_SIZE}"
        );
        let back = decode(&bytes).unwrap();
        assert_eq!(back, state);
        assert_eq!(encode_state(&back).unwrap(), bytes);
    }

    #[test]
    fn test_save_and_load_through_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let uid = my_uid(dir.path());
        assert!(
            load_state(dir.path(), uid, Some(&boot_id(7)), now())
                .unwrap()
                .is_none()
        );
        save_state(dir.path(), &full_state()).unwrap();
        let back = load_state(dir.path(), uid, Some(&boot_id(7)), now()).unwrap();
        assert_eq!(back, Some(full_state()));
        let mode = std::os::unix::fs::MetadataExt::mode(
            &fs::metadata(dir.path().join(STATE_FILE_NAME)).unwrap(),
        );
        assert_eq!(mode & 0o777, 0o600);
        remove_state(dir.path()).unwrap();
        remove_state(dir.path()).unwrap();
        assert!(
            load_state(dir.path(), uid, Some(&boot_id(7)), now())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_a_state_that_cannot_be_written_leaves_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        save_state(dir.path(), &full_state()).unwrap();
        let before = fs::read(dir.path().join(STATE_FILE_NAME)).unwrap();
        let mut s = full_state();
        s.buses.pci_ignore = vec!["x".repeat(MAX_ID_LEN + 1)];
        assert!(matches!(
            save_state(dir.path(), &s),
            Err(PersistError::NotWritable(_))
        ));
        assert_eq!(fs::read(dir.path().join(STATE_FILE_NAME)).unwrap(), before);
    }

    fn assert_not_writable(s: &SavedState, what: &str) {
        match encode_state(s) {
            Err(PersistError::NotWritable(_)) => {}
            other => panic!("{what}: {other:?}"),
        }
    }

    #[test]
    fn test_a_list_over_its_limit_is_not_written() {
        let n = MAX_BASELINE_ENTRIES + 1;
        let id = |i: usize| format!("id{i}");
        let mut cases: Vec<(&str, SavedState)> = Vec::new();
        let mut s = full_state();
        s.buses.usb.baseline = Some(DeviceSnapshot::from_map(
            (0..n).map(|i| (usb(&id(i), "0001"), 1)).collect(),
        ));
        cases.push(("usb", s));
        let mut s = full_state();
        s.buses.thunderbolt.baseline = Some(ThunderboltSnapshot::from_set(
            (0..n)
                .map(|i| ThunderboltDeviceId { unique_id: id(i) })
                .collect(),
        ));
        cases.push(("thunderbolt", s));
        let mut s = full_state();
        s.buses.sdcard.baseline = Some(SdCardSnapshot::from_set(
            (0..n).map(|i| SdCardDeviceId { serial: id(i) }).collect(),
        ));
        cases.push(("sdcard", s));
        let mut s = full_state();
        s.buses.network.baseline = Some(NetworkSnapshot::from_map(
            (0..n).map(|i| (id(i), LinkState::Up)).collect(),
        ));
        cases.push(("network", s));
        let mut s = full_state();
        s.buses.pci.baseline = Some(PciSnapshot::from_set((0..n).map(id).collect()));
        cases.push(("pci", s));
        let mut s = full_state();
        s.buses.display.baseline = Some(DisplaySnapshot::from_connectors(
            (0..n)
                .map(|i| DisplayConnector {
                    connector: id(i),
                    connected: false,
                    edid: None,
                })
                .collect(),
        ));
        cases.push(("display", s));
        let mut s = full_state();
        s.names.usb = (0..n).map(|i| ((id(i), id(i)), id(i))).collect();
        cases.push(("usb names", s));
        let mut s = full_state();
        s.names.thunderbolt = (0..n).map(|i| (id(i), id(i))).collect();
        cases.push(("thunderbolt names", s));
        let mut s = full_state();
        s.names.sdcard = (0..n).map(|i| (id(i), id(i))).collect();
        cases.push(("sdcard names", s));
        let mut s = full_state();
        s.allowances = (0..=MAX_ALLOWANCES)
            .map(|i| allowance(&format!("sdcard:{i}"), None))
            .collect();
        cases.push(("allowances", s));
        let m = MAX_SETTING_ENTRIES + 1;
        let mut s = full_state();
        s.buses.network_interfaces = (0..m).map(id).collect();
        cases.push(("network interfaces", s));
        let mut s = full_state();
        s.buses.pci_ignore = (0..m).map(id).collect();
        cases.push(("pci ignore", s));
        let mut s = full_state();
        s.buses.display_ignore = (0..m).map(id).collect();
        cases.push(("display ignore", s));
        for (what, s) in &cases {
            assert_not_writable(s, what);
        }
    }

    #[test]
    fn test_an_identifying_string_over_its_limit_is_not_written() {
        let long = "x".repeat(MAX_ID_LEN + 1);
        let mut cases: Vec<(&str, SavedState)> = Vec::new();
        let mut s = full_state();
        s.buses.usb.baseline = Some(DeviceSnapshot::from_map(HashMap::from([(
            usb(&long, "0001"),
            1,
        )])));
        cases.push(("usb vendor", s));
        let mut s = full_state();
        s.buses.usb.baseline = Some(DeviceSnapshot::from_map(HashMap::from([(
            usb("0001", &long),
            1,
        )])));
        cases.push(("usb product", s));
        let mut s = full_state();
        s.buses.thunderbolt.baseline = Some(ThunderboltSnapshot::from_set(HashSet::from([
            ThunderboltDeviceId {
                unique_id: long.clone(),
            },
        ])));
        cases.push(("thunderbolt", s));
        let mut s = full_state();
        s.buses.sdcard.baseline = Some(SdCardSnapshot::from_set(HashSet::from([SdCardDeviceId {
            serial: long.clone(),
        }])));
        cases.push(("sdcard", s));
        let mut s = full_state();
        s.buses.network.baseline = Some(NetworkSnapshot::from_map(HashMap::from([(
            long.clone(),
            LinkState::Up,
        )])));
        cases.push(("network", s));
        let mut s = full_state();
        s.buses.pci.baseline = Some(PciSnapshot::from_set(HashSet::from([long.clone()])));
        cases.push(("pci", s));
        let mut s = full_state();
        s.buses.display.baseline = Some(DisplaySnapshot::from_connectors(vec![DisplayConnector {
            connector: long.clone(),
            connected: true,
            edid: None,
        }]));
        cases.push(("display connector", s));
        let mut s = full_state();
        s.buses.display.baseline = Some(DisplaySnapshot::from_connectors(vec![DisplayConnector {
            connector: "DP-1".into(),
            connected: true,
            edid: Some(edid(&long, "")),
        }]));
        cases.push(("monitor manufacturer", s));
        let mut s = full_state();
        s.names
            .usb
            .insert((long.clone(), "0001".into()), "n".into());
        cases.push(("usb names vendor", s));
        let mut s = full_state();
        s.names
            .usb
            .insert(("0001".into(), long.clone()), "n".into());
        cases.push(("usb names product", s));
        let mut s = full_state();
        s.names.thunderbolt.insert(long.clone(), "n".into());
        cases.push(("thunderbolt names", s));
        let mut s = full_state();
        s.names.sdcard.insert(long.clone(), "n".into());
        cases.push(("sdcard names", s));
        let mut s = full_state();
        s.buses.network_interfaces.push(long.clone());
        cases.push(("network interfaces", s));
        let mut s = full_state();
        s.buses.pci_ignore.push(long.clone());
        cases.push(("pci ignore", s));
        let mut s = full_state();
        s.buses.display_ignore.push(long.clone());
        cases.push(("display ignore", s));
        let mut s = full_state();
        s.allowances.push(allowance(
            &format!("sdcard:{}", "y".repeat(MAX_SELECTOR_LEN)),
            None,
        ));
        cases.push(("allowance", s));
        for (what, s) in &cases {
            assert_not_writable(s, what);
        }
    }

    /// PCI allowances come from enumeration: the pciconf form on FreeBSD, also
    /// with an ARI function above 7, and a five-digit VMD domain on Linux.
    #[test]
    fn test_pci_allowances_in_every_enumerated_form_load_back_equal() {
        let mut s = full_state();
        for sel in ["pci0:1:0:0", "10000:e0:1d.0", "pci0:1:0:10"] {
            s.allowances.push(Allowance {
                id: DeviceRef::Pci(sel.into()),
                ..allowance("usb:0001:0002", None)
            });
        }
        assert_round_trip(&s, Some(&boot_id(7)));
    }

    #[test]
    fn test_an_allowance_that_would_not_read_back_is_not_written() {
        let mut s = full_state();
        s.allowances.push(Allowance {
            id: DeviceRef::Usb(usb("ABCD", "0001")),
            ..allowance("usb:0001:0002", None)
        });
        assert_not_writable(&s, "uppercase usb id");
        let mut s = full_state();
        s.allowances.push(Allowance {
            id: DeviceRef::SdCard(SdCardDeviceId {
                serial: String::new(),
            }),
            ..allowance("usb:0001:0002", None)
        });
        assert_not_writable(&s, "empty serial");
        let mut s = full_state();
        s.allowances.push(allowance("usb:046d:c52b", None));
        assert_not_writable(&s, "the same device twice");
    }

    #[test]
    fn test_a_display_baseline_out_of_order_is_not_written() {
        let mut s = full_state();
        if let Some(d) = s.buses.display.baseline.as_mut() {
            d.connectors.reverse();
        }
        assert_not_writable(&s, "reversed connectors");
    }

    /// A laptop with a dock: two cards each expose `DP-1`.
    fn two_dp1_display() -> DisplaySnapshot {
        DisplaySnapshot::from_connectors(vec![
            DisplayConnector {
                connector: "eDP-1".into(),
                connected: true,
                edid: None,
            },
            DisplayConnector {
                connector: "DP-1".into(),
                connected: true,
                edid: Some(edid("SAM", "LS27A800U")),
            },
            DisplayConnector {
                connector: "DP-1".into(),
                connected: false,
                edid: None,
            },
        ])
    }

    #[test]
    fn test_a_display_baseline_with_a_name_twice_loads_back_equal() {
        let mut s = full_state();
        s.buses.display.baseline = Some(two_dp1_display());
        assert_round_trip(&s, Some(&boot_id(7)));
        let back = decode(&encode_state(&s).unwrap()).unwrap();
        let back = back.buses.display.baseline.unwrap();
        let first = &back.connectors[0];
        assert_eq!(first.connector, "DP-1");
        assert!(first.connected);
        assert_eq!(
            first.edid.as_ref().map(|e| e.name.as_str()),
            Some("LS27A800U")
        );
        assert_eq!(back.connectors[1].connector, "DP-1");
        assert!(!back.connectors[1].connected);
        assert_eq!(back.connectors[1].edid, None);
    }

    #[test]
    fn test_display_connectors_out_of_order_are_refused_by_the_loader() {
        let mut s = full_state();
        s.buses.display.baseline = Some(two_dp1_display());
        let mut v = json(&s);
        let list = v
            .pointer_mut("/buses/display/baseline/connectors")
            .and_then(Value::as_array_mut)
            .unwrap();
        // DP-1, DP-1, eDP-1 becomes eDP-1, DP-1, DP-1.
        list.rotate_right(1);
        assert!(matches!(decode_value(&v), Err(PersistError::Malformed(_))));
    }

    #[test]
    fn test_a_shown_name_over_its_limit_is_cut_at_a_character_boundary() {
        // Two bytes each, so the limit falls inside a character when the
        // name starts one byte in.
        let long = format!("a{}", "\u{e9}".repeat(MAX_NAME_LEN));
        let mut s = full_state();
        s.allowances[0].name = Some(long.clone());
        s.names
            .usb
            .insert(("046d".into(), "c52b".into()), long.clone());
        s.names.thunderbolt.insert("tb".into(), long.clone());
        s.names.sdcard.insert("sd".into(), long.clone());
        if let Some(d) = s.buses.display.baseline.as_mut() {
            d.connectors[0].edid = Some(edid("SAM", &long));
        }
        let back = decode(&encode_state(&s).unwrap()).unwrap();
        let cut_name = format!("a{}", "\u{e9}".repeat((MAX_NAME_LEN - 1) / 2));
        assert_eq!(cut_name.len(), MAX_NAME_LEN - 1);
        assert_eq!(back.allowances[0].name.as_deref(), Some(cut_name.as_str()));
        assert_eq!(back.names.usb[&("046d".into(), "c52b".into())], cut_name);
        assert_eq!(back.names.thunderbolt["tb"], cut_name);
        assert_eq!(back.names.sdcard["sd"], cut_name);
        let monitor = back.buses.display.baseline.as_ref().unwrap().connectors[0]
            .edid
            .as_ref()
            .unwrap();
        assert_eq!(monitor.name, cut_name);
    }

    fn json(state: &SavedState) -> Value {
        serde_json::from_slice(&encode_state(state).unwrap()).unwrap()
    }

    fn decode_value(v: &Value) -> Result<SavedState, PersistError> {
        decode(&serde_json::to_vec(v).unwrap())
    }

    /// The JSON pointer of every object in `v`.
    fn object_paths(v: &Value, at: String, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                out.push(at.clone());
                for (k, child) in map {
                    object_paths(child, format!("{at}/{k}"), out);
                }
            }
            Value::Array(list) => {
                for (i, child) in list.iter().enumerate() {
                    object_paths(child, format!("{at}/{i}"), out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn test_an_unknown_field_is_refused_on_every_level() {
        let v = json(&full_state());
        let mut paths = Vec::new();
        object_paths(&v, String::new(), &mut paths);
        // Every wire struct: the top, a time, eight buses, the buses, a USB
        // entry, a link, the display, a connector, a monitor, the names, two
        // kinds of name, an allowance and the pairing window.
        assert!(paths.len() > 30, "only {} objects", paths.len());
        for path in &paths {
            let mut changed = v.clone();
            changed
                .pointer_mut(path)
                .and_then(Value::as_object_mut)
                .unwrap()
                .insert("added".into(), Value::Bool(true));
            assert!(
                matches!(decode_value(&changed), Err(PersistError::Malformed(_))),
                "an unknown field at '{path}' was accepted"
            );
        }
    }

    #[test]
    fn test_a_missing_version_is_refused() {
        let mut v = json(&full_state());
        v.as_object_mut().unwrap().remove("version");
        assert!(matches!(
            decode_value(&v),
            Err(PersistError::MissingVersion)
        ));
        v.as_object_mut()
            .unwrap()
            .insert("version".into(), Value::Null);
        assert!(matches!(
            decode_value(&v),
            Err(PersistError::MissingVersion)
        ));
    }

    #[test]
    fn test_another_version_is_refused() {
        for other in [0u64, 1, 3, u64::MAX] {
            let mut v = json(&full_state());
            v["version"] = Value::from(other);
            assert!(
                matches!(decode_value(&v), Err(PersistError::WrongVersion(found)) if found == other),
                "version {other}"
            );
        }
        let mut v = json(&full_state());
        v["version"] = Value::from("1");
        assert!(matches!(decode_value(&v), Err(PersistError::Malformed(_))));
    }

    /// A file of version 1, which has neither the sleep reading nor the mark
    /// of a network grace period, reads as that version.
    #[test]
    fn test_a_file_of_version_1_is_refused_as_version_1() {
        let mut v = json(&full_state());
        let top = v.as_object_mut().unwrap();
        top.remove("slept_at_write");
        top.remove("network_hold");
        top.insert("version".into(), Value::from(1));
        assert!(matches!(
            decode_value(&v),
            Err(PersistError::WrongVersion(1))
        ));
    }

    /// A mark is never read as "suspending" without the grace period it
    /// marks, so neither side takes one alone.
    #[test]
    fn test_a_network_mark_without_its_grace_period_is_refused() {
        let mut s = full_state();
        s.network_link_down_at = None;
        match encode_state(&s) {
            Err(PersistError::NotWritable(why)) => assert!(why.contains("network_hold"), "{why}"),
            other => panic!("{other:?}"),
        }
        let mut v = json(&full_state());
        v["network_link_down_at"] = Value::Null;
        match decode_value(&v) {
            Err(PersistError::Malformed(why)) => assert!(why.contains("network_hold"), "{why}"),
            other => panic!("{other:?}"),
        }
        s.network_hold = None;
        assert_round_trip(&s, Some(&boot_id(7)));
    }

    #[test]
    fn test_another_boot_is_refused() {
        let bytes = encode_state(&full_state()).unwrap();
        for boot in [Some(boot_id(8)), None] {
            assert!(matches!(
                decode_state(&bytes, boot.as_ref(), now()),
                Err(PersistError::OtherBoot)
            ));
        }
        let bytes = encode_state(&empty_state()).unwrap();
        assert!(matches!(
            decode_state(&bytes, Some(&boot_id(7)), now()),
            Err(PersistError::OtherBoot)
        ));
    }

    #[test]
    fn test_a_file_from_the_future_is_refused() {
        let mut s = full_state();
        s.written_at = BootInstant::from_duration(Duration::new(NOW, 1));
        let bytes = encode_state(&s).unwrap();
        assert!(matches!(decode(&bytes), Err(PersistError::FromTheFuture)));
        s.written_at = now();
        assert!(decode(&encode_state(&s).unwrap()).is_ok());
    }

    /// Each start time in turn set to `written_at` plus `by`.
    fn with_late_starts(by: Duration) -> Vec<(&'static str, SavedState)> {
        let base = full_state();
        let late = base.written_at.checked_add(by).unwrap();
        let mut power = base.clone();
        power.power_unplug_at = Some(late);
        let mut network = base.clone();
        network.network_link_down_at = Some(late);
        let mut lid = base.clone();
        lid.lid_close_at = Some(late);
        let mut granted = base.clone();
        granted.allowances[1].granted_at = late;
        vec![
            ("power_unplug_at", power),
            ("network_link_down_at", network),
            ("lid_close_at", lid),
            ("granted_at", granted),
        ]
    }

    #[test]
    fn test_a_start_time_at_written_at_loads_and_one_ns_later_is_refused() {
        for (what, state) in with_late_starts(Duration::ZERO) {
            assert_eq!(
                decode(&encode_state(&state).unwrap()).unwrap(),
                state,
                "{what} at written_at"
            );
        }
        // Built by hand, since the writer refuses these.
        let base = json(&full_state());
        let written = full_state().written_at.to_duration();
        let late = serde_json::json!({
            "secs": written.as_secs(),
            "nanos": written.subsec_nanos() + 1,
        });
        for path in [
            "/power_unplug_at",
            "/network_link_down_at",
            "/lid_close_at",
            "/allowances/1/granted_at",
        ] {
            let mut v = base.clone();
            set_at(&mut v, path, late.clone());
            match decode_value(&v) {
                Err(PersistError::Malformed(why)) => {
                    assert!(why.contains("later than written_at"), "{path}: {why}")
                }
                other => panic!("{path} 1 ns after written_at: {other:?}"),
            }
        }
    }

    #[test]
    fn test_the_writer_refuses_a_start_time_later_than_written_at() {
        for (what, state) in with_late_starts(Duration::from_nanos(1)) {
            match encode_state(&state) {
                Err(PersistError::NotWritable(why)) => {
                    assert!(why.contains("later than written_at"), "{what}: {why}")
                }
                other => panic!("{what}: {other:?}"),
            }
        }
    }

    /// The ends may be later than `written_at`: they are deadlines.
    #[test]
    fn test_ends_later_than_written_at_load() {
        let s = full_state();
        assert!(s.disarm_until.unwrap() > s.written_at);
        assert!(s.learn_until.unwrap() > s.written_at);
        assert!(s.pairing.unwrap().until > s.written_at);
        assert!(s.allowances[0].expires_at.unwrap() > s.written_at);
        assert_round_trip(&s, Some(&boot_id(7)));
    }

    #[test]
    fn test_what_the_writer_never_writes_is_refused() {
        let base = json(&full_state());
        let cases: Vec<(&str, Value)> = vec![
            (
                "/buses/usb/baseline/1",
                base["buses"]["usb"]["baseline"][0].clone(),
            ),
            ("/buses/pci/baseline/1", Value::from("0000:00:02.0")),
            (
                "/buses/network/baseline/1",
                base["buses"]["network"]["baseline"][0].clone(),
            ),
            (
                "/buses/display/baseline/connectors/0/connector",
                Value::from("zzz"),
            ),
            ("/allowances/1", base["allowances"][0].clone()),
            ("/allowances/0/selector", Value::from("usb:046D:C52B")),
            ("/allowances/0/selector", Value::from("power:x")),
            ("/written_at/nanos", Value::from(1_000_000_000u64)),
            ("/slept_at_write/nanos", Value::from(1_000_000_000u64)),
            (
                "/network_hold/awake_at_signal/nanos",
                Value::from(1_000_000_000u64),
            ),
            ("/network_hold/suspend", Value::from(-1)),
            ("/boot_id", Value::from("not a boot id")),
            (
                "/buses/pci_ignore/0",
                Value::from("x".repeat(MAX_ID_LEN + 1)),
            ),
            (
                "/allowances/0/name",
                Value::from("n".repeat(MAX_NAME_LEN + 1)),
            ),
            ("/names/usb/1", base["names"]["usb"][0].clone()),
            ("/names/sdcard/1", base["names"]["sdcard"][0].clone()),
            ("/buses/power/baseline", Value::from("solar")),
            ("/mode", Value::from("Enforce")),
            ("/armed", Value::from(1)),
            ("/buses/usb/baseline/0/count", Value::from(-1)),
            ("/buses/usb/baseline/0/count", Value::from(1.5)),
        ];
        for (path, value) in cases {
            let mut v = base.clone();
            set_at(&mut v, path, value);
            assert!(
                decode_value(&v).is_err(),
                "{path} = {} was accepted",
                v.pointer(path).unwrap()
            );
        }
    }

    /// Replace the value at a JSON pointer, or append when it is one past the
    /// end of an array.
    fn set_at(v: &mut Value, path: &str, value: Value) {
        let (parent, last) = path.rsplit_once('/').unwrap();
        match v.pointer_mut(parent).unwrap() {
            Value::Array(list) => {
                let i: usize = last.parse().unwrap();
                if i == list.len() {
                    list.push(value);
                } else {
                    list[i] = value;
                }
            }
            Value::Object(map) => {
                map.insert(last.to_owned(), value);
            }
            other => panic!("{parent} is {other}"),
        }
    }

    /// The minimum the loader has to meet: a result that is an error or a
    /// state that passes the checks, and no panic.
    fn assert_safe(bytes: &[u8]) {
        if let Ok(state) = decode(bytes) {
            assert!(
                encode_state(&state).is_ok(),
                "a loaded state fails the checks"
            );
        }
    }

    #[test]
    fn test_every_prefix_of_a_valid_file_is_refused() {
        let bytes = encode_state(&full_state()).unwrap();
        for end in 0..bytes.len() {
            assert!(
                decode(&bytes[..end]).is_err(),
                "prefix of {end} bytes loaded"
            );
        }
    }

    #[test]
    fn test_a_valid_file_with_any_single_byte_changed_never_panics() {
        let bytes = encode_state(&full_state()).unwrap();
        let mut changed = bytes.clone();
        for i in 0..bytes.len() {
            for with in [
                bytes[i] ^ 0x01,
                bytes[i] ^ 0x80,
                0x00,
                0xff,
                b'"',
                b'\\',
                b'{',
                b']',
                b'9',
            ] {
                changed[i] = with;
                assert_safe(&changed);
            }
            changed[i] = bytes[i];
        }
    }

    #[test]
    fn test_hostile_inputs_never_panic() {
        let deep_array = "[".repeat(100_000);
        let deep_object = "{\"a\":".repeat(100_000);
        let valid = String::from_utf8(encode_state(&full_state()).unwrap()).unwrap();
        let mut inputs: Vec<Vec<u8>> = [
            "",
            " ",
            "null",
            "true",
            "1",
            "\"version\"",
            "[]",
            "{}",
            "{\"version\":2}",
            "{\"version\":2,\"version\":2}",
            "{\"version\":2.0}",
            "{\"version\":2e0}",
            "{\"version\":-1}",
            "{\"version\":18446744073709551616}",
            "{\"version\":99999999999999999999999999999999999999}",
            "{\"version\":NaN}",
            "{\"version\":\"\\ud800\"}",
            "{\"version\":2,\"boot_id\":\"\\ud800\"}",
            "{\"version\":2,\"\\u0000\":1}",
            &deep_array,
            &deep_object,
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        inputs.push(vec![0xff, 0xfe, 0x00]);
        inputs.push(b"{\"version\":2,\"boot_id\":\"\xff\xfe\"}".to_vec());
        inputs.push(format!("{valid}{valid}").into_bytes());
        inputs.push(format!("{valid} x").into_bytes());
        inputs.push(valid.replace(":2,", ":2,\"version\":2,").into_bytes());
        inputs.push(
            valid
                .replace("\"nanos\":", "\"nanos\":4294967296")
                .into_bytes(),
        );
        inputs.push(valid.replace("[", "[[").into_bytes());
        inputs.push(valid.replace("null", "{}").into_bytes());
        for input in &inputs {
            assert_safe(input);
            assert!(
                decode(input).is_err(),
                "{:?} loaded",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn test_a_file_over_the_size_limit_is_refused_before_it_is_parsed() {
        let mut bytes = encode_state(&full_state()).unwrap();
        bytes.resize(usize::try_from(MAX_STATE_FILE_SIZE).unwrap() + 1, b' ');
        assert!(matches!(decode(&bytes), Err(PersistError::TooLarge { .. })));
    }

    #[test]
    fn test_random_mutations_of_a_valid_file_never_panic() {
        let valid = encode_state(&full_state()).unwrap();
        let mut rng = Rng::new(0x5eed_0001);
        for _ in 0..20_000 {
            let input = mutate(&valid, &mut rng, JSON_TOKENS);
            assert_safe(&input);
        }
    }
}
