//! The daemon's status response as the GUI reads it, and the single state the
//! tray and the dashboard both show.

use plugkill_core::ipc::{self, BusState, StatusFacts};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

/// The state `plugkill --status` prints as well, under the tray's name for it.
pub use plugkill_core::ipc::Protection as TrayState;
pub use plugkill_core::ipc::STALL_MS;

/// A grace period the daemon is waiting out.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Pending {
    pub bus: String,
    pub reason: String,
    pub secs_left: u64,
}

/// The `data` object of a `status` response.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct Status {
    pub armed: bool,
    pub mode: String,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub disarm_remaining_secs: Option<u64>,
    #[serde(default)]
    pub usb_devices: u64,
    #[serde(default)]
    pub thunderbolt_devices: u64,
    #[serde(default)]
    pub sdcard_devices: u64,
    #[serde(default)]
    pub pci_devices: u64,
    #[serde(default)]
    pub violations_logged: u64,
    #[serde(default)]
    pub last_poll_ms_ago: Option<u64>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub pending_violation: Option<Pending>,
    #[serde(default)]
    pub power_state: Option<String>,
    #[serde(default)]
    pub lid_state: Option<String>,
    #[serde(default)]
    pub network_links_down: Option<u64>,
    /// The file the daemon loaded, so the settings window reads the same one
    /// rather than guessing (C1). Empty on a daemon that predates it.
    #[serde(default)]
    pub config_path: String,
    /// The daemon's version, for the diagnostics panel (G1).
    #[serde(default)]
    pub version: String,
    /// Every other key, including the `*_watching` flags that `buses` reads.
    #[serde(flatten)]
    pub rest: serde_json::Map<String, serde_json::Value>,
}

impl Status {
    /// Every bus in `ipc::BUSES` order: its status key, its display name, and
    /// whether the daemon watches it. Watched means its `bus_states` value is
    /// `watching`; a daemon that sends no `bus_states` has only the config
    /// flag to go by.
    pub fn buses(&self) -> Vec<(&'static str, &'static str, bool)> {
        ipc::BUSES
            .iter()
            .map(|&(key, name)| {
                let watched = match self.bus_state(key) {
                    Some(state) => state == BusState::Watching,
                    None => self.rest.get(key).and_then(|v| v.as_bool()) == Some(true),
                };
                (key, name, watched)
            })
            .collect()
    }

    /// What the daemon says the bus at `key`, an `ipc::BUSES` key, is doing.
    pub fn bus_state(&self, key: &str) -> Option<BusState> {
        BusState::of(self.rest.get("bus_states"), key)
    }
}

impl<'a> From<&'a Status> for StatusFacts<'a> {
    fn from(s: &'a Status) -> Self {
        Self {
            armed: s.armed,
            disarm_remaining_secs: s.disarm_remaining_secs,
            learn_remaining_secs: s.rest.get("learn_remaining_secs").and_then(|v| v.as_u64()),
            last_poll_ms_ago: s.last_poll_ms_ago,
            mode: &s.mode,
            dry_run: s.dry_run,
            pending: s
                .pending_violation
                .as_ref()
                .map(|p| (p.bus.as_str(), p.reason.as_str(), p.secs_left)),
            pairing_window_secs_left: s
                .rest
                .get("pairing_window_secs_left")
                .and_then(|v| v.as_u64()),
            bus_states: s.rest.get("bus_states"),
        }
    }
}

/// One entry of a bus listing: the line a client shows, and the topology path
/// the device sits at (K2a). The path is empty on a bus that has no topology,
/// and on a daemon old enough to still send bare lines.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(from = "EntryWire")]
pub struct DeviceEntry {
    pub text: String,
    pub path: String,
}

/// Both shapes the daemon has sent: the bare line, and the object K2a added.
#[derive(Deserialize)]
#[serde(untagged)]
enum EntryWire {
    Text(String),
    Obj {
        #[serde(default)]
        text: String,
        #[serde(default)]
        path: String,
    },
}

impl From<EntryWire> for DeviceEntry {
    fn from(wire: EntryWire) -> Self {
        match wire {
            EntryWire::Text(text) => Self {
                text,
                path: String::new(),
            },
            EntryWire::Obj { text, path } => Self { text, path },
        }
    }
}

/// An entry from its text alone, for the fixtures in this crate's tests: the
/// panels that nest by path build their own entries with a real one.
#[cfg(test)]
impl From<&str> for DeviceEntry {
    fn from(text: &str) -> Self {
        Self {
            text: text.to_string(),
            path: String::new(),
        }
    }
}

/// What one bus reports in a `devices` response: the same flag the status
/// response gives, and the entries the daemon sees on it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct BusDevices {
    #[serde(default)]
    pub watched: bool,
    #[serde(default)]
    pub entries: Vec<DeviceEntry>,
    /// How many entries were dropped past the daemon's cap.
    #[serde(default)]
    pub more: u64,
}

/// One row of a `violations` response, newest first as the daemon sends them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Violation {
    /// When it happened, seconds since the epoch.
    #[serde(default)]
    pub at_unix: u64,
    /// The bus it came off: a device bus, or `power`, `network`, `lid`.
    #[serde(default)]
    pub bus: String,
    /// None for an event with nothing to identify: a lid close, a power
    /// unplug. Only a row with one can be whitelisted or allowed.
    #[serde(default)]
    pub selector: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub message: String,
}

/// The `violations` array of a `violations` response, newest first.
pub type Violations = Vec<Violation>;

/// The `buses` object of a `devices` response, keyed by short bus name
/// (`usb`, `lid`, ...). A missing key reads as not watched.
pub type Devices = HashMap<String, BusDevices>;

/// How long the daemon has been up, for the places that only need the scale:
/// seconds while it is younger than a minute, then minutes, hours and days.
/// `format_duration` keeps the seconds where they matter, in the countdowns.
pub fn format_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{secs}s"),
        (0, 0, m) => format!("{m}m"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, h, m) => format!("{d}d {h}h {m}m"),
    }
}

/// The status inside a response envelope, or None unless `ok` is true and the
/// data parses.
fn parse_response(resp: &serde_json::Value) -> Option<Status> {
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    serde_json::from_value(resp.get("data")?.clone()).ok()
}

/// Ask the daemon for its status. Blocking: never call this on the GTK thread.
pub fn fetch(socket: &Path) -> Option<Status> {
    let resp = ipc::send_request(socket, &serde_json::json!({"command": "status"})).ok()?;
    parse_response(&resp)
}

/// The buses of a `devices` response. A bus whose value does not parse is
/// dropped rather than failing the whole response.
fn parse_devices(resp: &serde_json::Value) -> Option<Devices> {
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    let buses = resp.get("data")?.get("buses")?.as_object()?;
    Some(
        buses
            .iter()
            .filter_map(|(key, v)| Some((key.clone(), serde_json::from_value(v.clone()).ok()?)))
            .collect(),
    )
}

/// Ask the daemon what each bus currently sees. The daemon walks sysfs for
/// this, so it is only worth asking while the dashboard is open. Blocking:
/// never call this on the GTK thread.
pub fn fetch_devices(socket: &Path) -> Option<Devices> {
    let resp = ipc::send_request(socket, &serde_json::json!({"command": "devices"})).ok()?;
    parse_devices(&resp)
}

/// The rows of a `violations` response. A row that does not parse is dropped
/// rather than failing the whole response.
fn parse_violations(resp: &serde_json::Value) -> Option<Violations> {
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    let rows = resp.get("data")?.get("violations")?.as_array()?;
    Some(
        rows.iter()
            .filter_map(|v| serde_json::from_value(v.clone()).ok())
            .collect(),
    )
}

/// Ask the daemon for its violation history. A copy out of memory, so it costs
/// the daemon nothing, but it is only worth asking while the settings window
/// is open. Blocking: never call this on the GTK thread.
pub fn fetch_violations(socket: &Path) -> Option<Violations> {
    let resp = ipc::send_request(socket, &serde_json::json!({"command": "violations"})).ok()?;
    parse_violations(&resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uptime_drops_to_the_scale_that_matters() {
        assert_eq!(format_uptime(0), "0s");
        assert_eq!(format_uptime(42), "42s");
        assert_eq!(format_uptime(60), "1m");
        assert_eq!(format_uptime(3_599), "59m");
        assert_eq!(format_uptime(3_600), "1h 0m");
        assert_eq!(format_uptime(86_399), "23h 59m");
        assert_eq!(
            format_uptime(2 * 86_400 + 4 * 3_600 + 17 * 60 + 5),
            "2d 4h 17m"
        );
    }

    fn status(extra: serde_json::Value) -> Status {
        let mut data = serde_json::json!({"armed": true, "mode": "enforce"});
        data.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        parse_response(&serde_json::json!({"ok": true, "data": data})).expect("status parses")
    }

    #[test]
    fn test_parse_response_reads_old_and_new_fields() {
        let s = status(serde_json::json!({
            "uptime_secs": 7, "usb_devices": 4, "usb_watching": true, "lid_watching": false,
            "dry_run": true, "power_state": "ac",
            "pending_violation": {"bus": "lid", "reason": "lid closed", "secs_left": 9}
        }));
        assert_eq!(s.uptime_secs, 7);
        assert_eq!(s.usb_devices, 4);
        assert!(s.dry_run);
        assert_eq!(s.power_state.as_deref(), Some("ac"));
        assert_eq!(s.pending_violation.unwrap().secs_left, 9);
    }

    #[test]
    fn test_parse_response_tolerates_an_older_daemon() {
        let s = status(serde_json::json!({}));
        assert!(!s.dry_run);
        assert!(s.pending_violation.is_none());
        assert!(s.power_state.is_none());
    }

    #[test]
    fn test_parse_response_rejects_a_refusal() {
        let resp = serde_json::json!({"ok": false, "error": "nope"});
        assert!(parse_response(&resp).is_none());
    }

    #[test]
    fn test_buses_follow_ipc_order_and_flags() {
        let s = status(serde_json::json!({"usb_watching": true, "pci_watching": true}));
        let buses = s.buses();
        assert_eq!(buses.len(), ipc::BUSES.len());
        assert_eq!(buses[0], ("usb_watching", "USB", true));
        assert_eq!(buses[1], ("thunderbolt_watching", "Thunderbolt", false));
        assert!(buses.contains(&("pci_watching", "PCI", true)));
    }

    #[test]
    fn test_parse_devices_drops_only_the_key_it_cannot_read() {
        let resp = serde_json::json!({"ok": true, "data": {"buses": {
            "usb": {"watched": true, "entries": [
                {"text": "1050:0407 YubiKey", "path": "2-3.4"},
                {"text": "closed"},
            ], "more": 0},
            // An older daemon sends bare lines, and they still parse.
            "sdcard": {"watched": true, "entries": ["0x03:0x5344 SD"], "more": 0},
            "lid": {"watched": true},
            "pci": "not an object",
        }}});
        let d = parse_devices(&resp).expect("devices parse");
        assert_eq!(
            d["usb"].entries,
            vec![
                DeviceEntry {
                    text: "1050:0407 YubiKey".to_string(),
                    path: "2-3.4".to_string(),
                },
                DeviceEntry {
                    text: "closed".to_string(),
                    path: String::new(),
                },
            ]
        );
        assert_eq!(
            d["sdcard"].entries,
            vec![DeviceEntry::from("0x03:0x5344 SD")]
        );
        assert_eq!(
            d["lid"],
            BusDevices {
                watched: true,
                ..BusDevices::default()
            },
            "missing fields default"
        );
        assert!(!d.contains_key("pci"), "an unreadable bus is dropped");
    }

    #[test]
    fn test_parse_devices_rejects_a_refusal_or_an_older_daemon() {
        assert!(parse_devices(&serde_json::json!({"ok": false, "error": "nope"})).is_none());
        assert!(parse_devices(&serde_json::json!({"ok": true, "data": {}})).is_none());
    }

    #[test]
    fn test_parse_violations_keeps_the_daemon_order_and_drops_a_bad_row() {
        let resp = serde_json::json!({"ok": true, "data": {"violations": [
            {"at_unix": 2, "bus": "usb", "selector": "1050:0407", "name": "YubiKey",
             "message": "new usb device"},
            "not a row",
            {"at_unix": 1, "bus": "lid", "selector": null, "name": null, "message": "lid closed"},
        ]}});
        let v = parse_violations(&resp).expect("violations parse");
        assert_eq!(v.len(), 2, "an unreadable row is dropped");
        assert_eq!(v[0].at_unix, 2, "newest first, as the daemon sends them");
        assert_eq!(v[0].selector.as_deref(), Some("1050:0407"));
        assert!(v[1].selector.is_none(), "an event names no device");
        assert_eq!(v[1].message, "lid closed");
    }

    /// A daemon that marks what stands and counts what it did not list.
    #[test]
    fn test_parse_violations_reads_an_entry_with_the_fields_it_does_not_know() {
        let resp = serde_json::json!({"ok": true, "data": {
            "violations": [
                {"at_unix": 2, "bus": "usb", "selector": "usb:1050:0407", "name": "YubiKey",
                 "message": "new usb device", "standing": true, "appeared": true},
            ],
            "not_listed": {"usb": 4},
        }});
        let v = parse_violations(&resp).expect("violations parse");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].selector.as_deref(), Some("usb:1050:0407"));
        assert_eq!(v[0].message, "new usb device");
    }

    #[test]
    fn test_parse_violations_rejects_a_refusal_or_an_older_daemon() {
        assert!(parse_violations(&serde_json::json!({"ok": false, "error": "nope"})).is_none());
        assert!(parse_violations(&serde_json::json!({"ok": true, "data": {}})).is_none());
    }

    #[test]
    fn test_status_carries_the_loaded_config_path_and_version() {
        let s =
            status(serde_json::json!({"config_path": "/etc/plugkill.toml", "version": "0.1.0"}));
        assert_eq!(s.config_path, "/etc/plugkill.toml");
        assert_eq!(s.version, "0.1.0");
        // An older daemon sends neither, and the window says so rather than
        // guessing a path.
        assert!(status(serde_json::json!({})).config_path.is_empty());
    }

    /// The tray's state for one reply per state, read through the tray's own
    /// parsing, and the same state `--status` derives from the same JSON.
    #[test]
    fn test_tray_state_for_one_reply_per_state() {
        let pending = serde_json::json!({"bus": "lid", "reason": "lid closed", "secs_left": 4});
        let cases = [
            (
                serde_json::json!({"armed": false, "disarm_remaining_secs": 252, "last_poll_ms_ago": 90000}),
                TrayState::Disarmed { secs_left: 252 },
            ),
            (
                serde_json::json!({"last_poll_ms_ago": 45000}),
                TrayState::Down { stalled: true },
            ),
            // A dead poll thread leaves the grace record standing, so both
            // arrive together: the frozen countdown must not win.
            (
                serde_json::json!({"last_poll_ms_ago": 90000, "pending_violation": pending}),
                TrayState::Down { stalled: true },
            ),
            (
                serde_json::json!({"last_poll_ms_ago": 180, "pending_violation": pending}),
                TrayState::KillPending {
                    bus: "lid".into(),
                    reason: "lid closed".into(),
                    secs_left: 4,
                },
            ),
            (
                serde_json::json!({"last_poll_ms_ago": 180, "dry_run": true, "pending_violation": pending}),
                TrayState::DryRun,
            ),
            (
                serde_json::json!({"last_poll_ms_ago": 180, "mode": "learn", "pending_violation": pending}),
                TrayState::Learning { secs_left: None },
            ),
            (
                serde_json::json!({"last_poll_ms_ago": 180, "mode": "learn", "learn_remaining_secs": 3123}),
                TrayState::Learning {
                    secs_left: Some(3123),
                },
            ),
            (
                serde_json::json!({"last_poll_ms_ago": 180, "pairing_window_secs_left": 42}),
                TrayState::Pairing { secs_left: 42 },
            ),
            (
                serde_json::json!({"last_poll_ms_ago": 180, "mode": "learn", "pairing_window_secs_left": 42}),
                TrayState::Learning { secs_left: None },
            ),
            (
                serde_json::json!({
                    "last_poll_ms_ago": 180, "pairing_window_secs_left": 42,
                    "bus_states": {"pci": "monitor_only"}
                }),
                TrayState::Pairing { secs_left: 42 },
            ),
            (
                serde_json::json!({"last_poll_ms_ago": 180, "bus_states": {"pci": "monitor_only"}}),
                TrayState::Degraded {
                    buses: vec![("PCI", BusState::MonitorOnly)],
                },
            ),
            (
                serde_json::json!({"bus_states": {"usb": "no_baseline"}}),
                TrayState::Degraded {
                    buses: vec![("USB", BusState::NoBaseline)],
                },
            ),
            (serde_json::json!({}), TrayState::Starting),
            (
                serde_json::json!({"last_poll_ms_ago": 180, "bus_states": {"usb": "watching"}}),
                TrayState::Armed,
            ),
        ];
        for (extra, expected) in cases {
            let s = status(extra.clone());
            let mut json = serde_json::json!({"armed": true, "mode": "enforce"});
            json.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            assert_eq!(TrayState::from_status(Some(&s)), expected, "{extra}");
            assert_eq!(StatusFacts::from(&s), StatusFacts::from(&json), "{extra}");
        }
        assert_eq!(
            TrayState::from_status(None::<&Status>),
            TrayState::Down { stalled: false }
        );
    }

    /// The flags say what the config asks for, `bus_states` what the daemon
    /// does. A bus `bus_states` leaves out falls back to its flag.
    #[test]
    fn test_buses_read_bus_states_before_the_flags() {
        let s = status(serde_json::json!({
            "usb_watching": true, "pci_watching": true, "display_watching": true,
            "bus_states": {"usb": "watching", "pci": "monitor_only", "lid": "off"}
        }));
        let watched: Vec<&str> = s.buses().iter().filter(|b| b.2).map(|b| b.1).collect();
        assert_eq!(watched, ["USB", "Display"]);
        assert_eq!(s.bus_state("pci_watching"), Some(BusState::MonitorOnly));
        assert_eq!(s.bus_state("display_watching"), None);
    }

    /// `blind` and `waiting` are not watched. A word this client does not
    /// know falls back to the flag, as a daemon without `bus_states` does.
    #[test]
    fn test_blind_and_waiting_are_not_watched_and_an_unknown_word_reads_the_flag() {
        let s = status(serde_json::json!({
            "usb_watching": true, "power_watching": true, "lid_watching": true,
            "pci_watching": true,
            "bus_states": {"usb": "watching", "power": "blind", "lid": "waiting", "pci": "asleep"}
        }));
        let watched: Vec<&str> = s.buses().iter().filter(|b| b.2).map(|b| b.1).collect();
        assert_eq!(watched, ["USB", "PCI"]);
        assert_eq!(s.bus_state("power_watching"), Some(BusState::Blind));
        assert_eq!(s.bus_state("lid_watching"), Some(BusState::Waiting));
        assert_eq!(s.bus_state("pci_watching"), None);
    }

    /// An older daemon sends no `bus_states`: the flags decide, as before,
    /// and a bus they switch on never reads as degraded.
    #[test]
    fn test_a_reply_without_bus_states_reads_as_before() {
        let s = status(serde_json::json!({
            "last_poll_ms_ago": 180, "usb_watching": true, "pci_watching": true
        }));
        let watched: Vec<&str> = s.buses().iter().filter(|b| b.2).map(|b| b.1).collect();
        assert_eq!(watched, ["USB", "PCI"]);
        assert_eq!(s.bus_state("pci_watching"), None);
        assert_eq!(TrayState::from_status(Some(&s)), TrayState::Armed);
    }
}
