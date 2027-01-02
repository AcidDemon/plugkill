use crate::allowances::DeviceRef;
use crate::config::emit::{nix_can_quote, nix_string, toml_string};
use crate::log_text::escaped;
use crate::sdcard::{self, SdCardDeviceInfo};
use crate::thunderbolt::{self, ThunderboltDeviceInfo};
use crate::usb::{self, UsbDeviceInfo};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default control-socket path. Linux uses `/run` (systemd RuntimeDirectory);
/// FreeBSD and others have no `/run`, so `/var/run`.
#[cfg(target_os = "linux")]
pub const DEFAULT_SOCKET_PATH: &str = "/run/plugkill/plugkill.sock";
#[cfg(not(target_os = "linux"))]
pub const DEFAULT_SOCKET_PATH: &str = "/var/run/plugkill/plugkill.sock";

/// The commands the daemon can put behind polkit when `require_auth` is set.
/// Here with the protocol so the daemon and the clients cannot drift apart.
pub const GATED_COMMANDS: [&str; 6] = ["disarm", "learn", "reload", "pair", "allow", "allow_last"];

/// What the daemon answers when a gated command was not authorized. Clients
/// match on it to say "authentication required" rather than "failed".
pub const AUTH_REQUIRED_ERROR: &str = "authentication required";

/// How long a client waits for an answer. A gated command does not return
/// until the person has answered the polkit prompt, or it has timed out.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const AUTH_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// Read off the request itself, not passed in: no caller can pick the wrong
/// one, and a command added to `GATED_COMMANDS` gets the long wait for free.
fn read_timeout(request: &serde_json::Value) -> Duration {
    // Closing a pairing window is the one "pair" the daemon never gates: it
    // takes a permission away. Waiting two minutes on it would hold the
    // client's command thread for nothing.
    match request.get("command").and_then(|v| v.as_str()) {
        Some("pair") if request.get("window_secs").and_then(|v| v.as_u64()) == Some(0) => {
            READ_TIMEOUT
        }
        Some(command) if GATED_COMMANDS.contains(&command) => AUTH_READ_TIMEOUT,
        _ => READ_TIMEOUT,
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "command")]
pub enum Request {
    #[serde(rename = "status")]
    Status,
    /// What each bus currently sees, one short line per device.
    #[serde(rename = "devices")]
    Devices,
    /// The violations the daemon remembers, newest first.
    #[serde(rename = "violations")]
    Violations,
    #[serde(rename = "disarm")]
    Disarm { timeout_secs: u64 },
    #[serde(rename = "arm")]
    Arm,
    /// Switch to learn mode for `timeout_secs`, at most an hour. None asks
    /// for the whole hour.
    #[serde(rename = "learn")]
    Learn {
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    #[serde(rename = "enforce")]
    Enforce,
    #[serde(rename = "reload")]
    Reload,
    /// Open a pairing window: the next new device on a watched bus is recorded
    /// as an allowance instead of firing the kill sequence. `window_secs` 0
    /// closes an open window.
    #[serde(rename = "pair")]
    Pair {
        window_secs: u64,
        /// Expiry for what the window admits, from `--for`. None never expires.
        #[serde(default)]
        for_secs: Option<u64>,
    },
    /// Allow a device that an entry of the violation history names, by its
    /// selector as the daemon prints it. A command of its own and not a field
    /// on `allow_last`: a daemon from before it ignores a field it does not
    /// know and would allow what `allow_last` allows, whatever the selector,
    /// while it refuses a command it does not know.
    #[serde(rename = "allow")]
    Allow {
        selector: String,
        /// Expiry, from `--for`. None never expires.
        #[serde(default)]
        for_secs: Option<u64>,
    },
    /// Allow the one device that stands: the last pass found it, it has an
    /// ID and it appeared. Refused when several stand and when none does.
    #[serde(rename = "allow_last")]
    AllowLast {
        #[serde(default)]
        for_secs: Option<u64>,
    },
    /// Drop one allowance, named by its selector as the daemon prints it.
    #[serde(rename = "revoke")]
    Revoke { selector: String },
    /// Drop every allowance.
    #[serde(rename = "revoke_all")]
    RevokeAll,
    /// Run the configured kill sequence. Sent by plugkill-relay when a
    /// signature-verified KILL arrives from a trusted peer.
    #[serde(rename = "kill")]
    Kill { reason: String },
}

#[derive(Debug, Serialize)]
pub struct Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    pub fn ok(data: serde_json::Value) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

/// Connect to the daemon, send one JSON request, and return the response line.
fn request_line(socket_path: &Path, request: &serde_json::Value) -> Result<String, String> {
    let stream = UnixStream::connect(socket_path).map_err(|e| {
        format!(
            "cannot connect to daemon socket {}: {e} (is the daemon running?)",
            socket_path.display()
        )
    })?;

    stream
        .set_read_timeout(Some(read_timeout(request)))
        .map_err(|e| format!("failed to set socket timeout: {e}"))?;

    let mut writer = &stream;
    let reader = BufReader::new(&stream);

    let mut req_json = serde_json::to_string(request).map_err(|e| format!("JSON error: {e}"))?;
    req_json.push('\n');
    writer
        .write_all(req_json.as_bytes())
        .map_err(|e| format!("failed to send command: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("failed to flush: {e}"))?;

    match reader.lines().next() {
        Some(Ok(line)) => Ok(line),
        Some(Err(e)) => Err(format!("failed to read response: {e}")),
        None => Err("no response from daemon".to_string()),
    }
}

/// Send a request to the daemon and return the parsed JSON response.
///
/// The whole envelope comes back, `ok: false` included: callers such as the
/// relay's trigger and the tray inspect `ok` themselves.
pub fn send_request(
    socket_path: &Path,
    request: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let line = request_line(socket_path, request)?;
    serde_json::from_str(&line).map_err(|e| format!("invalid JSON response: {e}"))
}

/// Send a request to the daemon and print the response.
///
/// When `raw_json` is true, the response is pretty-printed as JSON.
/// Otherwise, a human-readable summary is printed.
///
/// A daemon that answers `ok: false` rejected the command, so its error is
/// returned rather than printed: the caller's exit code has to show it.
pub fn send_command(
    socket_path: &Path,
    request: &serde_json::Value,
    raw_json: bool,
) -> Result<(), String> {
    let line = request_line(socket_path, request)?;

    if let Ok(resp) = serde_json::from_str::<serde_json::Value>(&line)
        && resp.get("ok").and_then(|v| v.as_bool()) != Some(true)
    {
        return Err(resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error")
            .to_string());
    }

    if raw_json {
        print!("{}", json_text(&line));
    } else {
        print_human_response(&line);
    }
    Ok(())
}

/// What `--json` prints for a reply: the reply pretty-printed, or the line as
/// it came when it is no JSON.
fn json_text(line: &str) -> String {
    let pretty = serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|value| serde_json::to_string_pretty(&value).ok());
    pretty.unwrap_or_else(|| line.to_string()) + "\n"
}

/// Ask the daemon for the violations it remembers and print them, or with
/// `raw_json` the reply as `send_command` prints it.
pub fn print_violations(socket_path: &Path, raw_json: bool) -> Result<(), String> {
    let line = request_line(socket_path, &serde_json::json!({"command": "violations"}))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    print!("{}", violations_output(&line, raw_json, now)?);
    Ok(())
}

/// What `print_violations` prints for the reply `line` at unix second `now`,
/// or the error of a reply that is not `ok`.
fn violations_output(line: &str, raw_json: bool, now: u64) -> Result<String, String> {
    let resp: serde_json::Value =
        serde_json::from_str(line).map_err(|e| format!("invalid JSON response: {e}"))?;
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err(resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error")
            .to_string());
    }
    if raw_json {
        return Ok(json_text(line));
    }
    Ok(violation_lines(
        resp.get("data").unwrap_or(&serde_json::Value::Null),
        now,
    ))
}

/// The text of `--violations` for the data of a `violations` reply at unix
/// second `now`: one line per entry in the order of the reply, then one line
/// for each bus with changes the last pass did not list. The time of an entry
/// is the last pass that found it, so the age is when it was last seen.
fn violation_lines(data: &serde_json::Value, now: u64) -> String {
    let entries = data
        .get("violations")
        .and_then(|v| v.as_array())
        .map_or(&[][..], |v| v.as_slice());
    let rows: Vec<[String; 4]> = entries
        .iter()
        .map(|entry| {
            let stands = entry.get("standing").and_then(|v| v.as_bool()) == Some(true);
            let at = entry.get("at_unix").and_then(|v| v.as_u64()).unwrap_or(now);
            let selector = match entry.get("selector").and_then(|v| v.as_str()) {
                Some(selector) => selector,
                None => text(entry, "bus"),
            };
            let message = text(entry, "message");
            let mut shown = escaped(message).into_owned();
            let name = text(entry, "name");
            if !name.is_empty() && !message.contains(name) {
                shown.push_str(&format!(" [{}]", escaped(name)));
            }
            [
                if stands { "stands" } else { "gone" }.to_string(),
                format!("seen {} ago", format_duration(now.saturating_sub(at))),
                escaped(selector).into_owned(),
                shown,
            ]
        })
        .collect();
    let width = |column: usize| {
        rows.iter()
            .map(|row| row[column].chars().count())
            .max()
            .unwrap_or(0)
    };
    let (stands, seen, selector) = (width(0), width(1), width(2));
    let mut out = String::new();
    if rows.is_empty() {
        out.push_str("No violations since the daemon started.\n");
    }
    for [a, b, c, d] in &rows {
        out.push_str(&format!("{a:<stands$}  {b:<seen$}  {c:<selector$}  {d}\n"));
    }
    let not_listed = data.get("not_listed").and_then(|v| v.as_object());
    for (bus, count) in not_listed.into_iter().flatten() {
        let count = count.as_u64().unwrap_or(0);
        let changes = if count == 1 { "change" } else { "changes" };
        let label = BUSES
            .iter()
            .find(|(key, _)| bus_state_key(key) == bus)
            .map_or_else(|| escaped(bus), |(_, label)| (*label).into());
        out.push_str(&format!("{label}: {count} more {changes} not listed\n"));
    }
    out
}

/// Render a whole-second duration as `1h 2m 5s`, dropping empty leading units.
/// The watched buses, in one place: the key the daemon reports each bus under
/// in a status response, and the name a person sees. The CLI status output, the
/// daemon's startup line and the tray menu all read this list, so a bus cannot
/// end up named three ways, and a bus added here cannot be silently missed by
/// one of them. The order is the order everything prints in.
pub const BUSES: [(&str, &str); 8] = [
    ("usb_watching", "USB"),
    ("thunderbolt_watching", "Thunderbolt"),
    ("sdcard_watching", "SD card"),
    ("power_watching", "Power supply"),
    ("network_watching", "Network"),
    ("lid_watching", "Lid"),
    ("pci_watching", "PCI"),
    ("display_watching", "Display"),
];

/// What a bus is doing, as `status` reports it under `bus_states`, keyed by
/// the `BUSES` key without `_watching`. The `*_watching` flags only say that
/// the config asks for the bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusState {
    /// Compared against its baseline every poll; a change is a violation.
    Watching,
    /// Switched on with policy `monitor`: a change is logged, never killed for.
    MonitorOnly,
    /// Switched on, but its baseline could not be captured, so nothing is
    /// compared. The daemon retries every poll.
    NoBaseline,
    /// Switched off in the config.
    Off,
    /// Power only: watched with a policy that kills, on a machine with no AC
    /// supply plugkill can read, so pulling the charger is never seen.
    Blind,
    /// Power or lid: watched with a policy that kills, with a baseline of
    /// battery or a closed lid. Nothing can be pulled or closed yet, and the
    /// check starts by itself when a poll reads AC, or the lid open.
    Waiting,
}

impl BusState {
    /// Every state. `of` reads only these.
    pub const ALL: [BusState; 6] = [
        BusState::Watching,
        BusState::MonitorOnly,
        BusState::NoBaseline,
        BusState::Off,
        BusState::Blind,
        BusState::Waiting,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            BusState::Watching => "watching",
            BusState::MonitorOnly => "monitor_only",
            BusState::NoBaseline => "no_baseline",
            BusState::Off => "off",
            BusState::Blind => "blind",
            BusState::Waiting => "waiting",
        }
    }

    /// The state a `status` reply's `bus_states` gives the bus at
    /// `watching_key`. None when there is no `bus_states`, which is a daemon
    /// that predates it, or when the value is one this client does not know.
    pub fn of(bus_states: Option<&serde_json::Value>, watching_key: &str) -> Option<BusState> {
        let value = bus_states?.get(bus_state_key(watching_key))?.as_str()?;
        BusState::ALL
            .into_iter()
            .find(|state| state.as_str() == value)
    }
}

/// The key a bus has in `bus_states`: its `BUSES` key without `_watching`.
pub fn bus_state_key(watching_key: &str) -> &str {
    watching_key
        .strip_suffix("_watching")
        .unwrap_or(watching_key)
}

pub fn format_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h {m}m {s}s")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

/// A poll loop this far behind is treated as stuck: longer than the largest
/// allowed `sleep_ms` (10 s) plus a slow detection pass.
pub const STALL_MS: u64 = 30_000;

/// The fields of a `status` reply that decide its `Protection`. `--status`
/// reads them out of the JSON, the tray out of the reply it has parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusFacts<'a> {
    pub armed: bool,
    pub disarm_remaining_secs: Option<u64>,
    pub learn_remaining_secs: Option<u64>,
    /// None until the first poll has finished.
    pub last_poll_ms_ago: Option<u64>,
    pub mode: &'a str,
    pub dry_run: bool,
    /// The grace period that is running: bus, reason and seconds left.
    pub pending: Option<(&'a str, &'a str, u64)>,
    pub pairing_window_secs_left: Option<u64>,
    /// None from a daemon that predates `bus_states`.
    pub bus_states: Option<&'a serde_json::Value>,
}

impl<'a> From<&'a serde_json::Value> for StatusFacts<'a> {
    fn from(data: &'a serde_json::Value) -> Self {
        let u64_of = |key: &str| data.get(key).and_then(|v| v.as_u64());
        let pending = data.get("pending_violation").and_then(|p| {
            Some((
                p.get("bus")?.as_str()?,
                p.get("reason")?.as_str()?,
                p.get("secs_left")?.as_u64()?,
            ))
        });
        Self {
            armed: data.get("armed").and_then(|v| v.as_bool()) == Some(true),
            disarm_remaining_secs: u64_of("disarm_remaining_secs"),
            learn_remaining_secs: u64_of("learn_remaining_secs"),
            last_poll_ms_ago: u64_of("last_poll_ms_ago"),
            mode: data.get("mode").and_then(|v| v.as_str()).unwrap_or(""),
            dry_run: data.get("dry_run").and_then(|v| v.as_bool()) == Some(true),
            pending,
            pairing_window_secs_left: u64_of("pairing_window_secs_left"),
            bus_states: data.get("bus_states"),
        }
    }
}

/// The one state a client shows for the daemon: armed, or the first reason it
/// would not kill for a change right now. The tray icon, its menu, the
/// dashboard and `--status` all show this, so they cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protection {
    /// No answer on the socket, or (`stalled`) the poll loop has stopped.
    Down {
        stalled: bool,
    },
    Disarmed {
        secs_left: u64,
    },
    /// Enforce mode, not a dry run, and a grace period is running: the machine
    /// goes down when it ends.
    KillPending {
        bus: String,
        reason: String,
        secs_left: u64,
    },
    DryRun,
    /// `secs_left` is None when learn mode has no deadline: the daemon was
    /// started with `--learn-mode`, or is older than `learn_remaining_secs`.
    Learning {
        secs_left: Option<u64>,
    },
    /// The next new device is allowed instead of killed for.
    Pairing {
        secs_left: u64,
    },
    /// Some buses that are switched on are not compared, or are never killed
    /// for: each with its label and state, in `BUSES` order.
    Degraded {
        buses: Vec<(&'static str, BusState)>,
    },
    /// The daemon answers but has not finished its first poll.
    Starting,
    Armed,
}

impl Protection {
    /// The order is: down, disarmed, stalled, kill pending, dry run, learning,
    /// pairing, degraded, starting, armed. Disarmed comes before stalled
    /// because the daemon stops updating `last_poll` while disarmed. A reply
    /// without `bus_states` is never degraded, as before the daemon sent it.
    pub fn from_status<'a>(status: Option<impl Into<StatusFacts<'a>>>) -> Protection {
        let Some(s) = status.map(Into::into) else {
            return Protection::Down { stalled: false };
        };
        if !s.armed {
            return Protection::Disarmed {
                secs_left: s.disarm_remaining_secs.unwrap_or(0),
            };
        }
        if s.last_poll_ms_ago.is_some_and(|ms| ms > STALL_MS) {
            return Protection::Down { stalled: true };
        }
        if s.mode == "enforce"
            && !s.dry_run
            && let Some((bus, reason, secs_left)) = s.pending
        {
            return Protection::KillPending {
                bus: bus.to_string(),
                reason: reason.to_string(),
                secs_left,
            };
        }
        if s.dry_run {
            return Protection::DryRun;
        }
        if s.mode == "learn" {
            return Protection::Learning {
                secs_left: s.learn_remaining_secs,
            };
        }
        if let Some(secs_left) = s.pairing_window_secs_left {
            return Protection::Pairing { secs_left };
        }
        let buses: Vec<_> = BUSES
            .iter()
            .filter_map(|&(key, label)| match BusState::of(s.bus_states, key)? {
                state @ (BusState::MonitorOnly | BusState::NoBaseline | BusState::Blind) => {
                    Some((label, state))
                }
                BusState::Watching | BusState::Off | BusState::Waiting => None,
            })
            .collect();
        if !buses.is_empty() {
            return Protection::Degraded { buses };
        }
        if s.last_poll_ms_ago.is_none() {
            return Protection::Starting;
        }
        Protection::Armed
    }

    /// A short title and one line of detail, shared by the menu header, the
    /// tooltip, the dashboard header and `--status`. For every state but
    /// armed, the detail says why the machine is not fully protected.
    pub fn title_and_detail(&self) -> (String, String) {
        match self {
            Protection::Down { stalled: false } => (
                "Daemon not running".into(),
                "no answer on the control socket".into(),
            ),
            Protection::Down { stalled: true } => (
                "Daemon not polling".into(),
                "the socket answers but the poll loop has stopped".into(),
            ),
            Protection::Disarmed { secs_left } => (
                "Disarmed".into(),
                format!("re-arms in {}", format_duration(*secs_left)),
            ),
            Protection::KillPending {
                reason, secs_left, ..
            } => (format!("Kill in {secs_left} s"), reason.clone()),
            Protection::DryRun => (
                "Dry run".into(),
                "violations are logged, nothing is killed".into(),
            ),
            Protection::Learning { secs_left: None } => (
                "Learning".into(),
                "violations are logged, nothing is killed".into(),
            ),
            Protection::Learning {
                secs_left: Some(secs),
            } => (
                "Learning".into(),
                format!(
                    "nothing is killed, enforces again in {}",
                    format_duration(*secs)
                ),
            ),
            Protection::Pairing { secs_left } => (
                "Pairing".into(),
                format!(
                    "the next new device is allowed, {} left",
                    format_duration(*secs_left)
                ),
            ),
            Protection::Degraded { buses } => ("Degraded".into(), degraded_detail(buses)),
            Protection::Starting => ("Starting".into(), "the first poll has not finished".into()),
            Protection::Armed => ("Armed".into(), "enforce mode".into()),
        }
    }

    /// Every state but armed: a change on some bus would not kill the machine
    /// right now, or it is about to go down.
    pub fn needs_attention(&self) -> bool {
        *self != Protection::Armed
    }
}

/// Why a degraded daemon is degraded, naming the buses in each state.
fn degraded_detail(buses: &[(&str, BusState)]) -> String {
    let named = |wanted: BusState| -> Vec<&str> {
        buses
            .iter()
            .filter(|(_, state)| *state == wanted)
            .map(|(label, _)| *label)
            .collect()
    };
    let mut parts = Vec::new();
    let logged = named(BusState::MonitorOnly);
    if !logged.is_empty() {
        parts.push(format!("changes on {} are only logged", and_list(&logged)));
    }
    let no_baseline = named(BusState::NoBaseline);
    if !no_baseline.is_empty() {
        parts.push(format!("no baseline for {}", and_list(&no_baseline)));
    }
    // Only the power bus reads blind.
    if !named(BusState::Blind).is_empty() {
        parts.push("pulling the charger is not seen".to_string());
    }
    parts.join(", ")
}

/// `a`, `a and b`, `a, b and c`.
fn and_list(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => one.to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// A status response's `data` as the lines `--status` prints. Kept apart from
/// the printing so the wording is testable.
fn format_status(data: &serde_json::Value) -> String {
    let u64_of = |key: &str| data.get(key).and_then(|v| v.as_u64());
    let mut out = Vec::new();

    let (title, detail) = Protection::from_status(Some(data)).title_and_detail();
    out.push(format!("Protection: {title}, {detail}"));

    let armed = data.get("armed").and_then(|v| v.as_bool()).unwrap_or(false);
    let mode = data
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let status_str = if armed { "armed" } else { "disarmed" };
    out.push(format!("Status:     {status_str} ({mode} mode)"));

    if let Some(secs) = u64_of("uptime_secs") {
        out.push(format!("Uptime:     {}", format_duration(secs)));
    }
    if let Some(secs) = u64_of("disarm_remaining_secs")
        && secs > 0
    {
        out.push(format!("Re-arms in: {}", format_duration(secs)));
    }
    if let Some(secs) = u64_of("learn_remaining_secs") {
        out.push(format!("Learn ends: in {}", format_duration(secs)));
    }
    if data.get("dry_run").and_then(|v| v.as_bool()) == Some(true) {
        out.push("Dry run:    yes, violations are logged but nothing is killed".to_string());
    }
    if data.get("kill_started").and_then(|v| v.as_bool()) == Some(true) {
        out.push("Kill:       started, the machine is going down".to_string());
    }
    // An older daemon sends neither field and gets no line.
    let str_of = |key: &str| data.get(key).and_then(|v| v.as_str());
    if data.get("state_saved").and_then(|v| v.as_bool()) == Some(false) {
        let why = str_of("state_not_saved_reason").unwrap_or("not saved");
        out.push(format!("Saved:      {why}"));
    }
    let start_reason = str_of("state_start_reason").unwrap_or("");
    match str_of("state_start") {
        Some("loaded") => out.push("Started:    from the saved state".to_string()),
        Some("unreadable") => out.push(format!(
            "Started:    with fresh baselines, the saved state was not loaded: {start_reason}"
        )),
        Some("fresh") if start_reason != "no saved state" => {
            out.push(format!("Started:    with fresh baselines: {start_reason}"))
        }
        _ => {}
    }
    if let Some(pending) = data.get("pending_violation").filter(|v| v.is_object()) {
        let bus = pending
            .get("bus")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let reason = pending.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        let secs = pending
            .get("secs_left")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        out.push(format!(
            "Pending:    {bus} violation in {}: {reason}",
            format_duration(secs)
        ));
    }

    let usb = u64_of("usb_devices").unwrap_or(0);
    let tb = u64_of("thunderbolt_devices").unwrap_or(0);
    let sd = u64_of("sdcard_devices").unwrap_or(0);
    let pci = u64_of("pci_devices").unwrap_or(0);
    out.push(format!(
        "Devices:    {usb} USB IDs, {tb} Thunderbolt, {sd} SD card, {pci} PCI"
    ));

    // The tray counts the same buses. Without `bus_states` the config flag is
    // all there is to go by.
    let watching: Vec<&str> = BUSES
        .iter()
        .filter(|(key, _)| match BusState::of(data.get("bus_states"), key) {
            Some(state) => state == BusState::Watching,
            None => data.get(*key).and_then(|v| v.as_bool()) == Some(true),
        })
        .map(|(_, label)| *label)
        .collect();
    if !watching.is_empty() {
        out.push(format!("Watching:   {}", watching.join(", ")));
    }
    let waiting: Vec<String> = BUSES
        .iter()
        .filter(|(key, _)| BusState::of(data.get("bus_states"), key) == Some(BusState::Waiting))
        .map(|&(key, label)| match key {
            "power_watching" => format!("{label} until AC is connected"),
            "lid_watching" => format!("{label} until the lid is opened"),
            _ => label.to_string(),
        })
        .collect();
    if !waiting.is_empty() {
        out.push(format!("Waiting:    {}", waiting.join(", ")));
    }
    // Printed as the daemon spells them, so a state this client does not know
    // still shows. A daemon older than `bus_states` gets no Buses block.
    let states: Vec<(&str, &str)> = BUSES
        .iter()
        .filter_map(|&(key, label)| {
            let state = data.get("bus_states")?.get(bus_state_key(key))?.as_str()?;
            Some((label, state))
        })
        .collect();
    let width = states
        .iter()
        .map(|(label, _)| label.len())
        .max()
        .unwrap_or(0);
    for (i, (label, state)) in states.iter().enumerate() {
        let head = if i == 0 { "Buses:" } else { "" };
        out.push(format!("{head:<12}{label:<width$}  {state}"));
    }
    if let Some(secs) = u64_of("pairing_window_secs_left") {
        out.push(format!(
            "Pairing:    window closes in {}",
            format_duration(secs)
        ));
    }
    let allowed = allowance_list(data);
    if !allowed.is_empty() {
        let selectors: Vec<_> = allowed
            .iter()
            .map(|a| escaped(text(a, "selector")))
            .collect();
        out.push(format!("Allowances: {}", selectors.join(", ")));
    }

    let mut live = Vec::new();
    match data.get("power_state").and_then(|v| v.as_str()) {
        Some("ac") => live.push("on AC".to_string()),
        Some("battery") => live.push("on battery".to_string()),
        Some(other) => live.push(format!("power {other}")),
        None => {}
    }
    if let Some(lid) = data.get("lid_state").and_then(|v| v.as_str()) {
        live.push(format!("lid {lid}"));
    }
    match u64_of("network_links_down") {
        Some(0) => live.push("all links up".to_string()),
        Some(n) => live.push(format!("{n} link(s) down")),
        None => {}
    }
    if !live.is_empty() {
        out.push(format!("Live:       {}", live.join(", ")));
    }

    out.push(format!(
        "Violations: {}",
        u64_of("violations_logged").unwrap_or(0)
    ));
    if let Some(ms) = u64_of("last_poll_ms_ago") {
        out.push(format!("Last poll:  {ms}ms ago"));
    }
    out.join("\n")
}

/// A string field of one allowance entry, or "" when it is absent or null.
fn text<'a>(entry: &'a serde_json::Value, key: &str) -> &'a str {
    entry.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

/// The `allowances` array of a status response's data, empty when absent.
fn allowance_list(data: &serde_json::Value) -> &[serde_json::Value] {
    data.get("allowances")
        .and_then(|v| v.as_array())
        .map_or(&[], |v| v.as_slice())
}

/// What `--allowances` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowanceOutput {
    /// A human table.
    Table,
    /// The raw array from the status response.
    Json,
    /// Config that makes the current allowances permanent.
    Toml,
    /// The same, as NixOS module settings.
    Nix,
}

/// `--for` takes `30s`, `10m`, `2h`, or a bare number of seconds.
pub fn parse_duration_secs(input: &str) -> Result<u64, String> {
    let s = input.trim();
    let bad = || format!("'{input}' is not a duration like 30s, 10m or 2h");
    let (digits, unit) = match s.as_bytes().last() {
        Some(b's') => (&s[..s.len() - 1], 1),
        Some(b'm') => (&s[..s.len() - 1], 60),
        Some(b'h') => (&s[..s.len() - 1], 3600),
        _ => (s, 1),
    };
    let n: u64 = digits.trim().parse().map_err(|_| bad())?;
    n.checked_mul(unit).ok_or_else(bad)
}

/// Ask the daemon for its status and print the allowances out of it. Listing
/// needs no command of its own.
pub fn print_allowances(socket_path: &Path, output: AllowanceOutput) -> Result<(), String> {
    let resp = send_request(socket_path, &serde_json::json!({"command": "status"}))?;
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err(resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error")
            .to_string());
    }
    let data = resp.get("data").cloned().unwrap_or(serde_json::Value::Null);
    print!("{}", render_allowances(allowance_list(&data), output));
    Ok(())
}

/// The allowance array in the shape the caller asked for.
fn render_allowances(list: &[serde_json::Value], output: AllowanceOutput) -> String {
    match output {
        AllowanceOutput::Json => {
            serde_json::to_string_pretty(list).unwrap_or_else(|_| "[]".to_string()) + "\n"
        }
        AllowanceOutput::Table => allowance_table(list),
        AllowanceOutput::Toml => allowance_toml(&by_bus(list)),
        AllowanceOutput::Nix => allowance_nix(&by_bus(list)),
    }
}

fn allowance_table(list: &[serde_json::Value]) -> String {
    if list.is_empty() {
        return "No allowances.\n".to_string();
    }
    let width = list
        .iter()
        .map(|a| text(a, "selector").len())
        .chain([8])
        .max()
        .unwrap_or(8);
    let mut out = format!(
        "{:<width$}  {:<8}  {:<9}  {:<9}  NAME\n",
        "SELECTOR", "GRANTED", "AGE", "EXPIRES"
    );
    for a in list {
        let expires = match a.get("expires_in_secs").and_then(|v| v.as_u64()) {
            Some(secs) => format_duration(secs),
            None => "never".to_string(),
        };
        let age = format_duration(a.get("age_secs").and_then(|v| v.as_u64()).unwrap_or(0));
        let row = format!(
            "{:<width$}  {:<8}  {:<9}  {:<9}  {}",
            text(a, "selector"),
            text(a, "granted_by"),
            age,
            expires,
            text(a, "name"),
        );
        out.push_str(&escaped(&row));
        out.push('\n');
    }
    out
}

/// The allowances split per bus, in the shapes the config emitters take. An
/// entry whose selector does not parse is skipped: it came from a daemon that
/// knows a bus this client does not.
#[derive(Default)]
struct ByBus {
    usb: Vec<UsbDeviceInfo>,
    thunderbolt: Vec<ThunderboltDeviceInfo>,
    sdcard: Vec<SdCardDeviceInfo>,
    pci: Vec<String>,
    display: Vec<String>,
}

fn by_bus(list: &[serde_json::Value]) -> ByBus {
    let mut out = ByBus::default();
    for entry in list {
        let name = text(entry, "name");
        let name = (!name.is_empty()).then(|| name.to_string());
        match text(entry, "selector").parse::<DeviceRef>() {
            Ok(DeviceRef::Usb(id)) => out.usb.push(UsbDeviceInfo {
                vendor_id: id.vendor_id,
                product_id: id.product_id,
                product: name,
                ..Default::default()
            }),
            Ok(DeviceRef::Thunderbolt(id)) => out.thunderbolt.push(ThunderboltDeviceInfo {
                unique_id: id.unique_id,
                device_name: name,
                ..Default::default()
            }),
            Ok(DeviceRef::SdCard(id)) => out.sdcard.push(SdCardDeviceInfo {
                serial: id.serial,
                name,
                ..Default::default()
            }),
            Ok(DeviceRef::Pci(selector)) => out.pci.push(selector),
            Ok(DeviceRef::Display(id)) => out.display.push(id.selector()),
            Err(_) => continue,
        }
    }
    out
}

/// Config that makes the allowances permanent, through the same emitters
/// `--generate-whitelist` uses, so the same device produces the same line.
/// A bus with nothing allowed emits nothing: an empty section pasted
/// into a config would erase the whitelist that is already there.
fn allowance_toml(bus: &ByBus) -> String {
    let mut out = String::new();
    if !bus.usb.is_empty() {
        out.push_str(&usb::generate_whitelist_toml(&bus.usb));
    }
    if !bus.thunderbolt.is_empty() {
        out.push_str(&thunderbolt::generate_thunderbolt_whitelist_toml(
            &bus.thunderbolt,
        ));
    }
    if !bus.sdcard.is_empty() {
        out.push_str(&sdcard::generate_sdcard_whitelist_toml(&bus.sdcard));
    }
    if !bus.pci.is_empty() {
        out.push_str("\n[pci]\nignore = [\n");
        for selector in &bus.pci {
            out.push_str(&format!("    {},\n", toml_string(selector)));
        }
        out.push_str("]\n");
    }
    out.push_str(&display_note(bus, "# "));
    out
}

/// The same as NixOS module settings, since the config on NixOS is a read-only
/// store path and the TOML cannot be edited in place.
fn allowance_nix(bus: &ByBus) -> String {
    let mut out = String::new();
    let usb: Vec<String> = bus
        .usb
        .iter()
        .map(|d| {
            nix_item(
                &format!(
                    "vendor_id = {}; product_id = {}; count = 1;",
                    nix_string(&d.vendor_id),
                    nix_string(&d.product_id)
                ),
                d.product.as_deref(),
            )
        })
        .collect();
    // A value Nix cannot quote would carry its control character to the
    // terminal. Its device is left out, and a comment at the end says why.
    let (thunderbolt, thunderbolt_left_out): (Vec<_>, Vec<_>) = bus
        .thunderbolt
        .iter()
        .partition(|d| nix_can_quote(&d.unique_id));
    let (sdcard, sdcard_left_out): (Vec<_>, Vec<_>) =
        bus.sdcard.iter().partition(|d| nix_can_quote(&d.serial));
    let thunderbolt: Vec<String> = thunderbolt
        .iter()
        .map(|d| {
            nix_item(
                &format!("unique_id = {};", nix_string(&d.unique_id)),
                d.device_name.as_deref(),
            )
        })
        .collect();
    let sdcard: Vec<String> = sdcard
        .iter()
        .map(|d| {
            nix_item(
                &format!("serial = {};", nix_string(&d.serial)),
                d.name.as_deref(),
            )
        })
        .collect();
    let pci: Vec<String> = bus.pci.iter().map(|s| nix_string(s)).collect();

    for (path, items) in [
        ("whitelist.devices", &usb),
        ("thunderbolt_whitelist.devices", &thunderbolt),
        ("sdcard_whitelist.devices", &sdcard),
        ("pci.ignore", &pci),
    ] {
        if items.is_empty() {
            continue;
        }
        out.push_str(&format!("services.plugkill.settings.{path} = [\n"));
        for item in items {
            out.push_str(&format!("  {item}\n"));
        }
        out.push_str("];\n");
    }
    let left_out = thunderbolt_left_out
        .iter()
        .map(|d| format!("thunderbolt:{}", d.unique_id))
        .chain(
            sdcard_left_out
                .iter()
                .map(|d| format!("sdcard:{}", d.serial)),
        );
    for selector in left_out {
        out.push_str(&format!(
            "# not written: {} holds a control character Nix cannot quote\n",
            escaped(&selector)
        ));
    }
    out.push_str(&display_note(bus, "# "));
    out
}

fn nix_item(fields: &str, name: Option<&str>) -> String {
    match name {
        Some(name) => format!("{{ {fields} }}  # {}", escaped(name)),
        None => format!("{{ {fields} }}"),
    }
}

/// A display allowance names a monitor, and the config only knows connector
/// names, so there is nothing to paste. Say so rather than drop it silently.
fn display_note(bus: &ByBus, comment: &str) -> String {
    if bus.display.is_empty() {
        return String::new();
    }
    format!(
        "\n{comment}no config form for the allowed monitor(s) {}: the display bus\n\
         {comment}matches monitors at runtime, and [display] ignore takes connector names.\n",
        bus.display.join(", ")
    )
}

/// Render a successful response envelope. `send_command` has already turned an
/// `ok: false` envelope into an error, so only the success shapes get here.
fn print_human_response(line: &str) {
    print!("{}", human_response(line));
}

/// What `print_human_response` prints. The message of `allow`, `allow_last`
/// and `revoke` holds a selector, and a Thunderbolt or SD selector is text
/// the device reported.
fn human_response(line: &str) -> String {
    let Ok(resp) = serde_json::from_str::<serde_json::Value>(line) else {
        return format!("{line}\n");
    };

    let Some(data) = resp.get("data") else {
        return "OK\n".to_string();
    };

    if data.get("armed").and_then(|v| v.as_bool()).is_some() {
        return format!("{}\n", format_status(data));
    }

    if let Some(msg) = data.get("message").and_then(|v| v.as_str()) {
        return format!("{}\n", escaped(msg));
    }

    serde_json::to_string_pretty(data)
        .map(|pretty| pretty + "\n")
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use tempfile::TempDir;

    #[test]
    fn test_kill_request_deserializes() {
        // Exactly the bytes plugkill-relay's trigger::trigger_local_kill sends.
        let line = r#"{"command":"kill","reason":"peer alpha lost AC power"}"#;
        let req: Request = serde_json::from_str(line).unwrap();
        let Request::Kill { reason } = req else {
            panic!("expected Request::Kill");
        };
        assert_eq!(reason, "peer alpha lost AC power");
    }

    #[test]
    fn test_kill_request_requires_reason() {
        let err = serde_json::from_str::<Request>(r#"{"command":"kill"}"#).unwrap_err();
        assert!(err.to_string().contains("reason"));
    }

    /// The tray sends `learn` with no duration, `--learn` alone sends a null
    /// one and `--learn 600` sends 600.
    #[test]
    fn test_learn_request_deserializes_with_and_without_a_duration() {
        let plain: Request = serde_json::from_str(r#"{"command":"learn"}"#).unwrap();
        assert!(matches!(plain, Request::Learn { timeout_secs: None }));
        let null: Request =
            serde_json::from_str(r#"{"command":"learn","timeout_secs":null}"#).unwrap();
        assert!(matches!(null, Request::Learn { timeout_secs: None }));
        let timed: Request =
            serde_json::from_str(r#"{"command":"learn","timeout_secs":600}"#).unwrap();
        assert!(matches!(
            timed,
            Request::Learn {
                timeout_secs: Some(600)
            }
        ));
    }

    /// Serve exactly one request on a fresh socket and answer with `response`.
    /// The TempDir is returned so the caller keeps the socket alive.
    fn serve_once(response: &'static str) -> (TempDir, std::path::PathBuf) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("plugkill.sock");
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut req = String::new();
            BufReader::new(&stream).read_line(&mut req).unwrap();
            let mut writer = &stream;
            writeln!(writer, "{response}").unwrap();
            writer.flush().unwrap();
        });
        (dir, path)
    }

    #[test]
    fn test_send_command_errors_on_not_ok_envelope() {
        let (_dir, path) = serve_once(r#"{"ok":false,"error":"timeout_secs must be > 0"}"#);
        let req = serde_json::json!({"command": "disarm", "timeout_secs": 0});

        let err = send_command(&path, &req, false).unwrap_err();

        assert_eq!(err, "timeout_secs must be > 0");
    }

    #[test]
    fn test_send_command_accepts_ok_envelope() {
        let (_dir, path) = serve_once(r#"{"ok":true,"data":{"message":"disarmed for 60s"}}"#);
        let req = serde_json::json!({"command": "disarm", "timeout_secs": 60});

        assert!(send_command(&path, &req, false).is_ok());
    }

    /// The daemon answers `allow` and `allow_last` with `allowed <selector>`
    /// and `revoke` with `revoked <selector>`.
    #[test]
    fn test_human_response_shows_control_characters_in_a_message_as_text() {
        let shown = |message: &str| {
            human_response(
                &serde_json::json!({"ok": true, "data": {"message": message}}).to_string(),
            )
        };

        assert_eq!(shown("allowed usb:1d6b:0002"), "allowed usb:1d6b:0002\n");
        assert_eq!(
            shown("revoked sdcard:0xdead\nbeef\u{1b}[2J"),
            "revoked sdcard:0xdead\\nbeef\\x1b[2J\n"
        );
    }

    /// One entry of a `violations` reply, recorded `age` seconds before 10000.
    fn violation(
        standing: bool,
        age: u64,
        bus: &str,
        selector: Option<&str>,
        name: Option<&str>,
        message: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "at_unix": 10_000 - age,
            "bus": bus,
            "selector": selector,
            "name": name,
            "message": message,
            "standing": standing,
            "appeared": true,
        })
    }

    /// The README shows this output.
    #[test]
    fn test_violation_lines_print_one_line_per_entry_in_the_order_of_the_reply() {
        let data = serde_json::json!({
            "violations": [
                violation(true, 2, "usb", Some("usb:0951:1666"), Some("DataTraveler 3.0"),
                    "USB VIOLATION: unauthorized device added: 0951:1666 [DataTraveler 3.0]"),
                violation(false, 3725, "lid", None, None, "LID VIOLATION: laptop lid closed"),
                violation(false, 40, "display", Some("display:DEL:a0b1:12345"), Some("DELL U2720Q"),
                    "DISPLAY VIOLATION: DP-1 connected"),
            ],
            "not_listed": {"usb": 4},
        });

        assert_eq!(
            violation_lines(&data, 10_000),
            "stands  seen 2s ago        usb:0951:1666           \
             USB VIOLATION: unauthorized device added: 0951:1666 [DataTraveler 3.0]\n\
             gone    seen 1h 2m 5s ago  lid                     LID VIOLATION: laptop lid closed\n\
             gone    seen 40s ago       display:DEL:a0b1:12345  \
             DISPLAY VIOLATION: DP-1 connected [DELL U2720Q]\n\
             USB: 4 more changes not listed\n"
        );
    }

    #[test]
    fn test_violation_lines_say_so_when_there_are_none() {
        let data = serde_json::json!({"violations": [], "not_listed": {}});
        assert_eq!(
            violation_lines(&data, 10_000),
            "No violations since the daemon started.\n"
        );
    }

    #[test]
    fn test_violation_lines_end_with_a_line_for_each_bus_with_changes_not_listed() {
        let data = serde_json::json!({
            "violations": [violation(true, 0, "sdcard", Some("sdcard:0x1"), None, "SD CARD VIOLATION")],
            "not_listed": {"sdcard": 1, "pci": 9},
        });
        let text = violation_lines(&data, 10_000);
        let lines: Vec<&str> = text.lines().collect();

        assert_eq!(lines.len(), 3, "{text}");
        assert!(lines[0].starts_with("stands"), "{text}");
        assert!(
            lines.contains(&"SD card: 1 more change not listed"),
            "{text}"
        );
        assert!(lines.contains(&"PCI: 9 more changes not listed"), "{text}");
    }

    /// The name, the selector and the message are text a device reported.
    #[test]
    fn test_violation_lines_show_control_characters_as_text() {
        let data = serde_json::json!({
            "violations": [
                violation(true, 0, "thunderbolt", Some("thunderbolt:ab\u{1b}[2Kcd"),
                    Some("Dock\nusb:dead:beef"), "THUNDERBOLT VIOLATION: new\ndevice"),
                violation(false, 0, "thunderbolt", Some("thunderbolt:ef\ngh"),
                    Some("Drive\u{1b}]0;x"), "THUNDERBOLT VIOLATION: gone"),
            ],
            "not_listed": {},
        });
        let text = violation_lines(&data, 10_000);
        let lines: Vec<&str> = text.lines().collect();

        assert_eq!(lines.len(), 2, "one line per entry: {text}");
        assert!(lines[0].contains("thunderbolt:ab\\x1b[2Kcd"), "{text}");
        assert!(lines[0].contains("[Dock\\nusb:dead:beef]"), "{text}");
        assert!(lines[0].contains("new\\ndevice"), "{text}");
        assert!(lines[1].contains("thunderbolt:ef\\ngh"), "{text}");
        assert!(lines[1].contains("[Drive\\x1b]0;x]"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text:?}");
    }

    #[test]
    fn test_violations_json_is_the_reply_as_it_came() {
        let reply = serde_json::json!({"ok": true, "data": {
            "violations": [violation(true, 5, "usb", Some("usb:0951:1666"), None, "USB VIOLATION")],
            "not_listed": {"usb": 2},
        }});

        let printed = violations_output(&reply.to_string(), true, 10_000).unwrap();

        assert_eq!(printed, json_text(&reply.to_string()));
        let back: serde_json::Value = serde_json::from_str(&printed).unwrap();
        assert_eq!(back, reply);
    }

    /// The caller exits with 1 on an error.
    #[test]
    fn test_print_violations_returns_the_error_of_the_daemon() {
        let (_dir, path) = serve_once(r#"{"ok":false,"error":"nope"}"#);
        assert_eq!(print_violations(&path, false).unwrap_err(), "nope");
        let (_dir, path) = serve_once(r#"{"ok":false,"error":"nope"}"#);
        assert_eq!(print_violations(&path, true).unwrap_err(), "nope");

        let dir = TempDir::new().unwrap();
        assert!(print_violations(&dir.path().join("none.sock"), false).is_err());
    }

    #[test]
    fn test_print_violations_accepts_an_empty_list() {
        let (_dir, path) = serve_once(r#"{"ok":true,"data":{"violations":[],"not_listed":{}}}"#);
        assert!(print_violations(&path, false).is_ok());
    }

    #[test]
    fn test_send_request_returns_whole_envelope() {
        let (_dir, path) = serve_once(r#"{"ok":false,"error":"nope"}"#);
        let req = serde_json::json!({"command": "kill", "reason": "test"});

        // send_request must not judge the envelope: the relay reads resp["ok"].
        let resp = send_request(&path, &req).unwrap();

        assert_eq!(resp["ok"], serde_json::Value::Bool(false));
        assert_eq!(resp["error"], "nope");
    }

    #[test]
    fn test_only_gated_commands_wait_for_a_password() {
        for command in GATED_COMMANDS {
            let req = serde_json::json!({"command": command, "timeout_secs": 60});
            assert_eq!(read_timeout(&req), AUTH_READ_TIMEOUT, "{command}");
        }
        for command in ["status", "devices", "arm", "enforce", "kill"] {
            let req = serde_json::json!({"command": command});
            assert_eq!(read_timeout(&req), READ_TIMEOUT, "{command}");
        }
        // Nothing recognisable waits the long time either.
        assert_eq!(read_timeout(&serde_json::json!({})), READ_TIMEOUT);
    }

    #[test]
    fn test_format_duration_units() {
        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(45), "45s");
        assert_eq!(format_duration(90), "1m 30s");
        assert_eq!(format_duration(3725), "1h 2m 5s");
    }

    #[test]
    fn test_format_status_keeps_the_existing_lines() {
        let data = serde_json::json!({
            "armed": true, "mode": "enforce", "uptime_secs": 65,
            "usb_devices": 3, "thunderbolt_devices": 0, "sdcard_devices": 0, "pci_devices": 12,
            "usb_watching": true, "violations_logged": 0, "last_poll_ms_ago": 120
        });

        assert_eq!(
            format_status(&data),
            "Protection: Armed, enforce mode\n\
             Status:     armed (enforce mode)\n\
             Uptime:     1m 5s\n\
             Devices:    3 USB IDs, 0 Thunderbolt, 0 SD card, 12 PCI\n\
             Watching:   USB\n\
             Violations: 0\n\
             Last poll:  120ms ago"
        );
    }

    /// The line shows while disarmed or in a dry run as well, where the first
    /// line names that state.
    #[test]
    fn test_format_status_says_when_learn_mode_ends() {
        let data = serde_json::json!({
            "armed": true, "mode": "learn", "uptime_secs": 65, "learn_remaining_secs": 3123,
            "usb_devices": 3, "thunderbolt_devices": 0, "sdcard_devices": 0, "pci_devices": 12,
            "usb_watching": true, "violations_logged": 2, "last_poll_ms_ago": 120
        });
        assert_eq!(
            format_status(&data),
            "Protection: Learning, nothing is killed, enforces again in 52m 3s\n\
             Status:     armed (learn mode)\n\
             Uptime:     1m 5s\n\
             Learn ends: in 52m 3s\n\
             Devices:    3 USB IDs, 0 Thunderbolt, 0 SD card, 12 PCI\n\
             Watching:   USB\n\
             Violations: 2\n\
             Last poll:  120ms ago"
        );

        let disarmed = format_status(&serde_json::json!({
            "armed": false, "mode": "learn", "dry_run": true,
            "disarm_remaining_secs": 252, "learn_remaining_secs": 3123
        }));
        let lines: Vec<&str> = disarmed.lines().collect();
        assert_eq!(
            lines[..5],
            [
                "Protection: Disarmed, re-arms in 4m 12s",
                "Status:     disarmed (learn mode)",
                "Re-arms in: 4m 12s",
                "Learn ends: in 52m 3s",
                "Dry run:    yes, violations are logged but nothing is killed",
            ],
            "{disarmed}"
        );

        for data in [
            serde_json::json!({"armed": true, "mode": "learn", "learn_remaining_secs": null}),
            serde_json::json!({"armed": true, "mode": "learn"}),
        ] {
            let out = format_status(&data);
            assert!(!out.contains("Learn ends:"), "{out}");
        }
    }

    /// A bus the config switches on is not necessarily compared against
    /// anything, so `--status` gives every bus its `bus_states` value, says
    /// in the first line which ones are not enforced and leaves them out of
    /// the Watching line.
    #[test]
    fn test_format_status_lists_every_bus_with_its_state() {
        let data = serde_json::json!({
            "armed": true, "mode": "enforce", "last_poll_ms_ago": 120,
            "usb_watching": true, "pci_watching": true, "display_watching": true,
            "bus_states": {
                "usb": "no_baseline", "thunderbolt": "off", "sdcard": "off", "power": "off",
                "network": "off", "lid": "off", "pci": "monitor_only", "display": "watching"
            }
        });

        let out = format_status(&data);

        assert!(
            out.starts_with(
                "Protection: Degraded, changes on PCI are only logged, no baseline for USB\n"
            ),
            "{out}"
        );
        assert!(out.contains("Watching:   Display\n"), "{out}");
        let buses: Vec<&str> = out
            .lines()
            .skip_while(|l| !l.starts_with("Buses:"))
            .collect();
        assert_eq!(
            buses[..8],
            [
                "Buses:      USB           no_baseline",
                "            Thunderbolt   off",
                "            SD card       off",
                "            Power supply  off",
                "            Network       off",
                "            Lid           off",
                "            PCI           monitor_only",
                "            Display       watching",
            ],
            "{out}"
        );
    }

    /// An older daemon sends no `bus_states`: the output is what it was
    /// before, with the state on top, and nothing reads as degraded.
    #[test]
    fn test_format_status_without_bus_states_still_prints() {
        let data = serde_json::json!({
            "armed": true, "mode": "enforce", "last_poll_ms_ago": 120,
            "usb_watching": true, "pci_watching": true
        });

        let out = format_status(&data);

        assert!(
            out.starts_with("Protection: Armed, enforce mode\n"),
            "{out}"
        );
        assert!(out.contains("Watching:   USB, PCI"), "{out}");
        assert!(!out.contains("Buses:"), "{out}");
    }

    #[test]
    fn test_format_status_shows_dry_run_pending_and_live_readings() {
        let data = serde_json::json!({
            "armed": true, "mode": "enforce", "dry_run": true,
            "pending_violation": {"bus": "power", "reason": "AC power removed", "secs_left": 23},
            "power_state": "battery", "lid_state": "open", "network_links_down": 0,
            "usb_devices": 0, "thunderbolt_devices": 0, "sdcard_devices": 0, "pci_devices": 0,
            "violations_logged": 0
        });

        let out = format_status(&data);

        assert!(
            out.contains("Dry run:    yes, violations are logged but nothing is killed"),
            "{out}"
        );
        assert!(
            out.contains("Pending:    power violation in 23s: AC power removed"),
            "{out}"
        );
        assert!(
            out.contains("Live:       on battery, lid open, all links up"),
            "{out}"
        );
    }

    #[test]
    fn test_format_status_says_when_the_kill_started() {
        let started = format_status(&serde_json::json!({"armed": true, "kill_started": true}));
        let idle = format_status(&serde_json::json!({"armed": true, "kill_started": false}));

        assert!(
            started.contains("Kill:       started, the machine is going down"),
            "{started}"
        );
        assert!(!idle.contains("Kill:"), "{idle}");
    }

    #[test]
    fn test_format_status_says_what_the_start_did_and_when_the_state_is_not_saved() {
        let reason = "not saved: a crash now starts with a fresh baseline: disk full";
        let out = format_status(&serde_json::json!({
            "armed": true,
            "state_saved": false,
            "state_not_saved_reason": reason,
            "state_start": "unreadable",
            "state_start_reason": "malformed: expected value",
        }));
        assert!(out.contains(&format!("Saved:      {reason}")), "{out}");
        assert!(
            out.contains("the saved state was not loaded: malformed: expected value"),
            "{out}"
        );

        let loaded = format_status(&serde_json::json!({
            "armed": true, "state_saved": true, "state_start": "loaded",
        }));
        assert!(
            loaded.contains("Started:    from the saved state"),
            "{loaded}"
        );
        assert!(!loaded.contains("Saved:"), "{loaded}");

        for quiet in [
            serde_json::json!({"armed": true}),
            serde_json::json!({
                "armed": true, "state_saved": true,
                "state_start": "fresh", "state_start_reason": "no saved state",
            }),
        ] {
            let out = format_status(&quiet);
            assert!(
                !out.contains("Saved:") && !out.contains("Started:"),
                "{out}"
            );
        }
    }

    /// One JSON line for each allowance request. `for_secs` is optional, so
    /// the `pair` line parses without it.
    #[test]
    fn test_allowance_requests_deserialize() {
        let pair: Request = serde_json::from_str(r#"{"command":"pair","window_secs":60}"#).unwrap();
        assert!(matches!(
            pair,
            Request::Pair {
                window_secs: 60,
                for_secs: None
            }
        ));
        let last: Request =
            serde_json::from_str(r#"{"command":"allow_last","for_secs":null}"#).unwrap();
        assert!(matches!(last, Request::AllowLast { for_secs: None }));
        let allow: Request = serde_json::from_str(
            r#"{"command":"allow","selector":"usb:1d6b:0002","for_secs":600}"#,
        )
        .unwrap();
        let Request::Allow { selector, for_secs } = allow else {
            panic!("expected Request::Allow");
        };
        assert_eq!((selector.as_str(), for_secs), ("usb:1d6b:0002", Some(600)));
        assert!(
            serde_json::from_str::<Request>(r#"{"command":"allow"}"#).is_err(),
            "allow names its device"
        );
        let revoke: Request =
            serde_json::from_str(r#"{"command":"revoke","selector":"usb:1d6b:0002"}"#).unwrap();
        let Request::Revoke { selector } = revoke else {
            panic!("expected Request::Revoke");
        };
        assert_eq!(selector, "usb:1d6b:0002");
        assert!(matches!(
            serde_json::from_str(r#"{"command":"revoke_all"}"#).unwrap(),
            Request::RevokeAll
        ));
    }

    /// Why `allow` is a command of its own: a field `Request` does not know is
    /// dropped, so an `allow_last` with a `selector` is an `allow_last`, and a
    /// daemon from before `allow` would allow its own choice. A command it
    /// does not know it refuses, and nothing is allowed.
    #[test]
    fn test_a_selector_on_allow_last_is_dropped_and_an_unknown_command_is_refused() {
        let with_selector: Request = serde_json::from_str(
            r#"{"command":"allow_last","selector":"usb:1d6b:0002","for_secs":null}"#,
        )
        .unwrap();
        assert!(matches!(
            with_selector,
            Request::AllowLast { for_secs: None }
        ));

        let unknown = serde_json::from_str::<Request>(
            r#"{"command":"allow_by_name","selector":"usb:1d6b:0002"}"#,
        )
        .unwrap_err();
        assert!(unknown.to_string().contains("unknown variant"), "{unknown}");
    }

    /// Granting waits on a person at a password prompt, revoking does not.
    #[test]
    fn test_granting_waits_for_a_password_and_revoking_does_not() {
        for command in ["pair", "allow", "allow_last"] {
            let req = serde_json::json!({"command": command});
            assert_eq!(read_timeout(&req), AUTH_READ_TIMEOUT, "{command}");
        }
        for command in ["revoke", "revoke_all"] {
            let req = serde_json::json!({"command": command});
            assert_eq!(read_timeout(&req), READ_TIMEOUT, "{command}");
        }
        // Closing a window takes a permission away, so the daemon answers it
        // without a prompt and the client must not wait two minutes for one.
        assert_eq!(
            read_timeout(&serde_json::json!({"command": "pair", "window_secs": 0})),
            READ_TIMEOUT
        );
        assert_eq!(
            read_timeout(&serde_json::json!({"command": "pair", "window_secs": 300})),
            AUTH_READ_TIMEOUT
        );
    }

    #[test]
    fn test_parse_duration_secs_takes_suffixes_and_refuses_junk() {
        assert_eq!(parse_duration_secs("90"), Ok(90));
        assert_eq!(parse_duration_secs("30s"), Ok(30));
        assert_eq!(parse_duration_secs("10m"), Ok(600));
        assert_eq!(parse_duration_secs("2h"), Ok(7200));
        assert!(parse_duration_secs("soon").is_err());
        assert!(parse_duration_secs("-5").is_err());
        assert!(parse_duration_secs("").is_err());
    }

    fn allowance(selector: &str, name: &str, expires_in_secs: Option<u64>) -> serde_json::Value {
        serde_json::json!({
            "selector": selector,
            "bus": selector.split(':').next().unwrap(),
            "name": name,
            "granted_by": "paired",
            "age_secs": 312,
            "expires_in_secs": expires_in_secs,
        })
    }

    #[test]
    fn test_allowance_table_says_so_when_there_are_none() {
        assert_eq!(
            render_allowances(&[], AllowanceOutput::Table),
            "No allowances.\n"
        );
    }

    #[test]
    fn test_allowance_table_lists_one_per_row() {
        let list = [
            allowance("usb:1d6b:0002", "Kingston DataTraveler", None),
            allowance("pci:0000:01:00.0", "", Some(90)),
        ];

        let out = render_allowances(&list, AllowanceOutput::Table);
        let lines: Vec<&str> = out.lines().collect();

        assert!(lines[0].starts_with("SELECTOR"), "{out}");
        assert!(
            lines[1].contains("usb:1d6b:0002")
                && lines[1].contains("paired")
                && lines[1].contains("5m 12s")
                && lines[1].contains("never")
                && lines[1].contains("Kingston DataTraveler"),
            "{out}"
        );
        assert!(
            lines[2].contains("pci:0000:01:00.0") && lines[2].contains("1m 30s"),
            "{out}"
        );
        assert_eq!(lines.len(), 3, "{out}");
    }

    /// The TOML is the `--generate-whitelist` emitter's own text, so a
    /// device that was allowed and a device that was connected produce the
    /// same line. A bus with nothing allowed emits no section at all.
    #[test]
    fn test_allowance_toml_is_the_whitelist_emitter_text() {
        let list = [allowance("usb:1d6b:0002", "Kingston DataTraveler", None)];

        let out = render_allowances(&list, AllowanceOutput::Toml);

        let same = crate::usb::generate_whitelist_toml(&[UsbDeviceInfo {
            vendor_id: "1d6b".to_string(),
            product_id: "0002".to_string(),
            product: Some("Kingston DataTraveler".to_string()),
            ..Default::default()
        }]);
        assert_eq!(out, same);
        assert!(!out.contains("thunderbolt_whitelist"), "{out}");
        assert!(!out.contains("[pci]"), "{out}");
    }

    #[test]
    fn test_allowance_toml_carries_every_bus_it_can_express() {
        let list = [
            allowance("thunderbolt:uuid-aaa", "Dock", None),
            allowance("sdcard:0xdeadbeef", "SanDisk", None),
            allowance("pci:0000:01:00.0", "", None),
            allowance("display:SAM:772d:811021873", "U28E590", None),
        ];

        let out = render_allowances(&list, AllowanceOutput::Toml);

        assert!(out.contains("unique_id = \"uuid-aaa\""), "{out}");
        assert!(out.contains("serial = \"0xdeadbeef\""), "{out}");
        assert!(
            out.contains("[pci]\nignore = [\n    \"0000:01:00.0\",\n]"),
            "{out}"
        );
        // A monitor has no config form, so it is named rather than dropped.
        assert!(out.contains("# no config form"), "{out}");
        assert!(out.contains("SAM:772d:811021873"), "{out}");
    }

    #[test]
    fn test_allowance_nix_emits_module_settings() {
        let list = [
            allowance("usb:1d6b:0002", "Kingston DataTraveler", None),
            allowance("pci:0000:01:00.0", "", None),
        ];

        let out = render_allowances(&list, AllowanceOutput::Nix);

        assert!(
            out.contains(
                "services.plugkill.settings.whitelist.devices = [\n  { vendor_id = \"1d6b\"; \
                 product_id = \"0002\"; count = 1; }  # Kingston DataTraveler\n];"
            ),
            "{out}"
        );
        assert!(
            out.contains("services.plugkill.settings.pci.ignore = [\n  \"0000:01:00.0\"\n];"),
            "{out}"
        );
        assert!(!out.contains("sdcard_whitelist"), "{out}");
    }

    /// The text as the user pastes it into `configuration.nix`, layout and all.
    #[test]
    fn test_allowance_nix_whole_text_for_one_plain_device_per_bus() {
        let list = [
            allowance("usb:1d6b:0002", "Kingston DataTraveler", None),
            allowance("thunderbolt:uuid-aaa", "Dock", None),
            allowance("sdcard:0xdeadbeef", "SanDisk", None),
            allowance("pci:0000:01:00.0", "", None),
            allowance("display:SAM:772d:811021873", "U28E590", None),
        ];
        let nix = render_allowances(&list, AllowanceOutput::Nix);

        assert_eq!(
            nix,
            r#"services.plugkill.settings.whitelist.devices = [
  { vendor_id = "1d6b"; product_id = "0002"; count = 1; }  # Kingston DataTraveler
];
services.plugkill.settings.thunderbolt_whitelist.devices = [
  { unique_id = "uuid-aaa"; }  # Dock
];
services.plugkill.settings.sdcard_whitelist.devices = [
  { serial = "0xdeadbeef"; }  # SanDisk
];
services.plugkill.settings.pci.ignore = [
  "0000:01:00.0"
];

# no config form for the allowed monitor(s) SAM:772d:811021873: the display bus
# matches monitors at runtime, and [display] ignore takes connector names.
"#,
            "{nix}"
        );
    }

    #[test]
    fn test_allowance_json_is_the_raw_array() {
        let list = [allowance("usb:1d6b:0002", "Kingston DataTraveler", None)];

        let out = render_allowances(&list, AllowanceOutput::Json);

        let back: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        assert_eq!(back, list);
    }

    /// The name in a row is the one the device gave, handed back by the daemon.
    #[test]
    fn test_allowance_table_shows_control_characters_as_text() {
        let table = |name: &str| {
            render_allowances(
                &[allowance("usb:1d6b:0002", name, None)],
                AllowanceOutput::Table,
            )
        };
        let plain = table("Kingston DataTraveler");
        let odd = table("Kingston\nusb:dead:beef  paired\u{1b}[2K");

        assert_eq!(odd.lines().count(), plain.lines().count(), "{odd}");
        let row = odd.lines().nth(1).unwrap_or_default();
        assert!(
            row.contains("Kingston\\nusb:dead:beef") && row.contains("\\x1b[2K"),
            "{odd}"
        );
    }

    /// The selector was checked when it was parsed, and the emitter does not
    /// count on that: a quote or a backslash in it would end the string.
    #[test]
    fn test_allowance_toml_pci_selector_cannot_end_its_string() {
        let odd = "0000:01:00.0\"\\\n    \"0000:02:00.0\",";
        let toml_for = |selector: &str| {
            allowance_toml(&ByBus {
                pci: vec![selector.to_string(), "0000:03:00.0".to_string()],
                ..Default::default()
            })
        };
        let block = toml_for(odd);
        let plain = toml_for("0000:01:00.0");

        let config = crate::config::parse(&block).unwrap_or_else(|e| panic!("{e}\n{block}"));
        assert_eq!(config.pci.ignore, [odd, "0000:03:00.0"], "{block}");
        assert_eq!(block.lines().count(), plain.lines().count(), "{block}");
    }

    /// In Nix a newline ends the comment, and what follows it would be code
    /// in the user's `configuration.nix`.
    #[test]
    fn test_allowance_nix_name_cannot_add_a_line() {
        let nix = |name: &str| {
            render_allowances(
                &[allowance("usb:1d6b:0002", name, None)],
                AllowanceOutput::Nix,
            )
        };
        let plain = nix("Kingston DataTraveler");
        let odd = nix("Kingston\n];\nsystem.activationScripts.x = \"id\";\nx = [");

        assert_eq!(odd.lines().count(), plain.lines().count(), "{odd}");
        assert!(odd.contains("# Kingston\\n];\\nsystem"), "{odd}");
    }

    /// A quote, a backslash and `${` in a serial, evaluated by nix: the value
    /// read back is the serial that was put in.
    #[test]
    fn test_allowance_nix_serial_evaluates_to_itself() {
        let serial = "0x1234\"5678\\${builtins.currentTime}";
        let list = [allowance(&format!("sdcard:{serial}"), "SanDisk", None)];
        let nix = render_allowances(&list, AllowanceOutput::Nix);

        let Some(got) = nix_eval(&nix) else { return };
        assert_eq!(
            got.pointer("/services/plugkill/settings/sdcard_whitelist/devices/0/serial")
                .and_then(|v| v.as_str()),
            Some(serial),
            "{nix}"
        );
    }

    /// `nix` in braces, as nix reads it, or `None` where nix is not installed
    /// or cannot run here.
    fn nix_eval(nix: &str) -> Option<serde_json::Value> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("allowances.nix");
        std::fs::write(&path, format!("{{\n{nix}}}\n")).unwrap();
        let out = match std::process::Command::new("nix-instantiate")
            .args(["--eval", "--strict", "--json"])
            .arg(&path)
            .output()
        {
            Ok(out) => out,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => panic!("running nix-instantiate: {e}"),
        };
        let err = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            // As in config::emit: only a complaint about the text is a verdict.
            assert!(
                !err.contains("syntax error") && !err.contains("undefined variable"),
                "nix-instantiate rejected:\n{nix}\n{err}"
            );
            return None;
        }
        Some(serde_json::from_slice(&out.stdout).unwrap())
    }

    /// Nix has no escape for ESC or a C1 character, so the device is left out
    /// of what the user pastes, and the comment says which one.
    #[test]
    fn test_allowance_nix_leaves_out_a_value_nix_cannot_quote() {
        let list = [
            allowance("thunderbolt:uuid-aaa", "Dock", None),
            allowance("thunderbolt:uuid-\u{9b}2J", "Dock", None),
            allowance("sdcard:0xdeadbeef", "SanDisk", None),
            allowance("sdcard:\u{1b}[2J", "SanDisk", None),
        ];
        let nix = render_allowances(&list, AllowanceOutput::Nix);

        assert!(!nix.chars().any(|c| c.is_control() && c != '\n'), "{nix:?}");
        let not_written: Vec<&str> = nix
            .lines()
            .filter(|l| l.contains("# not written:"))
            .collect();
        assert_eq!(
            not_written,
            [
                "# not written: thunderbolt:uuid-\\u{9b}2J holds a control character Nix cannot quote",
                "# not written: sdcard:\\x1b[2J holds a control character Nix cannot quote",
            ],
            "{nix}"
        );
        let Some(got) = nix_eval(&nix) else { return };
        let settings = &got["services"]["plugkill"]["settings"];
        assert_eq!(
            settings["thunderbolt_whitelist"]["devices"],
            serde_json::json!([{"unique_id": "uuid-aaa"}]),
            "{nix}"
        );
        assert_eq!(
            settings["sdcard_whitelist"]["devices"],
            serde_json::json!([{"serial": "0xdeadbeef"}]),
            "{nix}"
        );
    }

    /// An empty list pasted into the config would replace the one there.
    #[test]
    fn test_allowance_nix_writes_no_list_for_a_bus_whose_every_device_is_left_out() {
        let list = [
            allowance("usb:1d6b:0002", "Kingston DataTraveler", None),
            allowance("sdcard:\u{1b}[2J", "SanDisk", None),
        ];
        let nix = render_allowances(&list, AllowanceOutput::Nix);

        assert!(!nix.contains("sdcard_whitelist"), "{nix}");
        assert!(
            nix.contains(
                "# not written: sdcard:\\x1b[2J holds a control character Nix cannot quote\n"
            ),
            "{nix}"
        );
        let Some(got) = nix_eval(&nix) else { return };
        let settings = &got["services"]["plugkill"]["settings"];
        assert_eq!(
            settings["whitelist"]["devices"][0]["vendor_id"], "1d6b",
            "{nix}"
        );
        assert_eq!(settings.get("sdcard_whitelist"), None, "{nix}");
    }

    /// A newline, a carriage return and a tab have an escape in Nix.
    #[test]
    fn test_allowance_nix_writes_a_serial_nix_can_quote() {
        let serial = "0x12\"34\\${x}\n\r\t56";
        let list = [allowance(&format!("sdcard:{serial}"), "SanDisk", None)];
        let nix = render_allowances(&list, AllowanceOutput::Nix);

        assert!(
            nix.starts_with("services.plugkill.settings.sdcard_whitelist.devices = [\n"),
            "{nix}"
        );
        assert!(!nix.contains("# not written"), "{nix}");
        let Some(got) = nix_eval(&nix) else { return };
        assert_eq!(
            got.pointer("/services/plugkill/settings/sdcard_whitelist/devices/0/serial")
                .and_then(|v| v.as_str()),
            Some(serial),
            "{nix}"
        );
    }

    #[test]
    fn test_format_status_shows_allowances_and_an_open_pairing_window() {
        let data = serde_json::json!({
            "armed": true, "mode": "enforce",
            "allowances": [allowance("usb:1d6b:0002", "Kingston DataTraveler", None)],
            "pairing_window_secs_left": 42,
            "violations_logged": 0
        });

        let out = format_status(&data);

        assert!(out.contains("Pairing:    window closes in 42s"), "{out}");
        assert!(out.contains("Allowances: usb:1d6b:0002"), "{out}");
    }

    /// A Thunderbolt or SD selector is text the device reported.
    #[test]
    fn test_format_status_shows_control_characters_in_a_selector_as_text() {
        let status = |selector: &str| {
            format_status(&serde_json::json!({
                "armed": true, "mode": "enforce",
                "allowances": [allowance(selector, "SanDisk", None)],
                "violations_logged": 0
            }))
        };
        let plain = status("sdcard:0xdeadbeef");
        let odd = status("sdcard:0xdead\nbeef\u{1b}[2J");

        assert_eq!(odd.lines().count(), plain.lines().count(), "{odd}");
        assert!(
            odd.lines()
                .any(|l| l == "Allowances: sdcard:0xdead\\nbeef\\x1b[2J"),
            "{odd}"
        );
    }

    /// A reply from an armed daemon in enforce mode that has polled and
    /// watches USB, with `extra` laid over it.
    fn reply(extra: serde_json::Value) -> serde_json::Value {
        let mut data = serde_json::json!({
            "armed": true, "mode": "enforce", "last_poll_ms_ago": 180, "usb_watching": true,
            "bus_states": {
                "usb": "watching", "thunderbolt": "off", "sdcard": "off", "power": "off",
                "network": "off", "lid": "off", "pci": "off", "display": "off"
            }
        });
        data.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        data
    }

    fn protection(extra: serde_json::Value) -> Protection {
        Protection::from_status(Some(&reply(extra)))
    }

    #[test]
    fn test_protection_without_an_answer_is_down() {
        assert_eq!(
            Protection::from_status(None::<&serde_json::Value>),
            Protection::Down { stalled: false }
        );
    }

    #[test]
    fn test_protection_disarmed() {
        assert_eq!(
            protection(serde_json::json!({"armed": false, "disarm_remaining_secs": 252})),
            Protection::Disarmed { secs_left: 252 }
        );
    }

    #[test]
    fn test_protection_stale_poll_is_down_stalled() {
        assert_eq!(
            protection(serde_json::json!({"last_poll_ms_ago": 45000})),
            Protection::Down { stalled: true }
        );
    }

    #[test]
    fn test_protection_enforce_with_a_grace_is_kill_pending() {
        assert_eq!(
            protection(serde_json::json!({
                "pending_violation": {"bus": "power", "reason": "AC power removed", "secs_left": 23}
            })),
            Protection::KillPending {
                bus: "power".into(),
                reason: "AC power removed".into(),
                secs_left: 23
            }
        );
    }

    #[test]
    fn test_protection_dry_run() {
        assert_eq!(
            protection(serde_json::json!({"dry_run": true})),
            Protection::DryRun
        );
    }

    #[test]
    fn test_protection_learning() {
        assert_eq!(
            protection(serde_json::json!({"mode": "learn", "learn_remaining_secs": 3123})),
            Protection::Learning {
                secs_left: Some(3123)
            }
        );
        assert_eq!(
            protection(serde_json::json!({"mode": "learn"})),
            Protection::Learning { secs_left: None }
        );
        assert_eq!(
            protection(serde_json::json!({"mode": "learn", "learn_remaining_secs": null})),
            Protection::Learning { secs_left: None }
        );
    }

    #[test]
    fn test_protection_pairing_window_open() {
        assert_eq!(
            protection(serde_json::json!({"pairing_window_secs_left": 42})),
            Protection::Pairing { secs_left: 42 }
        );
    }

    #[test]
    fn test_protection_degraded_by_a_monitor_only_or_a_baseline_less_bus() {
        assert_eq!(
            protection(
                serde_json::json!({"bus_states": {"usb": "watching", "pci": "monitor_only"}})
            ),
            Protection::Degraded {
                buses: vec![("PCI", BusState::MonitorOnly)]
            }
        );
        assert_eq!(
            protection(serde_json::json!({"bus_states": {"usb": "no_baseline", "lid": "off"}})),
            Protection::Degraded {
                buses: vec![("USB", BusState::NoBaseline)]
            }
        );
    }

    #[test]
    fn test_protection_starting_before_the_first_poll() {
        assert_eq!(
            protection(serde_json::json!({"last_poll_ms_ago": null})),
            Protection::Starting
        );
    }

    #[test]
    fn test_protection_armed() {
        assert_eq!(protection(serde_json::json!({})), Protection::Armed);
    }

    /// Two states that apply at once, for each step down the order: the one
    /// listed first wins.
    #[test]
    fn test_protection_precedence_between_two_states() {
        let pending = serde_json::json!({"bus": "lid", "reason": "lid closed", "secs_left": 4});
        let cases = [
            (
                "disarmed over stalled: the daemon stops polling while disarmed",
                serde_json::json!({"armed": false, "disarm_remaining_secs": 252, "last_poll_ms_ago": 90000}),
                Protection::Disarmed { secs_left: 252 },
            ),
            (
                "stalled over a frozen grace countdown",
                serde_json::json!({"last_poll_ms_ago": 90000, "pending_violation": pending}),
                Protection::Down { stalled: true },
            ),
            (
                "a grace in a dry run is not a kill",
                serde_json::json!({"dry_run": true, "pending_violation": pending}),
                Protection::DryRun,
            ),
            (
                "a grace in learn mode is not a kill",
                serde_json::json!({"mode": "learn", "pending_violation": pending}),
                Protection::Learning { secs_left: None },
            ),
            (
                "kill pending over an open pairing window",
                serde_json::json!({"pending_violation": pending, "pairing_window_secs_left": 42}),
                Protection::KillPending {
                    bus: "lid".into(),
                    reason: "lid closed".into(),
                    secs_left: 4,
                },
            ),
            (
                "dry run over learning",
                serde_json::json!({"dry_run": true, "mode": "learn"}),
                Protection::DryRun,
            ),
            (
                "learning over pairing",
                serde_json::json!({"mode": "learn", "pairing_window_secs_left": 42}),
                Protection::Learning { secs_left: None },
            ),
            (
                "pairing over degraded",
                serde_json::json!({"pairing_window_secs_left": 42, "bus_states": {"pci": "monitor_only"}}),
                Protection::Pairing { secs_left: 42 },
            ),
            (
                "degraded over starting",
                serde_json::json!({"last_poll_ms_ago": null, "bus_states": {"usb": "no_baseline"}}),
                Protection::Degraded {
                    buses: vec![("USB", BusState::NoBaseline)],
                },
            ),
        ];
        for (why, extra, expected) in cases {
            assert_eq!(protection(extra), expected, "{why}");
        }
    }

    /// An older daemon sends no `bus_states`. Nothing it sends says a bus is
    /// not enforced, so it reads as it did before; the other states still show.
    #[test]
    fn test_protection_without_bus_states_is_never_degraded() {
        let older = |extra: serde_json::Value| {
            let mut data = reply(extra);
            data.as_object_mut().unwrap().remove("bus_states");
            Protection::from_status(Some(&data))
        };
        assert_eq!(
            older(serde_json::json!({"pci_watching": true})),
            Protection::Armed
        );
        assert_eq!(
            older(serde_json::json!({"mode": "learn"})),
            Protection::Learning { secs_left: None }
        );
        assert_eq!(
            older(serde_json::json!({"last_poll_ms_ago": null})),
            Protection::Starting
        );
    }

    #[test]
    fn test_bus_state_of_reads_the_reply() {
        let states = serde_json::json!({"usb": "monitor_only", "pci": "paused"});
        assert_eq!(
            BusState::of(Some(&states), "usb_watching"),
            Some(BusState::MonitorOnly)
        );
        assert_eq!(
            BusState::of(Some(&states), "pci_watching"),
            None,
            "a state this client does not know"
        );
        assert_eq!(BusState::of(Some(&states), "lid_watching"), None);
        assert_eq!(BusState::of(None, "usb_watching"), None);
    }

    #[test]
    fn test_bus_state_of_reads_all_six_words() {
        let cases = [
            ("watching", Some(BusState::Watching)),
            ("monitor_only", Some(BusState::MonitorOnly)),
            ("no_baseline", Some(BusState::NoBaseline)),
            ("off", Some(BusState::Off)),
            ("blind", Some(BusState::Blind)),
            ("waiting", Some(BusState::Waiting)),
            ("asleep", None),
        ];
        for (word, expected) in cases {
            let states = serde_json::json!({ "power": word });
            assert_eq!(
                BusState::of(Some(&states), "power_watching"),
                expected,
                "{word}"
            );
        }
        for state in BusState::ALL {
            let states = serde_json::json!({ "lid": state.as_str() });
            assert_eq!(BusState::of(Some(&states), "lid_watching"), Some(state));
        }
    }

    /// A power check that cannot see the charger is degraded, alone and
    /// beside a bus that only logs. A check that waits is not.
    #[test]
    fn test_protection_degraded_by_blind_and_not_by_waiting() {
        let cases = [
            (
                serde_json::json!({"usb": "watching", "power": "blind"}),
                Protection::Degraded {
                    buses: vec![("Power supply", BusState::Blind)],
                },
            ),
            (
                serde_json::json!({"usb": "watching", "power": "blind", "pci": "monitor_only"}),
                Protection::Degraded {
                    buses: vec![
                        ("Power supply", BusState::Blind),
                        ("PCI", BusState::MonitorOnly),
                    ],
                },
            ),
            (
                serde_json::json!({"usb": "watching", "power": "waiting", "lid": "waiting"}),
                Protection::Armed,
            ),
            (
                serde_json::json!({"usb": "watching", "lid": "waiting"}),
                Protection::Armed,
            ),
        ];
        for (states, expected) in cases {
            assert_eq!(
                protection(serde_json::json!({ "bus_states": states })),
                expected,
                "{states}"
            );
        }
    }

    #[test]
    fn test_the_detail_for_blind_reads_alone_and_joined() {
        let detail = |buses: Vec<(&'static str, BusState)>| {
            Protection::Degraded { buses }.title_and_detail().1
        };
        assert_eq!(
            detail(vec![("Power supply", BusState::Blind)]),
            "pulling the charger is not seen"
        );
        assert_eq!(
            detail(vec![
                ("USB", BusState::NoBaseline),
                ("Power supply", BusState::Blind),
                ("PCI", BusState::MonitorOnly),
            ]),
            "changes on PCI are only logged, no baseline for USB, pulling the charger is not seen"
        );
    }

    /// A word this client does not know, from a newer daemon, falls back to
    /// the config flag: the bus counts as watched, as before `bus_states`.
    #[test]
    fn test_an_unknown_bus_state_falls_back_to_the_config_flag() {
        let data = reply(serde_json::json!({
            "power_watching": true,
            "bus_states": {"usb": "watching", "power": "asleep"}
        }));
        assert_eq!(Protection::from_status(Some(&data)), Protection::Armed);
        let out = format_status(&data);
        assert!(out.contains("Watching:   USB, Power supply\n"), "{out}");
        assert!(!out.contains("Waiting:"), "{out}");
    }

    #[test]
    fn test_format_status_for_blind_and_waiting() {
        let blind = reply(serde_json::json!({
            "power_watching": true, "lid_watching": true,
            "bus_states": {"usb": "watching", "power": "blind", "lid": "watching"}
        }));
        let out = format_status(&blind);
        assert!(
            out.starts_with("Protection: Degraded, pulling the charger is not seen\n"),
            "{out}"
        );
        assert!(out.contains("Watching:   USB, Lid\n"), "{out}");
        assert!(!out.contains("Waiting:"), "{out}");
        assert!(out.contains("            Power supply  blind\n"), "{out}");

        let waiting = reply(serde_json::json!({
            "power_watching": true, "lid_watching": true,
            "bus_states": {"usb": "watching", "power": "waiting", "lid": "waiting"}
        }));
        let out = format_status(&waiting);
        assert!(
            out.starts_with("Protection: Armed, enforce mode\n"),
            "{out}"
        );
        assert!(
            out.contains(
                "Watching:   USB\n\
                 Waiting:    Power supply until AC is connected, Lid until the lid is opened\n"
            ),
            "{out}"
        );

        let neither = reply(serde_json::json!({
            "power_watching": true, "lid_watching": true,
            "bus_states": {"usb": "watching", "power": "watching", "lid": "monitor_only"}
        }));
        let out = format_status(&neither);
        assert!(!out.contains("Waiting:"), "{out}");
        assert!(out.contains("Watching:   USB, Power supply\n"), "{out}");
    }

    #[test]
    fn test_protection_title_and_detail_wording() {
        let wording = |p: Protection| {
            let (title, detail) = p.title_and_detail();
            format!("{title}, {detail}")
        };
        assert_eq!(
            wording(Protection::Disarmed { secs_left: 252 }),
            "Disarmed, re-arms in 4m 12s"
        );
        assert_eq!(
            wording(Protection::KillPending {
                bus: "power".into(),
                reason: "AC power removed".into(),
                secs_left: 23,
            }),
            "Kill in 23 s, AC power removed"
        );
        assert_eq!(
            wording(Protection::Learning { secs_left: None }),
            "Learning, violations are logged, nothing is killed"
        );
        assert_eq!(
            wording(Protection::Learning {
                secs_left: Some(3123)
            }),
            "Learning, nothing is killed, enforces again in 52m 3s"
        );
        assert_eq!(
            wording(Protection::Pairing { secs_left: 42 }),
            "Pairing, the next new device is allowed, 42s left"
        );
        assert_eq!(
            wording(Protection::Degraded {
                buses: vec![
                    ("USB", BusState::NoBaseline),
                    ("Power supply", BusState::MonitorOnly),
                    ("Lid", BusState::MonitorOnly),
                    ("PCI", BusState::MonitorOnly),
                ],
            }),
            "Degraded, changes on Power supply, Lid and PCI are only logged, no baseline for USB"
        );
        assert_eq!(
            wording(Protection::Starting),
            "Starting, the first poll has not finished"
        );
        assert_eq!(wording(Protection::Armed), "Armed, enforce mode");
    }

    #[test]
    fn test_only_armed_needs_no_attention() {
        let states = [
            Protection::Down { stalled: false },
            Protection::Down { stalled: true },
            Protection::Disarmed { secs_left: 1 },
            Protection::KillPending {
                bus: "power".into(),
                reason: "AC power removed".into(),
                secs_left: 5,
            },
            Protection::DryRun,
            Protection::Learning { secs_left: None },
            Protection::Pairing { secs_left: 42 },
            Protection::Degraded {
                buses: vec![("PCI", BusState::MonitorOnly)],
            },
            Protection::Starting,
        ];
        for state in states {
            assert!(state.needs_attention(), "{state:?}");
        }
        assert!(!Protection::Armed.needs_attention());
    }
}
