mod daemon_state;
mod kill;
mod socket;

use clap::Parser;
use daemon_state::{
    DaemonState, Grace, HandledViolation, Mutex, RunningSuspend, RwLock, Violation,
};
use log::{error, info, warn};
use plugkill_core::allowances::DeviceRef;
use plugkill_core::clock::{BootInstant, SleepClocks};
use plugkill_core::config::{
    self, DisplayPolicy, LidPolicy, NetworkPolicy, PciPolicy, PowerPolicy,
};
use plugkill_core::error::Error;
use plugkill_core::ipc::BusState;
use plugkill_core::lid::{self, LidState};
use plugkill_core::power::{self, PowerState};
use plugkill_core::sdcard::{self, SdCardChange, SdCardDeviceId, SdCardSnapshot};
use plugkill_core::state::{Baselines, DaemonMode, DeviceNames};
use plugkill_core::thunderbolt::{
    self, ThunderboltChange, ThunderboltDeviceId, ThunderboltSnapshot,
};
use plugkill_core::usb::{self, DeviceChange, DeviceSnapshot, UsbDeviceId};
use plugkill_core::{display, ipc, log_queue, network, pci};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const BANNER: &str = concat!(
    "Plugkill ",
    env!("CARGO_PKG_VERSION"),
    " ( https://github.com/AcidDemon/plugkill )"
);

/// Not the socket's directory: systemd removes a unit's `RuntimeDirectory`
/// whenever the service stops, a crash included.
const DEFAULT_STATE_DIR: &str = if cfg!(target_os = "freebsd") {
    "/var/run/plugkill-state"
} else {
    "/run/plugkill-state"
};

/// Where the kernel tells the running boot apart from the last one.
#[cfg(target_os = "linux")]
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// Whether a restart may take the display baseline from the state file. On
/// FreeBSD it is a counter of the running process, which starts again at 0.
const DISPLAY_RESTORED: bool = cfg!(target_os = "linux");

/// Hardware kill-switch daemon that shuts down the system when device changes are detected.
#[derive(Parser, Debug)]
#[command(name = "plugkill", version, about, before_help = BANNER)]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, default_value = "/etc/plugkill/config.toml")]
    config: PathBuf,

    /// Dry-run mode: log actions without executing them
    #[arg(long)]
    dry_run: bool,

    /// Print the default configuration and exit
    #[arg(long)]
    default_config: bool,

    /// List connected USB devices with details and exit
    #[arg(long)]
    list_devices: bool,

    /// Output a ready-to-paste TOML whitelist from connected devices and exit
    #[arg(long)]
    generate_whitelist: bool,

    /// Disable USB monitoring
    #[arg(long)]
    no_usb: bool,

    /// Disable Thunderbolt monitoring
    #[arg(long)]
    no_thunderbolt: bool,

    /// Disable SD card monitoring
    #[arg(long)]
    no_sdcard: bool,

    /// Disable power supply monitoring
    #[arg(long)]
    no_power: bool,

    /// Disable network link monitoring
    #[arg(long)]
    no_network: bool,

    /// Disable lid close monitoring
    #[arg(long)]
    no_lid: bool,

    /// Disable PCI bus monitoring
    #[arg(long)]
    no_pci: bool,

    /// Disable external display monitoring
    #[arg(long)]
    no_display: bool,

    /// Start in learning mode, with no time limit (log violations, don't kill)
    #[arg(long)]
    learn_mode: bool,

    // --- Client commands (connect to running daemon) ---
    /// Disarm the daemon for N seconds
    #[arg(long, value_name = "SECONDS")]
    disarm: Option<u64>,

    /// Re-arm the daemon and re-capture baselines
    #[arg(long)]
    arm: bool,

    /// Query daemon status
    #[arg(long)]
    status: bool,

    /// Switch daemon to learning mode, back to enforce after N seconds (default and max 3600)
    #[arg(long, value_name = "SECONDS", num_args = 0..=1)]
    learn: Option<Option<u64>>,

    /// Switch daemon to enforce mode
    #[arg(long)]
    enforce: bool,

    /// Reload daemon configuration
    #[arg(long)]
    reload: bool,

    /// Admit the next new device as an allowance (default 60, max 3600)
    #[arg(long, value_name = "SECONDS", num_args = 0..=1, default_missing_value = "60")]
    pair: Option<u64>,

    /// Allow a device from the violation history, named by its selector as --violations prints it
    #[arg(long, value_name = "SELECTOR")]
    allow: Option<String>,

    /// Allow the one device that stands, and refuse when several do or none does
    #[arg(long)]
    allow_last: bool,

    /// Expiry for --pair, --allow or --allow-last, such as 30s, 10m or 2h (default: none, max 720h)
    #[arg(long, value_name = "DURATION")]
    r#for: Option<String>,

    /// Revoke one allowance, named by its selector as --allowances prints it
    #[arg(long, value_name = "SELECTOR")]
    revoke: Option<String>,

    /// Revoke every allowance
    #[arg(long)]
    revoke_all: bool,

    /// List the violations the daemon remembers
    #[arg(long)]
    violations: bool,

    /// List active allowances
    #[arg(long)]
    allowances: bool,

    /// With --allowances, emit TOML config that makes them permanent
    #[arg(long)]
    toml: bool,

    /// With --allowances, emit NixOS module settings that make them permanent
    #[arg(long)]
    nix: bool,

    /// Output client responses as JSON instead of human-readable text
    #[arg(long)]
    json: bool,

    /// Path to the control socket
    #[arg(long, default_value = ipc::DEFAULT_SOCKET_PATH)]
    socket: PathBuf,

    /// Directory of the saved state, which a crash keeps and a stop removes
    #[arg(long, default_value = DEFAULT_STATE_DIR)]
    state_dir: PathBuf,

    /// Group name for socket ownership (allows non-root GUI access)
    #[arg(long)]
    socket_group: Option<String>,
}

/// Takes over a saved state at a start, as `main` and `Restarts::start` do:
/// restores it if there is one, and resumes the suspend watch from the state
/// after that.
fn take_over(
    mut state: DaemonState,
    saved: Option<&plugkill_core::persist::SavedState>,
    from_saved: &daemon_state::FromSaved,
    clocks: SleepClocks,
) -> (DaemonState, PollWake) {
    if let Some(saved) = saved {
        state.restore(saved, from_saved, clocks);
    }
    let wake = PollWake::resuming(state.network_down_suspends, state.network_down_held);
    (state, wake)
}

fn main() {
    let notify_socket = std::env::var_os("NOTIFY_SOCKET");
    // SAFETY: remove_var races with every other thread that reads or writes
    // the environment, so it is sound only while the process has one thread.
    // That is why it comes first in main(): nothing has started a thread yet.
    // The control socket, the deadline thread and the D-Bus calls all start
    // theirs later. Removing it keeps kill commands, swapoff, dd and poweroff
    // from inheriting it.
    unsafe { std::env::remove_var("NOTIFY_SOCKET") };

    let mut logger =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    logger
        .format(log_queue::one_line_format())
        .target(env_logger::Target::Pipe(Box::new(log_queue::writer())));
    if log_queue::stderr_wants_colour() {
        logger.write_style(env_logger::WriteStyle::Always);
    }
    logger.init();

    if let Err(e) = disable_core_dumps() {
        warn!("cannot turn off core dumps: {e}");
    }

    let cli = Cli::parse();

    if cli.default_config {
        print!("{}", config::default_config_toml());
        return;
    }

    // Handle --generate-whitelist (no root needed)
    if cli.generate_whitelist {
        match usb::enumerate_devices_detailed() {
            Ok(devices) => print!("{}", usb::generate_whitelist_toml(&devices)),
            Err(e) => {
                eprintln!("Error: failed to enumerate USB devices: {e}");
                std::process::exit(1);
            }
        }
        if let Ok(tb_devices) = thunderbolt::enumerate_thunderbolt_devices_detailed()
            && !tb_devices.is_empty()
        {
            print!(
                "{}",
                thunderbolt::generate_thunderbolt_whitelist_toml(&tb_devices)
            );
        }
        if let Ok(sd_devices) = sdcard::enumerate_sdcard_devices_detailed()
            && !sd_devices.is_empty()
        {
            print!("{}", sdcard::generate_sdcard_whitelist_toml(&sd_devices));
        }
        return;
    }

    // Handle --list-devices (no root needed)
    if cli.list_devices {
        let loaded_wl = if cli.config.exists() {
            config::load_whitelist_only(&cli.config).ok()
        } else {
            None
        };

        match usb::enumerate_devices_detailed() {
            Ok(devices) => {
                let whitelist_ids = loaded_wl.as_ref().map(|wl| {
                    wl.usb
                        .devices
                        .iter()
                        .map(|e| (e.vendor_id.clone(), e.product_id.clone()))
                        .collect::<HashSet<(String, String)>>()
                });
                usb::print_device_list(&devices, whitelist_ids.as_ref());
            }
            Err(e) => {
                eprintln!("Error: failed to enumerate USB devices: {e}");
                std::process::exit(1);
            }
        }

        if let Ok(tb_devices) = thunderbolt::enumerate_thunderbolt_devices_detailed()
            && !tb_devices.is_empty()
        {
            let tb_whitelist_ids = loaded_wl.as_ref().map(|wl| {
                wl.thunderbolt
                    .devices
                    .iter()
                    .map(|e| e.unique_id.clone())
                    .collect::<HashSet<String>>()
            });
            thunderbolt::print_thunderbolt_device_list(&tb_devices, tb_whitelist_ids.as_ref());
        }

        if let Ok(sd_devices) = sdcard::enumerate_sdcard_devices_detailed()
            && !sd_devices.is_empty()
        {
            let sd_whitelist_ids = loaded_wl.as_ref().map(|wl| {
                wl.sdcard
                    .devices
                    .iter()
                    .map(|e| e.serial.clone())
                    .collect::<HashSet<String>>()
            });
            sdcard::print_sdcard_device_list(&sd_devices, sd_whitelist_ids.as_ref());
        }
        return;
    }

    let raw_json = cli.json;
    if let Some(timeout) = cli.disarm {
        let req = serde_json::json!({"command": "disarm", "timeout_secs": timeout});
        if let Err(e) = ipc::send_command(&cli.socket, &req, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if cli.arm {
        let req = serde_json::json!({"command": "arm"});
        if let Err(e) = ipc::send_command(&cli.socket, &req, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if cli.status {
        let req = serde_json::json!({"command": "status"});
        if let Err(e) = ipc::send_command(&cli.socket, &req, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Some(timeout_secs) = cli.learn {
        if let Some(Err(e)) = timeout_secs.map(socket::check_learn_secs) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        let req = serde_json::json!({"command": "learn", "timeout_secs": timeout_secs});
        if let Err(e) = ipc::send_command(&cli.socket, &req, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if cli.enforce {
        let req = serde_json::json!({"command": "enforce"});
        if let Err(e) = ipc::send_command(&cli.socket, &req, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if cli.reload {
        let req = serde_json::json!({"command": "reload"});
        if let Err(e) = ipc::send_command(&cli.socket, &req, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }

    // --for belongs to --pair, --allow and --allow-last, so it is parsed once
    // before any of them sends anything.
    let for_secs = match cli
        .r#for
        .as_deref()
        .map(|s| ipc::parse_duration_secs(s).and_then(socket::check_for_secs))
        .transpose()
    {
        Ok(secs) => secs,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    };
    if let Some(window_secs) = cli.pair {
        if let Err(e) = socket::check_window_secs(window_secs) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        let req = serde_json::json!({
            "command": "pair", "window_secs": window_secs, "for_secs": for_secs
        });
        if let Err(e) = ipc::send_command(&cli.socket, &req, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Some(selector) = cli.allow.as_deref() {
        let req = serde_json::json!({
            "command": "allow", "selector": selector, "for_secs": for_secs
        });
        if let Err(e) = ipc::send_command(&cli.socket, &req, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if cli.allow_last {
        let req = serde_json::json!({"command": "allow_last", "for_secs": for_secs});
        if let Err(e) = ipc::send_command(&cli.socket, &req, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Some(selector) = cli.revoke.as_deref() {
        let req = serde_json::json!({"command": "revoke", "selector": selector});
        if let Err(e) = ipc::send_command(&cli.socket, &req, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if cli.revoke_all {
        let req = serde_json::json!({"command": "revoke_all"});
        if let Err(e) = ipc::send_command(&cli.socket, &req, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }
    // Listing reads the status response, so it needs no command of its own.
    if cli.allowances {
        let output = if raw_json {
            ipc::AllowanceOutput::Json
        } else if cli.toml {
            ipc::AllowanceOutput::Toml
        } else if cli.nix {
            ipc::AllowanceOutput::Nix
        } else {
            ipc::AllowanceOutput::Table
        };
        if let Err(e) = ipc::print_allowances(&cli.socket, output) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if cli.violations {
        if let Err(e) = ipc::print_violations(&cli.socket, raw_json) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }

    if !nix::unistd::geteuid().is_root() {
        error!("plugkill must run as root (need device access and shutdown capability)");
        std::process::exit(1);
    }

    // Before the config: a config that does not load still counts as a start,
    // so a crash loop stops loading the saved state after a few of them.
    let mut persist = daemon_state::Persist::begin(&cli.state_dir, 0, read_boot_id());

    kill::install_panic_hook(&kill::SystemPowerOff);

    finish_started_kill(
        &persist,
        || config::load(&cli.config),
        &cli.config,
        BootInstant::now(),
        &kill::SystemPowerOff,
        || prepare_started_kill(notify_socket.clone()),
        &block_sleep_for_kill,
    );

    let mut cfg = match config::load(&cli.config) {
        Ok(c) => c,
        Err(e) => {
            if cli.dry_run && !cli.config.exists() {
                warn!(
                    "config {} not found, using defaults (--dry-run mode)",
                    cli.config.display()
                );
                config::Config::default()
            } else {
                error!("failed to load config: {e}");
                std::process::exit(1);
            }
        }
    };

    if cli.dry_run {
        cfg.general.dry_run = true;
    }
    if cli.no_usb {
        cfg.general.watch_usb = false;
    }
    if cli.no_thunderbolt {
        cfg.general.watch_thunderbolt = false;
    }
    if cli.no_sdcard {
        cfg.general.watch_sdcard = false;
    }
    if cli.no_power {
        cfg.general.watch_power = false;
    }
    if cli.no_network {
        cfg.general.watch_network = false;
    }
    if cli.no_lid {
        cfg.general.watch_lid = false;
    }
    if cli.no_pci {
        cfg.general.watch_pci = false;
    }
    if cli.no_display {
        cfg.general.watch_display = false;
    }

    if cfg.general.dry_run {
        warn!("[DRY RUN] no destructive actions will be taken");
    }

    let saved = persist.load(BootInstant::now());
    let mut restored = match &saved {
        Some(s) => daemon_state::restore_baselines(s, &cfg, DISPLAY_RESTORED),
        None => no_baselines(),
    };
    let from_saved = daemon_state::FromSaved::of(&restored);
    if saved.is_some() {
        log_restored(&cfg.general, &from_saved);
    }
    let allowed = start_allowances(saved.as_ref(), BootInstant::now());

    // Zipped against ipc::BUSES rather than naming the buses again here, so the
    // startup line, the status output and the tray cannot drift apart. The
    // flags are in the same order as that table.
    let watch_flags: [bool; ipc::BUSES.len()] = [
        cfg.general.watch_usb,
        cfg.general.watch_thunderbolt,
        cfg.general.watch_sdcard,
        cfg.general.watch_power,
        cfg.general.watch_network,
        cfg.general.watch_lid,
        cfg.general.watch_pci,
        cfg.general.watch_display,
    ];
    let active_buses: Vec<&str> = ipc::BUSES
        .iter()
        .zip(watch_flags)
        .filter_map(|((_, label), on)| on.then_some(*label))
        .collect();
    info!("monitoring buses: {}", active_buses.join(", "));
    warn_no_mains_supply(&cfg, power::reports_mains_supply);
    warn_monitor_only(&cfg);
    warn_folders_to_remove(&cfg);

    // On the record, so the journal can answer afterwards whether this machine
    // was asking for a password.
    info!(
        "disarm, learn and reload {}",
        if cfg.general.require_auth {
            "require authentication"
        } else {
            "are ungated (require_auth = false)"
        }
    );

    lock_memory();
    check_swap_tools(&cfg);

    let stopping = match register_stop_signals() {
        Ok(stopping) => stopping,
        Err(e) => {
            error!("failed to register signal handlers: {e}");
            std::process::exit(1);
        }
    };

    // From here until the patrol loop ends, this thread blocks every signal
    // except while it sleeps between polls. Every thread it starts gets the
    // full mask, ours (the socket listener, the FreeBSD devd listeners) and a
    // library's (zbus starts some on the first D-Bus call). A signal sent to
    // the process therefore waits for the next sleep, and cannot reach a
    // thread the kill sequence does not control.
    let signals = kill::SignalsBlocked::new();
    // From here a log line never waits for the reader of standard error.
    log_queue::switch();

    let deadline = match kill::Deadline::start(&kill::SystemPowerOff) {
        Ok(deadline) => Some(deadline),
        Err(e) => {
            error!("cannot start the kill deadline thread, a kill will have no deadline: {e}");
            None
        }
    };

    let initial_mode = start_mode(saved.as_ref(), cli.learn_mode);
    if initial_mode == DaemonMode::Learn {
        info!("starting in LEARN mode: violations will be logged but not acted upon");
    }
    // The path the daemon actually loaded, so `status` reports it rather than
    // a client guessing the default. Resolved: a relative --config
    // means nothing to a client with its own cwd. Falls back to the argument
    // when the file is not there yet.
    let config_path = std::fs::canonicalize(&cli.config).unwrap_or_else(|_| cli.config.clone());
    let initial_state = DaemonState::new(initial_mode, config_path, persist);
    let (initial_state, wake) = take_over(
        initial_state,
        saved.as_ref(),
        &from_saved,
        SleepClocks::now(),
    );
    let wake = Arc::new(wake);
    let daemon_state = Arc::new(Mutex::new(initial_state));

    // Capture the baselines the saved state did not give back.
    let mut device_names = std::mem::take(&mut restored.names);
    let mut baseline_failures = BaselineFailures::default();
    let mut startup_failed = Vec::new();

    let usb_baseline = if restored.usb.is_some() {
        restored.usb.take()
    } else if cfg.general.watch_usb {
        // Startup is the one caller that exits: refusing to come up is louder
        // than coming up with USB unmonitored, and there is no armed state to
        // preserve yet.
        let (snapshot, names) = match capture_usb_baseline() {
            Ok(captured) => captured,
            Err(e) => {
                error!("failed to enumerate USB devices: {e}");
                log_queue::drain();
                std::process::exit(1);
            }
        };
        device_names.usb = names;
        Some(snapshot)
    } else {
        None
    };

    // These lines log what the config permits, without the allowances.
    let no_allowances = HashSet::new();
    let usb_whitelist = build_usb_whitelist(&cfg, &no_allowances);
    if !usb_whitelist.devices().is_empty() {
        info!("USB whitelist: {} entries", usb_whitelist.devices().len());
        let mut entries: Vec<_> = usb_whitelist.devices().iter().collect();
        entries.sort_by_key(|&(id, _)| (id.vendor_id.clone(), id.product_id.clone()));
        for (id, count) in entries {
            log::debug!("  {id} (max count: {count})");
        }
    }

    let (tb_baseline, tb_names) = if restored.thunderbolt.is_some() {
        (
            restored.thunderbolt.take(),
            std::mem::take(&mut device_names.thunderbolt),
        )
    } else if cfg.general.watch_thunderbolt {
        match capture_thunderbolt_baseline(&cfg) {
            Ok((snapshot, names)) => (Some(snapshot), names),
            Err(e) => {
                startup_failed.push(("Thunderbolt", e.to_string()));
                (None, HashMap::new())
            }
        }
    } else {
        (None, HashMap::new())
    };
    device_names.thunderbolt = tb_names;

    let tb_whitelist = build_thunderbolt_whitelist(&cfg, &no_allowances);
    if !tb_whitelist.devices().is_empty() {
        info!(
            "Thunderbolt whitelist: {} entries",
            tb_whitelist.devices().len()
        );
        let mut ids: Vec<_> = tb_whitelist.devices().iter().collect();
        ids.sort_by_key(|id| id.unique_id.clone());
        for id in ids {
            log::debug!("  {id}");
        }
    }

    let (sd_baseline, sd_names) = if restored.sdcard.is_some() {
        (
            restored.sdcard.take(),
            std::mem::take(&mut device_names.sdcard),
        )
    } else if cfg.general.watch_sdcard {
        match capture_sdcard_baseline(&cfg) {
            Ok((snapshot, names)) => (Some(snapshot), names),
            Err(e) => {
                startup_failed.push(("SD card", e.to_string()));
                (None, HashMap::new())
            }
        }
    } else {
        (None, HashMap::new())
    };
    device_names.sdcard = sd_names;

    let sd_whitelist = build_sdcard_whitelist(&cfg, &no_allowances);
    if !sd_whitelist.devices().is_empty() {
        info!(
            "SD card whitelist: {} entries",
            sd_whitelist.devices().len()
        );
        let mut ids: Vec<_> = sd_whitelist.devices().iter().collect();
        ids.sort_by_key(|id| id.serial.clone());
        for id in ids {
            log::debug!("  {id}");
        }
    }

    let power_baseline = if cfg.general.watch_power {
        let state = restored
            .power
            .take()
            .unwrap_or_else(power::read_power_state);
        info!("power baseline: {state} (policy: {})", cfg.power.policy);
        if cfg.power.require_locked {
            info!("  power violations require session to be locked");
        }
        if cfg.power.grace_secs > 0 {
            info!("  grace period: {}s", cfg.power.grace_secs);
        }
        Some(state)
    } else {
        None
    };

    let network_baseline = if cfg.general.watch_network {
        let snapshot = restored
            .network
            .take()
            .unwrap_or_else(|| network::enumerate_interfaces(&cfg.network.interfaces));
        let iface_count = snapshot.interfaces().len();
        info!(
            "network baseline: {iface_count} interface(s) (policy: {})",
            cfg.network.policy
        );
        let mut ifaces: Vec<_> = snapshot.interfaces().iter().collect();
        ifaces.sort_by_key(|&(name, _)| name.clone());
        for (name, state) in ifaces {
            info!("  {name}: {state}");
        }
        if cfg.network.grace_secs > 0 {
            info!("  grace period: {}s", cfg.network.grace_secs);
        }
        warn_network_baseline(&snapshot, &cfg.network.interfaces);
        Some(snapshot)
    } else {
        None
    };

    let lid_baseline = if cfg.general.watch_lid {
        let state = restored.lid.take().unwrap_or_else(lid::read_lid_state);
        info!("lid baseline: {state} (policy: {})", cfg.lid.policy);
        if cfg.lid.grace_secs > 0 {
            info!("  grace period: {}s", cfg.lid.grace_secs);
        }
        Some(state)
    } else {
        None
    };

    let mut inhibitor_retry = InhibitorRetry::default();
    let mut sleep_inhibitor = if cfg.general.watch_lid {
        let (inhibitor, line) = start_lid_watch(
            &mut inhibitor_retry,
            Instant::now(),
            take_sleep_inhibitor,
            || warn_short_inhibit_delay(&cfg),
        );
        log_inhibitor(line);
        inhibitor
    } else {
        None
    };

    let pci_baseline = if cfg.general.watch_pci {
        match start_pci_baseline(restored.pci.take(), &cfg, &allowed, pci::enumerate_pci) {
            Ok(snapshot) => {
                info!(
                    "PCI baseline: {} device(s) (policy: {})",
                    snapshot.len(),
                    cfg.pci.policy
                );
                Some(snapshot)
            }
            Err(e) => {
                startup_failed.push(("PCI", e.to_string()));
                None
            }
        }
    } else {
        None
    };
    baseline_failures.report(&startup_failed, BootInstant::now());

    let display_baseline = if cfg.general.watch_display {
        let snapshot = restored
            .display
            .take()
            .unwrap_or_else(|| display::display_snapshot(&cfg.display.ignore));
        info!(
            "display baseline: {} connector(s) (policy: {})",
            snapshot.connectors.len(),
            cfg.display.policy
        );
        Some(snapshot)
    } else {
        None
    };

    let mut startup_baselines = Baselines {
        usb: usb_baseline,
        thunderbolt: tb_baseline,
        sdcard: sd_baseline,
        power: power_baseline,
        network: network_baseline,
        lid: lid_baseline,
        pci: pci_baseline,
        display: display_baseline,
        names: device_names,
    };
    skip_allowed_at_start(&mut startup_baselines, &cfg.general, &from_saved, &allowed);
    let baselines = Arc::new(RwLock::new(startup_baselines));
    warn_waiting_checks(&cfg, &baselines.read().unwrap());
    let config_arc = Arc::new(RwLock::new(cfg));
    let load_config: Arc<socket::LoadConfig> = {
        let path = cli.config.clone();
        Arc::new(move || config::reload(&path))
    };

    let socket_path = cli.socket.clone();
    if let Err(e) = socket::start_socket_listener(
        socket_path.clone(),
        cli.socket_group.as_deref(),
        Arc::clone(&daemon_state),
        Arc::clone(&config_arc),
        Arc::clone(&baselines),
        Arc::new(plugkill_core::authz::PolkitAuthority),
        Arc::clone(&load_config),
    ) {
        warn!("failed to start control socket: {e} (continuing without socket)");
    }

    info!(
        "patrolling every {}ms (dry_run={}, mode={})",
        config_arc.read().unwrap().general.sleep_ms,
        config_arc.read().unwrap().general.dry_run,
        initial_mode,
    );

    let mut notify_warned = false;

    lid::watch_sleep({
        let wake = Arc::clone(&wake);
        move |event| match event {
            lid::SleepEvent::PrepareForSleep(going_to_sleep) => {
                if going_to_sleep {
                    info!("the system is going to sleep, a running grace period ends now");
                } else {
                    info!("the system has resumed, checking now");
                }
                wake.on_prepare_for_sleep(going_to_sleep);
            }
            lid::SleepEvent::Lost => {
                if wake.on_watch_lost() {
                    info!("lost track of logind during a suspend, the suspend counts as over");
                }
            }
        }
    });

    let readers = DeviceReaders {
        capture_usb: Box::new(capture_usb_baseline),
        enumerate_usb: Box::new(usb::enumerate_devices),
        read_power: Box::new(power::read_power_state),
        read_lid: Box::new(lid::read_lid_state),
        enumerate_thunderbolt: Box::new(thunderbolt::enumerate_thunderbolt_devices),
        enumerate_sdcard: Box::new(sdcard::enumerate_sdcard_devices),
        session_locked: Box::new(power::is_session_locked),
        enumerate_network: Box::new(network::enumerate_interfaces),
        enumerate_pci: Box::new(pci::enumerate_pci),
        display_snapshot: Box::new(display::display_snapshot),
    };
    let notify: Arc<NotifyFn> = Arc::new(sd_notify);
    let kill_sequence =
        |config: &config::Config, description: &str, _dry_run: bool, start: kill::KillStart<'_>| {
            kill::execute_kill_sequence(
                config,
                &cli.config,
                description,
                &kill::SystemPowerOff,
                &block_sleep_for_kill,
                deadline.as_ref(),
                start,
            );
        };

    while !stopping.load(Ordering::Relaxed) {
        let sleep_duration = poll_once(
            BootInstant::now(),
            Arc::clone(&daemon_state),
            Arc::clone(&config_arc),
            Arc::clone(&baselines),
            &readers,
            &kill_sequence,
            PollRuntime {
                cli: &cli,
                load_config: load_config.as_ref(),
                baseline_failures: &mut baseline_failures,
                sleep_inhibitor: &mut sleep_inhibitor,
                inhibitor_retry: &mut inhibitor_retry,
                monotonic_now: Instant::now(),
                notify_socket: notify_socket.as_deref(),
                notify_warned: &mut notify_warned,
                notify: &notify,
                wake: wake.as_ref(),
                take_inhibitor: &take_sleep_inhibitor,
            },
        );
        signals.unblocked(|| wake.wait(sleep_duration));
    }

    // A second SIGINT or SIGTERM during the shutdown takes the default action.
    drop(signals);
    stop_patrol(&cli.socket, &daemon_state);
    log_queue::drain();
}

/// The notify call the poll pass sends its watchdog hold through.
type NotifyFn = dyn Fn(Option<&OsStr>, &[u8], Duration) -> std::io::Result<()> + Send + Sync;

/// A read that takes the names the config filters it by.
type FilteredRead<T> = Box<dyn Fn(&[String]) -> T>;

/// The PCI read, with the config ignore tokens and the exact selectors.
type PciRead = Box<dyn Fn(&[String], &HashSet<String>) -> Result<pci::PciSnapshot, Error>>;

/// The device reads one poll pass makes, so a test can hand in fakes.
struct DeviceReaders {
    capture_usb: Box<dyn Fn() -> Result<(DeviceSnapshot, UsbNames), Error>>,
    enumerate_usb: Box<dyn Fn() -> Result<DeviceSnapshot, Error>>,
    read_power: Box<dyn Fn() -> PowerState>,
    read_lid: Box<dyn Fn() -> LidState>,
    enumerate_thunderbolt: Box<dyn Fn() -> Result<ThunderboltSnapshot, Error>>,
    enumerate_sdcard: Box<dyn Fn() -> Result<SdCardSnapshot, Error>>,
    session_locked: Box<dyn Fn() -> Option<bool>>,
    enumerate_network: FilteredRead<network::NetworkSnapshot>,
    enumerate_pci: PciRead,
    display_snapshot: FilteredRead<display::DisplaySnapshot>,
}

/// The daemon around one poll pass that is not the state, config, baselines,
/// device reads or kill function.
struct PollRuntime<'a, T> {
    cli: &'a Cli,
    load_config: &'a socket::LoadConfig,
    baseline_failures: &'a mut BaselineFailures,
    sleep_inhibitor: &'a mut Option<T>,
    inhibitor_retry: &'a mut InhibitorRetry,
    monotonic_now: Instant,
    notify_socket: Option<&'a OsStr>,
    notify_warned: &'a mut bool,
    notify: &'a Arc<NotifyFn>,
    wake: &'a PollWake,
    take_inhibitor: &'a dyn Fn(bool) -> Option<T>,
}

/// One pass of the patrol loop: drain the state, capture or retry baselines,
/// reload the config, run the checks, and start the kill when one follows.
/// Returns how long the loop sleeps before the next pass.
fn poll_once<T>(
    now: BootInstant,
    daemon_state: Arc<Mutex<DaemonState>>,
    config_arc: Arc<RwLock<config::Config>>,
    baselines: Arc<RwLock<Baselines>>,
    readers: &DeviceReaders,
    kill_fn: &dyn Fn(&config::Config, &str, bool, kill::KillStart<'_>),
    runtime: PollRuntime<'_, T>,
) -> Duration {
    let PollRuntime {
        cli,
        load_config,
        baseline_failures,
        sleep_inhibitor,
        inhibitor_retry,
        monotonic_now,
        notify_socket,
        notify_warned,
        notify,
        wake,
        take_inhibitor,
    } = runtime;
    // One lock acquisition for everything this iteration reads off the
    // shared state: the disarm-expiry re-arm, the learn-mode expiry, the
    // re-baseline flag, the armed flag, and any kill a relay peer queued.
    // handle_arm sets armed, disarm_until and rebaseline_pending together,
    // so reading them in separate acquisitions can see an arm as armed
    // with its re-baseline still pending and run one detection pass
    // against the pre-disarm baseline. The learn-mode expiry sets enforce
    // mode and the re-baseline flag together for the same reason. The
    // guard drops here: capture_baselines below re-locks daemon_state for
    // the power, network and lid baselines.
    let (needs_rebaseline, is_armed, remote_kill) = {
        let mut st = daemon_state.lock().unwrap();
        if st.rearm_if_expired(now) {
            info!("disarm timeout expired, re-arming");
        }
        if st.enforce_if_learn_expired(now) {
            warn!("learning mode timeout expired: new baselines, then back to enforce mode");
        }
        // One warning per allowance as its deadline comes up, so the
        // journal says why the device is about to turn into a violation
        // before it does.
        for (selector, left) in st.allowances.due_to_warn(now, EXPIRY_WARN_AHEAD) {
            warn!(
                "allowance {selector} expires in {}s, the device will become a violation",
                left.as_secs()
            );
        }
        // An expired allowance is dropped here rather than silently: the
        // device it covered is still plugged in and becomes a violation on
        // this very poll.
        for gone in st.allowances.sweep(now) {
            info!(
                "allowance expired: {}{}, no longer accepted",
                gone.id,
                shown(&gone.name)
            );
        }
        if st.pairing.is_some_and(|w| w.until <= now) {
            st.pairing = None;
            info!("pairing window closed with nothing admitted");
        }
        (
            std::mem::take(&mut st.rebaseline_pending),
            st.armed,
            st.kill_pending.take(),
        )
    };

    poll_baselines(
        || (readers.capture_usb)(),
        (|| (readers.read_power)(), || (readers.read_lid)()),
        &config_arc,
        &baselines,
        &daemon_state,
        needs_rebaseline,
        baseline_failures,
        now,
    );

    // The checkers hold read locks internally; the violation is processed
    // below with none of them held.
    let going_to_sleep = wake.take_going_to_sleep();
    let mut resumed = wake.take_resumed();
    // Also on a pass that skips the checks, so a sleep is seen whenever
    // it happens.
    let (suspends, mut suspend_ended) = wake.take_suspends(SleepClocks::now());

    {
        let mut st = daemon_state.lock().unwrap();
        if st.reload_pending {
            st.reload_pending = false;
            drop(st); // Release lock before doing I/O

            match load_config() {
                Ok(mut new_cfg) => {
                    // Preserve CLI overrides
                    if cli.dry_run {
                        new_cfg.general.dry_run = true;
                    }
                    if cli.no_usb {
                        new_cfg.general.watch_usb = false;
                    }
                    if cli.no_thunderbolt {
                        new_cfg.general.watch_thunderbolt = false;
                    }
                    if cli.no_sdcard {
                        new_cfg.general.watch_sdcard = false;
                    }
                    if cli.no_power {
                        new_cfg.general.watch_power = false;
                    }
                    if cli.no_network {
                        new_cfg.general.watch_network = false;
                    }
                    if cli.no_lid {
                        new_cfg.general.watch_lid = false;
                    }
                    if cli.no_pci {
                        new_cfg.general.watch_pci = false;
                    }
                    if cli.no_display {
                        new_cfg.general.watch_display = false;
                    }

                    let lid_switched_on =
                        new_cfg.general.watch_lid && !config_arc.read().unwrap().general.watch_lid;
                    let lowered = protection_lowered(&config_arc.read().unwrap(), &new_cfg);
                    let old_cfg = std::mem::replace(&mut *config_arc.write().unwrap(), new_cfg);
                    info!("configuration reloaded successfully");
                    if lid_switched_on && sleep_inhibitor.is_none() {
                        let (reload_suspends, reload_ended) =
                            wake.take_suspends(SleepClocks::now());
                        let line = retry_sleep_inhibitor(
                            sleep_inhibitor,
                            inhibitor_retry,
                            monotonic_now,
                            true,
                            resumed,
                            reload_suspends.running.is_some(),
                            suspend_ended || reload_ended,
                            true,
                            take_inhibitor,
                        );
                        log_inhibitor(line);
                        resumed = false;
                        suspend_ended = false;
                    }
                    for change in lowered {
                        warn!("{change}");
                    }

                    // A bus this reload switched on has no baseline yet and
                    // its checker short-circuits on None. Buses that already
                    // have one keep it, except power and lid when their
                    // policy leaves monitor: re-baselining an armed bus
                    // would accept whatever was plugged in since.
                    let cfg = config_arc.read().unwrap();
                    warn_no_mains_supply(&cfg, power::reports_mains_supply);
                    warn_monitor_only(&cfg);
                    warn_folders_to_remove(&cfg);
                    check_swap_tools(&cfg);
                    if cfg.general.watch_lid {
                        warn_short_inhibit_delay(&cfg);
                    }
                    let mut bl = baselines.write().unwrap();
                    reload_baselines(
                        &old_cfg,
                        &cfg,
                        &mut bl,
                        &daemon_state,
                        baseline_failures,
                        now,
                    );
                }
                Err(e) => {
                    error!("config reload failed: {e}");
                }
            }
        }
    }

    // Re-read every iteration so a reloaded general.sleep_ms takes effect
    // without a restart. Both returns below hand it to the wait in `main`.
    let sleep_duration = Duration::from_millis(config_arc.read().unwrap().general.sleep_ms);

    let watch_lid = config_arc.read().unwrap().general.watch_lid;
    let kill = match poll_action(remote_kill, is_armed) {
        PollAction::Skip => {
            daemon_state.lock().unwrap().finish_pass(Vec::new());
            release_unless_killing(sleep_inhibitor, going_to_sleep, false);
            let (skip_suspends, skip_ended) = wake.take_suspends(SleepClocks::now());
            let line = retry_sleep_inhibitor(
                sleep_inhibitor,
                inhibitor_retry,
                monotonic_now,
                watch_lid,
                resumed,
                skip_suspends.running.is_some(),
                suspend_ended || skip_ended,
                false,
                take_inhibitor,
            );
            log_inhibitor(line);
            daemon_state::finish_poll(&config_arc, &baselines, &daemon_state, BootInstant::now);
            ping_watchdog(notify_socket, notify_warned);
            return sleep_duration;
        }
        PollAction::Kill(description) => {
            admit_or_keep(&daemon_state, Violation::event("relay", description), now)
                .and_then(|v| poll_kill(&daemon_state, v, &config_arc.read().unwrap()))
        }
        PollAction::Check => {
            let checks = pass_checks(
                readers,
                &config_arc,
                &baselines,
                &daemon_state,
                now,
                going_to_sleep,
                suspends,
            );
            let mut unlisted = Vec::new();
            let mut simulated = None;
            let mut real = None;
            'checks: for check in checks {
                let mut found = check();
                if found.len() > MAX_LISTED {
                    unlisted.push((found[0].bus, found.len() - MAX_LISTED));
                    found.truncate(MAX_LISTED);
                }
                for violation in found {
                    // A device appearing while a pairing window is open is
                    // admitted rather than killed for, and the window closes
                    // behind it.
                    let Some(violation) = admit_or_keep(&daemon_state, violation, now) else {
                        continue;
                    };
                    match poll_kill(&daemon_state, violation, &config_arc.read().unwrap()) {
                        Some(kill) if !kill.dry_run => {
                            real = Some(kill);
                            break 'checks;
                        }
                        Some(kill) => {
                            simulated.get_or_insert(kill);
                        }
                        None => {}
                    }
                }
            }
            let changed = daemon_state.lock().unwrap().finish_pass(unlisted);
            // No line on the way to a real kill: a write that blocks would
            // hold up the kill before its deadline is armed.
            if real.is_none() {
                for (bus, count) in changed {
                    warn!("{}", daemon_state::unlisted_line(bus, count));
                }
            }
            real.or(simulated)
        }
    };

    release_unless_killing(
        sleep_inhibitor,
        going_to_sleep,
        kill.as_ref().is_some_and(|k| !k.dry_run),
    );
    if let Some(PollKill {
        description,
        recorded,
        dry_run,
    }) = kill
    {
        // A real kill can run for minutes (shredding, swap wipe,
        // commands with their own timeout) and pings nothing
        // meanwhile. The watchdog must not abort it halfway.
        let retry_socket = notify_socket.map(OsStr::to_os_string);
        let retry_notify = Arc::clone(notify);
        hold_watchdog_for_kill(
            dry_run,
            |message| notify(notify_socket, message, Duration::ZERO),
            move |message| retry_notify(retry_socket.as_deref(), message, NOTIFY_SEND_TIMEOUT),
            || std::thread::sleep(WATCHDOG_HOLD_RETRY_PAUSE),
        );
        kill_fn(
            &config_arc.read().unwrap(),
            &description,
            dry_run,
            kill::KillStart {
                recorded,
                record: &|at, reason| {
                    record_kill_in_background(&daemon_state, at, reason);
                },
            },
        );
        if dry_run {
            warn!("[DRY RUN] continuing patrol");
        }
    }
    let (late_suspends, late_ended) = wake.take_suspends(SleepClocks::now());
    let line = retry_sleep_inhibitor(
        sleep_inhibitor,
        inhibitor_retry,
        monotonic_now,
        watch_lid,
        resumed,
        late_suspends.running.is_some(),
        suspend_ended || late_ended,
        false,
        take_inhibitor,
    );
    log_inhibitor(line);

    // After the checks, never before them: the save can wait for the
    // state lock while a socket command writes.
    daemon_state::finish_poll(&config_arc, &baselines, &daemon_state, BootInstant::now);
    daemon_state.lock().unwrap().last_poll = Some(std::time::Instant::now());
    ping_watchdog(notify_socket, notify_warned);
    sleep_duration
}

/// The most violations one check of a pass hands over. It counts the rest.
const MAX_LISTED: usize = 8;

/// One check of a pass. It reads its bus when it is called and returns every
/// violation it finds, in the order of its bus.
type PassCheck<'a> = Box<dyn FnOnce() -> Vec<Violation> + 'a>;

/// The eight checks of a poll pass, in the order the pass runs them: USB,
/// Thunderbolt, SD card, power, network, lid, PCI, display.
fn pass_checks<'a>(
    readers: &'a DeviceReaders,
    config_arc: &'a Arc<RwLock<config::Config>>,
    baselines: &'a Arc<RwLock<Baselines>>,
    daemon_state: &'a Arc<Mutex<DaemonState>>,
    now: BootInstant,
    going_to_sleep: bool,
    suspends: Suspends,
) -> [PassCheck<'a>; 8] {
    [
        Box::new(move || {
            let (cfg, bl) = (config_arc.read().unwrap(), baselines.read().unwrap());
            let allowed = allowed_ids(daemon_state, now);
            check_usb_with(|| (readers.enumerate_usb)(), &cfg, &bl, &allowed)
        }),
        Box::new(move || {
            let (cfg, bl) = (config_arc.read().unwrap(), baselines.read().unwrap());
            let allowed = allowed_ids(daemon_state, now);
            check_thunderbolt_with(|| (readers.enumerate_thunderbolt)(), &cfg, &bl, &allowed)
        }),
        Box::new(move || {
            let (cfg, bl) = (config_arc.read().unwrap(), baselines.read().unwrap());
            let allowed = allowed_ids(daemon_state, now);
            check_sdcard_with(|| (readers.enumerate_sdcard)(), &cfg, &bl, &allowed)
        }),
        Box::new(move || {
            check_power_violation_with(
                || (readers.read_power)(),
                || (readers.session_locked)(),
                config_arc,
                baselines,
                daemon_state,
                BootInstant::now,
                going_to_sleep,
            )
            .map(|d| Violation::event("power", d))
            .into_iter()
            .collect()
        }),
        Box::new(move || {
            check_network_violation_with(
                |interfaces| (readers.enumerate_network)(interfaces),
                config_arc,
                baselines,
                daemon_state,
                BootInstant::now,
                suspends,
            )
            .map(|d| Violation::event("network", d))
            .into_iter()
            .collect()
        }),
        Box::new(move || {
            check_lid_violation_with(
                || (readers.read_lid)(),
                config_arc,
                baselines,
                daemon_state,
                BootInstant::now,
                going_to_sleep,
            )
            .map(|d| Violation::event("lid", d))
            .into_iter()
            .collect()
        }),
        Box::new(move || {
            check_pci_violation_with(
                |ignore, exact| (readers.enumerate_pci)(ignore, exact),
                config_arc,
                baselines,
                daemon_state,
                now,
            )
        }),
        Box::new(move || {
            check_display_violation_with(
                |ignore| (readers.display_snapshot)(ignore),
                config_arc,
                baselines,
                daemon_state,
                now,
            )
        }),
    ]
}

/// Register SIGINT and SIGTERM: the first sets the returned flag, which ends
/// the patrol loop; a second takes the default action, for a shutdown that
/// hangs.
fn register_stop_signals() -> std::io::Result<Arc<AtomicBool>> {
    let stopping = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        // Registered before the flag, so the first signal finds it unset.
        signal_hook::flag::register_conditional_default(sig, Arc::clone(&stopping))?;
        signal_hook::flag::register(sig, Arc::clone(&stopping))?;
    }
    Ok(stopping)
}

/// What the daemon does once the patrol loop has ended on a signal. The one
/// place the saved state is removed: a deliberate stop starts fresh. Every
/// other way out keeps it, so the next start loads it as after a crash.
fn stop_patrol(socket_path: &std::path::Path, state: &Mutex<DaemonState>) {
    let mut st = state.lock().unwrap();
    if st.armed {
        warn!(
            "received exit signal, stopping while armed: nothing is monitored until plugkill runs again"
        );
    } else {
        info!("received exit signal, shutting down gracefully");
    }
    st.stopping = true;
    st.remove_saved();
    drop(st);
    socket::cleanup_socket(socket_path);
}

/// What a start does with the kill that the start record holds.
#[derive(Debug)]
enum StartedKill {
    /// No kill recorded: the start goes on as usual.
    None,
    /// Power off at once, for the reason given.
    PowerOff(String),
    /// Go on with the kill under this config.
    GoOn(Box<config::Config>, daemon_state::KillRecord),
}

/// Decide what a start does with a kill that the start record holds, at
/// `now` on the boot clock. The kill goes on whatever the config says, learn
/// mode and dry run included. The machine powers off at once instead when the
/// count of this start could not be written, when this is a start past
/// `MAX_STARTS_WITHOUT_POLL`, when the config does not load, and when the
/// deadline counted from the recorded start has passed.
fn started_kill(
    persist: &daemon_state::Persist,
    load_config: impl FnOnce() -> Result<config::Config, Error>,
    now: BootInstant,
) -> StartedKill {
    let Some(kill) = persist.kill() else {
        return StartedKill::None;
    };
    if !persist.record_saved() {
        return StartedKill::PowerOff("the count of starts cannot be written".to_string());
    }
    if persist.starts() > daemon_state::MAX_STARTS_WITHOUT_POLL {
        return StartedKill::PowerOff(format!(
            "this is start {} in a row without a completed poll",
            persist.starts()
        ));
    }
    let config = match load_config() {
        Ok(config) => config,
        Err(e) => return StartedKill::PowerOff(format!("the config does not load: {e}")),
    };
    let deadline_secs = config.destruction.deadline_secs;
    if deadline_secs > 0 {
        if kill.started_at() > now {
            return StartedKill::PowerOff("the recorded start lies in the future".to_string());
        }
        if now.saturating_duration_since(kill.started_at()) >= Duration::from_secs(deadline_secs) {
            return StartedKill::PowerOff(format!("its deadline of {deadline_secs}s has passed"));
        }
    }
    StartedKill::GoOn(Box::new(config), kill.clone())
}

/// A start that finds a kill in the start record finishes it and does not
/// return. Without one it returns at once. `prepare` blocks the signals,
/// holds the watchdog and starts the deadline thread, as the poll loop has
/// done before a kill; the deadline counts from the recorded start.
fn finish_started_kill(
    persist: &daemon_state::Persist,
    load_config: impl FnOnce() -> Result<config::Config, Error>,
    config_path: &std::path::Path,
    now: BootInstant,
    power: &dyn kill::PowerOff,
    prepare: impl FnOnce() -> Option<kill::Deadline>,
    block_sleep: &dyn Fn(),
) {
    let (config, record) = match started_kill(persist, load_config, now) {
        StartedKill::None => return,
        StartedKill::PowerOff(why) => {
            let reason = persist.kill().map_or("", |k| k.reason());
            error!("the start record holds a kill ({reason}), and {why}: powering off now");
            kill::power_off(power)
        }
        StartedKill::GoOn(config, record) => (config, record),
    };
    let deadline = prepare();
    kill::execute_kill_sequence(
        &config,
        config_path,
        record.reason(),
        power,
        block_sleep,
        deadline.as_ref(),
        kill::KillStart {
            recorded: Some(record.started_at()),
            record: &kill::no_record,
        },
    );
    // A recorded kill is never a dry run, so the sequence has not returned.
    kill::power_off(power)
}

/// The `prepare` of `finish_started_kill` in the daemon.
fn prepare_started_kill(notify_socket: Option<std::ffi::OsString>) -> Option<kill::Deadline> {
    lock_memory();
    if let Err(e) = kill::block_all_signals() {
        error!("cannot block signals for the kill sequence: {e}");
    }
    log_queue::switch();
    let retry_socket = notify_socket.clone();
    hold_watchdog_for_kill(
        false,
        |message| sd_notify(notify_socket.as_deref(), message, Duration::ZERO),
        move |message| sd_notify(retry_socket.as_deref(), message, NOTIFY_SEND_TIMEOUT),
        || std::thread::sleep(WATCHDOG_HOLD_RETRY_PAUSE),
    );
    match kill::Deadline::start(&kill::SystemPowerOff) {
        Ok(deadline) => Some(deadline),
        Err(e) => {
            error!("cannot start the kill deadline thread, the kill has no deadline: {e}");
            None
        }
    }
}

/// The allowances of a loaded state that are still running at `now`. A start
/// leaves what they cover out of the baselines it takes fresh, through
/// `pci_ignore` and `skip_allowed_at_start`.
fn start_allowances(
    saved: Option<&plugkill_core::persist::SavedState>,
    now: BootInstant,
) -> HashSet<DeviceRef> {
    saved
        .iter()
        .flat_map(|s| s.allowances.iter())
        .filter(|a| a.is_active(now))
        .map(|a| a.id.clone())
        .collect()
}

/// `skip_allowed` on the baselines a start took fresh, as `capture_baselines`
/// does on a re-arm. A baseline the saved state gave back stays as it was
/// saved.
fn skip_allowed_at_start(
    bl: &mut Baselines,
    g: &config::GeneralConfig,
    from_saved: &daemon_state::FromSaved,
    allowed: &HashSet<DeviceRef>,
) {
    let fresh = Captured {
        usb: g.watch_usb && !from_saved.usb,
        thunderbolt: g.watch_thunderbolt && !from_saved.thunderbolt,
        sdcard: g.watch_sdcard && !from_saved.sdcard,
        display: g.watch_display && !from_saved.display,
    };
    skip_allowed(bl, allowed, fresh);
}

/// The PCI baseline of a start: the one the saved state gave back, or else a
/// fresh `enumerate` that leaves out the config list and, exactly, the
/// allowed functions, as each poll does.
fn start_pci_baseline(
    restored: Option<pci::PciSnapshot>,
    cfg: &config::Config,
    allowed: &HashSet<DeviceRef>,
    enumerate: impl FnOnce(&[String], &HashSet<String>) -> Result<pci::PciSnapshot, Error>,
) -> Result<pci::PciSnapshot, Error> {
    match restored {
        Some(snapshot) => Ok(snapshot),
        None => {
            let (ignore, exact) = pci_ignore(cfg, allowed);
            enumerate(&ignore, &exact)
        }
    }
}

/// The mode a start runs in. The saved mode wins over `--learn-mode`: a crash
/// changes nothing about what the daemon accepts.
fn start_mode(saved: Option<&plugkill_core::persist::SavedState>, learn_mode: bool) -> DaemonMode {
    match saved {
        Some(s) => {
            if learn_mode && s.mode != DaemonMode::Learn {
                warn!(
                    "--learn-mode ignored: the saved state is in {} mode",
                    s.mode
                );
            }
            s.mode
        }
        None if learn_mode => DaemonMode::Learn,
        None => DaemonMode::Enforce,
    }
}

/// The running boot's id, which the two files carry. A FreeBSD kernel before
/// 13.0 has none.
fn read_boot_id() -> Result<Option<plugkill_core::persist::BootId>, String> {
    #[cfg(target_os = "linux")]
    {
        plugkill_core::persist::read_boot_id(std::path::Path::new(BOOT_ID_PATH))
            .map(Some)
            .map_err(|e| e.to_string())
    }
    #[cfg(target_os = "freebsd")]
    {
        plugkill_core::persist::boot_id_from_sysctl(plugkill_core::platform_freebsd::sysctl_bytes(
            "kern.boot_id",
            32,
        ))
        .map_err(|e| format!("kern.boot_id: {e}"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        Ok(None)
    }
}

/// Baselines with nothing in them, for a start without a saved state.
fn no_baselines() -> Baselines {
    Baselines {
        usb: None,
        thunderbolt: None,
        sdcard: None,
        power: None,
        network: None,
        lid: None,
        pci: None,
        display: None,
        names: DeviceNames::default(),
    }
}

/// One line per watched bus: whether its baseline came from the saved state
/// or is taken fresh, because its settings changed or none was saved.
fn log_restored(g: &config::GeneralConfig, from_saved: &daemon_state::FromSaved) {
    let buses = [
        (g.watch_usb, from_saved.usb),
        (g.watch_thunderbolt, from_saved.thunderbolt),
        (g.watch_sdcard, from_saved.sdcard),
        (g.watch_power, from_saved.power),
        (g.watch_network, from_saved.network),
        (g.watch_lid, from_saved.lid),
        (g.watch_pci, from_saved.pci),
        (g.watch_display, from_saved.display),
    ];
    for ((_, label), (watched, kept)) in ipc::BUSES.iter().zip(buses) {
        if kept {
            info!("{label} baseline from the saved state");
        } else if watched {
            info!("{label} baseline taken fresh: its settings changed or none was saved");
        }
    }
}

/// Moves the watchdog deadline a day out, long enough for any kill sequence.
const WATCHDOG_HOLD_FOR_KILL: &[u8] = b"WATCHDOG_USEC=86400000000";

/// How long a notify message may wait for room in PID 1's queue. Any local
/// user can fill that queue.
const NOTIFY_SEND_TIMEOUT: Duration = Duration::from_secs(1);

/// The wait between two rounds of the hold thread.
const WATCHDOG_HOLD_RETRY_PAUSE: Duration = Duration::from_secs(1);

/// Send the watchdog hold before a real kill without the kill thread ever
/// waiting for PID 1.
///
/// `send_now` gets one attempt on the calling thread and must not wait. If
/// it fails, a thread keeps trying through `send_waiting`: each round the
/// hold, and if that is refused `WATCHDOG=1` and then `pause`, until a hold
/// is accepted. Until then the pings keep the watchdog from running out.
/// The thread logs, never the caller: the kill deadline is armed only after
/// this returns, and a log write can block. The thread warns only after its
/// first resend, right before its first pause, so a hold accepted there logs
/// only success. That warning can come before the deadline is armed, because
/// the caller does not wait for the thread. A thread that cannot be started
/// is noted for the kill sequence, which logs it after the arming. A dry run
/// sends nothing. Returns the thread, if one was started; the daemon does not
/// join it, the process ends with the kill.
fn hold_watchdog_for_kill<S, P>(
    dry_run: bool,
    send_now: impl FnOnce(&[u8]) -> std::io::Result<()>,
    mut send_waiting: S,
    mut pause: P,
) -> Option<std::thread::JoinHandle<()>>
where
    S: FnMut(&[u8]) -> std::io::Result<()> + Send + 'static,
    P: FnMut() + Send + 'static,
{
    if dry_run {
        return None;
    }
    let reason = match send_now(WATCHDOG_HOLD_FOR_KILL) {
        Ok(()) => return None,
        Err(e) => e.to_string(),
    };
    let thread_reason = reason.clone();
    let spawned = std::thread::Builder::new()
        .name(kill::WATCHDOG_HOLD_THREAD.into())
        .spawn(move || {
            let mut warned = false;
            loop {
                if send_waiting(WATCHDOG_HOLD_FOR_KILL).is_ok() {
                    info!("the systemd watchdog is extended for the kill");
                    return;
                }
                let _ = send_waiting(b"WATCHDOG=1");
                if !warned {
                    warn!(
                        "cannot extend the systemd watchdog for the kill: {thread_reason}, retrying"
                    );
                    warned = true;
                }
                pause();
            }
        });
    record_watchdog_hold_spawn(spawned, &reason)
}

/// Take the result of starting the hold thread. If the thread could not be
/// started, note why for the kill sequence to log after the deadline is
/// armed.
fn record_watchdog_hold_spawn(
    spawned: std::io::Result<std::thread::JoinHandle<()>>,
    reason: &str,
) -> Option<std::thread::JoinHandle<()>> {
    match spawned {
        Ok(thread) => Some(thread),
        Err(e) => {
            kill::note_watchdog_hold_lost(format!(
                "the first hold was refused ({reason}) and no thread could be started to retry it: {e}"
            ));
            None
        }
    }
}

/// A core dump would put the config (shred list, kill commands) and device
/// lists on disk where melt_self does not reach. The unit sets `LimitCORE=0`;
/// this also covers FreeBSD and unit files written before that line.
fn disable_core_dumps() -> std::io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit only reads the struct, which outlives the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Tell the systemd watchdog a poll completed. Only the first failure is
/// logged: one that persists ends in a watchdog restart, which logs itself.
fn ping_watchdog(socket: Option<&OsStr>, warned: &mut bool) {
    if let Err(e) = sd_notify(socket, b"WATCHDOG=1", NOTIFY_SEND_TIMEOUT)
        && !*warned
    {
        *warned = true;
        warn!("cannot ping the systemd watchdog: {e}");
    }
}

/// Send one sd_notify(3) message to `socket`, the service's `NOTIFY_SOCKET`.
/// Without one, not run by systemd or not asked to notify, this does nothing.
/// A send that finds no room in the queue within `wait` fails; with a `wait`
/// of zero it fails at once.
fn sd_notify(socket: Option<&OsStr>, message: &[u8], wait: Duration) -> std::io::Result<()> {
    let Some(path) = socket.filter(|p| !p.is_empty()) else {
        return Ok(());
    };
    let sock = UnixDatagram::unbound()?;
    if wait.is_zero() {
        // set_write_timeout rejects a zero duration.
        sock.set_nonblocking(true)?;
    } else {
        sock.set_write_timeout(Some(wait))?;
    }
    match path.as_bytes().strip_prefix(b"@") {
        #[cfg(target_os = "linux")]
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
            sock.send_to_addr(message, &addr)?;
        }
        _ => {
            sock.send_to(message, path)?;
        }
    }
    Ok(())
}

/// How far ahead of an allowance expiry the daemon warns.
const EXPIRY_WARN_AHEAD: Duration = Duration::from_secs(60);

/// What a poll iteration does with the state it drained under the lock.
#[derive(Debug, PartialEq, Eq)]
enum PollAction {
    /// Disarmed with nothing queued: sleep out the interval, run no checks.
    Skip,
    /// A kill a relay peer queued. The string is the violation description.
    Kill(String),
    /// Armed with nothing queued: run the bus checkers.
    Check,
}

/// Turn a drained `kill_pending` and the armed flag into what this poll does.
///
/// Pure, so the decision that turns a queued kill into a kill is testable
/// without a running daemon. The side effects stay at the call site: the
/// sleep, the bus checkers, and `kill::execute_kill_sequence`.
fn poll_action(remote_kill: Option<String>, is_armed: bool) -> PollAction {
    match remote_kill {
        // A remote kill overrides the disarm window: a trusted peer's KILL is
        // not the local operator's dock swap, and leaving it queued until
        // re-arm would fire it at an arbitrary later time. It also
        // short-circuits the bus checks, which have nothing to add.
        Some(reason) => {
            PollAction::Kill(format!("RELAY VIOLATION: remote kill from peer: {reason}"))
        }
        None if is_armed => PollAction::Check,
        None => PollAction::Skip,
    }
}

/// How the suspend watch reaches the poll loop. A suspend or a resume cuts
/// the loop's wait short. A suspend also makes the next check end every
/// grace that is already counting down, and a lid grace that would start
/// on that check, since no countdown can run while the machine sleeps. The
/// network checker gets the suspend count instead of the one-check flag.
#[derive(Default)]
struct PollWake {
    state: std::sync::Mutex<WakeState>,
    woken: std::sync::Condvar,
}

#[derive(Default)]
struct WakeState {
    woken: bool,
    /// logind's `PrepareForSleep(true)` signals so far.
    suspends: u64,
    /// `suspends` at the last `take_going_to_sleep`.
    suspends_taken: u64,
    /// The suspend that is running, if one is. Its number is `suspends`.
    suspend: Option<RunningSuspend>,
    /// A suspend ended without a resume signal since the last take.
    suspend_ended: bool,
    resumed: bool,
    /// Lets a test send its event only once the waiter is parked.
    #[cfg(test)]
    waiting: bool,
}

/// How long a suspend may run awake before it counts as over, for a suspend
/// that is announced and never happens.
const SUSPEND_AWAKE_LIMIT: Duration = Duration::from_secs(300);

/// A growth of the boot clock's lead above this is a sleep.
const SLEEP_SEEN_ABOVE: Duration = Duration::from_secs(1);

/// What the network checker needs to know about suspends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Suspends {
    /// logind's `PrepareForSleep(true)` signals so far.
    count: u64,
    /// Suspend number `count` while it is still running.
    running: Option<RunningSuspend>,
}

/// Whether a suspend has ended by the clocks: the machine has slept since
/// the signal, or it has been awake for `SUSPEND_AWAKE_LIMIT` since the
/// first signal.
fn suspend_over(suspend: RunningSuspend, now: SleepClocks) -> bool {
    now.slept.saturating_sub(suspend.slept_at_signal) > SLEEP_SEEN_ABOVE
        || now.awake.saturating_sub(suspend.awake_at_first_signal) >= SUSPEND_AWAKE_LIMIT
}

/// End a suspend that the clocks show over, marking that it ended without a
/// resume signal.
fn advance_suspend(st: &mut WakeState, clocks: SleepClocks) {
    if st.suspend.is_some_and(|s| suspend_over(s, clocks)) {
        st.suspend = None;
        st.suspend_ended = true;
    }
}

impl PollWake {
    /// A start that took over a marked network grace: its suspend is suspend
    /// number `suspends` and runs until the clocks show it over. It is no
    /// going-to-sleep for power and lid.
    fn resuming(suspends: u64, suspend: Option<RunningSuspend>) -> Self {
        Self {
            state: std::sync::Mutex::new(WakeState {
                suspends,
                suspends_taken: suspends,
                suspend,
                ..WakeState::default()
            }),
            woken: std::sync::Condvar::new(),
        }
    }

    /// A logind `PrepareForSleep`: `true` before sleep, `false` after resume.
    /// A resume leaves the flag set when no check took it before the machine
    /// slept, so the first check after the resume still sees the suspend.
    fn on_prepare_for_sleep(&self, going_to_sleep: bool) {
        self.on_prepare_for_sleep_at(going_to_sleep, SleepClocks::now());
    }

    fn on_prepare_for_sleep_at(&self, going_to_sleep: bool, clocks: SleepClocks) {
        let mut st = self.lock();
        st.woken = true;
        if going_to_sleep {
            st.suspends += 1;
            st.suspend = Some(RunningSuspend {
                awake_at_first_signal: st.suspend.map_or(clocks.awake, |s| s.awake_at_first_signal),
                slept_at_signal: clocks.slept,
            });
            st.suspend_ended = false;
        } else {
            st.suspend = None;
        }
        st.resumed |= !going_to_sleep;
        self.woken.notify_all();
    }

    /// The suspend watch may have missed a signal. A running suspend ends;
    /// true if there was one.
    fn on_watch_lost(&self) -> bool {
        let mut st = self.lock();
        let ended = st.suspend.take().is_some();
        st.suspend_ended |= ended;
        ended
    }

    /// The suspend count, and whether that suspend is still running at
    /// `clocks`. A suspend that the clocks show over ends here.
    #[cfg(test)]
    fn suspends(&self, clocks: SleepClocks) -> Suspends {
        let mut st = self.lock();
        advance_suspend(&mut st, clocks);
        Suspends {
            count: st.suspends,
            running: st.suspend,
        }
    }

    /// The suspend state at `clocks` and whether a suspend ended without a
    /// resume signal since the last call. Both are read under one lock so an
    /// end cannot land between them and be lost.
    fn take_suspends(&self, clocks: SleepClocks) -> (Suspends, bool) {
        let mut st = self.lock();
        advance_suspend(&mut st, clocks);
        let suspends = Suspends {
            count: st.suspends,
            running: st.suspend,
        };
        (suspends, std::mem::take(&mut st.suspend_ended))
    }

    /// Wait until `timeout` has passed or an event has come since the last
    /// wait, whichever is first.
    fn wait(&self, timeout: Duration) {
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut st = self.lock();
        #[cfg(test)]
        {
            st.waiting = true;
        }
        let (mut st, _) = self
            .woken
            .wait_timeout_while(st, timeout, |st| !st.woken)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.woken = false;
        #[cfg(test)]
        {
            st.waiting = false;
        }
    }

    /// Whether the machine is about to sleep. True for one check per
    /// suspend: a power grace that starts after it counts down as usual.
    fn take_going_to_sleep(&self) -> bool {
        let mut st = self.lock();
        let moved = st.suspends != st.suspends_taken;
        st.suspends_taken = st.suspends;
        moved
    }

    /// Whether the machine has resumed since the last call.
    fn take_resumed(&self) -> bool {
        std::mem::take(&mut self.lock().resumed)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WakeState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The kill sequence's request for a sleep block. FreeBSD has no logind, so
/// there is nothing to ask for.
fn block_sleep_for_kill() {
    #[cfg(target_os = "linux")]
    kill::block_sleep_in_background(lid::block_sleep);
}

/// The kill sequence's write of "kill started" into the start record, on a
/// thread of its own, so the sequence waits neither for the state lock nor
/// for the file. A write that fails is logged, and the kill goes on.
fn record_kill_in_background(
    state: &Arc<Mutex<DaemonState>>,
    at: BootInstant,
    reason: &str,
) -> Option<std::thread::JoinHandle<()>> {
    let state = Arc::clone(state);
    let reason = reason.to_string();
    let spawned = std::thread::Builder::new()
        .name("plugkill-record-kill".into())
        .spawn(move || {
            if let Err(e) = state.lock().unwrap().persist.record_kill(at, &reason) {
                error!("cannot record the kill in the start record, the kill goes on: {e}");
            }
        });
    match spawned {
        Ok(thread) => Some(thread),
        Err(e) => {
            error!("cannot start a thread to record the kill, the kill goes on: {e}");
            None
        }
    }
}

/// How long after a failed try, or a suspend that ends without a resume
/// signal, the daemon waits before asking logind for the inhibitor again.
const INHIBITOR_RETRY_DELAY: Duration = Duration::from_secs(30);

/// The sleep inhibitor retry state carried between poll passes, on the
/// monotonic clock.
#[derive(Default)]
struct InhibitorRetry {
    next_try: Option<Instant>,
    failed: bool,
}

impl InhibitorRetry {
    fn due(&self, now: Instant) -> bool {
        self.next_try.is_some_and(|at| now >= at)
    }

    fn schedule(&mut self, now: Instant) {
        self.next_try = now.checked_add(INHIBITOR_RETRY_DELAY);
    }
}

/// The startup's sleep inhibitor, also taken when a reload switches lid
/// watching on. Gives up after `LOGIND_TIMEOUT` and goes on without one.
fn take_sleep_inhibitor(failed_before: bool) -> Option<std::os::fd::OwnedFd> {
    lid::acquire_sleep_inhibitor(failed_before)
}

/// One line about a sleep inhibitor try, returned so a test can read its
/// level and text without a logger.
#[derive(Debug, PartialEq, Eq)]
struct InhibitorLog {
    level: log::Level,
    text: String,
}

/// The line for one try at the sleep inhibitor. The first failure of an
/// outage warns; later ones are debug. The first success after a failure
/// says the daemon holds the inhibitor again.
fn inhibitor_log(granted: bool, failed_before: bool) -> InhibitorLog {
    if granted {
        let (level, text) = if failed_before {
            (
                log::Level::Info,
                "the daemon holds the logind sleep inhibitor again",
            )
        } else {
            (
                log::Level::Info,
                "acquired logind sleep inhibitor for lid monitoring",
            )
        };
        return InhibitorLog {
            level,
            text: text.to_string(),
        };
    }
    #[cfg(target_os = "linux")]
    let (level, text) = (
        if failed_before {
            log::Level::Debug
        } else {
            log::Level::Warn
        },
        "failed to acquire sleep inhibitor; lid close may not be detected before suspend",
    );
    #[cfg(not(target_os = "linux"))]
    let (level, text) = (
        if failed_before {
            log::Level::Debug
        } else {
            log::Level::Info
        },
        "no sleep inhibitor on FreeBSD; set hw.acpi.lid_switch_state=NONE so lid close is seen before suspend",
    );
    InhibitorLog {
        level,
        text: text.to_string(),
    }
}

fn log_inhibitor(line: Option<InhibitorLog>) {
    let Some(line) = line else { return };
    match line.level {
        log::Level::Debug => log::debug!("{}", line.text),
        log::Level::Info => info!("{}", line.text),
        log::Level::Warn => warn!("{}", line.text),
        log::Level::Error => error!("{}", line.text),
        log::Level::Trace => log::trace!("{}", line.text),
    }
}

/// Ask logind for the sleep inhibitor when the daemon holds none, watching
/// lid is on, and no suspend is running. A try happens on a resume, when the
/// retry time has come, or when `force` marks a reload that switched lid
/// watching on. A failed try and a suspend that ends without a resume signal
/// set the next try 30 seconds later.
#[allow(clippy::too_many_arguments)]
fn retry_sleep_inhibitor<T>(
    inhibitor: &mut Option<T>,
    retry: &mut InhibitorRetry,
    now: Instant,
    watch_lid: bool,
    resumed: bool,
    suspend_running: bool,
    suspend_ended: bool,
    force: bool,
    take: impl FnOnce(bool) -> Option<T>,
) -> Option<InhibitorLog> {
    if !watch_lid || suspend_running {
        return None;
    }
    if suspend_ended && !resumed {
        retry.schedule(now);
        return None;
    }
    if inhibitor.is_some() || !(resumed || force || retry.due(now)) {
        return None;
    }
    let failed_before = retry.failed;
    let taken = take(failed_before);
    let line = inhibitor_log(taken.is_some(), failed_before);
    if taken.is_some() {
        *inhibitor = taken;
        retry.failed = false;
        retry.next_try = None;
    } else {
        retry.failed = true;
        if cfg!(target_os = "linux") {
            retry.schedule(now);
        } else {
            retry.next_try = None;
        }
    }
    Some(line)
}

/// Take the inhibitor at startup, then warn about logind's delay limit. A
/// failed try leaves the retry time set for the poll loop.
fn start_lid_watch<T>(
    retry: &mut InhibitorRetry,
    now: Instant,
    take: impl FnOnce(bool) -> Option<T>,
    warn_delay: impl FnOnce(),
) -> (Option<T>, Option<InhibitorLog>) {
    let mut inhibitor = None;
    let line = retry_sleep_inhibitor(
        &mut inhibitor,
        retry,
        now,
        true,
        false,
        false,
        false,
        true,
        take,
    );
    warn_delay();
    (inhibitor, line)
}

/// After a check that took the going-to-sleep flag. logind holds the suspend
/// until the delay inhibitor is given back, or until `InhibitDelayMaxSec`
/// has passed. A kill that starts keeps it, so the sequence gets that time.
/// Any other check gives it back, so the machine sleeps at once.
fn release_unless_killing<T>(inhibitor: &mut Option<T>, going_to_sleep: bool, kill: bool) {
    if going_to_sleep && !kill && inhibitor.take().is_some() {
        info!("nothing to act on before the suspend, sleep inhibitor given back");
    }
}

/// Warn when logind lets a suspend wait for plugkill less long than a kill
/// may take. The read is bounded by `LOGIND_TIMEOUT`.
fn warn_short_inhibit_delay(cfg: &config::Config) {
    #[cfg(target_os = "linux")]
    match lid::inhibit_delay_max_usec() {
        Some(Ok(usec)) => {
            if let Some(w) = inhibit_delay_warning(usec, cfg.destruction.deadline_secs) {
                warn!("{w}");
            }
        }
        Some(Err(e)) => {
            warn!(
                "cannot read InhibitDelayMaxUSec from logind, not comparing it with the kill deadline: {e}"
            );
        }
        // The bounded read has logged it.
        None => {}
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cfg;
}

/// The warning for a logind delay limit of `limit_usec` microseconds, less
/// than a kill deadline of `deadline_secs` plus 5 seconds. None when the limit
/// is long enough, or the deadline is off.
#[cfg(any(target_os = "linux", test))]
fn inhibit_delay_warning(limit_usec: u64, deadline_secs: u64) -> Option<String> {
    let recommended_secs = deadline_secs.saturating_add(5);
    if deadline_secs == 0 || limit_usec >= recommended_secs.saturating_mul(1_000_000) {
        return None;
    }
    Some(format!(
        "logind's InhibitDelayMaxSec is {:.1}s, less than the kill deadline of {deadline_secs}s plus 5 seconds: \
         a kill that starts as the machine goes to sleep may be frozen before the machine is off. \
         Raise InhibitDelayMaxSec in logind.conf to at least {recommended_secs}",
        limit_usec as f64 / 1e6
    ))
}

/// Hand a violation to an open pairing window. Returns the violation unless
/// the window admitted it, in which case it became an allowance and the daemon
/// logs what it took in. Only an appearance with a device identity is
/// admissible: an event, an enumeration failure and a device being removed all
/// stay violations.
fn admit_or_keep(
    state: &Arc<Mutex<DaemonState>>,
    violation: Violation,
    now: BootInstant,
) -> Option<Violation> {
    if !violation.appeared {
        return Some(violation);
    }
    let id = violation.id.clone()?;
    let mut st = state.lock().unwrap();
    // admit_paired logs what it took in, so there is nothing to add here.
    match st.admit_paired(
        id,
        violation.name.clone(),
        now,
        crate::socket::DISPLAY_IDENTITY,
    ) {
        Ok(true) => None,
        Ok(false) => Some(violation),
        Err(e) => {
            error!("pairing window closed: {e}");
            Some(violation)
        }
    }
}

/// Check the USB bus for violations, with the enumeration passed in so a test
/// can change what the bus holds. Returns every change `changes` lists, in its
/// order, each with the identity of the device behind it so `allow_last` and
/// the pairing window have something to act on. An enumeration that fails is
/// the one violation.
fn check_usb_with(
    enumerate: impl FnOnce() -> Result<DeviceSnapshot, Error>,
    cfg: &config::Config,
    bl: &Baselines,
    allowed: &HashSet<DeviceRef>,
) -> Vec<Violation> {
    if !cfg.general.watch_usb {
        return Vec::new();
    }
    let Some(baseline) = bl.usb.as_ref() else {
        return Vec::new();
    };
    match enumerate() {
        Ok(current) => current
            .changes(baseline, &build_usb_whitelist(cfg, allowed))
            .into_iter()
            .map(|change| {
                let appeared = matches!(
                    change,
                    DeviceChange::Added(_) | DeviceChange::CountIncreased { .. }
                );
                let id = change.device_id().clone();
                let name = bl
                    .names
                    .usb
                    .get(&(id.vendor_id.clone(), id.product_id.clone()))
                    .cloned();
                Violation::device(
                    format!("USB VIOLATION: {change}{}", shown(&name)),
                    DeviceRef::Usb(id),
                    name,
                    appeared,
                )
            })
            .collect(),
        Err(e) => vec![Violation::event(
            "usb",
            format!("USB VIOLATION: enumeration failure (possible tampering): {e}"),
        )],
    }
}

/// The SD card check, with the enumeration passed in so a test can change
/// what the bus holds. Returns every change `changes` lists, in its order, or
/// the enumeration failure as the one violation.
fn check_sdcard_with(
    enumerate: impl FnOnce() -> Result<SdCardSnapshot, Error>,
    cfg: &config::Config,
    bl: &Baselines,
    allowed: &HashSet<DeviceRef>,
) -> Vec<Violation> {
    if !cfg.general.watch_sdcard {
        return Vec::new();
    }
    let Some(sd_base) = bl.sdcard.as_ref() else {
        return Vec::new();
    };
    match enumerate() {
        Ok(current) => current
            .changes(sd_base, &build_sdcard_whitelist(cfg, allowed))
            .into_iter()
            .map(|change| {
                let appeared = matches!(change, SdCardChange::Added(_));
                let id = change.device_id().clone();
                let name = bl.names.sdcard.get(&id.serial).cloned();
                Violation::device(
                    format!("SD CARD VIOLATION: {change}{}", shown(&name)),
                    DeviceRef::SdCard(id),
                    name,
                    appeared,
                )
            })
            .collect(),
        Err(e) => vec![Violation::event(
            "sdcard",
            format!("SD CARD VIOLATION: enumeration failure (possible tampering): {e}"),
        )],
    }
}

/// The Thunderbolt check, with the enumeration passed in so a test can point
/// it at a fake sysfs root. Returns every change `changes` lists, in its
/// order, or the enumeration failure as the one violation.
fn check_thunderbolt_with(
    enumerate: impl FnOnce() -> Result<ThunderboltSnapshot, Error>,
    cfg: &config::Config,
    bl: &Baselines,
    allowed: &HashSet<DeviceRef>,
) -> Vec<Violation> {
    if !cfg.general.watch_thunderbolt {
        return Vec::new();
    }
    let Some(tb_base) = bl.thunderbolt.as_ref() else {
        return Vec::new();
    };
    match enumerate() {
        Ok(current) => current
            .changes(tb_base, &build_thunderbolt_whitelist(cfg, allowed))
            .into_iter()
            .map(|change| {
                let appeared = matches!(change, ThunderboltChange::Added(_));
                let id = change.device_id().clone();
                let name = bl.names.thunderbolt.get(&id.unique_id).cloned();
                Violation::device(
                    format!("THUNDERBOLT VIOLATION: {change}{}", shown(&name)),
                    DeviceRef::Thunderbolt(id),
                    name,
                    appeared,
                )
            })
            .collect(),
        Err(e) => vec![Violation::event(
            "thunderbolt",
            format!("THUNDERBOLT VIOLATION: enumeration failure (possible tampering): {e}"),
        )],
    }
}

/// A friendly name as it appears in a violation line, or nothing.
fn shown(name: &Option<String>) -> String {
    name.as_ref().map(|n| format!(" [{n}]")).unwrap_or_default()
}

/// The identities of every allowance that has not expired at `now`, lifted out
/// of the state lock so the bus checkers can consult them without holding it.
/// Expired entries are already invisible here, before any sweep runs.
fn allowed_ids(daemon_state: &Arc<Mutex<DaemonState>>, now: BootInstant) -> HashSet<DeviceRef> {
    daemon_state
        .lock()
        .unwrap()
        .allowances
        .active(now)
        .map(|a| a.id.clone())
        .collect()
}

/// The config ignore tokens and the exact PCI selectors, kept apart. PCI
/// filters at enumeration rather than against a whitelist snapshot, so that is
/// where its allowances go: the same point the config exception is already
/// applied. Config entries that are full selectors match exactly; shorter
/// entries keep their substring match. Allowances must match one selector exactly.
fn pci_ignore(
    cfg: &config::Config,
    allowed: &HashSet<DeviceRef>,
) -> (Vec<String>, HashSet<String>) {
    let (ignore, mut exact) = pci::split_ignore(&cfg.pci.ignore);
    exact.extend(allowed.iter().filter_map(|id| match id {
        DeviceRef::Pci(selector) => Some(selector.clone()),
        _ => None,
    }));
    (ignore, exact)
}

/// Blank every connector holding an allowed monitor. Applied to both sides of
/// a comparison it makes that monitor invisible: it matches on whatever port
/// it is plugged into, and a different monitor on the same port still reads as
/// a change. Identity, never connector name.
fn hide_allowed_displays(
    snapshot: &display::DisplaySnapshot,
    allowed: &HashSet<DeviceRef>,
) -> display::DisplaySnapshot {
    let mut out = snapshot.clone();
    if allowed.is_empty() {
        return out;
    }
    for c in &mut out.connectors {
        if c.edid
            .as_ref()
            .is_some_and(|e| allowed.contains(&DeviceRef::Display(e.clone())))
        {
            c.connected = false;
            c.edid = None;
        }
    }
    out
}

/// Drop every device matching an active allowance out of a freshly captured
/// baseline. This is what separates an allowance from a disarm: a device
/// captured into the baseline would stay accepted whether or not its allowance
/// still existed, and revoking would do nothing. Skipping it means the device
/// is accepted because of the allowance and for no other reason, so revoking
/// makes it read as newly appeared on the next poll. PCI is absent here
/// because it is filtered at enumeration by `pci_ignore`.
///
/// Only the buses in `captured` are stripped. A standing baseline taken
/// before the allowance existed already accounts for the device: on USB,
/// which counts instances, stripping it again would leave the live count one
/// above what the baseline and the whitelist allow between them, a kill with
/// no hardware change. On the other buses it would make the end of the
/// allowance a kill for a device that was there when the bus was armed.
fn skip_allowed(bl: &mut Baselines, allowed: &HashSet<DeviceRef>, captured: Captured) {
    if allowed.is_empty() {
        return;
    }
    if captured.usb
        && let Some(usb) = bl.usb.take()
    {
        bl.usb = Some(DeviceSnapshot::from_map(
            usb.devices()
                .iter()
                // An allowance covers one instance, the same as the count of 1
                // build_usb_whitelist credits it with. Dropping the whole entry
                // would leave the other instances uncovered.
                .filter_map(|(id, count)| {
                    let keep = if allowed.contains(&DeviceRef::Usb(id.clone())) {
                        count.saturating_sub(1)
                    } else {
                        *count
                    };
                    (keep > 0).then(|| (id.clone(), keep))
                })
                .collect(),
        ));
    }
    if captured.thunderbolt
        && let Some(tb) = bl.thunderbolt.take()
    {
        bl.thunderbolt = Some(ThunderboltSnapshot::from_set(
            tb.devices()
                .iter()
                .filter(|id| !allowed.contains(&DeviceRef::Thunderbolt((*id).clone())))
                .cloned()
                .collect(),
        ));
    }
    if captured.sdcard
        && let Some(sd) = bl.sdcard.take()
    {
        bl.sdcard = Some(SdCardSnapshot::from_set(
            sd.devices()
                .iter()
                .filter(|id| !allowed.contains(&DeviceRef::SdCard((*id).clone())))
                .cloned()
                .collect(),
        ));
    }
    if captured.display
        && let Some(dp) = bl.display.take()
    {
        bl.display = Some(hide_allowed_displays(&dp, allowed));
    }
}

/// The buses whose baseline one `capture_baselines` call re-enumerated, out
/// of those `skip_allowed` strips.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Captured {
    usb: bool,
    thunderbolt: bool,
    sdcard: bool,
    display: bool,
}

/// Which of the buses `skip_allowed` strips one `capture_baselines` call
/// captures. The capture and the strip both read this, so they cannot
/// disagree about a bus.
fn buses_to_capture(g: &config::GeneralConfig, bl: &Baselines, only_missing: bool) -> Captured {
    Captured {
        usb: g.watch_usb && !(only_missing && bl.usb.is_some()),
        thunderbolt: g.watch_thunderbolt && !(only_missing && bl.thunderbolt.is_some()),
        sdcard: g.watch_sdcard && !(only_missing && bl.sdcard.is_some()),
        display: g.watch_display && !(only_missing && bl.display.is_some()),
    }
}

/// Check for PCI add/remove violations, every change `changes` lists, in its
/// order, each carrying the selector of the device behind it so `pair` and
/// `allow_last` have something to act on. A removal keeps no identity: there
/// is nothing plugged in to allow. Enumeration failure is logged rather than
/// treated as a kill, since the FreeBSD backend shells out to pciconf. The
/// enumeration is passed in so a test can change what the bus holds.
fn check_pci_violation_with(
    enumerate: impl FnOnce(&[String], &HashSet<String>) -> Result<pci::PciSnapshot, Error>,
    config_arc: &Arc<RwLock<config::Config>>,
    baselines: &Arc<RwLock<Baselines>>,
    daemon_state: &Arc<Mutex<DaemonState>>,
    now: BootInstant,
) -> Vec<Violation> {
    let cfg = config_arc.read().unwrap();
    if !cfg.general.watch_pci {
        return Vec::new();
    }

    let bl = baselines.read().unwrap();
    let Some(baseline) = bl.pci.as_ref() else {
        return Vec::new();
    };

    let (ignore, exact) = pci_ignore(&cfg, &allowed_ids(daemon_state, now));
    let current = match enumerate(&ignore, &exact) {
        Ok(c) => c,
        Err(e) => {
            warn!("PCI enumeration failed: {e}");
            return Vec::new();
        }
    };

    let changes = current.changes(baseline);
    drop(bl);
    if changes.is_empty() {
        return Vec::new();
    }

    if cfg.pci.policy == PciPolicy::Monitor {
        for change in &changes {
            info!("PCI change: {change} (monitor mode, no action)");
        }
        baselines.write().unwrap().pci = Some(current);
        return Vec::new();
    }

    changes
        .into_iter()
        .map(|change| {
            let description = format!("PCI VIOLATION: {change}");
            match change {
                pci::PciChange::Added(selector) => {
                    Violation::device(description, DeviceRef::Pci(selector), None, true)
                }
                pci::PciChange::Removed(_) => Violation::event("pci", description),
            }
        })
        .collect()
}

/// Check for display changes by comparing the current snapshot against the
/// baseline. Reports every difference `changes` lists, in its order: a
/// connector appearing or disappearing, connecting or disconnecting, or a
/// different monitor on the same connector. Each carries the monitor's EDID
/// identity when the change names one, so `pair` and `allow_last` can allow
/// that monitor and not the port it happens to sit in. The display read is
/// passed in so a test can change what the connectors hold.
fn check_display_violation_with(
    read_display: impl FnOnce(&[String]) -> display::DisplaySnapshot,
    config_arc: &Arc<RwLock<config::Config>>,
    baselines: &Arc<RwLock<Baselines>>,
    daemon_state: &Arc<Mutex<DaemonState>>,
    now: BootInstant,
) -> Vec<Violation> {
    let cfg = config_arc.read().unwrap();
    if !cfg.general.watch_display {
        return Vec::new();
    }

    let Some(baseline) = baselines.read().unwrap().display.clone() else {
        return Vec::new();
    };
    let allowed = allowed_ids(daemon_state, now);
    // Both sides are blanked, so an allowed monitor cancels out wherever it is
    // plugged in. The blanked snapshot is never stored, so a revoke takes
    // effect on the next poll with nothing to undo.
    let current = hide_allowed_displays(&read_display(&cfg.display.ignore), &allowed);
    let changes = current.changes(&hide_allowed_displays(&baseline, &allowed));
    if changes.is_empty() {
        return Vec::new();
    }

    if cfg.display.policy == DisplayPolicy::Monitor {
        for change in &changes {
            info!("display change: {change} (monitor mode, no action)");
        }
        baselines.write().unwrap().display = Some(current);
        return Vec::new();
    }

    changes
        .into_iter()
        .map(|change| {
            let description = format!("DISPLAY VIOLATION: {change}");
            match display_identity(&change, &current) {
                Some(id) => {
                    let name = Some(id.name.clone()).filter(|n| !n.is_empty());
                    Violation::device(description, DeviceRef::Display(id), name, true)
                }
                None => Violation::event("display", description),
            }
        })
        .collect()
}

/// The monitor a display change names, when it names one. A replacement
/// carries the new panel's identity; a connector appearing or connecting is
/// looked up in the snapshot that reported it. A disconnect, a connector
/// vanishing and a platform that reports only a counter have no monitor to allow.
fn display_identity(
    change: &display::DisplayChange,
    current: &display::DisplaySnapshot,
) -> Option<plugkill_core::edid::EdidId> {
    let connector = match change {
        display::DisplayChange::Replaced { now, .. } => return now.clone(),
        display::DisplayChange::Appeared(c) | display::DisplayChange::Connected(c) => c,
        _ => return None,
    };
    current
        .connectors
        .iter()
        .find(|k| &k.connector == connector)
        .and_then(|k| k.edid.clone())
}

/// Check for power supply violations, managing grace period and trigger-once state.
/// Returns a violation description if one should be triggered, or None. The
/// two hardware reads are handed in so the grace set and clear paths can be
/// tested. Both stay lazy: neither is read on a poll that returns before it
/// needs them.
fn check_power_violation_with(
    read_power: impl FnOnce() -> PowerState,
    session_locked: impl FnOnce() -> Option<bool>,
    config_arc: &Arc<RwLock<config::Config>>,
    baselines: &Arc<RwLock<Baselines>>,
    daemon_state: &Arc<Mutex<DaemonState>>,
    clock: impl Fn() -> BootInstant,
    going_to_sleep: bool,
) -> Option<String> {
    let cfg = config_arc.read().unwrap();
    if !cfg.general.watch_power {
        return None;
    }

    let bl = baselines.read().unwrap();
    let baseline_power = bl.power?;
    drop(bl);

    let current = read_power();

    // Taken on battery, or when plugkill could not read the power state:
    // there is no cable to watch until a poll reads AC. Under monitor the
    // baseline follows every reading instead.
    let waiting = baseline_power != PowerState::Ac;

    // Only a positive AC reading ends a countdown. A reading of Unknown while
    // one runs counts as still on battery, or a failing read could hold off
    // the kill for as long as it keeps failing.
    let on_battery = |st: &DaemonState| {
        current == PowerState::Battery
            || (current == PowerState::Unknown && st.power_unplug_at.is_some())
    };

    // Read before the state lock is taken: logind can take up to its timeout
    // to answer, and every socket command waits on that lock. Asked only on a
    // poll that reaches the lock check below. Only this thread sets
    // power_unplug_at and power_trigger_once_fired, so the short peek cannot
    // miss a poll that reaches the check.
    let lock_state = if cfg.power.require_locked
        && cfg.power.policy != PowerPolicy::Monitor
        && baseline_power == PowerState::Ac
        && {
            let st = daemon_state.lock().unwrap();
            on_battery(&st)
                && !(cfg.power.policy == PowerPolicy::TriggerOnce && st.power_trigger_once_fired)
        } {
        session_locked()
    } else {
        None
    };

    let mut st = daemon_state.lock().unwrap();
    let slept_start = st.ended_by_sleep.power.take();

    if cfg.power.policy == PowerPolicy::Monitor {
        st.power_grace = None;
        if current != baseline_power {
            info!("power state changed: {baseline_power} -> {current} (monitor mode, no action)");
            // The baseline moves with the reading, or the same transition is
            // logged again on every poll for as long as the cable stays out.
            drop(st);
            let mut bl = baselines.write().unwrap();
            bl.power = Some(current);
        }
        return None;
    }

    if !on_battery(&st) {
        if st.power_unplug_at.is_some() {
            info!("AC power restored during grace period");
            st.power_unplug_at = None;
        }
        st.power_grace = None;
        if current == PowerState::Ac && waiting {
            // Not under the state lock: capture_baselines takes the two the
            // other way round.
            drop(st);
            if baseline_power == PowerState::Battery {
                info!("AC connected: the power baseline is now AC, and pulling it is a violation");
            } else {
                info!("power read as AC: the power baseline is now AC, and the power check starts");
            }
            baselines.write().unwrap().power = Some(PowerState::Ac);
        }
        return None;
    }

    if cfg.power.policy == PowerPolicy::TriggerOnce && st.power_trigger_once_fired {
        return None;
    }

    // No poll has read AC since the baseline was taken, so nothing was
    // unplugged to notice. An unplug time restored with an unknown baseline
    // stays until AC is read, and counts for nothing.
    if waiting {
        return None;
    }

    if cfg.power.require_locked {
        match lock_state {
            Some(true) => {}
            Some(false) => {
                // Someone is sitting at the machine, so a cable coming out is
                // not a theft. The time is still recorded: if the session
                // locks later, the countdown runs from when it came out.
                if st.power_unplug_at.is_none() {
                    st.power_unplug_at = Some(clock());
                }
                // No countdown runs while the lock requirement is unmet.
                st.power_grace = None;
                return None;
            }
            None => {
                // A lock state nobody can read must not become a way to
                // switch the check off.
                warn!("cannot determine session lock state, proceeding with power check");
            }
        }
    }

    if cfg.power.grace_secs > 0 {
        let now = clock();
        let grace = Duration::from_secs(cfg.power.grace_secs);
        match st.power_unplug_at {
            None => {
                info!(
                    "AC power removed, grace period started ({}s)",
                    cfg.power.grace_secs
                );
                st.power_unplug_at = Some(now);
                if let Some(until) = grace_until(now, grace, now) {
                    st.power_grace = Some(Grace {
                        until,
                        reason: "AC power removed".to_string(),
                    });
                    return None;
                }
            }
            Some(unplug_time) => {
                let ended = ends_for_sleep(going_to_sleep, &st.power_grace)
                    || slept_start == Some(unplug_time);
                if !ended && let Some(until) = grace_until(unplug_time, grace, now) {
                    // Still within grace period. Set rather than keep: a
                    // session that just locked starts its countdown here.
                    st.power_grace = Some(Grace {
                        until,
                        reason: "AC power removed".to_string(),
                    });
                    return None;
                }
                // Past the grace period, so this falls through to the
                // violation below.
            }
        }
    } else if st.power_unplug_at.is_none() {
        // Nothing is waited out, so the time is only for the log.
        st.power_unplug_at = Some(clock());
    }
    st.power_grace = None;

    Some(format!(
        "POWER VIOLATION: AC power removed (policy: {})",
        cfg.power.policy
    ))
}

/// Check for network link-down violations, managing grace period.
/// Returns a violation description if one should be triggered, or None. The
/// enumeration is handed in so the grace set and clear paths can be tested.
/// It stays lazy: an unwatched or unbaselined bus never enumerates.
fn check_network_violation_with(
    read_interfaces: impl FnOnce(&[String]) -> network::NetworkSnapshot,
    config_arc: &Arc<RwLock<config::Config>>,
    baselines: &Arc<RwLock<Baselines>>,
    daemon_state: &Arc<Mutex<DaemonState>>,
    clock: impl Fn() -> BootInstant,
    suspends: Suspends,
) -> Option<String> {
    let cfg = config_arc.read().unwrap();
    if !cfg.general.watch_network {
        return None;
    }

    baselines.read().unwrap().network.as_ref()?;

    let current = read_interfaces(&cfg.network.interfaces);

    let mut bl = baselines.write().unwrap();
    let baseline_network = bl.network.as_mut()?;
    for iface in baseline_network.adopt_links_up(&current) {
        info!("network link up on {iface}, watching it from now on");
    }

    // A countdown ends only when every watched link reads up again. A link
    // that cannot be read keeps it going. Only the poll thread sets
    // network_link_down_at, but a new baseline can clear it. A stale peek
    // only widens what counts as down, because the decision is made below
    // under one lock of the state.
    let counting = daemon_state.lock().unwrap().network_link_down_at.is_some();
    let change = current.detect_link_down(baseline_network).or_else(|| {
        counting
            .then(|| current.detect_link_unknown(baseline_network))
            .flatten()
    });

    let change = match change {
        Some(c) => c,
        None => {
            let mut st = daemon_state.lock().unwrap();
            if st.network_link_down_at.is_some() {
                info!("network link restored during grace period");
                st.clear_network_down();
            }
            st.network_grace = None;
            return None;
        }
    };

    drop(bl);

    if cfg.network.policy == NetworkPolicy::Monitor {
        info!("network link change: {change} (monitor mode, no action)");
        let mut st = daemon_state.lock().unwrap();
        st.network_grace = None;
        drop(st);
        // The baseline moves with the reading, or the same change is logged
        // again on every poll for as long as the link stays down.
        let mut bl = baselines.write().unwrap();
        bl.network = Some(current);
        return None;
    }

    // The baselines before the state, in the order of every lock taker: a
    // marked grace that starts again is saved before it counts.
    let bl = baselines.read().unwrap();
    let mut st = daemon_state.lock().unwrap();
    let slept_start = st.ended_by_sleep.network.take();

    if cfg.network.grace_secs > 0 {
        let now = clock();
        let grace = Duration::from_secs(cfg.network.grace_secs);
        let reason = format!("link down on {}", change.interface);
        match st.network_link_down_at {
            None => {
                st.network_link_down_at = Some(now);
                st.network_down_suspends = suspends.count;
                st.network_down_held = suspends.running;
                if suspends.running.is_some() {
                    info!(
                        "network link down on {} while suspending, grace period ({}s) starts when the suspend is over",
                        change.interface, cfg.network.grace_secs
                    );
                    st.network_grace = None;
                    return None;
                }
                info!(
                    "network link down on {}, grace period started ({}s)",
                    change.interface, cfg.network.grace_secs
                );
                if let Some(until) = grace_until(now, grace, now) {
                    st.network_grace = Some(Grace { until, reason });
                    return None;
                }
            }
            Some(down_time) => {
                // A suspend signal since the grace started or started again
                // ends it, held or not. So does a sleep while the daemon was
                // down, for a grace that was counting down.
                let suspended =
                    suspends.count != st.network_down_suspends || slept_start == Some(down_time);
                if st.network_down_held.is_some() && !suspended {
                    if suspends.running.is_some() {
                        st.network_grace = None;
                        return None;
                    }
                    st.network_link_down_at = Some(now);
                    st.network_down_held = None;
                    match st.save_before_counting(&cfg, &bl, clock()) {
                        Ok(()) => {
                            info!(
                                "the suspend is over, network grace period on {} starts again ({}s)",
                                change.interface, cfg.network.grace_secs
                            );
                            if let Some(until) = grace_until(now, grace, now) {
                                st.network_grace = Some(Grace { until, reason });
                                return None;
                            }
                        }
                        Err(e) => {
                            error!(
                                "the suspend is over, but the new start of the network grace period on {} is {e}; it keeps its first start and fires",
                                change.interface
                            );
                            st.network_link_down_at = Some(down_time);
                        }
                    }
                } else if !suspended && let Some(until) = grace_until(down_time, grace, now) {
                    st.network_grace = Some(Grace { until, reason });
                    return None;
                }
            }
        }
    } else if st.network_link_down_at.is_none() {
        st.network_link_down_at = Some(clock());
        st.network_down_suspends = suspends.count;
    }
    st.network_grace = None;

    Some(format!("NETWORK VIOLATION: {change}"))
}

/// Check for lid close violations, managing grace period.
/// Returns a violation description if one should be triggered, or None. The
/// logind read is handed in so the grace set and clear paths can be tested.
/// It stays lazy: an unwatched or unbaselined bus never calls logind.
fn check_lid_violation_with(
    read_lid: impl FnOnce() -> LidState,
    config_arc: &Arc<RwLock<config::Config>>,
    baselines: &Arc<RwLock<Baselines>>,
    daemon_state: &Arc<Mutex<DaemonState>>,
    clock: impl Fn() -> BootInstant,
    going_to_sleep: bool,
) -> Option<String> {
    let cfg = config_arc.read().unwrap();
    if !cfg.general.watch_lid {
        return None;
    }

    let bl = baselines.read().unwrap();
    let baseline_lid = bl.lid?;
    drop(bl);

    let current = read_lid();

    // Taken closed, or under policy kill when plugkill could not read the
    // lid: nothing can close until a poll reads the lid open. Under monitor
    // an unknown baseline moves only on a close, in the monitor branch below.
    let waiting = baseline_lid == LidState::Closed
        || (baseline_lid == LidState::Unknown && cfg.lid.policy == LidPolicy::Kill);

    // Only the lid reading open ends a countdown. A reading of Unknown while
    // one runs counts as still closed, or a stalling logind could hold off
    // the kill for as long as the lid stays shut. Only this thread sets
    // lid_close_at, so the peek cannot go stale.
    let closed = match current {
        LidState::Closed => true,
        LidState::Open => false,
        LidState::Unknown => daemon_state.lock().unwrap().lid_close_at.is_some(),
    };

    if !closed {
        let mut st = daemon_state.lock().unwrap();
        let slept_start = st.ended_by_sleep.lid.take();
        // The machine slept before any check saw the suspend, so the grace
        // could only run out during the sleep. A lid that reads open after
        // the resume does not cancel it. A close time restored with an unknown
        // baseline counts for nothing.
        let fire = cfg.lid.policy != LidPolicy::Monitor
            && baseline_lid != LidState::Unknown
            && (ends_for_sleep(going_to_sleep, &st.lid_grace)
                || slept_start.is_some() && slept_start == st.lid_close_at);
        if st.lid_close_at.is_some() && !fire {
            info!("lid reopened during grace period");
        }
        st.lid_close_at = None;
        st.lid_grace = None;
        if current == LidState::Open && waiting {
            // Not under the state lock: capture_baselines takes the two the
            // other way round.
            drop(st);
            if cfg.lid.policy == LidPolicy::Monitor {
                info!("lid opened (monitor mode, no action)");
            } else if baseline_lid == LidState::Closed {
                info!("lid opened: the lid baseline is now open, and closing it is a violation");
            } else {
                info!(
                    "lid read as open: the lid baseline is now open, and closing it is a violation"
                );
            }
            baselines.write().unwrap().lid = Some(LidState::Open);
        }
        return fire.then(|| "LID VIOLATION: laptop lid closed".to_string());
    }

    // Not read open since the baseline was taken, so nothing closed. A close
    // time restored with an unknown baseline stays until the lid reads open,
    // and counts for nothing.
    if waiting {
        return None;
    }

    if cfg.lid.policy == LidPolicy::Monitor {
        info!("lid closed (monitor mode, no action)");
        let mut st = daemon_state.lock().unwrap();
        st.lid_grace = None;
        drop(st);
        let mut bl = baselines.write().unwrap();
        bl.lid = Some(LidState::Closed);
        return None;
    }

    let mut st = daemon_state.lock().unwrap();
    let slept_start = st.ended_by_sleep.lid.take();

    if cfg.lid.grace_secs > 0 {
        let now = clock();
        let grace = Duration::from_secs(cfg.lid.grace_secs);
        match st.lid_close_at {
            None => {
                st.lid_close_at = Some(now);
                // A lid first seen closed on the going-to-sleep check is the
                // close that puts the machine to sleep. Its grace could only
                // run out while the machine sleeps.
                if !going_to_sleep && let Some(until) = grace_until(now, grace, now) {
                    info!("lid closed, grace period started ({}s)", cfg.lid.grace_secs);
                    st.lid_grace = Some(Grace {
                        until,
                        reason: "lid closed".to_string(),
                    });
                    return None;
                }
            }
            Some(close_time) => {
                let ended = ends_for_sleep(going_to_sleep, &st.lid_grace)
                    || slept_start == Some(close_time);
                if !ended && let Some(until) = grace_until(close_time, grace, now) {
                    st.lid_grace = Some(Grace {
                        until,
                        reason: "lid closed".to_string(),
                    });
                    return None;
                }
            }
        }
    } else if st.lid_close_at.is_none() {
        st.lid_close_at = Some(clock());
    }
    st.lid_grace = None;

    Some("LID VIOLATION: laptop lid closed".to_string())
}

/// Warn for every configured interface the network baseline does not show as
/// up. Until it comes up, nothing on it is watched.
fn warn_network_baseline(snapshot: &network::NetworkSnapshot, configured: &[String]) {
    for (iface, state) in snapshot.configured_not_up(configured) {
        match state {
            Some(state) => {
                warn!("network interface {iface} is {state} at baseline, watched once it comes up")
            }
            None => warn!(
                "network interface {iface} not found or not a physical NIC, watched once it comes up"
            ),
        }
    }
}

/// The deadline of a grace that started at `start`, while it still runs at
/// `now`. None once it has run out, and also when the deadline does not fit
/// on the clock, so the violation fires rather than wait forever.
fn grace_until(start: BootInstant, grace: Duration, now: BootInstant) -> Option<BootInstant> {
    start.checked_add(grace).filter(|&until| now < until)
}

/// Whether a grace that is counting down ends now, because the machine is
/// about to sleep and nothing can check on it while it does.
fn ends_for_sleep(going_to_sleep: bool, grace: &Option<Grace>) -> bool {
    going_to_sleep && grace.is_some()
}

/// The kill a poll runs for a violation.
#[derive(Debug, PartialEq, Eq)]
struct PollKill {
    description: String,
    /// The start the start record holds, which the deadline counts from.
    recorded: Option<BootInstant>,
    dry_run: bool,
}

/// Decide whether the poll kills for a violation. A kill in the start record
/// runs for real whatever the config says now, so that no record stays
/// behind while the daemon patrols.
fn poll_kill(
    state: &Arc<Mutex<DaemonState>>,
    violation: Violation,
    config: &config::Config,
) -> Option<PollKill> {
    if !handle_violation(state, &violation, config) {
        return None;
    }
    let recorded = state.lock().unwrap().recorded_kill();
    Some(PollKill {
        description: violation.description,
        recorded,
        dry_run: config.general.dry_run && recorded.is_none(),
    })
}

/// Handle a violation according to the current daemon mode.
/// Returns true if the kill sequence should proceed (enforce mode),
/// false if the violation was only logged (learn mode).
///
/// A trigger-once power violation is spent here, under the same lock as the
/// mode, and only when it leads to a real kill: an unplug that was only
/// logged or simulated in dry run fires again after `enforce`.
///
/// A kill from a relay peer skips the mode check: the socket refused it in
/// learn mode, and once accepted, a `learn` before this poll does not call
/// it off.
///
/// A violation the pass before handled in the same mode and dry run setting
/// is a repeat. In learn mode and in a dry run a repeat is not logged,
/// counted or simulated again, and this returns false. A real kill is never
/// held back. Every violation but a relay kill joins the violations of this
/// pass, under the same lock as the decision, and `finish_pass` puts them in
/// the history when the pass ends. A kill from a relay peer is never a
/// repeat, goes into the history here and leaves the violations the last
/// pass handled as they are.
fn handle_violation(
    state: &Arc<Mutex<DaemonState>>,
    violation: &Violation,
    config: &config::Config,
) -> bool {
    let mut st = state.lock().unwrap();
    let (bus, description) = (violation.bus, &violation.description);
    let mode = if bus == "relay" {
        DaemonMode::Enforce
    } else {
        st.mode
    };
    // A recorded kill is real whatever the config says.
    let dry_run = config.general.dry_run && st.recorded_kill().is_none();
    let repeat = if bus == "relay" {
        st.record_violation(violation.clone());
        false
    } else {
        let found = HandledViolation {
            bus,
            id: violation.id.clone(),
            description: description.clone(),
            mode,
            dry_run,
        };
        let repeat = is_repeat(&st.last_pass, &found);
        st.this_pass.push((violation.clone(), found));
        repeat
    };
    match mode {
        DaemonMode::Enforce => {
            if dry_run {
                if repeat {
                    return false;
                }
                // A real kill logs this after the deadline is armed.
                error!("{description}");
            }
            if bus == "power"
                && config.power.policy == PowerPolicy::TriggerOnce
                && !config.general.dry_run
            {
                st.power_trigger_once_fired = true;
            }
            true
        }
        DaemonMode::Learn => {
            if repeat {
                return false;
            }
            st.violations_logged += 1;
            warn!("LEARN mode: {description}");
            false
        }
    }
}

/// Whether `found` is a repeat: whether `last`, the violations the pass
/// before handled, holds it in the same mode and dry run setting.
///
/// Pure, like `poll_action`, so the rule is testable without a running
/// daemon.
fn is_repeat(last: &[HandledViolation], found: &HandledViolation) -> bool {
    last.contains(found)
}

/// USB product names keyed by (vendor id, product id), the shape
/// `DeviceNames::usb` holds.
type UsbNames = HashMap<(String, String), String>;

/// Capture USB baseline, failing on enumeration failure.
/// Also returns a name lookup map from detailed enumeration.
///
/// The caller decides what a failure means, because the two callers need
/// opposite things. Startup exits: a daemon that cannot read the bus it is
/// configured to watch has nothing to offer. A reload or re-arm must not,
/// because a reload can newly enable USB (including re-enabling a bus whose
/// baseline the clearing logic zeroed), and exiting there turns a transient
/// enumeration failure into a restart loop under Restart=on-failure, with the
/// config still asking for the bus. There the bus is retried every poll.
fn capture_usb_baseline() -> Result<(DeviceSnapshot, UsbNames), Error> {
    let snapshot = usb::enumerate_devices()?;

    let names = usb::enumerate_devices_detailed()
        .map(|devices| {
            devices
                .into_iter()
                .filter_map(|d| d.product.map(|name| ((d.vendor_id, d.product_id), name)))
                .collect::<HashMap<_, _>>()
        })
        .unwrap_or_default();

    info!(
        "USB baseline captured: {} unique device ID(s)",
        snapshot.len()
    );
    let mut entries: Vec<_> = snapshot.devices().iter().collect();
    entries.sort_by_key(|&(id, _)| (id.vendor_id.clone(), id.product_id.clone()));
    for (id, count) in entries {
        let name = names
            .get(&(id.vendor_id.clone(), id.product_id.clone()))
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        log::debug!("  {id}{name} (count: {count})");
    }

    Ok((snapshot, names))
}

/// Whether the bus root directory exists, which is what separates a bus with
/// no devices from no bus at all. The enumeration cannot answer this: it
/// reports a missing directory as an empty snapshot.
///
/// Linux only. FreeBSD enumerates through devinfo rather than a filesystem
/// path, so there is nothing to stat, and non-Linux answers true.
fn bus_root_exists(sysfs_bus_root: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new(sysfs_bus_root).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sysfs_bus_root;
        true
    }
}

/// Capture Thunderbolt baseline. A machine with no Thunderbolt bus yet gets an
/// empty baseline, so a controller or device that turns up later is reported
/// as added. Also returns a name lookup map from detailed enumeration.
fn capture_thunderbolt_baseline(
    cfg: &config::Config,
) -> Result<(ThunderboltSnapshot, HashMap<String, String>), Error> {
    capture_thunderbolt_baseline_with(
        thunderbolt::enumerate_thunderbolt_devices,
        thunderbolt::enumerate_thunderbolt_devices_detailed,
        "/sys/bus/thunderbolt",
        cfg,
    )
}

/// `capture_thunderbolt_baseline` with the enumeration and the bus root
/// passed in, so a test can point it at a fake sysfs root.
fn capture_thunderbolt_baseline_with(
    enumerate: impl FnOnce() -> Result<ThunderboltSnapshot, Error>,
    enumerate_detailed: impl FnOnce() -> Result<Vec<thunderbolt::ThunderboltDeviceInfo>, Error>,
    bus_root: &str,
    cfg: &config::Config,
) -> Result<(ThunderboltSnapshot, HashMap<String, String>), Error> {
    let snapshot = enumerate()?;
    let names = enumerate_detailed()
        .map(|devices| {
            devices
                .into_iter()
                .filter_map(|d| d.device_name.map(|name| (d.unique_id, name)))
                .collect::<HashMap<_, _>>()
        })
        .unwrap_or_default();

    if snapshot.is_empty() && !bus_root_exists(bus_root) {
        warn!(
            "no Thunderbolt bus at {bus_root}, the baseline is empty: \
             a Thunderbolt controller or device that appears later is a violation"
        );
        if !cfg.thunderbolt_whitelist.devices.is_empty() {
            warn!("thunderbolt_whitelist configured but no thunderbolt hardware found");
        }
    }
    info!("Thunderbolt baseline: {} device(s)", snapshot.len());
    let mut ids: Vec<_> = snapshot.devices().iter().collect();
    ids.sort_by_key(|id| id.unique_id.clone());
    for id in ids {
        let name = names
            .get(&id.unique_id)
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        log::debug!("  {id}{name}");
    }
    Ok((snapshot, names))
}

/// Capture SD card baseline. A machine with no MMC bus yet gets an empty
/// baseline, so a card that turns up later is reported as added. Also returns
/// a name lookup map from detailed enumeration.
fn capture_sdcard_baseline(
    cfg: &config::Config,
) -> Result<(SdCardSnapshot, HashMap<String, String>), Error> {
    capture_sdcard_baseline_with(
        sdcard::enumerate_sdcard_devices,
        sdcard::enumerate_sdcard_devices_detailed,
        "/sys/bus/mmc",
        cfg,
    )
}

/// `capture_sdcard_baseline` with the enumeration and the bus root passed in,
/// so a test can point it at a fake bus.
fn capture_sdcard_baseline_with(
    enumerate: impl FnOnce() -> Result<SdCardSnapshot, Error>,
    enumerate_detailed: impl FnOnce() -> Result<Vec<sdcard::SdCardDeviceInfo>, Error>,
    bus_root: &str,
    cfg: &config::Config,
) -> Result<(SdCardSnapshot, HashMap<String, String>), Error> {
    let snapshot = enumerate()?;
    let names = enumerate_detailed()
        .map(|devices| {
            devices
                .into_iter()
                .filter_map(|d| d.name.map(|name| (d.serial, name)))
                .collect::<HashMap<_, _>>()
        })
        .unwrap_or_default();

    if snapshot.is_empty() && !bus_root_exists(bus_root) {
        warn!(
            "no MMC bus at {bus_root}, the SD card baseline is empty: \
             a card that appears later is a violation"
        );
        if !cfg.sdcard_whitelist.devices.is_empty() {
            warn!("sdcard_whitelist configured but no MMC bus found");
        }
    }
    info!("SD card baseline: {} device(s)", snapshot.len());
    let mut ids: Vec<_> = snapshot.devices().iter().collect();
    ids.sort_by_key(|id| id.serial.clone());
    for id in ids {
        let name = names
            .get(&id.serial)
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        log::debug!("  {id}{name}");
    }
    Ok((snapshot, names))
}

/// Capture baselines for the enabled buses, replacing whatever is there.
///
/// `only_missing` skips a bus that already has a baseline, which is what a
/// config reload needs: a bus switched on at runtime has no baseline and the
/// per-bus checkers short-circuit on `None`, while a bus that was already
/// armed must keep the baseline it was armed against. With `only_missing`
/// false every enabled bus is re-captured, which is what a re-arm needs.
///
/// A bus that fails to capture is left with no baseline and returned with the
/// error, for the caller to log through `BaselineFailures`.
fn capture_baselines(
    cfg: &config::Config,
    bl: &mut Baselines,
    daemon_state: &Arc<Mutex<DaemonState>>,
    only_missing: bool,
    now: BootInstant,
) -> Vec<BaselineFailure> {
    capture_baselines_with(
        capture_usb_baseline,
        (power::read_power_state, lid::read_lid_state),
        cfg,
        bl,
        daemon_state,
        only_missing,
        now,
    )
}

/// `capture_baselines` with the USB capture and the power and lid reads
/// passed in, so a test can make them fail or set their readings.
fn capture_baselines_with(
    capture_usb: impl FnOnce() -> Result<(DeviceSnapshot, UsbNames), Error>,
    (read_power, read_lid): (impl FnOnce() -> PowerState, impl FnOnce() -> LidState),
    cfg: &config::Config,
    bl: &mut Baselines,
    daemon_state: &Arc<Mutex<DaemonState>>,
    only_missing: bool,
    now: BootInstant,
) -> Vec<BaselineFailure> {
    let mut failed = Vec::new();
    // The poll's own clock reading, so the sweep, this capture and the
    // detection that follows all agree on which allowances are still active.
    let allowed = allowed_ids(daemon_state, now);

    // A bus switched off keeps its baseline unless it is cleared here, and
    // re-enabling it later would then compare live devices against the
    // pre-off snapshot: a kill caused by toggling a documented switch.
    // Clearing lets the only_missing pass below capture a fresh one.
    let g = &cfg.general;
    if !g.watch_usb {
        bl.usb = None;
    }
    if !g.watch_thunderbolt {
        bl.thunderbolt = None;
    }
    if !g.watch_sdcard {
        bl.sdcard = None;
    }
    if !g.watch_power {
        bl.power = None;
    }
    if !g.watch_network {
        bl.network = None;
    }
    if !g.watch_lid {
        bl.lid = None;
    }
    if !g.watch_pci {
        bl.pci = None;
    }
    if !g.watch_display {
        bl.display = None;
    }

    let captured = buses_to_capture(g, bl, only_missing);
    if captured.usb {
        match capture_usb() {
            Ok((snapshot, names)) => {
                bl.usb = Some(snapshot);
                bl.names.usb = names;
            }
            // Not an exit: this runs on reload and re-arm, where exiting would
            // restart-loop against a config that still asks for the bus.
            Err(e) => {
                failed.push(("USB", e.to_string()));
                bl.usb = None;
            }
        }
    }
    if captured.thunderbolt {
        match capture_thunderbolt_baseline(cfg) {
            Ok((snapshot, names)) => {
                bl.thunderbolt = Some(snapshot);
                bl.names.thunderbolt = names;
            }
            Err(e) => {
                failed.push(("Thunderbolt", e.to_string()));
                bl.thunderbolt = None;
            }
        }
    }
    if captured.sdcard {
        match capture_sdcard_baseline(cfg) {
            Ok((snapshot, names)) => {
                bl.sdcard = Some(snapshot);
                bl.names.sdcard = names;
            }
            Err(e) => {
                failed.push(("SD card", e.to_string()));
                bl.sdcard = None;
            }
        }
    }
    if cfg.general.watch_power && !(only_missing && bl.power.is_some()) {
        let state = read_power();
        info!("power baseline: {state}");
        bl.power = Some(state);
        let mut st = daemon_state.lock().unwrap();
        st.power_unplug_at = None;
        st.power_trigger_once_fired = false;
        st.power_grace = None;
    }
    if cfg.general.watch_network && !(only_missing && bl.network.is_some()) {
        let snapshot = network::enumerate_interfaces(&cfg.network.interfaces);
        info!(
            "network baseline: {} interface(s)",
            snapshot.interfaces().len()
        );
        warn_network_baseline(&snapshot, &cfg.network.interfaces);
        bl.network = Some(snapshot);
        let mut st = daemon_state.lock().unwrap();
        st.clear_network_down();
        st.network_grace = None;
    }
    if cfg.general.watch_lid && !(only_missing && bl.lid.is_some()) {
        let state = read_lid();
        info!("lid baseline: {state}");
        bl.lid = Some(state);
        let mut st = daemon_state.lock().unwrap();
        st.lid_close_at = None;
        st.lid_grace = None;
    }
    if cfg.general.watch_pci && !(only_missing && bl.pci.is_some()) {
        let (ignore, exact) = pci_ignore(cfg, &allowed);
        match pci::enumerate_pci(&ignore, &exact) {
            Ok(snapshot) => {
                info!("PCI baseline: {} device(s)", snapshot.len());
                bl.pci = Some(snapshot);
            }
            Err(e) => {
                failed.push(("PCI", e.to_string()));
                bl.pci = None;
            }
        }
    }
    if captured.display {
        let snapshot = display::display_snapshot(&cfg.display.ignore);
        info!(
            "display baseline captured: {} connector(s)",
            snapshot.connectors.len()
        );
        bl.display = Some(snapshot);
    }

    skip_allowed(bl, &allowed, captured);
    failed
}

/// A bus whose baseline did not capture, by label, with the error.
type BaselineFailure = (&'static str, String);

/// How often a bus whose baseline keeps failing is logged while it is retried.
const BASELINE_RETRY_WARN_EVERY: Duration = Duration::from_secs(60);

/// When each bus whose baseline keeps failing was last logged, so a retry on
/// every poll logs once a minute and not on every poll.
#[derive(Default)]
struct BaselineFailures {
    warned_at: HashMap<&'static str, BootInstant>,
}

impl BaselineFailures {
    /// Log the buses in `failed` that are due, and forget every bus not in
    /// it: that one captured, or was not attempted because it has a baseline
    /// or is switched off. Returns the buses it logged.
    fn report(&mut self, failed: &[BaselineFailure], now: BootInstant) -> Vec<&'static str> {
        self.warned_at
            .retain(|bus, _| failed.iter().any(|(f, _)| f == bus));
        let mut logged = Vec::new();
        for (bus, error) in failed {
            let due = self
                .warned_at
                .get(bus)
                .is_none_or(|&at| now.saturating_duration_since(at) >= BASELINE_RETRY_WARN_EVERY);
            if due {
                warn!(
                    "{bus} baseline failed, the bus is not monitored and is retried every poll: {error}"
                );
                self.warned_at.insert(bus, now);
                logged.push(*bus);
            }
        }
        logged
    }
}

/// The baseline step of a poll. A re-arm and the end of learn mode re-capture
/// every watched bus; any other poll retries the watched buses that have no
/// baseline, so a capture that failed on startup, re-arm or reload does not
/// leave its bus unwatched until the next re-arm. Failures go through
/// `failures`. Returns the `warn_waiting_checks` lines it logged.
#[allow(clippy::too_many_arguments)]
fn poll_baselines(
    capture_usb: impl FnOnce() -> Result<(DeviceSnapshot, UsbNames), Error>,
    (read_power, read_lid): (impl FnOnce() -> PowerState, impl FnOnce() -> LidState),
    config_arc: &Arc<RwLock<config::Config>>,
    baselines: &Arc<RwLock<Baselines>>,
    daemon_state: &Arc<Mutex<DaemonState>>,
    rearm: bool,
    failures: &mut BaselineFailures,
    now: BootInstant,
) -> Vec<String> {
    let cfg = config_arc.read().unwrap();
    if rearm {
        info!("re-capturing baselines");
    } else if !socket::bus_states(&cfg, &baselines.read().unwrap()).contains(&BusState::NoBaseline)
    {
        return Vec::new();
    }
    let mut bl = baselines.write().unwrap();
    let failed = capture_baselines_with(
        capture_usb,
        (read_power, read_lid),
        &cfg,
        &mut bl,
        daemon_state,
        !rearm,
        now,
    );
    failures.report(&failed, now);
    // A retry takes only a bus with no baseline, and power and lid have one
    // whenever they are watched.
    if rearm {
        warn_waiting_checks(&cfg, &bl)
    } else {
        Vec::new()
    }
}

/// The baseline step of a config reload from `old` to `cfg`:
/// `capture_baselines` with `only_missing`, and a new power or lid baseline
/// when the reload changes that policy from monitor to one that kills, with
/// the bus watched before and after. Under monitor those two baselines follow
/// the readings, so the check would compare with the last poll before the
/// reload and kill for a cable pulled, or a lid closed, just before it. A
/// baseline under monitor guards nothing, so taking it again accepts
/// nothing. A baseline of battery, or closed, is kept: the check waits on it
/// already, and a new reading could only start the check sooner, or start it
/// on a read that failed. The checks that wait are named again whether or
/// not this took their baseline. Returns those lines.
fn reload_baselines(
    old: &config::Config,
    cfg: &config::Config,
    bl: &mut Baselines,
    daemon_state: &Arc<Mutex<DaemonState>>,
    failures: &mut BaselineFailures,
    now: BootInstant,
) -> Vec<String> {
    reload_baselines_with(
        (power::read_power_state, lid::read_lid_state),
        old,
        cfg,
        bl,
        daemon_state,
        failures,
        now,
    )
}

/// `reload_baselines` with the power and lid reads handed in, so a test can
/// give the readings at the reload. Neither is read unless its baseline is
/// taken.
fn reload_baselines_with(
    (read_power, read_lid): (impl FnOnce() -> PowerState, impl FnOnce() -> LidState),
    old: &config::Config,
    cfg: &config::Config,
    bl: &mut Baselines,
    daemon_state: &Arc<Mutex<DaemonState>>,
    failures: &mut BaselineFailures,
    now: BootInstant,
) -> Vec<String> {
    let failed = capture_baselines(cfg, bl, daemon_state, true, now);
    failures.report(&failed, now);
    if old.general.watch_power
        && cfg.general.watch_power
        && old.power.policy == PowerPolicy::Monitor
        && cfg.power.policy != PowerPolicy::Monitor
        && bl.power != Some(PowerState::Battery)
    {
        let state = read_power();
        info!("power baseline: {state}");
        bl.power = Some(state);
        // Unlike a capture, this leaves a spent trigger-once spent, as every
        // reload that keeps the bus watched does.
        let mut st = daemon_state.lock().unwrap();
        st.power_unplug_at = None;
        st.power_grace = None;
    }
    if old.general.watch_lid
        && cfg.general.watch_lid
        && old.lid.policy == LidPolicy::Monitor
        && cfg.lid.policy == LidPolicy::Kill
        && bl.lid != Some(LidState::Closed)
    {
        let state = read_lid();
        info!("lid baseline: {state}");
        bl.lid = Some(state);
        let mut st = daemon_state.lock().unwrap();
        st.lid_close_at = None;
        st.lid_grace = None;
    }
    warn_waiting_checks(cfg, bl)
}

/// Warn for each watched bus whose policy kills but whose baseline leaves its
/// check nothing to watch: power taken on battery or unknown, the lid taken
/// closed or unknown. The check starts at the first poll that reads AC, or
/// the lid open, which `check_power_violation_with` and
/// `check_lid_violation_with` take as the new baseline. Returns the lines it
/// logged.
fn warn_waiting_checks(cfg: &config::Config, bl: &Baselines) -> Vec<String> {
    let mut waiting = Vec::new();
    if cfg.general.watch_power && cfg.power.policy != PowerPolicy::Monitor {
        match bl.power {
            Some(PowerState::Battery) => waiting.push(format!(
                "power baseline is battery with policy {}: the power check starts when AC is connected",
                cfg.power.policy
            )),
            Some(PowerState::Unknown) => waiting.push(format!(
                "power baseline is unknown with policy {}: plugkill could not read the power state when it took the baseline, and the power check starts at the first poll that reads AC",
                cfg.power.policy
            )),
            Some(PowerState::Ac) | None => {}
        }
    }
    if cfg.general.watch_lid && cfg.lid.policy == LidPolicy::Kill {
        match bl.lid {
            Some(LidState::Closed) => waiting.push(format!(
                "lid baseline is closed with policy {}: the lid check starts when the lid is opened",
                cfg.lid.policy
            )),
            Some(LidState::Unknown) => waiting.push(format!(
                "lid baseline is unknown with policy {}: plugkill could not read the lid when it took the baseline, and the lid check starts at the first poll that reads the lid open",
                cfg.lid.policy
            )),
            Some(LidState::Open) | None => {}
        }
    }
    for line in &waiting {
        warn!("{line}");
    }
    waiting
}

/// Warn when power is watched with a policy that kills but this machine has
/// no AC supply to read, so pulling the charger can never be seen. Returns
/// the lines it logged.
fn warn_no_mains_supply(cfg: &config::Config, read_mains: impl FnOnce() -> bool) -> Vec<String> {
    let mut lines = Vec::new();
    if cfg.general.watch_power && cfg.power.policy != PowerPolicy::Monitor && !read_mains() {
        lines.push(format!(
            "power is watched with policy {}, but plugkill cannot read the charger on this machine: pulling it is not seen, so the power check never kills",
            cfg.power.policy
        ));
    }
    for line in &lines {
        warn!("{line}");
    }
    lines
}

/// Warn for each bus that is switched on with policy `monitor`: it logs a
/// change and never kills for it, which a `watch_*` flag alone does not say.
fn warn_monitor_only(cfg: &config::Config) {
    for bus in socket::monitor_only_buses(cfg) {
        warn!("{bus} is watched with policy monitor: a change is logged, never killed for");
    }
}

/// Warn for each entry of `folders_to_remove` and `files_to_remove` that a
/// kill may not shred as listed: a symlinked folder, or an entry on a path
/// that somebody other than root can change. Only logs, the config is used
/// as it is.
fn warn_folders_to_remove(cfg: &config::Config) {
    for line in folder_warnings(
        &cfg.destruction.folders_to_remove,
        &cfg.destruction.files_to_remove,
        read_entry,
    ) {
        warn!("{line}");
    }
}

/// One directory entry as `lstat` sees it.
#[derive(Debug, Clone)]
struct Entry {
    uid: u32,
    mode: u32,
    kind: EntryKind,
}

#[derive(Debug, Clone)]
enum EntryKind {
    Dir,
    Symlink(PathBuf),
    Other,
}

fn read_entry(path: &std::path::Path) -> std::io::Result<Entry> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)?;
    let kind = if meta.file_type().is_symlink() {
        EntryKind::Symlink(std::fs::read_link(path)?)
    } else if meta.is_dir() {
        EntryKind::Dir
    } else {
        EntryKind::Other
    };
    Ok(Entry {
        uid: meta.uid(),
        mode: meta.mode(),
        kind,
    })
}

/// A directory on the way to a listed path that somebody other than root
/// can write, why, and each symlink in it that the way goes through, with
/// its target as written in the link.
#[derive(Debug, PartialEq)]
struct OpenDir {
    dir: PathBuf,
    why: String,
    links: Vec<(PathBuf, PathBuf)>,
}

struct Walk {
    open: Vec<OpenDir>,
    /// The walk ended before the last component: it does not exist, a
    /// component on the way is no directory, or there are too many links.
    missing: bool,
}

/// Linux's MAXSYMLINKS.
const MAX_SYMLINKS: usize = 40;

enum Step {
    Up,
    Name(std::ffi::OsString),
}

fn steps(path: &std::path::Path) -> impl DoubleEndedIterator<Item = Step> + '_ {
    use std::path::Component;
    path.components().filter_map(|c| match c {
        Component::ParentDir => Some(Step::Up),
        Component::Normal(name) => Some(Step::Name(name.to_os_string())),
        Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
    })
}

/// The directories on the way to `path` that somebody other than root can
/// write, resolved one component at a time from `/` as the kernel does. A
/// symlink on the way is followed and the directories of its target are
/// checked too. The last component is not followed, as a kill removes a
/// listed link and leaves its target alone. A read that fails ends the walk.
fn open_dirs_on_the_way(
    path: &std::path::Path,
    read: &impl Fn(&std::path::Path) -> std::io::Result<Entry>,
) -> Walk {
    let mut walk = Walk {
        open: Vec::new(),
        missing: false,
    };
    let root = PathBuf::from("/");
    let Ok(root_entry) = read(&root) else {
        return walk;
    };
    let mut dirs = vec![(root, root_entry)];
    let mut left: std::collections::VecDeque<Step> = steps(path).collect();
    let mut links = 0;
    while let Some(step) = left.pop_front() {
        let name = match step {
            Step::Up => {
                if dirs.len() > 1 {
                    dirs.pop();
                }
                continue;
            }
            Step::Name(name) => name,
        };
        let Some((dir, dir_entry)) = dirs.last() else {
            break;
        };
        let child = dir.join(&name);
        let child_entry = read(&child);
        let child_uid = match &child_entry {
            Ok(entry) => Some(entry.uid),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => break,
        };
        if let Some(why) = holder_writable_by_others(dir_entry.uid, dir_entry.mode, child_uid) {
            let link = match &child_entry {
                Ok(Entry {
                    kind: EntryKind::Symlink(target),
                    ..
                }) => Some((child.clone(), target.clone())),
                _ => None,
            };
            note_open_dir(&mut walk.open, dir, why, link);
        }
        let Ok(entry) = child_entry else {
            walk.missing = true;
            break;
        };
        if left.is_empty() {
            break;
        }
        match entry.kind {
            EntryKind::Dir => dirs.push((child, entry)),
            EntryKind::Symlink(target) => {
                links += 1;
                if links >= MAX_SYMLINKS {
                    walk.missing = true;
                    break;
                }
                if target.is_absolute() {
                    dirs.truncate(1);
                }
                for step in steps(&target).rev() {
                    left.push_front(step);
                }
            }
            EntryKind::Other => {
                walk.missing = true;
                break;
            }
        }
    }
    walk
}

/// Adds `dir` once, however often the walk passes it.
fn note_open_dir(
    open: &mut Vec<OpenDir>,
    dir: &std::path::Path,
    why: String,
    link: Option<(PathBuf, PathBuf)>,
) {
    if !open.iter().any(|o| o.dir == dir) {
        open.push(OpenDir {
            dir: dir.to_path_buf(),
            why,
            links: Vec::new(),
        });
    }
    if let Some(link) = link
        && let Some(o) = open.iter_mut().find(|o| o.dir == dir)
        && !o.links.contains(&link)
    {
        o.links.push(link);
    }
}

fn folder_warnings(
    folders: &[PathBuf],
    files: &[PathBuf],
    read: impl Fn(&std::path::Path) -> std::io::Result<Entry>,
) -> Vec<String> {
    let mut lines = Vec::new();
    for folder in folders {
        let Ok(written) = std::fs::read_link(folder) else {
            continue;
        };
        lines.push(match std::fs::canonicalize(folder) {
            Ok(target) => format!(
                "folders_to_remove lists {}, a symlink to {}: a kill removes the link and leaves its target alone, list {} to have it shredded",
                folder.display(),
                target.display(),
                target.display()
            ),
            Err(_) => format!(
                "folders_to_remove lists {}, a symlink to {}: that target does not exist, and a kill removes only the link",
                folder.display(),
                written.display()
            ),
        });
    }
    let listed = folders
        .iter()
        .map(|p| {
            (
                "folders_to_remove",
                p,
                "swap the folder for another one before a kill",
            )
        })
        .chain(files.iter().map(|p| {
            (
                "files_to_remove",
                p,
                "move the file away, so that the kill misses it",
            )
        }));
    for (field, path, effect) in listed {
        let walk = open_dirs_on_the_way(path, &read);
        if walk.open.is_empty() {
            continue;
        }
        let open: Vec<String> = walk.open.iter().map(describe_open_dir).collect();
        let (state, effect) = if walk.missing {
            (", which does not exist,", "create it")
        } else {
            (",", effect)
        };
        let count = match open.len() {
            1 => "a directory".to_string(),
            n => format!("{n} directories"),
        };
        lines.push(format!(
            "{field} lists {}{state} and somebody other than root can write {count} on the way to it: {}. Whoever can write there can {effect}",
            path.display(),
            open.join(", ")
        ));
    }
    lines
}

fn describe_open_dir(open: &OpenDir) -> String {
    let links: Vec<String> = open
        .links
        .iter()
        .map(|(link, target)| format!("{}, a symlink to {}", link.display(), target.display()))
        .collect();
    if links.is_empty() {
        format!("{} ({})", open.dir.display(), open.why)
    } else {
        format!(
            "{} ({}; it holds {})",
            open.dir.display(),
            open.why,
            links.join(", and ")
        )
    }
}

/// Why somebody other than root can write to a directory with owner `uid`
/// and mode `mode`, or `None` if only root can.
fn writable_by_others(uid: u32, mode: u32) -> Option<String> {
    let mut why = Vec::new();
    if uid != 0 {
        why.push(format!("its owner is uid {uid}"));
    }
    let perms = mode & 0o7777;
    if mode & 0o020 != 0 {
        why.push(format!("its mode {perms:04o} has the group write bit"));
    }
    if mode & 0o002 != 0 {
        why.push(format!("its mode {perms:04o} has the other write bit"));
    }
    (!why.is_empty()).then(|| why.join(", "))
}

/// Why somebody other than root can replace an entry in a directory with
/// owner `uid` and mode `mode`, or `None` if only root can. `entry_uid` is
/// the owner of the entry, `None` when it does not exist. In a sticky
/// directory only root, the directory's owner and the entry's owner can
/// rename an entry, so the write bits do not count for an entry of root.
fn holder_writable_by_others(uid: u32, mode: u32, entry_uid: Option<u32>) -> Option<String> {
    let sticky_guards = mode & 0o1000 != 0 && entry_uid == Some(0);
    writable_by_others(uid, if sticky_guards { mode & !0o022 } else { mode })
}

/// One line for each change from `old` to `new` that lowers protection, for
/// the reload to log at warn.
fn protection_lowered(old: &config::Config, new: &config::Config) -> Vec<String> {
    let mut lowered = Vec::new();
    if !old.general.dry_run && new.general.dry_run {
        lowered.push("reload switched dry_run on".to_string());
    }
    let flags = socket::bus_flags(old)
        .into_iter()
        .zip(socket::bus_flags(new));
    for ((_, bus), ((was_on, was_monitor), (on, monitor))) in ipc::BUSES.iter().zip(flags) {
        if was_on && !on {
            lowered.push(format!("reload stopped watching {bus}"));
        }
        if !was_monitor && monitor {
            lowered.push(format!("reload changed the {bus} policy to monitor"));
        }
    }
    let (was, now) = (&old.destruction, &new.destruction);
    for (list, before, after) in [
        (
            "files_to_remove",
            &was.files_to_remove,
            &now.files_to_remove,
        ),
        (
            "folders_to_remove",
            &was.folders_to_remove,
            &now.folders_to_remove,
        ),
    ] {
        for path in before.iter().filter(|p| !after.contains(p)) {
            lowered.push(format!(
                "reload removed {} from destruction.{list}",
                path.display()
            ));
        }
    }
    if was.deadline_secs > 0 && now.deadline_secs == 0 {
        lowered.push("reload switched the kill deadline off".to_string());
    }
    if old.general.require_auth && !new.general.require_auth {
        lowered.push("reload switched require_auth off".to_string());
    }
    lowered
}

/// Build a DeviceSnapshot from the USB whitelist config entries plus any
/// active USB allowance. An allowance counts for one instance, the same as a
/// whitelist entry with count 1, so it is consulted at exactly the point the
/// config exception already is.
fn build_usb_whitelist(cfg: &config::Config, allowed: &HashSet<DeviceRef>) -> DeviceSnapshot {
    let mut map = HashMap::new();
    for entry in &cfg.whitelist.devices {
        let id = UsbDeviceId {
            vendor_id: entry.vendor_id.clone(),
            product_id: entry.product_id.clone(),
        };
        *map.entry(id).or_insert(0) += entry.count;
    }
    for id in allowed {
        if let DeviceRef::Usb(usb) = id {
            *map.entry(usb.clone()).or_insert(0) += 1;
        }
    }
    DeviceSnapshot::from_map(map)
}

/// The thunderbolt whitelist config entries plus any active Thunderbolt allowance.
fn build_thunderbolt_whitelist(
    cfg: &config::Config,
    allowed: &HashSet<DeviceRef>,
) -> ThunderboltSnapshot {
    ThunderboltSnapshot::from_set(
        cfg.thunderbolt_whitelist
            .devices
            .iter()
            .map(|entry| ThunderboltDeviceId {
                unique_id: entry.unique_id.clone(),
            })
            .chain(allowed.iter().filter_map(|id| match id {
                DeviceRef::Thunderbolt(tb) => Some(tb.clone()),
                _ => None,
            }))
            .collect(),
    )
}

/// The SD card whitelist config entries plus any active SD card allowance.
fn build_sdcard_whitelist(cfg: &config::Config, allowed: &HashSet<DeviceRef>) -> SdCardSnapshot {
    SdCardSnapshot::from_set(
        cfg.sdcard_whitelist
            .devices
            .iter()
            .map(|entry| SdCardDeviceId {
                serial: entry.serial.clone(),
            })
            .chain(allowed.iter().filter_map(|id| match id {
                DeviceRef::SdCard(sd) => Some(sd.clone()),
                _ => None,
            }))
            .collect(),
    )
}

/// Keep every page of the daemon in RAM, so the kill path still runs when the
/// device being pulled is the one the system pages from.
fn lock_memory() {
    lock_memory_with(memlock_unlimited(), || {
        // SAFETY: mlockall takes only flags and touches no Rust-visible memory.
        if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    });
}

/// MCL_FUTURE under a finite RLIMIT_MEMLOCK makes every later allocation past
/// the limit fail, which aborts the daemon, possibly in the middle of a kill.
/// So the lock is only taken when the limit is unlimited. Returns whether the
/// memory is locked; a refusal never stops the daemon.
fn lock_memory_with(limit_unlimited: bool, mlockall: impl FnOnce() -> std::io::Result<()>) -> bool {
    if !limit_unlimited {
        warn!(
            "memory not locked: RLIMIT_MEMLOCK is finite (set LimitMEMLOCK=infinity); the kill path may be paged out"
        );
        return false;
    }
    match mlockall() {
        Ok(()) => {
            info!("memory locked (mlockall)");
            true
        }
        Err(e) => {
            warn!("mlockall failed, the kill path may be paged out: {e}");
            false
        }
    }
}

fn memlock_unlimited() -> bool {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes only into the rlimit passed to it.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) };
    rc == 0 && lim.rlim_cur == libc::RLIM_INFINITY
}

/// The programs `wipe_swap` runs by bare name.
const SWAP_TOOLS: [&str; 2] = ["swapoff", "dd"];

/// Log at error each swap tool the kill sequence would fail to find, so a
/// unit without them on its PATH says so at start and reload rather than at
/// the kill.
fn check_swap_tools(cfg: &config::Config) {
    if !cfg.destruction.do_wipe_swap {
        return;
    }
    for tool in missing_swap_tools(std::env::var_os("PATH").as_deref()) {
        error!("do_wipe_swap is on but {tool} is not in PATH; the swap wipe will not run");
    }
}

fn missing_swap_tools(path: Option<&std::ffi::OsStr>) -> Vec<&'static str> {
    use std::os::unix::fs::PermissionsExt;
    // execvp's search list when PATH is unset.
    let path = path.unwrap_or_else(|| std::ffi::OsStr::new("/bin:/usr/bin"));
    SWAP_TOOLS
        .into_iter()
        .filter(|tool| {
            !std::env::split_paths(path)
                .filter(|dir| !dir.as_os_str().is_empty())
                .any(|dir| {
                    std::fs::metadata(dir.join(tool))
                        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugkill_core::allowances::{Allowance, Grant};
    use std::thread;
    use std::time::Instant;

    /// Only the display bus is on. Display is the one bus a unit test can
    /// drive: `display_snapshot` reports whatever sysfs offers and cannot
    /// fail, while the USB, Thunderbolt and SD card captures need a real
    /// sysfs and so produce a different result per host.
    /// `Config::default()` already leaves power/network/lid/pci/display off
    /// and usb/thunderbolt/sdcard on, so only four flags need setting.
    fn display_only_config() -> config::Config {
        let mut cfg = config::Config::default();
        cfg.general.watch_usb = false;
        cfg.general.watch_thunderbolt = false;
        cfg.general.watch_sdcard = false;
        cfg.general.watch_display = true;
        cfg
    }

    // --- runtime allowances ------------------------------------------------

    fn usb_id(vendor: &str, product: &str) -> UsbDeviceId {
        UsbDeviceId {
            vendor_id: vendor.to_string(),
            product_id: product.to_string(),
        }
    }

    fn allowed<const N: usize>(ids: [DeviceRef; N]) -> HashSet<DeviceRef> {
        ids.into_iter().collect()
    }

    fn monitor(mfg: &str, product: u16, serial: u32) -> plugkill_core::edid::EdidId {
        plugkill_core::edid::EdidId {
            mfg: mfg.to_string(),
            product,
            serial: Some(serial),
            name: String::new(),
        }
    }

    fn attached(
        name: &str,
        edid: Option<plugkill_core::edid::EdidId>,
    ) -> display::DisplayConnector {
        display::DisplayConnector {
            connector: name.to_string(),
            connected: edid.is_some(),
            edid,
        }
    }

    fn snapshot_of(counts: &[(&UsbDeviceId, u32)]) -> DeviceSnapshot {
        DeviceSnapshot::from_map(counts.iter().map(|(id, n)| ((*id).clone(), *n)).collect())
    }

    fn tb_id(unique: &str) -> ThunderboltDeviceId {
        ThunderboltDeviceId {
            unique_id: unique.to_string(),
        }
    }

    fn sd_id(serial: &str) -> SdCardDeviceId {
        SdCardDeviceId {
            serial: serial.to_string(),
        }
    }

    const ALL_CAPTURED: Captured = Captured {
        usb: true,
        thunderbolt: true,
        sdcard: true,
        display: true,
    };

    fn granted(state: &Arc<Mutex<DaemonState>>, id: DeviceRef) {
        let allowance = Allowance::new(id, Grant::Promoted, BootInstant::now(), None).unwrap();
        state.lock().unwrap().allowances.add(allowance).unwrap();
    }

    fn after(t: BootInstant, secs: u64) -> BootInstant {
        t.checked_add(Duration::from_secs(secs)).unwrap()
    }

    /// A state with an open pairing window, which is what `admit_or_keep` is
    /// deciding against.
    fn window_state(now: BootInstant, left: Duration) -> Arc<Mutex<DaemonState>> {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.pairing = Some(daemon_state::PairingWindow {
            until: now.checked_add(left).unwrap(),
            ttl: None,
        });
        Arc::new(Mutex::new(st))
    }

    /// Only the USB bus is watched, so a capture with a baseline already in
    /// place enumerates nothing and the test needs no hardware.
    fn usb_only_config() -> config::Config {
        let mut cfg = config::Config::default();
        cfg.general.watch_thunderbolt = false;
        cfg.general.watch_sdcard = false;
        cfg
    }

    /// The same, for the Thunderbolt bus.
    #[cfg(target_os = "linux")]
    fn thunderbolt_only_config() -> config::Config {
        let mut cfg = config::Config::default();
        cfg.general.watch_usb = false;
        cfg.general.watch_sdcard = false;
        cfg
    }

    /// The property that separates an allowance from a disarm. A captured
    /// baseline must not contain an allowed device: if it did, the device
    /// would stay accepted after the allowance was revoked and revoking would
    /// do nothing.
    #[test]
    fn test_an_allowed_device_is_absent_from_a_captured_baseline() {
        let hub = usb_id("1d6b", "0002");
        let stick = usb_id("0781", "5583");
        let mut bl = empty_baselines();
        bl.usb = Some(snapshot_of(&[(&hub, 1), (&stick, 1)]));

        skip_allowed(
            &mut bl,
            &allowed([DeviceRef::Usb(stick.clone())]),
            ALL_CAPTURED,
        );

        let captured = bl.usb.expect("the usb baseline is still there");
        assert_eq!(
            captured.count_of(&stick),
            0,
            "an allowed device that lands in the baseline makes revoking a no-op"
        );
        assert_eq!(captured.count_of(&hub), 1, "everything else is untouched");
    }

    /// An allowance covers one instance, which is what the whitelist credits
    /// it with, so a baseline holding two of the same id keeps the other one.
    /// Dropping the whole entry left the live count one above what the
    /// baseline and the whitelist allow between them: a kill with no hardware
    /// change at all.
    #[test]
    fn test_an_allowance_takes_one_instance_out_of_the_baseline_not_the_entry() {
        let cfg = config::Config::default();
        let hub = usb_id("1d6b", "0002");
        let grant = allowed([DeviceRef::Usb(hub.clone())]);
        let mut bl = empty_baselines();
        bl.usb = Some(snapshot_of(&[(&hub, 2)]));

        skip_allowed(&mut bl, &grant, ALL_CAPTURED);

        let captured = bl.usb.expect("the usb baseline is still there");
        assert_eq!(
            captured.count_of(&hub),
            1,
            "one instance goes, not the entry"
        );
        let live = snapshot_of(&[(&hub, 2)]);
        assert_eq!(
            live.detect_changes(&captured, &build_usb_whitelist(&cfg, &grant)),
            None,
            "baseline 1 plus the allowance covers both instances"
        );
        assert!(
            matches!(
                live.detect_changes(&captured, &build_usb_whitelist(&cfg, &HashSet::new())),
                Some(DeviceChange::CountIncreased { .. })
            ),
            "revoked, the second instance is a violation again"
        );
    }

    /// A baseline this capture did not re-enumerate was taken before the
    /// allowance existed, so it already accounts for the device. Stripping it
    /// there as well is a kill on a reload with nothing unplugged.
    #[test]
    fn test_a_reload_leaves_a_baseline_it_did_not_recapture_alone() {
        let cfg = usb_only_config();
        let dongle = usb_id("046d", "c52b");
        let grant = allowed([DeviceRef::Usb(dongle.clone())]);
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        granted(&state, DeviceRef::Usb(dongle.clone()));
        let mut bl = empty_baselines();
        bl.usb = Some(snapshot_of(&[(&dongle, 1)]));

        capture_baselines(&cfg, &mut bl, &state, true, BootInstant::now());

        let captured = bl.usb.expect("the usb baseline is still there");
        assert_eq!(
            captured.count_of(&dongle),
            1,
            "a baseline taken before the allowance already accounts for it"
        );
        assert_eq!(
            snapshot_of(&[(&dongle, 2)])
                .detect_changes(&captured, &build_usb_whitelist(&cfg, &grant)),
            None,
            "the allowance covers the second one, and reloading does not kill"
        );
    }

    /// The baseline skip, through the function the daemon actually calls. Asserting on
    /// `skip_allowed` alone cannot catch the call going missing from
    /// `capture_baselines`, which would turn every allowance back into a
    /// permanent baseline promotion.
    #[test]
    fn test_capture_baselines_strips_allowed_devices_and_keeps_the_table() {
        let stick = usb_id("0781", "5583");
        let hub = usb_id("1d6b", "0002");
        let cfg = usb_only_config();
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        granted(&state, DeviceRef::Usb(stick.clone()));
        let mut bl = empty_baselines();

        capture_baselines_with(
            || Ok((snapshot_of(&[(&stick, 1), (&hub, 1)]), UsbNames::new())),
            (|| PowerState::Unknown, || LidState::Unknown),
            &cfg,
            &mut bl,
            &state,
            false,
            BootInstant::now(),
        );

        let captured = bl.usb.expect("the baseline is there");
        assert_eq!(
            captured.count_of(&stick),
            0,
            "an allowed device in the baseline makes revoking a no-op"
        );
        assert_eq!(captured.count_of(&hub), 1, "the rest is untouched");
        assert_eq!(
            state.lock().unwrap().allowances.len(),
            1,
            "a capture re-baselines, it does not drop allowances"
        );
    }

    /// Thunderbolt: the allowance reaches both the baseline skip and
    /// the whitelist, and revoking turns the dock back into a violation.
    #[test]
    fn test_a_thunderbolt_allowance_covers_the_dock_until_it_is_revoked() {
        let cfg = config::Config::default();
        let dock = tb_id("dock-0001");
        let grant = allowed([DeviceRef::Thunderbolt(dock.clone())]);
        let mut bl = empty_baselines();
        bl.thunderbolt = Some(ThunderboltSnapshot::from_set([dock.clone()].into()));

        skip_allowed(&mut bl, &grant, ALL_CAPTURED);
        let baseline = bl.thunderbolt.expect("the baseline is still there");
        let current = ThunderboltSnapshot::from_set([dock.clone()].into());

        assert!(baseline.devices().is_empty(), "not in the baseline");
        assert_eq!(
            current.detect_changes(&baseline, &build_thunderbolt_whitelist(&cfg, &grant)),
            None,
            "while the allowance stands the dock passes"
        );
        assert_eq!(
            current.detect_changes(
                &baseline,
                &build_thunderbolt_whitelist(&cfg, &HashSet::new())
            ),
            Some(ThunderboltChange::Added(dock)),
            "revoked, it is a violation on the next poll"
        );
    }

    /// The same for SD card, the third bus that matches against a whitelist snapshot.
    #[test]
    fn test_an_sdcard_allowance_covers_the_card_until_it_is_revoked() {
        let cfg = config::Config::default();
        let card = sd_id("0x0000ba5e");
        let grant = allowed([DeviceRef::SdCard(card.clone())]);
        let mut bl = empty_baselines();
        bl.sdcard = Some(SdCardSnapshot::from_set([card.clone()].into()));

        skip_allowed(&mut bl, &grant, ALL_CAPTURED);
        let baseline = bl.sdcard.expect("the baseline is still there");
        let current = SdCardSnapshot::from_set([card.clone()].into());

        assert!(baseline.devices().is_empty(), "not in the baseline");
        assert_eq!(
            current.detect_changes(&baseline, &build_sdcard_whitelist(&cfg, &grant)),
            None,
            "while the allowance stands the card passes"
        );
        assert_eq!(
            current.detect_changes(&baseline, &build_sdcard_whitelist(&cfg, &HashSet::new())),
            Some(SdCardChange::Added(card)),
            "revoked, it is a violation on the next poll"
        );
    }

    /// What a window admits, at the layer that decides it. Only an appearance carrying a device
    /// identity may be swallowed by a window: without that guard a device
    /// yanked out during one becomes an allowance and the kill switch does
    /// not fire on the yank.
    #[test]
    fn test_a_window_admits_only_an_identified_appearance() {
        let now = BootInstant::now();
        let stick = DeviceRef::Usb(usb_id("0781", "5583"));
        let seen = |appeared| {
            Violation::device("USB VIOLATION".to_string(), stick.clone(), None, appeared)
        };

        let st = window_state(now, Duration::from_secs(60));
        assert!(
            admit_or_keep(&st, seen(true), now).is_none(),
            "an appearance is admitted rather than killed for"
        );
        assert_eq!(st.lock().unwrap().allowances.len(), 1);

        let st = window_state(now, Duration::from_secs(60));
        assert!(
            admit_or_keep(&st, seen(false), now).is_some(),
            "a device pulled out stays a violation whatever window is open"
        );
        assert!(st.lock().unwrap().allowances.is_empty());

        let st = window_state(now, Duration::from_secs(60));
        let event = Violation::event("power", "POWER VIOLATION: AC removed".to_string());
        assert!(
            admit_or_keep(&st, event, now).is_some(),
            "an event names no device, so there is nothing to admit"
        );
        assert!(st.lock().unwrap().allowances.is_empty());

        let st = window_state(now, Duration::ZERO);
        assert!(
            admit_or_keep(&st, seen(true), now).is_some(),
            "a window that has run out admits nothing"
        );
    }

    /// A window whose expiry the clock cannot hold panicked the poll
    /// thread when the next device appeared. The device stays a violation.
    #[test]
    fn test_a_window_that_cannot_build_its_expiry_keeps_the_violation() {
        let now = BootInstant::now();
        let stick = DeviceRef::Usb(usb_id("0781", "5583"));
        let st = window_state(now, Duration::from_secs(60));
        st.lock().unwrap().pairing.as_mut().unwrap().ttl = Some(Duration::from_secs(u64::MAX));

        let appeared = Violation::device("USB VIOLATION".to_string(), stick, None, true);
        assert!(
            admit_or_keep(&st, appeared, now).is_some(),
            "nothing was admitted, so the kill goes ahead"
        );
        let st = st.lock().unwrap();
        assert!(st.allowances.is_empty());
        assert!(st.pairing.is_none(), "the window is closed");
    }

    /// The maximum `--help` gives for `--for` is the one the CLI enforces,
    /// written in a unit `--for` takes.
    #[test]
    fn test_the_for_help_names_the_cap_the_cli_enforces() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let help = cmd
            .get_arguments()
            .find(|arg| arg.get_long() == Some("for"))
            .and_then(|arg| arg.get_help())
            .expect("--for has help text")
            .to_string();
        assert!(help.contains("max 720h"), "{help}");

        let check = |s| ipc::parse_duration_secs(s).and_then(socket::check_for_secs);
        assert_eq!(check("720h"), Ok(30 * 24 * 3600));
        let refusal = check("721h").unwrap_err();
        assert!(refusal.contains("30 days"), "{refusal}");
    }

    /// `--allow` names its device: without a selector it is a usage error,
    /// and it is not read as `--allow-last`.
    #[test]
    fn test_allow_takes_a_selector() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["plugkill"], args].concat());

        let missing = parse(&["--allow"]).err().expect("a usage error");
        assert_eq!(missing.kind(), clap::error::ErrorKind::InvalidValue);
        assert_eq!(missing.exit_code(), 2);

        let cli = parse(&["--allow", "usb:0781:5583", "--for", "10m"]).unwrap();
        assert_eq!(cli.allow.as_deref(), Some("usb:0781:5583"));
        assert_eq!(cli.r#for.as_deref(), Some("10m"));
        assert!(!cli.allow_last);
        let cli = parse(&["--allow-last"]).unwrap();
        assert!(cli.allow_last && cli.allow.is_none());
    }

    /// `--help` names the cap on `--learn` that the CLI and the daemon
    /// enforce, and says `--learn-mode` has none.
    #[test]
    fn test_the_learn_help_names_the_limit() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let help = |long: &str| {
            cmd.get_arguments()
                .find(|arg| arg.get_long() == Some(long))
                .and_then(|arg| arg.get_help())
                .unwrap_or_else(|| panic!("--{long} has help text"))
                .to_string()
        };
        assert!(help("learn").contains("max 3600"), "{}", help("learn"));
        assert!(
            help("learn-mode").contains("no time limit"),
            "{}",
            help("learn-mode")
        );
        assert_eq!(socket::check_learn_secs(3600), Ok(3600));
        assert!(socket::check_learn_secs(3601).is_err());

        let learn = |args: &[&str]| {
            Cli::try_parse_from([&["plugkill"], args].concat())
                .unwrap()
                .learn
        };
        assert_eq!(learn(&[]), None);
        assert_eq!(learn(&["--learn"]), Some(None));
        assert_eq!(learn(&["--learn", "600"]), Some(Some(600)));
        assert_eq!(learn(&["--learn", "--json"]), Some(None));
    }

    /// A socket handler that panicked with the state lock held poisoned
    /// it, and the poll loop died on its next lock. The calls the poll loop
    /// makes still get the state.
    #[test]
    fn test_the_poll_loop_gets_the_state_from_a_poisoned_lock() {
        let now = BootInstant::now();
        let st = window_state(now, Duration::from_secs(60));
        let handler = Arc::clone(&st);
        let died = thread::spawn(move || {
            let _held = handler.lock().unwrap();
            panic!("a socket handler panicking with the state lock held");
        })
        .join();
        assert!(died.is_err());
        assert!(st.is_poisoned(), "the lock under test is poisoned");

        let stick = DeviceRef::Usb(usb_id("0781", "5583"));
        let appeared = Violation::device("USB VIOLATION".to_string(), stick.clone(), None, true);
        assert!(
            admit_or_keep(&st, appeared, now).is_none(),
            "the window still admits"
        );
        assert!(
            allowed_ids(&st, now).contains(&stick),
            "and the bus checkers see the allowance"
        );
    }

    /// On the path a grant runs: the change has to carry the monitor it
    /// names, or `pair` and `allow_last` are inert for the display bus.
    #[test]
    fn test_a_display_change_carries_the_monitor_it_names() {
        let mine = monitor("SAM", 0x772d, 811_021_873);
        let current =
            display::DisplaySnapshot::from_connectors(vec![attached("DP-1", Some(mine.clone()))]);
        let replaced = display::DisplayChange::Replaced {
            connector: "DP-1".to_string(),
            now: Some(mine.clone()),
        };

        assert_eq!(display_identity(&replaced, &current), Some(mine.clone()));
        assert_eq!(
            display_identity(&display::DisplayChange::Connected("DP-1".into()), &current),
            Some(mine),
            "a connector connecting is looked up in the snapshot that saw it"
        );
        for blind in [
            display::DisplayChange::Disconnected("DP-1".into()),
            display::DisplayChange::Connected("DP-9".into()),
            display::DisplayChange::TopologyChanged,
        ] {
            assert_eq!(
                display_identity(&blind, &current),
                None,
                "{blind} names no monitor to allow"
            );
        }
    }

    /// The other half: that identity becomes a display allowance, on
    /// the monitor and not the port. Linux only, because `admit_or_keep`
    /// passes the build-time `DISPLAY_IDENTITY` and a build without connector
    /// data refuses a display by design.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_a_pairing_window_allows_the_monitor_a_swap_brought_in() {
        let now = BootInstant::now();
        let mine = monitor("SAM", 0x772d, 811_021_873);
        let current =
            display::DisplaySnapshot::from_connectors(vec![attached("DP-1", Some(mine.clone()))]);
        let change = display::DisplayChange::Replaced {
            connector: "DP-1".to_string(),
            now: Some(mine),
        };
        let id = display_identity(&change, &current).expect("a swap names the new monitor");

        let st = window_state(now, Duration::from_secs(60));
        let violation = Violation::device(
            format!("DISPLAY VIOLATION: {change}"),
            DeviceRef::Display(id),
            None,
            true,
        );
        assert!(admit_or_keep(&st, violation, now).is_none());

        let st = st.lock().unwrap();
        assert_eq!(
            st.allowances
                .iter()
                .next()
                .expect("one allowance")
                .id
                .selector(),
            "display:SAM:772d:811021873"
        );
        assert!(st.pairing.is_none(), "the window closed behind it");
    }

    /// The allowance is the only reason the device is accepted, so
    /// dropping it makes the device read as newly appeared.
    #[test]
    fn test_revoking_an_allowance_makes_the_device_a_violation() {
        let cfg = config::Config::default();
        let stick = usb_id("0781", "5583");
        let grant = allowed([DeviceRef::Usb(stick.clone())]);

        let mut bl = empty_baselines();
        bl.usb = Some(snapshot_of(&[(&stick, 1)]));
        skip_allowed(&mut bl, &grant, ALL_CAPTURED);
        let baseline = bl.usb.expect("the usb baseline is still there");
        let current = snapshot_of(&[(&stick, 1)]);

        assert_eq!(
            current.detect_changes(&baseline, &build_usb_whitelist(&cfg, &grant)),
            None,
            "while the allowance stands the device passes"
        );
        assert_eq!(
            current.detect_changes(&baseline, &build_usb_whitelist(&cfg, &HashSet::new())),
            Some(DeviceChange::Added(stick)),
            "revoked, it is a violation on the next poll"
        );
    }

    /// An expiry drops the allowance, and the device is still plugged in.
    #[test]
    fn test_an_expired_allowance_is_dropped_and_the_device_becomes_a_violation() {
        let cfg = config::Config::default();
        let stick = usb_id("0781", "5583");
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.pairing = Some(daemon_state::PairingWindow {
            until: after(now, 60),
            ttl: Some(Duration::from_secs(30)),
        });
        assert_eq!(
            st.admit_paired(DeviceRef::Usb(stick.clone()), None, now, true),
            Ok(true)
        );

        let live: HashSet<_> = st.allowances.active(now).map(|a| a.id.clone()).collect();
        let current = snapshot_of(&[(&stick, 1)]);
        let baseline = snapshot_of(&[]);
        assert_eq!(
            current.detect_changes(&baseline, &build_usb_whitelist(&cfg, &live)),
            None
        );

        let later = after(now, 31);
        assert_eq!(st.allowances.sweep(later).len(), 1, "the expiry drops it");
        let gone: HashSet<_> = st.allowances.active(later).map(|a| a.id.clone()).collect();
        assert_eq!(
            current.detect_changes(&baseline, &build_usb_whitelist(&cfg, &gone)),
            Some(DeviceChange::Added(stick))
        );
    }

    /// The monitor is the identity, never the port: the swap an attacker
    /// would make is plugging a different panel into the allowed socket.
    #[test]
    fn test_a_display_allowance_follows_the_monitor_not_the_port() {
        let mine = monitor("SAM", 0x772d, 811_021_873);
        let theirs = monitor("DEL", 0x4321, 42);
        let grant = allowed([DeviceRef::Display(mine.clone())]);

        // What is left once the monitor is allowed: a baseline with
        // nothing on either port.
        let baseline = hide_allowed_displays(
            &display::DisplaySnapshot::from_connectors(vec![
                attached("DP-1", Some(mine.clone())),
                attached("DP-2", None),
            ]),
            &grant,
        );

        let moved = hide_allowed_displays(
            &display::DisplaySnapshot::from_connectors(vec![
                attached("DP-1", None),
                attached("DP-2", Some(mine)),
            ]),
            &grant,
        );
        assert_eq!(
            moved.detect_changes(&baseline),
            None,
            "the same monitor on another port stays allowed"
        );

        let swapped = hide_allowed_displays(
            &display::DisplaySnapshot::from_connectors(vec![
                attached("DP-1", Some(theirs)),
                attached("DP-2", None),
            ]),
            &grant,
        );
        assert_eq!(
            swapped.detect_changes(&baseline),
            Some(display::DisplayChange::Connected("DP-1".to_string())),
            "a different monitor on the allowed port is a violation"
        );
    }

    /// A PCI allowance is applied where the config exception already is, at
    /// enumeration, but matched exactly rather than as a substring.
    #[test]
    fn test_a_pci_allowance_joins_the_enumeration_exact_list() {
        let mut cfg = config::Config::default();
        cfg.pci.ignore = vec!["0000:00:1f".to_string()];

        let (ignore, exact) =
            pci_ignore(&cfg, &allowed([DeviceRef::Pci("0000:01:00.0".to_string())]));

        assert!(ignore.contains(&"0000:00:1f".to_string()));
        assert!(!ignore.contains(&"0000:01:00.0".to_string()));
        assert!(exact.contains("0000:01:00.0"));
    }

    /// A full selector written into config `pci.ignore` matches only that
    /// device, while shorter entries stay substring tokens.
    #[test]
    fn test_a_full_config_pci_selector_joins_the_exact_list() {
        let cfg = config::parse("[pci]\nignore = [\"0000:01:00.0\", \"pci0:2:0\"]\n").unwrap();
        let (ignore, exact) = pci_ignore(&cfg, &HashSet::new());

        assert_eq!(ignore, vec!["pci0:2:0".to_string()]);
        assert!(exact.contains("0000:01:00.0"));
        assert!(!exact.contains("pci0:2:0"));
    }

    fn empty_baselines() -> Baselines {
        Baselines {
            usb: None,
            thunderbolt: None,
            sdcard: None,
            power: None,
            network: None,
            lid: None,
            pci: None,
            display: None,
            names: DeviceNames::default(),
        }
    }

    /// A grace record that is already running, so a clear is visible.
    fn running_grace(state: &Arc<Mutex<DaemonState>>, reason: &str) {
        let mut st = state.lock().unwrap();
        st.power_grace = Some(Grace {
            until: after(BootInstant::now(), 60),
            reason: reason.to_string(),
        });
        st.network_grace = st.power_grace.clone();
        st.lid_grace = st.power_grace.clone();
    }

    /// What the three checkers take, in the order they take it.
    type Fixture = (
        Arc<RwLock<config::Config>>,
        Arc<RwLock<Baselines>>,
        Arc<Mutex<DaemonState>>,
    );

    /// Config, baselines and state for one bus's grace machine.
    fn grace_fixture(cfg: config::Config, baseline: impl FnOnce(&mut Baselines)) -> Fixture {
        let mut bl = empty_baselines();
        baseline(&mut bl);
        (
            Arc::new(RwLock::new(cfg)),
            Arc::new(RwLock::new(bl)),
            Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce))),
        )
    }

    fn power_config(policy: PowerPolicy, grace_secs: u64) -> config::Config {
        let mut cfg = config::Config::default();
        cfg.general.watch_power = true;
        cfg.power.policy = policy;
        cfg.power.grace_secs = grace_secs;
        cfg
    }

    /// A snapshot read from a mock `/sys/class/net`: one directory per
    /// interface, with the `device` marker that makes it a physical NIC.
    fn net(ifaces: &[(&str, &str)]) -> network::NetworkSnapshot {
        let dir = tempfile::tempdir().unwrap();
        for (name, operstate) in ifaces {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.join("device")).unwrap();
            std::fs::write(path.join("operstate"), format!("{operstate}\n")).unwrap();
        }
        network::enumerate_interfaces_from(dir.path(), &[])
    }

    /// The countdown starts on battery, and restoring AC has to take it back
    /// down. A grace left standing reports as a kill that never comes: the
    /// tray blinks "Kill in 0 s" until the daemon is reloaded.
    #[test]
    fn test_power_grace_starts_on_battery_and_clears_when_ac_returns() {
        let (config, baselines, state) =
            grace_fixture(power_config(PowerPolicy::AcRequired, 60), |bl| {
                bl.power = Some(PowerState::Ac)
            });

        let fired = check_power_violation_with(
            || PowerState::Battery,
            || None,
            &config,
            &baselines,
            &state,
            BootInstant::now,
            false,
        );
        assert_eq!(fired, None, "the grace period must hold the kill back");
        assert!(
            state.lock().unwrap().power_grace.is_some(),
            "unplugging must start a countdown the status can report"
        );

        let fired = check_power_violation_with(
            || PowerState::Ac,
            || None,
            &config,
            &baselines,
            &state,
            BootInstant::now,
            false,
        );
        assert_eq!(fired, None);
        let st = state.lock().unwrap();
        assert!(st.power_grace.is_none(), "AC restored must clear the grace");
        assert!(st.power_unplug_at.is_none());
    }

    /// Monitor never kills, so it must never leave a countdown behind either.
    #[test]
    fn test_power_monitor_policy_clears_a_grace() {
        let (config, baselines, state) =
            grace_fixture(power_config(PowerPolicy::Monitor, 60), |bl| {
                bl.power = Some(PowerState::Ac)
            });
        running_grace(&state, "AC power removed");

        let fired = check_power_violation_with(
            || PowerState::Battery,
            || None,
            &config,
            &baselines,
            &state,
            BootInstant::now,
            false,
        );

        assert_eq!(fired, None);
        assert!(state.lock().unwrap().power_grace.is_none());
        assert_eq!(
            baselines.read().unwrap().power,
            Some(PowerState::Battery),
            "monitor follows the change instead of logging it every poll"
        );
    }

    /// No countdown may run while the lock requirement is unmet: nothing is
    /// going to fire at the end of it.
    #[test]
    fn test_power_require_locked_unmet_clears_a_grace() {
        let mut cfg = power_config(PowerPolicy::AcRequired, 60);
        cfg.power.require_locked = true;
        let (config, baselines, state) = grace_fixture(cfg, |bl| bl.power = Some(PowerState::Ac));
        running_grace(&state, "AC power removed");

        let fired = check_power_violation_with(
            || PowerState::Battery,
            || Some(false),
            &config,
            &baselines,
            &state,
            BootInstant::now,
            false,
        );

        assert_eq!(fired, None, "an unlocked session is a present user");
        let st = state.lock().unwrap();
        assert!(st.power_grace.is_none(), "no countdown without the lock");
        assert!(
            st.power_unplug_at.is_some(),
            "the unplug time is kept, in case the session locks later"
        );
    }

    /// logind can take its whole timeout to answer, and every socket command
    /// waits on the state lock, so the lock question is asked without it.
    #[test]
    fn test_power_session_lock_is_read_without_the_state_lock() {
        let mut cfg = power_config(PowerPolicy::AcRequired, 60);
        cfg.power.require_locked = true;
        let (config, baselines, state) = grace_fixture(cfg, |bl| bl.power = Some(PowerState::Ac));
        let probe = Arc::clone(&state);
        let mut asked = false;

        let fired = check_power_violation_with(
            || PowerState::Battery,
            || {
                asked = true;
                assert!(
                    probe.try_lock().is_ok(),
                    "the session lock state was read with the state mutex held"
                );
                Some(true)
            },
            &config,
            &baselines,
            &state,
            BootInstant::now,
            false,
        );

        assert!(
            asked,
            "require_locked on battery must ask for the lock state"
        );
        assert_eq!(fired, None, "the grace period must hold the kill back");
        assert!(
            state.lock().unwrap().power_grace.is_some(),
            "a locked session must start the countdown"
        );
    }

    /// The lock state is read before the state lock, behind a copy of the
    /// checks that return early. If the copy skips a poll that does reach the
    /// lock check, the state reads as unknown and the unplug counts toward a
    /// kill with someone at an unlocked machine.
    #[test]
    fn test_power_trigger_once_asks_for_the_lock_state_until_it_fires() {
        for fired_before in [false, true] {
            let mut cfg = power_config(PowerPolicy::TriggerOnce, 0);
            cfg.power.require_locked = true;
            let (config, baselines, state) =
                grace_fixture(cfg, |bl| bl.power = Some(PowerState::Ac));
            state.lock().unwrap().power_trigger_once_fired = fired_before;
            let mut asked = false;

            let fired = check_power_violation_with(
                || PowerState::Battery,
                || {
                    asked = true;
                    Some(false)
                },
                &config,
                &baselines,
                &state,
                BootInstant::now,
                false,
            );

            assert_eq!(
                asked, !fired_before,
                "fired_before={fired_before}: lock state asked={asked}"
            );
            assert_eq!(
                fired, None,
                "fired_before={fired_before}: an unlocked session or a spent trigger must not fire"
            );
        }
    }

    /// When the grace runs out the violation fires and the record goes away,
    /// so nothing reports a countdown past the kill.
    #[test]
    fn test_power_grace_expiry_fires_the_violation() {
        let (config, baselines, state) =
            grace_fixture(power_config(PowerPolicy::AcRequired, 60), |bl| {
                bl.power = Some(PowerState::Ac)
            });
        running_grace(&state, "AC power removed");
        let t0 = BootInstant::now();
        state.lock().unwrap().power_unplug_at = Some(t0);

        let fired = check_power_violation_with(
            || PowerState::Battery,
            || None,
            &config,
            &baselines,
            &state,
            move || after(t0, 61),
            false,
        );

        assert!(
            fired.is_some_and(|d| d.starts_with("POWER VIOLATION")),
            "an expired grace must fire"
        );
        assert!(state.lock().unwrap().power_grace.is_none());
    }

    /// Same shape for the network bus: a link that comes back has to take the
    /// countdown with it, and monitor must not leave one running.
    #[test]
    fn test_network_grace_clears_on_link_restored_and_on_monitor() {
        let mut cfg = config::Config::default();
        cfg.general.watch_network = true;
        cfg.network.policy = NetworkPolicy::Kill;
        cfg.network.grace_secs = 60;
        let (config, baselines, state) =
            grace_fixture(cfg, |bl| bl.network = Some(net(&[("eth0", "up")])));

        let fired = check_network_violation_with(
            |_| net(&[("eth0", "down")]),
            &config,
            &baselines,
            &state,
            BootInstant::now,
            Suspends::default(),
        );
        assert_eq!(fired, None, "the grace period holds the kill back");
        assert!(state.lock().unwrap().network_grace.is_some());

        let fired = check_network_violation_with(
            |_| net(&[("eth0", "up")]),
            &config,
            &baselines,
            &state,
            BootInstant::now,
            Suspends::default(),
        );
        assert_eq!(fired, None);
        let st = state.lock().unwrap();
        assert!(st.network_grace.is_none(), "a restored link clears it");
        assert!(st.network_link_down_at.is_none());
        drop(st);

        config.write().unwrap().network.policy = NetworkPolicy::Monitor;
        running_grace(&state, "link down on eth0");
        let fired = check_network_violation_with(
            |_| net(&[("eth0", "down")]),
            &config,
            &baselines,
            &state,
            BootInstant::now,
            Suspends::default(),
        );
        assert_eq!(fired, None);
        assert!(
            state.lock().unwrap().network_grace.is_none(),
            "monitor must clear the countdown it will never act on"
        );
    }

    /// The network grace ends in a violation once it runs out.
    #[test]
    fn test_network_grace_expiry_fires_the_violation() {
        let mut cfg = config::Config::default();
        cfg.general.watch_network = true;
        cfg.network.policy = NetworkPolicy::Kill;
        cfg.network.grace_secs = 60;
        let (config, baselines, state) =
            grace_fixture(cfg, |bl| bl.network = Some(net(&[("eth0", "up")])));
        running_grace(&state, "link down on eth0");
        let t0 = BootInstant::now();
        state.lock().unwrap().network_link_down_at = Some(t0);

        let fired = check_network_violation_with(
            |_| net(&[("eth0", "down")]),
            &config,
            &baselines,
            &state,
            move || after(t0, 61),
            Suspends::default(),
        );

        assert!(fired.is_some_and(|d| d.starts_with("NETWORK VIOLATION")));
        assert!(state.lock().unwrap().network_grace.is_none());
    }

    /// And the lid: reopening cancels, monitor never leaves a countdown, and
    /// an expired grace fires.
    #[test]
    fn test_lid_grace_clears_on_reopen_and_on_monitor_and_fires_when_it_runs_out() {
        let mut cfg = config::Config::default();
        cfg.general.watch_lid = true;
        cfg.lid.policy = LidPolicy::Kill;
        cfg.lid.grace_secs = 60;
        let (config, baselines, state) = grace_fixture(cfg, |bl| bl.lid = Some(LidState::Open));

        let fired = check_lid_violation_with(
            || LidState::Closed,
            &config,
            &baselines,
            &state,
            BootInstant::now,
            false,
        );
        assert_eq!(fired, None, "the grace period holds the kill back");
        assert!(state.lock().unwrap().lid_grace.is_some());

        let fired = check_lid_violation_with(
            || LidState::Open,
            &config,
            &baselines,
            &state,
            BootInstant::now,
            false,
        );
        assert_eq!(fired, None);
        let st = state.lock().unwrap();
        assert!(st.lid_grace.is_none(), "reopening clears the countdown");
        assert!(st.lid_close_at.is_none());
        drop(st);

        config.write().unwrap().lid.policy = LidPolicy::Monitor;
        running_grace(&state, "lid closed");
        let fired = check_lid_violation_with(
            || LidState::Closed,
            &config,
            &baselines,
            &state,
            BootInstant::now,
            false,
        );
        assert_eq!(fired, None);
        assert!(
            state.lock().unwrap().lid_grace.is_none(),
            "monitor must clear the countdown it will never act on"
        );

        config.write().unwrap().lid.policy = LidPolicy::Kill;
        baselines.write().unwrap().lid = Some(LidState::Open);
        running_grace(&state, "lid closed");
        let t0 = BootInstant::now();
        state.lock().unwrap().lid_close_at = Some(t0);
        let fired = check_lid_violation_with(
            || LidState::Closed,
            &config,
            &baselines,
            &state,
            move || after(t0, 61),
            false,
        );
        assert!(fired.is_some_and(|d| d.starts_with("LID VIOLATION")));
        assert!(state.lock().unwrap().lid_grace.is_none());
    }

    /// The lid shuts, the machine suspends, and it resumes an hour later with
    /// the lid still shut. The monotonic clock stood still, the boot clock
    /// did not, and the grace is over on the first poll after resume.
    #[test]
    fn test_a_lid_grace_runs_out_across_a_suspend() {
        let mut cfg = config::Config::default();
        cfg.general.watch_lid = true;
        cfg.lid.policy = LidPolicy::Kill;
        cfg.lid.grace_secs = 60;
        let (config, baselines, state) = grace_fixture(cfg, |bl| bl.lid = Some(LidState::Open));
        let mono_before = std::time::Instant::now();
        let t0 = BootInstant::now();

        let fired = check_lid_violation_with(
            || LidState::Closed,
            &config,
            &baselines,
            &state,
            || t0,
            false,
        );
        assert_eq!(fired, None, "the grace period holds the kill back");

        let resumed = after(t0, 3600);
        let fired = check_lid_violation_with(
            || LidState::Closed,
            &config,
            &baselines,
            &state,
            || resumed,
            false,
        );
        assert!(mono_before.elapsed() < Duration::from_secs(60));
        assert!(fired.is_some_and(|d| d.starts_with("LID VIOLATION")));
    }

    fn lid_kill_config(grace_secs: u64) -> config::Config {
        let mut cfg = config::Config::default();
        cfg.general.watch_lid = true;
        cfg.lid.policy = LidPolicy::Kill;
        cfg.lid.grace_secs = grace_secs;
        cfg
    }

    /// logind suspends a few seconds after the lid closes, and the grace
    /// cannot count down while the machine sleeps. The next check after the
    /// "going to sleep" event fires instead of letting the resume cancel it.
    #[test]
    fn test_a_pending_lid_grace_fires_when_the_system_goes_to_sleep() {
        let (config, baselines, state) =
            grace_fixture(lid_kill_config(60), |bl| bl.lid = Some(LidState::Open));
        let wake = PollWake::default();
        let t0 = BootInstant::now();

        let fired = check_lid_violation_with(
            || LidState::Closed,
            &config,
            &baselines,
            &state,
            || t0,
            wake.take_going_to_sleep(),
        );
        assert_eq!(fired, None, "the grace period holds the kill back");
        assert!(state.lock().unwrap().lid_grace.is_some());

        wake.on_prepare_for_sleep(true);
        let fired = check_lid_violation_with(
            || LidState::Closed,
            &config,
            &baselines,
            &state,
            move || after(t0, 1),
            wake.take_going_to_sleep(),
        );
        assert!(fired.is_some_and(|d| d.starts_with("LID VIOLATION")));
        assert!(state.lock().unwrap().lid_grace.is_none());
    }

    /// With `HandleLidSwitch=suspend`, logind sends `PrepareForSleep(true)`
    /// as the lid closes, and the event wakes the loop at once. So the first
    /// check that reads the lid closed is the going-to-sleep check. It
    /// fires: on resume the lid reads open and would cancel any grace.
    #[test]
    fn test_a_lid_first_seen_closed_on_the_sleep_check_fires() {
        let (config, baselines, state) =
            grace_fixture(lid_kill_config(60), |bl| bl.lid = Some(LidState::Open));
        let wake = PollWake::default();
        let t0 = BootInstant::now();

        wake.on_prepare_for_sleep(true);
        let fired = check_lid_violation_with(
            || LidState::Closed,
            &config,
            &baselines,
            &state,
            || t0,
            wake.take_going_to_sleep(),
        );
        assert!(fired.is_some_and(|d| d.starts_with("LID VIOLATION")));
        assert!(state.lock().unwrap().lid_grace.is_none());
    }

    #[test]
    fn test_a_pending_power_grace_fires_when_the_system_goes_to_sleep() {
        let (config, baselines, state) =
            grace_fixture(power_config(PowerPolicy::AcRequired, 60), |bl| {
                bl.power = Some(PowerState::Ac)
            });
        let t0 = BootInstant::now();
        let check = |now: BootInstant, going_to_sleep: bool| {
            check_power_violation_with(
                || PowerState::Battery,
                || None,
                &config,
                &baselines,
                &state,
                move || now,
                going_to_sleep,
            )
        };
        assert_eq!(check(t0, false), None);
        assert!(state.lock().unwrap().power_grace.is_some());
        assert!(check(after(t0, 1), true).is_some_and(|d| d.starts_with("POWER VIOLATION")));
        assert!(state.lock().unwrap().power_grace.is_none());
    }

    #[test]
    fn test_a_pending_network_grace_fires_when_the_system_goes_to_sleep() {
        let mut cfg = config::Config::default();
        cfg.general.watch_network = true;
        cfg.network.policy = NetworkPolicy::Kill;
        cfg.network.grace_secs = 60;
        let (config, baselines, state) =
            grace_fixture(cfg, |bl| bl.network = Some(net(&[("eth0", "up")])));
        let t0 = BootInstant::now();
        let check = |now: BootInstant, going_to_sleep: bool| {
            check_network_violation_with(
                |_| net(&[("eth0", "down")]),
                &config,
                &baselines,
                &state,
                move || now,
                // The first suspend signal, and that suspend is running.
                Suspends {
                    count: u64::from(going_to_sleep),
                    running: going_to_sleep.then(|| signalled(0, 0)),
                },
            )
        };
        assert_eq!(check(t0, false), None);
        assert!(state.lock().unwrap().network_grace.is_some());
        assert!(check(after(t0, 1), true).is_some_and(|d| d.starts_with("NETWORK VIOLATION")));
    }

    #[test]
    fn test_going_to_sleep_is_seen_by_one_check_and_cleared_on_resume() {
        let wake = PollWake::default();
        assert!(!wake.take_going_to_sleep());
        wake.on_prepare_for_sleep(true);
        assert!(wake.take_going_to_sleep());
        assert!(!wake.take_going_to_sleep(), "a later grace must count down");

        wake.on_prepare_for_sleep(true);
        wake.on_prepare_for_sleep(false);
        assert!(
            wake.take_going_to_sleep(),
            "no check took the flag before the resume"
        );
        assert!(!wake.take_going_to_sleep());
    }

    /// A start that took over a marked network grace is no going-to-sleep
    /// for power and lid, and its suspend keeps its number and runs on.
    #[test]
    fn test_a_resuming_wake_is_no_going_to_sleep_and_keeps_its_suspend() {
        let wake = PollWake::resuming(3, Some(signalled(5, 0)));
        assert!(!wake.take_going_to_sleep());
        assert_eq!(
            wake.suspends(at(6, 0)),
            Suspends {
                count: 3,
                running: Some(signalled(5, 0)),
            }
        );
    }

    /// Clock readings: `awake` seconds on the monotonic clock, and the boot
    /// clock `slept` seconds ahead of it.
    fn at(awake: u64, slept: u64) -> SleepClocks {
        SleepClocks {
            awake: Duration::from_secs(awake),
            slept: Duration::from_secs(slept),
        }
    }

    /// The readings of a suspend whose first signal came at `at(awake, slept)`.
    fn signalled(awake: u64, slept: u64) -> RunningSuspend {
        RunningSuspend {
            awake_at_first_signal: Duration::from_secs(awake),
            slept_at_signal: Duration::from_secs(slept),
        }
    }

    /// A watched network link with `[network] policy = "kill"`, and a suspend
    /// watch fed with clock readings. The boot clock of a check is `t0` plus
    /// both readings.
    struct SuspendRig {
        config: Arc<RwLock<config::Config>>,
        baselines: Arc<RwLock<Baselines>>,
        state: Arc<Mutex<DaemonState>>,
        wake: PollWake,
        t0: BootInstant,
    }

    impl SuspendRig {
        fn new(grace_secs: u64) -> Self {
            let mut cfg = config::Config::default();
            cfg.general.watch_network = true;
            cfg.network.policy = NetworkPolicy::Kill;
            cfg.network.grace_secs = grace_secs;
            let (config, baselines, state) =
                grace_fixture(cfg, |bl| bl.network = Some(net(&[("eth0", "up")])));
            Self {
                config,
                baselines,
                state,
                wake: PollWake::default(),
                t0: BootInstant::now(),
            }
        }

        fn signal(&self, going_to_sleep: bool, clocks: SleepClocks) {
            self.wake.on_prepare_for_sleep_at(going_to_sleep, clocks);
        }

        fn boot(&self, clocks: SleepClocks) -> BootInstant {
            self.t0.checked_add(clocks.awake + clocks.slept).unwrap()
        }

        /// One pass of the loop at `clocks` that finds eth0 `operstate`.
        fn check(&self, operstate: &'static str, clocks: SleepClocks) -> Option<String> {
            let now = self.boot(clocks);
            check_network_violation_with(
                move |_| net(&[("eth0", operstate)]),
                &self.config,
                &self.baselines,
                &self.state,
                move || now,
                self.wake.suspends(clocks),
            )
        }

        fn deadline(&self) -> Option<BootInstant> {
            self.state
                .lock()
                .unwrap()
                .network_grace
                .as_ref()
                .map(|g| g.until)
        }

        fn held(&self) -> bool {
            self.state.lock().unwrap().network_down_held.is_some()
        }
    }

    fn is_network_violation(fired: Option<String>) -> bool {
        fired.is_some_and(|d| d.starts_with("NETWORK VIOLATION"))
    }

    #[test]
    fn test_suspend_over_on_a_sleep_of_more_than_a_second() {
        let s = RunningSuspend {
            awake_at_first_signal: Duration::from_secs(10),
            slept_at_signal: Duration::from_secs(5),
        };
        assert!(!suspend_over(s, at(20, 6)), "1 s is not a sleep");
        let just_over = SleepClocks {
            awake: Duration::from_secs(20),
            slept: Duration::new(6, 1),
        };
        assert!(suspend_over(s, just_over));
        assert!(
            !suspend_over(s, at(20, 0)),
            "a lead that shrank is no sleep"
        );
    }

    #[test]
    fn test_suspend_over_after_300_seconds_awake() {
        let s = RunningSuspend {
            awake_at_first_signal: Duration::from_secs(10),
            slept_at_signal: Duration::ZERO,
        };
        assert!(!suspend_over(s, at(309, 0)));
        assert!(suspend_over(s, at(310, 0)));
    }

    #[test]
    fn test_suspends_count_the_true_signals_only() {
        let wake = PollWake::default();
        assert_eq!(wake.suspends(at(0, 0)), Suspends::default());
        wake.on_prepare_for_sleep_at(true, at(1, 0));
        assert_eq!(
            wake.suspends(at(2, 0)),
            Suspends {
                count: 1,
                running: Some(signalled(1, 0))
            }
        );
        wake.on_prepare_for_sleep_at(false, at(3, 0));
        assert_eq!(
            wake.suspends(at(4, 0)),
            Suspends {
                count: 1,
                running: None
            }
        );
        wake.on_prepare_for_sleep_at(true, at(5, 0));
        assert_eq!(
            wake.suspends(at(6, 0)),
            Suspends {
                count: 2,
                running: Some(signalled(5, 0))
            }
        );
    }

    #[test]
    fn test_a_lost_watch_ends_a_running_suspend() {
        let wake = PollWake::default();
        assert!(!wake.on_watch_lost(), "no suspend to end");
        wake.on_prepare_for_sleep_at(true, at(1, 0));
        assert!(wake.on_watch_lost());
        let (suspends, ended) = wake.take_suspends(at(2, 0));
        assert!(suspends.running.is_none());
        assert_eq!(suspends.count, 1);
        assert!(ended);
        assert!(!wake.take_suspends(at(2, 0)).1);
    }

    /// A link that goes down while suspending waits, past `grace_secs`, and
    /// gets its whole grace period from the check that sees the resume.
    #[test]
    fn test_a_link_down_while_suspending_waits_and_starts_again_at_the_resume() {
        let rig = SuspendRig::new(60);
        rig.signal(true, at(10, 0));
        assert_eq!(rig.check("down", at(11, 0)), None);
        assert!(rig.held());
        assert_eq!(rig.deadline(), None, "status shows no countdown");

        assert_eq!(rig.check("down", at(200, 0)), None, "past grace_secs");
        assert!(rig.held());
        assert_eq!(rig.deadline(), None);

        rig.signal(false, at(201, 3600));
        assert_eq!(rig.check("down", at(202, 3600)), None);
        assert!(!rig.held());
        assert_eq!(rig.deadline(), Some(after(rig.boot(at(202, 3600)), 60)));

        assert_eq!(rig.check("down", at(261, 3600)), None);
        assert!(is_network_violation(rig.check("down", at(262, 3600))));
    }

    /// The clocks show the sleep before `PrepareForSleep(false)` comes.
    /// The grace starts again once, and neither a second check nor the late
    /// `false` starts it again.
    #[test]
    fn test_a_sleep_read_from_the_clocks_starts_the_grace_again_once() {
        let rig = SuspendRig::new(60);
        rig.signal(true, at(10, 0));
        assert_eq!(rig.check("down", at(11, 0)), None);
        assert!(rig.held());

        assert_eq!(rig.check("down", at(12, 3600)), None);
        let deadline = Some(after(rig.boot(at(12, 3600)), 60));
        assert_eq!(rig.deadline(), deadline);
        assert!(!rig.held());

        assert_eq!(rig.check("down", at(30, 3600)), None);
        assert_eq!(rig.deadline(), deadline, "a second check");
        rig.signal(false, at(31, 3600));
        assert_eq!(rig.check("down", at(32, 3600)), None);
        assert_eq!(rig.deadline(), deadline, "a late false");

        assert!(is_network_violation(rig.check("down", at(72, 3600))));
    }

    /// A suspend that is announced and never happens ends 300 s after
    /// its first signal. A second signal does not move that end.
    #[test]
    fn test_a_suspend_that_never_happens_ends_300_seconds_after_its_first_signal() {
        let rig = SuspendRig::new(60);
        rig.signal(true, at(10, 0));
        rig.signal(true, at(200, 0));
        assert_eq!(rig.check("down", at(201, 0)), None);
        assert!(rig.held());

        assert_eq!(rig.check("down", at(309, 0)), None);
        assert!(rig.held());
        assert_eq!(rig.deadline(), None);

        assert_eq!(rig.check("down", at(310, 0)), None);
        assert!(!rig.held());
        assert_eq!(rig.deadline(), Some(after(rig.boot(at(310, 0)), 60)));
        assert!(is_network_violation(rig.check("down", at(370, 0))));
    }

    /// `true`, the link goes down, `false` and `true` with no check
    /// between them. The held grace of the first suspend fires.
    #[test]
    fn test_a_held_grace_fires_at_a_second_suspend_no_check_saw_begin() {
        let rig = SuspendRig::new(60);
        rig.signal(true, at(10, 0));
        assert_eq!(rig.check("down", at(11, 0)), None);
        assert!(rig.held());
        rig.signal(false, at(20, 0));
        rig.signal(true, at(21, 0));
        assert!(is_network_violation(rig.check("down", at(22, 0))));
    }

    /// The check that starts a held grace again does not fire it, also
    /// on a pass where power and lid get the going-to-sleep flag. Here the
    /// signal came after the pass took the flag and before it read the
    /// count.
    #[test]
    fn test_the_check_that_starts_a_grace_again_does_not_fire_it() {
        let rig = SuspendRig::new(60);
        assert!(!rig.wake.take_going_to_sleep());
        rig.signal(true, at(10, 0));
        assert_eq!(rig.check("down", at(11, 0)), None);
        assert!(rig.held());

        assert!(rig.wake.take_going_to_sleep(), "power and lid get the flag");
        assert_eq!(rig.check("down", at(12, 3600)), None);
        assert_eq!(rig.deadline(), Some(after(rig.boot(at(12, 3600)), 60)));
    }

    /// A grace that started again is an ordinary one: the next suspend
    /// signal ends it.
    #[test]
    fn test_a_grace_that_started_again_fires_at_the_next_suspend() {
        let rig = SuspendRig::new(60);
        rig.signal(true, at(10, 0));
        assert_eq!(rig.check("down", at(11, 0)), None);
        rig.signal(false, at(20, 3600));
        assert_eq!(rig.check("down", at(21, 3600)), None);
        assert!(rig.deadline().is_some());

        rig.signal(true, at(30, 3600));
        assert!(is_network_violation(rig.check("down", at(31, 3600))));
    }

    /// A grace that is counting down when the suspend signal comes ends
    /// there and fires, as before.
    #[test]
    fn test_a_grace_counting_before_the_signal_fires_at_the_signal() {
        let rig = SuspendRig::new(60);
        assert_eq!(rig.check("down", at(0, 0)), None);
        assert!(!rig.held());
        assert!(rig.deadline().is_some());
        rig.signal(true, at(1, 0));
        assert!(is_network_violation(rig.check("down", at(2, 0))));
    }

    /// With `grace_secs = 0` a link that goes down while suspending
    /// fires at once.
    #[test]
    fn test_without_a_grace_a_link_down_while_suspending_fires_at_once() {
        let rig = SuspendRig::new(0);
        rig.signal(true, at(10, 0));
        assert!(is_network_violation(rig.check("down", at(11, 0))));
    }

    /// A link that comes back clears the grace, the mark and the stored
    /// count, while suspending and after the resume.
    #[test]
    fn test_a_link_back_clears_the_held_grace() {
        let rig = SuspendRig::new(60);
        let cleared = |rig: &SuspendRig| {
            let st = rig.state.lock().unwrap();
            st.network_link_down_at.is_none()
                && st.network_grace.is_none()
                && st.network_down_held.is_none()
                && st.network_down_suspends == 0
        };

        rig.signal(true, at(10, 0));
        assert_eq!(rig.check("down", at(11, 0)), None);
        assert!(!cleared(&rig));
        assert_eq!(rig.check("up", at(12, 0)), None);
        assert!(cleared(&rig), "back while suspending");

        assert_eq!(rig.check("down", at(13, 0)), None);
        assert!(rig.held());
        rig.signal(false, at(14, 3600));
        assert_eq!(rig.check("down", at(15, 3600)), None);
        assert!(rig.deadline().is_some());
        assert_eq!(rig.check("up", at(16, 3600)), None);
        assert!(cleared(&rig), "back after the resume");
    }

    /// The suspend watch lost logind during a suspend: the held grace starts
    /// again at the next check.
    #[test]
    fn test_a_lost_watch_starts_a_held_grace_again() {
        let rig = SuspendRig::new(60);
        rig.signal(true, at(10, 0));
        assert_eq!(rig.check("down", at(11, 0)), None);
        assert!(rig.held());
        assert!(rig.wake.on_watch_lost());
        assert_eq!(rig.check("down", at(12, 0)), None);
        assert!(!rig.held());
        assert_eq!(rig.deadline(), Some(after(rig.boot(at(12, 0)), 60)));
    }

    /// Stands in for the inhibitor's descriptor and records being dropped,
    /// which is how logind learns it was given back.
    struct WatchedInhibitor(Arc<AtomicBool>);

    impl Drop for WatchedInhibitor {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn watched_inhibitor() -> (Option<WatchedInhibitor>, Arc<AtomicBool>) {
        let dropped = Arc::new(AtomicBool::new(false));
        (Some(WatchedInhibitor(Arc::clone(&dropped))), dropped)
    }

    #[test]
    fn test_a_sleep_check_that_found_nothing_gives_the_inhibitor_back() {
        let (mut inhibitor, dropped) = watched_inhibitor();
        release_unless_killing(&mut inhibitor, true, false);
        assert!(inhibitor.is_none());
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn test_a_sleep_check_that_starts_a_kill_keeps_the_inhibitor() {
        let (mut inhibitor, dropped) = watched_inhibitor();
        release_unless_killing(&mut inhibitor, true, true);
        assert!(inhibitor.is_some());
        assert!(!dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn test_a_check_without_a_suspend_keeps_the_inhibitor() {
        let (mut inhibitor, dropped) = watched_inhibitor();
        release_unless_killing(&mut inhibitor, false, false);
        assert!(inhibitor.is_some());
        assert!(!dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn test_a_resume_takes_the_inhibitor_again() {
        let wake = PollWake::default();
        assert!(!wake.take_resumed());
        wake.on_prepare_for_sleep(true);
        assert!(!wake.take_resumed(), "going to sleep is not a resume");
        wake.on_prepare_for_sleep(false);
        assert!(wake.take_resumed());
        assert!(!wake.take_resumed(), "one take per resume");

        let (held, _) = watched_inhibitor();
        let mut inhibitor = None;
        let mut retry = InhibitorRetry::default();
        let line = retry_sleep_inhibitor(
            &mut inhibitor,
            &mut retry,
            Instant::now(),
            true,
            true,
            false,
            false,
            false,
            |_| held,
        )
        .expect("a try");
        assert_eq!(line.level, log::Level::Info);
        assert!(inhibitor.is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_a_failed_retake_is_tried_again_thirty_seconds_later() {
        let mut inhibitor: Option<WatchedInhibitor> = None;
        let mut retry = InhibitorRetry::default();
        let t0 = Instant::now();
        let mut calls = 0;
        let line = retry_sleep_inhibitor(
            &mut inhibitor,
            &mut retry,
            t0,
            true,
            true,
            false,
            false,
            false,
            |_| {
                calls += 1;
                None
            },
        )
        .expect("a try");
        assert_eq!(line.level, FIRST_FAILED_INHIBITOR_LEVEL);
        assert!(inhibitor.is_none());

        retry_sleep_inhibitor(
            &mut inhibitor,
            &mut retry,
            t0 + Duration::from_secs(29),
            true,
            false,
            false,
            false,
            false,
            |_| {
                calls += 1;
                None
            },
        );
        assert_eq!(calls, 1, "not due yet");

        let (held, _) = watched_inhibitor();
        let line = retry_sleep_inhibitor(
            &mut inhibitor,
            &mut retry,
            t0 + Duration::from_secs(30),
            true,
            false,
            false,
            false,
            false,
            |_| {
                calls += 1;
                held
            },
        )
        .expect("the retry is due");
        assert_eq!(calls, 2);
        assert_eq!(line.level, log::Level::Info);
        assert!(line.text.contains("again"), "{}", line.text);
        assert!(inhibitor.is_some());
    }

    #[test]
    fn test_a_resume_does_not_take_a_second_inhibitor() {
        let (mut inhibitor, dropped) = watched_inhibitor();
        let mut retry = InhibitorRetry::default();
        let line = retry_sleep_inhibitor(
            &mut inhibitor,
            &mut retry,
            Instant::now(),
            true,
            true,
            false,
            false,
            false,
            |_| panic!("an inhibitor is already held"),
        );
        assert_eq!(line, None);
        assert!(inhibitor.is_some());
        assert!(!dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn test_without_watch_lid_a_resume_takes_nothing() {
        let mut inhibitor: Option<WatchedInhibitor> = None;
        let mut retry = InhibitorRetry::default();
        let line = retry_sleep_inhibitor(
            &mut inhibitor,
            &mut retry,
            Instant::now(),
            false,
            true,
            false,
            false,
            false,
            |_| panic!("watch_lid is off"),
        );
        assert_eq!(line, None);
        assert!(inhibitor.is_none());
        // With watch_lid off none is held, so a sleep check has none to give back.
        release_unless_killing(&mut inhibitor, true, false);
        assert!(inhibitor.is_none());
    }

    /// A suspend and a resume both come before a check, while the daemon
    /// holds no inhibitor. The loop gives back before it takes again, so the
    /// inhibitor taken at the resume stays held.
    #[test]
    fn test_a_resume_seen_with_its_suspend_keeps_the_new_inhibitor() {
        let wake = PollWake::default();
        wake.on_prepare_for_sleep(true);
        wake.on_prepare_for_sleep(false);
        let (going_to_sleep, resumed) = (wake.take_going_to_sleep(), wake.take_resumed());

        let (held, dropped) = watched_inhibitor();
        let mut inhibitor = None;
        let mut retry = InhibitorRetry::default();
        release_unless_killing(&mut inhibitor, going_to_sleep, false);
        let line = retry_sleep_inhibitor(
            &mut inhibitor,
            &mut retry,
            Instant::now(),
            true,
            resumed,
            false,
            false,
            false,
            |_| held,
        )
        .expect("a try");
        assert_eq!(line.level, log::Level::Info);
        assert!(inhibitor.is_some());
        assert!(!dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn test_inhibit_delay_warning_below_deadline_plus_five_seconds() {
        for (limit_usec, shown) in [
            (5_000_000, "5.0s"),
            (29_999_999, "30.0s"),
            (30_000_000, "30.0s"),
            (34_999_999, "35.0s"),
        ] {
            let warning = inhibit_delay_warning(limit_usec, 30);
            assert!(
                warning.is_some(),
                "{limit_usec} us must warn for a deadline of 30 s"
            );
            let warning = warning.unwrap();
            assert!(warning.contains(shown), "{warning}");
            assert!(
                warning.contains("kill deadline of 30s plus 5 seconds"),
                "{warning}"
            );
            assert!(warning.contains("at least 35"), "{warning}");
        }
        assert_eq!(inhibit_delay_warning(35_000_000, 30), None);
        assert_eq!(
            inhibit_delay_warning(0, 0),
            None,
            "no deadline, nothing to fit"
        );
        assert_eq!(inhibit_delay_warning(u64::MAX, u64::MAX), None);
    }

    /// The lid closes and its grace starts. The machine sleeps and resumes
    /// before any check runs, and the lid reads open at the next check. The
    /// suspend still ends the grace. Without the suspend, the lid that reads
    /// open drops the grace as before.
    #[test]
    fn test_a_lid_grace_ends_on_a_suspend_that_no_check_saw() {
        for suspended in [true, false] {
            let (config, baselines, state) =
                grace_fixture(lid_kill_config(60), |bl| bl.lid = Some(LidState::Open));
            let wake = PollWake::default();
            let t0 = BootInstant::now();

            let fired = check_lid_violation_with(
                || LidState::Closed,
                &config,
                &baselines,
                &state,
                || t0,
                wake.take_going_to_sleep(),
            );
            assert_eq!(fired, None, "the grace period holds the kill back");
            assert!(state.lock().unwrap().lid_grace.is_some());

            if suspended {
                wake.on_prepare_for_sleep(true);
                wake.on_prepare_for_sleep(false);
            }
            let fired = check_lid_violation_with(
                || LidState::Open,
                &config,
                &baselines,
                &state,
                move || after(t0, 1),
                wake.take_going_to_sleep(),
            );
            if suspended {
                assert!(fired.is_some_and(|d| d.starts_with("LID VIOLATION")));
            } else {
                assert_eq!(fired, None, "a lid that reopens drops the grace");
            }
            let st = state.lock().unwrap();
            assert!(st.lid_grace.is_none());
            assert!(st.lid_close_at.is_none());
        }
    }

    /// A reload switched the lid to monitor while its grace ran. The lid
    /// that reads open after the suspend fires nothing.
    #[test]
    fn test_a_lid_grace_under_monitor_does_not_fire_after_a_suspend() {
        let (config, baselines, state) =
            grace_fixture(lid_kill_config(60), |bl| bl.lid = Some(LidState::Open));
        let wake = PollWake::default();
        running_grace(&state, "lid closed");
        state.lock().unwrap().lid_close_at = Some(BootInstant::now());
        config.write().unwrap().lid.policy = LidPolicy::Monitor;

        wake.on_prepare_for_sleep(true);
        wake.on_prepare_for_sleep(false);
        let fired = check_lid_violation_with(
            || LidState::Open,
            &config,
            &baselines,
            &state,
            BootInstant::now,
            wake.take_going_to_sleep(),
        );
        assert_eq!(fired, None);
        assert!(state.lock().unwrap().lid_grace.is_none());
    }

    #[test]
    fn test_a_power_grace_ends_on_a_suspend_that_no_check_saw() {
        let (config, baselines, state) =
            grace_fixture(power_config(PowerPolicy::AcRequired, 60), |bl| {
                bl.power = Some(PowerState::Ac)
            });
        let wake = PollWake::default();
        let t0 = BootInstant::now();
        let check = |now: BootInstant, going_to_sleep: bool| {
            check_power_violation_with(
                || PowerState::Battery,
                || None,
                &config,
                &baselines,
                &state,
                move || now,
                going_to_sleep,
            )
        };
        assert_eq!(check(t0, wake.take_going_to_sleep()), None);
        assert!(state.lock().unwrap().power_grace.is_some());

        wake.on_prepare_for_sleep(true);
        wake.on_prepare_for_sleep(false);
        assert!(
            check(after(t0, 1), wake.take_going_to_sleep())
                .is_some_and(|d| d.starts_with("POWER VIOLATION"))
        );
        assert!(state.lock().unwrap().power_grace.is_none());
    }

    /// A resume cuts the poll loop's wait short, so the first check after
    /// it comes now and not one interval later.
    #[test]
    fn test_a_resume_wakes_a_sleeping_poll_loop() {
        let wake = Arc::new(PollWake::default());
        let (done_tx, done) = std::sync::mpsc::channel::<()>();
        let poll_loop = {
            let wake = Arc::clone(&wake);
            std::thread::spawn(move || {
                wake.wait(Duration::from_secs(3600));
                done_tx.send(()).unwrap();
            })
        };
        // The waiter sets `waiting` and parks under one lock, so once the
        // flag shows, only a notify can end the wait within the hour.
        while !wake.lock().waiting {
            std::thread::yield_now();
        }
        wake.on_prepare_for_sleep(false);
        done.recv_timeout(Duration::from_secs(10))
            .expect("the poll loop slept on after the resume");
        poll_loop.join().unwrap();
        assert!(!wake.take_going_to_sleep());

        // An event that came while the loop was checking ends the next wait
        // at once.
        wake.on_prepare_for_sleep(true);
        let (done_tx, done) = std::sync::mpsc::channel::<()>();
        let poll_loop = {
            let wake = Arc::clone(&wake);
            std::thread::spawn(move || {
                wake.wait(Duration::from_secs(3600));
                done_tx.send(()).unwrap();
            })
        };
        done.recv_timeout(Duration::from_secs(10))
            .expect("the poll loop slept through an event");
        poll_loop.join().unwrap();
    }

    /// A power reading of Unknown neither starts a countdown nor ends one: a
    /// failing read must not hold off the kill past the deadline.
    #[test]
    fn test_unknown_power_keeps_the_grace_running() {
        let (config, baselines, state) =
            grace_fixture(power_config(PowerPolicy::AcRequired, 60), |bl| {
                bl.power = Some(PowerState::Ac)
            });
        let t0 = BootInstant::now();
        let check = |reading: PowerState, at: BootInstant| {
            check_power_violation_with(
                move || reading,
                || None,
                &config,
                &baselines,
                &state,
                move || at,
                false,
            )
        };

        assert_eq!(check(PowerState::Unknown, t0), None);
        assert!(
            state.lock().unwrap().power_grace.is_none(),
            "Unknown is no unplug"
        );

        assert_eq!(check(PowerState::Battery, t0), None);
        assert_eq!(check(PowerState::Unknown, after(t0, 30)), None);
        let st = state.lock().unwrap();
        assert!(st.power_grace.is_some(), "Unknown is no AC either");
        assert_eq!(st.power_unplug_at, Some(t0));
        drop(st);

        let fired = check(PowerState::Unknown, after(t0, 61));
        assert!(fired.is_some_and(|d| d.starts_with("POWER VIOLATION")));
    }

    /// The same for a link that cannot be read (`dormant`, `lowerlayerdown`,
    /// a failed read) while its countdown runs.
    #[test]
    fn test_unknown_link_keeps_the_grace_running() {
        let mut cfg = config::Config::default();
        cfg.general.watch_network = true;
        cfg.network.policy = NetworkPolicy::Kill;
        cfg.network.grace_secs = 60;
        let (config, baselines, state) =
            grace_fixture(cfg, |bl| bl.network = Some(net(&[("eth0", "up")])));
        let t0 = BootInstant::now();
        let check = |operstate: &'static str, at: BootInstant| {
            check_network_violation_with(
                move |_| net(&[("eth0", operstate)]),
                &config,
                &baselines,
                &state,
                move || at,
                Suspends::default(),
            )
        };

        assert_eq!(check("dormant", t0), None);
        assert!(
            state.lock().unwrap().network_grace.is_none(),
            "Unknown is no link down"
        );

        assert_eq!(check("down", t0), None);
        assert_eq!(check("lowerlayerdown", after(t0, 30)), None);
        let st = state.lock().unwrap();
        assert!(st.network_grace.is_some(), "Unknown is no link up either");
        assert_eq!(st.network_link_down_at, Some(t0));
        drop(st);

        let fired = check("dormant", after(t0, 61));
        assert!(fired.is_some_and(|d| d.starts_with("NETWORK VIOLATION")));
    }

    /// logind stalls past its timeout while the lid is shut, and /proc has no
    /// LID0, so every poll reads Unknown. The kill still fires when the
    /// deadline passes.
    #[test]
    fn test_unknown_lid_keeps_the_grace_running() {
        let mut cfg = config::Config::default();
        cfg.general.watch_lid = true;
        cfg.lid.policy = LidPolicy::Kill;
        cfg.lid.grace_secs = 60;
        let (config, baselines, state) = grace_fixture(cfg, |bl| bl.lid = Some(LidState::Open));
        let t0 = BootInstant::now();
        let check = |reading: LidState, at: BootInstant| {
            check_lid_violation_with(
                move || reading,
                &config,
                &baselines,
                &state,
                move || at,
                false,
            )
        };

        assert_eq!(check(LidState::Unknown, t0), None);
        assert!(
            state.lock().unwrap().lid_grace.is_none(),
            "Unknown is no close"
        );

        assert_eq!(check(LidState::Closed, t0), None);
        assert_eq!(check(LidState::Unknown, after(t0, 30)), None);
        let st = state.lock().unwrap();
        assert!(st.lid_grace.is_some(), "Unknown is no reopen either");
        assert_eq!(st.lid_close_at, Some(t0));
        drop(st);

        let fired = check(LidState::Unknown, after(t0, 61));
        assert!(fired.is_some_and(|d| d.starts_with("LID VIOLATION")));
    }

    /// A trigger-once unplug that was only logged in learn mode, or only
    /// simulated in dry run, must fire again once a real kill can follow.
    #[test]
    fn test_trigger_once_is_spent_only_by_a_real_kill() {
        for (mode, dry_run, spent) in [
            (DaemonMode::Learn, false, false),
            (DaemonMode::Enforce, true, false),
            (DaemonMode::Enforce, false, true),
        ] {
            let mut cfg = power_config(PowerPolicy::TriggerOnce, 0);
            cfg.general.dry_run = dry_run;
            let (config, baselines, state) =
                grace_fixture(cfg, |bl| bl.power = Some(PowerState::Ac));
            state.lock().unwrap().mode = mode;
            let check = || {
                check_power_violation_with(
                    || PowerState::Battery,
                    || None,
                    &config,
                    &baselines,
                    &state,
                    BootInstant::now,
                    false,
                )
            };
            let case = format!("mode={mode:?} dry_run={dry_run}");

            let description = check().expect("the first unplug fires");
            let usb = Violation::event("usb", "USB VIOLATION".to_string());
            handle_violation(&state, &usb, &config.read().unwrap());
            assert!(
                !state.lock().unwrap().power_trigger_once_fired,
                "{case}: another bus's violation does not spend the power trigger"
            );
            let power = Violation::event("power", description);
            let killed = handle_violation(&state, &power, &config.read().unwrap());
            assert_eq!(killed, mode == DaemonMode::Enforce, "{case}");
            assert_eq!(
                state.lock().unwrap().power_trigger_once_fired,
                spent,
                "{case}"
            );
            assert_eq!(
                check().is_some(),
                !spent,
                "{case}: the unplug fires again until a real kill spends it"
            );
        }
    }

    /// A link that was down at the baseline and comes up later is watched from
    /// then on, so its next up to down fires.
    #[test]
    fn test_a_link_up_after_the_baseline_fires_when_it_goes_down() {
        let mut cfg = config::Config::default();
        cfg.general.watch_network = true;
        cfg.network.policy = NetworkPolicy::Kill;
        let (config, baselines, state) =
            grace_fixture(cfg, |bl| bl.network = Some(net(&[("eth0", "down")])));
        let check = |operstate: &'static str| {
            check_network_violation_with(
                move |_| net(&[("eth0", operstate)]),
                &config,
                &baselines,
                &state,
                BootInstant::now,
                Suspends::default(),
            )
        };

        assert_eq!(check("down"), None, "down at the baseline is not watched");
        assert_eq!(check("up"), None);
        let fired = check("down");
        assert!(
            fired.is_some_and(|d| d.starts_with("NETWORK VIOLATION")),
            "a link that came up after the baseline is watched"
        );
    }

    /// A power baseline taken on battery has no cable to watch. The first
    /// poll that reads AC makes AC the baseline, and from then on an unplug
    /// counts as with a baseline taken on AC, trigger-once included.
    #[test]
    fn test_a_battery_baseline_moves_to_ac_and_the_next_unplug_fires() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            let (config, baselines, state) = grace_fixture(power_config(policy, 0), |bl| {
                bl.power = Some(PowerState::Battery)
            });
            let check = |reading: PowerState| {
                check_power_violation_with(
                    move || reading,
                    || None,
                    &config,
                    &baselines,
                    &state,
                    BootInstant::now,
                    false,
                )
            };
            let baseline = || baselines.read().unwrap().power;

            assert_eq!(check(PowerState::Battery), None, "{policy}");
            assert_eq!(baseline(), Some(PowerState::Battery), "{policy}");

            assert_eq!(check(PowerState::Ac), None, "{policy}: plugging in");
            assert_eq!(baseline(), Some(PowerState::Ac), "{policy}");

            let description = check(PowerState::Battery)
                .unwrap_or_else(|| panic!("{policy}: the unplug after AC was read fires"));
            assert!(description.starts_with("POWER VIOLATION"), "{description}");

            let power = Violation::event("power", description);
            handle_violation(&state, &power, &config.read().unwrap());
            assert_eq!(check(PowerState::Ac), None, "{policy}");
            assert_eq!(
                check(PowerState::Battery).is_some(),
                policy == PowerPolicy::AcRequired,
                "{policy}: a real kill spends trigger-once, and only trigger-once"
            );
        }
    }

    /// With a grace period, the first unplug after the move starts it, AC
    /// coming back clears it, and the next unplug fires once it runs out.
    #[test]
    fn test_a_power_grace_after_a_battery_baseline_moved_to_ac() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            let (config, baselines, state) = grace_fixture(power_config(policy, 60), |bl| {
                bl.power = Some(PowerState::Battery)
            });
            let check = |reading: PowerState, at: BootInstant| {
                check_power_violation_with(
                    move || reading,
                    || None,
                    &config,
                    &baselines,
                    &state,
                    move || at,
                    false,
                )
            };
            let t0 = BootInstant::now();

            assert_eq!(check(PowerState::Battery, t0), None, "{policy}");
            assert!(state.lock().unwrap().power_grace.is_none(), "{policy}");
            assert_eq!(check(PowerState::Ac, t0), None, "{policy}");

            let t1 = after(t0, 10);
            assert_eq!(check(PowerState::Battery, t1), None, "{policy}");
            let st = state.lock().unwrap();
            assert!(st.power_grace.is_some(), "{policy}: the unplug starts it");
            assert_eq!(st.power_unplug_at, Some(t1), "{policy}");
            drop(st);

            assert_eq!(check(PowerState::Ac, after(t1, 30)), None, "{policy}");
            let st = state.lock().unwrap();
            assert!(st.power_grace.is_none(), "{policy}: AC back clears it");
            assert!(st.power_unplug_at.is_none(), "{policy}");
            drop(st);

            let t2 = after(t1, 40);
            assert_eq!(check(PowerState::Battery, t2), None, "{policy}");
            let fired = check(PowerState::Battery, after(t2, 61));
            assert!(
                fired.is_some_and(|d| d.starts_with("POWER VIOLATION")),
                "{policy}: the grace runs out"
            );
            assert!(state.lock().unwrap().power_grace.is_none(), "{policy}");
        }
    }

    /// After the move, a suspend ends the grace the next unplug starts, as
    /// with a baseline taken on AC.
    #[test]
    fn test_a_power_grace_after_a_battery_baseline_moved_fires_when_the_system_goes_to_sleep() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            let (config, baselines, state) = grace_fixture(power_config(policy, 60), |bl| {
                bl.power = Some(PowerState::Battery)
            });
            let check = |reading: PowerState, now: BootInstant, going_to_sleep: bool| {
                check_power_violation_with(
                    move || reading,
                    || None,
                    &config,
                    &baselines,
                    &state,
                    move || now,
                    going_to_sleep,
                )
            };
            let t0 = BootInstant::now();

            assert_eq!(check(PowerState::Ac, t0, false), None, "{policy}");
            assert_eq!(
                baselines.read().unwrap().power,
                Some(PowerState::Ac),
                "{policy}"
            );
            assert_eq!(
                check(PowerState::Battery, after(t0, 10), false),
                None,
                "{policy}"
            );
            assert!(state.lock().unwrap().power_grace.is_some(), "{policy}");
            let fired = check(PowerState::Battery, after(t0, 11), true);
            assert!(
                fired.is_some_and(|d| d.starts_with("POWER VIOLATION")),
                "{policy}"
            );
            assert!(state.lock().unwrap().power_grace.is_none(), "{policy}");
        }
    }

    /// After the move, `require_locked` decides as with a baseline taken on
    /// AC. Before it, the lock state is not asked for at all.
    #[test]
    fn test_require_locked_after_a_battery_baseline_moved_to_ac() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            for (locked, fires) in [(Some(true), true), (Some(false), false), (None, true)] {
                let mut cfg = power_config(policy, 0);
                cfg.power.require_locked = true;
                let (config, baselines, state) =
                    grace_fixture(cfg, |bl| bl.power = Some(PowerState::Battery));
                let case = format!("{policy}, locked={locked:?}");

                let fired = check_power_violation_with(
                    || PowerState::Battery,
                    || panic!("{case}: asked for the lock state with nothing unplugged"),
                    &config,
                    &baselines,
                    &state,
                    BootInstant::now,
                    false,
                );
                assert_eq!(fired, None, "{case}");
                let check = |reading: PowerState| {
                    check_power_violation_with(
                        move || reading,
                        || locked,
                        &config,
                        &baselines,
                        &state,
                        BootInstant::now,
                        false,
                    )
                };
                assert_eq!(check(PowerState::Ac), None, "{case}");

                let fired = check(PowerState::Battery);
                assert_eq!(fired.is_some(), fires, "{case}: {fired:?}");
                if locked == Some(false) {
                    assert!(
                        state.lock().unwrap().power_unplug_at.is_some(),
                        "{case}: the unplug time is kept, in case the session locks later"
                    );
                }
            }
        }
    }

    /// Only a reading of AC moves the baseline. Unknown says nothing about
    /// the cable.
    #[test]
    fn test_unknown_power_leaves_a_battery_baseline_alone() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            let (config, baselines, state) = grace_fixture(power_config(policy, 0), |bl| {
                bl.power = Some(PowerState::Battery)
            });
            let check = |reading: PowerState| {
                check_power_violation_with(
                    move || reading,
                    || None,
                    &config,
                    &baselines,
                    &state,
                    BootInstant::now,
                    false,
                )
            };

            assert_eq!(check(PowerState::Unknown), None, "{policy}");
            assert_eq!(
                baselines.read().unwrap().power,
                Some(PowerState::Battery),
                "{policy}"
            );
            assert_eq!(check(PowerState::Battery), None, "{policy}");
        }
    }

    /// A power baseline plugkill could not read, as on a machine whose
    /// charger the kernel lists only later, waits as one taken on battery: no
    /// reading before AC is a violation, starts a countdown or records an
    /// unplug time.
    #[test]
    fn test_an_unknown_power_baseline_waits() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            for grace_secs in [0, 60] {
                let (config, baselines, state) =
                    grace_fixture(power_config(policy, grace_secs), |bl| {
                        bl.power = Some(PowerState::Unknown)
                    });
                let case = format!("{policy}, grace {grace_secs}s");
                for reading in [
                    PowerState::Unknown,
                    PowerState::Battery,
                    PowerState::Unknown,
                    PowerState::Battery,
                ] {
                    let fired = check_power_violation_with(
                        move || reading,
                        || None,
                        &config,
                        &baselines,
                        &state,
                        BootInstant::now,
                        false,
                    );
                    assert_eq!(fired, None, "{case}: {reading}");
                    let st = state.lock().unwrap();
                    assert_eq!(st.power_unplug_at, None, "{case}: {reading}");
                    assert!(st.power_grace.is_none(), "{case}: {reading}");
                    drop(st);
                    assert_eq!(
                        baselines.read().unwrap().power,
                        Some(PowerState::Unknown),
                        "{case}: {reading}"
                    );
                }
            }
        }
    }

    /// The first poll that reads AC makes AC the baseline, also after polls
    /// that read battery, and the next unplug is a violation.
    #[test]
    fn test_an_unknown_power_baseline_moves_to_ac_and_the_next_unplug_fires() {
        use PowerState::{Ac, Battery};
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            for readings in [&[Ac, Battery][..], &[Battery, Ac, Battery][..]] {
                let (config, baselines, state) = grace_fixture(power_config(policy, 0), |bl| {
                    bl.power = Some(PowerState::Unknown)
                });
                let case = format!("{policy}, {readings:?}");
                for (i, &reading) in readings.iter().enumerate() {
                    let fired = check_power_violation_with(
                        move || reading,
                        || None,
                        &config,
                        &baselines,
                        &state,
                        BootInstant::now,
                        false,
                    );
                    if i + 1 < readings.len() {
                        assert_eq!(fired, None, "{case}, step {i}");
                    } else {
                        assert!(
                            fired.is_some_and(|d| d.starts_with("POWER VIOLATION")),
                            "{case}: the unplug after AC was read fires"
                        );
                    }
                    if reading == Ac {
                        assert_eq!(baselines.read().unwrap().power, Some(Ac), "{case}");
                    }
                }
            }
        }
    }

    /// On a Linux machine with no mains supply, a charging battery reads AC
    /// and a discharging one unknown. The check starts at the AC reading,
    /// but pulling the charger is not seen, so nothing fires however long it
    /// stays out.
    #[test]
    fn test_an_unknown_power_baseline_moved_to_ac_without_a_mains_supply_never_fires() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            for grace_secs in [0, 60] {
                let (config, baselines, state) =
                    grace_fixture(power_config(policy, grace_secs), |bl| {
                        bl.power = Some(PowerState::Unknown)
                    });
                let case = format!("{policy}, grace {grace_secs}s");
                let check = |reading: PowerState, at: BootInstant| {
                    check_power_violation_with(
                        move || reading,
                        || None,
                        &config,
                        &baselines,
                        &state,
                        move || at,
                        false,
                    )
                };
                let t0 = BootInstant::now();

                assert_eq!(check(PowerState::Ac, t0), None, "{case}");
                assert_eq!(baselines.read().unwrap().power, Some(PowerState::Ac));
                for secs in [1, 100, 10_000] {
                    assert_eq!(check(PowerState::Unknown, after(t0, secs)), None, "{case}");
                    let st = state.lock().unwrap();
                    assert_eq!(st.power_unplug_at, None, "{case}, +{secs}s");
                    assert!(st.power_grace.is_none(), "{case}, +{secs}s");
                }
            }
        }
    }

    /// After the move, the grace period runs as with a baseline taken on AC:
    /// the unplug starts it, AC coming back clears it, it fires when it runs
    /// out, and it fires when the system goes to sleep while it runs.
    #[test]
    fn test_a_power_grace_after_an_unknown_baseline_moved_to_ac() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            let (config, baselines, state) = grace_fixture(power_config(policy, 60), |bl| {
                bl.power = Some(PowerState::Unknown)
            });
            let check = |reading: PowerState, at: BootInstant, going_to_sleep: bool| {
                check_power_violation_with(
                    move || reading,
                    || None,
                    &config,
                    &baselines,
                    &state,
                    move || at,
                    going_to_sleep,
                )
            };
            let t0 = BootInstant::now();

            assert_eq!(check(PowerState::Battery, t0, false), None, "{policy}");
            assert!(state.lock().unwrap().power_grace.is_none(), "{policy}");
            assert_eq!(check(PowerState::Ac, t0, false), None, "{policy}");

            let t1 = after(t0, 10);
            assert_eq!(check(PowerState::Battery, t1, false), None, "{policy}");
            let st = state.lock().unwrap();
            assert!(st.power_grace.is_some(), "{policy}: the unplug starts it");
            assert_eq!(st.power_unplug_at, Some(t1), "{policy}");
            drop(st);

            assert_eq!(
                check(PowerState::Ac, after(t1, 30), false),
                None,
                "{policy}"
            );
            let st = state.lock().unwrap();
            assert!(st.power_grace.is_none(), "{policy}: AC back clears it");
            assert!(st.power_unplug_at.is_none(), "{policy}");
            drop(st);

            let t2 = after(t1, 40);
            assert_eq!(check(PowerState::Battery, t2, false), None, "{policy}");
            let fired = check(PowerState::Battery, after(t2, 61), false);
            assert!(
                fired.is_some_and(|d| d.starts_with("POWER VIOLATION")),
                "{policy}: the grace runs out"
            );
            assert!(state.lock().unwrap().power_grace.is_none(), "{policy}");
        }
    }

    /// After the move, a suspend ends the grace the next unplug starts, as
    /// with a baseline taken on AC.
    #[test]
    fn test_a_power_grace_after_an_unknown_baseline_moved_fires_when_the_system_goes_to_sleep() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            let (config, baselines, state) = grace_fixture(power_config(policy, 60), |bl| {
                bl.power = Some(PowerState::Unknown)
            });
            let check = |reading: PowerState, now: BootInstant, going_to_sleep: bool| {
                check_power_violation_with(
                    move || reading,
                    || None,
                    &config,
                    &baselines,
                    &state,
                    move || now,
                    going_to_sleep,
                )
            };
            let t0 = BootInstant::now();

            assert_eq!(check(PowerState::Ac, t0, false), None, "{policy}");
            assert_eq!(
                check(PowerState::Battery, after(t0, 10), false),
                None,
                "{policy}"
            );
            assert!(state.lock().unwrap().power_grace.is_some(), "{policy}");
            let fired = check(PowerState::Battery, after(t0, 11), true);
            assert!(
                fired.is_some_and(|d| d.starts_with("POWER VIOLATION")),
                "{policy}"
            );
            assert!(state.lock().unwrap().power_grace.is_none(), "{policy}");
        }
    }

    /// While the baseline is unknown the lock state is not asked for. After
    /// the move, `require_locked` decides as with a baseline taken on AC.
    #[test]
    fn test_require_locked_after_an_unknown_baseline_moved_to_ac() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            for (locked, fires) in [(Some(true), true), (Some(false), false), (None, true)] {
                let mut cfg = power_config(policy, 0);
                cfg.power.require_locked = true;
                let (config, baselines, state) =
                    grace_fixture(cfg, |bl| bl.power = Some(PowerState::Unknown));
                let case = format!("{policy}, locked={locked:?}");

                for reading in [PowerState::Battery, PowerState::Unknown] {
                    let fired = check_power_violation_with(
                        move || reading,
                        || panic!("{case}: asked for the lock state on an unknown baseline"),
                        &config,
                        &baselines,
                        &state,
                        BootInstant::now,
                        false,
                    );
                    assert_eq!(fired, None, "{case}: {reading}");
                }
                let check = |reading: PowerState| {
                    check_power_violation_with(
                        move || reading,
                        || locked,
                        &config,
                        &baselines,
                        &state,
                        BootInstant::now,
                        false,
                    )
                };
                assert_eq!(check(PowerState::Ac), None, "{case}");

                let fired = check(PowerState::Battery);
                assert_eq!(fired.is_some(), fires, "{case}: {fired:?}");
                if locked == Some(false) {
                    assert!(
                        state.lock().unwrap().power_unplug_at.is_some(),
                        "{case}: the unplug time is kept, in case the session locks later"
                    );
                }
            }
        }
    }

    /// An unplug time restored with an unknown baseline fires nothing,
    /// however old it is and also after a sleep while the daemon was down.
    /// The next reading of AC clears it, and the grace of the next unplug
    /// counts from that unplug.
    #[test]
    fn test_an_unplug_time_recorded_on_an_unknown_power_baseline_fires_nothing() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            for grace_secs in [0, 60] {
                let (config, baselines, state) =
                    grace_fixture(power_config(policy, grace_secs), |bl| {
                        bl.power = Some(PowerState::Unknown)
                    });
                let t0 = BootInstant::now();
                {
                    let mut st = state.lock().unwrap();
                    st.power_unplug_at = Some(t0);
                    st.ended_by_sleep.power = Some(t0);
                }
                let check = |reading: PowerState, at: BootInstant| {
                    check_power_violation_with(
                        move || reading,
                        || None,
                        &config,
                        &baselines,
                        &state,
                        move || at,
                        false,
                    )
                };
                let case = format!("{policy}, grace {grace_secs}s");
                let late = after(t0, 3600);

                assert_eq!(check(PowerState::Battery, late), None, "{case}");
                assert_eq!(check(PowerState::Unknown, late), None, "{case}");
                assert!(state.lock().unwrap().power_grace.is_none(), "{case}");

                assert_eq!(check(PowerState::Ac, late), None, "{case}");
                assert_eq!(state.lock().unwrap().power_unplug_at, None, "{case}");
                assert_eq!(
                    baselines.read().unwrap().power,
                    Some(PowerState::Ac),
                    "{case}"
                );
                let unplug = after(late, 10);
                let fired = check(PowerState::Battery, unplug);
                if grace_secs == 0 {
                    assert!(fired.is_some(), "{case}");
                } else {
                    assert_eq!(fired, None, "{case}: a new grace starts");
                    assert_eq!(
                        state.lock().unwrap().power_unplug_at,
                        Some(unplug),
                        "{case}"
                    );
                }
            }
        }
    }

    /// Under monitor an unknown power baseline follows every reading, as
    /// every other power baseline does there, and nothing is a violation.
    #[test]
    fn test_a_monitored_unknown_power_baseline_follows_every_reading() {
        let (config, baselines, state) =
            grace_fixture(power_config(PowerPolicy::Monitor, 0), |bl| {
                bl.power = Some(PowerState::Unknown)
            });
        use PowerState::{Ac, Battery, Unknown};
        for reading in [Unknown, Battery, Unknown, Ac, Unknown, Battery] {
            let fired = check_power_violation_with(
                move || reading,
                || panic!("monitor asks for no lock state"),
                &config,
                &baselines,
                &state,
                BootInstant::now,
                false,
            );
            assert_eq!(fired, None, "{reading}");
            assert_eq!(baselines.read().unwrap().power, Some(reading), "{reading}");
            let st = state.lock().unwrap();
            assert_eq!(st.power_unplug_at, None, "{reading}");
            assert!(st.power_grace.is_none(), "{reading}");
        }
    }

    /// A lid baseline taken closed, as on a docked laptop, has nothing to
    /// watch. The first poll that reads the lid open makes open the
    /// baseline, so the next close is a violation.
    #[test]
    fn test_a_closed_lid_baseline_moves_to_open_and_the_next_close_fires() {
        let (config, baselines, state) =
            grace_fixture(lid_kill_config(0), |bl| bl.lid = Some(LidState::Closed));
        let check = |reading: LidState| {
            check_lid_violation_with(
                move || reading,
                &config,
                &baselines,
                &state,
                BootInstant::now,
                false,
            )
        };
        let baseline = || baselines.read().unwrap().lid;

        assert_eq!(check(LidState::Closed), None);
        assert_eq!(baseline(), Some(LidState::Closed));
        assert_eq!(check(LidState::Open), None, "opening the lid");
        assert_eq!(baseline(), Some(LidState::Open));
        assert!(check(LidState::Closed).is_some_and(|d| d.starts_with("LID VIOLATION")));
    }

    /// With a grace period, the first close after the move starts it,
    /// reopening clears it, and the next close fires once it runs out.
    #[test]
    fn test_a_lid_grace_after_a_closed_baseline_moved_to_open() {
        let (config, baselines, state) =
            grace_fixture(lid_kill_config(60), |bl| bl.lid = Some(LidState::Closed));
        let check = |reading: LidState, at: BootInstant| {
            check_lid_violation_with(
                move || reading,
                &config,
                &baselines,
                &state,
                move || at,
                false,
            )
        };
        let t0 = BootInstant::now();

        assert_eq!(check(LidState::Closed, t0), None);
        assert!(state.lock().unwrap().lid_grace.is_none());
        assert_eq!(check(LidState::Open, t0), None);

        let t1 = after(t0, 10);
        assert_eq!(check(LidState::Closed, t1), None);
        let st = state.lock().unwrap();
        assert!(st.lid_grace.is_some(), "the close starts it");
        assert_eq!(st.lid_close_at, Some(t1));
        drop(st);

        assert_eq!(check(LidState::Open, after(t1, 30)), None);
        let st = state.lock().unwrap();
        assert!(st.lid_grace.is_none(), "reopening clears it");
        assert!(st.lid_close_at.is_none());
        drop(st);

        let t2 = after(t1, 40);
        assert_eq!(check(LidState::Closed, t2), None);
        let fired = check(LidState::Closed, after(t2, 61));
        assert!(fired.is_some_and(|d| d.starts_with("LID VIOLATION")));
        assert!(state.lock().unwrap().lid_grace.is_none());
    }

    /// After the move, a suspend ends the grace the next close starts, as
    /// with a baseline taken open.
    #[test]
    fn test_a_lid_grace_after_a_closed_baseline_moved_fires_when_the_system_goes_to_sleep() {
        let (config, baselines, state) =
            grace_fixture(lid_kill_config(60), |bl| bl.lid = Some(LidState::Closed));
        let wake = PollWake::default();
        let check = |reading: LidState, now: BootInstant| {
            check_lid_violation_with(
                move || reading,
                &config,
                &baselines,
                &state,
                move || now,
                wake.take_going_to_sleep(),
            )
        };
        let t0 = BootInstant::now();

        assert_eq!(check(LidState::Open, t0), None, "opening the lid");
        assert_eq!(baselines.read().unwrap().lid, Some(LidState::Open));
        assert_eq!(
            check(LidState::Closed, after(t0, 10)),
            None,
            "the grace period holds the kill back"
        );
        assert!(state.lock().unwrap().lid_grace.is_some());

        wake.on_prepare_for_sleep(true);
        let fired = check(LidState::Closed, after(t0, 11));
        assert!(fired.is_some_and(|d| d.starts_with("LID VIOLATION")));
        assert!(state.lock().unwrap().lid_grace.is_none());
    }

    /// Only the lid read open moves the baseline. Unknown moves nothing.
    #[test]
    fn test_unknown_lid_leaves_a_closed_baseline_alone() {
        for policy in [LidPolicy::Kill, LidPolicy::Monitor] {
            let mut cfg = lid_kill_config(0);
            cfg.lid.policy = policy;
            let (config, baselines, state) =
                grace_fixture(cfg, |bl| bl.lid = Some(LidState::Closed));
            let check = |reading: LidState| {
                check_lid_violation_with(
                    move || reading,
                    &config,
                    &baselines,
                    &state,
                    BootInstant::now,
                    false,
                )
            };

            assert_eq!(check(LidState::Unknown), None, "{policy}");
            assert_eq!(
                baselines.read().unwrap().lid,
                Some(LidState::Closed),
                "{policy}"
            );
            assert_eq!(check(LidState::Closed), None, "{policy}");
        }
    }

    /// A lid baseline plugkill could not read, as when logind did not answer
    /// in time, waits under policy kill as one taken closed: no reading
    /// before the lid reads open is a violation, starts a countdown or
    /// records a close time, also on the check after the suspend signal.
    #[test]
    fn test_an_unknown_lid_baseline_waits() {
        for grace_secs in [0, 60] {
            for going_to_sleep in [false, true] {
                let (config, baselines, state) = grace_fixture(lid_kill_config(grace_secs), |bl| {
                    bl.lid = Some(LidState::Unknown)
                });
                let case = format!("grace {grace_secs}s, going to sleep {going_to_sleep}");
                for reading in [
                    LidState::Unknown,
                    LidState::Closed,
                    LidState::Unknown,
                    LidState::Closed,
                ] {
                    let fired = check_lid_violation_with(
                        move || reading,
                        &config,
                        &baselines,
                        &state,
                        BootInstant::now,
                        going_to_sleep,
                    );
                    assert_eq!(fired, None, "{case}: {reading}");
                    let st = state.lock().unwrap();
                    assert_eq!(st.lid_close_at, None, "{case}: {reading}");
                    assert!(st.lid_grace.is_none(), "{case}: {reading}");
                    drop(st);
                    assert_eq!(
                        baselines.read().unwrap().lid,
                        Some(LidState::Unknown),
                        "{case}: {reading}"
                    );
                }
            }
        }
    }

    /// The first poll that reads the lid open makes open the baseline, and
    /// the next close is a violation. With a grace period, the close starts
    /// it, reopening clears it, and it fires when it runs out.
    #[test]
    fn test_an_unknown_lid_baseline_moves_to_open_and_the_next_close_fires() {
        let (config, baselines, state) =
            grace_fixture(lid_kill_config(0), |bl| bl.lid = Some(LidState::Unknown));
        let check = |reading: LidState| {
            check_lid_violation_with(
                move || reading,
                &config,
                &baselines,
                &state,
                BootInstant::now,
                false,
            )
        };
        assert_eq!(check(LidState::Closed), None);
        assert_eq!(check(LidState::Open), None, "the lid read open");
        assert_eq!(baselines.read().unwrap().lid, Some(LidState::Open));
        assert!(check(LidState::Closed).is_some_and(|d| d.starts_with("LID VIOLATION")));

        let (config, baselines, state) =
            grace_fixture(lid_kill_config(60), |bl| bl.lid = Some(LidState::Unknown));
        let check = |reading: LidState, at: BootInstant| {
            check_lid_violation_with(
                move || reading,
                &config,
                &baselines,
                &state,
                move || at,
                false,
            )
        };
        let t0 = BootInstant::now();

        assert_eq!(check(LidState::Closed, t0), None);
        assert!(state.lock().unwrap().lid_grace.is_none());
        assert_eq!(check(LidState::Open, t0), None);
        assert_eq!(baselines.read().unwrap().lid, Some(LidState::Open));

        let t1 = after(t0, 10);
        assert_eq!(check(LidState::Closed, t1), None);
        let st = state.lock().unwrap();
        assert!(st.lid_grace.is_some(), "the close starts it");
        assert_eq!(st.lid_close_at, Some(t1));
        drop(st);

        assert_eq!(check(LidState::Open, after(t1, 30)), None);
        let st = state.lock().unwrap();
        assert!(st.lid_grace.is_none(), "reopening clears it");
        assert!(st.lid_close_at.is_none());
        drop(st);

        let t2 = after(t1, 40);
        assert_eq!(check(LidState::Closed, t2), None);
        let fired = check(LidState::Closed, after(t2, 61));
        assert!(fired.is_some_and(|d| d.starts_with("LID VIOLATION")));
        assert!(state.lock().unwrap().lid_grace.is_none());
    }

    /// A close time restored with an unknown lid baseline fires nothing,
    /// however old it is. That holds for a lid read open after a sleep while
    /// the daemon was down too, which fires for a close time recorded against
    /// an open baseline.
    #[test]
    fn test_a_close_time_recorded_on_an_unknown_lid_baseline_fires_nothing() {
        for grace_secs in [0, 60] {
            let (config, baselines, state) = grace_fixture(lid_kill_config(grace_secs), |bl| {
                bl.lid = Some(LidState::Unknown)
            });
            let t0 = BootInstant::now();
            {
                let mut st = state.lock().unwrap();
                st.lid_close_at = Some(t0);
                st.ended_by_sleep.lid = Some(t0);
            }
            let check = |reading: LidState, at: BootInstant| {
                check_lid_violation_with(
                    move || reading,
                    &config,
                    &baselines,
                    &state,
                    move || at,
                    false,
                )
            };
            let late = after(t0, 3600);

            assert_eq!(check(LidState::Closed, late), None, "grace {grace_secs}s");
            assert_eq!(check(LidState::Unknown, late), None, "grace {grace_secs}s");
            assert!(state.lock().unwrap().lid_grace.is_none());

            assert_eq!(check(LidState::Open, late), None, "grace {grace_secs}s");
            assert_eq!(state.lock().unwrap().lid_close_at, None);
            assert_eq!(baselines.read().unwrap().lid, Some(LidState::Open));
            let fired = check(LidState::Closed, after(late, 10));
            assert_eq!(fired.is_some(), grace_secs == 0, "grace {grace_secs}s");
        }
    }

    /// Under monitor an unknown lid baseline does what it did before the
    /// check learned to wait on it: a reading of open or unknown leaves it,
    /// a close moves it to closed, and from there it follows the lid.
    #[test]
    fn test_a_monitored_unknown_lid_baseline_moves_only_on_a_close() {
        let mut cfg = lid_kill_config(0);
        cfg.lid.policy = LidPolicy::Monitor;
        let (config, baselines, state) = grace_fixture(cfg, |bl| bl.lid = Some(LidState::Unknown));
        use LidState::{Closed, Open, Unknown};
        for (reading, baseline) in [
            (Unknown, Unknown),
            (Open, Unknown),
            (Unknown, Unknown),
            (Closed, Closed),
            (Open, Open),
            (Closed, Closed),
        ] {
            let fired = check_lid_violation_with(
                move || reading,
                &config,
                &baselines,
                &state,
                BootInstant::now,
                false,
            );
            assert_eq!(fired, None, "{reading}");
            assert_eq!(baselines.read().unwrap().lid, Some(baseline), "{reading}");
            let st = state.lock().unwrap();
            assert_eq!(st.lid_close_at, None, "{reading}");
            assert!(st.lid_grace.is_none(), "{reading}");
        }
    }

    /// A baseline of AC, or of an open lid, does not wait: with no grace
    /// period the first reading of battery, or of the lid closed, fires, and
    /// the baseline stays. Unknown with nothing recorded fires nothing.
    #[test]
    fn test_an_ac_or_open_baseline_fires_at_once_without_a_grace_period() {
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            let (config, baselines, state) = grace_fixture(power_config(policy, 0), |bl| {
                bl.power = Some(PowerState::Ac)
            });
            let check = |reading: PowerState| {
                check_power_violation_with(
                    move || reading,
                    || panic!("{policy}: no lock state without require_locked"),
                    &config,
                    &baselines,
                    &state,
                    BootInstant::now,
                    false,
                )
            };
            assert_eq!(check(PowerState::Unknown), None, "{policy}");
            assert_eq!(
                check(PowerState::Battery),
                Some(format!(
                    "POWER VIOLATION: AC power removed (policy: {policy})"
                ))
            );
            assert_eq!(baselines.read().unwrap().power, Some(PowerState::Ac));
            assert_eq!(check(PowerState::Ac), None, "{policy}");
            assert!(check(PowerState::Battery).is_some(), "{policy}");
        }

        for going_to_sleep in [false, true] {
            let (config, baselines, state) =
                grace_fixture(lid_kill_config(0), |bl| bl.lid = Some(LidState::Open));
            let check = |reading: LidState| {
                check_lid_violation_with(
                    move || reading,
                    &config,
                    &baselines,
                    &state,
                    BootInstant::now,
                    going_to_sleep,
                )
            };
            assert_eq!(check(LidState::Unknown), None, "{going_to_sleep}");
            assert_eq!(
                check(LidState::Closed).as_deref(),
                Some("LID VIOLATION: laptop lid closed"),
                "{going_to_sleep}"
            );
            assert_eq!(baselines.read().unwrap().lid, Some(LidState::Open));
        }
    }

    /// Under monitor the baseline follows the lid both ways, so every close
    /// and every open is logged, and none of them is a violation.
    #[test]
    fn test_a_monitored_lid_baseline_follows_every_close_and_open() {
        let mut cfg = lid_kill_config(0);
        cfg.lid.policy = LidPolicy::Monitor;
        let (config, baselines, state) = grace_fixture(cfg, |bl| bl.lid = Some(LidState::Open));

        for reading in [LidState::Closed, LidState::Open, LidState::Closed] {
            let fired = check_lid_violation_with(
                move || reading,
                &config,
                &baselines,
                &state,
                BootInstant::now,
                false,
            );
            assert_eq!(fired, None, "{reading}");
            assert_eq!(baselines.read().unwrap().lid, Some(reading));
        }
    }

    #[test]
    fn test_a_grace_whose_deadline_overflows_is_over() {
        let t0 = BootInstant::now();
        assert_eq!(grace_until(t0, Duration::MAX, t0), None);
        assert_eq!(
            grace_until(t0, Duration::from_secs(60), t0),
            Some(after(t0, 60))
        );
        assert_eq!(
            grace_until(t0, Duration::from_secs(60), after(t0, 60)),
            None
        );
    }

    #[test]
    fn test_reload_baselines_newly_enabled_bus() {
        let cfg = display_only_config();
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        let mut bl = empty_baselines();

        capture_baselines(&cfg, &mut bl, &state, true, BootInstant::now());

        assert!(
            bl.display.is_some(),
            "a bus enabled by reload must get a baseline, or its checker stays short-circuited"
        );
        assert!(bl.usb.is_none(), "a disabled bus must stay unbaselined");
    }

    #[test]
    fn test_reload_keeps_existing_baseline() {
        let cfg = display_only_config();
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        let mut bl = empty_baselines();
        bl.display = Some(sentinel_display_baseline());

        capture_baselines(&cfg, &mut bl, &state, true, BootInstant::now());

        assert_eq!(
            bl.display,
            Some(sentinel_display_baseline()),
            "reload must not re-baseline a bus that was already armed"
        );
    }

    #[test]
    fn test_reload_clears_a_disabled_bus_then_recaptures_it() {
        let mut cfg = display_only_config();
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        let mut bl = empty_baselines();
        bl.display = Some(sentinel_display_baseline());

        cfg.general.watch_display = false;
        capture_baselines(&cfg, &mut bl, &state, true, BootInstant::now());
        assert_eq!(
            bl.display, None,
            "a bus switched off by reload must lose its baseline"
        );

        cfg.general.watch_display = true;
        capture_baselines(&cfg, &mut bl, &state, true, BootInstant::now());
        assert!(
            bl.display.is_some(),
            "switching a bus back on must capture a baseline"
        );
        assert_ne!(
            bl.display,
            Some(sentinel_display_baseline()),
            "the recaptured baseline must be fresh, not the pre-off one"
        );
    }

    /// One line for each kind of change that lowers protection, and
    /// none for a reload that changes nothing or only raises it.
    #[test]
    fn test_protection_lowered_names_each_change_that_weakens_the_config() {
        let mut old = config::Config::default();
        old.general.require_auth = true;
        old.general.watch_power = true;
        old.power.policy = PowerPolicy::AcRequired;
        old.destruction.files_to_remove =
            vec![PathBuf::from("/srv/key"), PathBuf::from("/srv/log")];
        old.destruction.folders_to_remove = vec![PathBuf::from("/srv/vault")];
        old.destruction.deadline_secs = 30;
        let mut new = old.clone();
        new.general.dry_run = true;
        new.general.watch_usb = false;
        new.power.policy = PowerPolicy::Monitor;
        new.destruction.files_to_remove.remove(0);
        new.destruction.folders_to_remove.clear();
        new.destruction.deadline_secs = 0;
        new.general.require_auth = false;

        assert_eq!(
            protection_lowered(&old, &new),
            [
                "reload switched dry_run on",
                "reload stopped watching USB",
                "reload changed the Power supply policy to monitor",
                "reload removed /srv/key from destruction.files_to_remove",
                "reload removed /srv/vault from destruction.folders_to_remove",
                "reload switched the kill deadline off",
                "reload switched require_auth off",
            ]
        );
        assert_eq!(protection_lowered(&old, &old.clone()), Vec::<String>::new());
        assert_eq!(protection_lowered(&new, &new.clone()), Vec::<String>::new());
        assert_eq!(protection_lowered(&new, &old), Vec::<String>::new());

        let mut longer = old.clone();
        longer.destruction.deadline_secs = 60;
        assert_eq!(
            protection_lowered(&old, &longer),
            Vec::<String>::new(),
            "a longer deadline is not a lowering"
        );
        let mut switched_on = new.clone();
        switched_on.destruction.deadline_secs = 30;
        assert_eq!(
            protection_lowered(&new, &switched_on),
            Vec::<String>::new(),
            "switching the deadline on is not a lowering"
        );
        let mut sixty = old.clone();
        sixty.destruction.deadline_secs = 60;
        let mut thirty = old.clone();
        thirty.destruction.deadline_secs = 30;
        assert_eq!(
            protection_lowered(&sixty, &thirty),
            Vec::<String>::new(),
            "a shorter deadline that stays on is not the deadline off"
        );
    }

    #[test]
    fn test_a_power_check_that_cannot_see_the_charger_warns() {
        let none = Vec::<String>::new();
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            let cfg = power_config(policy, 0);
            assert_eq!(
                warn_no_mains_supply(&cfg, || false),
                [format!(
                    "power is watched with policy {policy}, but plugkill cannot read the charger on this machine: pulling it is not seen, so the power check never kills"
                )],
                "{policy}"
            );
            assert_eq!(warn_no_mains_supply(&cfg, || true), none, "{policy}");

            let mut off = power_config(policy, 0);
            off.general.watch_power = false;
            assert_eq!(warn_no_mains_supply(&off, || false), none, "{policy}");
        }
        let monitor = power_config(PowerPolicy::Monitor, 0);
        assert_eq!(warn_no_mains_supply(&monitor, || false), none);
    }

    #[test]
    fn test_a_battery_baseline_under_a_policy_that_kills_warns() {
        let warned = |policy: PowerPolicy, watched: bool, baseline: PowerState| {
            let mut cfg = power_config(policy, 0);
            cfg.general.watch_power = watched;
            let mut bl = empty_baselines();
            bl.power = Some(baseline);
            warn_waiting_checks(&cfg, &bl)
        };
        let none = Vec::<String>::new();

        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            assert_eq!(
                warned(policy, true, PowerState::Battery),
                [format!(
                    "power baseline is battery with policy {policy}: the power check starts when AC is connected"
                )]
            );
            assert_eq!(warned(policy, true, PowerState::Ac), none, "{policy}");
            assert_eq!(
                warned(policy, true, PowerState::Unknown),
                [format!(
                    "power baseline is unknown with policy {policy}: plugkill could not read the power state when it took the baseline, and the power check starts at the first poll that reads AC"
                )]
            );
            assert_eq!(warned(policy, false, PowerState::Battery), none, "{policy}");
            assert_eq!(warned(policy, false, PowerState::Unknown), none, "{policy}");
        }
        assert_eq!(
            warned(PowerPolicy::Monitor, true, PowerState::Battery),
            none
        );
        assert_eq!(
            warned(PowerPolicy::Monitor, true, PowerState::Unknown),
            none
        );
    }

    #[test]
    fn test_a_closed_lid_baseline_under_policy_kill_warns() {
        let warned = |policy: LidPolicy, watched: bool, baseline: LidState| {
            let mut cfg = lid_kill_config(0);
            cfg.lid.policy = policy;
            cfg.general.watch_lid = watched;
            let mut bl = empty_baselines();
            bl.lid = Some(baseline);
            warn_waiting_checks(&cfg, &bl)
        };
        let none = Vec::<String>::new();

        assert_eq!(
            warned(LidPolicy::Kill, true, LidState::Closed),
            [
                "lid baseline is closed with policy kill: the lid check starts when the lid is opened"
            ]
        );
        assert_eq!(warned(LidPolicy::Monitor, true, LidState::Closed), none);
        assert_eq!(warned(LidPolicy::Kill, true, LidState::Open), none);
        assert_eq!(
            warned(LidPolicy::Kill, true, LidState::Unknown),
            [
                "lid baseline is unknown with policy kill: plugkill could not read the lid when it took the baseline, and the lid check starts at the first poll that reads the lid open"
            ]
        );
        assert_eq!(warned(LidPolicy::Monitor, true, LidState::Unknown), none);
        assert_eq!(warned(LidPolicy::Kill, false, LidState::Closed), none);
        assert_eq!(warned(LidPolicy::Kill, false, LidState::Unknown), none);
    }

    /// `status` and the two startup warnings read the same config and
    /// baselines. Power or the lid reads `waiting` exactly when
    /// `warn_waiting_checks` logs its line for that bus, with a supply to
    /// read, and power reads `blind` only when `warn_no_mains_supply` logs
    /// its line for the same read. They differ in one case: a closed lid
    /// baseline with a close time recorded. The warning is logged there and
    /// the lid reads `watching`, because a close time kept through a reload
    /// to monitor and back can still fire when the lid is opened after a
    /// sleep and a restart.
    #[test]
    fn test_the_states_and_the_startup_warnings_agree() {
        let at = |key: &str| ipc::BUSES.iter().position(|(k, _)| *k == key).unwrap();
        let (power, lid) = (at("power_watching"), at("lid_watching"));
        let power_policies = [
            PowerPolicy::TriggerOnce,
            PowerPolicy::AcRequired,
            PowerPolicy::Monitor,
        ];
        let power_baselines = [
            None,
            Some(PowerState::Ac),
            Some(PowerState::Battery),
            Some(PowerState::Unknown),
        ];
        let lid_baselines = [
            None,
            Some(LidState::Open),
            Some(LidState::Closed),
            Some(LidState::Unknown),
        ];
        let mut stale_close_cases = 0;
        for (watch_power, watch_lid) in [(false, false), (true, false), (false, true), (true, true)]
        {
            for power_policy in power_policies {
                for lid_policy in [LidPolicy::Kill, LidPolicy::Monitor] {
                    for power_bl in power_baselines {
                        for lid_bl in lid_baselines {
                            for supply in [false, true] {
                                for (unplug, close) in
                                    [(false, false), (true, false), (false, true), (true, true)]
                                {
                                    let mut cfg = config::Config::default();
                                    cfg.general.watch_power = watch_power;
                                    cfg.general.watch_lid = watch_lid;
                                    cfg.power.policy = power_policy;
                                    cfg.lid.policy = lid_policy;
                                    let mut bl = empty_baselines();
                                    bl.power = power_bl;
                                    bl.lid = lid_bl;
                                    let facts = socket::CheckFacts {
                                        mains_supply: watch_power.then_some(supply),
                                        power_unplug_recorded: unplug,
                                        lid_close_recorded: close,
                                    };
                                    let states = socket::reported_bus_states(
                                        socket::bus_states(&cfg, &bl),
                                        &bl,
                                        facts,
                                    );
                                    let waiting = warn_waiting_checks(&cfg, &bl);
                                    let power_warned =
                                        waiting.iter().any(|l| l.starts_with("power baseline"));
                                    let lid_warned =
                                        waiting.iter().any(|l| l.starts_with("lid baseline"));
                                    let blind_warned =
                                        !warn_no_mains_supply(&cfg, || supply).is_empty();
                                    let case = format!(
                                        "power {watch_power} {power_policy} {power_bl:?}, \
                                         lid {watch_lid} {lid_policy} {lid_bl:?}, \
                                         supply {supply}, unplug {unplug}, close {close}: {states:?}"
                                    );

                                    if supply {
                                        assert_eq!(
                                            states[power] == BusState::Waiting,
                                            power_warned,
                                            "{case}"
                                        );
                                    }
                                    if states[power] == BusState::Blind {
                                        assert!(blind_warned, "{case}");
                                    }
                                    let stale_close = close && lid_bl == Some(LidState::Closed);
                                    assert_eq!(
                                        states[lid] == BusState::Waiting,
                                        lid_warned && !stale_close,
                                        "{case}"
                                    );
                                    if lid_warned && stale_close {
                                        assert_eq!(states[lid], BusState::Watching, "{case}");
                                        stale_close_cases += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(stale_close_cases > 0);
    }

    /// A reload that changes a policy from monitor to one that kills takes
    /// the power and lid baselines at the reload, or keeps one of battery or
    /// closed. It names the checks it leaves waiting, and the poll after it
    /// fires nothing while the readings are the same.
    #[test]
    fn test_a_reload_from_monitor_names_the_checks_it_leaves_waiting() {
        for power in [PowerState::Battery, PowerState::Ac] {
            for lid in [LidState::Closed, LidState::Open] {
                let mut cfg = power_config(PowerPolicy::Monitor, 0);
                cfg.general.watch_lid = true;
                cfg.lid.policy = LidPolicy::Monitor;
                // No bus the capture would have to read from hardware.
                cfg.general.watch_usb = false;
                cfg.general.watch_thunderbolt = false;
                cfg.general.watch_sdcard = false;
                let old = cfg.clone();
                let (config, baselines, state) = grace_fixture(cfg, |bl| {
                    bl.power = Some(power);
                    bl.lid = Some(lid);
                });
                let case = format!("power {power}, lid {lid}");
                {
                    let mut cfg = config.write().unwrap();
                    cfg.power.policy = PowerPolicy::AcRequired;
                    cfg.lid.policy = LidPolicy::Kill;
                }

                let waiting = reload_baselines_with(
                    (move || power, move || lid),
                    &old,
                    &config.read().unwrap(),
                    &mut baselines.write().unwrap(),
                    &state,
                    &mut BaselineFailures::default(),
                    BootInstant::now(),
                );

                let mut expected = Vec::new();
                if power == PowerState::Battery {
                    expected.push(
                        "power baseline is battery with policy ac-required: the power check starts when AC is connected",
                    );
                }
                if lid == LidState::Closed {
                    expected.push(
                        "lid baseline is closed with policy kill: the lid check starts when the lid is opened",
                    );
                }
                assert_eq!(waiting, expected, "{case}");
                let bl = baselines.read().unwrap();
                assert_eq!((bl.power, bl.lid), (Some(power), Some(lid)), "{case}");
                drop(bl);

                let fired = check_power_violation_with(
                    move || power,
                    || None,
                    &config,
                    &baselines,
                    &state,
                    BootInstant::now,
                    false,
                );
                assert_eq!(fired, None, "{case}");
                let fired = check_lid_violation_with(
                    move || lid,
                    &config,
                    &baselines,
                    &state,
                    BootInstant::now,
                    false,
                );
                assert_eq!(fired, None, "{case}");
            }
        }
    }

    /// Power and lid watched with the policies given, and no bus the capture
    /// would have to read from hardware.
    fn power_and_lid_config(power: PowerPolicy, lid: LidPolicy) -> config::Config {
        let mut cfg = power_config(power, 0);
        cfg.general.watch_lid = true;
        cfg.lid.policy = lid;
        cfg.general.watch_usb = false;
        cfg.general.watch_thunderbolt = false;
        cfg.general.watch_sdcard = false;
        cfg
    }

    /// A reload of the fixture to `new`, done as the poll loop does it, that
    /// reads `power` and `lid` for any baseline it takes.
    fn reload_to(
        new: config::Config,
        (config, baselines, state): &Fixture,
        power: PowerState,
        lid: LidState,
    ) -> Vec<String> {
        let old = std::mem::replace(&mut *config.write().unwrap(), new);
        reload_baselines_with(
            (move || power, move || lid),
            &old,
            &config.read().unwrap(),
            &mut baselines.write().unwrap(),
            state,
            &mut BaselineFailures::default(),
            BootInstant::now(),
        )
    }

    fn poll_power((config, baselines, state): &Fixture, reading: PowerState) -> Option<String> {
        check_power_violation_with(
            move || reading,
            || None,
            config,
            baselines,
            state,
            BootInstant::now,
            false,
        )
    }

    fn poll_lid((config, baselines, state): &Fixture, reading: LidState) -> Option<String> {
        check_lid_violation_with(
            move || reading,
            config,
            baselines,
            state,
            BootInstant::now,
            false,
        )
    }

    fn power_waits(policy: PowerPolicy) -> String {
        format!(
            "power baseline is battery with policy {policy}: the power check starts when AC is connected"
        )
    }

    const LID_WAITS: &str =
        "lid baseline is closed with policy kill: the lid check starts when the lid is opened";

    /// A reload that changes the power policy from monitor to one that kills
    /// takes the baseline from a reading at the reload. Under monitor the
    /// baseline is the last poll's reading: AC from just before the cable
    /// came out, or unknown from a read that failed on battery. Compared with
    /// either, the first poll on battery would kill.
    #[test]
    fn test_a_reload_from_monitor_takes_the_power_baseline_at_the_reload() {
        for policy in [PowerPolicy::AcRequired, PowerPolicy::TriggerOnce] {
            for before in [PowerState::Ac, PowerState::Unknown] {
                for reading in [PowerState::Battery, PowerState::Ac] {
                    let case = format!("{policy}, {before} under monitor, {reading} at the reload");
                    let fixture = grace_fixture(
                        power_and_lid_config(PowerPolicy::Monitor, LidPolicy::Kill),
                        |bl| {
                            bl.power = Some(before);
                            bl.lid = Some(LidState::Open);
                        },
                    );
                    let (_, baselines, state) = &fixture;
                    state.lock().unwrap().power_unplug_at = Some(BootInstant::now());
                    running_grace(state, "AC power removed");

                    let waiting = reload_to(
                        power_and_lid_config(policy, LidPolicy::Kill),
                        &fixture,
                        reading,
                        LidState::Closed,
                    );

                    let expected = match reading {
                        PowerState::Battery => vec![power_waits(policy)],
                        _ => Vec::new(),
                    };
                    assert_eq!(waiting, expected, "{case}");
                    let bl = baselines.read().unwrap();
                    assert_eq!(
                        (bl.power, bl.lid),
                        (Some(reading), Some(LidState::Open)),
                        "{case}: the lid policy did not change"
                    );
                    drop(bl);
                    let st = state.lock().unwrap();
                    assert_eq!(st.power_unplug_at, None, "{case}");
                    assert!(st.power_grace.is_none(), "{case}");
                    drop(st);
                    let fired = poll_power(&fixture, PowerState::Battery);
                    assert_eq!(
                        fired.is_some(),
                        reading == PowerState::Ac,
                        "{case}: {fired:?}"
                    );
                }
            }
        }
    }

    /// The same for the lid: a reload from monitor to kill takes the lid
    /// baseline from a reading at the reload, so a lid closed just before it
    /// leaves the check waiting.
    #[test]
    fn test_a_reload_from_monitor_takes_the_lid_baseline_at_the_reload() {
        for before in [LidState::Open, LidState::Unknown] {
            for reading in [LidState::Closed, LidState::Open] {
                let case = format!("{before} under monitor, {reading} at the reload");
                let fixture = grace_fixture(
                    power_and_lid_config(PowerPolicy::AcRequired, LidPolicy::Monitor),
                    |bl| {
                        bl.power = Some(PowerState::Ac);
                        bl.lid = Some(before);
                    },
                );
                let (_, baselines, state) = &fixture;
                state.lock().unwrap().lid_close_at = Some(BootInstant::now());
                running_grace(state, "lid closed");

                let waiting = reload_to(
                    power_and_lid_config(PowerPolicy::AcRequired, LidPolicy::Kill),
                    &fixture,
                    PowerState::Battery,
                    reading,
                );

                let expected = match reading {
                    LidState::Closed => vec![LID_WAITS.to_string()],
                    _ => Vec::new(),
                };
                assert_eq!(waiting, expected, "{case}");
                let bl = baselines.read().unwrap();
                assert_eq!(
                    (bl.power, bl.lid),
                    (Some(PowerState::Ac), Some(reading)),
                    "{case}: the power policy did not change"
                );
                drop(bl);
                let st = state.lock().unwrap();
                assert_eq!(st.lid_close_at, None, "{case}");
                assert!(st.lid_grace.is_none(), "{case}");
                drop(st);
                let fired = poll_lid(&fixture, LidState::Closed);
                assert_eq!(
                    fired.is_some(),
                    reading == LidState::Open,
                    "{case}: {fired:?}"
                );
            }
        }
    }

    /// A baseline of battery, or closed, stays at that reload. The check
    /// waits on it already: a reading of AC, or open, would only start the
    /// check sooner, and one that failed would start it with the cable
    /// still out, or the lid still shut.
    #[test]
    fn test_a_reload_from_monitor_keeps_a_battery_or_closed_baseline() {
        for (power, lid) in [
            (PowerState::Ac, LidState::Open),
            (PowerState::Unknown, LidState::Unknown),
        ] {
            let case = format!("{power} and {lid} at the reload");
            let fixture = grace_fixture(
                power_and_lid_config(PowerPolicy::Monitor, LidPolicy::Monitor),
                |bl| {
                    bl.power = Some(PowerState::Battery);
                    bl.lid = Some(LidState::Closed);
                },
            );
            let (_, baselines, _) = &fixture;

            let waiting = reload_to(
                power_and_lid_config(PowerPolicy::AcRequired, LidPolicy::Kill),
                &fixture,
                power,
                lid,
            );

            assert_eq!(
                waiting,
                [power_waits(PowerPolicy::AcRequired), LID_WAITS.to_string()],
                "{case}"
            );
            let bl = baselines.read().unwrap();
            assert_eq!(
                (bl.power, bl.lid),
                (Some(PowerState::Battery), Some(LidState::Closed)),
                "{case}"
            );
            drop(bl);
            assert_eq!(poll_power(&fixture, PowerState::Battery), None, "{case}");
            assert_eq!(poll_lid(&fixture, LidState::Closed), None, "{case}");
        }
    }

    /// Only a policy that leaves monitor takes a baseline again. Between two
    /// policies that kill, the baseline is the one the bus was armed
    /// against, and taking it again would accept the cable pulled, or the
    /// lid closed, since. A reload to monitor keeps it too.
    #[test]
    fn test_a_reload_that_does_not_leave_monitor_keeps_the_power_and_lid_baselines() {
        use LidPolicy::Kill;
        use PowerPolicy::{AcRequired, Monitor, TriggerOnce};
        for (power_from, power_to, lid_from, lid_to) in [
            (AcRequired, AcRequired, Kill, Kill),
            (TriggerOnce, TriggerOnce, Kill, Kill),
            (TriggerOnce, AcRequired, Kill, Kill),
            (AcRequired, TriggerOnce, Kill, Kill),
            (AcRequired, Monitor, Kill, LidPolicy::Monitor),
            (TriggerOnce, Monitor, Kill, LidPolicy::Monitor),
            (Monitor, Monitor, LidPolicy::Monitor, LidPolicy::Monitor),
        ] {
            let case = format!("power {power_from} to {power_to}, lid {lid_from} to {lid_to}");
            let fixture = grace_fixture(power_and_lid_config(power_from, lid_from), |bl| {
                bl.power = Some(PowerState::Ac);
                bl.lid = Some(LidState::Open);
            });
            let (_, baselines, _) = &fixture;

            reload_to(
                power_and_lid_config(power_to, lid_to),
                &fixture,
                PowerState::Battery,
                LidState::Closed,
            );

            let bl = baselines.read().unwrap();
            assert_eq!(
                (bl.power, bl.lid),
                (Some(PowerState::Ac), Some(LidState::Open)),
                "{case}"
            );
            drop(bl);
            let fired = poll_power(&fixture, PowerState::Battery);
            assert_eq!(fired.is_some(), power_to != Monitor, "{case}: {fired:?}");
            let fired = poll_lid(&fixture, LidState::Closed);
            assert_eq!(fired.is_some(), lid_to == Kill, "{case}: {fired:?}");
        }
    }

    /// Switches power and lid off: without the `watch_*` guards the reload writes
    /// a reading back into the cleared baseline, and a later reload skips capture.
    #[test]
    fn test_a_reload_that_switches_power_and_lid_off_leaves_no_baseline() {
        let fixture = grace_fixture(
            power_and_lid_config(PowerPolicy::Monitor, LidPolicy::Monitor),
            |bl| {
                bl.power = Some(PowerState::Ac);
                bl.lid = Some(LidState::Open);
            },
        );
        let mut off = power_and_lid_config(PowerPolicy::AcRequired, LidPolicy::Kill);
        off.general.watch_power = false;
        off.general.watch_lid = false;
        reload_to(off, &fixture, PowerState::Ac, LidState::Open);
        let bl = fixture.1.read().unwrap();
        assert_eq!((bl.power, bl.lid), (None, None));
    }

    /// The round trip trigger-once, monitor, trigger-once takes the power
    /// baseline again on the way back, and leaves a spent trigger-once
    /// spent, as every other reload that keeps the bus watched does.
    #[test]
    fn test_a_round_trip_through_monitor_leaves_a_spent_trigger_once_spent() {
        for spent in [true, false] {
            let trigger_once = power_and_lid_config(PowerPolicy::TriggerOnce, LidPolicy::Kill);
            let fixture = grace_fixture(trigger_once.clone(), |bl| {
                bl.power = Some(PowerState::Ac);
                bl.lid = Some(LidState::Open);
            });
            let (_, baselines, state) = &fixture;
            state.lock().unwrap().power_trigger_once_fired = spent;

            reload_to(
                power_and_lid_config(PowerPolicy::Monitor, LidPolicy::Kill),
                &fixture,
                PowerState::Battery,
                LidState::Closed,
            );
            // A read that failed under monitor, so the new baseline shows.
            assert_eq!(poll_power(&fixture, PowerState::Unknown), None);
            assert_eq!(baselines.read().unwrap().power, Some(PowerState::Unknown));
            reload_to(trigger_once, &fixture, PowerState::Ac, LidState::Closed);

            assert_eq!(baselines.read().unwrap().power, Some(PowerState::Ac));
            assert_eq!(state.lock().unwrap().power_trigger_once_fired, spent);
            let fired = poll_power(&fixture, PowerState::Battery);
            assert_eq!(fired.is_some(), !spent, "spent={spent}: {fired:?}");
        }
    }

    /// A drained kill has to reach the kill sequence, and it has to carry the
    /// peer's reason into the description that `execute_kill_sequence` logs.
    /// This is the regression test for the fail-open the branch fixed: the
    /// relay already got `ok:true`, so a kill dropped here is a kill nothing
    /// falls back for.
    #[test]
    fn test_drained_kill_becomes_a_violation_carrying_the_reason() {
        let action = poll_action(Some("peer alpha lost AC power".to_string()), true);

        let PollAction::Kill(description) = action else {
            panic!("a drained kill must produce a kill, got {action:?}");
        };
        assert!(
            description.contains("peer alpha lost AC power"),
            "the peer's reason must survive into the description: {description}"
        );
        assert!(
            description.starts_with("RELAY VIOLATION:"),
            "the description must carry the bus prefix alert rules key on: {description}"
        );
    }

    /// A trusted peer's KILL is not the local operator's dock swap, so it fires
    /// through an active disarm window rather than waiting for re-arm and
    /// firing at an arbitrary later time.
    #[test]
    fn test_remote_kill_overrides_the_disarm_window() {
        let action = poll_action(Some("peer beta seized".to_string()), false);

        assert!(
            matches!(action, PollAction::Kill(_)),
            "a remote kill must override the disarm window, got {action:?}"
        );
    }

    /// The other half of that override: without a remote kill, a disarm window
    /// still suppresses everything. If this passed for the wrong reason the
    /// test above would too.
    #[test]
    fn test_disarmed_poll_without_a_remote_kill_skips() {
        assert_eq!(poll_action(None, false), PollAction::Skip);
    }

    #[test]
    fn test_armed_poll_without_a_remote_kill_runs_the_checks() {
        assert_eq!(poll_action(None, true), PollAction::Check);
    }

    #[test]
    fn test_a_violation_is_a_repeat_only_with_the_same_bus_device_text_mode_and_dry_run() {
        let found = || HandledViolation {
            bus: "pci",
            id: Some(DeviceRef::Pci("0000:01:00.0".to_string())),
            description: "PCI VIOLATION: new".to_string(),
            mode: DaemonMode::Learn,
            dry_run: false,
        };

        assert!(!is_repeat(&[], &found()), "an empty last pass");
        assert!(is_repeat(&[found()], &found()));
        for other in [
            HandledViolation {
                id: Some(DeviceRef::Pci("0000:02:00.0".to_string())),
                ..found()
            },
            HandledViolation {
                description: "PCI VIOLATION: gone".to_string(),
                ..found()
            },
            HandledViolation {
                bus: "display",
                ..found()
            },
            HandledViolation {
                mode: DaemonMode::Enforce,
                ..found()
            },
            HandledViolation {
                dry_run: true,
                ..found()
            },
        ] {
            assert!(!is_repeat(&[found()], &other), "{other:?}");
            assert!(is_repeat(&[other.clone(), found()], &found()), "{other:?}");
        }
    }

    /// One pass that handles `violations` in their order, as `poll_once`
    /// does: each through `handle_violation`, then `finish_pass`. Returns
    /// whether each kills.
    fn handle_pass(
        state: &Arc<Mutex<DaemonState>>,
        violations: &[Violation],
        config: &config::Config,
    ) -> Vec<bool> {
        let kills = violations
            .iter()
            .map(|v| handle_violation(state, v, config))
            .collect();
        state.lock().unwrap().finish_pass(Vec::new());
        kills
    }

    /// `handle_violation` in a pass of its own. A kill from a relay peer is
    /// no part of a pass, so nothing finishes one after it.
    fn handle_alone(
        state: &Arc<Mutex<DaemonState>>,
        violation: &Violation,
        config: &config::Config,
    ) -> bool {
        let kills = handle_violation(state, violation, config);
        if violation.bus != "relay" {
            state.lock().unwrap().finish_pass(Vec::new());
        }
        kills
    }

    /// The violations the last pass handled, as bus and text.
    fn last_pass_of(state: &Arc<Mutex<DaemonState>>) -> Vec<(&'static str, String)> {
        let st = state.lock().unwrap();
        st.last_pass
            .iter()
            .map(|h| (h.bus, h.description.clone()))
            .collect()
    }

    #[test]
    fn test_each_violation_of_a_pass_is_a_repeat_only_while_it_stays() {
        let cfg = config::Config::default();
        let stick = Violation::device(
            "USB VIOLATION: 0781:5583".to_string(),
            DeviceRef::Usb(usb_id("0781", "5583")),
            None,
            true,
        );
        let card = Violation::device(
            "PCI VIOLATION: new".to_string(),
            DeviceRef::Pci("0000:01:00.0".to_string()),
            None,
            true,
        );
        let both = || vec![stick.clone(), card.clone()];
        let pair = || {
            vec![
                ("usb", stick.description.clone()),
                ("pci", card.description.clone()),
            ]
        };
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));
        let logged = || state.lock().unwrap().violations_logged;

        handle_pass(&state, &both(), &cfg);
        assert_eq!(logged(), 2, "both are new");
        assert_eq!(last_pass_of(&state), pair(), "in the order of the pass");

        handle_pass(&state, &both(), &cfg);
        assert_eq!(logged(), 2, "both stand");
        assert_eq!(last_pass_of(&state), pair());

        handle_pass(&state, std::slice::from_ref(&card), &cfg);
        assert_eq!(logged(), 2, "the one that stays is a repeat");
        assert_eq!(
            last_pass_of(&state),
            [("pci", card.description.clone())],
            "the one that is gone drops out"
        );

        handle_pass(&state, &both(), &cfg);
        assert_eq!(logged(), 3, "the one that came back is new");
        assert_eq!(last_pass_of(&state), pair());

        handle_pass(&state, &[], &cfg);
        assert!(
            last_pass_of(&state).is_empty(),
            "a pass without a violation forgets"
        );
        handle_pass(&state, &both(), &cfg);
        assert_eq!(logged(), 5, "both are new again");

        let mut dry_run = cfg.clone();
        dry_run.general.dry_run = true;
        handle_pass(&state, &both(), &dry_run);
        assert_eq!(logged(), 7, "a dry run is a different setting");
    }

    /// A relay kill is never a repeat and leaves the list of the last pass
    /// as it is, however many violations it holds.
    #[test]
    fn test_a_relay_kill_leaves_every_violation_of_the_last_pass() {
        let mut dry_run = config::Config::default();
        dry_run.general.dry_run = true;
        let stick = Violation::device(
            "USB VIOLATION: 0781:5583".to_string(),
            DeviceRef::Usb(usb_id("0781", "5583")),
            None,
            true,
        );
        let lid = Violation::event("lid", "LID VIOLATION: closed".to_string());
        let relay = Violation::event("relay", "RELAY VIOLATION: seized".to_string());
        let handled = |v: &Violation| HandledViolation {
            bus: v.bus,
            id: v.id.clone(),
            description: v.description.clone(),
            mode: DaemonMode::Enforce,
            dry_run: true,
        };
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        let pass = vec![handled(&stick), handled(&lid)];
        state.lock().unwrap().last_pass = pass.clone();

        assert!(handle_alone(&state, &relay, &dry_run), "first relay kill");
        assert!(handle_alone(&state, &relay, &dry_run), "second relay kill");
        assert_eq!(state.lock().unwrap().last_pass, pass);
    }

    /// Only a violation that would not kill is held back as a repeat. A
    /// false here is what keeps the poll loop from running the kill
    /// sequence, the simulated one of a dry run included.
    #[test]
    fn test_handle_violation_holds_back_a_repeat_only_when_it_does_not_kill() {
        let violation = Violation::event("lid", "LID VIOLATION: closed".to_string());
        for (mode, dry_run, repeat, kills) in [
            (DaemonMode::Enforce, false, false, true),
            (DaemonMode::Enforce, false, true, true),
            (DaemonMode::Enforce, true, false, true),
            (DaemonMode::Enforce, true, true, false),
            (DaemonMode::Learn, false, false, false),
            (DaemonMode::Learn, false, true, false),
            (DaemonMode::Learn, true, false, false),
            (DaemonMode::Learn, true, true, false),
        ] {
            let case = format!("mode={mode:?} dry_run={dry_run} repeat={repeat}");
            let mut cfg = config::Config::default();
            cfg.general.dry_run = dry_run;
            let state = Arc::new(Mutex::new(DaemonState::new_for_test(mode)));
            if repeat {
                handle_alone(&state, &violation, &cfg);
            }
            let logged = state.lock().unwrap().violations_logged;

            assert_eq!(handle_alone(&state, &violation, &cfg), kills, "{case}");
            assert_eq!(
                state.lock().unwrap().violations_logged - logged,
                u64::from(mode == DaemonMode::Learn && !repeat),
                "{case}"
            );
        }
    }

    #[test]
    fn test_a_violation_logged_in_learn_mode_kills_once_enforce_is_on() {
        let cfg = config::Config::default();
        assert!(!cfg.general.dry_run);
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));
        let violation = Violation::event("lid", "LID VIOLATION: closed".to_string());

        assert!(!handle_alone(&state, &violation, &cfg));
        state.lock().unwrap().mode = DaemonMode::Enforce;
        assert!(handle_alone(&state, &violation, &cfg));
    }

    #[test]
    fn test_handle_violation_remembers_the_mode_and_the_dry_run_it_ran_under() {
        let violation = Violation::event("lid", "LID VIOLATION: closed".to_string());
        let mut cfg = config::Config::default();
        cfg.general.dry_run = true;
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));
        assert!(!handle_alone(&state, &violation, &cfg));
        state.lock().unwrap().mode = DaemonMode::Enforce;
        assert!(handle_alone(&state, &violation, &cfg));

        let mut cfg = config::Config::default();
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));
        handle_alone(&state, &violation, &cfg);
        cfg.general.dry_run = true;
        handle_alone(&state, &violation, &cfg);
        assert_eq!(state.lock().unwrap().violations_logged, 2);
    }

    /// A kill in the start record is real under a dry-run config, so it is
    /// never held back as a repeat. In learn mode a kill that gets recorded
    /// makes a violation that stays new once more.
    #[test]
    fn test_a_recorded_kill_is_never_held_back_as_a_repeat() {
        let violation = Violation::event("lid", "LID VIOLATION: closed".to_string());
        let mut cfg = config::Config::default();
        cfg.general.dry_run = true;

        let (dir, uid) = kill_dir();
        leave_kill(dir.path(), BootInstant::now(), "usb");
        let state = state_in(dir.path(), uid, DaemonMode::Enforce);
        assert!(state.lock().unwrap().recorded_kill().is_some());
        assert!(handle_alone(&state, &violation, &cfg), "first poll");
        assert!(handle_alone(&state, &violation, &cfg), "second poll");

        let (dir, uid) = kill_dir();
        let state = state_in(dir.path(), uid, DaemonMode::Learn);
        handle_alone(&state, &violation, &cfg);
        let mut st = state.lock().unwrap();
        st.persist.record_kill(BootInstant::now(), "usb").unwrap();
        drop(st);
        handle_alone(&state, &violation, &cfg);
        assert_eq!(state.lock().unwrap().violations_logged, 2);
    }

    /// A kill from a relay peer is an event: handled each time it comes, and
    /// it does not make the poll after it forget a violation that stays.
    #[test]
    fn test_a_relay_kill_is_handled_after_the_same_description() {
        let description = "RELAY VIOLATION: remote kill from peer: seized".to_string();
        let relay = Violation::event("relay", description.clone());
        let local = Violation::event("lid", description);
        let mut dry_run = config::Config::default();
        dry_run.general.dry_run = true;
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));

        assert!(handle_alone(&state, &local, &dry_run));
        assert!(handle_alone(&state, &relay, &dry_run));
        assert!(handle_alone(&state, &relay, &dry_run));
        let handled = handle_alone(&state, &local, &dry_run);
        assert!(!handled, "the relay kills changed nothing remembered");

        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));
        assert!(handle_alone(&state, &relay, &dry_run));
        assert!(handle_alone(&state, &relay, &dry_run));
        assert_eq!(state.lock().unwrap().violations_logged, 0);
    }

    /// The absent-hardware and present-but-unreadable branches are chosen by
    /// `bus_root_exists`, so it has to actually stat the path. Degraded to a
    /// constant it fails silently in one direction or the other: always true
    /// puts every machine without a Thunderbolt controller back to warning
    /// about hardware it never had, always false sends a present bus that will
    /// not enumerate back to being silently unmonitored. Asserting which log
    /// line fires would need a capturing logger, which is not worth a
    /// dependency for two lines.
    ///
    /// Linux only: the non-Linux arm answers true by design.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_bus_root_exists_distinguishes_absent_from_present() {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("no-such-bus");

        assert!(
            bus_root_exists(dir.path().to_str().unwrap()),
            "an existing bus root must read as present, or absent hardware swallows a real failure"
        );
        assert!(
            !bus_root_exists(absent.to_str().unwrap()),
            "a missing bus root must read as absent, or every machine without the hardware warns"
        );
    }

    /// No real sysfs enumeration produces this connector name, so it is safe
    /// to use as a sentinel that a real capture must never reproduce.
    fn sentinel_display_baseline() -> display::DisplaySnapshot {
        display::DisplaySnapshot::from_connectors(vec![display::DisplayConnector {
            connector: "sentinel-not-a-real-connector".to_string(),
            connected: true,
            edid: None,
        }])
    }

    #[test]
    fn test_rearm_replaces_existing_baseline() {
        let cfg = display_only_config();
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        let mut bl = empty_baselines();
        bl.display = Some(sentinel_display_baseline());

        capture_baselines(&cfg, &mut bl, &state, false, BootInstant::now());

        assert_ne!(bl.display, Some(sentinel_display_baseline()));
    }

    /// No Thunderbolt bus at baseline time is an empty baseline, not none, so
    /// the checker runs every poll and a device on a bus that shows up later
    /// is a violation. With no baseline it went unwatched for the life of the
    /// process.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_a_thunderbolt_device_on_a_bus_that_appears_late_is_a_violation() {
        let sysfs = tempfile::tempdir().unwrap();
        let bus_root = sysfs.path().join("thunderbolt");
        let devices = bus_root.join("devices");
        let cfg = thunderbolt_only_config();
        let enumerate = || thunderbolt::enumerate_thunderbolt_devices_from(&devices);

        let (snapshot, names) = capture_thunderbolt_baseline_with(
            enumerate,
            || Ok(Vec::new()),
            bus_root.to_str().unwrap(),
            &cfg,
        )
        .expect("a missing bus is an empty baseline, not a failure");
        assert!(snapshot.is_empty());
        let mut bl = empty_baselines();
        bl.thunderbolt = Some(snapshot);
        bl.names.thunderbolt = names;
        let nothing_allowed = HashSet::new();

        assert!(
            check_thunderbolt_with(enumerate, &cfg, &bl, &nothing_allowed).is_empty(),
            "still no bus, so nothing changed"
        );

        let dock = devices.join("0-1");
        std::fs::create_dir_all(&dock).unwrap();
        std::fs::write(dock.join("unique_id"), "dock-0001\n").unwrap();

        let violation = check_thunderbolt_with(enumerate, &cfg, &bl, &nothing_allowed)
            .into_iter()
            .next()
            .expect("a device on a bus that appeared after the baseline is a violation");
        assert!(
            violation.description.starts_with("THUNDERBOLT VIOLATION"),
            "{}",
            violation.description
        );
        assert!(violation.appeared);
        assert_eq!(
            violation.id,
            Some(DeviceRef::Thunderbolt(tb_id("dock-0001")))
        );
    }

    /// A USB baseline that fails on re-arm leaves the bus with no baseline,
    /// which `status` says, and the next poll tries again. The failure is
    /// logged once a minute while it lasts, not on every poll.
    #[test]
    fn test_a_usb_baseline_that_fails_on_rearm_is_retried_on_the_next_poll() {
        let config = Arc::new(RwLock::new(usb_only_config()));
        let mut bl = empty_baselines();
        bl.usb = Some(snapshot_of(&[]));
        let baselines = Arc::new(RwLock::new(bl));
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        let mut failures = BaselineFailures::default();
        let hub = usb_id("1d6b", "0002");
        let failing = || Err(Error::Usb("cannot open the USB bus".to_string()));
        let working = || Ok((snapshot_of(&[(&hub, 1)]), UsbNames::new()));
        let usb_status = || {
            socket::bus_states_json(
                &config.read().unwrap(),
                &baselines.read().unwrap(),
                socket::CheckFacts::NONE_RECORDED,
            )["usb"]
                .clone()
        };
        let t0 = BootInstant::now();

        poll_baselines(
            failing,
            (|| PowerState::Unknown, || LidState::Unknown),
            &config,
            &baselines,
            &state,
            true,
            &mut failures,
            t0,
        );
        assert!(baselines.read().unwrap().usb.is_none());
        assert_eq!(usb_status(), "no_baseline");
        assert_eq!(failures.warned_at.get("USB"), Some(&t0), "logged at once");

        let mut retried = false;
        let t1 = after(t0, 1);
        poll_baselines(
            || {
                retried = true;
                failing()
            },
            (|| PowerState::Unknown, || LidState::Unknown),
            &config,
            &baselines,
            &state,
            false,
            &mut failures,
            t1,
        );
        assert!(retried, "the next poll must retry the missing baseline");
        assert_eq!(usb_status(), "no_baseline");
        assert_eq!(
            failures.warned_at.get("USB"),
            Some(&t0),
            "a second failure within the minute is not logged again"
        );

        let t2 = t0.checked_add(BASELINE_RETRY_WARN_EVERY).unwrap();
        poll_baselines(
            failing,
            (|| PowerState::Unknown, || LidState::Unknown),
            &config,
            &baselines,
            &state,
            false,
            &mut failures,
            t2,
        );
        assert_eq!(
            failures.warned_at.get("USB"),
            Some(&t2),
            "a minute on, logged again"
        );

        let t3 = after(t2, 1);
        poll_baselines(
            working,
            (|| PowerState::Unknown, || LidState::Unknown),
            &config,
            &baselines,
            &state,
            false,
            &mut failures,
            t3,
        );
        assert_eq!(
            baselines
                .read()
                .unwrap()
                .usb
                .as_ref()
                .map(|s| s.count_of(&hub)),
            Some(1)
        );
        assert_eq!(usb_status(), "watching");
        assert!(
            failures.warned_at.is_empty(),
            "a bus that captured is forgotten"
        );

        poll_baselines(
            || unreachable!("a bus with a baseline is not captured again"),
            (|| PowerState::Unknown, || LidState::Unknown),
            &config,
            &baselines,
            &state,
            false,
            &mut failures,
            t3,
        );
    }

    /// A re-arm captures and strips every watched bus, a retry only the bus
    /// with no baseline, and neither touches a bus that is not watched. A
    /// watched bus left out of the strip would keep an allowed device in its
    /// re-armed baseline, accepted after the allowance ends.
    #[test]
    fn test_buses_to_capture_on_rearm_retry_and_unwatched_bus() {
        let mut g = config::GeneralConfig {
            watch_usb: true,
            watch_thunderbolt: true,
            watch_sdcard: true,
            watch_display: true,
            ..config::GeneralConfig::default()
        };
        let mut armed = empty_baselines();
        armed.thunderbolt = Some(ThunderboltSnapshot::from_set(HashSet::new()));
        armed.sdcard = Some(SdCardSnapshot::from_set(HashSet::new()));
        armed.display = Some(display::DisplaySnapshot::default());

        assert_eq!(buses_to_capture(&g, &armed, false), ALL_CAPTURED, "re-arm");
        assert_eq!(
            buses_to_capture(&g, &armed, true),
            Captured {
                usb: true,
                ..Captured::default()
            },
            "retry with only USB missing"
        );

        g.watch_usb = false;
        g.watch_thunderbolt = false;
        g.watch_sdcard = false;
        g.watch_display = false;
        armed.display = None;
        assert_eq!(
            buses_to_capture(&g, &armed, false),
            Captured::default(),
            "re-arm with no bus watched"
        );
    }

    /// The retry for a bus with no baseline strips allowances only out of
    /// what it captured. Stripping the standing baseline of another bus would
    /// make an ending allowance kill or not depending on an unrelated bus.
    #[test]
    fn test_a_retry_leaves_the_baseline_of_another_bus_unchanged() {
        let mut cfg = usb_only_config();
        cfg.general.watch_thunderbolt = true;
        let config = Arc::new(RwLock::new(cfg));
        let dock = tb_id("dock-0001");
        let mut bl = empty_baselines();
        bl.thunderbolt = Some(ThunderboltSnapshot::from_set([dock.clone()].into()));
        let baselines = Arc::new(RwLock::new(bl));
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        granted(&state, DeviceRef::Thunderbolt(dock.clone()));
        let mut retried = false;

        poll_baselines(
            || {
                retried = true;
                Err(Error::Usb("cannot open the USB bus".to_string()))
            },
            (|| PowerState::Unknown, || LidState::Unknown),
            &config,
            &baselines,
            &state,
            false,
            &mut BaselineFailures::default(),
            BootInstant::now(),
        );

        assert!(retried, "the USB bus has no baseline and is retried");
        assert_eq!(
            baselines.read().unwrap().thunderbolt,
            Some(ThunderboltSnapshot::from_set([dock].into())),
            "the Thunderbolt baseline was not captured by this poll"
        );
    }

    /// The warning for a check that waits comes with the capture or reload
    /// that leaves it waiting, not again with each poll that retries the
    /// baseline of another bus.
    #[test]
    fn test_a_retry_for_another_bus_does_not_repeat_the_waiting_warnings() {
        let mut cfg = usb_only_config();
        cfg.general.watch_power = true;
        cfg.power.policy = PowerPolicy::AcRequired;
        cfg.general.watch_lid = true;
        cfg.lid.policy = LidPolicy::Kill;
        let config = Arc::new(RwLock::new(cfg));
        let mut bl = empty_baselines();
        bl.power = Some(PowerState::Battery);
        bl.lid = Some(LidState::Closed);
        let baselines = Arc::new(RwLock::new(bl));
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        assert_eq!(
            warn_waiting_checks(&config.read().unwrap(), &baselines.read().unwrap()).len(),
            2,
            "both checks wait"
        );
        let mut retried = false;

        let waiting = poll_baselines(
            || {
                retried = true;
                Err(Error::Usb("cannot open the USB bus".to_string()))
            },
            (|| PowerState::Unknown, || LidState::Unknown),
            &config,
            &baselines,
            &state,
            false,
            &mut BaselineFailures::default(),
            BootInstant::now(),
        );

        assert!(retried, "the USB bus has no baseline and is retried");
        assert_eq!(waiting, Vec::<String>::new());
        let bl = baselines.read().unwrap();
        assert_eq!(
            (bl.power, bl.lid),
            (Some(PowerState::Battery), Some(LidState::Closed))
        );
    }

    /// A Thunderbolt bus directory that disappears reads as a bus with no
    /// devices and not as an enumeration failure: a violation against a
    /// baseline that had a device, nothing against an empty one.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_a_thunderbolt_bus_directory_that_disappears_reads_as_no_devices() {
        let sysfs = tempfile::tempdir().unwrap();
        let devices = sysfs.path().join("thunderbolt").join("devices");
        let dock = devices.join("0-1");
        std::fs::create_dir_all(&dock).unwrap();
        std::fs::write(dock.join("unique_id"), "dock-0001\n").unwrap();
        let cfg = thunderbolt_only_config();
        let enumerate = || thunderbolt::enumerate_thunderbolt_devices_from(&devices);
        let nothing_allowed = HashSet::new();
        let mut with_dock = empty_baselines();
        with_dock.thunderbolt = Some(enumerate().unwrap());
        let mut empty = empty_baselines();
        empty.thunderbolt = Some(ThunderboltSnapshot::from_set(HashSet::new()));

        std::fs::remove_dir_all(&devices).unwrap();

        let violation = check_thunderbolt_with(enumerate, &cfg, &with_dock, &nothing_allowed)
            .into_iter()
            .next()
            .expect("the dock in the baseline is gone");
        assert!(!violation.appeared, "a removal, not an enumeration failure");
        assert_eq!(
            violation.id,
            Some(DeviceRef::Thunderbolt(tb_id("dock-0001")))
        );
        assert!(check_thunderbolt_with(enumerate, &cfg, &empty, &nothing_allowed).is_empty());
    }

    /// The SD card counterpart of the late Thunderbolt bus: no MMC bus at
    /// baseline time is an empty baseline, and a card that appears later is
    /// a violation.
    #[test]
    fn test_an_sdcard_on_a_bus_that_appears_late_is_a_violation() {
        let mut cfg = config::Config::default();
        cfg.general.watch_usb = false;
        cfg.general.watch_thunderbolt = false;
        let sysfs = tempfile::tempdir().unwrap();
        let missing_root = sysfs.path().join("mmc");
        let card = sd_id("0x0000ba5e");

        let (snapshot, names) = capture_sdcard_baseline_with(
            || Ok(SdCardSnapshot::from_set(HashSet::new())),
            || Ok(Vec::new()),
            missing_root.to_str().unwrap(),
            &cfg,
        )
        .expect("a missing bus is an empty baseline, not a failure");
        assert!(snapshot.is_empty());
        let mut bl = empty_baselines();
        bl.sdcard = Some(snapshot);
        bl.names.sdcard = names;
        let nothing_allowed = HashSet::new();

        assert!(
            check_sdcard_with(
                || Ok(SdCardSnapshot::from_set(HashSet::new())),
                &cfg,
                &bl,
                &nothing_allowed
            )
            .is_empty(),
            "still no bus, so nothing changed"
        );

        let violation = check_sdcard_with(
            || Ok(SdCardSnapshot::from_set([card.clone()].into())),
            &cfg,
            &bl,
            &nothing_allowed,
        )
        .into_iter()
        .next()
        .expect("a card on a bus that appeared after the baseline is a violation");
        assert!(
            violation.description.starts_with("SD CARD VIOLATION"),
            "{}",
            violation.description
        );
        assert!(violation.appeared);
        assert_eq!(violation.id, Some(DeviceRef::SdCard(card)));
    }

    /// `detect_changes` plus the `DisplayChange` formatter for a monitor
    /// swapped on the same connector. The old topology hash saw the same
    /// (connector, status) pair and reported nothing, which is the hole this
    /// closes. This test does not call `check_display_violation`; it only
    /// pins the snapshot diff and message formatting. See the enforce and
    /// monitor mode tests below for coverage of the function itself.
    #[test]
    fn test_snapshot_swap_renders_a_violation_message() {
        use plugkill_core::display::{DisplayConnector, DisplaySnapshot};
        use plugkill_core::edid::EdidId;

        let mk = |serial: u32| {
            DisplaySnapshot::from_connectors(vec![DisplayConnector {
                connector: "DP-6".to_string(),
                connected: true,
                edid: Some(EdidId {
                    mfg: "SAM".to_string(),
                    product: 0x772d,
                    serial: Some(serial),
                    name: "Odyssey G93SD".to_string(),
                }),
            }])
        };

        let change = mk(2).detect_changes(&mk(1)).expect("swap must be a change");
        let msg = format!("DISPLAY VIOLATION: {change}");
        assert!(
            msg.contains("DP-6"),
            "message must name the connector: {msg}"
        );
        assert!(
            msg.contains("SAM:772d:2"),
            "message must name the monitor: {msg}"
        );
    }

    /// The first violation of the display check on this host's real capture.
    fn check_display_violation(
        config_arc: &Arc<RwLock<config::Config>>,
        baselines: &Arc<RwLock<Baselines>>,
        daemon_state: &Arc<Mutex<DaemonState>>,
        now: BootInstant,
    ) -> Option<Violation> {
        check_display_violation_with(
            display::display_snapshot,
            config_arc,
            baselines,
            daemon_state,
            now,
        )
        .into_iter()
        .next()
    }

    /// `check_display_violation` end to end in enforce (Kill) mode. The
    /// sentinel baseline cannot equal any real capture from this host's
    /// sysfs, so a difference and therefore a violation is guaranteed
    /// whether or not this machine has a display attached. Set the policy
    /// explicitly since `display_only_config` leaves the config default,
    /// which is Monitor, not Kill.
    #[test]
    fn test_check_display_violation_enforce_mode_returns_violation() {
        let mut cfg = display_only_config();
        cfg.display.policy = DisplayPolicy::Kill;
        let config_arc = Arc::new(RwLock::new(cfg));
        let mut bl = empty_baselines();
        bl.display = Some(sentinel_display_baseline());
        let baselines = Arc::new(RwLock::new(bl));

        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        let result = check_display_violation(&config_arc, &baselines, &state, BootInstant::now());

        let v = result.expect("sentinel baseline must never match a real capture");
        assert_eq!(
            v.bus, "display",
            "a display change must be filed under display"
        );
        assert!(
            v.description.starts_with("DISPLAY VIOLATION:"),
            "message must be tagged as a violation: {}",
            v.description
        );
    }

    /// `check_display_violation` end to end in monitor mode, the only branch
    /// that takes `baselines.write()` after `baselines.read()`. If the read
    /// guard from `.display.clone()?` were still held at that point, this
    /// test would not fail, it would HANG forever on the write lock. A hang
    /// on this test means the self-deadlock the `.clone()` fixes is back,
    /// which would silently stop the poll loop of a kill-switch daemon.
    #[test]
    fn test_check_display_violation_monitor_mode_rearms_without_deadlock() {
        let mut cfg = display_only_config();
        cfg.display.policy = DisplayPolicy::Monitor;
        let config_arc = Arc::new(RwLock::new(cfg));
        let mut bl = empty_baselines();
        bl.display = Some(sentinel_display_baseline());
        let baselines = Arc::new(RwLock::new(bl));

        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        let result = check_display_violation(&config_arc, &baselines, &state, BootInstant::now());

        assert!(
            result.is_none(),
            "monitor mode must never report a violation"
        );
        assert_ne!(
            baselines.read().unwrap().display,
            Some(sentinel_display_baseline()),
            "monitor mode must rearm the baseline to the fresh capture"
        );
    }

    // --- stopping on a signal ----------------------------------------------

    /// Environment variables a re-run of this binary gets: the test it is
    /// for, and the directory it works in.
    const CHILD_TEST: &str = "PLUGKILL_MAIN_TEST_CHILD";
    const CHILD_DIR: &str = "PLUGKILL_MAIN_TEST_DIR";

    /// Run `test` alone in a fresh copy of this test binary, so the signal
    /// handlers it registers live and die with that process.
    fn spawn_child(test: &str, dir: &std::path::Path) -> ChildProcess {
        spawn_child_with_env(test, dir, &[])
    }

    fn spawn_child_with_env(
        test: &str,
        dir: &std::path::Path,
        env: &[(&str, &str)],
    ) -> ChildProcess {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_TEST, test)
            .env(CHILD_DIR, dir)
            .stdout(std::process::Stdio::null());
        for (key, value) in env {
            command.env(key, value);
        }
        ChildProcess(command.spawn().unwrap())
    }

    /// Killed when dropped, so a failing test does not leave a child behind
    /// holding the test harness's output pipe open.
    struct ChildProcess(std::process::Child);

    impl ChildProcess {
        fn send(&self, sig: nix::sys::signal::Signal) {
            let pid = nix::unistd::Pid::from_raw(self.0.id() as i32);
            nix::sys::signal::kill(pid, sig).unwrap();
        }

        fn wait(&mut self) -> std::process::ExitStatus {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = self.0.try_wait().unwrap() {
                    return status;
                }
                assert!(Instant::now() < deadline, "child did not exit");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    impl Drop for ChildProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn child_dir(test: &str) -> Option<PathBuf> {
        (std::env::var(CHILD_TEST).ok()? == test)
            .then(|| PathBuf::from(std::env::var_os(CHILD_DIR).unwrap()))
    }

    fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn test_one_sigterm_ends_the_loop_and_removes_the_socket() {
        const NAME: &str = "tests::test_one_sigterm_ends_the_loop_and_removes_the_socket";
        if let Some(dir) = child_dir(NAME) {
            let socket_path = dir.join("plugkill.sock");
            let stopping = register_stop_signals().unwrap();
            let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
            let signals = kill::SignalsBlocked::new();
            socket::start_socket_listener(
                socket_path.clone(),
                None,
                Arc::clone(&state),
                Arc::new(RwLock::new(config::Config::default())),
                Arc::new(RwLock::new(empty_baselines())),
                Arc::new(plugkill_core::authz::PolkitAuthority),
                Arc::new(|| Ok::<_, Error>(config::Config::default())),
            )
            .unwrap();
            while !stopping.load(Ordering::Relaxed) {
                signals.sleep_unblocked(Duration::from_millis(10));
            }
            drop(signals);
            stop_patrol(&socket_path, &state);
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("plugkill.sock");
        let mut child = spawn_child(NAME, dir.path());
        wait_for("the socket", || socket_path.exists());

        child.send(nix::sys::signal::Signal::SIGTERM);
        let status = child.wait();

        assert!(status.success(), "child: {status}");
        assert!(!socket_path.exists(), "socket file left behind");
    }

    #[test]
    fn test_a_second_sigterm_takes_the_default_action() {
        use std::os::unix::process::ExitStatusExt;
        const NAME: &str = "tests::test_a_second_sigterm_takes_the_default_action";
        if let Some(dir) = child_dir(NAME) {
            let stopping = register_stop_signals().unwrap();
            let signals = kill::SignalsBlocked::new();
            std::fs::write(dir.join("ready"), "").unwrap();
            while !stopping.load(Ordering::Relaxed) {
                signals.sleep_unblocked(Duration::from_millis(10));
            }
            drop(signals);
            std::fs::write(dir.join("stopping"), "").unwrap();
            // A shutdown that hangs.
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut child = spawn_child(NAME, dir.path());
        wait_for("the child to start", || dir.path().join("ready").exists());

        child.send(nix::sys::signal::Signal::SIGTERM);
        wait_for("the first SIGTERM", || dir.path().join("stopping").exists());
        child.send(nix::sys::signal::Signal::SIGTERM);
        let status = child.wait();

        assert_eq!(status.signal(), Some(libc::SIGTERM), "child: {status}");
    }

    #[cfg(target_os = "linux")]
    fn thread_ids() -> HashSet<String> {
        std::fs::read_dir("/proc/self/task")
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_threads_a_dbus_call_from_the_patrol_loop_starts_block_signals() {
        const NAME: &str =
            "tests::test_threads_a_dbus_call_from_the_patrol_loop_starts_block_signals";
        if child_dir(NAME).is_some() {
            // The patrol loop's mask: blocked from startup, open only while
            // sleeping between polls.
            let signals = kill::SignalsBlocked::new();
            signals.sleep_unblocked(Duration::from_millis(1));
            let before = thread_ids();
            // What a power unplug with require_locked calls from the loop.
            // zbus starts its threads whether or not there is a system bus.
            let _ = power::is_session_locked();
            let started: Vec<_> = thread_ids().difference(&before).cloned().collect();
            assert!(!started.is_empty(), "the D-Bus call started no thread");
            let mut checked = 0;
            for tid in started {
                // A blocking-pool thread may have exited already.
                let Ok(status) = std::fs::read_to_string(format!("/proc/self/task/{tid}/status"))
                else {
                    continue;
                };
                let field = |name: &str| {
                    status
                        .lines()
                        .find_map(|l| l.strip_prefix(name))
                        .unwrap()
                        .trim()
                        .to_string()
                };
                // A thread that exited while this read its status shows
                // Threads: 0 and every signal set empty.
                if field("Threads:") == "0" {
                    continue;
                }
                checked += 1;
                let blocked = u64::from_str_radix(&field("SigBlk:"), 16).unwrap();
                for sig in [libc::SIGHUP, libc::SIGTERM] {
                    assert!(
                        blocked & (1 << (sig - 1)) != 0,
                        "thread {tid} ({}) takes signal {sig}: SigBlk {blocked:016x}",
                        field("Name:")
                    );
                }
            }
            // async-io lives until the process exits, so one is always left.
            assert!(
                checked > 0,
                "every thread the D-Bus call started had exited"
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut child = spawn_child(NAME, dir.path());
        let status = child.wait();
        assert!(status.success(), "child: {status}");
    }

    /// A datagram socket standing in for systemd's notify socket.
    fn notify_listener(dir: &std::path::Path) -> (std::path::PathBuf, UnixDatagram) {
        let path = dir.join("notify");
        let sock = UnixDatagram::bind(&path).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        (path, sock)
    }

    #[test]
    fn test_watchdog_ping_reaches_the_notify_socket() {
        let dir = tempfile::tempdir().unwrap();
        let (path, listener) = notify_listener(dir.path());
        let mut warned = false;

        ping_watchdog(Some(path.as_os_str()), &mut warned);

        let mut buf = [0u8; 64];
        let n = listener.recv(&mut buf).expect("no watchdog ping arrived");
        assert_eq!(&buf[..n], b"WATCHDOG=1");
        assert!(!warned);
    }

    #[test]
    fn test_watchdog_ping_does_nothing_without_a_notify_socket() {
        let dir = tempfile::tempdir().unwrap();
        let (_path, listener) = notify_listener(dir.path());
        let mut warned = false;

        ping_watchdog(None, &mut warned);
        assert!(sd_notify(Some(OsStr::new("")), b"WATCHDOG=1", NOTIFY_SEND_TIMEOUT).is_ok());

        let mut buf = [0u8; 64];
        assert!(
            listener.recv(&mut buf).is_err(),
            "nothing may be sent without NOTIFY_SOCKET"
        );
        assert!(!warned, "an unset NOTIFY_SOCKET is not a failure");
    }

    #[test]
    fn test_watchdog_ping_failure_is_logged_once() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("no-such-socket");
        let mut warned = false;
        ping_watchdog(Some(gone.as_os_str()), &mut warned);
        assert!(warned);
    }

    /// systemd may hand out an abstract socket, written with a leading `@`.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_sd_notify_reaches_an_abstract_socket() {
        use std::os::linux::net::SocketAddrExt;
        let name = format!("plugkill-test-notify-{}", std::process::id());
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = UnixDatagram::bind_addr(&addr).unwrap();
        listener
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();

        sd_notify(
            Some(OsStr::new(&format!("@{name}"))),
            b"WATCHDOG=1",
            NOTIFY_SEND_TIMEOUT,
        )
        .unwrap();

        let mut buf = [0u8; 64];
        let n = listener.recv(&mut buf).expect("no watchdog ping arrived");
        assert_eq!(&buf[..n], b"WATCHDOG=1");
    }

    /// Anyone can fill PID 1's notify queue. A send then gives up within its
    /// timeout, or at once with a timeout of zero, and does not wait for room.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_sd_notify_gives_up_on_a_full_socket() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _listener) = notify_listener(dir.path());
        // One sender per message: a single sender stops at its own send
        // buffer before the receiver's queue is full.
        let mut full = false;
        for _ in 0..100_000 {
            let filler = UnixDatagram::unbound().unwrap();
            filler.set_nonblocking(true).unwrap();
            if filler.send_to(b"WATCHDOG=1", &path).is_err() {
                full = true;
                break;
            }
        }
        assert!(full, "could not fill the notify socket's queue");

        for wait in [Duration::ZERO, Duration::from_millis(100)] {
            let path = path.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let start = Instant::now();
                let result = sd_notify(Some(path.as_os_str()), b"WATCHDOG=1", wait);
                let _ = tx.send((result, start.elapsed()));
            });
            let (result, elapsed) = rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap_or_else(|_| panic!("sd_notify with a wait of {wait:?} kept waiting"));
            assert_eq!(
                result.unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "wait {wait:?}"
            );
            assert!(
                elapsed < NOTIFY_SEND_TIMEOUT / 2,
                "sd_notify with a wait of {wait:?} returned after {elapsed:?}"
            );
            if !wait.is_zero() {
                assert!(
                    elapsed >= Duration::from_millis(50),
                    "sd_notify with a wait of {wait:?} returned after {elapsed:?}"
                );
            }
        }
    }

    /// One log record written while the test logger was installed.
    #[derive(Clone, Debug)]
    struct RecordedLog {
        level: log::Level,
        message: String,
        armed: Option<bool>,
    }

    struct RecordingLog {
        records: Arc<std::sync::Mutex<Vec<RecordedLog>>>,
        deadline: Option<Arc<kill::Deadline>>,
    }

    impl log::Log for RecordingLog {
        fn enabled(&self, metadata: &log::Metadata) -> bool {
            metadata.level() <= log::Level::Info
        }

        fn log(&self, record: &log::Record) {
            if !self.enabled(record.metadata()) {
                return;
            }
            self.records.lock().unwrap().push(RecordedLog {
                level: record.level(),
                message: record.args().to_string(),
                armed: self.deadline.as_ref().map(|d| d.is_armed()),
            });
        }

        fn flush(&self) {}
    }

    fn install_recording_log(
        deadline: Option<Arc<kill::Deadline>>,
    ) -> Arc<std::sync::Mutex<Vec<RecordedLog>>> {
        let records = Arc::new(std::sync::Mutex::new(Vec::new()));
        log::set_boxed_logger(Box::new(RecordingLog {
            records: Arc::clone(&records),
            deadline,
        }))
        .expect("no logger was set yet");
        log::set_max_level(log::LevelFilter::Info);
        records
    }

    struct StopUnwind;

    struct UnwindPowerOff;

    impl kill::PowerOff for UnwindPowerOff {
        fn attempt(&self, _: kill::PowerOffMethod) -> Result<(), String> {
            std::panic::resume_unwind(Box::new(StopUnwind));
        }
    }

    static UNWIND_POWER_OFF: UnwindPowerOff = UnwindPowerOff;

    /// A real kill writes no line after the decision to kill until the
    /// deadline is armed, then logs the violation once at error.
    #[test]
    fn test_a_real_kill_logs_the_violation_only_after_arming_the_deadline() {
        const NAME: &str =
            "tests::test_a_real_kill_logs_the_violation_only_after_arming_the_deadline";
        if let Some(dir) = child_dir(NAME) {
            let deadline = Arc::new(kill::Deadline::start(&UNWIND_POWER_OFF).unwrap());
            let records = install_recording_log(Some(Arc::clone(&deadline)));
            let mut cfg = config::Config::default();
            cfg.general.log_file = dir.join("plugkill.log");
            cfg.destruction.do_sync = false;
            assert!(cfg.destruction.files_to_remove.is_empty());
            assert!(cfg.destruction.folders_to_remove.is_empty());
            assert!(cfg.commands.kill_commands.is_empty());
            assert!(!cfg.destruction.melt_self);
            assert!(!cfg.destruction.do_wipe_swap);
            let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
            let description = "USB VIOLATION: test stick removed";

            let usb = Violation::event("usb", description.to_string());
            assert!(handle_violation(&state, &usb, &cfg));
            let before = records.lock().unwrap();
            assert!(
                before.is_empty(),
                "a log line was written before the kill sequence: {before:?}"
            );
            drop(before);

            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                kill::execute_kill_sequence(
                    &cfg,
                    &dir.join("config.toml"),
                    description,
                    &UNWIND_POWER_OFF,
                    &|| (),
                    Some(&deadline),
                    kill::KillStart::unrecorded(),
                );
            }));
            assert!(out.is_err(), "the fake power-off must stop the sequence");

            let records = records.lock().unwrap();
            assert!(
                records.iter().all(|r| r.armed == Some(true)),
                "a log line was written before the deadline was armed: {records:?}"
            );
            let violations: Vec<_> = records
                .iter()
                .filter(|r| r.message.contains(description))
                .collect();
            assert_eq!(violations.len(), 1, "{records:?}");
            assert_eq!(violations[0].level, log::Level::Error, "{records:?}");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut child = spawn_child(NAME, dir.path());
        let status = child.wait();
        assert!(status.success(), "child: {status}");
    }

    /// A watchdog hold that no thread can retry is noted for the kill and
    /// logged once at error after the deadline is armed, or with no deadline.
    #[test]
    fn test_a_lost_watchdog_hold_is_logged_once_after_arming_the_deadline() {
        const NAME: &str =
            "tests::test_a_lost_watchdog_hold_is_logged_once_after_arming_the_deadline";
        const NO_DEADLINE: &str = "PLUGKILL_MAIN_TEST_LOST_HOLD_NO_DEADLINE";
        if let Some(dir) = child_dir(NAME) {
            let no_deadline = std::env::var_os(NO_DEADLINE).is_some();
            let deadline = Arc::new(kill::Deadline::start(&UNWIND_POWER_OFF).unwrap());
            let records = install_recording_log(Some(Arc::clone(&deadline)));
            let mut cfg = config::Config::default();
            cfg.general.log_file = dir.join("plugkill.log");
            cfg.destruction.do_sync = false;
            if no_deadline {
                cfg.destruction.deadline_secs = 0;
            }
            assert!(cfg.destruction.files_to_remove.is_empty());
            assert!(cfg.destruction.folders_to_remove.is_empty());
            assert!(cfg.commands.kill_commands.is_empty());
            assert!(!cfg.destruction.melt_self);
            assert!(!cfg.destruction.do_wipe_swap);
            let note = "the first hold was refused (WouldBlock) and no thread could be started to retry it: fake spawn failure";
            kill::note_watchdog_hold_lost(note.to_string());

            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                kill::execute_kill_sequence(
                    &cfg,
                    &dir.join("config.toml"),
                    "USB VIOLATION: test stick removed",
                    &UNWIND_POWER_OFF,
                    &|| (),
                    Some(&deadline),
                    kill::KillStart::unrecorded(),
                );
            }));
            assert!(out.is_err(), "the fake power-off must stop the sequence");

            let records = records.lock().unwrap();
            if !no_deadline {
                assert!(
                    records.iter().all(|r| r.armed == Some(true)),
                    "a log line was written before the deadline was armed: {records:?}"
                );
            } else {
                assert!(
                    records.iter().all(|r| r.armed == Some(false)),
                    "the deadline was armed with deadline_secs = 0: {records:?}"
                );
            }
            let lost: Vec<_> = records
                .iter()
                .filter(|r| {
                    r.message
                        .contains("the systemd watchdog is not extended for the kill")
                        && r.message.contains(note)
                })
                .collect();
            assert_eq!(lost.len(), 1, "{records:?}");
            assert_eq!(lost[0].level, log::Level::Error, "{records:?}");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let status = spawn_child(NAME, dir.path()).wait();
        assert!(status.success(), "child: {status}");
        let dir = tempfile::tempdir().unwrap();
        let status = spawn_child_with_env(NAME, dir.path(), &[(NO_DEADLINE, "1")]).wait();
        assert!(status.success(), "child with deadline off: {status}");
    }

    /// A hold accepted at the first resend logs only success, with no warning
    /// before that resend.
    #[test]
    fn test_a_hold_accepted_at_the_first_resend_logs_no_warning() {
        const NAME: &str = "tests::test_a_hold_accepted_at_the_first_resend_logs_no_warning";
        if child_dir(NAME).is_some() {
            let records = install_recording_log(None);
            let thread = hold_watchdog_for_kill(
                false,
                |_| Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
                |_| Ok(()),
                || panic!("a hold accepted at the first resend must not pause"),
            )
            .expect("a refused first hold must start the retry thread");
            thread.join().unwrap();

            let records = records.lock().unwrap();
            let messages: Vec<_> = records
                .iter()
                .map(|r| (r.level, r.message.as_str()))
                .collect();
            assert_eq!(
                messages,
                [(
                    log::Level::Info,
                    "the systemd watchdog is extended for the kill"
                )],
                "{records:?}"
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut child = spawn_child(NAME, dir.path());
        let status = child.wait();
        assert!(status.success(), "child: {status}");
    }

    /// A hold refused at the first two resends and accepted at the third logs
    /// the warning once before the first pause, then success.
    #[test]
    fn test_a_hold_refused_at_the_first_resend_logs_the_warning_once() {
        const NAME: &str = "tests::test_a_hold_refused_at_the_first_resend_logs_the_warning_once";
        if child_dir(NAME).is_some() {
            let records = install_recording_log(None);
            let refused = || std::io::Error::from(std::io::ErrorKind::WouldBlock);
            let reason = refused().to_string();
            let mut holds = 0;
            let pause_records = Arc::clone(&records);
            let thread = hold_watchdog_for_kill(
                false,
                |_| Err(refused()),
                move |message| {
                    if message != WATCHDOG_HOLD_FOR_KILL {
                        return Ok(());
                    }
                    holds += 1;
                    if holds <= 2 { Err(refused()) } else { Ok(()) }
                },
                move || {
                    pause_records.lock().unwrap().push(RecordedLog {
                        level: log::Level::Info,
                        message: "pause".to_string(),
                        armed: None,
                    });
                },
            )
            .expect("a refused hold must start the retry thread");
            thread.join().unwrap();

            let records = records.lock().unwrap();
            let messages: Vec<_> = records
                .iter()
                .map(|r| (r.level, r.message.as_str()))
                .collect();
            let warning =
                format!("cannot extend the systemd watchdog for the kill: {reason}, retrying");
            assert_eq!(
                messages,
                [
                    (log::Level::Warn, warning.as_str()),
                    (log::Level::Info, "pause"),
                    (log::Level::Info, "pause"),
                    (
                        log::Level::Info,
                        "the systemd watchdog is extended for the kill"
                    ),
                ],
                "{records:?}"
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut child = spawn_child(NAME, dir.path());
        let status = child.wait();
        assert!(status.success(), "child: {status}");
    }

    #[test]
    fn test_watchdog_hold_accepted_at_once_starts_no_thread() {
        let mut sent_now = Vec::new();
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();

        let thread = hold_watchdog_for_kill(
            false,
            |message| {
                sent_now.push(message.to_vec());
                Ok(())
            },
            move |message| {
                let _ = tx.send(message.to_vec());
                Ok(())
            },
            || {},
        );

        assert!(thread.is_none(), "an accepted hold needs no retry thread");
        assert_eq!(sent_now, [WATCHDOG_HOLD_FOR_KILL]);
        assert_eq!(
            rx.iter().count(),
            0,
            "nothing goes through the waiting send"
        );
    }

    #[test]
    fn test_watchdog_hold_refused_at_once_is_retried_on_a_thread() {
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (sent_tx, sent_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let (pause_tx, pause_rx) = std::sync::mpsc::channel::<()>();
        let refused = || std::io::Error::from(std::io::ErrorKind::WouldBlock);
        let mut sent_now = 0;
        let mut holds = 0;

        let thread = hold_watchdog_for_kill(
            false,
            |_| {
                sent_now += 1;
                Err(refused())
            },
            move |message| {
                if holds == 0 {
                    release_rx.recv().unwrap();
                }
                sent_tx.send(message.to_vec()).unwrap();
                if message != WATCHDOG_HOLD_FOR_KILL {
                    return Ok(());
                }
                holds += 1;
                if holds == 3 { Ok(()) } else { Err(refused()) }
            },
            move || pause_tx.send(()).unwrap(),
        )
        .expect("a refused hold must start the retry thread");

        // Back here while the thread still waits for the release: the
        // caller did not wait for it.
        assert_eq!(sent_now, 1);
        assert_eq!(thread.thread().name(), Some(kill::WATCHDOG_HOLD_THREAD));
        assert!(sent_rx.try_recv().is_err());

        release_tx.send(()).unwrap();
        thread.join().unwrap();

        let ping = b"WATCHDOG=1".as_slice();
        let hold = WATCHDOG_HOLD_FOR_KILL;
        let sent: Vec<Vec<u8>> = sent_rx.iter().collect();
        assert_eq!(sent, [hold, ping, hold, ping, hold]);
        assert_eq!(pause_rx.iter().count(), 2);
    }

    #[test]
    fn test_watchdog_hold_in_a_dry_run_sends_nothing() {
        let thread = hold_watchdog_for_kill(
            true,
            |_| panic!("a dry run sent the hold"),
            |_| panic!("a dry run sent through the waiting send"),
            || panic!("a dry run waited"),
        );
        assert!(thread.is_none(), "a dry run starts no thread");
    }

    /// When the hold thread cannot be started, the spawn error and the
    /// refused hold are noted for the kill sequence to log after arming.
    #[test]
    fn test_a_failed_watchdog_hold_spawn_is_noted_for_the_kill_sequence() {
        const NAME: &str =
            "tests::test_a_failed_watchdog_hold_spawn_is_noted_for_the_kill_sequence";
        if child_dir(NAME).is_some() {
            let reason = "fake hold refusal";
            let error = std::io::Error::other("fake spawn failure");
            let error_text = error.to_string();
            let thread = record_watchdog_hold_spawn(Err(error), reason);
            assert!(thread.is_none(), "a failed spawn starts no thread");

            let note = kill::watchdog_hold_lost().expect("the failed spawn was not noted");
            assert!(note.contains(reason), "{note}");
            assert!(note.contains(&error_text), "{note}");
            assert!(note.contains("no thread"), "{note}");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut child = spawn_child(NAME, dir.path());
        let status = child.wait();
        assert!(status.success(), "child: {status}");
    }

    #[test]
    fn test_core_dumps_are_turned_off() {
        disable_core_dumps().unwrap();
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: getrlimit only writes the struct, which outlives the call.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
    }

    #[test]
    fn test_a_failing_mlockall_does_not_stop_the_daemon() {
        let locked = lock_memory_with(true, || Err(std::io::Error::from_raw_os_error(libc::EPERM)));
        assert!(
            !locked,
            "a refused mlockall is reported and the caller carries on"
        );
    }

    #[test]
    fn test_mlockall_is_not_called_under_a_finite_memlock_limit() {
        let locked = lock_memory_with(false, || panic!("mlockall must not run"));
        assert!(!locked);
    }

    #[test]
    fn test_a_successful_mlockall_reports_locked() {
        assert!(lock_memory_with(true, || Ok(())));
    }

    #[test]
    fn test_an_empty_path_reports_every_swap_tool_missing() {
        assert_eq!(
            missing_swap_tools(Some(std::ffi::OsStr::new(""))),
            vec!["swapoff", "dd"]
        );
    }

    #[test]
    fn test_swap_tools_on_the_path_report_nothing_missing() {
        use std::os::unix::fs::PermissionsExt;
        let empty = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        for tool in SWAP_TOOLS {
            let p = bin.path().join(tool);
            std::fs::write(&p, "").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = std::env::join_paths([empty.path(), bin.path()]).unwrap();
        assert!(missing_swap_tools(Some(&path)).is_empty());
    }

    #[test]
    fn test_a_non_executable_swap_tool_counts_as_missing() {
        use std::os::unix::fs::PermissionsExt;
        let bin = tempfile::tempdir().unwrap();
        for tool in SWAP_TOOLS {
            let p = bin.path().join(tool);
            std::fs::write(&p, "").unwrap();
            let mode = if tool == "dd" { 0o644 } else { 0o755 };
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        assert_eq!(missing_swap_tools(Some(bin.path().as_os_str())), vec!["dd"]);
    }

    // --- a kill that had started ----------------------------------------------

    use daemon_state::KillRecord;
    use plugkill_core::persist::{BootId, StartRecord, load_start_record, save_start_record};
    use std::cell::{Cell, RefCell};
    use std::sync::OnceLock;

    /// A state directory as the daemon wants it. The directory owner stands
    /// in for root.
    fn kill_dir() -> (tempfile::TempDir, u32) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = std::fs::metadata(dir.path()).unwrap().uid();
        (dir, uid)
    }

    fn kill_boot() -> Result<Option<BootId>, String> {
        Ok(Some(BootId::from_bytes([5; 16])))
    }

    fn begin(dir: &std::path::Path, uid: u32) -> daemon_state::Persist {
        daemon_state::Persist::begin(dir, uid, kill_boot())
    }

    /// The start record a kill that died left behind, with the count a
    /// completed poll set back to zero.
    fn leave_kill(dir: &std::path::Path, at: BootInstant, reason: &str) {
        let record = StartRecord {
            boot_id: kill_boot().unwrap(),
            starts: 0,
            kill: Some(KillRecord::new(at, reason)),
        };
        save_start_record(dir, &record).unwrap();
    }

    fn on_disk(dir: &std::path::Path, uid: u32) -> StartRecord {
        load_start_record(dir, uid, kill_boot().unwrap().as_ref())
            .unwrap()
            .expect("a start record")
    }

    /// The writer's temporary name taken by a directory makes every write of
    /// the start record fail.
    fn break_start_record_writes(dir: &std::path::Path) {
        let name = format!(".{}.tmp", plugkill_core::persist::START_FILE_NAME);
        std::fs::create_dir(dir.join(name)).unwrap();
    }

    /// The boot clock `before` ago. The machine has been up for longer than
    /// any test asks for.
    fn ago(before: Duration) -> BootInstant {
        let now = BootInstant::now().to_duration();
        BootInstant::from_duration(now.checked_sub(before).expect("up for longer than that"))
    }

    fn secs_after(at: BootInstant, secs: u64) -> BootInstant {
        at.checked_add(Duration::from_secs(secs)).unwrap()
    }

    /// A real kill that destroys one file in `dir` and logs there.
    fn kill_config(dir: &std::path::Path) -> config::Config {
        let mut cfg = config::Config::default();
        cfg.general.log_file = dir.join("plugkill.log");
        cfg.destruction.do_sync = false;
        cfg.destruction.files_to_remove = vec![dir.join("secret.txt")];
        std::fs::write(dir.join("secret.txt"), "secret").unwrap();
        cfg
    }

    fn secret_there(dir: &std::path::Path) -> bool {
        dir.join("secret.txt").exists()
    }

    fn no_config() -> Result<config::Config, Error> {
        Err(Error::Config("no such file".to_string()))
    }

    /// Runs `run` and says whether it ended in the fake power-off.
    fn powers_off(run: impl FnOnce()) -> bool {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
            Ok(()) => false,
            Err(payload) if payload.is::<StopUnwind>() => true,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    /// A start with what `persist` holds and `cfg` as the config on disk,
    /// where the power-off unwinds. `prepare` must not run.
    fn start_powers_off_at_once(
        persist: &daemon_state::Persist,
        load: impl FnOnce() -> Result<config::Config, Error>,
        now: BootInstant,
    ) -> bool {
        let prepared = Cell::new(false);
        let off = powers_off(|| {
            finish_started_kill(
                persist,
                load,
                std::path::Path::new("/nonexistent/config.toml"),
                now,
                &UNWIND_POWER_OFF,
                || {
                    prepared.set(true);
                    None
                },
                &|| panic!("a step of the kill ran"),
            )
        });
        assert!(!prepared.get(), "the kill went on");
        off
    }

    fn state_in(dir: &std::path::Path, uid: u32, mode: DaemonMode) -> Arc<Mutex<DaemonState>> {
        Arc::new(Mutex::new(DaemonState::new(
            mode,
            PathBuf::new(),
            begin(dir, uid),
        )))
    }

    /// What one poll does with a kill a relay peer queued, as the loop does.
    fn poll_queued_kill(state: &Arc<Mutex<DaemonState>>, cfg: &config::Config) -> Option<PollKill> {
        let (remote, armed) = {
            let mut st = state.lock().unwrap();
            (st.kill_pending.take(), st.armed)
        };
        match poll_action(remote, armed) {
            PollAction::Kill(description) => {
                poll_kill(state, Violation::event("relay", description), cfg)
            }
            other => panic!("no kill at the poll: {other:?}"),
        }
    }

    #[test]
    fn test_a_start_without_a_kill_goes_on_as_usual() {
        let (dir, uid) = kill_dir();
        let persist = begin(dir.path(), uid);
        assert!(matches!(
            started_kill(&persist, no_config, BootInstant::now()),
            StartedKill::None
        ));
        finish_started_kill(
            &persist,
            no_config,
            std::path::Path::new("/nonexistent/config.toml"),
            BootInstant::now(),
            &UNWIND_POWER_OFF,
            || panic!("prepared a kill"),
            &|| panic!("a step of the kill ran"),
        );
    }

    #[test]
    fn test_a_start_with_a_kill_goes_on_also_in_a_dry_run_config() {
        let (dir, uid) = kill_dir();
        leave_kill(dir.path(), BootInstant::now(), "usb");
        let mut cfg = kill_config(dir.path());
        cfg.general.dry_run = true;
        match started_kill(&begin(dir.path(), uid), || Ok(cfg), BootInstant::now()) {
            StartedKill::GoOn(cfg, record) => {
                assert!(cfg.general.dry_run);
                assert_eq!(record.reason(), "usb");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn test_a_kill_whose_config_does_not_load_powers_off_with_no_step_run() {
        let (dir, uid) = kill_dir();
        leave_kill(dir.path(), BootInstant::now(), "usb");
        let persist = begin(dir.path(), uid);
        assert!(matches!(
            started_kill(&persist, no_config, BootInstant::now()),
            StartedKill::PowerOff(why) if why.contains("config does not load")
        ));
        assert!(start_powers_off_at_once(
            &persist,
            no_config,
            BootInstant::now()
        ));
    }

    #[test]
    fn test_a_kill_past_its_deadline_powers_off_with_no_step_run() {
        let (dir, uid) = kill_dir();
        let started = BootInstant::now();
        leave_kill(dir.path(), started, "usb");
        let persist = begin(dir.path(), uid);
        let cfg = kill_config(dir.path());
        assert_eq!(cfg.destruction.deadline_secs, 30);

        let still_on = secs_after(started, 29);
        assert!(matches!(
            started_kill(&persist, || Ok(cfg.clone()), still_on),
            StartedKill::GoOn(..)
        ));
        let passed = secs_after(started, 30);
        assert!(matches!(
            started_kill(&persist, || Ok(cfg.clone()), passed),
            StartedKill::PowerOff(why) if why.contains("deadline of 30s has passed")
        ));
        assert!(start_powers_off_at_once(&persist, || Ok(cfg), passed));
        assert!(secret_there(dir.path()));
    }

    #[test]
    fn test_a_kill_recorded_in_the_future_powers_off_with_no_step_run() {
        let (dir, uid) = kill_dir();
        let now = BootInstant::now();
        leave_kill(dir.path(), secs_after(now, 60), "usb");
        let persist = begin(dir.path(), uid);
        let cfg = kill_config(dir.path());
        assert!(matches!(
            started_kill(&persist, || Ok(cfg.clone()), now),
            StartedKill::PowerOff(why) if why.contains("future")
        ));
        assert!(start_powers_off_at_once(&persist, || Ok(cfg), now));
        assert!(secret_there(dir.path()));
    }

    #[test]
    fn test_with_the_deadline_off_a_kill_from_long_ago_goes_on() {
        let (dir, uid) = kill_dir();
        leave_kill(
            dir.path(),
            BootInstant::from_duration(Duration::ZERO),
            "usb",
        );
        let mut cfg = kill_config(dir.path());
        cfg.destruction.deadline_secs = 0;
        let start_now = secs_after(BootInstant::now(), 3600);
        assert!(matches!(
            started_kill(&begin(dir.path(), uid), || Ok(cfg), start_now),
            StartedKill::GoOn(..)
        ));
    }

    /// Half the deadline has passed at the start: the deadline thread holds
    /// the other half before the first step, and the kill runs whatever the
    /// config says, dry run included.
    #[test]
    fn test_a_start_arms_the_rest_of_the_deadline_before_the_first_step() {
        const NAME: &str =
            "tests::test_a_start_arms_the_rest_of_the_deadline_before_the_first_step";
        if let Some(dir) = child_dir(NAME) {
            let uid = std::fs::metadata(&dir).map(|m| {
                use std::os::unix::fs::MetadataExt;
                m.uid()
            });
            let uid = uid.unwrap();
            let started = ago(Duration::from_secs(10));
            leave_kill(&dir, started, "usb");
            let mut cfg = kill_config(&dir);
            cfg.general.dry_run = true;
            cfg.destruction.deadline_secs = 20;
            let persist = begin(&dir, uid);
            let due: OnceLock<Arc<OnceLock<BootInstant>>> = OnceLock::new();
            let at_first_step = Cell::new(None);

            assert!(powers_off(|| finish_started_kill(
                &persist,
                || Ok(cfg),
                &dir.join("config.toml"),
                BootInstant::now(),
                &UNWIND_POWER_OFF,
                || {
                    let deadline = kill::Deadline::start(&UNWIND_POWER_OFF).unwrap();
                    due.set(deadline.due()).unwrap();
                    Some(deadline)
                },
                &|| {
                    let armed = due.get().and_then(|d| d.get().copied());
                    at_first_step.set(Some((armed, secret_there(&dir))));
                },
            )));

            assert_eq!(
                at_first_step.get(),
                Some((Some(secs_after(started, 20)), true)),
                "armed at the recorded start plus the deadline, before the first step"
            );
            assert!(!secret_there(&dir), "the kill did not run");
            return;
        }
        let (dir, _uid) = kill_dir();
        let status = spawn_child(NAME, dir.path()).wait();
        assert!(status.success(), "child: {status}");
    }

    #[test]
    fn test_with_the_deadline_off_a_start_runs_the_whole_kill_again() {
        const NAME: &str = "tests::test_with_the_deadline_off_a_start_runs_the_whole_kill_again";
        if let Some(dir) = child_dir(NAME) {
            use std::os::unix::fs::MetadataExt;
            let uid = std::fs::metadata(&dir).unwrap().uid();
            leave_kill(&dir, BootInstant::from_duration(Duration::ZERO), "usb");
            let mut cfg = kill_config(&dir);
            cfg.destruction.deadline_secs = 0;
            let persist = begin(&dir, uid);

            assert!(powers_off(|| finish_started_kill(
                &persist,
                || Ok(cfg),
                &dir.join("config.toml"),
                BootInstant::now(),
                &UNWIND_POWER_OFF,
                || None,
                &|| (),
            )));
            assert!(!secret_there(&dir), "the kill did not run");
            return;
        }
        let (dir, _uid) = kill_dir();
        let status = spawn_child(NAME, dir.path()).wait();
        assert!(status.success(), "child: {status}");
    }

    #[test]
    fn test_the_fourth_start_after_a_kill_died_powers_off() {
        let (dir, uid) = kill_dir();
        leave_kill(dir.path(), BootInstant::now(), "usb");
        let cfg = kill_config(dir.path());
        for start in 1..=daemon_state::MAX_STARTS_WITHOUT_POLL {
            let persist = begin(dir.path(), uid);
            assert_eq!(persist.starts(), start);
            assert!(
                matches!(
                    started_kill(&persist, || Ok(cfg.clone()), BootInstant::now()),
                    StartedKill::GoOn(..)
                ),
                "start {start}"
            );
        }
        let fourth = begin(dir.path(), uid);
        assert!(matches!(
            started_kill(&fourth, || Ok(cfg.clone()), BootInstant::now()),
            StartedKill::PowerOff(why) if why.contains("start 4 in a row")
        ));
        assert!(start_powers_off_at_once(
            &fourth,
            || Ok(cfg),
            BootInstant::now()
        ));
        assert!(secret_there(dir.path()));
    }

    #[test]
    fn test_a_state_file_that_does_not_load_does_not_stop_the_count_of_a_kill() {
        let (dir, uid) = kill_dir();
        leave_kill(dir.path(), BootInstant::now(), "usb");
        std::fs::write(
            dir.path().join(plugkill_core::persist::STATE_FILE_NAME),
            b"not a state file",
        )
        .unwrap();
        let cfg = kill_config(dir.path());
        for start in 1..=daemon_state::MAX_STARTS_WITHOUT_POLL {
            let persist = begin(dir.path(), uid);
            assert_eq!(on_disk(dir.path(), uid).starts, start);
            assert!(matches!(
                started_kill(&persist, || Ok(cfg.clone()), BootInstant::now()),
                StartedKill::GoOn(..)
            ));
        }
        let fourth = begin(dir.path(), uid);
        assert_eq!(on_disk(dir.path(), uid).starts, 4);
        assert!(start_powers_off_at_once(
            &fourth,
            || Ok(cfg),
            BootInstant::now()
        ));
    }

    #[test]
    fn test_a_kill_whose_count_cannot_be_written_powers_off() {
        let (dir, uid) = kill_dir();
        leave_kill(dir.path(), BootInstant::now(), "usb");
        break_start_record_writes(dir.path());
        let persist = begin(dir.path(), uid);
        assert!(persist.kill().is_some());
        let cfg = kill_config(dir.path());
        assert!(matches!(
            started_kill(&persist, || Ok(cfg.clone()), BootInstant::now()),
            StartedKill::PowerOff(why) if why.contains("count of starts")
        ));
        assert!(start_powers_off_at_once(
            &persist,
            || Ok(cfg),
            BootInstant::now()
        ));
    }

    /// A real kill writes its record, with its reason and start, from a
    /// thread of its own. A dry run and a violation in learn mode write none.
    #[test]
    fn test_a_real_kill_leaves_its_record_and_a_dry_run_or_learn_mode_none() {
        const NAME: &str =
            "tests::test_a_real_kill_leaves_its_record_and_a_dry_run_or_learn_mode_none";
        if let Some(dir) = child_dir(NAME) {
            use std::os::unix::fs::MetadataExt;
            let uid = std::fs::metadata(&dir).unwrap().uid();
            let cfg = kill_config(&dir);
            let state = state_in(&dir, uid, DaemonMode::Enforce);
            let writer = RefCell::new(None);
            let before = BootInstant::now();
            assert!(powers_off(|| kill::execute_kill_sequence(
                &cfg,
                &dir.join("config.toml"),
                "USB VIOLATION: stick",
                &UNWIND_POWER_OFF,
                &|| (),
                None,
                kill::KillStart {
                    recorded: None,
                    record: &|at, reason| {
                        *writer.borrow_mut() = record_kill_in_background(&state, at, reason);
                    },
                },
            )));
            writer
                .into_inner()
                .expect("a writer thread")
                .join()
                .unwrap();
            let kill = on_disk(&dir, uid).kill.expect("the kill is recorded");
            assert_eq!(kill.reason(), "USB VIOLATION: stick");
            assert!(before <= kill.started_at() && kill.started_at() <= BootInstant::now());
            assert_eq!(
                state.lock().unwrap().recorded_kill(),
                Some(kill.started_at())
            );
            return;
        }
        let (dir, uid) = kill_dir();
        let status = spawn_child(NAME, dir.path()).wait();
        assert!(status.success(), "child: {status}");

        let (dir, uid2) = (kill_dir().0, uid);
        let mut cfg = kill_config(dir.path());
        cfg.general.dry_run = true;
        let state = state_in(dir.path(), uid2, DaemonMode::Enforce);
        kill::execute_kill_sequence(
            &cfg,
            &dir.path().join("config.toml"),
            "USB VIOLATION: stick",
            &UNWIND_POWER_OFF,
            &|| (),
            None,
            kill::KillStart {
                recorded: None,
                record: &|_: BootInstant, _: &str| panic!("a dry run recorded a kill"),
            },
        );
        assert!(on_disk(dir.path(), uid2).kill.is_none());

        let learn = state_in(dir.path(), uid2, DaemonMode::Learn);
        cfg.general.dry_run = false;
        let violation = Violation::event("lid", "LID VIOLATION: closed".to_string());
        assert_eq!(poll_kill(&learn, violation, &cfg), None);
        assert!(on_disk(dir.path(), uid2).kill.is_none());
        drop(state);
    }

    #[test]
    fn test_a_failed_write_of_the_record_is_logged_and_the_kill_powers_off() {
        const NAME: &str =
            "tests::test_a_failed_write_of_the_record_is_logged_and_the_kill_powers_off";
        if let Some(dir) = child_dir(NAME) {
            use std::os::unix::fs::MetadataExt;
            let records = install_recording_log(None);
            let uid = std::fs::metadata(&dir).unwrap().uid();
            let cfg = kill_config(&dir);
            let state = state_in(&dir, uid, DaemonMode::Enforce);
            break_start_record_writes(&dir);
            let writer = RefCell::new(None);
            assert!(powers_off(|| kill::execute_kill_sequence(
                &cfg,
                &dir.join("config.toml"),
                "USB VIOLATION: stick",
                &UNWIND_POWER_OFF,
                &|| (),
                None,
                kill::KillStart {
                    recorded: None,
                    record: &|at, reason| {
                        *writer.borrow_mut() = record_kill_in_background(&state, at, reason);
                    },
                },
            )));
            writer
                .into_inner()
                .expect("a writer thread")
                .join()
                .unwrap();
            assert!(!secret_there(&dir), "the kill did not run");
            let records = records.lock().unwrap();
            assert!(
                records.iter().any(|r| r.level == log::Level::Error
                    && r.message.contains("cannot record the kill")),
                "{records:?}"
            );
            return;
        }
        let (dir, _uid) = kill_dir();
        let status = spawn_child(NAME, dir.path()).wait();
        assert!(status.success(), "child: {status}");
    }

    /// SIGTERM during a kill: the kill runs to its power-off and the record
    /// stays.
    #[test]
    fn test_sigterm_during_a_kill_does_not_end_it_and_the_record_stays() {
        const NAME: &str = "tests::test_sigterm_during_a_kill_does_not_end_it_and_the_record_stays";
        if let Some(dir) = child_dir(NAME) {
            use std::os::unix::fs::MetadataExt;
            let _stopping = register_stop_signals().unwrap();
            let _signals = kill::SignalsBlocked::new();
            let uid = std::fs::metadata(&dir).unwrap().uid();
            let cfg = kill_config(&dir);
            let state = state_in(&dir, uid, DaemonMode::Enforce);
            let writer = RefCell::new(None);
            let sent = dir.join("sigterm-sent");
            assert!(powers_off(|| kill::execute_kill_sequence(
                &cfg,
                &dir.join("config.toml"),
                "USB VIOLATION: stick",
                &UNWIND_POWER_OFF,
                &|| {
                    std::fs::write(dir.join("in-kill"), b"").unwrap();
                    wait_for("the SIGTERM", || sent.exists());
                    thread::sleep(Duration::from_millis(200));
                },
                None,
                kill::KillStart {
                    recorded: None,
                    record: &|at, reason| {
                        *writer.borrow_mut() = record_kill_in_background(&state, at, reason);
                    },
                },
            )));
            writer
                .into_inner()
                .expect("a writer thread")
                .join()
                .unwrap();
            assert!(!secret_there(&dir), "the kill did not run");
            return;
        }
        let (dir, uid) = kill_dir();
        let mut child = spawn_child(NAME, dir.path());
        wait_for("the kill", || dir.path().join("in-kill").exists());
        child.send(nix::sys::signal::Signal::SIGTERM);
        std::fs::write(dir.path().join("sigterm-sent"), b"").unwrap();
        let status = child.wait();
        assert!(status.success(), "child: {status}");
        let kill = on_disk(dir.path(), uid).kill.expect("the record stays");
        assert_eq!(kill.reason(), "USB VIOLATION: stick");
    }

    #[test]
    fn test_a_deliberate_stop_keeps_a_start_record_that_holds_a_kill() {
        let (dir, uid) = kill_dir();
        let state = state_in(dir.path(), uid, DaemonMode::Enforce);
        let cfg = Arc::new(RwLock::new(config::Config::default()));
        assert!(socket::handle_kill(&state, &cfg, "peer lost power", Some(0)).ok);

        stop_patrol(&dir.path().join("plugkill.sock"), &state);

        let kill = on_disk(dir.path(), uid).kill.expect("the record stays");
        assert_eq!(kill.reason(), "peer lost power");
    }

    /// No poll follows a deliberate stop, so a kill that comes in after it
    /// is refused, queues nothing and writes no record. The relay powers the
    /// machine off on the refusal.
    #[test]
    fn test_a_kill_that_comes_in_after_a_deliberate_stop_is_refused() {
        let (dir, uid) = kill_dir();
        let state = state_in(dir.path(), uid, DaemonMode::Enforce);
        let cfg = Arc::new(RwLock::new(config::Config::default()));

        stop_patrol(&dir.path().join("plugkill.sock"), &state);
        let resp = socket::handle_kill(&state, &cfg, "peer lost power", Some(0));

        assert!(!resp.ok, "a stopping daemon accepted a kill");
        assert!(resp.error.unwrap().contains("stopping"));
        assert_eq!(state.lock().unwrap().kill_pending, None);
        let start_record = dir.path().join(plugkill_core::persist::START_FILE_NAME);
        assert!(
            !start_record.exists(),
            "a record was written after the stop"
        );
    }

    /// A kill a peer sent and the daemon accepted, and a daemon that dies
    /// before its next poll: the next start goes on with it, with the
    /// deadline counted from the acceptance.
    #[test]
    fn test_an_accepted_kill_goes_on_at_the_next_start_from_its_acceptance() {
        const NAME: &str =
            "tests::test_an_accepted_kill_goes_on_at_the_next_start_from_its_acceptance";
        if let Some(dir) = child_dir(NAME) {
            use std::os::unix::fs::MetadataExt;
            let uid = std::fs::metadata(&dir).unwrap().uid();
            let mut cfg = kill_config(&dir);
            cfg.destruction.deadline_secs = 60;
            let state = state_in(&dir, uid, DaemonMode::Enforce);
            let before = BootInstant::now();
            let config = Arc::new(RwLock::new(cfg.clone()));
            assert!(socket::handle_kill(&state, &config, "peer lost power", Some(0)).ok);
            let accepted = BootInstant::now();
            drop(state);

            let persist = begin(&dir, uid);
            let started = persist.kill().expect("a recorded kill").started_at();
            assert!(before <= started && started <= accepted);
            let due: OnceLock<Arc<OnceLock<BootInstant>>> = OnceLock::new();
            let armed = Cell::new(None);
            assert!(powers_off(|| finish_started_kill(
                &persist,
                || Ok(cfg),
                &dir.join("config.toml"),
                BootInstant::now(),
                &UNWIND_POWER_OFF,
                || {
                    let deadline = kill::Deadline::start(&UNWIND_POWER_OFF).unwrap();
                    due.set(deadline.due()).unwrap();
                    Some(deadline)
                },
                &|| armed.set(due.get().and_then(|d| d.get().copied())),
            )));
            assert_eq!(armed.get(), Some(secs_after(started, 60)));
            assert!(!secret_there(&dir), "the kill did not run");
            return;
        }
        let (dir, _uid) = kill_dir();
        let status = spawn_child(NAME, dir.path()).wait();
        assert!(status.success(), "child: {status}");
    }

    /// A kill that goes on from a record 10 s old with a deadline of 20 s
    /// shreds for half of the 10 s left. A slow run makes the stop shorter,
    /// and half of the whole deadline would be 10 s.
    #[test]
    fn test_a_kill_that_goes_on_from_its_record_shreds_for_half_the_time_left() {
        const NAME: &str =
            "tests::test_a_kill_that_goes_on_from_its_record_shreds_for_half_the_time_left";
        if let Some(dir) = child_dir(NAME) {
            let records = install_recording_log(None);
            let mut cfg = kill_config(&dir);
            cfg.destruction.deadline_secs = 20;
            assert!(powers_off(|| kill::execute_kill_sequence(
                &cfg,
                &dir.join("config.toml"),
                "USB VIOLATION: stick",
                &UNWIND_POWER_OFF,
                &|| (),
                None,
                kill::KillStart {
                    recorded: Some(ago(Duration::from_secs(10))),
                    record: &kill::no_record,
                },
            )));
            let records = records.lock().unwrap();
            let stop = records
                .iter()
                .find_map(|r| r.message.strip_prefix("the shredding stops in "))
                .unwrap_or_else(|| panic!("no stop time logged: {records:?}"));
            let secs: f64 = stop
                .strip_suffix('s')
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| panic!("a stop under 1 s or unreadable: {stop}"));
            assert!(secs > 2.0 && secs <= 5.0, "the shredding stops in {stop}");
            return;
        }
        let (dir, _uid) = kill_dir();
        let status = spawn_child(NAME, dir.path()).wait();
        assert!(status.success(), "child: {status}");
    }

    #[test]
    fn test_an_accepted_kill_and_four_starts_that_die_the_fourth_powers_off() {
        let (dir, uid) = kill_dir();
        let cfg = kill_config(dir.path());
        let config = Arc::new(RwLock::new(cfg.clone()));
        let baselines = Arc::new(RwLock::new(no_baselines()));
        let state = state_in(dir.path(), uid, DaemonMode::Enforce);
        daemon_state::finish_poll(&config, &baselines, &state, BootInstant::now);
        assert!(socket::handle_kill(&state, &config, "peer lost power", Some(0)).ok);
        drop(state);

        for start in 1..=daemon_state::MAX_STARTS_WITHOUT_POLL {
            let persist = begin(dir.path(), uid);
            assert!(
                matches!(
                    started_kill(&persist, || Ok(cfg.clone()), BootInstant::now()),
                    StartedKill::GoOn(..)
                ),
                "start {start}"
            );
        }
        let fourth = begin(dir.path(), uid);
        assert!(start_powers_off_at_once(
            &fourth,
            || Ok(cfg),
            BootInstant::now()
        ));
    }

    /// A `learn` between the answer and the poll does not call off a
    /// kill the relay was told is on its way.
    #[test]
    fn test_an_accepted_kill_runs_when_learn_comes_before_the_poll() {
        let (dir, uid) = kill_dir();
        let cfg = kill_config(dir.path());
        let state = state_in(dir.path(), uid, DaemonMode::Enforce);
        let config = Arc::new(RwLock::new(cfg.clone()));
        assert!(socket::handle_kill(&state, &config, "peer lost power", Some(0)).ok);
        state.lock().unwrap().mode = DaemonMode::Learn;

        let kill = poll_queued_kill(&state, &cfg).expect("the kill runs");
        assert!(!kill.dry_run);
        assert_eq!(kill.recorded, state.lock().unwrap().recorded_kill());
        assert!(kill.recorded.is_some());
        assert!(kill.description.contains("peer lost power"));
    }

    /// A reload that switches dry run on between the answer and the poll
    /// leaves the kill real, so no record stays behind while the daemon
    /// patrols.
    #[test]
    fn test_an_accepted_kill_is_real_when_a_reload_switches_dry_run_on() {
        const NAME: &str = "tests::test_an_accepted_kill_is_real_when_a_reload_switches_dry_run_on";
        if let Some(dir) = child_dir(NAME) {
            use std::os::unix::fs::MetadataExt;
            let uid = std::fs::metadata(&dir).unwrap().uid();
            let state = state_in(&dir, uid, DaemonMode::Enforce);
            let config = Arc::new(RwLock::new(kill_config(&dir)));
            assert!(socket::handle_kill(&state, &config, "peer lost power", Some(0)).ok);
            config.write().unwrap().general.dry_run = true;
            let cfg = config.read().unwrap().clone();

            let kill = poll_queued_kill(&state, &cfg).expect("the kill runs");
            assert!(!kill.dry_run, "a recorded kill ran as a dry run");
            let recorded = kill.recorded.expect("the start of the record");
            assert!(powers_off(|| kill::execute_kill_sequence(
                &cfg,
                &dir.join("config.toml"),
                &kill.description,
                &UNWIND_POWER_OFF,
                &|| (),
                None,
                kill::KillStart {
                    recorded: Some(recorded),
                    record: &|at, reason| {
                        record_kill_in_background(&state, at, reason);
                    },
                },
            )));
            assert!(!secret_there(&dir), "the kill was simulated");
            return;
        }
        let (dir, _uid) = kill_dir();
        let status = spawn_child(NAME, dir.path()).wait();
        assert!(status.success(), "child: {status}");
    }

    #[test]
    fn test_a_kill_accepted_in_a_dry_run_records_nothing_and_is_simulated() {
        let (dir, uid) = kill_dir();
        let mut cfg = kill_config(dir.path());
        cfg.general.dry_run = true;
        let state = state_in(dir.path(), uid, DaemonMode::Enforce);
        let config = Arc::new(RwLock::new(cfg.clone()));
        assert!(socket::handle_kill(&state, &config, "peer lost power", Some(0)).ok);
        assert!(on_disk(dir.path(), uid).kill.is_none());
        assert_eq!(state.lock().unwrap().recorded_kill(), None);

        let kill = poll_queued_kill(&state, &cfg).expect("the kill is simulated");
        assert_eq!(kill.recorded, None);
        assert!(kill.dry_run);
        kill::execute_kill_sequence(
            &cfg,
            &dir.path().join("config.toml"),
            &kill.description,
            &UNWIND_POWER_OFF,
            &|| (),
            None,
            kill::KillStart {
                recorded: kill.recorded,
                record: &|_: BootInstant, _: &str| panic!("a dry run recorded a kill"),
            },
        );
        assert!(secret_there(dir.path()));
        assert!(on_disk(dir.path(), uid).kill.is_none());
    }

    #[test]
    fn test_two_kills_before_the_poll_leave_one_record_with_the_first_start_and_reason() {
        let (dir, uid) = kill_dir();
        let state = state_in(dir.path(), uid, DaemonMode::Enforce);
        let config = Arc::new(RwLock::new(config::Config::default()));
        let before = BootInstant::now();
        assert!(socket::handle_kill(&state, &config, "first peer", Some(0)).ok);
        let between = BootInstant::now();
        thread::sleep(Duration::from_millis(5));
        assert!(socket::handle_kill(&state, &config, "second peer", Some(0)).ok);

        let kill = on_disk(dir.path(), uid).kill.expect("a record");
        assert_eq!(kill.reason(), "first peer");
        assert!(before <= kill.started_at() && kill.started_at() <= between);
        assert_eq!(
            state.lock().unwrap().kill_pending.as_deref(),
            Some("first peer")
        );
    }

    /// A poll whose reset of the count is held between its read and its
    /// write while `handle_kill` comes in. The kill waits for the state lock,
    /// and the record survives the reset.
    #[test]
    fn test_a_reset_of_the_count_does_not_write_over_an_accepted_kill() {
        let (dir, uid) = kill_dir();
        let state = state_in(dir.path(), uid, DaemonMode::Enforce);
        let config = Arc::new(RwLock::new(config::Config::default()));
        let baselines = Arc::new(RwLock::new(no_baselines()));
        let (in_reset, reset_reached) = std::sync::mpsc::channel();
        let (go_on, held) = std::sync::mpsc::channel::<()>();
        let held = std::sync::Mutex::new(held);
        state.lock().unwrap().persist.reset_hook = Some(Box::new(move || {
            in_reset.send(()).unwrap();
            held.lock().unwrap().recv().unwrap();
        }));

        let poll = {
            let (config, baselines, state) = (config.clone(), baselines.clone(), state.clone());
            thread::spawn(move || {
                daemon_state::finish_poll(&config, &baselines, &state, BootInstant::now)
            })
        };
        reset_reached.recv().unwrap();
        let kill = {
            let (config, state) = (config.clone(), state.clone());
            thread::spawn(move || socket::handle_kill(&state, &config, "peer", Some(0)).ok)
        };
        thread::sleep(Duration::from_millis(50));
        assert!(!kill.is_finished(), "the kill did not wait for the reset");
        go_on.send(()).unwrap();
        poll.join().unwrap();
        assert!(kill.join().unwrap());

        let record = on_disk(dir.path(), uid);
        assert_eq!(record.starts, 0);
        assert_eq!(record.kill.expect("the record survives").reason(), "peer");
    }

    #[test]
    fn test_a_kill_whose_record_cannot_be_written_is_answered_ok_and_runs() {
        let (dir, uid) = kill_dir();
        let cfg = kill_config(dir.path());
        let state = state_in(dir.path(), uid, DaemonMode::Enforce);
        break_start_record_writes(dir.path());
        let config = Arc::new(RwLock::new(cfg.clone()));

        let answer = socket::handle_kill(&state, &config, "peer lost power", Some(0));

        assert!(answer.ok, "{answer:?}");
        assert!(on_disk(dir.path(), uid).kill.is_none());
        let kill = poll_queued_kill(&state, &cfg).expect("the kill runs");
        assert!(!kill.dry_run);
        assert!(kill.recorded.is_some(), "the copy in memory holds the kill");
    }

    // --- restart after a crash ------------------------------------------------

    /// Save `state` with `bl` under `cfg` in a fresh state directory, and
    /// start again from the file as `main` does: the restored baselines and a
    /// state with the saved one taken over. The directory owner stands in for
    /// root.
    fn crash_and_restart(cfg: &config::Config, bl: Baselines, state: DaemonState) -> Fixture {
        let (saved, persist) = save_and_load(cfg, bl, state);
        let restored = daemon_state::restore_baselines(&saved, cfg, DISPLAY_RESTORED);
        let mut after = DaemonState::new(saved.mode, PathBuf::new(), persist);
        let no_sleep = SleepClocks {
            slept: saved.slept_at_write,
            ..SleepClocks::now()
        };
        after.restore(&saved, &daemon_state::FromSaved::of(&restored), no_sleep);
        (
            Arc::new(RwLock::new(cfg.clone())),
            Arc::new(RwLock::new(restored)),
            Arc::new(Mutex::new(after)),
        )
    }

    /// Save `state` with `bl` under `cfg` in a fresh state directory and load
    /// it again, as a start after a crash does.
    fn save_and_load(
        cfg: &config::Config,
        bl: Baselines,
        state: DaemonState,
    ) -> (plugkill_core::persist::SavedState, daemon_state::Persist) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = std::fs::metadata(dir.path()).unwrap().uid();
        let boot = || Ok(Some(plugkill_core::persist::BootId::from_bytes([3; 16])));

        let mut before = state;
        before.persist = daemon_state::Persist::begin(dir.path(), uid, boot());
        daemon_state::save(
            &RwLock::new(cfg.clone()),
            &RwLock::new(bl),
            &Mutex::new(before),
            BootInstant::now,
        )
        .unwrap();

        let mut persist = daemon_state::Persist::begin(dir.path(), uid, boot());
        let saved = persist.load(BootInstant::now()).expect("the state loads");
        (saved, persist)
    }

    fn sd_config() -> config::Config {
        let mut cfg = config::Config::default();
        cfg.general.watch_usb = false;
        cfg.general.watch_thunderbolt = false;
        cfg.general.watch_sdcard = true;
        cfg
    }

    /// The same decisions after a restart: a card that was allowed is still
    /// accepted, and a card plugged in while the daemon was down is a
    /// violation on the first poll.
    #[test]
    fn test_a_restart_after_a_crash_makes_the_same_decisions() {
        let cfg = sd_config();
        let mut bl = empty_baselines();
        bl.sdcard = Some(SdCardSnapshot::from_set([sd_id("0x0000aaaa")].into()));
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        let allowance = Allowance::new(
            DeviceRef::SdCard(sd_id("0x0000bbbb")),
            Grant::Paired,
            BootInstant::now(),
            None,
        )
        .unwrap();
        st.allowances.add(allowance).unwrap();

        let (config, baselines, state) = crash_and_restart(&cfg, bl, st);
        let now = BootInstant::now();
        let check = |cards: &[&str]| {
            let current = SdCardSnapshot::from_set(cards.iter().map(|s| sd_id(s)).collect());
            check_sdcard_with(
                || Ok(current),
                &config.read().unwrap(),
                &baselines.read().unwrap(),
                &allowed_ids(&state, now),
            )
        };

        assert!(check(&["0x0000aaaa", "0x0000bbbb"]).is_empty(), "allowed");
        let added = check(&["0x0000aaaa", "0x0000bbbb", "0x0000cccc"])
            .into_iter()
            .next()
            .expect("a card plugged in meanwhile is a violation");
        assert_eq!(added.id, Some(DeviceRef::SdCard(sd_id("0x0000cccc"))));
        let removed = check(&["0x0000bbbb"])
            .into_iter()
            .next()
            .expect("a card pulled meanwhile too");
        assert_eq!(removed.id, Some(DeviceRef::SdCard(sd_id("0x0000aaaa"))));
    }

    /// A start takes a fresh baseline for a bus the saved state has none for,
    /// and leaves out what a saved allowance covers, so revoking it later
    /// still makes the device a violation. A baseline the saved state gave
    /// back stays as saved, and a fresh PCI baseline leaves out an allowed
    /// function through `pci_ignore`.
    #[test]
    fn test_a_start_leaves_saved_allowances_out_of_the_baselines_it_takes_fresh() {
        let mut cfg = sd_config();
        cfg.general.watch_usb = true;
        cfg.general.watch_pci = true;
        let stick = usb_id("0781", "5583");
        let (kept, allowed_card) = (sd_id("0x0000aaaa"), sd_id("0x0000bbbb"));
        let function = "0000:01:00.0".to_string();
        let expiring = DeviceRef::Usb(usb_id("1234", "5678"));
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        for (id, ttl) in [
            (DeviceRef::Usb(stick.clone()), None),
            (DeviceRef::SdCard(allowed_card.clone()), None),
            (DeviceRef::Pci(function.clone()), None),
            (expiring.clone(), Some(Duration::from_secs(60))),
        ] {
            let allowance = Allowance::new(id, Grant::Paired, now, ttl).unwrap();
            st.allowances.add(allowance).unwrap();
        }
        // Saved with a USB baseline and none for the SD card bus.
        let mut bl = empty_baselines();
        bl.usb = Some(snapshot_of(&[(&stick, 1)]));

        let (saved, _persist) = save_and_load(&cfg, bl, st);
        let mut bl = daemon_state::restore_baselines(&saved, &cfg, DISPLAY_RESTORED);
        let from_saved = daemon_state::FromSaved::of(&bl);
        assert!(from_saved.usb && !from_saved.sdcard && !from_saved.pci);
        let allowed = start_allowances(Some(&saved), now);
        assert!(allowed.contains(&expiring));
        assert!(!start_allowances(Some(&saved), after(now, 120)).contains(&expiring));

        // What a fresh capture of the SD card bus finds.
        bl.sdcard = Some(SdCardSnapshot::from_set(
            [kept.clone(), allowed_card.clone()].into(),
        ));
        skip_allowed_at_start(&mut bl, &cfg.general, &from_saved, &allowed);

        assert_eq!(
            bl.sdcard.as_ref().unwrap().devices(),
            &[kept.clone()].into(),
            "an allowed card in a fresh baseline would stay accepted after a revoke"
        );
        assert_eq!(
            bl.usb.as_ref().unwrap().count_of(&stick),
            1,
            "a restored baseline stays as saved"
        );
        let (ignore, exact) = pci_ignore(&cfg, &allowed);
        assert!(exact.contains(&function));
        assert!(!ignore.contains(&function));

        let current = SdCardSnapshot::from_set([kept, allowed_card.clone()].into());
        let revoked = check_sdcard_with(|| Ok(current), &cfg, &bl, &HashSet::new())
            .into_iter()
            .next()
            .expect("the card is a violation once its allowance is revoked");
        assert_eq!(revoked.id, Some(DeviceRef::SdCard(allowed_card)));
    }

    /// A start with a loaded PCI allowance and no saved PCI baseline hands the
    /// enumerator that function as an exact selector. Taken without it, the
    /// allowed function sits in the baseline, and the first poll, which leaves
    /// it out, reports it removed: a kill with `[pci] policy = "kill"`. With a
    /// saved baseline the bus is not read at all.
    #[test]
    fn test_a_start_hands_the_pci_enumerator_its_loaded_allowances_exactly() {
        let mut cfg = config::Config::default();
        cfg.general.watch_pci = true;
        let (allowed_fn, neighbour) = ("0000:01:00.0".to_string(), "10000:01:00.0".to_string());
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        let allowance =
            Allowance::new(DeviceRef::Pci(allowed_fn.clone()), Grant::Paired, now, None).unwrap();
        st.allowances.add(allowance).unwrap();
        let (saved, _persist) = save_and_load(&cfg, empty_baselines(), st);
        let mut restored = daemon_state::restore_baselines(&saved, &cfg, DISPLAY_RESTORED);
        assert!(restored.pci.is_none());
        let allowed = start_allowances(Some(&saved), now);

        let mut handed = None;
        let baseline = start_pci_baseline(restored.pci.take(), &cfg, &allowed, |ignore, exact| {
            handed = Some((ignore.to_vec(), exact.clone()));
            let bus = [allowed_fn.clone(), neighbour.clone()];
            Ok(pci::PciSnapshot::from_set(
                bus.into_iter()
                    .filter(|d| !exact.contains(d) && !ignore.iter().any(|ig| d.contains(ig)))
                    .collect(),
            ))
        })
        .unwrap();
        let (ignore, exact) = handed.expect("no saved baseline, so the bus is read");
        assert!(
            exact.contains(&allowed_fn),
            "the allowance goes in as exact"
        );
        assert!(!ignore.contains(&allowed_fn), "and not as a substring");
        assert_eq!(baseline.devices(), &[neighbour.clone()].into());

        let saved_bl = pci::PciSnapshot::from_set([allowed_fn, neighbour].into());
        let kept = start_pci_baseline(Some(saved_bl.clone()), &cfg, &allowed, |_, _| {
            panic!("a saved baseline is not taken again")
        })
        .unwrap();
        assert_eq!(kept.devices(), saved_bl.devices());
    }

    /// A grace period goes on from its saved start: a lid closed 50s before
    /// the crash with a 60s grace fires 10s after the restart, not 60s.
    #[test]
    fn test_a_grace_period_goes_on_from_its_saved_start() {
        let mut cfg = config::Config::default();
        cfg.general.watch_lid = true;
        cfg.lid.policy = LidPolicy::Kill;
        cfg.lid.grace_secs = 60;
        let mut bl = empty_baselines();
        bl.lid = Some(LidState::Open);
        let closed_at = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.lid_close_at = Some(closed_at);

        let (config, baselines, state) = crash_and_restart(&cfg, bl, st);
        let lid_at = |secs| {
            check_lid_violation_with(
                || LidState::Closed,
                &config,
                &baselines,
                &state,
                || after(closed_at, secs),
                false,
            )
        };

        assert_eq!(lid_at(50), None, "the grace still runs");
        assert_eq!(
            state.lock().unwrap().lid_grace.as_ref().map(|g| g.until),
            Some(after(closed_at, 60)),
            "counted from the close before the crash"
        );
        assert!(lid_at(60).is_some(), "and runs out on time");
    }

    /// A `trigger-once` power violation that fired before the crash does not
    /// fire again after it.
    #[test]
    fn test_trigger_once_does_not_fire_a_second_time_after_a_restart() {
        let cfg = power_config(PowerPolicy::TriggerOnce, 0);
        let mut bl = empty_baselines();
        bl.power = Some(PowerState::Ac);
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.power_trigger_once_fired = true;
        st.power_unplug_at = Some(BootInstant::now());

        let (config, baselines, state) = crash_and_restart(&cfg, bl, st);
        let fired = check_power_violation_with(
            || PowerState::Battery,
            || None,
            &config,
            &baselines,
            &state,
            BootInstant::now,
            false,
        );
        assert_eq!(fired, None);
    }

    /// A state directory that outlives the starts of one test, so that a
    /// start loads what an earlier one wrote. Power, network on eth0 and lid
    /// are watched with `policy = "kill"` and a grace of 60s. The clocks of
    /// a test are `base` plus what it adds, so a reading of the sleep
    /// compares with what the writes recorded.
    struct Restarts {
        dir: tempfile::TempDir,
        uid: u32,
        base: SleepClocks,
        config: config::Config,
    }

    impl Restarts {
        fn new() -> Self {
            let mut cfg = power_config(PowerPolicy::AcRequired, 60);
            cfg.general.watch_network = true;
            cfg.network.policy = NetworkPolicy::Kill;
            cfg.network.grace_secs = 60;
            cfg.general.watch_lid = true;
            cfg.lid.policy = LidPolicy::Kill;
            cfg.lid.grace_secs = 60;
            let (dir, uid) = kill_dir();
            Self {
                dir,
                uid,
                base: SleepClocks::now(),
                config: cfg,
            }
        }

        /// `awake` seconds after `base` on the monotonic clock, and `slept`
        /// seconds of sleep since.
        fn at(&self, awake: u64, slept: u64) -> SleepClocks {
            SleepClocks {
                awake: self.base.awake + Duration::from_secs(awake),
                slept: self.base.slept + Duration::from_secs(slept),
            }
        }

        /// The suspend of a signal at `base`, as the poll thread recorded it.
        fn suspend(&self) -> RunningSuspend {
            RunningSuspend {
                awake_at_first_signal: self.base.awake,
                slept_at_signal: self.base.slept,
            }
        }

        /// The last write before a crash, of the state `edit` leaves.
        fn crash_after(&self, edit: impl FnOnce(&mut DaemonState)) {
            let persist = begin(self.dir.path(), self.uid);
            let mut st = DaemonState::new(DaemonMode::Enforce, PathBuf::new(), persist);
            edit(&mut st);
            let mut bl = empty_baselines();
            bl.power = Some(PowerState::Ac);
            bl.network = Some(net(&[("eth0", "up")]));
            bl.lid = Some(LidState::Open);
            daemon_state::save(
                &RwLock::new(self.config.clone()),
                &RwLock::new(bl),
                &Mutex::new(st),
                BootInstant::now,
            )
            .unwrap();
        }

        /// A start at `clocks` as `main` makes it: the load, the state taken
        /// over, and the suspend watch.
        fn start(&self, clocks: SleepClocks) -> (Fixture, PollWake) {
            let mut persist = begin(self.dir.path(), self.uid);
            let saved = persist.load(BootInstant::now()).expect("the state loads");
            let restored = daemon_state::restore_baselines(&saved, &self.config, DISPLAY_RESTORED);
            let st = DaemonState::new(saved.mode, PathBuf::new(), persist);
            let (st, wake) = take_over(
                st,
                Some(&saved),
                &daemon_state::FromSaved::of(&restored),
                clocks,
            );
            let fixture = (
                Arc::new(RwLock::new(self.config.clone())),
                Arc::new(RwLock::new(restored)),
                Arc::new(Mutex::new(st)),
            );
            (fixture, wake)
        }
    }

    /// One network check at `clocks`, with the boot clock at `now`.
    fn network_at(
        fx: &Fixture,
        wake: &PollWake,
        operstate: &'static str,
        clocks: SleepClocks,
        now: BootInstant,
    ) -> Option<String> {
        check_network_violation_with(
            move |_| net(&[("eth0", operstate)]),
            &fx.0,
            &fx.1,
            &fx.2,
            move || now,
            wake.suspends(clocks),
        )
    }

    fn power_at(fx: &Fixture, now: BootInstant) -> Option<String> {
        check_power_violation_with(
            || PowerState::Battery,
            || None,
            &fx.0,
            &fx.1,
            &fx.2,
            move || now,
            false,
        )
    }

    fn lid_at(fx: &Fixture, now: BootInstant) -> Option<String> {
        check_lid_violation_with(|| LidState::Closed, &fx.0, &fx.1, &fx.2, move || now, false)
    }

    fn network_deadline(fx: &Fixture) -> Option<BootInstant> {
        fx.2.lock().unwrap().network_grace.as_ref().map(|g| g.until)
    }

    /// A machine that slept while the daemon was down: each grace that was
    /// counting down fires at the first check, as it would have at the
    /// suspend, long before its 60s are up.
    #[test]
    fn test_a_saved_grace_fires_at_the_first_check_after_a_sleep_while_down() {
        let rig = Restarts::new();
        let t0 = BootInstant::now();
        rig.crash_after(|st| {
            st.power_unplug_at = Some(t0);
            st.network_link_down_at = Some(t0);
            st.lid_close_at = Some(t0);
        });
        let (fx, wake) = rig.start(rig.at(10, 3600));
        let soon = after(t0, 10);

        assert!(power_at(&fx, soon).is_some(), "power");
        assert!(
            is_network_violation(network_at(&fx, &wake, "down", rig.at(10, 3600), soon)),
            "network"
        );
        assert!(lid_at(&fx, soon).is_some(), "lid");
    }

    /// Without a sleep while the daemon was down, each grace goes on from
    /// its saved start, and a file without the mark is no suspend.
    #[test]
    fn test_a_saved_grace_goes_on_from_its_start_without_a_sleep_while_down() {
        let rig = Restarts::new();
        let t0 = BootInstant::now();
        rig.crash_after(|st| {
            st.power_unplug_at = Some(t0);
            st.network_link_down_at = Some(t0);
            st.lid_close_at = Some(t0);
        });
        let (fx, wake) = rig.start(rig.at(10, 0));
        assert_eq!(wake.suspends(rig.at(10, 0)).running, None);
        let soon = after(t0, 10);

        assert_eq!(power_at(&fx, soon), None);
        assert_eq!(network_at(&fx, &wake, "down", rig.at(10, 0), soon), None);
        assert_eq!(lid_at(&fx, soon), None);
        {
            let st = fx.2.lock().unwrap();
            let until = Some(after(t0, 60));
            assert_eq!(st.power_grace.as_ref().map(|g| g.until), until);
            assert_eq!(st.network_grace.as_ref().map(|g| g.until), until);
            assert_eq!(st.lid_grace.as_ref().map(|g| g.until), until);
            assert_eq!(st.network_down_held, None);
        }

        let due = after(t0, 60);
        assert!(power_at(&fx, due).is_some());
        assert!(is_network_violation(network_at(
            &fx,
            &wake,
            "down",
            rig.at(60, 0),
            due
        )));
        assert!(lid_at(&fx, due).is_some());
    }

    /// After a sleep while the daemon was down, a saved lid grace fires
    /// though the lid reads open at the first check, since it ran out during
    /// the sleep. Without that sleep, an open lid ends the grace.
    #[test]
    fn test_a_saved_lid_grace_fires_on_an_open_lid_only_after_a_sleep_while_down() {
        let t0 = BootInstant::now();
        for (slept, fires) in [(3600, true), (0, false)] {
            let rig = Restarts::new();
            rig.crash_after(|st| st.lid_close_at = Some(t0));
            let (fx, _) = rig.start(rig.at(10, slept));
            let fired = check_lid_violation_with(
                || LidState::Open,
                &fx.0,
                &fx.1,
                &fx.2,
                move || after(t0, 10),
                false,
            );
            assert_eq!(fired.is_some(), fires, "{slept}s of sleep");
            assert_eq!(fx.2.lock().unwrap().lid_close_at, None, "{slept}s of sleep");
        }
    }

    /// A marked grace and a sleep while the daemon was down: the suspend is
    /// over, and the grace starts again once, with the whole 60s.
    #[test]
    fn test_a_saved_mark_starts_again_once_after_a_sleep_while_down() {
        let rig = Restarts::new();
        let t0 = BootInstant::now();
        rig.crash_after(|st| {
            st.network_link_down_at = Some(t0);
            st.network_down_suspends = 1;
            st.network_down_held = Some(rig.suspend());
        });
        let (fx, wake) = rig.start(rig.at(20, 3600));
        let resumed = BootInstant::now();

        assert_eq!(
            network_at(&fx, &wake, "down", rig.at(20, 3600), resumed),
            None
        );
        assert_eq!(fx.2.lock().unwrap().network_down_held, None);
        assert_eq!(network_deadline(&fx), Some(after(resumed, 60)));

        let later = after(resumed, 30);
        assert_eq!(
            network_at(&fx, &wake, "down", rig.at(50, 3600), later),
            None
        );
        assert_eq!(network_deadline(&fx), Some(after(resumed, 60)), "once");
        assert!(is_network_violation(network_at(
            &fx,
            &wake,
            "down",
            rig.at(80, 3600),
            after(resumed, 60)
        )));
    }

    /// A marked grace, no sleep, and less than 300s since the signal: it
    /// stays marked, also past its 60s. At 300s it starts and counts down.
    #[test]
    fn test_a_saved_mark_stays_until_300_seconds_after_the_signal() {
        let rig = Restarts::new();
        let t0 = BootInstant::now();
        rig.crash_after(|st| {
            st.network_link_down_at = Some(t0);
            st.network_down_suspends = 1;
            st.network_down_held = Some(rig.suspend());
        });
        let (fx, wake) = rig.start(rig.at(100, 0));
        let held = |fx: &Fixture| fx.2.lock().unwrap().network_down_held.is_some();

        for secs in [100, 299] {
            let now = after(t0, secs);
            assert_eq!(network_at(&fx, &wake, "down", rig.at(secs, 0), now), None);
            assert!(held(&fx), "{secs}s");
            assert_eq!(network_deadline(&fx), None, "{secs}s");
        }

        let over = after(t0, 300);
        assert_eq!(network_at(&fx, &wake, "down", rig.at(300, 0), over), None);
        assert!(!held(&fx));
        assert_eq!(network_deadline(&fx), Some(after(over, 60)));
        assert!(is_network_violation(network_at(
            &fx,
            &wake,
            "down",
            rig.at(360, 0),
            after(over, 60)
        )));
    }

    /// A crash right after a marked grace started again: the file holds the
    /// new start without the mark, so the next start goes on from it and
    /// gives no second 60s.
    #[test]
    fn test_a_crash_after_a_mark_started_again_gives_no_second_grace() {
        let rig = Restarts::new();
        let t0 = BootInstant::now();
        rig.crash_after(|st| {
            st.network_link_down_at = Some(t0);
            st.network_down_suspends = 1;
            st.network_down_held = Some(rig.suspend());
        });
        let (fx, wake) = rig.start(rig.at(20, 3600));
        let resumed = BootInstant::now();
        assert_eq!(
            network_at(&fx, &wake, "down", rig.at(20, 3600), resumed),
            None
        );
        assert_eq!(network_deadline(&fx), Some(after(resumed, 60)));
        drop((fx, wake));

        let (fx, wake) = rig.start(rig.at(40, 0));
        assert_eq!(fx.2.lock().unwrap().network_down_held, None);
        assert_eq!(
            network_at(&fx, &wake, "down", rig.at(40, 0), after(resumed, 20)),
            None
        );
        assert_eq!(network_deadline(&fx), Some(after(resumed, 60)));
        assert!(is_network_violation(network_at(
            &fx,
            &wake,
            "down",
            rig.at(80, 0),
            after(resumed, 60)
        )));
    }

    /// A marked grace whose new start cannot be written keeps its first
    /// start and fires, though its 60s from there are not up.
    #[test]
    fn test_a_mark_whose_new_start_cannot_be_written_fires() {
        let rig = Restarts::new();
        let t0 = BootInstant::now();
        rig.crash_after(|st| {
            st.network_link_down_at = Some(t0);
            st.network_down_suspends = 1;
            st.network_down_held = Some(rig.suspend());
        });
        let (fx, wake) = rig.start(rig.at(20, 3600));
        let name = format!(".{}.tmp", plugkill_core::persist::STATE_FILE_NAME);
        std::fs::create_dir(rig.dir.path().join(name)).unwrap();

        let fired = network_at(&fx, &wake, "down", rig.at(20, 3600), after(t0, 20));

        assert!(is_network_violation(fired));
        let st = fx.2.lock().unwrap();
        assert_eq!(st.network_link_down_at, Some(t0), "its first start");
        assert_eq!(st.network_down_held, None);
        assert!(st.network_grace.is_none());
    }

    #[test]
    fn test_the_saved_mode_wins_over_learn_mode() {
        let st = DaemonState::new_for_test(DaemonMode::Enforce);
        let saved = st.saved_state(&sd_config(), &empty_baselines(), BootInstant::now());
        assert_eq!(start_mode(Some(&saved), true), DaemonMode::Enforce);
        assert_eq!(start_mode(None, true), DaemonMode::Learn);
        assert_eq!(start_mode(None, false), DaemonMode::Enforce);
        let learning = plugkill_core::persist::SavedState {
            mode: DaemonMode::Learn,
            ..saved
        };
        assert_eq!(start_mode(Some(&learning), false), DaemonMode::Learn);
    }

    #[cfg(target_os = "freebsd")]
    #[test]
    fn test_freebsd_reads_the_same_boot_id_twice() {
        let first = read_boot_id()
            .expect("kern.boot_id reads")
            .expect("FreeBSD 13.0 and later has a boot id");
        assert_ne!(first.as_bytes(), &[0; 16]);
        assert_eq!(read_boot_id(), Ok(Some(first)));
    }

    /// FreeBSD's display baseline is a counter of the running process, which
    /// a restart starts again at 0. A saved one above 0 must not come back
    /// and read as a changed display at the first poll.
    #[cfg(target_os = "freebsd")]
    #[test]
    fn test_a_saved_display_counter_gives_no_violation_after_a_restart() {
        let mut cfg = display_only_config();
        cfg.display.policy = DisplayPolicy::Kill;
        let mut bl = empty_baselines();
        bl.display = Some(display::DisplaySnapshot {
            connectors: vec![],
            opaque_generation: Some(5),
        });
        let (config, baselines, state) =
            crash_and_restart(&cfg, bl, DaemonState::new_for_test(DaemonMode::Enforce));
        assert!(baselines.read().unwrap().display.is_none(), "not restored");

        // What the start does for a bus with no restored baseline.
        baselines.write().unwrap().display = Some(display::display_snapshot(&cfg.display.ignore));
        assert_eq!(
            check_display_violation(&config, &baselines, &state, BootInstant::now())
                .map(|v| v.description),
            None
        );
    }

    #[test]
    fn test_writable_by_others() {
        for (uid, mode, warns) in [
            (0, 0o40755, false),
            (0, 0o40775, true),
            (0, 0o40757, true),
            (1000, 0o40755, true),
        ] {
            assert_eq!(
                writable_by_others(uid, mode).is_some(),
                warns,
                "uid {uid}, mode {mode:o}"
            );
        }
        assert_eq!(
            writable_by_others(1000, 0o40757).unwrap(),
            "its owner is uid 1000, its mode 0757 has the other write bit"
        );
    }

    /// The temp directory as the walk names it, with no symlink in its path.
    fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let t = std::fs::canonicalize(dir.path()).unwrap();
        (dir, t)
    }

    fn mkdir(path: &std::path::Path, mode: u32) {
        std::fs::create_dir(path).unwrap();
        chmod(path, mode);
    }

    fn chmod(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The directories at or below `t` that the walk to `path` names, so a
    /// test does not depend on who owns `/tmp` or the home directory.
    fn open_below(t: &std::path::Path, path: &std::path::Path) -> Vec<OpenDir> {
        open_dirs_on_the_way(path, &read_entry)
            .open
            .into_iter()
            .filter(|o| o.dir.starts_with(t))
            .collect()
    }

    fn fake_reads(
        layout: Vec<(&'static str, Entry)>,
    ) -> impl Fn(&std::path::Path) -> std::io::Result<Entry> {
        let layout: HashMap<PathBuf, Entry> = layout
            .into_iter()
            .map(|(path, entry)| (PathBuf::from(path), entry))
            .collect();
        move |path| {
            layout
                .get(path)
                .cloned()
                .ok_or_else(|| std::io::ErrorKind::NotFound.into())
        }
    }

    fn fake_dir(uid: u32, mode: u32) -> Entry {
        Entry {
            uid,
            mode: 0o40000 | mode,
            kind: EntryKind::Dir,
        }
    }

    #[test]
    fn test_holder_writable_by_others_in_a_sticky_directory() {
        for (uid, mode, entry_uid, warns) in [
            (0, 0o41777, Some(0), false),
            (0, 0o41777, Some(1000), true),
            (0, 0o41777, None, true),
            (1000, 0o41777, Some(0), true),
            (1000, 0o41777, Some(1000), true),
            (1000, 0o41777, None, true),
            (0, 0o40777, Some(0), true),
            (0, 0o41755, None, false),
        ] {
            assert_eq!(
                holder_writable_by_others(uid, mode, entry_uid).is_some(),
                warns,
                "uid {uid}, mode {mode:o}, entry {entry_uid:?}"
            );
        }
        assert_eq!(
            holder_writable_by_others(1000, 0o41777, Some(0)).unwrap(),
            "its owner is uid 1000"
        );
    }

    #[test]
    fn test_a_directory_further_up_that_others_can_write_is_named() {
        let (_dir, t) = canonical_tempdir();
        let open = t.join("open");
        mkdir(&open, 0o777);
        mkdir(&open.join("closed"), 0o755);
        let vault = open.join("closed/vault");
        mkdir(&vault, 0o755);

        let found = open_below(&t, &vault);
        let named = found.iter().find(|o| o.dir == open);
        assert!(
            named.is_some_and(|o| o.why.ends_with("its mode 0777 has the other write bit")),
            "{found:?}"
        );

        let lines = folder_warnings(std::slice::from_ref(&vault), &[], read_entry);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with(&format!("folders_to_remove lists {},", vault.display())),
            "{lines:?}"
        );
        assert!(
            lines[0].contains(&format!("{} (", open.display())),
            "{lines:?}"
        );
        assert!(
            lines[0].ends_with(
                "Whoever can write there can swap the folder for another one before a kill"
            ),
            "{lines:?}"
        );
    }

    #[test]
    fn test_a_symlink_on_the_way_is_followed_and_its_directory_checked() {
        let (_dir, t) = canonical_tempdir();
        chmod(&t, 0o777);
        let real = t.join("real");
        mkdir(&real, 0o755);
        mkdir(&real.join("vault"), 0o755);
        let link = t.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let vault = link.join("vault");

        let found = open_below(&t, &vault);
        let at_t = found.iter().find(|o| o.dir == t);
        assert!(
            at_t.is_some_and(|o| o.links == vec![(link.clone(), real.clone())]),
            "{found:?}"
        );
        let lines = folder_warnings(std::slice::from_ref(&vault), &[], read_entry);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains(&format!("{} (", t.display()))
                && lines[0].contains(&format!(
                    "its mode 0777 has the other write bit; it holds {}, a symlink to {})",
                    link.display(),
                    real.display()
                )),
            "{lines:?}"
        );

        chmod(&real, 0o777);
        let found = open_below(&t, &vault);
        assert!(
            found
                .iter()
                .any(|o| o.dir == real && o.why.ends_with("its mode 0777 has the other write bit")),
            "{found:?}"
        );
    }

    #[test]
    fn test_a_relative_symlink_with_dot_dot_on_the_way_is_followed() {
        let (_dir, t) = canonical_tempdir();
        let a = t.join("a");
        mkdir(&a, 0o777);
        let real = t.join("real");
        mkdir(&real, 0o777);
        mkdir(&real.join("vault"), 0o755);
        std::os::unix::fs::symlink("../real", a.join("link")).unwrap();
        let vault = a.join("link/vault");

        let walk = open_dirs_on_the_way(&vault, &read_entry);
        assert!(!walk.missing);
        let found: Vec<_> = walk
            .open
            .into_iter()
            .filter(|o| o.dir.starts_with(&t))
            .collect();
        assert!(
            found
                .iter()
                .any(|o| o.dir == a && o.links == vec![(a.join("link"), PathBuf::from("../real"))]),
            "{found:?}"
        );
        assert!(found.iter().any(|o| o.dir == real), "{found:?}");
    }

    #[test]
    fn test_a_listed_symlink_is_not_followed() {
        let reads = fake_reads(vec![
            ("/", fake_dir(0, 0o755)),
            ("/closed", fake_dir(0, 0o755)),
            (
                "/closed/link",
                Entry {
                    uid: 0,
                    mode: 0o120755,
                    kind: EntryKind::Symlink(PathBuf::from("/open/vault")),
                },
            ),
            ("/open", fake_dir(0, 0o777)),
            ("/open/vault", fake_dir(0, 0o755)),
        ]);
        let link = PathBuf::from("/closed/link");

        let walk = open_dirs_on_the_way(&link, &reads);
        assert!(!walk.missing);
        assert!(walk.open.is_empty(), "{:?}", walk.open);
    }

    #[test]
    fn test_a_directory_passed_twice_is_named_once() {
        let reads = fake_reads(vec![
            ("/", fake_dir(0, 0o755)),
            ("/t", fake_dir(0, 0o777)),
            ("/t/a", fake_dir(0, 0o755)),
            (
                "/t/a/link",
                Entry {
                    uid: 0,
                    mode: 0o120755,
                    kind: EntryKind::Symlink(PathBuf::from("../real")),
                },
            ),
            ("/t/real", fake_dir(0, 0o755)),
            ("/t/real/vault", fake_dir(0, 0o755)),
        ]);
        let vault = PathBuf::from("/t/a/link/vault");

        let walk = open_dirs_on_the_way(&vault, &reads);
        assert!(!walk.missing);
        assert_eq!(
            walk.open,
            vec![OpenDir {
                dir: PathBuf::from("/t"),
                why: "its mode 0777 has the group write bit, its mode 0777 has the other write bit"
                    .to_string(),
                links: Vec::new(),
            }]
        );

        let lines = folder_warnings(std::slice::from_ref(&vault), &[], reads);
        assert_eq!(
            lines,
            vec![
                "folders_to_remove lists /t/a/link/vault, and somebody other than root can write a directory on the way to it: /t (its mode 0777 has the group write bit, its mode 0777 has the other write bit). Whoever can write there can swap the folder for another one before a kill"
            ]
        );
    }

    #[test]
    fn test_freebsds_home_link_gives_no_line_of_its_own() {
        let reads = fake_reads(vec![
            ("/", fake_dir(0, 0o755)),
            (
                "/home",
                Entry {
                    uid: 0,
                    mode: 0o120755,
                    kind: EntryKind::Symlink(PathBuf::from("usr/home")),
                },
            ),
            ("/usr", fake_dir(0, 0o755)),
            ("/usr/home", fake_dir(0, 0o755)),
            ("/usr/home/u", fake_dir(1001, 0o755)),
            ("/usr/home/u/vault", fake_dir(1001, 0o755)),
        ]);
        let vault = PathBuf::from("/home/u/vault");

        let walk = open_dirs_on_the_way(&vault, &reads);
        assert!(!walk.missing);
        assert_eq!(
            walk.open,
            vec![OpenDir {
                dir: PathBuf::from("/usr/home/u"),
                why: "its owner is uid 1001".to_string(),
                links: Vec::new(),
            }]
        );
        assert_eq!(
            folder_warnings(&[vault], &[], reads),
            vec![
                "folders_to_remove lists /home/u/vault, and somebody other than root can write a directory on the way to it: /usr/home/u (its owner is uid 1001). Whoever can write there can swap the folder for another one before a kill"
            ]
        );
    }

    #[test]
    fn test_a_read_that_fails_ends_the_walk() {
        let reads = |path: &std::path::Path| {
            if path == std::path::Path::new("/") {
                Ok(fake_dir(1000, 0o755))
            } else {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        };
        let walk = open_dirs_on_the_way(std::path::Path::new("/a/vault"), &reads);
        assert!(walk.open.is_empty());
        assert!(!walk.missing);
    }

    #[test]
    fn test_folder_warnings_name_a_listed_file_that_can_be_moved_away() {
        let (_dir, t) = canonical_tempdir();
        let open = t.join("open");
        mkdir(&open, 0o777);
        let key = open.join("key");
        std::fs::write(&key, "").unwrap();

        let lines = folder_warnings(&[], std::slice::from_ref(&key), read_entry);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with(&format!("files_to_remove lists {},", key.display())),
            "{lines:?}"
        );
        assert!(
            lines[0].contains(&format!("{} (", open.display())),
            "{lines:?}"
        );
        assert!(
            lines[0].ends_with(
                "Whoever can write there can move the file away, so that the kill misses it"
            ),
            "{lines:?}"
        );
    }

    #[test]
    fn test_folder_warnings_give_one_line_with_every_directory_from_the_root_down() {
        let (_dir, t) = canonical_tempdir();
        let a = t.join("a");
        let b = a.join("b");
        let c = b.join("c");
        for dir in [&a, &b, &c] {
            mkdir(dir, 0o777);
        }
        let vault = c.join("vault");
        mkdir(&vault, 0o755);

        assert_eq!(
            open_below(&t, &vault)
                .into_iter()
                .map(|o| o.dir)
                .filter(|d| d != &t)
                .collect::<Vec<_>>(),
            vec![a.clone(), b.clone(), c.clone()]
        );
        let lines = folder_warnings(&[vault], &[], read_entry);
        assert_eq!(lines.len(), 1, "{lines:?}");
        let at = |dir: &PathBuf| lines[0].find(&format!("{} (", dir.display()));
        let (at_a, at_b, at_c) = (at(&a), at(&b), at(&c));
        assert!(at_a.is_some() && at_a < at_b && at_b < at_c, "{lines:?}");
    }

    #[test]
    fn test_folder_warnings_name_a_dangling_symlink_as_written() {
        let (_dir, t) = canonical_tempdir();
        let link = t.join("link");
        std::os::unix::fs::symlink("../gone", &link).unwrap();

        let lines = folder_warnings(std::slice::from_ref(&link), &[], read_entry);
        let start = format!("folders_to_remove lists {}, a symlink to", link.display());
        let symlink_lines: Vec<_> = lines.iter().filter(|l| l.starts_with(&start)).collect();
        assert_eq!(
            symlink_lines,
            vec![&format!(
                "folders_to_remove lists {}, a symlink to ../gone: that target does not exist, and a kill removes only the link",
                link.display()
            )],
            "{lines:?}"
        );
    }

    #[test]
    fn test_a_symlink_loop_on_the_way_ends_the_walk() {
        let (_dir, t) = canonical_tempdir();
        std::os::unix::fs::symlink("b", t.join("a")).unwrap();
        std::os::unix::fs::symlink("a", t.join("b")).unwrap();
        let vault = t.join("a/vault");

        assert!(open_dirs_on_the_way(&vault, &read_entry).missing);
        folder_warnings(&[vault], &[], read_entry);
    }

    #[test]
    fn test_folder_warnings_name_a_symlinked_folder_and_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir(&vault).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&vault, &link).unwrap();

        let lines = folder_warnings(&[real.clone(), link.clone()], &[], read_entry);

        let target = std::fs::canonicalize(&vault).unwrap();
        let symlink_lines: Vec<_> = lines
            .iter()
            .filter(|l| l.contains("leaves its target alone"))
            .collect();
        assert_eq!(symlink_lines.len(), 1, "{lines:?}");
        assert!(
            symlink_lines[0].starts_with(&format!(
                "folders_to_remove lists {}, a symlink to {}:",
                link.display(),
                target.display()
            )),
            "{lines:?}"
        );
    }

    #[test]
    fn test_folder_warnings_name_a_symlinked_folder_listed_with_a_trailing_slash() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir(&vault).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&vault, &link).unwrap();
        let cfg = config::parse(&format!(
            "[destruction]\nfolders_to_remove = [{:?}, {:?}]\n",
            format!("{}/", link.display()),
            format!("{}/.", link.display())
        ))
        .unwrap();

        let lines = folder_warnings(&cfg.destruction.folders_to_remove, &[], read_entry);

        let target = std::fs::canonicalize(&vault).unwrap();
        let start = format!(
            "folders_to_remove lists {}, a symlink to {}:",
            link.display(),
            target.display()
        );
        let symlink_lines: Vec<_> = lines.iter().filter(|l| l.starts_with(&start)).collect();
        assert_eq!(symlink_lines.len(), 2, "{lines:?}");
    }

    #[test]
    fn test_folder_warnings_name_the_directory_of_a_path_that_does_not_exist() {
        let (_dir, t) = canonical_tempdir();
        let open = t.join("open");
        mkdir(&open, 0o777);
        let missing = open.join("missing");
        let below = missing.join("vault");

        let walk = open_dirs_on_the_way(&below, &read_entry);
        assert!(walk.missing);
        assert_eq!(walk.open.last().map(|o| o.dir.clone()), Some(open.clone()));

        let lines = folder_warnings(&[missing.clone(), below.clone()], &[], read_entry);
        assert_eq!(lines.len(), 2, "{lines:?}");
        for (line, listed) in lines.iter().zip([&missing, &below]) {
            assert!(
                line.starts_with(&format!(
                    "folders_to_remove lists {}, which does not exist, and somebody other than root can write",
                    listed.display()
                )),
                "{line}"
            );
            assert!(line.contains(&format!("{} (", open.display())), "{line}");
            assert!(
                line.ends_with("Whoever can write there can create it"),
                "{line}"
            );
        }
    }

    /// A folder in a directory the user owns is the usual config: it is
    /// warned about and still loads.
    #[test]
    fn test_a_folder_in_a_users_directory_loads_with_a_warning() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir(&vault).unwrap();
        let toml = format!(
            "[destruction]\nfolders_to_remove = [{:?}]\n",
            vault.display().to_string()
        );
        let cfg = config::parse(&toml).unwrap();
        assert_eq!(cfg.destruction.folders_to_remove, vec![vault.clone()]);

        warn_folders_to_remove(&cfg);
        let lines = folder_warnings(&cfg.destruction.folders_to_remove, &[], read_entry);
        if std::fs::metadata(dir.path()).unwrap().uid() != 0 {
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(
                lines[0].starts_with(&format!("folders_to_remove lists {},", vault.display()))
                    && lines[0].contains(&format!(
                        "{} (its owner is uid",
                        std::fs::canonicalize(dir.path()).unwrap().display()
                    )),
                "{lines:?}"
            );
        }
    }

    // --- one poll iteration, from a device change to the kill function ------

    type RecordedKills = Arc<std::sync::Mutex<Vec<(String, bool)>>>;
    type SentNotifications = Arc<std::sync::Mutex<Vec<Vec<u8>>>>;
    type UsbPassFixture = (
        Arc<RwLock<config::Config>>,
        Arc<RwLock<Baselines>>,
        Arc<Mutex<DaemonState>>,
    );
    type RecordedKillCalls = Arc<std::sync::Mutex<Vec<(String, bool, Option<BootInstant>)>>>;

    /// A kill function that records its calls and returns at once, so no test
    /// reaches the real kill sequence.
    fn recording_kill() -> (
        RecordedKills,
        impl Fn(&config::Config, &str, bool, kill::KillStart<'_>),
    ) {
        let kills: RecordedKills = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&kills);
        (
            kills,
            move |_: &config::Config, reason: &str, dry_run: bool, _start: kill::KillStart<'_>| {
                log.lock().unwrap().push((reason.to_string(), dry_run));
            },
        )
    }

    fn recording_notify() -> (SentNotifications, Arc<NotifyFn>) {
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&sent);
        let notify: Arc<NotifyFn> = Arc::new(move |_socket, message, _wait| {
            log.lock().unwrap().push(message.to_vec());
            Ok(())
        });
        (sent, notify)
    }

    fn no_notify() -> Arc<NotifyFn> {
        Arc::new(|_, _, _| Ok(()))
    }

    fn usb_readers(live: &DeviceSnapshot) -> DeviceReaders {
        let captured = live.clone();
        let live = live.clone();
        DeviceReaders {
            capture_usb: Box::new(move || Ok((captured.clone(), UsbNames::new()))),
            enumerate_usb: Box::new(move || Ok(live.clone())),
            read_power: Box::new(|| PowerState::Unknown),
            read_lid: Box::new(|| LidState::Unknown),
            enumerate_thunderbolt: Box::new(|| Ok(ThunderboltSnapshot::from_set(HashSet::new()))),
            enumerate_sdcard: Box::new(|| Ok(SdCardSnapshot::from_set(HashSet::new()))),
            session_locked: Box::new(|| None),
            enumerate_network: Box::new(|_| network::NetworkSnapshot::from_map(HashMap::new())),
            enumerate_pci: Box::new(|_, _| Ok(pci::PciSnapshot::from_set(HashSet::new()))),
            display_snapshot: Box::new(|_| display::DisplaySnapshot::from_connectors(Vec::new())),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_poll_pass_with(
        now: BootInstant,
        monotonic_now: Instant,
        config: &Arc<RwLock<config::Config>>,
        baselines: &Arc<RwLock<Baselines>>,
        state: &Arc<Mutex<DaemonState>>,
        readers: &DeviceReaders,
        kill_fn: &dyn Fn(&config::Config, &str, bool, kill::KillStart<'_>),
        sleep_inhibitor: &mut Option<WatchedInhibitor>,
        inhibitor_retry: &mut InhibitorRetry,
        wake: &PollWake,
        notify: &Arc<NotifyFn>,
        take_inhibitor: &dyn Fn(bool) -> Option<WatchedInhibitor>,
    ) -> Duration {
        let cli = Cli::parse_from(["plugkill"]);
        let load_config: Arc<socket::LoadConfig> =
            Arc::new(|| Err(Error::Config("reload not used in this test".to_string())));
        let mut failures = BaselineFailures::default();
        let mut notified_warned = false;
        poll_once(
            now,
            Arc::clone(state),
            Arc::clone(config),
            Arc::clone(baselines),
            readers,
            kill_fn,
            PollRuntime {
                cli: &cli,
                load_config: load_config.as_ref(),
                baseline_failures: &mut failures,
                sleep_inhibitor,
                inhibitor_retry,
                monotonic_now,
                notify_socket: None,
                notify_warned: &mut notified_warned,
                notify,
                wake,
                take_inhibitor,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_poll_pass(
        now: BootInstant,
        config: &Arc<RwLock<config::Config>>,
        baselines: &Arc<RwLock<Baselines>>,
        state: &Arc<Mutex<DaemonState>>,
        readers: &DeviceReaders,
        kill_fn: &dyn Fn(&config::Config, &str, bool, kill::KillStart<'_>),
        sleep_inhibitor: &mut Option<WatchedInhibitor>,
        wake: &PollWake,
        notify: &Arc<NotifyFn>,
    ) -> Duration {
        let take = |_| None::<WatchedInhibitor>;
        let mut retry = InhibitorRetry::default();
        run_poll_pass_with(
            now,
            Instant::now(),
            config,
            baselines,
            state,
            readers,
            kill_fn,
            sleep_inhibitor,
            &mut retry,
            wake,
            notify,
            &take,
        )
    }

    fn usb_pass_fixture(
        cfg: config::Config,
        mode: DaemonMode,
        baseline: &DeviceSnapshot,
    ) -> UsbPassFixture {
        let mut bl = empty_baselines();
        bl.usb = Some(baseline.clone());
        (
            Arc::new(RwLock::new(cfg)),
            Arc::new(RwLock::new(bl)),
            Arc::new(Mutex::new(DaemonState::new_for_test(mode))),
        )
    }

    #[test]
    fn test_an_armed_pass_kills_when_a_usb_device_appears() {
        let stick = usb_id("0781", "5583");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let (config, baselines, state) =
            usb_pass_fixture(usb_only_config(), DaemonMode::Enforce, &baseline);
        let readers = usb_readers(&live);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            BootInstant::now(),
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        let kills = kills.lock().unwrap();
        assert_eq!(kills.len(), 1, "one device change starts one kill");
        assert_eq!(
            kills[0].0,
            format!("USB VIOLATION: {}", DeviceChange::Added(stick)),
        );
        assert!(!kills[0].1, "the pass is not a dry run");
    }

    #[test]
    fn test_a_learn_mode_pass_counts_the_violation_and_does_not_kill() {
        let stick = usb_id("0781", "5583");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let (config, baselines, state) =
            usb_pass_fixture(usb_only_config(), DaemonMode::Learn, &baseline);
        let readers = usb_readers(&live);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            BootInstant::now(),
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        assert!(kills.lock().unwrap().is_empty(), "learn mode never kills");
        assert_eq!(
            state.lock().unwrap().violations_logged,
            1,
            "the violation is counted"
        );
    }

    #[test]
    fn test_a_learn_mode_pass_forgets_a_handled_violation_after_a_quiet_or_disarmed_pass() {
        let stick = usb_id("0781", "5583");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let (config, baselines, state) =
            usb_pass_fixture(usb_only_config(), DaemonMode::Learn, &baseline);
        let t0 = BootInstant::now();
        let live_readers = usb_readers(&live);
        let quiet_readers = usb_readers(&baseline);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            t0,
            &config,
            &baselines,
            &state,
            &live_readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );
        assert_eq!(
            state.lock().unwrap().violations_logged,
            1,
            "the first pass with the device counts the violation"
        );

        run_poll_pass(
            after(t0, 1),
            &config,
            &baselines,
            &state,
            &live_readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );
        assert_eq!(
            state.lock().unwrap().violations_logged,
            1,
            "the second pass with the device holds back the repeat"
        );

        run_poll_pass(
            after(t0, 2),
            &config,
            &baselines,
            &state,
            &quiet_readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );
        run_poll_pass(
            after(t0, 3),
            &config,
            &baselines,
            &state,
            &live_readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );
        assert_eq!(
            state.lock().unwrap().violations_logged,
            2,
            "the pass with the device after a pass without it counts the violation again"
        );

        {
            let mut st = state.lock().unwrap();
            st.armed = false;
            st.disarm_until = Some(after(t0, 60));
        }
        run_poll_pass(
            after(t0, 4),
            &config,
            &baselines,
            &state,
            &live_readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );
        {
            let mut st = state.lock().unwrap();
            st.armed = true;
            st.disarm_until = None;
        }
        run_poll_pass(
            after(t0, 5),
            &config,
            &baselines,
            &state,
            &live_readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );
        assert_eq!(
            state.lock().unwrap().violations_logged,
            3,
            "the armed pass with the device after a disarmed pass counts the violation again"
        );

        assert!(kills.lock().unwrap().is_empty(), "learn mode never kills");
    }

    #[test]
    fn test_a_device_that_stays_through_three_learn_mode_passes_is_logged_and_listed_once() {
        let stick = usb_id("0781", "5583");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let (config, baselines, state) =
            usb_pass_fixture(usb_only_config(), DaemonMode::Learn, &baseline);
        let readers = usb_readers(&live);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;
        let t0 = BootInstant::now();

        for secs in 0..3 {
            run_poll_pass(
                after(t0, secs),
                &config,
                &baselines,
                &state,
                &readers,
                &kill_fn,
                &mut inhibitor,
                &wake,
                &notify,
            );
        }

        let st = state.lock().unwrap();
        assert_eq!(st.violations_logged, 1);
        assert_eq!(st.violations().count(), 1);
        assert!(kills.lock().unwrap().is_empty(), "learn mode never kills");
    }

    /// A relay kill in a dry run goes on top of the history, and the device
    /// that still stands keeps its place under it. `allow_last` promotes the
    /// device the last pass reported, not the relay entry, which names none.
    #[test]
    fn test_allow_last_promotes_the_device_that_stands_under_a_relay_kill() {
        let stick = usb_id("0781", "5583");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let mut cfg = usb_only_config();
        cfg.general.dry_run = true;
        let (config, baselines, state) = usb_pass_fixture(cfg, DaemonMode::Enforce, &baseline);
        let readers = usb_readers(&live);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;
        let t0 = BootInstant::now();

        for secs in 0..3 {
            if secs == 1 {
                state.lock().unwrap().kill_pending = Some("seized".to_string());
            }
            run_poll_pass(
                after(t0, secs),
                &config,
                &baselines,
                &state,
                &readers,
                &kill_fn,
                &mut inhibitor,
                &wake,
                &notify,
            );
        }

        let added = format!("USB VIOLATION: {}", DeviceChange::Added(stick.clone()));
        let relay = "RELAY VIOLATION: remote kill from peer: seized";
        assert_eq!(
            *kills.lock().unwrap(),
            [(added.clone(), true), (relay.to_string(), true)],
            "the pass after the relay kill holds back the repeat"
        );
        let history: Vec<String> = state
            .lock()
            .unwrap()
            .violations()
            .map(|(_, v)| v.description.clone())
            .collect();
        assert_eq!(history, [relay.to_string(), added]);

        let resp = socket::handle_allow_last(&state, None, Some(0), true);
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(resp.data.unwrap()["selector"], "usb:0781:5583");
        let st = state.lock().unwrap();
        let allowed: Vec<&DeviceRef> = st.allowances.iter().map(|a| &a.id).collect();
        assert_eq!(allowed, [&DeviceRef::Usb(stick)]);
    }

    #[test]
    fn test_a_disarm_expires_and_the_rearm_takes_a_device_still_there_in() {
        let stick = usb_id("0781", "5583");
        let second = usb_id("0781", "5584");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let (config, baselines, state) =
            usb_pass_fixture(usb_only_config(), DaemonMode::Enforce, &baseline);
        let t0 = BootInstant::now();
        {
            let mut st = state.lock().unwrap();
            st.armed = false;
            st.disarm_until = Some(after(t0, 60));
        }
        let readers = usb_readers(&live);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            t0,
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );
        assert!(
            kills.lock().unwrap().is_empty(),
            "a disarmed pass kills nothing"
        );
        assert!(!state.lock().unwrap().armed, "still disarmed at t0");

        let t1 = after(t0, 61);
        run_poll_pass(
            t1,
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );
        assert!(state.lock().unwrap().armed, "the timeout re-armed it");
        assert!(
            kills.lock().unwrap().is_empty(),
            "the re-arm takes the device still there into the baseline"
        );

        let live_with_second = snapshot_of(&[(&stick, 1), (&second, 1)]);
        let readers = usb_readers(&live_with_second);
        let t2 = after(t0, 62);
        run_poll_pass(
            t2,
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );
        let kills = kills.lock().unwrap();
        assert_eq!(kills.len(), 1, "a device added after the re-arm kills");
        assert!(kills[0].0.starts_with("USB VIOLATION:"));
    }

    #[test]
    fn test_a_kill_queued_from_the_socket_runs_on_the_next_pass() {
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[]);
        let (config, baselines, state) =
            usb_pass_fixture(usb_only_config(), DaemonMode::Enforce, &baseline);
        state.lock().unwrap().kill_pending = Some("from the test socket".to_string());
        let readers = usb_readers(&live);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            BootInstant::now(),
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        let kills = kills.lock().unwrap();
        assert_eq!(kills.len(), 1);
        assert_eq!(
            kills[0].0,
            "RELAY VIOLATION: remote kill from peer: from the test socket",
        );
        assert_eq!(state.lock().unwrap().kill_pending, None, "drained once");
    }

    #[test]
    fn test_a_pass_with_a_recorded_kill_hands_its_start_to_the_kill_function() {
        let (dir, uid) = kill_dir();
        let state = state_in(dir.path(), uid, DaemonMode::Enforce);
        let config = Arc::new(RwLock::new(usb_only_config()));
        let baseline = snapshot_of(&[]);
        let mut bl = empty_baselines();
        bl.usb = Some(baseline.clone());
        let baselines = Arc::new(RwLock::new(bl));
        assert!(socket::handle_kill(&state, &config, "first peer", Some(0)).ok);
        config.write().unwrap().general.dry_run = true;
        let recorded = on_disk(dir.path(), uid)
            .kill
            .expect("a start record holds the kill")
            .started_at();
        let readers = usb_readers(&baseline);
        let calls: RecordedKillCalls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&calls);
        let kill_fn =
            move |_: &config::Config, reason: &str, dry_run: bool, start: kill::KillStart<'_>| {
                log.lock()
                    .unwrap()
                    .push((reason.to_string(), dry_run, start.recorded));
            };
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            BootInstant::now(),
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "one kill");
        assert_eq!(
            calls[0].0,
            "RELAY VIOLATION: remote kill from peer: first peer"
        );
        assert!(!calls[0].1, "a recorded kill is not a dry run");
        assert_eq!(
            calls[0].2,
            Some(recorded),
            "the kill function gets the start the record holds"
        );
    }

    #[test]
    fn test_a_pass_writes_the_kill_start_into_the_start_record() {
        let (dir, uid) = kill_dir();
        let state = state_in(dir.path(), uid, DaemonMode::Enforce);
        let config = Arc::new(RwLock::new(usb_only_config()));
        let stick = usb_id("0781", "5583");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let mut bl = empty_baselines();
        bl.usb = Some(baseline.clone());
        let baselines = Arc::new(RwLock::new(bl));
        let readers = usb_readers(&live);
        assert!(
            on_disk(dir.path(), uid).kill.is_none(),
            "the record is empty before the pass"
        );
        let at = ago(Duration::from_secs(7));
        let reason = "the test's own reason";
        let kill_fn = |_: &config::Config, _: &str, _: bool, start: kill::KillStart<'_>| {
            assert!(
                start.recorded.is_none(),
                "the kill function gets no recorded start"
            );
            (start.record)(at, reason);
        };
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            BootInstant::now(),
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        wait_for("the kill start in the start record", || {
            on_disk(dir.path(), uid).kill.is_some()
        });
        let kill = on_disk(dir.path(), uid)
            .kill
            .expect("the pass wrote the kill start");
        assert_eq!(kill.started_at(), at, "the start is the one the pass got");
        assert_eq!(kill.reason(), reason, "the reason is the one the pass got");
    }

    #[test]
    fn test_a_dry_run_pass_calls_the_kill_function_with_dry_run() {
        let stick = usb_id("0781", "5583");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let mut cfg = usb_only_config();
        cfg.general.dry_run = true;
        let (config, baselines, state) = usb_pass_fixture(cfg, DaemonMode::Enforce, &baseline);
        let readers = usb_readers(&live);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            BootInstant::now(),
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        let kills = kills.lock().unwrap();
        assert_eq!(kills.len(), 1);
        assert!(kills[0].1, "the kill function is told this is a dry run");
        assert!(kills[0].0.starts_with("USB VIOLATION:"));
    }

    #[test]
    fn test_a_sleep_pass_with_nothing_gives_the_inhibitor_back() {
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[]);
        let (config, baselines, state) =
            usb_pass_fixture(usb_only_config(), DaemonMode::Enforce, &baseline);
        let readers = usb_readers(&live);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        wake.on_prepare_for_sleep(true);
        let (mut inhibitor, dropped) = watched_inhibitor();

        run_poll_pass(
            BootInstant::now(),
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        assert!(kills.lock().unwrap().is_empty());
        assert!(inhibitor.is_none(), "nothing to act on before the suspend");
        assert!(
            dropped.load(Ordering::SeqCst),
            "logind got the inhibitor back"
        );
    }

    #[test]
    fn test_a_sleep_pass_that_starts_a_kill_keeps_the_inhibitor() {
        let stick = usb_id("0781", "5583");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let (config, baselines, state) =
            usb_pass_fixture(usb_only_config(), DaemonMode::Enforce, &baseline);
        let readers = usb_readers(&live);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        wake.on_prepare_for_sleep(true);
        let (mut inhibitor, dropped) = watched_inhibitor();

        run_poll_pass(
            BootInstant::now(),
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        assert_eq!(kills.lock().unwrap().len(), 1);
        assert!(
            inhibitor.is_some(),
            "a kill that starts keeps the inhibitor"
        );
        assert!(
            !dropped.load(Ordering::SeqCst),
            "logind did not get it back"
        );
    }

    #[test]
    fn test_a_sleep_pass_in_a_dry_run_gives_the_inhibitor_back() {
        let stick = usb_id("0781", "5583");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let mut cfg = usb_only_config();
        cfg.general.dry_run = true;
        let (config, baselines, state) = usb_pass_fixture(cfg, DaemonMode::Enforce, &baseline);
        let readers = usb_readers(&live);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        wake.on_prepare_for_sleep(true);
        let (mut inhibitor, dropped) = watched_inhibitor();

        run_poll_pass(
            BootInstant::now(),
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        assert_eq!(kills.lock().unwrap().len(), 1);
        assert!(inhibitor.is_none(), "a dry run keeps nothing");
        assert!(
            dropped.load(Ordering::SeqCst),
            "logind got the inhibitor back"
        );
    }

    #[test]
    fn test_a_pass_that_starts_a_kill_holds_the_watchdog_first() {
        let stick = usb_id("0781", "5583");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let (config, baselines, state) =
            usb_pass_fixture(usb_only_config(), DaemonMode::Enforce, &baseline);
        let readers = usb_readers(&live);
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let notify_events = Arc::clone(&events);
        let notify: Arc<NotifyFn> = Arc::new(move |_socket, message, _wait| {
            let name = if message == WATCHDOG_HOLD_FOR_KILL {
                "hold".to_string()
            } else {
                format!("notify:{}", String::from_utf8_lossy(message))
            };
            notify_events.lock().unwrap().push(name);
            Ok(())
        });
        let kill_events = Arc::clone(&events);
        let kill_fn = move |_: &config::Config,
                            _reason: &str,
                            _dry_run: bool,
                            _start: kill::KillStart<'_>| {
            kill_events.lock().unwrap().push("kill".to_string());
        };
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            BootInstant::now(),
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        assert_eq!(
            *events.lock().unwrap(),
            ["hold".to_string(), "kill".to_string()],
            "the watchdog hold goes out before the kill function",
        );
    }

    #[test]
    fn test_a_dry_run_pass_sends_no_watchdog_hold() {
        let stick = usb_id("0781", "5583");
        let baseline = snapshot_of(&[]);
        let live = snapshot_of(&[(&stick, 1)]);
        let mut cfg = usb_only_config();
        cfg.general.dry_run = true;
        let (config, baselines, state) = usb_pass_fixture(cfg, DaemonMode::Enforce, &baseline);
        let readers = usb_readers(&live);
        let (sent, notify) = recording_notify();
        let (kills, kill_fn) = recording_kill();
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            BootInstant::now(),
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        assert_eq!(kills.lock().unwrap().len(), 1);
        assert!(
            !sent
                .lock()
                .unwrap()
                .iter()
                .any(|m| m == WATCHDOG_HOLD_FOR_KILL),
            "a dry run sends no watchdog hold: {:?}",
            sent.lock().unwrap()
        );
    }

    // --- which buses one pass reads, in which order -------------------------

    /// The eight checks of a pass, in the order `poll_once` runs them.
    const PASS_BUSES: [&str; 8] = [
        "usb",
        "thunderbolt",
        "sdcard",
        "power",
        "network",
        "lid",
        "pci",
        "display",
    ];

    /// How the kill reason of each bus in `PASS_BUSES` begins.
    const PASS_VIOLATIONS: [&str; 8] = [
        "USB VIOLATION",
        "THUNDERBOLT VIOLATION",
        "SD CARD VIOLATION",
        "POWER VIOLATION",
        "NETWORK VIOLATION",
        "LID VIOLATION",
        "PCI VIOLATION",
        "DISPLAY VIOLATION",
    ];

    type ReadLog = std::rc::Rc<std::cell::RefCell<Vec<&'static str>>>;

    /// What the network, PCI and display readers were handed, in the order of
    /// their reads: the name of each list and the list, the exact PCI
    /// selectors sorted.
    type ArgLog = std::rc::Rc<std::cell::RefCell<Vec<(&'static str, Vec<String>)>>>;

    /// The reads of one recording pass in their order, its kill calls, and the
    /// state after it.
    type RecordedPass = (
        Vec<&'static str>,
        Vec<(String, bool)>,
        Arc<Mutex<DaemonState>>,
    );

    /// What each reader of a recording pass returns.
    #[derive(Clone)]
    struct PassReadings {
        usb: DeviceSnapshot,
        thunderbolt: ThunderboltSnapshot,
        sdcard: SdCardSnapshot,
        power: PowerState,
        session_locked: Option<bool>,
        network: network::NetworkSnapshot,
        lid: LidState,
        pci: pci::PciSnapshot,
        display: display::DisplaySnapshot,
    }

    fn eth0(link: network::LinkState) -> network::NetworkSnapshot {
        network::NetworkSnapshot::from_map([("eth0".to_string(), link)].into())
    }

    fn pci_of(selectors: &[&str]) -> pci::PciSnapshot {
        pci::PciSnapshot::from_set(selectors.iter().map(|s| s.to_string()).collect())
    }

    /// The readings that match `all_buses_fixture`'s baselines.
    fn quiet_readings() -> PassReadings {
        PassReadings {
            usb: snapshot_of(&[]),
            thunderbolt: ThunderboltSnapshot::from_set(HashSet::new()),
            sdcard: SdCardSnapshot::from_set(HashSet::new()),
            power: PowerState::Ac,
            session_locked: Some(true),
            network: eth0(network::LinkState::Up),
            lid: LidState::Open,
            pci: pci_of(&["0000:00:02.0"]),
            display: display::DisplaySnapshot::from_connectors(vec![attached(
                "DP-1",
                Some(monitor("DEL", 0x4123, 1)),
            )]),
        }
    }

    /// The readings with a change on each bus of `PASS_BUSES` numbered in
    /// `buses`, counted from 1.
    fn readings_with_changes(buses: &[usize]) -> PassReadings {
        let mut r = quiet_readings();
        for &bus in buses {
            match PASS_BUSES[bus - 1] {
                "usb" => r.usb = snapshot_of(&[(&usb_id("0781", "5583"), 1)]),
                "thunderbolt" => {
                    r.thunderbolt = ThunderboltSnapshot::from_set([tb_id("dock")].into())
                }
                "sdcard" => r.sdcard = SdCardSnapshot::from_set([sd_id("0x1234")].into()),
                "power" => r.power = PowerState::Battery,
                "network" => r.network = eth0(network::LinkState::Down),
                "lid" => r.lid = LidState::Closed,
                "pci" => r.pci = pci_of(&["0000:00:02.0", "0000:03:00.0"]),
                "display" => {
                    r.display
                        .connectors
                        .push(attached("HDMI-A-1", Some(monitor("SAM", 0x0f12, 7))));
                }
                other => unreachable!("no bus {other}"),
            }
        }
        r
    }

    /// Readers that write the name of their read into the log and return the
    /// readings handed in. The two capture reads log too, so a pass that
    /// takes a baseline shows it. The network, PCI and display readers also
    /// write what they were handed into a log of their own.
    fn recording_readers(readings: PassReadings) -> (ReadLog, ArgLog, DeviceReaders) {
        let log: ReadLog = Default::default();
        let args: ArgLog = Default::default();
        let logged = |name: &'static str| {
            let log = log.clone();
            move || log.borrow_mut().push(name)
        };
        let handed = |name: &'static str| {
            let args = args.clone();
            move |list: Vec<String>| args.borrow_mut().push((name, list))
        };
        let (r, note) = (readings.clone(), logged("capture usb"));
        let capture_usb = Box::new(move || {
            note();
            Ok((r.usb.clone(), UsbNames::new()))
        });
        let (r, note) = (readings.clone(), logged("usb"));
        let enumerate_usb = Box::new(move || {
            note();
            Ok(r.usb.clone())
        });
        let (r, note) = (readings.clone(), logged("power"));
        let read_power = Box::new(move || {
            note();
            r.power
        });
        let (r, note) = (readings.clone(), logged("lid"));
        let read_lid = Box::new(move || {
            note();
            r.lid
        });
        let (r, note) = (readings.clone(), logged("thunderbolt"));
        let enumerate_thunderbolt = Box::new(move || {
            note();
            Ok(r.thunderbolt.clone())
        });
        let (r, note) = (readings.clone(), logged("sdcard"));
        let enumerate_sdcard = Box::new(move || {
            note();
            Ok(r.sdcard.clone())
        });
        let (r, note) = (readings.clone(), logged("session lock"));
        let session_locked = Box::new(move || {
            note();
            r.session_locked
        });
        let (r, note, hand) = (readings.clone(), logged("network"), handed("interfaces"));
        let enumerate_network = Box::new(move |interfaces: &[String]| {
            note();
            hand(interfaces.to_vec());
            r.network.clone()
        });
        let (r, note) = (readings.clone(), logged("pci"));
        let (hand_ignore, hand_exact) = (handed("pci ignore"), handed("pci exact"));
        let enumerate_pci = Box::new(move |ignore: &[String], exact: &HashSet<String>| {
            note();
            hand_ignore(ignore.to_vec());
            let mut exact: Vec<String> = exact.iter().cloned().collect();
            exact.sort();
            hand_exact(exact);
            Ok(r.pci.clone())
        });
        let (r, note, hand) = (readings, logged("display"), handed("display ignore"));
        let display_snapshot = Box::new(move |ignore: &[String]| {
            note();
            hand(ignore.to_vec());
            r.display.clone()
        });
        let readers = DeviceReaders {
            capture_usb,
            enumerate_usb,
            read_power,
            read_lid,
            enumerate_thunderbolt,
            enumerate_sdcard,
            session_locked,
            enumerate_network,
            enumerate_pci,
            display_snapshot,
        };
        (log, args, readers)
    }

    /// All eight checks on, each with a baseline, so the baseline step of a
    /// pass reads nothing. Every policy kills with no grace, and the power
    /// check asks for a locked session.
    fn all_buses_fixture(mode: DaemonMode, dry_run: bool) -> UsbPassFixture {
        let mut cfg = config::Config::default();
        cfg.general.dry_run = dry_run;
        cfg.general.watch_usb = true;
        cfg.general.watch_thunderbolt = true;
        cfg.general.watch_sdcard = true;
        cfg.general.watch_power = true;
        cfg.general.watch_network = true;
        cfg.general.watch_lid = true;
        cfg.general.watch_pci = true;
        cfg.general.watch_display = true;
        cfg.power.policy = PowerPolicy::AcRequired;
        cfg.power.grace_secs = 0;
        cfg.power.require_locked = true;
        cfg.network.policy = NetworkPolicy::Kill;
        cfg.network.grace_secs = 0;
        cfg.lid.policy = LidPolicy::Kill;
        cfg.lid.grace_secs = 0;
        cfg.pci.policy = PciPolicy::Kill;
        cfg.display.policy = DisplayPolicy::Kill;

        let quiet = quiet_readings();
        let mut bl = empty_baselines();
        bl.usb = Some(quiet.usb);
        bl.thunderbolt = Some(quiet.thunderbolt);
        bl.sdcard = Some(quiet.sdcard);
        bl.power = Some(quiet.power);
        bl.network = Some(quiet.network);
        bl.lid = Some(quiet.lid);
        bl.pci = Some(quiet.pci);
        bl.display = Some(quiet.display);
        (
            Arc::new(RwLock::new(cfg)),
            Arc::new(RwLock::new(bl)),
            Arc::new(Mutex::new(DaemonState::new_for_test(mode))),
        )
    }

    /// One pass at `now` over `all_buses_fixture` with the readings given and
    /// with the bus numbered `switch_off`, counted from 1, switched off.
    /// Returns the reads in the order they came, the kill calls, and the state.
    fn recording_pass(
        now: BootInstant,
        mode: DaemonMode,
        dry_run: bool,
        switch_off: Option<usize>,
        readings: PassReadings,
    ) -> RecordedPass {
        let (config, baselines, state) = all_buses_fixture(mode, dry_run);
        if let Some(bus) = switch_off {
            let g = &mut config.write().unwrap().general;
            match PASS_BUSES[bus - 1] {
                "usb" => g.watch_usb = false,
                "thunderbolt" => g.watch_thunderbolt = false,
                "sdcard" => g.watch_sdcard = false,
                "power" => g.watch_power = false,
                "network" => g.watch_network = false,
                "lid" => g.watch_lid = false,
                "pci" => g.watch_pci = false,
                "display" => g.watch_display = false,
                other => unreachable!("no bus {other}"),
            }
        }
        let (log, _, readers) = recording_readers(readings);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            now,
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        let reads = log.borrow().clone();
        let kills = kills.lock().unwrap().clone();
        (reads, kills, state)
    }

    /// The reads of a pass that stops at bus `k` of `PASS_BUSES`, counted
    /// from 1, because that bus has a change. Power asks for the session lock
    /// only on a reading of battery.
    fn reads_up_to(k: usize) -> Vec<&'static str> {
        let mut reads = PASS_BUSES[..k].to_vec();
        if PASS_BUSES[k - 1] == "power" {
            reads.push("session lock");
        }
        reads
    }

    // Enforce mode kills on the first violation, after the reads these rows
    // list and no later. Task 1 of the poll design pinned the four rows below,
    // and with them the reads that the helpers they rest on log: `PASS_BUSES`,
    // `reads_up_to`, `readings_with_changes`, `all_buses_fixture`,
    // `recording_readers` and `recording_pass`. A later task of that design
    // may add rows here and change those helpers, but neither the four rows
    // nor the reads the helpers log.

    #[test]
    fn test_an_enforce_pass_reads_up_to_the_first_bus_with_a_change_and_kills_once() {
        let now = BootInstant::now();
        for k in 1..=PASS_BUSES.len() {
            let (reads, kills, _) = recording_pass(
                now,
                DaemonMode::Enforce,
                false,
                None,
                readings_with_changes(&[k]),
            );
            assert_eq!(reads, reads_up_to(k), "a change on {}", PASS_BUSES[k - 1]);
            assert_eq!(
                kills.len(),
                1,
                "a change on {}: {kills:?}",
                PASS_BUSES[k - 1]
            );
            assert!(
                kills[0].0.starts_with(PASS_VIOLATIONS[k - 1]),
                "a change on {}: {}",
                PASS_BUSES[k - 1],
                kills[0].0
            );
            assert!(
                !kills[0].1,
                "a change on {}: not a dry run",
                PASS_BUSES[k - 1]
            );
        }
    }

    #[test]
    fn test_an_enforce_pass_with_two_changes_reads_up_to_the_first_and_kills_once() {
        let now = BootInstant::now();
        let (reads, kills, _) = recording_pass(
            now,
            DaemonMode::Enforce,
            false,
            None,
            readings_with_changes(&[3, 6]),
        );
        assert_eq!(reads, reads_up_to(3));
        assert_eq!(kills.len(), 1, "{kills:?}");
        assert!(
            kills[0].0.starts_with("SD CARD VIOLATION"),
            "{}",
            kills[0].0
        );
        assert!(!kills[0].1, "not a dry run");
    }

    #[test]
    fn test_an_enforce_pass_with_no_change_reads_every_bus_and_kills_nothing() {
        let now = BootInstant::now();
        let (reads, kills, _) =
            recording_pass(now, DaemonMode::Enforce, false, None, quiet_readings());
        assert_eq!(reads, PASS_BUSES.to_vec());
        assert!(kills.is_empty(), "{kills:?}");
    }

    #[test]
    fn test_an_enforce_pass_does_not_read_a_bus_that_is_switched_off() {
        let now = BootInstant::now();
        for k in 1..=PASS_BUSES.len() {
            let (reads, kills, _) = recording_pass(
                now,
                DaemonMode::Enforce,
                false,
                Some(k),
                readings_with_changes(&[k]),
            );
            let others: Vec<_> = PASS_BUSES
                .iter()
                .copied()
                .filter(|b| *b != PASS_BUSES[k - 1])
                .collect();
            assert_eq!(reads, others, "{} switched off", PASS_BUSES[k - 1]);
            assert!(
                kills.is_empty(),
                "{} switched off: {kills:?}",
                PASS_BUSES[k - 1]
            );
        }
    }

    /// One pass at now over `fixture`, a fixture of `all_buses_fixture`, with
    /// `readers`. Returns the kill calls of the pass.
    fn pass_on(fixture: &UsbPassFixture, readers: &DeviceReaders) -> Vec<(String, bool)> {
        let (config, baselines, state) = fixture;
        let (kills, kill_fn) = recording_kill();
        let mut inhibitor = None;
        run_poll_pass(
            BootInstant::now(),
            config,
            baselines,
            state,
            readers,
            &kill_fn,
            &mut inhibitor,
            &PollWake::default(),
            &no_notify(),
        );
        kills.lock().unwrap().clone()
    }

    /// The history, newest first, as the device of each entry and its text.
    fn history_of(state: &Arc<Mutex<DaemonState>>) -> Vec<(Option<DeviceRef>, String)> {
        let st = state.lock().unwrap();
        st.violations()
            .map(|(_, v)| (v.id.clone(), v.description.clone()))
            .collect()
    }

    /// `count` USB devices, one of each, with IDs that sort in the order they
    /// are numbered in.
    fn usb_devices(count: usize) -> DeviceSnapshot {
        let ids: Vec<_> = (1..=count)
            .map(|i| usb_id("0781", &format!("{i:04}")))
            .collect();
        snapshot_of(&ids.iter().map(|id| (id, 1)).collect::<Vec<_>>())
    }

    /// Opens a pairing window of a minute on `state`.
    fn open_pairing(state: &Arc<Mutex<DaemonState>>) {
        state.lock().unwrap().pairing = Some(daemon_state::PairingWindow {
            until: BootInstant::now()
                .checked_add(Duration::from_secs(60))
                .unwrap(),
            ttl: None,
        });
    }

    #[test]
    fn test_an_enforce_pass_with_two_new_usb_devices_reads_up_to_usb_and_kills_once() {
        let (stick, phone) = (usb_id("0781", "5583"), usb_id("18d1", "4ee7"));
        let mut readings = readings_with_changes(&[1, 6]);
        readings.usb = snapshot_of(&[(&phone, 1), (&stick, 1)]);
        let (reads, kills, state) = recording_pass(
            BootInstant::now(),
            DaemonMode::Enforce,
            false,
            None,
            readings,
        );

        assert_eq!(reads, reads_up_to(1));
        assert_eq!(kills.len(), 1, "{kills:?}");
        assert!(!kills[0].1, "not a dry run");
        assert_eq!(
            history_of(&state),
            [(Some(DeviceRef::Usb(stick)), kills[0].0.clone())],
            "one entry, for the first by ID"
        );
    }

    #[test]
    fn test_an_enforce_pass_with_two_new_pci_devices_reads_up_to_pci_and_kills_once() {
        let mut readings = readings_with_changes(&[7, 8]);
        readings.pci = pci_of(&["0000:00:02.0", "0000:04:00.0", "0000:03:00.0"]);
        let (reads, kills, state) = recording_pass(
            BootInstant::now(),
            DaemonMode::Enforce,
            false,
            None,
            readings,
        );

        assert_eq!(reads, reads_up_to(7));
        assert_eq!(kills.len(), 1, "{kills:?}");
        assert!(!kills[0].1, "not a dry run");
        assert_eq!(
            history_of(&state),
            [(
                Some(DeviceRef::Pci("0000:03:00.0".to_string())),
                kills[0].0.clone()
            )],
            "one entry, for the first by selector"
        );
    }

    #[test]
    fn test_an_enforce_pass_kills_for_a_removal_before_a_pairing_window_sees_a_new_device() {
        let stick = usb_id("0781", "5583");
        let fixture = all_buses_fixture(DaemonMode::Enforce, false);
        fixture.1.write().unwrap().usb = Some(snapshot_of(&[(&stick, 1)]));
        open_pairing(&fixture.2);
        let (log, _, readers) = recording_readers(readings_with_changes(&[2]));

        let kills = pass_on(&fixture, &readers);

        assert_eq!(*log.borrow(), reads_up_to(1));
        assert_eq!(kills.len(), 1, "{kills:?}");
        assert!(
            kills[0].0.starts_with("USB VIOLATION: device removed"),
            "{}",
            kills[0].0
        );
        assert!(!kills[0].1, "not a dry run");
        let st = fixture.2.lock().unwrap();
        assert!(st.pairing.is_some(), "the window is still open");
        assert!(st.allowances.is_empty(), "nothing was admitted");
    }

    #[test]
    fn test_a_pairing_window_admits_the_first_of_two_new_devices_and_the_second_kills() {
        let (stick, phone) = (usb_id("0781", "5583"), usb_id("18d1", "4ee7"));
        let fixture = all_buses_fixture(DaemonMode::Enforce, false);
        open_pairing(&fixture.2);
        let mut readings = quiet_readings();
        readings.usb = snapshot_of(&[(&stick, 1), (&phone, 1)]);
        let (log, _, readers) = recording_readers(readings);

        let kills = pass_on(&fixture, &readers);

        assert_eq!(*log.borrow(), reads_up_to(1));
        assert_eq!(kills.len(), 1, "{kills:?}");
        assert!(kills[0].0.contains("18d1:4ee7"), "{}", kills[0].0);
        assert!(!kills[0].1, "not a dry run");
        let st = fixture.2.lock().unwrap();
        assert!(st.pairing.is_none(), "the window closed");
        let allowed: Vec<_> = st.allowances.iter().map(|a| a.id.clone()).collect();
        assert_eq!(allowed, [DeviceRef::Usb(stick)]);
    }

    #[test]
    fn test_a_switch_to_enforce_in_the_middle_of_a_pass_kills_for_the_next_violation() {
        let fixture = all_buses_fixture(DaemonMode::Learn, false);
        let (log, _, mut readers) = recording_readers(readings_with_changes(&[1, 6]));
        let state = Arc::clone(&fixture.2);
        let read_lid = readers.read_lid;
        readers.read_lid = Box::new(move || {
            state.lock().unwrap().mode = DaemonMode::Enforce;
            read_lid()
        });

        let kills = pass_on(&fixture, &readers);

        assert_eq!(*log.borrow(), reads_up_to(6));
        assert_eq!(kills.len(), 1, "{kills:?}");
        assert!(kills[0].0.starts_with("LID VIOLATION"), "{}", kills[0].0);
        assert!(!kills[0].1, "a real kill");
        assert_eq!(
            fixture.2.lock().unwrap().violations_logged,
            1,
            "the USB device was counted in learn mode"
        );
    }

    #[test]
    fn test_an_enforce_pass_hands_the_readers_the_lists_of_the_config() {
        let fixture = all_buses_fixture(DaemonMode::Enforce, false);
        {
            let mut cfg = fixture.0.write().unwrap();
            cfg.network.interfaces = vec!["eth0".to_string()];
            cfg.pci.ignore = vec!["0000:00:1f".to_string(), "0000:00:14.0".to_string()];
            cfg.display.ignore = vec!["eDP-1".to_string()];
        }
        let (log, args, readers) = recording_readers(quiet_readings());

        let kills = pass_on(&fixture, &readers);

        assert!(kills.is_empty(), "{kills:?}");
        assert_eq!(*log.borrow(), PASS_BUSES.to_vec());
        let list = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            *args.borrow(),
            [
                ("interfaces", list(&["eth0"])),
                ("pci ignore", list(&["0000:00:1f"])),
                ("pci exact", list(&["0000:00:14.0"])),
                ("display ignore", list(&["eDP-1"])),
            ]
        );
    }

    #[test]
    fn test_a_pci_check_without_a_baseline_reads_nothing() {
        let (config, baselines, state) = all_buses_fixture(DaemonMode::Enforce, false);
        baselines.write().unwrap().pci = None;
        let found = check_pci_violation_with(
            |_, _| panic!("no PCI baseline, so no PCI read"),
            &config,
            &baselines,
            &state,
            BootInstant::now(),
        );
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn test_a_display_check_without_a_baseline_reads_nothing() {
        let (config, baselines, state) = all_buses_fixture(DaemonMode::Enforce, false);
        baselines.write().unwrap().display = None;
        let found = check_display_violation_with(
            |_| panic!("no display baseline, so no display read"),
            &config,
            &baselines,
            &state,
            BootInstant::now(),
        );
        assert!(found.is_empty(), "{found:?}");
    }

    // Learn mode and a dry run read every bus, whatever bus has a change.

    /// The reads of a pass that reads every bus, with a change on each bus of
    /// `PASS_BUSES` numbered in `changed`, counted from 1. Power asks for the
    /// session lock only on a reading of battery.
    fn reads_of_every_bus(changed: &[usize]) -> Vec<&'static str> {
        let mut reads = Vec::new();
        for (i, bus) in PASS_BUSES.into_iter().enumerate() {
            reads.push(bus);
            if bus == "power" && changed.contains(&(i + 1)) {
                reads.push("session lock");
            }
        }
        reads
    }

    #[test]
    fn test_a_learn_mode_pass_reads_every_bus_whatever_bus_has_a_change() {
        let now = BootInstant::now();
        for k in 1..=PASS_BUSES.len() {
            let (reads, kills, state) = recording_pass(
                now,
                DaemonMode::Learn,
                false,
                None,
                readings_with_changes(&[k]),
            );
            assert_eq!(
                reads,
                reads_of_every_bus(&[k]),
                "a change on {}",
                PASS_BUSES[k - 1]
            );
            assert!(
                kills.is_empty(),
                "a change on {}: {kills:?}",
                PASS_BUSES[k - 1]
            );
            assert_eq!(
                state.lock().unwrap().violations_logged,
                1,
                "a change on {}",
                PASS_BUSES[k - 1]
            );
        }
    }

    #[test]
    fn test_a_learn_mode_pass_with_two_changes_reads_every_bus_and_logs_both() {
        let now = BootInstant::now();
        let (reads, kills, state) = recording_pass(
            now,
            DaemonMode::Learn,
            false,
            None,
            readings_with_changes(&[3, 6]),
        );
        assert_eq!(reads, reads_of_every_bus(&[3, 6]));
        assert!(kills.is_empty(), "{kills:?}");
        assert_eq!(state.lock().unwrap().violations_logged, 2);
    }

    #[test]
    fn test_a_learn_mode_pass_with_no_change_reads_every_bus() {
        let now = BootInstant::now();
        let (reads, kills, state) =
            recording_pass(now, DaemonMode::Learn, false, None, quiet_readings());
        assert_eq!(reads, PASS_BUSES.to_vec());
        assert!(kills.is_empty(), "{kills:?}");
        assert_eq!(state.lock().unwrap().violations_logged, 0);
    }

    #[test]
    fn test_a_dry_run_pass_reads_every_bus_whatever_bus_has_a_change() {
        let now = BootInstant::now();
        for k in 1..=PASS_BUSES.len() {
            let (reads, kills, _) = recording_pass(
                now,
                DaemonMode::Enforce,
                true,
                None,
                readings_with_changes(&[k]),
            );
            assert_eq!(
                reads,
                reads_of_every_bus(&[k]),
                "a change on {}",
                PASS_BUSES[k - 1]
            );
            assert_eq!(
                kills.len(),
                1,
                "a change on {}: {kills:?}",
                PASS_BUSES[k - 1]
            );
            assert!(
                kills[0].0.starts_with(PASS_VIOLATIONS[k - 1]),
                "a change on {}: {}",
                PASS_BUSES[k - 1],
                kills[0].0
            );
            assert!(kills[0].1, "a change on {}: a dry run", PASS_BUSES[k - 1]);
        }
    }

    #[test]
    fn test_a_dry_run_pass_with_two_changes_reads_every_bus_and_simulates_one_kill() {
        let now = BootInstant::now();
        let (reads, kills, _) = recording_pass(
            now,
            DaemonMode::Enforce,
            true,
            None,
            readings_with_changes(&[3, 6]),
        );
        assert_eq!(reads, reads_of_every_bus(&[3, 6]));
        assert_eq!(kills.len(), 1, "{kills:?}");
        assert!(
            kills[0].0.starts_with("SD CARD VIOLATION"),
            "{}",
            kills[0].0
        );
        assert!(kills[0].1, "a dry run");
    }

    #[test]
    fn test_a_dry_run_pass_with_no_change_reads_every_bus() {
        let now = BootInstant::now();
        let (reads, kills, _) =
            recording_pass(now, DaemonMode::Enforce, true, None, quiet_readings());
        assert_eq!(reads, PASS_BUSES.to_vec());
        assert!(kills.is_empty(), "{kills:?}");
    }

    #[test]
    fn test_learn_mode_logs_each_change_once_and_keeps_them_in_the_order_of_the_pass() {
        let fixture = all_buses_fixture(DaemonMode::Learn, false);
        let (_, _, readers) = recording_readers(readings_with_changes(&[1, 4, 7]));

        for pass in ["first", "second"] {
            let kills = pass_on(&fixture, &readers);
            assert!(kills.is_empty(), "{pass} pass: {kills:?}");
            assert_eq!(
                fixture.2.lock().unwrap().violations_logged,
                3,
                "{pass} pass"
            );
        }

        let history = history_of(&fixture.2);
        assert_eq!(history.len(), 3, "{history:?}");
        for ((_, text), start) in
            history
                .iter()
                .zip(["USB VIOLATION", "POWER VIOLATION", "PCI VIOLATION"])
        {
            assert!(text.starts_with(start), "{history:?}");
        }
    }

    #[test]
    fn test_two_usb_devices_that_stand_through_three_learn_passes_are_logged_once() {
        let fixture = all_buses_fixture(DaemonMode::Learn, false);
        let mut readings = quiet_readings();
        readings.usb = usb_devices(2);
        let (_, _, readers) = recording_readers(readings);

        for _ in 0..3 {
            assert!(pass_on(&fixture, &readers).is_empty());
        }

        assert_eq!(fixture.2.lock().unwrap().violations_logged, 2);
        assert_eq!(history_of(&fixture.2).len(), 2);
    }

    #[test]
    fn test_a_dry_run_simulates_one_kill_per_pass_that_finds_something_new() {
        let fixture = all_buses_fixture(DaemonMode::Enforce, true);
        let (_, _, readers) = recording_readers(readings_with_changes(&[1, 3, 7]));

        let mut kills = pass_on(&fixture, &readers);
        assert_eq!(kills.len(), 1, "{kills:?}");
        assert!(kills[0].0.starts_with("USB VIOLATION"), "{}", kills[0].0);
        assert!(kills[0].1, "a dry run");

        kills.extend(pass_on(&fixture, &readers));
        assert_eq!(
            kills.len(),
            1,
            "the second pass finds nothing new: {kills:?}"
        );

        let (_, _, readers) = recording_readers(readings_with_changes(&[1, 3, 7, 8]));
        kills.extend(pass_on(&fixture, &readers));
        assert_eq!(kills.len(), 2, "{kills:?}");
        assert!(
            kills[1].0.starts_with("DISPLAY VIOLATION"),
            "{}",
            kills[1].0
        );
        assert!(kills[1].1, "a dry run");
        assert_eq!(history_of(&fixture.2).len(), 4);
    }

    #[test]
    fn test_a_check_hands_over_eight_violations_and_counts_the_rest() {
        let fixture = all_buses_fixture(DaemonMode::Learn, false);
        let mut readings = quiet_readings();

        readings.usb = usb_devices(9);
        let (_, _, readers) = recording_readers(readings.clone());
        assert!(pass_on(&fixture, &readers).is_empty());
        {
            let st = fixture.2.lock().unwrap();
            assert_eq!(st.violations_logged, 8);
            assert_eq!(st.last_pass.len(), 8);
            assert_eq!(st.unlisted, [("usb", 1)]);
        }

        readings.usb = usb_devices(10);
        let (_, _, readers) = recording_readers(readings);
        assert!(pass_on(&fixture, &readers).is_empty());
        let st = fixture.2.lock().unwrap();
        assert_eq!(st.violations_logged, 8, "the first eight stand");
        assert_eq!(st.unlisted, [("usb", 2)]);
    }

    #[test]
    fn test_policy_monitor_takes_every_change_into_the_baseline_and_hands_over_nothing() {
        let fixture = all_buses_fixture(DaemonMode::Enforce, false);
        {
            let mut cfg = fixture.0.write().unwrap();
            cfg.pci.policy = PciPolicy::Monitor;
            cfg.display.policy = DisplayPolicy::Monitor;
        }
        let mut readings = readings_with_changes(&[8]);
        readings.pci = pci_of(&["0000:03:00.0", "0000:04:00.0"]);
        let (log, _, readers) = recording_readers(readings.clone());

        let kills = pass_on(&fixture, &readers);

        assert!(kills.is_empty(), "{kills:?}");
        assert_eq!(*log.borrow(), PASS_BUSES.to_vec());
        let bl = fixture.1.read().unwrap();
        assert_eq!(
            bl.pci,
            Some(readings.pci),
            "three changes, one new baseline"
        );
        assert_eq!(bl.display, Some(readings.display));
        let st = fixture.2.lock().unwrap();
        assert!(st.last_pass.is_empty(), "no violation was handled");
        assert_eq!(st.violations().count(), 0);
    }

    /// A real kill writes no line between the decision and the kill function,
    /// also when its bus has more changes than a check lists. The count is
    /// kept all the same.
    #[test]
    fn test_a_real_kill_with_nine_new_devices_logs_nothing_before_the_kill_function() {
        const NAME: &str =
            "tests::test_a_real_kill_with_nine_new_devices_logs_nothing_before_the_kill_function";
        if child_dir(NAME).is_some() {
            let records = install_recording_log(None);
            let (config, baselines, state) = all_buses_fixture(DaemonMode::Enforce, false);
            let mut readings = quiet_readings();
            readings.usb = usb_devices(9);
            let (_, _, readers) = recording_readers(readings);
            let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
            let kill_fn = {
                let records = Arc::clone(&records);
                let calls = Arc::clone(&calls);
                move |_: &config::Config, reason: &str, dry_run: bool, _: kill::KillStart<'_>| {
                    let logged: Vec<String> = records
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|r| r.message.clone())
                        .collect();
                    calls
                        .lock()
                        .unwrap()
                        .push((reason.to_string(), dry_run, logged));
                }
            };
            let mut inhibitor = None;

            run_poll_pass(
                BootInstant::now(),
                &config,
                &baselines,
                &state,
                &readers,
                &kill_fn,
                &mut inhibitor,
                &PollWake::default(),
                &no_notify(),
            );

            let calls = calls.lock().unwrap();
            assert_eq!(calls.len(), 1, "{calls:?}");
            let (reason, dry_run, logged) = &calls[0];
            assert!(reason.starts_with("USB VIOLATION"), "{reason}");
            assert!(!dry_run, "a real kill");
            assert!(
                logged.is_empty(),
                "lines before the kill function: {logged:?}"
            );
            let records = records.lock().unwrap();
            assert!(
                !records.iter().any(|r| r.message.contains("not listed")),
                "a pass that ends in a real kill logs no count line: {records:?}"
            );
            assert_eq!(state.lock().unwrap().unlisted, [("usb", 1)]);
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut child = spawn_child(NAME, dir.path());
        let status = child.wait();
        assert!(status.success(), "child: {status}");
    }

    /// With policy `monitor` the PCI check logs each change of its list on a
    /// line of its own.
    #[test]
    fn test_policy_monitor_logs_each_pci_change_on_a_line_of_its_own() {
        const NAME: &str = "tests::test_policy_monitor_logs_each_pci_change_on_a_line_of_its_own";
        if child_dir(NAME).is_some() {
            let records = install_recording_log(None);
            let fixture = all_buses_fixture(DaemonMode::Enforce, false);
            fixture.0.write().unwrap().pci.policy = PciPolicy::Monitor;
            let mut readings = quiet_readings();
            readings.pci = pci_of(&["0000:03:00.0", "0000:04:00.0"]);
            let (_, _, readers) = recording_readers(readings.clone());

            let kills = pass_on(&fixture, &readers);

            assert!(kills.is_empty(), "{kills:?}");
            let records = records.lock().unwrap();
            let lines: Vec<_> = records
                .iter()
                .filter(|r| r.message.starts_with("PCI change:"))
                .map(|r| r.message.as_str())
                .collect();
            assert_eq!(lines.len(), 3, "{lines:?}");
            for selector in ["0000:00:02.0", "0000:03:00.0", "0000:04:00.0"] {
                assert_eq!(
                    lines.iter().filter(|l| l.contains(selector)).count(),
                    1,
                    "{selector}: {lines:?}"
                );
            }
            assert_eq!(fixture.1.read().unwrap().pci, Some(readings.pci));
            let st = fixture.2.lock().unwrap();
            assert!(st.last_pass.is_empty(), "no violation was handled");
            assert_eq!(st.violations().count(), 0);
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut child = spawn_child(NAME, dir.path());
        let status = child.wait();
        assert!(status.success(), "child: {status}");
    }

    /// The count line says `change` for 1 and `changes` for more, and a
    /// count that stays logs nothing.
    #[test]
    fn test_learn_mode_logs_the_count_of_changes_not_listed_when_it_changes() {
        const NAME: &str =
            "tests::test_learn_mode_logs_the_count_of_changes_not_listed_when_it_changes";
        if child_dir(NAME).is_some() {
            let records = install_recording_log(None);
            let fixture = all_buses_fixture(DaemonMode::Learn, false);
            let counted = || {
                records
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|r| r.message.contains("not listed"))
                    .map(|r| {
                        assert_eq!(r.level, log::Level::Warn, "{}", r.message);
                        r.message.clone()
                    })
                    .collect::<Vec<_>>()
            };
            const ONE: &str = "USB: 1 more change not listed";
            const TWO: &str = "USB: 2 more changes not listed";
            let mut readings = quiet_readings();

            readings.usb = usb_devices(9);
            let (_, _, readers) = recording_readers(readings.clone());
            assert!(pass_on(&fixture, &readers).is_empty());
            assert_eq!(counted(), [ONE]);

            readings.usb = usb_devices(10);
            let (_, _, readers) = recording_readers(readings);
            assert!(pass_on(&fixture, &readers).is_empty());
            assert_eq!(counted(), [ONE, TWO]);

            assert!(pass_on(&fixture, &readers).is_empty());
            assert_eq!(counted(), [ONE, TWO], "the same 10 log no count line");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut child = spawn_child(NAME, dir.path());
        let status = child.wait();
        assert!(status.success(), "child: {status}");
    }

    #[test]
    fn test_poll_baselines_on_rearm_logs_the_waiting_checks() {
        let cfg = power_and_lid_config(PowerPolicy::AcRequired, LidPolicy::Kill);
        let config = Arc::new(RwLock::new(cfg));
        let baselines = Arc::new(RwLock::new(empty_baselines()));
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));

        let waiting = poll_baselines(
            || unreachable!("USB is not watched"),
            (|| PowerState::Battery, || LidState::Closed),
            &config,
            &baselines,
            &state,
            true,
            &mut BaselineFailures::default(),
            BootInstant::now(),
        );

        assert_eq!(
            waiting,
            [power_waits(PowerPolicy::AcRequired), LID_WAITS.to_string(),],
            "a re-arm capture logs both checks it leaves waiting",
        );
    }

    #[test]
    fn test_a_disarmed_pass_saves_state_and_resets_the_start_count() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = std::fs::metadata(dir.path()).unwrap().uid();
        let boot = || Ok(Some(plugkill_core::persist::BootId::from_bytes([9; 16])));
        let persist = daemon_state::Persist::begin(dir.path(), uid, boot());
        assert_eq!(persist.starts(), 1, "the start is counted");
        let mut st = DaemonState::new(DaemonMode::Enforce, PathBuf::new(), persist);
        st.armed = false;
        let now = BootInstant::now();
        st.disarm_until = Some(after(now, 60));
        let state = Arc::new(Mutex::new(st));
        let baseline = snapshot_of(&[]);
        let mut bl = empty_baselines();
        bl.usb = Some(baseline.clone());
        let config = Arc::new(RwLock::new(usb_only_config()));
        let baselines = Arc::new(RwLock::new(bl));
        let readers = usb_readers(&baseline);
        let (kills, kill_fn) = recording_kill();
        let notify = no_notify();
        let wake = PollWake::default();
        let mut inhibitor = None;

        run_poll_pass(
            now,
            &config,
            &baselines,
            &state,
            &readers,
            &kill_fn,
            &mut inhibitor,
            &wake,
            &notify,
        );

        assert!(kills.lock().unwrap().is_empty());
        assert!(
            state.lock().unwrap().not_saved().is_none(),
            "the skip path saves the state"
        );
        let on_disk =
            plugkill_core::persist::load_start_record(dir.path(), uid, boot().unwrap().as_ref())
                .unwrap()
                .expect("a start record");
        assert_eq!(
            on_disk.starts, 0,
            "the skip path sets the count of starts back to zero"
        );
    }

    #[cfg(target_os = "linux")]
    const FAILED_INHIBITOR_TEXT: &str =
        "failed to acquire sleep inhibitor; lid close may not be detected before suspend";
    #[cfg(not(target_os = "linux"))]
    const FAILED_INHIBITOR_TEXT: &str = "no sleep inhibitor on FreeBSD; set hw.acpi.lid_switch_state=NONE so lid close is seen before suspend";

    #[cfg(target_os = "linux")]
    const FIRST_FAILED_INHIBITOR_LEVEL: log::Level = log::Level::Warn;
    #[cfg(not(target_os = "linux"))]
    const FIRST_FAILED_INHIBITOR_LEVEL: log::Level = log::Level::Info;

    /// A disarmed pass with lid watching on, a stand-in for logind and a
    /// monotonic clock the test sets. A disarmed pass runs no checks, so no
    /// test here reaches the real logind.
    struct RetryRig {
        config: Arc<RwLock<config::Config>>,
        baselines: Arc<RwLock<Baselines>>,
        state: Arc<Mutex<DaemonState>>,
        readers: DeviceReaders,
        wake: PollWake,
        inhibitor: Option<WatchedInhibitor>,
        retry: InhibitorRetry,
        take_calls: Arc<std::sync::atomic::AtomicUsize>,
        grant: Arc<AtomicBool>,
        t_boot: BootInstant,
        t0: Instant,
    }

    impl RetryRig {
        fn new(watch_lid: bool) -> Self {
            let mut cfg = usb_only_config();
            cfg.general.watch_lid = watch_lid;
            let baseline = snapshot_of(&[]);
            let mut bl = empty_baselines();
            bl.usb = Some(baseline.clone());
            bl.lid = Some(LidState::Open);
            let t_boot = BootInstant::now();
            let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
            st.armed = false;
            st.disarm_until = Some(after(t_boot, 3600));
            Self {
                config: Arc::new(RwLock::new(cfg)),
                baselines: Arc::new(RwLock::new(bl)),
                state: Arc::new(Mutex::new(st)),
                readers: usb_readers(&baseline),
                wake: PollWake::default(),
                inhibitor: None,
                retry: InhibitorRetry::default(),
                take_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                grant: Arc::new(AtomicBool::new(false)),
                t_boot,
                t0: Instant::now(),
            }
        }

        fn at(&self, secs: u64) -> Instant {
            self.t0 + Duration::from_secs(secs)
        }

        fn calls(&self) -> usize {
            self.take_calls.load(Ordering::SeqCst)
        }

        fn pass_at(&mut self, monotonic_now: Instant) -> Duration {
            let calls = Arc::clone(&self.take_calls);
            let grant = Arc::clone(&self.grant);
            let take = move |_failed_before| {
                calls.fetch_add(1, Ordering::SeqCst);
                if grant.load(Ordering::SeqCst) {
                    let (held, _) = watched_inhibitor();
                    held
                } else {
                    None
                }
            };
            let notify = no_notify();
            let (_, kill_fn) = recording_kill();
            run_poll_pass_with(
                self.t_boot,
                monotonic_now,
                &self.config,
                &self.baselines,
                &self.state,
                &self.readers,
                &kill_fn,
                &mut self.inhibitor,
                &mut self.retry,
                &self.wake,
                &notify,
                &take,
            )
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_a_pass_retries_a_failed_take_after_a_resume_thirty_seconds_later() {
        let mut rig = RetryRig::new(true);
        rig.wake.on_prepare_for_sleep(false);
        let t = rig.at(0);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 1);
        assert!(rig.inhibitor.is_none());

        let t = rig.at(29);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 1, "not due yet");
        assert!(rig.inhibitor.is_none());

        rig.grant.store(true, Ordering::SeqCst);
        let t = rig.at(30);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 2);
        assert!(rig.inhibitor.is_some(), "holds the inhibitor again");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn test_without_a_sleep_inhibitor_a_failed_take_schedules_no_retry() {
        let mut rig = RetryRig::new(true);
        rig.wake.on_prepare_for_sleep(false);
        let t = rig.at(0);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 1);
        assert!(rig.inhibitor.is_none());

        rig.grant.store(true, Ordering::SeqCst);
        let t = rig.at(60);
        rig.pass_at(t);
        assert_eq!(
            rig.calls(),
            1,
            "a failed take sets no retry where there is no inhibitor to get"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_a_failed_take_at_start_is_tried_again_thirty_seconds_later() {
        let mut rig = RetryRig::new(true);
        let t0 = rig.t0;
        let calls = Arc::clone(&rig.take_calls);
        let (inhibitor, line) = start_lid_watch(
            &mut rig.retry,
            t0,
            |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                None::<WatchedInhibitor>
            },
            || {},
        );
        assert!(inhibitor.is_none());
        let line = line.expect("a failed try logs");
        assert_eq!(line.level, FIRST_FAILED_INHIBITOR_LEVEL);
        assert_eq!(line.text, FAILED_INHIBITOR_TEXT);
        assert_eq!(rig.calls(), 1);

        let t = rig.at(29);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 1, "not due yet");
        rig.grant.store(true, Ordering::SeqCst);
        let t = rig.at(30);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 2);
        assert!(rig.inhibitor.is_some());
    }

    #[test]
    fn test_no_pass_asks_while_a_suspend_is_running() {
        let mut rig = RetryRig::new(true);
        rig.wake.on_prepare_for_sleep(false);
        let t = rig.at(0);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 1, "a failed try sets the retry time");

        rig.grant.store(true, Ordering::SeqCst);
        rig.wake.on_prepare_for_sleep(true);
        let t = rig.at(60);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 1, "not after more than 30 seconds either");
        assert!(rig.inhibitor.is_none());
    }

    #[test]
    fn test_the_pass_that_gives_the_inhibitor_back_does_not_take_it_again() {
        let mut rig = RetryRig::new(true);
        rig.grant.store(true, Ordering::SeqCst);
        rig.retry.next_try = Some(rig.t0);
        let (held, dropped) = watched_inhibitor();
        rig.inhibitor = held;
        rig.wake.on_prepare_for_sleep(true);
        let t = rig.at(0);
        rig.pass_at(t);
        assert!(rig.inhibitor.is_none());
        assert!(
            dropped.load(Ordering::SeqCst),
            "the inhibitor was given back"
        );
        assert_eq!(rig.calls(), 0, "and not asked for again on that pass");
    }

    #[test]
    fn test_a_suspend_that_ends_without_a_resume_is_retried_thirty_seconds_later() {
        let mut rig = RetryRig::new(true);
        rig.grant.store(true, Ordering::SeqCst);
        rig.wake.on_prepare_for_sleep(true);
        let t = rig.at(0);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 0);

        assert!(rig.wake.on_watch_lost());
        let t = rig.at(1);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 0, "no try at once");
        assert!(rig.inhibitor.is_none());

        let t = rig.at(30);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 0, "not before 30 seconds after the end");
        let t = rig.at(31);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 1);
        assert!(rig.inhibitor.is_some());
    }

    #[test]
    fn test_no_pass_asks_without_watch_lid_or_while_holding_one() {
        let mut off = RetryRig::new(false);
        off.grant.store(true, Ordering::SeqCst);
        off.retry.next_try = Some(off.t0);
        off.wake.on_prepare_for_sleep(false);
        let t = off.at(0);
        off.pass_at(t);
        assert_eq!(off.calls(), 0);
        assert!(off.inhibitor.is_none());

        let mut held = RetryRig::new(true);
        held.grant.store(true, Ordering::SeqCst);
        held.retry.next_try = Some(held.t0);
        held.inhibitor = watched_inhibitor().0;
        let t = held.at(0);
        held.pass_at(t);
        assert_eq!(held.calls(), 0);
        assert!(held.inhibitor.is_some());
    }

    #[test]
    fn test_one_warning_for_an_outage_then_info_on_recovery() {
        let mut inhibitor: Option<WatchedInhibitor> = None;
        let mut retry = InhibitorRetry::default();
        let t0 = Instant::now();
        let seen = RefCell::new(Vec::new());
        let first = retry_sleep_inhibitor(
            &mut inhibitor,
            &mut retry,
            t0,
            true,
            true,
            false,
            false,
            false,
            |quiet| {
                seen.borrow_mut().push(quiet);
                None
            },
        )
        .expect("a failed try");
        assert_eq!(first.level, FIRST_FAILED_INHIBITOR_LEVEL);
        assert_eq!(first.text, FAILED_INHIBITOR_TEXT);

        let second = retry_sleep_inhibitor(
            &mut inhibitor,
            &mut retry,
            t0 + Duration::from_secs(30),
            true,
            true,
            false,
            false,
            false,
            |quiet| {
                seen.borrow_mut().push(quiet);
                None
            },
        )
        .expect("a later failed try");
        assert_eq!(second.level, log::Level::Debug);
        assert_eq!(second.text, first.text);

        let (held, _) = watched_inhibitor();
        let third = retry_sleep_inhibitor(
            &mut inhibitor,
            &mut retry,
            t0 + Duration::from_secs(60),
            true,
            true,
            false,
            false,
            false,
            |quiet| {
                seen.borrow_mut().push(quiet);
                held
            },
        )
        .expect("the recovery");
        assert_eq!(third.level, log::Level::Info);
        assert!(third.text.contains("again"), "{}", third.text);
        assert!(inhibitor.is_some());
        assert!(!retry.failed);
        assert_eq!(seen.into_inner(), [false, true, true]);
    }

    #[test]
    fn test_a_pass_asks_for_the_inhibitor_when_the_retry_time_has_come() {
        let mut rig = RetryRig::new(true);
        rig.grant.store(true, Ordering::SeqCst);
        rig.retry.next_try = Some(rig.t0);
        let t = rig.at(0);
        rig.pass_at(t);
        assert_eq!(rig.calls(), 1, "the pass asked logind");
        assert!(rig.inhibitor.is_some(), "and holds the inhibitor");
    }

    #[test]
    fn test_start_asks_for_the_inhibitor_before_the_delay_warning() {
        let events = RefCell::new(Vec::new());
        let mut retry = InhibitorRetry::default();
        let (inhibitor, line) = start_lid_watch(
            &mut retry,
            Instant::now(),
            |_| {
                events.borrow_mut().push("take");
                None::<WatchedInhibitor>
            },
            || events.borrow_mut().push("warn"),
        );
        assert!(inhibitor.is_none());
        assert_eq!(
            line.expect("a failed try logs").level,
            FIRST_FAILED_INHIBITOR_LEVEL
        );
        assert_eq!(events.into_inner(), ["take", "warn"]);
    }

    #[test]
    fn test_a_suspend_ended_by_the_clocks_reports_ended() {
        let wake = PollWake::default();
        wake.on_prepare_for_sleep_at(true, at(1, 0));
        let (suspends, ended) = wake.take_suspends(at(2, 0));
        assert!(suspends.running.is_some());
        assert!(!ended);
        let (suspends, ended) = wake.take_suspends(at(2, 2));
        assert!(suspends.running.is_none());
        assert!(ended);
        assert!(!wake.take_suspends(at(2, 2)).1);
        wake.on_prepare_for_sleep_at(true, at(10, 0));
        assert!(
            !wake.take_suspends(at(11, 0)).1,
            "a new suspend clears the old end"
        );
    }
}
