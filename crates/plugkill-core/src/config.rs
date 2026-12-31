use crate::error::Error;
use log::warn;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub mod emit;

#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub whitelist: WhitelistConfig,
    #[serde(default)]
    pub destruction: DestructionConfig,
    #[serde(default)]
    pub commands: CommandsConfig,
    #[serde(default)]
    pub thunderbolt_whitelist: ThunderboltWhitelistConfig,
    #[serde(default)]
    pub sdcard_whitelist: SdCardWhitelistConfig,
    #[serde(default)]
    pub power: PowerConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub lid: LidConfig,
    #[serde(default)]
    pub pci: PciConfig,
    #[serde(default)]
    pub display: DisplayConfig,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeneralConfig {
    #[serde(default = "default_sleep_ms")]
    pub sleep_ms: u64,
    #[serde(default = "default_log_file")]
    pub log_file: PathBuf,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default = "default_true")]
    pub watch_usb: bool,
    #[serde(default = "default_true")]
    pub watch_thunderbolt: bool,
    #[serde(default = "default_true")]
    pub watch_sdcard: bool,
    #[serde(default)]
    pub watch_power: bool,
    #[serde(default)]
    pub watch_network: bool,
    #[serde(default)]
    pub watch_lid: bool,
    #[serde(default)]
    pub watch_pci: bool,
    #[serde(default)]
    pub watch_display: bool,
    /// Whether `disarm`, `learn` and `reload` must authenticate through polkit.
    /// Off by default: a daemon that starts refusing disarm after an upgrade,
    /// on a machine with no polkit agent, is a regression.
    #[serde(default)]
    pub require_auth: bool,
    /// plugkill-relay's notify socket. When set, the kill sequence tells the
    /// relay before any destruction so it can warn the peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_socket: Option<PathBuf>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            sleep_ms: default_sleep_ms(),
            log_file: default_log_file(),
            dry_run: false,
            watch_usb: true,
            watch_thunderbolt: true,
            watch_sdcard: true,
            watch_power: false,
            watch_network: false,
            watch_lid: false,
            watch_pci: false,
            watch_display: false,
            require_auth: false,
            relay_socket: None,
        }
    }
}

fn default_sleep_ms() -> u64 {
    250
}

fn default_log_file() -> PathBuf {
    PathBuf::from("/var/log/plugkill/plugkill.log")
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WhitelistConfig {
    #[serde(default)]
    pub devices: Vec<WhitelistEntry>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WhitelistEntry {
    pub vendor_id: String,
    pub product_id: String,
    #[serde(default = "default_count")]
    pub count: u32,
}

fn default_count() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DestructionConfig {
    #[serde(default)]
    pub files_to_remove: Vec<PathBuf>,
    #[serde(default)]
    pub folders_to_remove: Vec<PathBuf>,
    #[serde(default)]
    pub melt_self: bool,
    #[serde(default = "default_true")]
    pub do_sync: bool,
    #[serde(default)]
    pub do_wipe_swap: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_device: Option<String>,
    /// Seconds from the start of a kill until the machine is powered off,
    /// whatever the sequence is doing by then. 0 switches the deadline off.
    #[serde(default = "default_deadline_secs")]
    pub deadline_secs: u64,
}

impl Default for DestructionConfig {
    fn default() -> Self {
        Self {
            files_to_remove: Vec::new(),
            folders_to_remove: Vec::new(),
            melt_self: false,
            do_sync: true,
            do_wipe_swap: false,
            swap_device: None,
            deadline_secs: default_deadline_secs(),
        }
    }
}

fn default_deadline_secs() -> u64 {
    30
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CommandsConfig {
    #[serde(default)]
    pub kill_commands: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ThunderboltWhitelistConfig {
    #[serde(default)]
    pub devices: Vec<ThunderboltWhitelistEntry>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ThunderboltWhitelistEntry {
    pub unique_id: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SdCardWhitelistConfig {
    #[serde(default)]
    pub devices: Vec<SdCardWhitelistEntry>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SdCardWhitelistEntry {
    pub serial: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PowerPolicy {
    /// First AC unplug is a violation; after re-arm the new state becomes baseline.
    TriggerOnce,
    /// Any transition to battery is always a violation.
    AcRequired,
    /// Log power changes but never treat them as violations.
    Monitor,
}

impl std::fmt::Display for PowerPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PowerPolicy::TriggerOnce => write!(f, "trigger-once"),
            PowerPolicy::AcRequired => write!(f, "ac-required"),
            PowerPolicy::Monitor => write!(f, "monitor"),
        }
    }
}

fn default_power_policy() -> PowerPolicy {
    PowerPolicy::Monitor
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PowerConfig {
    #[serde(default = "default_power_policy")]
    pub policy: PowerPolicy,
    #[serde(default)]
    pub grace_secs: u64,
    #[serde(default)]
    pub require_locked: bool,
}

impl Default for PowerConfig {
    fn default() -> Self {
        Self {
            policy: PowerPolicy::Monitor,
            grace_secs: 0,
            require_locked: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkPolicy {
    /// Link loss is a violation.
    Kill,
    /// Log link changes but never treat them as violations.
    Monitor,
}

impl std::fmt::Display for NetworkPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetworkPolicy::Kill => write!(f, "kill"),
            NetworkPolicy::Monitor => write!(f, "monitor"),
        }
    }
}

fn default_network_policy() -> NetworkPolicy {
    NetworkPolicy::Monitor
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    #[serde(default = "default_network_policy")]
    pub policy: NetworkPolicy,
    #[serde(default)]
    pub grace_secs: u64,
    #[serde(default)]
    pub interfaces: Vec<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            policy: NetworkPolicy::Monitor,
            grace_secs: 0,
            interfaces: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LidPolicy {
    /// Lid close is a violation.
    Kill,
    /// Log lid changes but never treat them as violations.
    Monitor,
}

impl std::fmt::Display for LidPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LidPolicy::Kill => write!(f, "kill"),
            LidPolicy::Monitor => write!(f, "monitor"),
        }
    }
}

fn default_lid_policy() -> LidPolicy {
    LidPolicy::Monitor
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LidConfig {
    #[serde(default = "default_lid_policy")]
    pub policy: LidPolicy,
    #[serde(default)]
    pub grace_secs: u64,
}

impl Default for LidConfig {
    fn default() -> Self {
        Self {
            policy: LidPolicy::Monitor,
            grace_secs: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PciPolicy {
    /// Any PCI add/remove is a violation.
    Kill,
    /// Log PCI changes but never treat them as violations.
    Monitor,
}

impl std::fmt::Display for PciPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PciPolicy::Kill => write!(f, "kill"),
            PciPolicy::Monitor => write!(f, "monitor"),
        }
    }
}

fn default_pci_policy() -> PciPolicy {
    PciPolicy::Monitor
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PciConfig {
    #[serde(default = "default_pci_policy")]
    pub policy: PciPolicy,
    /// Selectors to never trigger on. A full selector matches only that device;
    /// a shorter entry matches any selector that contains it. Format is
    /// OS-specific: `0000:01:00.0` on Linux, `pci0:1:0:0` on FreeBSD.
    #[serde(default)]
    pub ignore: Vec<String>,
}

impl Default for PciConfig {
    fn default() -> Self {
        Self {
            policy: PciPolicy::Monitor,
            ignore: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisplayPolicy {
    /// Any connector connect/disconnect is a violation.
    Kill,
    /// Log display changes but never treat them as violations.
    Monitor,
}

impl std::fmt::Display for DisplayPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DisplayPolicy::Kill => write!(f, "kill"),
            DisplayPolicy::Monitor => write!(f, "monitor"),
        }
    }
}

fn default_display_policy() -> DisplayPolicy {
    DisplayPolicy::Monitor
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayConfig {
    #[serde(default = "default_display_policy")]
    pub policy: DisplayPolicy,
    /// Connector names to skip (substring match), e.g. `eDP` for the internal
    /// panel. No effect on FreeBSD, where the devd event does not name the
    /// connector.
    #[serde(default)]
    pub ignore: Vec<String>,
}

impl Default for DisplayConfig {
    fn default() -> Self {
        Self {
            policy: DisplayPolicy::Monitor,
            ignore: Vec::new(),
        }
    }
}

/// Validate a network interface name: alphanumeric, dots, dashes, underscores only.
fn validate_interface_name(name: &str, context: &str) -> Result<(), Error> {
    if name.is_empty() {
        return Err(Error::Config(format!(
            "{context}: interface name must not be empty"
        )));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(Error::Config(format!(
            "{context}: interface name must not contain path separators: '{name}'"
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err(Error::Config(format!(
            "{context}: interface name contains invalid characters: '{name}'"
        )));
    }
    Ok(())
}

/// Validate that a path is absolute and contains no `..` segments.
fn validate_path(path: &Path, context: &str) -> Result<(), Error> {
    if !path.is_absolute() {
        return Err(Error::Config(format!(
            "{context}: path must be absolute: {}",
            path.display()
        )));
    }
    for component in path.components() {
        if let std::path::Component::ParentDir = component {
            return Err(Error::Config(format!(
                "{context}: path must not contain '..' segments: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Validate that a hex ID is 1-4 hex characters.
fn validate_hex_id(id: &str, field: &str) -> Result<(), Error> {
    if id.is_empty() || id.len() > 4 {
        return Err(Error::Config(format!(
            "{field}: must be 1-4 hex characters, got '{id}'"
        )));
    }
    if !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Config(format!(
            "{field}: must contain only hex characters, got '{id}'"
        )));
    }
    Ok(())
}

/// Validate the entire config, clamping and warning where appropriate.
fn validate(config: &mut Config) -> Result<(), Error> {
    const MIN_SLEEP: u64 = 50;
    const MAX_SLEEP: u64 = 10_000;
    if config.general.sleep_ms < MIN_SLEEP {
        warn!(
            "general.sleep_ms {} is below minimum {MIN_SLEEP}, clamping",
            config.general.sleep_ms
        );
        config.general.sleep_ms = MIN_SLEEP;
    }
    if config.general.sleep_ms > MAX_SLEEP {
        warn!(
            "general.sleep_ms {} is above maximum {MAX_SLEEP}, clamping",
            config.general.sleep_ms
        );
        config.general.sleep_ms = MAX_SLEEP;
    }

    #[cfg(target_os = "freebsd")]
    {
        if config.general.watch_thunderbolt {
            warn!(
                "general.watch_thunderbolt has no effect on FreeBSD: the kernel exposes no per-device unique_id"
            );
        }
        if config.power.require_locked {
            warn!("power.require_locked has no effect on FreeBSD: no logind session-lock state");
        }
    }

    validate_path(&config.general.log_file, "general.log_file")?;
    if let Some(socket) = &config.general.relay_socket {
        validate_path(socket, "general.relay_socket")?;
    }

    for (i, entry) in config.whitelist.devices.iter().enumerate() {
        validate_hex_id(
            &entry.vendor_id,
            &format!("whitelist.devices[{i}].vendor_id"),
        )?;
        validate_hex_id(
            &entry.product_id,
            &format!("whitelist.devices[{i}].product_id"),
        )?;
        if entry.count == 0 {
            return Err(Error::Config(format!(
                "whitelist.devices[{i}].count: must be at least 1"
            )));
        }
    }

    // With a trailing "/" or "/." the kernel resolves the last component even
    // under lstat and O_NOFOLLOW, so a listed symlink would be followed.
    // components() drops those and doubled slashes; ".." is refused above.
    for (i, path) in config.destruction.files_to_remove.iter_mut().enumerate() {
        validate_path(path, &format!("destruction.files_to_remove[{i}]"))?;
        *path = path.components().collect();
    }
    for (i, path) in config.destruction.folders_to_remove.iter_mut().enumerate() {
        validate_path(path, &format!("destruction.folders_to_remove[{i}]"))?;
        *path = path.components().collect();
    }

    if let Some(ref dev) = config.destruction.swap_device {
        let dev_path = Path::new(dev);
        validate_path(dev_path, "destruction.swap_device")?;
    }
    if config.destruction.do_wipe_swap && config.destruction.swap_device.is_none() {
        return Err(Error::Config(
            "destruction.do_wipe_swap is true but destruction.swap_device is not set".to_string(),
        ));
    }

    for (i, entry) in config.thunderbolt_whitelist.devices.iter().enumerate() {
        if entry.unique_id.is_empty() {
            return Err(Error::Config(format!(
                "thunderbolt_whitelist.devices[{i}].unique_id: must not be empty"
            )));
        }
    }

    for (i, entry) in config.sdcard_whitelist.devices.iter().enumerate() {
        if entry.serial.is_empty() {
            return Err(Error::Config(format!(
                "sdcard_whitelist.devices[{i}].serial: must not be empty"
            )));
        }
    }

    const MAX_GRACE_SECS: u64 = 300;
    if config.power.grace_secs > MAX_GRACE_SECS {
        warn!(
            "power.grace_secs {} is above maximum {MAX_GRACE_SECS}, clamping",
            config.power.grace_secs
        );
        config.power.grace_secs = MAX_GRACE_SECS;
    }
    if config.power.require_locked && config.power.policy == PowerPolicy::Monitor {
        warn!("power.require_locked has no effect when power.policy is 'monitor'");
    }

    if config.network.grace_secs > MAX_GRACE_SECS {
        warn!(
            "network.grace_secs {} is above maximum {MAX_GRACE_SECS}, clamping",
            config.network.grace_secs
        );
        config.network.grace_secs = MAX_GRACE_SECS;
    }
    for (i, iface) in config.network.interfaces.iter().enumerate() {
        validate_interface_name(iface, &format!("network.interfaces[{i}]"))?;
    }

    if config.lid.grace_secs > MAX_GRACE_SECS {
        warn!(
            "lid.grace_secs {} is above maximum {MAX_GRACE_SECS}, clamping",
            config.lid.grace_secs
        );
        config.lid.grace_secs = MAX_GRACE_SECS;
    }

    // An empty ignore token is a substring of every selector, so it would mask
    // the whole bus. is_ignored() in pci.rs and display.rs also skips empty
    // tokens; that stays as defense in depth.
    for (i, selector) in config.pci.ignore.iter().enumerate() {
        if selector.is_empty() {
            return Err(Error::Config(format!("pci.ignore[{i}]: must not be empty")));
        }
    }

    for (i, connector) in config.display.ignore.iter().enumerate() {
        if connector.is_empty() {
            return Err(Error::Config(format!(
                "display.ignore[{i}]: must not be empty"
            )));
        }
    }

    // Validate kill commands: binaries must be absolute paths to prevent
    // arbitrary command execution via PATH resolution (e.g. "sh -c ...")
    for (i, cmd) in config.commands.kill_commands.iter().enumerate() {
        if cmd.is_empty() {
            return Err(Error::Config(format!(
                "commands.kill_commands[{i}]: command array must not be empty"
            )));
        }
        let binary = &cmd[0];
        if binary.is_empty() {
            return Err(Error::Config(format!(
                "commands.kill_commands[{i}]: binary name must not be empty"
            )));
        }
        let binary_path = Path::new(binary);
        validate_path(binary_path, &format!("commands.kill_commands[{i}]"))?;
    }

    Ok(())
}

/// Verify the config file is owned by root and not writable by group/others.
fn check_file_permissions(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)
        .map_err(|e| Error::Config(format!("cannot stat config file {}: {e}", path.display())))?;
    if meta.uid() != 0 {
        return Err(Error::Config(format!(
            "config file {} must be owned by root (uid 0), owned by uid {}",
            path.display(),
            meta.uid()
        )));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(Error::Config(format!(
            "config file {} must not be writable by group/others (mode {:o})",
            path.display(),
            meta.mode() & 0o777
        )));
    }
    Ok(())
}

/// Load and validate configuration from a TOML file.
/// Verifies the file is owned by root and not world/group-writable.
pub fn load(path: &Path) -> Result<Config, Error> {
    // Security: verify file ownership and permissions before trusting content
    check_file_permissions(path)?;
    load_from_path(path)
}

/// Reload configuration (re-checks file permissions).
pub fn reload(path: &Path) -> Result<Config, Error> {
    load(path)
}

/// Load config without permission checks (for testing only).
#[cfg(test)]
fn load_for_test(path: &Path) -> Result<Config, Error> {
    load_from_path(path)
}

fn load_from_path(path: &Path) -> Result<Config, Error> {
    let contents = std::fs::read_to_string(path).map_err(|e| {
        Error::Config(format!(
            "failed to read config file {}: {e}",
            path.display()
        ))
    })?;

    let config = parse(&contents).map_err(|e| match e {
        Error::Config(msg) => Error::Config(format!("config file {}: {msg}", path.display())),
        other => other,
    })?;

    for (field, target, effect) in symlinked_destruction_paths(&config) {
        warn!("{field} is a symlink: {} ({effect})", target.display());
    }

    if let Some(problem) = swap_device_warning(&config) {
        warn!("{problem}");
    }

    if let Some(notice) = melt_self_symlink_warning(&config, path) {
        warn!("{notice}");
    }

    Ok(config)
}

const FILE_LINK_EFFECT: &str = "only the link is removed, its target is kept";
const FOLDER_LINK_EFFECT: &str = "only the link is removed, its target is kept";

/// Entries of `files_to_remove` and `folders_to_remove` that are symlinks
/// right now, with the config field each one came from and what the kill
/// sequence does with it.
fn symlinked_destruction_paths(config: &Config) -> Vec<(String, &Path, &'static str)> {
    let files = config
        .destruction
        .files_to_remove
        .iter()
        .enumerate()
        .map(|(i, p)| {
            (
                format!("destruction.files_to_remove[{i}]"),
                p,
                FILE_LINK_EFFECT,
            )
        });
    let folders = config
        .destruction
        .folders_to_remove
        .iter()
        .enumerate()
        .map(|(i, p)| {
            (
                format!("destruction.folders_to_remove[{i}]"),
                p,
                FOLDER_LINK_EFFECT,
            )
        });
    files
        .chain(folders)
        .filter(|(_, p, _)| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
        .map(|(field, p, effect)| (field, p.as_path(), effect))
        .collect()
}

/// Decide whether the swap wipe overwrites a file of this type. The kill
/// sequence and the warning at load time both ask here, so they agree.
///
/// Linux swaps on a block device or a regular file. FreeBSD swaps on a
/// character device; a swap file there is attached through an `md` device,
/// and `swapon` takes that device, not the file. Everything else is refused
/// with a description of what it is. On FreeBSD every device node is a
/// character device, so an accepted type is not yet a disk: the kill sequence
/// also refuses a target whose size is 0, as `/dev/zero` has.
pub fn swap_target(file_type: std::fs::FileType) -> Result<(), &'static str> {
    use std::os::unix::fs::FileTypeExt;
    let linux = cfg!(target_os = "linux");
    let freebsd = cfg!(target_os = "freebsd");
    match file_type {
        t if linux && (t.is_file() || t.is_block_device()) => Ok(()),
        t if freebsd && t.is_char_device() => Ok(()),
        t if t.is_file() => Err("a regular file"),
        t if t.is_dir() => Err("a directory"),
        t if t.is_symlink() => Err("a symlink"),
        t if t.is_char_device() => Err("a character device"),
        t if t.is_block_device() => Err("a block device"),
        t if t.is_fifo() => Err("a FIFO"),
        t if t.is_socket() => Err("a socket"),
        _ => Err("of an unknown file type"),
    }
}

/// A warning when `do_wipe_swap` is on and `swap_device` is, right now,
/// missing, of a type the kill sequence refuses to overwrite, or on Linux
/// held by another block device. Never an error: the device node may appear
/// after the daemon starts, and a daemon that does not start protects nothing.
fn swap_device_warning(config: &Config) -> Option<String> {
    let d = &config.destruction;
    let device = d.swap_device.as_deref().filter(|_| d.do_wipe_swap)?;
    let (problem, advice) = match std::fs::metadata(device) {
        Err(e) => (format!(": {e}"), ""),
        Ok(m) => match swap_target(m.file_type()) {
            Err(kind) => (format!(" is {kind}"), ""),
            Ok(()) => (
                format!(" is held by {}", holders(&m)?.join(", ")),
                ". Name the device the swap is on.",
            ),
        },
    };
    Some(format!(
        "destruction.swap_device {device}{problem}; a kill that finds it like this wipes no swap{advice}"
    ))
}

/// The directory `melt_self` removes: the one holding the config that was
/// loaded, so FreeBSD's `/usr/local/etc/plugkill` is not missed and a custom
/// `--config` is not left behind.
///
/// `None` unless that directory is an absolute, traversal-free path whose
/// final component is literally named `plugkill`. Both documented layouts
/// (`/etc/plugkill`, `/usr/local/etc/plugkill`) match; anything else refuses,
/// since this feeds a `remove_dir_all` run right before poweroff and a wrong
/// guess (e.g. `--config /usr/local/plugkill.toml` shredding `/usr/local`)
/// cannot be undone or even diagnosed afterward.
pub fn config_dir_to_remove(config_path: &Path) -> Option<&Path> {
    let parent = config_path.parent()?;
    if !parent.is_absolute() || parent.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    (parent.file_name() == Some(OsStr::new("plugkill"))).then_some(parent)
}

/// Whether the directory `melt_self` would remove is a symlink, without
/// following it.
pub fn config_dir_is_symlink(dir: &Path) -> bool {
    fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink())
}

/// A warning when `melt_self` is on and the config directory it would remove
/// is a symlink, without following it. Never an error.
fn melt_self_symlink_warning(config: &Config, config_path: &Path) -> Option<String> {
    let dir = config_dir_to_remove(config_path).filter(|_| config.destruction.melt_self)?;
    config_dir_is_symlink(dir).then(|| {
        format!(
            "melt_self: the config directory {} is a symlink: melt_self removes the link and not the directory it points to",
            dir.display()
        )
    })
}

/// The holders of the device `meta` describes, when it is a block device that
/// has any. The kill sequence opens a block device with `O_EXCL`, which fails
/// while it is held.
#[cfg(target_os = "linux")]
fn holders(meta: &std::fs::Metadata) -> Option<Vec<String>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if !meta.file_type().is_block_device() {
        return None;
    }
    let (major, minor) = (libc::major(meta.rdev()), libc::minor(meta.rdev()));
    Some(sysfs_holders(Path::new("/sys"), major, minor)).filter(|h| !h.is_empty())
}

#[cfg(not(target_os = "linux"))]
fn holders(_: &std::fs::Metadata) -> Option<Vec<String>> {
    None
}

/// The entries of `<sysfs>/dev/block/<major>:<minor>/holders`, sorted: the
/// block devices stacked on that device, such as dm, md or bcache devices.
/// An active swap or a mounted filesystem leaves no entry there. A folder
/// that is missing or that fails to read gives none.
#[cfg(target_os = "linux")]
fn sysfs_holders(sysfs: &Path, major: u32, minor: u32) -> Vec<String> {
    let dir = sysfs.join(format!("dev/block/{major}:{minor}/holders"));
    let names = std::fs::read_dir(dir).and_then(|entries| {
        entries
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<std::io::Result<Vec<_>>>()
    });
    let mut names = names.unwrap_or_default();
    names.sort();
    names
}

/// Parse and validate a config from TOML text, the same way a file is loaded.
/// The settings window parses what it emits with this before showing it.
pub fn parse(text: &str) -> Result<Config, Error> {
    let mut config: Config =
        toml::from_str(text).map_err(|e| Error::Config(format!("failed to parse config: {e}")))?;
    validate(&mut config)?;
    Ok(config)
}

/// Whitelists loaded from a config file (USB, Thunderbolt, and SD card).
pub struct LoadedWhitelists {
    pub usb: WhitelistConfig,
    pub thunderbolt: ThunderboltWhitelistConfig,
    pub sdcard: SdCardWhitelistConfig,
}

/// Load only the whitelist sections from a config file, without permission checks.
/// Returns default (empty) whitelists if the file does not exist.
pub fn load_whitelist_only(path: &Path) -> Result<LoadedWhitelists, Error> {
    let contents = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LoadedWhitelists {
                usb: WhitelistConfig::default(),
                thunderbolt: ThunderboltWhitelistConfig::default(),
                sdcard: SdCardWhitelistConfig::default(),
            });
        }
        Err(e) => {
            return Err(Error::Config(format!(
                "failed to read config file {}: {e}",
                path.display()
            )));
        }
    };

    #[derive(Deserialize)]
    struct Partial {
        #[serde(default)]
        whitelist: WhitelistConfig,
        #[serde(default)]
        thunderbolt_whitelist: ThunderboltWhitelistConfig,
        #[serde(default)]
        sdcard_whitelist: SdCardWhitelistConfig,
    }

    let partial: Partial = toml::from_str(&contents).map_err(|e| {
        Error::Config(format!(
            "failed to parse config file {}: {e}",
            path.display()
        ))
    })?;

    Ok(LoadedWhitelists {
        usb: partial.whitelist,
        thunderbolt: partial.thunderbolt_whitelist,
        sdcard: partial.sdcard_whitelist,
    })
}

/// Returns a commented default configuration file.
pub fn default_config_toml() -> &'static str {
    r#"# plugkill configuration

[general]
# Polling interval in milliseconds (50-10000)
sleep_ms = 250
# Log file path
log_file = "/var/log/plugkill/plugkill.log"
# Which buses to monitor (all enabled by default)
watch_usb = true
watch_thunderbolt = true
watch_sdcard = true
# Power supply monitoring (opt-in, disabled by default)
watch_power = false
# Network link monitoring (opt-in, disabled by default)
watch_network = false
# Lid close monitoring (opt-in, disabled by default)
watch_lid = false
# PCI device add/remove monitoring (opt-in, disabled by default; catches Thunderbolt PCIe tunnels)
watch_pci = false
# External display connect/disconnect monitoring (opt-in, disabled by default)
watch_display = false
# Ask polkit to authenticate the caller before disarm, learn and reload
# (opt-in, disabled by default; needs a polkit agent, root is always allowed)
require_auth = false
# plugkill-relay's notify socket. Set it when the relay runs on this machine,
# so the peers hear about a kill before this machine powers off. Use the
# relay's general.notify_socket; its default is
# /run/plugkill-relay/notify.sock on Linux and
# /var/run/plugkill-relay/notify.sock on FreeBSD.
# relay_socket = "/run/plugkill-relay/notify.sock"

[whitelist]
# Whitelisted USB devices. Each entry has vendor_id, product_id, and optional count.
# devices = [
#   { vendor_id = "1234", product_id = "5678", count = 1 },
# ]
devices = []

[destruction]
# Files to overwrite with random data and then remove on a kill. The old data
# can stay on the disk on copy-on-write filesystems such as ZFS and btrfs, on
# flash storage, and in the other cases the README lists under
# "Configuration".
files_to_remove = []
# Folders to shred the same way on a kill: every file in them and in their
# subfolders is overwritten and removed, then the folders are removed. The
# same limits apply.
folders_to_remove = []
# On a kill, also remove the plugkill binary, /var/log/plugkill and the
# directory holding this config, if the path given with --config, or the
# default path when it is omitted, is absolute, has no ".." and that
# directory is named plugkill. If that directory is a symlink, only the
# link is removed. The systemd journal and a syslog copy of plugkill's
# output stay: see "What the journal keeps after a kill" in the README.
melt_self = false
# Sync filesystems before shutdown
do_sync = true
# Wipe swap: a swap partition, or on Linux a swap file
do_wipe_swap = false
# swap_device = "/dev/sda2"
# Power off this many seconds after a kill starts, even if shredding is not
# done yet; 0 switches the deadline off
deadline_secs = 30

[thunderbolt_whitelist]
# Whitelisted Thunderbolt/USB4 devices by unique_id (UUID).
# Triggers kill on any new physical connection before DMA/authorization.
# devices = [
#   { unique_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" },
# ]
devices = []

[sdcard_whitelist]
# Whitelisted SD/MMC cards by serial number.
# Monitors SD, MMC, and SDIO devices. Triggers kill on insertion or removal.
# devices = [
#   { serial = "0x12345678" },
# ]
devices = []

[power]
# Power supply monitoring policy:
#   "trigger-once", first AC unplug is a violation, re-arm accepts new state
#   "ac-required" , any transition to battery is always a violation
#   "monitor"     , log power changes without triggering violations (default)
# policy = "monitor"
# Grace period in seconds before AC removal triggers a violation (0 = immediate)
# grace_secs = 0
# Only trigger power violations when the session is locked (user walked away)
# require_locked = false

[network]
# Network link monitoring policy:
#   "kill"   , link loss on a monitored interface triggers a violation
#   "monitor", log link changes without triggering violations (default)
# policy = "monitor"
# Grace period in seconds before link loss triggers a violation (0 = immediate)
# grace_secs = 0
# Interfaces to monitor (empty = all physical NICs)
# interfaces = ["eth0"]

[lid]
# Lid close monitoring policy:
#   "kill"   , lid close triggers a violation
#   "monitor", log lid changes without triggering violations (default)
# policy = "monitor"
# Grace period in seconds before lid close triggers a violation (0 = immediate)
# grace_secs = 0

[pci]
# PCI bus monitoring policy:
#   "kill"    triggers on any PCI device add or remove
#   "monitor" logs PCI changes without triggering (default)
# policy = "monitor"
# Selectors to ignore for devices that flap under power management. A full
# selector matches only that device; a shorter entry matches any selector that
# contains it. Linux uses "0000:01:00.0", FreeBSD uses "pci0:1:0:0".
# ignore = []

[display]
# External display (HDMI/DisplayPort) monitoring policy:
#   "kill"    triggers on any connector connect or disconnect
#   "monitor" logs display changes without triggering (default)
# policy = "monitor"
# Connector names to ignore (substring match), e.g. "eDP" for the internal
# panel. No effect on FreeBSD (the devd event does not name the connector).
# ignore = []

[commands]
# Commands to execute during kill sequence (each is an argv array)
# kill_commands = [
#   ["/usr/bin/some-command", "--flag"],
# ]
kill_commands = []
"#
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn write_config(content: &str) -> NamedTempFile {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(content.as_bytes()).unwrap();
        f
    }

    #[test]
    fn test_default_config_parses() {
        let f = write_config(default_config_toml());
        let config = load_for_test(f.path()).unwrap();
        assert_eq!(config.general.sleep_ms, 250);
        assert!(!config.general.dry_run);
        assert!(config.whitelist.devices.is_empty());
        assert!(config.destruction.files_to_remove.is_empty());
        assert!(config.destruction.do_sync);
        assert!(!config.destruction.do_wipe_swap);
        assert_eq!(config.destruction.deadline_secs, 30);
    }

    #[test]
    fn test_minimal_config() {
        let f = write_config("");
        let config = load_for_test(f.path()).unwrap();
        assert_eq!(config.general.sleep_ms, 250);
        assert_eq!(config.destruction.deadline_secs, 30);
    }

    #[test]
    fn test_whitelist_valid() {
        let f = write_config(
            r#"
[whitelist]
devices = [
    { vendor_id = "1d6b", product_id = "0002", count = 2 },
    { vendor_id = "abcd", product_id = "ef01" },
]
"#,
        );
        let config = load_for_test(f.path()).unwrap();
        assert_eq!(config.whitelist.devices.len(), 2);
        assert_eq!(config.whitelist.devices[0].count, 2);
        assert_eq!(config.whitelist.devices[1].count, 1); // default
    }

    #[test]
    fn test_whitelist_invalid_hex() {
        let f = write_config(
            r#"
[whitelist]
devices = [{ vendor_id = "ZZZZ", product_id = "0002" }]
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(err.to_string().contains("hex characters"));
    }

    #[test]
    fn test_whitelist_too_long() {
        let f = write_config(
            r#"
[whitelist]
devices = [{ vendor_id = "12345", product_id = "0002" }]
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(err.to_string().contains("1-4 hex"));
    }

    #[test]
    fn test_sleep_ms_clamped_low() {
        let f = write_config(
            r#"
[general]
sleep_ms = 10
"#,
        );
        let config = load_for_test(f.path()).unwrap();
        assert_eq!(config.general.sleep_ms, 50);
    }

    #[test]
    fn test_sleep_ms_clamped_high() {
        let f = write_config(
            r#"
[general]
sleep_ms = 99999
"#,
        );
        let config = load_for_test(f.path()).unwrap();
        assert_eq!(config.general.sleep_ms, 10_000);
    }

    #[test]
    fn test_relative_path_rejected() {
        let f = write_config(
            r#"
[destruction]
files_to_remove = ["relative/path.txt"]
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(err.to_string().contains("absolute"));
    }

    #[test]
    fn test_path_traversal_rejected() {
        let f = write_config(
            r#"
[destruction]
files_to_remove = ["/etc/../etc/shadow"]
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(err.to_string().contains(".."));
    }

    #[test]
    fn test_empty_kill_command_rejected() {
        let f = write_config(
            r#"
[commands]
kill_commands = [[]]
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(err.to_string().contains("must not be empty"));
    }

    #[test]
    fn test_command_path_traversal_rejected() {
        let f = write_config(
            r#"
[commands]
kill_commands = [["../../../bin/evil"]]
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(err.to_string().contains("..") || err.to_string().contains("absolute"));
    }

    #[test]
    fn test_relative_command_rejected() {
        let f = write_config(
            r#"
[commands]
kill_commands = [["sh", "-c", "echo pwned"]]
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(err.to_string().contains("absolute"));
    }

    #[test]
    fn test_swap_without_device_rejected() {
        let f = write_config(
            r#"
[destruction]
do_wipe_swap = true
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(err.to_string().contains("swap_device is not set"));
    }

    #[test]
    fn test_unknown_field_rejected() {
        let f = write_config(
            r#"
[general]
unknown_field = true
"#,
        );
        let err = load_for_test(f.path());
        assert!(err.is_err());
    }

    #[test]
    fn test_full_config() {
        let f = write_config(
            r#"
[general]
sleep_ms = 500
log_file = "/var/log/usbkill/custom.log"

[whitelist]
devices = [
    { vendor_id = "1d6b", product_id = "0002", count = 3 },
]

[destruction]
files_to_remove = ["/tmp/secret.txt"]
folders_to_remove = ["/tmp/secrets"]
melt_self = true
do_sync = false
do_wipe_swap = true
swap_device = "/dev/sda2"
deadline_secs = 0

[commands]
kill_commands = [
    ["/usr/bin/shred", "-vfz", "/dev/sda1"],
    ["/usr/bin/truecrypt", "--dismount"],
]
"#,
        );
        let config = load_for_test(f.path()).unwrap();
        assert_eq!(config.general.sleep_ms, 500);
        assert!(config.destruction.melt_self);
        assert!(!config.destruction.do_sync);
        assert_eq!(config.destruction.deadline_secs, 0);
        assert_eq!(config.commands.kill_commands.len(), 2);
    }

    #[test]
    fn test_symlinked_destruction_paths() {
        let dir = tempfile::tempdir().unwrap();
        let real_file = dir.path().join("real.txt");
        let real_dir = dir.path().join("real");
        std::fs::write(&real_file, "").unwrap();
        std::fs::create_dir(&real_dir).unwrap();
        let file_link = dir.path().join("file-link");
        let dir_link = dir.path().join("dir-link");
        std::os::unix::fs::symlink(&real_file, &file_link).unwrap();
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();

        let mut config = Config::default();
        config.destruction.files_to_remove = vec![real_file, file_link.clone()];
        config.destruction.folders_to_remove =
            vec![dir_link.clone(), real_dir, dir.path().join("missing")];

        assert_eq!(
            symlinked_destruction_paths(&config),
            vec![
                (
                    "destruction.files_to_remove[1]".to_string(),
                    file_link.as_path(),
                    FILE_LINK_EFFECT
                ),
                (
                    "destruction.folders_to_remove[0]".to_string(),
                    dir_link.as_path(),
                    FOLDER_LINK_EFFECT
                ),
            ]
        );
    }

    #[test]
    fn test_a_destruction_path_with_a_trailing_slash_or_dot_loads_as_the_plain_path() {
        let config = parse(
            r#"
[destruction]
files_to_remove = ["/srv/key/", "/srv//key", "/srv/key/."]
folders_to_remove = ["/srv/vault/", "/srv/vault/.", "/srv/vault//", "/srv//vault", "/srv/./vault"]
"#,
        )
        .unwrap();
        // PathBuf's == compares components and ignores a trailing "/".
        let bytes = |paths: &[PathBuf]| {
            paths
                .iter()
                .map(|p| p.as_os_str().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            bytes(&config.destruction.files_to_remove),
            vec!["/srv/key"; 3]
        );
        assert_eq!(
            bytes(&config.destruction.folders_to_remove),
            vec!["/srv/vault"; 5]
        );
    }

    #[test]
    fn test_symlinked_destruction_paths_name_a_link_written_with_a_trailing_slash() {
        let dir = tempfile::tempdir().unwrap();
        let real_file = dir.path().join("real.txt");
        let real_dir = dir.path().join("real");
        std::fs::write(&real_file, "").unwrap();
        std::fs::create_dir(&real_dir).unwrap();
        let file_link = dir.path().join("file-link");
        let dir_link = dir.path().join("dir-link");
        std::os::unix::fs::symlink(&real_file, &file_link).unwrap();
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();

        let config = parse(&format!(
            "[destruction]\nfiles_to_remove = [{:?}]\nfolders_to_remove = [{:?}, {:?}]\n",
            format!("{}/", file_link.display()),
            format!("{}/", dir_link.display()),
            format!("{}/.", dir_link.display()),
        ))
        .unwrap();

        assert_eq!(
            symlinked_destruction_paths(&config),
            vec![
                (
                    "destruction.files_to_remove[0]".to_string(),
                    file_link.as_path(),
                    FILE_LINK_EFFECT
                ),
                (
                    "destruction.folders_to_remove[0]".to_string(),
                    dir_link.as_path(),
                    FOLDER_LINK_EFFECT
                ),
                (
                    "destruction.folders_to_remove[1]".to_string(),
                    dir_link.as_path(),
                    FOLDER_LINK_EFFECT
                ),
            ]
        );
    }

    #[test]
    fn test_swap_device_warning() {
        let dir = tempfile::tempdir().unwrap();
        let swapfile = dir.path().join("swapfile");
        std::fs::write(&swapfile, [0u8; 4096]).unwrap();
        let missing = dir.path().join("missing");

        let load_with = |device: &Path| {
            let f = write_config(&format!(
                "[destruction]\ndo_wipe_swap = true\nswap_device = \"{}\"\n",
                device.display()
            ));
            load_for_test(f.path()).unwrap()
        };

        let warning = swap_device_warning(&load_with(dir.path())).unwrap();
        let expected = format!("{} is a directory;", dir.path().display());
        assert!(warning.contains(&expected), "{warning}");
        let warning = swap_device_warning(&load_with(&missing)).unwrap();
        let expected = format!("{}: No such file", missing.display());
        assert!(warning.contains(&expected), "{warning}");

        let mut config = load_with(&swapfile);
        if cfg!(target_os = "linux") {
            assert_eq!(swap_device_warning(&config), None);
        }
        config.destruction.do_wipe_swap = false;
        config.destruction.swap_device = Some(missing.display().to_string());
        assert_eq!(swap_device_warning(&config), None);
    }

    #[test]
    fn test_config_dir_to_remove() {
        assert_eq!(
            config_dir_to_remove(Path::new("/etc/plugkill/config.toml")),
            Some(Path::new("/etc/plugkill"))
        );
        // FreeBSD path from the README.
        assert_eq!(
            config_dir_to_remove(Path::new("/usr/local/etc/plugkill/config.toml")),
            Some(Path::new("/usr/local/etc/plugkill"))
        );
        // Parent is a top-level directory, not named plugkill: refuse, that
        // would shred /etc.
        assert_eq!(config_dir_to_remove(Path::new("/etc/plugkill.toml")), None);
        assert_eq!(config_dir_to_remove(Path::new("/config.toml")), None);
        // Config path at the filesystem root itself: parent() is None.
        assert_eq!(config_dir_to_remove(Path::new("/")), None);
        // Two levels deep but not plugkill's own directory: refuse. A depth
        // check alone would have accepted these and shredded someone else's
        // directory.
        assert_eq!(
            config_dir_to_remove(Path::new("/usr/local/plugkill.toml")),
            None
        );
        assert_eq!(
            config_dir_to_remove(Path::new("/home/alice/plugkill.toml")),
            None
        );
        assert_eq!(
            config_dir_to_remove(Path::new("/var/lib/config.toml")),
            None
        );
        // Relative paths and traversal: refuse.
        assert_eq!(config_dir_to_remove(Path::new("config.toml")), None);
        assert_eq!(
            config_dir_to_remove(Path::new("etc/plugkill/config.toml")),
            None
        );
        assert_eq!(
            config_dir_to_remove(Path::new("/etc/plugkill/../../config.toml")),
            None
        );
    }

    #[test]
    fn test_config_dir_is_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("config.toml"), "").unwrap();
        let link = dir.path().join("plugkill");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(config_dir_is_symlink(&link));

        let plain_parent = dir.path().join("plain");
        fs::create_dir(&plain_parent).unwrap();
        let plain = plain_parent.join("plugkill");
        fs::create_dir(&plain).unwrap();
        assert!(!config_dir_is_symlink(&plain));
        assert!(!config_dir_is_symlink(&dir.path().join("missing")));
    }

    #[test]
    fn test_melt_self_symlink_warning() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("config.toml"), "").unwrap();
        let link = dir.path().join("plugkill");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let path = link.join("config.toml");

        let mut config = Config::default();
        config.destruction.melt_self = true;
        let expected = format!(
            "melt_self: the config directory {} is a symlink: melt_self removes the link and not the directory it points to",
            link.display()
        );
        assert_eq!(melt_self_symlink_warning(&config, &path), Some(expected));

        config.destruction.melt_self = false;
        assert_eq!(melt_self_symlink_warning(&config, &path), None);
        config.destruction.melt_self = true;

        let plain = dir.path().join("plain");
        fs::create_dir(&plain).unwrap();
        let plain_plugkill = plain.join("plugkill");
        fs::create_dir(&plain_plugkill).unwrap();
        fs::write(plain_plugkill.join("config.toml"), "").unwrap();
        assert_eq!(
            melt_self_symlink_warning(&config, &plain_plugkill.join("config.toml")),
            None
        );

        let conf = dir.path().join("conf");
        std::os::unix::fs::symlink(&real, &conf).unwrap();
        assert_eq!(
            melt_self_symlink_warning(&config, &conf.join("config.toml")),
            None
        );

        assert_eq!(
            melt_self_symlink_warning(&config, Path::new("plugkill/config.toml")),
            None
        );
        assert_eq!(
            melt_self_symlink_warning(&config, &dir.path().join("missing/plugkill/config.toml")),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_sysfs_holders() {
        let sysfs = tempfile::tempdir().unwrap();
        let block = sysfs.path().join("dev/block");
        let held = block.join("8:2/holders");
        std::fs::create_dir_all(&held).unwrap();
        std::fs::create_dir_all(block.join("8:3/holders")).unwrap();
        std::fs::create_dir_all(block.join("8:4")).unwrap();
        // Holders are symlinks in sysfs; these lead nowhere, and only the names count.
        for name in ["dm-1", "dm-2", "dm-0"] {
            std::os::unix::fs::symlink(format!("../../{name}"), held.join(name)).unwrap();
        }

        assert_eq!(sysfs_holders(sysfs.path(), 8, 2), ["dm-0", "dm-1", "dm-2"]);
        assert!(sysfs_holders(sysfs.path(), 8, 3).is_empty());
        assert!(sysfs_holders(sysfs.path(), 8, 4).is_empty());
    }

    #[test]
    fn test_thunderbolt_whitelist_valid() {
        let f = write_config(
            r#"
[thunderbolt_whitelist]
devices = [
    { unique_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" },
]
"#,
        );
        let config = load_for_test(f.path()).unwrap();
        assert_eq!(config.thunderbolt_whitelist.devices.len(), 1);
        assert_eq!(
            config.thunderbolt_whitelist.devices[0].unique_id,
            "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
        );
    }

    #[test]
    fn test_thunderbolt_whitelist_empty_id_rejected() {
        let f = write_config(
            r#"
[thunderbolt_whitelist]
devices = [{ unique_id = "" }]
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(err.to_string().contains("must not be empty"));
    }

    #[test]
    fn test_thunderbolt_whitelist_default_empty() {
        let f = write_config("");
        let config = load_for_test(f.path()).unwrap();
        assert!(config.thunderbolt_whitelist.devices.is_empty());
    }

    #[test]
    fn test_sdcard_whitelist_valid() {
        let f = write_config(
            r#"
[sdcard_whitelist]
devices = [
    { serial = "0x12345678" },
]
"#,
        );
        let config = load_for_test(f.path()).unwrap();
        assert_eq!(config.sdcard_whitelist.devices.len(), 1);
        assert_eq!(config.sdcard_whitelist.devices[0].serial, "0x12345678");
    }

    #[test]
    fn test_sdcard_whitelist_empty_serial_rejected() {
        let f = write_config(
            r#"
[sdcard_whitelist]
devices = [{ serial = "" }]
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(err.to_string().contains("must not be empty"));
    }

    #[test]
    fn test_sdcard_whitelist_default_empty() {
        let f = write_config("");
        let config = load_for_test(f.path()).unwrap();
        assert!(config.sdcard_whitelist.devices.is_empty());
    }

    #[test]
    fn test_watch_flags_default_true() {
        let f = write_config("");
        let config = load_for_test(f.path()).unwrap();
        assert!(config.general.watch_usb);
        assert!(config.general.watch_thunderbolt);
        assert!(config.general.watch_sdcard);
    }

    /// Off unless the file asks for it: an upgrade must not start refusing
    /// disarm on a machine that has no polkit agent to ask.
    #[test]
    fn test_require_auth_defaults_off_and_opts_in() {
        let f = write_config("");
        assert!(!load_for_test(f.path()).unwrap().general.require_auth);

        let f = write_config(
            r#"
[general]
require_auth = true
"#,
        );
        assert!(load_for_test(f.path()).unwrap().general.require_auth);
    }

    /// Unset unless the file names it, so a machine without a relay keeps
    /// the kill sequence it had.
    #[test]
    fn test_relay_socket_defaults_unset_and_must_be_absolute() {
        let f = write_config("");
        assert_eq!(load_for_test(f.path()).unwrap().general.relay_socket, None);

        let f = write_config(
            r#"
[general]
relay_socket = "/run/plugkill-relay/notify.sock"
"#,
        );
        assert_eq!(
            load_for_test(f.path()).unwrap().general.relay_socket,
            Some(PathBuf::from("/run/plugkill-relay/notify.sock"))
        );

        let f = write_config(
            r#"
[general]
relay_socket = "notify.sock"
"#,
        );
        assert!(load_for_test(f.path()).is_err());
    }

    #[test]
    fn test_watch_flags_disabled() {
        let f = write_config(
            r#"
[general]
watch_usb = false
watch_thunderbolt = false
watch_sdcard = false
"#,
        );
        let config = load_for_test(f.path()).unwrap();
        assert!(!config.general.watch_usb);
        assert!(!config.general.watch_thunderbolt);
        assert!(!config.general.watch_sdcard);
    }

    #[test]
    fn test_watch_flags_partial() {
        let f = write_config(
            r#"
[general]
watch_usb = true
watch_thunderbolt = false
"#,
        );
        let config = load_for_test(f.path()).unwrap();
        assert!(config.general.watch_usb);
        assert!(!config.general.watch_thunderbolt);
        assert!(config.general.watch_sdcard); // default true
    }

    #[test]
    fn test_power_config_defaults() {
        let f = write_config("");
        let config = load_for_test(f.path()).unwrap();
        assert_eq!(config.power.policy, PowerPolicy::Monitor);
        assert_eq!(config.power.grace_secs, 0);
        assert!(!config.power.require_locked);
        assert!(!config.general.watch_power);
    }

    #[test]
    fn test_power_config_all_policies() {
        for (policy_str, expected) in [
            ("trigger-once", PowerPolicy::TriggerOnce),
            ("ac-required", PowerPolicy::AcRequired),
            ("monitor", PowerPolicy::Monitor),
        ] {
            let content = format!(
                r#"
[power]
policy = "{policy_str}"
"#
            );
            let f = write_config(&content);
            let config = load_for_test(f.path()).unwrap();
            assert_eq!(config.power.policy, expected);
        }
    }

    #[test]
    fn test_power_grace_secs_clamped() {
        let f = write_config(
            r#"
[power]
grace_secs = 9999
"#,
        );
        let config = load_for_test(f.path()).unwrap();
        assert_eq!(config.power.grace_secs, 300);
    }

    #[test]
    fn test_power_config_full() {
        let f = write_config(
            r#"
[general]
watch_power = true

[power]
policy = "trigger-once"
grace_secs = 30
require_locked = true
"#,
        );
        let config = load_for_test(f.path()).unwrap();
        assert!(config.general.watch_power);
        assert_eq!(config.power.policy, PowerPolicy::TriggerOnce);
        assert_eq!(config.power.grace_secs, 30);
        assert!(config.power.require_locked);
    }

    #[test]
    fn test_default_config_toml_has_watch_flags() {
        let f = write_config(default_config_toml());
        let config = load_for_test(f.path()).unwrap();
        assert!(config.general.watch_usb);
        assert!(config.general.watch_thunderbolt);
        assert!(config.general.watch_sdcard);
    }

    /// `Display` must emit exactly the name the TOML parser accepts, so the
    /// value logged at startup can be pasted straight back into the config.
    /// Round-tripping through the real deserializer is what makes this
    /// meaningful: serde's kebab-case rename gives each variant exactly one
    /// accepted spelling, so a parse back to the same variant pins the string.
    #[test]
    fn test_policy_display_round_trips_through_toml() {
        for policy in [
            PowerPolicy::TriggerOnce,
            PowerPolicy::AcRequired,
            PowerPolicy::Monitor,
        ] {
            let content = format!(
                r#"
[power]
policy = "{policy}"
"#
            );
            let f = write_config(&content);
            assert_eq!(load_for_test(f.path()).unwrap().power.policy, policy);
        }

        for policy in [NetworkPolicy::Kill, NetworkPolicy::Monitor] {
            let content = format!(
                r#"
[network]
policy = "{policy}"
"#
            );
            let f = write_config(&content);
            assert_eq!(load_for_test(f.path()).unwrap().network.policy, policy);
        }

        for policy in [LidPolicy::Kill, LidPolicy::Monitor] {
            let content = format!(
                r#"
[lid]
policy = "{policy}"
"#
            );
            let f = write_config(&content);
            assert_eq!(load_for_test(f.path()).unwrap().lid.policy, policy);
        }

        for policy in [PciPolicy::Kill, PciPolicy::Monitor] {
            let content = format!(
                r#"
[pci]
policy = "{policy}"
"#
            );
            let f = write_config(&content);
            assert_eq!(load_for_test(f.path()).unwrap().pci.policy, policy);
        }

        for policy in [DisplayPolicy::Kill, DisplayPolicy::Monitor] {
            let content = format!(
                r#"
[display]
policy = "{policy}"
"#
            );
            let f = write_config(&content);
            assert_eq!(load_for_test(f.path()).unwrap().display.policy, policy);
        }
    }

    #[test]
    fn test_pci_ignore_empty_entry_rejected() {
        let f = write_config(
            r#"
[pci]
ignore = ["0000:01:00", ""]
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(err.to_string().contains("pci.ignore[1]: must not be empty"));
    }

    #[test]
    fn test_display_ignore_empty_entry_rejected() {
        let f = write_config(
            r#"
[display]
ignore = [""]
"#,
        );
        let err = load_for_test(f.path()).unwrap_err();
        assert!(
            err.to_string()
                .contains("display.ignore[0]: must not be empty")
        );
    }
}
