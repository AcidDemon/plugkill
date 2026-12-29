use log::{debug, error, info, warn};
use nix::sys::signal::{SigSet, SigmaskHow};
use plugkill_core::config::{Config, swap_target};
use plugkill_core::error::Error;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Maximum time to wait for a kill command to finish.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum time to retry opening a file whose lease is being broken. The
/// kernel's default lease-break-time is 45 s.
const LEASE_BREAK_TIMEOUT: Duration = Duration::from_secs(50);

/// Pause between two attempts to open a file under a lease.
const LEASE_RETRY_INTERVAL: Duration = Duration::from_millis(100);

/// Buffer size for reading /dev/urandom (8 KiB).
const SHRED_BUF_SIZE: usize = 8192;

/// Number of overwrite passes for file shredding.
const SHRED_PASSES: u32 = 3;

/// How long the power-off command may run before the escalation moves on.
const POWEROFF_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to wait for a killed child to exit before moving on.
const REAP_TIMEOUT: Duration = Duration::from_secs(1);

/// Set once a real (not dry-run) kill sequence has started. The panic hook
/// reads it to choose between powering off and aborting.
static KILL_STARTED: AtomicBool = AtomicBool::new(false);

/// Execute the full kill sequence. Outside dry_run this function does not
/// return: it ends in [`power_off`], which keeps trying until the machine is
/// off.
///
/// `config_path` is the `--config` path this config was loaded from; `melt_self`
/// removes that directory rather than a hardcoded one. `power` is
/// [`SystemPowerOff`] everywhere but in tests.
pub(crate) fn execute_kill_sequence(
    config: &Config,
    config_path: &Path,
    reason: &str,
    power: &dyn PowerOff,
) {
    let dry_run = config.general.dry_run;

    if !dry_run {
        KILL_STARTED.store(true, Ordering::SeqCst);

        // Helper threads were started with every signal blocked, so once this
        // thread blocks them too, no signal but SIGKILL can end the sequence.
        if let Err(e) = block_all_signals() {
            error!("cannot block signals for the kill sequence: {e}");
        }
    }

    info!("KILL SEQUENCE INITIATED: {reason}");

    log_kill_event(config, reason);

    for path in &config.destruction.files_to_remove {
        if let Err(e) = shred_file(path, dry_run) {
            error!("failed to shred file {}: {e}", path.display());
        }
    }

    for path in &config.destruction.folders_to_remove {
        if let Err(e) = shred_directory(path, dry_run) {
            error!("failed to shred directory {}: {e}", path.display());
        }
    }

    for (i, cmd) in config.commands.kill_commands.iter().enumerate() {
        if let Err(e) = execute_command(cmd, dry_run) {
            error!("kill command {i} failed: {e}");
        }
    }

    if config.destruction.do_sync {
        info!("syncing filesystems");
        if !dry_run {
            // SAFETY: sync() takes no args and has no failure mode.
            unsafe { libc::sync() };
        }
    }

    if config.destruction.do_wipe_swap
        && let Some(ref device) = config.destruction.swap_device
        && let Err(e) = wipe_swap(device, dry_run)
    {
        error!("swap wipe failed: {e}");
    }

    if config.destruction.melt_self {
        melt_self(dry_run, config_path);
    }

    if dry_run {
        info!("[DRY RUN] would shut down the system now");
        return;
    }

    info!("shutting down system");
    power_off(power)
}

/// Write kill event to log file.
fn log_kill_event(config: &Config, reason: &str) {
    let log_path = &config.general.log_file;

    // Ensure log directory exists (create_dir_all is idempotent, no TOCTOU)
    if let Some(parent) = log_path.parent()
        && let Err(e) = fs::create_dir_all(parent)
    {
        error!("cannot create log directory {}: {e}", parent.display());
        return;
    }

    let timestamp = chrono_free_timestamp();
    let entry = format!("\n{timestamp} KILL: {reason}\n");

    match OpenOptions::new().create(true).append(true).open(log_path) {
        Ok(mut f) => {
            if let Err(e) = f.write_all(entry.as_bytes()) {
                error!("failed to write log: {e}");
            }
        }
        Err(e) => error!("cannot open log file {}: {e}", log_path.display()),
    }
}

/// Generate a timestamp without external crate dependencies.
fn chrono_free_timestamp() -> String {
    // /proc/uptime as a rough timestamp; avoids a chrono dependency.
    let mut buf = [0u8; 64];
    if let Ok(mut f) = File::open("/proc/uptime")
        && let Ok(n) = f.read(&mut buf)
    {
        let s = String::from_utf8_lossy(&buf[..n]);
        return format!("[uptime: {}s]", s.trim());
    }
    "[unknown time]".to_string()
}

/// Overwrite a file with random data, fsync, then unlink.
///
/// Security notes:
/// - Refuses to follow symlinks (uses symlink_metadata + O_NOFOLLOW equivalent)
/// - Warns on hardlinked files (nlink > 1) but proceeds
/// - Opens file once and reuses fd across passes to prevent TOCTOU
/// - Not effective against COW/journaling filesystems; use full disk encryption
fn shred_file(path: &Path, dry_run: bool) -> Result<(), Error> {
    // Defensive: only shred absolute paths without path traversal
    if !path.is_absolute() {
        return Err(Error::Kill(format!(
            "refusing to shred non-absolute path: {}",
            path.display()
        )));
    }
    for component in path.components() {
        if let std::path::Component::ParentDir = component {
            return Err(Error::Kill(format!(
                "refusing to shred path with '..': {}",
                path.display()
            )));
        }
    }

    if dry_run {
        info!("[DRY RUN] would shred file: {}", path.display());
        return Ok(());
    }

    debug!("shredding file: {}", path.display());

    // A symlink is removed, never followed: the target is not what the config
    // named for destruction.
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| Error::Kill(format!("cannot stat file {}: {e}", path.display())))?;

    if metadata.file_type().is_symlink() {
        warn!(
            "refusing to shred symlink {} (would follow to target)",
            path.display()
        );
        // Remove the symlink itself but don't shred the target
        fs::remove_file(path)
            .map_err(|e| Error::Kill(format!("cannot remove symlink {}: {e}", path.display())))?;
        return Ok(());
    }

    // Opening a FIFO blocks until a reader appears, and writing to a device
    // node overwrites the device. Only regular files are overwritten.
    let file_type = metadata.file_type();
    if !file_type.is_file() && !file_type.is_dir() {
        fs::remove_file(path)
            .map_err(|e| Error::Kill(format!("cannot remove {}: {e}", path.display())))?;
        return Ok(());
    }

    // Warn on hardlinked files
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() > 1 {
            warn!(
                "file {} has {} hardlinks, data may remain accessible via other links",
                path.display(),
                metadata.nlink()
            );
        }
    }

    let file_size = metadata.len() as usize;

    if file_size == 0 {
        fs::remove_file(path)
            .map_err(|e| Error::Kill(format!("cannot remove file {}: {e}", path.display())))?;
        return Ok(());
    }

    let mut urandom = File::open("/dev/urandom")
        .map_err(|e| Error::Kill(format!("cannot open /dev/urandom: {e}")))?;

    // One fd for every pass: reopening between passes would let the path be
    // swapped for another file under us.
    // If the path was swapped for a symlink or a FIFO since the stat above,
    // fail instead of following it or blocking.
    let mut file = open_for_shredding(path).map_err(|e| {
        Error::Kill(format!(
            "cannot open file for shredding {}: {e}",
            path.display()
        ))
    })?;

    let mut buf = vec![0u8; SHRED_BUF_SIZE];

    for pass in 0..SHRED_PASSES {
        debug!(
            "shred pass {}/{SHRED_PASSES} for {}",
            pass + 1,
            path.display()
        );

        use std::io::Seek;
        file.seek(std::io::SeekFrom::Start(0))
            .map_err(|e| Error::Kill(format!("seek failed for {}: {e}", path.display())))?;

        let mut remaining = file_size;
        while remaining > 0 {
            let chunk_size = remaining.min(SHRED_BUF_SIZE);
            urandom
                .read_exact(&mut buf[..chunk_size])
                .map_err(|e| Error::Kill(format!("error reading /dev/urandom: {e}")))?;
            file.write_all(&buf[..chunk_size])
                .map_err(|e| Error::Kill(format!("error writing to {}: {e}", path.display())))?;
            remaining -= chunk_size;
        }

        file.sync_all()
            .map_err(|e| Error::Kill(format!("fsync failed for {}: {e}", path.display())))?;
    }

    drop(file);

    fs::remove_file(path)
        .map_err(|e| Error::Kill(format!("cannot remove file {}: {e}", path.display())))?;

    debug!("shredded and removed: {}", path.display());
    Ok(())
}

/// Open `path` for writing without following a symlink or blocking on a FIFO.
///
/// With O_NONBLOCK the open fails with EWOULDBLOCK while a lease on the file
/// is being broken, where a blocking open would wait for the break. Retry
/// until the lease is gone or `LEASE_BREAK_TIMEOUT` has passed.
fn open_for_shredding(path: &Path) -> std::io::Result<File> {
    let deadline = Instant::now() + LEASE_BREAK_TIMEOUT;
    loop {
        match OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(LEASE_RETRY_INTERVAL);
            }
            result => return result,
        }
    }
}

/// Recursively shred all files in a directory, then remove the directory tree.
///
/// If `path` itself is a symlink to a directory, the target is resolved once
/// and walked. Below that, symlinks are removed and never followed.
fn shred_directory(path: &Path, dry_run: bool) -> Result<(), Error> {
    if !path.is_absolute() {
        return Err(Error::Kill(format!(
            "refusing to shred non-absolute path: {}",
            path.display()
        )));
    }

    if dry_run {
        info!("[DRY RUN] would shred directory: {}", path.display());
        return Ok(());
    }

    debug!("shredding directory: {}", path.display());

    let dir = match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => match fs::canonicalize(path) {
            Ok(target) => target,
            Err(_) => return Ok(()),
        },
        Ok(_) => path.to_path_buf(),
        Err(_) => return Ok(()),
    };

    match fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => shred_tree(&dir),
        _ => Ok(()),
    }
}

/// Shred everything below the directory `path`, then remove it.
/// `DirEntry::file_type` does not follow symlinks, so a link is handed to
/// `shred_file`, which removes it without touching the target.
fn shred_tree(path: &Path) -> Result<(), Error> {
    let entries = fs::read_dir(path)
        .map_err(|e| Error::Kill(format!("cannot read directory {}: {e}", path.display())))?;

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!("error reading directory entry in {}: {e}", path.display());
                continue;
            }
        };

        let entry_path = entry.path();
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            if let Err(e) = shred_tree(&entry_path) {
                error!("failed to shred subdirectory {}: {e}", entry_path.display());
            }
        } else if let Err(e) = shred_file(&entry_path, false) {
            error!("failed to shred file {}: {e}", entry_path.display());
        }
    }

    fs::remove_dir(path)
        .map_err(|e| Error::Kill(format!("cannot remove directory {}: {e}", path.display())))
}

/// Execute a command safely without shell interpolation.
fn execute_command(argv: &[String], dry_run: bool) -> Result<(), Error> {
    if argv.is_empty() {
        return Err(Error::Kill("empty command array".to_string()));
    }

    if dry_run {
        info!("[DRY RUN] would execute: {:?}", argv);
        return Ok(());
    }

    info!("executing command: {:?}", argv);

    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .spawn()
        .map_err(|e| Error::Kill(format!("failed to spawn {:?}: {e}", argv[0])))?;

    match child.wait_timeout(COMMAND_TIMEOUT) {
        Ok(Some(status)) => {
            if !status.success() {
                warn!("command {:?} exited with status: {status}", argv[0]);
            }
            Ok(())
        }
        Ok(None) => {
            // Timed out; kill the child process
            warn!(
                "command {:?} timed out after {COMMAND_TIMEOUT:?}, killing",
                argv[0]
            );
            let _ = child.kill();
            reap_killed_child(&mut child);
            Ok(())
        }
        Err(e) => {
            warn!("error waiting for command {:?}: {e}", argv[0]);
            Ok(())
        }
    }
}

/// Wipe swap: run `swapoff`, overwrite `device` in place with
/// [`overwrite_swap`], then run `swapon`. `device` is a swap partition or, on
/// Linux, a swap file. A refused or failed overwrite is the error returned.
fn wipe_swap(device: &str, dry_run: bool) -> Result<(), Error> {
    if dry_run {
        info!("[DRY RUN] would wipe swap device: {device}");
        return Ok(());
    }

    info!("wiping swap device: {device}");

    let status = Command::new("swapoff")
        .arg(device)
        .status()
        .map_err(|e| Error::Kill(format!("failed to run swapoff: {e}")))?;

    if !status.success() {
        warn!("swapoff failed for {device}, continuing anyway");
    }

    let result = overwrite_swap(Path::new(device));

    // swapon (best effort)
    let _ = Command::new("swapon").arg(device).status();

    result
}

const MIB: u64 = 1 << 20;

/// Overwrite the swap target at `path` in place with random data from dd.
///
/// The type of `path` is checked before it is opened, because opening some
/// device nodes does something by itself: `/dev/watchdog` arms the watchdog.
/// The target is then opened for writing, without create or truncate.
/// O_NONBLOCK keeps a FIFO from blocking the open and O_NOCTTY keeps a tty
/// from becoming the daemon's controlling terminal. Symlinks are followed,
/// since `/dev/disk/by-id/...` is one.
///
/// The open file decides: its type is checked again, and its size is where a
/// seek to its end lands. That is the size of a regular file or a disk, and 0
/// for `/dev/zero` or `/dev/null`, which FreeBSD lists as character devices
/// like its disks. A size of 0 is refused. dd gets the file as standard output
/// and no `of=`, so it can neither create nor truncate anything, and every dd
/// run has a count, so none runs without end.
///
/// Each dd run starts on a descriptor at offset 0 and places itself with
/// `seek=`: GNU and FreeBSD dd seek from the current offset, and uutils dd
/// rewinds a block device before it seeks. The first run writes the whole
/// MiBs. A tail of less than 1 MiB gets a second run, in blocks of the largest
/// power of two that divides it, so an odd-sized swap file gets 1-byte blocks.
///
/// When the size is not a multiple of 1 MiB, the daemon holds the target open
/// during the first dd run. The descriptor for the last run is moved into the
/// dd `Command`, which is dropped right after `spawn()`: Linux flushes a block
/// device when its last opener closes, and that flush belongs in the child.
fn overwrite_swap(path: &Path) -> Result<(), Error> {
    let fail = |what: &str, e: &dyn std::fmt::Display| {
        Error::Kill(format!("{what} swap device {}: {e}", path.display()))
    };
    let refuse = |kind: &str| fail("refusing to overwrite", &format!("it is {kind}"));

    let meta = fs::metadata(path).map_err(|e| fail("cannot stat", &e))?;
    swap_target(meta.file_type()).map_err(refuse)?;
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|e| fail("cannot open", &e))?;
    let meta = file.metadata().map_err(|e| fail("cannot stat", &e))?;
    swap_target(meta.file_type()).map_err(refuse)?;

    let size = file
        .seek(SeekFrom::End(0))
        .map_err(|e| fail("cannot find the size of", &e))?;
    if size == 0 {
        return Err(refuse("empty"));
    }
    file.rewind()
        .map_err(|e| fail("cannot seek to the start of", &e))?;
    match clear_nonblock(&file) {
        Ok(()) => {}
        // FreeBSD hands the flag to the driver as FIONBIO, which a disk does
        // not answer. The flag stays set, and a write to a disk there does
        // not return EAGAIN; if one did, dd would fail and so would the wipe.
        #[cfg(target_os = "freebsd")]
        Err(nix::errno::Errno::ENOTTY)
            if std::os::unix::fs::FileTypeExt::is_char_device(&meta.file_type()) => {}
        Err(e) => return Err(fail("cannot clear O_NONBLOCK on", &e)),
    }

    let (whole, rest) = (size / MIB, size % MIB);
    if rest == 0 {
        return overwrite_part(file, MIB, whole, 0, path);
    }
    if whole > 0 {
        // The clone shares the file offset, which the rewind puts back at 0.
        let clone = file.try_clone().map_err(|e| fail("cannot clone", &e))?;
        overwrite_part(clone, MIB, whole, 0, path)?;
        file.rewind()
            .map_err(|e| fail("cannot seek to the start of", &e))?;
    }
    let bs = 1 << rest.trailing_zeros();
    overwrite_part(file, bs, rest / bs, whole * MIB / bs, path)
}

/// Overwrite `count` blocks of `bs` bytes of a swap target, starting `seek`
/// blocks after the start. `file` must be at offset 0. `iflag=fullblock`
/// makes a short read from /dev/urandom still count as a full block, and
/// `conv=fsync` gets the data to disk before power-off, which does not sync.
/// Any exit status other than success is an error.
fn overwrite_part(file: File, bs: u64, count: u64, seek: u64, path: &Path) -> Result<(), Error> {
    let args = [
        format!("bs={bs}"),
        format!("count={count}"),
        format!("seek={seek}"),
        "iflag=fullblock".to_string(),
        "conv=fsync".to_string(),
    ];
    let status = spawn_dd(file, &args)?
        .wait()
        .map_err(|e| Error::Kill(format!("error waiting for dd on {}: {e}", path.display())))?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::Kill(format!(
            "dd overwrite of {} failed: {status}",
            path.display()
        )))
    }
}

/// Start dd reading /dev/urandom with `target` as standard output. The
/// `Command`, and with it the daemon's copy of `target`, is dropped before
/// this returns.
fn spawn_dd(target: File, args: &[String]) -> Result<Child, Error> {
    Command::new("dd")
        .arg("if=/dev/urandom")
        .args(args)
        .stdout(target)
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| Error::Kill(format!("failed to spawn dd: {e}")))
}

fn clear_nonblock(file: &File) -> nix::Result<()> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    let fd = file.as_raw_fd();
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags.difference(OFlag::O_NONBLOCK)))?;
    Ok(())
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
fn config_dir_to_remove(config_path: &Path) -> Option<&Path> {
    let parent = config_path.parent()?;
    if !parent.is_absolute() || parent.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    (parent.file_name() == Some(OsStr::new("plugkill"))).then_some(parent)
}

/// Remove the plugkill binary, the directory holding the loaded config, and
/// the log directory `/var/log/plugkill`.
fn melt_self(dry_run: bool, config_path: &Path) {
    let target = config_dir_to_remove(config_path);

    if dry_run {
        match target {
            Some(dir) => info!(
                "[DRY RUN] would melt self (remove binary, {} and log directory)",
                dir.display()
            ),
            None => info!(
                "[DRY RUN] would melt self (remove binary and log directory; would refuse to remove config directory of {}, not a directory named plugkill)",
                config_path.display()
            ),
        }
        return;
    }

    // Emit the refusal, if any, before any removal happens: it is the one
    // diagnostic that matters here, and it should get the most possible time
    // to reach its destination before the log directory disappears too.
    if target.is_none() {
        warn!(
            "refusing to remove the config directory of {}: not a directory named plugkill",
            config_path.display()
        );
    }

    info!("melting self, removing binary, config directory and log directory");

    if let Ok(exe) = std::env::current_exe()
        && let Err(e) = fs::remove_file(&exe)
    {
        error!("cannot remove own binary {}: {e}", exe.display());
    }

    if let Some(dir) = target
        && let Err(e) = fs::remove_dir_all(dir)
    {
        error!("cannot remove config directory {}: {e}", dir.display());
    }

    if let Err(e) = fs::remove_dir_all("/var/log/plugkill") {
        error!("cannot remove /var/log/plugkill: {e}");
    }
}

/// One way of taking the machine down. [`METHODS`] lists them in the order
/// [`power_off`] tries them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PowerOffMethod {
    /// reboot(2) asking for power-off.
    RebootPowerOff,
    /// The platform power-off command, killed after [`POWEROFF_COMMAND_TIMEOUT`].
    Command,
    /// `o` written to /proc/sysrq-trigger.
    #[cfg(target_os = "linux")]
    Sysrq,
    /// reboot(2) asking for a reboot: not a power-off, but the machine still
    /// goes down.
    RebootAutoboot,
}

#[cfg(target_os = "linux")]
pub(crate) const METHODS: &[PowerOffMethod] = &[
    PowerOffMethod::RebootPowerOff,
    PowerOffMethod::Command,
    PowerOffMethod::Sysrq,
    PowerOffMethod::RebootAutoboot,
];

#[cfg(not(target_os = "linux"))]
pub(crate) const METHODS: &[PowerOffMethod] = &[
    PowerOffMethod::RebootPowerOff,
    PowerOffMethod::Command,
    PowerOffMethod::RebootAutoboot,
];

/// What [`power_off`] calls into, so tests can stand in for reboot(2).
pub(crate) trait PowerOff: Sync {
    /// Try one method. Any return means the machine is still running.
    fn attempt(&self, method: PowerOffMethod) -> Result<(), String>;

    /// Wait between two rounds of [`METHODS`].
    fn pause(&self) {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The real power-off.
pub(crate) struct SystemPowerOff;

impl PowerOff for SystemPowerOff {
    fn attempt(&self, method: PowerOffMethod) -> Result<(), String> {
        match method {
            PowerOffMethod::RebootPowerOff => reboot_syscall(RebootTarget::PowerOff),
            PowerOffMethod::Command => poweroff_command(),
            #[cfg(target_os = "linux")]
            PowerOffMethod::Sysrq => sysrq_power_off(Path::new("/proc/sysrq-trigger")),
            PowerOffMethod::RebootAutoboot => reboot_syscall(RebootTarget::Autoboot),
        }
    }
}

/// Take the machine down. Tries every method in [`METHODS`] in order, pauses,
/// and starts again, for as long as the machine keeps running.
pub(crate) fn power_off(power: &dyn PowerOff) -> ! {
    loop {
        for &method in METHODS {
            info!("power-off: trying {method:?}");
            match power.attempt(method) {
                Ok(()) => error!("power-off: {method:?} returned and the system is still up"),
                Err(e) => error!("power-off: {method:?} failed: {e}"),
            }
        }
        power.pause();
    }
}

enum RebootTarget {
    PowerOff,
    Autoboot,
}

#[cfg(target_os = "linux")]
fn reboot_syscall(target: RebootTarget) -> Result<(), String> {
    use nix::sys::reboot::{RebootMode, reboot};
    let mode = match target {
        RebootTarget::PowerOff => RebootMode::RB_POWER_OFF,
        RebootTarget::Autoboot => RebootMode::RB_AUTOBOOT,
    };
    match reboot(mode) {
        Ok(infallible) => match infallible {},
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(target_os = "freebsd")]
fn reboot_syscall(target: RebootTarget) -> Result<(), String> {
    // From sys/reboot.h; the libc crate does not export it for FreeBSD.
    const RB_AUTOBOOT: libc::c_int = 0;
    let howto = match target {
        RebootTarget::PowerOff => libc::RB_POWEROFF,
        RebootTarget::Autoboot => RB_AUTOBOOT,
    };
    // SAFETY: reboot() takes one int flag and does not return on success.
    unsafe { libc::reboot(howto) };
    Err(std::io::Error::last_os_error().to_string())
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
fn reboot_syscall(target: RebootTarget) -> Result<(), String> {
    let (RebootTarget::PowerOff | RebootTarget::Autoboot) = target;
    Err("no reboot syscall on this platform".to_string())
}

/// Write `o` to the sysrq trigger. Opens without `O_CREAT`, so with /proc not
/// mounted this fails rather than leaving a regular file at `trigger`.
#[cfg(target_os = "linux")]
fn sysrq_power_off(trigger: &Path) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .open(trigger)
        .and_then(|mut f| f.write_all(b"o"))
        .map_err(|e| e.to_string())
}

/// Run the platform power-off command, killing it if it outlives
/// [`POWEROFF_COMMAND_TIMEOUT`].
fn poweroff_command() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    let (cmd, args) = ("poweroff", ["-f"].as_slice());
    #[cfg(target_os = "freebsd")]
    let (cmd, args) = ("shutdown", ["-p", "now"].as_slice());
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    let (cmd, args) = ("shutdown", ["-h", "now"].as_slice());

    let mut child = Command::new(cmd)
        .args(args)
        .spawn()
        .map_err(|e| format!("cannot run {cmd}: {e}"))?;
    match child.wait_timeout(POWEROFF_COMMAND_TIMEOUT) {
        Ok(Some(status)) if status.success() => Ok(()),
        Ok(Some(status)) => Err(format!("{cmd} exited with status: {status}")),
        Ok(None) => {
            let _ = child.kill();
            reap_killed_child(&mut child);
            Err(format!(
                "{cmd} timed out after {POWEROFF_COMMAND_TIMEOUT:?}"
            ))
        }
        Err(e) => Err(format!("error waiting for {cmd}: {e}")),
    }
}

/// Install the daemon's panic hook. A panic once a kill has started powers
/// off through `power`. Any other panic logs and aborts, so the service
/// manager restarts the daemon.
pub(crate) fn install_panic_hook(power: &'static dyn PowerOff) {
    std::panic::set_hook(Box::new(move |info| {
        if KILL_STARTED.load(Ordering::SeqCst) {
            error!("panic during the kill sequence, powering off: {info}");
            power_off(power);
        }
        error!("panic, aborting: {info}");
        std::process::abort();
    }));
}

/// Block every blockable signal on the calling thread and return the mask it
/// had before. Threads spawned afterwards start with the same mask. Does not
/// allocate, so a forked child may call it.
pub(crate) fn block_all_signals() -> nix::Result<SigSet> {
    SigSet::all().thread_swap_mask(SigmaskHow::SIG_SETMASK)
}

/// Blocks every signal on the creating thread until dropped. A thread spawned
/// while it lives keeps every signal blocked for its whole life, so a signal
/// sent to the process can only be delivered to the main thread, and the kill
/// sequence blocking signals there is enough to hold them all off.
#[must_use]
pub(crate) struct SignalsBlocked(Option<SigSet>);

impl SignalsBlocked {
    pub(crate) fn new() -> Self {
        match block_all_signals() {
            Ok(old) => Self(Some(old)),
            Err(e) => {
                error!("cannot block signals before starting helper threads: {e}");
                Self(None)
            }
        }
    }

    /// Sleep with the mask this guard replaced, then block every signal
    /// again. A thread holding the guard takes signals only while it sleeps
    /// here, and any thread it starts, a library's included, gets the full
    /// mask.
    pub(crate) fn sleep_unblocked(&self, duration: Duration) {
        let Some(old) = self.0 else {
            std::thread::sleep(duration);
            return;
        };
        if let Err(e) = old.thread_set_mask() {
            error!("cannot restore the signal mask: {e}");
        }
        std::thread::sleep(duration);
        if let Err(e) = block_all_signals() {
            error!("cannot block signals again after sleeping: {e}");
        }
    }
}

impl Drop for SignalsBlocked {
    fn drop(&mut self) {
        if let Some(old) = self.0
            && let Err(e) = old.thread_set_mask()
        {
            error!("cannot restore the signal mask: {e}");
        }
    }
}

/// Wait a bounded time for a killed child; a child stuck in uninterruptible
/// sleep would otherwise block the rest of the escalation.
fn reap_killed_child(child: &mut Child) {
    let _ = child.wait_timeout(REAP_TIMEOUT);
}

/// Trait extension for Child to add wait_timeout.
trait ChildExt {
    fn wait_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<std::process::ExitStatus>, std::io::Error>;
}

impl ChildExt for std::process::Child {
    fn wait_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<std::process::ExitStatus>, std::io::Error> {
        let start = std::time::Instant::now();
        let poll_interval = Duration::from_millis(50);

        loop {
            match self.try_wait()? {
                Some(status) => return Ok(Some(status)),
                None => {
                    if start.elapsed() >= timeout {
                        return Ok(None);
                    }
                    std::thread::sleep(poll_interval);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shred_file_rejects_relative_path() {
        let err = shred_file(Path::new("relative/path.txt"), false);
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("non-absolute"));
    }

    #[test]
    fn test_shred_file_rejects_path_traversal() {
        let err = shred_file(Path::new("/tmp/../etc/shadow"), false);
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains(".."));
    }

    #[test]
    fn test_shred_file_dry_run() {
        // Should succeed without touching the filesystem
        let result = shred_file(Path::new("/tmp/nonexistent_test_file"), true);
        assert!(result.is_ok());
    }

    #[test]
    fn test_shred_file_real() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.txt");
        fs::write(&path, "sensitive data here!!!").unwrap();

        assert!(path.exists());
        let result = shred_file(&path, false);
        assert!(result.is_ok());
        assert!(!path.exists());
    }

    #[test]
    fn test_shred_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.txt");
        fs::write(&path, "").unwrap();

        let result = shred_file(&path, false);
        assert!(result.is_ok());
        assert!(!path.exists());
    }

    #[test]
    fn test_shred_directory_dry_run() {
        let result = shred_directory(Path::new("/tmp/nonexistent_dir"), true);
        assert!(result.is_ok());
    }

    #[test]
    fn test_shred_directory_real() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("subdir");
        fs::create_dir(&sub).unwrap();
        fs::write(dir.path().join("file1.txt"), "secret1").unwrap();
        fs::write(sub.join("file2.txt"), "secret2").unwrap();

        let target = dir.path().to_path_buf();
        let result = shred_directory(&target, false);
        assert!(result.is_ok());
        assert!(!target.exists());
    }

    /// Run `shred_directory` on a thread and give up after one second, so a
    /// walk that loops or blocks fails the test instead of hanging it.
    fn shred_directory_within_one_second(
        path: &Path,
    ) -> Result<Result<(), Error>, std::sync::mpsc::RecvTimeoutError> {
        let path = path.to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(shred_directory(&path, false));
        });
        rx.recv_timeout(Duration::from_secs(1))
    }

    #[test]
    fn test_shred_directory_does_not_follow_symlink_to_outside_dir() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let outside_file = outside.join("keep.txt");
        fs::write(&outside_file, "not named in the config").unwrap();

        let target = dir.path().join("secrets");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("secret.txt"), "secret").unwrap();
        let link = target.join("link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        shred_directory(&target, false).unwrap();

        assert_eq!(
            fs::read_to_string(&outside_file).unwrap(),
            "not named in the config"
        );
        assert!(fs::symlink_metadata(&link).is_err());
        assert!(fs::symlink_metadata(&target).is_err());
    }

    #[test]
    fn test_shred_directory_symlink_cycle_returns() {
        let dir = tempfile::tempdir().unwrap();
        let cycle = dir.path().join("cycle");
        fs::create_dir(&cycle).unwrap();
        std::os::unix::fs::symlink(".", cycle.join("a")).unwrap();
        std::os::unix::fs::symlink(".", cycle.join("b")).unwrap();
        fs::set_permissions(&cycle, std::os::unix::fs::PermissionsExt::from_mode(0o555)).unwrap();

        let target = dir.path().join("secrets");
        fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&cycle, target.join("link")).unwrap();

        let result = shred_directory_within_one_second(&target);

        fs::set_permissions(&cycle, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        result
            .expect("shred_directory did not return within one second")
            .unwrap();
        assert!(fs::symlink_metadata(&target).is_err());
        assert!(fs::symlink_metadata(cycle.join("a")).is_ok());
        assert!(fs::symlink_metadata(cycle.join("b")).is_ok());
    }

    #[test]
    fn test_shred_directory_configured_path_is_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let outside_file = outside.join("keep.txt");
        fs::write(&outside_file, "not named in the config").unwrap();

        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("secret.txt"), "secret").unwrap();
        fs::create_dir(real.join("sub")).unwrap();
        fs::write(real.join("sub").join("secret2.txt"), "secret2").unwrap();
        std::os::unix::fs::symlink(&outside, real.join("link")).unwrap();

        let configured = dir.path().join("configured");
        std::os::unix::fs::symlink(&real, &configured).unwrap();

        shred_directory(&configured, false).unwrap();

        assert!(fs::symlink_metadata(&real).is_err());
        assert!(fs::symlink_metadata(&configured).is_ok());
        assert!(!real.join("secret.txt").exists());
        assert!(!real.join("sub").exists());
        assert!(fs::symlink_metadata(real.join("link")).is_err());
        assert_eq!(
            fs::read_to_string(&outside_file).unwrap(),
            "not named in the config"
        );
    }

    #[test]
    fn test_shred_directory_removes_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("secrets");
        fs::create_dir(&target).unwrap();
        let fifo = target.join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();

        shred_directory_within_one_second(&target)
            .expect("shred_directory did not return within one second")
            .unwrap();

        assert!(fs::symlink_metadata(&fifo).is_err());
        assert!(fs::symlink_metadata(&target).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_shred_file_waits_for_lease_break() {
        use std::os::fd::AsRawFd;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("leased.txt");
        fs::write(&path, "secret").unwrap();

        // The kernel sends SIGIO to the lease holder when the lease is broken.
        // SAFETY: SIG_IGN is a valid disposition for SIGIO.
        unsafe { libc::signal(libc::SIGIO, libc::SIG_IGN) };
        let holder = File::open(&path).unwrap();
        // SAFETY: `holder` stays open for the whole call.
        if unsafe { libc::fcntl(holder.as_raw_fd(), libc::F_SETLEASE, libc::F_RDLCK) } != 0 {
            eprintln!(
                "skipping: lease refused here: {}",
                std::io::Error::last_os_error()
            );
            return;
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let shred_path = path.clone();
        std::thread::spawn(move || {
            let _ = tx.send(shred_file(&shred_path, false));
        });

        std::thread::sleep(Duration::from_millis(300));
        assert!(
            rx.try_recv().is_err(),
            "shred_file returned while the lease was still held"
        );
        // SAFETY: as above.
        assert_eq!(
            unsafe { libc::fcntl(holder.as_raw_fd(), libc::F_SETLEASE, libc::F_UNLCK) },
            0
        );

        rx.recv_timeout(Duration::from_secs(5))
            .expect("shred_file did not return after the lease was released")
            .unwrap();
        assert!(fs::symlink_metadata(&path).is_err());
    }

    #[test]
    fn test_execute_command_dry_run() {
        let argv = vec!["echo".to_string(), "hello".to_string()];
        let result = execute_command(&argv, true);
        assert!(result.is_ok());
    }

    #[test]
    fn test_execute_command_empty() {
        let argv: Vec<String> = vec![];
        let result = execute_command(&argv, false);
        assert!(result.is_err());
    }

    #[test]
    fn test_execute_command_real() {
        let argv = vec!["true".to_string()];
        let result = execute_command(&argv, false);
        assert!(result.is_ok());
    }

    #[test]
    fn test_reap_killed_child_stops_at_timeout() {
        let mut running = Command::new("sleep").arg("30").spawn().unwrap();
        let start = Instant::now();
        reap_killed_child(&mut running);
        let elapsed = start.elapsed();
        let _ = running.kill();
        let _ = running.wait();
        assert!(elapsed < REAP_TIMEOUT + Duration::from_millis(500));
    }

    #[test]
    fn test_reap_killed_child_reaps_exited_child() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let _ = child.kill();
        reap_killed_child(&mut child);
        assert!(child.try_wait().unwrap().is_some());
    }

    /// Run `overwrite_swap` on a thread and give up after one second.
    fn overwrite_swap_within_one_second(
        path: &Path,
    ) -> Result<Result<(), Error>, std::sync::mpsc::RecvTimeoutError> {
        let path = path.to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(overwrite_swap(&path));
        });
        rx.recv_timeout(Duration::from_secs(1))
    }

    #[cfg(target_os = "linux")]
    fn zero_file(path: &Path, len: usize) {
        fs::write(path, vec![0u8; len]).unwrap();
    }

    fn has_no_zero_block(data: &[u8]) -> bool {
        data.chunks(4096).all(|block| block.iter().any(|&b| b != 0))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_overwrite_swap_file_of_whole_mebibytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapfile");
        zero_file(&path, 3 << 20);

        overwrite_swap(&path).unwrap();

        let data = fs::read(&path).unwrap();
        assert_eq!(data.len(), 3 << 20);
        assert!(has_no_zero_block(&data));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_overwrite_swap_file_with_partial_mebibyte() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapfile");
        let len = (1 << 20) + 4097;
        zero_file(&path, len);

        overwrite_swap(&path).unwrap();

        let data = fs::read(&path).unwrap();
        assert_eq!(data.len(), len);
        assert!(has_no_zero_block(&data[..1 << 20]));
        assert!(data[len - 4097..].iter().any(|&b| b != 0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_overwrite_swap_file_under_one_mebibyte() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapfile");
        zero_file(&path, 6144);

        overwrite_swap(&path).unwrap();

        let data = fs::read(&path).unwrap();
        assert_eq!(data.len(), 6144);
        assert!(data.chunks(2048).all(|b| b.iter().any(|&b| b != 0)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_overwrite_swap_follows_symlink_and_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("swapfile");
        let link = dir.path().join("link");
        let len = (1 << 20) + 4097;
        zero_file(&target, len);
        std::os::unix::fs::symlink(&target, &link).unwrap();

        overwrite_swap(&link).unwrap();

        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let data = fs::read(&target).unwrap();
        assert_eq!(data.len(), len);
        assert!(has_no_zero_block(&data[..1 << 20]));
        assert!(data[len - 4097..].iter().any(|&b| b != 0));
    }

    #[test]
    fn test_overwrite_swap_missing_path_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing");

        assert!(overwrite_swap(&path).is_err());
        assert!(fs::symlink_metadata(&path).is_err());
    }

    #[test]
    fn test_overwrite_swap_refuses_fifo_and_directory() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();

        assert!(
            overwrite_swap_within_one_second(&fifo)
                .expect("overwrite_swap blocked on a FIFO")
                .is_err()
        );
        assert!(overwrite_swap(dir.path()).is_err());
    }

    #[test]
    fn test_overwrite_swap_leaves_fifo_unopened() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let reader_path = fifo.clone();
        // An open for reading waits until the FIFO is opened for writing.
        let reader = std::thread::spawn(move || {
            let opened = File::open(&reader_path);
            let _ = tx.send(());
            opened
        });
        std::thread::sleep(Duration::from_millis(200));

        let err = overwrite_swap(&fifo).unwrap_err();
        assert!(err.to_string().contains("it is a FIFO"), "{err}");
        assert!(
            rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "overwrite_swap opened the FIFO"
        );

        let _writer = OpenOptions::new().write(true).open(&fifo).unwrap();
        reader.join().unwrap().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_overwrite_swap_refuses_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapfile");
        fs::write(&path, b"").unwrap();

        let err = overwrite_swap(&path).unwrap_err();
        assert!(err.to_string().contains("it is empty"), "{err}");
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    }

    #[cfg(target_os = "freebsd")]
    #[test]
    fn test_overwrite_swap_refuses_device_of_size_zero() {
        // /dev/full, so a missing refusal makes dd fail instead of running
        // forever. The error is the refusal, so no dd ran.
        let err = overwrite_swap(Path::new("/dev/full")).unwrap_err();
        assert!(
            err.to_string()
                .contains("refusing to overwrite swap device /dev/full: it is empty"),
            "{err}"
        );
    }

    /// Read `path` to its end in blocks of 4096 bytes: a FreeBSD disk device
    /// fails a read whose length is not a multiple of its sector size.
    fn read_in_blocks(path: &Path) -> Vec<u8> {
        let mut file = File::open(path).unwrap();
        let mut data = Vec::new();
        let mut block = [0u8; 4096];
        loop {
            match file.read(&mut block).unwrap() {
                0 => return data,
                n => data.extend_from_slice(&block[..n]),
            }
        }
    }

    /// CI runs this on a loop device on Linux and a memory disk on FreeBSD,
    /// each 3 MiB + 2048 bytes of zeros, see `.github/workflows/ci.yml`.
    #[test]
    #[ignore = "needs a scratch device in PLUGKILL_TEST_SWAP_DEVICE"]
    fn test_overwrite_swap_device() {
        let device = std::env::var_os("PLUGKILL_TEST_SWAP_DEVICE")
            .expect("PLUGKILL_TEST_SWAP_DEVICE is not set");
        let device = Path::new(&device);
        let before = read_in_blocks(device);
        assert_eq!(before.len() as u64 % MIB, 2048);
        assert!(before.iter().all(|&b| b == 0));

        overwrite_swap(device).unwrap();

        let data = read_in_blocks(device);
        assert_eq!(data.len(), before.len());
        let zero_blocks: Vec<usize> = data
            .chunks(4096)
            .enumerate()
            .filter(|(_, block)| block.iter().all(|&b| b == 0))
            .map(|(i, _)| i * 4096)
            .collect();
        assert!(
            zero_blocks.is_empty(),
            "of {} bytes, the 4 KiB blocks at these offsets are still zero: {zero_blocks:?}",
            data.len()
        );
        assert!(data[data.len() - 2048..].iter().any(|&b| b != 0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_overwrite_swap_refuses_character_device() {
        // /dev/full, so a missing refusal makes dd fail instead of running forever.
        let err = overwrite_swap(Path::new("/dev/full")).unwrap_err();
        assert!(
            err.to_string()
                .contains("refusing to overwrite swap device /dev/full: it is a character device"),
            "{err}"
        );
    }

    #[cfg(target_os = "freebsd")]
    #[test]
    fn test_overwrite_swap_refuses_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapfile");
        fs::write(&path, [0u8; 8192]).unwrap();

        let err = overwrite_swap(&path).unwrap_err();
        assert!(err.to_string().contains("it is a regular file"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), [0u8; 8192]);
    }

    #[test]
    fn test_wipe_swap_dry_run_opens_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let file = dir.path().join("swapfile");
        fs::write(&file, [0u8; 8192]).unwrap();

        assert!(wipe_swap(missing.to_str().unwrap(), true).is_ok());
        assert!(wipe_swap(file.to_str().unwrap(), true).is_ok());
        assert!(fs::symlink_metadata(&missing).is_err());
        assert_eq!(fs::read(&file).unwrap(), [0u8; 8192]);
    }

    #[test]
    fn test_shred_directory_rejects_relative() {
        let err = shred_directory(Path::new("relative/dir"), false);
        assert!(err.is_err());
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
    fn test_melt_self_dry_run_removes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_dir = dir.path().join("plugkill");
        fs::create_dir(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("config.toml");
        fs::write(&cfg_path, "").unwrap();

        melt_self(true, &cfg_path);

        assert!(cfg_path.exists());
        assert!(cfg_dir.exists());
    }

    /// Payload a fake's `pause` unwinds with to get out of [`power_off`].
    struct StopEscalation;

    /// Every method fails, except the command, which "succeeds" without the
    /// machine going down. Stops the loop after `rounds` rounds.
    struct FailingPowerOff {
        calls: std::sync::Mutex<Vec<PowerOffMethod>>,
        pauses: std::sync::atomic::AtomicUsize,
        rounds: usize,
    }

    impl PowerOff for FailingPowerOff {
        fn attempt(&self, method: PowerOffMethod) -> Result<(), String> {
            self.calls.lock().unwrap().push(method);
            match method {
                PowerOffMethod::Command => Ok(()),
                _ => Err("refused".to_string()),
            }
        }

        fn pause(&self) {
            if self.pauses.fetch_add(1, Ordering::SeqCst) + 1 == self.rounds {
                std::panic::resume_unwind(Box::new(StopEscalation));
            }
        }
    }

    #[test]
    fn test_power_off_tries_every_method_in_order_and_keeps_going() {
        let fake = FailingPowerOff {
            calls: std::sync::Mutex::new(Vec::new()),
            pauses: std::sync::atomic::AtomicUsize::new(0),
            rounds: 3,
        };
        let out: std::thread::Result<()> =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| power_off(&fake)));
        // power_off returns `!`: the only way out is the fake's unwind.
        assert!(out.unwrap_err().downcast::<StopEscalation>().is_ok());

        let expected: Vec<_> = METHODS
            .iter()
            .copied()
            .cycle()
            .take(3 * METHODS.len())
            .collect();
        assert_eq!(*fake.calls.lock().unwrap(), expected);
        #[cfg(target_os = "linux")]
        assert_eq!(
            METHODS,
            [
                PowerOffMethod::RebootPowerOff,
                PowerOffMethod::Command,
                PowerOffMethod::Sysrq,
                PowerOffMethod::RebootAutoboot,
            ]
        );
    }

    /// Environment variable naming the test a re-run of this binary is for.
    const CHILD_TEST: &str = "PLUGKILL_KILL_TEST_CHILD";

    /// Exit status of a child whose fake power-off was called.
    const POWERED_OFF: i32 = 42;

    /// Stands in for the real power-off in a child process: the "machine
    /// goes down" by exiting with [`POWERED_OFF`].
    struct ExitingPowerOff;

    impl PowerOff for ExitingPowerOff {
        fn attempt(&self, method: PowerOffMethod) -> Result<(), String> {
            println!("fake power-off: {method:?}");
            std::process::exit(POWERED_OFF);
        }
    }

    /// Directory a child works in, set by [`run_child`] when given one.
    const CHILD_DIR: &str = "PLUGKILL_KILL_TEST_DIR";

    /// Run `test` alone in a fresh copy of this test binary with
    /// [`CHILD_TEST`] set, so a panic hook is only installed there.
    fn run_child(test: &str, dir: Option<&Path>) -> std::process::Output {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_TEST, test);
        if let Some(dir) = dir {
            cmd.env(CHILD_DIR, dir);
        }
        cmd.output().unwrap()
    }

    fn is_child(test: &str) -> bool {
        std::env::var(CHILD_TEST).is_ok_and(|t| t == test)
    }

    /// Reports what the kill sequence had done by the time it reached
    /// power-off, then "powers off" by exiting with [`POWERED_OFF`].
    struct CheckingPowerOff;

    impl PowerOff for CheckingPowerOff {
        fn attempt(&self, _: PowerOffMethod) -> Result<(), String> {
            use nix::sys::signal::Signal;
            let mask = SigSet::thread_get_mask().unwrap();
            println!(
                "kill started: {}, SIGHUP blocked: {}, SIGTERM blocked: {}",
                KILL_STARTED.load(Ordering::SeqCst),
                mask.contains(Signal::SIGHUP),
                mask.contains(Signal::SIGTERM),
            );
            std::process::exit(POWERED_OFF);
        }
    }

    #[test]
    fn test_the_kill_sequence_sets_the_flag_and_blocks_signals() {
        const NAME: &str = "kill::tests::test_the_kill_sequence_sets_the_flag_and_blocks_signals";
        if is_child(NAME) {
            let dir = std::path::PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
            let mut config = Config::default();
            config.general.dry_run = false;
            config.general.log_file = dir.join("plugkill.log");
            config.destruction.do_sync = false;
            // Nothing to destroy: the defaults name no files, folders or
            // commands, and leave melt_self off.
            assert!(config.destruction.files_to_remove.is_empty());
            assert!(config.destruction.folders_to_remove.is_empty());
            assert!(config.commands.kill_commands.is_empty());
            assert!(!config.destruction.melt_self);
            assert!(!config.destruction.do_wipe_swap);
            execute_kill_sequence(
                &config,
                &dir.join("config.toml"),
                "test violation",
                &CheckingPowerOff,
            );
            unreachable!();
        }

        let dir = tempfile::tempdir().unwrap();
        let out = run_child(NAME, Some(dir.path()));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        assert!(
            stdout.contains("kill started: true, SIGHUP blocked: true, SIGTERM blocked: true"),
            "{stdout}"
        );
        let log = fs::read_to_string(dir.path().join("plugkill.log")).unwrap();
        assert!(log.contains("KILL: test violation"), "{log}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_sysrq_power_off_does_not_create_the_trigger() {
        let dir = tempfile::tempdir().unwrap();
        let trigger = dir.path().join("sysrq-trigger");
        assert!(sysrq_power_off(&trigger).is_err());
        assert!(!trigger.exists(), "sysrq power-off created {trigger:?}");
    }

    fn fake_destruction_step() {
        panic!("fake destruction step failed");
    }

    #[test]
    fn test_a_panic_once_the_kill_started_powers_off() {
        const NAME: &str = "kill::tests::test_a_panic_once_the_kill_started_powers_off";
        if is_child(NAME) {
            install_panic_hook(&ExitingPowerOff);
            KILL_STARTED.store(true, Ordering::SeqCst);
            fake_destruction_step();
            unreachable!();
        }

        let out = run_child(NAME, None);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        assert!(
            stdout.contains("fake power-off: RebootPowerOff"),
            "{stdout}"
        );
    }

    #[test]
    fn test_a_panic_outside_a_kill_aborts_without_powering_off() {
        use std::os::unix::process::ExitStatusExt;
        const NAME: &str = "kill::tests::test_a_panic_outside_a_kill_aborts_without_powering_off";
        if is_child(NAME) {
            install_panic_hook(&ExitingPowerOff);
            fake_destruction_step();
            unreachable!();
        }

        let out = run_child(NAME, None);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.signal(), Some(libc::SIGABRT), "child: {out:?}");
        assert!(!stdout.contains("fake power-off"), "{stdout}");
    }

    /// Fork a child that optionally blocks every signal, sends itself
    /// SIGHUP, SIGQUIT and SIGUSR1 (or only SIGHUP when nothing is
    /// blocked, to keep a core dump out of the control case), and exits 0 if
    /// it is still alive. Returns the raw wait status.
    fn signal_self_in_forked_child(block: bool) -> libc::c_int {
        // SAFETY: the child makes only async-signal-safe calls (sigprocmask
        // via pthread_sigmask, getpid, kill, _exit) and never returns.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let signals: &[libc::c_int] = if block {
                if block_all_signals().is_err() {
                    // SAFETY: _exit is async-signal-safe and ends the child.
                    unsafe { libc::_exit(2) };
                }
                &[libc::SIGHUP, libc::SIGQUIT, libc::SIGUSR1]
            } else {
                &[libc::SIGHUP]
            };
            for &sig in signals {
                // SAFETY: getpid and kill are async-signal-safe.
                unsafe { libc::kill(libc::getpid(), sig) };
            }
            // SAFETY: as above.
            unsafe { libc::_exit(0) };
        }
        let mut status = 0;
        // SAFETY: pid is our own child and status a valid out pointer.
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid);
        status
    }

    #[test]
    fn test_blocked_signals_do_not_terminate() {
        let status = signal_self_in_forked_child(true);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "child did not survive: status {status:#x}"
        );

        // Control: the same SIGHUP without the mask ends the child.
        let status = signal_self_in_forked_child(false);
        assert!(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGHUP);
    }

    #[test]
    fn test_threads_spawned_under_signals_blocked_keep_every_signal_blocked() {
        use nix::sys::signal::Signal;
        let before = SigSet::thread_get_mask().unwrap();
        let helper_mask = {
            let _blocked = SignalsBlocked::new();
            std::thread::spawn(|| SigSet::thread_get_mask().unwrap())
                .join()
                .unwrap()
        };
        for sig in [
            Signal::SIGHUP,
            Signal::SIGINT,
            Signal::SIGQUIT,
            Signal::SIGTERM,
            Signal::SIGUSR1,
            Signal::SIGUSR2,
        ] {
            assert!(helper_mask.contains(sig), "{sig} not blocked in helper");
        }
        assert_eq!(SigSet::thread_get_mask().unwrap(), before);
    }

    /// Whether the thread `tid` of this process blocks `sig`, from its
    /// `SigBlk` line in /proc.
    #[cfg(target_os = "linux")]
    fn thread_blocks(tid: nix::unistd::Pid, sig: libc::c_int) -> bool {
        let status = fs::read_to_string(format!("/proc/self/task/{tid}/status")).unwrap();
        let mask = status
            .lines()
            .find_map(|l| l.strip_prefix("SigBlk:"))
            .unwrap()
            .trim();
        u64::from_str_radix(mask, 16).unwrap() & (1 << (sig - 1)) != 0
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_sleep_unblocked_opens_the_mask_only_while_sleeping() {
        use nix::sys::signal::Signal;
        let before = SigSet::thread_get_mask().unwrap();
        assert!(!before.contains(Signal::SIGTERM) && !before.contains(Signal::SIGHUP));
        let tid = nix::unistd::gettid();

        let signals = SignalsBlocked::new();
        let observer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            [libc::SIGHUP, libc::SIGTERM].map(|sig| thread_blocks(tid, sig))
        });
        signals.sleep_unblocked(Duration::from_millis(500));
        assert_eq!(observer.join().unwrap(), [false, false], "blocked in sleep");

        let after = SigSet::thread_get_mask().unwrap();
        assert!(after.contains(Signal::SIGHUP) && after.contains(Signal::SIGTERM));
        drop(signals);
        assert_eq!(SigSet::thread_get_mask().unwrap(), before);
    }
}
