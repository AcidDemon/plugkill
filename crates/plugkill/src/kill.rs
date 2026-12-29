use log::{debug, error, info, warn};
use nix::dir::{Dir, OwningIter};
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::signal::{SigSet, SigmaskHow};
use nix::sys::stat::{FileStat, Mode, fstat, fstatat, lstat};
use nix::unistd::{UnlinkatFlags, unlinkat};
use plugkill_core::config::Config;
use plugkill_core::error::Error;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Maximum time to wait for a kill command to finish.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// How long one kill may wait for leases to be broken, for all files together.
/// The owner of a file can take a new lease after each break, so a limit per
/// file would let a few leased files hold the power-off back for minutes.
const LEASE_BUDGET: Duration = Duration::from_secs(15);

/// Pause between two attempts to open a file under a lease.
const LEASE_RETRY_INTERVAL: Duration = Duration::from_millis(100);

/// Buffer size for reading /dev/urandom (8 KiB).
const SHRED_BUF_SIZE: usize = 8192;

/// Number of overwrite passes for file shredding.
const SHRED_PASSES: u32 = 3;

/// How many directory levels below a configured folder the shredder enters.
/// The walk keeps one descriptor open per level, and a service may open 1024
/// files by default.
const MAX_SHRED_DEPTH: usize = 256;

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

    let mut lease_budget = LeaseBudget::new();

    for path in &config.destruction.files_to_remove {
        if let Err(e) = shred_file(path, dry_run, &mut lease_budget) {
            error!("failed to shred file {}: {e}", path.display());
        }
    }

    for path in &config.destruction.folders_to_remove {
        if let Err(e) = shred_directory(path, dry_run, &mut lease_budget) {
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

/// Device and inode number: which file a stat call saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    dev: libc::dev_t,
    ino: libc::ino_t,
}

impl FileId {
    fn of(st: &FileStat) -> Self {
        FileId {
            dev: st.st_dev,
            ino: st.st_ino,
        }
    }
}

/// The `S_IFMT` bits of `st`: `libc::S_IFREG`, `libc::S_IFDIR`, ...
fn file_type(st: &FileStat) -> libc::mode_t {
    st.st_mode & libc::S_IFMT
}

/// Overwrite a file with random data, fsync, then unlink.
///
/// Security notes:
/// - Refuses to follow symlinks (lstat, then O_NOFOLLOW)
/// - Overwrites only the file the lstat saw, see [`overwrite_open_file`]
/// - Warns on hardlinked files (nlink > 1) but proceeds
/// - Opens file once and reuses fd across passes to prevent TOCTOU
/// - Not effective against COW/journaling filesystems; use full disk encryption
fn shred_file(path: &Path, dry_run: bool, budget: &mut LeaseBudget) -> Result<(), Error> {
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

    let st = lstat(path).map_err(|e| {
        Error::Kill(format!(
            "cannot stat file {}: {}",
            path.display(),
            io::Error::from(e)
        ))
    })?;

    // A symlink is removed, never followed: the target is not what the config
    // named for destruction.
    if file_type(&st) == libc::S_IFLNK {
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
    if !matches!(file_type(&st), libc::S_IFREG | libc::S_IFDIR) {
        fs::remove_file(path)
            .map_err(|e| Error::Kill(format!("cannot remove {}: {e}", path.display())))?;
        return Ok(());
    }

    let name = CString::new(path.as_os_str().as_bytes()).map_err(|e| {
        Error::Kill(format!(
            "cannot open file for shredding {}: {e}",
            path.display()
        ))
    })?;
    let mut file = budget.open(None, &name).map_err(|e| open_error(path, e))?;
    overwrite_open_file(&mut file, path, FileId::of(&st))?;
    drop(file);

    fs::remove_file(path)
        .map_err(|e| Error::Kill(format!("cannot remove file {}: {e}", path.display())))?;

    debug!("shredded and removed: {}", path.display());
    Ok(())
}

/// Open `path`, relative to the directory `dir` if given, for writing without
/// following a symlink or blocking on a FIFO.
///
/// With O_NONBLOCK the open fails with EWOULDBLOCK while a lease on the file
/// is being broken, where a blocking open would wait for the break.
fn open_for_shredding(dir: Option<RawFd>, path: &CStr) -> io::Result<File> {
    let flags = OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    let fd = openat(dir, path, flags, Mode::empty())?;
    // SAFETY: openat returned a new descriptor that nothing else owns.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// One open attempt, as [`open_for_shredding`] makes it.
type OpenAttempt<'a> = Box<dyn FnMut(Option<RawFd>, &CStr) -> io::Result<File> + 'a>;

/// The time one kill has left to wait for leases on the files it shreds.
struct LeaseBudget<'a> {
    left: Duration,
    open: OpenAttempt<'a>,
    pause: Box<dyn FnMut(Duration) + 'a>,
}

impl LeaseBudget<'static> {
    fn new() -> Self {
        LeaseBudget {
            left: LEASE_BUDGET,
            open: Box::new(open_for_shredding),
            pause: Box::new(std::thread::sleep),
        }
    }
}

impl LeaseBudget<'_> {
    /// Open `path` for shredding. While the file is under a lease, retry
    /// until the open succeeds or the budget is used up. Once it is used up,
    /// every file gets one attempt.
    fn open(&mut self, dir: Option<RawFd>, path: &CStr) -> io::Result<File> {
        loop {
            match (self.open)(dir, path) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && !self.left.is_zero() => {
                    let wait = LEASE_RETRY_INTERVAL.min(self.left);
                    (self.pause)(wait);
                    self.left -= wait;
                }
                result => return result,
            }
        }
    }
}

/// The error for a file that [`LeaseBudget::open`] could not open.
fn open_error(path: &Path, e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::WouldBlock {
        Error::Kill(format!(
            "skipped {}: its lease was not released within the lease budget of {} s for this kill, the file stays on disk",
            path.display(),
            LEASE_BUDGET.as_secs()
        ))
    } else {
        Error::Kill(format!(
            "cannot open file for shredding {}: {e}",
            path.display()
        ))
    }
}

/// Overwrite the open file `file` (`path`) with random data, `SHRED_PASSES`
/// times with an fsync after each, up to the size it has now.
///
/// `expected` is the file the caller looked at before it opened `path`. The
/// name can be pointed at another file between the look and the open, for
/// example a hard link to a file outside the folder. If `file` is not
/// `expected`, or not a regular file, nothing is written.
fn overwrite_open_file(file: &mut File, path: &Path, expected: FileId) -> Result<(), Error> {
    let st = fstat(file.as_raw_fd()).map_err(|e| {
        Error::Kill(format!(
            "cannot stat file {}: {}",
            path.display(),
            io::Error::from(e)
        ))
    })?;

    if FileId::of(&st) != expected {
        error!(
            "{} was replaced by another file before it was opened, removing it without overwriting",
            path.display()
        );
        return Ok(());
    }
    if file_type(&st) != libc::S_IFREG {
        return Ok(());
    }

    if st.st_nlink > 1 {
        warn!(
            "file {} has {} hardlinks, data may remain accessible via other links",
            path.display(),
            st.st_nlink
        );
    }

    let file_size = usize::try_from(st.st_size).unwrap_or(0);
    if file_size == 0 {
        return Ok(());
    }

    let mut urandom = File::open("/dev/urandom")
        .map_err(|e| Error::Kill(format!("cannot open /dev/urandom: {e}")))?;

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

    Ok(())
}

/// Recursively shred all files in a directory, then remove the directory tree.
///
/// If `path` itself is a symlink to a directory, the target is resolved once
/// and walked. Below that, symlinks are removed and never followed.
fn shred_directory(path: &Path, dry_run: bool, budget: &mut LeaseBudget) -> Result<(), Error> {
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
        Ok(m) if m.is_dir() => shred_tree(&dir, budget),
        _ => Ok(()),
    }
}

/// One open directory of the walk below a configured folder.
struct Level {
    entries: OwningIter,
    /// Name in the directory one level up. Empty for the configured folder.
    name: CString,
    /// For log messages only. No call takes it.
    path: PathBuf,
}

/// Open the configured folder `path` as the first level of the walk.
fn open_folder(path: &Path) -> Result<Level, Error> {
    let dir =
        Dir::open(path, OFlag::O_DIRECTORY | OFlag::O_CLOEXEC, Mode::empty()).map_err(|e| {
            Error::Kill(format!(
                "cannot read directory {}: {}",
                path.display(),
                io::Error::from(e)
            ))
        })?;
    Ok(Level {
        entries: dir.into_iter(),
        name: CString::default(),
        path: path.to_path_buf(),
    })
}

/// Shred everything below the directory `path`, then remove it.
///
/// Below `path` every step goes through the descriptor of the parent
/// directory and the entry name, so an entry that is replaced by a symlink
/// while the walk runs cannot lead it out of the folder.
fn shred_tree(path: &Path, budget: &mut LeaseBudget) -> Result<(), Error> {
    let mut levels = vec![open_folder(path)?];
    walk(&mut levels, budget);
    fs::remove_dir(path)
        .map_err(|e| Error::Kill(format!("cannot remove directory {}: {e}", path.display())))
}

/// Shred everything below the bottom level of `levels`. A directory below it
/// is pushed as a new level and removed when its entries are done. The bottom
/// level is closed but not removed.
fn walk(levels: &mut Vec<Level>, budget: &mut LeaseBudget) {
    while let Some(level) = levels.last_mut() {
        let entry = match level.entries.next() {
            Some(Ok(entry)) => entry,
            Some(Err(e)) => {
                warn!(
                    "error reading directory entry in {}: {}",
                    level.path.display(),
                    io::Error::from(e)
                );
                leave_level(levels);
                continue;
            }
            None => {
                leave_level(levels);
                continue;
            }
        };
        let name = entry.file_name();
        if name != c"." && name != c".." {
            shred_entry(levels, name.to_owned(), budget);
        }
    }
}

/// Close the top level and remove its directory from the level below.
fn leave_level(levels: &mut Vec<Level>) {
    let Some(done) = levels.pop() else {
        return;
    };
    drop(done.entries);
    if let Some(parent) = levels.last()
        && let Err(e) = unlinkat(
            Some(parent.entries.as_raw_fd()),
            done.name.as_c_str(),
            UnlinkatFlags::RemoveDir,
        )
    {
        error!(
            "failed to shred subdirectory {}: cannot remove directory {}: {}",
            done.path.display(),
            done.path.display(),
            io::Error::from(e)
        );
    }
}

/// Shred the entry `name` of the top level, or push it as a new level if it
/// is a directory.
fn shred_entry(levels: &mut Vec<Level>, name: CString, budget: &mut LeaseBudget) {
    let Some(parent) = levels.last() else {
        return;
    };
    let dir = parent.entries.as_raw_fd();
    let path = parent.path.join(OsStr::from_bytes(name.to_bytes()));

    let st = match fstatat(Some(dir), name.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(e) => {
            error!(
                "failed to shred file {}: cannot stat file {}: {}",
                path.display(),
                path.display(),
                io::Error::from(e)
            );
            return;
        }
    };

    let result = match file_type(&st) {
        libc::S_IFDIR => {
            enter_subdirectory(levels, name, path);
            return;
        }
        libc::S_IFREG => shred_file_at(dir, &name, &path, FileId::of(&st), budget),
        _ => remove_unopened(dir, &name, &path, &st),
    };
    if let Err(e) = result {
        error!("failed to shred file {}: {e}", path.display());
    }
}

/// Open the subdirectory `name` of the top level and push it as a new level.
/// If it is no longer a directory, remove it without opening it.
fn enter_subdirectory(levels: &mut Vec<Level>, name: CString, path: PathBuf) {
    let Some(parent) = levels.last() else {
        return;
    };
    let dir = parent.entries.as_raw_fd();

    let depth = levels.len();
    if depth > MAX_SHRED_DEPTH {
        error!(
            "not shredding directory {}: it is {depth} levels below the configured folder, the limit is {MAX_SHRED_DEPTH}",
            path.display()
        );
        return;
    }

    let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let error = match Dir::openat(Some(dir), name.as_c_str(), flags, Mode::empty()) {
        Ok(subdir) => {
            levels.push(Level {
                entries: subdir.into_iter(),
                name,
                path,
            });
            return;
        }
        Err(e) => e,
    };

    match fstatat(Some(dir), name.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(st) if file_type(&st) != libc::S_IFDIR => {
            if let Err(e) = remove_unopened(dir, &name, &path, &st) {
                error!("failed to shred file {}: {e}", path.display());
            }
        }
        _ => error!(
            "failed to shred subdirectory {}: cannot read directory {}: {}",
            path.display(),
            path.display(),
            io::Error::from(error)
        ),
    }
}

/// Shred the regular file `name` in the directory `dir`. `expected` is the
/// file the fstatat on `name` saw.
fn shred_file_at(
    dir: RawFd,
    name: &CStr,
    path: &Path,
    expected: FileId,
    budget: &mut LeaseBudget,
) -> Result<(), Error> {
    debug!("shredding file: {}", path.display());

    let mut file = match budget.open(Some(dir), name) {
        Ok(file) => file,
        Err(e) => {
            // Replaced by a symlink, FIFO, socket or device node since the
            // fstatat: remove it without opening it.
            return match fstatat(Some(dir), name, AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(st) if !matches!(file_type(&st), libc::S_IFREG | libc::S_IFDIR) => {
                    remove_unopened(dir, name, path, &st)
                }
                _ => Err(open_error(path, e)),
            };
        }
    };
    overwrite_open_file(&mut file, path, expected)?;
    drop(file);

    unlinkat(Some(dir), name, UnlinkatFlags::NoRemoveDir).map_err(|e| {
        Error::Kill(format!(
            "cannot remove file {}: {}",
            path.display(),
            io::Error::from(e)
        ))
    })?;

    debug!("shredded and removed: {}", path.display());
    Ok(())
}

/// Remove the entry `name` of the directory `dir` without opening it. `st` is
/// what fstatat saw there.
fn remove_unopened(dir: RawFd, name: &CStr, path: &Path, st: &FileStat) -> Result<(), Error> {
    let what = if file_type(st) == libc::S_IFLNK {
        warn!(
            "refusing to shred symlink {} (would follow to target)",
            path.display()
        );
        "symlink "
    } else {
        ""
    };
    unlinkat(Some(dir), name, UnlinkatFlags::NoRemoveDir).map_err(|e| {
        Error::Kill(format!(
            "cannot remove {what}{}: {}",
            path.display(),
            io::Error::from(e)
        ))
    })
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

/// Wipe swap by disabling it, overwriting the device, and re-enabling.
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

    let status = Command::new("dd")
        .args(["if=/dev/urandom", &format!("of={device}"), "bs=1M"])
        .stderr(std::process::Stdio::null())
        .status();

    match status {
        Ok(s) => {
            // dd "fails" with an exit code when it hits end of device, which is expected
            debug!("dd overwrite of {device} finished with status: {s}");
        }
        Err(e) => warn!("dd failed for {device}: {e}"),
    }

    // swapon (best effort)
    let _ = Command::new("swapon").arg(device).status();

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
    use std::cell::Cell;
    use std::time::Instant;

    #[test]
    fn test_shred_file_rejects_relative_path() {
        let err = shred_file(
            Path::new("relative/path.txt"),
            false,
            &mut LeaseBudget::new(),
        );
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("non-absolute"));
    }

    #[test]
    fn test_shred_file_rejects_path_traversal() {
        let err = shred_file(
            Path::new("/tmp/../etc/shadow"),
            false,
            &mut LeaseBudget::new(),
        );
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains(".."));
    }

    #[test]
    fn test_shred_file_dry_run() {
        // Should succeed without touching the filesystem
        let result = shred_file(
            Path::new("/tmp/nonexistent_test_file"),
            true,
            &mut LeaseBudget::new(),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_shred_file_real() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.txt");
        fs::write(&path, "sensitive data here!!!").unwrap();

        assert!(path.exists());
        let result = shred_file(&path, false, &mut LeaseBudget::new());
        assert!(result.is_ok());
        assert!(!path.exists());
    }

    #[test]
    fn test_shred_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.txt");
        fs::write(&path, "").unwrap();

        let result = shred_file(&path, false, &mut LeaseBudget::new());
        assert!(result.is_ok());
        assert!(!path.exists());
    }

    #[test]
    fn test_shred_directory_dry_run() {
        let result = shred_directory(
            Path::new("/tmp/nonexistent_dir"),
            true,
            &mut LeaseBudget::new(),
        );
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
        let result = shred_directory(&target, false, &mut LeaseBudget::new());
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
            let _ = tx.send(shred_directory(&path, false, &mut LeaseBudget::new()));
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

        shred_directory(&target, false, &mut LeaseBudget::new()).unwrap();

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

        shred_directory(&configured, false, &mut LeaseBudget::new()).unwrap();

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

    #[test]
    fn test_entering_a_subdirectory_swapped_for_a_symlink_does_not_follow_it() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let outside_file = outside.join("keep.txt");
        fs::write(&outside_file, "not named in the config").unwrap();

        let folder = dir.path().join("secrets");
        fs::create_dir(&folder).unwrap();
        let link = folder.join("sub");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        // The fstatat in the walk saw a directory "sub", which was replaced by
        // the link before the walk entered it.
        let mut levels = vec![open_folder(&folder).unwrap()];
        enter_subdirectory(&mut levels, c"sub".to_owned(), link.clone());
        walk(&mut levels, &mut LeaseBudget::new());

        assert_eq!(
            fs::read_to_string(&outside_file).unwrap(),
            "not named in the config"
        );
        assert!(fs::symlink_metadata(&link).is_err());
    }

    #[test]
    fn test_shred_file_at_removes_a_symlink_without_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let outside_file = dir.path().join("keep.txt");
        fs::write(&outside_file, "not named in the config").unwrap();

        let folder = dir.path().join("secrets");
        fs::create_dir(&folder).unwrap();
        let link = folder.join("entry");
        std::os::unix::fs::symlink(&outside_file, &link).unwrap();
        let folder_fd = File::open(&folder).unwrap();

        // As if the fstatat had seen the outside file under this name, so
        // only O_NOFOLLOW keeps it from being overwritten.
        let expected = FileId::of(&lstat(&outside_file).unwrap());
        shred_file_at(
            folder_fd.as_raw_fd(),
            c"entry",
            &link,
            expected,
            &mut LeaseBudget::new(),
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(&outside_file).unwrap(),
            "not named in the config"
        );
        assert!(fs::symlink_metadata(&link).is_err());
    }

    #[test]
    fn test_shred_file_at_removes_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let expected = FileId::of(&lstat(&fifo).unwrap());
        let folder_fd = File::open(dir.path()).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let shred_path = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(shred_file_at(
                folder_fd.as_raw_fd(),
                c"fifo",
                &shred_path,
                expected,
                &mut LeaseBudget::new(),
            ));
        });

        rx.recv_timeout(Duration::from_secs(1))
            .expect("shred_file_at did not return within one second")
            .unwrap();
        assert!(fs::symlink_metadata(&fifo).is_err());
    }

    #[test]
    fn test_overwrite_open_file_writes_nothing_to_another_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("opened.txt");
        fs::write(&path, "content before").unwrap();
        let other = dir.path().join("other.txt");
        fs::write(&other, "x").unwrap();

        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        let other_id = FileId::of(&lstat(&other).unwrap());
        overwrite_open_file(&mut file, &path, other_id).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "content before");

        let own_id = FileId::of(&lstat(&path).unwrap());
        overwrite_open_file(&mut file, &path, own_id).unwrap();
        assert_ne!(fs::read(&path).unwrap(), b"content before");
    }

    #[test]
    fn test_shred_directory_stops_at_the_depth_limit() {
        let dir = tempfile::tempdir().unwrap();
        // The configured folder and 257 levels below it.
        let mut levels = vec![dir.path().join("deep")];
        for _ in 0..=MAX_SHRED_DEPTH {
            let below = levels.last().unwrap().join("d");
            levels.push(below);
        }
        assert_eq!(levels.len(), 258);
        fs::create_dir_all(levels.last().unwrap()).unwrap();
        for level in &levels {
            fs::write(level.join("f"), "").unwrap();
        }

        // The folders above the one at the limit are not empty.
        assert!(shred_directory(&levels[0], false, &mut LeaseBudget::new()).is_err());

        for level in &levels[..=MAX_SHRED_DEPTH] {
            assert!(fs::symlink_metadata(level.join("f")).is_err());
        }
        assert!(levels[MAX_SHRED_DEPTH + 1].join("f").exists());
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
            let _ = tx.send(shred_file(&shred_path, false, &mut LeaseBudget::new()));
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

    /// A full budget whose open attempts go to `open`, and whose pauses are
    /// added up in `paused` instead of slept.
    fn budget_with<'a>(
        open: impl FnMut(Option<RawFd>, &CStr) -> io::Result<File> + 'a,
        paused: &'a Cell<Duration>,
    ) -> LeaseBudget<'a> {
        LeaseBudget {
            left: LEASE_BUDGET,
            open: Box::new(open),
            pause: Box::new(move |wait| paused.set(paused.get() + wait)),
        }
    }

    #[test]
    fn test_lease_budget_is_one_budget_for_all_files_of_a_kill() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file.txt");
        fs::write(&file, "secret1").unwrap();
        let folder = dir.path().join("folder");
        fs::create_dir(&folder).unwrap();
        let entry = folder.join("entry.txt");
        fs::write(&entry, "secret2").unwrap();
        let folder_fd = File::open(&folder).unwrap();

        let attempts = Cell::new(0u32);
        let paused = Cell::new(Duration::ZERO);
        let mut budget = budget_with(
            |_, _| {
                attempts.set(attempts.get() + 1);
                Err(io::ErrorKind::WouldBlock.into())
            },
            &paused,
        );

        let err = shred_file(&file, false, &mut budget).unwrap_err();
        assert!(err.to_string().contains("skipped"), "{err}");
        let pauses = LEASE_BUDGET.as_millis() / LEASE_RETRY_INTERVAL.as_millis();
        assert_eq!(u128::from(attempts.get()), pauses + 1);
        assert_eq!(paused.get(), LEASE_BUDGET);
        assert_eq!(budget.left, Duration::ZERO);

        attempts.set(0);
        let expected = FileId::of(&lstat(&entry).unwrap());
        let err = shred_file_at(
            folder_fd.as_raw_fd(),
            c"entry.txt",
            &entry,
            expected,
            &mut budget,
        )
        .unwrap_err();
        assert!(err.to_string().contains("skipped"), "{err}");
        assert_eq!(attempts.get(), 1);
        assert_eq!(paused.get(), LEASE_BUDGET);

        assert_eq!(fs::read_to_string(&file).unwrap(), "secret1");
        assert_eq!(fs::read_to_string(&entry).unwrap(), "secret2");
    }

    #[test]
    fn test_lease_wait_takes_only_the_pauses_from_the_budget() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("leased.txt");
        fs::write(&path, "secret").unwrap();

        let attempts = Cell::new(0u32);
        let paused = Cell::new(Duration::ZERO);
        let mut budget = budget_with(
            |dir, path| {
                attempts.set(attempts.get() + 1);
                if attempts.get() < 3 {
                    Err(io::ErrorKind::WouldBlock.into())
                } else {
                    open_for_shredding(dir, path)
                }
            },
            &paused,
        );

        shred_file(&path, false, &mut budget).unwrap();

        assert!(fs::symlink_metadata(&path).is_err());
        assert_eq!(attempts.get(), 3);
        assert_eq!(budget.left, LEASE_BUDGET - 2 * LEASE_RETRY_INTERVAL);
    }

    #[test]
    fn test_a_file_opened_at_the_first_attempt_uses_no_budget() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("free.txt");
        fs::write(&path, "secret").unwrap();

        let paused = Cell::new(Duration::ZERO);
        let mut budget = budget_with(open_for_shredding, &paused);

        shred_file(&path, false, &mut budget).unwrap();

        assert!(fs::symlink_metadata(&path).is_err());
        assert_eq!(paused.get(), Duration::ZERO);
        assert_eq!(budget.left, LEASE_BUDGET);
    }

    #[test]
    fn test_the_walk_leaves_a_skipped_file_and_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("secrets");
        fs::create_dir(&folder).unwrap();
        let leased = folder.join("leased.txt");
        fs::write(&leased, "secret1").unwrap();
        let other = folder.join("other.txt");
        fs::write(&other, "secret2").unwrap();

        let paused = Cell::new(Duration::ZERO);
        let mut budget = budget_with(
            |dir, path| {
                if path == c"leased.txt" {
                    Err(io::ErrorKind::WouldBlock.into())
                } else {
                    open_for_shredding(dir, path)
                }
            },
            &paused,
        );

        // The folder cannot be removed while the skipped file is in it.
        assert!(shred_directory(&folder, false, &mut budget).is_err());

        assert_eq!(fs::read_to_string(&leased).unwrap(), "secret1");
        assert!(fs::symlink_metadata(&other).is_err());
        assert_eq!(budget.left, Duration::ZERO);
    }

    #[test]
    fn test_dry_run_uses_no_budget_and_opens_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file.txt");
        fs::write(&file, "secret").unwrap();
        let folder = dir.path().join("folder");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("entry.txt"), "secret").unwrap();

        let paused = Cell::new(Duration::ZERO);
        let mut budget = budget_with(|_, _| panic!("dry_run opened a file"), &paused);

        shred_file(&file, true, &mut budget).unwrap();
        shred_directory(&folder, true, &mut budget).unwrap();

        assert_eq!(budget.left, LEASE_BUDGET);
        assert!(file.exists());
        assert!(folder.join("entry.txt").exists());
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

    #[test]
    fn test_shred_directory_rejects_relative() {
        let err = shred_directory(Path::new("relative/dir"), false, &mut LeaseBudget::new());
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
