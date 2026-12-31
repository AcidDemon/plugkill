use log::{debug, error, info, warn};
use nix::dir::{Dir, OwningIter};
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use nix::sys::stat::{FileStat, Mode, fstat, fstatat, lstat};
use nix::unistd::{Pid, UnlinkatFlags, unlinkat};
use plugkill_core::clock::BootInstant;
use plugkill_core::config::{Config, config_dir_is_symlink, config_dir_to_remove, swap_target};
use plugkill_core::error::Error;
use plugkill_core::log_queue;
use plugkill_core::log_text::escaped;
use plugkill_core::relay_notify;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::ThreadId;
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

/// How long `swapoff` may run. It reads every page in use back into memory
/// first, which takes minutes with a large swap area in use.
const SWAPOFF_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long one dd run of the swap wipe may take. Long enough for a large swap
/// area: the kill deadline, and not this, is what bounds the sequence.
const DD_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// How long the sequence waits for sync().
const SYNC_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How often an armed deadline thread reads the boot clock. Its sleeps count
/// on the monotonic clock, which stops during a suspend.
const DEADLINE_CHECK_INTERVAL: Duration = Duration::from_millis(100);

/// The thread running a real (not dry-run) kill sequence, set once it has
/// started. One value for both facts, so the panic hook never sees a started
/// kill without knowing its thread.
static KILL_THREAD: OnceLock<ThreadId> = OnceLock::new();

/// Name of the thread [`Deadline::start`] starts.
const DEADLINE_THREAD: &str = "plugkill-deadline";

/// Name of the thread `hold_watchdog_for_kill` starts when systemd refuses
/// the watchdog hold at the first try.
pub(crate) const WATCHDOG_HOLD_THREAD: &str = "plugkill-watchdog-hold";

/// Whether a real kill sequence has started. `status` reports it.
pub(crate) fn kill_started() -> bool {
    KILL_THREAD.get().is_some()
}

/// Record that a real kill sequence has started on the calling thread.
fn mark_kill_started() {
    let _ = KILL_THREAD.set(std::thread::current().id());
}

/// Where a kill sequence takes its start from, and how it leaves the record
/// that a later start goes on from.
pub(crate) struct KillStart<'a> {
    /// The start the start record holds already. The sequence counts its
    /// deadline from it, and runs as a real kill whatever the config says.
    pub(crate) recorded: Option<BootInstant>,
    /// Writes "kill started" with its start and reason into the start record.
    /// Must return at once: the kill does not wait for the write.
    pub(crate) record: &'a dyn Fn(BootInstant, &str),
}

impl KillStart<'static> {
    /// A kill that nothing has recorded yet, and that records nothing.
    #[cfg(test)]
    pub(crate) fn unrecorded() -> Self {
        Self {
            recorded: None,
            record: &no_record,
        }
    }
}

/// The `record` of a kill whose record is written already.
pub(crate) fn no_record(_: BootInstant, _: &str) {}

/// Why the systemd watchdog hold will not be retried, noted for the kill
/// sequence to log after it arms the deadline.
static WATCHDOG_HOLD_LOST: OnceLock<String> = OnceLock::new();

/// Note that no thread will retry the systemd watchdog hold, with `reason`
/// saying why. `execute_kill_sequence` logs it after arming the deadline.
pub(crate) fn note_watchdog_hold_lost(reason: String) {
    let _ = WATCHDOG_HOLD_LOST.set(reason);
}

/// The watchdog hold note, if one was set.
pub(crate) fn watchdog_hold_lost() -> Option<&'static str> {
    WATCHDOG_HOLD_LOST.get().map(String::as_str)
}

/// Execute the full kill sequence. Outside dry_run this function does not
/// return: it ends in [`power_off`], which keeps trying until the machine is
/// off.
///
/// `config_path` is the `--config` path this config was loaded from; `melt_self`
/// removes that directory rather than a hardcoded one. `power` is
/// [`SystemPowerOff`] everywhere but in tests. `block_sleep` asks for a
/// logind block inhibitor and must return at once; outside tests it is
/// [`block_sleep_in_background`]. `deadline` is armed with
/// `destruction.deadline_secs` from the start before anything else happens,
/// and `None` only when its thread could not be started. The start is the
/// recorded one of `start`, or else now.
pub(crate) fn execute_kill_sequence(
    config: &Config,
    config_path: &Path,
    reason: &str,
    power: &dyn PowerOff,
    block_sleep: &dyn Fn(),
    deadline: Option<&Deadline>,
    start: KillStart<'_>,
) {
    let dry_run = config.general.dry_run && start.recorded.is_none();
    let deadline_secs = config.destruction.deadline_secs;
    let mut armed = false;
    let now = BootInstant::now();
    let started = start.recorded.unwrap_or(now);

    if !dry_run {
        mark_kill_started();
        if deadline_secs > 0
            && let Some(deadline) = deadline
        {
            armed = deadline.arm(started, Duration::from_secs(deadline_secs));
        }
    }
    // Half of the time left before the deadline, so the steps after the
    // shredding get the other half. A kill that goes on from its record has
    // less time left than a new one.
    let shred_for = (deadline_secs > 0)
        .then(|| started.checked_add(Duration::from_secs(deadline_secs)))
        .flatten()
        .map(|end| end.saturating_duration_since(now) / 2);
    let stop = shred_for.and_then(|d| now.checked_add(d));

    if !dry_run {
        // Helper threads were started with every signal blocked, so once this
        // thread blocks them too, no signal but SIGKILL can end the sequence.
        if let Err(e) = block_all_signals() {
            error!("cannot block signals for the kill sequence: {e}");
        }

        (start.record)(started, reason);
        block_sleep();
    }

    notify_relay(config, dry_run, reason);

    if dry_run {
        info!("KILL SEQUENCE INITIATED: {reason}");
    } else {
        error!("KILL SEQUENCE INITIATED: {reason}");
    }

    if let Some(at) = start.recorded {
        info!(
            "the kill goes on from its recorded start, {}s ago",
            BootInstant::now().saturating_duration_since(at).as_secs()
        );
    }

    match (dry_run, deadline_secs, armed) {
        (true, 0, _) => info!("[DRY RUN] the kill deadline is off (deadline_secs = 0)"),
        (true, s, _) => {
            info!("[DRY RUN] would arm the kill deadline: power-off {s} s after the start")
        }
        (false, 0, _) => info!("the kill deadline is off (deadline_secs = 0)"),
        (false, s, true) => info!("kill deadline armed: power-off {s} s after the start"),
        (false, s, false) => {
            error!("the kill has no deadline: its thread is not running or {s} s is too long")
        }
    }

    if let Some(note) = watchdog_hold_lost() {
        error!("the systemd watchdog is not extended for the kill: {note}");
    }

    match (dry_run, stop.and(shred_for)) {
        (true, Some(d)) => info!("[DRY RUN] would stop the shredding {d:?} after the start"),
        (true, None) => info!("[DRY RUN] the shredding would have no stop time"),
        (false, Some(d)) => info!("the shredding stops in {d:?}"),
        (false, None) => info!("the shredding has no stop time"),
    }

    log_kill_event(config, reason);

    let targets: Vec<Target> = config
        .destruction
        .files_to_remove
        .iter()
        .cloned()
        .map(Target::File)
        .chain(
            config
                .destruction
                .folders_to_remove
                .iter()
                .cloned()
                .map(Target::Folder),
        )
        .collect();
    shred_targets_until(&targets, dry_run, stop);

    for (i, cmd) in config.commands.kill_commands.iter().enumerate() {
        if let Err(e) = execute_command(cmd, dry_run, Limit::kill_after(COMMAND_TIMEOUT)) {
            error!("kill command {i} failed: {e}");
        }
    }

    if config.destruction.do_sync {
        info!("syncing filesystems");
        if !dry_run {
            // SAFETY: sync() takes no args and has no failure mode.
            sync_within(|| unsafe { libc::sync() }, SYNC_TIMEOUT);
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

/// The deadline of the kill sequence: a thread started with the daemon that
/// stays parked until [`Deadline::arm`] gives it a time, and powers the
/// machine off once that time has passed, whatever the other threads are
/// doing. It is the only limit on steps that run no program, such as a shred
/// write or fsync on a hung filesystem.
///
/// On its way to the power-off it waits for no other thread, takes no lock
/// and does not log, since a thread stuck in a log write holds the lock on
/// standard error. It tries [`DEADLINE_METHODS`] rather than the main thread's
/// [`METHODS`], putting the command last so a `spawn` that blocks on a
/// filesystem that has stopped answering cannot keep it from sysrq and
/// reboot(2). It does not call sync() either, see [`escalate`]. It reads the
/// boot clock, so on Linux a suspend during the kill counts towards the
/// deadline.
pub(crate) struct Deadline {
    due: Arc<OnceLock<BootInstant>>,
    thread: std::thread::Thread,
}

impl Deadline {
    /// Start the thread. It inherits the signal mask of the caller.
    pub(crate) fn start(power: &'static dyn PowerOff) -> io::Result<Self> {
        let due = Arc::new(OnceLock::new());
        let watched = Arc::clone(&due);
        let handle = std::thread::Builder::new()
            .name(DEADLINE_THREAD.into())
            .spawn(move || wait_for_deadline(&watched, power))?;
        Ok(Self {
            due,
            thread: handle.thread().clone(),
        })
    }

    /// Power off `after` from `start`. Takes no lock. A deadline once armed
    /// stays armed, and a second call does not move it. False when `after` is
    /// too long for the clock.
    fn arm(&self, start: BootInstant, after: Duration) -> bool {
        let Some(at) = start.checked_add(after) else {
            return false;
        };
        let _ = self.due.set(at);
        self.thread.unpark();
        true
    }

    #[cfg(test)]
    pub(crate) fn is_armed(&self) -> bool {
        self.due.get().is_some()
    }

    /// When the deadline powers off once armed, for a test to read while the
    /// sequence runs.
    #[cfg(test)]
    pub(crate) fn due(&self) -> Arc<OnceLock<BootInstant>> {
        Arc::clone(&self.due)
    }
}

fn wait_for_deadline(due: &OnceLock<BootInstant>, power: &dyn PowerOff) -> ! {
    loop {
        let Some(&at) = due.get() else {
            std::thread::park();
            continue;
        };
        let left = at.saturating_duration_since(BootInstant::now());
        if left.is_zero() {
            escalate(power, false, DEADLINE_METHODS);
        }
        std::thread::park_timeout(left.min(DEADLINE_CHECK_INTERVAL));
    }
}

/// Run `sync` on a helper thread and wait for it for at most `limit`. A sync
/// still running then is left to finish on its own. True if it returned in
/// time.
fn sync_within(sync: impl FnOnce() + Send + 'static, limit: Duration) -> bool {
    match call_within(sync, limit) {
        Within::Returned(()) => true,
        Within::NotStarted(e) => {
            error!("cannot start a thread to sync filesystems, going on without syncing: {e}");
            false
        }
        Within::TimedOut => {
            warn!("sync has not returned after {limit:?}, going on without waiting for it");
            false
        }
        Within::EndedEarly => {
            warn!("the sync thread ended before sync returned, going on without it");
            false
        }
    }
}

/// How a call run by [`call_within`] ended.
enum Within<T> {
    Returned(T),
    /// The helper thread could not be started.
    NotStarted(io::Error),
    /// The call had not returned at the limit.
    TimedOut,
    /// The helper thread ended without the call returning.
    EndedEarly,
}

/// Run `call` on a helper thread and wait for it for at most `limit`. A call
/// still running then is left to finish on its own. Logs nothing, so the
/// caller can name what ran.
fn call_within<T: Send + 'static>(
    call: impl FnOnce() -> T + Send + 'static,
    limit: Duration,
) -> Within<T> {
    let (done, returned) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("plugkill-sync".into())
        .spawn(move || {
            let _ = done.send(call());
        });
    if let Err(e) = spawned {
        return Within::NotStarted(e);
    }
    match returned.recv_timeout(limit) {
        Ok(value) => Within::Returned(value),
        Err(mpsc::RecvTimeoutError::Timeout) => Within::TimedOut,
        Err(mpsc::RecvTimeoutError::Disconnected) => Within::EndedEarly,
    }
}

/// Run `acquire` on a helper thread and return at once, so the kill sequence
/// never waits on logind. A failure is logged and the sequence goes on
/// without the inhibitor. One that is granted is never released: the
/// sequence ends in power-off.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn block_sleep_in_background<T: 'static>(
    acquire: impl FnOnce() -> Result<T, String> + Send + 'static,
) {
    let spawned = std::thread::Builder::new()
        .name("plugkill-block-sleep".into())
        .spawn(move || match acquire() {
            Ok(inhibitor) => {
                info!("sleep is blocked until the kill sequence ends");
                std::mem::forget(inhibitor);
            }
            Err(e) => warn!("cannot block sleep for the kill sequence: {e}"),
        });
    if let Err(e) = spawned {
        warn!("cannot start a thread to block sleep for the kill sequence: {e}");
    }
}

/// Tell plugkill-relay that a kill is starting, so the peers hear of it before
/// this machine powers off. Costs at most `NOTIFY_BUDGET`, and the kill goes
/// on whatever the relay answers.
fn notify_relay(config: &Config, dry_run: bool, reason: &str) {
    let Some(socket) = &config.general.relay_socket else {
        return;
    };
    match relay_notify::notify_kill(socket, reason, dry_run, relay_notify::NOTIFY_BUDGET) {
        Ok(answer @ relay_notify::Answer::NotSent) => {
            error!("plugkill-relay sent no KILL to any peer, going on without it: {answer}")
        }
        Ok(answer) => info!("plugkill-relay answered the kill notice: {answer}"),
        Err(e) => error!("could not tell plugkill-relay about the kill, going on without it: {e}"),
    }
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
    let entry = format!("\n{timestamp} KILL: {}\n", escaped(reason));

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

/// A file or folder that the config lists for shredding.
#[derive(Clone, Debug)]
enum Target {
    File(PathBuf),
    Folder(PathBuf),
}

impl Target {
    fn path(&self) -> &Path {
        match self {
            Target::File(path) | Target::Folder(path) => path,
        }
    }

    fn shred(&self, dry_run: bool, budget: &mut ShredBudget) -> Result<(), Error> {
        match self {
            Target::File(path) => shred_file(path, dry_run, budget)
                .map_err(|e| Error::Kill(format!("failed to shred file {}: {e}", path.display()))),
            Target::Folder(path) => shred_directory(path, dry_run, budget).map_err(|e| {
                Error::Kill(format!("failed to shred directory {}: {e}", path.display()))
            }),
        }
    }
}

/// The value of a progress counter once one thread has taken over reporting
/// the targets that are left.
const REPORTED: usize = usize::MAX;

/// Shred `targets` and wait for that until `stop`, then report what was not
/// finished. Without `stop` it waits as long as the shredding takes.
///
/// The shredding runs on a worker thread, so a call that never returns, such
/// as an fsync on a hung filesystem, cannot hold back the steps after it. A
/// worker still running at `stop` is left behind. A dry run starts no thread.
fn shred_targets_until(targets: &[Target], dry_run: bool, stop: Option<BootInstant>) {
    let progress = Arc::new(AtomicUsize::new(0));
    if dry_run {
        shred_and_report(targets, true, &mut ShredBudget::new(stop), &progress);
        return;
    }

    let owned = targets.to_vec();
    let worker_progress = Arc::clone(&progress);
    let work = move || {
        shred_and_report(&owned, false, &mut ShredBudget::new(stop), &worker_progress);
    };
    match shred_on_worker(targets, &progress, stop, work) {
        Ok((left, why)) => report_unfinished(left, why),
        Err(e) => {
            error!("cannot start a thread for the shredding, shredding on this thread: {e}");
            shred_and_report(targets, false, &mut ShredBudget::new(stop), &progress);
        }
    }
}

/// [`shred_targets`], then report the targets this thread has to report.
fn shred_and_report(
    targets: &[Target],
    dry_run: bool,
    budget: &mut ShredBudget,
    progress: &AtomicUsize,
) {
    if let Some(from) = shred_targets(targets, dry_run, budget, progress) {
        report_unfinished(&targets[from..], Unfinished::StopTime);
    }
}

/// Start `work`, which shreds `targets` and counts them in `progress`, on a
/// new thread, and wait for it until `stop`. It inherits the signal mask of
/// the caller. Returns the targets the worker has neither finished nor
/// reported, for the caller to report, and why they were not finished. An
/// error means the thread did not start and `work` did not run.
fn shred_on_worker<'t>(
    targets: &'t [Target],
    progress: &AtomicUsize,
    stop: Option<BootInstant>,
    work: impl FnOnce() + Send + 'static,
) -> io::Result<(&'t [Target], Unfinished)> {
    let (done, answered) = mpsc::channel();
    std::thread::Builder::new()
        .name("plugkill-shred".into())
        .spawn(move || {
            work();
            let _ = done.send(());
        })?;
    let why = match wait_until(&answered, stop) {
        Ok(()) => Unfinished::StopTime,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            warn!("the shredding has not ended at its stop time, going on without waiting for it");
            Unfinished::StopTime
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            warn!("the shredding thread ended early, going on without it");
            Unfinished::ThreadEnded
        }
    };
    match progress.swap(REPORTED, Ordering::SeqCst) {
        REPORTED => Ok((&[], why)),
        from => Ok((&targets[from.min(targets.len())..], why)),
    }
}

/// Wait for a message on `answered` until `stop`, or without a limit when
/// there is none. `Timeout` means `stop` has passed, `Disconnected` that the
/// sender is gone without sending.
fn wait_until(
    answered: &mpsc::Receiver<()>,
    stop: Option<BootInstant>,
) -> Result<(), mpsc::RecvTimeoutError> {
    let Some(stop) = stop else {
        return answered
            .recv()
            .map_err(|_| mpsc::RecvTimeoutError::Disconnected);
    };
    loop {
        let left = stop.saturating_duration_since(BootInstant::now());
        if left.is_zero() {
            return answered.try_recv().map_err(|e| match e {
                mpsc::TryRecvError::Empty => mpsc::RecvTimeoutError::Timeout,
                mpsc::TryRecvError::Disconnected => mpsc::RecvTimeoutError::Disconnected,
            });
        }
        // The timeout counts on the monotonic clock, which stops during a
        // suspend, so the boot clock is read again at least this often.
        match answered.recv_timeout(left.min(DEADLINE_CHECK_INTERVAL)) {
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            answer => return answer,
        }
    }
}

/// Shred `targets` in order until `budget` reaches its stop time. `progress`
/// holds the index of the target being shredded. Whichever thread sets it to
/// [`REPORTED`] first reports the targets that are left, so each is reported
/// once. Returns the index from which this thread has to report them.
fn shred_targets(
    targets: &[Target],
    dry_run: bool,
    budget: &mut ShredBudget,
    progress: &AtomicUsize,
) -> Option<usize> {
    for (i, target) in targets.iter().enumerate() {
        if budget.reached_stop() {
            return (progress.swap(REPORTED, Ordering::SeqCst) != REPORTED).then_some(i);
        }
        let result = target.shred(dry_run, budget);
        if budget.stopped {
            return (progress.swap(REPORTED, Ordering::SeqCst) != REPORTED).then_some(i);
        }
        if progress
            .compare_exchange(i, i + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return None;
        }
        if let Err(e) = result {
            error!("{e}");
        }
    }
    None
}

/// Why the shredding did not finish a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unfinished {
    StopTime,
    ThreadEnded,
}

/// Log one line for each target the shredding did not finish.
fn report_unfinished(targets: &[Target], why: Unfinished) {
    for target in targets {
        let path = target.path().display();
        match why {
            Unfinished::StopTime => error!(
                "the shredding reached its stop time before it finished {path}, what is left of it stays on disk"
            ),
            Unfinished::ThreadEnded => error!(
                "the shredding thread ended before it finished {path}, what is left of it stays on disk"
            ),
        }
    }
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
/// - Does not overwrite files with more than one hard link (nlink > 1)
/// - Opens file once and reuses fd across passes to prevent TOCTOU
/// - Not effective against COW/journaling filesystems; use full disk encryption
fn shred_file(path: &Path, dry_run: bool, budget: &mut ShredBudget) -> Result<(), Error> {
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
        if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            info!(
                "[DRY RUN] would remove symlink {} and leave its target alone",
                path.display()
            );
        } else {
            info!("[DRY RUN] would shred file: {}", path.display());
        }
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

    if file_type(&st) == libc::S_IFLNK {
        return remove_symlink(path);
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
    overwrite_open_file(&mut file, path, FileId::of(&st), budget)?;
    drop(file);

    fs::remove_file(path)
        .map_err(|e| Error::Kill(format!("cannot remove file {}: {e}", path.display())))?;

    debug!("shredded and removed: {}", path.display());
    Ok(())
}

/// Remove the configured path `path`, a symlink, without following it: the
/// target is not what the config named for destruction.
fn remove_symlink(path: &Path) -> Result<(), Error> {
    warn!(
        "refusing to shred symlink {} (would follow to target)",
        path.display()
    );
    fs::remove_file(path)
        .map_err(|e| Error::Kill(format!("cannot remove symlink {}: {e}", path.display())))
}

/// Open `path`, relative to the directory `dir` if given, for writing without
/// following a symlink or blocking on a FIFO.
///
/// With O_NONBLOCK the open fails with EWOULDBLOCK while a lease on the file
/// is being broken, where a blocking open would wait for the break.
/// O_NOCTTY keeps a terminal that replaced the file at `path` after the
/// fstatat from becoming the controlling terminal of the daemon.
fn open_for_shredding(dir: Option<RawFd>, path: &CStr) -> io::Result<File> {
    let flags = OFlag::O_WRONLY
        | OFlag::O_NOFOLLOW
        | OFlag::O_NONBLOCK
        | OFlag::O_CLOEXEC
        | OFlag::O_NOCTTY;
    let fd = openat(dir, path, flags, Mode::empty())?;
    // SAFETY: openat returned a new descriptor that nothing else owns.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// One open attempt, as [`open_for_shredding`] makes it.
type OpenAttempt<'a> = Box<dyn FnMut(Option<RawFd>, &CStr) -> io::Result<File> + 'a>;

/// The time limits on the shredding of one kill: the time left to wait for
/// leases on the files it shreds, and the stop time of all of it.
struct ShredBudget<'a> {
    /// Time left to wait for leases.
    left: Duration,
    /// When the shredding stops. `None` lets it run as long as it takes.
    stop: Option<BootInstant>,
    /// Set once a check found `stop` passed. Every check after that fails
    /// without reading the clock.
    stopped: bool,
    now: Box<dyn FnMut() -> BootInstant + 'a>,
    open: OpenAttempt<'a>,
    pause: Box<dyn FnMut(Duration) + 'a>,
}

impl ShredBudget<'static> {
    fn new(stop: Option<BootInstant>) -> Self {
        ShredBudget {
            left: LEASE_BUDGET,
            stop,
            stopped: false,
            now: Box::new(BootInstant::now),
            open: Box::new(open_for_shredding),
            pause: Box::new(std::thread::sleep),
        }
    }
}

impl ShredBudget<'_> {
    /// Open `path` for shredding. While the file is under a lease, retry
    /// until the open succeeds, the lease budget is used up or the stop time
    /// is reached. Once the lease budget is used up, every file gets one
    /// attempt.
    fn open(&mut self, dir: Option<RawFd>, path: &CStr) -> io::Result<File> {
        loop {
            match (self.open)(dir, path) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && !self.left.is_zero() => {
                    let Some(to_stop) = self.time_to_stop() else {
                        return Err(e);
                    };
                    let wait = LEASE_RETRY_INTERVAL.min(self.left).min(to_stop);
                    (self.pause)(wait);
                    self.left -= wait;
                }
                result => return result,
            }
        }
    }

    /// True once the stop time has passed.
    fn reached_stop(&mut self) -> bool {
        self.time_to_stop().is_none()
    }

    /// The time left until the stop time, `Duration::MAX` without one, and
    /// `None` once it has passed.
    fn time_to_stop(&mut self) -> Option<Duration> {
        let Some(stop) = self.stop else {
            return Some(Duration::MAX);
        };
        if !self.stopped {
            let left = stop.saturating_duration_since((self.now)());
            if !left.is_zero() {
                return Some(left);
            }
            self.stopped = true;
        }
        None
    }
}

/// The error for a configured path whose shredding reached the stop time.
fn stopped_error(path: &Path) -> Error {
    Error::Kill(format!(
        "the shredding reached its stop time, what is left of {} stays on disk",
        path.display()
    ))
}

/// The error for a file that [`ShredBudget::open`] could not open.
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
/// times with an fsync after each and one more after the last, up to the
/// size it has now.
///
/// `expected` is the file the caller looked at before it opened `path`. The
/// name can be pointed at another file between the look and the open, for
/// example a hard link to a file outside the folder. If `file` is not
/// `expected`, or not a regular file, nothing is written. A regular file with
/// more than one hard link is not written either.
///
/// Stops with an error, the file cut short, once `budget` reaches its stop
/// time.
fn overwrite_open_file(
    file: &mut File,
    path: &Path,
    expected: FileId,
    budget: &mut ShredBudget,
) -> Result<(), Error> {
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
        error!(
            "{} has {} hard links, removing the name without overwriting because the data is reachable under another name",
            path.display(),
            st.st_nlink
        );
        return Ok(());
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
            if budget.reached_stop() {
                return Err(Error::Kill(format!(
                    "overwriting {} was cut short at the stop time of the shredding",
                    path.display()
                )));
            }
            let chunk_size = remaining.min(SHRED_BUF_SIZE);
            urandom
                .read_exact(&mut buf[..chunk_size])
                .map_err(|e| Error::Kill(format!("error reading /dev/urandom: {e}")))?;
            file.write_all(&buf[..chunk_size])
                .map_err(|e| Error::Kill(format!("error writing to {}: {e}", path.display())))?;
            remaining -= chunk_size;
        }

        if budget.reached_stop() {
            return Err(Error::Kill(format!(
                "overwriting {} was cut short at the stop time of the shredding",
                path.display()
            )));
        }

        file.sync_all()
            .map_err(|e| Error::Kill(format!("fsync failed for {}: {e}", path.display())))?;
    }

    // On ext4 with data=journal, Linux 6.1 only commits the journal in the
    // first fsync, and the second one writes the data to the file's own
    // blocks. 6.6 and later write it in the first.
    if budget.reached_stop() {
        return Err(Error::Kill(format!(
            "overwriting {} was cut short at the stop time of the shredding",
            path.display()
        )));
    }
    file.sync_all()
        .map_err(|e| Error::Kill(format!("fsync failed for {}: {e}", path.display())))?;

    Ok(())
}

/// Recursively shred all files in a directory, then remove the directory tree.
///
/// Symlinks are removed and never followed, `path` itself included.
fn shred_directory(path: &Path, dry_run: bool, budget: &mut ShredBudget) -> Result<(), Error> {
    if !path.is_absolute() {
        return Err(Error::Kill(format!(
            "refusing to shred non-absolute path: {}",
            path.display()
        )));
    }

    let kind = fs::symlink_metadata(path).map(|m| m.file_type());
    if dry_run {
        if kind.is_ok_and(|t| t.is_symlink()) {
            info!(
                "[DRY RUN] would remove symlink {} and leave its target alone",
                path.display()
            );
        } else {
            info!("[DRY RUN] would shred directory: {}", path.display());
        }
        return Ok(());
    }

    debug!("shredding directory: {}", path.display());

    match kind {
        Ok(t) if t.is_symlink() => remove_symlink(path),
        Ok(t) if t.is_dir() => shred_tree(path, budget),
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

/// Open the configured folder `path` as the first level of the walk. Fails if
/// `path` is a symlink.
fn open_folder(path: &Path) -> Result<Level, Error> {
    let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let dir = Dir::open(path, flags, Mode::empty()).map_err(|e| {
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
fn shred_tree(path: &Path, budget: &mut ShredBudget) -> Result<(), Error> {
    let first = match open_folder(path) {
        Ok(level) => level,
        // Replaced by a symlink since the caller looked at it.
        Err(e) => {
            return match fs::symlink_metadata(path) {
                Ok(m) if m.file_type().is_symlink() => remove_symlink(path),
                _ => Err(e),
            };
        }
    };
    let mut levels = vec![first];
    walk(&mut levels, budget);
    if budget.stopped {
        return Err(stopped_error(path));
    }
    fs::remove_dir(path)
        .map_err(|e| Error::Kill(format!("cannot remove directory {}: {e}", path.display())))
}

/// Shred everything below the bottom level of `levels`. A directory below it
/// is pushed as a new level and removed when its entries are done. The bottom
/// level is closed but not removed. Once `budget` reaches its stop time, every
/// level is closed and none is removed.
fn walk(levels: &mut Vec<Level>, budget: &mut ShredBudget) {
    while let Some(level) = levels.last_mut() {
        if budget.reached_stop() {
            levels.clear();
            return;
        }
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
fn shred_entry(levels: &mut Vec<Level>, name: CString, budget: &mut ShredBudget) {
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
    // A file cut short at the stop time is reported with its configured path.
    if let Err(e) = result
        && !budget.stopped
    {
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
    budget: &mut ShredBudget,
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
    overwrite_open_file(&mut file, path, expected, budget)?;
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

/// How long a child of the kill sequence may run, and the signal it gets
/// after that.
#[derive(Clone, Copy, Debug)]
struct Limit {
    run: Duration,
    stop: Signal,
}

impl Limit {
    const fn kill_after(run: Duration) -> Self {
        Self {
            run,
            stop: Signal::SIGKILL,
        }
    }
}

/// How a child run by [`run_limited`] ended.
#[derive(Debug)]
enum Finished {
    Exited(ExitStatus),
    /// Ran past its limit and was sent the stop signal. `reaped` is false when
    /// it had not exited [`REAP_TIMEOUT`] later and was left behind.
    Stopped {
        after: Duration,
        reaped: bool,
    },
    /// Waiting for it failed, so it is no longer known to be this child.
    Lost(io::Error),
}

impl std::fmt::Display for Finished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Finished::Exited(status) => write!(f, "exited with {status}"),
            Finished::Stopped {
                after,
                reaped: true,
            } => write!(f, "ran past its limit of {after:?} and was killed"),
            Finished::Stopped {
                after,
                reaped: false,
            } => write!(
                f,
                "ran past its limit of {after:?} and has not exited after SIGKILL"
            ),
            Finished::Lost(e) => write!(f, "could not be waited for: {e}"),
        }
    }
}

/// Run `cmd` with `/dev/null` as standard input for at most `limit.run`, then
/// send it `limit.stop` and wait at most [`REAP_TIMEOUT`] for it to exit. A
/// child that does not exit then is left behind. Logs nothing, so the
/// deadline thread can run it. `cmd` is dropped right after the spawn, and
/// with it the parent's copies of what the child got as standard output or
/// error. Only a failed spawn is an error.
fn run_limited(mut cmd: Command, limit: Limit) -> io::Result<Finished> {
    cmd.stdin(Stdio::null());
    let mut child = cmd.spawn()?;
    drop(cmd);
    match child.wait_timeout(limit.run) {
        Ok(Some(status)) => Ok(Finished::Exited(status)),
        Ok(None) => {
            // Not reaped yet, so the pid is still this child's.
            let pid = Pid::from_raw(child.id() as libc::pid_t);
            let _ = nix::sys::signal::kill(pid, limit.stop);
            Ok(Finished::Stopped {
                after: limit.run,
                reaped: reap_killed_child(&mut child),
            })
        }
        Err(e) => Ok(Finished::Lost(e)),
    }
}

/// Send the standard output and standard error of `cmd` to the log, see
/// [`log_queue::log_child_output`], and warn when they go to /dev/null
/// instead.
fn log_output_of(cmd: &mut Command, name: &str) {
    if let Err(e) = log_queue::log_child_output(cmd) {
        warn!("the output of {name:?} goes to /dev/null, no thread to read it: {e}");
    }
}

/// Execute a command safely without shell interpolation, for at most `limit`.
fn execute_command(argv: &[String], dry_run: bool, limit: Limit) -> Result<(), Error> {
    if argv.is_empty() {
        return Err(Error::Kill("empty command array".to_string()));
    }

    if dry_run {
        info!("[DRY RUN] would execute: {:?}", argv);
        return Ok(());
    }

    info!("executing command: {:?}", argv);

    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]);
    log_output_of(&mut cmd, &argv[0]);
    match run_limited(cmd, limit) {
        Ok(Finished::Exited(status)) if status.success() => {}
        Ok(finished) => warn!("command {:?} {finished}", argv[0]),
        Err(e) => return Err(Error::Kill(format!("failed to spawn {:?}: {e}", argv[0]))),
    }
    Ok(())
}

/// Wipe swap: run `swapoff` on `device`, then overwrite it in place with
/// [`overwrite_swap`]. `device` is a swap partition or, on Linux, a swap file.
/// Swap stays off afterwards. A refused or failed overwrite is the error
/// returned.
///
/// The exit status of `swapoff` cannot tell a device in use from one that was
/// off already. `swapoff` may run for [`SWAPOFF_TIMEOUT`]; one that runs past
/// it is killed and counts as failed, see [`swapoff_allows_overwrite`]. On
/// Linux the overwrite runs whatever `swapoff` returned, and the kernel
/// refuses a target that is in use: `overwrite_swap` opens a block device with
/// `O_EXCL`, and a write to an active swap file fails. On FreeBSD, and any
/// other system, the kernel does not refuse a write to an active swap device,
/// so the overwrite runs only after a `swapoff` that succeeded; otherwise the
/// error names `swapoff`.
fn wipe_swap(device: &str, dry_run: bool) -> Result<(), Error> {
    if dry_run {
        info!("[DRY RUN] would wipe swap device: {device}");
        return Ok(());
    }

    info!("wiping swap device: {device}");

    let mut swapoff = Command::new("swapoff");
    swapoff.arg(device);
    log_output_of(&mut swapoff, "swapoff");
    let swapoff = run_limited(swapoff, Limit::kill_after(SWAPOFF_TIMEOUT));
    swapoff_allows_overwrite(device, &swapoff, cfg!(target_os = "linux"))?;

    overwrite_swap(Path::new(device))
}

/// Whether the overwrite of `device` may start after `swapoff` ended as
/// `swapoff`. Only a `swapoff` that exited with status 0 succeeded. After any
/// other end the overwrite starts only where `kernel_refuses_in_use`, as on
/// Linux, and the failure is logged; elsewhere it is the error returned.
fn swapoff_allows_overwrite(
    device: &str,
    swapoff: &io::Result<Finished>,
    kernel_refuses_in_use: bool,
) -> Result<(), Error> {
    let failure = match swapoff {
        Ok(Finished::Exited(status)) if status.success() => return Ok(()),
        Ok(Finished::Exited(status)) => format!("swapoff failed for {device}: {status}"),
        Ok(finished) => format!("swapoff for {device} {finished}"),
        Err(e) => format!("failed to run swapoff for {device}: {e}"),
    };
    if !kernel_refuses_in_use {
        return Err(Error::Kill(format!("{failure}; not overwriting it")));
    }
    warn!("{failure}; overwriting it unless the kernel says it is in use");
    Ok(())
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
/// and no `of=`, so it cannot create anything, and every dd run has a count,
/// so none runs without end. uutils dd 0.10.0 still truncates a regular file
/// on its standard output, which `overwrite_part` stops with `conv=notrunc`.
///
/// Each dd run starts on a descriptor at offset 0 and places itself with
/// `seek=`: GNU and FreeBSD dd seek from the current offset, and uutils dd
/// rewinds a block device before it seeks. The first run writes the whole
/// MiBs. A tail of less than 1 MiB gets a second run, in blocks of the largest
/// power of two that divides it, so an odd-sized swap file gets 1-byte blocks.
///
/// A block device is opened with `O_EXCL`, which on Linux claims it: the open
/// fails with EBUSY while the device is active swap, mounted, or under a
/// mapping such as dm-crypt or LVM, and that is refused as in use. The claim
/// lasts as long as dd has the file open. A block device that the open finds
/// without the flag, because the path changed after the check, is refused. A
/// regular file gets no `O_EXCL`, which POSIX leaves undefined without
/// `O_CREAT`.
///
/// When the size is not a multiple of 1 MiB, the daemon holds the target open
/// during the first dd run. The descriptor for the last run is moved into the
/// dd `Command`, which is dropped right after `spawn()`: Linux flushes a block
/// device when its last opener closes, and that flush belongs in the child.
///
/// A regular file gets one more fsync after the last dd run, from the daemon
/// on a clone of the descriptor it checked. The sequence waits for it for at
/// most [`SYNC_TIMEOUT`].
fn overwrite_swap(path: &Path) -> Result<(), Error> {
    overwrite_swap_with(path, |file| file.sync_all(), SYNC_TIMEOUT)
}

/// [`overwrite_swap`], with `fsync` as the fsync of a regular file after the
/// last dd run, waited for at most `limit`.
fn overwrite_swap_with(
    path: &Path,
    fsync: impl FnOnce(File) -> io::Result<()> + Send + 'static,
    limit: Duration,
) -> Result<(), Error> {
    let fail = |what: &str, e: &dyn std::fmt::Display| {
        Error::Kill(format!("{what} swap device {}: {e}", path.display()))
    };
    let refuse = |kind: &str| fail("refusing to overwrite", &format!("it is {kind}"));

    let meta = fs::metadata(path).map_err(|e| fail("cannot stat", &e))?;
    swap_target(meta.file_type()).map_err(refuse)?;
    let exclusive = meta.file_type().is_block_device();
    let excl = if exclusive { libc::O_EXCL } else { 0 };
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | excl)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::EBUSY) if exclusive => Error::Kill(format!(
                "swap device {} is in use (active swap, mounted, or under a mapping); \
                 not overwriting it",
                path.display()
            )),
            _ => fail("cannot open", &e),
        })?;
    let meta = file.metadata().map_err(|e| fail("cannot stat", &e))?;
    swap_target(meta.file_type()).map_err(refuse)?;
    if meta.file_type().is_block_device() && !exclusive {
        return Err(refuse("a block device opened without O_EXCL"));
    }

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

    let kept = if meta.file_type().is_file() {
        Some(file.try_clone().map_err(|e| fail("cannot clone", &e))?)
    } else {
        None
    };

    let (whole, rest) = (size / MIB, size % MIB);
    if rest == 0 {
        overwrite_part(file, MIB, whole, 0, path)?;
    } else {
        if whole > 0 {
            // The clone shares the file offset, which the rewind puts back at 0.
            let clone = file.try_clone().map_err(|e| fail("cannot clone", &e))?;
            overwrite_part(clone, MIB, whole, 0, path)?;
            file.rewind()
                .map_err(|e| fail("cannot seek to the start of", &e))?;
        }
        let bs = 1 << rest.trailing_zeros();
        overwrite_part(file, bs, rest / bs, whole * MIB / bs, path)?;
    }

    let Some(kept) = kept else {
        return Ok(());
    };
    // On ext4 with data=journal, Linux 6.1 only commits the journal in the
    // fsync of dd, and this second one writes the data to the file's own
    // blocks. 6.6 and later write it in the first.
    let unconfirmed = |why: &dyn std::fmt::Display| {
        Error::Kill(format!(
            "overwrote swap file {}, but its last fsync was not confirmed: {why}",
            path.display()
        ))
    };
    match call_within(move || fsync(kept), limit) {
        Within::Returned(Ok(())) => Ok(()),
        Within::Returned(Err(e)) => Err(unconfirmed(&e)),
        Within::NotStarted(e) => Err(unconfirmed(&format!("cannot start a thread for it: {e}"))),
        Within::TimedOut => Err(unconfirmed(&format!("it has not returned after {limit:?}"))),
        Within::EndedEarly => Err(unconfirmed(&"its thread ended before it returned")),
    }
}

/// Overwrite `count` blocks of `bs` bytes of a swap target, starting `seek`
/// blocks after the start. `file` must be at offset 0. `iflag=fullblock`
/// makes a short read from /dev/urandom still count as a full block.
/// `conv=notrunc` is there although dd gets no `of=`, because uutils dd 0.10.0
/// cuts a regular file on its standard output to the end of the run without
/// it. `conv=fsync` makes dd fsync the target before it exits, since the
/// power-off does not sync. On ext4 with `data=journal`, Linux 6.1 leaves the
/// data of that fsync in the journal, see [`overwrite_swap`]. Any exit status
/// other than success is an error, and so is a run longer than
/// [`DD_TIMEOUT`], which is killed.
fn overwrite_part(file: File, bs: u64, count: u64, seek: u64, path: &Path) -> Result<(), Error> {
    let mut dd = Command::new("dd");
    dd.arg("if=/dev/urandom")
        .arg(format!("bs={bs}"))
        .arg(format!("count={count}"))
        .arg(format!("seek={seek}"))
        .arg("iflag=fullblock")
        .arg("conv=notrunc,fsync")
        .stdout(file)
        .stderr(Stdio::null());
    match run_limited(dd, Limit::kill_after(DD_TIMEOUT)) {
        Ok(Finished::Exited(status)) if status.success() => Ok(()),
        Ok(Finished::Exited(status)) => Err(Error::Kill(format!(
            "dd overwrite of {} failed: {status}",
            path.display()
        ))),
        Ok(finished) => Err(Error::Kill(format!(
            "dd overwrite of {}: dd {finished}",
            path.display()
        ))),
        Err(e) => Err(Error::Kill(format!("failed to spawn dd: {e}"))),
    }
}

fn clear_nonblock(file: &File) -> nix::Result<()> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    let fd = file.as_raw_fd();
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags.difference(OFlag::O_NONBLOCK)))?;
    Ok(())
}

/// Remove the config directory, or the link in its place, and log an error if
/// that fails.
fn remove_config_dir(dir: &Path) {
    if let Err(e) = fs::remove_dir_all(dir) {
        error!("cannot remove config directory {}: {e}", dir.display());
    }
}

/// Remove the plugkill binary, the directory holding the loaded config, and
/// the log directory `/var/log/plugkill`.
fn melt_self(dry_run: bool, config_path: &Path) {
    let target = config_dir_to_remove(config_path);
    let target_is_symlink = target.is_some_and(config_dir_is_symlink);

    if dry_run {
        match target {
            Some(dir) if target_is_symlink => info!(
                "[DRY RUN] would melt self (remove binary, the symlink {} but not the directory it points to, and log directory)",
                dir.display()
            ),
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

    // Emit the refusal or symlink warning before any removal happens: they are
    // the diagnostics that matter here, and they should get the most possible
    // time to reach their destination before the log directory disappears too.
    if target.is_none() {
        warn!(
            "refusing to remove the config directory of {}: not a directory named plugkill",
            config_path.display()
        );
    } else if let Some(dir) = target
        && target_is_symlink
    {
        warn!(
            "the config directory {} is a symlink: removing the link and not the directory it points to",
            dir.display()
        );
    }

    info!("melting self, removing binary, config directory and log directory");

    if let Ok(exe) = std::env::current_exe()
        && let Err(e) = fs::remove_file(&exe)
    {
        error!("cannot remove own binary {}: {e}", exe.display());
    }

    if let Some(dir) = target {
        remove_config_dir(dir);
    }

    if let Err(e) = fs::remove_dir_all("/var/log/plugkill") {
        error!("cannot remove /var/log/plugkill: {e}");
    }
}

/// One way of taking the machine down. [`METHODS`] is the order [`power_off`]
/// tries on the main thread; [`DEADLINE_METHODS`] is the order the deadline
/// thread tries, with the command last because its `spawn` can block on a hung
/// filesystem.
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

/// The order [`power_off`] tries methods on the main thread. The deadline
/// thread uses [`DEADLINE_METHODS`] instead, with the command last so a
/// `spawn` stuck on a hung filesystem hides no other method.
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

/// The order the deadline thread tries methods. The methods that run no
/// program come first and the command last, because `Command::spawn` waits
/// for the child's `execve`: a lookup of the binary on a filesystem that has
/// stopped answering blocks it for good.
#[cfg(target_os = "linux")]
pub(crate) const DEADLINE_METHODS: &[PowerOffMethod] = &[
    PowerOffMethod::RebootPowerOff,
    PowerOffMethod::Sysrq,
    PowerOffMethod::RebootAutoboot,
    PowerOffMethod::Command,
];

#[cfg(not(target_os = "linux"))]
pub(crate) const DEADLINE_METHODS: &[PowerOffMethod] = &[
    PowerOffMethod::RebootPowerOff,
    PowerOffMethod::RebootAutoboot,
    PowerOffMethod::Command,
];

/// What [`power_off`] and the deadline thread call into, so tests can stand in
/// for reboot(2).
pub(crate) trait PowerOff: Sync {
    /// Try one method. Any return means the machine is still running.
    fn attempt(&self, method: PowerOffMethod) -> Result<(), String>;

    /// Wait between two rounds of the method list.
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
/// and starts again, for as long as the machine keeps running. Gives the
/// queued log lines a short time first, once and not for each round.
pub(crate) fn power_off(power: &dyn PowerOff) -> ! {
    log_queue::drain();
    escalate(power, true, METHODS)
}

/// Tries `methods` in order, pauses, and starts again, for as long as the
/// machine keeps running, logging each method when `log` is set.
/// [`power_off`] passes [`METHODS`] from the main thread; the deadline thread
/// passes [`DEADLINE_METHODS`] without logging, where the command comes last
/// so a `spawn` stuck on a hung filesystem hides no other method. Never calls
/// sync(): a filesystem whose server has stopped answering would block it.
fn escalate(power: &dyn PowerOff, log: bool, methods: &[PowerOffMethod]) -> ! {
    loop {
        for &method in methods {
            if log {
                info!("power-off: trying {method:?}");
            }
            let result = power.attempt(method);
            if log {
                match result {
                    Ok(()) => error!("power-off: {method:?} returned and the system is still up"),
                    Err(e) => error!("power-off: {method:?} failed: {e}"),
                }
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
    // RB_NOSYNC: without it the kernel syncs first, which a hung NFS mount
    // blocks. The kill sequence has synced already.
    let howto = match target {
        RebootTarget::PowerOff => libc::RB_POWEROFF | libc::RB_NOSYNC,
        RebootTarget::Autoboot => RB_AUTOBOOT | libc::RB_NOSYNC,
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
    run_poweroff_command(cmd, args)
}

/// Run `cmd` with `args` as [`poweroff_command`] runs the power-off command,
/// with its output going to the log. Logs nothing, since the deadline thread
/// runs it: the error says when the output went to /dev/null instead.
fn run_poweroff_command(cmd: &str, args: &[&str]) -> Result<(), String> {
    let mut command = Command::new(cmd);
    command.args(args);
    let output = log_queue::log_child_output(&mut command);
    let failure = match run_limited(command, Limit::kill_after(POWEROFF_COMMAND_TIMEOUT)) {
        Ok(Finished::Exited(status)) if status.success() => return Ok(()),
        Ok(finished) => format!("{cmd} {finished}"),
        Err(e) => format!("cannot run {cmd}: {e}"),
    };
    match output {
        Ok(()) => Err(failure),
        Err(e) => Err(format!(
            "{failure}; its output went to /dev/null, no thread to read it: {e}"
        )),
    }
}

/// What the panic hook does with a panic.
#[derive(Debug, PartialEq, Eq)]
enum OnPanic {
    /// No kill has started: abort, and the service manager restarts the daemon.
    Abort,
    /// Power off from the panicking thread.
    PowerOff,
    /// Power off from the panicking deadline thread the way that thread does:
    /// [`DEADLINE_METHODS`], and with no log line, not even for the panic.
    PowerOffLikeDeadline,
    /// Return from the hook. The thread unwinds and ends, gives its locks back
    /// poisoned, and the kill thread goes on to its own power-off.
    Unwind,
}

/// Decide what to do with a panic on the thread `id`, named `name`, when the
/// kill runs on `kill_thread` (`None` before a kill has started). `nested` is
/// set when this thread panicked before: a panic during an unwind cannot
/// unwind, and Rust aborts the process once the hook returns.
///
/// The watchdog hold thread powers off too, through `power_off`: until
/// systemd accepts the hold, its pings keep the watchdog from killing the
/// daemon in the middle of the kill. The hook cannot tell whether the hold
/// was accepted, so a panic after that, in the thread's last log line, powers
/// off too.
///
/// The known exception is a thread that catches a panic and goes on, as the
/// zbus executor thread and the threads of the `blocking` pool do with each
/// task's panic. There a second panic during one kill powers off, although
/// the first was caught.
fn on_panic(
    kill_thread: Option<ThreadId>,
    id: ThreadId,
    name: Option<&str>,
    nested: bool,
) -> OnPanic {
    match kill_thread {
        None => OnPanic::Abort,
        Some(kill) if kill == id => OnPanic::PowerOff,
        // Nobody else enforces the deadline.
        Some(_) if name == Some(DEADLINE_THREAD) => OnPanic::PowerOffLikeDeadline,
        // Nobody else keeps the watchdog from ending the kill.
        Some(_) if name == Some(WATCHDOG_HOLD_THREAD) => OnPanic::PowerOff,
        Some(_) if nested => OnPanic::PowerOff,
        Some(_) => OnPanic::Unwind,
    }
}

thread_local! {
    /// Whether the panic hook has run on this thread before. It can go once
    /// `PanicHookInfo::can_unwind` is stable (rust-lang/rust#92988).
    static PANICKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Install the daemon's panic hook. Before a kill has started a panic logs and
/// aborts. Once it has, see [`on_panic`]: a panic on the kill thread, the
/// deadline thread or the watchdog hold thread powers off through `power`,
/// and one on any other thread logs and leaves the kill to go on.
pub(crate) fn install_panic_hook(power: &'static dyn PowerOff) {
    std::panic::set_hook(Box::new(move |info| {
        let kill = KILL_THREAD.get().copied();
        let thread = std::thread::current();
        let nested = PANICKED.try_with(|p| p.replace(true)).unwrap_or(true);
        let name = thread.name().unwrap_or("<unnamed>");
        match on_panic(kill, thread.id(), thread.name(), nested) {
            OnPanic::PowerOff => {
                error!("panic on thread {name} during the kill sequence, powering off: {info}");
                power_off(power);
            }
            OnPanic::PowerOffLikeDeadline => {
                escalate(power, false, DEADLINE_METHODS);
            }
            OnPanic::Unwind => {
                error!("panic on thread {name} during the kill sequence, the kill goes on: {info}");
            }
            OnPanic::Abort => {
                error!("panic on thread {name}, aborting: {info}");
                log_queue::drain();
                std::process::abort();
            }
        }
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

    #[cfg(test)]
    pub(crate) fn sleep_unblocked(&self, duration: Duration) {
        self.unblocked(|| std::thread::sleep(duration));
    }

    /// Run `wait` with the mask this guard replaced, then block every signal
    /// again. A thread holding the guard takes signals only while it waits
    /// here, and any thread it starts, a library's included, gets the full
    /// mask. `wait` must only wait: a thread it started would not.
    pub(crate) fn unblocked<R>(&self, wait: impl FnOnce() -> R) -> R {
        let Some(old) = self.0 else {
            return wait();
        };
        if let Err(e) = old.thread_set_mask() {
            error!("cannot restore the signal mask: {e}");
        }
        let out = wait();
        if let Err(e) = block_all_signals() {
            error!("cannot block signals again after sleeping: {e}");
        }
        out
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
/// sleep would otherwise block the rest of the escalation. True if it exited.
fn reap_killed_child(child: &mut Child) -> bool {
    matches!(child.wait_timeout(REAP_TIMEOUT), Ok(Some(_)))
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
                    let elapsed = start.elapsed();
                    if elapsed >= timeout {
                        return Ok(None);
                    }
                    std::thread::sleep(poll_interval.min(timeout - elapsed));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    #[test]
    fn test_shred_file_rejects_relative_path() {
        let err = shred_file(
            Path::new("relative/path.txt"),
            false,
            &mut ShredBudget::new(None),
        );
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("non-absolute"));
    }

    #[test]
    fn test_shred_file_rejects_path_traversal() {
        let err = shred_file(
            Path::new("/tmp/../etc/shadow"),
            false,
            &mut ShredBudget::new(None),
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
            &mut ShredBudget::new(None),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_a_dry_run_of_a_listed_file_that_is_a_symlink_says_the_link_is_removed() {
        const NAME: &str = "kill::tests::test_a_dry_run_of_a_listed_file_that_is_a_symlink_says_the_link_is_removed";
        if is_child(NAME) {
            env_logger::Builder::new()
                .filter_level(log::LevelFilter::Info)
                .init();
            let dir = std::path::PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
            for name in ["link", "real.txt", "missing"] {
                shred_file(&dir.join(name), true, &mut ShredBudget::new(None)).unwrap();
            }
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.txt");
        fs::write(&real, "secret").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let out = run_child(NAME, Some(dir.path()));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "[DRY RUN] would remove symlink {} and leave its target alone",
                link.display()
            )),
            "{stderr}"
        );
        for other in [&real, &dir.path().join("missing")] {
            assert!(
                stderr.contains(&format!("[DRY RUN] would shred file: {}", other.display())),
                "{stderr}"
            );
        }
        assert!(
            !stderr.contains(&format!("would shred file: {}", link.display())),
            "{stderr}"
        );
        assert_eq!(fs::read_link(&link).unwrap(), real);
        assert_eq!(fs::read_to_string(&real).unwrap(), "secret");
    }

    #[test]
    fn test_shred_file_real() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.txt");
        fs::write(&path, "sensitive data here!!!").unwrap();

        assert!(path.exists());
        let result = shred_file(&path, false, &mut ShredBudget::new(None));
        assert!(result.is_ok());
        assert!(!path.exists());
    }

    #[test]
    fn test_shred_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.txt");
        fs::write(&path, "").unwrap();

        let result = shred_file(&path, false, &mut ShredBudget::new(None));
        assert!(result.is_ok());
        assert!(!path.exists());
    }

    #[test]
    fn test_shred_directory_dry_run() {
        let result = shred_directory(
            Path::new("/tmp/nonexistent_dir"),
            true,
            &mut ShredBudget::new(None),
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
        let result = shred_directory(&target, false, &mut ShredBudget::new(None));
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
            let _ = tx.send(shred_directory(&path, false, &mut ShredBudget::new(None)));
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

        shred_directory(&target, false, &mut ShredBudget::new(None)).unwrap();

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

        shred_directory(&configured, false, &mut ShredBudget::new(None)).unwrap();

        assert!(fs::symlink_metadata(&configured).is_err());
        assert_eq!(
            fs::read_to_string(real.join("secret.txt")).unwrap(),
            "secret"
        );
        assert_eq!(
            fs::read_to_string(real.join("sub").join("secret2.txt")).unwrap(),
            "secret2"
        );
        assert_eq!(fs::read_link(real.join("link")).unwrap(), outside);
        assert_eq!(fs::read_dir(&real).unwrap().count(), 3);
        assert_eq!(
            fs::read_to_string(&outside_file).unwrap(),
            "not named in the config"
        );
    }

    /// With a trailing "/" or "/." the kernel follows the link even under
    /// lstat and O_NOFOLLOW. The loader drops both.
    #[test]
    fn test_shred_directory_removes_a_link_listed_with_a_trailing_slash() {
        for suffix in ["/", "/."] {
            let dir = tempfile::tempdir().unwrap();
            let real = dir.path().join("real");
            fs::create_dir(&real).unwrap();
            fs::write(real.join("secret.txt"), "secret").unwrap();
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let config = plugkill_core::config::parse(&format!(
                "[destruction]\nfolders_to_remove = [{:?}]\n",
                format!("{}{suffix}", link.display())
            ))
            .unwrap();
            let [listed] = config.destruction.folders_to_remove.as_slice() else {
                panic!("{:?}", config.destruction.folders_to_remove);
            };

            let result = shred_directory(listed, false, &mut ShredBudget::new(None));

            assert_eq!(
                fs::read_to_string(real.join("secret.txt")).ok().as_deref(),
                Some("secret"),
                "{suffix}"
            );
            assert_eq!(fs::read_dir(&real).unwrap().count(), 1, "{suffix}");
            result.unwrap();
            assert!(fs::symlink_metadata(&link).is_err(), "{suffix}");
        }
    }

    #[test]
    fn test_open_folder_does_not_follow_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("secret.txt"), "secret").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(open_folder(&link).is_err());

        assert_eq!(
            fs::read_to_string(real.join("secret.txt")).unwrap(),
            "secret"
        );
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    /// The configured folder is a directory when `shred_directory` looks at
    /// it and a symlink when the walk opens it.
    #[test]
    fn test_a_configured_folder_swapped_for_a_symlink_before_the_open_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("secret.txt"), "secret").unwrap();
        let configured = dir.path().join("configured");
        std::os::unix::fs::symlink(&real, &configured).unwrap();

        shred_tree(&configured, &mut ShredBudget::new(None)).unwrap();

        assert!(fs::symlink_metadata(&configured).is_err());
        assert_eq!(
            fs::read_to_string(real.join("secret.txt")).unwrap(),
            "secret"
        );
    }

    #[test]
    fn test_a_dry_run_on_a_configured_symlink_removes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("secret.txt"), "secret").unwrap();
        let configured = dir.path().join("configured");
        std::os::unix::fs::symlink(&real, &configured).unwrap();

        shred_directory(&configured, true, &mut ShredBudget::new(None)).unwrap();

        assert_eq!(fs::read_link(&configured).unwrap(), real);
        assert_eq!(
            fs::read_to_string(real.join("secret.txt")).unwrap(),
            "secret"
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
        walk(&mut levels, &mut ShredBudget::new(None));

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
            &mut ShredBudget::new(None),
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(&outside_file).unwrap(),
            "not named in the config"
        );
        assert!(fs::symlink_metadata(&link).is_err());
    }

    #[test]
    fn test_shred_file_at_removes_a_swapped_hard_link_without_overwriting_it() {
        let dir = tempfile::tempdir().unwrap();
        let outside_file = dir.path().join("keep.txt");
        fs::write(&outside_file, "not named in the config").unwrap();

        let folder = dir.path().join("secrets");
        fs::create_dir(&folder).unwrap();
        let entry = folder.join("entry");
        fs::hard_link(&outside_file, &entry).unwrap();
        let folder_fd = File::open(&folder).unwrap();

        let other = dir.path().join("other.txt");
        fs::write(&other, "the file the look saw").unwrap();
        let expected = FileId::of(&lstat(&other).unwrap());

        // As if the fstatat had seen another regular file under this name,
        // and the name was swapped for a hard link to the outside file.
        shred_file_at(
            folder_fd.as_raw_fd(),
            c"entry",
            &entry,
            expected,
            &mut ShredBudget::new(None),
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(&outside_file).unwrap(),
            "not named in the config"
        );
        assert_eq!(fs::metadata(&outside_file).unwrap().nlink(), 1);
        assert!(fs::symlink_metadata(&entry).is_err());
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
                &mut ShredBudget::new(None),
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
        overwrite_open_file(&mut file, &path, other_id, &mut ShredBudget::new(None)).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "content before");

        let own_id = FileId::of(&lstat(&path).unwrap());
        overwrite_open_file(&mut file, &path, own_id, &mut ShredBudget::new(None)).unwrap();
        assert_ne!(fs::read(&path).unwrap(), b"content before");
    }

    #[test]
    fn test_overwrite_open_file_leaves_file_with_second_hard_link_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("linked.txt");
        let other = dir.path().join("other-name.txt");
        fs::write(&path, "content before").unwrap();
        fs::hard_link(&path, &other).unwrap();

        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        let own_id = FileId::of(&lstat(&path).unwrap());
        overwrite_open_file(&mut file, &path, own_id, &mut ShredBudget::new(None)).unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"content before");
        assert_eq!(fs::read(&other).unwrap(), b"content before");
    }

    #[test]
    fn test_overwrite_open_file_rewrites_second_hard_link_after_first_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("linked.txt");
        let other = dir.path().join("other-name.txt");
        fs::write(&path, "content before").unwrap();
        fs::hard_link(&path, &other).unwrap();
        fs::remove_file(&path).unwrap();

        let mut file = OpenOptions::new().write(true).open(&other).unwrap();
        let own_id = FileId::of(&lstat(&other).unwrap());
        overwrite_open_file(&mut file, &other, own_id, &mut ShredBudget::new(None)).unwrap();

        assert_ne!(fs::read(&other).unwrap(), b"content before");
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
        assert!(shred_directory(&levels[0], false, &mut ShredBudget::new(None)).is_err());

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
            let _ = tx.send(shred_file(&shred_path, false, &mut ShredBudget::new(None)));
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
    ) -> ShredBudget<'a> {
        ShredBudget {
            left: LEASE_BUDGET,
            stop: None,
            stopped: false,
            now: Box::new(BootInstant::now),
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
        let first = RefCell::new(None::<CString>);
        let mut budget = budget_with(
            |dir, path| {
                if first
                    .borrow_mut()
                    .get_or_insert_with(|| path.to_owned())
                    .as_c_str()
                    == path
                {
                    Err(io::ErrorKind::WouldBlock.into())
                } else {
                    open_for_shredding(dir, path)
                }
            },
            &paused,
        );

        // The folder cannot be removed while the skipped file is in it.
        assert!(shred_directory(&folder, false, &mut budget).is_err());

        let skipped = folder.join(OsStr::from_bytes(
            first.borrow().as_ref().unwrap().to_bytes(),
        ));
        let (walked_on, content) = if skipped == leased {
            (&other, "secret1")
        } else {
            (&leased, "secret2")
        };
        assert_eq!(fs::read_to_string(&skipped).unwrap(), content);
        assert!(fs::symlink_metadata(walked_on).is_err());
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

    fn later(t: BootInstant, secs: u64) -> BootInstant {
        t.checked_add(Duration::from_secs(secs)).unwrap()
    }

    /// A budget that stops at `stop` and reads the time from `now`.
    fn budget_stopping_at<'a>(
        stop: BootInstant,
        now: impl FnMut() -> BootInstant + 'a,
    ) -> ShredBudget<'a> {
        ShredBudget {
            stop: Some(stop),
            now: Box::new(now),
            ..ShredBudget::new(None)
        }
    }

    #[test]
    fn test_the_walk_removes_nothing_once_the_stop_time_has_passed() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("secrets");
        fs::create_dir_all(folder.join("sub")).unwrap();
        fs::write(folder.join("a.txt"), "secret1").unwrap();
        fs::write(folder.join("sub").join("b.txt"), "secret2").unwrap();

        let t0 = BootInstant::now();
        let mut budget = ShredBudget {
            open: Box::new(|_, _| panic!("the walk opened a file after the stop time")),
            ..budget_stopping_at(t0, move || later(t0, 1))
        };
        let mut levels = vec![open_folder(&folder).unwrap()];
        walk(&mut levels, &mut budget);

        assert!(levels.is_empty());
        assert!(budget.stopped);
        assert_eq!(fs::read_to_string(folder.join("a.txt")).unwrap(), "secret1");
        assert_eq!(
            fs::read_to_string(folder.join("sub").join("b.txt")).unwrap(),
            "secret2"
        );
    }

    #[test]
    fn test_the_lease_wait_pauses_no_longer_than_to_the_stop_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("leased.txt");
        fs::write(&path, "secret").unwrap();

        // The clock moves on by the pauses only.
        let t0 = BootInstant::now();
        let paused = Cell::new(Duration::ZERO);
        let mut budget = ShredBudget {
            stop: t0.checked_add(Duration::from_millis(250)),
            now: Box::new(|| t0.checked_add(paused.get()).unwrap()),
            ..budget_with(|_, _| Err(io::ErrorKind::WouldBlock.into()), &paused)
        };

        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        let err = budget.open(None, &name).unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(budget.stopped);
        assert_eq!(paused.get(), Duration::from_millis(250));
        assert_eq!(budget.left, LEASE_BUDGET - Duration::from_millis(250));
    }

    #[test]
    fn test_a_folder_cut_at_the_stop_time_keeps_the_rest_and_is_reported_once() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("secrets");
        fs::create_dir(&folder).unwrap();
        for i in 0..10 {
            fs::write(folder.join(format!("{i}.txt")), "secret").unwrap();
        }

        // The clock passes the stop time once three files are gone.
        let t0 = BootInstant::now();
        let counted = folder.clone();
        let mut budget = budget_stopping_at(later(t0, 1), move || {
            if fs::read_dir(&counted).unwrap().count() <= 7 {
                later(t0, 2)
            } else {
                t0
            }
        });
        let targets = [Target::Folder(folder.clone())];
        let progress = AtomicUsize::new(0);

        // One configured path to report from index 0: one error line.
        assert_eq!(
            shred_targets(&targets, false, &mut budget, &progress),
            Some(0)
        );
        assert_eq!(progress.load(Ordering::SeqCst), REPORTED);
        let left: Vec<_> = fs::read_dir(&folder).unwrap().map(Result::unwrap).collect();
        assert_eq!(left.len(), 7);
        for entry in left {
            assert_eq!(fs::read_to_string(entry.path()).unwrap(), "secret");
        }
    }

    #[test]
    fn test_a_worker_that_stops_after_the_main_thread_reported_reports_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("secrets");
        fs::create_dir(&folder).unwrap();
        for i in 0..10 {
            fs::write(folder.join(format!("{i}.txt")), "secret").unwrap();
        }

        let t0 = BootInstant::now();
        let counted = folder.clone();
        let mut budget = budget_stopping_at(later(t0, 1), move || {
            if fs::read_dir(&counted).unwrap().count() <= 7 {
                later(t0, 2)
            } else {
                t0
            }
        });
        let targets = [Target::Folder(folder.clone())];
        let progress = AtomicUsize::new(REPORTED);

        assert_eq!(shred_targets(&targets, false, &mut budget, &progress), None);
        assert_eq!(progress.load(Ordering::SeqCst), REPORTED);
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 7);
    }

    #[test]
    fn test_a_file_cut_short_in_a_folder_is_reported_once_with_the_folder() {
        const NAME: &str =
            "kill::tests::test_a_file_cut_short_in_a_folder_is_reported_once_with_the_folder";
        if is_child(NAME) {
            env_logger::Builder::new()
                .filter_level(log::LevelFilter::Info)
                .init();
            let folder = PathBuf::from(std::env::var_os(CHILD_DIR).unwrap()).join("secrets");
            let file = folder.join("big.bin");
            // The clock passes the stop time once the first chunk is written.
            let t0 = BootInstant::now();
            let mut budget = budget_stopping_at(later(t0, 1), move || {
                let data = fs::read(&file).unwrap();
                if data[..SHRED_BUF_SIZE].iter().all(|&b| b == 0) {
                    t0
                } else {
                    later(t0, 2)
                }
            });
            let progress = AtomicUsize::new(0);
            shred_and_report(&[Target::Folder(folder)], false, &mut budget, &progress);
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("secrets");
        fs::create_dir(&folder).unwrap();
        zero_file(&folder.join("big.bin"), 3 * SHRED_BUF_SIZE);
        let out = run_child(NAME, Some(dir.path()));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(!stderr.contains("failed to shred"), "{stderr}");
        assert_eq!(stderr.matches("stop time").count(), 1, "{stderr}");
        assert!(
            stderr.contains(&format!("before it finished {}", folder.display())),
            "{stderr}"
        );
        assert!(folder.join("big.bin").exists());
    }

    #[test]
    fn test_the_overwrite_stops_at_the_stop_time_and_reports_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.bin");
        zero_file(&path, 64 * 1024);
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        let id = FileId::of(&lstat(&path).unwrap());

        // The clock passes the stop time after the second chunk.
        let t0 = BootInstant::now();
        let reads = Cell::new(0u32);
        let mut budget = budget_stopping_at(later(t0, 1), || {
            reads.set(reads.get() + 1);
            if reads.get() <= 2 { t0 } else { later(t0, 2) }
        });

        let err = overwrite_open_file(&mut file, &path, id, &mut budget).unwrap_err();

        assert!(err.to_string().contains("cut short"), "{err}");
        assert_eq!(reads.get(), 3);
        let data = fs::read(&path).unwrap();
        assert_eq!(data.len(), 64 * 1024);
        assert!(has_no_zero_block(&data[..2 * SHRED_BUF_SIZE]));
        assert!(data[2 * SHRED_BUF_SIZE..].iter().all(|&b| b == 0));
    }

    #[test]
    fn test_the_overwrite_stops_before_the_fsync_of_the_last_pass_at_the_stop_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("one_chunk.bin");
        zero_file(&path, SHRED_BUF_SIZE);
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        let id = FileId::of(&lstat(&path).unwrap());

        // The file is one chunk, so before the last fsync there is one chunk
        // check per pass and one fsync check per earlier pass.
        let t0 = BootInstant::now();
        let reads = Cell::new(0u32);
        let checks_before_last_fsync = 2 * SHRED_PASSES - 1;
        let mut budget = budget_stopping_at(later(t0, 1), || {
            reads.set(reads.get() + 1);
            if reads.get() <= checks_before_last_fsync {
                t0
            } else {
                later(t0, 2)
            }
        });

        let err = overwrite_open_file(&mut file, &path, id, &mut budget).unwrap_err();

        assert!(err.to_string().contains("cut short"), "{err}");
        assert_eq!(reads.get(), checks_before_last_fsync + 1);
        let data = fs::read(&path).unwrap();
        assert_eq!(data.len(), SHRED_BUF_SIZE);
        assert!(has_no_zero_block(&data));
    }

    #[test]
    fn test_the_overwrite_stops_before_the_second_fsync_after_the_last_pass_at_the_stop_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("one_chunk.bin");
        zero_file(&path, SHRED_BUF_SIZE);
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        let id = FileId::of(&lstat(&path).unwrap());

        // The file is one chunk, so before the second fsync there is one
        // chunk check and one fsync check per pass.
        let t0 = BootInstant::now();
        let reads = Cell::new(0u32);
        let checks_before_second_fsync = 2 * SHRED_PASSES;
        let mut budget = budget_stopping_at(later(t0, 1), || {
            reads.set(reads.get() + 1);
            if reads.get() <= checks_before_second_fsync {
                t0
            } else {
                later(t0, 2)
            }
        });

        let err = overwrite_open_file(&mut file, &path, id, &mut budget).unwrap_err();

        assert!(err.to_string().contains("cut short"), "{err}");
        assert_eq!(reads.get(), checks_before_second_fsync + 1);
        let data = fs::read(&path).unwrap();
        assert_eq!(data.len(), SHRED_BUF_SIZE);
        assert!(has_no_zero_block(&data));
    }

    #[test]
    fn test_a_configured_file_after_the_stop_time_is_not_opened() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.txt");
        let second = dir.path().join("second.txt");
        fs::write(&first, "secret1").unwrap();
        fs::write(&second, "secret2").unwrap();

        // The clock passes the stop time once the first file is gone.
        let t0 = BootInstant::now();
        let watched = first.clone();
        let opened = RefCell::new(Vec::new());
        let mut budget = ShredBudget {
            open: Box::new(|dir, path: &CStr| {
                opened.borrow_mut().push(path.to_owned());
                open_for_shredding(dir, path)
            }),
            ..budget_stopping_at(later(t0, 1), move || {
                if watched.exists() { t0 } else { later(t0, 2) }
            })
        };
        let targets = [Target::File(first.clone()), Target::File(second.clone())];

        assert_eq!(
            shred_targets(&targets, false, &mut budget, &AtomicUsize::new(0)),
            Some(1)
        );
        drop(budget);
        assert!(!first.exists());
        assert_eq!(fs::read_to_string(&second).unwrap(), "secret2");
        assert_eq!(
            opened.into_inner(),
            [CString::new(first.as_os_str().as_bytes()).unwrap()]
        );
    }

    #[test]
    fn test_the_wait_for_a_worker_that_does_not_answer_ends_at_the_stop_time() {
        let targets = [
            Target::File("/a".into()),
            Target::Folder("/b".into()),
            Target::Folder("/c".into()),
        ];
        let progress = Arc::new(AtomicUsize::new(0));
        let (_hold, blocked) = mpsc::channel::<()>();
        let (tx, rx) = mpsc::channel();
        let waiting_progress = Arc::clone(&progress);

        // Waits on a thread of its own, so a wait that does not end fails
        // the test instead of hanging it.
        std::thread::spawn(move || {
            let worker_progress = Arc::clone(&waiting_progress);
            let start = Instant::now();
            let stop = BootInstant::now()
                .checked_add(Duration::from_millis(100))
                .unwrap();
            let (left, _) = shred_on_worker(&targets, &waiting_progress, Some(stop), move || {
                worker_progress.store(1, Ordering::SeqCst);
                let _ = blocked.recv();
            })
            .unwrap();
            let waited = start.elapsed();
            let left: Vec<PathBuf> = left.iter().map(|t| t.path().to_path_buf()).collect();
            // The step after the shredding.
            let next = execute_command(
                &["true".to_string()],
                false,
                Limit::kill_after(COMMAND_TIMEOUT),
            );
            let _ = tx.send((waited, left, next.is_ok()));
        });

        let (waited, left, next_ran) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the wait did not end at the stop time");
        assert!(waited >= Duration::from_millis(90), "{waited:?}");
        assert_eq!(left, [Path::new("/b"), Path::new("/c")]);
        assert!(next_ran);
        assert_eq!(progress.load(Ordering::SeqCst), REPORTED);
    }

    #[test]
    fn test_the_wait_for_a_worker_ends_when_it_answers() {
        let targets = [Target::File("/a".into())];
        let progress = Arc::new(AtomicUsize::new(0));
        let worker_progress = Arc::clone(&progress);
        let start = Instant::now();
        let stop = later(BootInstant::now(), 60);

        let (left, _) = shred_on_worker(&targets, &progress, Some(stop), move || {
            worker_progress.store(1, Ordering::SeqCst);
        })
        .unwrap();

        assert!(start.elapsed() < Duration::from_secs(30));
        assert!(left.is_empty());
    }

    #[test]
    fn test_wait_until_after_the_stop_time_tells_a_gone_sender_from_a_silent_one() {
        let passed = Some(BootInstant::now());

        let (tx, rx) = mpsc::channel::<()>();
        drop(tx);
        assert_eq!(
            wait_until(&rx, passed),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );

        let (_tx, rx) = mpsc::channel::<()>();
        assert_eq!(
            wait_until(&rx, passed),
            Err(mpsc::RecvTimeoutError::Timeout)
        );

        let (tx, rx) = mpsc::channel();
        tx.send(()).unwrap();
        assert_eq!(wait_until(&rx, passed), Ok(()));
    }

    #[test]
    fn test_the_worker_has_the_signal_mask_of_the_thread_that_started_it() {
        use nix::sys::signal::Signal;
        let before = SigSet::thread_get_mask().unwrap();
        let (mine, worker) = {
            let _blocked = SignalsBlocked::new();
            let (tx, rx) = mpsc::channel();
            shred_on_worker(&[], &AtomicUsize::new(0), None, move || {
                tx.send(SigSet::thread_get_mask().unwrap()).unwrap();
            })
            .unwrap();
            (SigSet::thread_get_mask().unwrap(), rx.recv().unwrap())
        };
        assert!(mine.contains(Signal::SIGTERM));
        assert_eq!(worker, mine);
        assert_eq!(SigSet::thread_get_mask().unwrap(), before);
    }

    #[test]
    fn test_a_dry_run_opens_nothing_and_logs_the_stop_time() {
        const NAME: &str = "kill::tests::test_a_dry_run_opens_nothing_and_logs_the_stop_time";
        if is_child(NAME) {
            env_logger::Builder::new()
                .filter_level(log::LevelFilter::Info)
                .init();
            let dir = std::path::PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
            let mut config = Config::default();
            config.general.dry_run = true;
            config.general.log_file = dir.join("plugkill.log");
            config.destruction.deadline_secs = 10;
            config.destruction.files_to_remove = vec![dir.join("file.txt")];
            config.destruction.folders_to_remove = vec![dir.join("folder")];
            execute_kill_sequence(
                &config,
                &dir.join("config.toml"),
                "test violation",
                &NoPowerOff,
                &|| (),
                None,
                KillStart::unrecorded(),
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("file.txt"), "secret1").unwrap();
        fs::create_dir(dir.path().join("folder")).unwrap();
        fs::write(dir.path().join("folder").join("entry.txt"), "secret2").unwrap();
        let out = run_child(NAME, Some(dir.path()));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(
            stderr.contains("[DRY RUN] would stop the shredding 5s after the start"),
            "{stderr}"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("file.txt")).unwrap(),
            "secret1"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("folder").join("entry.txt")).unwrap(),
            "secret2"
        );
    }

    #[test]
    fn test_a_dry_run_logs_a_listed_symlinked_folder_as_a_link() {
        const NAME: &str = "kill::tests::test_a_dry_run_logs_a_listed_symlinked_folder_as_a_link";
        if is_child(NAME) {
            env_logger::Builder::new()
                .filter_level(log::LevelFilter::Info)
                .init();
            let dir = std::path::PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
            let link = dir.join("link").display().to_string();
            let mut config = plugkill_core::config::parse(&format!(
                "[destruction]\nfolders_to_remove = [{:?}, {:?}]\n",
                link,
                format!("{link}/")
            ))
            .unwrap();
            config.general.dry_run = true;
            config.general.log_file = dir.join("plugkill.log");
            execute_kill_sequence(
                &config,
                &dir.join("config.toml"),
                "test violation",
                &NoPowerOff,
                &|| (),
                None,
                KillStart::unrecorded(),
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("entry.txt"), "secret").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let out = run_child(NAME, Some(dir.path()));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        let line = format!(
            "[DRY RUN] would remove symlink {} and leave its target alone",
            link.display()
        );
        assert_eq!(stderr.matches(&line).count(), 2, "{stderr}");
        assert!(!stderr.contains("would shred directory"), "{stderr}");
        assert_eq!(fs::read_link(&link).unwrap(), real);
        assert_eq!(
            fs::read_to_string(real.join("entry.txt")).unwrap(),
            "secret"
        );
    }

    #[test]
    fn test_execute_command_dry_run() {
        let argv = vec!["echo".to_string(), "hello".to_string()];
        let result = execute_command(&argv, true, Limit::kill_after(COMMAND_TIMEOUT));
        assert!(result.is_ok());
    }

    #[test]
    fn test_execute_command_empty() {
        let argv: Vec<String> = vec![];
        let result = execute_command(&argv, false, Limit::kill_after(COMMAND_TIMEOUT));
        assert!(result.is_err());
    }

    #[test]
    fn test_execute_command_real() {
        let argv = vec!["true".to_string()];
        let result = execute_command(&argv, false, Limit::kill_after(COMMAND_TIMEOUT));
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
    fn test_run_limited_kills_a_child_past_its_limit() {
        let mut sleep = Command::new("sleep");
        sleep.arg("30");
        let start = Instant::now();
        let finished = run_limited(sleep, Limit::kill_after(Duration::from_millis(200))).unwrap();
        assert!(
            matches!(finished, Finished::Stopped { reaped: true, .. }),
            "{finished:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(1), "{finished}");
    }

    /// SIGCONT in place of SIGKILL leaves the child running, as SIGKILL
    /// leaves a child stuck in uninterruptible sleep.
    #[test]
    fn test_execute_command_returns_when_the_child_cannot_be_reaped() {
        assert_eq!(REAP_TIMEOUT, Duration::from_secs(1));
        let limit = Limit {
            run: Duration::from_millis(300),
            stop: Signal::SIGCONT,
        };
        let argv = vec!["sleep".to_string(), "5".to_string()];
        let start = Instant::now();
        execute_command(&argv, false, limit).unwrap();
        let elapsed = start.elapsed();
        // Spawning and scheduling take the few milliseconds above the limits.
        assert!(elapsed >= limit.run + REAP_TIMEOUT, "{elapsed:?}");
        assert!(
            elapsed < limit.run + REAP_TIMEOUT + Duration::from_millis(200),
            "{elapsed:?}"
        );
    }

    #[test]
    fn test_sync_within_stops_waiting_at_its_limit() {
        let (never, hang) = mpsc::channel::<()>();
        std::mem::forget(never);
        let start = Instant::now();
        assert!(!sync_within(
            move || {
                let _ = hang.recv();
            },
            Duration::from_millis(300)
        ));
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");

        assert!(sync_within(|| (), Duration::from_secs(5)));
    }

    /// Ends its thread by unwinding without calling the panic hook.
    fn end_early() {
        std::panic::resume_unwind(Box::new("fake helper failed"));
    }

    #[test]
    fn test_sync_within_returns_at_once_when_its_helper_ends_early() {
        let start = Instant::now();
        assert!(!sync_within(end_early, Duration::from_secs(60)));
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    }

    /// A helper that ends without an answer is logged as one that ended
    /// early, and not as one still running at its limit.
    #[test]
    fn test_a_helper_that_ends_early_has_its_own_log_line() {
        const NAME: &str = "kill::tests::test_a_helper_that_ends_early_has_its_own_log_line";
        if is_child(NAME) {
            env_logger::Builder::new()
                .filter_level(log::LevelFilter::Info)
                .init();
            assert!(!sync_within(end_early, Duration::from_secs(60)));
            let stop = later(BootInstant::now(), 60);
            shred_on_worker(&[], &AtomicUsize::new(0), Some(stop), end_early).unwrap();
            return;
        }

        let out = run_child(NAME, None);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(
            stderr.contains("the sync thread ended before sync returned"),
            "{stderr}"
        );
        assert!(
            stderr.contains("the shredding thread ended early"),
            "{stderr}"
        );
        assert!(!stderr.contains("has not returned"), "{stderr}");
        assert!(
            !stderr.contains("has not ended at its stop time"),
            "{stderr}"
        );
    }

    /// A `swapoff` that ran into its time limit counts as failed: with the
    /// FreeBSD rule the overwrite does not start, with the Linux rule it does.
    #[test]
    fn test_swapoff_past_its_limit_allows_overwrite_only_where_the_kernel_refuses() {
        use std::os::unix::process::ExitStatusExt;
        for reaped in [true, false] {
            let swapoff = Ok(Finished::Stopped {
                after: SWAPOFF_TIMEOUT,
                reaped,
            });
            let err = swapoff_allows_overwrite("/dev/md0", &swapoff, false).unwrap_err();
            assert!(
                err.to_string()
                    .contains("swapoff for /dev/md0 ran past its limit of 300s"),
                "{err}"
            );
            assert!(err.to_string().contains("not overwriting it"), "{err}");
            assert!(swapoff_allows_overwrite("/dev/md0", &swapoff, true).is_ok());
        }

        let lost = Ok(Finished::Lost(io::Error::from_raw_os_error(libc::ECHILD)));
        assert!(swapoff_allows_overwrite("/dev/md0", &lost, false).is_err());
        assert!(swapoff_allows_overwrite("/dev/md0", &lost, true).is_ok());

        let succeeded = Ok(Finished::Exited(ExitStatus::from_raw(0)));
        assert!(swapoff_allows_overwrite("/dev/md0", &succeeded, false).is_ok());
        assert!(swapoff_allows_overwrite("/dev/md0", &succeeded, true).is_ok());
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

    /// The first of the two dd runs on a file with a partial MiB. uutils dd
    /// 0.10.0 cuts a regular file on its standard output to the end of what
    /// the run wrote, unless the run has `conv=notrunc`.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_overwrite_part_keeps_file_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapfile");
        let len = (1 << 20) + 4097;
        zero_file(&path, len);
        let file = OpenOptions::new().write(true).open(&path).unwrap();

        overwrite_part(file, MIB, 1, 0, &path).unwrap();

        assert_eq!(fs::metadata(&path).unwrap().len(), len as u64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_overwrite_part_reports_failed_dd() {
        let full = OpenOptions::new().write(true).open("/dev/full").unwrap();
        let err = overwrite_part(full, 4096, 1, 0, Path::new("/dev/full")).unwrap_err();
        assert!(
            err.to_string().contains("dd overwrite of /dev/full failed"),
            "{err}"
        );
    }

    /// The size of the device test, so the tail is 2048 bytes and a `seek=`
    /// counted in bytes fails here too.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_overwrite_swap_file_of_device_test_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapfile");
        let len = (3 << 20) + 2048;
        zero_file(&path, len);

        overwrite_swap(&path).unwrap();

        let data = fs::read(&path).unwrap();
        assert_eq!(data.len(), len);
        assert!(has_no_zero_block(&data));
        assert!(data[len - 2048..].iter().any(|&b| b != 0));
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
    fn test_the_last_fsync_of_a_swap_file_that_never_returns_holds_the_wipe_until_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapfile");
        let len = (1 << 20) + (512 << 10);
        zero_file(&path, len);
        let (started_at, started) = mpsc::channel();
        let (never, hang) = mpsc::channel::<()>();
        std::mem::forget(never);

        let start = Instant::now();
        let err = overwrite_swap_with(
            &path,
            move |_file| {
                let _ = started_at.send(Instant::now());
                let _ = hang.recv();
                Ok(())
            },
            Duration::from_millis(300),
        )
        .unwrap_err();
        let elapsed = start.elapsed();
        let in_fsync = started.recv().unwrap().elapsed();

        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
        assert!(in_fsync < Duration::from_millis(500), "{in_fsync:?}");
        assert_eq!(
            err.to_string(),
            format!(
                "kill sequence error: overwrote swap file {}, \
                 but its last fsync was not confirmed: \
                 it has not returned after 300ms",
                path.display()
            )
        );
        let data = fs::read(&path).unwrap();
        assert_eq!(data.len(), len);
        assert!(has_no_zero_block(&data));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_a_failed_last_fsync_of_a_swap_file_is_returned_after_the_full_overwrite() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapfile");
        let len = (1 << 20) + (512 << 10);
        zero_file(&path, len);
        let ino = fs::metadata(&path).unwrap().ino();

        let err = overwrite_swap_with(
            &path,
            move |file| {
                assert_eq!(file.metadata().unwrap().ino(), ino);
                Err(io::Error::from_raw_os_error(libc::EIO))
            },
            SYNC_TIMEOUT,
        )
        .unwrap_err();

        assert_eq!(
            err.to_string(),
            format!(
                "kill sequence error: overwrote swap file {}, \
                 but its last fsync was not confirmed: {}",
                path.display(),
                io::Error::from_raw_os_error(libc::EIO)
            )
        );
        let data = fs::read(&path).unwrap();
        assert_eq!(data.len(), len);
        assert!(has_no_zero_block(&data));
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

    /// The first 4 KiB of `path`, which hold the swap header that CI wrote
    /// with mkswap. The header shows that a comparison of them would see an
    /// overwrite.
    #[cfg(target_os = "linux")]
    fn swap_header(path: &Path) -> Vec<u8> {
        let mut head = vec![0u8; 4096];
        File::open(path).unwrap().read_exact(&mut head).unwrap();
        assert_eq!(&head[4086..], b"SWAPSPACE2", "{}", path.display());
        head
    }

    /// CI runs this on the loop device while it is active swap, and again
    /// while a device-mapper target sits on it. The rest of the device is not
    /// compared, because the kernel may write to an active swap area.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs a block device in use in PLUGKILL_TEST_BUSY_DEVICE"]
    fn test_overwrite_swap_refuses_device_in_use() {
        let device = std::env::var_os("PLUGKILL_TEST_BUSY_DEVICE")
            .expect("PLUGKILL_TEST_BUSY_DEVICE is not set");
        let device = Path::new(&device);
        let before = swap_header(device);

        let err = overwrite_swap(device).unwrap_err();

        println!("overwrite_swap: {err}");
        assert!(err.to_string().contains("in use"), "{err}");
        assert_eq!(swap_header(device), before);
    }

    /// CI runs this on a swap file of 3 MiB that is active swap.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs an active swap file in PLUGKILL_TEST_ACTIVE_SWAP_FILE"]
    fn test_overwrite_swap_fails_on_active_swap_file() {
        let file = std::env::var_os("PLUGKILL_TEST_ACTIVE_SWAP_FILE")
            .expect("PLUGKILL_TEST_ACTIVE_SWAP_FILE is not set");
        let file = Path::new(&file);
        let before = swap_header(file);

        let err = overwrite_swap(file).unwrap_err();

        println!("overwrite_swap: {err}");
        assert_eq!(swap_header(file), before);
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

    /// The real swapoff fails on a scratch file: "Not superuser" for a normal
    /// user, "Invalid argument" for root. Where it is missing, it cannot be
    /// started, which counts as failed too.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_wipe_swap_overwrites_after_failed_swapoff() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapfile");
        zero_file(&path, 3 << 20);

        wipe_swap(path.to_str().unwrap(), false).unwrap();

        let data = fs::read(&path).unwrap();
        assert_eq!(data.len(), 3 << 20);
        assert!(has_no_zero_block(&data));
    }

    #[cfg(target_os = "freebsd")]
    #[test]
    fn test_wipe_swap_stops_at_failed_swapoff() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swapfile");
        fs::write(&path, [0u8; 8192]).unwrap();

        let err = wipe_swap(path.to_str().unwrap(), false).unwrap_err();

        assert!(err.to_string().contains("swapoff"), "{err}");
        assert!(!err.to_string().contains("regular file"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), [0u8; 8192]);
    }

    /// CI runs this as root on a memory disk of zeros that is active swap, so
    /// the real swapoff succeeds and the overwrite runs.
    #[cfg(target_os = "freebsd")]
    #[test]
    #[ignore = "needs an active swap device in PLUGKILL_TEST_ACTIVE_SWAP_DEVICE"]
    fn test_wipe_swap_overwrites_active_swap_device() {
        let device = std::env::var("PLUGKILL_TEST_ACTIVE_SWAP_DEVICE")
            .expect("PLUGKILL_TEST_ACTIVE_SWAP_DEVICE is not set");

        wipe_swap(&device, false).unwrap();

        let data = read_in_blocks(Path::new(&device));
        assert!(!data.is_empty());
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
    }

    /// CI runs this as root on a memory disk of zeros that is not swap, so
    /// the real swapoff fails.
    #[cfg(target_os = "freebsd")]
    #[test]
    #[ignore = "needs a device that is not swap in PLUGKILL_TEST_NOT_SWAP_DEVICE"]
    fn test_wipe_swap_leaves_device_that_is_not_swap() {
        let device = std::env::var("PLUGKILL_TEST_NOT_SWAP_DEVICE")
            .expect("PLUGKILL_TEST_NOT_SWAP_DEVICE is not set");
        let before = read_in_blocks(Path::new(&device));
        assert!(!before.is_empty());
        assert!(before.iter().all(|&b| b == 0));

        let err = wipe_swap(&device, false).unwrap_err();

        println!("wipe_swap: {err}");
        assert!(err.to_string().contains("swapoff"), "{err}");
        assert!(read_in_blocks(Path::new(&device)).iter().all(|&b| b == 0));
    }

    #[test]
    fn test_shred_directory_rejects_relative() {
        let err = shred_directory(
            Path::new("relative/dir"),
            false,
            &mut ShredBudget::new(None),
        );
        assert!(err.is_err());
    }

    /// Wait up to 10 seconds for the relay to connect, read the notice,
    /// evaluate `check`, and answer `Logged`. The deadline bounds only a
    /// failed run: a passing test returns as soon as the notice arrives.
    fn accept_relay_notice(
        listener: std::os::unix::net::UnixListener,
        check: impl FnOnce() -> bool + Send + 'static,
    ) -> std::thread::JoinHandle<Option<(relay_notify::Notice, bool)>> {
        std::thread::spawn(move || {
            let start = std::time::Instant::now();
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(_) if start.elapsed() < Duration::from_secs(10) => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return None,
                }
            };
            stream.set_nonblocking(false).unwrap();
            let notice = relay_notify::read_notice(&stream).unwrap();
            let checked = check();
            relay_notify::write_reply(&stream, relay_notify::Answer::Logged).unwrap();
            Some((notice, checked))
        })
    }

    /// The relay hears of the kill before the sequence writes or destroys
    /// anything, and in dry run the notice says so.
    #[test]
    fn test_kill_sequence_notifies_the_relay_first() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("notify.sock");
        let log_file = dir.path().join("log").join("plugkill.log");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let log_seen = log_file.clone();
        let relay = accept_relay_notice(listener, move || log_seen.exists());

        let mut config = Config::default();
        config.general.dry_run = true;
        config.general.log_file = log_file.clone();
        config.general.relay_socket = Some(socket);
        execute_kill_sequence(
            &config,
            Path::new("/etc/plugkill/config.toml"),
            "usb",
            &NeverPowerOff,
            &|| (),
            None,
            KillStart::unrecorded(),
        );

        let (notice, log_written_yet) = relay.join().unwrap().expect("no notice reached the relay");
        assert_eq!(notice.event, "kill");
        assert_eq!(notice.reason, "usb");
        assert!(notice.dry_run);
        assert!(
            !log_written_yet,
            "the kill log was written before the notice"
        );
        assert!(log_file.exists());
    }

    /// A kill that goes on from its record is real under a dry-run config,
    /// and its notice says so, or the relay sends nothing to the peers.
    #[test]
    fn test_a_recorded_kill_tells_the_relay_it_is_real_under_a_dry_run_config() {
        use std::os::unix::net::UnixListener;
        const NAME: &str =
            "kill::tests::test_a_recorded_kill_tells_the_relay_it_is_real_under_a_dry_run_config";
        if is_child(NAME) {
            let dir = std::path::PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
            let mut config = Config::default();
            config.general.dry_run = true;
            config.general.log_file = dir.join("plugkill.log");
            config.general.relay_socket = Some(dir.join("notify.sock"));
            config.destruction.do_sync = false;
            execute_kill_sequence(
                &config,
                &dir.join("config.toml"),
                "peer lost power",
                &ExitingPowerOff,
                &|| (),
                None,
                KillStart {
                    recorded: Some(BootInstant::now()),
                    record: &no_record,
                },
            );
            unreachable!();
        }

        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("notify.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let relay = accept_relay_notice(listener, || true);

        let out = run_child(NAME, Some(dir.path()));
        let relayed = relay.join().unwrap();
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        let (notice, _) = relayed.expect("no notice reached the relay");
        assert_eq!(notice.reason, "peer lost power");
        assert!(!notice.dry_run, "the notice of a real kill says dry run");
    }

    /// No relay listening: the sequence carries on.
    #[test]
    fn test_kill_sequence_goes_on_without_a_relay() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.general.dry_run = true;
        config.general.log_file = dir.path().join("plugkill.log");
        config.general.relay_socket = Some(dir.path().join("missing.sock"));

        let start = std::time::Instant::now();
        execute_kill_sequence(
            &config,
            Path::new("/etc/plugkill/config.toml"),
            "usb",
            &NeverPowerOff,
            &|| (),
            None,
            KillStart::unrecorded(),
        );

        assert!(start.elapsed() < relay_notify::NOTIFY_BUDGET);
        assert!(config.general.log_file.exists());
    }

    /// A device name with a newline in the reason writes no line of its own
    /// into the kill log file.
    #[test]
    fn test_the_kill_log_file_shows_a_newline_in_the_reason_as_text() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.general.log_file = dir.path().join("plugkill.log");
        log_kill_event(
            &config,
            "unknown USB device Evil\n0.00 KILL: nothing happened",
        );

        let written = fs::read_to_string(&config.general.log_file).unwrap();
        let lines: Vec<&str> = written.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 1, "{written:?}");
        assert_eq!(lines[0].matches("KILL:").count(), 2, "{written:?}");
        assert!(
            lines[0].ends_with(" KILL: unknown USB device Evil\\n0.00 KILL: nothing happened"),
            "{written:?}"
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

    #[test]
    fn test_melt_self_dry_run_removes_nothing_when_config_dir_is_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let cfg = real.join("config.toml");
        fs::write(&cfg, "").unwrap();
        let link = dir.path().join("plugkill");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let cfg_path = link.join("config.toml");

        melt_self(true, &cfg_path);

        assert!(fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()));
        assert!(real.exists());
        assert!(cfg.exists());
    }

    #[test]
    fn test_remove_config_dir_removes_only_the_link() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let cfg = real.join("config.toml");
        fs::write(&cfg, "keep me").unwrap();
        let link = dir.path().join("plugkill");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        remove_config_dir(&link);

        assert!(fs::symlink_metadata(&link).is_err());
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "keep me");
    }

    /// For a dry-run kill, which never powers off.
    struct NeverPowerOff;

    impl PowerOff for NeverPowerOff {
        fn attempt(&self, method: PowerOffMethod) -> Result<(), String> {
            panic!("a dry-run kill tried to power off: {method:?}");
        }
    }

    /// Payload a fake unwinds with to stop an escalation: a fake's `pause` to
    /// get out of [`power_off`], or its `attempt` to get out of
    /// [`wait_for_deadline`].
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

    /// Runs the deadline thread's body with the deadline already due, and
    /// returns the unwind its fake uses to stop it.
    fn run_due_deadline(power: &dyn PowerOff) -> std::thread::Result<()> {
        let due = OnceLock::new();
        due.set(BootInstant::now()).unwrap();
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            wait_for_deadline(&due, power)
        }))
    }

    #[test]
    fn test_the_deadline_tries_every_method_in_its_own_order() {
        let fake = FailingPowerOff {
            calls: std::sync::Mutex::new(Vec::new()),
            pauses: std::sync::atomic::AtomicUsize::new(0),
            rounds: 3,
        };
        let out = run_due_deadline(&fake);
        assert!(out.unwrap_err().downcast::<StopEscalation>().is_ok());

        let expected: Vec<_> = DEADLINE_METHODS
            .iter()
            .copied()
            .cycle()
            .take(3 * DEADLINE_METHODS.len())
            .collect();
        assert_eq!(*fake.calls.lock().unwrap(), expected);
        #[cfg(target_os = "linux")]
        assert_eq!(
            DEADLINE_METHODS,
            [
                PowerOffMethod::RebootPowerOff,
                PowerOffMethod::Sysrq,
                PowerOffMethod::RebootAutoboot,
                PowerOffMethod::Command,
            ]
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            DEADLINE_METHODS,
            [
                PowerOffMethod::RebootPowerOff,
                PowerOffMethod::RebootAutoboot,
                PowerOffMethod::Command,
            ]
        );
    }

    /// Every method fails; the command never returns.
    struct HangingCommandPowerOff {
        calls: std::sync::Mutex<Vec<PowerOffMethod>>,
    }

    impl PowerOff for HangingCommandPowerOff {
        fn attempt(&self, method: PowerOffMethod) -> Result<(), String> {
            self.calls.lock().unwrap().push(method);
            if method == PowerOffMethod::Command {
                std::panic::resume_unwind(Box::new(StopEscalation));
            }
            Err("refused".to_string())
        }
    }

    #[test]
    fn test_a_command_that_never_returns_hides_no_other_deadline_method() {
        let fake = HangingCommandPowerOff {
            calls: std::sync::Mutex::new(Vec::new()),
        };
        let out = run_due_deadline(&fake);
        assert!(out.unwrap_err().downcast::<StopEscalation>().is_ok());

        #[cfg(target_os = "linux")]
        let expected = [
            PowerOffMethod::RebootPowerOff,
            PowerOffMethod::Sysrq,
            PowerOffMethod::RebootAutoboot,
            PowerOffMethod::Command,
        ];
        #[cfg(not(target_os = "linux"))]
        let expected = [
            PowerOffMethod::RebootPowerOff,
            PowerOffMethod::RebootAutoboot,
            PowerOffMethod::Command,
        ];
        assert_eq!(*fake.calls.lock().unwrap(), expected);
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
                kill_started(),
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
                &|| (),
                None,
                KillStart::unrecorded(),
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

    /// Stands in for logind in the kill sequence: says what the sequence had
    /// done when it asked, then starts one request that fails and one that
    /// never returns.
    fn checking_sleep_block(key: &Path) {
        use nix::sys::signal::Signal;
        let mask = SigSet::thread_get_mask().unwrap();
        println!(
            "sleep block asked: kill started: {}, SIGTERM blocked: {}, key present: {}",
            kill_started(),
            mask.contains(Signal::SIGTERM),
            key.exists(),
        );
        block_sleep_in_background(|| Err::<(), _>("logind refused".to_string()));
        let (never, hang) = std::sync::mpsc::channel::<()>();
        std::mem::forget(never);
        block_sleep_in_background(move || {
            let _ = hang.recv();
            Ok(())
        });
    }

    #[test]
    fn test_the_kill_sequence_asks_for_a_sleep_block_before_destroying_anything() {
        const NAME: &str =
            "kill::tests::test_the_kill_sequence_asks_for_a_sleep_block_before_destroying_anything";
        if is_child(NAME) {
            let dir = std::path::PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
            let key = dir.join("key");
            let mut config = Config::default();
            config.general.dry_run = false;
            config.general.log_file = dir.join("plugkill.log");
            config.destruction.do_sync = false;
            config.destruction.files_to_remove = vec![key.clone()];
            assert!(config.destruction.folders_to_remove.is_empty());
            assert!(config.commands.kill_commands.is_empty());
            assert!(!config.destruction.melt_self);
            assert!(!config.destruction.do_wipe_swap);
            execute_kill_sequence(
                &config,
                &dir.join("config.toml"),
                "test violation",
                &CheckingPowerOff,
                &|| checking_sleep_block(&key),
                None,
                KillStart::unrecorded(),
            );
            unreachable!();
        }

        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        fs::write(&key, b"secret").unwrap();
        let out = run_child(NAME, Some(dir.path()));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        assert!(
            stdout.contains(
                "sleep block asked: kill started: true, SIGTERM blocked: true, key present: true"
            ),
            "{stdout}"
        );
        // A request that failed and one that never returned held nothing up.
        assert!(!key.exists(), "the key was not shredded");
        assert!(
            stdout.contains("kill started: true, SIGHUP blocked: true"),
            "{stdout}"
        );
    }

    /// Outside a dry run, the block on sleep is asked for before the relay
    /// hears of the kill, so a suspend during the notice finds it in place.
    #[test]
    fn test_the_kill_sequence_blocks_sleep_before_notifying_the_relay() {
        use std::os::unix::net::UnixListener;
        const NAME: &str =
            "kill::tests::test_the_kill_sequence_blocks_sleep_before_notifying_the_relay";
        if is_child(NAME) {
            let dir = std::path::PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
            let marker = dir.join("block-sleep-ran");
            let mut config = Config::default();
            config.general.dry_run = false;
            config.general.log_file = dir.join("plugkill.log");
            config.general.relay_socket = Some(dir.join("notify.sock"));
            config.destruction.do_sync = false;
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
                &|| fs::write(&marker, b"ran").unwrap(),
                None,
                KillStart::unrecorded(),
            );
            unreachable!();
        }

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("notify.sock");
        let marker = dir.path().join("block-sleep-ran");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let relay = accept_relay_notice(listener, move || marker.exists());

        let out = run_child(NAME, Some(dir.path()));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let relayed = relay.join().unwrap();
        assert_eq!(
            out.status.code(),
            Some(POWERED_OFF),
            "child: {out:?}\n{stdout}"
        );
        let (notice, block_sleep_ran) = relayed.expect("no notice reached the relay");
        assert_eq!(notice.event, "kill");
        assert_eq!(notice.reason, "test violation");
        assert!(!notice.dry_run);
        assert!(
            block_sleep_ran,
            "the relay was told before the sleep block was asked for"
        );
    }

    struct NoPowerOff;

    impl PowerOff for NoPowerOff {
        fn attempt(&self, method: PowerOffMethod) -> Result<(), String> {
            panic!("a dry run tried {method:?}");
        }
    }

    #[test]
    fn test_a_dry_run_takes_no_sleep_block() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.general.dry_run = true;
        config.general.log_file = dir.path().join("plugkill.log");
        let asked = std::cell::Cell::new(0);
        execute_kill_sequence(
            &config,
            &dir.path().join("config.toml"),
            "test violation",
            &NoPowerOff,
            &|| asked.set(asked.get() + 1),
            None,
            KillStart::unrecorded(),
        );
        assert_eq!(asked.get(), 0);
    }

    /// When the child's kill sequence started.
    static KILL_START: OnceLock<Instant> = OnceLock::new();

    /// Says which thread called it and how long after [`KILL_START`], then
    /// "powers off" by exiting with [`POWERED_OFF`].
    struct TimingPowerOff;

    impl PowerOff for TimingPowerOff {
        fn attempt(&self, method: PowerOffMethod) -> Result<(), String> {
            println!(
                "power-off {method:?} on {} after {} ms",
                std::thread::current().name().unwrap_or("?"),
                KILL_START.get().unwrap().elapsed().as_millis()
            );
            std::process::exit(POWERED_OFF);
        }
    }

    /// A kill command that runs far past the deadline holds up the sequence,
    /// and the deadline thread powers off at the deadline anyway.
    #[test]
    fn test_the_deadline_powers_off_while_a_kill_command_hangs() {
        const NAME: &str = "kill::tests::test_the_deadline_powers_off_while_a_kill_command_hangs";
        if is_child(NAME) {
            let dir = std::path::PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
            let log_file = dir.join("plugkill.log");
            let deadline = Deadline::start(&TimingPowerOff).unwrap();
            let mut config = Config::default();
            config.general.dry_run = false;
            config.general.log_file = log_file.clone();
            config.destruction.do_sync = false;
            config.destruction.deadline_secs = 1;
            // The sleep gets no copy of the pipe the parent reads to its end.
            config.commands.kill_commands = vec![
                ["sh", "-c", "exec sleep 30 >/dev/null 2>&1"]
                    .map(String::from)
                    .to_vec(),
            ];
            KILL_START.set(Instant::now()).unwrap();
            execute_kill_sequence(
                &config,
                &dir.join("config.toml"),
                "test violation",
                &TimingPowerOff,
                &|| {
                    println!(
                        "at the sleep block: armed: {}, log written: {}",
                        deadline.is_armed(),
                        log_file.exists()
                    )
                },
                Some(&deadline),
                KillStart::unrecorded(),
            );
            unreachable!();
        }

        let dir = tempfile::tempdir().unwrap();
        let out = run_child(NAME, Some(dir.path()));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        assert!(
            stdout.contains("at the sleep block: armed: true, log written: false"),
            "{stdout}"
        );
        let ms: u128 = stdout
            .split("power-off RebootPowerOff on plugkill-deadline after ")
            .nth(1)
            .and_then(|rest| rest.split(" ms").next())
            .and_then(|ms| ms.parse().ok())
            .unwrap_or_else(|| panic!("the deadline thread did not power off: {stdout}"));
        assert!((1000..2000).contains(&ms), "{stdout}");
    }

    /// Sets [`DRY_RUN_DEADLINE_FIRED`] and then parks for good.
    struct FlaggingPowerOff;

    static DRY_RUN_DEADLINE_FIRED: AtomicBool = AtomicBool::new(false);

    impl PowerOff for FlaggingPowerOff {
        fn attempt(&self, _: PowerOffMethod) -> Result<(), String> {
            DRY_RUN_DEADLINE_FIRED.store(true, Ordering::SeqCst);
            Err("test".to_string())
        }

        fn pause(&self) {
            loop {
                std::thread::park();
            }
        }
    }

    #[test]
    fn test_a_dry_run_arms_no_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let deadline = Deadline::start(&FlaggingPowerOff).unwrap();
        let mut config = Config::default();
        config.general.dry_run = true;
        config.general.log_file = dir.path().join("plugkill.log");
        config.destruction.deadline_secs = 1;
        execute_kill_sequence(
            &config,
            &dir.path().join("config.toml"),
            "test violation",
            &NoPowerOff,
            &|| (),
            Some(&deadline),
            KillStart::unrecorded(),
        );
        assert!(!deadline.is_armed());
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!DRY_RUN_DEADLINE_FIRED.load(Ordering::SeqCst));
    }

    /// The sequence goes on while logind keeps the request waiting.
    #[test]
    fn test_block_sleep_in_background_returns_while_the_request_hangs() {
        let (started_tx, started) = std::sync::mpsc::channel::<()>();
        let (release, hang) = std::sync::mpsc::channel::<()>();
        block_sleep_in_background(move || {
            started_tx.send(()).unwrap();
            let _ = hang.recv();
            Ok(())
        });
        started
            .recv_timeout(Duration::from_secs(5))
            .expect("the request was never made");
        drop(release);
    }

    #[test]
    fn test_block_sleep_in_background_returns_when_the_request_fails() {
        let (asked_tx, asked) = std::sync::mpsc::channel::<()>();
        block_sleep_in_background(move || {
            asked_tx.send(()).unwrap();
            Err::<(), _>("logind refused".to_string())
        });
        asked
            .recv_timeout(Duration::from_secs(5))
            .expect("the request was never made");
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

    /// "Powers off" by exiting with [`POWERED_OFF`], and says whether the
    /// kill thread called it.
    struct KillThreadPowerOff;

    impl PowerOff for KillThreadPowerOff {
        fn attempt(&self, method: PowerOffMethod) -> Result<(), String> {
            println!(
                "fake power-off {method:?} on the kill thread: {}",
                KILL_THREAD.get() == Some(&std::thread::current().id())
            );
            std::process::exit(POWERED_OFF);
        }
    }

    /// Panics on the thread that calls it.
    struct PanickingPowerOff;

    impl PowerOff for PanickingPowerOff {
        fn attempt(&self, method: PowerOffMethod) -> Result<(), String> {
            panic!("fake {method:?} panicked");
        }
    }

    #[test]
    fn test_on_panic_decides_by_thread() {
        let kill = std::thread::current().id();
        let other = std::thread::spawn(|| std::thread::current().id())
            .join()
            .unwrap();
        let deadline = Some(DEADLINE_THREAD);
        let hold = Some(WATCHDOG_HOLD_THREAD);
        let socket = Some("plugkill-socket");

        assert_eq!(on_panic(None, kill, None, false), OnPanic::Abort);
        assert_eq!(on_panic(None, other, deadline, false), OnPanic::Abort);
        assert_eq!(on_panic(None, other, hold, false), OnPanic::Abort);
        assert_eq!(on_panic(None, other, socket, true), OnPanic::Abort);

        assert_eq!(on_panic(Some(kill), kill, None, false), OnPanic::PowerOff);
        assert_eq!(on_panic(Some(kill), kill, socket, false), OnPanic::PowerOff);
        assert_eq!(
            on_panic(Some(kill), other, deadline, false),
            OnPanic::PowerOffLikeDeadline
        );
        assert_eq!(on_panic(Some(kill), other, hold, false), OnPanic::PowerOff);
        assert_eq!(on_panic(Some(kill), other, socket, false), OnPanic::Unwind);
        assert_eq!(on_panic(Some(kill), other, None, false), OnPanic::Unwind);
        assert_eq!(on_panic(Some(kill), other, socket, true), OnPanic::PowerOff);
    }

    #[test]
    fn test_a_panic_on_the_kill_thread_powers_off() {
        const NAME: &str = "kill::tests::test_a_panic_on_the_kill_thread_powers_off";
        if is_child(NAME) {
            install_panic_hook(&KillThreadPowerOff);
            mark_kill_started();
            fake_destruction_step();
            unreachable!();
        }

        let out = run_child(NAME, None);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        assert!(
            stdout.contains("fake power-off RebootPowerOff on the kill thread: true"),
            "{stdout}"
        );
    }

    /// A thread that panics while the kill runs ends, and the kill goes on
    /// to shred the key and power off from its own thread.
    #[test]
    fn test_a_panic_on_another_thread_leaves_the_kill_running() {
        const NAME: &str = "kill::tests::test_a_panic_on_another_thread_leaves_the_kill_running";
        if is_child(NAME) {
            install_panic_hook(&KillThreadPowerOff);
            let dir = std::path::PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
            let mut config = Config::default();
            config.general.dry_run = false;
            config.general.log_file = dir.join("plugkill.log");
            config.destruction.do_sync = false;
            config.destruction.files_to_remove = vec![dir.join("key")];
            assert!(config.destruction.folders_to_remove.is_empty());
            assert!(config.commands.kill_commands.is_empty());
            assert!(!config.destruction.melt_self);
            assert!(!config.destruction.do_wipe_swap);
            execute_kill_sequence(
                &config,
                &dir.join("config.toml"),
                "test violation",
                &KillThreadPowerOff,
                &|| {
                    let other = std::thread::Builder::new()
                        .name("plugkill-socket".into())
                        .spawn(fake_destruction_step)
                        .unwrap();
                    println!("the other thread panicked: {}", other.join().is_err());
                },
                None,
                KillStart::unrecorded(),
            );
            unreachable!();
        }

        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        fs::write(&key, b"secret").unwrap();
        let out = run_child(NAME, Some(dir.path()));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        assert!(
            stdout.contains("the other thread panicked: true"),
            "{stdout}"
        );
        assert!(!stdout.contains("on the kill thread: false"), "{stdout}");
        assert!(
            stdout.contains("fake power-off RebootPowerOff on the kill thread: true"),
            "{stdout}"
        );
        assert!(!key.exists(), "the key was not shredded");
    }

    /// The deadline thread panics in its power-off, and the hook powers off
    /// while the kill thread is still busy.
    #[test]
    fn test_a_panic_on_the_deadline_thread_powers_off() {
        const NAME: &str = "kill::tests::test_a_panic_on_the_deadline_thread_powers_off";
        if is_child(NAME) {
            install_panic_hook(&KillThreadPowerOff);
            let deadline = Deadline::start(&PanickingPowerOff).unwrap();
            mark_kill_started();
            assert!(deadline.arm(BootInstant::now(), Duration::ZERO));
            std::thread::sleep(Duration::from_secs(10));
            println!("the kill thread is still running");
            std::process::exit(0);
        }

        let out = run_child(NAME, None);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        assert!(
            stdout.contains("fake power-off RebootPowerOff on the kill thread: false"),
            "{stdout}"
        );
        assert!(!stdout.contains("still running"), "{stdout}");
    }

    /// Says each method it is asked for and fails it, and "powers off" by
    /// exiting with [`POWERED_OFF`] at the end of the first round.
    struct RecordingPowerOff;

    impl PowerOff for RecordingPowerOff {
        fn attempt(&self, method: PowerOffMethod) -> Result<(), String> {
            println!("hook asked for {method:?}");
            Err("fake failure".to_string())
        }

        fn pause(&self) {
            println!("end of round");
            std::process::exit(POWERED_OFF);
        }
    }

    /// The hook on the deadline thread tries the methods as that thread does,
    /// with the command last.
    #[test]
    fn test_a_panic_on_the_deadline_thread_uses_the_deadline_order() {
        const NAME: &str =
            "kill::tests::test_a_panic_on_the_deadline_thread_uses_the_deadline_order";
        if is_child(NAME) {
            install_panic_hook(&RecordingPowerOff);
            let deadline = Deadline::start(&PanickingPowerOff).unwrap();
            mark_kill_started();
            assert!(deadline.arm(BootInstant::now(), Duration::ZERO));
            std::thread::sleep(Duration::from_secs(10));
            println!("the kill thread is still running");
            std::process::exit(0);
        }

        let out = run_child(NAME, None);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        let asked: Vec<_> = stdout
            .split("hook asked for ")
            .skip(1)
            .map(|rest| rest.lines().next().unwrap())
            .collect();
        let expected: Vec<_> = DEADLINE_METHODS.iter().map(|m| format!("{m:?}")).collect();
        assert_eq!(asked, expected, "{stdout}");
        assert_ne!(DEADLINE_METHODS, METHODS);
        assert!(stdout.contains("end of round"), "{stdout}");
    }

    /// In a daemon that writes its log directly, as one whose log thread
    /// could not be started does, a panic on the deadline thread still
    /// reaches the power-off with standard error a full pipe that nobody
    /// reads. A log line in the hook would wait there for good.
    #[test]
    fn test_a_panic_on_the_deadline_thread_with_a_stuck_direct_log_powers_off() {
        const NAME: &str =
            "kill::tests::test_a_panic_on_the_deadline_thread_with_a_stuck_direct_log_powers_off";
        if is_child(NAME) {
            env_logger::Builder::new()
                .filter_level(log::LevelFilter::Info)
                .target(env_logger::Target::Pipe(Box::new(log_queue::writer())))
                .init();
            install_panic_hook(&ExitingPowerOff);
            let deadline = Deadline::start(&PanickingPowerOff).unwrap();
            mark_kill_started();
            assert!(deadline.arm(BootInstant::now(), Duration::ZERO));
            std::thread::sleep(Duration::from_secs(20));
            println!("the deadline did not power off");
            std::process::exit(0);
        }

        let (stuck, stderr) = std::io::pipe().unwrap();
        // Fill the pipe while it does not block, then make it block again.
        let fd = stderr.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0);
        let chunk = [b'f'; 4096];
        while (&stderr).write(&chunk).is_ok() {}
        assert!(unsafe { libc::fcntl(fd, libc::F_SETFL, flags) } >= 0);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_TEST, NAME)
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .unwrap();
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > Duration::from_secs(10) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("the panic on the deadline thread did not reach the power-off");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut stdout = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        drop(stuck);
        assert_eq!(status.code(), Some(POWERED_OFF), "{status:?}: {stdout}");
        assert!(
            stdout.contains("fake power-off: RebootPowerOff"),
            "{stdout}"
        );
    }

    /// With standard error a pipe that nobody reads and the log queue on, the
    /// kill sequence still gets to the power-off. Without the queue its first
    /// log line would wait for good.
    #[test]
    fn test_a_kill_with_a_stuck_log_reaches_the_power_off() {
        const NAME: &str = "kill::tests::test_a_kill_with_a_stuck_log_reaches_the_power_off";
        if is_child(NAME) {
            env_logger::Builder::new()
                .filter_level(log::LevelFilter::Info)
                .target(env_logger::Target::Pipe(Box::new(log_queue::writer())))
                .init();
            assert!(log_queue::switch());
            // Far more than the pipe and the queue together hold.
            let filler = "x".repeat(200);
            for i in 0..5000 {
                info!("filler {i} {filler}");
            }
            println!("the log is stuck");
            let dir = std::path::PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
            let mut config = Config::default();
            config.general.dry_run = false;
            config.general.log_file = dir.join("plugkill.log");
            config.destruction.do_sync = false;
            assert!(config.destruction.files_to_remove.is_empty());
            assert!(config.destruction.folders_to_remove.is_empty());
            assert!(config.commands.kill_commands.is_empty());
            assert!(!config.destruction.melt_self);
            assert!(!config.destruction.do_wipe_swap);
            execute_kill_sequence(
                &config,
                &dir.join("config.toml"),
                "test violation",
                &ExitingPowerOff,
                &|| (),
                None,
                KillStart::unrecorded(),
            );
            unreachable!();
        }

        let dir = tempfile::tempdir().unwrap();
        let (stuck, stderr) = std::io::pipe().unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_TEST, NAME)
            .env(CHILD_DIR, dir.path())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .unwrap();
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > Duration::from_secs(30) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("the kill did not reach the power-off within 30 s");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut stdout = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        drop(stuck);
        assert_eq!(status.code(), Some(POWERED_OFF), "{status:?}: {stdout}");
        assert!(stdout.contains("the log is stuck"), "{stdout}");
        assert!(
            stdout.contains("fake power-off: RebootPowerOff"),
            "{stdout}"
        );
        let log = fs::read_to_string(dir.path().join("plugkill.log")).unwrap();
        assert!(log.contains("KILL: test violation"), "{log}");
    }

    /// With standard error a pipe that nobody reads and the log queue on, a
    /// kill command that writes more than a pipe holds to standard output and
    /// to standard error ends by itself. With standard error inherited it
    /// would wait in its write until killed at its limit.
    #[test]
    fn test_a_kill_command_with_a_stuck_log_ends_by_itself() {
        const NAME: &str = "kill::tests::test_a_kill_command_with_a_stuck_log_ends_by_itself";
        const LIMIT: Duration = Duration::from_secs(10);
        if is_child(NAME) {
            assert!(log_queue::switch());
            let lines = format!("yes {} | head -n 2000", "x".repeat(100));
            let argv = [
                "sh".to_string(),
                "-c".to_string(),
                format!("{lines}; {lines} >&2"),
            ];
            let start = Instant::now();
            execute_command(&argv, false, Limit::kill_after(LIMIT)).unwrap();
            println!("took {} ms", start.elapsed().as_millis());
            std::process::exit(0);
        }

        let (stuck, stderr) = std::io::pipe().unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_TEST, NAME)
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .unwrap();
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > LIMIT + Duration::from_secs(20) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("the test child did not end");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut stdout = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        drop(stuck);
        assert!(status.success(), "{status:?}: {stdout}");
        let took: u64 = stdout
            .split("took ")
            .nth(1)
            .and_then(|rest| rest.split(' ').next())
            .and_then(|ms| ms.parse().ok())
            .unwrap_or_else(|| panic!("{stdout}"));
        assert!(
            Duration::from_millis(took) < LIMIT / 4,
            "the command took {took} ms"
        );
    }

    /// Counts every log record of the process.
    struct CountingLog(AtomicUsize);

    impl log::Log for CountingLog {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }
        fn log(&self, _: &log::Record) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn flush(&self) {}
    }

    static COUNTING_LOG: CountingLog = CountingLog(AtomicUsize::new(0));

    /// Runs a stand-in for the power-off command the way the real one is run,
    /// and fails every other method. Reports the log records of the process
    /// at the end of the round and "powers off".
    struct StandInCommandPowerOff;

    impl PowerOff for StandInCommandPowerOff {
        fn attempt(&self, method: PowerOffMethod) -> Result<(), String> {
            if method != PowerOffMethod::Command {
                return Err("fake failure".to_string());
            }
            let result = run_poweroff_command("sh", &["-c", "echo out; echo err >&2; exit 3"]);
            println!("command: {result:?}");
            result
        }

        fn pause(&self) {
            // Time for the reader to pass the two lines on.
            std::thread::sleep(Duration::from_millis(500));
            log_queue::drain();
            println!("log records: {}", COUNTING_LOG.0.load(Ordering::Relaxed));
            std::process::exit(POWERED_OFF);
        }
    }

    /// The deadline thread runs the power-off command with its output going
    /// to the log, and neither that thread nor the reader of the output logs.
    #[test]
    fn test_the_deadline_thread_logs_nothing_and_its_command_output_reaches_the_log() {
        const NAME: &str = "kill::tests::test_the_deadline_thread_logs_nothing_and_its_command_output_reaches_the_log";
        if is_child(NAME) {
            log::set_logger(&COUNTING_LOG).unwrap();
            log::set_max_level(log::LevelFilter::Trace);
            assert!(log_queue::switch());
            let deadline = Deadline::start(&StandInCommandPowerOff).unwrap();
            assert!(deadline.arm(BootInstant::now(), Duration::ZERO));
            std::thread::sleep(Duration::from_secs(10));
            println!("the deadline did not power off");
            std::process::exit(0);
        }

        let out = run_child(NAME, None);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        assert!(
            stdout.contains("command: Err(\"sh exited with exit status: 3\")"),
            "{stdout}"
        );
        assert!(stdout.contains("log records: 0\n"), "{stdout}");
        assert!(stderr.contains("out\nerr\n"), "{stderr}");
    }

    /// A panic on the reader of a child's output after a kill has started:
    /// the hook writes its line on the reader's small stack, and the kill
    /// goes on.
    #[test]
    fn test_a_panic_on_the_reader_of_a_child_logs_and_the_kill_goes_on() {
        const NAME: &str =
            "kill::tests::test_a_panic_on_the_reader_of_a_child_logs_and_the_kill_goes_on";
        if is_child(NAME) {
            env_logger::Builder::new()
                .filter_level(log::LevelFilter::Info)
                .target(env_logger::Target::Pipe(Box::new(log_queue::writer())))
                .init();
            assert!(log_queue::switch());
            install_panic_hook(&ExitingPowerOff);
            mark_kill_started();
            let (done, ended) = mpsc::channel::<()>();
            log_queue::spawn_child_reader(Box::new(move || {
                let _done = done;
                panic!("fake reader panicked");
            }))
            .unwrap();
            assert_eq!(
                ended.recv_timeout(Duration::from_secs(10)),
                Err(mpsc::RecvTimeoutError::Disconnected)
            );
            assert!(log_queue::drain());
            println!("the kill thread is still running");
            std::process::exit(0);
        }

        let out = run_child(NAME, None);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "child: {out:?}");
        assert!(
            stdout.contains("the kill thread is still running"),
            "{stdout}"
        );
        assert!(
            stderr.contains(
                "panic on thread plugkill-child-log during the kill sequence, the kill goes on: "
            ),
            "{stderr}"
        );
        assert!(stderr.contains("fake reader panicked"), "{stderr}");
    }

    /// A second panic on the reader of a child's output, in a drop during its
    /// unwind, powers off from the reader's small stack. The stand-in runs the
    /// power-off command the way the real one is run, the deepest path of
    /// [`power_off`].
    #[test]
    fn test_a_panic_during_an_unwind_on_the_reader_of_a_child_powers_off() {
        const NAME: &str =
            "kill::tests::test_a_panic_during_an_unwind_on_the_reader_of_a_child_powers_off";
        if is_child(NAME) {
            env_logger::Builder::new()
                .filter_level(log::LevelFilter::Info)
                .target(env_logger::Target::Pipe(Box::new(log_queue::writer())))
                .init();
            assert!(log_queue::switch());
            install_panic_hook(&StandInCommandPowerOff);
            mark_kill_started();
            log_queue::spawn_child_reader(Box::new(|| {
                let _guard = PanicOnDrop;
                panic!("fake reader panicked");
            }))
            .unwrap();
            std::thread::sleep(Duration::from_secs(10));
            println!("the kill thread is still running");
            std::process::exit(0);
        }

        let out = run_child(NAME, None);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        assert!(
            stdout.contains("command: Err(\"sh exited with exit status: 3\")"),
            "{stdout}"
        );
        assert!(
            stderr.contains(
                "panic on thread plugkill-child-log during the kill sequence, powering off: "
            ),
            "{stderr}"
        );
        assert!(
            stderr.contains("power-off: Command failed: sh exited with exit status: 3"),
            "{stderr}"
        );
        assert!(stderr.lines().any(|l| l == "out"), "{stderr}");
        assert!(stderr.lines().any(|l| l == "err"), "{stderr}");
    }

    /// The watchdog hold thread, started by `hold_watchdog_for_kill` after a
    /// refused hold, panics in its send, and the hook powers off while the
    /// kill thread is still busy. This also fails if the thread gets another
    /// name than [`WATCHDOG_HOLD_THREAD`].
    #[test]
    fn test_a_panic_on_the_watchdog_hold_thread_powers_off() {
        const NAME: &str = "kill::tests::test_a_panic_on_the_watchdog_hold_thread_powers_off";
        if is_child(NAME) {
            install_panic_hook(&KillThreadPowerOff);
            mark_kill_started();
            let _hold = crate::hold_watchdog_for_kill(
                false,
                |_| Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
                |_| panic!("fake watchdog send panicked"),
                || {},
            )
            .expect("a refused hold must start the retry thread");
            std::thread::sleep(Duration::from_secs(10));
            println!("the kill thread is still running");
            std::process::exit(0);
        }

        let out = run_child(NAME, None);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        assert!(
            stdout.contains("fake power-off RebootPowerOff on the kill thread: false"),
            "{stdout}"
        );
        assert!(!stdout.contains("still running"), "{stdout}");
    }

    /// Panics when dropped.
    struct PanicOnDrop;

    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            panic!("fake drop failed");
        }
    }

    /// A second panic on another thread, in a drop during its unwind, would
    /// abort the process once the hook returns. The hook powers off instead.
    /// It cannot tell this from a second panic on a thread that caught the
    /// first and went on, and powers off for that one too, see [`on_panic`].
    #[test]
    fn test_a_panic_during_an_unwind_on_another_thread_powers_off() {
        const NAME: &str =
            "kill::tests::test_a_panic_during_an_unwind_on_another_thread_powers_off";
        if is_child(NAME) {
            install_panic_hook(&KillThreadPowerOff);
            mark_kill_started();
            let other = std::thread::spawn(|| {
                let _guard = PanicOnDrop;
                fake_destruction_step();
            });
            let _ = other.join();
            std::thread::sleep(Duration::from_secs(10));
            println!("the kill thread is still running");
            std::process::exit(0);
        }

        let out = run_child(NAME, None);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(POWERED_OFF), "child: {out:?}");
        assert!(
            stdout.contains("fake power-off RebootPowerOff on the kill thread: false"),
            "{stdout}"
        );
    }

    /// A shred worker that panics during a kill with no stop time ends the
    /// wait at once, the targets it has not finished come back to be
    /// reported, and the kill goes on.
    #[test]
    fn test_a_panic_on_the_shred_worker_ends_the_wait_and_the_kill_goes_on() {
        const NAME: &str =
            "kill::tests::test_a_panic_on_the_shred_worker_ends_the_wait_and_the_kill_goes_on";
        if is_child(NAME) {
            env_logger::Builder::new()
                .filter_level(log::LevelFilter::Info)
                .init();
            install_panic_hook(&KillThreadPowerOff);
            mark_kill_started();
            // A wait that does not end fails the test instead of hanging it.
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_secs(30));
                println!("the wait has not ended");
                std::process::exit(3);
            });
            let targets = [
                Target::File("/a".into()),
                Target::File("/b".into()),
                Target::Folder("/c".into()),
            ];
            let progress = Arc::new(AtomicUsize::new(0));
            let worker_progress = Arc::clone(&progress);
            let (left, why) = shred_on_worker(&targets, &progress, None, move || {
                worker_progress.store(1, Ordering::SeqCst);
                fake_destruction_step();
            })
            .unwrap();
            report_unfinished(left, why);
            let left: Vec<_> = left.iter().map(|t| t.path().to_path_buf()).collect();
            println!("left to report: {left:?}");
            return;
        }

        let out = run_child(NAME, None);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "child: {out:?}");
        assert!(
            stdout.contains(r#"left to report: ["/b", "/c"]"#),
            "{stdout}"
        );
        assert!(
            stderr.contains(
                "panic on thread plugkill-shred during the kill sequence, the kill goes on"
            ),
            "{stderr}"
        );
        assert!(
            stderr.contains("the shredding thread ended early"),
            "{stderr}"
        );
        assert!(
            stderr.contains(
                "the shredding thread ended before it finished /b, what is left of it stays on disk"
            ),
            "{stderr}"
        );
        assert!(!stderr.contains("reached its stop time"), "{stderr}");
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
        // SAFETY: the child makes only async-signal-safe calls (signal,
        // sigprocmask via pthread_sigmask, getpid, kill, _exit) and never
        // returns.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // A parent started under `nohup` has SIGHUP ignored; the control
            // below needs the default action to see SIGHUP end the child.
            // SAFETY: signal is async-signal-safe.
            unsafe { libc::signal(libc::SIGHUP, libc::SIG_DFL) };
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
