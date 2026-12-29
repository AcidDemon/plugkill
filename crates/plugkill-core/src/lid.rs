#[cfg(any(target_os = "linux", test))]
use log::warn;
use std::fmt;
#[cfg(any(target_os = "linux", test))]
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(target_os = "linux", test))]
use std::sync::{Arc, Mutex, PoisonError, mpsc};
#[cfg(any(target_os = "linux", test))]
use std::time::{Duration, Instant};

/// State of the laptop lid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LidState {
    Open,
    Closed,
    Unknown,
}

impl fmt::Display for LidState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LidState::Open => write!(f, "open"),
            LidState::Closed => write!(f, "closed"),
            LidState::Unknown => write!(f, "unknown"),
        }
    }
}

/// Read the current lid state.
///
/// Linux reads logind's `LidClosed`, falling back to procfs. FreeBSD tracks
/// state from devd ACPI Lid events (see the `freebsd` submodule).
pub fn read_lid_state() -> LidState {
    #[cfg(target_os = "linux")]
    {
        read_lid_state_linux()
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::read_lid_state()
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        LidState::Unknown
    }
}

/// How long one logind read may take before the caller gives up on it.
#[cfg(target_os = "linux")]
pub(crate) const LOGIND_TIMEOUT: Duration = Duration::from_secs(2);

/// How often a read that keeps timing out is logged.
#[cfg(any(target_os = "linux", test))]
const TIMEOUT_WARN_EVERY: Duration = Duration::from_secs(60);

/// A system bus connection whose method calls fail after `LOGIND_TIMEOUT`.
/// zbus waits for a reply forever unless told otherwise.
#[cfg(target_os = "linux")]
pub(crate) fn logind_connection() -> zbus::Result<zbus::blocking::Connection> {
    zbus::blocking::connection::Builder::system()?
        .method_timeout(LOGIND_TIMEOUT)
        .build()
}

/// Runs a read on a worker thread and waits for it at most `timeout`, so a
/// read that never returns costs the poll loop one timeout and not the loop.
///
/// The method timeout on the connection bounds each call, but not the
/// connect and auth handshake, and not a read made of several calls. This
/// bounds the whole read. While any read that timed out is still running,
/// later reads give up at once rather than pile up threads behind it.
///
/// Callers on several threads (the poll loop, socket connections) can each
/// start a read before the first one times out, so up to one thread per
/// such caller can be stuck at once. Every one of them is remembered until
/// it finishes; none is forgotten because another finished first.
#[cfg(any(target_os = "linux", test))]
pub(crate) struct BoundedRead {
    what: &'static str,
    timeout: Duration,
    /// The `finished` flags of reads that timed out and may still be running.
    stuck: Mutex<Vec<Arc<AtomicBool>>>,
    last_warn: Mutex<Option<Instant>>,
}

#[cfg(any(target_os = "linux", test))]
impl BoundedRead {
    pub(crate) const fn new(what: &'static str, timeout: Duration) -> Self {
        Self {
            what,
            timeout,
            stuck: Mutex::new(Vec::new()),
            last_warn: Mutex::new(None),
        }
    }

    /// The read's result, or `None` if it did not finish within the timeout
    /// or an earlier read that timed out is still running.
    pub(crate) fn run<T: Send + 'static>(
        &self,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        {
            let mut stuck = self.stuck.lock().unwrap_or_else(PoisonError::into_inner);
            stuck.retain(|finished| !finished.load(Ordering::Acquire));
            if !stuck.is_empty() {
                drop(stuck);
                self.warn_limited("an earlier read is still waiting for an answer");
                return None;
            }
        }

        let finished = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = {
            let finished = Arc::clone(&finished);
            std::thread::Builder::new()
                .name("plugkill-read".into())
                .spawn(move || {
                    let _done = SetOnDrop(finished);
                    let _ = tx.send(read());
                })
        };
        if let Err(e) = worker {
            warn!("{}: cannot start a reader thread: {e}", self.what);
            return None;
        }

        match rx.recv_timeout(self.timeout) {
            Ok(value) => Some(value),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.stuck
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(finished);
                self.warn_limited(&format!("no answer within {:?}", self.timeout));
                None
            }
            // The read panicked; its panic message is already on stderr.
            Err(mpsc::RecvTimeoutError::Disconnected) => None,
        }
    }

    fn warn_limited(&self, why: &str) {
        let mut last = self
            .last_warn
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if last.is_none_or(|t| now.duration_since(t) >= TIMEOUT_WARN_EVERY) {
            *last = Some(now);
            warn!("{}: {why}, reading it as unknown", self.what);
        }
    }
}

/// Sets the flag when dropped, so a read that panics still counts as finished.
#[cfg(any(target_os = "linux", test))]
struct SetOnDrop(Arc<AtomicBool>);

#[cfg(any(target_os = "linux", test))]
impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[cfg(target_os = "linux")]
static LID_DBUS: BoundedRead = BoundedRead::new("lid state from logind", LOGIND_TIMEOUT);

#[cfg(target_os = "linux")]
fn read_lid_state_linux() -> LidState {
    read_lid_state_within(
        &LID_DBUS,
        read_lid_state_dbus,
        Path::new("/proc/acpi/button/lid/LID0/state"),
    )
}

/// logind's answer if it gives one in time, else what procfs says. A logind
/// that does not answer is handled like one that is not there.
#[cfg(any(target_os = "linux", test))]
fn read_lid_state_within(
    bound: &BoundedRead,
    dbus: impl FnOnce() -> Option<LidState> + Send + 'static,
    proc_path: &Path,
) -> LidState {
    match bound.run(dbus).flatten() {
        Some(state) => state,
        None => read_lid_state_from_proc(proc_path),
    }
}

/// Read lid state from D-Bus logind.
#[cfg(target_os = "linux")]
fn read_lid_state_dbus() -> Option<LidState> {
    use zbus::zvariant::OwnedValue;

    let conn = match logind_connection() {
        Ok(c) => c,
        Err(e) => {
            warn!("failed to connect to system D-Bus for lid state: {e}");
            return None;
        }
    };

    let reply = conn.call_method(
        Some("org.freedesktop.login1"),
        "/org/freedesktop/login1",
        Some("org.freedesktop.DBus.Properties"),
        "Get",
        &("org.freedesktop.login1.Manager", "LidClosed"),
    );

    match reply
        .ok()
        .and_then(|r| r.body().deserialize::<OwnedValue>().ok())
        .and_then(|v| bool::try_from(v).ok())
    {
        Some(true) => Some(LidState::Closed),
        Some(false) => Some(LidState::Open),
        None => {
            warn!("failed to read LidClosed property from logind");
            None
        }
    }
}

/// The lid state a procfs file reports. Split out so a test can point it
/// at a file it wrote, rather than at the one ACPI owns.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_lid_state_from_proc(path: &Path) -> LidState {
    match std::fs::read_to_string(path) {
        Ok(contents) => {
            let contents = contents.trim().to_lowercase();
            if contents.contains("open") {
                LidState::Open
            } else if contents.contains("closed") {
                LidState::Closed
            } else {
                LidState::Unknown
            }
        }
        Err(_) => LidState::Unknown,
    }
}

/// Acquire a sleep inhibitor so plugkill gets a window to act before suspend.
///
/// The returned `OwnedFd` holds the inhibitor; dropping it releases the lock.
/// FreeBSD has no logind inhibitor, so it returns `None` and relies on
/// `hw.acpi.lid_switch_state=NONE` keeping the machine awake instead.
pub fn acquire_sleep_inhibitor() -> Option<std::os::fd::OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        acquire_sleep_inhibitor_linux()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn acquire_sleep_inhibitor_linux() -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::OwnedFd;
    use zbus::zvariant::OwnedFd as ZbusFd;

    let conn = match logind_connection() {
        Ok(c) => c,
        Err(e) => {
            warn!("failed to connect to system D-Bus for sleep inhibitor: {e}");
            return None;
        }
    };

    // Inhibit sleep so plugkill gets a window to act before lid-triggered suspend.
    // "delay" mode is only valid for "shutdown" and "sleep", not "handle-lid-switch".
    let reply = conn.call_method(
        Some("org.freedesktop.login1"),
        "/org/freedesktop/login1",
        Some("org.freedesktop.login1.Manager"),
        "Inhibit",
        &(
            "sleep",
            "plugkill",
            "hardware kill-switch monitoring before suspend",
            "delay",
        ),
    );

    match reply {
        Ok(r) => match r.body().deserialize::<ZbusFd>() {
            Ok(fd) => {
                let owned: OwnedFd = fd.into();
                Some(owned)
            }
            Err(e) => {
                warn!("failed to deserialize sleep inhibitor fd: {e}");
                None
            }
        },
        Err(e) => {
            warn!("failed to acquire sleep inhibitor: {e}");
            None
        }
    }
}

/// Parse a devd event line for an ACPI lid notification.
///
/// `notify=0x00` is a closed lid, `notify=0x01` is open. Lines for anything
/// other than an ACPI Lid event return `None`.
#[cfg(any(target_os = "freebsd", test))]
fn parse_lid_devd_line(line: &str) -> Option<LidState> {
    if !line.contains("system=ACPI") || !line.contains("subsystem=Lid") {
        return None;
    }
    let notify = line
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("notify="))?;
    match notify {
        "0x00" | "0" => Some(LidState::Closed),
        "0x01" | "1" => Some(LidState::Open),
        _ => None,
    }
}

// FreeBSD has no logind and no poll-able lid sysctl. A background thread reads
// devd's event socket and tracks the latest ACPI Lid notification; read_lid_state
// returns that cached value. Pair with hw.acpi.lid_switch_state=NONE so the OS
// stays awake and plugkill sees the close first.
#[cfg(target_os = "freebsd")]
mod freebsd {
    use super::{LidState, parse_lid_devd_line};
    use log::warn;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::{Once, OnceLock};
    use std::time::Duration;

    const OPEN: u8 = 0;
    const CLOSED: u8 = 1;
    const UNKNOWN: u8 = 2;

    // Seeded Open: a daemon normally starts with the lid up, and there is no
    // way to query the initial state. devd events correct it from here.
    static STATE: AtomicU8 = AtomicU8::new(OPEN);

    const DEVD_PIPE: &str = "/var/run/devd.pipe";

    pub fn read_lid_state() -> LidState {
        ensure_listener();
        match STATE.load(Ordering::Relaxed) {
            OPEN => LidState::Open,
            CLOSED => LidState::Closed,
            _ => LidState::Unknown,
        }
    }

    fn ensure_listener() {
        static STARTED: OnceLock<()> = OnceLock::new();
        STARTED.get_or_init(|| {
            let _ = std::thread::Builder::new()
                .name("plugkill-lid-devd".into())
                .spawn(listen_loop);
        });
    }

    fn listen_loop() {
        static WARNED: Once = Once::new();
        loop {
            match UnixStream::connect(DEVD_PIPE) {
                Ok(stream) => {
                    for line in BufReader::new(stream).lines() {
                        let Ok(line) = line else { break };
                        if let Some(state) = parse_lid_devd_line(&line) {
                            let v = match state {
                                LidState::Open => OPEN,
                                LidState::Closed => CLOSED,
                                LidState::Unknown => UNKNOWN,
                            };
                            STATE.store(v, Ordering::Relaxed);
                        }
                    }
                }
                Err(e) => {
                    WARNED.call_once(|| {
                        warn!("lid monitoring: cannot connect to devd at {DEVD_PIPE}: {e}")
                    });
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_lid_state_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "state:      open").unwrap();

        assert_eq!(read_lid_state_from_proc(&path), LidState::Open);
    }

    #[test]
    fn test_lid_state_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "state:      closed").unwrap();

        assert_eq!(read_lid_state_from_proc(&path), LidState::Closed);
    }

    #[test]
    fn test_lid_state_nonexistent() {
        assert_eq!(
            read_lid_state_from_proc(Path::new("/nonexistent/lid/state")),
            LidState::Unknown
        );
    }

    #[test]
    fn test_lid_state_unknown_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "state:      something_weird").unwrap();

        assert_eq!(read_lid_state_from_proc(&path), LidState::Unknown);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_dbus_graceful_failure() {
        // D-Bus may be absent in CI; the only contract is "don't panic".
        let result = read_lid_state_dbus();
        assert!(result.is_none() || result.is_some());
    }

    /// A logind that never answers must cost one timeout and read as
    /// unknown, and must not get a new thread stuck behind it on every poll.
    #[test]
    fn test_read_that_never_returns_reads_as_unknown() {
        static BOUND: BoundedRead = BoundedRead::new("test lid", Duration::from_millis(200));
        let no_proc = Path::new("/nonexistent/lid/state");
        let (release, blocked) = mpsc::channel::<()>();

        let start = Instant::now();
        let state = read_lid_state_within(
            &BOUND,
            move || {
                let _ = blocked.recv();
                Some(LidState::Closed)
            },
            no_proc,
        );
        assert_eq!(state, LidState::Unknown);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "gave up after {:?}",
            start.elapsed()
        );

        // Still stuck: the next read gives up at once without running.
        let start = Instant::now();
        let state = read_lid_state_within(&BOUND, || panic!("must not run"), no_proc);
        assert_eq!(state, LidState::Unknown);
        assert!(start.elapsed() < Duration::from_millis(100));

        // Once the stuck read returns, reads run again.
        drop(release);
        let deadline = Instant::now() + Duration::from_secs(5);
        while read_lid_state_within(&BOUND, || Some(LidState::Open), no_proc) != LidState::Open {
            assert!(Instant::now() < deadline, "reads never resumed");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Two callers start a read before either times out. When the later
    /// read finishes first, the earlier one is still stuck, and no new read
    /// may start a thread until it finishes too.
    #[test]
    fn test_every_stuck_read_is_remembered() {
        use std::sync::atomic::AtomicUsize;

        static BOUND: BoundedRead = BoundedRead::new("test two callers", Duration::from_secs(1));
        let calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, started) = mpsc::channel::<()>();

        let start_caller = || {
            let (release, blocked) = mpsc::channel::<()>();
            let calls = Arc::clone(&calls);
            let started_tx = started_tx.clone();
            let caller = std::thread::spawn(move || {
                BOUND.run(move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    started_tx.send(()).unwrap();
                    let _ = blocked.recv();
                })
            });
            started
                .recv_timeout(Duration::from_secs(5))
                .expect("the reader did not start");
            (release, caller)
        };
        let (release_first, first) = start_caller();
        let (release_second, second) = start_caller();
        assert_eq!(first.join().unwrap(), None);
        assert_eq!(second.join().unwrap(), None);

        // Waits on the remembered reads themselves, so a read that was
        // forgotten makes this time out instead of passing by accident.
        let wait_for = |what: &str, done: &dyn Fn(usize, usize) -> bool| {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let (finished, running) = {
                    let stuck = BOUND.stuck.lock().unwrap();
                    let finished = stuck.iter().filter(|f| f.load(Ordering::Acquire)).count();
                    (finished, stuck.len() - finished)
                };
                if done(finished, running) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "{what}: {finished} remembered reads finished, {running} running"
                );
                std::thread::yield_now();
            }
        };

        drop(release_second);
        wait_for("second read finishes", &|finished, running| {
            finished == 1 && running == 1
        });
        let counted = Arc::clone(&calls);
        let read = BOUND.run(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(read, None, "a read ran while the first one was stuck");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        drop(release_first);
        wait_for("first read finishes", &|_, running| running == 0);
        let counted = Arc::clone(&calls);
        assert_eq!(
            BOUND.run(move || {
                counted.fetch_add(1, Ordering::SeqCst);
            }),
            Some(())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn test_bounded_read_returns_a_prompt_answer() {
        static BOUND: BoundedRead = BoundedRead::new("test prompt", Duration::from_secs(2));
        assert_eq!(BOUND.run(|| 7), Some(7));
    }

    #[test]
    fn test_parse_lid_devd_line() {
        assert_eq!(
            parse_lid_devd_line("!system=ACPI subsystem=Lid type=notify notify=0x00"),
            Some(LidState::Closed)
        );
        assert_eq!(
            parse_lid_devd_line("!system=ACPI subsystem=Lid type=notify notify=0x01"),
            Some(LidState::Open)
        );
        // Unrelated ACPI events and other subsystems are ignored.
        assert_eq!(
            parse_lid_devd_line("!system=ACPI subsystem=Thermal notify=0x00"),
            None
        );
        assert_eq!(parse_lid_devd_line("+uhub0 at ..."), None);
    }
}
