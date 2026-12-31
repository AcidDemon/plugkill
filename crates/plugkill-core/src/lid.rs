#[cfg(target_os = "linux")]
use log::info;
#[cfg(any(target_os = "linux", test))]
use log::{debug, warn};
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

/// How often a read that keeps timing out, or another warning that keeps
/// coming, is logged.
#[cfg(any(target_os = "linux", test))]
const TIMEOUT_WARN_EVERY: Duration = Duration::from_secs(60);

/// Whether a warning limited to one per `TIMEOUT_WARN_EVERY` may be logged
/// at `now`. If so, `last` is set to `now`.
#[cfg(any(target_os = "linux", test))]
fn warn_due(last: &mut Option<Instant>, now: Instant) -> bool {
    let due = last.is_none_or(|t| now.duration_since(t) >= TIMEOUT_WARN_EVERY);
    if due {
        *last = Some(now);
    }
    due
}

/// The level for a failed sleep-inhibitor try: warning the first time, and
/// debug while the outage goes on.
#[cfg(any(target_os = "linux", test))]
fn failure_level(quiet: bool) -> log::Level {
    if quiet {
        log::Level::Debug
    } else {
        log::Level::Warn
    }
}

/// Log a failed try at `failure_level(quiet)`.
#[cfg(any(target_os = "linux", test))]
fn log_failure(quiet: bool, message: std::fmt::Arguments<'_>) {
    if failure_level(quiet) == log::Level::Debug {
        debug!("{message}");
    } else {
        warn!("{message}");
    }
}

/// A system bus connection whose method calls fail after `LOGIND_TIMEOUT`.
/// zbus waits for a reply forever unless told otherwise.
#[cfg(target_os = "linux")]
pub(crate) fn logind_connection() -> zbus::Result<zbus::blocking::Connection> {
    logind_connection_within(LOGIND_TIMEOUT)
}

#[cfg(target_os = "linux")]
fn logind_connection_within(timeout: Duration) -> zbus::Result<zbus::blocking::Connection> {
    zbus::blocking::connection::Builder::system()?
        .method_timeout(timeout)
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
    /// What the caller does without an answer, for the warning.
    fallback: &'static str,
    timeout: Duration,
    /// The `finished` flags of reads that timed out and may still be running.
    stuck: Mutex<Vec<Arc<AtomicBool>>>,
    last_warn: Mutex<Option<Instant>>,
}

#[cfg(any(target_os = "linux", test))]
impl BoundedRead {
    pub(crate) const fn new(what: &'static str, timeout: Duration) -> Self {
        Self::with_fallback(what, "reading it as unknown", timeout)
    }

    pub(crate) const fn with_fallback(
        what: &'static str,
        fallback: &'static str,
        timeout: Duration,
    ) -> Self {
        Self {
            what,
            fallback,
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
        self.run_with(false, read)
    }

    fn run_with<T: Send + 'static>(
        &self,
        quiet: bool,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        {
            let mut stuck = self.stuck.lock().unwrap_or_else(PoisonError::into_inner);
            stuck.retain(|finished| !finished.load(Ordering::Acquire));
            if !stuck.is_empty() {
                drop(stuck);
                self.warn_limited("an earlier read is still waiting for an answer", quiet);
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
            log_failure(
                quiet,
                format_args!("{}: cannot start a reader thread: {e}", self.what),
            );
            return None;
        }

        match rx.recv_timeout(self.timeout) {
            Ok(value) => Some(value),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.stuck
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(finished);
                self.warn_limited(&format!("no answer within {:?}", self.timeout), quiet);
                None
            }
            // The read panicked; its panic message is already on stderr.
            Err(mpsc::RecvTimeoutError::Disconnected) => None,
        }
    }

    fn warn_limited(&self, why: &str, quiet: bool) {
        if quiet {
            log_failure(
                true,
                format_args!("{}: {why}, {}", self.what, self.fallback),
            );
            return;
        }
        let mut last = self
            .last_warn
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if warn_due(&mut last, Instant::now()) {
            log_failure(
                false,
                format_args!("{}: {why}, {}", self.what, self.fallback),
            );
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
/// The whole request, connecting to the bus included, gets `LOGIND_TIMEOUT`;
/// without an answer by then the caller goes on without the inhibitor.
/// FreeBSD has no logind inhibitor, so it returns `None` and relies on
/// `hw.acpi.lid_switch_state=NONE` keeping the machine awake instead.
pub fn acquire_sleep_inhibitor(quiet: bool) -> Option<std::os::fd::OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        acquire_within(&INHIBITOR_DBUS, quiet, move || {
            acquire_sleep_inhibitor_linux(quiet)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = quiet;
        None
    }
}

#[cfg(target_os = "linux")]
static INHIBITOR_DBUS: BoundedRead = BoundedRead::with_fallback(
    "sleep inhibitor from logind",
    "going on without it",
    LOGIND_TIMEOUT,
);

/// The acquisition's result if it comes within the bound's timeout. One that
/// comes later is dropped on the worker thread, which releases it.
#[cfg(any(target_os = "linux", test))]
fn acquire_within<T: Send + 'static>(
    bound: &BoundedRead,
    quiet: bool,
    acquire: impl FnOnce() -> Option<T> + Send + 'static,
) -> Option<T> {
    bound.run_with(quiet, acquire).flatten()
}

#[cfg(target_os = "linux")]
fn acquire_sleep_inhibitor_linux(quiet: bool) -> Option<std::os::fd::OwnedFd> {
    // "delay" mode is only valid for "shutdown" and "sleep", not "handle-lid-switch".
    match inhibit(
        LOGIND_TIMEOUT,
        "sleep",
        "hardware kill-switch monitoring before suspend",
        "delay",
    ) {
        Ok(fd) => Some(fd),
        Err(e) => {
            log_failure(
                quiet,
                format_args!("failed to acquire sleep inhibitor: {e}"),
            );
            None
        }
    }
}

/// logind's `InhibitDelayMaxUSec`, in microseconds: how long a suspend waits
/// for a delay inhibitor to be given back. The whole read gets
/// `LOGIND_TIMEOUT`. `None` when there is no answer by then, `Some(Err)`
/// when logind answered with an error.
#[cfg(target_os = "linux")]
pub fn inhibit_delay_max_usec() -> Option<Result<u64, String>> {
    INHIBIT_DELAY_DBUS.run(read_inhibit_delay_max_usec)
}

#[cfg(target_os = "linux")]
static INHIBIT_DELAY_DBUS: BoundedRead = BoundedRead::with_fallback(
    "InhibitDelayMaxUSec from logind",
    "not comparing it with the kill deadline",
    LOGIND_TIMEOUT,
);

#[cfg(target_os = "linux")]
fn read_inhibit_delay_max_usec() -> Result<u64, String> {
    use zbus::zvariant::OwnedValue;

    let conn =
        logind_connection().map_err(|e| format!("cannot connect to the system D-Bus: {e}"))?;
    let reply = conn
        .call_method(
            Some("org.freedesktop.login1"),
            "/org/freedesktop/login1",
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.login1.Manager", "InhibitDelayMaxUSec"),
        )
        .map_err(|e| e.to_string())?;
    let value: OwnedValue = reply
        .body()
        .deserialize()
        .map_err(|e| format!("cannot read the reply: {e}"))?;
    u64::try_from(value).map_err(|e| format!("not a number of microseconds: {e}"))
}

/// What the kill sequence blocks: suspend and hibernate, and logind acting
/// on the lid switch and the sleep keys. Not shutdown, which the sequence
/// ends in.
#[cfg(target_os = "linux")]
const KILL_BLOCKS: &str = "sleep:handle-lid-switch:handle-suspend-key:handle-hibernate-key";

/// How long logind may take to answer the kill sequence's request.
#[cfg(target_os = "linux")]
const BLOCK_SLEEP_TIMEOUT: Duration = Duration::from_millis(500);

/// Take a logind `block` inhibitor for the kill sequence, so the machine
/// cannot be put to sleep with the sequence halfway. Waits for logind's
/// answer, so call it from a thread the sequence does not wait on.
#[cfg(target_os = "linux")]
pub fn block_sleep() -> Result<std::os::fd::OwnedFd, String> {
    inhibit(
        BLOCK_SLEEP_TIMEOUT,
        KILL_BLOCKS,
        "kill sequence running",
        "block",
    )
}

/// logind's `Inhibit` call. Each method call fails after `timeout`.
#[cfg(target_os = "linux")]
fn inhibit(
    timeout: Duration,
    what: &str,
    why: &str,
    mode: &str,
) -> Result<std::os::fd::OwnedFd, String> {
    use zbus::zvariant::OwnedFd as ZbusFd;

    let conn = logind_connection_within(timeout)
        .map_err(|e| format!("cannot connect to the system D-Bus: {e}"))?;
    let reply = conn
        .call_method(
            Some("org.freedesktop.login1"),
            "/org/freedesktop/login1",
            Some("org.freedesktop.login1.Manager"),
            "Inhibit",
            &(what, "plugkill", why, mode),
        )
        .map_err(|e| e.to_string())?;
    let fd: ZbusFd = reply
        .body()
        .deserialize()
        .map_err(|e| format!("cannot read the inhibitor fd: {e}"))?;
    Ok(fd.into())
}

/// How long the suspend watch waits before it connects again.
#[cfg(target_os = "linux")]
const SLEEP_WATCH_RETRY: Duration = Duration::from_secs(10);

/// What the suspend watch passes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SleepEvent {
    /// A logind `PrepareForSleep` signal: `true` just before the machine
    /// sleeps, `false` once it has resumed.
    PrepareForSleep(bool),
    /// logind's name changed its owner, or the watch ended. A signal may
    /// have been missed.
    Lost,
}

/// Start a thread that calls `on_event` for each logind `PrepareForSleep`
/// signal, and with `Lost` when logind's name changes its owner or the watch
/// ends. The thread connects again when the bus goes away. FreeBSD has no
/// logind, so nothing is started there.
pub fn watch_sleep(on_event: impl Fn(SleepEvent) + Send + 'static) {
    #[cfg(target_os = "linux")]
    {
        let spawned = std::thread::Builder::new()
            .name("plugkill-sleep".into())
            .spawn(move || {
                let warned = std::cell::Cell::new(false);
                // Any local user can send spoofed signals in a loop.
                let last_spoof_warn = std::cell::Cell::new(None);
                let seen = |seen: Seen<'_>| match seen {
                    Seen::Subscribed {
                        signals,
                        owners,
                        logind,
                    } => {
                        info!("watching logind ({logind}) for suspend and resume");
                        debug!("suspend watch: signals on {signals}, owner changes on {owners}");
                        warned.set(false);
                    }
                    Seen::Ignored => {
                        let mut last = last_spoof_warn.get();
                        if warn_due(&mut last, Instant::now()) {
                            warn!(
                                "ignored a PrepareForSleep signal that logind did not send; more are logged at most once a minute"
                            );
                        }
                        last_spoof_warn.set(last);
                    }
                };
                loop {
                    if let Err(e) = watch_sleep_on(&logind_connection, &on_event, &seen)
                        && !warned.replace(true)
                    {
                        warn!("cannot watch logind for suspend and resume: {e}");
                    }
                    std::thread::sleep(SLEEP_WATCH_RETRY);
                }
            });
        if let Err(e) = spawned {
            warn!("cannot start the suspend watch thread: {e}");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = on_event;
}

/// What the suspend watch reports besides the signals it believes.
#[cfg(target_os = "linux")]
enum Seen<'a> {
    /// Subscribed to the `PrepareForSleep` signals of `logind`, the unique
    /// name that owns org.freedesktop.login1. `signals` and `owners` are the
    /// unique names of the watch's two connections.
    Subscribed {
        signals: &'a str,
        owners: &'a str,
        logind: &'a str,
    },
    /// A message on the signal subscription that `prepare_for_sleep` did not
    /// believe.
    Ignored,
}

#[cfg(target_os = "linux")]
const LOGIND_NAME: &str = "org.freedesktop.login1";

/// Changes of the owner of logind's name. zbus takes org.freedesktop.DBus
/// for a unique name, so it drops a signal from any other sender before the
/// queue. `logind_owner_change` checks the sender again.
#[cfg(target_os = "linux")]
const LOGIND_OWNER_RULE: &str = "type='signal',sender='org.freedesktop.DBus',\
     path='/org/freedesktop/DBus',interface='org.freedesktop.DBus',\
     member='NameOwnerChanged',arg0='org.freedesktop.login1'";

/// Pass each `PrepareForSleep` signal of logind on until a connection ends,
/// then `Lost`, with or without an error.
#[cfg(target_os = "linux")]
fn watch_sleep_on(
    connect: &dyn Fn() -> zbus::Result<zbus::blocking::Connection>,
    on_event: &dyn Fn(SleepEvent),
    seen: &dyn Fn(Seen<'_>),
) -> zbus::Result<()> {
    let ended = follow_logind(connect, on_event, seen);
    on_event(SleepEvent::Lost);
    ended
}

/// The subscription to the signal names logind's unique name as its sender,
/// so zbus drops a signal from any other client before it reaches the queue.
/// When logind's name changes owner, the watch reports `Lost` and subscribes
/// again for the new owner. No method call is made while signals come in:
/// zbus reads each connection on one thread, and a reply could wait behind a
/// full queue.
#[cfg(target_os = "linux")]
fn follow_logind(
    connect: &dyn Fn() -> zbus::Result<zbus::blocking::Connection>,
    on_event: &dyn Fn(SleepEvent),
    seen: &dyn Fn(Seen<'_>),
) -> zbus::Result<()> {
    // Subscribed before the lookup, so no change between the two is missed.
    let owners_conn = connect()?;
    let mut owners =
        zbus::blocking::MessageIterator::for_match_rule(LOGIND_OWNER_RULE, &owners_conn, None)?
            .into_inner();
    let mut logind = logind_owner(&connect()?)?;
    loop {
        let mut signals = match &logind {
            Some(name) => {
                let conn = connect()?;
                let rule = zbus::MatchRule::builder()
                    .msg_type(zbus::message::Type::Signal)
                    .sender(name.as_str())?
                    .path("/org/freedesktop/login1")?
                    .interface("org.freedesktop.login1.Manager")?
                    .member("PrepareForSleep")?
                    .build();
                let stream = zbus::blocking::MessageIterator::for_match_rule(rule, &conn, None)?
                    .into_inner();
                let unique = |c: &zbus::blocking::Connection| {
                    c.unique_name().map(|n| n.to_string()).unwrap_or_default()
                };
                seen(Seen::Subscribed {
                    signals: &unique(&conn),
                    owners: &unique(&owners_conn),
                    logind: name,
                });
                Some(stream)
            }
            None => None,
        };
        loop {
            match next_message(&mut owners, signals.as_mut()) {
                Next::Owner(None) | Next::Signal(None) => return Ok(()),
                Next::Owner(Some(msg)) => {
                    if let Some(owner) = logind_owner_change(&msg?)
                        && owner != logind
                    {
                        logind = owner;
                        on_event(SleepEvent::Lost);
                        break;
                    }
                }
                Next::Signal(Some(msg)) => {
                    let logind = logind.as_deref().unwrap_or_default();
                    match prepare_for_sleep(&msg?, logind) {
                        Some(going) => on_event(SleepEvent::PrepareForSleep(going)),
                        None => seen(Seen::Ignored),
                    }
                }
            }
        }
    }
}

/// The unique name that owns logind's name, or `None` while nobody does.
#[cfg(target_os = "linux")]
fn logind_owner(conn: &zbus::blocking::Connection) -> zbus::Result<Option<String>> {
    let reply = conn.call_method(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        Some("org.freedesktop.DBus"),
        "GetNameOwner",
        &(LOGIND_NAME,),
    );
    match reply {
        Ok(reply) => Ok(Some(reply.body().deserialize()?)),
        Err(zbus::Error::MethodError(name, _, _))
            if name.as_str() == "org.freedesktop.DBus.Error.NameHasNoOwner" =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// The new owner of logind's name if `msg` is a `NameOwnerChanged` for it
/// that the bus itself sent: `Some(None)` when nobody owns it now. Only the
/// bus daemon can send under the name org.freedesktop.DBus.
#[cfg(target_os = "linux")]
fn logind_owner_change(msg: &zbus::message::Message) -> Option<Option<String>> {
    let header = msg.header();
    if header.sender().map(|s| s.as_str()) != Some("org.freedesktop.DBus")
        || header.interface().map(|i| i.as_str()) != Some("org.freedesktop.DBus")
        || header.member().map(|m| m.as_str()) != Some("NameOwnerChanged")
    {
        return None;
    }
    let (name, _old, new): (String, String, String) = msg.body().deserialize().ok()?;
    (name == LOGIND_NAME).then(|| Some(new).filter(|n| !n.is_empty()))
}

#[cfg(target_os = "linux")]
enum Next {
    Owner(Option<zbus::Result<zbus::message::Message>>),
    Signal(Option<zbus::Result<zbus::message::Message>>),
}

/// The next message on either stream, the sleep signals first. `None` in
/// either means its connection has ended.
#[cfg(target_os = "linux")]
fn next_message(
    owners: &mut zbus::MessageStream,
    mut signals: Option<&mut zbus::MessageStream>,
) -> Next {
    use std::pin::Pin;
    use std::task::Poll;
    use zbus::export::futures_core::Stream;

    block_on(std::future::poll_fn(|cx| {
        if let Some(signals) = signals.as_deref_mut()
            && let Poll::Ready(msg) = Pin::new(signals).poll_next(cx)
        {
            return Poll::Ready(Next::Signal(msg));
        }
        Pin::new(&mut *owners).poll_next(cx).map(Next::Owner)
    }))
}

/// Runs `fut` on this thread until it is ready. zbus reads the socket on a
/// thread of its own, so the waits here are only for its queues.
#[cfg(target_os = "linux")]
fn block_on<T>(fut: impl std::future::Future<Output = T>) -> T {
    struct Unpark(std::thread::Thread);
    impl std::task::Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = std::task::Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = std::task::Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        if let std::task::Poll::Ready(value) = fut.as_mut().poll(&mut cx) {
            return value;
        }
        std::thread::park();
    }
}

/// The argument of a `PrepareForSleep` signal sent by `logind`, the unique
/// bus name that owns org.freedesktop.login1. `None` for any other message.
#[cfg(target_os = "linux")]
fn prepare_for_sleep(msg: &zbus::message::Message, logind: &str) -> Option<bool> {
    let header = msg.header();
    if header.sender().map(|s| s.as_str()) != Some(logind)
        || header.interface().map(|i| i.as_str()) != Some("org.freedesktop.login1.Manager")
        || header.member().map(|m| m.as_str()) != Some("PrepareForSleep")
    {
        return None;
    }
    msg.body().deserialize::<bool>().ok()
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

    /// A flood of spoofed `PrepareForSleep` signals logs once a minute.
    #[test]
    fn test_a_repeated_warning_is_due_once_a_minute() {
        let t0 = Instant::now();
        let mut last = None;
        assert!(warn_due(&mut last, t0));
        assert!(!warn_due(&mut last, t0 + Duration::from_secs(59)));
        assert!(warn_due(&mut last, t0 + TIMEOUT_WARN_EVERY));
        assert!(!warn_due(&mut last, t0 + TIMEOUT_WARN_EVERY));
    }

    #[test]
    fn test_a_repeat_inhibitor_failure_logs_at_debug() {
        assert_eq!(failure_level(false), log::Level::Warn);
        assert_eq!(failure_level(true), log::Level::Debug);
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

    /// A logind that never answers the inhibitor request costs the caller
    /// one timeout, and the caller goes on without an inhibitor.
    #[test]
    fn test_an_acquisition_that_never_returns_gives_none_within_the_timeout() {
        static BOUND: BoundedRead =
            BoundedRead::with_fallback("test inhibitor", "going on", Duration::from_millis(200));
        let (release, blocked) = mpsc::channel::<()>();

        let start = Instant::now();
        let got = acquire_within(&BOUND, false, move || {
            let _ = blocked.recv();
            Some(7)
        });
        assert_eq!(got, None);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "gave up after {:?}",
            start.elapsed()
        );
        drop(release);
    }

    /// Counts its drops, standing in for the inhibitor's fd.
    struct Inhibitor(mpsc::Sender<()>);

    impl Drop for Inhibitor {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    /// An inhibitor that logind hands over after the caller gave up is
    /// released at once, not kept by a thread nobody waits for.
    #[test]
    fn test_an_inhibitor_that_comes_after_the_timeout_is_dropped() {
        static BOUND: BoundedRead = BoundedRead::with_fallback(
            "test late inhibitor",
            "going on",
            Duration::from_millis(200),
        );
        let (release, blocked) = mpsc::channel::<()>();
        let (dropped_tx, dropped) = mpsc::channel::<()>();

        let got = acquire_within(&BOUND, false, move || {
            let _ = blocked.recv();
            Some(Inhibitor(dropped_tx))
        });
        assert!(got.is_none());
        assert!(dropped.try_recv().is_err(), "dropped before it was made");

        drop(release);
        dropped
            .recv_timeout(Duration::from_secs(5))
            .expect("the late inhibitor was kept");
        assert!(
            dropped.recv_timeout(Duration::from_secs(5)).is_err(),
            "dropped twice"
        );
    }

    #[test]
    fn test_an_inhibitor_that_comes_in_time_is_handed_over() {
        static BOUND: BoundedRead =
            BoundedRead::with_fallback("test prompt inhibitor", "going on", Duration::from_secs(2));
        let (dropped_tx, dropped) = mpsc::channel::<()>();
        let got = acquire_within(&BOUND, false, move || Some(Inhibitor(dropped_tx)));
        assert!(got.is_some());
        assert!(
            dropped.try_recv().is_err(),
            "the caller's inhibitor was dropped"
        );
        drop(got);
        assert!(dropped.try_recv().is_ok());
    }

    #[cfg(target_os = "linux")]
    fn sleep_signal(sender: &str, member: &str, going: bool) -> zbus::message::Message {
        zbus::message::Message::signal(
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            member,
        )
        .unwrap()
        .sender(sender)
        .unwrap()
        .build(&(going,))
        .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_prepare_for_sleep_is_believed_only_from_logind() {
        let logind = ":1.4";
        assert_eq!(
            prepare_for_sleep(&sleep_signal(logind, "PrepareForSleep", true), logind),
            Some(true)
        );
        assert_eq!(
            prepare_for_sleep(&sleep_signal(logind, "PrepareForSleep", false), logind),
            Some(false)
        );
        assert_eq!(
            prepare_for_sleep(&sleep_signal(":1.99", "PrepareForSleep", true), logind),
            None,
            "another client sent it"
        );
        assert_eq!(
            prepare_for_sleep(&sleep_signal(logind, "PrepareForShutdown", true), logind),
            None
        );
    }

    #[cfg(target_os = "linux")]
    fn owner_change(sender: &str, member: &str, name: &str, new: &str) -> zbus::message::Message {
        zbus::message::Message::signal("/org/freedesktop/DBus", "org.freedesktop.DBus", member)
            .unwrap()
            .sender(sender)
            .unwrap()
            .build(&(name, ":1.4", new))
            .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_an_owner_change_is_believed_only_from_the_bus() {
        let bus = "org.freedesktop.DBus";
        assert_eq!(
            logind_owner_change(&owner_change(bus, "NameOwnerChanged", LOGIND_NAME, ":1.9")),
            Some(Some(":1.9".to_string()))
        );
        assert_eq!(
            logind_owner_change(&owner_change(bus, "NameOwnerChanged", LOGIND_NAME, "")),
            Some(None),
            "nobody owns the name now"
        );
        assert_eq!(
            logind_owner_change(&owner_change(
                ":1.99",
                "NameOwnerChanged",
                LOGIND_NAME,
                ":1.99"
            )),
            None,
            "another client sent it"
        );
        assert_eq!(
            logind_owner_change(&owner_change(
                bus,
                "NameOwnerChanged",
                "org.example",
                ":1.9"
            )),
            None
        );
        assert_eq!(
            logind_owner_change(&owner_change(bus, "NameAcquired", LOGIND_NAME, ":1.9")),
            None
        );
    }

    /// A `dbus-daemon` of the test's own, on a socket in a temp directory.
    /// It never touches the system bus or the session bus of the machine,
    /// and it is stopped when the test drops it.
    #[cfg(target_os = "linux")]
    struct TestBus {
        daemon: std::process::Child,
        address: String,
        _dir: tempfile::TempDir,
    }

    #[cfg(target_os = "linux")]
    impl TestBus {
        fn start() -> Self {
            use std::io::BufRead;
            use std::process::{Command, Stdio};

            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join("bus.conf");
            std::fs::write(
                &config,
                format!(
                    r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
                    dir.path().join("bus").display()
                ),
            )
            .unwrap();
            let mut daemon = Command::new("dbus-daemon")
                .arg(format!("--config-file={}", config.display()))
                .args(["--nofork", "--print-address=1"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()
                .expect("the suspend watch tests need dbus-daemon on the PATH");
            let mut address = String::new();
            std::io::BufReader::new(daemon.stdout.take().unwrap())
                .read_line(&mut address)
                .unwrap();
            let address = address.trim().to_string();
            assert!(!address.is_empty(), "dbus-daemon printed no address");
            Self {
                daemon,
                address,
                _dir: dir,
            }
        }

        fn connect(&self) -> zbus::Result<zbus::blocking::Connection> {
            connect_to(&self.address)
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for TestBus {
        fn drop(&mut self) {
            let _ = self.daemon.kill();
            let _ = self.daemon.wait();
        }
    }

    #[cfg(target_os = "linux")]
    fn connect_to(address: &str) -> zbus::Result<zbus::blocking::Connection> {
        zbus::blocking::connection::Builder::address(address)?
            .method_timeout(LOGIND_TIMEOUT)
            .build()
    }

    /// The suspend watch running on a thread against a `TestBus`, with what
    /// it reports.
    #[cfg(target_os = "linux")]
    struct TestWatch {
        events: mpsc::Receiver<bool>,
        /// One message for each `Lost`.
        lost: mpsc::Receiver<()>,
        /// `(signals, owners, logind)` of each subscription.
        subscribed: mpsc::Receiver<(String, String, String)>,
        ignored: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[cfg(target_os = "linux")]
    impl TestWatch {
        /// Ends when the bus goes away.
        fn start(bus: &TestBus) -> Self {
            let address = bus.address.clone();
            let (events_tx, events) = mpsc::channel();
            let (lost_tx, lost) = mpsc::channel();
            let (subscribed_tx, subscribed) = mpsc::channel();
            let ignored = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted = Arc::clone(&ignored);
            std::thread::spawn(move || {
                let _ = watch_sleep_on(
                    &|| connect_to(&address),
                    &|event| match event {
                        SleepEvent::PrepareForSleep(going) => {
                            let _ = events_tx.send(going);
                        }
                        SleepEvent::Lost => {
                            let _ = lost_tx.send(());
                        }
                    },
                    &|seen| match seen {
                        Seen::Subscribed {
                            signals,
                            owners,
                            logind,
                        } => {
                            let _ = subscribed_tx.send((
                                signals.to_string(),
                                owners.to_string(),
                                logind.to_string(),
                            ));
                        }
                        Seen::Ignored => {
                            counted.fetch_add(1, Ordering::SeqCst);
                        }
                    },
                );
            });
            Self {
                events,
                lost,
                subscribed,
                ignored,
            }
        }

        fn next_subscription(&self) -> (String, String, String) {
            self.subscribed
                .recv_timeout(Duration::from_secs(10))
                .expect("the watch did not subscribe")
        }
    }

    #[cfg(target_os = "linux")]
    fn unique_name(conn: &zbus::blocking::Connection) -> String {
        conn.unique_name().unwrap().to_string()
    }

    #[cfg(target_os = "linux")]
    fn send_sleep_signal(conn: &zbus::blocking::Connection, to: Option<&str>, going: bool) {
        conn.emit_signal(
            to,
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            "PrepareForSleep",
            &(going,),
        )
        .unwrap();
    }

    /// Returns once the bus has handled every message `conn` sent before.
    /// The bus handles the messages of one connection in order.
    #[cfg(target_os = "linux")]
    fn round_trip(conn: &zbus::blocking::Connection) {
        conn.call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetId",
            &(),
        )
        .unwrap();
    }

    /// Sends 200 fake `PrepareForSleep` signals and 200 fake owner changes
    /// for logind's name from `fake`, then waits until the bus has routed
    /// them all.
    #[cfg(target_os = "linux")]
    fn send_a_flood_of_fakes(
        fake: &zbus::blocking::Connection,
        signals: &str,
        owners: &str,
        owner: &str,
    ) {
        let fake_name = unique_name(fake);
        for _ in 0..200 {
            send_sleep_signal(fake, Some(signals), true);
            fake.emit_signal(
                Some(owners),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameOwnerChanged",
                &(LOGIND_NAME, owner, fake_name.clone()),
            )
            .unwrap();
        }
        round_trip(fake);
    }

    /// 200 fake `PrepareForSleep` signals sent straight to the watch do not
    /// reach its queue, and 200 fake owner changes for logind's name do not
    /// move it to another owner. The real signal comes through at once.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_a_flood_of_fake_sleep_signals_does_not_stop_the_watch() {
        let bus = TestBus::start();
        let logind = bus.connect().unwrap();
        logind.request_name(LOGIND_NAME).unwrap();
        let watch = TestWatch::start(&bus);
        let (signals, owners, owner) = watch.next_subscription();
        assert_eq!(owner, unique_name(&logind));

        let fake = bus.connect().unwrap();
        send_a_flood_of_fakes(&fake, &signals, &owners, &owner);

        let sent = Instant::now();
        send_sleep_signal(&logind, None, false);
        let got = watch
            .events
            .recv_timeout(Duration::from_secs(1))
            .expect("the real signal did not come within 1 s");
        assert!(sent.elapsed() < Duration::from_secs(1));
        assert!(!got, "a fake signal came through");

        assert_eq!(
            watch.events.recv_timeout(Duration::from_millis(300)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "a fake signal came through"
        );
        assert_eq!(
            watch.ignored.load(Ordering::SeqCst),
            0,
            "fake signals reached the queue"
        );
        assert_eq!(
            watch.subscribed.try_recv(),
            Err(mpsc::TryRecvError::Empty),
            "the watch subscribed again"
        );
    }

    /// logind's name changes owner. The watch follows the new owner, and a
    /// signal sent under the old owner's unique name does not come through.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_the_watch_follows_a_new_owner_of_loginds_name() {
        let bus = TestBus::start();
        let old = bus.connect().unwrap();
        old.request_name(LOGIND_NAME).unwrap();
        let watch = TestWatch::start(&bus);
        let (old_signals, _, owner) = watch.next_subscription();
        assert_eq!(owner, unique_name(&old));

        let new = bus.connect().unwrap();
        assert!(old.release_name(LOGIND_NAME).unwrap());
        new.request_name(LOGIND_NAME).unwrap();
        let (signals, owners, owner) = watch.next_subscription();
        assert_eq!(owner, unique_name(&new));

        let fake = bus.connect().unwrap();
        send_a_flood_of_fakes(&fake, &signals, &owners, &owner);

        send_sleep_signal(&old, None, true);
        send_sleep_signal(&old, Some(&signals), true);
        send_sleep_signal(&old, Some(&old_signals), true);
        round_trip(&old);
        let sent = Instant::now();
        send_sleep_signal(&new, None, false);
        let got = watch
            .events
            .recv_timeout(Duration::from_secs(1))
            .expect("the real signal did not come within 1 s");
        assert!(sent.elapsed() < Duration::from_secs(1));
        assert!(!got, "a fake signal came through");
        assert_eq!(
            watch.events.recv_timeout(Duration::from_millis(300)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "a fake signal came through"
        );
        assert_eq!(
            watch.ignored.load(Ordering::SeqCst),
            0,
            "fake signals reached the queue"
        );
        assert_eq!(
            watch.subscribed.try_recv(),
            Err(mpsc::TryRecvError::Empty),
            "the watch subscribed again"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_an_owner_change_of_loginds_name_reports_lost() {
        let bus = TestBus::start();
        let old = bus.connect().unwrap();
        old.request_name(LOGIND_NAME).unwrap();
        let watch = TestWatch::start(&bus);
        watch.next_subscription();
        assert_eq!(watch.lost.try_recv(), Err(mpsc::TryRecvError::Empty));

        let new = bus.connect().unwrap();
        assert!(old.release_name(LOGIND_NAME).unwrap());
        new.request_name(LOGIND_NAME).unwrap();
        watch.next_subscription();
        watch
            .lost
            .recv_timeout(Duration::from_secs(1))
            .expect("the owner change was not reported");
    }

    /// A watch that ends, here because the bus went away, reports `Lost`.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_a_watch_that_ends_reports_lost() {
        let bus = TestBus::start();
        let logind = bus.connect().unwrap();
        logind.request_name(LOGIND_NAME).unwrap();
        let watch = TestWatch::start(&bus);
        watch.next_subscription();
        assert_eq!(watch.lost.try_recv(), Err(mpsc::TryRecvError::Empty));

        drop(bus);
        watch
            .lost
            .recv_timeout(Duration::from_secs(10))
            .expect("the end of the watch was not reported");
    }
}
