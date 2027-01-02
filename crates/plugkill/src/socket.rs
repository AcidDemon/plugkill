use crate::daemon_state::{DaemonState, Mutex, PairingWindow, RwLock, Violation};
use log::{debug, error, info, warn};
use plugkill_core::allowances::{Allowance, AllowanceTable, DeviceRef, Grant};
use plugkill_core::authz::{
    ACTION_ALLOW, ACTION_DISARM, ACTION_LEARN, ACTION_RELOAD, Authority, Authorization, Caller,
};
use plugkill_core::clock::BootInstant;
use plugkill_core::config::{
    Config, DisplayPolicy, LidPolicy, NetworkPolicy, PciPolicy, PowerPolicy,
};
use plugkill_core::error::Error;
use plugkill_core::ipc::{self, AUTH_REQUIRED_ERROR, BusState, Request, Response, format_duration};
use plugkill_core::lid::{self, LidState};
use plugkill_core::log_text::escaped;
use plugkill_core::network::{self, LinkState};
use plugkill_core::power::{self, PowerState};
use plugkill_core::sdcard::{self, SdCardDeviceInfo};
use plugkill_core::state::{Baselines, DaemonMode};
use plugkill_core::thunderbolt::{self, ThunderboltDeviceInfo};
use plugkill_core::usb::{self, UsbDeviceInfo};
use plugkill_core::{display, pci};
use std::collections::{HashMap, hash_map};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Connections served at once. Each holds a thread and two descriptors, and a
/// kill that finds the descriptors used up cannot open what it should shred.
const MAX_CONNECTIONS: usize = 32;

/// Places only root may take. The relay and `sudo plugkill --kill` run as
/// root, so a kill gets a place however many other clients hold theirs open.
const KEPT_FOR_ROOT: usize = 4;

/// What all peers other than root may hold together.
const MAX_NOT_ROOT: usize = MAX_CONNECTIONS - KEPT_FOR_ROOT;

/// What one user other than root may hold, so one desktop user cannot keep
/// another user's tray out.
const MAX_PER_USER: usize = 8;

/// Every request is one short JSON object.
const MAX_REQUEST_LINE: usize = 4096;

/// How long a connection may sit without sending anything.
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// After this no further request is read. One already being handled, such as
/// a polkit prompt waiting on a person, still gets its answer.
const CONNECTION_LIFETIME: Duration = Duration::from_secs(30);

const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Keeps an accept error that repeats, such as running out of descriptors,
/// from spinning the listener thread.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// Reads the config file. The daemon gives `reload` the loader its poll loop
/// reloads with, so the answer comes from the same checks.
pub type LoadConfig = dyn Fn() -> Result<Config, Error> + Send + Sync;

/// Spawn a background thread that accepts connections on the Unix domain socket
/// and dispatches commands.
pub fn start_socket_listener(
    socket_path: PathBuf,
    socket_group: Option<&str>,
    state: Arc<Mutex<DaemonState>>,
    config: Arc<RwLock<Config>>,
    baselines: Arc<RwLock<Baselines>>,
    authority: Arc<dyn Authority>,
    load_config: Arc<LoadConfig>,
) -> std::io::Result<()> {
    if socket_path.exists() {
        std::fs::remove_file(&socket_path)?;
    }

    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let listener = UnixListener::bind(&socket_path)?;

    set_socket_permissions(&socket_path)?;

    // Optional group ownership, for non-root GUI access
    if let Some(group) = socket_group {
        set_socket_group(&socket_path, group)?;
    }

    info!("control socket listening on {}", socket_path.display());

    accept_connections(
        listener,
        peer_uid,
        state,
        config,
        baselines,
        authority,
        load_config,
    )
}

/// The accept loop, on a thread of its own. `uid_of` says who connected, which
/// decides whether the connection gets a place.
fn accept_connections(
    listener: UnixListener,
    mut uid_of: impl FnMut(&UnixStream) -> Option<u32> + Send + 'static,
    state: Arc<Mutex<DaemonState>>,
    config: Arc<RwLock<Config>>,
    baselines: Arc<RwLock<Baselines>>,
    authority: Arc<dyn Authority>,
    load_config: Arc<LoadConfig>,
) -> std::io::Result<()> {
    let places = Arc::new(Mutex::new(Places::default()));
    std::thread::Builder::new()
        .name("socket-listener".into())
        .spawn(move || {
            // Set while connections are turned away, so a flood logs once
            // rather than once per connection.
            let mut refusing = false;
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        let uid = uid_of(&stream);
                        let slot = match Slot::take(&places, uid) {
                            Ok(slot) => slot,
                            Err(full) => {
                                if !refusing {
                                    // No passwd lookup here: it can wait on
                                    // the network, and this loop must not.
                                    let who = uid.map_or_else(
                                        || "an unidentified peer".to_string(),
                                        |uid| format!("uid {uid}"),
                                    );
                                    warn!("control socket refusing connections ({who}): {full}");
                                    refusing = true;
                                }
                                refuse(&stream, full);
                                continue;
                            }
                        };
                        refusing = false;
                        let state = Arc::clone(&state);
                        let config = Arc::clone(&config);
                        let baselines = Arc::clone(&baselines);
                        let authority = Arc::clone(&authority);
                        let load_config = Arc::clone(&load_config);
                        let spawned = std::thread::Builder::new()
                            .name("socket-handler".into())
                            .spawn(move || {
                                let _slot = slot;
                                if let Err(e) = handle_connection(
                                    stream,
                                    &state,
                                    &config,
                                    &baselines,
                                    authority.as_ref(),
                                    load_config.as_ref(),
                                    CONNECTION_LIFETIME,
                                ) {
                                    warn!("socket connection error: {e}");
                                }
                            });
                        if let Err(e) = spawned {
                            error!("cannot start a socket handler thread, connection dropped: {e}");
                        }
                    }
                    Err(e) => {
                        error!("socket accept error: {e}");
                        std::thread::sleep(ACCEPT_ERROR_PAUSE);
                    }
                }
            }
        })?;

    Ok(())
}

/// Why a connection gets no place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Full {
    All,
    NotRoot,
    User,
}

impl fmt::Display for Full {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (limit, whose) = match self {
            Full::All => (MAX_CONNECTIONS, ""),
            Full::NotRoot => (MAX_NOT_ROOT, " for users other than root"),
            Full::User => (MAX_PER_USER, " for one user"),
        };
        write!(f, "too many connections, at most {limit} at a time{whose}")
    }
}

/// Who holds the `MAX_CONNECTIONS` places.
#[derive(Debug, Default)]
struct Places {
    taken: usize,
    not_root: usize,
    /// The places each user other than root holds. `None` stands for every
    /// peer whose uid cannot be read, counted as one such user. A user with
    /// no connection left has no entry.
    per_user: HashMap<Option<u32>, usize>,
}

impl Places {
    /// Take a place for a peer, or say why there is none. Root may take any
    /// place, every other peer one not kept for root and no more than its
    /// user's share.
    fn take(&mut self, uid: Option<u32>) -> Result<(), Full> {
        if uid != Some(0) {
            if self
                .per_user
                .get(&uid)
                .is_some_and(|&held| held >= MAX_PER_USER)
            {
                return Err(Full::User);
            }
            if self.not_root >= MAX_NOT_ROOT {
                return Err(Full::NotRoot);
            }
        }
        if self.taken >= MAX_CONNECTIONS {
            return Err(Full::All);
        }
        self.taken += 1;
        if uid != Some(0) {
            self.not_root += 1;
            *self.per_user.entry(uid).or_default() += 1;
        }
        Ok(())
    }

    fn give_back(&mut self, uid: Option<u32>) {
        // Saturating: a panic here, in a handler that is already unwinding,
        // would abort the daemon.
        self.taken = self.taken.saturating_sub(1);
        if uid == Some(0) {
            return;
        }
        self.not_root = self.not_root.saturating_sub(1);
        if let hash_map::Entry::Occupied(mut held) = self.per_user.entry(uid) {
            *held.get_mut() -= 1;
            if *held.get() == 0 {
                held.remove();
            }
        }
    }
}

/// One of the `MAX_CONNECTIONS` places. The handler thread owns it, so it is
/// given back when the handler ends, whether it returns or panics.
struct Slot {
    places: Arc<Mutex<Places>>,
    uid: Option<u32>,
}

impl Slot {
    fn take(places: &Arc<Mutex<Places>>, uid: Option<u32>) -> Result<Self, Full> {
        places.lock().unwrap().take(uid)?;
        Ok(Self {
            places: Arc::clone(places),
            uid,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.places.lock().unwrap().give_back(self.uid);
    }
}

/// Turn a connection away with one error line. Non-blocking, so a client
/// that does not read cannot stall the accept loop; it only loses the line.
fn refuse(stream: &UnixStream, full: Full) {
    let _ = stream.set_nonblocking(true);
    let _ = write_response(stream, &Response::err(full.to_string()));
}

fn write_response(mut stream: &UnixStream, response: &Response) -> io::Result<()> {
    let mut resp_json = serde_json::to_string(response)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"serialization error"}"#.to_string());
    resp_json.push('\n');
    stream.write_all(resp_json.as_bytes())?;
    stream.flush()
}

/// The connection's stream, each read waiting at most `IDLE_TIMEOUT` and none
/// starting after `until`. A client that trickles a byte at a time cannot
/// keep its connection past the lifetime either.
struct Deadline<'a> {
    stream: &'a UnixStream,
    until: Instant,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection lifetime is over",
            ));
        }
        self.stream.set_read_timeout(Some(left.min(IDLE_TIMEOUT)))?;
        self.stream.read(buf)
    }
}

/// What reading one request line found.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// A line is in the buffer, without its newline.
    Request,
    /// The client closed the connection.
    Closed,
    /// More than `MAX_REQUEST_LINE` bytes and no newline.
    TooLong,
}

/// Read one request line into `buf`. Takes at most `MAX_REQUEST_LINE + 1`
/// bytes, so a client that never sends a newline cannot make the daemon hold
/// more than that.
fn read_request_line(reader: &mut impl BufRead, buf: &mut Vec<u8>) -> io::Result<Line> {
    buf.clear();
    let read = reader
        .by_ref()
        .take(MAX_REQUEST_LINE as u64 + 1)
        .read_until(b'\n', buf)?;
    if read == 0 {
        Ok(Line::Closed)
    } else if buf.last() == Some(&b'\n') {
        buf.pop();
        Ok(Line::Request)
    } else if buf.len() > MAX_REQUEST_LINE {
        Ok(Line::TooLong)
    } else {
        // The client closed right after a last line with no newline.
        Ok(Line::Request)
    }
}

fn set_socket_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o660);
    std::fs::set_permissions(path, perms)
}

fn set_socket_group(path: &Path, group: &str) -> std::io::Result<()> {
    let gid = nix::unistd::Group::from_name(group)
        .map_err(|e| std::io::Error::other(format!("group lookup failed: {e}")))?
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("group '{group}' not found"),
            )
        })?
        .gid;
    nix::unistd::chown(path, None, Some(gid))
        .map_err(|e| std::io::Error::other(format!("chown failed: {e}")))?;
    info!("socket group set to '{group}' (gid {gid})");
    Ok(())
}

/// What the kernel reports about the connected client, never what the client
/// says about itself. `pid` is `None` where the platform's peer-credential
/// sockopt carries no pid; a gated command from a non-root caller is then
/// refused, because there is no subject to hand the authority.
#[derive(Clone, Copy, Debug)]
struct PeerCreds<'fd> {
    uid: u32,
    pid: Option<u32>,
    /// `SO_PEERPIDFD`, read once when the connection is accepted. polkit names
    /// the subject by this handle rather than by the number in `pid`, which
    /// would carry a pid-reuse window. `None` on a kernel older than 6.5 and
    /// on every platform but Linux, and then every gated command is refused.
    pidfd: Option<BorrowedFd<'fd>>,
}

/// Credentials of the connected client, or `None` where the platform does not
/// expose them. Callers must treat `None` as unprivileged.
fn peer_creds<'fd>(stream: &UnixStream, pidfd: Option<BorrowedFd<'fd>>) -> Option<PeerCreds<'fd>> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
        getsockopt(stream, PeerCredentials).ok().map(|c| PeerCreds {
            uid: c.uid(),
            pid: u32::try_from(c.pid()).ok(),
            pidfd,
        })
    }
    #[cfg(any(target_os = "freebsd", target_os = "macos", target_os = "ios"))]
    {
        // LocalPeerCred carries no pid, so there is no subject to hand the
        // authority, and the polkit check is compiled Linux-only besides. So
        // require_auth here refuses every non-root gated command by design.
        use nix::sys::socket::{getsockopt, sockopt::LocalPeerCred};
        getsockopt(stream, LocalPeerCred).ok().map(|c| PeerCreds {
            uid: c.uid(),
            pid: None,
            pidfd,
        })
    }
    // No other platform ships this daemon. Anything else fails
    // closed via kill_authorized; add its sockopt here if a port needs kill.
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        let _ = (stream, pidfd);
        None
    }
}

/// The uid alone, for the accept loop to give a place by. One sockopt that
/// reads what the kernel stored at connect, so it does not wait on anything.
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    peer_creds(stream, None).map(|c| c.uid)
}

/// The peer's process as a handle, for polkit to name the subject by.
///
/// `SO_PEERPIDFD` pins the process that actually connected, so there is no
/// window in which the pid could be recycled between the accept and the
/// authorization check. It needs Linux 6.5 or newer; `None` anywhere else,
/// and the authority refuses rather than falling back to a bare pid.
fn peer_pidfd(stream: &UnixStream) -> Option<OwnedFd> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        // nix 0.29 has no sockopt for SO_PEERPIDFD, so this is the raw call.
        let mut raw: libc::c_int = -1;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: SO_PEERPIDFD is an int-valued sockopt, `raw` and `len` are
        // sized for one, and `stream` owns the socket for the whole call.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERPIDFD,
                (&raw mut raw).cast(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return None;
        }
        // SAFETY: on success the kernel installed a new descriptor and handed
        // us the only reference to it.
        Some(unsafe { OwnedFd::from_raw_fd(raw) })
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = stream;
        None
    }
}

/// Whether a socket peer may run the kill command.
///
/// The socket is 0660 with an optional group for non-root GUI and CLI use, so
/// every other command is deliberately reachable by that group. `kill` is the
/// only destructive one, so it is restricted to root. `None` (peer credentials
/// unavailable) is not root: this fails closed on purpose.
/// Who sent a command, for the journal. The uid is what the kernel reports for
/// the peer, so it cannot be spoofed by the client; the name is a convenience
/// and falls back to the number when the user is not in passwd.
fn peer_label(uid: Option<u32>) -> String {
    match uid {
        Some(uid) => match nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)) {
            Ok(Some(user)) => format!("uid {uid} ({})", user.name),
            _ => format!("uid {uid}"),
        },
        None => "an unidentified peer".to_string(),
    }
}

fn kill_authorized(peer_uid: Option<u32>) -> bool {
    peer_uid == Some(0)
}

fn handle_connection(
    stream: UnixStream,
    state: &Arc<Mutex<DaemonState>>,
    config: &Arc<RwLock<Config>>,
    baselines: &Arc<RwLock<Baselines>>,
    authority: &dyn Authority,
    load_config: &LoadConfig,
    lifetime: Duration,
) -> std::io::Result<()> {
    let closes_at = Instant::now() + lifetime;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;

    // Read once here: handle_request no longer has the stream to ask. The
    // pidfd is owned for the life of the connection so the borrow the creds
    // hand to the authority stays valid for every command on it.
    let peer_process = peer_pidfd(&stream);
    let creds = peer_creds(&stream, peer_process.as_ref().map(AsFd::as_fd));

    let mut reader = BufReader::new(Deadline {
        stream: &stream,
        until: closes_at,
    });
    let mut buf = Vec::with_capacity(MAX_REQUEST_LINE + 1);

    loop {
        // Deadline guards reads from the socket, not lines already buffered.
        if Instant::now() >= closes_at {
            break;
        }
        match read_request_line(&mut reader, &mut buf) {
            Ok(Line::Request) => {}
            Ok(Line::Closed) => break,
            Ok(Line::TooLong) => {
                let refusal = format!("request longer than {MAX_REQUEST_LINE} bytes");
                let _ = write_response(&stream, &Response::err(refusal.as_str()));
                return Err(io::Error::new(io::ErrorKind::InvalidData, refusal));
            }
            // Silent for IDLE_TIMEOUT, or at the end of its lifetime.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(e) => return Err(e),
        }

        let line =
            std::str::from_utf8(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if line.trim().is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<Request>(line) {
            Ok(req) => handle_request(req, state, config, baselines, creds, authority, load_config),
            Err(e) => Response::err(format!("invalid request: {e}")),
        };
        write_response(&stream, &response)?;
    }

    Ok(())
}

/// The polkit action id for a command that has to authenticate, or `None` for
/// one that never does. `arm` and `enforce` only make the daemon stricter, and
/// `status`, `devices` and `violations` change nothing, so none of them is
/// gated. `kill`
/// keeps its own root-only rule instead.
fn gated_action(req: &Request) -> Option<&'static str> {
    match req {
        Request::Disarm { .. } => Some(ACTION_DISARM),
        Request::Learn { .. } => Some(ACTION_LEARN),
        Request::Reload => Some(ACTION_RELOAD),
        // A zero window only closes an open one, which removes a permission
        // the way revoke does, so it is never gated.
        Request::Pair { window_secs: 0, .. } => None,
        // All three accept hardware, which is the bypass gating disarm was for.
        // Revoking only removes a permission, so it is never gated.
        Request::Pair { .. } | Request::Allow { .. } | Request::AllowLast { .. } => {
            Some(ACTION_ALLOW)
        }
        Request::Status
        | Request::Devices
        | Request::Violations
        | Request::Arm
        | Request::Enforce
        | Request::Revoke { .. }
        | Request::RevokeAll
        | Request::Kill { .. } => None,
    }
}

/// `None` when the command may run, or the refusal to send back.
///
/// Holds no lock while the authority works: the `require_auth` read drops its
/// guard at the end of that statement, and this runs before dispatch, so no
/// handler has taken the state lock yet. A polkit prompt waits on a person, and
/// the poll loop must not wait behind it.
fn authorize(
    req: &Request,
    config: &Arc<RwLock<Config>>,
    creds: Option<PeerCreds<'_>>,
    authority: &dyn Authority,
) -> Option<Response> {
    let action = gated_action(req)?;
    let require_auth = config.read().unwrap().general.require_auth;
    if !require_auth {
        return None;
    }

    let uid = creds.map(|c| c.uid);
    let who = peer_label(uid);
    // Root passes without asking, so `sudo plugkill --disarm` still works on a
    // headless box with no agent to prompt.
    if uid == Some(0) {
        info!("{action} allowed for {who} (root)");
        return None;
    }

    // No pid means no subject to hand the authority, which is a refusal like
    // any other. Anything but an explicit yes is a refusal.
    let Some(PeerCreds {
        uid: caller_uid,
        pid: Some(pid),
        pidfd,
    }) = creds
    else {
        warn!("{action} refused for {who}: no peer pid");
        return Some(Response::err(format!(
            "{AUTH_REQUIRED_ERROR}: the caller cannot be identified"
        )));
    };

    match authority.check(
        action,
        Caller {
            uid: caller_uid,
            pid,
            pidfd,
        },
    ) {
        Authorization::Allowed => {
            info!("{action} authorized for {who} (pid {pid})");
            None
        }
        Authorization::Refused(reason) => {
            warn!("{action} refused for {who} (pid {pid}): {reason}");
            Some(Response::err(format!("{AUTH_REQUIRED_ERROR}: {reason}")))
        }
    }
}

fn handle_request(
    req: Request,
    state: &Arc<Mutex<DaemonState>>,
    config: &Arc<RwLock<Config>>,
    baselines: &Arc<RwLock<Baselines>>,
    creds: Option<PeerCreds<'_>>,
    authority: &dyn Authority,
    load_config: &LoadConfig,
) -> Response {
    if let Some(refusal) = authorize(&req, config, creds, authority) {
        return refusal;
    }

    let peer_uid = creds.map(|c| c.uid);
    let saves = matches!(
        req,
        Request::Disarm { .. }
            | Request::Arm
            | Request::Learn { .. }
            | Request::Enforce
            | Request::Pair { .. }
            | Request::Allow { .. }
            | Request::AllowLast { .. }
            | Request::Revoke { .. }
            | Request::RevokeAll
    );
    let response = match req {
        Request::Status => handle_status(state, config, baselines),
        Request::Devices => handle_devices(config),
        Request::Violations => handle_violations(state),
        Request::Disarm { timeout_secs } => handle_disarm(state, timeout_secs, peer_uid),
        Request::Arm => handle_arm(state, peer_uid),
        Request::Learn { timeout_secs } => handle_learn(state, timeout_secs, peer_uid),
        Request::Enforce => handle_enforce(state, peer_uid),
        Request::Reload => handle_reload(state, load_config, peer_uid),
        Request::Pair {
            window_secs,
            for_secs,
        } => handle_pair(state, window_secs, for_secs, peer_uid),
        Request::Allow { selector, for_secs } => {
            handle_allow(state, &selector, for_secs, peer_uid, DISPLAY_IDENTITY)
        }
        Request::AllowLast { for_secs } => {
            handle_allow_last(state, for_secs, peer_uid, DISPLAY_IDENTITY)
        }
        Request::Revoke { selector } => handle_revoke(state, &selector, peer_uid),
        Request::RevokeAll => handle_revoke_all(state, peer_uid),
        Request::Kill { reason } => handle_kill(state, config, &reason, peer_uid),
    };
    if saves && response.ok {
        answer_after_save(response, state, config, baselines)
    } else {
        response
    }
}

/// A command that changed the state answers once the state file holds the
/// change. A write that fails leaves the command in effect, and the answer
/// says the state is not saved.
fn answer_after_save(
    mut response: Response,
    state: &Arc<Mutex<DaemonState>>,
    config: &Arc<RwLock<Config>>,
    baselines: &Arc<RwLock<Baselines>>,
) -> Response {
    let saved = crate::daemon_state::save(config, baselines, state, BootInstant::now);
    if let Some(data) = response.data.as_mut().and_then(|d| d.as_object_mut()) {
        data.insert("state_saved".into(), saved.is_ok().into());
        if let Err(why) = saved {
            if let Some(message) = data.get("message").and_then(|m| m.as_str()) {
                let message = format!("{message} ({why})");
                data.insert("message".into(), message.into());
            }
            data.insert("state_not_saved_reason".into(), why.into());
        }
    }
    response
}

/// Status spelling of a power reading: lowercase and stable, unlike `Display`.
fn power_state_key(state: PowerState) -> &'static str {
    match state {
        PowerState::Ac => "ac",
        PowerState::Battery => "battery",
        PowerState::Unknown => "unknown",
    }
}

/// Status spelling of a lid reading.
fn lid_state_key(state: LidState) -> &'static str {
    match state {
        LidState::Open => "open",
        LidState::Closed => "closed",
        LidState::Unknown => "unknown",
    }
}

/// The running grace period that fires first, as `status` reports it, or null.
///
/// A disarmed daemon reports none, because its poll loop is not counting. A
/// bus a reload switched off, or to the monitor policy, reports none either,
/// so a grace its checker will never finish cannot show up as a countdown.
fn pending_violation_json(st: &DaemonState, cfg: &Config, now: BootInstant) -> serde_json::Value {
    if !st.armed {
        return serde_json::Value::Null;
    }
    let counts = |bus: &str| match bus {
        "power" => cfg.general.watch_power && cfg.power.policy != PowerPolicy::Monitor,
        "network" => cfg.general.watch_network && cfg.network.policy != NetworkPolicy::Monitor,
        "lid" => cfg.general.watch_lid && cfg.lid.policy != LidPolicy::Monitor,
        _ => false,
    };
    match st.soonest_grace(counts) {
        Some((bus, grace)) => {
            let left = grace.until.saturating_duration_since(now);
            // Round up, so the last second before the deadline reads 1, not 0.
            let secs_left = left.as_millis().div_ceil(1000) as u64;
            serde_json::json!({"bus": bus, "reason": grace.reason, "secs_left": secs_left})
        }
        None => serde_json::Value::Null,
    }
}

/// How many links the daemon counts as down: the interfaces that were Up in
/// the baseline and now read Down or are gone, which is exactly what
/// `detect_link_down` fires on. Absolute counting would report a built-in port
/// that has never had a cable in it, which is no violation and never will be.
/// With no baseline captured yet, nothing is being compared, so nothing is down.
fn links_down(
    current: &network::NetworkSnapshot,
    baseline: Option<&network::NetworkSnapshot>,
) -> usize {
    baseline.map_or(0, |bl| {
        bl.interfaces()
            .iter()
            .filter(|&(iface, &state)| {
                state == LinkState::Up
                    && matches!(
                        current.interfaces().get(iface),
                        Some(LinkState::Down) | None
                    )
            })
            .count()
    })
}

/// For each bus in `ipc::BUSES` order: whether the config switches it on, and
/// whether its policy is `monitor`. USB, Thunderbolt and SD card have no
/// policy: a change there is always a violation.
pub(crate) fn bus_flags(cfg: &Config) -> [(bool, bool); ipc::BUSES.len()] {
    let g = &cfg.general;
    [
        (g.watch_usb, false),
        (g.watch_thunderbolt, false),
        (g.watch_sdcard, false),
        (g.watch_power, cfg.power.policy == PowerPolicy::Monitor),
        (
            g.watch_network,
            cfg.network.policy == NetworkPolicy::Monitor,
        ),
        (g.watch_lid, cfg.lid.policy == LidPolicy::Monitor),
        (g.watch_pci, cfg.pci.policy == PciPolicy::Monitor),
        (
            g.watch_display,
            cfg.display.policy == DisplayPolicy::Monitor,
        ),
    ]
}

/// What each bus in `ipc::BUSES` order is doing. A bus with no baseline is
/// compared against nothing, whatever its policy, so that wins over
/// `monitor_only`.
pub(crate) fn bus_states(cfg: &Config, bl: &Baselines) -> [BusState; ipc::BUSES.len()] {
    let baselined = [
        bl.usb.is_some(),
        bl.thunderbolt.is_some(),
        bl.sdcard.is_some(),
        bl.power.is_some(),
        bl.network.is_some(),
        bl.lid.is_some(),
        bl.pci.is_some(),
        bl.display.is_some(),
    ];
    let mut states = [BusState::Off; ipc::BUSES.len()];
    for (i, (on, monitor)) in bus_flags(cfg).into_iter().enumerate() {
        states[i] = match (on, baselined[i], monitor) {
            (false, _, _) => BusState::Off,
            (true, false, _) => BusState::NoBaseline,
            (true, true, true) => BusState::MonitorOnly,
            (true, true, false) => BusState::Watching,
        };
    }
    states
}

/// What the `status` reply reads besides the config and the baselines, to
/// tell a power or lid check that cannot kill right now from one that can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CheckFacts {
    /// `power::reports_mains_supply()` at this request. None when it was not
    /// read because power was off at the time.
    pub(crate) mains_supply: Option<bool>,
    /// `power_unplug_at` is set.
    pub(crate) power_unplug_recorded: bool,
    /// `lid_close_at` is set.
    pub(crate) lid_close_recorded: bool,
}

impl CheckFacts {
    pub(crate) fn of(st: &DaemonState, mains_supply: Option<bool>) -> CheckFacts {
        CheckFacts {
            mains_supply,
            power_unplug_recorded: st.power_unplug_at.is_some(),
            lid_close_recorded: st.lid_close_at.is_some(),
        }
    }

    /// An AC supply to read, and no unplug or close time recorded.
    #[cfg(test)]
    pub(crate) const NONE_RECORDED: CheckFacts = CheckFacts {
        mains_supply: Some(true),
        power_unplug_recorded: false,
        lid_close_recorded: false,
    };
}

fn bus_index(watching_key: &str) -> usize {
    ipc::BUSES
        .iter()
        .position(|(key, _)| *key == watching_key)
        .expect("the key is in ipc::BUSES")
}

/// `bus_states` with the two states only the `status` reply shows. Power
/// reads `blind` when pulling the charger cannot be seen: with no AC supply
/// to read and no unplug time, `check_power_violation_with` never counts the
/// machine as on battery. Power reads `waiting` on a battery or unknown
/// baseline, and the lid on an unknown baseline or on a closed one with no
/// close time: each check starts only when a poll reads AC, or the lid open.
/// Only a bus that reads `watching` can change, so the policy comes in
/// through `states`.
pub(crate) fn reported_bus_states(
    mut states: [BusState; ipc::BUSES.len()],
    bl: &Baselines,
    facts: CheckFacts,
) -> [BusState; ipc::BUSES.len()] {
    let power = bus_index("power_watching");
    if states[power] == BusState::Watching {
        if facts.mains_supply == Some(false) && !facts.power_unplug_recorded {
            states[power] = BusState::Blind;
        } else if matches!(bl.power, Some(PowerState::Battery | PowerState::Unknown)) {
            states[power] = BusState::Waiting;
        }
    }
    let lid = bus_index("lid_watching");
    if states[lid] == BusState::Watching
        && match bl.lid {
            Some(LidState::Closed) => !facts.lid_close_recorded,
            Some(LidState::Unknown) => true,
            Some(LidState::Open) | None => false,
        }
    {
        states[lid] = BusState::Waiting;
    }
    states
}

/// `reported_bus_states` as the `status` response carries it.
pub(crate) fn bus_states_json(
    cfg: &Config,
    bl: &Baselines,
    facts: CheckFacts,
) -> serde_json::Value {
    ipc::BUSES
        .iter()
        .zip(reported_bus_states(bus_states(cfg, bl), bl, facts))
        .map(|((key, _), state)| {
            (
                ipc::bus_state_key(key).to_string(),
                serde_json::Value::from(state.as_str()),
            )
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// The buses the config switches on with policy `monitor`, by label.
pub(crate) fn monitor_only_buses(cfg: &Config) -> Vec<&'static str> {
    ipc::BUSES
        .iter()
        .zip(bus_flags(cfg))
        .filter(|&(_, (on, monitor))| on && monitor)
        .map(|((_, label), _)| *label)
        .collect()
}

fn handle_status(
    state: &Arc<Mutex<DaemonState>>,
    config: &Arc<RwLock<Config>>,
    baselines: &Arc<RwLock<Baselines>>,
) -> Response {
    handle_status_with(
        state,
        config,
        baselines,
        power::read_power_state,
        power::reports_mains_supply,
    )
}

/// `handle_status` with the two power reads handed in.
fn handle_status_with(
    state: &Arc<Mutex<DaemonState>>,
    config: &Arc<RwLock<Config>>,
    baselines: &Arc<RwLock<Baselines>>,
    read_power: impl FnOnce() -> PowerState,
    read_mains: impl FnOnce() -> bool,
) -> Response {
    // Live readings come first, with no lock held: reading the lid can wait on
    // logind, and the poll loop must not stall behind a status request.
    let (watch_power, watch_lid, watch_network, iface_filter) = {
        let cfg = config.read().unwrap();
        (
            cfg.general.watch_power,
            cfg.general.watch_lid,
            cfg.general.watch_network,
            cfg.network.interfaces.clone(),
        )
    };
    let power_state = watch_power.then(|| power_state_key(read_power()));
    let lid_state = watch_lid.then(|| lid_state_key(lid::read_lid_state()));
    let network_now = watch_network.then(|| network::enumerate_interfaces(&iface_filter));
    let mains_supply = watch_power.then(read_mains);

    // Global lock order is config, then baselines, then state. Every other
    // site takes them this way: the poll loop holds config and baselines while
    // `capture_baselines` locks state inside its power, network and lid
    // branches. Acquiring state first here deadlocks that capture against a
    // relay `status` poll, which leaves the poll thread holding the baselines
    // write guard while systemd still sees a healthy process. Keep this order.
    let cfg = config.read().unwrap();
    let bl = baselines.read().unwrap();
    let st = state.lock().unwrap();

    let uptime_secs = st.started_at.elapsed().as_secs();
    let now = BootInstant::now();
    let disarm_remaining_secs = st
        .disarm_until
        .map(|deadline| deadline.saturating_duration_since(now).as_secs());
    let learn_remaining_secs = st
        .learn_until
        .map(|deadline| deadline.saturating_duration_since(now).as_secs());

    let usb_devices = bl.usb.as_ref().map(|s| s.len()).unwrap_or(0);
    let thunderbolt_devices = bl.thunderbolt.as_ref().map(|s| s.len()).unwrap_or(0);
    let sdcard_devices = bl.sdcard.as_ref().map(|s| s.len()).unwrap_or(0);
    let pci_devices = bl.pci.as_ref().map(|s| s.len()).unwrap_or(0);

    let network_links_down = network_now
        .as_ref()
        .map(|now| links_down(now, bl.network.as_ref()));

    let last_poll_ms_ago = st.last_poll.map(|t| t.elapsed().as_millis() as u64);
    let pending_violation = pending_violation_json(&st, &cfg, now);
    let allowances = allowances_json(&st.allowances, now);
    let pairing_window_secs_left = st
        .pairing
        .as_ref()
        .map(|w| w.until.saturating_duration_since(now).as_secs());
    let not_saved = st.not_saved();
    let facts = CheckFacts::of(&st, mains_supply);

    Response::ok(serde_json::json!({
        "armed": st.armed,
        "mode": st.mode.to_string(),
        "uptime_secs": uptime_secs,
        "disarm_remaining_secs": disarm_remaining_secs,
        "learn_remaining_secs": learn_remaining_secs,
        "usb_devices": usb_devices,
        "thunderbolt_devices": thunderbolt_devices,
        "sdcard_devices": sdcard_devices,
        "pci_devices": pci_devices,
        "usb_watching": cfg.general.watch_usb,
        "thunderbolt_watching": cfg.general.watch_thunderbolt,
        "sdcard_watching": cfg.general.watch_sdcard,
        "power_watching": cfg.general.watch_power,
        "network_watching": cfg.general.watch_network,
        "lid_watching": cfg.general.watch_lid,
        "pci_watching": cfg.general.watch_pci,
        "display_watching": cfg.general.watch_display,
        "bus_states": bus_states_json(&cfg, &bl, facts),
        "violations_logged": st.violations_logged,
        "last_poll_ms_ago": last_poll_ms_ago,
        "dry_run": cfg.general.dry_run,
        "sleep_ms": cfg.general.sleep_ms,
        "kill_started": crate::kill::kill_started(),
        "pending_violation": pending_violation,
        "power_state": power_state,
        "lid_state": lid_state,
        "network_links_down": network_links_down,
        "allowances": allowances,
        "pairing_window_secs_left": pairing_window_secs_left,
        // The file this daemon actually loaded, so a client reads the same one
        // rather than guessing a default. Empty when nothing set it.
        "config_path": st.config_path.display().to_string(),
        "state_saved": not_saved.is_none(),
        "state_not_saved_reason": not_saved,
        "state_start": st.start_load().key(),
        "state_start_reason": st.start_load().reason(),
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// The remembered violations, newest first, each marked with whether the last
/// pass found it, and for each bus the number of changes the last pass did not
/// list. A read: it takes the state lock, copies, and changes nothing.
fn handle_violations(state: &Arc<Mutex<DaemonState>>) -> Response {
    let st = state.lock().unwrap();
    let violations: Vec<serde_json::Value> = st
        .violations()
        .map(|(at, v)| {
            serde_json::json!({
                "at_unix": at,
                "bus": v.bus,
                // Null for an event with nothing to identify: a lid close, a
                // power unplug. A row with one can be whitelisted or allowed.
                "selector": v.id.as_ref().map(|id| id.selector()),
                // Device-supplied, so scrubbed and capped like a device
                // table line: a client draws it as one row.
                "name": v.name.as_deref().map(one_line),
                "message": one_message(&v.description),
                "standing": st.stands(v),
                "appeared": v.appeared,
            })
        })
        .collect();
    let not_listed: serde_json::Map<String, serde_json::Value> = st
        .unlisted
        .iter()
        .map(|&(bus, count)| (bus.to_string(), count.into()))
        .collect();
    Response::ok(serde_json::json!({
        "violations": violations,
        "not_listed": not_listed,
    }))
}

/// How many entries a bus reports before the rest are only counted.
const MAX_ENTRIES: usize = 12;

/// How long one entry may be. A device names itself, so the name is as long
/// and as strange as its descriptor says.
const MAX_LINE: usize = 80;

/// How long a violation message may be. Not `MAX_LINE`: that sizes a device
/// table row, and an enumeration failure spends its first 65 characters on the
/// prefix before it gets to the cause. The 50-entry history caps the reply.
const MAX_MESSAGE: usize = 512;

/// Same control-character scrub as `one_line`, with room for the cause.
fn one_message(description: &str) -> String {
    description
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_MESSAGE)
        .collect()
}

/// One entry is one short line. Device-supplied names reach us straight from
/// sysfs, and a client renders these lines one per row, so a name carrying a
/// newline would show up as an extra device that does not exist.
fn one_line(entry: &str) -> String {
    entry
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LINE)
        .collect()
}

/// One entry of a bus: the line a client shows, and the topology path the
/// device sits at. The path is absent for a bus that has no topology, and for
/// a device whose path could not be read.
type Entry = (String, Option<String>);

/// An entry with no topology, for the buses that are a single reading.
fn flat(text: impl Into<String>) -> Entry {
    (text.into(), None)
}

/// Where a PCI device sits, as the bridges above it: `/sys/bus/pci/devices`
/// is a flat directory of links, and the link target is the tree. A device
/// whose link cannot be read reports no path and renders as a root.
fn pci_path(address: &str) -> Option<String> {
    let link = std::fs::read_link(format!("/sys/bus/pci/devices/{address}")).ok()?;
    pci_topology(&link)
}

/// The part of a sysfs device link that is the topology: everything under
/// `devices/`, so `../../../devices/pci0000:00/0000:00:1c.0/0000:01:00.0`
/// becomes `pci0000:00/0000:00:1c.0/0000:01:00.0` and the bridge above it is
/// a prefix a client can nest on.
fn pci_topology(link: &Path) -> Option<String> {
    let mut parts = link.components().map(|c| c.as_os_str().to_str());
    parts.find(|c| *c == Some("devices"))?;
    let rest: Option<Vec<&str>> = parts.collect();
    let rest = rest?;
    if rest.is_empty() {
        return None;
    }
    Some(rest.join("/"))
}

/// One bus of a `devices` response: sorted, capped, and the dropped count.
/// Sorting keeps repeated calls stable, so a client's list does not reshuffle.
/// It is sorted by text, not by path: a client that nests rebuilds the order
/// it wants from the paths anyway.
fn bus_json(watched: bool, mut entries: Vec<Entry>) -> serde_json::Value {
    for (text, path) in &mut entries {
        *text = one_line(text);
        *path = path.as_deref().map(one_line).filter(|p| !p.is_empty());
    }
    entries.sort();
    let more = entries.len().saturating_sub(MAX_ENTRIES);
    entries.truncate(MAX_ENTRIES);
    let entries: Vec<serde_json::Value> = entries
        .into_iter()
        .map(|(text, path)| match path {
            Some(p) => serde_json::json!({"text": text, "path": p}),
            None => serde_json::json!({"text": text}),
        })
        .collect();
    serde_json::json!({"watched": watched, "entries": entries, "more": more})
}

/// `"<id> <name>"`, or the bare id when nothing names the device.
fn entry_line(id: String, name: Option<&str>) -> String {
    match name.filter(|n| !n.is_empty()) {
        Some(n) => format!("{id} {n}"),
        None => id,
    }
}

/// Entries for one enumerated bus. An unwatched bus reports nothing, and so
/// does one that cannot be read: a single failing bus must not fail the whole
/// response.
fn bus_entries<T, E: std::fmt::Display>(
    watched: bool,
    bus: &str,
    enumerate: impl FnOnce() -> Result<Vec<T>, E>,
    line: impl Fn(&T) -> Entry,
) -> Vec<Entry> {
    if !watched {
        return Vec::new();
    }
    match enumerate() {
        Ok(items) => items.iter().map(line).collect(),
        Err(e) => {
            // Debug, not warn: a machine without a Thunderbolt controller or an
            // MMC host fails here on every walk, and the dashboard asks every
            // two seconds. A bus that is present but broken is already warned
            // about once at baseline capture and logged as a violation.
            debug!("devices: cannot enumerate {bus}: {e}");
            Vec::new()
        }
    }
}

/// Serial numbers are left out on purpose: they identify the exact unit and
/// this line crosses a socket. The vendor:product pair does not.
fn usb_line(dev: &UsbDeviceInfo) -> String {
    entry_line(
        format!("{}:{}", dev.vendor_id, dev.product_id),
        dev.product.as_deref().or(dev.manufacturer.as_deref()),
    )
}

/// Same shape as `usb_line`. The `unique_id` UUID is a per-unit id, so it is
/// left out for the same reason a USB serial is.
fn thunderbolt_line(dev: &ThunderboltDeviceInfo) -> String {
    entry_line(
        format!("{}:{}", dev.vendor_id, dev.device_id),
        dev.device_name.as_deref().or(dev.vendor_name.as_deref()),
    )
}

/// Same shape again. A card is keyed by serial and its CID embeds that serial,
/// so the id here is the manufacturer/OEM pair instead.
fn sdcard_line(dev: &SdCardDeviceInfo) -> String {
    entry_line(
        format!(
            "{}:{}",
            dev.manfid.as_deref().unwrap_or("?"),
            dev.oemid.as_deref().unwrap_or("?")
        ),
        dev.name.as_deref().or(dev.card_type.as_deref()),
    )
}

/// The one entry the power bus reports.
fn power_line(state: PowerState) -> &'static str {
    match state {
        PowerState::Ac => "on AC",
        PowerState::Battery => "on battery",
        PowerState::Unknown => "unknown",
    }
}

/// What each bus currently sees, so a client can show the devices behind a bus
/// instead of only its on/off flag. `watched` is the same flag `status` reports
/// as `<key>_watching`.
///
/// Like `handle_status`, every enumeration and live reading happens with no
/// lock held: reading the lid can wait on logind, and the poll loop must not
/// stall behind a devices request. Nothing here needs the daemon state, so the
/// state lock is never taken at all.
fn handle_devices(config: &Arc<RwLock<Config>>) -> Response {
    let (general, iface_filter, display_ignore) = {
        let cfg = config.read().unwrap();
        (
            cfg.general.clone(),
            cfg.network.interfaces.clone(),
            cfg.display.ignore.clone(),
        )
    };

    let usb_entries = bus_entries(
        general.watch_usb,
        "USB",
        usb::enumerate_devices_detailed,
        |d| (usb_line(d), d.port.clone()),
    );
    let thunderbolt_entries = bus_entries(
        general.watch_thunderbolt,
        "Thunderbolt",
        thunderbolt::enumerate_thunderbolt_devices_detailed,
        |d| (thunderbolt_line(d), d.port.clone()),
    );
    let sdcard_entries = bus_entries(
        general.watch_sdcard,
        "SD card",
        sdcard::enumerate_sdcard_devices_detailed,
        |d| flat(sdcard_line(d)),
    );
    let pci_entries = bus_entries(
        general.watch_pci,
        "PCI",
        // Unfiltered by `pci.ignore`: that list says which addresses do not
        // kill, not which exist. Dropping them here left a client unable to
        // tell an ignored card from an absent one.
        || {
            pci::enumerate_pci(&[], &std::collections::HashSet::new())
                .map(|s| s.devices().iter().cloned().collect::<Vec<_>>())
        },
        // A PCI address is an identity, not a topology: the bridge a device
        // sits behind is only in the sysfs link, so the path comes from there.
        |a: &String| (a.clone(), pci_path(a)),
    );

    let network_entries: Vec<Entry> = if general.watch_network {
        network::enumerate_interfaces(&iface_filter)
            .interfaces()
            .iter()
            .map(|(iface, state)| flat(format!("{iface}: {state}")))
            .collect()
    } else {
        Vec::new()
    };
    let power_entries: Vec<Entry> = if general.watch_power {
        vec![flat(power_line(power::read_power_state()))]
    } else {
        Vec::new()
    };
    let lid_entries: Vec<Entry> = if general.watch_lid {
        vec![flat(lid_state_key(lid::read_lid_state()))]
    } else {
        Vec::new()
    };
    let display_entries: Vec<Entry> = if general.watch_display {
        display::watched_connectors(&display_ignore)
            .into_iter()
            .map(flat)
            .collect()
    } else {
        Vec::new()
    };

    Response::ok(serde_json::json!({"buses": {
        "usb": bus_json(general.watch_usb, usb_entries),
        "thunderbolt": bus_json(general.watch_thunderbolt, thunderbolt_entries),
        "sdcard": bus_json(general.watch_sdcard, sdcard_entries),
        "power": bus_json(general.watch_power, power_entries),
        "network": bus_json(general.watch_network, network_entries),
        "lid": bus_json(general.watch_lid, lid_entries),
        "pci": bus_json(general.watch_pci, pci_entries),
        "display": bus_json(general.watch_display, display_entries),
    }}))
}

fn handle_disarm(
    state: &Arc<Mutex<DaemonState>>,
    timeout_secs: u64,
    peer_uid: Option<u32>,
) -> Response {
    if timeout_secs == 0 {
        return Response::err("timeout_secs must be > 0");
    }

    const MAX_DISARM_SECS: u64 = 3600;
    if timeout_secs > MAX_DISARM_SECS {
        return Response::err(format!(
            "timeout_secs must be <= {MAX_DISARM_SECS} (1 hour)"
        ));
    }

    let Some(until) = BootInstant::now().checked_add(Duration::from_secs(timeout_secs)) else {
        return Response::err("timeout_secs does not fit on the clock");
    };
    let mut st = state.lock().unwrap();
    st.armed = false;
    st.disarm_until = Some(until);
    info!(
        "daemon disarmed for {} by {}",
        format_duration(timeout_secs),
        peer_label(peer_uid)
    );

    Response::ok(serde_json::json!({
        "message": format!("disarmed for {}", format_duration(timeout_secs)),
        "disarm_until_secs": timeout_secs,
    }))
}

fn handle_arm(state: &Arc<Mutex<DaemonState>>, peer_uid: Option<u32>) -> Response {
    let mut st = state.lock().unwrap();
    // Only a disarmed -> armed transition re-baselines and restarts the stall
    // clock. `arm` is ungated, so an arm on an already-armed daemon must not
    // re-capture, which would bless hardware or cancel a running grace, nor
    // touch `last_poll`, which would hide a stalled loop, with no
    // authentication. `armed` is cleared only by the gated disarm, so being
    // disarmed here means someone already authenticated.
    if st.armed {
        st.disarm_until = None;
        info!(
            "daemon already armed, nothing to do for {}",
            peer_label(peer_uid)
        );
        return Response::ok(serde_json::json!({
            "message": "already armed",
        }));
    }
    st.rearm();
    info!(
        "daemon armed by {} (baselines will be re-captured)",
        peer_label(peer_uid)
    );

    Response::ok(serde_json::json!({
        "message": "armed (baselines will be re-captured on next poll)",
    }))
}

/// The learn mode cap, the same hour disarm has.
const MAX_LEARN_SECS: u64 = 3600;

/// `timeout_secs` for `learn`, or the refusal. The CLI checks `--learn` with
/// this too, so it refuses the same values before it sends them.
pub(crate) fn check_learn_secs(secs: u64) -> Result<u64, String> {
    if secs == 0 {
        return Err("timeout_secs must be > 0".to_string());
    }
    if secs > MAX_LEARN_SECS {
        return Err(format!("timeout_secs must be <= {MAX_LEARN_SECS} (1 hour)"));
    }
    Ok(secs)
}

/// Learn mode for `timeout_secs`, or for the whole hour without one. A second
/// `learn` sets a new deadline, the way a second `disarm` does.
fn handle_learn(
    state: &Arc<Mutex<DaemonState>>,
    timeout_secs: Option<u64>,
    peer_uid: Option<u32>,
) -> Response {
    let secs = match timeout_secs.map_or(Ok(MAX_LEARN_SECS), check_learn_secs) {
        Ok(secs) => secs,
        Err(refusal) => return Response::err(refusal),
    };
    let Some(until) = BootInstant::now().checked_add(Duration::from_secs(secs)) else {
        return Response::err("timeout_secs does not fit on the clock");
    };

    let mut st = state.lock().unwrap();
    // A deadline here would end the learn mode root started with
    // --learn-mode, and the daemon would be enforcing an hour later.
    if st.mode == DaemonMode::Learn && st.learn_until.is_none() {
        info!(
            "already in learning mode with no time limit, nothing to do for {}",
            peer_label(peer_uid)
        );
        return Response::ok(serde_json::json!({
            "message": "already in learning mode with no time limit (started with --learn-mode)",
        }));
    }
    st.mode = DaemonMode::Learn;
    st.learn_until = Some(until);
    info!(
        "switched to learning mode for {} by {}",
        format_duration(secs),
        peer_label(peer_uid)
    );

    Response::ok(serde_json::json!({
        "message": format!(
            "switched to learning mode for {}, then new baselines and enforce mode",
            format_duration(secs)
        ),
        "learn_until_secs": secs,
    }))
}

fn handle_enforce(state: &Arc<Mutex<DaemonState>>, peer_uid: Option<u32>) -> Response {
    let mut st = state.lock().unwrap();
    st.enforce();
    info!("switched to enforce mode by {}", peer_label(peer_uid));

    Response::ok(serde_json::json!({
        "message": "switched to enforce mode",
    }))
}

fn handle_reload(
    state: &Arc<Mutex<DaemonState>>,
    load_config: &LoadConfig,
    peer_uid: Option<u32>,
) -> Response {
    // The poll loop loads the file again and can only log a failure, so the
    // client hears about one here, before anything is scheduled.
    if let Err(e) = load_config() {
        error!(
            "config reload requested by {} failed: {e}",
            peer_label(peer_uid)
        );
        // The loader's message can quote a line of the file, which is
        // normally readable by root alone.
        let reason = if peer_uid == Some(0) {
            e.to_string()
        } else {
            "the config file does not load, see the daemon log".to_string()
        };
        return Response::err(format!(
            "not reloaded, the running config is unchanged: {reason}"
        ));
    }
    state.lock().unwrap().reload_pending = true;
    info!("configuration reload scheduled by {}", peer_label(peer_uid));

    Response::ok(serde_json::json!({
        "message": "reload scheduled",
    }))
}

/// The pairing window cap, the same hour disarm has.
const MAX_PAIR_SECS: u64 = 3600;

/// The longest expiry `--for` may set.
const MAX_FOR_SECS: u64 = 30 * 24 * 3600;

/// `window_secs`, or the refusal. The CLI checks `--pair` with this too, so
/// it refuses the same values before it sends them.
pub(crate) fn check_window_secs(secs: u64) -> Result<u64, String> {
    if secs > MAX_PAIR_SECS {
        return Err(format!("window_secs must be <= {MAX_PAIR_SECS} (1 hour)"));
    }
    Ok(secs)
}

/// `for_secs`, or the refusal. Shared with the CLI the same way. Zero would
/// grant something already expired.
pub(crate) fn check_for_secs(secs: u64) -> Result<u64, String> {
    if secs == 0 {
        return Err("for_secs must be > 0".to_string());
    }
    if secs > MAX_FOR_SECS {
        return Err(format!("for_secs must be <= {MAX_FOR_SECS} (30 days)"));
    }
    Ok(secs)
}

/// Whether this platform reports which monitor is attached. FreeBSD reports a
/// display event counter with no connector data, so a display allowance could
/// never match there.
pub(crate) const DISPLAY_IDENTITY: bool = cfg!(target_os = "linux");

/// The refusal for a display allowance on a platform that cannot identify a
/// monitor, or None for anything that can be allowed. Also the guard the
/// poll loop uses before it admits a paired device.
pub(crate) fn display_limit(id: &DeviceRef, has_identity: bool) -> Option<String> {
    (matches!(id, DeviceRef::Display(_)) && !has_identity).then(|| {
        "this platform reports a display event counter with no connector data, \
         so a monitor cannot be identified and a display cannot be allowed"
            .to_string()
    })
}

/// `--for`, as an expiry.
fn ttl(for_secs: Option<u64>) -> Result<Option<Duration>, Response> {
    for_secs
        .map(|secs| check_for_secs(secs).map(Duration::from_secs))
        .transpose()
        .map_err(Response::err)
}

/// `" (Kingston DataTraveler)"`, or nothing when no name is known.
fn named(name: &Option<String>) -> String {
    name.as_deref().map_or(String::new(), |n| format!(" ({n})"))
}

/// The active allowances as `status` reports them.
fn allowances_json(table: &AllowanceTable, now: BootInstant) -> serde_json::Value {
    table
        .active(now)
        .map(|a| {
            serde_json::json!({
                "selector": a.id.selector(),
                "bus": a.id.bus(),
                "name": a.name.as_deref().map(one_line),
                "granted_by": a.granted_by.as_str(),
                "age_secs": a.age(now).as_secs(),
                // Rounded up, like a pending grace: the last second before
                // an allowance lapses reads 1 rather than 0.
                "expires_in_secs": a.expires_in(now).map(|d| d.as_millis().div_ceil(1000) as u64),
            })
        })
        .collect()
}

/// Open a pairing window. A second `pair` replaces the deadline rather than
/// stacking, and 0 closes an open window. What the window admits is the
/// poll loop's business: it closes the window on the first admission.
fn handle_pair(
    state: &Arc<Mutex<DaemonState>>,
    window_secs: u64,
    for_secs: Option<u64>,
    peer_uid: Option<u32>,
) -> Response {
    if let Err(refusal) = check_window_secs(window_secs) {
        return Response::err(refusal);
    }
    let ttl = match ttl(for_secs) {
        Ok(ttl) => ttl,
        Err(refusal) => return refusal,
    };

    let mut st = state.lock().unwrap();
    if window_secs == 0 {
        let was_open = st.pairing.take().is_some();
        info!("pairing window closed by {}", peer_label(peer_uid));
        return Response::ok(serde_json::json!({
            "message": if was_open { "pairing window closed" } else { "no pairing window was open" },
            "window_secs": 0,
        }));
    }

    // A window could only meet a full table, which admits nothing.
    if st.allowances.is_full() {
        return Response::err(format!(
            "no pairing window opened: {}",
            plugkill_core::allowances::TableFull
        ));
    }
    let Some(until) = BootInstant::now().checked_add(Duration::from_secs(window_secs)) else {
        return Response::err("window_secs does not fit on the clock");
    };
    // A device admitted at the last moment of the window must still get an
    // expiry, so refuse here rather than at admission.
    if ttl.is_some_and(|d| until.checked_add(d).is_none()) {
        return Response::err("for_secs does not fit on the clock");
    }
    st.pairing = Some(PairingWindow { until, ttl });
    info!(
        "pairing window open for {} by {}",
        format_duration(window_secs),
        peer_label(peer_uid)
    );
    Response::ok(serde_json::json!({
        "message": format!("pairing window open for {}", format_duration(window_secs)),
        "window_secs": window_secs,
    }))
}

/// Add a promoted allowance for `id`, named `name`, and answer with its
/// selector. `how` says in the log how the device was chosen.
fn promote(
    st: &mut DaemonState,
    id: DeviceRef,
    name: Option<String>,
    ttl: Option<Duration>,
    has_identity: bool,
    how: &str,
    peer_uid: Option<u32>,
) -> Response {
    if let Some(refusal) = display_limit(&id, has_identity) {
        return Response::err(refusal);
    }
    let selector = id.selector();
    let allowance = match Allowance::new(id, Grant::Promoted, BootInstant::now(), ttl) {
        Ok(allowance) => allowance.with_name(name.clone()),
        Err(e) => return Response::err(e),
    };
    if let Err(e) = st.allowances.add(allowance) {
        return Response::err(format!("{} not allowed: {e}", escaped(&selector)));
    }
    info!(
        "allowed {selector}{} {how}, asked for by {}",
        named(&name),
        peer_label(peer_uid)
    );
    Response::ok(serde_json::json!({
        "message": format!("allowed {selector}"),
        "selector": selector,
    }))
}

/// What a selector as the client typed it fits.
enum Fit<T> {
    Nothing,
    One(T),
    Several,
}

/// The item of `items` that the selector `typed` means, with its device: the
/// first whose device it names by the exact value or whose selector prints as
/// `typed`. Nothing is decoded, `typed` is held against what `escaped` makes
/// of each selector. `escaped` leaves a backslash as it is, so two selectors
/// can print alike, and text that fits two devices is `Several`, also when it
/// names one of them by the exact value.
fn fit<'a, T>(
    typed: &str,
    items: impl IntoIterator<Item = &'a T>,
    id_of: impl Fn(&'a T) -> Option<&'a DeviceRef>,
) -> Fit<(&'a T, &'a DeviceRef)> {
    let exact = typed.parse::<DeviceRef>().ok();
    let mut found: Option<(&T, &DeviceRef)> = None;
    for item in items {
        let Some(id) = id_of(item) else {
            continue;
        };
        if exact.as_ref() != Some(id) && escaped(&id.selector()) != typed {
            continue;
        }
        match found {
            Some((_, first)) if first != id => return Fit::Several,
            Some(_) => {}
            None => found = Some((item, id)),
        }
    }
    found.map_or(Fit::Nothing, Fit::One)
}

/// Allow the device an entry of the violation history names, with
/// `selector` as the client typed it. The newest entry for the device has to
/// be an appearance, since an allowance covers a device that is plugged in.
/// Refused when no entry names it and when the text fits the entries of two
/// devices. `has_identity` as for `handle_allow_last`.
pub(crate) fn handle_allow(
    state: &Arc<Mutex<DaemonState>>,
    selector: &str,
    for_secs: Option<u64>,
    peer_uid: Option<u32>,
    has_identity: bool,
) -> Response {
    let ttl = match ttl(for_secs) {
        Ok(ttl) => ttl,
        Err(refusal) => return refusal,
    };

    let mut st = state.lock().unwrap();
    // Newest first, so the entry that fits is the newest for its device.
    let entries = st.violations().map(|(_, v)| v);
    let (newest, id) = match fit(selector, entries, |v| v.id.as_ref()) {
        Fit::One((newest, id)) => (newest, id.clone()),
        Fit::Several => {
            return Response::err(format!(
                "nothing allowed: {} fits more than one device in the violation history, \
                 as two selectors can print alike. The settings window and the tray send \
                 the exact selector",
                escaped(selector)
            ));
        }
        Fit::Nothing => {
            return Response::err(match selector.parse::<DeviceRef>() {
                Err(e) => escaped(&e).into_owned(),
                Ok(_) => format!(
                    "nothing allowed: no entry of the violation history names {}. \
                     --violations lists what was recorded",
                    escaped(selector)
                ),
            });
        }
    };
    if !newest.appeared {
        return Response::err(format!(
            "{} not allowed: it was removed, and an allowance covers a device that is plugged in",
            escaped(&id.selector())
        ));
    }
    let name = newest.name.clone();
    promote(
        &mut st,
        id,
        name,
        ttl,
        has_identity,
        "from the violation history",
        peer_uid,
    )
}

/// The refusal of `allow_last` when no device stands.
const NONE_STANDS: &str = "nothing allowed: no device stands. --violations lists what was \
                           recorded, and --allow <selector> allows a device from that list";

/// Whether a violation on `bus` can name a device. A power, network or lid
/// violation is an event.
fn is_device_bus(bus: &str) -> bool {
    !matches!(bus, "power" | "network" | "lid")
}

/// Allow the one device that stands: the last pass found it, it has an ID
/// and it appeared. Refused with the selectors when several stand or when
/// the last pass did not list every change on a device bus, and refused
/// when none stands, since then it is not clear which device is meant.
/// `has_identity` is `DISPLAY_IDENTITY` at the dispatch site; it is a
/// parameter so the refusal a non-Linux build takes is reachable from a test
/// on any host.
pub(crate) fn handle_allow_last(
    state: &Arc<Mutex<DaemonState>>,
    for_secs: Option<u64>,
    peer_uid: Option<u32>,
    has_identity: bool,
) -> Response {
    let ttl = match ttl(for_secs) {
        Ok(ttl) => ttl,
        Err(refusal) => return refusal,
    };

    let mut st = state.lock().unwrap();
    let standing = st.standing_devices();
    let not_listed: usize = st
        .unlisted
        .iter()
        .filter(|(bus, _)| is_device_bus(bus))
        .map(|&(_, count)| count)
        .sum();
    let (id, name) = match standing.as_slice() {
        [] if not_listed == 0 => return Response::err(NONE_STANDS),
        [(id, Some(entry))] if not_listed == 0 => ((*id).clone(), entry.name.clone()),
        [(id, None)] if not_listed == 0 => {
            return Response::err(format!(
                "{} not allowed: it stands, but its entry has left the violation history, \
                 so nothing says that it appeared",
                escaped(&id.selector())
            ));
        }
        _ => return Response::err(unclear(&standing, not_listed)),
    };
    promote(
        &mut st,
        id,
        name,
        ttl,
        has_identity,
        "as the one device that stands",
        peer_uid,
    )
}

/// The refusal of `allow_last` when more than one device may be meant.
fn unclear(standing: &[(&DeviceRef, Option<&Violation>)], not_listed: usize) -> String {
    let mut why = Vec::new();
    if !standing.is_empty() {
        let selectors: Vec<String> = standing
            .iter()
            .map(|(id, _)| escaped(&id.selector()).into_owned())
            .collect();
        let verb = if selectors.len() == 1 {
            "stands"
        } else {
            "stand"
        };
        why.push(format!("{} {verb}", selectors.join(", ")));
    }
    if not_listed > 0 {
        let changes = if not_listed == 1 { "change" } else { "changes" };
        why.push(format!(
            "the last pass did not list {not_listed} more {changes} on a device bus"
        ));
    }
    format!(
        "nothing allowed, as it is not clear which device is meant: {}. \
         Name one with --allow <selector>, as --violations prints it",
        why.join(", and ")
    )
}

/// Drop one allowance, with `selector` as the client typed it. The selector
/// parse carries the refusals for a bus that has no devices to allow and for
/// anything malformed.
fn handle_revoke(
    state: &Arc<Mutex<DaemonState>>,
    selector: &str,
    peer_uid: Option<u32>,
) -> Response {
    let mut st = state.lock().unwrap();
    let id = match fit(selector, st.allowances.iter(), |a| Some(&a.id)) {
        Fit::One((_, id)) => id.clone(),
        Fit::Several => {
            return Response::err(format!(
                "nothing revoked: {} fits more than one allowance, as two selectors can \
                 print alike. The settings window and the tray send the exact selector, \
                 and --revoke-all revokes every allowance",
                escaped(selector)
            ));
        }
        Fit::Nothing => match selector.parse::<DeviceRef>() {
            Ok(id) => id,
            Err(e) => return Response::err(escaped(&e).into_owned()),
        },
    };

    match st.allowances.remove(&id) {
        Some(gone) => {
            info!(
                "revoked {}{} by {}",
                gone.id.selector(),
                named(&gone.name),
                peer_label(peer_uid)
            );
            Response::ok(serde_json::json!({
                "message": format!("revoked {}", gone.id.selector()),
                "selector": gone.id.selector(),
            }))
        }
        None => Response::err(format!("no allowance for {}", escaped(&id.selector()))),
    }
}

fn handle_revoke_all(state: &Arc<Mutex<DaemonState>>, peer_uid: Option<u32>) -> Response {
    let mut st = state.lock().unwrap();
    for a in st.allowances.iter() {
        info!("revoked {}{}", a.id.selector(), named(&a.name));
    }
    let count = st.allowances.clear();
    info!("revoked {count} allowance(s) by {}", peer_label(peer_uid));
    Response::ok(serde_json::json!({
        "message": format!("revoked {count} allowance(s)"),
        "revoked": count,
    }))
}

/// Record a kill request: in the start record, unless the config says dry
/// run, and in `kill_pending`. The first kill recorded keeps its start and its
/// reason. The main loop runs the sequence: it owns the config and the
/// `kill::execute_kill_sequence` call site, so a socket kill honors
/// `[destruction]` and `commands.kill_commands` as a locally detected
/// violation does. A kill in the start record runs for real even when a
/// reload switches dry run on before the poll.
///
/// Refuses in three cases, all of which make the relay fall back to a direct
/// poweroff rather than leaving the request silently unhonored:
/// non-root peers, a daemon that is stopping, and learn mode.
pub(crate) fn handle_kill(
    state: &Arc<Mutex<DaemonState>>,
    config: &Arc<RwLock<Config>>,
    reason: &str,
    peer_uid: Option<u32>,
) -> Response {
    // Authorization before mode: an unauthorized caller learns nothing about
    // the daemon's state.
    if !kill_authorized(peer_uid) {
        warn!("refused kill command from non-root peer uid {peer_uid:?}: {reason}");
        return Response::err("kill requires root");
    }

    // Before the state lock: the lock order is config, baselines, state.
    let dry_run = config.read().unwrap().general.dry_run;
    let mut st = state.lock().unwrap();

    // No poll follows a deliberate stop, and the start record is no longer
    // written, so an accepted kill would never run.
    if st.stopping {
        error!("refused the kill because the daemon is stopping: {reason}");
        return Response::err("daemon is stopping, refusing remote kill");
    }

    // Learn mode does not suppress a peer's kill. Unlike a local violation it
    // carries no uncalibrated-baseline false-positive risk, and swallowing it
    // would let one `learn` command neutralize the fleet kill switch. Record it
    // on the way out: the node is about to go down on the relay's fallback.
    if st.mode == DaemonMode::Learn {
        st.violations_logged += 1;
        warn!("LEARN mode: RELAY VIOLATION: remote kill from peer: {reason}");
        return Response::err("daemon in learn mode, refusing remote kill");
    }

    // Recorded before the answer, so that a daemon that dies before its next
    // poll goes on with this kill at its next start. An error in the answer
    // would make the relay power off without the kill sequence, so a failed
    // write only logs.
    if !dry_run && let Err(e) = st.persist.record_kill(BootInstant::now(), reason) {
        error!("cannot record the kill in the start record, it runs at the next poll: {e}");
    }
    st.kill_pending.get_or_insert_with(|| reason.to_string());
    error!("kill sequence requested via socket command: {reason}");

    Response::ok(serde_json::json!({
        "message": "kill sequence scheduled",
    }))
}

pub fn cleanup_socket(socket_path: &Path) {
    if socket_path.exists()
        && let Err(e) = std::fs::remove_file(socket_path)
    {
        warn!("failed to remove socket {}: {e}", socket_path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon_state::{Grace, Violation};
    use plugkill_core::config::{LidPolicy, NetworkPolicy, PowerPolicy};
    use plugkill_core::state::DeviceNames;

    /// An authority that answers the same way every time and records every
    /// call, so a test can assert it was never consulted. No polkit, no agent,
    /// no prompt: nothing here can stop on someone's desktop waiting for a
    /// password.
    struct FakeAuthority {
        allow: bool,
        calls: Mutex<Vec<(String, u32, u32)>>,
    }

    impl FakeAuthority {
        fn allowing() -> Self {
            Self {
                allow: true,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn refusing() -> Self {
            Self {
                allow: false,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, u32, u32)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Authority for FakeAuthority {
        fn check(&self, action: &str, caller: Caller<'_>) -> Authorization {
            self.calls
                .lock()
                .unwrap()
                .push((action.to_string(), caller.uid, caller.pid));
            if self.allow {
                Authorization::Allowed
            } else {
                Authorization::Refused("no polkit agent".to_string())
            }
        }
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

    /// The loader for every test that is not about the config file.
    fn file_loads() -> Result<Config, Error> {
        Ok(Config::default())
    }

    /// Helper: bind a listener on a socket inside a fresh temp dir.
    /// Returns (tempdir guard, socket path, the shared state the listener mutates).
    fn start_test_listener() -> (tempfile::TempDir, PathBuf, Arc<Mutex<DaemonState>>) {
        start_test_listener_with(Config::default(), Arc::new(FakeAuthority::refusing()))
    }

    fn start_test_listener_with(
        config: Config,
        authority: Arc<dyn Authority>,
    ) -> (tempfile::TempDir, PathBuf, Arc<Mutex<DaemonState>>) {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("plugkill.sock");
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        let config = Arc::new(RwLock::new(config));
        let baselines = Arc::new(RwLock::new(empty_baselines()));

        start_socket_listener(
            socket_path.clone(),
            None,
            Arc::clone(&state),
            config,
            baselines,
            authority,
            Arc::new(file_loads),
        )
        .unwrap();

        (dir, socket_path, state)
    }

    fn send(socket_path: &Path, request: serde_json::Value) -> serde_json::Value {
        let resp = plugkill_core::ipc::send_request(socket_path, &request)
            .unwrap_or_else(|e| panic!("request {request} failed: {e}"));
        assert!(
            resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
            "request {request} rejected: {resp}"
        );
        resp
    }

    /// The settings window reads the config off the path the daemon
    /// loaded, so status has to report that path and not a default guess, plus
    /// the version it is running.
    #[test]
    fn test_status_reports_the_loaded_config_path_and_version() {
        let (_dir, socket_path, state) = start_test_listener();
        state.lock().unwrap().config_path = PathBuf::from("/etc/plugkill/other.toml");

        let resp = send(&socket_path, serde_json::json!({"command": "status"}));
        let data = resp.get("data").expect("status response has no data");

        assert_eq!(
            data.get("config_path").and_then(|v| v.as_str()),
            Some("/etc/plugkill/other.toml")
        );
        assert_eq!(
            data.get("version").and_then(|v| v.as_str()),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }

    /// The history comes back newest first, with the fields the
    /// panel needs. Ungatedness is proved by
    /// `test_ungated_commands_never_consult_the_authority`.
    #[test]
    fn test_violations_returns_the_history_newest_first() {
        let (_dir, socket_path, state) = start_test_listener();
        {
            let mut st = state.lock().unwrap();
            st.record_violation(Violation::event("lid", "LID VIOLATION: closed".to_string()));
            st.record_violation(Violation::device(
                "USB VIOLATION: added".to_string(),
                usb_ref(),
                Some("DataTraveler".to_string()),
                true,
            ));
        }

        let resp = send(&socket_path, serde_json::json!({"command": "violations"}));
        let rows = resp
            .pointer("/data/violations")
            .and_then(|v| v.as_array())
            .expect("the reply carries a violations array")
            .clone();

        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get("message").unwrap(), "USB VIOLATION: added");
        assert_eq!(rows[0].get("bus").unwrap(), "usb");
        assert_eq!(rows[0].get("selector").unwrap(), &json_str(&usb_ref()));
        assert_eq!(rows[0].get("name").unwrap(), "DataTraveler");
        assert!(
            rows[0].get("at_unix").and_then(|v| v.as_u64()).unwrap() > 1_700_000_000,
            "each row carries the second it happened: {}",
            rows[0]
        );

        assert_eq!(rows[1].get("bus").unwrap(), "lid");
        assert!(
            rows[1].get("selector").unwrap().is_null(),
            "an event names no device: {}",
            rows[1]
        );
    }

    /// An enumeration failure spends its first 65 characters on the prefix, so
    /// a device-table-sized cap would cut off the cause.
    #[test]
    fn test_a_long_violation_message_keeps_its_cause() {
        let (_dir, socket_path, state) = start_test_listener();
        let long = format!(
            "USB VIOLATION: enumeration failure (possible tampering): {}",
            "failed to read /sys/bus/usb/devices: permission denied on a very long path"
        );
        state
            .lock()
            .unwrap()
            .record_violation(Violation::event("usb", long.clone()));

        let resp = send(&socket_path, serde_json::json!({"command": "violations"}));

        assert_eq!(
            resp.pointer("/data/violations/0/message")
                .and_then(|v| v.as_str()),
            Some(long.as_str()),
            "the cause must survive: {resp}"
        );

        // The two things the cap and the scrub are for, neither of which a
        // clean 131-character literal exercises.
        state.lock().unwrap().record_violation(Violation::event(
            "usb",
            format!("USB VIOLATION: two\nlines, and {}", "x".repeat(MAX_MESSAGE)),
        ));
        let resp = send(&socket_path, serde_json::json!({"command": "violations"}));
        let message = resp
            .pointer("/data/violations/0/message")
            .and_then(|v| v.as_str())
            .expect("the newest row carries its message");
        assert!(
            !message.contains('\n'),
            "one message, one paragraph: {message:?}"
        );
        assert_eq!(message.chars().count(), MAX_MESSAGE, "{message:?}");
    }

    /// A device names itself, so a violation name is whatever its descriptor
    /// says. The panel draws it in a wrapping label, where an embedded newline
    /// reads as a second device that was never there.
    #[test]
    fn test_a_violation_name_is_one_short_line() {
        let (_dir, socket_path, state) = start_test_listener();
        let nasty = format!("Mouse\n1050:0407 Yubico YubiKey{}", "!".repeat(100));
        state.lock().unwrap().record_violation(Violation::device(
            "USB VIOLATION: added".to_string(),
            usb_ref(),
            Some(nasty),
            true,
        ));

        let resp = send(&socket_path, serde_json::json!({"command": "violations"}));
        let name = resp
            .pointer("/data/violations/0/name")
            .and_then(|v| v.as_str())
            .expect("the row carries the name");

        assert!(!name.contains('\n'), "one name, one row: {name:?}");
        assert!(name.chars().count() <= MAX_LINE, "{name:?}");
    }

    /// A poll pass that handles `found` in its order and ends with `unlisted`,
    /// as the poll loop runs it.
    fn pass(
        state: &Arc<Mutex<DaemonState>>,
        found: &[Violation],
        unlisted: Vec<(&'static str, usize)>,
    ) {
        let mut st = state.lock().unwrap();
        for v in found {
            let handled = crate::daemon_state::HandledViolation {
                bus: v.bus,
                id: v.id.clone(),
                description: v.description.clone(),
                mode: DaemonMode::Learn,
                dry_run: false,
            };
            st.this_pass.push((v.clone(), handled));
        }
        st.finish_pass(unlisted);
    }

    /// The `violations` reply, keyed by message.
    fn violation_rows(
        state: &Arc<Mutex<DaemonState>>,
    ) -> (HashMap<String, serde_json::Value>, serde_json::Value) {
        let data = handle_violations(state)
            .data
            .expect("the reply carries data");
        let rows = data["violations"]
            .as_array()
            .expect("a violations array")
            .iter()
            .map(|row| (row["message"].as_str().unwrap().to_string(), row.clone()))
            .collect();
        (rows, data["not_listed"].clone())
    }

    /// A row stands when the last pass found it, in any mode, and `appeared`
    /// is what the detector said of the change.
    #[test]
    fn test_violations_marks_what_the_last_pass_found() {
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));
        let mouse: DeviceRef = "usb:046d:c52b".parse().unwrap();
        let gone = Violation::device("USB VIOLATION: gone".to_string(), mouse, None, true);
        let stick = Violation::device(
            "USB VIOLATION: added".to_string(),
            usb_ref(),
            Some("DataTraveler".to_string()),
            true,
        );
        let keyboard: DeviceRef = "usb:04d9:0169".parse().unwrap();
        let removed =
            Violation::device("USB VIOLATION: removed".to_string(), keyboard, None, false);
        let lid = Violation::event("lid", "LID VIOLATION: closed".to_string());

        pass(&state, std::slice::from_ref(&gone), Vec::new());
        pass(&state, &[stick, removed, lid], Vec::new());
        let (rows, _) = violation_rows(&state);

        let row = |message: &str| rows.get(message).unwrap_or_else(|| panic!("{message}"));
        let marks = |message: &str| {
            let r = row(message);
            (r["standing"].as_bool(), r["appeared"].as_bool())
        };
        assert_eq!(rows.len(), 4);
        assert_eq!(marks("USB VIOLATION: added"), (Some(true), Some(true)));
        assert_eq!(marks("USB VIOLATION: gone"), (Some(false), Some(true)));
        assert_eq!(marks("USB VIOLATION: removed"), (Some(true), Some(false)));
        assert_eq!(marks("LID VIOLATION: closed"), (Some(true), Some(false)));
        let stick = row("USB VIOLATION: added");
        assert_eq!(stick["selector"], json_str(&usb_ref()));
        assert_eq!(stick["name"], "DataTraveler");
        assert_eq!(stick["bus"], "usb");
        assert!(stick["at_unix"].as_u64().unwrap() > 1_700_000_000);
        assert!(row("LID VIOLATION: closed")["selector"].is_null());

        pass(&state, &[], Vec::new());
        let (rows, _) = violation_rows(&state);
        assert_eq!(rows.len(), 4, "the history keeps them");
        for (message, row) in &rows {
            assert_eq!(
                row["standing"], false,
                "a pass with no violation: {message}"
            );
        }
    }

    /// `not_listed` has the count of each bus whose check found more changes
    /// than it listed, and is empty when none did.
    #[test]
    fn test_violations_counts_the_changes_not_listed() {
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));
        let (_, not_listed) = violation_rows(&state);
        assert_eq!(not_listed, serde_json::json!({}));

        pass(&state, &[], vec![("usb", 4), ("display", 1)]);
        let (_, not_listed) = violation_rows(&state);
        assert_eq!(not_listed, serde_json::json!({"usb": 4, "display": 1}));

        pass(&state, &[], Vec::new());
        let (_, not_listed) = violation_rows(&state);
        assert_eq!(not_listed, serde_json::json!({}));
    }

    /// An allowance keeps the name its device gave, and the tray and the
    /// dashboard draw it as one row, like the name of a violation.
    #[test]
    fn test_an_allowance_name_is_one_short_line() {
        let now = BootInstant::now();
        let nasty = format!(
            "Mouse\n\u{1b}[2K1050:0407 Yubico YubiKey{}",
            "!".repeat(100)
        );
        let mut table = AllowanceTable::new();
        table
            .add(
                Allowance::new(usb_ref(), Grant::Paired, now, None)
                    .unwrap()
                    .with_name(Some(nasty)),
            )
            .unwrap();

        let json = allowances_json(&table, now);
        let name = json
            .pointer("/0/name")
            .and_then(|v| v.as_str())
            .expect("the row carries the name");

        assert!(!name.chars().any(char::is_control), "{name:?}");
        assert!(name.chars().count() <= MAX_LINE, "{name:?}");
    }

    fn json_str(id: &DeviceRef) -> serde_json::Value {
        serde_json::Value::String(id.selector())
    }

    /// The tray and the CLI both read the watched buses out of a status
    /// response by the keys in `ipc::BUSES`. A key named there but not emitted
    /// here reads as "this bus is off" rather than as an error, so the bus goes
    /// quietly missing from both. That is how the tray came to show six of the
    /// eight buses.
    #[test]
    fn test_status_emits_every_bus_key() {
        let (_dir, socket_path, _state) = start_test_listener();
        let resp = send(&socket_path, serde_json::json!({"command": "status"}));
        let data = resp.get("data").expect("status response has no data");
        for (key, label) in plugkill_core::ipc::BUSES {
            assert!(
                data.get(key).is_some_and(|v| v.is_boolean()),
                "status response is missing a boolean {key} for {label}: {data}"
            );
        }
    }

    /// `bus_states` names all eight buses over the socket. The default
    /// config switches USB, Thunderbolt and SD card on, and the test listener
    /// has no baselines, so those three have none.
    #[test]
    fn test_status_reports_a_state_for_every_bus() {
        let (_dir, socket_path, _state) = start_test_listener();
        let resp = send(&socket_path, serde_json::json!({"command": "status"}));
        let states = &resp["data"]["bus_states"];
        let expected = serde_json::json!({
            "usb": "no_baseline", "thunderbolt": "no_baseline", "sdcard": "no_baseline",
            "power": "off", "network": "off", "lid": "off", "pci": "off", "display": "off",
        });
        assert_eq!(states, &expected);
    }

    /// One bus in each state. `*_watching` follows the config flag alone, so
    /// it reads true for every bus that is on, whether or not anything is
    /// compared; `bus_states` tells them apart.
    #[test]
    fn test_bus_states_tell_watching_from_monitor_only_and_off() {
        let mut cfg = nothing_watched();
        cfg.general.watch_usb = true;
        cfg.general.watch_sdcard = true;
        cfg.general.watch_power = true;
        cfg.general.watch_network = true;
        cfg.network.policy = NetworkPolicy::Kill;
        cfg.general.watch_lid = true;
        cfg.lid.policy = LidPolicy::Kill;
        cfg.general.watch_pci = true;
        cfg.general.watch_display = true;
        cfg.display.policy = DisplayPolicy::Kill;
        let mut bl = empty_baselines();
        bl.usb = Some(usb::DeviceSnapshot::from_map(Default::default()));
        bl.power = Some(PowerState::Ac);
        let no_nics = tempfile::tempdir().unwrap();
        bl.network = Some(network::enumerate_interfaces_from(no_nics.path(), &[]));
        bl.lid = Some(LidState::Open);
        bl.pci = Some(pci::PciSnapshot::from_set(Default::default()));

        let states = bus_states_json(&cfg, &bl, CheckFacts::NONE_RECORDED);

        assert_eq!(
            states,
            serde_json::json!({
                "usb": "watching",
                "thunderbolt": "off",
                "sdcard": "no_baseline",
                "power": "monitor_only",
                "network": "watching",
                "lid": "watching",
                "pci": "monitor_only",
                "display": "no_baseline",
            })
        );
        assert_eq!(monitor_only_buses(&cfg), ["Power supply", "PCI"]);
    }

    fn facts(mains_supply: Option<bool>, unplug: bool, close: bool) -> CheckFacts {
        CheckFacts {
            mains_supply,
            power_unplug_recorded: unplug,
            lid_close_recorded: close,
        }
    }

    /// What power reads in a `status` reply, with every other bus off.
    fn power_reads(
        watch: bool,
        policy: PowerPolicy,
        baseline: Option<PowerState>,
        facts: CheckFacts,
    ) -> BusState {
        let mut cfg = nothing_watched();
        cfg.general.watch_power = watch;
        cfg.power.policy = policy;
        let mut bl = empty_baselines();
        bl.power = baseline;
        reported_bus_states(bus_states(&cfg, &bl), &bl, facts)[bus_index("power_watching")]
    }

    /// What the lid reads in a `status` reply, with every other bus off.
    fn lid_reads(
        watch: bool,
        policy: LidPolicy,
        baseline: Option<LidState>,
        close: bool,
    ) -> BusState {
        let mut cfg = nothing_watched();
        cfg.general.watch_lid = watch;
        cfg.lid.policy = policy;
        let mut bl = empty_baselines();
        bl.lid = baseline;
        reported_bus_states(bus_states(&cfg, &bl), &bl, facts(Some(true), false, close))
            [bus_index("lid_watching")]
    }

    /// `blind` is only for a check that kills and cannot see the charger
    /// come out. A recorded unplug time means a reading of unknown counts as
    /// on battery, so that check can still kill and reads `watching`.
    #[test]
    fn test_power_reads_blind_or_waiting_by_policy_baseline_and_supply() {
        use BusState::{Blind, MonitorOnly, NoBaseline, Off, Waiting, Watching};
        use PowerState::{Ac, Battery};
        let no_supply = facts(Some(false), false, false);
        let supply = facts(Some(true), false, false);
        assert_eq!(
            power_reads(false, PowerPolicy::AcRequired, Some(Ac), no_supply),
            Off
        );
        assert_eq!(
            power_reads(true, PowerPolicy::Monitor, Some(Ac), no_supply),
            MonitorOnly,
            "monitor with no supply only logs"
        );
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            let cases = [
                (None, no_supply, NoBaseline, "no baseline"),
                (Some(Ac), supply, Watching, "a supply and a baseline of AC"),
                (Some(Ac), no_supply, Blind, "no supply"),
                (
                    Some(Battery),
                    no_supply,
                    Blind,
                    "no supply and a baseline of battery",
                ),
                (
                    Some(Ac),
                    facts(Some(false), true, false),
                    Watching,
                    "no supply and a recorded unplug time",
                ),
                (
                    Some(Battery),
                    supply,
                    Waiting,
                    "a supply and a baseline of battery",
                ),
                (
                    Some(Ac),
                    facts(None, false, false),
                    Watching,
                    "the supply was not read for this reply",
                ),
            ];
            for (baseline, facts, expected, why) in cases {
                assert_eq!(
                    power_reads(true, policy, baseline, facts),
                    expected,
                    "{policy}: {why}"
                );
            }
        }
    }

    /// A closed lid baseline waits only with no close time. With a close
    /// time the check can still fire when the lid opens, so it reads
    /// `watching`.
    #[test]
    fn test_lid_reads_waiting_by_policy_baseline_and_close_time() {
        use BusState::{MonitorOnly, NoBaseline, Off, Waiting, Watching};
        use LidState::{Closed, Open};
        let cases = [
            (
                true,
                LidPolicy::Kill,
                Some(Closed),
                false,
                Waiting,
                "kill and closed",
            ),
            (
                true,
                LidPolicy::Kill,
                Some(Open),
                false,
                Watching,
                "kill and open",
            ),
            (
                true,
                LidPolicy::Monitor,
                Some(Closed),
                false,
                MonitorOnly,
                "monitor and closed",
            ),
            (false, LidPolicy::Kill, Some(Closed), false, Off, "off"),
            (
                true,
                LidPolicy::Kill,
                None,
                false,
                NoBaseline,
                "no baseline",
            ),
            (
                true,
                LidPolicy::Kill,
                Some(Closed),
                true,
                Watching,
                "kill and closed with a recorded close time",
            ),
        ];
        for (watch, policy, baseline, close, expected, why) in cases {
            assert_eq!(lid_reads(watch, policy, baseline, close), expected, "{why}");
        }
    }

    /// A power or lid baseline plugkill could not read waits as one of
    /// battery or closed does. Power with no supply to read stays `blind`.
    /// A recorded unplug or close time changes nothing there: the checks
    /// fire nothing from it while the baseline is unknown.
    #[test]
    fn test_an_unknown_power_or_lid_baseline_reads_waiting() {
        use BusState::{Blind, MonitorOnly, Waiting};
        for policy in [PowerPolicy::TriggerOnce, PowerPolicy::AcRequired] {
            let cases = [
                (facts(Some(true), false, false), Waiting, "a supply"),
                (facts(None, false, false), Waiting, "the supply not read"),
                (facts(Some(false), false, false), Blind, "no supply"),
                (
                    facts(Some(true), true, false),
                    Waiting,
                    "a supply and a recorded unplug time",
                ),
                (
                    facts(Some(false), true, false),
                    Waiting,
                    "no supply and a recorded unplug time",
                ),
            ];
            for (facts, expected, why) in cases {
                assert_eq!(
                    power_reads(true, policy, Some(PowerState::Unknown), facts),
                    expected,
                    "{policy}: {why}"
                );
            }
        }
        for supply in [Some(false), Some(true)] {
            assert_eq!(
                power_reads(
                    true,
                    PowerPolicy::Monitor,
                    Some(PowerState::Unknown),
                    facts(supply, false, false)
                ),
                MonitorOnly
            );
        }
        for close in [false, true] {
            assert_eq!(
                lid_reads(true, LidPolicy::Kill, Some(LidState::Unknown), close),
                Waiting,
                "close time {close}"
            );
            assert_eq!(
                lid_reads(true, LidPolicy::Monitor, Some(LidState::Unknown), close),
                MonitorOnly,
                "close time {close}"
            );
        }
    }

    #[test]
    fn test_no_bus_but_power_and_lid_reads_blind_or_waiting() {
        let mut bl = empty_baselines();
        bl.power = Some(PowerState::Battery);
        bl.lid = Some(LidState::Closed);
        let others: Vec<usize> = (0..ipc::BUSES.len())
            .filter(|&i| i != bus_index("power_watching") && i != bus_index("lid_watching"))
            .collect();
        for supply in [None, Some(false), Some(true)] {
            for unplug in [false, true] {
                for close in [false, true] {
                    for from in BusState::ALL {
                        let states = reported_bus_states(
                            [from; ipc::BUSES.len()],
                            &bl,
                            facts(supply, unplug, close),
                        );
                        for &i in &others {
                            assert_eq!(states[i], from, "{}", ipc::BUSES[i].1);
                        }
                    }
                }
            }
        }
    }

    /// The status reply reads the supply at each request, and only while
    /// power is switched on.
    #[test]
    fn test_status_reads_the_supply_at_each_request() {
        let st = state();
        let mut c = nothing_watched();
        c.general.watch_power = true;
        c.power.policy = PowerPolicy::TriggerOnce;
        let cfg = Arc::new(RwLock::new(c));
        let mut b = empty_baselines();
        b.power = Some(PowerState::Ac);
        let bl = Arc::new(RwLock::new(b));
        let power = |mains: bool| {
            let data = handle_status_with(&st, &cfg, &bl, || PowerState::Ac, || mains)
                .data
                .unwrap();
            data["bus_states"]["power"].clone()
        };

        assert_eq!(power(false), "blind");
        assert_eq!(power(true), "watching");
        st.lock().unwrap().power_unplug_at = Some(BootInstant::now());
        assert_eq!(power(false), "watching");
        st.lock().unwrap().power_unplug_at = None;
        bl.write().unwrap().power = Some(PowerState::Battery);
        assert_eq!(power(true), "waiting");
        assert_eq!(power(false), "blind");

        cfg.write().unwrap().general.watch_power = false;
        let data = handle_status_with(
            &st,
            &cfg,
            &bl,
            || panic!("power read with power off"),
            || panic!("supply read with power off"),
        )
        .data
        .unwrap();
        assert_eq!(data["bus_states"]["power"], "off");
    }

    #[test]
    fn test_check_facts_come_from_the_daemon_state() {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        assert_eq!(
            CheckFacts::of(&st, Some(false)),
            facts(Some(false), false, false)
        );
        st.power_unplug_at = Some(BootInstant::now());
        assert_eq!(CheckFacts::of(&st, None), facts(None, true, false));
        st.power_unplug_at = None;
        st.lid_close_at = Some(BootInstant::now());
        assert_eq!(
            CheckFacts::of(&st, Some(true)),
            facts(Some(true), false, true)
        );
    }

    /// The eight bus keys a `devices` response carries. The order here is the
    /// order everything prints in; the JSON object itself is keyed by name and
    /// both sides look a bus up by key, so the order it serializes in is not
    /// part of the contract.
    const BUS_KEYS: [&str; 8] = [
        "usb",
        "thunderbolt",
        "sdcard",
        "power",
        "network",
        "lid",
        "pci",
        "display",
    ];

    /// Every watch flag off, so the enumerators never touch the host.
    fn nothing_watched() -> Config {
        let mut cfg = Config::default();
        cfg.general.watch_usb = false;
        cfg.general.watch_thunderbolt = false;
        cfg.general.watch_sdcard = false;
        cfg
    }

    /// `devices` and `status` must name the same eight buses, or a client
    /// keying one listing off the other silently drops a bus.
    #[test]
    fn test_device_bus_keys_are_the_status_bus_keys() {
        let from_status: Vec<&str> = plugkill_core::ipc::BUSES
            .iter()
            .map(|(key, _)| {
                key.strip_suffix("_watching")
                    .expect("a status bus key ends in _watching")
            })
            .collect();
        assert_eq!(from_status, BUS_KEYS);
    }

    /// All eight keys are always present, and an unwatched bus says so with an
    /// empty list rather than going missing.
    #[test]
    fn test_devices_reports_every_bus_and_unwatched_ones_are_empty() {
        let (_dir, socket_path, _state) =
            start_test_listener_with(nothing_watched(), Arc::new(FakeAuthority::refusing()));
        let resp = send(&socket_path, serde_json::json!({"command": "devices"}));
        let buses = &resp["data"]["buses"];

        for key in BUS_KEYS {
            let bus = buses
                .get(key)
                .unwrap_or_else(|| panic!("devices response is missing {key}: {buses}"));
            assert_eq!(bus["watched"], false, "{key}: {bus}");
            assert_eq!(bus["entries"], serde_json::json!([]), "{key}: {bus}");
            assert_eq!(bus["more"], 0, "{key}: {bus}");
        }
    }

    /// Power and lid are single readings, so each reports exactly one entry.
    /// Asserted on the helpers, not over the socket: watching those two buses
    /// would read this machine's hardware, lid state through a blocking logind
    /// call. The response shape is covered by the test above.
    #[test]
    fn test_devices_power_and_lid_report_one_entry() {
        let power = bus_json(true, vec![flat(power_line(PowerState::Ac))]);
        assert_eq!(
            power["entries"],
            serde_json::json!([{"text": "on AC"}]),
            "{power}"
        );
        assert_eq!(power["watched"], true, "{power}");
        assert_eq!(power["more"], 0, "{power}");

        let lid = bus_json(true, vec![flat(lid_state_key(LidState::Closed))]);
        assert_eq!(
            lid["entries"],
            serde_json::json!([{"text": "closed"}]),
            "{lid}"
        );
        assert_eq!(lid["watched"], true, "{lid}");
        assert_eq!(lid["more"], 0, "{lid}");

        // The entry wording is its own: the status field says "ac", the entry
        // says "on AC". The lid says the same word in both.
        assert_eq!(power_line(PowerState::Battery), "on battery");
        assert_eq!(power_line(PowerState::Unknown), "unknown");
    }

    #[test]
    fn test_bus_json_sorts_caps_and_counts_the_rest() {
        let bus = bus_json(true, vec![flat("b"), flat("a")]);
        assert_eq!(
            bus["entries"],
            serde_json::json!([{"text": "a"}, {"text": "b"}])
        );
        assert_eq!(bus["more"], 0);

        let many: Vec<Entry> = (0..15).rev().map(|i| flat(format!("dev{i:02}"))).collect();
        let bus = bus_json(true, many);
        let entries = bus["entries"].as_array().unwrap();
        assert_eq!(entries.len(), MAX_ENTRIES, "{bus}");
        assert_eq!(entries[0]["text"], "dev00", "entries must be sorted: {bus}");
        assert_eq!(bus["more"], 3, "{bus}");
    }

    /// An entry crosses the socket, so it must never carry a serial number or
    /// any other per-unit id: those identify the exact piece of hardware.
    #[test]
    fn test_entries_carry_no_serial_number() {
        let usb = usb_line(&UsbDeviceInfo {
            vendor_id: "1d6b".to_string(),
            product_id: "0002".to_string(),
            manufacturer: Some("Linux Foundation".to_string()),
            product: Some("2.0 root hub".to_string()),
            serial: Some("SN-USB-0001".to_string()),
            speed: None,
            busnum: None,
            devnum: None,
            port: Some("usb1".to_string()),
        });
        assert_eq!(usb, "1d6b:0002 2.0 root hub");

        let tb = thunderbolt_line(&ThunderboltDeviceInfo {
            unique_id: "0123-4567-89ab-cdef".to_string(),
            vendor_id: "0x8086".to_string(),
            device_id: "0x1234".to_string(),
            vendor_name: Some("Intel".to_string()),
            device_name: Some("Thunderbolt Dock".to_string()),
            authorized: Some("1".to_string()),
            generation: Some("4".to_string()),
            port: Some("0-1".to_string()),
        });
        assert_eq!(tb, "0x8086:0x1234 Thunderbolt Dock");

        let sd = sdcard_line(&SdCardDeviceInfo {
            serial: "0xdeadbeef".to_string(),
            name: Some("SD32G".to_string()),
            card_type: Some("SD".to_string()),
            cid: Some("035344533332470xdeadbeef".to_string()),
            manfid: Some("0x000003".to_string()),
            oemid: Some("0x5344".to_string()),
            date: Some("08/2021".to_string()),
        });
        assert_eq!(sd, "0x000003:0x5344 SD32G");

        for line in [&usb, &tb, &sd] {
            for id in ["SN-USB-0001", "0123-4567-89ab-cdef", "0xdeadbeef"] {
                assert!(!line.contains(id), "{line} leaks the per-unit id {id}");
            }
        }
    }

    /// A device names itself, so a descriptor can carry a newline and pass for
    /// two devices in a client that prints one entry per row.
    #[test]
    fn test_entries_are_one_short_line() {
        let dev = |product: &str| UsbDeviceInfo {
            vendor_id: "1d6b".to_string(),
            product_id: "0002".to_string(),
            manufacturer: None,
            product: Some(product.to_string()),
            serial: None,
            speed: None,
            busnum: None,
            devnum: None,
            port: Some("2-3".to_string()),
        };
        let bus = bus_json(
            true,
            vec![
                flat(usb_line(&dev("Hub\n1050:0407 Yubico"))),
                flat(usb_line(&dev(&"A".repeat(200)))),
            ],
        );
        let entries = bus["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2, "{bus}");
        for entry in entries {
            let line = entry["text"].as_str().unwrap();
            assert!(!line.contains('\n'), "{line} is two lines");
            assert!(line.chars().count() <= MAX_LINE, "{line} is not short");
        }
    }

    /// Every entry is an object with a `text`, and a `path` only where the bus
    /// has topology. This is the shape a client nests by, so it is asserted
    /// whole rather than field by field.
    #[test]
    fn test_entry_objects_carry_text_and_an_optional_path() {
        let bus = bus_json(
            true,
            vec![
                ("1050:0407 YubiKey".to_string(), Some("2-3.4".to_string())),
                ("closed".to_string(), None),
            ],
        );
        assert_eq!(
            bus["entries"],
            serde_json::json!([
                {"text": "1050:0407 YubiKey", "path": "2-3.4"},
                {"text": "closed"},
            ]),
            "{bus}"
        );
    }

    /// A USB entry's path is the sysfs directory name, which is what encodes
    /// the tree, and an interface directory is not a device at all.
    #[test]
    fn test_usb_paths_are_sysfs_names_and_interfaces_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        // A root hub, a device on it, a device behind that one, and an
        // interface of the last, which must not show up.
        for (name, vendor, product) in [
            ("usb2", "1d6b", "0003"),
            ("2-3", "05e3", "0610"),
            ("2-3.4", "1050", "0407"),
            ("2-3.4:1.0", "1050", "0407"),
        ] {
            let dev = dir.path().join(name);
            std::fs::create_dir(&dev).unwrap();
            for (attr, val) in [("idVendor", vendor), ("idProduct", product)] {
                let mut f = std::fs::File::create(dev.join(attr)).unwrap();
                write!(f, "{val}").unwrap();
            }
        }

        let devices = usb::enumerate_devices_detailed_from(dir.path()).unwrap();
        let bus = bus_json(
            true,
            devices
                .iter()
                .map(|d| (usb_line(d), d.port.clone()))
                .collect(),
        );
        let paths: Vec<&str> = bus["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["path"].as_str())
            .collect();
        assert_eq!(
            paths.len(),
            3,
            "an interface directory is not a device: {bus}"
        );
        for want in ["usb2", "2-3", "2-3.4"] {
            assert!(paths.contains(&want), "missing {want}: {bus}");
        }
    }

    /// A PCI path is the bridges above the device, so a client nests on it.
    /// The address alone cannot do that: 0000:01:00.0 shares no prefix with
    /// the bridge 0000:00:1c.0 it hangs off.
    #[test]
    fn test_a_pci_path_is_the_bridge_chain_and_not_the_address() {
        let device = Path::new("../../../devices/pci0000:00/0000:00:1c.0/0000:01:00.0");
        let bridge = Path::new("../../../devices/pci0000:00/0000:00:1c.0");
        let device = pci_topology(device).expect("a device link is a path");
        let bridge = pci_topology(bridge).expect("a bridge link is a path");
        assert_eq!(device, "pci0000:00/0000:00:1c.0/0000:01:00.0");
        assert_eq!(bridge, "pci0000:00/0000:00:1c.0");
        assert!(device.starts_with(&format!("{bridge}/")), "{device}");
        // Nothing under devices/, and nothing that is a device link at all.
        assert_eq!(pci_topology(Path::new("../../../devices")), None);
        assert_eq!(pci_topology(Path::new("/proc/self")), None);
    }

    /// A device the enumerator could not place reports no path at all, rather
    /// than an empty string a client would have to special-case.
    #[test]
    fn test_an_entry_without_a_path_omits_the_key() {
        let bus = bus_json(
            true,
            vec![flat("wlan0: up"), ("x".to_string(), Some(String::new()))],
        );
        for entry in bus["entries"].as_array().unwrap() {
            assert!(entry.get("path").is_none(), "{entry} carries an empty path");
        }
    }

    /// A device with no product name still gets a line: the ids alone.
    #[test]
    fn test_usb_entry_falls_back_to_manufacturer_then_bare_ids() {
        let dev = |product, manufacturer| UsbDeviceInfo {
            vendor_id: "046d".to_string(),
            product_id: "c52b".to_string(),
            manufacturer,
            product,
            serial: None,
            speed: None,
            busnum: None,
            devnum: None,
            port: None,
        };
        assert_eq!(
            usb_line(&dev(None, Some("Logitech".to_string()))),
            "046d:c52b Logitech"
        );
        assert_eq!(usb_line(&dev(None, None)), "046d:c52b");
        assert_eq!(usb_line(&dev(Some(String::new()), None)), "046d:c52b");
    }

    /// A manual `plugkill --arm` must schedule a baseline re-capture, otherwise
    /// it re-arms against the baseline captured before the disarm window and
    /// any device attached during that window becomes accepted state.
    #[test]
    fn test_socket_arm_sets_rebaseline_pending() {
        let (_dir, socket_path, state) = start_test_listener();

        send(
            &socket_path,
            serde_json::json!({"command": "disarm", "timeout_secs": 60}),
        );
        {
            let st = state.lock().unwrap();
            assert!(!st.armed, "disarm must clear armed");
            assert!(
                !st.rebaseline_pending,
                "disarm must not schedule a re-baseline"
            );
        }

        send(&socket_path, serde_json::json!({"command": "arm"}));

        let st = state.lock().unwrap();
        assert!(st.armed, "arm must set armed");
        assert!(
            st.disarm_until.is_none(),
            "arm must clear the disarm window"
        );
        assert!(
            st.rebaseline_pending,
            "arm must schedule a baseline re-capture"
        );
    }

    /// Connections are capped, so clients holding them open cannot use
    /// up the descriptors a kill needs. The one over the cap is told why and
    /// closed at once, and a place that frees up is taken again. Every
    /// connection here comes from the user the tests run as, whose cap is
    /// every place for root and one user's share for anyone else.
    #[test]
    fn test_the_connection_over_the_cap_is_refused_until_one_closes() {
        let (_dir, socket_path, _state) = start_test_listener();
        let cap = if nix::unistd::geteuid().is_root() {
            MAX_CONNECTIONS
        } else {
            MAX_PER_USER
        };
        let mut held: Vec<UnixStream> = (0..cap)
            .map(|_| UnixStream::connect(&socket_path).unwrap())
            .collect();

        // Accepted in order, so every connection above holds a place by the
        // time this one is accepted.
        let over = UnixStream::connect(&socket_path).unwrap();
        over.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut reader = BufReader::new(&over);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let refused: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(refused["ok"], false, "{refused}");
        assert!(
            refused["error"]
                .as_str()
                .unwrap()
                .contains("too many connections"),
            "{refused}"
        );
        line.clear();
        assert_eq!(reader.read_line(&mut line).unwrap(), 0, "closed at once");

        drop(held.pop());
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let resp = plugkill_core::ipc::send_request(
                &socket_path,
                &serde_json::json!({"command": "violations"}),
            );
            if matches!(&resp, Ok(r) if r["ok"] == true) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the freed place was never taken: {resp:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// With every place open to them held by users other than root, root
    /// still gets its answer and one more user is refused. The listener is
    /// told who connected in the order the connections are made, which is
    /// the order it accepts them in.
    #[test]
    fn test_root_is_answered_while_other_users_hold_every_place_open_to_them() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("plugkill.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let mut uids = (0..MAX_NOT_ROOT)
            .map(|n| 1000 + (n / MAX_PER_USER) as u32)
            .chain([0, 2000]);
        let (st, cfg, bl) = parts(false);
        accept_connections(
            listener,
            move |_: &UnixStream| uids.next(),
            st,
            cfg,
            bl,
            Arc::new(FakeAuthority::refusing()),
            Arc::new(file_loads),
        )
        .unwrap();
        let _held: Vec<UnixStream> = (0..MAX_NOT_ROOT)
            .map(|_| UnixStream::connect(&socket_path).unwrap())
            .collect();

        let status = send(&socket_path, serde_json::json!({"command": "status"}));
        assert!(status.get("data").is_some(), "{status}");

        let over = UnixStream::connect(&socket_path).unwrap();
        over.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut reader = BufReader::new(&over);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let refused: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(refused["ok"], false, "{refused}");
        assert_eq!(refused["error"], Full::NotRoot.to_string(), "{refused}");
        line.clear();
        assert_eq!(reader.read_line(&mut line).unwrap(), 0, "closed at once");
    }

    /// One user other than root cannot hold every place: its ninth
    /// connection is refused, and another user still gets one.
    #[test]
    fn test_one_user_holds_no_more_than_its_share_of_the_places() {
        let mut places = Places::default();
        for _ in 0..MAX_PER_USER {
            places.take(Some(1000)).unwrap();
        }

        assert_eq!(places.take(Some(1000)), Err(Full::User));
        assert_eq!(places.take(Some(1001)), Ok(()));
    }

    /// With every place not kept for root held by other users, a user who
    /// holds none is refused, root gets each place kept for it, and with all
    /// places taken root is refused too. A place root gives back stays closed
    /// to other users.
    #[test]
    fn test_the_places_kept_for_root_go_to_root_alone() {
        let mut places = Places::default();
        for n in 0..MAX_NOT_ROOT {
            places.take(Some(1000 + (n / MAX_PER_USER) as u32)).unwrap();
        }

        assert_eq!(places.take(Some(2000)), Err(Full::NotRoot));
        for _ in 0..KEPT_FOR_ROOT {
            assert_eq!(places.take(Some(0)), Ok(()));
        }
        assert_eq!(places.take(Some(0)), Err(Full::All));
        places.give_back(Some(0));
        assert_eq!(places.take(Some(2000)), Err(Full::NotRoot));
    }

    /// Root has no share of one user to run out of.
    #[test]
    fn test_root_may_take_every_place() {
        let mut places = Places::default();
        for _ in 0..MAX_CONNECTIONS {
            assert_eq!(places.take(Some(0)), Ok(()));
        }

        assert_eq!(places.take(Some(0)), Err(Full::All));
        assert_eq!(places.take(Some(1000)), Err(Full::All));
    }

    /// A peer whose uid cannot be read may be anyone but root: all such
    /// peers share the places of one user, and those kept for root are not
    /// theirs either.
    #[test]
    fn test_a_peer_without_a_readable_uid_counts_as_one_user_other_than_root() {
        let mut places = Places::default();
        for _ in 0..MAX_PER_USER {
            places.take(None).unwrap();
        }
        assert_eq!(places.take(None), Err(Full::User));

        for n in MAX_PER_USER..MAX_NOT_ROOT {
            places.take(Some(1000 + (n / MAX_PER_USER) as u32)).unwrap();
        }
        assert_eq!(places.take(Some(2000)), Err(Full::NotRoot));
    }

    /// A place goes back with the slot that holds it, from a handler that
    /// panics too, and the count of its user goes back with it: a user at its
    /// share gets a place again once one connection ends, and once every
    /// slot is gone no user has a count left.
    #[test]
    fn test_every_place_given_back_leaves_no_count_behind() {
        let places = Arc::new(Mutex::new(Places::default()));
        let mut slots: Vec<Slot> = (0..MAX_PER_USER)
            .map(|_| Slot::take(&places, Some(1000)).unwrap())
            .collect();
        assert!(Slot::take(&places, Some(1000)).is_err());
        drop(slots.pop());
        slots.push(Slot::take(&places, Some(1000)).expect("the place went back to its user"));
        slots.extend((0..KEPT_FOR_ROOT).map(|_| Slot::take(&places, Some(0)).unwrap()));
        slots.extend((0..3).map(|_| Slot::take(&places, None).unwrap()));
        let in_handler = Slot::take(&places, Some(1001)).unwrap();
        let handler = std::thread::spawn(move || {
            let _slot = in_handler;
            panic!("a handler that panics still gives its place back");
        });
        assert!(handler.join().is_err());

        drop(slots);

        let left = places.lock().unwrap();
        assert_eq!((left.taken, left.not_root), (0, 0), "{left:?}");
        assert!(left.per_user.is_empty(), "{left:?}");
    }

    /// Every refusal starts with the same words, whichever limit it hit, and
    /// then names that limit.
    #[test]
    fn test_every_refusal_says_too_many_connections_and_names_its_limit() {
        assert_eq!(
            Full::User.to_string(),
            "too many connections, at most 8 at a time for one user"
        );
        assert_eq!(
            Full::NotRoot.to_string(),
            "too many connections, at most 28 at a time for users other than root"
        );
        assert_eq!(
            Full::All.to_string(),
            "too many connections, at most 32 at a time"
        );
    }

    /// Bytes with no newline grew the daemon's heap until it was killed.
    /// A line over the cap closes the connection, with the reason first.
    #[test]
    fn test_a_line_over_the_cap_closes_the_connection() {
        let (_dir, socket_path, _state) = start_test_listener();
        let mut client = UnixStream::connect(&socket_path).unwrap();
        client
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let error = client
            .write_all(&vec![b'x'; 1 << 20])
            .expect_err("the daemon stops reading, so a MiB cannot go through");
        // FreeBSD answers ENOTCONN to a write that lands while the peer's close is under way.
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::NotConnected
            ),
            "closed by the daemon, not stalled: {error}"
        );

        let mut line = String::new();
        BufReader::new(&client).read_line(&mut line).unwrap();
        assert!(line.contains("longer than 4096 bytes"), "{line}");
    }

    /// The other half of the line cap: the daemon never holds more than it.
    /// The whole MiB is ready to read here, the worst case for the buffer.
    #[test]
    fn test_an_endless_line_is_read_no_further_than_the_cap() {
        let mut source = io::Cursor::new(vec![b'x'; 1 << 20]);
        let mut reader = BufReader::new(&mut source);
        let buffered = reader.capacity();
        let mut buf = Vec::with_capacity(MAX_REQUEST_LINE + 1);
        let allocated = buf.capacity();

        let read = read_request_line(&mut reader, &mut buf).unwrap();

        assert_eq!(read, Line::TooLong);
        assert_eq!(buf.len(), MAX_REQUEST_LINE + 1);
        assert_eq!(buf.capacity(), allocated, "the line buffer never grew");
        drop(reader);
        assert!(
            source.position() as usize <= MAX_REQUEST_LINE + 1 + buffered,
            "read {} bytes off the client",
            source.position()
        );
    }

    /// A client that sends a byte now and then never trips the idle timeout,
    /// so the lifetime ends it, in the middle of a line if need be.
    #[test]
    fn test_a_trickling_client_is_cut_off_at_the_end_of_its_lifetime() {
        let (server, client) = UnixStream::pair().unwrap();
        let trickle = std::thread::spawn(move || {
            while (&client).write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let mut reader = BufReader::new(Deadline {
            stream: &server,
            until: started + Duration::from_millis(300),
        });
        let mut buf = Vec::new();

        let error = read_request_line(&mut reader, &mut buf).expect_err("the lifetime ends it");

        // TimedOut when the deadline had passed before a read, WouldBlock when
        // it passed during one: that read's timeout is what was left of it.
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{error}"
        );
        assert!(!buf.is_empty(), "bytes kept coming the whole time");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cut off at the deadline, not later: {:?}",
            started.elapsed()
        );
        drop(reader);
        drop(server);
        trickle.join().unwrap();
    }

    /// Each line gets its answer, the last one too when the client closes
    /// right after it with no newline, and every answer is written with a
    /// timeout so a client that stops reading cannot hold the thread.
    #[test]
    fn test_a_connection_answers_every_line_and_writes_with_a_timeout() {
        let (st, cfg, bl) = parts(false);
        let (server, client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let probe = server.try_clone().unwrap();
        let handler = std::thread::spawn(move || {
            handle_connection(
                server,
                &st,
                &cfg,
                &bl,
                &FakeAuthority::refusing(),
                &file_loads,
                CONNECTION_LIFETIME,
            )
        });

        (&client)
            .write_all(b"{\"command\":\"violations\"}\n{\"command\":\"violations\"}")
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let answers: Vec<String> = BufReader::new(&client)
            .lines()
            .take(2)
            .collect::<Result<_, _>>()
            .unwrap();

        assert_eq!(answers.len(), 2, "{answers:?}");
        assert!(
            answers.iter().all(|a| a.contains("\"ok\":true")),
            "{answers:?}"
        );
        assert_eq!(probe.write_timeout().unwrap(), Some(WRITE_TIMEOUT));
        handler
            .join()
            .unwrap()
            .expect("the client closing ends the connection cleanly");
    }

    /// Lines sent in one write wait in the reader's buffer, out of reach of
    /// the deadline on the stream. The request being handled when the
    /// lifetime ends gets its answer; the one behind it is not run.
    #[test]
    fn test_no_buffered_request_runs_after_the_lifetime() {
        let (st, cfg, bl) = parts(false);
        let (server, client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        (&client)
            .write_all(b"{\"command\":\"violations\"}\n{\"command\":\"violations\"}\n")
            .unwrap();
        // The first request waits on this until the lifetime is over.
        let held = st.lock().unwrap();
        let handler = {
            let st = Arc::clone(&st);
            std::thread::spawn(move || {
                handle_connection(
                    server,
                    &st,
                    &cfg,
                    &bl,
                    &FakeAuthority::refusing(),
                    &file_loads,
                    Duration::from_millis(300),
                )
            })
        };
        std::thread::sleep(Duration::from_millis(600));
        drop(held);

        let answers: Vec<String> = BufReader::new(&client)
            .lines()
            .collect::<Result<_, _>>()
            .unwrap();

        assert_eq!(answers.len(), 1, "{answers:?}");
        assert!(answers[0].contains("\"ok\":true"), "{answers:?}");
        handler
            .join()
            .unwrap()
            .expect("the end of the lifetime ends the connection cleanly");
    }

    fn state() -> Arc<Mutex<DaemonState>> {
        Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)))
    }

    fn default_config() -> Arc<RwLock<Config>> {
        Arc::new(RwLock::new(Config::default()))
    }

    /// A journal line has to say who, and stay readable when the kernel gives
    /// us nothing or the uid has no passwd entry.
    #[test]
    fn test_peer_label_names_the_caller() {
        assert_eq!(peer_label(Some(0)), "uid 0 (root)");
        assert_eq!(peer_label(Some(4_294_967_294)), "uid 4294967294");
        assert_eq!(peer_label(None), "an unidentified peer");
    }

    /// `peer_creds` must actually read the peer on this platform. Without this,
    /// a `getsockopt` that always failed would look identical to a working gate
    /// in every other test here (`None` denies, and denial is what they assert)
    /// while in production it would deny root too and reduce every remote kill
    /// to a bare poweroff with nothing shredded. The pid matters for the same
    /// reason: no pid is no subject, and every gated command refuses.
    #[test]
    fn test_peer_creds_read_the_connecting_uid_and_pid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cred.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let _client = UnixStream::connect(&path).unwrap();
        let (server_side, _) = listener.accept().unwrap();

        let pidfd = peer_pidfd(&server_side);
        let creds = peer_creds(&server_side, pidfd.as_ref().map(AsFd::as_fd))
            .expect("peer credentials must be readable on this platform");
        assert_eq!(
            creds.uid,
            nix::unistd::geteuid().as_raw(),
            "peer credentials must be readable, or the kill gate denies everyone"
        );
        assert_eq!(
            peer_uid(&server_side),
            Some(creds.uid),
            "the accept loop must read the uid too, or root loses its places"
        );
        // The client is this process, so its pid is ours.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(
            creds.pid,
            Some(std::process::id()),
            "the pid is the subject handed to the authority"
        );
    }

    /// `SO_PEERPIDFD` is a raw `getsockopt`, so nothing but running it says
    /// whether the constant and the out-parameter sizes are right. A silent
    /// `None` here refuses every gated command in production while every
    /// other test in this file, which uses a fake authority, still passes.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn test_peer_pidfd_reads_a_handle_on_the_connecting_process() {
        use std::os::fd::AsRawFd;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pidfd.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let _client = UnixStream::connect(&path).unwrap();
        let (server_side, _) = listener.accept().unwrap();

        let pidfd = peer_pidfd(&server_side)
            .expect("SO_PEERPIDFD must work on Linux 6.5 and newer, or polkit gets no subject");
        assert!(pidfd.as_raw_fd() >= 0, "a pidfd is a real descriptor");
        // The client is this process, so the handle must name us.
        let link = std::fs::read_link(format!("/proc/self/fd/{}", pidfd.as_raw_fd()))
            .expect("a pidfd shows up in /proc/self/fd");
        assert!(
            link.to_string_lossy().contains("pidfd"),
            "the descriptor must be a pidfd, got {link:?}"
        );
    }

    /// uid 1000 with a pid: the ordinary caller the gate is about.
    const USER: Option<PeerCreds<'static>> = Some(PeerCreds {
        uid: 1000,
        pid: Some(4242),
        pidfd: None,
    });
    const ROOT: Option<PeerCreds<'static>> = Some(PeerCreds {
        uid: 0,
        pid: Some(1),
        pidfd: None,
    });

    fn gated() -> Vec<Request> {
        vec![
            Request::Disarm { timeout_secs: 60 },
            Request::Learn { timeout_secs: None },
            Request::Reload,
            Request::Pair {
                window_secs: 60,
                for_secs: None,
            },
        ]
    }

    fn ungated() -> Vec<Request> {
        vec![
            Request::Status,
            Request::Devices,
            Request::Violations,
            Request::Arm,
            Request::Enforce,
            Request::RevokeAll,
        ]
    }

    /// The handles a request handler needs, with nothing watched so no test
    /// here reads this machine's hardware.
    #[allow(clippy::type_complexity)]
    fn parts(
        require_auth: bool,
    ) -> (
        Arc<Mutex<DaemonState>>,
        Arc<RwLock<Config>>,
        Arc<RwLock<Baselines>>,
    ) {
        let mut cfg = nothing_watched();
        cfg.general.require_auth = require_auth;
        (
            state(),
            Arc::new(RwLock::new(cfg)),
            Arc::new(RwLock::new(empty_baselines())),
        )
    }

    /// What `TrayState::from_status` reads to call a daemon stalled: the armed
    /// flag and the poll age in milliseconds.
    fn armed_and_poll_age(st: &Arc<Mutex<DaemonState>>) -> (bool, Option<u64>) {
        let (_, cfg, bl) = parts(false);
        let resp = handle_status(st, &cfg, &bl);
        assert!(resp.ok, "status failed: {:?}", resp.error);
        let data = resp.data.expect("status carries data");
        (
            data["armed"].as_bool().expect("armed is a bool"),
            data["last_poll_ms_ago"].as_u64(),
        )
    }

    /// A daemon disarmed by `disarm` whose loop last finished a pass `secs`
    /// ago, which is where a long disarm leaves it.
    fn disarmed_with_poll_age(secs: u64) -> Arc<Mutex<DaemonState>> {
        let st = state();
        {
            let mut s = st.lock().unwrap();
            s.armed = false;
            s.disarm_until = BootInstant::now().checked_add(Duration::from_secs(600));
            s.last_poll = Instant::now().checked_sub(Duration::from_secs(secs));
            assert!(s.last_poll.is_some(), "the clock goes back {secs}s");
        }
        st
    }

    /// The loop skips its passes while disarmed, so after a disarm of
    /// more than 30 s `last_poll` is past the GUI's stall limit. A status taken
    /// after `arm` and before the loop's next pass must not pair that age with
    /// `armed: true`.
    #[test]
    fn test_status_right_after_arm_is_not_stalled() {
        let st = disarmed_with_poll_age(31);
        let (_, cfg, bl) = parts(false);
        let fake = FakeAuthority::refusing();

        let resp = handle_request(Request::Arm, &st, &cfg, &bl, USER, &fake, &file_loads);
        assert!(resp.ok, "arm: {:?}", resp.error);

        let (armed, age) = armed_and_poll_age(&st);
        assert!(armed, "arm went through");
        let age = age.expect("the poll age is still reported");
        assert!(age <= 30_000, "armed paired with a {age} ms old poll");
    }

    /// The re-arm restarts the stall clock rather than clearing it: a loop
    /// that never finishes a pass after `arm` keeps a growing poll age, so it
    /// crosses the GUI's stall limit 30 s later instead of reading as armed
    /// for good.
    #[test]
    fn test_poll_age_keeps_growing_when_no_pass_follows_arm() {
        let st = disarmed_with_poll_age(31);
        let (_, cfg, bl) = parts(false);
        let fake = FakeAuthority::refusing();
        let resp = handle_request(Request::Arm, &st, &cfg, &bl, USER, &fake, &file_loads);
        assert!(resp.ok, "arm: {:?}", resp.error);

        let (_, first) = armed_and_poll_age(&st);
        std::thread::sleep(Duration::from_millis(50));
        let (armed, later) = armed_and_poll_age(&st);

        assert!(armed);
        let first = first.expect("a poll age right after arm");
        let later = later.expect("a poll age with no pass since");
        assert!(
            later >= first + 50,
            "the poll age must keep counting: {first} ms, then {later} ms"
        );
    }

    /// A refused authority stops disarm, learn and reload, and the state is
    /// exactly as it was: the point of the gate is that the command never ran.
    #[test]
    fn test_gated_commands_refuse_when_the_authority_refuses() {
        for req in gated() {
            let action = gated_action(&req).expect("this command is gated");
            let (st, cfg, bl) = parts(true);
            let fake = FakeAuthority::refusing();

            let resp = handle_request(req, &st, &cfg, &bl, USER, &fake, &file_loads);

            assert!(!resp.ok, "{action} must be refused");
            let error = resp.error.expect("a refusal carries an error");
            assert!(
                error.contains(AUTH_REQUIRED_ERROR),
                "{action}: a client must be able to recognise this: {error}"
            );
            assert_eq!(fake.calls(), vec![(action.to_string(), 1000, 4242)]);

            let s = st.lock().unwrap();
            assert!(s.armed, "{action} ran anyway: disarmed");
            assert_eq!(s.mode, DaemonMode::Enforce, "{action} ran anyway: mode");
            assert!(!s.reload_pending, "{action} ran anyway: reload scheduled");
        }
    }

    #[test]
    fn test_gated_commands_run_when_the_authority_allows() {
        for req in gated() {
            let action = gated_action(&req).expect("this command is gated");
            let (st, cfg, bl) = parts(true);
            let fake = FakeAuthority::allowing();

            let resp = handle_request(req, &st, &cfg, &bl, USER, &fake, &file_loads);

            assert!(resp.ok, "{action} must run once allowed: {:?}", resp.error);
            assert_eq!(
                fake.calls(),
                vec![(action.to_string(), 1000, 4242)],
                "{action} must be checked under its own action id, for the caller's own uid and pid"
            );
        }
    }

    /// `arm` and `enforce` only make the daemon stricter, and `status`,
    /// `devices` and `violations` change nothing. None of them may stop on a password prompt,
    /// so the authority must not be touched at all.
    #[test]
    fn test_ungated_commands_never_consult_the_authority() {
        for req in ungated() {
            let label = format!("{req:?}");
            let (st, cfg, bl) = parts(true);
            let fake = FakeAuthority::refusing();

            let resp = handle_request(req, &st, &cfg, &bl, USER, &fake, &file_loads);

            assert!(resp.ok, "{label} must run: {:?}", resp.error);
            assert!(
                fake.calls().is_empty(),
                "{label} consulted the authority: {:?}",
                fake.calls()
            );
        }
    }

    /// `arm` is ungated, so an arm on a daemon that is already armed must not
    /// re-capture baselines: that would bless a hardware change, or cancel a
    /// running grace, with nothing authenticated.
    #[test]
    fn test_arm_while_armed_does_not_rebaseline() {
        let (st, cfg, bl) = parts(true);
        let fake = FakeAuthority::refusing();
        assert!(st.lock().unwrap().armed, "the daemon starts armed");
        let stale = Duration::from_secs(31);
        st.lock().unwrap().last_poll = Instant::now().checked_sub(stale);

        let resp = handle_request(Request::Arm, &st, &cfg, &bl, USER, &fake, &file_loads);

        assert!(resp.ok, "arm stays ungated: {:?}", resp.error);
        assert!(
            fake.calls().is_empty(),
            "arm must not consult the authority"
        );

        let s = st.lock().unwrap();
        assert!(s.armed, "still armed");
        assert!(
            !s.rebaseline_pending,
            "an arm that changes nothing must not re-capture baselines"
        );
        assert!(
            s.last_poll.unwrap().elapsed() >= stale,
            "an ungated arm must not hide a stalled loop"
        );
    }

    /// Off by default means off: no bus call, no prompt, no refusal.
    #[test]
    fn test_require_auth_off_consults_nothing() {
        for req in gated() {
            let label = format!("{req:?}");
            let (st, cfg, bl) = parts(false);
            let fake = FakeAuthority::refusing();

            let resp = handle_request(req, &st, &cfg, &bl, USER, &fake, &file_loads);

            assert!(resp.ok, "{label} must run: {:?}", resp.error);
            assert!(
                fake.calls().is_empty(),
                "{label} consulted the authority with require_auth off"
            );
        }
    }

    /// `sudo plugkill --disarm` has to keep working on a headless box, where
    /// there is no agent and the authority refuses everything.
    #[test]
    fn test_root_passes_an_authority_that_always_refuses() {
        for req in gated() {
            let label = format!("{req:?}");
            let (st, cfg, bl) = parts(true);
            let fake = FakeAuthority::refusing();

            let resp = handle_request(req, &st, &cfg, &bl, ROOT, &fake, &file_loads);

            assert!(resp.ok, "root must pass: {label}: {:?}", resp.error);
            assert!(fake.calls().is_empty(), "root must not be asked: {label}");
        }
    }

    /// No pid is no subject to ask about, so it is a refusal and not an
    /// unchecked pass. This is the FreeBSD path, where `LocalPeerCred` carries
    /// no pid and there is no polkit either.
    #[test]
    fn test_a_caller_without_a_pid_is_refused() {
        let (st, cfg, bl) = parts(true);
        let fake = FakeAuthority::allowing();
        let no_pid = Some(PeerCreds {
            uid: 1000,
            pid: None,
            pidfd: None,
        });

        let resp = handle_request(
            Request::Disarm { timeout_secs: 60 },
            &st,
            &cfg,
            &bl,
            no_pid,
            &fake,
            &file_loads,
        );

        assert!(!resp.ok);
        assert!(resp.error.unwrap().contains(AUTH_REQUIRED_ERROR));
        assert!(
            fake.calls().is_empty(),
            "there is no subject to hand the authority"
        );
        assert!(st.lock().unwrap().armed, "a refused disarm leaves it armed");
    }

    /// The refusal has to survive the wire: a client reads it as an ordinary
    /// error response whose message it can recognise.
    ///
    /// The outcome depends on the uid of whoever runs the suite, the same way
    /// the kill dispatch test does: the Linux CI job runs as a normal user and
    /// gets the refusal, the FreeBSD job runs as root and gets the root pass.
    #[test]
    fn test_a_refusal_reaches_the_client_through_the_socket() {
        let mut cfg = nothing_watched();
        cfg.general.require_auth = true;
        let fake = Arc::new(FakeAuthority::refusing());
        let (_dir, socket_path, state) =
            start_test_listener_with(cfg, Arc::clone(&fake) as Arc<dyn Authority>);

        let resp = plugkill_core::ipc::send_request(
            &socket_path,
            &serde_json::json!({"command": "disarm", "timeout_secs": 60}),
        )
        .expect("transport should succeed; the refusal is at the application level");

        if nix::unistd::geteuid().is_root() {
            assert_eq!(
                resp.get("ok").and_then(|v| v.as_bool()),
                Some(true),
                "{resp}"
            );
            assert!(fake.calls().is_empty(), "root must not be asked: {resp}");
        } else {
            assert_eq!(
                resp.get("ok").and_then(|v| v.as_bool()),
                Some(false),
                "a non-root disarm must be refused: {resp}"
            );
            assert!(
                resp["error"]
                    .as_str()
                    .unwrap()
                    .contains(AUTH_REQUIRED_ERROR),
                "the client must be able to recognise this: {resp}"
            );
            assert!(
                state.lock().unwrap().armed,
                "a refused disarm must leave the daemon armed: {resp}"
            );
        }
    }

    /// Only root may run the kill command. Peer credentials we cannot read are
    /// not root either: unknown must fail closed, or an unsupported platform
    /// silently becomes an open destructive endpoint.
    #[test]
    fn test_kill_authorized_only_for_root() {
        assert!(kill_authorized(Some(0)), "root may kill");
        assert!(!kill_authorized(Some(1000)), "a normal user may not kill");
        assert!(
            !kill_authorized(None),
            "unavailable peer credentials must fail closed"
        );
    }

    /// The wire path the relay actually uses: a `kill` line over a real socket
    /// has to reach `handle_kill`. Covers the dispatch arm between
    /// `Request::Kill` and the handler in both environments this suite runs
    /// in, because the outcome is the uid gate's and so depends on the uid:
    /// the Linux CI job runs as a normal user and gets the refusal the
    /// group-writable socket exposes in production, while the FreeBSD CI job
    /// runs as root and gets the authorized path. Asserting only one of them
    /// would hard-fail in the other job.
    #[test]
    fn test_socket_kill_command_dispatches_to_handle_kill() {
        let (_dir, socket_path, state) = start_test_listener();
        let reason = "peer alpha lost AC power";

        let resp = plugkill_core::ipc::send_request(
            &socket_path,
            &serde_json::json!({"command": "kill", "reason": reason}),
        )
        .expect("transport should succeed; any refusal is at the application level");

        if nix::unistd::geteuid().is_root() {
            assert_eq!(
                resp.get("ok").and_then(|v| v.as_bool()),
                Some(true),
                "a root kill must be authorized: {resp}"
            );
            assert_eq!(
                state.lock().unwrap().kill_pending.as_deref(),
                Some(reason),
                "an authorized kill must queue its reason for the main loop"
            );
        } else {
            assert_eq!(
                resp.get("ok").and_then(|v| v.as_bool()),
                Some(false),
                "a non-root kill must be refused: {resp}"
            );
            assert!(
                resp["error"].as_str().unwrap().contains("root"),
                "the refusal must say it requires root: {resp}"
            );
            assert!(
                state.lock().unwrap().kill_pending.is_none(),
                "a refused kill must not queue anything for the main loop"
            );
        }
    }

    #[test]
    fn test_handle_kill_sets_pending() {
        let st = state();
        let resp = handle_kill(&st, &default_config(), "peer alpha lost AC power", Some(0));
        assert!(resp.ok);
        assert_eq!(
            st.lock().unwrap().kill_pending.as_deref(),
            Some("peer alpha lost AC power")
        );
    }

    #[test]
    fn test_handle_kill_does_not_run_on_socket_thread() {
        // The socket handler only records the request. The main loop drains it
        // through the same path a local violation takes, so nothing here may
        // flip armed/mode or count a violation.
        let st = state();
        handle_kill(&st, &default_config(), "test", Some(0));
        let s = st.lock().unwrap();
        assert!(s.armed);
        assert_eq!(s.mode, DaemonMode::Enforce);
        assert_eq!(s.violations_logged, 0);
    }

    /// Learn mode must not silently swallow a peer's kill. Refusing with
    /// `ok:false` is what makes the relay's `force_poweroff` fallback fire, so
    /// a remote kill always has an effect.
    #[test]
    fn test_handle_kill_refused_in_learn_mode() {
        let st = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));

        let resp = handle_kill(&st, &default_config(), "peer alpha lost AC power", Some(0));

        assert!(!resp.ok, "learn mode must refuse, not silently accept");
        assert!(resp.error.unwrap().contains("learn mode"));
        let s = st.lock().unwrap();
        assert!(
            s.kill_pending.is_none(),
            "learn mode must not queue a kill for the main loop"
        );
        assert_eq!(
            s.violations_logged, 1,
            "the refused kill must still be recorded locally"
        );
    }

    /// A stopping daemon refuses a kill, and a caller that is not root is
    /// told only that it is not root.
    #[test]
    fn test_handle_kill_refused_while_stopping_after_the_authorization() {
        let st = state();
        st.lock().unwrap().stopping = true;

        let not_root = handle_kill(&st, &default_config(), "test", Some(1000));
        let root = handle_kill(&st, &default_config(), "test", Some(0));

        assert!(not_root.error.unwrap().contains("root"));
        assert!(!root.ok);
        assert!(root.error.unwrap().contains("stopping"));
        assert!(st.lock().unwrap().kill_pending.is_none());
    }

    /// The relay used to poll `status` and read a learn-mode violation seen
    /// after `enforce` as a new one. Switching to enforce queues no kill and
    /// tells the relay nothing.
    #[test]
    fn test_learn_violation_then_enforce_queues_no_kill_and_sends_no_notice() {
        let dir = tempfile::tempdir().unwrap();
        let relay_path = dir.path().join("notify.sock");
        let relay = UnixListener::bind(&relay_path).unwrap();
        relay.set_nonblocking(true).unwrap();
        let mut cfg = Config::default();
        cfg.general.relay_socket = Some(relay_path);
        let st = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));

        let usb = Violation::event("usb", "USB VIOLATION: test".to_string());
        assert!(!crate::handle_violation(&st, &usb, &cfg));
        assert!(handle_enforce(&st, Some(0)).ok);

        let s = st.lock().unwrap();
        assert_eq!(s.mode, DaemonMode::Enforce);
        assert_eq!(s.violations_logged, 1);
        assert!(s.kill_pending.is_none(), "enforce queued a kill");
        drop(s);
        assert!(
            matches!(relay.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "the relay got a notice"
        );
    }

    #[test]
    fn test_status_reports_kill_started() {
        let (_dir, socket_path, _state) = start_test_listener();
        let resp = send(&socket_path, serde_json::json!({"command": "status"}));
        let data = resp.get("data").expect("status response has no data");

        assert_eq!(data["kill_started"], crate::kill::kill_started(), "{data}");
        assert!(data["kill_started"].is_boolean(), "{data}");
    }

    /// A relay waits for `kill_started` at least as long as the poll loop
    /// sleeps.
    #[test]
    fn test_status_reports_the_poll_interval() {
        let mut config = Config::default();
        config.general.sleep_ms = 2500;
        let (_dir, socket_path, _state) =
            start_test_listener_with(config, Arc::new(FakeAuthority::refusing()));
        let resp = send(&socket_path, serde_json::json!({"command": "status"}));

        assert_eq!(resp["data"]["sleep_ms"], 2500, "{resp}");
    }

    /// Authorization is checked before mode, so a non-root kill is refused as
    /// unauthorized rather than leaking whether the node is in learn mode.
    #[test]
    fn test_handle_kill_checks_authorization_before_mode() {
        let st = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));

        let resp = handle_kill(&st, &default_config(), "test", Some(1000));

        assert!(!resp.ok);
        assert!(resp.error.unwrap().contains("root"));
        assert_eq!(
            st.lock().unwrap().violations_logged,
            0,
            "an unauthorized request must not be counted as a learn-mode violation"
        );
    }

    #[test]
    fn test_disarm_message_uses_format_duration() {
        let st = state();
        let resp = handle_disarm(&st, 90, Some(1000));
        assert!(resp.ok);
        let data = resp.data.expect("disarm response carries data");
        assert_eq!(data["message"], "disarmed for 1m 30s");
        assert_eq!(data["disarm_until_secs"], 90);
    }

    /// An hour's disarm, then the lid shut for two hours. The monotonic clock
    /// did not move during the suspend, the boot clock did, and the daemon
    /// re-arms on the boot clock.
    #[test]
    fn test_a_disarm_runs_out_across_a_suspend() {
        let st = state();
        let mono_before = std::time::Instant::now();
        assert!(handle_disarm(&st, 3600, Some(1000)).ok);

        let resumed = BootInstant::now()
            .checked_add(Duration::from_secs(7200))
            .unwrap();
        assert!(mono_before.elapsed() < Duration::from_secs(3600));
        assert!(st.lock().unwrap().is_disarm_expired(resumed));
    }

    fn secs_from(t: BootInstant, secs: u64) -> BootInstant {
        t.checked_add(Duration::from_secs(secs)).unwrap()
    }

    #[test]
    fn test_learn_without_a_duration_ends_after_the_hour() {
        let st = state();
        let before = BootInstant::now();

        let resp = handle_learn(&st, None, Some(1000));

        assert!(resp.ok, "{:?}", resp.error);
        let data = resp.data.expect("learn response carries data");
        assert_eq!(
            data["message"],
            "switched to learning mode for 1h 0m 0s, then new baselines and enforce mode"
        );
        assert_eq!(data["learn_until_secs"], 3600);
        let latest = secs_from(BootInstant::now(), 3600);
        let mut s = st.lock().unwrap();
        assert_eq!(s.mode, DaemonMode::Learn);
        let until = s.learn_until.expect("learn over the socket has a deadline");
        assert!(secs_from(before, 3600) <= until && until <= latest);
        assert!(!s.enforce_if_learn_expired(secs_from(before, 3599)));
        assert!(s.enforce_if_learn_expired(latest));
        assert_eq!(s.mode, DaemonMode::Enforce);
    }

    /// Refused like a disarm of more than an hour, not clamped: a client
    /// that asks for more must not believe it got it.
    #[test]
    fn test_learn_for_longer_than_the_hour_or_for_nothing_is_refused() {
        let st = state();
        for (secs, refusal) in [
            (3601, "timeout_secs must be <= 3600 (1 hour)"),
            (u64::MAX, "timeout_secs must be <= 3600 (1 hour)"),
            (0, "timeout_secs must be > 0"),
        ] {
            let resp = handle_learn(&st, Some(secs), Some(1000));
            assert!(!resp.ok, "learn for {secs}s was accepted");
            assert_eq!(resp.error.as_deref(), Some(refusal));
        }
        let s = st.lock().unwrap();
        assert_eq!(
            s.mode,
            DaemonMode::Enforce,
            "a refused learn changed the mode"
        );
        assert!(s.learn_until.is_none());
    }

    #[test]
    fn test_learn_for_less_than_the_hour_ends_then() {
        let st = state();
        let resp = handle_learn(&st, Some(600), Some(1000));
        assert_eq!(
            resp.data.unwrap()["message"],
            "switched to learning mode for 10m 0s, then new baselines and enforce mode"
        );

        let mut s = st.lock().unwrap();
        assert!(!s.enforce_if_learn_expired(secs_from(BootInstant::now(), 590)));
        assert!(s.enforce_if_learn_expired(secs_from(BootInstant::now(), 600)));
    }

    /// The new deadline replaces the old one whether it is later or earlier,
    /// as for a second `disarm`.
    #[test]
    fn test_a_second_learn_sets_a_new_deadline() {
        let st = state();
        assert!(handle_learn(&st, Some(60), Some(1000)).ok);
        assert!(handle_learn(&st, Some(600), Some(1000)).ok);
        assert!(
            !st.lock()
                .unwrap()
                .enforce_if_learn_expired(secs_from(BootInstant::now(), 61)),
            "the longer learn kept the first deadline"
        );

        assert!(handle_learn(&st, Some(60), Some(1000)).ok);
        assert!(
            st.lock()
                .unwrap()
                .enforce_if_learn_expired(secs_from(BootInstant::now(), 60)),
            "the shorter learn kept the longer deadline"
        );
    }

    /// The same suspend as for disarm: the hour runs on the boot clock.
    #[test]
    fn test_a_learn_mode_runs_out_across_a_suspend() {
        let st = state();
        let mono_before = std::time::Instant::now();
        assert!(handle_learn(&st, None, Some(1000)).ok);

        let resumed = secs_from(BootInstant::now(), 7200);
        assert!(mono_before.elapsed() < Duration::from_secs(3600));
        assert!(st.lock().unwrap().enforce_if_learn_expired(resumed));
    }

    /// Learn mode from `learn` ends with new baselines, as a disarm that runs
    /// out does: what changed during the hour does not kill at the first poll
    /// after it, and a change after that does. The USB check of a poll, with
    /// only the decision taken, under dry run.
    #[test]
    fn test_the_end_of_learn_mode_accepts_what_changed_and_a_new_device_kills() {
        let mut cfg = Config::default();
        cfg.general.dry_run = true;
        cfg.general.watch_thunderbolt = false;
        cfg.general.watch_sdcard = false;
        let config = Arc::new(RwLock::new(cfg.clone()));
        let usb_id = |vendor: &str, product: &str| usb::UsbDeviceId {
            vendor_id: vendor.to_string(),
            product_id: product.to_string(),
        };
        let (hub, dock, stick, phone) = (
            usb_id("1d6b", "0002"),
            usb_id("17ef", "a396"),
            usb_id("0781", "5583"),
            usb_id("18d1", "4ee7"),
        );
        let plugged = |ids: &[&usb::UsbDeviceId]| {
            usb::DeviceSnapshot::from_map(ids.iter().map(|&id| (id.clone(), 1)).collect())
        };
        let mut bl = empty_baselines();
        bl.usb = Some(plugged(&[&hub, &dock]));
        let baselines = Arc::new(RwLock::new(bl));
        let st = state();
        // None when nothing differs from the USB baseline, else whether the
        // violation kills.
        let poll = |live: &usb::DeviceSnapshot| {
            let bl = baselines.read().unwrap();
            let change = live.detect_changes(
                bl.usb.as_ref().expect("a USB baseline"),
                &crate::build_usb_whitelist(&cfg, &std::collections::HashSet::new()),
            )?;
            let description = format!("USB VIOLATION: {change}");
            let usb = Violation::event("usb", description);
            Some(crate::handle_violation(&st, &usb, &cfg))
        };

        assert!(handle_learn(&st, None, Some(1000)).ok);
        let undocked = plugged(&[&hub, &stick]);
        assert_eq!(poll(&undocked), Some(false), "learn mode only logs");

        // The first poll after the hour: the state drain, then the baseline
        // step, as the poll loop runs them.
        let ran_out = secs_from(BootInstant::now(), 3600);
        let rebaseline = {
            let mut s = st.lock().unwrap();
            assert!(s.enforce_if_learn_expired(ran_out));
            std::mem::take(&mut s.rebaseline_pending)
        };
        crate::poll_baselines(
            || Ok((undocked.clone(), HashMap::new())),
            (|| PowerState::Unknown, || LidState::Unknown),
            &config,
            &baselines,
            &st,
            rebaseline,
            &mut crate::BaselineFailures::default(),
            ran_out,
        );
        assert_eq!(st.lock().unwrap().mode, DaemonMode::Enforce);
        assert_eq!(
            poll(&undocked),
            None,
            "what changed during learn mode is in the new baselines"
        );

        assert_eq!(
            poll(&plugged(&[&hub, &stick, &phone])),
            Some(true),
            "a device plugged in after the hour must kill"
        );
        assert_eq!(
            poll(&plugged(&[&hub, &stick, &dock])),
            Some(true),
            "a device unplugged during learn mode is new when it comes back"
        );
    }

    /// `--learn-mode` has no limit, and a `learn` must not give it one.
    #[test]
    fn test_learn_mode_from_the_command_line_outlasts_the_hour() {
        let st = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));

        let resp = handle_learn(&st, None, Some(1000));

        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(
            resp.data.unwrap()["message"],
            "already in learning mode with no time limit (started with --learn-mode)"
        );
        let mut s = st.lock().unwrap();
        assert!(s.learn_until.is_none(), "the learn gave it a deadline");
        assert!(!s.enforce_if_learn_expired(secs_from(BootInstant::now(), 7200)));
        assert_eq!(s.mode, DaemonMode::Learn);
    }

    #[test]
    fn test_after_enforce_a_learn_has_the_limit() {
        let st = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Learn)));
        assert!(handle_enforce(&st, Some(1000)).ok);

        assert!(handle_learn(&st, None, Some(1000)).ok);

        let mut s = st.lock().unwrap();
        assert!(s.learn_until.is_some());
        assert!(s.enforce_if_learn_expired(secs_from(BootInstant::now(), 3600)));
        assert_eq!(s.mode, DaemonMode::Enforce);
    }

    /// Unlike the end of the time limit, a socket `enforce` keeps the
    /// baselines.
    #[test]
    fn test_enforce_over_the_socket_keeps_the_baselines() {
        let st = state();
        assert!(handle_learn(&st, None, Some(1000)).ok);

        assert!(handle_enforce(&st, Some(1000)).ok);

        let s = st.lock().unwrap();
        assert_eq!(s.mode, DaemonMode::Enforce);
        assert!(s.learn_until.is_none());
        assert!(!s.rebaseline_pending, "a socket enforce took new baselines");
    }

    #[test]
    fn test_status_reports_the_learn_time_left() {
        let (_dir, socket_path, _state) = start_test_listener();
        let status =
            || send(&socket_path, serde_json::json!({"command": "status"}))["data"].clone();
        assert!(status()["learn_remaining_secs"].is_null(), "enforce mode");

        send(
            &socket_path,
            serde_json::json!({"command": "learn", "timeout_secs": 600}),
        );
        let data = status();
        assert_eq!(data["mode"], "learn", "{data}");
        let left = data["learn_remaining_secs"].as_u64().expect("a number");
        assert!((599..=600).contains(&left), "{data}");

        send(&socket_path, serde_json::json!({"command": "enforce"}));
        assert!(status()["learn_remaining_secs"].is_null(), "after enforce");
    }

    #[test]
    fn test_a_pairing_window_runs_out_across_a_suspend() {
        let st = state();
        let mono_before = std::time::Instant::now();
        assert!(handle_pair(&st, 60, None, Some(1000)).ok);

        let resumed = BootInstant::now()
            .checked_add(Duration::from_secs(120))
            .unwrap();
        assert!(mono_before.elapsed() < Duration::from_secs(60));
        let mut guard = st.lock().unwrap();
        assert_eq!(
            guard.admit_paired(usb_ref(), None, resumed, true),
            Ok(false)
        );
        assert!(guard.allowances.is_empty());
    }

    /// An expiry past the end of the clock is refused with an error. It used
    /// to panic on the socket thread while it held the state lock.
    #[test]
    fn test_an_expiry_that_overflows_the_clock_is_refused() {
        let st = state();
        seen(&st, usb_ref(), "Kingston DataTraveler");

        let pair = handle_pair(&st, 60, Some(u64::MAX), Some(1000));
        assert!(!pair.ok);
        assert!(pair.error.unwrap().contains("for_secs"));

        let allow = handle_allow_last(&st, Some(u64::MAX), Some(1000), true);
        assert!(!allow.ok);
        assert!(allow.error.unwrap().contains("for_secs"));

        let guard = st.lock().expect("the state lock is not poisoned");
        assert!(guard.pairing.is_none());
        assert!(guard.allowances.is_empty());
    }

    /// Power, network and lid watched under policies that can fire.
    fn kill_policies_watched() -> Config {
        let mut cfg = Config::default();
        cfg.general.watch_power = true;
        cfg.general.watch_network = true;
        cfg.general.watch_lid = true;
        cfg.power.policy = PowerPolicy::AcRequired;
        cfg.network.policy = NetworkPolicy::Kill;
        cfg.lid.policy = LidPolicy::Kill;
        cfg
    }

    fn grace_at(now: BootInstant, secs: u64, reason: &str) -> Grace {
        Grace {
            until: now.checked_add(Duration::from_secs(secs)).unwrap(),
            reason: reason.to_string(),
        }
    }

    #[test]
    fn test_pending_violation_is_null_without_a_grace() {
        let st = DaemonState::new_for_test(DaemonMode::Enforce);
        let value = pending_violation_json(&st, &kill_policies_watched(), BootInstant::now());
        assert!(value.is_null(), "{value}");
    }

    #[test]
    fn test_pending_violation_reports_the_soonest_grace() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.network_grace = Some(grace_at(now, 40, "link down on eth0"));
        st.lid_grace = Some(grace_at(now, 12, "lid closed"));

        let value = pending_violation_json(&st, &kill_policies_watched(), now);

        assert_eq!(
            value,
            serde_json::json!({"bus": "lid", "reason": "lid closed", "secs_left": 12})
        );
    }

    #[test]
    fn test_pending_violation_is_null_while_disarmed() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.power_grace = Some(grace_at(now, 30, "AC power removed"));
        st.armed = false;

        let value = pending_violation_json(&st, &kill_policies_watched(), now);

        assert!(
            value.is_null(),
            "a disarmed daemon is not counting: {value}"
        );
    }

    #[test]
    fn test_pending_violation_ignores_an_unwatched_or_monitor_bus() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.lid_grace = Some(grace_at(now, 5, "lid closed"));
        st.network_grace = Some(grace_at(now, 8, "link down on eth0"));
        st.power_grace = Some(grace_at(now, 30, "AC power removed"));
        let mut cfg = kill_policies_watched();
        cfg.general.watch_lid = false;
        cfg.network.policy = NetworkPolicy::Monitor;

        let value = pending_violation_json(&st, &cfg, now);

        assert_eq!(value["bus"], "power", "{value}");
    }

    #[test]
    fn test_pending_violation_rounds_seconds_up() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.power_grace = Some(Grace {
            until: now.checked_add(Duration::from_millis(1500)).unwrap(),
            reason: "AC power removed".to_string(),
        });

        let value = pending_violation_json(&st, &kill_policies_watched(), now);

        assert_eq!(value["secs_left"], 2, "{value}");
    }

    /// A snapshot read from a mock `/sys/class/net`: one directory per
    /// interface, with the `device` marker that makes it a physical NIC.
    fn net(ifaces: &[(&str, &str)]) -> plugkill_core::network::NetworkSnapshot {
        let dir = tempfile::tempdir().unwrap();
        for (name, operstate) in ifaces {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.join("device")).unwrap();
            std::fs::write(path.join("operstate"), format!("{operstate}\n")).unwrap();
        }
        network::enumerate_interfaces_from(dir.path(), &[])
    }

    /// The reading must say what the daemon would act on. A built-in port that
    /// has never had a cable in it is Down forever and is no violation, so it
    /// must not show up as a standing "1 down" in the tray or in --status.
    #[test]
    fn test_links_down_counts_only_links_that_were_up_at_baseline() {
        let baseline = net(&[("eth0", "up"), ("eth1", "down")]);

        let same = net(&[("eth0", "up"), ("eth1", "down")]);
        assert_eq!(links_down(&same, Some(&baseline)), 0);

        let dropped = net(&[("eth0", "down"), ("eth1", "down")]);
        assert_eq!(links_down(&dropped, Some(&baseline)), 1);

        let gone = net(&[("eth1", "down")]);
        assert_eq!(
            links_down(&gone, Some(&baseline)),
            1,
            "a vanished NIC is down"
        );

        assert_eq!(
            links_down(&dropped, None),
            0,
            "with no baseline there is nothing to compare against"
        );
    }

    #[test]
    fn test_state_keys_are_lowercase_and_stable() {
        assert_eq!(power_state_key(PowerState::Ac), "ac");
        assert_eq!(power_state_key(PowerState::Battery), "battery");
        assert_eq!(power_state_key(PowerState::Unknown), "unknown");
        assert_eq!(lid_state_key(LidState::Open), "open");
        assert_eq!(lid_state_key(LidState::Closed), "closed");
        assert_eq!(lid_state_key(LidState::Unknown), "unknown");
    }

    #[test]
    fn test_status_reports_dry_run_and_null_readings_for_unwatched_buses() {
        let (_dir, socket_path, _state) = start_test_listener();
        let resp = send(&socket_path, serde_json::json!({"command": "status"}));
        let data = resp.get("data").expect("status response has no data");

        assert_eq!(data["dry_run"], false, "{data}");
        for key in [
            "pending_violation",
            "power_state",
            "lid_state",
            "network_links_down",
        ] {
            assert!(
                data.get(key).is_some_and(|v| v.is_null()),
                "{key} must be present and null with the default config: {data}"
            );
        }
    }

    // --- runtime allowances -------------------------------------------------

    fn usb_ref() -> DeviceRef {
        "usb:1d6b:0002".parse().unwrap()
    }

    /// What the detector records for a device that appeared, as the one
    /// violation of a pass, so the device stands.
    fn seen(state: &Arc<Mutex<DaemonState>>, id: DeviceRef, name: &str) {
        let appeared = Violation::device(
            format!("new device {}", id.selector()),
            id,
            Some(name.to_string()),
            true,
        );
        pass(state, &[appeared], Vec::new());
    }

    /// The `allowances` array out of a status response.
    fn allowances_of(
        st: &Arc<Mutex<DaemonState>>,
        cfg: &Arc<RwLock<Config>>,
        bl: &Arc<RwLock<Baselines>>,
    ) -> Vec<serde_json::Value> {
        let resp = handle_request(
            Request::Status,
            st,
            cfg,
            bl,
            USER,
            &FakeAuthority::refusing(),
            &file_loads,
        );
        resp.data.expect("status has data")["allowances"]
            .as_array()
            .expect("status reports an allowances array")
            .clone()
    }

    fn run(
        req: Request,
        st: &Arc<Mutex<DaemonState>>,
        cfg: &Arc<RwLock<Config>>,
        bl: &Arc<RwLock<Baselines>>,
    ) -> Response {
        handle_request(
            req,
            st,
            cfg,
            bl,
            USER,
            &FakeAuthority::refusing(),
            &file_loads,
        )
    }

    /// A window opens, status counts it down, and the cap is the
    /// hour disarm has.
    #[test]
    fn test_pair_opens_a_window_status_reports_and_an_hour_is_the_cap() {
        let (st, cfg, bl) = parts(false);

        let resp = run(
            Request::Pair {
                window_secs: 60,
                for_secs: None,
            },
            &st,
            &cfg,
            &bl,
        );
        assert!(resp.ok, "{:?}", resp.error);

        let status = run(Request::Status, &st, &cfg, &bl).data.unwrap();
        let left = status["pairing_window_secs_left"]
            .as_u64()
            .expect("an open window counts down");
        assert!(left <= 60 && left > 55, "{status}");

        let too_long = run(
            Request::Pair {
                window_secs: MAX_PAIR_SECS + 1,
                for_secs: None,
            },
            &st,
            &cfg,
            &bl,
        );
        assert!(!too_long.ok);
        assert!(too_long.error.unwrap().contains("3600"));
    }

    /// A second pair replaces the deadline rather than stacking, and
    /// `--pair 0` closes the window.
    #[test]
    fn test_a_second_pair_replaces_the_deadline_and_zero_closes_it() {
        let (st, cfg, bl) = parts(false);
        run(
            Request::Pair {
                window_secs: 3600,
                for_secs: None,
            },
            &st,
            &cfg,
            &bl,
        );

        run(
            Request::Pair {
                window_secs: 30,
                for_secs: None,
            },
            &st,
            &cfg,
            &bl,
        );
        let status = run(Request::Status, &st, &cfg, &bl).data.unwrap();
        assert!(
            status["pairing_window_secs_left"].as_u64().unwrap() <= 30,
            "the second window replaced the first: {status}"
        );

        let closed = run(
            Request::Pair {
                window_secs: 0,
                for_secs: None,
            },
            &st,
            &cfg,
            &bl,
        );
        assert!(closed.ok, "{:?}", closed.error);
        assert!(st.lock().unwrap().pairing.is_none(), "the window is closed");
        let status = run(Request::Status, &st, &cfg, &bl).data.unwrap();
        assert!(status["pairing_window_secs_left"].is_null(), "{status}");
    }

    /// The promoted allowance names the device the detector reported, and
    /// keeps the friendly name with it.
    #[test]
    fn test_allow_last_promotes_the_device_the_detector_reported() {
        let (st, cfg, bl) = parts(false);
        // An older one first: with a history behind it, allow_last still
        // promotes the newest, not whatever is left in the deque.
        seen(&st, "usb:0781:5583".parse().unwrap(), "SanDisk");
        seen(&st, usb_ref(), "Kingston DataTraveler");

        let resp = run(Request::AllowLast { for_secs: None }, &st, &cfg, &bl);

        assert!(resp.ok, "{:?}", resp.error);
        let list = allowances_of(&st, &cfg, &bl);
        assert_eq!(list.len(), 1, "{list:?}");
        assert_eq!(list[0]["selector"], "usb:1d6b:0002");
        assert_eq!(list[0]["bus"], "usb");
        assert_eq!(list[0]["granted_by"], "promoted");
        assert_eq!(list[0]["name"], "Kingston DataTraveler");
        assert!(list[0]["expires_in_secs"].is_null(), "no expiry by default");
    }

    /// `--for` is the tighter contract, and status says how long is left.
    #[test]
    fn test_for_sets_an_expiry_and_zero_is_refused() {
        let (st, cfg, bl) = parts(false);
        seen(&st, usb_ref(), "Kingston DataTraveler");

        let resp = run(Request::AllowLast { for_secs: Some(90) }, &st, &cfg, &bl);
        assert!(resp.ok, "{:?}", resp.error);

        let list = allowances_of(&st, &cfg, &bl);
        assert_eq!(list[0]["expires_in_secs"].as_u64().unwrap(), 90);

        let zero = run(Request::AllowLast { for_secs: Some(0) }, &st, &cfg, &bl);
        assert!(!zero.ok, "an allowance that expires at once is refused");
    }

    /// Both requests used to panic a thread on an expiry past the end of
    /// the clock, allow_last with the state lock held. Both are refused now,
    /// the lock is not poisoned, and the same commands within the cap work.
    #[test]
    fn test_an_expiry_past_the_cap_is_refused_and_the_state_stays_usable() {
        let (_dir, socket_path, state) = start_test_listener();
        // Something to promote, so allow_last gets as far as the expiry.
        seen(&state, usb_ref(), "Kingston DataTraveler");

        for request in [
            serde_json::json!({"command": "allow_last", "for_secs": u64::MAX}),
            serde_json::json!({"command": "pair", "window_secs": 60, "for_secs": u64::MAX}),
        ] {
            let resp = plugkill_core::ipc::send_request(&socket_path, &request)
                .unwrap_or_else(|e| panic!("{request}: no answer: {e}"));
            assert_eq!(resp["ok"], false, "{request}: {resp}");
            assert!(
                resp["error"].as_str().unwrap().contains("30 days"),
                "{request}: the refusal names the cap: {resp}"
            );
        }

        assert!(!state.is_poisoned(), "no handler panicked holding the lock");
        {
            let st = state.lock().unwrap();
            assert!(st.allowances.is_empty(), "nothing was allowed");
            assert!(st.pairing.is_none(), "no window was opened");
        }
        send(
            &socket_path,
            serde_json::json!({"command": "allow_last", "for_secs": MAX_FOR_SECS}),
        );
        send(
            &socket_path,
            serde_json::json!({"command": "pair", "window_secs": 60, "for_secs": MAX_FOR_SECS}),
        );
    }

    /// The caps the daemon enforces and the CLI checks before it sends.
    #[test]
    fn test_for_secs_and_window_secs_have_a_cap() {
        assert_eq!(check_for_secs(MAX_FOR_SECS), Ok(30 * 24 * 3600));
        for over in [MAX_FOR_SECS + 1, u64::MAX] {
            let refusal = check_for_secs(over).unwrap_err();
            assert!(refusal.contains("<= 2592000 (30 days)"), "{refusal}");
        }
        assert!(check_for_secs(0).unwrap_err().contains("> 0"));

        assert_eq!(check_window_secs(MAX_PAIR_SECS), Ok(3600));
        assert_eq!(check_window_secs(0), Ok(0), "zero closes a window");
        let refusal = check_window_secs(MAX_PAIR_SECS + 1).unwrap_err();
        assert!(refusal.contains("<= 3600 (1 hour)"), "{refusal}");
    }

    /// Nothing recorded, and a recorded event with no device behind it: no
    /// device stands.
    #[test]
    fn test_allow_last_refuses_with_nothing_to_promote() {
        let (st, cfg, bl) = parts(false);

        let empty = run(Request::AllowLast { for_secs: None }, &st, &cfg, &bl);
        assert_eq!(empty.error.as_deref(), Some(NONE_STANDS));

        pass(&st, &[lid_closed()], Vec::new());
        let no_identity = run(Request::AllowLast { for_secs: None }, &st, &cfg, &bl);
        assert_eq!(no_identity.error.as_deref(), Some(NONE_STANDS));
        assert!(allowances_of(&st, &cfg, &bl).is_empty());
    }

    /// A selector with a control character is shown as text in the refusal,
    /// and a plain selector keeps the text of today.
    #[test]
    fn test_revoke_refusal_escapes_a_selector() {
        let (st, _, _) = parts(false);

        let resp = handle_revoke(&st, "sdcard:0xdead\nbeef\u{1b}[2J", Some(0));
        assert!(!resp.ok);
        let error = resp.error.expect("refusal has an error");
        assert_eq!(error, "no allowance for sdcard:0xdead\\nbeef\\x1b[2J");
        assert!(!error.chars().any(char::is_control), "{error:?}");

        let plain = handle_revoke(&st, "usb:dead:beef", Some(0));
        assert!(!plain.ok);
        assert_eq!(
            plain.error.as_deref(),
            Some("no allowance for usb:dead:beef")
        );
    }

    /// One goes, then all of them, and revoking what is not there says so.
    #[test]
    fn test_revoke_and_revoke_all() {
        let (st, cfg, bl) = parts(false);
        seen(&st, usb_ref(), "Kingston DataTraveler");
        run(Request::AllowLast { for_secs: None }, &st, &cfg, &bl);

        let missing = run(
            Request::Revoke {
                selector: "usb:dead:beef".to_string(),
            },
            &st,
            &cfg,
            &bl,
        );
        assert!(!missing.ok);
        assert!(missing.error.unwrap().contains("no allowance for"));

        let gone = run(
            Request::Revoke {
                selector: "usb:1d6b:0002".to_string(),
            },
            &st,
            &cfg,
            &bl,
        );
        assert!(gone.ok, "{:?}", gone.error);
        assert!(allowances_of(&st, &cfg, &bl).is_empty());

        seen(&st, usb_ref(), "Kingston DataTraveler");
        run(Request::AllowLast { for_secs: None }, &st, &cfg, &bl);
        let all = run(Request::RevokeAll, &st, &cfg, &bl);
        assert_eq!(all.data.unwrap()["revoked"], 1);
        assert!(allowances_of(&st, &cfg, &bl).is_empty());
    }

    /// Reload and arm at the handler: neither request drops an allowance. Both only set a
    /// pending flag, so the re-capture they schedule is asserted in main.rs,
    /// where `capture_baselines` is callable.
    #[test]
    fn test_allowances_survive_reload_and_arm() {
        let (st, cfg, bl) = parts(false);
        seen(&st, usb_ref(), "Kingston DataTraveler");
        run(Request::AllowLast { for_secs: None }, &st, &cfg, &bl);

        run(Request::Reload, &st, &cfg, &bl);
        st.lock().unwrap().armed = false;
        run(Request::Arm, &st, &cfg, &bl);

        let list = allowances_of(&st, &cfg, &bl);
        assert_eq!(
            list.len(),
            1,
            "reload and arm left the table alone: {list:?}"
        );
        assert_eq!(list[0]["selector"], "usb:1d6b:0002");
    }

    /// Mode 0600, which the loader accepts. The owner is whoever runs the test.
    fn write_config_file(path: &Path, text: &str) {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .unwrap();
    }

    /// The answer to a reload of a file that does not load, for every caller
    /// but root.
    const SEE_THE_LOG: &str = "not reloaded, the running config is unchanged: the config file does not load, see the daemon log";

    /// A file that does not load is refused before anything is
    /// scheduled, and the running config stays. Root reads the loader's
    /// message, which can quote a line of the file; anyone else is sent to
    /// the log. Once the file loads, the same request schedules the reload.
    #[test]
    fn test_a_reload_of_a_file_that_does_not_load_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_config_file(&path, "[general]\nwatch_usb = maybe\n");
        // The daemon's loader also wants root as the owner, which only a test
        // run as root can give the file. This one runs the same parse and
        // checks on it.
        let file = path.clone();
        let load = move || -> Result<Config, Error> {
            plugkill_core::config::parse(&std::fs::read_to_string(&file)?)
        };
        let expected = load().unwrap_err().to_string();
        assert!(expected.contains("failed to parse config"), "{expected}");
        let (st, cfg, bl) = parts(false);
        let running = cfg.read().unwrap().clone();
        let fake = FakeAuthority::refusing();

        let resp = handle_request(Request::Reload, &st, &cfg, &bl, ROOT, &fake, &load);

        assert_eq!(
            resp.error,
            Some(format!(
                "not reloaded, the running config is unchanged: {expected}"
            ))
        );
        assert!(!st.lock().unwrap().reload_pending, "a reload was scheduled");
        assert_eq!(*cfg.read().unwrap(), running);

        let resp = handle_request(Request::Reload, &st, &cfg, &bl, USER, &fake, &load);

        assert_eq!(
            resp.error.as_deref(),
            Some(SEE_THE_LOG),
            "no part of the loader's message may reach a caller other than root"
        );
        assert!(!st.lock().unwrap().reload_pending, "a reload was scheduled");
        assert_eq!(*cfg.read().unwrap(), running);

        write_config_file(&path, "[general]\nwatch_usb = false\n");
        let resp = handle_request(Request::Reload, &st, &cfg, &bl, USER, &fake, &load);

        assert!(resp.ok, "a file that loads was refused: {:?}", resp.error);
        assert!(st.lock().unwrap().reload_pending);
    }

    /// The loader the daemon runs, on a file that does not parse. Run as root
    /// the parse fails, run as anyone else the owner check does. Either way
    /// a root caller gets that error, every other caller, one with no
    /// readable uid too, only the pointer to the log, and nothing is
    /// scheduled.
    #[test]
    fn test_reload_answers_with_the_error_of_the_daemons_loader() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_config_file(&path, "[general]\nwatch_usb = maybe\n");
        let expected = plugkill_core::config::reload(&path)
            .unwrap_err()
            .to_string();
        let load = move || plugkill_core::config::reload(&path);
        let (st, cfg, bl) = parts(false);
        let fake = FakeAuthority::refusing();

        let resp = handle_request(Request::Reload, &st, &cfg, &bl, ROOT, &fake, &load);

        assert_eq!(
            resp.error,
            Some(format!(
                "not reloaded, the running config is unchanged: {expected}"
            ))
        );
        assert!(!st.lock().unwrap().reload_pending, "a reload was scheduled");

        for caller in [USER, None] {
            let resp = handle_request(Request::Reload, &st, &cfg, &bl, caller, &fake, &load);

            assert_eq!(resp.error.as_deref(), Some(SEE_THE_LOG), "{caller:?}");
            assert!(!st.lock().unwrap().reload_pending, "a reload was scheduled");
        }
    }

    /// The event buses have nothing to identify, so a command
    /// naming one is refused with an error that says so.
    #[test]
    fn test_a_command_naming_an_event_bus_is_refused() {
        let (st, cfg, bl) = parts(false);
        for selector in ["power:ac", "network:eth0", "lid:closed"] {
            let resp = run(
                Request::Revoke {
                    selector: selector.to_string(),
                },
                &st,
                &cfg,
                &bl,
            );
            assert!(!resp.ok, "{selector} must be refused");
            let error = resp.error.unwrap();
            assert!(
                error.contains("events rather than devices") && error.contains("disarm"),
                "{selector}: {error}"
            );
        }
    }

    /// Where the platform reports a display event counter and no
    /// connector data, a monitor cannot be identified, so it cannot be
    /// allowed. Asserted on the guard both the promotion and the pairing
    /// admission run, since the answer is a build-time property of the host.
    #[test]
    fn test_a_display_cannot_be_allowed_without_connector_data() {
        let display: DeviceRef = "display:SAM:772d:811021873".parse().unwrap();

        let refusal = display_limit(&display, false).expect("refused without connector data");
        assert!(refusal.contains("connector data"), "{refusal}");
        assert!(
            display_limit(&display, true).is_none(),
            "Linux identifies it"
        );
        assert!(
            display_limit(&usb_ref(), false).is_none(),
            "only the display bus needs connector data"
        );
    }

    /// Through the command rather than the helper: a recorded
    /// display violation promotes to a selector on the monitor's identity,
    /// and the same command on a build with no connector data is refused.
    #[test]
    fn test_allow_last_promotes_a_display_and_refuses_it_without_connector_data() {
        let (st, cfg, bl) = parts(false);
        let display: DeviceRef = "display:SAM:772d:811021873".parse().unwrap();
        seen(&st, display, "Odyssey G93SD");

        let refused = handle_allow_last(&st, None, Some(1000), false);
        assert!(!refused.ok, "no connector data, no display allowance");
        assert!(refused.error.unwrap().contains("connector data"));
        assert!(allowances_of(&st, &cfg, &bl).is_empty());

        let promoted = handle_allow_last(&st, None, Some(1000), true);
        assert!(promoted.ok, "{:?}", promoted.error);
        let list = allowances_of(&st, &cfg, &bl);
        assert_eq!(list[0]["selector"], "display:SAM:772d:811021873");
        assert_eq!(list[0]["bus"], "display");
        assert_eq!(list[0]["name"], "Odyssey G93SD");
    }

    /// Every allowance command is reachable by the socket group, the way
    /// disarm and arm are. Only kill is root's.
    #[test]
    fn test_every_allowance_command_works_for_a_non_root_peer() {
        let (st, cfg, bl) = parts(false);
        seen(&st, usb_ref(), "Kingston DataTraveler");

        for req in [
            Request::Pair {
                window_secs: 60,
                for_secs: None,
            },
            Request::AllowLast { for_secs: None },
            Request::Revoke {
                selector: "usb:1d6b:0002".to_string(),
            },
            Request::RevokeAll,
        ] {
            let label = format!("{req:?}");
            let resp = run(req, &st, &cfg, &bl);
            assert!(resp.ok, "{label} must work unprivileged: {:?}", resp.error);
        }

        let killed = run(
            Request::Kill {
                reason: "test".to_string(),
            },
            &st,
            &cfg,
            &bl,
        );
        assert!(!killed.ok, "kill is still root only");
        assert!(killed.error.unwrap().contains("root"));
    }

    /// With require_auth on, granting asks and revoking does not.
    /// The gated half is covered for pair by the shared `gated()` list; this
    /// is allow_last, whose happy path needs a violation to promote.
    #[test]
    fn test_granting_is_gated_and_revoking_is_not() {
        let (st, cfg, bl) = parts(true);
        seen(&st, usb_ref(), "Kingston DataTraveler");
        let refusing = FakeAuthority::refusing();

        let resp = handle_request(
            Request::AllowLast { for_secs: None },
            &st,
            &cfg,
            &bl,
            USER,
            &refusing,
            &file_loads,
        );
        assert!(!resp.ok, "a refused authority stops allow_last");
        assert!(resp.error.unwrap().contains(AUTH_REQUIRED_ERROR));
        assert_eq!(
            refusing.calls(),
            vec![(ACTION_ALLOW.to_string(), 1000, 4242)]
        );

        // The grant that the revokes below remove, through an authority that
        // says yes. Nothing else here consults one.
        let allowing = FakeAuthority::allowing();
        assert!(
            handle_request(
                Request::AllowLast { for_secs: None },
                &st,
                &cfg,
                &bl,
                USER,
                &allowing,
                &file_loads,
            )
            .ok
        );

        let never = FakeAuthority::refusing();
        for req in [
            // Closing a window only removes a permission, the same as a
            // revoke, so it must not need a password either.
            Request::Pair {
                window_secs: 0,
                for_secs: None,
            },
            Request::Revoke {
                selector: "usb:1d6b:0002".to_string(),
            },
            Request::RevokeAll,
        ] {
            let label = format!("{req:?}");
            let resp = handle_request(req, &st, &cfg, &bl, USER, &never, &file_loads);
            assert!(resp.ok, "{label} is never gated: {:?}", resp.error);
        }
        assert!(
            never.calls().is_empty(),
            "revoking only removes a permission, so it must not ask: {:?}",
            never.calls()
        );
    }

    // --- the state file ---------------------------------------------------

    use plugkill_core::persist::{BootId, SavedState, load_state};

    fn boot() -> Option<BootId> {
        Some(BootId::from_bytes([9; 16]))
    }

    /// `parts(false)` with a state directory, so the commands write a state
    /// file. The directory owner stands in for root.
    #[allow(clippy::type_complexity)]
    fn saving_parts() -> (
        tempfile::TempDir,
        u32,
        Arc<Mutex<DaemonState>>,
        Arc<RwLock<Config>>,
        Arc<RwLock<Baselines>>,
    ) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = std::fs::metadata(dir.path()).unwrap().uid();
        let (st, cfg, bl) = parts(false);
        st.lock().unwrap().persist =
            crate::daemon_state::Persist::begin(dir.path(), uid, Ok(boot()));
        (dir, uid, st, cfg, bl)
    }

    fn on_disk(dir: &Path, uid: u32) -> SavedState {
        load_state(dir, uid, boot().as_ref(), BootInstant::now())
            .unwrap()
            .expect("a state file")
    }

    fn stick_stands(st: &Arc<Mutex<DaemonState>>, product: &str) {
        let id = DeviceRef::Usb(plugkill_core::usb::UsbDeviceId {
            vendor_id: "0781".to_string(),
            product_id: product.to_string(),
        });
        let appeared = Violation::device(format!("USB VIOLATION: 0781:{product}"), id, None, true);
        pass(st, &[appeared], Vec::new());
    }

    /// Each of the nine commands answers once the state file holds what it
    /// changed: the file is read straight after the answer.
    #[test]
    fn test_each_command_that_changes_the_state_answers_after_the_write() {
        let (dir, uid, st, cfg, bl) = saving_parts();
        let run = |req: Request| {
            let label = format!("{req:?}");
            let resp = handle_request(
                req,
                &st,
                &cfg,
                &bl,
                ROOT,
                &FakeAuthority::refusing(),
                &file_loads,
            );
            assert!(resp.ok, "{label}: {:?}", resp.error);
            let data = resp.data.unwrap();
            assert_eq!(data["state_saved"], true, "{label}: {data}");
            on_disk(dir.path(), uid)
        };

        let saved = run(Request::Disarm { timeout_secs: 60 });
        assert!(!saved.armed && saved.disarm_until.is_some(), "disarm");
        let saved = run(Request::Arm);
        assert!(saved.armed && saved.rebaseline_pending, "arm");
        let saved = run(Request::Learn { timeout_secs: None });
        assert!(saved.mode == DaemonMode::Learn && saved.learn_until.is_some());
        let saved = run(Request::Enforce);
        assert_eq!(saved.mode, DaemonMode::Enforce, "enforce");
        let saved = run(Request::Pair {
            window_secs: 60,
            for_secs: None,
        });
        assert!(saved.pairing.is_some(), "pair");
        stick_stands(&st, "5583");
        let saved = run(Request::AllowLast { for_secs: None });
        assert_eq!(saved.allowances.len(), 1, "allow-last");
        let saved = run(Request::Revoke {
            selector: "usb:0781:5583".to_string(),
        });
        assert!(saved.allowances.is_empty(), "revoke");
        let saved = run(Request::Allow {
            selector: "usb:0781:5583".to_string(),
            for_secs: None,
        });
        assert_eq!(saved.allowances.len(), 1, "allow");
        stick_stands(&st, "5584");
        run(Request::AllowLast { for_secs: None });
        let saved = run(Request::RevokeAll);
        assert!(saved.allowances.is_empty(), "revoke-all");
    }

    /// A write that fails leaves the command in effect, and the answer and
    /// `status` say the state is not saved, with the writer's reason.
    #[test]
    fn test_a_command_whose_write_fails_takes_effect_and_says_not_saved() {
        let (dir, _uid, st, cfg, bl) = saving_parts();
        cfg.write().unwrap().display.ignore = (0..=plugkill_core::persist::MAX_SETTING_ENTRIES)
            .map(|i| format!("DP-{i}"))
            .collect();

        let resp = handle_disarm_via_request(&st, &cfg, &bl);
        assert!(resp.ok, "the disarm still takes effect");
        assert!(!st.lock().unwrap().armed);
        let data = resp.data.unwrap();
        let message = data["message"].as_str().unwrap();
        assert!(message.starts_with("disarmed for"), "{message}");
        assert!(
            message.contains(crate::daemon_state::NOT_SAVED),
            "{message}"
        );
        assert_eq!(data["state_saved"], false);
        assert!(
            data["state_not_saved_reason"]
                .as_str()
                .unwrap()
                .contains("[display] ignore"),
            "{data}"
        );
        assert!(
            !dir.path()
                .join(plugkill_core::persist::STATE_FILE_NAME)
                .exists()
        );

        let status = handle_status(&st, &cfg, &bl).data.unwrap();
        assert_eq!(status["state_saved"], false);
        assert!(
            status["state_not_saved_reason"]
                .as_str()
                .unwrap()
                .starts_with(crate::daemon_state::NOT_SAVED)
        );
    }

    fn handle_disarm_via_request(
        st: &Arc<Mutex<DaemonState>>,
        cfg: &Arc<RwLock<Config>>,
        bl: &Arc<RwLock<Baselines>>,
    ) -> Response {
        handle_request(
            Request::Disarm { timeout_secs: 60 },
            st,
            cfg,
            bl,
            ROOT,
            &FakeAuthority::refusing(),
            &file_loads,
        )
    }

    #[test]
    fn test_status_says_whether_the_state_is_saved_and_what_the_start_did() {
        let (st, cfg, bl) = parts(false);
        let data = handle_status(&st, &cfg, &bl).data.unwrap();
        assert_eq!(data["state_saved"], false);
        assert_eq!(data["state_start"], "fresh");
        assert!(data["state_start_reason"].is_string());

        let (_dir, _uid, st, cfg, bl) = saving_parts();
        handle_disarm_via_request(&st, &cfg, &bl);
        let data = handle_status(&st, &cfg, &bl).data.unwrap();
        assert_eq!(data["state_saved"], true);
        assert!(data["state_not_saved_reason"].is_null());
        assert_eq!(data["state_start"], "fresh");
        assert_eq!(data["state_start_reason"], "no saved state");
    }

    fn fill_the_table(st: &Arc<Mutex<DaemonState>>) {
        let now = BootInstant::now();
        let mut st = st.lock().unwrap();
        for i in 0..plugkill_core::persist::MAX_ALLOWANCES {
            let id: DeviceRef = format!("sdcard:0x{i:08x}").parse().unwrap();
            st.allowances
                .add(Allowance::new(id, Grant::Paired, now, None).unwrap())
                .unwrap();
        }
    }

    /// A selector with a control character is shown as text in the refusal at
    /// a full table; a plain selector keeps the text of today; the reply that
    /// succeeds keeps the exact selector for `revoke` to remove it.
    #[test]
    fn test_allow_last_refusal_escapes_a_selector() {
        let selector = "sdcard:0xdead\nbeef\u{1b}[2J";

        let (st, _, _) = parts(false);
        fill_the_table(&st);
        seen(&st, selector.parse().unwrap(), "SD card");
        let resp = handle_allow_last(&st, None, Some(0), true);
        assert!(!resp.ok);
        let error = resp.error.expect("refusal has an error");
        assert_eq!(
            error,
            "sdcard:0xdead\\nbeef\\x1b[2J not allowed: the allowance table is full: it holds 256, the most the saved state can carry; revoke one first"
        );
        assert!(!error.chars().any(char::is_control), "{error:?}");
        assert_eq!(st.lock().unwrap().allowances.len(), 256);

        let (st, _, _) = parts(false);
        fill_the_table(&st);
        stick_stands(&st, "5583");
        let resp = handle_allow_last(&st, None, Some(0), true);
        assert!(!resp.ok);
        assert_eq!(
            resp.error.as_deref(),
            Some(
                "usb:0781:5583 not allowed: the allowance table is full: it holds 256, the most the saved state can carry; revoke one first"
            )
        );

        let (st, _, _) = parts(false);
        seen(&st, selector.parse().unwrap(), "SD card");
        let allowed = handle_allow_last(&st, None, Some(0), true);
        assert!(allowed.ok, "{:?}", allowed.error);
        let data = allowed.data.expect("success has data");
        assert_eq!(data["selector"], selector);
        let revoked = handle_revoke(&st, data["selector"].as_str().unwrap(), Some(0));
        assert!(revoked.ok, "{:?}", revoked.error);
        assert!(st.lock().unwrap().allowances.is_empty());
    }

    /// At a full table `allow-last` and `pair` answer an error
    /// that names the limit, and `pair` opens no window. Closing one still
    /// works.
    #[test]
    fn test_allow_last_and_pair_refuse_at_a_full_table() {
        let (st, _, _) = parts(false);
        fill_the_table(&st);
        stick_stands(&st, "5583");

        let resp = handle_allow_last(&st, None, Some(0), true);
        assert!(!resp.ok);
        assert!(resp.error.as_deref().unwrap().contains("256"), "{resp:?}");
        assert_eq!(st.lock().unwrap().allowances.len(), 256);

        let resp = handle_pair(&st, 60, None, Some(0));
        assert!(!resp.ok);
        assert!(resp.error.as_deref().unwrap().contains("256"), "{resp:?}");
        assert!(st.lock().unwrap().pairing.is_none(), "no window opened");

        st.lock().unwrap().pairing = Some(PairingWindow {
            until: BootInstant::now(),
            ttl: None,
        });
        assert!(
            handle_pair(&st, 0, None, Some(0)).ok,
            "closing is never refused"
        );
        assert!(st.lock().unwrap().pairing.is_none());
    }

    // --- allow, allow_last and a selector typed as it is printed ----------

    fn lid_closed() -> Violation {
        Violation::event("lid", "LID VIOLATION: closed".to_string())
    }

    fn stick(product: &str) -> DeviceRef {
        format!("usb:0781:{product}").parse().unwrap()
    }

    fn appeared(id: &DeviceRef) -> Violation {
        Violation::device(
            format!("new device {}", id.selector()),
            id.clone(),
            Some(format!("Stick {}", id.selector())),
            true,
        )
    }

    fn removed(id: &DeviceRef) -> Violation {
        Violation::device(
            format!("device removed {}", id.selector()),
            id.clone(),
            None,
            false,
        )
    }

    fn allow(st: &Arc<Mutex<DaemonState>>, selector: &str) -> Response {
        handle_allow(st, selector, None, Some(1000), true)
    }

    fn allow_last(st: &Arc<Mutex<DaemonState>>) -> Response {
        handle_allow_last(st, None, Some(1000), true)
    }

    fn allowed(st: &Arc<Mutex<DaemonState>>) -> Vec<String> {
        let st = st.lock().unwrap();
        st.allowances.iter().map(|a| a.id.selector()).collect()
    }

    /// The refusal, checked to show every selector in it as text.
    fn refusal(resp: Response) -> String {
        assert!(!resp.ok, "refused: {:?}", resp.data);
        let error = resp.error.expect("a refusal carries an error");
        assert!(!error.chars().any(char::is_control), "{error:?}");
        error
    }

    /// A device the history names and that appeared is allowed by its
    /// selector, with the name of its entry and `--for`, also when it no
    /// longer stands and when another device stands next to it.
    #[test]
    fn test_allow_allows_a_recorded_device_that_appeared() {
        let (st, cfg, bl) = parts(false);
        pass(&st, &[appeared(&stick("0001"))], Vec::new());
        pass(
            &st,
            &[appeared(&stick("5583")), appeared(&stick("5584"))],
            Vec::new(),
        );

        let resp = handle_allow(&st, "usb:0781:5584", Some(90), Some(1000), true);
        assert!(resp.ok, "{:?}", resp.error);
        let data = resp.data.unwrap();
        assert_eq!(data["message"], "allowed usb:0781:5584");
        assert_eq!(data["selector"], "usb:0781:5584");
        let list = allowances_of(&st, &cfg, &bl);
        assert_eq!(list.len(), 1, "{list:?}");
        assert_eq!(list[0]["selector"], "usb:0781:5584");
        assert_eq!(list[0]["granted_by"], "promoted");
        assert_eq!(list[0]["name"], "Stick usb:0781:5584");
        assert_eq!(list[0]["expires_in_secs"], 90);

        assert!(allow(&st, "usb:0781:0001").ok, "recorded, no longer found");
        assert_eq!(allowed(&st), ["usb:0781:5584", "usb:0781:0001"]);
        assert!(
            !handle_allow(&st, "usb:0781:5583", Some(0), Some(1000), true).ok,
            "--for 0 is refused as for allow_last"
        );
    }

    /// A device no entry names is refused, with the selector as text, and so
    /// is a selector that names no device.
    #[test]
    fn test_allow_refuses_a_device_the_history_does_not_name() {
        let (st, _, _) = parts(false);
        pass(&st, &[appeared(&stick("5583")), lid_closed()], Vec::new());

        assert_eq!(
            refusal(allow(&st, "usb:0781:5584")),
            "nothing allowed: no entry of the violation history names usb:0781:5584. \
             --violations lists what was recorded"
        );
        let error = refusal(allow(&st, "sdcard:0xdead\nbeef\u{1b}[2J"));
        assert!(
            error.contains("names sdcard:0xdead\\nbeef\\x1b[2J."),
            "{error}"
        );
        let error = refusal(allow(&st, "lid:closed"));
        assert!(error.contains("events rather than devices"), "{error}");
        let error = refusal(allow(&st, "usb:\u{1b}"));
        assert!(error.contains("\\x1b"), "{error}");
        assert!(allowed(&st).is_empty());
    }

    /// An allowance covers a device that is plugged in, so a device whose
    /// newest entry is a removal is refused, and a device that came back is
    /// allowed.
    #[test]
    fn test_allow_refuses_a_device_that_was_removed() {
        let (st, _, _) = parts(false);
        pass(&st, &[removed(&stick("5583"))], Vec::new());
        pass(&st, &[appeared(&stick("5584"))], Vec::new());
        pass(&st, &[removed(&stick("5584"))], Vec::new());

        for selector in ["usb:0781:5583", "usb:0781:5584"] {
            assert_eq!(
                refusal(allow(&st, selector)),
                format!(
                    "{selector} not allowed: it was removed, and an allowance covers a device \
                     that is plugged in"
                )
            );
        }
        assert!(allowed(&st).is_empty());

        pass(&st, &[appeared(&stick("5584"))], Vec::new());
        assert!(allow(&st, "usb:0781:5584").ok, "plugged in again");
    }

    /// Without connector data a monitor cannot be identified, so `allow`
    /// refuses a display there as `allow_last` does.
    #[test]
    fn test_allow_refuses_a_display_without_connector_data() {
        let (st, _, _) = parts(false);
        let display: DeviceRef = "display:SAM:772d:811021873".parse().unwrap();
        pass(&st, &[appeared(&display)], Vec::new());

        let error = refusal(handle_allow(&st, &display.selector(), None, Some(0), false));
        assert!(error.contains("connector data"), "{error}");
        assert!(allowed(&st).is_empty());

        assert!(handle_allow(&st, &display.selector(), None, Some(0), true).ok);
        assert_eq!(allowed(&st), ["display:SAM:772d:811021873"]);
    }

    #[test]
    fn test_allow_refuses_at_a_full_table() {
        let (st, _, _) = parts(false);
        fill_the_table(&st);
        let selector = "sdcard:0xdead\nbeef\u{1b}[2J";
        pass(&st, &[appeared(&selector.parse().unwrap())], Vec::new());

        assert_eq!(
            refusal(allow(&st, selector)),
            "sdcard:0xdead\\nbeef\\x1b[2J not allowed: the allowance table is full: it holds \
             256, the most the saved state can carry; revoke one first"
        );
        assert_eq!(st.lock().unwrap().allowances.len(), 256);
    }

    /// With one device standing `allow_last` allows it and names it, also
    /// with a closed lid in the same pass and older devices in the history.
    #[test]
    fn test_allow_last_allows_the_one_device_that_stands() {
        for found in [
            vec![appeared(&stick("5583"))],
            vec![lid_closed(), appeared(&stick("5583"))],
            vec![
                appeared(&stick("5583")),
                lid_closed(),
                removed(&stick("0001")),
            ],
        ] {
            let (st, _, _) = parts(false);
            pass(&st, &[appeared(&stick("0002"))], Vec::new());
            pass(&st, &found, Vec::new());

            let resp = allow_last(&st);
            assert!(resp.ok, "{:?}", resp.error);
            let data = resp.data.unwrap();
            assert_eq!(data["message"], "allowed usb:0781:5583");
            assert_eq!(data["selector"], "usb:0781:5583");
            assert_eq!(allowed(&st), ["usb:0781:5583"]);
        }
    }

    /// With two devices standing it refuses, lists each of them once, and
    /// allows nothing. So does a device bus with changes the pass did not
    /// list.
    #[test]
    fn test_allow_last_refuses_when_several_devices_stand() {
        let (st, _, _) = parts(false);
        let odd = "sdcard:ab\u{1b}cd".parse::<DeviceRef>().unwrap();
        let again = Violation::device(
            "SD VIOLATION: the same card again".to_string(),
            odd.clone(),
            None,
            true,
        );
        pass(
            &st,
            &[
                appeared(&stick("5583")),
                lid_closed(),
                appeared(&odd),
                again,
            ],
            Vec::new(),
        );
        assert_eq!(
            refusal(allow_last(&st)),
            "nothing allowed, as it is not clear which device is meant: usb:0781:5583, \
             sdcard:ab\\x1bcd stand. Name one with --allow <selector>, as --violations prints it"
        );

        pass(&st, &[appeared(&stick("5583"))], vec![("usb", 3)]);
        assert_eq!(
            refusal(allow_last(&st)),
            "nothing allowed, as it is not clear which device is meant: usb:0781:5583 stands, \
             and the last pass did not list 3 more changes on a device bus. Name one with \
             --allow <selector>, as --violations prints it"
        );
        pass(&st, &[removed(&stick("5583"))], vec![("sdcard", 1)]);
        assert_eq!(
            refusal(allow_last(&st)),
            "nothing allowed, as it is not clear which device is meant: the last pass did not \
             list 1 more change on a device bus. Name one with --allow <selector>, as \
             --violations prints it"
        );
        assert!(allowed(&st).is_empty());
    }

    /// With no device standing it refuses: a device that is recorded and
    /// gone, one the last pass found removed, a closed lid alone.
    #[test]
    fn test_allow_last_refuses_when_no_device_stands() {
        let (st, _, _) = parts(false);
        pass(&st, &[appeared(&stick("5583"))], Vec::new());
        pass(&st, &[], Vec::new());
        assert_eq!(refusal(allow_last(&st)), NONE_STANDS, "recorded and gone");

        pass(&st, &[removed(&stick("5583"))], Vec::new());
        assert_eq!(refusal(allow_last(&st)), NONE_STANDS, "found removed");

        pass(&st, &[lid_closed()], vec![("lid", 2)]);
        assert_eq!(refusal(allow_last(&st)), NONE_STANDS, "an event");

        st.lock()
            .unwrap()
            .record_violation(Violation::event("relay", "seized".to_string()));
        assert_eq!(refusal(allow_last(&st)), NONE_STANDS, "a relay kill");
        assert!(allowed(&st).is_empty());
    }

    /// A device that stands after its entry dropped out of the history has
    /// nothing left that says it appeared. It is refused alone, and it keeps
    /// the one device next to it from being taken for the only one.
    #[test]
    fn test_allow_last_refuses_a_device_whose_entry_left_the_history() {
        let first = appeared(&stick("0000"));
        // The history full, with `first` standing at its bottom, and then a
        // pass that finds `first` and `last`: `first` drops out.
        let pushed_out_by = |last: Violation| {
            let (st, _, _) = parts(false);
            pass(&st, std::slice::from_ref(&first), Vec::new());
            for i in 1..crate::daemon_state::HISTORY_LEN {
                let other = Violation::event("network", format!("link down {i}"));
                pass(&st, &[first.clone(), other], Vec::new());
            }
            pass(&st, &[first.clone(), last], Vec::new());
            assert!(
                !st.lock()
                    .unwrap()
                    .violations()
                    .any(|(_, v)| v.description == first.description),
                "its entry dropped out"
            );
            st
        };

        let st = pushed_out_by(Violation::event("network", "link down".to_string()));
        assert_eq!(
            refusal(allow_last(&st)),
            "usb:0781:0000 not allowed: it stands, but its entry has left the violation \
             history, so nothing says that it appeared"
        );
        assert!(allowed(&st).is_empty());

        let st = pushed_out_by(appeared(&stick("5583")));
        let error = refusal(allow_last(&st));
        assert!(
            error.contains(": usb:0781:0000, usb:0781:5583 stand."),
            "{error}"
        );
        assert!(allowed(&st).is_empty());
    }

    /// `revoke` and `allow` take a selector as the daemon prints it: an SD
    /// card serial with an escape character reaches its entry, and nothing
    /// is decoded the other way round.
    #[test]
    fn test_revoke_and_allow_take_a_selector_as_it_is_printed() {
        let (st, _, _) = parts(false);
        let exact = "sdcard:ab\u{1b}cd";
        let printed = "sdcard:ab\\x1bcd";
        pass(&st, &[appeared(&exact.parse().unwrap())], Vec::new());

        let resp = allow(&st, printed);
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(resp.data.unwrap()["selector"], exact);
        assert_eq!(allowed(&st), [exact]);

        let resp = handle_revoke(&st, printed, Some(0));
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(resp.data.unwrap()["selector"], exact);
        assert!(allowed(&st).is_empty());

        let (st, _, _) = parts(false);
        pass(&st, &[appeared(&printed.parse().unwrap())], Vec::new());
        assert_eq!(
            refusal(allow(&st, exact)),
            "nothing allowed: no entry of the violation history names sdcard:ab\\x1bcd. \
             --violations lists what was recorded",
            "the escape character is not the four characters it prints as"
        );
        assert!(
            allow(&st, printed).ok,
            "the four characters, by the exact value"
        );
        assert_eq!(
            refusal(handle_revoke(&st, exact, Some(0))),
            "no allowance for sdcard:ab\\x1bcd"
        );
        assert_eq!(allowed(&st), [printed]);
    }

    /// Two entries that print alike, with neither the typed text itself: both
    /// commands refuse and say which ways send the exact selector.
    #[test]
    fn test_revoke_and_allow_refuse_two_entries_that_print_alike() {
        let (st, _, _) = parts(false);
        let first: DeviceRef = "sdcard:\u{1b}\\x1b".parse().unwrap();
        let second: DeviceRef = "sdcard:\\x1b\u{1b}".parse().unwrap();
        let printed = "sdcard:\\x1b\\x1b";
        assert_eq!(escaped(&first.selector()), printed);
        assert_eq!(escaped(&second.selector()), printed);
        pass(&st, &[appeared(&first), appeared(&second)], Vec::new());

        assert_eq!(
            refusal(allow(&st, printed)),
            "nothing allowed: sdcard:\\x1b\\x1b fits more than one device in the violation \
             history, as two selectors can print alike. The settings window and the tray \
             send the exact selector"
        );
        assert!(allowed(&st).is_empty());

        assert!(allow(&st, &first.selector()).ok, "by the exact value");
        assert!(allow(&st, &second.selector()).ok, "by the exact value");
        assert_eq!(
            refusal(handle_revoke(&st, printed, Some(0))),
            "nothing revoked: sdcard:\\x1b\\x1b fits more than one allowance, as two selectors \
             can print alike. The settings window and the tray send the exact selector, and \
             --revoke-all revokes every allowance"
        );
        assert_eq!(allowed(&st).len(), 2, "nothing revoked");
    }

    /// One entry by the exact value and another that prints like it: the
    /// typed text fits both, and both commands refuse. The exact value of the
    /// serial with the four characters is that text, so it is refused however
    /// it is sent. The escape character itself fits only its own entry.
    #[test]
    fn test_revoke_and_allow_refuse_an_exact_value_that_another_prints_like() {
        let (st, _, _) = parts(false);
        let escape: DeviceRef = "sdcard:ab\u{1b}cd".parse().unwrap();
        let backslash: DeviceRef = "sdcard:ab\\x1bcd".parse().unwrap();
        let typed = backslash.selector();
        assert_eq!(escaped(&escape.selector()), typed);
        pass(&st, &[appeared(&escape), appeared(&backslash)], Vec::new());

        let error = refusal(allow(&st, &typed));
        assert_eq!(
            error,
            "nothing allowed: sdcard:ab\\x1bcd fits more than one device in the violation \
             history, as two selectors can print alike. The settings window and the tray \
             send the exact selector"
        );
        assert!(allowed(&st).is_empty());

        assert!(allow(&st, &escape.selector()).ok);
        assert_eq!(allowed(&st), [escape.selector()]);
        st.lock()
            .unwrap()
            .allowances
            .add(
                Allowance::new(backslash.clone(), Grant::Promoted, BootInstant::now(), None)
                    .unwrap(),
            )
            .unwrap();
        let error = refusal(handle_revoke(&st, &typed, Some(0)));
        assert_eq!(
            error,
            "nothing revoked: sdcard:ab\\x1bcd fits more than one allowance, as two selectors \
             can print alike. The settings window and the tray send the exact selector, and \
             --revoke-all revokes every allowance"
        );
        assert_eq!(allowed(&st).len(), 2, "nothing revoked");
        assert!(handle_revoke(&st, &escape.selector(), Some(0)).ok);
        assert_eq!(allowed(&st), [typed]);
    }

    /// With `require_auth` on, `allow` asks under the action of `pair` and
    /// `allow_last`, and a refused authority allows nothing.
    #[test]
    fn test_allow_is_gated() {
        let (st, cfg, bl) = parts(true);
        seen(&st, usb_ref(), "Kingston DataTraveler");
        let req = || Request::Allow {
            selector: "usb:1d6b:0002".to_string(),
            for_secs: None,
        };
        let refusing = FakeAuthority::refusing();

        let resp = handle_request(req(), &st, &cfg, &bl, USER, &refusing, &file_loads);
        assert!(!resp.ok, "a refused authority stops allow");
        assert!(resp.error.unwrap().starts_with(AUTH_REQUIRED_ERROR));
        assert_eq!(
            refusing.calls(),
            vec![(ACTION_ALLOW.to_string(), 1000, 4242)]
        );
        assert!(allowed(&st).is_empty());

        let allowing = FakeAuthority::allowing();
        let resp = handle_request(req(), &st, &cfg, &bl, USER, &allowing, &file_loads);
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(allowed(&st), ["usb:1d6b:0002"]);
    }

    /// The clients wait for a password on the commands in `GATED_COMMANDS`,
    /// and the daemon asks for one on the commands `gated_action` names. The
    /// two lists name the same commands.
    #[test]
    fn test_gated_commands_are_the_commands_the_daemon_gates() {
        for line in [
            serde_json::json!({"command": "status"}),
            serde_json::json!({"command": "devices"}),
            serde_json::json!({"command": "violations"}),
            serde_json::json!({"command": "disarm", "timeout_secs": 60}),
            serde_json::json!({"command": "arm"}),
            serde_json::json!({"command": "learn"}),
            serde_json::json!({"command": "enforce"}),
            serde_json::json!({"command": "reload"}),
            serde_json::json!({"command": "pair", "window_secs": 60}),
            serde_json::json!({"command": "allow", "selector": "usb:1d6b:0002"}),
            serde_json::json!({"command": "allow_last"}),
            serde_json::json!({"command": "revoke", "selector": "usb:1d6b:0002"}),
            serde_json::json!({"command": "revoke_all"}),
            serde_json::json!({"command": "kill", "reason": "test"}),
        ] {
            let command = line["command"].as_str().unwrap();
            let req: Request = serde_json::from_value(line.clone()).unwrap();
            assert_eq!(
                gated_action(&req).is_some(),
                plugkill_core::ipc::GATED_COMMANDS.contains(&command),
                "{command}"
            );
        }
    }

    /// A field `Request` does not know is dropped, so an `allow_last` with a
    /// `selector` is answered as one without. A daemon from before `allow`
    /// would answer a selector on `allow_last` the same way and allow its
    /// own choice, which is why `allow` is a command of its own.
    #[test]
    fn test_a_selector_on_allow_last_is_answered_as_one_without() {
        let (_dir, socket_path, state) = start_test_listener();
        pass(
            &state,
            &[appeared(&stick("5583")), appeared(&stick("5584"))],
            Vec::new(),
        );
        let ask = |request: serde_json::Value| {
            plugkill_core::ipc::send_request(&socket_path, &request).unwrap()
        };

        let without = ask(serde_json::json!({"command": "allow_last"}));
        let with = ask(serde_json::json!({"command": "allow_last", "selector": "usb:0781:5584"}));
        assert_eq!(without["ok"], false, "{without}");
        assert_eq!(with, without);

        pass(&state, &[appeared(&stick("5583"))], Vec::new());
        let with = ask(serde_json::json!({"command": "allow_last", "selector": "usb:0781:5584"}));
        assert_eq!(with["ok"], true, "{with}");
        assert_eq!(
            with["data"]["selector"], "usb:0781:5583",
            "not the one named"
        );
        assert_eq!(allowed(&state), ["usb:0781:5583"]);

        let allow = ask(serde_json::json!({"command": "allow", "selector": "usb:0781:5584"}));
        assert_eq!(allow["ok"], true, "{allow}");
        assert_eq!(allow["data"]["selector"], "usb:0781:5584");
    }
}
