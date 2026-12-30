use crate::config::Config;
use crate::sender::{FanOut, FanOutResult};
use log::{error, info, warn};
use plugkill_core::relay_notify::{self, Answer, KILL_EVENT, Notice};
use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// What a local kill puts on the wire. The daemon's reason names the device
/// and stays in this machine's log.
const WIRE_REASON: &str = "local_violation";

/// How long after this relay sent a KILL, its own or a peer's it passed on,
/// it sends no other KILL. A kill notice is answered `AlreadySent`. A peer's
/// KILL is ACKed and passed on to nobody. If the daemon's notice opened the
/// window, the first such KILL also asks for the local kill once, in case
/// the daemon died in its kill sequence. The daemon starts the kill within a
/// poll or two of the relay asking for it.
const RELAYED_COVERS: Duration = Duration::from_secs(60);

/// How long one client may take to send its notice.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(1);

/// When this relay last sent a KILL, its own or a peer's it passed on, how
/// long that covers, and whether the listener has asked for the local kill
/// in that window. The notify thread and the listener share it.
pub struct LastRelayed {
    current: Mutex<Window>,
    window: Duration,
}

struct Window {
    started: Option<Instant>,
    local_kill_asked: bool,
}

/// What the listener does with a peer's KILL that has a new nonce.
#[derive(Debug, PartialEq, Eq)]
pub enum PeerKill {
    /// No window was running, and this KILL opened one.
    KillAndPassOn,
    /// The daemon's notice opened the running window and the listener has
    /// not asked for the local kill in it yet.
    KillOnly,
    AckOnly,
}

impl Default for LastRelayed {
    fn default() -> Self {
        Self::with_window(RELAYED_COVERS)
    }
}

impl LastRelayed {
    pub(crate) fn with_window(window: Duration) -> Self {
        LastRelayed {
            current: Mutex::new(Window {
                started: None,
                local_kill_asked: false,
            }),
            window,
        }
    }

    /// Start a window and return true, unless one is running. Then return
    /// false and leave its start alone.
    pub fn claim(&self) -> bool {
        let mut current = self.current.lock().unwrap();
        if self.runs(&current) {
            return false;
        }
        *current = Window {
            started: Some(Instant::now()),
            local_kill_asked: false,
        };
        true
    }

    /// [`claim`](Self::claim) for the listener, which asks for the local kill
    /// whenever this returns other than `AckOnly`.
    pub fn claim_for_peer(&self) -> PeerKill {
        let mut current = self.current.lock().unwrap();
        if !self.runs(&current) {
            *current = Window {
                started: Some(Instant::now()),
                local_kill_asked: true,
            };
            return PeerKill::KillAndPassOn;
        }
        if current.local_kill_asked {
            return PeerKill::AckOnly;
        }
        current.local_kill_asked = true;
        PeerKill::KillOnly
    }

    fn runs(&self, current: &Window) -> bool {
        current.started.is_some_and(|t| t.elapsed() < self.window)
    }

    #[cfg(test)]
    pub(crate) fn covers_now(&self) -> bool {
        self.runs(&self.current.lock().unwrap())
    }
}

/// What the notify server needs to send a KILL.
pub struct Relay {
    pub config: Config,
    pub private_key: [u8; 32],
    pub our_pubkey: [u8; 32],
    pub dry_run: bool,
    pub last_relayed: Arc<LastRelayed>,
}

/// Bind the notify socket: root only, in a directory only root can enter.
pub fn bind(path: &Path) -> Result<UnixListener, String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("cannot create {}: {e}", dir.display())),
    }
    let meta =
        fs::symlink_metadata(dir).map_err(|e| format!("cannot stat {}: {e}", dir.display()))?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let relay_uid = unsafe { libc::geteuid() };
    check_private_dir(dir, meta.is_dir(), meta.mode(), meta.uid(), relay_uid)?;

    // A socket left behind by an earlier run would make bind fail. One that
    // still takes connections belongs to a running relay and stays.
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(format!("{} exists and is not a socket", path.display()));
        }
        match UnixStream::connect(path) {
            Ok(_) => {
                return Err(format!(
                    "{} is served by another process, is another relay running?",
                    path.display()
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                fs::remove_file(path)
                    .map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot tell whether {} is in use: {e}",
                    path.display()
                ));
            }
        }
    }

    let listener =
        UnixListener::bind(path).map_err(|e| format!("cannot bind {}: {e}", path.display()))?;
    fs::set_permissions(path, Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot set the mode of {}: {e}", path.display()))?;
    Ok(listener)
}

/// Refuse a directory that another user could enter, or that another user
/// owns: its owner can remove the relay's socket and bind one of their own.
fn check_private_dir(
    dir: &Path,
    is_dir: bool,
    mode: u32,
    owner: u32,
    relay_uid: u32,
) -> Result<(), String> {
    if !is_dir || mode & 0o077 != 0 || owner != relay_uid {
        return Err(format!(
            "{} must be a directory with mode 0700 that belongs to uid {relay_uid}, the user the relay runs as",
            dir.display()
        ));
    }
    Ok(())
}

/// Answer kill notices from the daemon, one at a time. Never returns.
pub fn serve(listener: UnixListener, relay: Arc<Relay>) {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => handle(&stream, &relay),
            Err(e) => {
                warn!("notify socket: accept failed: {e}");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn handle(stream: &UnixStream, relay: &Relay) {
    let _ = stream.set_read_timeout(Some(CLIENT_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_TIMEOUT));

    let (answer, fan) = match relay_notify::read_notice(stream) {
        Ok(notice) => act(&notice, relay),
        Err(e) => {
            warn!("notify socket: {e}");
            (Answer::Rejected, None)
        }
    };

    if let Err(e) = relay_notify::write_reply(stream, answer) {
        warn!("notify socket: cannot answer the daemon: {e}");
    }

    // The daemon has its answer. Retries go on here while it powers off.
    if let Some(fan) = fan {
        let spawned = thread::Builder::new()
            .name("fan-out-retries".to_string())
            .spawn(move || log_result(&fan.finish()));
        if let Err(e) = spawned {
            error!("cannot start the retry thread, no retries for this KILL: {e}");
        }
    }
}

fn act(notice: &Notice, relay: &Relay) -> (Answer, Option<FanOut>) {
    if notice.event != KILL_EVENT {
        warn!("notify socket: unknown event {:?}", notice.event);
        return (Answer::Rejected, None);
    }
    if notice.dry_run {
        info!(
            "[DRY RUN] plugkill runs a dry-run kill ({}), sending nothing",
            notice.reason
        );
        return (Answer::Logged, None);
    }
    if relay.dry_run {
        warn!(
            "[DRY RUN] plugkill started a kill ({}), would send KILL to peers, skipping",
            notice.reason
        );
        return (Answer::Logged, None);
    }
    if !relay.last_relayed.claim() {
        info!(
            "plugkill started a kill ({}); the peers already have the KILL this relay sent",
            notice.reason
        );
        return (Answer::AlreadySent, None);
    }

    error!(
        "plugkill started a kill ({}), sending KILL to all peers",
        notice.reason
    );
    let fan = FanOut::start(
        &relay.config,
        &relay.private_key,
        &relay.our_pubkey,
        WIRE_REASON,
        None,
        None,
    );
    if fan.sent == 0 {
        error!("no KILL datagram went out, no peer learns of this kill yet");
        return (Answer::NotSent, Some(fan));
    }
    (Answer::Sent, Some(fan))
}

fn log_result(result: &FanOutResult) {
    for name in &result.acked {
        info!("  {}: ACKed", name);
    }
    for name in &result.timed_out {
        error!("  {}: timed out", name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{GeneralConfig, PeerConfig, RetryConfig};
    use crate::crypto;
    use crate::protocol::{self, PacketType};
    use base64::prelude::*;
    use plugkill_core::relay_notify::{NOTIFY_BUDGET, notify_kill};
    use std::io::{BufRead, BufReader, Write};
    use std::net::UdpSocket;
    use std::path::PathBuf;

    struct Mesh {
        _dir: tempfile::TempDir,
        socket: PathBuf,
        peer: UdpSocket,
        relay_pubkey: [u8; 32],
    }

    /// A relay serving its notify socket under a temp directory, and one fake
    /// peer on 127.0.0.1 that never ACKs.
    fn mesh(dry_run: bool, last_relayed: Arc<LastRelayed>) -> Mesh {
        mesh_with(dry_run, last_relayed, true)
    }

    /// [`mesh`], with the peer's address left out of the config unless
    /// `addressed`.
    fn mesh_with(dry_run: bool, last_relayed: Arc<LastRelayed>, addressed: bool) -> Mesh {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("relay").join("notify.sock");

        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (_, peer_pubkey) = crypto::generate_keypair();
        let (private_key, our_pubkey) = crypto::generate_keypair();

        let config = Config {
            general: GeneralConfig {
                plugkill_socket: dir.path().join("plugkill.sock"),
                ..Default::default()
            },
            retry: RetryConfig {
                ack_timeout_ms: 20,
                max_retries: 1,
                retry_deadline_secs: 0,
            },
            peers: vec![PeerConfig {
                name: "peer".to_string(),
                pubkey: BASE64_STANDARD.encode(peer_pubkey),
                addresses: addressed
                    .then(|| peer.local_addr().unwrap().to_string())
                    .into_iter()
                    .collect(),
            }],
        };

        let listener = bind(&socket).unwrap();
        let relay = Arc::new(Relay {
            config,
            private_key,
            our_pubkey,
            dry_run,
            last_relayed,
        });
        thread::spawn(move || serve(listener, relay));

        Mesh {
            _dir: dir,
            socket,
            peer,
            relay_pubkey: our_pubkey,
        }
    }

    fn receive(peer: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
        peer.set_read_timeout(Some(wait)).unwrap();
        let mut buf = [0u8; protocol::MAX_PACKET_SIZE];
        peer.recv(&mut buf).ok().map(|n| buf[..n].to_vec())
    }

    #[test]
    fn notice_reaches_the_peer_as_a_signed_kill() {
        let m = mesh(false, Arc::default());

        let start = Instant::now();
        let answer = notify_kill(&m.socket, "usb: 1234:5678", false, NOTIFY_BUDGET);
        let datagram = receive(&m.peer, Duration::from_millis(500));
        let elapsed = start.elapsed();

        assert_eq!(answer, Ok(Answer::Sent));
        let datagram = datagram.expect("the peer got no KILL");
        assert!(elapsed < Duration::from_millis(500), "took {elapsed:?}");
        let (packet, msg, sig) = protocol::deserialize(&datagram).unwrap();
        assert_eq!(packet.packet_type, PacketType::Kill);
        assert_eq!(packet.sender_id, m.relay_pubkey);
        assert_eq!(packet.reason, WIRE_REASON);
        assert!(crypto::verify(&m.relay_pubkey, msg, &sig));
    }

    #[test]
    fn dry_run_relay_sends_nothing() {
        let m = mesh(true, Arc::default());

        let answer = notify_kill(&m.socket, "usb", false, NOTIFY_BUDGET);

        assert_eq!(answer, Ok(Answer::Logged));
        assert!(receive(&m.peer, Duration::from_millis(500)).is_none());
    }

    #[test]
    fn dry_run_daemon_sends_nothing() {
        let m = mesh(false, Arc::default());

        let answer = notify_kill(&m.socket, "usb", true, NOTIFY_BUDGET);

        assert_eq!(answer, Ok(Answer::Logged));
        assert!(receive(&m.peer, Duration::from_millis(500)).is_none());
    }

    /// A kill the relay asked for after passing a peer's KILL on is not sent
    /// again: that KILL already went to every peer but its sender.
    #[test]
    fn kill_after_a_relayed_kill_is_not_sent_twice() {
        let last_relayed = Arc::new(LastRelayed::default());
        assert!(last_relayed.claim());
        let m = mesh(false, last_relayed);

        let answer = notify_kill(&m.socket, "RELAY VIOLATION", false, NOTIFY_BUDGET);

        assert_eq!(answer, Ok(Answer::AlreadySent));
        assert!(receive(&m.peer, Duration::from_millis(500)).is_none());
    }

    /// The relay's own KILL opens the window: a second notice inside it
    /// sends no KILL with a new nonce.
    #[test]
    fn own_kill_opens_the_window() {
        let last_relayed = Arc::new(LastRelayed::default());
        let m = mesh(false, last_relayed.clone());

        let first = notify_kill(&m.socket, "usb", false, NOTIFY_BUDGET);
        assert_eq!(first, Ok(Answer::Sent));
        assert!(last_relayed.covers_now());
        let datagram = receive(&m.peer, Duration::from_millis(500)).expect("the peer got no KILL");
        let nonce = protocol::deserialize(&datagram).unwrap().0.nonce;

        let second = notify_kill(&m.socket, "usb", false, NOTIFY_BUDGET);
        assert_eq!(second, Ok(Answer::AlreadySent));
        while let Some(datagram) = receive(&m.peer, Duration::from_millis(300)) {
            assert_eq!(protocol::deserialize(&datagram).unwrap().0.nonce, nonce);
        }
    }

    #[test]
    fn claim_opens_one_window_and_keeps_its_start() {
        let last_relayed = LastRelayed::with_window(Duration::from_secs(1));

        assert!(last_relayed.claim());
        let started = last_relayed.current.lock().unwrap().started;
        thread::sleep(Duration::from_millis(10));
        assert!(!last_relayed.claim());
        assert_eq!(last_relayed.current.lock().unwrap().started, started);

        // At least 1.11 s after the first claim, so its window has closed.
        thread::sleep(Duration::from_millis(1100));
        assert!(last_relayed.claim());
        assert!(last_relayed.current.lock().unwrap().started > started);
    }

    #[test]
    fn peer_kill_asks_once_in_a_window_the_notice_opened() {
        let last_relayed = LastRelayed::with_window(Duration::from_secs(1));

        assert!(last_relayed.claim());
        assert_eq!(last_relayed.claim_for_peer(), PeerKill::KillOnly);
        assert_eq!(last_relayed.claim_for_peer(), PeerKill::AckOnly);

        // At least 1.1 s after the claim, so its window has closed.
        thread::sleep(Duration::from_millis(1100));
        assert!(last_relayed.claim());
        assert_eq!(last_relayed.claim_for_peer(), PeerKill::KillOnly);
        assert_eq!(last_relayed.claim_for_peer(), PeerKill::AckOnly);
    }

    #[test]
    fn peer_kill_does_not_ask_again_in_a_window_the_listener_opened() {
        let last_relayed = LastRelayed::default();

        assert_eq!(last_relayed.claim_for_peer(), PeerKill::KillAndPassOn);
        assert_eq!(last_relayed.claim_for_peer(), PeerKill::AckOnly);
        assert!(!last_relayed.claim());
        assert_eq!(last_relayed.claim_for_peer(), PeerKill::AckOnly);
    }

    #[test]
    fn unreadable_notice_is_rejected() {
        let m = mesh(false, Arc::default());

        let mut stream = UnixStream::connect(&m.socket).unwrap();
        stream.write_all(b"{\"event\":\"kill\"}\n").unwrap();
        let mut reply = String::new();
        BufReader::new(&stream).read_line(&mut reply).unwrap();

        assert_eq!(reply, "{\"result\":\"rejected\"}\n");
        assert!(receive(&m.peer, Duration::from_millis(200)).is_none());
    }

    #[test]
    fn notice_with_no_peer_address_is_not_answered_sent() {
        let m = mesh_with(false, Arc::default(), false);

        let answer = notify_kill(&m.socket, "usb", false, NOTIFY_BUDGET);

        assert_eq!(answer, Ok(Answer::NotSent));
        assert!(receive(&m.peer, Duration::from_millis(200)).is_none());
    }

    #[test]
    fn bind_refuses_an_open_directory() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();

        let err = bind(&dir.path().join("notify.sock")).unwrap_err();

        assert!(err.contains("mode 0700"), "{err}");
    }

    /// A temp directory with mode 0700, as the relay's runtime directory is.
    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn directory_of_another_user_is_refused() {
        let dir = Path::new("/run/plugkill-relay");

        let err = check_private_dir(dir, true, 0o40700, 1000, 0).unwrap_err();

        assert!(err.contains("/run/plugkill-relay"), "{err}");
        assert!(err.contains("belongs to uid 0"), "{err}");
        assert!(check_private_dir(dir, true, 0o40700, 0, 0).is_ok());
    }

    #[test]
    fn bind_accepts_a_private_directory_the_relays_user_made() {
        let dir = private_dir();

        assert!(bind(&dir.path().join("notify.sock")).is_ok());
    }

    #[test]
    fn bind_replaces_a_stale_socket_and_locks_it_down() {
        let dir = private_dir();
        let path = dir.path().join("notify.sock");
        drop(UnixListener::bind(&path).unwrap());

        let _listener = bind(&path).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn bind_refuses_a_live_socket_and_leaves_it() {
        let dir = private_dir();
        let path = dir.path().join("notify.sock");
        let running = UnixListener::bind(&path).unwrap();

        let err = bind(&path).unwrap_err();

        assert!(err.contains("served by another process"), "{err}");
        running.set_nonblocking(true).unwrap();
        // The probe, then a client that comes after it.
        assert!(running.accept().is_ok(), "the probe did not reach it");
        let _client = UnixStream::connect(&path).expect("the running socket is gone");
        assert!(running.accept().is_ok());
    }

    #[test]
    fn bind_leaves_a_file_that_is_not_a_socket() {
        let dir = private_dir();
        let path = dir.path().join("notify.sock");
        fs::write(&path, "keep").unwrap();

        let err = bind(&path).unwrap_err();

        assert!(err.contains("not a socket"), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "keep");
    }

    #[test]
    fn bind_creates_its_directory_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay").join("notify.sock");

        let _listener = bind(&path).unwrap();

        let mode = fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}
