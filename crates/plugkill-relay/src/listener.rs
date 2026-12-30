use crate::config::Config;
use crate::crypto::{self, NonceCache};
use crate::notify::{LastRelayed, PeerKill};
use crate::protocol::{self, PacketType};
use crate::sender::{self, FirstRound, FirstRoundOver};
use crate::trigger;
use log::{error, info, warn};
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TIMESTAMP_WINDOW_SECS: u64 = 5;

/// How long one receive waits before the listener looks at `shutdown` again.
const RECV_TIMEOUT: Duration = Duration::from_millis(500);

/// Starts this machine's kill sequence with a peer's reason. A direct
/// power-off waits for the first round of the pass-on first.
type LocalKill = Arc<dyn Fn(&str, FirstRoundOver) + Send + Sync>;

/// The threads of the local kills this listener started. `main` owns the
/// list and waits for them before the relay exits: each may still have to
/// power off.
pub type LocalKills = Mutex<Vec<thread::JoinHandle<()>>>;

/// Bind the UDP socket the listener serves.
pub fn bind(port: u16) -> Result<UdpSocket, String> {
    let bind_addr = format!("0.0.0.0:{port}");
    UdpSocket::bind(&bind_addr).map_err(|e| format!("cannot bind UDP {bind_addr}: {e}"))
}

/// Run the UDP listener on `socket`. Returns when `shutdown` is set, or
/// early when the socket cannot be served.
/// When `dry_run` is true, KILL packets are validated and ACKed but
/// no local kill or chain propagation is triggered.
pub fn run(socket: &UdpSocket, node: &Node, shutdown: &AtomicBool) {
    let local_kill = plugkill_kill(
        node.config.general.plugkill_socket.clone(),
        trigger::force_poweroff,
    );
    if let Err(e) = serve(socket, node, shutdown, &local_kill) {
        error!("UDP listener: {e}");
    }
}

/// Ask plugkill on `plugkill_socket` to kill. When that ends in `power_off`,
/// wait for the first round of the pass-on, [`sender::POWER_OFF_WAIT`] at
/// most, before it.
fn plugkill_kill(
    plugkill_socket: PathBuf,
    power_off: impl Fn() + Send + Sync + 'static,
) -> LocalKill {
    Arc::new(move |reason: &str, first_round: FirstRoundOver| {
        trigger::trigger_local_kill(&plugkill_socket, reason, &|| {
            first_round.wait(sender::POWER_OFF_WAIT);
            power_off();
        })
    })
}

/// What the listener acts with.
pub struct Node<'a> {
    pub config: &'a Config,
    pub private_key: &'a [u8; 32],
    pub our_pubkey: &'a [u8; 32],
    pub dry_run: bool,
    pub last_relayed: &'a LastRelayed,
    pub local_kills: &'a LocalKills,
}

/// Answer datagrams on `socket` until `shutdown` is set. `local_kill` starts
/// this machine's kill sequence with the peer's reason.
fn serve(
    socket: &UdpSocket,
    node: &Node,
    shutdown: &AtomicBool,
    local_kill: &LocalKill,
) -> Result<(), String> {
    let config = node.config;
    socket
        .set_read_timeout(Some(RECV_TIMEOUT))
        .map_err(|e| format!("cannot set the receive timeout: {e}"))?;

    let mut nonce_cache = NonceCache::new();
    let mut recv_buf = [0u8; protocol::MAX_PACKET_SIZE];

    while !shutdown.load(Ordering::Relaxed) {
        let (len, src) = match socket.recv_from(&mut recv_buf) {
            Ok(r) => r,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(e) => {
                warn!("recv error: {e}");
                continue;
            }
        };

        let data = &recv_buf[..len];

        let (packet, msg_bytes, sig) = match protocol::deserialize(data) {
            Ok(r) => r,
            Err(_) => continue,
        };

        let peer = match config.peers.iter().find(|p| {
            p.decode_pubkey()
                .map(|pk| pk == packet.sender_id)
                .unwrap_or(false)
        }) {
            Some(p) => p,
            None => continue,
        };

        if !crypto::verify(&packet.sender_id, msg_bytes, &sig) {
            warn!("invalid signature from peer '{}' ({})", peer.name, src);
            continue;
        }

        let diff = unix_now().abs_diff(packet.timestamp);
        if diff > TIMESTAMP_WINDOW_SECS {
            warn!(
                "stale packet from '{}': timestamp delta {}s",
                peer.name, diff
            );
            continue;
        }

        // A sender reads the ACKs for its KILL on a socket of its own. An ACK
        // here would only take a place in the nonce cache, and enough of them
        // push out the nonce of a KILL this node acted on.
        if packet.packet_type != PacketType::Kill {
            continue;
        }

        // A known nonce is a retry of a KILL this node already acted on. Its
        // sender resends because it got no ACK, so answer it again.
        if nonce_cache.check_and_insert(&packet.nonce) {
            info!("KILL from '{}' ({}) again, ACKing again", peer.name, src);
            send_ack(
                socket,
                src,
                &packet.nonce,
                node.private_key,
                node.our_pubkey,
            );
            continue;
        }

        info!(
            "KILL received from '{}' ({}): reason={}",
            peer.name, src, packet.reason
        );

        send_ack(
            socket,
            src,
            &packet.nonce,
            node.private_key,
            node.our_pubkey,
        );

        if node.dry_run {
            warn!("[DRY RUN] would trigger local kill and relay to peers, skipping");
            continue;
        }
        match node.last_relayed.claim_for_peer() {
            PeerKill::KillAndPassOn => {
                // Claimed before the local kill: the daemon's notice of
                // that kill must find this KILL already passed on.
                let (first_round, first_round_over) = sender::first_round();
                start_local_kill(
                    local_kill,
                    &packet.reason,
                    first_round_over,
                    node.local_kills,
                );
                relay(node, &packet.reason, packet.sender_id, first_round);
            }
            PeerKill::KillOnly => {
                info!(
                    "KILL from '{}' came after plugkill's own kill, asking for the local kill \
                     once in case plugkill died, not passing it on",
                    peer.name
                );
                start_local_kill(
                    local_kill,
                    &packet.reason,
                    sender::no_first_round(),
                    node.local_kills,
                );
            }
            PeerKill::AckOnly => {
                info!(
                    "KILL from '{}' came after this relay asked for the local kill, only ACKed",
                    peer.name
                );
            }
        }
    }
    Ok(())
}

/// Wait for every local kill in `local_kills`, also those started while
/// waiting.
pub fn join_local_kills(local_kills: &LocalKills) {
    loop {
        let started =
            std::mem::take(&mut *local_kills.lock().unwrap_or_else(PoisonError::into_inner));
        if started.is_empty() {
            return;
        }
        for handle in started {
            let _ = handle.join();
        }
    }
}

/// Seconds since the Unix epoch, 0 for a clock set before it. A KILL then
/// fails the timestamp check instead of ending the listener.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Call `local_kill` on a thread of its own and return once that thread is
/// calling it. Asking the daemon and watching it start takes seconds, and the
/// listener keeps answering retries meanwhile. The thread is in `local_kills`
/// when this returns.
fn start_local_kill(
    local_kill: &LocalKill,
    reason: &str,
    first_round: FirstRoundOver,
    local_kills: &LocalKills,
) {
    let (calling, called) = mpsc::channel();
    let kill = Arc::clone(local_kill);
    let owned_reason = reason.to_string();
    let spawned = thread::Builder::new()
        .name("local-kill".to_string())
        .spawn(move || {
            let _ = calling.send(());
            kill(&owned_reason, first_round);
        });
    match spawned {
        Ok(handle) => {
            local_kills
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(handle);
            let _ = called.recv();
        }
        Err(e) => {
            error!("cannot start the local kill thread, killing from the listener: {e}");
            // The pass-on starts only after this returns, so there is no
            // first round to wait for.
            local_kill(reason, sender::no_first_round());
        }
    }
}

/// Pass a peer's KILL on to every other peer, on its own thread so the
/// listener keeps answering retries. The fan-out holds `first_round` until
/// its first round is over.
fn relay(node: &Node, reason: &str, sender_id: [u8; 32], first_round: FirstRound) {
    let config = node.config.clone();
    let private_key = *node.private_key;
    let our_pubkey = *node.our_pubkey;
    let wire_reason = format!("relay:{reason}");
    let fallback_round = first_round.clone();
    let spawned = thread::Builder::new()
        .name("relay".to_string())
        .spawn(move || {
            let result = sender::fan_out(
                &config,
                &private_key,
                &our_pubkey,
                &wire_reason,
                Some(&sender_id),
                Some(first_round),
            );
            log_timed_out(&result);
        });
    if let Err(e) = spawned {
        error!("cannot start the relay thread, relaying from the listener: {e}");
        let result = sender::fan_out(
            node.config,
            node.private_key,
            node.our_pubkey,
            &format!("relay:{reason}"),
            Some(&sender_id),
            Some(fallback_round),
        );
        log_timed_out(&result);
    }
}

fn log_timed_out(result: &sender::FanOutResult) {
    for name in &result.timed_out {
        error!("relayed KILL: peer '{name}' timed out");
    }
}

fn send_ack(
    socket: &UdpSocket,
    dest: std::net::SocketAddr,
    kill_nonce: &[u8; 16],
    private_key: &[u8; 32],
    our_pubkey: &[u8; 32],
) {
    let timestamp = unix_now();
    let ack_nonce = crypto::random_nonce();
    let reason = hex::encode(kill_nonce);

    let packet = protocol::serialize(
        PacketType::Ack,
        timestamp,
        &ack_nonce,
        our_pubkey,
        &reason,
        |msg| crypto::sign(private_key, msg),
    );

    if let Err(e) = socket.send_to(&packet, dest) {
        warn!("failed to send ACK to {}: {e}", dest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PeerConfig, RetryConfig};
    use base64::prelude::*;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    fn peer(name: &str, pubkey: &[u8; 32], addr: Option<SocketAddr>) -> PeerConfig {
        PeerConfig {
            name: name.to_string(),
            pubkey: BASE64_STANDARD.encode(pubkey),
            addresses: addr.map(|a| a.to_string()).into_iter().collect(),
        }
    }

    fn config(peers: Vec<PeerConfig>) -> Config {
        Config {
            general: Default::default(),
            retry: RetryConfig {
                ack_timeout_ms: 20,
                max_retries: 1,
                retry_deadline_secs: 1,
            },
            peers,
        }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn kill_packet(
        private_key: &[u8; 32],
        pubkey: &[u8; 32],
        nonce: &[u8; 16],
        ts: u64,
    ) -> Vec<u8> {
        protocol::serialize(PacketType::Kill, ts, nonce, pubkey, "usb", |msg| {
            crypto::sign(private_key, msg)
        })
    }

    /// A listener serving `socket` on its own thread until dropped. Its local
    /// kill is `local_kill`, never the real one.
    struct Running {
        shutdown: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
        local_kills: Arc<LocalKills>,
    }

    impl Drop for Running {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn listen(
        socket: UdpSocket,
        config: Config,
        private_key: [u8; 32],
        last_relayed: Arc<LastRelayed>,
        local_kill: impl Fn(&str) + Send + Sync + 'static,
    ) -> Running {
        let local_kill: LocalKill = Arc::new(move |reason: &str, _| local_kill(reason));
        listen_with(socket, config, private_key, last_relayed, local_kill)
    }

    fn listen_with(
        socket: UdpSocket,
        config: Config,
        private_key: [u8; 32],
        last_relayed: Arc<LastRelayed>,
        local_kill: LocalKill,
    ) -> Running {
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
        let local_kills = Arc::new(LocalKills::default());
        let kills = local_kills.clone();
        let our_pubkey = ed25519_dalek::SigningKey::from_bytes(&private_key)
            .verifying_key()
            .to_bytes();
        let handle = thread::spawn(move || {
            let node = Node {
                config: &config,
                private_key: &private_key,
                our_pubkey: &our_pubkey,
                dry_run: false,
                last_relayed: &last_relayed,
                local_kills: &kills,
            };
            serve(&socket, &node, &flag, &local_kill).unwrap();
        });
        Running {
            shutdown,
            handle: Some(handle),
            local_kills,
        }
    }

    /// Wait for an ACK of `nonce` signed by `pubkey`.
    fn receive_ack(socket: &UdpSocket, nonce: &[u8; 16], pubkey: &[u8; 32]) -> bool {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; protocol::MAX_PACKET_SIZE];
        let Ok(n) = socket.recv(&mut buf) else {
            return false;
        };
        let (packet, msg, sig) = protocol::deserialize(&buf[..n]).unwrap();
        packet.packet_type == PacketType::Ack
            && packet.sender_id == *pubkey
            && packet.reason == hex::encode(nonce)
            && crypto::verify(pubkey, msg, &sig)
    }

    /// The local kill thread has started before the KILL goes on to the next
    /// peer, and the kill is called after the window was claimed. The thread
    /// signals just before it calls the kill, so the call itself can come
    /// after the datagram on a busy machine.
    #[test]
    fn local_kill_comes_before_the_first_forwarded_datagram() {
        let (origin_key, origin_pub) = crypto::generate_keypair();
        let (node_key, _) = crypto::generate_keypair();
        let (_, next_pub) = crypto::generate_keypair();
        let next = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = socket.local_addr().unwrap();

        let (called, calls) = mpsc::channel();
        let called = Mutex::new(called);
        let last_relayed = Arc::new(LastRelayed::default());
        let marked = last_relayed.clone();
        let node = listen(
            socket,
            config(vec![
                peer("origin", &origin_pub, None),
                peer("next", &next_pub, Some(next.local_addr().unwrap())),
            ]),
            node_key,
            last_relayed,
            move |_| {
                let _ = called.lock().unwrap().send(marked.covers_now());
            },
        );

        let local_kills = node.local_kills.clone();
        let forwarded = thread::spawn(move || {
            next.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut buf = [0u8; protocol::MAX_PACKET_SIZE];
            next.recv(&mut buf).ok()?;
            Some(local_kills.lock().unwrap().len())
        });

        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let nonce = crypto::random_nonce();
        let kill = kill_packet(&origin_key, &origin_pub, &nonce, now_secs());
        origin.send_to(&kill, node_addr).unwrap();

        assert_eq!(
            forwarded.join().unwrap(),
            Some(1),
            "no KILL went on, or before the local kill thread started"
        );
        assert_eq!(
            calls.recv_timeout(Duration::from_secs(3)),
            Ok(true),
            "the local kill was not called, or before the window was claimed"
        );
    }

    /// A local kill that has not returned holds up neither the pass-on nor
    /// the ACK of a retry.
    #[test]
    fn local_kill_that_hangs_delays_neither_pass_on_nor_ack() {
        let (origin_key, origin_pub) = crypto::generate_keypair();
        let (node_key, node_pub) = crypto::generate_keypair();
        let (_, next_pub) = crypto::generate_keypair();
        let next = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = socket.local_addr().unwrap();

        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let _node = listen(
            socket,
            config(vec![
                peer("origin", &origin_pub, None),
                peer("next", &next_pub, Some(next.local_addr().unwrap())),
            ]),
            node_key,
            Arc::default(),
            move |_| {
                // Bounded, so a listener that waits for this fails the test
                // rather than hanging it.
                let _ = released
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
            },
        );

        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let nonce = crypto::random_nonce();
        let sent = Instant::now();
        origin
            .send_to(
                &kill_packet(&origin_key, &origin_pub, &nonce, now_secs()),
                node_addr,
            )
            .unwrap();

        // Well above a loaded machine, and below the local kill's 5 s bound.
        next.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; protocol::MAX_PACKET_SIZE];
        let n = next.recv(&mut buf).expect("the next peer got no KILL");
        let elapsed = sent.elapsed();
        assert_eq!(
            protocol::deserialize(&buf[..n]).unwrap().0.packet_type,
            PacketType::Kill
        );
        assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");

        assert!(receive_ack(&origin, &nonce, &node_pub), "no first ACK");
        let retry = kill_packet(&origin_key, &origin_pub, &nonce, now_secs());
        origin.send_to(&retry, node_addr).unwrap();
        assert!(
            receive_ack(&origin, &nonce, &node_pub),
            "no ACK of the retry"
        );

        release.send(()).unwrap();
    }

    /// A local kill still runs when the listener has ended. `main` waits for
    /// it in the list the listener puts it in: it may still have to power off.
    #[test]
    fn shutdown_waits_for_the_local_kill() {
        let (origin_key, origin_pub) = crypto::generate_keypair();
        let (node_key, node_pub) = crypto::generate_keypair();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = socket.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let finished = done.clone();
        let node = listen(
            socket,
            config(vec![peer("origin", &origin_pub, None)]),
            node_key,
            Arc::default(),
            move |_| {
                thread::sleep(Duration::from_millis(700));
                finished.store(true, Ordering::SeqCst);
            },
        );

        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let nonce = crypto::random_nonce();
        let kill = kill_packet(&origin_key, &origin_pub, &nonce, now_secs());
        origin.send_to(&kill, node_addr).unwrap();
        assert!(receive_ack(&origin, &nonce, &node_pub), "no ACK");
        let local_kills = node.local_kills.clone();
        drop(node);
        join_local_kills(&local_kills);

        assert!(done.load(Ordering::SeqCst), "the wait ended first");
    }

    #[test]
    fn join_local_kills_waits_for_a_kill_that_takes_700_ms() {
        let done = Arc::new(AtomicBool::new(false));
        let finished = done.clone();
        let local_kills = LocalKills::default();
        local_kills.lock().unwrap().push(thread::spawn(move || {
            thread::sleep(Duration::from_millis(700));
            finished.store(true, Ordering::SeqCst);
        }));

        join_local_kills(&local_kills);

        assert!(done.load(Ordering::SeqCst), "the wait ended first");
        assert!(local_kills.lock().unwrap().is_empty());
    }

    #[test]
    fn started_local_kill_is_in_the_shared_list() {
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let local_kill: LocalKill = Arc::new(move |_, _| {
            let _ = released
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
        });
        let local_kills = LocalKills::default();

        start_local_kill(&local_kill, "usb", sender::first_round().1, &local_kills);

        assert_eq!(local_kills.lock().unwrap().len(), 1);
        release.send(()).unwrap();
        join_local_kills(&local_kills);
    }

    /// The sender resends because the ACK got lost. The node answers both
    /// and kills once.
    #[test]
    fn retry_with_the_same_nonce_is_acked_again_and_kills_once() {
        let (origin_key, origin_pub) = crypto::generate_keypair();
        let (node_key, node_pub) = crypto::generate_keypair();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = socket.local_addr().unwrap();
        let kills = Arc::new(AtomicUsize::new(0));
        let counted = kills.clone();
        let _node = listen(
            socket,
            config(vec![peer("origin", &origin_pub, None)]),
            node_key,
            Arc::default(),
            move |_| {
                counted.fetch_add(1, Ordering::SeqCst);
            },
        );

        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let nonce = crypto::random_nonce();
        let first = now_secs();
        origin
            .send_to(
                &kill_packet(&origin_key, &origin_pub, &nonce, first),
                node_addr,
            )
            .unwrap();
        assert!(receive_ack(&origin, &nonce, &node_pub), "no first ACK");

        let retry = kill_packet(&origin_key, &origin_pub, &nonce, first + 1);
        origin.send_to(&retry, node_addr).unwrap();
        assert!(receive_ack(&origin, &nonce, &node_pub), "no second ACK");

        thread::sleep(Duration::from_millis(100));
        assert_eq!(kills.load(Ordering::SeqCst), 1);
    }

    /// ACKs do not take places in the nonce cache. Were they to, more ACKs
    /// than it holds would push out the nonce of a KILL, and a replay of
    /// that KILL would count as new. The window has zero length, so only the
    /// cache tells a replay from a new KILL.
    #[test]
    fn acks_do_not_push_a_kill_out_of_the_nonce_cache() {
        // More than the 1000 nonces the cache holds, in batches a loopback
        // socket takes without dropping any.
        const ACKS: usize = 1100;
        const BATCH: usize = 50;

        let (origin_key, origin_pub) = crypto::generate_keypair();
        let (node_key, node_pub) = crypto::generate_keypair();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = socket.local_addr().unwrap();
        let kills = Arc::new(AtomicUsize::new(0));
        let counted = kills.clone();
        let _node = listen(
            socket,
            config(vec![peer("origin", &origin_pub, None)]),
            node_key,
            Arc::new(LastRelayed::with_window(Duration::ZERO)),
            move |_| {
                counted.fetch_add(1, Ordering::SeqCst);
            },
        );

        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let nonce = crypto::random_nonce();
        let kill_again = || {
            let kill = kill_packet(&origin_key, &origin_pub, &nonce, now_secs());
            origin.send_to(&kill, node_addr).unwrap();
            assert!(receive_ack(&origin, &nonce, &node_pub), "no ACK");
        };
        kill_again();
        thread::sleep(Duration::from_millis(100));
        assert_eq!(kills.load(Ordering::SeqCst), 1);

        for _ in 0..ACKS / BATCH {
            for _ in 0..BATCH {
                let ack = protocol::serialize(
                    PacketType::Ack,
                    now_secs(),
                    &crypto::random_nonce(),
                    &origin_pub,
                    &hex::encode(crypto::random_nonce()),
                    |msg| crypto::sign(&origin_key, msg),
                );
                origin.send_to(&ack, node_addr).unwrap();
            }
            // The listener reads in order: the ACK of this retry shows it
            // has read the batch.
            kill_again();
        }
        kill_again();

        thread::sleep(Duration::from_millis(100));
        assert_eq!(kills.load(Ordering::SeqCst), 1);
    }

    /// Every node lists every other node with its address. The origin's
    /// window is open, as after its notify path sent the KILL. One KILL from
    /// it kills every other node once. The origin kills once if a pass-on
    /// reaches it, as it would if its daemon had died, and otherwise not.
    fn one_kill_in_a_mesh(size: usize) {
        let keys: Vec<_> = (0..size).map(|_| crypto::generate_keypair()).collect();
        let sockets: Vec<_> = (0..size)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let addrs: Vec<_> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
        let peers_of = |i: usize| -> Vec<PeerConfig> {
            (0..size)
                .filter(|&j| j != i)
                .map(|j| peer(&format!("node{j}"), &keys[j].1, Some(addrs[j])))
                .collect()
        };

        let origin_window = Arc::new(LastRelayed::default());
        assert!(origin_window.claim());
        let kills: Vec<_> = (0..size).map(|_| Arc::new(AtomicUsize::new(0))).collect();
        let _nodes: Vec<_> = sockets
            .into_iter()
            .enumerate()
            .map(|(i, socket)| {
                let window = if i == 0 {
                    origin_window.clone()
                } else {
                    Arc::default()
                };
                let counted = kills[i].clone();
                listen(socket, config(peers_of(i)), keys[i].0, window, move |_| {
                    counted.fetch_add(1, Ordering::SeqCst);
                })
            })
            .collect();

        let result = sender::fan_out(
            &config(peers_of(0)),
            &keys[0].0,
            &keys[0].1,
            "usb",
            None,
            None,
        );
        let mut acked = result.acked;
        acked.sort();
        let others: Vec<_> = (1..size).map(|j| format!("node{j}")).collect();
        assert_eq!(acked, others);

        let deadline = Instant::now() + Duration::from_secs(5);
        while kills[1..].iter().any(|k| k.load(Ordering::SeqCst) == 0) && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(500));

        let counted: Vec<_> = kills.iter().map(|k| k.load(Ordering::SeqCst)).collect();
        assert!(counted[0] <= 1, "{counted:?}");
        assert!(counted[1..].iter().all(|&k| k == 1), "{counted:?}");
    }

    #[test]
    fn one_kill_in_a_mesh_of_three_kills_each_node_once() {
        one_kill_in_a_mesh(3);
    }

    #[test]
    fn one_kill_in_a_mesh_of_four_kills_each_node_once() {
        one_kill_in_a_mesh(4);
    }

    /// A node that knows the origin, without an address, and a third peer
    /// that never answers.
    struct Triangle {
        origin: UdpSocket,
        origin_key: [u8; 32],
        origin_pub: [u8; 32],
        node_addr: SocketAddr,
        node_pub: [u8; 32],
        third: UdpSocket,
        kills: Arc<AtomicUsize>,
        _node: Running,
    }

    fn triangle(window: Arc<LastRelayed>) -> Triangle {
        let (origin_key, origin_pub) = crypto::generate_keypair();
        let (node_key, node_pub) = crypto::generate_keypair();
        let (_, third_pub) = crypto::generate_keypair();
        let third = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = socket.local_addr().unwrap();
        let kills = Arc::new(AtomicUsize::new(0));
        let counted = kills.clone();
        let node = listen(
            socket,
            config(vec![
                peer("origin", &origin_pub, None),
                peer("third", &third_pub, Some(third.local_addr().unwrap())),
            ]),
            node_key,
            window,
            move |_| {
                counted.fetch_add(1, Ordering::SeqCst);
            },
        );
        Triangle {
            origin: UdpSocket::bind("127.0.0.1:0").unwrap(),
            origin_key,
            origin_pub,
            node_addr,
            node_pub,
            third,
            kills,
            _node: node,
        }
    }

    impl Triangle {
        /// Send a KILL from the origin and wait for its ACK.
        fn kill(&self, nonce: &[u8; 16]) {
            let kill = kill_packet(&self.origin_key, &self.origin_pub, nonce, now_secs());
            self.origin.send_to(&kill, self.node_addr).unwrap();
            assert!(receive_ack(&self.origin, nonce, &self.node_pub), "no ACK");
        }

        /// The nonces of the KILLs the third peer got, until it hears
        /// nothing for 300 ms.
        fn third_heard(&self) -> Vec<[u8; 16]> {
            self.third
                .set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            let mut buf = [0u8; protocol::MAX_PACKET_SIZE];
            let mut nonces = Vec::new();
            while let Ok(n) = self.third.recv(&mut buf) {
                nonces.push(protocol::deserialize(&buf[..n]).unwrap().0.nonce);
            }
            nonces
        }
    }

    #[test]
    fn second_kill_inside_the_window_is_only_acked() {
        let t = triangle(Arc::default());
        let (first, second) = (crypto::random_nonce(), crypto::random_nonce());

        t.kill(&first);
        t.kill(&second);
        // The ACK of this retry shows the node is done with the second KILL.
        t.kill(&second);

        assert_eq!(t.kills.load(Ordering::SeqCst), 1);
        let heard = t.third_heard();
        assert!(!heard.is_empty(), "the third peer got no KILL");
        assert!(heard.iter().all(|n| *n == heard[0]), "{heard:?}");
    }

    /// The daemon's notice opened the window, as the notify path does it.
    /// The daemon may have died in its kill, so the first peer's KILL asks
    /// for the local kill once.
    #[test]
    fn kill_after_the_daemons_own_kill_asks_for_the_local_kill_once() {
        let window = Arc::new(LastRelayed::default());
        assert!(window.claim());
        let t = triangle(window);
        let (first, second) = (crypto::random_nonce(), crypto::random_nonce());

        t.kill(&first);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(t.kills.load(Ordering::SeqCst), 1);

        t.kill(&second);
        // The ACK of this retry shows the node is done with the second KILL.
        t.kill(&second);

        thread::sleep(Duration::from_millis(100));
        assert_eq!(t.kills.load(Ordering::SeqCst), 1);
        assert!(t.third_heard().is_empty());
    }

    #[test]
    fn stale_kill_is_neither_acked_nor_acted_on() {
        let (origin_key, origin_pub) = crypto::generate_keypair();
        let (node_key, node_pub) = crypto::generate_keypair();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = socket.local_addr().unwrap();
        let kills = Arc::new(AtomicUsize::new(0));
        let counted = kills.clone();
        let _node = listen(
            socket,
            config(vec![peer("origin", &origin_pub, None)]),
            node_key,
            Arc::default(),
            move |_| {
                counted.fetch_add(1, Ordering::SeqCst);
            },
        );

        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let nonce = crypto::random_nonce();
        let stale = now_secs() - TIMESTAMP_WINDOW_SECS - 2;
        origin
            .send_to(
                &kill_packet(&origin_key, &origin_pub, &nonce, stale),
                node_addr,
            )
            .unwrap();

        assert!(!receive_ack(&origin, &nonce, &node_pub));
        assert_eq!(kills.load(Ordering::SeqCst), 0);
    }

    /// A peer that comes up two seconds after the fan-out began gets a KILL
    /// that passes its timestamp check, acts on it and ACKs it.
    #[test]
    fn peer_that_listens_two_seconds_late_still_gets_the_kill() {
        let (sender_key, sender_pub) = crypto::generate_keypair();
        let (late_key, late_pub) = crypto::generate_keypair();
        let late_addr = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();

        let mut sender_config = config(vec![peer("late", &late_pub, Some(late_addr))]);
        sender_config.retry = RetryConfig {
            ack_timeout_ms: 50,
            max_retries: 3,
            retry_deadline_secs: 6,
        };
        let started = Instant::now();
        let fan = thread::spawn(move || {
            sender::fan_out(&sender_config, &sender_key, &sender_pub, "usb", None, None)
        });

        thread::sleep(Duration::from_secs(2));
        let kills = Arc::new(AtomicUsize::new(0));
        let counted = kills.clone();
        let _late = listen(
            UdpSocket::bind(late_addr).unwrap(),
            config(vec![peer("sender", &sender_pub, None)]),
            late_key,
            Arc::default(),
            move |_| {
                counted.fetch_add(1, Ordering::SeqCst);
            },
        );

        let result = fan.join().unwrap();
        assert_eq!(result.acked, ["late"]);
        assert!(result.timed_out.is_empty());
        assert!(started.elapsed() < Duration::from_secs(4));
        // The ACK goes out before the local kill, which runs on its own thread.
        thread::sleep(Duration::from_millis(100));
        assert_eq!(kills.load(Ordering::SeqCst), 1);
    }

    /// The nonces of the KILLs waiting on `socket`.
    fn waiting_kills(socket: &UdpSocket) -> Vec<[u8; 16]> {
        socket.set_nonblocking(true).unwrap();
        let mut buf = [0u8; protocol::MAX_PACKET_SIZE];
        let mut nonces = Vec::new();
        while let Ok(n) = socket.recv(&mut buf) {
            let (packet, _, _) = protocol::deserialize(&buf[..n]).unwrap();
            assert_eq!(packet.packet_type, PacketType::Kill);
            nonces.push(packet.nonce);
        }
        nonces
    }

    /// plugkill is not running, so the local kill powers off directly. By
    /// then the next peer, which never ACKs, has had the whole first round.
    #[test]
    fn direct_power_off_waits_for_the_first_round_of_the_pass_on() {
        let dir = tempfile::tempdir().unwrap();
        let (origin_key, origin_pub) = crypto::generate_keypair();
        let (node_key, _) = crypto::generate_keypair();
        let (_, next_pub) = crypto::generate_keypair();
        let next = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = socket.local_addr().unwrap();
        let mut cfg = config(vec![
            peer("origin", &origin_pub, None),
            peer("next", &next_pub, Some(next.local_addr().unwrap())),
        ]);
        cfg.general.plugkill_socket = dir.path().join("missing.sock");
        cfg.retry = RetryConfig {
            ack_timeout_ms: 50,
            max_retries: 3,
            retry_deadline_secs: 0,
        };
        let (powered_off, power_offs) = mpsc::channel();
        let local_kill = plugkill_kill(cfg.general.plugkill_socket.clone(), move || {
            let _ = powered_off.send((Instant::now(), waiting_kills(&next)));
        });
        let _node = listen_with(socket, cfg, node_key, Arc::default(), local_kill);

        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let kill = kill_packet(
            &origin_key,
            &origin_pub,
            &crypto::random_nonce(),
            now_secs(),
        );
        let sent = Instant::now();
        origin.send_to(&kill, node_addr).unwrap();

        let (at, nonces) = power_offs
            .recv_timeout(Duration::from_secs(5))
            .expect("no power-off");
        let elapsed = at.duration_since(sent);
        assert!(elapsed >= Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert_eq!(nonces.len(), 4, "{nonces:?}");
        assert!(nonces.iter().all(|n| *n == nonces[0]), "{nonces:?}");
    }

    /// The only peer with an address is the one the KILL came from, so there
    /// is no first round to wait for.
    #[test]
    fn direct_power_off_does_not_wait_when_only_the_origin_is_a_peer() {
        let dir = tempfile::tempdir().unwrap();
        let (origin_key, origin_pub) = crypto::generate_keypair();
        let (node_key, node_pub) = crypto::generate_keypair();
        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = socket.local_addr().unwrap();
        let mut cfg = config(vec![peer(
            "origin",
            &origin_pub,
            Some(origin.local_addr().unwrap()),
        )]);
        cfg.general.plugkill_socket = dir.path().join("missing.sock");
        let (powered_off, power_offs) = mpsc::channel();
        let local_kill = plugkill_kill(cfg.general.plugkill_socket.clone(), move || {
            let _ = powered_off.send(Instant::now());
        });
        let _node = listen_with(socket, cfg, node_key, Arc::default(), local_kill);

        let nonce = crypto::random_nonce();
        let kill = kill_packet(&origin_key, &origin_pub, &nonce, now_secs());
        let sent = Instant::now();
        origin.send_to(&kill, node_addr).unwrap();

        let at = power_offs
            .recv_timeout(Duration::from_secs(5))
            .expect("no power-off");
        let elapsed = at.duration_since(sent);
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
        assert!(receive_ack(&origin, &nonce, &node_pub), "no ACK");
    }

    /// plugkill's own notice opened the window and its pass-on began then.
    /// A peer's KILL that ends in the direct power-off passes nothing on, so
    /// the power-off has no first round of its own to wait for.
    #[test]
    fn direct_power_off_after_the_daemons_own_kill_does_not_wait() {
        let dir = tempfile::tempdir().unwrap();
        let (origin_key, origin_pub) = crypto::generate_keypair();
        let (node_key, node_pub) = crypto::generate_keypair();
        let (_, next_pub) = crypto::generate_keypair();
        let next = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = socket.local_addr().unwrap();
        let mut cfg = config(vec![
            peer("origin", &origin_pub, None),
            peer("next", &next_pub, Some(next.local_addr().unwrap())),
        ]);
        cfg.general.plugkill_socket = dir.path().join("missing.sock");
        // A first round to "next" would outlast POWER_OFF_WAIT.
        cfg.retry = RetryConfig {
            ack_timeout_ms: 500,
            max_retries: 3,
            retry_deadline_secs: 0,
        };
        let (powered_off, power_offs) = mpsc::channel();
        let local_kill = plugkill_kill(cfg.general.plugkill_socket.clone(), move || {
            let _ = powered_off.send((Instant::now(), waiting_kills(&next)));
        });
        let window = Arc::new(LastRelayed::default());
        assert!(window.claim());
        let _node = listen_with(socket, cfg, node_key, window, local_kill);

        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let nonce = crypto::random_nonce();
        let kill = kill_packet(&origin_key, &origin_pub, &nonce, now_secs());
        let sent = Instant::now();
        origin.send_to(&kill, node_addr).unwrap();

        let (at, nonces) = power_offs
            .recv_timeout(Duration::from_secs(5))
            .expect("no power-off");
        let elapsed = at.duration_since(sent);
        assert!(elapsed < sender::POWER_OFF_WAIT / 2, "{elapsed:?}");
        assert!(nonces.is_empty(), "{nonces:?}");
        assert!(receive_ack(&origin, &nonce, &node_pub), "no ACK");
    }
}
