use crate::config::Config;
use crate::crypto::{self, NonceCache};
use crate::notify::LastRelayed;
use crate::protocol::{self, PacketType};
use crate::sender;
use crate::trigger;
use log::{error, info, warn};
use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const TIMESTAMP_WINDOW_SECS: u64 = 5;

/// Run the UDP listener. Blocks until `shutdown` is set to true.
/// When `dry_run` is true, KILL packets are validated and ACKed but
/// no local kill or chain propagation is triggered.
pub fn run(
    config: &Config,
    private_key: &[u8; 32],
    our_pubkey: &[u8; 32],
    shutdown: Arc<AtomicBool>,
    dry_run: bool,
    last_relayed: &LastRelayed,
) {
    let bind_addr = format!("0.0.0.0:{}", config.general.listen_port);
    let socket = match UdpSocket::bind(&bind_addr) {
        Ok(s) => s,
        Err(e) => {
            error!("failed to bind UDP listener on {bind_addr}: {e}");
            return;
        }
    };

    info!("listening on UDP {}", bind_addr);

    let node = Node {
        config,
        private_key,
        our_pubkey,
        dry_run,
        last_relayed,
    };
    serve(&socket, &node, &shutdown, &|reason| {
        trigger::trigger_local_kill(&config.general.plugkill_socket, reason)
    });
}

/// What the listener acts with.
struct Node<'a> {
    config: &'a Config,
    private_key: &'a [u8; 32],
    our_pubkey: &'a [u8; 32],
    dry_run: bool,
    last_relayed: &'a LastRelayed,
}

/// Answer datagrams on `socket` until `shutdown` is set. `local_kill` starts
/// this machine's kill sequence with the peer's reason.
fn serve(socket: &UdpSocket, node: &Node, shutdown: &AtomicBool, local_kill: &dyn Fn(&str)) {
    let config = node.config;
    socket
        .set_read_timeout(Some(std::time::Duration::from_millis(500)))
        .expect("failed to set read timeout");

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

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let diff = now.abs_diff(packet.timestamp);
        if diff > TIMESTAMP_WINDOW_SECS {
            warn!(
                "stale packet from '{}': timestamp delta {}s",
                peer.name, diff
            );
            continue;
        }

        // A known nonce is a retry of a KILL this node already acted on. Its
        // sender resends because it got no ACK, so answer it again.
        if nonce_cache.check_and_insert(&packet.nonce) {
            if packet.packet_type == PacketType::Kill {
                info!("KILL from '{}' ({}) again, ACKing again", peer.name, src);
                send_ack(
                    socket,
                    src,
                    &packet.nonce,
                    node.private_key,
                    node.our_pubkey,
                );
            }
            continue;
        }

        match packet.packet_type {
            PacketType::Kill => {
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
                } else {
                    // Before the local kill: the daemon's notice of that kill
                    // must find this KILL already passed on.
                    node.last_relayed.mark();
                    local_kill(&packet.reason);
                    relay(node, &packet.reason, packet.sender_id);
                }
            }
            PacketType::Ack => {}
        }
    }
}

/// Pass a peer's KILL on to every other peer, on its own thread so the
/// listener keeps answering retries.
fn relay(node: &Node, reason: &str, sender_id: [u8; 32]) {
    let config = node.config.clone();
    let private_key = *node.private_key;
    let our_pubkey = *node.our_pubkey;
    let wire_reason = format!("relay:{reason}");
    let spawned = thread::Builder::new()
        .name("relay".to_string())
        .spawn(move || {
            let result = sender::fan_out(
                &config,
                &private_key,
                &our_pubkey,
                &wire_reason,
                Some(&sender_id),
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
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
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
        local_kill: impl Fn(&str) + Send + 'static,
    ) -> Running {
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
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
            };
            serve(&socket, &node, &flag, &local_kill);
        });
        Running {
            shutdown,
            handle: Some(handle),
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

    /// The local kill has returned before the KILL goes on to the next peer.
    /// The stub takes 100 ms, so a fan-out started before it or beside it
    /// reaches the peer first.
    #[test]
    fn local_kill_comes_before_the_first_forwarded_datagram() {
        let (origin_key, origin_pub) = crypto::generate_keypair();
        let (node_key, _) = crypto::generate_keypair();
        let (_, next_pub) = crypto::generate_keypair();
        let next = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = socket.local_addr().unwrap();

        let events = Arc::new(Mutex::new(Vec::new()));
        let last_relayed = Arc::new(LastRelayed::default());
        let (seen, marked) = (events.clone(), last_relayed.clone());
        let _node = listen(
            socket,
            config(vec![
                peer("origin", &origin_pub, None),
                peer("next", &next_pub, Some(next.local_addr().unwrap())),
            ]),
            node_key,
            last_relayed,
            move |_| {
                let mark_first = marked.covers_now();
                thread::sleep(Duration::from_millis(100));
                seen.lock().unwrap().push(if mark_first {
                    "local kill"
                } else {
                    "local kill before mark"
                });
            },
        );

        let seen = events.clone();
        let forwarded = thread::spawn(move || {
            next.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut buf = [0u8; protocol::MAX_PACKET_SIZE];
            if next.recv(&mut buf).is_ok() {
                seen.lock().unwrap().push("forwarded");
            }
        });

        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let nonce = crypto::random_nonce();
        let kill = kill_packet(&origin_key, &origin_pub, &nonce, now_secs());
        origin.send_to(&kill, node_addr).unwrap();
        forwarded.join().unwrap();

        assert_eq!(*events.lock().unwrap(), ["local kill", "forwarded"]);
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
            sender::fan_out(&sender_config, &sender_key, &sender_pub, "usb", None)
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
        assert_eq!(kills.load(Ordering::SeqCst), 1);
    }
}
