use crate::config::{Config, PeerConfig, RetryConfig};
use crate::crypto;
use crate::protocol::{self, PacketType};
use crate::resolve;
use log::{error, info, warn};
use std::net::UdpSocket;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The wait after the first resend past the first round. It doubles up to
/// `BACKOFF_MAX`.
const BACKOFF_START: Duration = Duration::from_millis(50);
const BACKOFF_MAX: Duration = Duration::from_secs(1);

/// The longest a direct power-off waits for the first round of a KILL to the
/// peers. `ack_timeout_ms` has no upper limit and `max_retries` goes up to
/// 10, so the first round alone can last minutes, and the machine would stay
/// up all that time.
pub const POWER_OFF_WAIT: Duration = Duration::from_secs(1);

/// Held by each sender thread of a fan-out until the first round to its peer
/// is over: the peer ACKed, `max_retries + 1` waits of `ack_timeout_ms`
/// passed, or the sender cannot send at all. Nothing is ever sent on it.
#[derive(Clone)]
pub struct FirstRound {
    _held: mpsc::Sender<()>,
}

/// Learns when every [`FirstRound`] of its pair is gone.
pub struct FirstRoundOver(mpsc::Receiver<()>);

pub fn first_round() -> (FirstRound, FirstRoundOver) {
    let (held, over) = mpsc::channel();
    (FirstRound { _held: held }, FirstRoundOver(over))
}

/// A [`FirstRoundOver`] with no first round to wait for: its wait ends at once.
pub fn no_first_round() -> FirstRoundOver {
    let (round, over) = first_round();
    drop(round);
    over
}

impl FirstRoundOver {
    /// Wait until every [`FirstRound`] is dropped, `limit` at most. Also ends
    /// when a sender thread could not start or panicked, because its
    /// `FirstRound` is dropped with it.
    pub fn wait(&self, limit: Duration) {
        if let Err(mpsc::RecvTimeoutError::Timeout) = self.0.recv_timeout(limit) {
            warn!(
                "the first round of the KILL to the peers has not ended after {} ms, \
                 powering off anyway",
                limit.as_millis()
            );
        }
    }
}

/// Which peers ACKed and which timed out.
pub struct FanOutResult {
    pub acked: Vec<String>,
    pub timed_out: Vec<String>,
}

/// Send a KILL to all peers with retry. Blocking.
/// `exclude_pubkey` skips a peer (chain propagation).
pub fn fan_out(
    config: &Config,
    private_key: &[u8; 32],
    our_pubkey: &[u8; 32],
    reason: &str,
    exclude_pubkey: Option<&[u8; 32]>,
    first_round: Option<FirstRound>,
) -> FanOutResult {
    FanOut::start(
        config,
        private_key,
        our_pubkey,
        reason,
        exclude_pubkey,
        first_round,
    )
    .finish()
}

/// A KILL whose first datagram to every peer is out. Each peer has its own
/// thread, which resends until that peer ACKs or the retry deadline passes.
pub struct FanOut {
    senders: Vec<(String, Option<JoinHandle<bool>>)>,
    /// How many datagrams the first transmission put out.
    pub sent: usize,
}

/// One KILL. Each transmission is signed again with the current time under
/// the same nonce, so a receiver accepts a late retry and sees it as the
/// same kill.
#[derive(Clone)]
struct Kill {
    private_key: [u8; 32],
    our_pubkey: [u8; 32],
    nonce: [u8; 16],
    reason: String,
}

impl Kill {
    fn packet(&self) -> Vec<u8> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        protocol::serialize(
            PacketType::Kill,
            timestamp,
            &self.nonce,
            &self.our_pubkey,
            &self.reason,
            |msg| crypto::sign(&self.private_key, msg),
        )
    }
}

impl FanOut {
    /// Start one sender thread per peer that has an address. Returns once
    /// each of them has sent its first datagram. Each thread holds a clone of
    /// `first_round` until the first round to its peer is over.
    pub fn start(
        config: &Config,
        private_key: &[u8; 32],
        our_pubkey: &[u8; 32],
        reason: &str,
        exclude_pubkey: Option<&[u8; 32]>,
        first_round: Option<FirstRound>,
    ) -> FanOut {
        let started = Instant::now();
        let kill = Kill {
            private_key: *private_key,
            our_pubkey: *our_pubkey,
            nonce: crypto::random_nonce(),
            reason: reason.to_string(),
        };

        let (first_sent, first_sent_rx) = mpsc::channel();
        let mut senders = Vec::new();
        for peer in &config.peers {
            if peer.addresses.is_empty() {
                continue;
            }
            if let Some(exclude) = exclude_pubkey
                && let Ok(pk) = peer.decode_pubkey()
                && pk == *exclude
            {
                continue;
            }

            let name = peer.name.clone();
            let peer = peer.clone();
            let kill = kill.clone();
            let retry = config.retry.clone();
            let first_sent = first_sent.clone();
            let first_round = first_round.clone();
            let spawned = thread::Builder::new()
                .name(format!("kill-to-{name}"))
                .spawn(move || deliver(&peer, &kill, &retry, started, first_sent, first_round));
            match spawned {
                Ok(handle) => senders.push((name, Some(handle))),
                Err(e) => {
                    error!(
                        "cannot start the sender thread for peer '{name}', it gets no KILL: {e}"
                    );
                    senders.push((name, None));
                }
            }
        }
        drop(first_sent);

        // Each thread reports once and then drops its sender, so this ends
        // when every first datagram is out.
        let sent = first_sent_rx.iter().sum();

        FanOut { senders, sent }
    }

    /// Wait until every peer has ACKed or its sender has given up. Blocking.
    pub fn finish(self) -> FanOutResult {
        let mut result = FanOutResult {
            acked: vec![],
            timed_out: vec![],
        };
        for (name, handle) in self.senders {
            if handle.is_some_and(|h| h.join().unwrap_or(false)) {
                result.acked.push(name);
            } else {
                result.timed_out.push(name);
            }
        }
        result
    }
}

/// How long to wait for an ACK after each transmission: the first round is
/// `max_retries + 1` waits of `ack_timeout_ms`, then 50 ms doubling to 1 s.
fn ack_waits(retry: &RetryConfig) -> impl Iterator<Item = Duration> {
    let first_round = std::iter::repeat_n(
        Duration::from_millis(retry.ack_timeout_ms),
        retry.max_retries as usize + 1,
    );
    let backoff = std::iter::successors(Some(BACKOFF_START), |d| Some((*d * 2).min(BACKOFF_MAX)));
    first_round.chain(backoff)
}

/// Send the KILL to one peer until it ACKs. The first round always runs in
/// full. After it, no transmission starts once `retry_deadline_secs` have
/// passed since `started`. Reports on `first_sent` how many datagrams the
/// first transmission put out, and drops `first_round` when the first round
/// is over.
fn deliver(
    peer: &PeerConfig,
    kill: &Kill,
    retry: &RetryConfig,
    started: Instant,
    first_sent: mpsc::Sender<usize>,
    mut first_round: Option<FirstRound>,
) -> bool {
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => Some(s),
        Err(e) => {
            error!("failed to bind UDP socket for peer '{}': {e}", peer.name);
            None
        }
    };
    let sent = socket
        .as_ref()
        .map_or(0, |socket| send_to_peer(socket, peer, &kill.packet()));
    if socket.is_some() && sent == 0 {
        warn!(
            "no KILL went to peer '{}': no resolved address yet, or every send failed",
            peer.name
        );
    }
    let _ = first_sent.send(sent);
    drop(first_sent);
    let Some(socket) = socket else {
        return false;
    };

    let deadline = started.checked_add(Duration::from_secs(retry.retry_deadline_secs));
    let first_round_len = retry.max_retries as usize + 1;
    for (attempt, wait) in ack_waits(retry).enumerate() {
        let in_first_round = attempt < first_round_len;
        if !in_first_round {
            first_round.take();
        }
        if attempt > 0 {
            if !in_first_round && deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
            if in_first_round {
                warn!("retrying peer '{}' (attempt {})", peer.name, attempt + 1);
            } else if attempt == first_round_len {
                warn!(
                    "peer '{}' has not ACKed, retrying for up to {}s",
                    peer.name, retry.retry_deadline_secs
                );
            }
            send_to_peer(&socket, peer, &kill.packet());
        }

        let mut until = Instant::now() + wait;
        if !in_first_round && let Some(d) = deadline {
            until = until.min(d);
        }
        if wait_for_ack(&socket, until, &kill.nonce, peer) {
            info!("peer '{}' ACKed", peer.name);
            return true;
        }
    }
    false
}

/// Read datagrams until a valid ACK from `peer` arrives or `until` passes.
fn wait_for_ack(socket: &UdpSocket, until: Instant, nonce: &[u8; 16], peer: &PeerConfig) -> bool {
    let mut recv_buf = [0u8; protocol::MAX_PACKET_SIZE];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        if socket.set_read_timeout(Some(left)).is_err() {
            thread::sleep(left);
            return false;
        }
        match socket.recv_from(&mut recv_buf) {
            Ok((len, _src)) => {
                if check_ack(&recv_buf[..len], nonce, std::slice::from_ref(peer)).is_some() {
                    return true;
                }
            }
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return false;
            }
            Err(_) => thread::sleep(Duration::from_millis(1)),
        }
    }
}

/// Send `packet` to every address of `peer` that has an answer. Returns the
/// number of datagrams that went out.
fn send_to_peer(socket: &UdpSocket, peer: &PeerConfig, packet: &[u8]) -> usize {
    let mut sent = 0;
    for addr_str in &peer.addresses {
        for addr in resolve::answers().get(addr_str) {
            match socket.send_to(packet, addr) {
                Ok(_) => sent += 1,
                Err(e) => warn!("failed to send to {} ({}): {}", peer.name, addr, e),
            }
        }
    }
    sent
}

/// Check if a received packet is a valid ACK for our nonce. Returns peer name if valid.
fn check_ack(data: &[u8], expected_nonce: &[u8; 16], peers: &[PeerConfig]) -> Option<String> {
    let (packet, msg_bytes, sig) = protocol::deserialize(data).ok()?;
    if packet.packet_type != PacketType::Ack {
        return None;
    }

    let peer = peers.iter().find(|p| {
        p.decode_pubkey()
            .map(|pk| pk == packet.sender_id)
            .unwrap_or(false)
    })?;

    if !crypto::verify(&packet.sender_id, msg_bytes, &sig) {
        warn!("ACK from '{}' has invalid signature", peer.name);
        return None;
    }

    let expected_hex = hex::encode(expected_nonce);
    if packet.reason != expected_hex {
        return None;
    }

    Some(peer.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PeerConfig, RetryConfig};
    use base64::prelude::*;

    fn make_peer(name: &str, pubkey: &[u8; 32]) -> PeerConfig {
        PeerConfig {
            name: name.to_string(),
            pubkey: base64::prelude::BASE64_STANDARD.encode(pubkey),
            addresses: vec!["127.0.0.1:19999".to_string()],
        }
    }

    #[test]
    fn test_check_ack_valid() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let nonce = crypto::random_nonce();
        let ack_reason = hex::encode(nonce);

        let data = protocol::serialize(PacketType::Ack, 0, &nonce, &pubkey, &ack_reason, |msg| {
            crypto::sign(&privkey, msg)
        });

        let peers = vec![make_peer("alpha", &pubkey)];
        let result = check_ack(&data, &nonce, &peers);
        assert_eq!(result, Some("alpha".to_string()));
    }

    #[test]
    fn test_check_ack_wrong_nonce() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let nonce = crypto::random_nonce();
        let other_nonce = crypto::random_nonce();
        let ack_reason = hex::encode(nonce);

        let data = protocol::serialize(PacketType::Ack, 0, &nonce, &pubkey, &ack_reason, |msg| {
            crypto::sign(&privkey, msg)
        });

        let peers = vec![make_peer("alpha", &pubkey)];
        // check against a different nonce, must reject
        let result = check_ack(&data, &other_nonce, &peers);
        assert!(result.is_none());
    }

    #[test]
    fn test_check_ack_kill_packet_ignored() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let nonce = crypto::random_nonce();

        let data = protocol::serialize(PacketType::Kill, 0, &nonce, &pubkey, "reason", |msg| {
            crypto::sign(&privkey, msg)
        });

        let peers = vec![make_peer("alpha", &pubkey)];
        let result = check_ack(&data, &nonce, &peers);
        assert!(result.is_none());
    }

    #[test]
    fn test_check_ack_unknown_sender_ignored() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let (_, other_pubkey) = crypto::generate_keypair();
        let nonce = crypto::random_nonce();
        let ack_reason = hex::encode(nonce);

        let data = protocol::serialize(PacketType::Ack, 0, &nonce, &pubkey, &ack_reason, |msg| {
            crypto::sign(&privkey, msg)
        });

        // peer list has a different pubkey, sender is unknown
        let peers = vec![make_peer("stranger", &other_pubkey)];
        let result = check_ack(&data, &nonce, &peers);
        assert!(result.is_none());
    }

    #[test]
    fn test_check_ack_bad_signature_rejected() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let nonce = crypto::random_nonce();
        let ack_reason = hex::encode(nonce);

        let mut data =
            protocol::serialize(PacketType::Ack, 0, &nonce, &pubkey, &ack_reason, |msg| {
                crypto::sign(&privkey, msg)
            });

        // corrupt the signature
        let last = data.len() - 1;
        data[last] ^= 0xFF;

        let peers = vec![make_peer("alpha", &pubkey)];
        let result = check_ack(&data, &nonce, &peers);
        assert!(result.is_none());
    }

    #[test]
    fn test_fan_out_no_peers_returns_empty() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let config = Config {
            general: Default::default(),
            retry: RetryConfig {
                ack_timeout_ms: 10,
                max_retries: 0,
                retry_deadline_secs: 0,
            },
            peers: vec![],
        };
        let result = fan_out(&config, &privkey, &pubkey, "test", None, None);
        assert!(result.acked.is_empty());
        assert!(result.timed_out.is_empty());
    }

    #[test]
    fn test_fan_out_skips_send_only_peers() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let (_, peer_pubkey) = crypto::generate_keypair();
        let config = Config {
            general: Default::default(),
            retry: RetryConfig {
                ack_timeout_ms: 10,
                max_retries: 0,
                retry_deadline_secs: 0,
            },
            peers: vec![PeerConfig {
                name: "send-only".to_string(),
                pubkey: base64::prelude::BASE64_STANDARD.encode(peer_pubkey),
                addresses: vec![], // no addresses = send-only
            }],
        };
        let result = fan_out(&config, &privkey, &pubkey, "test", None, None);
        assert!(result.acked.is_empty());
        assert!(result.timed_out.is_empty());
    }

    #[test]
    fn test_fan_out_exclude_pubkey() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let (_, peer_pubkey) = crypto::generate_keypair();
        let config = Config {
            general: Default::default(),
            retry: RetryConfig {
                ack_timeout_ms: 10,
                max_retries: 0,
                retry_deadline_secs: 0,
            },
            peers: vec![make_peer("excluded", &peer_pubkey)],
        };
        // exclude the one peer, nothing to send
        let result = fan_out(&config, &privkey, &pubkey, "test", Some(&peer_pubkey), None);
        assert!(result.acked.is_empty());
        assert!(result.timed_out.is_empty());
    }

    #[test]
    fn test_fan_out_unreachable_peer_times_out() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let (_, peer_pubkey) = crypto::generate_keypair();
        // Use a port that no one is listening on (port 1 is unreachable without root)
        let config = Config {
            general: Default::default(),
            retry: RetryConfig {
                ack_timeout_ms: 10,
                max_retries: 1,
                retry_deadline_secs: 0,
            },
            peers: vec![PeerConfig {
                name: "ghost".to_string(),
                pubkey: base64::prelude::BASE64_STANDARD.encode(peer_pubkey),
                addresses: vec!["127.0.0.1:19998".to_string()],
            }],
        };
        let result = fan_out(&config, &privkey, &pubkey, "test", None, None);
        assert!(result.acked.is_empty());
        assert_eq!(result.timed_out, vec!["ghost".to_string()]);
    }

    #[test]
    fn ack_waits_are_the_first_round_then_backoff_to_one_second() {
        let retry = RetryConfig {
            ack_timeout_ms: 50,
            max_retries: 3,
            retry_deadline_secs: 30,
        };
        let waits: Vec<u64> = ack_waits(&retry)
            .take(12)
            .map(|d| d.as_millis() as u64)
            .collect();
        assert_eq!(
            waits,
            [50, 50, 50, 50, 50, 100, 200, 400, 800, 1000, 1000, 1000]
        );
    }

    #[test]
    fn first_round_wait_gives_up_at_its_limit() {
        let (held, over) = first_round();
        let limit = Duration::from_millis(200);

        let start = Instant::now();
        over.wait(limit);
        let elapsed = start.elapsed();

        assert!(elapsed >= limit, "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        drop(held);
    }

    #[test]
    fn no_first_round_wait_ends_at_once() {
        let over = no_first_round();

        let start = Instant::now();
        over.wait(POWER_OFF_WAIT);
        let elapsed = start.elapsed();

        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
    }

    fn receive(socket: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
        socket.set_read_timeout(Some(wait)).unwrap();
        let mut buf = [0u8; protocol::MAX_PACKET_SIZE];
        socket.recv(&mut buf).ok().map(|n| buf[..n].to_vec())
    }

    fn silent_peer(name: &str) -> (UdpSocket, PeerConfig) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (_, pubkey) = crypto::generate_keypair();
        let peer = PeerConfig {
            name: name.to_string(),
            pubkey: BASE64_STANDARD.encode(pubkey),
            addresses: vec![socket.local_addr().unwrap().to_string()],
        };
        (socket, peer)
    }

    /// Retries carry the nonce of the first send and the time they are sent.
    #[test]
    fn every_transmission_is_signed_with_the_current_time() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let (silent, peer) = silent_peer("silent");
        let config = Config {
            general: Default::default(),
            retry: RetryConfig {
                ack_timeout_ms: 10,
                max_retries: 0,
                retry_deadline_secs: 3,
            },
            peers: vec![peer],
        };
        let fan =
            std::thread::spawn(move || fan_out(&config, &privkey, &pubkey, "test", None, None));

        let first = receive(&silent, Duration::from_secs(1)).expect("no first KILL");
        let (first, _, _) = protocol::deserialize(&first).unwrap();
        let later = loop {
            let data = receive(&silent, Duration::from_secs(3)).expect("no later KILL");
            let (packet, msg, sig) = protocol::deserialize(&data).unwrap();
            assert!(crypto::verify(&pubkey, msg, &sig));
            assert_eq!(packet.nonce, first.nonce);
            if packet.timestamp > first.timestamp {
                break packet;
            }
        };

        assert_eq!(later.reason, "test");
        assert_eq!(fan.join().unwrap().timed_out, ["silent"]);
    }

    #[test]
    fn retries_stop_at_the_deadline() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let (_silent, peer) = silent_peer("silent");
        let config = Config {
            general: Default::default(),
            retry: RetryConfig {
                ack_timeout_ms: 10,
                max_retries: 0,
                retry_deadline_secs: 1,
            },
            peers: vec![peer],
        };

        let start = Instant::now();
        let result = fan_out(&config, &privkey, &pubkey, "test", None, None);
        let elapsed = start.elapsed();

        assert_eq!(result.timed_out, ["silent"]);
        assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    /// One peer never answers. The other still gets its KILL at once, and
    /// its ACK ends its sender while the silent one keeps trying.
    #[test]
    fn silent_peer_does_not_hold_up_the_other() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let (_silent, silent_cfg) = silent_peer("silent");
        let live = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (live_key, live_pub) = crypto::generate_keypair();
        let config = Config {
            general: Default::default(),
            retry: RetryConfig {
                ack_timeout_ms: 50,
                max_retries: 3,
                retry_deadline_secs: 1,
            },
            peers: vec![
                silent_cfg,
                PeerConfig {
                    name: "live".to_string(),
                    pubkey: BASE64_STANDARD.encode(live_pub),
                    addresses: vec![live.local_addr().unwrap().to_string()],
                },
            ],
        };

        let start = Instant::now();
        let fan =
            std::thread::spawn(move || fan_out(&config, &privkey, &pubkey, "test", None, None));
        live.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut buf = [0u8; protocol::MAX_PACKET_SIZE];
        let (n, from) = live.recv_from(&mut buf).expect("live peer got no KILL");
        let elapsed = start.elapsed();

        let (kill, _, _) = protocol::deserialize(&buf[..n]).unwrap();
        assert_eq!(kill.packet_type, PacketType::Kill);
        assert!(elapsed < Duration::from_millis(100), "took {elapsed:?}");

        let ack = protocol::serialize(
            PacketType::Ack,
            0,
            &crypto::random_nonce(),
            &live_pub,
            &hex::encode(kill.nonce),
            |msg| crypto::sign(&live_key, msg),
        );
        live.send_to(&ack, from).unwrap();

        let result = fan.join().unwrap();
        assert_eq!(result.acked, ["live"]);
        assert_eq!(result.timed_out, ["silent"]);
    }

    #[test]
    fn hostname_that_does_not_resolve_costs_no_time() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let (_, nowhere_pub) = crypto::generate_keypair();
        let (live, live_cfg) = silent_peer("live");
        let config = Config {
            general: Default::default(),
            retry: RetryConfig {
                ack_timeout_ms: 10,
                max_retries: 0,
                retry_deadline_secs: 0,
            },
            peers: vec![
                PeerConfig {
                    name: "nowhere".to_string(),
                    pubkey: BASE64_STANDARD.encode(nowhere_pub),
                    addresses: vec!["plugkill-test.invalid:7654".to_string()],
                },
                live_cfg,
            ],
        };

        let start = Instant::now();
        let result = fan_out(&config, &privkey, &pubkey, "test", None, None);
        let elapsed = start.elapsed();

        assert!(elapsed < Duration::from_millis(100), "took {elapsed:?}");
        assert_eq!(result.timed_out, ["nowhere", "live"]);
        let kill = receive(&live, Duration::from_millis(100)).expect("live peer got no KILL");
        let (kill, _, _) = protocol::deserialize(&kill).unwrap();
        assert_eq!(kill.packet_type, PacketType::Kill);
    }

    /// `localhost` would resolve, but nothing has recorded an answer for it,
    /// so the fan-out sends nowhere until the lookup thread has one.
    #[test]
    fn fan_out_sends_to_the_recorded_answer_and_never_looks_up() {
        let (privkey, pubkey) = crypto::generate_keypair();
        let (live, mut peer) = silent_peer("live");
        let live_addr = live.local_addr().unwrap();
        let address = format!("localhost:{}", live_addr.port());
        peer.addresses = vec![address.clone()];
        let config = Config {
            general: Default::default(),
            retry: RetryConfig {
                ack_timeout_ms: 10,
                max_retries: 0,
                retry_deadline_secs: 0,
            },
            peers: vec![peer],
        };

        fan_out(&config, &privkey, &pubkey, "test", None, None);
        assert!(
            receive(&live, Duration::from_millis(100)).is_none(),
            "the fan-out looked the hostname up itself"
        );

        resolve::answers()
            .update(&address, Ok(vec![live_addr]))
            .unwrap();
        let result = fan_out(&config, &privkey, &pubkey, "test", None, None);
        assert_eq!(result.timed_out, ["live"]);
        let kill = receive(&live, Duration::from_millis(100)).expect("live peer got no KILL");
        let (kill, _, _) = protocol::deserialize(&kill).unwrap();
        assert_eq!(kill.packet_type, PacketType::Kill);
    }
}
