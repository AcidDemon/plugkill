mod config;
mod crypto;
mod listener;
mod notify;
mod protocol;
mod resolve;
mod sender;
mod trigger;

use base64::prelude::*;
use clap::Parser;
use log::{error, info};
use plugkill_core::log_queue;
use std::net::UdpSocket;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const BANNER: &str = concat!(
    "plugkill-relay ",
    env!("CARGO_PKG_VERSION"),
    ": kill signal relay mesh for plugkill"
);

/// How long `--trigger` waits at most, before it sends, for the first lookup
/// of each peer hostname to finish. The wait ends once every first lookup
/// has finished, with an answer or without one: a lookup that failed tries
/// again only after `resolve::FIRST_RETRY` (1 second), so the answer of that
/// second lookup would come after the wait.
const TRIGGER_HOSTNAME_WAIT: Duration = Duration::from_secs(1);

#[derive(Parser, Debug)]
#[command(name = "plugkill-relay", version, about, before_help = BANNER)]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, default_value = "/etc/plugkill-relay/config.toml")]
    config: PathBuf,

    /// Generate an ed25519 keypair and print to stdout
    #[arg(long)]
    generate_keys: bool,

    /// Print the public key for a given private key file
    #[arg(long, value_name = "PATH")]
    show_pubkey: Option<PathBuf>,

    /// Send a KILL signal to all configured peers and start the kill on this machine, then exit
    #[arg(long, value_name = "REASON")]
    trigger: Option<String>,

    /// With --trigger, send the KILL to peers only and do not ask plugkill on this machine
    #[arg(long, requires = "trigger")]
    peers_only: bool,

    /// Dry-run mode: log actions without triggering kills
    #[arg(long)]
    dry_run: bool,

    /// Print the default configuration and exit
    #[arg(long)]
    default_config: bool,
}

fn main() {
    let mut logger =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    logger
        .format(log_queue::one_line_format())
        .target(env_logger::Target::Pipe(Box::new(log_queue::writer())));
    if log_queue::stderr_wants_colour() {
        logger.write_style(env_logger::WriteStyle::Always);
    }
    logger.init();

    let cli = Cli::parse();

    if cli.default_config {
        print!("{}", config::default_config_toml());
        return;
    }

    if cli.generate_keys {
        let (privkey, pubkey) = crypto::generate_keypair();
        println!("Private key (store in SOPS, deploy to private_key_file):");
        println!("{}", BASE64_STANDARD.encode(privkey));
        println!();
        println!("Public key (add to peers config):");
        println!("{}", BASE64_STANDARD.encode(pubkey));
        return;
    }

    if let Some(path) = &cli.show_pubkey {
        match config::load_private_key(path) {
            Ok(privkey) => {
                let signing_key = ed25519_dalek::SigningKey::from_bytes(&privkey);
                let pubkey = signing_key.verifying_key().to_bytes();
                println!("{}", BASE64_STANDARD.encode(pubkey));
            }
            Err(e) => {
                error!("{e}");
                std::process::exit(1);
            }
        }
        return;
    }

    // Load config (needed for --trigger and daemon mode)
    let cfg = match config::load(&cli.config) {
        Ok(c) => c,
        Err(e) => {
            error!("failed to load config: {e}");
            std::process::exit(1);
        }
    };

    let key_path = cfg.general.private_key_file.as_ref().unwrap();
    let private_key = match config::load_private_key(key_path) {
        Ok(k) => k,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&private_key);
    let our_pubkey = signing_key.verifying_key().to_bytes();

    // Handle --trigger (no daemon)
    if let Some(reason) = &cli.trigger {
        let ok = run_trigger(
            &cfg,
            &private_key,
            &our_pubkey,
            reason,
            cli.dry_run,
            cli.peers_only,
            &trigger::force_poweroff,
        );
        if !ok {
            std::process::exit(1);
        }
        return;
    }

    let dry_run = cli.dry_run;
    if dry_run {
        info!("[DRY RUN] will log but not trigger kills");
    }
    info!("starting plugkill-relay daemon");
    info!("  peers: {}", cfg.peers.len());
    info!("  listen port: {}", cfg.general.listen_port);
    info!(
        "  plugkill socket: {}",
        cfg.general.plugkill_socket.display()
    );

    // Both sockets before anything else: a relay that cannot listen exits, so
    // its unit shows the failure and the service manager restarts it.
    let (notify_listener, udp) = match bind_sockets(&cfg.general) {
        Ok(sockets) => sockets,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };
    let notify_path = cfg.general.notify_socket.clone();
    info!("  notify socket: {}", notify_path.display());
    info!("listening on UDP 0.0.0.0:{}", cfg.general.listen_port);

    let shutdown = Arc::new(AtomicBool::new(false));

    for &sig in &[signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        if let Err(e) = signal_hook::flag::register(sig, shutdown.clone()) {
            exit_removing(
                &notify_path,
                &format!("failed to register signal handler for {sig}: {e}"),
            );
        }
    }

    // From here a log line never waits for the reader of standard error.
    log_queue::switch();
    resolve::start(&cfg.peers);

    let last_relayed = Arc::new(notify::LastRelayed::default());
    let local_kills = Arc::new(listener::LocalKills::default());
    let listener_handle = {
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        let last_relayed = last_relayed.clone();
        let local_kills = local_kills.clone();
        thread::Builder::new()
            .name("listener".to_string())
            .spawn(move || {
                let node = listener::Node {
                    config: &cfg,
                    private_key: &private_key,
                    our_pubkey: &our_pubkey,
                    dry_run,
                    last_relayed: &last_relayed,
                    local_kills: &local_kills,
                };
                listener::run(&udp, &node, &shutdown);
            })
    };
    let listener_handle = listener_handle.unwrap_or_else(|e| {
        exit_removing(
            &notify_path,
            &format!("cannot start the UDP listener thread: {e}"),
        )
    });

    let plugkill_socket = cfg.general.plugkill_socket.clone();
    let notify_handle = start_notify(
        notify_listener,
        notify::Relay {
            config: cfg,
            private_key,
            our_pubkey,
            dry_run,
            last_relayed,
        },
    )
    .unwrap_or_else(|e| {
        exit_removing(
            &notify_path,
            &format!("cannot start the notify thread: {e}"),
        )
    });

    trigger::warn_if_daemon_dry_run(&plugkill_socket, dry_run);

    let failure = loop {
        thread::sleep(Duration::from_millis(100));
        // A listener that saw the shutdown flag has ended on purpose.
        if shutdown.load(Ordering::Relaxed) {
            break None;
        }
        if listener_handle.is_finished() {
            break Some("the UDP listener stopped, peers' KILLs no longer reach this machine");
        }
        if notify_handle.is_finished() {
            break Some("the notify thread stopped, local kills no longer reach any peer");
        }
    };

    match failure {
        None => {
            info!("shutting down");
            let _ = listener_handle.join();
        }
        Some(why) => error!("{why}"),
    }
    listener::join_local_kills(&local_kills);
    let _ = std::fs::remove_file(&notify_path);
    log_queue::drain();
    if failure.is_some() {
        std::process::exit(1);
    }
}

/// Send the KILL to the peers and, unless `peers_only` is set, start the kill
/// on this machine too. Returns whether the command succeeded.
fn run_trigger(
    cfg: &config::Config,
    private_key: &[u8; 32],
    our_pubkey: &[u8; 32],
    reason: &str,
    dry_run: bool,
    peers_only: bool,
    power_off: &dyn Fn(),
) -> bool {
    if dry_run {
        if peers_only {
            info!("[DRY RUN] would send KILL to all peers only: reason={reason}");
        } else {
            info!(
                "[DRY RUN] would send KILL to all peers and start the local kill: reason={reason}"
            );
        }
        return true;
    }

    resolve::start(&cfg.peers);
    wait_for_first_lookups(&cfg.peers, TRIGGER_HOSTNAME_WAIT);
    info!("sending KILL to all peers: reason={reason}");
    let (first_round, first_round_over) = sender::first_round();
    let fan = sender::FanOut::start(
        cfg,
        private_key,
        our_pubkey,
        reason,
        None,
        Some(first_round),
    );
    if !peers_only {
        trigger::trigger_local_kill(&cfg.general.plugkill_socket, reason, &|| {
            first_round_over.wait(sender::POWER_OFF_WAIT);
            power_off();
        });
    }
    let result = fan.finish();
    for name in &result.acked {
        info!("  {}: ACKed", name);
    }
    for name in &result.timed_out {
        error!("  {}: timed out", name);
    }
    if result.acked.is_empty() && result.timed_out.is_empty() {
        error!("no peer has an address, the KILL went to no one");
        return false;
    }
    if result.timed_out.is_empty() {
        info!("all peers acknowledged");
        true
    } else {
        error!(
            "{}/{} peers timed out",
            result.timed_out.len(),
            result.acked.len() + result.timed_out.len()
        );
        false
    }
}

/// Wait while the first lookup of any peer hostname is still running,
/// `limit` at most.
fn wait_for_first_lookups(peers: &[config::PeerConfig], limit: Duration) {
    let deadline = Instant::now() + limit;
    while peers
        .iter()
        .flat_map(|peer| &peer.addresses)
        .any(|address| resolve::answers().first_lookup_pending(address))
    {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        thread::sleep(Duration::from_millis(10).min(left));
    }
}

/// Log `why`, remove the notify socket this relay bound, and exit non-zero.
fn exit_removing(notify_path: &Path, why: &str) -> ! {
    error!("{why}");
    let _ = std::fs::remove_file(notify_path);
    log_queue::drain();
    std::process::exit(1);
}

/// Bind the notify socket, then the UDP socket. On an error nothing stays
/// bound, and nothing is removed at the notify path that the relay did not
/// bind there.
fn bind_sockets(general: &config::GeneralConfig) -> Result<(UnixListener, UdpSocket), String> {
    let notify_listener = notify::bind(&general.notify_socket)
        .map_err(|e| format!("cannot serve the notify socket: {e}"))?;
    match listener::bind(general.listen_port) {
        Ok(udp) => Ok((notify_listener, udp)),
        Err(e) => {
            let _ = std::fs::remove_file(&general.notify_socket);
            Err(e)
        }
    }
}

/// Serve the daemon's kill notices on a thread of their own.
fn start_notify(
    notify_listener: UnixListener,
    relay: notify::Relay,
) -> std::io::Result<JoinHandle<()>> {
    let relay = Arc::new(relay);
    thread::Builder::new()
        .name("notify".to_string())
        .spawn(move || notify::serve(notify_listener, relay))
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugkill_core::relay_notify::{Answer, NOTIFY_BUDGET, notify_kill};
    use std::io::{BufRead, BufReader, Write};
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    fn trigger_config_for_address(
        peer: Option<&str>,
        plugkill_socket: PathBuf,
        listen_only: bool,
    ) -> (config::Config, [u8; 32], [u8; 32]) {
        let private_key = [7u8; 32];
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&private_key);
        let our_pubkey = signing_key.verifying_key().to_bytes();
        let peers = peer
            .map(|address| config::PeerConfig {
                name: "p".to_string(),
                pubkey: BASE64_STANDARD.encode([9u8; 32]),
                addresses: vec![address.to_string()],
            })
            .into_iter()
            .collect();
        let cfg = config::Config {
            general: config::GeneralConfig {
                listen_only,
                plugkill_socket,
                ..Default::default()
            },
            retry: config::RetryConfig {
                ack_timeout_ms: 10,
                max_retries: 0,
                retry_deadline_secs: 0,
            },
            peers,
        };
        (cfg, private_key, our_pubkey)
    }

    fn trigger_config(
        peer: Option<std::net::SocketAddr>,
        plugkill_socket: PathBuf,
        listen_only: bool,
    ) -> (config::Config, [u8; 32], [u8; 32]) {
        let address = peer.map(|addr| addr.to_string());
        trigger_config_for_address(address.as_deref(), plugkill_socket, listen_only)
    }

    struct FakePlugkill {
        _dir: tempfile::TempDir,
        path: PathBuf,
        connections: Arc<AtomicUsize>,
        kills: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl FakePlugkill {
        fn start() -> FakePlugkill {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("plugkill.sock");
            let listener = UnixListener::bind(&path).unwrap();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stopped = stop.clone();
            let connections = Arc::new(AtomicUsize::new(0));
            let accepted = connections.clone();
            let kills = Arc::new(Mutex::new(Vec::new()));
            let seen_kills = kills.clone();
            let handle = thread::spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    let Ok((stream, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    accepted.fetch_add(1, Ordering::SeqCst);
                    stream.set_nonblocking(false).unwrap();
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line).unwrap();
                    let answer = match serde_json::from_str::<serde_json::Value>(&line).ok() {
                        Some(req) if req["command"] == "kill" => {
                            seen_kills
                                .lock()
                                .unwrap()
                                .push(req["reason"].as_str().unwrap_or_default().to_string());
                            serde_json::json!({"ok": true, "data": {}})
                        }
                        Some(req) if req["command"] == "status" => serde_json::json!({
                            "ok": true,
                            "data": {"kill_started": true, "dry_run": false},
                        }),
                        _ => serde_json::json!({"ok": false, "error": "unknown"}),
                    };
                    let _ = writeln!(&stream, "{answer}");
                }
            });
            FakePlugkill {
                _dir: dir,
                path,
                connections,
                kills,
                stop,
                handle: Some(handle),
            }
        }

        fn connections(&self) -> usize {
            self.connections.load(Ordering::SeqCst)
        }

        fn kills(&self) -> Vec<String> {
            self.kills.lock().unwrap().clone()
        }
    }

    impl Drop for FakePlugkill {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn trigger_without_peers_only_powers_off_when_plugkill_is_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let (cfg, private_key, our_pubkey) = trigger_config(
            Some(peer.local_addr().unwrap()),
            dir.path().join("missing.sock"),
            false,
        );
        let calls = AtomicUsize::new(0);
        let peer_had_kill = AtomicBool::new(false);

        let ok = run_trigger(
            &cfg,
            &private_key,
            &our_pubkey,
            "test",
            false,
            false,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let n = peer
                    .recv(&mut buf)
                    .expect("the peer did not have the KILL when the power-off ran");
                let (packet, _, _) = protocol::deserialize(&buf[..n]).unwrap();
                assert_eq!(packet.packet_type, protocol::PacketType::Kill);
                assert_eq!(packet.reason, "test");
                peer_had_kill.store(true, Ordering::SeqCst);
            },
        );

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(peer_had_kill.load(Ordering::SeqCst));
        assert!(!ok);
    }

    /// The first lookup of `name` gives `found` after `delay`.
    fn slow_first_lookup(
        name: &str,
        delay: Duration,
        found: std::io::Result<Vec<std::net::SocketAddr>>,
    ) -> Vec<config::PeerConfig> {
        let (cfg, _, _) = trigger_config_for_address(Some(name), PathBuf::new(), false);
        let found = Mutex::new(Some(found));
        resolve::start_with(
            &cfg.peers,
            Arc::new(move |_: &str| {
                let found = found.lock().unwrap().take();
                thread::sleep(delay);
                found.unwrap_or_else(|| Err(std::io::Error::other("asked twice")))
            }),
        );
        cfg.peers
    }

    #[test]
    fn trigger_waits_for_a_hostname_that_answers_late() {
        let peer_addr = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let name = format!("late-{}", peer_addr.port());
        let start = Instant::now();
        let peers = slow_first_lookup(&name, Duration::from_millis(100), Ok(vec![peer_addr]));

        wait_for_first_lookups(&peers, TRIGGER_HOSTNAME_WAIT);
        let elapsed = start.elapsed();

        assert_eq!(resolve::answers().get(&name), [peer_addr]);
        assert!(elapsed >= Duration::from_millis(100), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(900), "{elapsed:?}");
    }

    #[test]
    fn hostname_wait_ends_at_its_limit_when_a_first_lookup_does_not_finish() {
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let name = format!("never-{port}");
        let peers = slow_first_lookup(
            &name,
            Duration::from_secs(10),
            Err(std::io::Error::other("timed out")),
        );
        let start = Instant::now();

        wait_for_first_lookups(&peers, TRIGGER_HOSTNAME_WAIT);
        let elapsed = start.elapsed();

        assert!(resolve::answers().first_lookup_pending(&name));
        assert!(elapsed >= TRIGGER_HOSTNAME_WAIT, "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    }

    /// The name has no port, so its lookup fails at once.
    #[test]
    fn trigger_does_not_wait_for_a_hostname_whose_lookup_failed() {
        let dir = tempfile::tempdir().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let name = format!("no-answer-{}", peer.local_addr().unwrap().port());
        let (cfg, private_key, our_pubkey) =
            trigger_config_for_address(Some(&name), dir.path().join("missing.sock"), false);
        let calls = AtomicUsize::new(0);
        let power_off_after = Mutex::new(None);
        let start = Instant::now();

        let ok = run_trigger(
            &cfg,
            &private_key,
            &our_pubkey,
            "test",
            false,
            false,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                *power_off_after.lock().unwrap() = Some(start.elapsed());
            },
        );

        let elapsed = power_off_after.lock().unwrap().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
        assert!(!ok);
        let mut buf = [0u8; 2048];
        assert!(peer.recv(&mut buf).is_err(), "the peer got a KILL");
    }

    #[test]
    fn trigger_waits_for_a_real_hostname_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let name = format!("localhost:{}", peer.local_addr().unwrap().port());
        let (cfg, private_key, our_pubkey) =
            trigger_config_for_address(Some(&name), dir.path().join("missing.sock"), false);
        let calls = AtomicUsize::new(0);
        let peer_had_kill = AtomicBool::new(false);

        let ok = run_trigger(
            &cfg,
            &private_key,
            &our_pubkey,
            "test",
            false,
            false,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let n = peer
                    .recv(&mut buf)
                    .expect("the peer did not have the KILL when the power-off ran");
                let (packet, _, _) = protocol::deserialize(&buf[..n]).unwrap();
                assert_eq!(packet.packet_type, protocol::PacketType::Kill);
                assert_eq!(packet.reason, "test");
                peer_had_kill.store(true, Ordering::SeqCst);
            },
        );

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(peer_had_kill.load(Ordering::SeqCst));
        assert!(!ok);
    }

    #[test]
    fn local_kill_does_not_wait_for_an_ipv4_peer_or_its_retries() {
        let dir = tempfile::tempdir().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut cfg, private_key, our_pubkey) = trigger_config(
            Some(peer.local_addr().unwrap()),
            dir.path().join("missing.sock"),
            false,
        );
        cfg.retry.retry_deadline_secs = 1;
        let calls = AtomicUsize::new(0);
        let local_kill_after = Mutex::new(None);
        let start = Instant::now();

        let ok = run_trigger(
            &cfg,
            &private_key,
            &our_pubkey,
            "test",
            false,
            false,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                *local_kill_after.lock().unwrap() = Some(start.elapsed());
            },
        );
        let returned_after = start.elapsed();

        let local_kill = local_kill_after.lock().unwrap().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(local_kill < Duration::from_millis(500), "{local_kill:?}");
        assert!(
            returned_after >= local_kill + Duration::from_millis(500),
            "returned after {returned_after:?}, local kill after {local_kill:?}"
        );
        assert!(!ok);
    }

    #[test]
    fn trigger_sends_the_reason_to_plugkill_and_does_not_power_off() {
        let daemon = FakePlugkill::start();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (cfg, private_key, our_pubkey) =
            trigger_config(Some(peer.local_addr().unwrap()), daemon.path.clone(), false);
        let calls = AtomicUsize::new(0);

        let ok = run_trigger(
            &cfg,
            &private_key,
            &our_pubkey,
            "inv-350",
            false,
            false,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
            },
        );

        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(daemon.kills(), vec!["inv-350".to_string()]);
        assert!(!ok);
    }

    #[test]
    fn peers_only_sends_the_kill_and_never_asks_plugkill() {
        let daemon = FakePlugkill::start();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let (cfg, private_key, our_pubkey) =
            trigger_config(Some(peer.local_addr().unwrap()), daemon.path.clone(), false);
        let calls = AtomicUsize::new(0);

        let ok = run_trigger(
            &cfg,
            &private_key,
            &our_pubkey,
            "test",
            false,
            true,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
            },
        );

        assert!(!ok);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(daemon.connections(), 0);
        assert!(daemon.kills().is_empty());
        let mut buf = [0u8; 2048];
        let n = peer.recv(&mut buf).expect("the peer got no KILL");
        let (packet, _, _) = protocol::deserialize(&buf[..n]).unwrap();
        assert_eq!(packet.packet_type, protocol::PacketType::Kill);
        assert_eq!(packet.reason, "test");
    }

    #[test]
    fn trigger_without_a_peer_runs_the_local_kill_and_reports_failure() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, private_key, our_pubkey) =
            trigger_config(None, dir.path().join("missing.sock"), true);
        let calls = AtomicUsize::new(0);
        let power_off_after = Mutex::new(None);
        let start = Instant::now();

        let ok = run_trigger(
            &cfg,
            &private_key,
            &our_pubkey,
            "test",
            false,
            false,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
                *power_off_after.lock().unwrap() = Some(start.elapsed());
            },
        );

        let elapsed = power_off_after.lock().unwrap().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
        assert!(!ok);
    }

    /// The nonces of the KILLs waiting on `socket`.
    fn kill_nonces(socket: &UdpSocket) -> Vec<[u8; 16]> {
        socket.set_nonblocking(true).unwrap();
        let mut buf = [0u8; protocol::MAX_PACKET_SIZE];
        let mut nonces = Vec::new();
        while let Ok(n) = socket.recv(&mut buf) {
            let (packet, _, _) = protocol::deserialize(&buf[..n]).unwrap();
            assert_eq!(packet.packet_type, protocol::PacketType::Kill);
            nonces.push(packet.nonce);
        }
        nonces
    }

    #[test]
    fn trigger_powers_off_after_the_first_round_to_a_silent_peer() {
        let dir = tempfile::tempdir().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut cfg, private_key, our_pubkey) = trigger_config(
            Some(peer.local_addr().unwrap()),
            dir.path().join("missing.sock"),
            false,
        );
        cfg.retry = config::RetryConfig {
            ack_timeout_ms: 50,
            max_retries: 3,
            retry_deadline_secs: 0,
        };
        let heard = Mutex::new(None);
        let start = Instant::now();

        run_trigger(
            &cfg,
            &private_key,
            &our_pubkey,
            "test",
            false,
            false,
            &|| *heard.lock().unwrap() = Some((start.elapsed(), kill_nonces(&peer))),
        );

        let (elapsed, nonces) = heard.into_inner().unwrap().expect("no power-off");
        assert!(elapsed >= Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert_eq!(nonces.len(), 4, "{nonces:?}");
        assert!(nonces.iter().all(|n| *n == nonces[0]), "{nonces:?}");
    }

    #[test]
    fn trigger_powers_off_once_the_peer_acked() {
        let dir = tempfile::tempdir().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (peer_key, peer_pub) = crypto::generate_keypair();
        let (mut cfg, private_key, our_pubkey) = trigger_config(
            Some(peer.local_addr().unwrap()),
            dir.path().join("missing.sock"),
            false,
        );
        cfg.peers[0].pubkey = BASE64_STANDARD.encode(peer_pub);
        // A first round of 6 seconds.
        cfg.retry = config::RetryConfig {
            ack_timeout_ms: 3000,
            max_retries: 1,
            retry_deadline_secs: 0,
        };
        let acker = thread::spawn(move || {
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = [0u8; protocol::MAX_PACKET_SIZE];
            let (n, from) = peer.recv_from(&mut buf).expect("the peer got no KILL");
            let (kill, _, _) = protocol::deserialize(&buf[..n]).unwrap();
            let ack = protocol::serialize(
                protocol::PacketType::Ack,
                0,
                &crypto::random_nonce(),
                &peer_pub,
                &hex::encode(kill.nonce),
                |msg| crypto::sign(&peer_key, msg),
            );
            peer.send_to(&ack, from).unwrap();
        });
        let power_off_after = Mutex::new(None);
        let start = Instant::now();

        let ok = run_trigger(
            &cfg,
            &private_key,
            &our_pubkey,
            "test",
            false,
            false,
            &|| *power_off_after.lock().unwrap() = Some(start.elapsed()),
        );
        acker.join().unwrap();

        let elapsed = power_off_after.lock().unwrap().expect("no power-off");
        // Below the 1 second cap, so only the ACK can have ended the wait.
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
        assert!(ok);
    }

    #[test]
    fn dry_run_without_peers_only_sends_nothing_and_never_asks_plugkill() {
        let daemon = FakePlugkill::start();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let (cfg, private_key, our_pubkey) =
            trigger_config(Some(peer.local_addr().unwrap()), daemon.path.clone(), false);
        let calls = AtomicUsize::new(0);

        let ok = run_trigger(
            &cfg,
            &private_key,
            &our_pubkey,
            "test",
            true,
            false,
            &|| {
                calls.fetch_add(1, Ordering::SeqCst);
            },
        );

        assert!(ok);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(daemon.connections(), 0);
        assert!(daemon.kills().is_empty());
        let mut buf = [0u8; 2048];
        assert!(peer.recv(&mut buf).is_err(), "a dry run sent a datagram");
    }

    #[test]
    fn notify_thread_answers_a_notice() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay").join("notify.sock");
        let (private_key, our_pubkey) = crypto::generate_keypair();
        let config: config::Config = toml::from_str("").unwrap();

        let handle = start_notify(
            notify::bind(&path).unwrap(),
            notify::Relay {
                config,
                private_key,
                our_pubkey,
                dry_run: true,
                last_relayed: Arc::default(),
            },
        );

        assert!(handle.is_ok());
        assert_eq!(
            notify_kill(&path, "test", true, NOTIFY_BUDGET),
            Ok(Answer::Logged)
        );
    }

    #[test]
    fn relay_that_cannot_bind_does_not_claim_the_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("plugkill.sock");
        std::fs::write(&path, "not a socket").unwrap();
        let mut config: config::Config = toml::from_str("").unwrap();
        config.general.notify_socket = path.clone();

        let err = bind_sockets(&config.general).unwrap_err();

        assert!(err.contains("not a socket"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a socket");
    }
}
