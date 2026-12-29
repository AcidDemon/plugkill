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
use std::net::UdpSocket;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const BANNER: &str = concat!(
    "plugkill-relay ",
    env!("CARGO_PKG_VERSION"),
    ": kill signal relay mesh for plugkill"
);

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

    /// Send a KILL signal to all configured peers and exit
    #[arg(long, value_name = "REASON")]
    trigger: Option<String>,

    /// Dry-run mode: log actions without triggering kills
    #[arg(long)]
    dry_run: bool,

    /// Print the default configuration and exit
    #[arg(long)]
    default_config: bool,
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_secs()
        .init();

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

    // Handle --trigger (send-only, no daemon)
    if let Some(reason) = &cli.trigger {
        if cli.dry_run {
            info!("[DRY RUN] would send KILL to all peers: reason={reason}");
            return;
        }
        resolve::start(&cfg.peers);
        info!("sending KILL to all peers: reason={}", reason);
        let result = sender::fan_out(&cfg, &private_key, &our_pubkey, reason, None);
        for name in &result.acked {
            info!("  {}: ACKed", name);
        }
        for name in &result.timed_out {
            error!("  {}: timed out", name);
        }
        if result.acked.is_empty() && result.timed_out.is_empty() {
            error!("no peer has an address, the KILL went to no one");
            std::process::exit(1);
        }
        if result.timed_out.is_empty() {
            info!("all peers acknowledged");
        } else {
            error!(
                "{}/{} peers timed out",
                result.timed_out.len(),
                result.acked.len() + result.timed_out.len()
            );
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
    if failure.is_some() {
        std::process::exit(1);
    }
}

/// Log `why`, remove the notify socket this relay bound, and exit non-zero.
fn exit_removing(notify_path: &Path, why: &str) -> ! {
    error!("{why}");
    let _ = std::fs::remove_file(notify_path);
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
