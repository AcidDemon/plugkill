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
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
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

    let shutdown = Arc::new(AtomicBool::new(false));

    for &sig in &[signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        if let Err(e) = signal_hook::flag::register(sig, shutdown.clone()) {
            error!("failed to register signal handler for {sig}: {e}");
            std::process::exit(1);
        }
    }

    resolve::start(&cfg.peers);

    // Start UDP listener in background thread
    let listener_cfg = cfg.clone();
    let listener_privkey = private_key;
    let listener_pubkey = our_pubkey;
    let listener_shutdown = shutdown.clone();
    let last_relayed = Arc::new(notify::LastRelayed::default());
    let listener_last_relayed = last_relayed.clone();
    let listener_handle = thread::spawn(move || {
        listener::run(
            &listener_cfg,
            &listener_privkey,
            &listener_pubkey,
            listener_shutdown,
            dry_run,
            &listener_last_relayed,
        );
    });

    let notify_path = start_notify(notify::Relay {
        config: cfg,
        private_key,
        our_pubkey,
        dry_run,
        last_relayed,
    });

    while !shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(100));
    }

    info!("shutting down");
    let _ = listener_handle.join();
    if let Some(path) = notify_path {
        let _ = std::fs::remove_file(path);
    }
}

/// Serve the daemon's kill notices on `general.notify_socket`. Returns the
/// path if the relay bound it, so that only its own socket is removed.
fn start_notify(relay: notify::Relay) -> Option<PathBuf> {
    // The daemon tells us when a kill starts. Without this socket a local
    // kill reaches no peer, but a peer's KILL still reaches this machine, so
    // the relay keeps running.
    let notify_path = relay.config.general.notify_socket.clone();
    match notify::bind(&notify_path) {
        Ok(notify_listener) => {
            info!("  notify socket: {}", notify_path.display());
            let relay = Arc::new(relay);
            let spawned = thread::Builder::new()
                .name("notify".to_string())
                .spawn(move || notify::serve(notify_listener, relay));
            if let Err(e) = spawned {
                error!("cannot start the notify thread, local kills reach no peer: {e}");
            }
            Some(notify_path)
        }
        Err(e) => {
            error!("cannot serve the notify socket, local kills reach no peer: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugkill_core::relay_notify::{Answer, NOTIFY_BUDGET, notify_kill};

    #[test]
    fn relay_serves_the_notify_socket_from_its_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay").join("notify.sock");
        let (private_key, our_pubkey) = crypto::generate_keypair();
        let mut config: config::Config = toml::from_str("").unwrap();
        config.general.notify_socket = path.clone();

        let bound = start_notify(notify::Relay {
            config,
            private_key,
            our_pubkey,
            dry_run: true,
            last_relayed: Arc::default(),
        });

        assert_eq!(bound, Some(path.clone()));
        assert_eq!(
            notify_kill(&path, "test", true, NOTIFY_BUDGET),
            Ok(Answer::Logged)
        );
    }

    #[test]
    fn relay_that_cannot_bind_does_not_claim_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plugkill.sock");
        std::fs::write(&path, "not a socket").unwrap();
        let (private_key, our_pubkey) = crypto::generate_keypair();
        let mut config: config::Config = toml::from_str("").unwrap();
        config.general.notify_socket = path.clone();

        let bound = start_notify(notify::Relay {
            config,
            private_key,
            our_pubkey,
            dry_run: true,
            last_relayed: Arc::default(),
        });

        assert_eq!(bound, None);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a socket");
    }
}
