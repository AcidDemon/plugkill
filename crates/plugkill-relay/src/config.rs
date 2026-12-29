use base64::prelude::*;
use serde::Deserialize;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub retry: RetryConfig,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneralConfig {
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default = "default_plugkill_socket")]
    pub plugkill_socket: PathBuf,
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    pub private_key_file: Option<PathBuf>,
    #[serde(default = "default_notify_socket")]
    pub notify_socket: PathBuf,
    #[serde(default)]
    pub listen_only: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            listen_port: default_listen_port(),
            plugkill_socket: default_plugkill_socket(),
            poll_interval_ms: default_poll_interval_ms(),
            private_key_file: None,
            notify_socket: default_notify_socket(),
            listen_only: false,
        }
    }
}

fn default_listen_port() -> u16 {
    7654
}
fn default_plugkill_socket() -> PathBuf {
    PathBuf::from(plugkill_core::ipc::DEFAULT_SOCKET_PATH)
}
fn default_poll_interval_ms() -> u64 {
    250
}
fn default_notify_socket() -> PathBuf {
    PathBuf::from(plugkill_core::relay_notify::DEFAULT_RELAY_SOCKET_PATH)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryConfig {
    #[serde(default = "default_ack_timeout_ms")]
    pub ack_timeout_ms: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_retry_deadline_secs")]
    pub retry_deadline_secs: u64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            ack_timeout_ms: default_ack_timeout_ms(),
            max_retries: default_max_retries(),
            retry_deadline_secs: default_retry_deadline_secs(),
        }
    }
}

fn default_ack_timeout_ms() -> u64 {
    50
}
fn default_max_retries() -> u32 {
    3
}
fn default_retry_deadline_secs() -> u64 {
    30
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub name: String,
    pub pubkey: String,
    #[serde(default)]
    pub addresses: Vec<String>,
}

impl PeerConfig {
    pub fn decode_pubkey(&self) -> Result<[u8; 32], String> {
        let bytes = BASE64_STANDARD
            .decode(&self.pubkey)
            .map_err(|e| format!("peer '{}': invalid base64 pubkey: {e}", self.name))?;
        bytes.try_into().map_err(|v: Vec<u8>| {
            format!(
                "peer '{}': pubkey must be 32 bytes, got {}",
                self.name,
                v.len()
            )
        })
    }
}

pub fn load(path: &Path) -> Result<Config, String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
    let config: Config =
        toml::from_str(&contents).map_err(|e| format!("failed to parse config: {e}"))?;
    validate(&config)?;
    Ok(config)
}

const MAX_RETRY_DEADLINE_SECS: u64 = 3600;

fn validate(config: &Config) -> Result<(), String> {
    if config.general.private_key_file.is_none() {
        return Err("general.private_key_file is required".into());
    }

    let key_path = config.general.private_key_file.as_ref().unwrap();
    if !key_path.is_absolute() {
        return Err(format!(
            "private_key_file must be an absolute path, got: {}",
            key_path.display()
        ));
    }

    let notify_socket = &config.general.notify_socket;
    if !notify_socket.is_absolute() {
        return Err(format!(
            "notify_socket must be an absolute path, got: {}",
            notify_socket.display()
        ));
    }
    if *notify_socket == config.general.plugkill_socket {
        return Err(format!(
            "notify_socket must not be plugkill_socket, the daemon's control socket: {}",
            notify_socket.display()
        ));
    }

    if config.general.poll_interval_ms < 50 {
        return Err("poll_interval_ms must be >= 50".into());
    }
    if config.general.poll_interval_ms > 10000 {
        return Err("poll_interval_ms must be <= 10000".into());
    }

    if config.retry.ack_timeout_ms < 10 {
        return Err("ack_timeout_ms must be >= 10".into());
    }
    if config.retry.max_retries > 10 {
        return Err("max_retries must be <= 10".into());
    }
    if config.retry.retry_deadline_secs > MAX_RETRY_DEADLINE_SECS {
        return Err(format!(
            "retry_deadline_secs must be <= {MAX_RETRY_DEADLINE_SECS}"
        ));
    }

    let mut names = std::collections::HashSet::new();
    for peer in &config.peers {
        if peer.name.is_empty() {
            return Err("peer name must not be empty".into());
        }
        if peer.name.chars().any(char::is_control) {
            return Err(format!(
                "peer name {:?} must not contain control characters",
                peer.name
            ));
        }
        if !names.insert(&peer.name) {
            return Err(format!("duplicate peer name: '{}'", peer.name));
        }
        peer.decode_pubkey()?;

        for addr in &peer.addresses {
            check_address(addr).map_err(|e| format!("peer '{}': address {e}", peer.name))?;
        }
    }

    if !config.general.listen_only && config.peers.iter().all(|p| p.addresses.is_empty()) {
        return Err(
            "no peer has an address, so a kill on this node reaches no one. \
             Add one, or set general.listen_only = true to allow that"
                .into(),
        );
    }

    Ok(())
}

/// `host:port` with a port from 1 to 65535. The sockets are IPv4 only, so an
/// IPv6 literal is refused.
fn check_address(addr: &str) -> Result<(), String> {
    let Some((host, port)) = addr.rsplit_once(':') else {
        return Err(format!("{addr:?} must be host:port"));
    };
    if host.starts_with('[') || host.contains(':') {
        return Err(format!(
            "{addr:?} is IPv6, which the relay does not support yet"
        ));
    }
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{addr:?} has no valid host"));
    }
    // The resolver reads such a host as an address, `010.0.0.1` as octal
    // 8.0.0.1, so a typo would send the KILL to a stranger.
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') && host.parse::<Ipv4Addr>().is_err() {
        return Err(format!("{addr:?} is not a valid IPv4 address"));
    }
    let port_ok = !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0);
    if !port_ok {
        return Err(format!("{addr:?} needs a port from 1 to 65535"));
    }
    Ok(())
}

pub fn load_private_key(path: &Path) -> Result<[u8; 32], String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read private key {}: {e}", path.display()))?;
    let trimmed = contents.trim();
    let bytes = BASE64_STANDARD
        .decode(trimmed)
        .map_err(|e| format!("private key is not valid base64: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("private key must be 32 bytes, got {}", v.len()))
}

pub fn default_config_toml() -> &'static str {
    r#"# plugkill-relay configuration

[general]
# UDP port to listen on
listen_port = 7654

# Path to plugkill's Unix socket. Omit to use the OS default:
# /run/plugkill on Linux, /var/run/plugkill on FreeBSD.
# plugkill_socket = "/run/plugkill/plugkill.sock"

# No longer used: plugkill tells the relay when a kill starts. Still
# accepted (50-10000) so existing configs load.
poll_interval_ms = 250

# Path to this node's ed25519 private key (base64, 32 bytes)
private_key_file = "/etc/plugkill-relay/key.priv"

# Where plugkill tells the relay that a kill starts. Must match plugkill's
# general.relay_socket. Omit to use the OS default:
# /run/plugkill-relay on Linux, /var/run/plugkill-relay on FreeBSD.
# notify_socket = "/run/plugkill-relay/notify.sock"

# Allow a config in which no peer has an address. A peer that has one still
# gets KILLs. Without it, at least one peer needs an address.
# listen_only = false

[retry]
# Time to wait for ACK before retrying (ms)
ack_timeout_ms = 50

# Maximum retry attempts per peer
max_retries = 3

# After those retries, keep resending (50 ms doubling to 1 s) until the
# peer ACKs or this many seconds have passed since the first send. Max 3600.
retry_deadline_secs = 30

# [[peers]]
# name = "ted"
# pubkey = "base64-encoded-ed25519-pubkey"
# addresses = ["ted.tail12345.ts.net:7654", "192.168.1.10:7654"]
#
# [[peers]]
# name = "android"
# pubkey = "base64-encoded-ed25519-pubkey"
# # send-only peer, no addresses needed
"#
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn write_config(content: &str) -> NamedTempFile {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(content.as_bytes()).unwrap();
        f.flush().unwrap();
        f
    }

    fn valid_pubkey_b64() -> String {
        let (_, pubkey) = crypto::generate_keypair();
        BASE64_STANDARD.encode(pubkey)
    }

    #[test]
    fn test_minimal_valid_config() {
        let pk = valid_pubkey_b64();
        let f = write_config(&format!(
            r#"
[general]
private_key_file = "/etc/plugkill-relay/key.priv"

[[peers]]
name = "test"
pubkey = "{pk}"
addresses = ["192.168.1.1:7654"]
"#
        ));
        let config = load(f.path()).unwrap();
        assert_eq!(config.peers.len(), 1);
        assert_eq!(config.general.listen_port, 7654);
    }

    #[test]
    fn test_missing_private_key_file_rejects() {
        let f = write_config("[general]\n");
        let err = load(f.path()).unwrap_err();
        assert!(err.contains("private_key_file is required"));
    }

    #[test]
    fn test_relative_key_path_rejects() {
        let f = write_config(
            r#"
[general]
private_key_file = "relative/path"
"#,
        );
        let err = load(f.path()).unwrap_err();
        assert!(err.contains("absolute path"));
    }

    #[test]
    fn test_duplicate_peer_name_rejects() {
        let pk = valid_pubkey_b64();
        let f = write_config(&format!(
            r#"
[general]
private_key_file = "/etc/key"

[[peers]]
name = "dup"
pubkey = "{pk}"

[[peers]]
name = "dup"
pubkey = "{pk}"
"#
        ));
        let err = load(f.path()).unwrap_err();
        assert!(err.contains("duplicate peer name"));
    }

    #[test]
    fn test_invalid_pubkey_rejects() {
        let f = write_config(
            r#"
[general]
private_key_file = "/etc/key"

[[peers]]
name = "bad"
pubkey = "not-base64!!!"
"#,
        );
        let err = load(f.path()).unwrap_err();
        assert!(err.contains("invalid base64"));
    }

    #[test]
    fn test_address_without_port_rejects() {
        let pk = valid_pubkey_b64();
        let f = write_config(&format!(
            r#"
[general]
private_key_file = "/etc/key"

[[peers]]
name = "noport"
pubkey = "{pk}"
addresses = ["192.168.1.1"]
"#
        ));
        let err = load(f.path()).unwrap_err();
        assert!(err.contains("must be host:port"), "{err}");
    }

    #[test]
    fn test_defaults_applied() {
        let pk = valid_pubkey_b64();
        let f = write_config(&format!(
            r#"
[general]
private_key_file = "/etc/key"

[[peers]]
name = "p"
pubkey = "{pk}"
addresses = ["192.168.1.1:7654"]
"#
        ));
        let config = load(f.path()).unwrap();
        assert_eq!(config.retry.ack_timeout_ms, 50);
        assert_eq!(config.retry.max_retries, 3);
        assert_eq!(config.retry.retry_deadline_secs, 30);
        assert_eq!(config.general.poll_interval_ms, 250);
        assert!(!config.general.listen_only);
        assert_eq!(
            config.general.notify_socket,
            Path::new(plugkill_core::relay_notify::DEFAULT_RELAY_SOCKET_PATH)
        );
    }

    /// A config with one peer, `peer_lines` added to its table.
    fn load_with_peer(general: &str, peer_lines: &str) -> Result<Config, String> {
        let pk = valid_pubkey_b64();
        let f = write_config(&format!(
            "[general]\nprivate_key_file = \"/etc/key\"\n{general}\n\
             [[peers]]\nname = \"p\"\npubkey = \"{pk}\"\n{peer_lines}\n"
        ));
        load(f.path())
    }

    #[test]
    fn test_no_peers_rejects() {
        let f = write_config("[general]\nprivate_key_file = \"/etc/key\"\n");
        let err = load(f.path()).unwrap_err();
        assert!(err.contains("no peer has an address"), "{err}");
    }

    #[test]
    fn test_only_peers_without_an_address_rejects() {
        let err = load_with_peer("", "").unwrap_err();
        assert!(err.contains("no peer has an address"), "{err}");
    }

    #[test]
    fn test_listen_only_without_peers_loads() {
        let f = write_config("[general]\nprivate_key_file = \"/etc/key\"\nlisten_only = true\n");
        let config = load(f.path()).unwrap();
        assert!(config.general.listen_only);
        assert!(config.peers.is_empty());
    }

    #[test]
    fn test_listen_only_with_send_only_peers_loads() {
        let config = load_with_peer("listen_only = true", "").unwrap();
        assert!(config.peers[0].addresses.is_empty());
    }

    #[test]
    fn test_port_out_of_range_rejects() {
        for addr in [
            "10.0.0.1:0",
            "10.0.0.1:65536",
            "10.0.0.1:",
            "10.0.0.1:+80",
            "ted:x",
        ] {
            let err = load_with_peer("", &format!("addresses = [\"{addr}\"]")).unwrap_err();
            assert!(err.contains("port from 1 to 65535"), "{addr}: {err}");
        }
    }

    #[test]
    fn test_port_bounds_accepted() {
        load_with_peer("", "addresses = [\"10.0.0.1:1\", \"ted:65535\"]").unwrap();
    }

    #[test]
    fn test_address_without_host_rejects() {
        for addr in [":7654", "ted box:7654"] {
            let err = load_with_peer("", &format!("addresses = [\"{addr}\"]")).unwrap_err();
            assert!(err.contains("no valid host"), "{addr}: {err}");
        }
    }

    #[test]
    fn test_ipv6_literal_rejects() {
        for addr in ["[::1]:7654", "[2001:db8::1]:7654", "2001:db8::1:7654"] {
            let err = load_with_peer("", &format!("addresses = [\"{addr}\"]")).unwrap_err();
            assert!(err.contains("IPv6"), "{addr}: {err}");
        }
    }

    #[test]
    fn test_invalid_ipv4_literal_rejects() {
        for addr in [
            "10.0.0.256:7654",
            "010.0.0.1:7654",
            "10.0.0:7654",
            "1234:7654",
        ] {
            let err = load_with_peer("", &format!("addresses = [\"{addr}\"]")).unwrap_err();
            assert!(err.contains("not a valid IPv4 address"), "{addr}: {err}");
        }
    }

    #[test]
    fn test_control_character_in_peer_name_rejects() {
        let pk = valid_pubkey_b64();
        let f = write_config(&format!(
            "[general]\nprivate_key_file = \"/etc/key\"\n\n\
             [[peers]]\nname = \"a\\u0000b\"\npubkey = \"{pk}\"\naddresses = [\"10.0.0.1:7654\"]\n"
        ));
        let err = load(f.path()).unwrap_err();
        assert!(err.contains("control characters"), "{err}");
    }

    #[test]
    fn test_relative_notify_socket_rejects() {
        let err = load_with_peer(
            "notify_socket = \"notify.sock\"",
            "addresses = [\"10.0.0.1:7654\"]",
        )
        .unwrap_err();
        assert!(
            err.contains("notify_socket must be an absolute path"),
            "{err}"
        );
    }

    #[test]
    fn test_notify_socket_on_the_plugkill_socket_rejects() {
        let err = load_with_peer(
            "notify_socket = \"/run/plugkill/plugkill.sock\"\n\
             plugkill_socket = \"/run/plugkill/plugkill.sock\"",
            "addresses = [\"10.0.0.1:7654\"]",
        )
        .unwrap_err();
        assert!(err.contains("must not be plugkill_socket"), "{err}");
    }

    #[test]
    fn test_notify_socket_is_read() {
        let config = load_with_peer(
            "notify_socket = \"/run/relay-test/notify.sock\"",
            "addresses = [\"10.0.0.1:7654\"]",
        )
        .unwrap();
        assert_eq!(
            config.general.notify_socket,
            Path::new("/run/relay-test/notify.sock")
        );
    }

    #[test]
    fn test_retry_deadline_over_an_hour_rejects() {
        let f = write_config(
            r#"
[general]
private_key_file = "/etc/key"

[retry]
retry_deadline_secs = 3601
"#,
        );
        let err = load(f.path()).unwrap_err();
        assert!(err.contains("retry_deadline_secs must be <= 3600"), "{err}");
    }

    #[test]
    fn test_default_config_template_loads_with_the_defaults() {
        let pk = valid_pubkey_b64();
        let f = write_config(&format!(
            "{}\n[[peers]]\nname = \"p\"\npubkey = \"{pk}\"\naddresses = [\"10.0.0.1:7654\"]\n",
            default_config_toml()
        ));
        let config = load(f.path()).unwrap();
        assert_eq!(config.retry.retry_deadline_secs, 30);
    }

    #[test]
    fn test_hostname_addresses_accepted() {
        let pk = valid_pubkey_b64();
        let f = write_config(&format!(
            r#"
[general]
private_key_file = "/etc/key"

[[peers]]
name = "ts"
pubkey = "{pk}"
addresses = ["ted.tail12345.ts.net:7654", "192.168.1.10:7654"]
"#
        ));
        let config = load(f.path()).unwrap();
        assert_eq!(config.peers[0].addresses.len(), 2);
    }
}
