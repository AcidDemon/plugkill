use base64::prelude::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tempfile::NamedTempFile;

#[test]
fn test_generate_keys_output() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_plugkill-relay"))
        .arg("--generate-keys")
        .output()
        .expect("failed to run plugkill-relay");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Private key"));
    assert!(stdout.contains("Public key"));

    // Extract base64 lines (non-label, non-empty)
    let key_lines: Vec<&str> = stdout
        .lines()
        .filter(|l| !l.contains("Private") && !l.contains("Public") && !l.is_empty())
        .collect();
    assert_eq!(key_lines.len(), 2);

    // Both should be valid 32-byte base64
    for line in &key_lines {
        let decoded = BASE64_STANDARD.decode(line.trim()).unwrap();
        assert_eq!(decoded.len(), 32);
    }
}

#[test]
fn test_default_config_output() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_plugkill-relay"))
        .arg("--default-config")
        .output()
        .expect("failed to run plugkill-relay");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("listen_port"));
    assert!(stdout.contains("private_key_file"));
    assert!(stdout.contains("[[peers]]"));
}

#[test]
fn test_show_pubkey() {
    // Generate keys, extract private key, write to file, verify --show-pubkey matches
    let gen_output = std::process::Command::new(env!("CARGO_BIN_EXE_plugkill-relay"))
        .arg("--generate-keys")
        .output()
        .expect("failed to run plugkill-relay");

    let stdout = String::from_utf8(gen_output.stdout).unwrap();
    let key_lines: Vec<&str> = stdout
        .lines()
        .filter(|l| !l.contains("Private") && !l.contains("Public") && !l.is_empty())
        .collect();

    let priv_b64 = key_lines[0].trim();
    let pub_b64 = key_lines[1].trim();

    let mut keyfile = NamedTempFile::new().unwrap();
    keyfile.write_all(priv_b64.as_bytes()).unwrap();
    keyfile.flush().unwrap();

    let show_output = std::process::Command::new(env!("CARGO_BIN_EXE_plugkill-relay"))
        .arg("--show-pubkey")
        .arg(keyfile.path())
        .output()
        .expect("failed to run plugkill-relay");

    assert!(show_output.status.success());
    let shown_pub = String::from_utf8(show_output.stdout).unwrap();
    assert_eq!(shown_pub.trim(), pub_b64);
}

/// A key file and a config with `body` after the `[general]` key line.
fn relay_config(body: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key.priv");
    std::fs::write(&key, BASE64_STANDARD.encode([7u8; 32])).unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        format!(
            "[general]\nprivate_key_file = \"{}\"\n{body}",
            key.display()
        ),
    )
    .unwrap();
    (dir, config)
}

/// A `--trigger` test's config, with its plugkill socket in the temp directory.
fn trigger_relay_config(body: &str) -> (tempfile::TempDir, PathBuf, FakePlugkill) {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key.priv");
    std::fs::write(&key, BASE64_STANDARD.encode([7u8; 32])).unwrap();
    let socket = dir.path().join("plugkill.sock");
    let fake = FakePlugkill::start(&socket);
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        format!(
            "[general]\nprivate_key_file = \"{}\"\nplugkill_socket = \"{}\"\n{body}",
            key.display(),
            socket.display()
        ),
    )
    .unwrap();
    (dir, config, fake)
}

struct FakePlugkill {
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FakePlugkill {
    fn start(path: &Path) -> FakePlugkill {
        let listener = UnixListener::bind(path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let connections = Arc::new(AtomicUsize::new(0));
        let accepted = connections.clone();
        let handle = thread::spawn(move || {
            let answer = serde_json::json!({
                "ok": true,
                "data": {"kill_started": true, "dry_run": false},
            });
            while !stopped.load(Ordering::Relaxed) {
                let Ok((stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                accepted.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_nonblocking(false);
                let mut line = String::new();
                let _ = BufReader::new(&stream).read_line(&mut line);
                let _ = writeln!(&stream, "{answer}");
            }
        });
        FakePlugkill {
            connections,
            stop,
            handle: Some(handle),
        }
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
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
fn fake_plugkill_answers_any_request_and_keeps_serving() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("plugkill.sock");
    let fake = FakePlugkill::start(&socket);
    let expected = serde_json::json!({
        "ok": true,
        "data": {"kill_started": true, "dry_run": false},
    });
    let ask = |bytes: &[u8]| {
        let mut stream = UnixStream::connect(&socket).unwrap();
        stream.write_all(bytes).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = String::new();
        BufReader::new(&stream).read_line(&mut answer).unwrap();
        serde_json::from_str::<serde_json::Value>(&answer).unwrap()
    };

    assert_eq!(ask(b"\xff\xfe not utf8 or json\n"), expected);
    assert_eq!(ask(b"not json\n"), expected);
    assert_eq!(
        ask(b"{\"command\":\"kill\",\"reason\":\"test\"}\n"),
        expected
    );
    assert_eq!(fake.connections(), 3);
}

fn peer_at(addr: std::net::SocketAddr) -> String {
    format!(
        "\n[retry]\nack_timeout_ms = 10\nmax_retries = 0\nretry_deadline_secs = 0\n\n\
         [[peers]]\nname = \"p\"\npubkey = \"{}\"\naddresses = [\"{addr}\"]\n",
        BASE64_STANDARD.encode([9u8; 32])
    )
}

fn relay() -> assert_cmd::Command {
    assert_cmd::Command::cargo_bin("plugkill-relay").unwrap()
}

#[test]
fn trigger_with_no_peer_to_send_to_exits_non_zero() {
    let (_dir, config, fake) = trigger_relay_config("listen_only = true\n");
    let out = relay()
        .args(["--trigger", "test", "--peers-only", "--config"])
        .arg(&config)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(stderr.contains("went to no one"), "{stderr}");
    assert!(!stderr.contains("all peers acknowledged"), "{stderr}");
    assert_eq!(fake.connections(), 0, "the trigger asked plugkill");
}

#[test]
fn trigger_with_a_peerless_config_is_refused() {
    let (_dir, config, fake) = trigger_relay_config("");
    let out = relay()
        .args(["--trigger", "test", "--peers-only", "--config"])
        .arg(&config)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(stderr.contains("no peer has an address"), "{stderr}");
    assert_eq!(fake.connections(), 0, "the trigger asked plugkill");
}

#[test]
fn dry_run_trigger_sends_nothing() {
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_millis(500)))
        .unwrap();
    let (_dir, config, fake) = trigger_relay_config(&peer_at(peer.local_addr().unwrap()));
    let mut buf = [0u8; 2048];

    relay()
        .args(["--trigger", "test", "--peers-only", "--dry-run", "--config"])
        .arg(&config)
        .assert()
        .success();
    assert!(peer.recv(&mut buf).is_err(), "a dry run sent a datagram");
    assert_eq!(fake.connections(), 0, "the dry run asked plugkill");

    // The same command without --dry-run reaches the peer, and exits
    // non-zero because the peer never ACKs.
    relay()
        .args(["--trigger", "test", "--peers-only", "--config"])
        .arg(&config)
        .assert()
        .failure();
    assert!(peer.recv(&mut buf).is_ok(), "the KILL did not arrive");
    assert_eq!(fake.connections(), 0, "the trigger asked plugkill");
}

#[test]
fn peers_only_without_trigger_is_a_usage_error() {
    let out = relay().arg("--peers-only").assert().failure();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(stderr.contains("--peers-only"), "{stderr}");
    assert!(stderr.contains("--trigger"), "{stderr}");
}

/// The TOML error has several lines, and the log shows them in one.
#[test]
fn a_config_error_of_several_lines_is_logged_as_one_line() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "this is not valid toml [[[").unwrap();
    let out = relay()
        .env_remove("RUST_LOG")
        .env_remove("RUST_LOG_STYLE")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    let lines: Vec<&str> = stderr.lines().collect();
    assert!(!lines.is_empty(), "{stderr}");
    for line in &lines {
        assert!(line.starts_with('['), "{stderr}");
    }
    let failed: Vec<&&str> = lines
        .iter()
        .filter(|l| l.contains("failed to load config"))
        .collect();
    assert_eq!(failed.len(), 1, "{stderr}");
    assert!(failed[0].contains("\\n"), "{stderr}");
}

/// A serving relay's settings: `port`, and its sockets in `sockets`.
fn serving(port: u16, sockets: &std::path::Path) -> String {
    format!(
        "listen_only = true\nlisten_port = {port}\nnotify_socket = \"{}\"\nplugkill_socket = \"{}\"\n",
        sockets.join("notify.sock").display(),
        sockets.join("plugkill.sock").display()
    )
}

/// A temp directory with mode 0700, as `notify::bind` wants for its socket.
fn private_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// A UDP port on 127.0.0.1 held for the test, which the relay cannot bind.
fn taken_port() -> (std::net::UdpSocket, u16) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

#[test]
fn relay_on_a_port_already_bound_exits_non_zero() {
    let (_taken, port) = taken_port();
    let sockets = private_dir();
    let (_dir, config) = relay_config(&serving(port, sockets.path()));

    let out = relay()
        .arg("--config")
        .arg(&config)
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(stderr.contains("cannot bind UDP"), "{stderr}");
    assert!(
        !sockets.path().join("notify.sock").exists(),
        "the relay left its notify socket behind"
    );
}

#[test]
fn relay_that_finds_a_file_at_the_notify_path_exits_non_zero_and_keeps_it() {
    let (_taken, port) = taken_port();
    let sockets = private_dir();
    let notify = sockets.path().join("notify.sock");
    std::fs::write(&notify, "keep").unwrap();
    let (_dir, config) = relay_config(&serving(port, sockets.path()));

    let out = relay()
        .arg("--config")
        .arg(&config)
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(stderr.contains("not a socket"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&notify).unwrap(), "keep");
}

/// An admin starts a second relay by hand while the service runs. It exits,
/// and the running relay keeps its notify socket.
#[test]
fn second_relay_leaves_the_running_relays_notify_socket() {
    let (_taken, port) = taken_port();
    let sockets = private_dir();
    let notify = sockets.path().join("notify.sock");
    let running = std::os::unix::net::UnixListener::bind(&notify).unwrap();
    let (_dir, config) = relay_config(&serving(port, sockets.path()));

    let out = relay()
        .arg("--config")
        .arg(&config)
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(stderr.contains("served by another process"), "{stderr}");
    assert!(
        notify.exists(),
        "the second relay removed the running relay's notify socket"
    );
    running.set_nonblocking(true).unwrap();
    assert!(running.accept().is_ok(), "the probe did not reach it");
    let _client =
        std::os::unix::net::UnixStream::connect(&notify).expect("the running socket is gone");
    assert!(running.accept().is_ok());
}
