#![allow(deprecated)] // cargo_bin deprecation, acceptable for tests

use assert_cmd::Command;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use tempfile::TempDir;

/// Helper: create a temp config file with given TOML content and return (dir, path).
fn write_config(content: &str) -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("config.toml");
    let mut f = fs::File::create(&path).unwrap();
    f.write_all(content.as_bytes()).unwrap();
    (dir, path)
}

/// Helper: sorted key names of one TOML section of a config listing.
/// Comment lines and blank lines are skipped; a `[section]` line switches sections.
fn section_keys(text: &str, section: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut inside = false;
    let mut seen = 0;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            inside = trimmed == section;
            if inside {
                seen += 1;
            }
            continue;
        }
        if !inside || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, _)) = trimmed.split_once('=') else {
            continue;
        };
        keys.push(key.trim().to_string());
    }
    assert_eq!(
        seen, 1,
        "expected exactly one {section} block, found {seen}"
    );
    keys.sort();
    keys
}

#[test]
fn test_cli_help() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicates::str::contains("Hardware kill-switch daemon"));
}

#[test]
fn test_cli_version() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicates::str::contains("plugkill"));
}

#[test]
fn test_default_config_output() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--default-config")
        .assert()
        .success()
        .stdout(predicates::str::contains("[general]"))
        .stdout(predicates::str::contains("sleep_ms"))
        .stdout(predicates::str::contains("[whitelist]"))
        .stdout(predicates::str::contains("[thunderbolt_whitelist]"))
        .stdout(predicates::str::contains("[sdcard_whitelist]"))
        .stdout(predicates::str::contains("[destruction]"))
        .stdout(predicates::str::contains("[commands]"))
        .stdout(predicates::str::contains("watch_usb"))
        .stdout(predicates::str::contains("watch_thunderbolt"))
        .stdout(predicates::str::contains("watch_sdcard"));
}

#[test]
fn test_refuses_without_root() {
    if nix::unistd::geteuid().is_root() {
        return;
    }

    let (_dir, path) = write_config("");

    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--config")
        .arg(path)
        .assert()
        .failure()
        .stderr(predicates::str::contains("must run as root"));
}

#[test]
fn test_invalid_config_path() {
    if !nix::unistd::geteuid().is_root() {
        return;
    }

    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--config")
        .arg("/nonexistent/path/config.toml")
        .assert()
        .failure()
        .stderr(predicates::str::contains("failed to load config"));
}

#[test]
fn test_list_devices_no_root() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--list-devices")
        .assert()
        .success()
        .stdout(predicates::str::contains("USB devices"));
}

#[test]
fn test_generate_whitelist_no_root() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--generate-whitelist")
        .assert()
        .success()
        .stdout(predicates::str::contains("[whitelist]"));
}

#[test]
fn test_malformed_config() {
    if !nix::unistd::geteuid().is_root() {
        return;
    }

    let (_dir, path) = write_config("this is not valid toml [[[");

    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--config")
        .arg(path)
        .assert()
        .failure()
        .stderr(predicates::str::contains("failed to load config"));
}

// --- Network and lid flags ---

#[test]
fn test_help_mentions_network_and_lid_flags() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicates::str::contains("--no-network"))
        .stdout(predicates::str::contains("--no-lid"));
}

#[test]
fn test_default_config_has_network_and_lid_sections() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--default-config")
        .assert()
        .success()
        .stdout(predicates::str::contains("[network]"))
        .stdout(predicates::str::contains("[lid]"))
        .stdout(predicates::str::contains("watch_network"))
        .stdout(predicates::str::contains("watch_lid"));
}

// --- Tests for selective monitoring flags ---

#[test]
fn test_help_mentions_bus_flags() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicates::str::contains("--no-usb"))
        .stdout(predicates::str::contains("--no-thunderbolt"))
        .stdout(predicates::str::contains("--no-sdcard"));
}

#[test]
fn test_help_mentions_client_flags() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicates::str::contains("--disarm"))
        .stdout(predicates::str::contains("--arm"))
        .stdout(predicates::str::contains("--status"))
        .stdout(predicates::str::contains("--learn"))
        .stdout(predicates::str::contains("--enforce"))
        .stdout(predicates::str::contains("--reload"));
}

#[test]
fn test_help_mentions_learn_mode() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicates::str::contains("--learn-mode"));
}

#[test]
fn test_client_status_fails_no_daemon() {
    // When no daemon is running, --status should fail gracefully
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--status")
        .arg("--socket")
        .arg("/tmp/plugkill-test-nonexistent.sock")
        .assert()
        .failure()
        .stderr(predicates::str::contains("cannot connect"));
}

#[test]
fn test_client_disarm_fails_no_daemon() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--disarm")
        .arg("60")
        .arg("--socket")
        .arg("/tmp/plugkill-test-nonexistent.sock")
        .assert()
        .failure()
        .stderr(predicates::str::contains("cannot connect"));
}

#[test]
fn test_client_arm_fails_no_daemon() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--arm")
        .arg("--socket")
        .arg("/tmp/plugkill-test-nonexistent.sock")
        .assert()
        .failure()
        .stderr(predicates::str::contains("cannot connect"));
}

#[test]
fn test_client_reload_fails_no_daemon() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--reload")
        .arg("--socket")
        .arg("/tmp/plugkill-test-nonexistent.sock")
        .assert()
        .failure()
        .stderr(predicates::str::contains("cannot connect"));
}

#[test]
fn test_client_error_stderr_has_error_prefix() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--status")
        .arg("--socket")
        .arg("/tmp/plugkill-test-nonexistent.sock")
        .assert()
        .failure()
        .stderr(predicates::str::starts_with("Error: cannot connect"));
}

/// Helper: a daemon that answers one request with `response`. Joining the
/// handle gives back the request line it read.
fn fake_daemon(
    response: &'static str,
) -> (TempDir, std::path::PathBuf, std::thread::JoinHandle<String>) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("plugkill.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let daemon = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut request = String::new();
        BufReader::new(&stream).read_line(&mut request).unwrap();
        let mut writer = &stream;
        writeln!(writer, "{response}").unwrap();
        request
    });
    (dir, path, daemon)
}

/// W10: a reload the daemon refuses fails at the shell too, with its reason.
#[test]
fn test_client_reload_exits_non_zero_on_an_error_reply() {
    let (_dir, socket, daemon) = fake_daemon(
        r#"{"ok":false,"error":"not reloaded, the running config is unchanged: configuration error: bad"}"#,
    );

    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--reload")
        .arg("--socket")
        .arg(&socket)
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "Error: not reloaded, the running config is unchanged: configuration error: bad",
        ));

    let request: serde_json::Value = serde_json::from_str(&daemon.join().unwrap()).unwrap();
    assert_eq!(request, serde_json::json!({"command": "reload"}));
}

#[test]
fn test_client_reload_exits_zero_on_an_ok_reply() {
    let (_dir, socket, daemon) =
        fake_daemon(r#"{"ok":true,"data":{"message":"reload scheduled"}}"#);

    Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--reload")
        .arg("--socket")
        .arg(&socket)
        .assert()
        .success()
        .stdout("reload scheduled\n");
    daemon.join().unwrap();
}

// --- Docs match the code ---

#[test]
fn test_readme_general_block_matches_default_config() {
    let output = Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--default-config")
        .output()
        .unwrap();
    assert!(output.status.success());
    let emitted = String::from_utf8(output.stdout).unwrap();

    let readme_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    let readme = fs::read_to_string(&readme_path).unwrap();

    assert_eq!(
        section_keys(&readme, "[general]"),
        section_keys(&emitted, "[general]"),
        "README [general] block and --default-config disagree"
    );
}

#[test]
fn test_readme_destruction_block_matches_default_config() {
    let output = Command::cargo_bin("plugkill")
        .unwrap()
        .arg("--default-config")
        .output()
        .unwrap();
    assert!(output.status.success());
    let emitted = String::from_utf8(output.stdout).unwrap();

    assert!(
        !emitted.to_lowercase().contains("securely"),
        "--default-config still promises secure deletion"
    );

    let readme_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    let readme = fs::read_to_string(&readme_path).unwrap();

    let mut comments = Vec::new();
    let mut inside = false;
    for line in emitted.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            inside = trimmed == "[destruction]";
            continue;
        }
        if inside && trimmed.starts_with('#') {
            comments.push(trimmed);
        }
    }

    let headings = ["Configuration", "What the journal keeps after a kill"];
    for heading in headings {
        assert!(
            comments.iter().any(|line| line.contains(heading)),
            "[destruction] comments do not name the README heading {heading:?}"
        );
    }
    assert!(readme.lines().any(|line| line == "## Configuration"));
    assert!(
        readme
            .lines()
            .any(|line| line == "### What the journal keeps after a kill")
    );
    assert_eq!(
        section_keys(&readme, "[destruction]"),
        section_keys(&emitted, "[destruction]"),
        "README [destruction] block and --default-config disagree"
    );
}
