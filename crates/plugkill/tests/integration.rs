#![allow(deprecated)] // cargo_bin deprecation, acceptable for tests

use assert_cmd::Command;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use tempfile::TempDir;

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

/// The TOML error has several lines, and the log shows them in one.
#[test]
fn test_a_config_error_of_several_lines_is_logged_as_one_line() {
    if !nix::unistd::geteuid().is_root() {
        return;
    }

    let (_dir, path) = write_config("this is not valid toml [[[");

    let out = Command::cargo_bin("plugkill")
        .unwrap()
        .env_remove("RUST_LOG")
        .env_remove("RUST_LOG_STYLE")
        .arg("--config")
        .arg(path)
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

/// A reload the daemon refuses fails at the shell too, with its reason.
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

/// `--allow` sends its selector and `--for`, and a refusal exits with 1.
#[test]
fn test_client_allow_exits_with_1_on_a_refusal() {
    let (_dir, socket, daemon) = fake_daemon(
        r#"{"ok":false,"error":"nothing allowed: no entry of the violation history names usb:0781:5583. --violations lists what was recorded"}"#,
    );

    Command::cargo_bin("plugkill")
        .unwrap()
        .args(["--allow", "usb:0781:5583", "--for", "10m", "--socket"])
        .arg(&socket)
        .assert()
        .code(1)
        .stderr(predicates::str::contains(
            "Error: nothing allowed: no entry of the violation history names usb:0781:5583.",
        ));

    let request: serde_json::Value = serde_json::from_str(&daemon.join().unwrap()).unwrap();
    assert_eq!(
        request,
        serde_json::json!({"command": "allow", "selector": "usb:0781:5583", "for_secs": 600})
    );
}

/// `--allow` without a selector is a usage error and sends nothing.
#[test]
fn test_client_allow_without_a_selector_is_a_usage_error() {
    Command::cargo_bin("plugkill")
        .unwrap()
        .args(["--allow", "--socket", "/tmp/plugkill-test-nonexistent.sock"])
        .assert()
        .code(2)
        .stderr(predicates::str::contains("--allow <SELECTOR>"));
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

// --- The saved state, with the daemon as a child process ---

/// How to start the daemon as root: directly when the tests run as root, as
/// in the FreeBSD job of CI, or as root of a user namespace where the kernel
/// allows one. `None` when neither works, and the test does nothing, as the
/// other tests that need root do.
fn root_runner() -> Option<Vec<String>> {
    let daemon = assert_cmd::cargo::cargo_bin("plugkill")
        .to_string_lossy()
        .into_owned();
    if nix::unistd::geteuid().is_root() {
        return Some(vec![daemon]);
    }
    let in_namespace = std::process::Command::new("unshare")
        .args(["-r", "true"])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !in_namespace {
        eprintln!("skipped: not root and no user namespace to run the daemon as root");
    }
    in_namespace.then(|| vec!["unshare".into(), "-r".into(), daemon])
}

/// A dry-run daemon that watches no bus, in its own temp directory, with a
/// state directory as the daemon wants it.
struct Daemon {
    dir: TempDir,
    runner: Vec<String>,
}

impl Daemon {
    fn new(config: &str) -> Option<Self> {
        let runner = root_runner()?;
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("config.toml"), config).unwrap();
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        Some(Self { dir, runner })
    }

    fn socket(&self) -> std::path::PathBuf {
        self.dir.path().join("plugkill.sock")
    }

    fn state(&self) -> std::path::PathBuf {
        self.dir.path().join("state")
    }

    fn command(&self) -> std::process::Command {
        let mut cmd = std::process::Command::new(&self.runner[0]);
        cmd.args(&self.runner[1..])
            .arg("--config")
            .arg(self.dir.path().join("config.toml"))
            .arg("--socket")
            .arg(self.socket())
            .arg("--state-dir")
            .arg(self.state())
            .arg("--dry-run");
        for bus in [
            "usb",
            "thunderbolt",
            "sdcard",
            "power",
            "network",
            "lid",
            "pci",
            "display",
        ] {
            cmd.arg(format!("--no-{bus}"));
        }
        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.path().join("daemon.log"))
            .unwrap();
        cmd.stdout(log.try_clone().unwrap()).stderr(log);
        cmd
    }

    /// Start it and wait until a poll has saved the state.
    fn start(&self) -> std::process::Child {
        let child = self.command().spawn().unwrap();
        self.wait_for(|| self.state().join("state.json").exists() && self.socket().exists());
        child
    }

    fn wait_for(&self, done: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !done() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out; daemon log:\n{}",
                self.log()
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("daemon.log")).unwrap_or_default()
    }

    fn client(&self, args: &[&str]) -> serde_json::Value {
        let out = Command::cargo_bin("plugkill")
            .unwrap()
            .arg("--socket")
            .arg(self.socket())
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}\n{}", self.log());
        serde_json::from_slice(&out.stdout).unwrap()
    }
}

const QUIET_CONFIG: &str = "[general]\nsleep_ms = 100\nrequire_auth = false\n";

/// A SIGKILL ends the daemon with no chance to clean up, as a crash does. The
/// next start loads what the first one saved.
#[test]
fn test_a_daemon_killed_with_sigkill_loads_its_state_on_the_next_start() {
    let Some(daemon) = Daemon::new(QUIET_CONFIG) else {
        return;
    };
    let mut first = daemon.start();
    let answer = daemon.client(&["--disarm", "600"]);
    assert_eq!(answer["data"]["state_saved"], true, "{answer}");
    first.kill().unwrap();
    first.wait().unwrap();
    assert!(daemon.state().join("state.json").exists());
    assert!(daemon.state().join("starts").exists());

    fs::remove_file(daemon.socket()).ok();
    let mut second = daemon.start();
    let status = daemon.client(&["--status"]);
    second.kill().unwrap();
    second.wait().unwrap();
    assert_eq!(status["data"]["state_start"], "loaded", "{status}");
    assert_eq!(status["data"]["armed"], false, "the disarm came back");
}

/// A SIGTERM is a deliberate stop: both files go, and the next start is
/// fresh.
#[test]
fn test_a_daemon_stopped_with_sigterm_removes_both_files() {
    let Some(daemon) = Daemon::new(QUIET_CONFIG) else {
        return;
    };
    let mut child = daemon.start();
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "{status:?}\n{}", daemon.log());
    assert!(
        fs::read_dir(daemon.state()).unwrap().next().is_none(),
        "files left: {:?}",
        fs::read_dir(daemon.state())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>()
    );
}

/// The count of starts rises before the config is loaded: a start that ends
/// on a config that does not load still counts, and exiting with an error
/// keeps the file.
#[test]
fn test_a_config_that_does_not_load_still_counts_the_start() {
    let Some(daemon) = Daemon::new("[general]\nsleep_ms = \"often\"\n") else {
        return;
    };
    for _ in 0..2 {
        let status = daemon.command().status().unwrap();
        assert!(!status.success(), "{}", daemon.log());
    }
    let record = fs::read(daemon.state().join("starts")).unwrap();
    let count = u64::from_le_bytes(record[29..37].try_into().unwrap());
    assert_eq!(count, 2, "{}", daemon.log());
}

// --- Docs match the code ---

/// The README's unit, its install steps and the NixOS module name the same
/// state directory as the daemon's default.
#[test]
fn test_the_state_directory_is_the_same_in_the_readme_and_the_module() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let readme = fs::read_to_string(root.join("README.md")).unwrap();
    let module = fs::read_to_string(root.join("nix/module.nix")).unwrap();
    let rc = fs::read_to_string(root.join("freebsd/rc.d/plugkill")).unwrap();
    assert!(
        readme.contains("ReadWritePaths=-/run/plugkill-state"),
        "README unit"
    );
    assert!(readme.contains("install -d -m 0700 -o root -g root /run/plugkill-state"));
    assert!(module.contains("\"d /run/plugkill-state 0700 root root -\""));
    assert!(
        module.contains("\"-/run/plugkill-state\""),
        "ReadWritePaths"
    );
    assert!(rc.contains("/var/run/plugkill-state"));
}

/// The FreeBSD start removes the saved state. When it cannot, it points the
/// daemon at a state directory that fails the check, unless `plugkill_flags`
/// names one already: a second `--state-dir` stops the daemon from starting.
/// Runs the script's own `plugkill_precmd` with `rm` and `install` stubbed.
#[test]
fn test_the_freebsd_start_loads_no_state_it_could_not_remove() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let rc = fs::read_to_string(root.join("freebsd/rc.d/plugkill")).unwrap();
    let state_dir = rc.lines().find(|l| l.starts_with("state_dir=")).unwrap();
    let start = rc.find("plugkill_precmd() {").unwrap();
    let precmd = &rc[start..start + rc[start..].find("\n}\n").unwrap() + 2];
    let precmd_with = |rm_rc: u8, flags: &str| {
        let script = format!(
            "warn() {{ :; }}\ninstall() {{ return 0; }}\nrm() {{ return {rm_rc}; }}\n\
             {state_dir}\ncommand_args=plugkill\nrc_flags='{flags}'\n{precmd}\n\
             plugkill_precmd\nprintf '%s' \"$command_args\""
        );
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };

    assert_eq!(precmd_with(0, "--dry-run"), "plugkill --dry-run");
    assert_eq!(
        precmd_with(1, "--dry-run"),
        "plugkill --dry-run --state-dir /var/run/plugkill-state/not-removed"
    );
    for own in ["--state-dir /srv/pk", "--state-dir=/srv/pk"] {
        assert_eq!(precmd_with(1, own), format!("plugkill {own}"));
    }
}

/// A start through the FreeBSD script removes the start record only at
/// boot, when /etc/rc sets `autoboot` to yes, or to no when it comes up from
/// single user. A start by hand keeps the record and goes on with its kill.
/// Runs the script's own `plugkill_precmd` on a temporary state directory.
#[test]
fn test_the_freebsd_start_removes_the_start_record_at_boot_only() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let rc = fs::read_to_string(root.join("freebsd/rc.d/plugkill")).unwrap();
    let start = rc.find("plugkill_precmd() {").unwrap();
    let precmd = &rc[start..start + rc[start..].find("\n}\n").unwrap() + 2];
    let keeps_the_record = |autoboot: Option<&str>| {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("state.json"), "{}").unwrap();
        fs::write(dir.path().join("starts"), "kill").unwrap();
        let autoboot = autoboot.map_or(String::new(), |a| format!("autoboot={a}\n"));
        let script = format!(
            "warn() {{ :; }}\ninstall() {{ return 0; }}\n{autoboot}state_dir='{}'\n\
             command_args=plugkill\nrc_flags=\n{precmd}\n\
             plugkill_precmd\nprintf '%s' \"$command_args\"",
            dir.path().display()
        );
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .env_remove("autoboot")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let args = String::from_utf8(out.stdout).unwrap();
        assert!(!args.contains("--state-dir"), "{args}");
        assert!(!dir.path().join("state.json").exists());
        dir.path().join("starts").exists()
    };

    assert!(!keeps_the_record(Some("yes")), "an autoboot kept it");
    assert!(
        !keeps_the_record(Some("no")),
        "a boot from single user kept it"
    );
    assert!(keeps_the_record(None), "a start by hand removed it");
}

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
