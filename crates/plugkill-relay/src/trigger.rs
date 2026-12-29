use log::{error, info, warn};
use plugkill_core::ipc;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

/// How long the daemon has, once it accepted the kill command, to report that
/// its kill sequence started.
const KILL_START_BUDGET: Duration = Duration::from_secs(2);

/// The pause between two `status` requests while waiting for that start.
const STATUS_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// How long the start-up check waits for the daemon's `status`.
const STARTUP_STATUS_TIMEOUT: Duration = Duration::from_secs(1);

/// The longest `status` answer read.
const MAX_STATUS_LINE: u64 = 1 << 20;

/// What the daemon's answer to a `kill` command means.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The daemon accepted the command and runs its configured kill sequence.
    Accepted,
    /// The daemon is unreachable or refused. The string is the log reason.
    Poweroff(String),
}

/// Ask the local daemon to run its kill sequence over the control socket, and
/// watch that it starts.
///
/// Calls `power_off` when the daemon is unreachable, refuses, runs in dry run,
/// or has not reported `kill_started` within [`KILL_START_BUDGET`]. Once it
/// has, the daemon's own sequence and deadline apply.
pub fn trigger_local_kill(socket_path: &Path, reason: &str, power_off: &dyn Fn()) {
    trigger_within(socket_path, reason, KILL_START_BUDGET, power_off);
}

fn trigger_within(socket_path: &Path, reason: &str, budget: Duration, power_off: &dyn Fn()) {
    info!("triggering local kill sequence");

    let req = serde_json::json!({"command": "kill", "reason": reason});
    if let Outcome::Poweroff(why) = classify(ipc::send_request(socket_path, &req)) {
        warn!("{why}, falling back to poweroff");
        power_off();
        return;
    }

    info!("local plugkill accepted the kill command, waiting for it to start");
    match wait_for_kill_start(socket_path, budget) {
        Ok(()) => info!("local plugkill started its kill sequence"),
        Err(why) => {
            error!("{why}, falling back to poweroff");
            power_off();
        }
    }
}

/// Map a `kill` response to an outcome. Pure, so the fallback decision is
/// testable without powering off the machine.
fn classify(resp: Result<serde_json::Value, String>) -> Outcome {
    let value = match resp {
        Ok(v) => v,
        Err(e) => return Outcome::Poweroff(format!("failed to send kill command: {e}")),
    };

    if value.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        return Outcome::Accepted;
    }

    let err = value
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown error");
    Outcome::Poweroff(format!("daemon refused the kill command: {err}"))
}

/// Ask `status` until the daemon reports `kill_started` or `budget` has
/// passed. A daemon in dry run never starts a kill, so that ends the wait.
fn wait_for_kill_start(socket_path: &Path, budget: Duration) -> Result<(), String> {
    let deadline = Instant::now() + budget;
    let mut last = "no status answer".to_string();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!(
                "plugkill has not started its kill sequence after {} ms ({last})",
                budget.as_millis()
            ));
        }
        match status(socket_path, left) {
            Ok(data) if flag(&data, "kill_started") => return Ok(()),
            Ok(data) if flag(&data, "dry_run") => {
                return Err("plugkill runs in dry run and will not kill".to_string());
            }
            Ok(_) => last = "kill_started is not true".to_string(),
            Err(e) => last = e,
        }
        thread::sleep(STATUS_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
}

fn flag(data: &serde_json::Value, key: &str) -> bool {
    data.get(key).and_then(|v| v.as_bool()) == Some(true)
}

/// Warn when plugkill runs in dry run and this relay does not: a peer's KILL
/// then powers this machine off without the kill sequence. Returns whether it
/// warned.
pub fn warn_if_daemon_dry_run(socket_path: &Path, relay_dry_run: bool) -> bool {
    if relay_dry_run {
        return false;
    }
    match status(socket_path, STARTUP_STATUS_TIMEOUT) {
        Ok(data) if flag(&data, "dry_run") => {
            warn!(
                "plugkill runs in dry run and this relay does not: a peer's KILL \
                 powers this machine off directly, without the kill sequence"
            );
            true
        }
        Ok(_) => false,
        Err(e) => {
            info!("cannot ask plugkill whether it runs in dry run: {e}");
            false
        }
    }
}

/// One `status` request to the daemon that gives up after `timeout`. Returns
/// the `data` of an `ok` answer.
fn status(socket_path: &Path, timeout: Duration) -> Result<serde_json::Value, String> {
    let timeout = timeout.max(Duration::from_millis(1));
    let stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("cannot connect to {}: {e}", socket_path.display()))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| format!("cannot set the socket timeout: {e}"))?;
    (&stream)
        .write_all(b"{\"command\":\"status\"}\n")
        .map_err(|e| format!("cannot ask for status: {e}"))?;

    let mut line = String::new();
    BufReader::new((&stream).take(MAX_STATUS_LINE))
        .read_line(&mut line)
        .map_err(|e| format!("no status answer: {e}"))?;
    let resp: serde_json::Value =
        serde_json::from_str(&line).map_err(|e| format!("unreadable status answer: {e}"))?;
    if !flag(&resp, "ok") {
        let err = resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        return Err(format!("status refused: {err}"));
    }
    resp.get("data")
        .cloned()
        .ok_or_else(|| "status answer has no data".to_string())
}

/// Take the machine down without the daemon: reboot(2) first, then the power
/// off command. Each failure is logged at error.
pub fn force_poweroff() {
    error!("powering off directly");
    let e = reboot_power_off();
    error!("power-off: reboot(2) failed: {e}");

    #[cfg(target_os = "linux")]
    let (cmd, args): (&str, &[&str]) = ("poweroff", &["-f"]);
    #[cfg(not(target_os = "linux"))]
    let (cmd, args): (&str, &[&str]) = ("shutdown", &["-p", "now"]);
    error!("executing direct power off: {cmd} {args:?}");
    match Command::new(cmd).args(args).status() {
        Ok(s) if s.success() => info!("power-off: {cmd} finished"),
        Ok(s) => error!("power-off: {cmd} failed: {s}"),
        Err(e) => error!("power-off: cannot run {cmd}: {e}"),
    }
}

/// reboot(2) asking for power-off. Returns only when it failed.
#[cfg(target_os = "linux")]
fn reboot_power_off() -> std::io::Error {
    // SAFETY: reboot() takes one int flag and does not return on success.
    unsafe { libc::reboot(libc::RB_POWER_OFF) };
    std::io::Error::last_os_error()
}

/// reboot(2) asking for power-off. Returns only when it failed.
#[cfg(target_os = "freebsd")]
fn reboot_power_off() -> std::io::Error {
    // SAFETY: reboot() takes one int flag and does not return on success.
    unsafe { libc::reboot(libc::RB_POWEROFF) };
    std::io::Error::last_os_error()
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
fn reboot_power_off() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "no reboot(2) on this platform",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;

    #[test]
    fn test_ok_true_is_accepted() {
        let resp = Ok(serde_json::json!({
            "ok": true,
            "data": {"message": "kill sequence scheduled"}
        }));
        assert_eq!(classify(resp), Outcome::Accepted);
    }

    #[test]
    fn test_ok_false_falls_back_to_poweroff() {
        let resp = Ok(serde_json::json!({"ok": false, "error": "kill already pending"}));
        let Outcome::Poweroff(why) = classify(resp) else {
            panic!("expected Outcome::Poweroff");
        };
        assert!(why.contains("kill already pending"));
    }

    #[test]
    fn test_transport_error_falls_back_to_poweroff() {
        let resp = Err("cannot connect to daemon socket /run/plugkill/plugkill.sock".to_string());
        let Outcome::Poweroff(why) = classify(resp) else {
            panic!("expected Outcome::Poweroff");
        };
        assert!(why.contains("cannot connect"));
    }

    /// A learn-mode daemon refuses the kill rather than swallowing it, so the
    /// node still goes down. Pins the specific refusal `socket::handle_kill`
    /// sends; `test_ok_false_falls_back_to_poweroff` covers the general shape.
    #[test]
    fn test_learn_mode_refusal_falls_back_to_poweroff() {
        let resp = Ok(serde_json::json!({
            "ok": false,
            "error": "daemon in learn mode, refusing remote kill"
        }));
        let Outcome::Poweroff(why) = classify(resp) else {
            panic!("expected Outcome::Poweroff");
        };
        assert!(why.contains("learn mode"));
    }

    #[test]
    fn test_missing_ok_field_falls_back_to_poweroff() {
        // A response we cannot read as success is not success.
        let resp = Ok(serde_json::json!({"data": {}}));
        assert!(matches!(classify(resp), Outcome::Poweroff(_)));
    }

    /// How a fake daemon answers `status`.
    #[derive(Clone, Copy)]
    enum Status {
        Reports {
            kill_started: bool,
            dry_run: bool,
        },
        /// Reads the request and never answers.
        Silent,
    }

    /// A daemon on a socket in a temp directory that accepts every `kill`
    /// and answers `status` as told.
    struct FakeDaemon {
        _dir: tempfile::TempDir,
        path: PathBuf,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl FakeDaemon {
        fn start(status: Status) -> FakeDaemon {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("plugkill.sock");
            let listener = UnixListener::bind(&path).unwrap();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stopped = stop.clone();
            let handle = thread::spawn(move || {
                let mut held = Vec::new();
                while !stopped.load(Ordering::Relaxed) {
                    let Ok((stream, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    stream.set_nonblocking(false).unwrap();
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line).unwrap();
                    let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let answer = match (request["command"].as_str(), status) {
                        (Some("kill"), _) => serde_json::json!({"ok": true, "data": {}}),
                        (
                            Some("status"),
                            Status::Reports {
                                kill_started,
                                dry_run,
                            },
                        ) => {
                            serde_json::json!({"ok": true, "data": {
                                "kill_started": kill_started, "dry_run": dry_run,
                            }})
                        }
                        (Some("status"), Status::Silent) => {
                            held.push(stream);
                            continue;
                        }
                        _ => serde_json::json!({"ok": false, "error": "unknown"}),
                    };
                    let _ = writeln!(&stream, "{answer}");
                }
            });
            FakeDaemon {
                _dir: dir,
                path,
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for FakeDaemon {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    /// Run the trigger against `daemon` with a power-off that records when it
    /// was called. Returns those times, measured from the start.
    fn trigger(daemon: &FakeDaemon, budget: Duration) -> Vec<Duration> {
        let start = Instant::now();
        let calls = Mutex::new(Vec::new());
        trigger_within(&daemon.path, "test", budget, &|| {
            calls.lock().unwrap().push(start.elapsed())
        });
        calls.into_inner().unwrap()
    }

    #[test]
    fn accepted_kill_that_never_starts_powers_off_after_two_seconds() {
        let daemon = FakeDaemon::start(Status::Reports {
            kill_started: false,
            dry_run: false,
        });

        let calls = trigger(&daemon, KILL_START_BUDGET);

        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(calls[0] >= KILL_START_BUDGET, "{calls:?}");
        assert!(calls[0] < Duration::from_secs(3), "{calls:?}");
    }

    #[test]
    fn kill_that_started_does_not_power_off() {
        let daemon = FakeDaemon::start(Status::Reports {
            kill_started: true,
            dry_run: false,
        });

        assert!(trigger(&daemon, KILL_START_BUDGET).is_empty());
    }

    #[test]
    fn dry_run_daemon_powers_off_without_waiting() {
        let daemon = FakeDaemon::start(Status::Reports {
            kill_started: false,
            dry_run: true,
        });

        let calls = trigger(&daemon, KILL_START_BUDGET);

        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(calls[0] < Duration::from_secs(1), "{calls:?}");
    }

    /// A daemon that takes the request and never answers it does not stretch
    /// the wait past the budget.
    #[test]
    fn silent_status_powers_off_when_the_budget_ends() {
        let daemon = FakeDaemon::start(Status::Silent);
        let budget = Duration::from_millis(300);

        let calls = trigger(&daemon, budget);

        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(calls[0] >= budget, "{calls:?}");
        assert!(calls[0] < Duration::from_secs(1), "{calls:?}");
    }

    #[test]
    fn unreachable_daemon_powers_off_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let start = Instant::now();
        let called = AtomicBool::new(false);

        trigger_within(
            &dir.path().join("missing.sock"),
            "test",
            KILL_START_BUDGET,
            &|| called.store(true, Ordering::SeqCst),
        );

        assert!(called.load(Ordering::SeqCst));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn start_up_warns_only_for_a_dry_run_daemon_and_a_live_relay() {
        let dry = FakeDaemon::start(Status::Reports {
            kill_started: false,
            dry_run: true,
        });
        let live = FakeDaemon::start(Status::Reports {
            kill_started: false,
            dry_run: false,
        });

        assert!(warn_if_daemon_dry_run(&dry.path, false));
        assert!(!warn_if_daemon_dry_run(&dry.path, true));
        assert!(!warn_if_daemon_dry_run(&live.path, false));
    }
}
