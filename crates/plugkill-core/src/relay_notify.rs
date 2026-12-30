//! The notice the daemon sends plugkill-relay when a kill sequence starts, and
//! the client that sends it. Both ends use these types, so they cannot drift
//! apart.
//!
//! One JSON line each way over a unix socket: the daemon writes a [`Notice`],
//! the relay answers a [`Reply`].

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

/// Where the relay listens. Its own runtime directory, not the daemon's:
/// systemd removes `/run/plugkill` whenever the daemon stops.
#[cfg(target_os = "linux")]
pub const DEFAULT_RELAY_SOCKET_PATH: &str = "/run/plugkill-relay/notify.sock";
#[cfg(not(target_os = "linux"))]
pub const DEFAULT_RELAY_SOCKET_PATH: &str = "/var/run/plugkill-relay/notify.sock";

/// The longest the daemon waits for connect, write and answer together
/// before it carries on with the kill.
pub const NOTIFY_BUDGET: Duration = Duration::from_millis(300);

/// The longest line either side reads.
pub const MAX_LINE: usize = 4096;

/// The reason is for the relay's log only. Cut well below `MAX_LINE` so a long
/// device description cannot push the notice past what the relay reads.
const MAX_REASON: usize = 1024;

pub const KILL_EVENT: &str = "kill";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub event: String,
    pub reason: String,
    /// The daemon runs in dry run: the relay logs and sends nothing.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// The first round of KILL datagrams is out. The relay retries on its own.
    Sent,
    /// Dry run on either side: the relay logged the kill and sent nothing.
    Logged,
    /// The relay passed a peer's KILL on moments ago, which already reached
    /// every other peer.
    AlreadySent,
    /// The relay sent no KILL datagram: no peer address has resolved, or
    /// every send failed. No peer learns of this kill.
    NotSent,
    /// The relay could not read the notice.
    Rejected,
}

impl std::fmt::Display for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Answer::Sent => "sent",
            Answer::Logged => "logged",
            Answer::AlreadySent => "already_sent",
            Answer::NotSent => "not_sent",
            Answer::Rejected => "rejected",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub result: Answer,
}

/// Tell the relay at `socket` that a kill sequence is starting.
///
/// Returns within `budget` whatever the relay does: the exchange runs on its
/// own thread, and a relay that is missing, slow or hung costs the caller at
/// most `budget`. The thread is left behind in that case; it ends on its own
/// socket timeouts.
pub fn notify_kill(
    socket: &Path,
    reason: &str,
    dry_run: bool,
    budget: Duration,
) -> Result<Answer, String> {
    let deadline = Instant::now() + budget;
    let notice = Notice {
        event: KILL_EVENT.to_string(),
        reason: truncate(reason, MAX_REASON).to_string(),
        dry_run,
    };
    let mut line =
        serde_json::to_vec(&notice).map_err(|e| format!("cannot encode the notice: {e}"))?;
    line.push(b'\n');

    let socket = socket.to_path_buf();
    let (tx, rx) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("relay-notify".to_string())
        .spawn(move || {
            let _ = tx.send(exchange(&socket, &line, deadline));
        })
        .map_err(|e| format!("cannot start the notify thread: {e}"))?;

    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => {
            Err(format!("no answer within {} ms", budget.as_millis()))
        }
        Err(RecvTimeoutError::Disconnected) => Err("the notify thread ended early".to_string()),
    }
}

fn exchange(socket: &Path, line: &[u8], deadline: Instant) -> Result<Answer, String> {
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| "out of time".to_string())
    };

    let mut stream = UnixStream::connect(socket)
        .map_err(|e| format!("cannot connect to {}: {e}", socket.display()))?;
    stream
        .set_write_timeout(Some(remaining()?))
        .and_then(|()| stream.write_all(line))
        .map_err(|e| format!("cannot send the notice: {e}"))?;
    stream
        .set_read_timeout(Some(remaining()?))
        .map_err(|e| format!("cannot wait for the answer: {e}"))?;

    let reply = read_line(&stream).map_err(|e| format!("no answer: {e}"))?;
    let reply: Reply =
        serde_json::from_str(&reply).map_err(|e| format!("unreadable answer {reply:?}: {e}"))?;
    Ok(reply.result)
}

/// Read the daemon's notice. For the relay.
pub fn read_notice(stream: &UnixStream) -> Result<Notice, String> {
    let line = read_line(stream)?;
    serde_json::from_str(&line).map_err(|e| format!("unreadable notice: {e}"))
}

/// Answer the daemon. For the relay.
pub fn write_reply(mut stream: &UnixStream, result: Answer) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(&Reply { result }).map_err(std::io::Error::other)?;
    line.push(b'\n');
    stream.write_all(&line)
}

fn read_line(stream: &UnixStream) -> Result<String, String> {
    let mut line = String::new();
    BufReader::new(stream.take(MAX_LINE as u64))
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    if !line.ends_with('\n') {
        return Err("line cut short or too long".to_string());
    }
    Ok(line.trim_end().to_string())
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn no_relay_listening_fails_fast() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify.sock");

        let start = Instant::now();
        let result = notify_kill(&path, "usb", false, NOTIFY_BUDGET);

        assert!(
            start.elapsed() < NOTIFY_BUDGET,
            "took {:?}",
            start.elapsed()
        );
        let err = result.unwrap_err();
        assert!(err.contains("cannot connect"), "{err}");
    }

    #[test]
    fn hung_relay_costs_at_most_the_budget() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        let listener = UnixListener::bind(&path).unwrap();
        // Accept and never answer.
        let hold = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_secs(1));
            drop(stream);
        });

        let start = Instant::now();
        let result = notify_kill(&path, "usb", false, NOTIFY_BUDGET);
        let elapsed = start.elapsed();

        assert!(result.is_err());
        assert!(
            elapsed < NOTIFY_BUDGET + Duration::from_millis(50),
            "took {elapsed:?}"
        );
        hold.join().unwrap();
    }

    #[test]
    fn notice_and_reply_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let relay = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let notice = read_notice(&stream).unwrap();
            write_reply(&stream, Answer::Logged).unwrap();
            notice
        });

        let answer = notify_kill(&path, "usb: 1234:5678", true, NOTIFY_BUDGET).unwrap();

        assert_eq!(answer, Answer::Logged);
        assert_eq!(
            relay.join().unwrap(),
            Notice {
                event: "kill".to_string(),
                reason: "usb: 1234:5678".to_string(),
                dry_run: true,
            }
        );
    }

    #[test]
    fn wire_format_is_the_documented_one() {
        let notice = Notice {
            event: KILL_EVENT.to_string(),
            reason: "usb".to_string(),
            dry_run: false,
        };
        assert_eq!(
            serde_json::to_string(&notice).unwrap(),
            r#"{"event":"kill","reason":"usb","dry_run":false}"#
        );
        // dry_run may be left out.
        let parsed: Notice = serde_json::from_str(r#"{"event":"kill","reason":"usb"}"#).unwrap();
        assert!(!parsed.dry_run);
        assert_eq!(
            serde_json::to_string(&Reply {
                result: Answer::Sent
            })
            .unwrap(),
            r#"{"result":"sent"}"#
        );
    }

    #[test]
    fn long_reason_is_cut_on_a_char_boundary() {
        let reason = "ä".repeat(MAX_REASON);
        let cut = truncate(&reason, MAX_REASON);
        assert!(cut.len() <= MAX_REASON);
        assert!(cut.chars().all(|c| c == 'ä'));
        assert_eq!(truncate("short", MAX_REASON), "short");
    }
}
