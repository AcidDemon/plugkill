//! Peer addresses, resolved off the kill path. Background threads look up
//! each hostname at start and every minute, and every few seconds while a
//! hostname has no answer yet. A fan-out only reads the last good answer and
//! never waits for DNS.

use crate::config::PeerConfig;
use log::{error, info, warn};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::sync::{LazyLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};

const REFRESH: Duration = Duration::from_secs(60);
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(5);
const WARN_EVERY: Duration = Duration::from_secs(60);

static ANSWERS: LazyLock<Answers> = LazyLock::new(Answers::default);

/// The answers this process sends to.
pub fn answers() -> &'static Answers {
    &ANSWERS
}

/// Start one lookup thread per peer hostname. IPv4 literals need none.
pub fn start(peers: &[PeerConfig]) {
    let hostnames: HashSet<&String> = peers
        .iter()
        .flat_map(|p| &p.addresses)
        .filter(|a| a.parse::<SocketAddrV4>().is_err())
        .collect();
    for address in hostnames {
        let lookup = address.clone();
        let spawned = thread::Builder::new()
            .name("resolve".to_string())
            .spawn(move || {
                let mut wait = Duration::ZERO;
                let mut last_warning: Option<Instant> = None;
                loop {
                    let found = lookup.to_socket_addrs().map(Iterator::collect);
                    match answers().update(&lookup, found) {
                        Ok(()) => last_warning = None,
                        Err(why) => {
                            if last_warning.is_none_or(|t| t.elapsed() >= WARN_EVERY) {
                                warn!("{why}");
                                last_warning = Some(Instant::now());
                            }
                        }
                    }
                    wait = next_wait(!answers().get(&lookup).is_empty(), wait);
                    thread::sleep(wait);
                }
            });
        if let Err(e) = spawned {
            error!("cannot start the lookup thread, '{address}' gets no KILL: {e}");
        }
    }
}

/// How long to wait before the next lookup. Until a hostname has an answer,
/// for example while the network comes up at boot, retry after 1 s and
/// double the wait up to 5 s. A kill resends for `retry_deadline_secs`
/// (30 s by default), so it reads an answer soon after DNS gives one.
fn next_wait(has_answer: bool, previous: Duration) -> Duration {
    if has_answer {
        REFRESH
    } else {
        (previous * 2).clamp(FIRST_RETRY, MAX_RETRY)
    }
}

/// The last good IPv4 answer for each hostname.
#[derive(Default)]
pub struct Answers(RwLock<HashMap<String, Vec<SocketAddr>>>);

impl Answers {
    /// Where to send for `address`: the address itself if it is an IPv4
    /// literal, else the last good answer, else nothing.
    pub fn get(&self, address: &str) -> Vec<SocketAddr> {
        if let Ok(addr) = address.parse::<SocketAddrV4>() {
            return vec![addr.into()];
        }
        let table = self.0.read().unwrap_or_else(|e| e.into_inner());
        table.get(address).cloned().unwrap_or_default()
    }

    /// Record a lookup. A failure or an answer without an IPv4 address
    /// keeps the last good answer, because the senders bind IPv4 sockets
    /// only, and returns why for the caller to log.
    pub(crate) fn update(
        &self,
        address: &str,
        found: io::Result<Vec<SocketAddr>>,
    ) -> Result<(), String> {
        let ipv4: Vec<SocketAddr> = match found {
            Ok(addrs) => addrs.into_iter().filter(SocketAddr::is_ipv4).collect(),
            Err(e) => {
                return Err(format!(
                    "cannot resolve '{address}', keeping the last answer: {e}"
                ));
            }
        };
        if ipv4.is_empty() {
            return Err(format!(
                "'{address}' has no IPv4 address, keeping the last answer"
            ));
        }
        let mut table = self.0.write().unwrap_or_else(|e| e.into_inner());
        if table.get(address) != Some(&ipv4) {
            info!("'{address}' resolves to {ipv4:?}");
            table.insert(address.to_string(), ipv4);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn lookup_without_an_answer_retries_sooner() {
        let mut wait = Duration::ZERO;
        let mut waits = Vec::new();
        for _ in 0..8 {
            wait = next_wait(false, wait);
            waits.push(wait.as_secs());
        }
        assert_eq!(waits, [1, 2, 4, 5, 5, 5, 5, 5]);
    }

    #[test]
    fn lookup_with_an_answer_waits_the_refresh_interval() {
        assert_eq!(next_wait(true, Duration::ZERO), REFRESH);
        assert_eq!(next_wait(true, FIRST_RETRY), REFRESH);
        assert_eq!(next_wait(true, REFRESH), REFRESH);
    }

    #[test]
    fn ipv4_literal_needs_no_lookup() {
        let answers = Answers::default();
        assert_eq!(answers.get("127.0.0.1:7654"), [addr("127.0.0.1:7654")]);
    }

    #[test]
    fn hostname_without_an_answer_gives_nothing() {
        let answers = Answers::default();
        assert!(answers.get("ted.example:7654").is_empty());
    }

    #[test]
    fn failed_lookup_keeps_the_last_good_answer() {
        let answers = Answers::default();
        answers
            .update("ted.example:7654", Ok(vec![addr("192.0.2.1:7654")]))
            .unwrap();
        let err = answers
            .update("ted.example:7654", Err(io::Error::other("timed out")))
            .unwrap_err();
        assert!(err.contains("cannot resolve"), "{err}");
        let err = answers.update("ted.example:7654", Ok(vec![])).unwrap_err();
        assert!(err.contains("no IPv4 address"), "{err}");
        assert_eq!(answers.get("ted.example:7654"), [addr("192.0.2.1:7654")]);
    }

    #[test]
    fn new_answer_replaces_the_old_one() {
        let answers = Answers::default();
        answers
            .update("ted.example:7654", Ok(vec![addr("192.0.2.1:7654")]))
            .unwrap();
        answers
            .update("ted.example:7654", Ok(vec![addr("192.0.2.2:7654")]))
            .unwrap();
        assert_eq!(answers.get("ted.example:7654"), [addr("192.0.2.2:7654")]);
    }

    #[test]
    fn ipv6_answers_are_dropped() {
        let answers = Answers::default();
        answers
            .update(
                "ted.example:7654",
                Ok(vec![addr("[2001:db8::1]:7654"), addr("192.0.2.1:7654")]),
            )
            .unwrap();
        assert_eq!(answers.get("ted.example:7654"), [addr("192.0.2.1:7654")]);

        let err = answers
            .update("ted.example:7654", Ok(vec![addr("[2001:db8::1]:7654")]))
            .unwrap_err();
        assert!(err.contains("no IPv4 address"), "{err}");
        assert_eq!(answers.get("ted.example:7654"), [addr("192.0.2.1:7654")]);
    }

    #[test]
    fn start_looks_up_each_hostname() {
        let address = "localhost:17654".to_string();
        start(&[PeerConfig {
            name: "local".to_string(),
            pubkey: String::new(),
            addresses: vec![address.clone()],
        }]);
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while answers().get(&address).is_empty() && std::time::Instant::now() < until {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(answers().get(&address), [addr("127.0.0.1:17654")]);
    }
}
