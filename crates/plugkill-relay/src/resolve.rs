//! Peer addresses, resolved off the kill path. Background threads look up
//! each hostname at start and every minute. A fan-out only reads the last
//! good answer and never waits for DNS.

use crate::config::PeerConfig;
use log::{error, info, warn};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::sync::{LazyLock, RwLock};
use std::thread;
use std::time::Duration;

const REFRESH: Duration = Duration::from_secs(60);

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
                loop {
                    let found = lookup.to_socket_addrs().map(Iterator::collect);
                    answers().update(&lookup, found);
                    thread::sleep(REFRESH);
                }
            });
        if let Err(e) = spawned {
            error!("cannot start the lookup thread, '{address}' gets no KILL: {e}");
        }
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
    /// keeps the last good answer: the senders bind IPv4 sockets only.
    pub(crate) fn update(&self, address: &str, found: io::Result<Vec<SocketAddr>>) {
        let ipv4: Vec<SocketAddr> = match found {
            Ok(addrs) => addrs.into_iter().filter(SocketAddr::is_ipv4).collect(),
            Err(e) => {
                warn!("cannot resolve '{address}', keeping the last answer: {e}");
                return;
            }
        };
        if ipv4.is_empty() {
            warn!("'{address}' has no IPv4 address, keeping the last answer");
            return;
        }
        let mut table = self.0.write().unwrap_or_else(|e| e.into_inner());
        if table.get(address) != Some(&ipv4) {
            info!("'{address}' resolves to {ipv4:?}");
            table.insert(address.to_string(), ipv4);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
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
        answers.update("ted.example:7654", Ok(vec![addr("192.0.2.1:7654")]));
        answers.update("ted.example:7654", Err(io::Error::other("timed out")));
        answers.update("ted.example:7654", Ok(vec![]));
        assert_eq!(answers.get("ted.example:7654"), [addr("192.0.2.1:7654")]);
    }

    #[test]
    fn new_answer_replaces_the_old_one() {
        let answers = Answers::default();
        answers.update("ted.example:7654", Ok(vec![addr("192.0.2.1:7654")]));
        answers.update("ted.example:7654", Ok(vec![addr("192.0.2.2:7654")]));
        assert_eq!(answers.get("ted.example:7654"), [addr("192.0.2.2:7654")]);
    }

    #[test]
    fn ipv6_answers_are_dropped() {
        let answers = Answers::default();
        answers.update(
            "ted.example:7654",
            Ok(vec![addr("[2001:db8::1]:7654"), addr("192.0.2.1:7654")]),
        );
        assert_eq!(answers.get("ted.example:7654"), [addr("192.0.2.1:7654")]);

        answers.update("ted.example:7654", Ok(vec![addr("[2001:db8::1]:7654")]));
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
