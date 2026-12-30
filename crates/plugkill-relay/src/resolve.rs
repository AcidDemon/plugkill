//! Peer addresses, resolved off the kill path. Background threads look up
//! each hostname at start and every minute, and every few seconds while a
//! hostname has no answer yet. A fan-out only reads the last good answer and
//! never waits for DNS.

use crate::config::PeerConfig;
use log::{error, info, warn};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

const REFRESH: Duration = Duration::from_secs(60);
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(5);
const WARN_EVERY: Duration = Duration::from_secs(60);

static ANSWERS: LazyLock<Answers> = LazyLock::new(Answers::default);

/// Looks up one `host:port`.
pub(crate) type Lookup = Arc<dyn Fn(&str) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

/// The answers this process sends to.
pub fn answers() -> &'static Answers {
    &ANSWERS
}

/// Start one lookup thread per peer hostname. IPv4 literals need none.
pub fn start(peers: &[PeerConfig]) {
    start_with(
        peers,
        Arc::new(|address: &str| address.to_socket_addrs().map(Iterator::collect)),
    );
}

/// [`start`] with `lookup` in place of the system resolver.
pub(crate) fn start_with(peers: &[PeerConfig], lookup: Lookup) {
    let hostnames: HashSet<&String> = peers
        .iter()
        .flat_map(|p| &p.addresses)
        .filter(|a| a.parse::<SocketAddrV4>().is_err())
        .collect();
    for address in hostnames {
        answers().first_lookup_started(address);
        let name = address.clone();
        let lookup = Arc::clone(&lookup);
        let spawned = thread::Builder::new()
            .name("resolve".to_string())
            .spawn(move || {
                let mut wait = Duration::ZERO;
                let mut last_warning: Option<Instant> = None;
                let mut first = true;
                loop {
                    let found = lookup(&name);
                    match answers().update(&name, found) {
                        Ok(()) => last_warning = None,
                        Err(why) => {
                            if last_warning.is_none_or(|t| t.elapsed() >= WARN_EVERY) {
                                warn!("{why}");
                                last_warning = Some(Instant::now());
                            }
                        }
                    }
                    if first {
                        answers().first_lookup_finished(&name);
                        first = false;
                    }
                    wait = next_wait(!answers().get(&name).is_empty(), wait);
                    thread::sleep(wait);
                }
            });
        if let Err(e) = spawned {
            error!("cannot start the lookup thread, '{address}' gets no KILL: {e}");
            answers().first_lookup_finished(address);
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

/// The last good IPv4 answer for each hostname, and the hostnames whose first
/// lookup has not finished.
#[derive(Default)]
pub struct Answers {
    table: RwLock<HashMap<String, Vec<SocketAddr>>>,
    first_pending: Mutex<HashSet<String>>,
}

impl Answers {
    /// Where to send for `address`: the address itself if it is an IPv4
    /// literal, else the last good answer, else nothing.
    pub fn get(&self, address: &str) -> Vec<SocketAddr> {
        if let Ok(addr) = address.parse::<SocketAddrV4>() {
            return vec![addr.into()];
        }
        let table = self.table.read().unwrap_or_else(|e| e.into_inner());
        table.get(address).cloned().unwrap_or_default()
    }

    /// Whether the first lookup [`start`] began for `address` is still
    /// running. Once it has finished, with an answer or without one, the
    /// next lookup of a hostname without an answer comes `FIRST_RETRY`
    /// later.
    pub fn first_lookup_pending(&self, address: &str) -> bool {
        let pending = self.first_pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.contains(address)
    }

    fn first_lookup_started(&self, address: &str) {
        let mut pending = self.first_pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.insert(address.to_string());
    }

    fn first_lookup_finished(&self, address: &str) {
        let mut pending = self.first_pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.remove(address);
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
        let mut table = self.table.write().unwrap_or_else(|e| e.into_inner());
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
    use std::sync::mpsc;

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

    /// Start a lookup of `address` that gives `found` once the returned
    /// sender sends or is dropped. Returns when the lookup has begun.
    fn held_lookup(address: &str, found: io::Result<Vec<SocketAddr>>) -> mpsc::Sender<()> {
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let (entered, inside) = mpsc::channel::<()>();
        let entered = Mutex::new(entered);
        let found = Mutex::new(Some(found));
        start_with(
            &[PeerConfig {
                name: "held".to_string(),
                pubkey: String::new(),
                addresses: vec![address.to_string(), "127.0.0.1:17657".to_string()],
            }],
            Arc::new(move |_: &str| {
                let _ = entered.lock().unwrap().send(());
                let _ = released.lock().unwrap().recv();
                found
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap_or_else(|| Err(io::Error::other("asked twice")))
            }),
        );
        inside
            .recv_timeout(Duration::from_secs(5))
            .expect("the lookup did not begin");
        release
    }

    fn wait_until_not_pending(address: &str) {
        let until = Instant::now() + Duration::from_secs(5);
        while answers().first_lookup_pending(address) && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn hostname_is_pending_until_its_first_lookup_answers() {
        let address = "pending-answer.test:17655";
        let release = held_lookup(address, Ok(vec![addr("127.0.0.1:17655")]));

        assert!(answers().first_lookup_pending(address));
        assert!(!answers().first_lookup_pending("127.0.0.1:17657"));
        release.send(()).unwrap();
        wait_until_not_pending(address);

        assert!(!answers().first_lookup_pending(address));
        assert_eq!(answers().get(address), [addr("127.0.0.1:17655")]);
    }

    #[test]
    fn hostname_is_pending_until_its_first_lookup_fails() {
        let address = "pending-fail.test:17656";
        let release = held_lookup(address, Err(io::Error::other("no such host")));

        assert!(answers().first_lookup_pending(address));
        release.send(()).unwrap();
        wait_until_not_pending(address);

        assert!(!answers().first_lookup_pending(address));
        assert!(answers().get(address).is_empty());
    }
}
