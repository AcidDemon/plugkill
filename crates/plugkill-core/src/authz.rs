//! Answering one question: may this caller run this action?
//!
//! The daemon asks before it runs a gated command. The real answer comes from
//! polkit over the system bus, with the caller's own process as the subject,
//! named by the pidfd the control socket read off the connection. It sits
//! behind a trait so tests can answer without a bus or an agent.

use std::os::fd::BorrowedFd;

/// Polkit action ids for the gated commands.
pub const ACTION_DISARM: &str = "net.acidnetworks.plugkill.disarm";
pub const ACTION_LEARN: &str = "net.acidnetworks.plugkill.learn";
pub const ACTION_RELOAD: &str = "net.acidnetworks.plugkill.reload";
/// Granting a runtime allowance: pairing a device, or promoting the last
/// violation. Revoking one is never gated.
pub const ACTION_ALLOW: &str = "net.acidnetworks.plugkill.allow";

/// Said where polkit is not the authority, which is every platform but Linux.
const REASON_NO_POLKIT: &str = "polkit is not available on this platform";

/// The answer. Anything but `Allowed` is a refusal carrying a reason (B6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authorization {
    Allowed,
    Refused(String),
}

impl Authorization {
    /// Text for the journal and for the error the client sees.
    pub fn reason(&self) -> &str {
        match self {
            Authorization::Allowed => "allowed",
            Authorization::Refused(reason) => reason,
        }
    }
}

/// Who asked. Every field comes from the kernel by way of the control socket,
/// never from anything the client said about itself (A2).
#[derive(Clone, Copy, Debug)]
pub struct Caller<'fd> {
    pub uid: u32,
    pub pid: u32,
    /// `SO_PEERPIDFD`, the peer's process as a handle rather than a number.
    /// `None` where the platform or the kernel does not offer one, which is a
    /// refusal: see `REASON_NO_PIDFD`.
    pub pidfd: Option<BorrowedFd<'fd>>,
}

/// Answers whether a caller may run an action.
pub trait Authority: Send + Sync {
    fn check(&self, action: &str, caller: Caller<'_>) -> Authorization;
}

/// The real thing: polkit on the system bus.
pub struct PolkitAuthority;

impl Authority for PolkitAuthority {
    fn check(&self, action: &str, caller: Caller<'_>) -> Authorization {
        #[cfg(target_os = "linux")]
        {
            linux::check(action, caller)
        }
        // The check is compiled Linux-only, so every gated command is refused
        // off Linux (D4). On FreeBSD the peer-credentials sockopt carries no
        // pid either, so there would be no subject to ask about.
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (action, caller);
            no_polkit()
        }
    }
}

// On Linux only the tests reach this.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn no_polkit() -> Authorization {
    Authorization::Refused(REASON_NO_POLKIT.to_string())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    /// Why a check was refused. Each reason names which failure it was, so
    /// the journal answers "why did that disarm not go through" after the
    /// fact. They live here because polkit does: no other platform produces
    /// one of them.
    const REASON_DENIED: &str = "polkit denied the action";
    const REASON_NO_BUS: &str = "no system bus";
    /// No `SO_PEERPIDFD` for the peer, so there is no subject that is safe to
    /// hand polkit. Needs Linux 6.5 or newer on both ends of the socket.
    const REASON_NO_PIDFD: &str = "the caller has no pidfd, so it cannot be named to polkit";
    /// The uid did not fit the signed field polkit reads it from. polkit
    /// spells "no uid given" as -1 and then refuses a pidfd subject outright,
    /// so a uid we cannot send honestly is a refusal here instead.
    const REASON_UID_TOO_LARGE: &str = "the caller's uid does not fit polkit's uid field";
    const REASON_NO_AUTHORITY: &str = "polkit authority did not answer";
    const REASON_MALFORMED: &str = "polkit reply was malformed";
    const REASON_TIMEOUT: &str = "polkit did not answer in time";

    use std::collections::HashMap;
    use std::io;
    use std::time::Duration;
    use zbus::blocking::connection::Builder;
    use zbus::zvariant::{Fd, Value};

    /// The call blocks while the person types their password, so about 120 s
    /// (B4). Short of the client's own wait on purpose: zbus starts this clock
    /// after the bus handshake, so an equal value would expire after the client
    /// had already given up and the user would see a transport error instead of
    /// the refusal. zbus only takes this per connection, so we build our own.
    const METHOD_TIMEOUT: Duration = Duration::from_secs(110);

    /// AllowUserInteraction, so the session's agent prompts (B3).
    const ALLOW_USER_INTERACTION: u32 = 1;

    /// The only subject kind the daemon can send.
    ///
    /// polkit's JS authority resolves a subject to a process before it runs
    /// any rule, and handles exactly two kinds: `unix-process` and
    /// `system-bus-name`. Anything else reaches a `g_assert_not_reached()` in
    /// `push_subject` and aborts polkitd outright, taking every other
    /// authorization on the machine down with it. A `unix-session` subject is
    /// accepted on the wire and lands exactly there, so it must never be sent.
    /// The daemon's clients arrive on a unix socket and have no bus name of
    /// their own, which leaves `unix-process`.
    ///
    /// polkit works the session out from the subject on its own: the pidfd's
    /// session, then the pid's session, then the display session of the owning
    /// uid. A tray with no session of its own is still asked where its user is
    /// sitting.
    const SUBJECT_KIND: &str = "unix-process";

    pub(super) fn check(action: &str, caller: Caller<'_>) -> Authorization {
        // Only ever a pidfd, never (pid, start-time): the pair has a pid-reuse
        // race with a CVE history (A3), and a handle has no window at all.
        let Some(pidfd) = caller.pidfd else {
            return Authorization::Refused(REASON_NO_PIDFD.to_string());
        };
        let Ok(uid) = i32::try_from(caller.uid) else {
            return Authorization::Refused(REASON_UID_TOO_LARGE.to_string());
        };

        let conn = match Builder::system().and_then(|b| b.method_timeout(METHOD_TIMEOUT).build()) {
            Ok(conn) => conn,
            Err(e) => return Authorization::Refused(format!("{REASON_NO_BUS}: {e}")),
        };

        let subject = (SUBJECT_KIND, subject_details(pidfd, uid));
        let details: HashMap<&str, &str> = HashMap::new();

        let reply = conn.call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(subject, action, details, ALLOW_USER_INTERACTION, ""),
        );

        let reply = match reply {
            Ok(reply) => reply,
            Err(e) => return refusal(REASON_NO_AUTHORITY, &e),
        };

        // (bool is_authorized, bool is_challenge, a{ss} details)
        match reply
            .body()
            .deserialize::<(bool, bool, HashMap<String, String>)>()
        {
            Ok((is_authorized, _, _)) => from_check_reply(is_authorized),
            Err(e) => refusal(REASON_MALFORMED, &e),
        }
    }

    /// The subject polkit is asked about. polkit refuses a `pidfd` that does
    /// not come with a `uid`, so the two always travel together.
    fn subject_details(pidfd: BorrowedFd<'_>, uid: i32) -> HashMap<&'static str, Value<'_>> {
        let mut details: HashMap<&'static str, Value<'_>> = HashMap::new();
        details.insert("pidfd", Value::from(Fd::from(pidfd)));
        details.insert("uid", Value::from(uid));
        details
    }

    /// Only an explicit "authorized" is an allow.
    fn from_check_reply(is_authorized: bool) -> Authorization {
        if is_authorized {
            Authorization::Allowed
        } else {
            Authorization::Refused(REASON_DENIED.to_string())
        }
    }

    /// Every bus failure is a refusal (B6). `stage` says which call failed;
    /// a timeout or a reply we cannot read names itself instead.
    fn refusal(stage: &str, err: &zbus::Error) -> Authorization {
        let reason = match err {
            zbus::Error::InputOutput(io) if io.kind() == io::ErrorKind::TimedOut => REASON_TIMEOUT,
            zbus::Error::Variant(_) | zbus::Error::InvalidReply => REASON_MALFORMED,
            _ => stage,
        };
        Authorization::Refused(format!("{reason}: {err}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::fd::AsFd;
        use std::sync::Arc;

        #[test]
        fn authorized_reply_allows_and_anything_else_refuses() {
            assert_eq!(from_check_reply(true), Authorization::Allowed);
            assert_eq!(
                from_check_reply(false),
                Authorization::Refused(REASON_DENIED.to_string())
            );
        }

        /// The client waits `AUTH_READ_TIMEOUT` for an answer, so this call has
        /// to give up first or an unanswered prompt reaches the user as a
        /// transport error instead of "authentication required".
        #[test]
        fn we_give_up_before_the_client_does() {
            assert!(METHOD_TIMEOUT < crate::ipc::AUTH_READ_TIMEOUT);
        }

        /// The subject polkit 127 aborts on. `unix-session` is accepted on the
        /// wire and then reaches `g_assert_not_reached()` in the JS authority,
        /// so the crash looks like a transport error and every disarm on the
        /// machine takes polkitd down. Pin the kind and the keys that go with
        /// it: a pidfd without a uid is refused by polkit outright.
        #[test]
        fn the_subject_is_a_process_named_by_pidfd_and_never_a_session() {
            assert_eq!(SUBJECT_KIND, "unix-process");
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket to borrow an fd");
            let details = subject_details(sock.as_fd(), 1000);
            let mut keys: Vec<_> = details.keys().copied().collect();
            keys.sort_unstable();
            assert_eq!(keys, ["pidfd", "uid"]);
            assert_eq!(details["uid"], Value::from(1000i32));
        }

        /// No pidfd is a refusal that says so, rather than a fall back to the
        /// (pid, start-time) subject the pidfd is here to avoid.
        #[test]
        fn a_caller_with_no_pidfd_is_refused_by_name() {
            let refused = check(
                ACTION_DISARM,
                Caller {
                    uid: 1000,
                    pid: 42,
                    pidfd: None,
                },
            );
            assert_eq!(
                refused,
                Authorization::Refused(REASON_NO_PIDFD.to_string()),
                "without a pidfd there is no subject that is safe to send"
            );
        }

        #[test]
        fn a_timeout_is_a_refusal_that_says_so() {
            let err = zbus::Error::InputOutput(Arc::new(io::Error::new(
                io::ErrorKind::TimedOut,
                "no reply",
            )));
            let refused = refusal(REASON_NO_AUTHORITY, &err);
            assert_ne!(refused, Authorization::Allowed);
            assert!(refused.reason().starts_with(REASON_TIMEOUT));
        }

        #[test]
        fn an_unreadable_reply_is_a_malformed_refusal() {
            let err = zbus::Error::Variant(zbus::zvariant::Error::IncorrectType);
            assert!(
                refusal(REASON_NO_AUTHORITY, &err)
                    .reason()
                    .starts_with(REASON_MALFORMED)
            );
            assert!(
                refusal(REASON_NO_BUS, &zbus::Error::InvalidReply)
                    .reason()
                    .starts_with(REASON_MALFORMED)
            );
        }

        #[test]
        fn a_missing_authority_keeps_its_stage() {
            let err = zbus::Error::Failure("no such name".to_string());
            assert!(
                refusal(REASON_NO_AUTHORITY, &err)
                    .reason()
                    .starts_with(REASON_NO_AUTHORITY)
            );
            assert!(
                refusal(REASON_NO_BUS, &err)
                    .reason()
                    .starts_with(REASON_NO_BUS)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_polkit_everything_is_refused() {
        let answer = no_polkit();
        assert_ne!(answer, Authorization::Allowed);
        assert_eq!(answer.reason(), REASON_NO_POLKIT);
    }

    #[test]
    fn allowed_reports_itself() {
        assert_eq!(Authorization::Allowed.reason(), "allowed");
    }
}
