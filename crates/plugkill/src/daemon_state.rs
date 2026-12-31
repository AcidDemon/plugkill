use plugkill_core::allowances::{Allowance, AllowanceTable, DeviceRef, Grant};
use plugkill_core::clock::BootInstant;
use plugkill_core::state::DaemonMode;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{MutexGuard, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How many violations the daemon remembers. Memory only, gone on restart.
/// Spec E1, H2, I3.
const HISTORY_LEN: usize = 50;

/// A bus waiting out its grace period. Unless the condition clears first, the
/// violation fires at `until`: the kill sequence in enforce mode, a logged
/// violation in learn mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grace {
    pub until: BootInstant,
    pub reason: String,
}

/// An open pairing window. While one is open, the next device to appear on a
/// watched bus is admitted as an allowance instead of firing the kill
/// sequence. `ttl` is the `--for` expiry to hand whatever it admits. Spec B1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingWindow {
    pub until: BootInstant,
    pub ttl: Option<Duration>,
}

/// A violation with the identity of the device that caused it, when the bus
/// reported one. Detection used to format the identity into the message and
/// throw it away, which left `allow_last` nothing to promote. Spec B4, F1.
#[derive(Debug, Clone)]
pub struct Violation {
    pub description: String,
    /// The bus it came off: a device bus, or "power", "network", "lid" for an
    /// event that names no device. The violations panel groups by this, so
    /// every violation carries one whether or not it has an identity.
    pub bus: &'static str,
    /// `None` for an event with nothing to identify: a lid close, a power
    /// unplug, an enumeration failure. `allow_last` refuses on these. Spec B6.
    pub id: Option<DeviceRef>,
    /// Friendly name from the baseline name maps, when one is known.
    pub name: Option<String>,
    /// The change was something appearing rather than going away. Only an
    /// appearance is admissible through a pairing window: a device being
    /// yanked out stays a violation whatever window is open. Spec B1.
    pub appeared: bool,
}

impl Violation {
    /// A device change, with the identity the bus reported.
    pub fn device(
        description: String,
        id: DeviceRef,
        name: Option<String>,
        appeared: bool,
    ) -> Self {
        Self {
            description,
            bus: id.bus(),
            id: Some(id),
            name,
            appeared,
        }
    }

    /// An event violation: a bus and a reason, with no device behind it.
    pub fn event(bus: &'static str, description: String) -> Self {
        Self {
            description,
            bus,
            id: None,
            name: None,
            appeared: false,
        }
    }
}

/// Runtime state of the daemon, shared between the poll loop and socket handler.
pub struct DaemonState {
    pub armed: bool,
    pub mode: DaemonMode,
    pub disarm_until: Option<BootInstant>,
    /// When a learn mode switched on over the control socket ends. None in
    /// enforce mode, and in the learn mode `--learn-mode` starts, which has no
    /// limit.
    pub learn_until: Option<BootInstant>,
    pub started_at: Instant,
    pub violations_logged: u64,
    pub last_poll: Option<Instant>,
    pub reload_pending: bool,
    /// Set on re-arm (socket `arm` command or disarm-timeout expiry) and when
    /// learn mode runs out. The main loop takes it, re-captures every enabled
    /// bus baseline, and clears it.
    pub rebaseline_pending: bool,
    /// Reason for a kill requested over the control socket. Set by
    /// `socket::handle_kill`, drained by the main loop, never run on the
    /// socket thread.
    pub kill_pending: Option<String>,
    /// When power went from AC to Battery (for grace period tracking).
    pub power_unplug_at: Option<BootInstant>,
    /// Whether the trigger-once policy has already fired and needs re-arm.
    pub power_trigger_once_fired: bool,
    /// When network link went down (for grace period tracking).
    pub network_link_down_at: Option<BootInstant>,
    /// The suspend count when the network grace started or started again.
    pub network_down_suspends: u64,
    /// The network grace started while suspending and waits for the end of
    /// that suspend to start again.
    pub network_down_held: bool,
    /// When lid was closed (for grace period tracking).
    pub lid_close_at: Option<BootInstant>,
    /// Set only while the power checker holds back a violation for
    /// `grace_secs`. Cleared when AC returns, when the grace runs out and the
    /// violation fires, while `require_locked` is unmet, and on re-baseline.
    pub power_grace: Option<Grace>,
    /// Same contract as `power_grace`, for a network link going down.
    pub network_grace: Option<Grace>,
    /// Same contract as `power_grace`, for the lid closing.
    pub lid_grace: Option<Grace>,
    /// Devices accepted for this uptime only. Memory only, never on disk.
    pub allowances: AllowanceTable,
    /// An open pairing window, or None.
    pub pairing: Option<PairingWindow>,
    /// The config file this daemon loaded, as `status` reports it (C1, H1).
    /// A constructor argument so the daemon cannot forget to wire it.
    pub config_path: PathBuf,
    /// What the detector reported, newest first, capped at `HISTORY_LEN`. The
    /// head is what `allow_last` promotes (B4, B5); the whole deque is what the
    /// `violations` command returns (E1, E2).
    violations: VecDeque<(u64, Violation)>,
}

impl DaemonState {
    pub fn new(mode: DaemonMode, config_path: PathBuf) -> Self {
        Self {
            armed: true,
            mode,
            disarm_until: None,
            learn_until: None,
            started_at: Instant::now(),
            violations_logged: 0,
            last_poll: None,
            reload_pending: false,
            rebaseline_pending: false,
            kill_pending: None,
            power_unplug_at: None,
            power_trigger_once_fired: false,
            network_link_down_at: None,
            network_down_suspends: 0,
            network_down_held: false,
            lid_close_at: None,
            power_grace: None,
            network_grace: None,
            lid_grace: None,
            allowances: AllowanceTable::new(),
            pairing: None,
            config_path,
            violations: VecDeque::new(),
        }
    }

    /// Same, for tests that do not care which config file was loaded.
    #[cfg(test)]
    pub fn new_for_test(mode: DaemonMode) -> Self {
        Self::new(mode, PathBuf::new())
    }

    /// Forget a link that went down, with its suspend count and its mark.
    pub fn clear_network_down(&mut self) {
        self.network_link_down_at = None;
        self.network_down_suspends = 0;
        self.network_down_held = false;
    }

    /// Record a violation at the head of the history, dropping the oldest past
    /// `HISTORY_LEN` (E1, I3).
    ///
    /// The timestamp is a unix second taken here, not an `Instant`: the state
    /// has no wall clock anywhere else, and a client rendering a table wants
    /// the time the violation happened rather than an age it has to subtract
    /// from a "now" that is already a few milliseconds stale.
    pub fn record_violation(&mut self, violation: Violation) {
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // A standing condition (lid shut, unwhitelisted device left plugged
        // in) re-fires every poll. Refresh the head instead of pushing, so 50
        // slots hold 50 distinct events rather than 12 seconds of one.
        if let Some((head_at, head)) = self.violations.front_mut()
            && head.bus == violation.bus
            && head.id == violation.id
            && head.description == violation.description
        {
            *head_at = at;
            return;
        }
        self.violations.push_front((at, violation));
        self.violations.truncate(HISTORY_LEN);
    }

    /// The most recent violation, which is what `allow_last` promotes.
    pub fn last_violation(&self) -> Option<&Violation> {
        self.violations.front().map(|(_, v)| v)
    }

    /// The history, newest first, each with the unix second it was recorded.
    pub fn violations(&self) -> impl Iterator<Item = &(u64, Violation)> {
        self.violations.iter()
    }

    /// Returns true if the disarm timeout has expired at `now` and the daemon
    /// should re-arm.
    pub fn is_disarm_expired(&self, now: BootInstant) -> bool {
        match self.disarm_until {
            Some(deadline) => now >= deadline,
            None => false,
        }
    }

    /// The disarmed to armed transition, shared by the socket `arm` and the
    /// disarm-timeout expiry. The loop polls nothing while disarmed, so
    /// `last_poll` is as old as the disarm; it restarts here so `status` does
    /// not pair `armed` with that age before the next pass. A loop that never
    /// finishes a pass after this still ages past the stall limit.
    pub fn rearm(&mut self) {
        self.armed = true;
        self.disarm_until = None;
        self.rebaseline_pending = true;
        self.last_poll = Some(Instant::now());
    }

    /// Re-arm if the disarm timeout has run out at `now`. True when it did.
    pub fn rearm_if_expired(&mut self, now: BootInstant) -> bool {
        if self.armed || !self.is_disarm_expired(now) {
            return false;
        }
        self.rearm();
        true
    }

    /// The switch to enforce mode. The baselines stay: after a socket
    /// `enforce`, a device that came in during learn mode and is still there
    /// is a violation on the next poll. The learn-mode timeout calls this and
    /// asks for new baselines as well.
    pub fn enforce(&mut self) {
        self.mode = DaemonMode::Enforce;
        self.learn_until = None;
    }

    /// Back to enforce mode if learn mode has run out at `now`, with new
    /// baselines before the next check, as when a disarm runs out, so running
    /// out never kills by itself. True when it ran out. A disarmed daemon
    /// stays disarmed. The learn mode `--learn-mode` starts has no deadline,
    /// so it never runs out.
    pub fn enforce_if_learn_expired(&mut self, now: BootInstant) -> bool {
        if self.learn_until.is_none_or(|deadline| now < deadline) {
            return false;
        }
        self.enforce();
        self.rebaseline_pending = true;
        true
    }

    /// Admit one device through an open pairing window: record it as an
    /// allowance and close the window, so a window admits one device rather
    /// than everything plugged in during the next minute (B2). False when no
    /// window is open, when it has run out, or when the device is one this
    /// platform cannot identify, and the caller treats the change as the
    /// violation it would otherwise be. `has_identity` is `DISPLAY_IDENTITY` at
    /// the poll loop; a parameter so the non-Linux refusal is testable (G12).
    ///
    /// An error when the window's expiry cannot be built. The window closes
    /// then too, since it would fail the same way on every later device, and
    /// the caller keeps the violation.
    pub fn admit_paired(
        &mut self,
        id: DeviceRef,
        name: Option<String>,
        now: BootInstant,
        has_identity: bool,
    ) -> Result<bool, String> {
        let Some(window) = self.pairing.filter(|w| w.until > now) else {
            return Ok(false);
        };
        if let Some(limit) = crate::socket::display_limit(&id, has_identity) {
            log::warn!("not admitting {}: {limit}", id.selector());
            return Ok(false);
        }
        let selector = id.selector();
        self.pairing = None;
        let allowance = Allowance::new(id, Grant::Paired, now, window.ttl)
            .map_err(|e| format!("cannot admit {selector}: {e}"))?;
        self.allowances.add(allowance.with_name(name.clone()));
        log::info!(
            "paired {selector}{}, pairing window closed",
            name.as_deref().map_or(String::new(), |n| format!(" ({n})"))
        );
        Ok(true)
    }

    /// The running grace period that expires first, with the bus it belongs
    /// to: "power", "network" or "lid". `counts` decides per bus whether its
    /// grace still matters, so a caller can drop a bus that a reload switched
    /// off or to the monitor policy.
    pub fn soonest_grace(&self, counts: impl Fn(&str) -> bool) -> Option<(&'static str, &Grace)> {
        [
            ("power", self.power_grace.as_ref()),
            ("network", self.network_grace.as_ref()),
            ("lid", self.lid_grace.as_ref()),
        ]
        .into_iter()
        .filter(|&(bus, _)| counts(bus))
        .filter_map(|(bus, grace)| grace.map(|g| (bus, g)))
        .min_by_key(|(_, g)| g.until)
    }
}

/// `std::sync::Mutex` without the panic on poison.
///
/// A thread that panics while holding a std lock poisons it, and every later
/// `lock().unwrap()` panics too: one bad socket request took the poll loop
/// down that way (W9). This one hands out the guard anyway and logs the first
/// time it does. `lock()` keeps the std signature so call sites read the same,
/// but its error is `Infallible`, so the `unwrap()` there cannot panic.
pub struct Mutex<T> {
    inner: std::sync::Mutex<T>,
    poison_logged: AtomicBool,
}

impl<T> Mutex<T> {
    pub fn new(value: T) -> Self {
        Self {
            inner: std::sync::Mutex::new(value),
            poison_logged: AtomicBool::new(false),
        }
    }

    pub fn lock(&self) -> Result<MutexGuard<'_, T>, Infallible> {
        Ok(self.inner.lock().unwrap_or_else(|poisoned| {
            log_poison::<T>(&self.poison_logged);
            poisoned.into_inner()
        }))
    }

    #[cfg(test)]
    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }

    #[cfg(test)]
    pub fn try_lock(&self) -> std::sync::TryLockResult<MutexGuard<'_, T>> {
        self.inner.try_lock()
    }
}

/// `std::sync::RwLock` without the panic on poison, as `Mutex` above.
pub struct RwLock<T> {
    inner: std::sync::RwLock<T>,
    poison_logged: AtomicBool,
}

impl<T> RwLock<T> {
    pub fn new(value: T) -> Self {
        Self {
            inner: std::sync::RwLock::new(value),
            poison_logged: AtomicBool::new(false),
        }
    }

    pub fn read(&self) -> Result<RwLockReadGuard<'_, T>, Infallible> {
        Ok(self.inner.read().unwrap_or_else(|poisoned| {
            log_poison::<T>(&self.poison_logged);
            poisoned.into_inner()
        }))
    }

    pub fn write(&self) -> Result<RwLockWriteGuard<'_, T>, Infallible> {
        Ok(self.inner.write().unwrap_or_else(|poisoned| {
            log_poison::<T>(&self.poison_logged);
            poisoned.into_inner()
        }))
    }

    #[cfg(test)]
    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }
}

fn log_poison<T>(logged: &AtomicBool) {
    if !logged.swap(true, Ordering::Relaxed) {
        log::error!(
            "a thread panicked while holding the {} lock; carrying on with the state it left",
            std::any::type_name::<T>()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    fn grace_at(now: BootInstant, secs: u64, reason: &str) -> Grace {
        Grace {
            until: after(now, secs),
            reason: reason.to_string(),
        }
    }

    fn after(t: BootInstant, secs: u64) -> BootInstant {
        t.checked_add(Duration::from_secs(secs)).unwrap()
    }

    fn stick(product: &str) -> DeviceRef {
        DeviceRef::Usb(plugkill_core::usb::UsbDeviceId {
            vendor_id: "0781".to_string(),
            product_id: product.to_string(),
        })
    }

    fn window_open(st: &mut DaemonState, now: BootInstant, secs: u64) {
        st.pairing = Some(PairingWindow {
            until: after(now, secs),
            ttl: None,
        });
    }

    /// G3. A window admits one device and then closes, so it does not take in
    /// everything plugged in over the next minute.
    #[test]
    fn test_a_pairing_window_admits_one_device_then_closes() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        window_open(&mut st, now, 60);

        assert_eq!(
            st.admit_paired(stick("5583"), Some("DataTraveler".to_string()), now, true),
            Ok(true)
        );
        assert_eq!(
            st.admit_paired(stick("aaaa"), None, now, true),
            Ok(false),
            "the window closed on the first admission"
        );

        assert_eq!(st.allowances.len(), 1);
        assert!(st.pairing.is_none());
        let granted = st.allowances.iter().next().expect("one allowance");
        assert_eq!(granted.id, stick("5583"));
        assert_eq!(granted.name.as_deref(), Some("DataTraveler"));
    }

    /// G12. A platform that cannot identify a monitor cannot admit one
    /// either, so the change stays the violation it was and the window stays
    /// open for a device this platform can identify.
    #[test]
    fn test_a_window_does_not_admit_a_display_without_connector_data() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        window_open(&mut st, now, 60);
        let display: DeviceRef = "display:SAM:772d:811021873".parse().unwrap();

        assert_eq!(st.admit_paired(display, None, now, false), Ok(false));

        assert!(st.allowances.is_empty());
        assert!(st.pairing.is_some(), "the window is not spent on a refusal");
    }

    /// G4. A window that runs out admits nothing.
    #[test]
    fn test_a_pairing_window_that_times_out_leaves_no_allowance() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        window_open(&mut st, now, 60);

        assert_eq!(
            st.admit_paired(stick("5583"), None, after(now, 61), true),
            Ok(false)
        );

        assert!(
            st.allowances.is_empty(),
            "a window that runs out admits nothing"
        );
    }

    #[test]
    fn test_disarm_expires_at_its_deadline_and_not_before() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        assert!(
            !st.is_disarm_expired(now),
            "an armed daemon has no deadline"
        );

        st.disarm_until = Some(after(now, 3600));
        assert!(!st.is_disarm_expired(after(now, 3599)));
        assert!(st.is_disarm_expired(after(now, 3600)));
    }

    fn poll_age(st: &DaemonState) -> Duration {
        st.last_poll.expect("a poll time is recorded").elapsed()
    }

    /// INV-442, the disarm-timeout path: re-arming restarts the stall clock
    /// along with the re-baseline, so status does not show a poll as old as
    /// the disarm next to `armed`.
    #[test]
    fn test_an_expired_disarm_rearms_and_restarts_the_stall_clock() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.armed = false;
        st.disarm_until = Some(after(now, 60));
        st.last_poll = Instant::now().checked_sub(Duration::from_secs(61));

        assert!(st.rearm_if_expired(after(now, 60)), "the deadline is here");

        assert!(st.armed);
        assert!(st.disarm_until.is_none());
        assert!(st.rebaseline_pending, "re-arming re-captures the baselines");
        assert!(
            poll_age(&st) < Duration::from_secs(30),
            "poll age {:?} right after the re-arm",
            poll_age(&st)
        );
    }

    /// Before the deadline, and on an armed daemon, nothing moves, the stall
    /// clock included.
    #[test]
    fn test_rearm_if_expired_leaves_an_unexpired_or_armed_daemon_alone() {
        let now = BootInstant::now();
        let stale = Duration::from_secs(61);

        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.armed = false;
        st.disarm_until = Some(after(now, 60));
        st.last_poll = Instant::now().checked_sub(stale);
        assert!(!st.rearm_if_expired(after(now, 59)));
        assert!(!st.armed && !st.rebaseline_pending);
        assert!(poll_age(&st) >= stale, "the stall clock was restarted");

        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.last_poll = Instant::now().checked_sub(stale);
        assert!(!st.rearm_if_expired(now));
        assert!(!st.rebaseline_pending);
        assert!(poll_age(&st) >= stale, "the stall clock was restarted");
    }

    #[test]
    fn test_learn_mode_ends_at_its_deadline_and_not_before() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Learn);
        st.learn_until = Some(after(now, 3600));

        assert!(!st.enforce_if_learn_expired(after(now, 3599)));
        assert_eq!(st.mode, DaemonMode::Learn);
        assert!(!st.rebaseline_pending);

        assert!(st.enforce_if_learn_expired(after(now, 3600)));
        assert_eq!(st.mode, DaemonMode::Enforce);
        assert!(st.learn_until.is_none());
        assert!(
            std::mem::take(&mut st.rebaseline_pending),
            "the end of learn mode must take new baselines before the next check"
        );
        assert!(!st.enforce_if_learn_expired(after(now, 3601)), "only once");
        assert!(!st.rebaseline_pending, "new baselines only once");
    }

    /// Learn mode that runs out during a disarm leaves the disarm running,
    /// and the re-arm at its end takes new baselines once more.
    #[test]
    fn test_learn_mode_that_runs_out_while_disarmed_leaves_the_disarm_alone() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Learn);
        st.learn_until = Some(after(now, 600));
        st.armed = false;
        st.disarm_until = Some(after(now, 1200));

        assert!(!st.rearm_if_expired(after(now, 600)));
        assert!(st.enforce_if_learn_expired(after(now, 600)));
        assert_eq!(st.mode, DaemonMode::Enforce);
        assert!(!st.armed, "the end of learn mode armed the daemon");
        assert_eq!(st.disarm_until, Some(after(now, 1200)));
        assert!(std::mem::take(&mut st.rebaseline_pending));

        assert!(st.rearm_if_expired(after(now, 1200)));
        assert!(st.armed);
        assert!(
            st.rebaseline_pending,
            "the re-arm takes new baselines again"
        );
    }

    /// The learn mode `--learn-mode` starts has no limit.
    #[test]
    fn test_learn_mode_from_the_command_line_never_runs_out() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Learn);

        assert!(!st.enforce_if_learn_expired(after(now, 7200)));
        assert_eq!(st.mode, DaemonMode::Learn);
    }

    /// W9: a window whose expiry the clock cannot hold panicked the poll
    /// thread on the next new device. It admits nothing now and closes.
    #[test]
    fn test_a_window_whose_expiry_cannot_be_built_admits_nothing() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.pairing = Some(PairingWindow {
            until: after(now, 60),
            ttl: Some(Duration::from_secs(u64::MAX)),
        });

        let error = st
            .admit_paired(stick("5583"), None, now, true)
            .expect_err("an expiry past the end of the clock is an error");

        assert!(error.contains("usb:0781:5583"), "{error}");
        assert!(st.allowances.is_empty());
        assert!(
            st.pairing.is_none(),
            "a window that cannot admit anything closes"
        );
    }

    /// W9: a socket handler that panicked with the state lock held poisoned
    /// it, and the poll loop died on its next `lock().unwrap()`. What the poll
    /// loop does with the lock on every pass has to keep working.
    #[test]
    fn test_a_poisoned_state_lock_still_hands_out_the_state() {
        let state = Arc::new(Mutex::new(DaemonState::new_for_test(DaemonMode::Enforce)));
        let handler = Arc::clone(&state);
        let died = std::thread::spawn(move || {
            let _held = handler.lock().unwrap();
            panic!("a socket handler panicking with the state lock held");
        })
        .join();
        assert!(died.is_err());
        assert!(state.is_poisoned(), "the lock under test is poisoned");

        state.lock().unwrap().last_poll = Some(Instant::now());
        let st = state.lock().unwrap();
        assert!(st.armed);
        assert!(st.last_poll.is_some(), "the write went through");
    }

    /// The config and baselines locks: a panic poisons them while it holds
    /// the write side, and both sides have to keep working.
    #[test]
    fn test_a_poisoned_rwlock_still_reads_and_writes() {
        let lock = Arc::new(RwLock::new(7));
        let writer = Arc::clone(&lock);
        let died = std::thread::spawn(move || {
            let _held = writer.write().unwrap();
            panic!("a thread panicking with the write side held");
        })
        .join();
        assert!(died.is_err());
        assert!(lock.is_poisoned(), "the lock under test is poisoned");

        assert_eq!(*lock.read().unwrap(), 7);
        *lock.write().unwrap() = 8;
        assert_eq!(*lock.read().unwrap(), 8);
    }

    /// I3. The history is bounded and the oldest entry is the one that goes.
    #[test]
    fn test_violation_history_is_bounded_and_drops_the_oldest() {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        for i in 0..HISTORY_LEN + 10 {
            st.record_violation(Violation::event("lid", format!("lid closed {i}")));
        }

        let kept: Vec<&str> = st
            .violations()
            .map(|(_, v)| v.description.as_str())
            .collect();
        assert_eq!(kept.len(), HISTORY_LEN);
        assert_eq!(kept[0], "lid closed 59", "newest first");
        assert_eq!(kept[HISTORY_LEN - 1], "lid closed 10", "oldest dropped");
        assert_eq!(
            st.last_violation().map(|v| v.description.as_str()),
            Some("lid closed 59"),
            "allow_last reads the head of the history"
        );
    }

    /// A standing condition re-fires every poll. It must not push the other 49
    /// entries out of the history.
    #[test]
    fn test_a_repeated_violation_refreshes_the_head_instead_of_flooding() {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.record_violation(Violation::event("power", "AC power removed".to_string()));
        for _ in 0..60 {
            st.record_violation(Violation::event("lid", "lid closed".to_string()));
        }

        assert_eq!(st.violations().count(), 2, "one row per distinct event");
        assert_eq!(
            st.last_violation().map(|v| v.description.as_str()),
            Some("lid closed"),
            "the newest stays at the head"
        );
    }

    /// A violation with nothing to identify is still recorded, with a bus and
    /// no device (E1).
    #[test]
    fn test_an_event_violation_is_recorded_without_an_identity() {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.record_violation(Violation::event("power", "AC power removed".to_string()));

        let (at, v) = st.violations().next().expect("one violation");
        assert!(v.id.is_none());
        assert_eq!(v.bus, "power");
        assert!(*at > 1_700_000_000, "a unix second was stamped: {at}");
    }

    #[test]
    fn test_soonest_grace_is_none_without_a_running_grace() {
        let st = DaemonState::new_for_test(DaemonMode::Enforce);
        assert!(st.soonest_grace(|_| true).is_none());
    }

    #[test]
    fn test_soonest_grace_picks_the_earliest_deadline() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.power_grace = Some(grace_at(now, 40, "AC power removed"));
        st.lid_grace = Some(grace_at(now, 12, "lid closed"));

        let (bus, grace) = st.soonest_grace(|_| true).expect("two graces are running");

        assert_eq!(bus, "lid");
        assert_eq!(grace.reason, "lid closed");
    }

    #[test]
    fn test_soonest_grace_skips_buses_the_filter_rejects() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.power_grace = Some(grace_at(now, 40, "AC power removed"));
        st.lid_grace = Some(grace_at(now, 12, "lid closed"));

        let (bus, _) = st
            .soonest_grace(|bus| bus != "lid")
            .expect("power is still running");

        assert_eq!(bus, "power");
    }
}
