use log::{error, info, warn};
use plugkill_core::allowances::{Allowance, AllowanceTable, DeviceRef, Grant};
use plugkill_core::clock::{BootInstant, SleepClocks};
use plugkill_core::config::Config;
pub use plugkill_core::persist::KillRecord;
use plugkill_core::persist::{
    self, BootId, BusState as SavedBus, SavedBuses, SavedNetworkHold, SavedPairing, SavedState,
    StartRecord,
};
use plugkill_core::state::{Baselines, DaemonMode, DeviceNames};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{MutexGuard, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How many violations the daemon remembers. Memory only, gone on restart.
pub(crate) const HISTORY_LEN: usize = 50;

/// A bus waiting out its grace period. Unless the condition clears first, the
/// violation fires at `until`: the kill sequence in enforce mode, a logged
/// violation in learn mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grace {
    pub until: BootInstant,
    pub reason: String,
}

/// The clock readings a running suspend is measured against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunningSuspend {
    /// The monotonic clock at the first `true` of this suspend.
    pub awake_at_first_signal: Duration,
    /// The boot clock's lead on the monotonic clock at the latest `true`.
    pub slept_at_signal: Duration,
}

/// Grace starts taken over from the state file that a sleep while the daemon
/// was down has ended. The check of each bus fires for its start as for a
/// grace counting down when the machine goes to sleep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EndedBySleep {
    pub power: Option<BootInstant>,
    pub network: Option<BootInstant>,
    pub lid: Option<BootInstant>,
}

/// An open pairing window. While one is open, the next device to appear on a
/// watched bus is admitted as an allowance instead of firing the kill
/// sequence. `ttl` is the `--for` expiry to hand whatever it admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingWindow {
    pub until: BootInstant,
    pub ttl: Option<Duration>,
}

/// A violation with the identity of the device that caused it, when the bus
/// reported one. Detection used to format the identity into the message and
/// throw it away, which left `allow_last` nothing to promote.
#[derive(Debug, Clone)]
pub struct Violation {
    pub description: String,
    /// The bus it came off: a device bus, or "power", "network", "lid" for an
    /// event that names no device. The violations panel groups by this, so
    /// every violation carries one whether or not it has an identity.
    pub bus: &'static str,
    /// `None` for an event with nothing to identify: a lid close, a power
    /// unplug, an enumeration failure. `allow_last` refuses on these.
    pub id: Option<DeviceRef>,
    /// Friendly name from the baseline name maps, when one is known.
    pub name: Option<String>,
    /// The change was something appearing rather than going away. Only an
    /// appearance is admissible through a pairing window: a device being
    /// yanked out stays a violation whatever window is open.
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

/// A violation a poll handled: the three fields `record_violation` compares,
/// and the mode and dry run setting it was handled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandledViolation {
    pub bus: &'static str,
    pub id: Option<DeviceRef>,
    pub description: String,
    pub mode: DaemonMode,
    pub dry_run: bool,
}

impl HandledViolation {
    /// Whether `violation` has the same bus, device and text, in any mode.
    fn is(&self, violation: &Violation) -> bool {
        self.bus == violation.bus
            && self.id == violation.id
            && self.description == violation.description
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
    /// Set by a deliberate stop. `socket::handle_kill` refuses from then on,
    /// because no poll runs a pending kill and no start record is written.
    pub stopping: bool,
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
    pub network_down_held: Option<RunningSuspend>,
    /// When lid was closed (for grace period tracking).
    pub lid_close_at: Option<BootInstant>,
    pub ended_by_sleep: EndedBySleep,
    /// Set only while the power checker holds back a violation for
    /// `grace_secs`. Cleared when AC returns, when the grace runs out and the
    /// violation fires, while `require_locked` is unmet, and on re-baseline.
    pub power_grace: Option<Grace>,
    /// Same contract as `power_grace`, for a network link going down.
    pub network_grace: Option<Grace>,
    /// Same contract as `power_grace`, for the lid closing.
    pub lid_grace: Option<Grace>,
    /// Devices accepted for this boot. Saved in the state file, which a
    /// deliberate stop removes.
    pub allowances: AllowanceTable,
    pub pairing: Option<PairingWindow>,
    /// The config file this daemon loaded, as `status` reports it.
    /// A constructor argument so the daemon cannot forget to wire it.
    pub config_path: PathBuf,
    /// What the detector reported, newest first, each violation once, capped
    /// at `HISTORY_LEN`. The whole deque is what the `violations` command
    /// returns. Not saved: after a restart `allow_last` has nothing to
    /// promote.
    violations: VecDeque<(u64, Violation)>,
    /// The violations the last pass handled, in the order of the pass. This
    /// pass does not handle them again in learn mode or a dry run, and takes
    /// their place when it ends. Emptied by a pass that finds no violation
    /// and by a pass that skips the checks because the daemon is disarmed.
    /// Not saved. Written by the poll thread only.
    pub last_pass: Vec<HandledViolation>,
    /// The violations the pass that runs has handled so far, in its order,
    /// with the mode and dry run setting each was handled in. `finish_pass`
    /// puts them in the history and in `last_pass`. Written by the poll
    /// thread only.
    pub this_pass: Vec<(Violation, HandledViolation)>,
    /// For each bus, how many changes the last pass found and did not list,
    /// in the order of the pass. A bus that is not here had none. Written by
    /// the poll thread only.
    pub unlisted: Vec<(&'static str, usize)>,
    /// The state file and the start record. Behind the state lock, so there
    /// is one writer of either file at a time.
    pub persist: Persist,
}

impl DaemonState {
    pub fn new(mode: DaemonMode, config_path: PathBuf, persist: Persist) -> Self {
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
            stopping: false,
            power_unplug_at: None,
            power_trigger_once_fired: false,
            network_link_down_at: None,
            network_down_suspends: 0,
            network_down_held: None,
            lid_close_at: None,
            ended_by_sleep: EndedBySleep::default(),
            power_grace: None,
            network_grace: None,
            lid_grace: None,
            allowances: AllowanceTable::new(),
            pairing: None,
            config_path,
            violations: VecDeque::new(),
            last_pass: Vec::new(),
            this_pass: Vec::new(),
            unlisted: Vec::new(),
            persist,
        }
    }

    /// Same, for tests that do not care which config file was loaded. Saves
    /// nothing.
    #[cfg(test)]
    pub fn new_for_test(mode: DaemonMode) -> Self {
        Self::new(
            mode,
            PathBuf::new(),
            Persist::off("no state directory in this test".to_string()),
        )
    }

    /// Forget a link that went down, with its suspend count and its mark.
    pub fn clear_network_down(&mut self) {
        self.network_link_down_at = None;
        self.network_down_suspends = 0;
        self.network_down_held = None;
    }

    /// Record a violation in the history on its own: a kill from a relay
    /// peer, which is no part of a pass.
    pub fn record_violation(&mut self, violation: Violation) {
        self.record_pass(unix_now(), vec![violation]);
    }

    /// End a poll pass: record the violations it handled in the history, make
    /// them the list of the last pass, and keep `unlisted`, for each bus the
    /// number of changes its check did not list. A pass that handled nothing
    /// empties the list. Logs nothing, because a pass that ends in a real
    /// kill calls this before the deadline of the kill is armed. Returns the
    /// buses whose number changed to something above 0, for `unlisted_line`.
    pub fn finish_pass(
        &mut self,
        unlisted: Vec<(&'static str, usize)>,
    ) -> Vec<(&'static str, usize)> {
        let (violations, handled) = std::mem::take(&mut self.this_pass).into_iter().unzip();
        self.record_pass(unix_now(), violations);
        self.last_pass = handled;
        let changed = changed_counts(&self.unlisted, &unlisted).copied().collect();
        self.unlisted = unlisted;
        changed
    }

    /// Record the violations of one pass at `at`. The history holds each
    /// violation once. One the last pass handled too keeps its place and gets
    /// the new time, so that a device left plugged in does not push the other
    /// entries out. One that comes back after a pass without it moves to the
    /// top, and a new one goes on top, both in the order of the pass with its
    /// first on top. The oldest drops out past `HISTORY_LEN`.
    fn record_pass(&mut self, at: u64, pass: Vec<Violation>) {
        for violation in pass.into_iter().rev() {
            let found = self.violations.iter().position(|(_, v)| {
                v.bus == violation.bus
                    && v.id == violation.id
                    && v.description == violation.description
            });
            let stands = self.stands(&violation);
            match found {
                Some(i) if stands => self.violations[i].0 = at,
                Some(i) => {
                    self.violations.remove(i);
                    self.violations.push_front((at, violation));
                }
                None => self.violations.push_front((at, violation)),
            }
        }
        self.violations.truncate(HISTORY_LEN);
    }

    /// The devices that stand, for `allow_last`: each device the last pass
    /// found that appeared, once, in the order of the pass, with its history
    /// entry. An event names no device and a removal did not appear, so
    /// neither is here. A device whose entry has dropped out of the history
    /// comes with `None`: it stands, but nothing says any more that it
    /// appeared.
    pub fn standing_devices(&self) -> Vec<(&DeviceRef, Option<&Violation>)> {
        let mut standing: Vec<(&DeviceRef, Option<&Violation>)> = Vec::new();
        for handled in &self.last_pass {
            let Some(id) = handled.id.as_ref() else {
                continue;
            };
            let entry = self
                .violations
                .iter()
                .map(|(_, v)| v)
                .find(|v| handled.is(v));
            let removed = entry.is_some_and(|v| !v.appeared);
            if removed || standing.iter().any(|(seen, _)| *seen == id) {
                continue;
            }
            standing.push((id, entry));
        }
        standing
    }

    /// Whether the last pass found `violation`: its bus, device and text, in
    /// any mode.
    pub fn stands(&self, violation: &Violation) -> bool {
        self.last_pass.iter().any(|h| h.is(violation))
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
    /// than everything plugged in during the next minute. False when no
    /// window is open, when it has run out, or when the device is one this
    /// platform cannot identify, and the caller treats the change as the
    /// violation it would otherwise be. `has_identity` is `DISPLAY_IDENTITY` at
    /// the poll loop; a parameter so the non-Linux refusal is testable.
    ///
    /// An error when the window's expiry cannot be built, or when the table of
    /// allowances is full. The window closes then too, since it would fail the
    /// same way on every later device, and the caller keeps the violation: a
    /// device accepted and never saved would be accepted until a crash and a
    /// violation after it.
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
        self.allowances
            .add(allowance.with_name(name.clone()))
            .map_err(|e| format!("cannot admit {selector}: {e}"))?;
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

    /// What goes into the state file: this state, the baselines and the
    /// settings each baseline was taken under. `now` is `written_at`, read
    /// after the locks were taken, so nothing granted under them is later.
    pub fn saved_state(&self, cfg: &Config, bl: &Baselines, now: BootInstant) -> SavedState {
        let g = &cfg.general;
        SavedState {
            boot_id: self.persist.boot_id,
            written_at: now,
            slept_at_write: SleepClocks::now().slept,
            buses: SavedBuses {
                usb: saved_bus(g.watch_usb, &bl.usb),
                thunderbolt: saved_bus(g.watch_thunderbolt, &bl.thunderbolt),
                sdcard: saved_bus(g.watch_sdcard, &bl.sdcard),
                power: saved_bus(g.watch_power, &bl.power),
                network: saved_bus(g.watch_network, &bl.network),
                network_interfaces: cfg.network.interfaces.clone(),
                lid: saved_bus(g.watch_lid, &bl.lid),
                pci: saved_bus(g.watch_pci, &bl.pci),
                pci_ignore: cfg.pci.ignore.clone(),
                display: saved_bus(g.watch_display, &bl.display),
                display_ignore: cfg.display.ignore.clone(),
            },
            names: bl.names.clone(),
            allowances: self.allowances.iter().cloned().collect(),
            pairing: self.pairing.map(|w| SavedPairing {
                until: w.until,
                ttl: w.ttl,
            }),
            armed: self.armed,
            disarm_until: self.disarm_until,
            rebaseline_pending: self.rebaseline_pending,
            mode: self.mode,
            learn_until: self.learn_until,
            power_unplug_at: self.power_unplug_at,
            network_link_down_at: self.network_link_down_at,
            network_hold: self.network_down_held.map(|s| SavedNetworkHold {
                suspend: self.network_down_suspends,
                awake_at_signal: s.awake_at_first_signal,
                slept_at_signal: s.slept_at_signal,
            }),
            lid_close_at: self.lid_close_at,
            power_trigger_once_fired: self.power_trigger_once_fired,
        }
    }

    /// Take over a loaded state. `from_saved` says which baselines the start
    /// restored: a grace period goes on from its saved start only on a bus
    /// that kept its baseline, as `capture_baselines` clears it for a new one.
    ///
    /// When the machine has slept since the write, by `now`, a grace start
    /// goes into `ended_by_sleep`. A marked network grace stays marked: the
    /// poll loop takes its suspend over and ends it by the clocks.
    pub fn restore(&mut self, saved: &SavedState, from_saved: &FromSaved, now: SleepClocks) {
        let slept = now.slept.saturating_sub(saved.slept_at_write) > crate::SLEEP_SEEN_ABOVE;
        self.armed = saved.armed;
        self.disarm_until = saved.disarm_until;
        self.mode = saved.mode;
        self.learn_until = saved.learn_until;
        self.pairing = saved.pairing.map(|p| PairingWindow {
            until: p.until,
            ttl: p.ttl,
        });
        for allowance in &saved.allowances {
            // The loader refuses more than the table holds.
            if let Err(e) = self.allowances.add(allowance.clone()) {
                error!("saved allowance {} not restored: {e}", allowance.id);
            }
        }
        let ended = |start: Option<BootInstant>| start.filter(|_| slept);
        if from_saved.power {
            self.power_unplug_at = saved.power_unplug_at;
            self.power_trigger_once_fired = saved.power_trigger_once_fired;
            self.ended_by_sleep.power = ended(saved.power_unplug_at);
        }
        if from_saved.network {
            self.network_link_down_at = saved.network_link_down_at;
            match saved.network_hold {
                Some(hold) => {
                    self.network_down_suspends = hold.suspend;
                    // The growth since the write counts as well as the
                    // growth since the signal.
                    self.network_down_held = Some(RunningSuspend {
                        awake_at_first_signal: hold.awake_at_signal,
                        slept_at_signal: hold.slept_at_signal.min(saved.slept_at_write),
                    });
                }
                None => self.ended_by_sleep.network = ended(saved.network_link_down_at),
            }
        }
        if from_saved.lid {
            self.lid_close_at = saved.lid_close_at;
            self.ended_by_sleep.lid = ended(saved.lid_close_at);
        }
    }

    /// Write the state before a marked network grace counts from its new
    /// start, so that a crash cannot start it again from the old mark. Ok
    /// without a write when nothing is saved in this run. The caller holds
    /// the config, baselines and state locks, in that order.
    pub fn save_before_counting(
        &mut self,
        cfg: &Config,
        bl: &Baselines,
        now: BootInstant,
    ) -> Result<(), String> {
        if self.persist.dir.is_none() {
            return Ok(());
        }
        self.save_locked(cfg, bl, now)
    }

    /// Write the state file if what it would hold has changed since the last
    /// write. The caller holds the config, baselines and state locks, in that
    /// order, from reading what goes in until the rename is done. A write that
    /// fails removes the state file: an old one could bring back an allowance
    /// that was revoked. `Err` carries what `not_saved` says.
    pub fn save_locked(
        &mut self,
        cfg: &Config,
        bl: &Baselines,
        now: BootInstant,
    ) -> Result<(), String> {
        let Some(dir) = self.persist.dir.clone() else {
            return Err(self.persist.not_saved().unwrap_or_default());
        };
        let state = self.saved_state(cfg, bl, now);
        let p = &mut self.persist;
        if p.saving == Saving::Saved && p.unchanged(&state) {
            return Ok(());
        }
        match persist::save_state(&dir, &state) {
            Ok(()) => {
                if matches!(p.saving, Saving::Failed(_)) {
                    p.journal(log::Level::Info, "the state is saved again".to_string());
                }
                p.saving = Saving::Saved;
                p.last_saved = Some(state);
                Ok(())
            }
            Err(e) => {
                let why = e.to_string();
                let removed = persist::remove_state(&dir);
                // One line when saving starts to fail, not one per poll.
                if !matches!(p.saving, Saving::Failed(_)) {
                    p.journal(
                        log::Level::Error,
                        format!("the state is {NOT_SAVED}: {why}; the state file is removed"),
                    );
                    if let Err(e) = removed {
                        p.journal(
                            log::Level::Error,
                            format!("cannot remove the state file in {}: {e}", dir.display()),
                        );
                    }
                }
                p.saving = Saving::Failed(why);
                p.last_saved = None;
                Err(p.not_saved().unwrap_or_default())
            }
        }
    }

    /// A poll has run through: save the state, then set the count of starts
    /// back to zero. The reset is skipped while the start record holds a
    /// kill.
    pub fn finish_poll_locked(&mut self, cfg: &Config, bl: &Baselines, now: BootInstant) {
        // A failed save has logged and removed the file already.
        let _ = self.save_locked(cfg, bl, now);
        self.persist.reset_starts();
    }

    /// The reason the state is not saved at this moment, or `None` when the
    /// state file holds it.
    pub fn not_saved(&self) -> Option<String> {
        self.persist.not_saved()
    }

    /// What this start did with the state file.
    pub fn start_load(&self) -> &StartLoad {
        &self.persist.start
    }

    /// A deliberate stop: remove both files, and write neither again, so a
    /// socket command answered during the shutdown cannot bring one back.
    /// A start record that holds a kill stays: the running daemon never
    /// removes a kill, and the next start in this boot goes on with it.
    pub fn remove_saved(&mut self) {
        let Some(dir) = self.persist.dir.take() else {
            return;
        };
        self.persist.saving = Saving::Off("the daemon is stopping".to_string());
        let keep_record = self.persist.record.kill.is_some();
        let mut removed = vec![("state file", persist::remove_state(&dir))];
        if !keep_record {
            removed.push(("start record", persist::remove_start_record(&dir)));
        }
        for (what, result) in removed {
            if let Err(e) = result {
                error!("cannot remove the {what} in {}: {e}", dir.display());
            }
        }
        if keep_record {
            warn!(
                "removed the state file and kept the start record, which holds a kill: \
                 the next start in this boot goes on with the kill"
            );
        } else {
            info!("removed the saved state: the next start takes fresh baselines");
        }
    }

    /// The start of the kill the start record holds, if it holds one.
    pub fn recorded_kill(&self) -> Option<BootInstant> {
        self.persist.kill().map(KillRecord::started_at)
    }
}

/// The time a violation goes into the history at, a unix second and not an
/// `Instant`: the state has no wall clock anywhere else, and a client
/// rendering a table wants the time the violation happened rather than an age
/// it has to subtract from a "now" that is already a few milliseconds stale.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The counts of changes not listed in `now` that get a log line: each bus
/// whose count is not the one it had in `before`. A bus that is not in `now`
/// had none, and gets no line.
fn changed_counts<'a>(
    before: &[(&'static str, usize)],
    now: &'a [(&'static str, usize)],
) -> impl Iterator<Item = &'a (&'static str, usize)> {
    now.iter().filter(move |count| !before.contains(count))
}

/// The log line for `count` changes on `bus` that a pass did not list.
pub fn unlisted_line(bus: &str, count: usize) -> String {
    let changes = if count == 1 { "change" } else { "changes" };
    format!("{}: {count} more {changes} not listed", bus_label(bus))
}

/// How a log line names the bus of a violation.
fn bus_label(bus: &str) -> &str {
    match bus {
        "usb" => "USB",
        "thunderbolt" => "Thunderbolt",
        "sdcard" => "SD card",
        "pci" => "PCI",
        "display" => "Display",
        other => other,
    }
}

fn saved_bus<B: Clone>(watched: bool, baseline: &Option<B>) -> SavedBus<B> {
    SavedBus {
        watched,
        baseline: baseline.clone(),
    }
}

/// Starts in a row without a completed poll that still load the state file.
/// The next one does not, so a saved state that crashes the daemon does not
/// crash it for ever.
pub const MAX_STARTS_WITHOUT_POLL: u64 = 3;

/// What a command's answer and `status` say while the state is not saved.
pub const NOT_SAVED: &str = "not saved: a crash now starts with a fresh baseline";

/// What this start did with the state file, as `status` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartLoad {
    Loaded,
    /// Fresh baselines, and why: no state file, or a reason it was not read.
    Fresh(String),
    /// A state file that was not loaded, and why.
    Unreadable(String),
}

impl StartLoad {
    pub fn key(&self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::Fresh(_) => "fresh",
            Self::Unreadable(_) => "unreadable",
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Loaded => None,
            Self::Fresh(why) | Self::Unreadable(why) => Some(why),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Saving {
    NotYet,
    Saved,
    Failed(String),
    /// Nothing is saved in this run, and why.
    Off(String),
}

/// The state directory, the one copy of the start record, and whether the
/// state file holds the state as it is now.
pub struct Persist {
    /// `None` when nothing is loaded or saved in this run.
    dir: Option<PathBuf>,
    owner: u32,
    boot_id: Option<BootId>,
    /// Every write of the start record is a full rewrite of this copy, under
    /// the state lock.
    record: StartRecord,
    /// The file holds what `record` holds.
    record_saved: bool,
    may_load: bool,
    start: StartLoad,
    saving: Saving,
    last_saved: Option<SavedState>,
    reset_failed: bool,
    /// What `journal` logged, for the tests that count lines.
    #[cfg(test)]
    logged: Vec<String>,
    /// Runs in `reset_starts` between building the new record and writing
    /// it, so a test can hold a reset there.
    #[cfg(test)]
    pub reset_hook: Option<Box<dyn Fn() + Send>>,
}

impl Persist {
    fn journal(&mut self, level: log::Level, line: String) {
        log::log!(level, "{line}");
        #[cfg(test)]
        self.logged.push(line);
    }

    /// Nothing loaded, nothing saved, for `why`.
    pub fn off(why: String) -> Self {
        Self {
            dir: None,
            owner: 0,
            boot_id: None,
            record: StartRecord {
                boot_id: None,
                starts: 0,
                kill: None,
            },
            record_saved: false,
            may_load: false,
            start: StartLoad::Fresh(why.clone()),
            saving: Saving::Off(why),
            last_saved: None,
            reset_failed: false,
            #[cfg(test)]
            logged: Vec::new(),
            #[cfg(test)]
            reset_hook: None,
        }
    }

    /// The first step of a start, before the config is loaded: check the
    /// directory, read the start record, count this start and write it back.
    /// A record that is not there is no error. A directory that fails the
    /// check turns saving off for the run. A record that cannot be read, or a
    /// count that cannot be written, keeps the state file from being loaded.
    /// Never powers off.
    pub fn begin(dir: &Path, owner: u32, boot_id: Result<Option<BootId>, String>) -> Self {
        if let Err(e) = persist::check_dir(dir, owner) {
            let why = format!("the state directory {} is not used: {e}", dir.display());
            error!("{why}; nothing is loaded or saved, a crash starts with a fresh baseline");
            // Our own directory with only its mode wrong: a later start, once
            // the mode is set back, must not load a state from before this run.
            if matches!(e, persist::PersistError::OpenToOthers { .. }) {
                for removed in [
                    persist::remove_state(dir),
                    persist::remove_start_record(dir),
                ] {
                    if let Err(e) = removed {
                        error!("cannot remove the saved state in {}: {e}", dir.display());
                    }
                }
            }
            return Self::off(why);
        }
        let boot_id = match boot_id {
            Ok(id) => id,
            Err(e) => {
                let why = format!("the boot id cannot be read: {e}");
                error!("{why}; nothing is loaded or saved, a crash starts with a fresh baseline");
                return Self::off(why);
            }
        };
        let mut p = Self {
            dir: Some(dir.to_path_buf()),
            owner,
            boot_id,
            record: StartRecord {
                boot_id,
                starts: 0,
                kill: None,
            },
            record_saved: false,
            may_load: true,
            start: StartLoad::Fresh("no saved state".to_string()),
            saving: Saving::NotYet,
            last_saved: None,
            reset_failed: false,
            #[cfg(test)]
            logged: Vec::new(),
            #[cfg(test)]
            reset_hook: None,
        };
        match persist::load_start_record(dir, owner, boot_id.as_ref()) {
            Ok(Some(record)) => p.record = record,
            Ok(None) => {}
            Err(e) => p.no_load(format!("the start record cannot be read: {e}")),
        }
        p.record.starts = p.record.starts.saturating_add(1);
        match persist::save_start_record(dir, &p.record) {
            Ok(()) => p.record_saved = true,
            Err(e) => p.no_load(format!("the count of starts cannot be written: {e}")),
        }
        p
    }

    fn no_load(&mut self, why: String) {
        error!("{why}; the saved state is not loaded, starting with fresh baselines");
        self.may_load = false;
        self.start = StartLoad::Fresh(why);
    }

    /// The third step of a start, after the config: load the state file.
    /// `None` gives fresh baselines, with the reason in the journal and in
    /// `status`.
    pub fn load(&mut self, now: BootInstant) -> Option<SavedState> {
        let dir = self.dir.as_deref().filter(|_| self.may_load)?;
        let no_state_file = matches!(
            std::fs::symlink_metadata(dir.join(persist::STATE_FILE_NAME)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        );
        if no_state_file {
            info!("no saved state, starting with fresh baselines");
            return None;
        }
        if self.record.starts > MAX_STARTS_WITHOUT_POLL {
            let why = format!(
                "this is start {} in a row without a completed poll",
                self.record.starts
            );
            error!("the saved state is not loaded: {why}; starting with fresh baselines");
            self.start = StartLoad::Unreadable(why);
            return None;
        }
        match persist::load_state(dir, self.owner, self.boot_id.as_ref(), now) {
            Ok(None) => {
                info!("no saved state, starting with fresh baselines");
                None
            }
            Ok(Some(state)) => {
                info!(
                    "loaded the saved state, written {}s ago",
                    now.saturating_duration_since(state.written_at).as_secs()
                );
                self.start = StartLoad::Loaded;
                Some(state)
            }
            Err(e) => {
                error!("the saved state cannot be read, starting with fresh baselines: {e}");
                self.start = StartLoad::Unreadable(e.to_string());
                None
            }
        }
    }

    /// The count of starts the start record holds now.
    pub fn starts(&self) -> u64 {
        self.record.starts
    }

    /// The kill the start record holds, if it holds one.
    pub fn kill(&self) -> Option<&KillRecord> {
        self.record.kill.as_ref()
    }

    /// Whether the file holds what the copy in memory holds. False at a
    /// start whose count could not be written.
    pub fn record_saved(&self) -> bool {
        self.record_saved
    }

    /// Record a kill that started at `at`, for `reason`. A kill recorded
    /// already stays, with its start and its reason. The copy in memory
    /// holds the kill even when the write fails, and the next call tries the
    /// write again. The caller holds the state lock.
    pub fn record_kill(&mut self, at: BootInstant, reason: &str) -> Result<(), String> {
        if self.record.kill.is_none() {
            self.record.kill = Some(KillRecord::new(at, reason));
            self.record_saved = false;
        }
        if self.record_saved {
            return Ok(());
        }
        let Some(dir) = self.dir.as_deref() else {
            return Err(match &self.saving {
                Saving::Off(why) => format!("nothing is written in this run: {why}"),
                _ => "nothing is written in this run".to_string(),
            });
        };
        persist::save_start_record(dir, &self.record).map_err(|e| e.to_string())?;
        self.record_saved = true;
        Ok(())
    }

    fn not_saved(&self) -> Option<String> {
        match &self.saving {
            Saving::Saved => None,
            Saving::NotYet => Some(format!("{NOT_SAVED}: nothing written yet")),
            Saving::Failed(why) | Saving::Off(why) => Some(format!("{NOT_SAVED}: {why}")),
        }
    }

    /// Whether `state` holds what the last write did, the two clock readings
    /// of the write aside.
    fn unchanged(&self, state: &SavedState) -> bool {
        self.last_saved.as_ref().is_some_and(|last| {
            SavedState {
                written_at: state.written_at,
                slept_at_write: state.slept_at_write,
                ..last.clone()
            } == *state
        })
    }

    fn reset_starts(&mut self) {
        let Some(dir) = self.dir.as_deref() else {
            return;
        };
        if self.record.starts == 0 || self.record.kill.is_some() {
            return;
        }
        let reset = StartRecord {
            starts: 0,
            ..self.record.clone()
        };
        #[cfg(test)]
        if let Some(hook) = &self.reset_hook {
            hook();
        }
        match persist::save_start_record(dir, &reset) {
            Ok(()) => {
                self.record = reset;
                self.record_saved = true;
                self.reset_failed = false;
            }
            Err(e) => {
                if !self.reset_failed {
                    warn!("cannot set the count of starts back to zero, retried every poll: {e}");
                }
                self.reset_failed = true;
            }
        }
    }
}

/// Which baselines a start took from the state file. The others were taken
/// fresh.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FromSaved {
    pub usb: bool,
    pub thunderbolt: bool,
    pub sdcard: bool,
    pub power: bool,
    pub network: bool,
    pub lid: bool,
    pub pci: bool,
    pub display: bool,
}

/// The baselines a start keeps from a loaded state: those of the buses that
/// are watched under the same settings as when they were saved. A bus whose
/// settings changed, a watched bus with no saved baseline, and every bus of a
/// state that was waiting for new baselines get a fresh one. `display` is
/// false where the display baseline is a counter of the running process
/// (FreeBSD), which a new process starts at zero.
pub fn restore_baselines(saved: &SavedState, cfg: &Config, display: bool) -> Baselines {
    let g = &cfg.general;
    let b = &saved.buses;
    // Watched now, watched when saved, and under the same settings.
    let keep = |now: bool, then: bool, same: bool| !saved.rebaseline_pending && now && then && same;
    let usb = b
        .usb
        .baseline
        .clone()
        .filter(|_| keep(g.watch_usb, b.usb.watched, true));
    let thunderbolt = b
        .thunderbolt
        .baseline
        .clone()
        .filter(|_| keep(g.watch_thunderbolt, b.thunderbolt.watched, true));
    let sdcard = b
        .sdcard
        .baseline
        .clone()
        .filter(|_| keep(g.watch_sdcard, b.sdcard.watched, true));
    let names = DeviceNames {
        usb: usb
            .as_ref()
            .map(|_| saved.names.usb.clone())
            .unwrap_or_default(),
        thunderbolt: thunderbolt
            .as_ref()
            .map(|_| saved.names.thunderbolt.clone())
            .unwrap_or_default(),
        sdcard: sdcard
            .as_ref()
            .map(|_| saved.names.sdcard.clone())
            .unwrap_or_default(),
    };
    let same_interfaces = b.network_interfaces == cfg.network.interfaces;
    let same_pci = b.pci_ignore == cfg.pci.ignore;
    let same_display = b.display_ignore == cfg.display.ignore;
    Baselines {
        usb,
        thunderbolt,
        sdcard,
        power: b
            .power
            .baseline
            .filter(|_| keep(g.watch_power, b.power.watched, true)),
        network: b
            .network
            .baseline
            .clone()
            .filter(|_| keep(g.watch_network, b.network.watched, same_interfaces)),
        lid: b
            .lid
            .baseline
            .filter(|_| keep(g.watch_lid, b.lid.watched, true)),
        pci: b
            .pci
            .baseline
            .clone()
            .filter(|_| keep(g.watch_pci, b.pci.watched, same_pci)),
        display: b
            .display
            .baseline
            .clone()
            .filter(|_| display && keep(g.watch_display, b.display.watched, same_display)),
        names,
    }
}

impl FromSaved {
    pub fn of(bl: &Baselines) -> Self {
        Self {
            usb: bl.usb.is_some(),
            thunderbolt: bl.thunderbolt.is_some(),
            sdcard: bl.sdcard.is_some(),
            power: bl.power.is_some(),
            network: bl.network.is_some(),
            lid: bl.lid.is_some(),
            pci: bl.pci.is_some(),
            display: bl.display.is_some(),
        }
    }
}

/// `DaemonState::save_locked` with the locks taken in the global order:
/// config, baselines, state. `clock` is read once all three are held.
pub fn save(
    config: &RwLock<Config>,
    baselines: &RwLock<Baselines>,
    state: &Mutex<DaemonState>,
    clock: impl FnOnce() -> BootInstant,
) -> Result<(), String> {
    let cfg = config.read().unwrap();
    let bl = baselines.read().unwrap();
    let mut st = state.lock().unwrap();
    st.save_locked(&cfg, &bl, clock())
}

/// `DaemonState::finish_poll_locked` with the locks taken in the same order.
pub fn finish_poll(
    config: &RwLock<Config>,
    baselines: &RwLock<Baselines>,
    state: &Mutex<DaemonState>,
    clock: impl FnOnce() -> BootInstant,
) {
    let cfg = config.read().unwrap();
    let bl = baselines.read().unwrap();
    let mut st = state.lock().unwrap();
    st.finish_poll_locked(&cfg, &bl, clock());
}

/// `std::sync::Mutex` without the panic on poison.
///
/// A thread that panics while holding a std lock poisons it, and every later
/// `lock().unwrap()` panics too: one bad socket request took the poll loop
/// down that way. This one hands out the guard anyway and logs the first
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

    /// A window admits one device and then closes, so it does not take in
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

    /// A platform that cannot identify a monitor cannot admit one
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

    /// A window that runs out admits nothing.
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

    /// The disarm-timeout path: re-arming restarts the stall clock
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

    /// A window whose expiry the clock cannot hold panicked the poll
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

    /// A socket handler that panicked with the state lock held poisoned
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

    /// The history is bounded and the oldest entry is the one that goes.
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
    }

    /// Record `found` as one pass at `at` and hand it to the list of the last
    /// pass, as `poll_kill` and `handle_violation` do.
    fn pass(st: &mut DaemonState, at: u64, found: &[Violation]) {
        st.record_pass(at, found.to_vec());
        st.last_pass = found
            .iter()
            .map(|v| HandledViolation {
                bus: v.bus,
                id: v.id.clone(),
                description: v.description.clone(),
                mode: DaemonMode::Learn,
                dry_run: false,
            })
            .collect();
    }

    fn history(st: &DaemonState) -> Vec<(u64, &str)> {
        st.violations()
            .map(|(at, v)| (*at, v.description.as_str()))
            .collect()
    }

    fn lid() -> Violation {
        Violation::event("lid", "lid closed".to_string())
    }

    fn device(product: &str) -> Violation {
        Violation::device(
            format!("USB VIOLATION: {product}"),
            stick(product),
            None,
            true,
        )
    }

    /// A standing condition re-fires every poll. It must not push the other 49
    /// entries out of the history.
    #[test]
    fn test_a_repeated_violation_refreshes_the_head_instead_of_flooding() {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        pass(
            &mut st,
            1,
            &[Violation::event("power", "AC power removed".to_string())],
        );
        for at in 2..62 {
            pass(&mut st, at, &[lid()]);
        }

        assert_eq!(st.violations().count(), 2, "one row per distinct event");
        assert_eq!(history(&st)[0], (61, "lid closed"), "refreshed");
    }

    #[test]
    fn test_a_violation_that_stands_keeps_its_place_under_a_newer_entry() {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        pass(&mut st, 1, &[lid()]);
        st.record_pass(2, vec![Violation::event("relay", "seized".to_string())]);
        pass(&mut st, 3, &[lid()]);

        assert_eq!(history(&st), [(2, "seized"), (3, "lid closed")]);
    }

    #[test]
    fn test_a_violation_that_comes_back_moves_to_the_top_once() {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        pass(&mut st, 1, &[lid()]);
        pass(&mut st, 2, &[device("5583")]);
        pass(&mut st, 3, &[]);
        pass(&mut st, 4, &[lid()]);

        assert_eq!(
            history(&st),
            [(4, "lid closed"), (2, "USB VIOLATION: 5583")]
        );
    }

    #[test]
    fn test_a_pair_that_flickers_leaves_two_entries() {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        for at in 0..100 {
            let found = if at % 2 == 0 { lid() } else { device("5583") };
            pass(&mut st, at, &[found]);
        }

        assert_eq!(
            history(&st),
            [(99, "USB VIOLATION: 5583"), (98, "lid closed")]
        );
    }

    #[test]
    fn test_one_more_violation_than_the_history_holds_drops_the_oldest() {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        for at in 0..=HISTORY_LEN as u64 {
            pass(&mut st, at, &[device(&format!("{at:04}"))]);
        }

        let kept = history(&st);
        assert_eq!(kept.len(), HISTORY_LEN);
        assert_eq!(kept[0], (50, "USB VIOLATION: 0050"), "newest first");
        assert_eq!(kept[HISTORY_LEN - 1], (1, "USB VIOLATION: 0001"));
    }

    #[test]
    fn test_the_new_violations_of_a_pass_are_listed_in_its_order() {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        pass(&mut st, 1, &[lid()]);
        pass(
            &mut st,
            2,
            &[device("5583"), device("5584"), device("5585")],
        );

        assert_eq!(
            history(&st),
            [
                (2, "USB VIOLATION: 5583"),
                (2, "USB VIOLATION: 5584"),
                (2, "USB VIOLATION: 5585"),
                (1, "lid closed"),
            ]
        );
    }

    fn removed(product: &str) -> Violation {
        Violation::device(
            format!("USB VIOLATION: {product} removed"),
            stick(product),
            None,
            false,
        )
    }

    fn standing(st: &DaemonState) -> Vec<(DeviceRef, Option<&str>)> {
        st.standing_devices()
            .into_iter()
            .map(|(id, entry)| (id.clone(), entry.map(|v| v.description.as_str())))
            .collect()
    }

    /// A device stands when the last pass found it, it has an ID and it
    /// appeared. An event, a removal and an entry of an older pass do not.
    #[test]
    fn test_a_device_stands_when_the_last_pass_found_it_and_it_appeared() {
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        assert!(standing(&st).is_empty(), "nothing recorded");

        pass(&mut st, 1, &[device("0001")]);
        pass(
            &mut st,
            2,
            &[lid(), device("5583"), removed("0002"), device("5583")],
        );
        st.record_pass(3, vec![Violation::event("relay", "seized".to_string())]);
        assert_eq!(
            standing(&st),
            [(stick("5583"), Some("USB VIOLATION: 5583"))],
            "once, and neither the lid, the removal, the relay nor the older pass"
        );

        pass(&mut st, 4, &[device("5583"), device("5584")]);
        assert_eq!(
            standing(&st),
            [
                (stick("5583"), Some("USB VIOLATION: 5583")),
                (stick("5584"), Some("USB VIOLATION: 5584")),
            ],
            "in the order of the pass"
        );

        st.last_pass.clear();
        assert!(standing(&st).is_empty(), "a pass that found nothing");
    }

    /// A pass handles `found` in its order and ends, as the poll loop runs it.
    fn finished_pass(st: &mut DaemonState, found: &[Violation]) {
        for v in found {
            let handled = HandledViolation {
                bus: v.bus,
                id: v.id.clone(),
                description: v.description.clone(),
                mode: DaemonMode::Learn,
                dry_run: false,
            };
            st.this_pass.push((v.clone(), handled));
        }
        st.finish_pass(Vec::new());
    }

    /// The first device of a pass stands at the bottom of a full history, and
    /// the same pass puts a new one on top: the first drops out of the
    /// history and still stands, with no entry to say it appeared.
    #[test]
    fn test_a_device_that_dropped_out_of_the_history_still_stands() {
        let mut st = DaemonState::new_for_test(DaemonMode::Learn);
        let oldest = device("0000");
        finished_pass(&mut st, std::slice::from_ref(&oldest));
        for i in 1..HISTORY_LEN {
            let other = Violation::event("network", format!("link down {i}"));
            finished_pass(&mut st, &[oldest.clone(), other]);
        }
        assert_eq!(st.violations().count(), HISTORY_LEN);
        assert_eq!(
            st.violations().last().map(|(_, v)| v.description.as_str()),
            Some("USB VIOLATION: 0000"),
            "it stands, so it keeps its place at the bottom"
        );

        finished_pass(&mut st, &[oldest, device("5583")]);

        assert_eq!(st.violations().count(), HISTORY_LEN);
        assert!(
            !st.violations()
                .any(|(_, v)| v.description == "USB VIOLATION: 0000"),
            "the first of the pass dropped out"
        );
        assert_eq!(
            standing(&st),
            [
                (stick("0000"), None),
                (stick("5583"), Some("USB VIOLATION: 5583")),
            ]
        );
    }

    #[test]
    fn test_finish_pass_records_the_pass_with_its_first_on_top_and_replaces_the_last_pass() {
        let mut st = DaemonState::new_for_test(DaemonMode::Learn);
        finished_pass(&mut st, &[device("0001"), lid(), device("0002")]);

        let texts: Vec<_> = st
            .violations()
            .map(|(_, v)| v.description.as_str())
            .collect();
        assert_eq!(
            texts,
            ["USB VIOLATION: 0001", "lid closed", "USB VIOLATION: 0002"]
        );
        let last: Vec<_> = st
            .last_pass
            .iter()
            .map(|h| h.description.as_str())
            .collect();
        assert_eq!(texts, last, "the last pass in its order");
        assert!(st.this_pass.is_empty());

        finished_pass(&mut st, &[]);
        assert!(st.last_pass.is_empty(), "a pass that handled none");
        assert_eq!(st.violations().count(), 3, "the history stays");
    }

    #[test]
    fn test_a_count_of_changes_not_listed_is_logged_when_it_changes_to_above_0() {
        let logged = |before: &[(&'static str, usize)], now: &[(&'static str, usize)]| {
            changed_counts(before, now).copied().collect::<Vec<_>>()
        };
        assert_eq!(logged(&[], &[("usb", 4)]), [("usb", 4)], "new");
        assert!(logged(&[("usb", 4)], &[("usb", 4)]).is_empty(), "the same");
        assert_eq!(logged(&[("usb", 4)], &[("usb", 5)]), [("usb", 5)], "more");
        assert_eq!(logged(&[("usb", 4)], &[("usb", 3)]), [("usb", 3)], "fewer");
        assert!(logged(&[("usb", 4)], &[]).is_empty(), "down to 0");
        assert_eq!(
            logged(&[("usb", 4)], &[("usb", 4), ("pci", 1)]),
            [("pci", 1)],
            "each bus on its own"
        );

        let mut st = DaemonState::new_for_test(DaemonMode::Learn);
        let changed = st.finish_pass(vec![("usb", 4), ("display", 2)]);
        assert_eq!(changed, [("usb", 4), ("display", 2)]);
        assert_eq!(st.unlisted, [("usb", 4), ("display", 2)]);
        let changed = st.finish_pass(vec![("usb", 4), ("display", 3)]);
        assert_eq!(changed, [("display", 3)]);
        assert!(st.finish_pass(Vec::new()).is_empty());
        assert!(st.unlisted.is_empty());
    }

    #[test]
    fn test_the_line_for_changes_not_listed_names_the_bus_and_the_count() {
        assert_eq!(unlisted_line("usb", 1), "USB: 1 more change not listed");
        assert_eq!(unlisted_line("usb", 4), "USB: 4 more changes not listed");
        assert_eq!(
            unlisted_line("sdcard", 2),
            "SD card: 2 more changes not listed"
        );
    }

    /// A violation with nothing to identify is still recorded, with a bus and
    /// no device.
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

    // --- the state file and the start record -------------------------------

    use plugkill_core::persist::{
        KillRecord, START_FILE_NAME, STATE_FILE_NAME, load_start_record, load_state,
        save_start_record,
    };
    use plugkill_core::sdcard::{SdCardDeviceId, SdCardSnapshot};
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// A state directory as the daemon wants it, owned by whoever runs the
    /// test, who stands in for root.
    fn state_dir() -> (tempfile::TempDir, u32) {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata(dir.path()).unwrap().uid();
        (dir, uid)
    }

    fn this_boot() -> Result<Option<BootId>, String> {
        Ok(Some(BootId::from_bytes([7; 16])))
    }

    fn no_baselines() -> Baselines {
        Baselines {
            usb: None,
            thunderbolt: None,
            sdcard: None,
            power: None,
            network: None,
            lid: None,
            pci: None,
            display: None,
            names: DeviceNames::default(),
        }
    }

    fn card(serial: &str) -> SdCardDeviceId {
        SdCardDeviceId {
            serial: serial.to_string(),
        }
    }

    /// Only the SD card bus is watched, with one card in its baseline.
    fn sd_only() -> (Config, Baselines) {
        let mut cfg = Config::default();
        cfg.general.watch_usb = false;
        cfg.general.watch_thunderbolt = false;
        cfg.general.watch_sdcard = true;
        let mut bl = no_baselines();
        bl.sdcard = Some(SdCardSnapshot::from_set([card("0xaaaa")].into()));
        (cfg, bl)
    }

    type Parts = (RwLock<Config>, RwLock<Baselines>, Mutex<DaemonState>);

    /// What `save` takes, with the state directory handed in.
    fn started(dir: &Path, uid: u32) -> Parts {
        let (cfg, bl) = sd_only();
        let persist = Persist::begin(dir, uid, this_boot());
        (
            RwLock::new(cfg),
            RwLock::new(bl),
            Mutex::new(DaemonState::new(
                DaemonMode::Enforce,
                PathBuf::new(),
                persist,
            )),
        )
    }

    fn save_now(parts: &Parts) -> Result<(), String> {
        save(&parts.0, &parts.1, &parts.2, BootInstant::now)
    }

    fn starts_on_disk(dir: &Path, uid: u32) -> u64 {
        load_start_record(dir, uid, this_boot().unwrap().as_ref())
            .unwrap()
            .expect("a start record")
            .starts
    }

    fn files_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn test_each_start_counts_one_more_and_a_completed_poll_resets_the_count() {
        let (dir, uid) = state_dir();
        let first = Persist::begin(dir.path(), uid, this_boot());
        assert_eq!(first.starts(), 1, "a missing start record is no error");
        assert_eq!(starts_on_disk(dir.path(), uid), 1);

        // A start that ends before its config loads leaves the count up.
        let parts = started(dir.path(), uid);
        assert_eq!(starts_on_disk(dir.path(), uid), 2);

        finish_poll(&parts.0, &parts.1, &parts.2, BootInstant::now);
        assert_eq!(starts_on_disk(dir.path(), uid), 0);
        assert_eq!(parts.2.lock().unwrap().persist.starts(), 0);
        assert!(parts.2.lock().unwrap().not_saved().is_none());
    }

    #[test]
    fn test_the_fourth_start_without_a_completed_poll_does_not_load_the_state() {
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        finish_poll(&parts.0, &parts.1, &parts.2, BootInstant::now);

        for start in 1..=MAX_STARTS_WITHOUT_POLL {
            let mut p = Persist::begin(dir.path(), uid, this_boot());
            assert_eq!(p.starts(), start);
            assert!(p.load(BootInstant::now()).is_some(), "start {start}");
            assert_eq!(p.start, StartLoad::Loaded);
        }
        let mut fourth = Persist::begin(dir.path(), uid, this_boot());
        assert!(fourth.load(BootInstant::now()).is_none());
        match &fourth.start {
            StartLoad::Unreadable(why) => assert!(why.contains("start 4 in a row"), "{why}"),
            other => panic!("{other:?}"),
        }

        // A poll that runs through resets the count, and the next start loads.
        let parts = started(dir.path(), uid);
        finish_poll(&parts.0, &parts.1, &parts.2, BootInstant::now);
        let mut next = Persist::begin(dir.path(), uid, this_boot());
        assert!(next.load(BootInstant::now()).is_some());
    }

    #[test]
    fn test_the_fourth_start_without_a_state_file_reports_a_fresh_start() {
        let (dir, uid) = state_dir();
        for _ in 0..MAX_STARTS_WITHOUT_POLL {
            Persist::begin(dir.path(), uid, this_boot());
        }
        let mut fourth = Persist::begin(dir.path(), uid, this_boot());
        assert_eq!(fourth.starts(), MAX_STARTS_WITHOUT_POLL + 1);
        assert!(fourth.load(BootInstant::now()).is_none());
        assert_eq!(fourth.start, StartLoad::Fresh("no saved state".to_string()));
    }

    #[test]
    fn test_a_completed_poll_keeps_the_count_while_the_start_record_holds_a_kill() {
        let (dir, uid) = state_dir();
        let kill = KillRecord::new(BootInstant::now(), "usb");
        let record = StartRecord {
            boot_id: this_boot().unwrap(),
            starts: 1,
            kill: Some(kill.clone()),
        };
        save_start_record(dir.path(), &record).unwrap();

        let parts = started(dir.path(), uid);
        finish_poll(&parts.0, &parts.1, &parts.2, BootInstant::now);

        let on_disk = load_start_record(dir.path(), uid, this_boot().unwrap().as_ref())
            .unwrap()
            .expect("a start record");
        assert_eq!(on_disk.starts, 2);
        assert_eq!(on_disk.kill, Some(kill));
        assert_eq!(parts.2.lock().unwrap().persist.starts(), 2);
    }

    #[test]
    fn test_a_start_record_that_cannot_be_read_loads_nothing() {
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        finish_poll(&parts.0, &parts.1, &parts.2, BootInstant::now);
        fs::write(dir.path().join(START_FILE_NAME), b"not a start record").unwrap();

        let mut p = Persist::begin(dir.path(), uid, this_boot());
        assert!(p.load(BootInstant::now()).is_none());
        match &p.start {
            StartLoad::Fresh(why) => assert!(why.contains("start record"), "{why}"),
            other => panic!("{other:?}"),
        }
        // A new record replaces it, so the next start can count again.
        assert_eq!(starts_on_disk(dir.path(), uid), 1);
    }

    #[test]
    fn test_a_count_that_cannot_be_written_loads_nothing() {
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        finish_poll(&parts.0, &parts.1, &parts.2, BootInstant::now);
        // The temporary name taken by a directory makes the rewrite fail.
        fs::create_dir(dir.path().join(format!(".{START_FILE_NAME}.tmp"))).unwrap();

        let mut p = Persist::begin(dir.path(), uid, this_boot());
        assert!(p.load(BootInstant::now()).is_none());
        match &p.start {
            StartLoad::Fresh(why) => assert!(why.contains("count of starts"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn test_a_directory_that_fails_the_check_loads_and_saves_nothing() {
        let base = tempfile::tempdir().unwrap();
        let uid = fs::metadata(base.path()).unwrap().uid();
        let real = base.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, Permissions::from_mode(0o700)).unwrap();
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let loose = |name: &str, mode: u32| {
            let d = base.path().join(name);
            fs::create_dir(&d).unwrap();
            fs::set_permissions(&d, Permissions::from_mode(mode)).unwrap();
            d
        };
        let cases = [
            ("a symlink to a directory", link.clone(), uid),
            (
                "a directory of another owner",
                real.clone(),
                uid.wrapping_add(1),
            ),
            ("mode 0750", loose("g", 0o750), uid),
            ("mode 0707", loose("o", 0o707), uid),
            ("a missing directory", base.path().join("missing"), uid),
        ];
        for (what, dir, owner) in cases {
            let mut p = Persist::begin(&dir, owner, this_boot());
            assert!(p.load(BootInstant::now()).is_none(), "{what}");
            assert!(
                matches!(&p.start, StartLoad::Fresh(why) if why.contains("is not used")),
                "{what}: {:?}",
                p.start
            );
            let (cfg, bl) = sd_only();
            let st = Mutex::new(DaemonState::new(DaemonMode::Enforce, PathBuf::new(), p));
            let saved = save(&RwLock::new(cfg), &RwLock::new(bl), &st, BootInstant::now);
            let why = saved.expect_err(what);
            assert!(why.starts_with(NOT_SAVED), "{what}: {why}");
        }
        assert!(files_in(&real).is_empty(), "something was written");
    }

    /// A run that finds its directory loosened to 0755 removes the saved
    /// state, so a start after the mode is set back loads nothing older.
    #[test]
    fn test_a_start_that_finds_the_directory_open_to_others_removes_the_saved_state() {
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        save_now(&parts).unwrap();
        drop(parts);
        assert_eq!(files_in(dir.path()), [START_FILE_NAME, STATE_FILE_NAME]);

        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        let p = Persist::begin(dir.path(), uid, this_boot());
        assert!(p.not_saved().is_some());
        assert!(files_in(dir.path()).is_empty(), "the old state stayed");

        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let mut next = Persist::begin(dir.path(), uid, this_boot());
        assert!(next.load(BootInstant::now()).is_none());
        assert_eq!(next.start, StartLoad::Fresh("no saved state".to_string()));
    }

    #[test]
    fn test_a_state_file_that_cannot_be_read_gives_fresh_baselines_and_an_error() {
        let (dir, uid) = state_dir();
        for bytes in [&b"{}"[..], &b"garbage"[..], &b""[..], &[0xff; 64][..]] {
            fs::write(dir.path().join(STATE_FILE_NAME), bytes).unwrap();
            let _ = fs::remove_file(dir.path().join(START_FILE_NAME));
            let mut p = Persist::begin(dir.path(), uid, this_boot());
            assert!(p.load(BootInstant::now()).is_none());
            assert_eq!(p.start.key(), "unreadable");
            assert!(p.start.reason().is_some());
        }
    }

    #[test]
    fn test_a_write_that_fails_removes_the_state_file_and_logs_once_each_way() {
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        save_now(&parts).unwrap();
        assert!(dir.path().join(STATE_FILE_NAME).exists());

        // A config list over the limit of the file format: it loaded, and the
        // daemon watches with it, but the state cannot be written.
        parts.0.write().unwrap().pci.ignore = (0..=persist::MAX_SETTING_ENTRIES)
            .map(|i| format!("0000:{i:04x}"))
            .collect();
        for _ in 0..3 {
            let why = save_now(&parts).expect_err("over the limit");
            assert!(why.starts_with(NOT_SAVED), "{why}");
            assert!(why.contains("over the limit of 256"), "{why}");
        }
        assert!(!dir.path().join(STATE_FILE_NAME).exists(), "removed");
        assert!(dir.path().join(START_FILE_NAME).exists(), "kept");
        let st = parts.2.lock().unwrap();
        assert!(st.not_saved().unwrap().contains("[pci] ignore"));
        assert_eq!(st.persist.logged.len(), 1, "{:?}", st.persist.logged);
        assert!(st.persist.logged[0].contains("over the limit of 256"));
        drop(st);

        parts.0.write().unwrap().pci.ignore.clear();
        save_now(&parts).unwrap();
        save_now(&parts).unwrap();
        assert!(dir.path().join(STATE_FILE_NAME).exists());
        let st = parts.2.lock().unwrap();
        assert!(st.not_saved().is_none());
        assert_eq!(
            st.persist.logged,
            vec![
                st.persist.logged[0].clone(),
                "the state is saved again".to_string()
            ]
        );
    }

    #[test]
    fn test_the_state_is_written_only_when_it_changed() {
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        save_now(&parts).unwrap();
        let path = dir.path().join(STATE_FILE_NAME);
        let first = fs::read(&path).unwrap();
        save_now(&parts).unwrap();
        assert_eq!(fs::read(&path).unwrap(), first, "nothing changed");

        parts.2.lock().unwrap().mode = DaemonMode::Learn;
        save_now(&parts).unwrap();
        assert_ne!(fs::read(&path).unwrap(), first);
    }

    #[test]
    fn test_the_stop_removes_both_files_and_nothing_writes_them_again() {
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        save_now(&parts).unwrap();
        assert_eq!(files_in(dir.path()), vec![START_FILE_NAME, STATE_FILE_NAME]);

        parts.2.lock().unwrap().remove_saved();
        assert!(files_in(dir.path()).is_empty());

        // A socket command answered during the shutdown.
        parts.2.lock().unwrap().mode = DaemonMode::Learn;
        assert!(save_now(&parts).is_err());
        finish_poll(&parts.0, &parts.1, &parts.2, BootInstant::now);
        assert!(files_in(dir.path()).is_empty());
    }

    /// `written_at` is read after the lock is taken, so an
    /// allowance the socket thread granted after the poll read its clock is
    /// not later than it.
    #[test]
    fn test_an_allowance_granted_after_the_poll_read_its_clock_is_saved_and_loads() {
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        let poll_clock = BootInstant::now();
        std::thread::sleep(Duration::from_millis(2));
        let granted =
            Allowance::new(stick("5583"), Grant::Promoted, BootInstant::now(), None).unwrap();
        parts.2.lock().unwrap().allowances.add(granted).unwrap();

        {
            let (cfg, bl) = (parts.0.read().unwrap(), parts.1.read().unwrap());
            let mut st = parts.2.lock().unwrap();
            let early = st.save_locked(&cfg, &bl, poll_clock);
            assert!(
                early.is_err_and(|why| why.contains("later than written_at")),
                "a clock read before the grant cannot be written_at"
            );
        }
        save_now(&parts).unwrap();
        let loaded = load_state(
            dir.path(),
            uid,
            this_boot().unwrap().as_ref(),
            BootInstant::now(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(loaded.allowances.len(), 1);
        assert_eq!(loaded.allowances[0].id, stick("5583"));
    }

    /// A table of 256 still saves.
    #[test]
    fn test_a_full_table_of_allowances_still_saves() {
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        let now = BootInstant::now();
        {
            let mut st = parts.2.lock().unwrap();
            for i in 0..persist::MAX_ALLOWANCES {
                let id = DeviceRef::SdCard(card(&format!("0x{i:08x}")));
                st.allowances
                    .add(Allowance::new(id, Grant::Paired, now, None).unwrap())
                    .unwrap();
            }
            assert!(st.allowances.is_full());
        }
        save_now(&parts).unwrap();
        let loaded = load_state(
            dir.path(),
            uid,
            this_boot().unwrap().as_ref(),
            BootInstant::now(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(loaded.allowances.len(), 256);
    }

    /// A window that meets a full table admits nothing, closes,
    /// and leaves the device the violation it is without a window.
    #[test]
    fn test_a_pairing_window_at_a_full_table_admits_nothing() {
        let now = BootInstant::now();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        for i in 0..persist::MAX_ALLOWANCES {
            let id = DeviceRef::SdCard(card(&format!("0x{i:08x}")));
            st.allowances
                .add(Allowance::new(id, Grant::Paired, now, None).unwrap())
                .unwrap();
        }
        window_open(&mut st, now, 60);

        let refused = st
            .admit_paired(stick("5583"), None, now, true)
            .expect_err("the table is full");

        assert!(refused.contains("table is full"), "{refused}");
        assert_eq!(st.allowances.len(), 256);
        assert!(st.allowances.iter().all(|a| a.id != stick("5583")));
        assert!(st.pairing.is_none());
    }

    fn loaded_after_save(mutate: impl FnOnce(&mut DaemonState)) -> (Config, SavedState) {
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        mutate(&mut parts.2.lock().unwrap());
        save_now(&parts).unwrap();
        let mut p = Persist::begin(dir.path(), uid, this_boot());
        let saved = p.load(BootInstant::now()).expect("the state loads");
        let cfg = parts.0.read().unwrap().clone();
        (cfg, saved)
    }

    /// The clocks at a start `slept` seconds of sleep after the write.
    fn slept_since(saved: &SavedState, slept: u64) -> SleepClocks {
        SleepClocks {
            awake: Duration::from_secs(1_000_000),
            slept: saved.slept_at_write + Duration::from_secs(slept),
        }
    }

    /// The clocks at a start with no sleep since the write.
    fn awake_since(saved: &SavedState) -> SleepClocks {
        slept_since(saved, 0)
    }

    #[test]
    fn test_a_start_takes_over_the_saved_state() {
        let now = BootInstant::now();
        let (cfg, saved) = loaded_after_save(|st| {
            st.armed = false;
            st.disarm_until = Some(after(now, 600));
            st.mode = DaemonMode::Learn;
            st.learn_until = Some(after(now, 900));
            st.pairing = Some(PairingWindow {
                until: after(now, 30),
                ttl: Some(Duration::from_secs(120)),
            });
            let allowance = Allowance::new(
                stick("5583"),
                Grant::Paired,
                now,
                Some(Duration::from_secs(300)),
            )
            .unwrap();
            st.allowances.add(allowance).unwrap();
        });
        let restored = restore_baselines(&saved, &cfg, true);
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.restore(&saved, &FromSaved::of(&restored), awake_since(&saved));

        assert!(!st.armed);
        assert_eq!(st.disarm_until, Some(after(now, 600)));
        assert_eq!(st.mode, DaemonMode::Learn);
        assert_eq!(st.learn_until, Some(after(now, 900)));
        assert_eq!(st.pairing.map(|w| w.until), Some(after(now, 30)));
        let a = st.allowances.iter().next().expect("the allowance");
        assert_eq!(a.expires_at, Some(after(now, 300)), "it keeps its expiry");
        assert_eq!(restored.sdcard.map(|s| s.len()), Some(1));
    }

    /// A disarm that ran out while the daemon was down re-arms at the first
    /// poll and takes new baselines, as it would have without the crash.
    #[test]
    fn test_a_disarm_that_ran_out_meanwhile_rearms_with_fresh_baselines() {
        let now = BootInstant::now();
        let (cfg, saved) = loaded_after_save(|st| {
            st.armed = false;
            st.disarm_until = Some(now);
        });
        let restored = restore_baselines(&saved, &cfg, true);
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.restore(&saved, &FromSaved::of(&restored), awake_since(&saved));

        assert!(st.rearm_if_expired(BootInstant::now()));
        assert!(st.armed && st.rebaseline_pending);
    }

    #[test]
    fn test_a_state_waiting_for_new_baselines_restores_none() {
        let (cfg, saved) = loaded_after_save(|st| st.rebaseline_pending = true);
        let restored = restore_baselines(&saved, &cfg, true);
        assert_eq!(FromSaved::of(&restored), FromSaved::default());
    }

    #[test]
    fn test_a_bus_whose_settings_changed_takes_a_fresh_baseline_and_the_others_keep_theirs() {
        let (cfg, saved) = loaded_after_save(|_| {});
        let mut saved = saved;
        saved.buses.pci = SavedBus {
            watched: true,
            baseline: Some(plugkill_core::pci::PciSnapshot::from_set(
                ["0000:00:02.0".to_string()].into(),
            )),
        };
        saved.buses.lid = SavedBus {
            watched: true,
            baseline: Some(plugkill_core::lid::LidState::Open),
        };
        let mut watching = cfg.clone();
        watching.general.watch_pci = true;
        watching.general.watch_lid = true;

        let kept = FromSaved::of(&restore_baselines(&saved, &watching, true));
        assert!(kept.sdcard && kept.pci && kept.lid, "{kept:?}");

        let mut ignore = watching.clone();
        ignore.pci.ignore = vec!["0000:00:02.0".to_string()];
        let kept = FromSaved::of(&restore_baselines(&saved, &ignore, true));
        assert!(
            !kept.pci && kept.sdcard && kept.lid,
            "[pci] ignore changed: {kept:?}"
        );

        let mut off = watching.clone();
        off.general.watch_lid = false;
        let kept = FromSaved::of(&restore_baselines(&saved, &off, true));
        assert!(
            !kept.lid && kept.sdcard && kept.pci,
            "lid switched off: {kept:?}"
        );

        // A bus switched on that the file has no baseline for.
        let mut usb = watching.clone();
        usb.general.watch_usb = true;
        let kept = FromSaved::of(&restore_baselines(&saved, &usb, true));
        assert!(!kept.usb && kept.sdcard, "{kept:?}");
    }

    #[test]
    fn test_network_interfaces_and_display_ignore_are_settings_of_their_bus() {
        let (cfg, mut saved) = loaded_after_save(|_| {});
        saved.buses.network = SavedBus {
            watched: true,
            baseline: Some(plugkill_core::network::NetworkSnapshot::from_map(
                [("eth0".to_string(), plugkill_core::network::LinkState::Up)].into(),
            )),
        };
        saved.buses.network_interfaces = vec!["eth0".to_string()];
        saved.buses.display = SavedBus {
            watched: true,
            baseline: Some(plugkill_core::display::DisplaySnapshot {
                connectors: vec![],
                opaque_generation: None,
            }),
        };
        let mut watching = cfg;
        watching.general.watch_network = true;
        watching.general.watch_display = true;
        watching.network.interfaces = vec!["eth0".to_string()];

        let kept = FromSaved::of(&restore_baselines(&saved, &watching, true));
        assert!(kept.network && kept.display, "{kept:?}");

        let mut changed = watching.clone();
        changed.network.interfaces = vec!["eth1".to_string()];
        changed.display.ignore = vec!["eDP-1".to_string()];
        let kept = FromSaved::of(&restore_baselines(&saved, &changed, true));
        assert!(!kept.network && !kept.display && kept.sdcard, "{kept:?}");

        // Where the display baseline is a counter of the running process.
        let kept = FromSaved::of(&restore_baselines(&saved, &watching, false));
        assert!(!kept.display && kept.network, "{kept:?}");
    }

    /// A grace period goes on only on a bus that kept its baseline. A fresh
    /// baseline starts with no countdown, as a re-arm does.
    #[test]
    fn test_a_grace_start_is_restored_only_with_its_baseline() {
        let t0 = BootInstant::now();
        let (_, saved) = loaded_after_save(|st| {
            st.lid_close_at = Some(t0);
            st.power_unplug_at = Some(t0);
            st.power_trigger_once_fired = true;
            st.network_link_down_at = Some(t0);
        });
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.restore(
            &saved,
            &FromSaved {
                lid: true,
                ..FromSaved::default()
            },
            awake_since(&saved),
        );
        assert_eq!(st.lid_close_at, Some(t0));
        assert_eq!(st.power_unplug_at, None);
        assert!(!st.power_trigger_once_fired);
        assert_eq!(st.network_link_down_at, None);
    }

    const EVERY_BUS: FromSaved = FromSaved {
        usb: false,
        thunderbolt: false,
        sdcard: false,
        power: true,
        network: true,
        lid: true,
        pci: false,
        display: false,
    };

    /// A sleep of more than a second since the write ends every saved grace
    /// start. Without one, or with one of a second, none ends.
    #[test]
    fn test_a_sleep_since_the_write_ends_each_saved_grace_start() {
        let t0 = BootInstant::now();
        let (_, saved) = loaded_after_save(|st| {
            st.power_unplug_at = Some(t0);
            st.network_link_down_at = Some(t0);
            st.lid_close_at = Some(t0);
        });
        for slept in [0, 1] {
            let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
            st.restore(&saved, &EVERY_BUS, slept_since(&saved, slept));
            assert_eq!(st.ended_by_sleep, EndedBySleep::default(), "{slept}s");
            assert_eq!(st.power_unplug_at, Some(t0), "{slept}s");
        }

        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.restore(&saved, &EVERY_BUS, slept_since(&saved, 2));
        assert_eq!(
            st.ended_by_sleep,
            EndedBySleep {
                power: Some(t0),
                network: Some(t0),
                lid: Some(t0),
            }
        );
        assert_eq!(st.network_down_held, None);
    }

    /// A write records the boot clock's lead at that moment. Each bound reads
    /// the boot clock on one side of the save and the monotonic clock on the
    /// other, so the delay inside a reading cannot push the write outside.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_a_write_records_the_lead_of_the_boot_clock() {
        let before = SleepClocks::now();
        let (_, saved) = loaded_after_save(|_| {});
        let after = SleepClocks::now();
        let lowest = (before.awake + before.slept).saturating_sub(after.awake);
        let highest = after.awake + after.slept - before.awake;
        let written = saved.slept_at_write;
        assert!(written > Duration::ZERO, "the boot clock is read last");
        assert!(
            (lowest..=highest).contains(&written),
            "{written:?} not in {lowest:?}..={highest:?}"
        );
    }

    /// The mark of a network grace goes into the file with its suspend and
    /// the readings of that suspend, and comes back from it. A sleep since
    /// the write does not end it here: the poll loop does that.
    #[test]
    fn test_the_mark_of_a_network_grace_is_saved_and_restored() {
        let t0 = BootInstant::now();
        let held = RunningSuspend {
            awake_at_first_signal: Duration::from_secs(10),
            slept_at_signal: Duration::ZERO,
        };
        let (_, saved) = loaded_after_save(|st| {
            st.network_link_down_at = Some(t0);
            st.network_down_suspends = 3;
            st.network_down_held = Some(held);
        });
        assert_eq!(
            saved.network_hold,
            Some(SavedNetworkHold {
                suspend: 3,
                awake_at_signal: Duration::from_secs(10),
                slept_at_signal: Duration::ZERO,
            })
        );

        for slept in [0, 3600] {
            let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
            st.restore(&saved, &EVERY_BUS, slept_since(&saved, slept));
            assert_eq!(st.network_link_down_at, Some(t0));
            assert_eq!(st.network_down_suspends, 3);
            assert_eq!(st.network_down_held, Some(held), "{slept}s");
            assert_eq!(st.ended_by_sleep.network, None, "{slept}s");
        }

        // Read after the signal, the lead at the write is the smaller one.
        let mut later = saved.clone();
        later.network_hold.as_mut().unwrap().slept_at_signal =
            saved.slept_at_write + Duration::from_secs(5);
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.restore(&later, &EVERY_BUS, awake_since(&saved));
        assert_eq!(
            st.network_down_held.map(|s| s.slept_at_signal),
            Some(saved.slept_at_write)
        );

        // Without its baseline the mark goes, with the grace it marks.
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        st.restore(&saved, &FromSaved::default(), awake_since(&saved));
        assert_eq!(st.network_down_held, None);
        assert_eq!(st.network_down_suspends, 0);
    }

    /// A file without the mark never gives a held grace, whatever the
    /// clocks read.
    #[test]
    fn test_a_file_without_the_mark_never_gives_a_held_grace() {
        let t0 = BootInstant::now();
        let (_, saved) = loaded_after_save(|st| st.network_link_down_at = Some(t0));
        assert_eq!(saved.network_hold, None);
        for slept in [0, 3600] {
            let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
            st.restore(&saved, &EVERY_BUS, slept_since(&saved, slept));
            assert_eq!(st.network_down_held, None, "{slept}s");
            assert_eq!(st.network_down_suspends, 0, "{slept}s");
        }
    }

    /// A state file of the version before this one is not read, and the
    /// start takes fresh baselines.
    #[test]
    fn test_a_state_file_of_the_old_version_gives_fresh_baselines() {
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        save_now(&parts).unwrap();
        let path = dir.path().join(STATE_FILE_NAME);
        let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let top = v.as_object_mut().unwrap();
        top.remove("slept_at_write");
        top.remove("network_hold");
        top.insert("version".into(), serde_json::Value::from(1));
        fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();

        let mut p = Persist::begin(dir.path(), uid, this_boot());
        assert!(p.load(BootInstant::now()).is_none());
        assert_eq!(p.start.key(), "unreadable");
        assert!(
            p.start.reason().unwrap().contains("version 1"),
            "{:?}",
            p.start
        );
    }

    /// The write before a marked grace counts again: done when the state
    /// is saved, an error when it cannot be, and nothing to wait for when
    /// nothing is saved in this run.
    #[test]
    fn test_save_before_counting_writes_the_new_start() {
        let (dir, uid) = state_dir();
        let parts = started(dir.path(), uid);
        let t0 = BootInstant::now();
        {
            let (cfg, bl) = (parts.0.read().unwrap(), parts.1.read().unwrap());
            let mut st = parts.2.lock().unwrap();
            st.network_link_down_at = Some(t0);
            st.save_before_counting(&cfg, &bl, BootInstant::now())
                .unwrap();
        }
        let loaded = load_state(
            dir.path(),
            uid,
            this_boot().unwrap().as_ref(),
            BootInstant::now(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(loaded.network_link_down_at, Some(t0));

        parts.0.write().unwrap().pci.ignore = (0..=persist::MAX_SETTING_ENTRIES)
            .map(|i| format!("0000:{i:04x}"))
            .collect();
        {
            let (cfg, bl) = (parts.0.read().unwrap(), parts.1.read().unwrap());
            let mut st = parts.2.lock().unwrap();
            assert!(
                st.save_before_counting(&cfg, &bl, BootInstant::now())
                    .is_err()
            );
        }

        let (cfg, bl) = sd_only();
        let mut st = DaemonState::new_for_test(DaemonMode::Enforce);
        assert_eq!(
            st.save_before_counting(&cfg, &bl, BootInstant::now()),
            Ok(())
        );
    }

    #[test]
    fn test_a_recorded_kill_keeps_its_first_start_and_reason() {
        let (dir, uid) = state_dir();
        let mut p = Persist::begin(dir.path(), uid, this_boot());
        let first = BootInstant::now();
        p.record_kill(first, "usb").unwrap();
        let later = first.checked_add(Duration::from_secs(5)).unwrap();
        p.record_kill(later, "relay").unwrap();

        let on_disk = load_start_record(dir.path(), uid, this_boot().unwrap().as_ref())
            .unwrap()
            .expect("a start record");
        assert_eq!(on_disk.kill, Some(KillRecord::new(first, "usb")));
        assert_eq!(on_disk.starts, 1);
        assert_eq!(p.kill(), Some(&KillRecord::new(first, "usb")));
    }

    #[test]
    fn test_a_kill_whose_write_fails_stays_in_memory_and_is_written_on_the_next_call() {
        let (dir, uid) = state_dir();
        let mut p = Persist::begin(dir.path(), uid, this_boot());
        let blocker = dir.path().join(format!(".{START_FILE_NAME}.tmp"));
        fs::create_dir(&blocker).unwrap();
        let at = BootInstant::now();

        assert!(p.record_kill(at, "usb").is_err());
        assert!(!p.record_saved());
        assert_eq!(p.kill(), Some(&KillRecord::new(at, "usb")));
        assert_eq!(starts_on_disk(dir.path(), uid), 1);

        fs::remove_dir(&blocker).unwrap();
        p.record_kill(BootInstant::now(), "relay").unwrap();
        assert!(p.record_saved());
        let on_disk = load_start_record(dir.path(), uid, this_boot().unwrap().as_ref())
            .unwrap()
            .expect("a start record");
        assert_eq!(on_disk.kill, Some(KillRecord::new(at, "usb")));
    }

    #[test]
    fn test_a_kill_with_nothing_saved_in_this_run_is_held_in_memory() {
        let mut p = Persist::off("no state directory".to_string());
        let at = BootInstant::now();
        let err = p.record_kill(at, "usb").unwrap_err();
        assert!(err.contains("no state directory"), "{err}");
        assert_eq!(p.kill(), Some(&KillRecord::new(at, "usb")));
    }
}
