//! A clock for deadlines that must keep running while the machine sleeps.
//!
//! `Instant` is `CLOCK_MONOTONIC` on Linux, which stops during suspend: a one
//! hour disarm followed by closing the lid would leave the rest of the hour
//! open to whoever resumes the laptop. `BootInstant` reads `CLOCK_BOOTTIME`
//! there, which counts the suspended time too. FreeBSD reads `CLOCK_MONOTONIC`,
//! the clock std's `Instant` reads there, so it keeps `Instant` semantics. On
//! both a reading is a `Duration` that can be written to a file and read back.
//! Other platforms wrap `Instant`, which cannot.

use std::time::Duration;

/// A point on the boot clock. Compare and subtract only with other
/// `BootInstant`s; it means nothing next to an `Instant`.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BootInstant(Duration);

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BootInstant(std::time::Instant);

impl BootInstant {
    #[cfg(target_os = "linux")]
    pub fn now() -> Self {
        Self(read_clock(libc::CLOCK_BOOTTIME))
    }

    #[cfg(target_os = "freebsd")]
    pub fn now() -> Self {
        Self(read_clock(libc::CLOCK_MONOTONIC))
    }

    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    pub fn now() -> Self {
        Self(std::time::Instant::now())
    }

    /// The raw reading, for a file. It means nothing in another boot.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    pub fn to_duration(self) -> Duration {
        self.0
    }

    /// A reading that `to_duration` gave earlier in this boot.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    pub fn from_duration(d: Duration) -> Self {
        Self(d)
    }

    /// `None` when the result does not fit, which callers report as an
    /// error rather than panic on.
    pub fn checked_add(self, d: Duration) -> Option<Self> {
        self.0.checked_add(d).map(Self)
    }

    /// Zero when `earlier` is in fact later.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }

    /// Zero when `earlier` is in fact later.
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.0.saturating_duration_since(earlier.0)
    }
}

/// Two readings that show whether the machine has slept between them. Both
/// are plain `Duration`s so they can be written to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SleepClocks {
    /// The monotonic clock, which stops while the machine sleeps.
    pub awake: Duration,
    /// How far the boot clock is ahead of the monotonic clock. It grows only
    /// while the machine sleeps.
    pub slept: Duration,
}

impl SleepClocks {
    #[cfg(target_os = "linux")]
    pub fn now() -> Self {
        // The monotonic clock first, on purpose: a delay between the two
        // reads is then added to `slept` and reads as a sleep, which only
        // ends a wait early. In the other order the delay would be
        // subtracted, and a short sleep could stay hidden.
        let awake = read_clock(libc::CLOCK_MONOTONIC);
        let boot = read_clock(libc::CLOCK_BOOTTIME);
        Self {
            awake,
            slept: boot.saturating_sub(awake),
        }
    }

    /// Zero without logind, where the daemon tracks no suspend.
    #[cfg(not(target_os = "linux"))]
    pub fn now() -> Self {
        Self::default()
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn read_clock(clock: libc::clockid_t) -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    let rc = unsafe { libc::clock_gettime(clock, &mut ts) };
    // CLOCK_BOOTTIME exists since Linux 2.6.39, below the kernel std itself
    // needs, and CLOCK_MONOTONIC is what std's Instant reads, so this fails
    // only on a bad pointer. std's Instant::now panics on the same failure.
    assert_eq!(rc, 0, "clock_gettime failed");
    let secs = u64::try_from(ts.tv_sec).expect("clock reads negative seconds");
    let nanos = u32::try_from(ts.tv_nsec).expect("clock reads negative nanoseconds");
    Duration::new(secs, nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_checked_add_reports_overflow_instead_of_panicking() {
        let now = BootInstant::now();
        assert!(now.checked_add(Duration::MAX).is_none());
        assert!(now.checked_add(Duration::from_secs(3600)).is_some());
    }

    #[test]
    fn test_saturating_duration_since_never_goes_negative() {
        let t0 = BootInstant::now();
        let t1 = t0.checked_add(Duration::from_secs(5)).unwrap();
        assert_eq!(t1.saturating_duration_since(t0), Duration::from_secs(5));
        assert_eq!(t0.saturating_duration_since(t1), Duration::ZERO);
    }

    #[test]
    fn test_now_does_not_go_backwards() {
        let a = BootInstant::now();
        let b = BootInstant::now();
        assert!(b >= a);
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[test]
    fn test_duration_round_trip_keeps_the_value() {
        let now = BootInstant::now();
        assert_eq!(BootInstant::from_duration(now.to_duration()), now);
        for d in [Duration::ZERO, Duration::new(u64::MAX, 999_999_999)] {
            assert_eq!(BootInstant::from_duration(d).to_duration(), d);
        }
    }

    /// The reading falls between two CLOCK_BOOTTIME reads. On a machine that
    /// has never been suspended CLOCK_MONOTONIC reads the same, so this test
    /// cannot tell the two clocks apart there.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_now_falls_between_two_boot_clock_reads() {
        let before = read_clock(libc::CLOCK_BOOTTIME);
        let now = BootInstant::now();
        let after = read_clock(libc::CLOCK_BOOTTIME);
        assert!(before <= now.0 && now.0 <= after);
    }

    /// Without a suspend between them, two readings show no sleep.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_sleep_clocks_show_no_sleep_while_awake() {
        let a = SleepClocks::now();
        let b = SleepClocks::now();
        assert!(b.awake >= a.awake);
        assert!(b.slept.abs_diff(a.slept) < Duration::from_millis(100));
    }

    /// FreeBSD keeps the clock std's Instant reads there.
    #[cfg(target_os = "freebsd")]
    #[test]
    fn test_now_falls_between_two_monotonic_clock_reads() {
        let before = read_clock(libc::CLOCK_MONOTONIC);
        let now = BootInstant::now();
        let after = read_clock(libc::CLOCK_MONOTONIC);
        assert!(before <= now.0 && now.0 <= after);
    }
}
