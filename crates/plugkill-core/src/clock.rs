//! A clock for deadlines that must keep running while the machine sleeps.
//!
//! `Instant` is `CLOCK_MONOTONIC` on Linux, which stops during suspend: a one
//! hour disarm followed by closing the lid would leave the rest of the hour
//! open to whoever resumes the laptop. `BootInstant` reads `CLOCK_BOOTTIME`
//! there, which counts the suspended time too. Other platforms keep `Instant`
//! semantics.

use std::time::Duration;

/// A point on the boot clock. Compare and subtract only with other
/// `BootInstant`s; it means nothing next to an `Instant`.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BootInstant(Duration);

#[cfg(not(target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BootInstant(std::time::Instant);

impl BootInstant {
    #[cfg(target_os = "linux")]
    pub fn now() -> Self {
        Self(read_clock(libc::CLOCK_BOOTTIME))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn now() -> Self {
        Self(std::time::Instant::now())
    }

    /// `None` when the result does not fit, which callers report as an
    /// error rather than panic on.
    pub fn checked_add(self, d: Duration) -> Option<Self> {
        self.0.checked_add(d).map(Self)
    }

    /// Zero when `earlier` is in fact later.
    #[cfg(target_os = "linux")]
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }

    /// Zero when `earlier` is in fact later.
    #[cfg(not(target_os = "linux"))]
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.0.saturating_duration_since(earlier.0)
    }
}

#[cfg(target_os = "linux")]
fn read_clock(clock: libc::clockid_t) -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    let rc = unsafe { libc::clock_gettime(clock, &mut ts) };
    // CLOCK_BOOTTIME exists since Linux 2.6.39, below the kernel std itself
    // needs, so this fails only on a bad pointer. std's Instant::now panics on
    // the same failure.
    assert_eq!(rc, 0, "clock_gettime failed");
    let secs = u64::try_from(ts.tv_sec).expect("boot clock reads negative seconds");
    let nanos = u32::try_from(ts.tv_nsec).expect("boot clock reads negative nanoseconds");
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
}
