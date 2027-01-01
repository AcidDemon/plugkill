use crate::error::Error;
use std::collections::HashSet;
use std::fmt;

/// Snapshot of connected PCI devices, keyed by selector. On Linux the selector
/// is the sysfs address (`0000:01:00.0`); on FreeBSD it is the pciconf selector
/// (`pci0:1:0:0`). A Thunderbolt device that tunnels PCIe shows up here as an
/// added device, which is how TB add/remove is caught without a `unique_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciSnapshot {
    devices: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PciChange {
    Added(String),
    Removed(String),
}

impl fmt::Display for PciChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PciChange::Added(s) => write!(f, "unauthorized device added: {s}"),
            PciChange::Removed(s) => write!(f, "device removed: {s}"),
        }
    }
}

impl PciSnapshot {
    pub fn from_set(devices: HashSet<String>) -> Self {
        Self { devices }
    }

    /// The selectors in this snapshot, for a client that wants to list what the
    /// bus currently holds rather than only count it.
    pub fn devices(&self) -> &HashSet<String> {
        &self.devices
    }

    pub fn len(&self) -> usize {
        self.devices.len()
    }

    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    /// First add/remove versus a baseline: the first entry of `changes`, so
    /// each poll reports the same one as the poll before it while the same
    /// devices are connected.
    pub fn detect_changes(&self, baseline: &PciSnapshot) -> Option<PciChange> {
        self.changes(baseline).into_iter().next()
    }

    /// Every add/remove versus a baseline, or an empty list when there is none.
    /// Ignored selectors are already absent from both sides (filtered at
    /// enumeration), so they never show up here.
    ///
    /// Every addition comes first, then every removal, each group by ID. By ID
    /// means the order of `Ord` on the selector, a `String`: selectors compare
    /// as strings, so on FreeBSD `pci0:10:0:0` comes before `pci0:2:0:0`, which
    /// is not numeric order. The first entry is the same from poll to poll
    /// while the same devices are connected.
    pub fn changes(&self, baseline: &PciSnapshot) -> Vec<PciChange> {
        let mut added: Vec<&String> = self
            .devices
            .iter()
            .filter(|d| !baseline.devices.contains(*d))
            .collect();
        added.sort();

        let mut removed: Vec<&String> = baseline
            .devices
            .iter()
            .filter(|d| !self.devices.contains(*d))
            .collect();
        removed.sort();

        added
            .into_iter()
            .map(|d| PciChange::Added(d.clone()))
            .chain(removed.into_iter().map(|d| PciChange::Removed(d.clone())))
            .collect()
    }
}

/// A selector is ignored if it is in `exact`, or if it contains any non-empty
/// config ignore token as a substring, so `pci0:1:0` can mask a whole slot's
/// flapping functions. Exact matches keep an allowance or a full config
/// selector for `0000:01:00.0` from also hiding `10000:01:00.0`.
fn is_ignored(selector: &str, ignore: &[String], exact: &HashSet<String>) -> bool {
    exact.contains(selector)
        || ignore
            .iter()
            .any(|ig| !ig.is_empty() && selector.contains(ig.as_str()))
}

/// Every form `enumerate_pci` prints, and a few it never prints, which match
/// nothing because a full selector matches exactly. Linux: `0000:01:00.0`, a
/// domain of four to eight lowercase hex digits (a VMD domain is `10000`), a
/// bus and slot of two lowercase hex digits, a function of `0` to `7`.
/// FreeBSD: `pci0:1:0:0`, in decimal without leading zeros, as `pciconf -l`
/// prints them: a domain up to 65535, a bus up to 255, a slot up to 31, a
/// function up to 7, or up to 255 at slot 0 with ARI. The forms that are never
/// printed stay accepted because an ignore entry that is no full selector
/// matches as a substring, so a refused `00001:00:00.0` would hide
/// `100001:00:00.0`.
pub fn is_full_selector(entry: &str) -> bool {
    is_linux_selector(entry) || is_freebsd_selector(entry)
}

/// Whether one config ignore entry covers `selector`, using the daemon's split
/// of full selectors and shorter substring tokens.
pub fn ignore_entry_covers(entry: &str, selector: &str) -> bool {
    let (ignore, exact) = split_ignore(&[entry.to_string()]);
    is_ignored(selector, &ignore, &exact)
}

fn is_hex_digit(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'a'..=b'f')
}

fn is_linux_selector(s: &str) -> bool {
    let mut parts = s.split(':');
    let (Some(domain), Some(bus), Some(devfn), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    (4..=8).contains(&domain.len())
        && domain.bytes().all(is_hex_digit)
        && bus.len() == 2
        && bus.bytes().all(is_hex_digit)
        && devfn.len() == 4
        && devfn.as_bytes()[0..2].iter().copied().all(is_hex_digit)
        && devfn.as_bytes()[2] == b'.'
        && matches!(devfn.as_bytes()[3], b'0'..=b'7')
}

fn is_freebsd_selector(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("pci") else {
        return false;
    };
    let parts: Vec<&str> = rest.split(':').collect();
    let decimal = |p: &str, max: u32| -> Option<u32> {
        if p.is_empty() || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        if !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        p.parse::<u32>().ok().filter(|&n| n <= max)
    };
    let [domain, bus, slot, function] = parts.as_slice() else {
        return false;
    };
    let (Some(_), Some(_), Some(slot), Some(function)) = (
        decimal(domain, 65535),
        decimal(bus, 255),
        decimal(slot, 31),
        decimal(function, 255),
    ) else {
        return false;
    };
    slot == 0 || function <= 7
}

/// Split config ignore entries into full selectors (matched exactly) and
/// shorter tokens (matched as substrings).
pub fn split_ignore(entries: &[String]) -> (Vec<String>, HashSet<String>) {
    let mut ignore = Vec::new();
    let mut exact = HashSet::new();
    for entry in entries {
        if is_full_selector(entry) {
            exact.insert(entry.clone());
        } else {
            ignore.push(entry.clone());
        }
    }
    (ignore, exact)
}

/// Enumerate connected PCI devices, excluding any matching `ignore` substring
/// or `exact` selector.
pub fn enumerate_pci(ignore: &[String], exact: &HashSet<String>) -> Result<PciSnapshot, Error> {
    #[cfg(target_os = "linux")]
    {
        linux::enumerate(ignore, exact)
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::enumerate(ignore, exact)
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        let _ = (ignore, exact);
        Ok(PciSnapshot::from_set(HashSet::new()))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{Error, HashSet, PciSnapshot, is_ignored};
    use std::path::Path;

    pub fn enumerate(ignore: &[String], exact: &HashSet<String>) -> Result<PciSnapshot, Error> {
        let root = Path::new("/sys/bus/pci/devices");
        let entries = std::fs::read_dir(root).map_err(|e| {
            Error::Pci(format!(
                "cannot read PCI sysfs directory {}: {e}",
                root.display()
            ))
        })?;
        let mut devices = HashSet::new();
        for entry in entries.flatten() {
            let sel = entry.file_name().to_string_lossy().to_string();
            if !is_ignored(&sel, ignore, exact) {
                devices.insert(sel);
            }
        }
        Ok(PciSnapshot::from_set(devices))
    }
}

#[cfg(target_os = "freebsd")]
mod freebsd {
    use super::{Error, HashSet, PciSnapshot, output_within, parse_pciconf};
    use std::process::Command;
    use std::time::Duration;

    /// By absolute path: the daemon runs as root and `PATH` is not its to trust.
    const PCICONF: &str = "/usr/sbin/pciconf";
    const PCICONF_TIMEOUT: Duration = Duration::from_secs(2);

    pub fn enumerate(ignore: &[String], exact: &HashSet<String>) -> Result<PciSnapshot, Error> {
        let mut cmd = Command::new(PCICONF);
        cmd.arg("-l");
        let (status, stdout) = output_within(cmd, PCICONF_TIMEOUT)
            .map_err(|e| Error::Pci(format!("cannot run {PCICONF}: {e}")))?;
        if !status.success() {
            return Err(Error::Pci(format!("pciconf exited: {status}")));
        }
        let text = String::from_utf8_lossy(&stdout);
        Ok(PciSnapshot::from_set(parse_pciconf(&text, ignore, exact)))
    }
}

/// Run `cmd` and collect its exit status and stdout, killing it if it has not
/// exited within `timeout`.
#[cfg(any(target_os = "freebsd", test))]
fn output_within(
    mut cmd: std::process::Command,
    timeout: std::time::Duration,
) -> std::io::Result<(std::process::ExitStatus, Vec<u8>)> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut pipe = child.stdout.take().expect("stdout is piped");
    // Drained on its own thread so a full pipe cannot stall the child.
    let reader = std::thread::Builder::new()
        .name("plugkill-pciconf".into())
        .spawn(move || {
            let mut buf = Vec::new();
            pipe.read_to_end(&mut buf).map(|_| buf)
        });
    let reader = match reader {
        Ok(reader) => reader,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("no exit within {timeout:?}, killed"),
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let stdout = reader
        .join()
        .map_err(|_| std::io::Error::other("stdout reader panicked"))??;
    Ok((status, stdout))
}

/// Parse `pciconf -l` output into the set of selectors, excluding ignored ones.
/// Each line looks like `nvme0@pci0:1:0:0:\tclass=0x010802 ...`; the stable id is
/// the `pciN:b:s:f` selector after the `@`.
#[cfg(any(target_os = "freebsd", test))]
fn parse_pciconf(output: &str, ignore: &[String], exact: &HashSet<String>) -> HashSet<String> {
    output
        .lines()
        .filter_map(parse_pciconf_selector)
        .filter(|s| !is_ignored(s, ignore, exact))
        .collect()
}

#[cfg(any(target_os = "freebsd", test))]
fn parse_pciconf_selector(line: &str) -> Option<String> {
    let head = line.split_whitespace().next()?; // "nvme0@pci0:1:0:0:"
    let sel = head.split_once('@')?.1; // "pci0:1:0:0:"
    let sel = sel.trim_end_matches(':');
    (!sel.is_empty()).then(|| sel.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(items: &[&str]) -> PciSnapshot {
        PciSnapshot::from_set(items.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn test_detect_added_removed() {
        let base = snap(&["pci0:1:0:0", "pci0:2:0:0"]);
        assert_eq!(
            snap(&["pci0:1:0:0", "pci0:2:0:0", "pci0:3:0:0"]).detect_changes(&base),
            Some(PciChange::Added("pci0:3:0:0".to_string()))
        );
        assert_eq!(
            snap(&["pci0:1:0:0"]).detect_changes(&base),
            Some(PciChange::Removed("pci0:2:0:0".to_string()))
        );
        assert_eq!(base.detect_changes(&base), None);
    }

    #[test]
    fn test_first_added_selector_by_id_on_every_poll() {
        let baseline = snap(&[]);
        let ids = ["pci0:3:0:0", "pci0:1:0:0", "pci0:2:0:0"];

        for _ in 0..64 {
            let current = snap(&ids);
            assert_eq!(
                current.detect_changes(&baseline),
                Some(PciChange::Added("pci0:1:0:0".to_string()))
            );
        }
    }

    #[test]
    fn test_first_removed_selector_by_id_on_every_poll() {
        let current = snap(&[]);
        let ids = ["pci0:3:0:0", "pci0:1:0:0", "pci0:2:0:0"];

        for _ in 0..64 {
            let baseline = snap(&ids);
            assert_eq!(
                current.detect_changes(&baseline),
                Some(PciChange::Removed("pci0:1:0:0".to_string()))
            );
        }
    }

    #[test]
    fn test_added_selector_reported_before_removed_selector_with_smaller_id() {
        let baseline = snap(&["pci0:1:0:0"]);
        let current = snap(&["pci0:2:0:0"]);

        assert_eq!(
            current.detect_changes(&baseline),
            Some(PciChange::Added("pci0:2:0:0".to_string()))
        );
    }

    #[test]
    fn test_parse_pciconf() {
        let out = "\
hostb0@pci0:0:0:0:\tclass=0x060000 card=0x00000000 chip=0x14631022 rev=0x00
nvme0@pci0:1:0:0:\tclass=0x010802 card=0x00000000 chip=0x53472646 rev=0x01
none1@pci0:2:0:0:\tclass=0x088000 card=0x00000000 chip=0x54321234 rev=0x00
";
        let all = parse_pciconf(out, &[], &HashSet::new());
        assert_eq!(all.len(), 3);
        assert!(all.contains("pci0:1:0:0"));
        assert!(all.contains("pci0:2:0:0"));

        // ignore a whole slot by substring
        let filtered = parse_pciconf(out, &["pci0:2:0".to_string()], &HashSet::new());
        assert_eq!(filtered.len(), 2);
        assert!(!filtered.contains("pci0:2:0:0"));

        let exact = HashSet::from(["pci0:1:0:0".to_string()]);
        let filtered = parse_pciconf(out, &[], &exact);
        assert_eq!(filtered.len(), 2);
        assert!(!filtered.contains("pci0:1:0:0"));
        assert!(filtered.contains("pci0:2:0:0"));
    }

    #[test]
    fn test_is_ignored() {
        let exact = HashSet::new();
        let ig = vec!["0000:01:00".to_string()];
        assert!(is_ignored("0000:01:00.0", &ig, &exact));
        assert!(is_ignored("0000:01:00.1", &ig, &exact));
        assert!(!is_ignored("0000:02:00.0", &ig, &exact));
        assert!(!is_ignored("0000:01:00.0", &[String::new()], &exact));
    }

    #[test]
    fn test_an_allowance_matches_exactly() {
        let exact = HashSet::from(["0000:01:00.0".to_string()]);
        assert!(is_ignored("0000:01:00.0", &[], &exact));
        assert!(!is_ignored("10000:01:00.0", &[], &exact));
    }

    #[test]
    fn test_a_config_ignore_entry_still_matches_as_a_substring() {
        let ig = vec!["01:00".to_string()];
        let exact = HashSet::new();
        assert!(is_ignored("0000:01:00.0", &ig, &exact));
        assert!(is_ignored("10000:01:00.0", &ig, &exact));
    }

    #[test]
    fn test_is_full_selector() {
        assert!(is_full_selector("0000:01:00.0"));
        assert!(is_full_selector("10000:01:00.0"));
        assert!(is_full_selector("pci0:1:0:0"));
        assert!(is_full_selector("pci12:31:7:7"));
        assert!(!is_full_selector("0000:01:00"));
        assert!(!is_full_selector("01:00"));
        assert!(!is_full_selector("pci0:2:0"));
        assert!(!is_full_selector("0000:01:00.8"));
        assert!(!is_full_selector("0000:01:00.0extra"));
        assert!(!is_full_selector("000:01:00.0"));
        assert!(!is_full_selector("0000:01:00:0"));
        assert!(!is_full_selector("pci0:1:0"));
        assert!(!is_full_selector("pci0:1:0:0:"));
        assert!(!is_full_selector(""));
    }

    #[test]
    fn test_is_full_selector_accepts_every_enumerated_form() {
        for sel in [
            "0000:01:00.0",
            "10000:e0:1d.0",
            "ffffffff:ff:1f.7",
            "pci0:0:0:0",
            "pci0:255:31:7",
            "pci0:0:0:255",
            "pci0:1:0:10",
            "pci65535:255:31:7",
        ] {
            assert!(is_full_selector(sel), "{sel}");
        }
    }

    #[test]
    fn test_is_full_selector_refuses_forms_enumeration_never_prints() {
        for sel in [
            "0000:0A:00.0",
            "123456789:01:00.0",
            "0000:01:00.8",
            "0000:01:00.f",
            "pci00:1:0:0",
            "pci0:256:0:0",
            "pci0:0:32:0",
            "pci0:0:0:256",
            "pci0:1:1:8",
            "pci65536:0:0:0",
        ] {
            assert!(!is_full_selector(sel), "{sel}");
        }
    }

    #[test]
    fn test_ignore_entry_covers() {
        assert!(ignore_entry_covers("0000:01:00.0", "0000:01:00.0"));
        assert!(!ignore_entry_covers("0000:01:00.0", "10000:01:00.0"));
        assert!(!ignore_entry_covers("00001:00:00.0", "100001:00:00.0"));
        assert!(ignore_entry_covers("pci0:1:0:0", "pci0:1:0:0"));
        assert!(!ignore_entry_covers("pci0:1:0:0", "pci0:1:0:1"));
        assert!(!ignore_entry_covers("pci0:1:0:1", "pci0:1:0:10"));
        assert!(ignore_entry_covers("pci0:2:0", "pci0:2:0:3"));
        assert!(ignore_entry_covers("0000:01:00", "0000:01:00.1"));
        assert!(!ignore_entry_covers("", "0000:01:00.0"));
    }

    #[test]
    fn test_a_full_config_selector_matches_only_itself() {
        let (ignore, exact) = split_ignore(&["0000:01:00.0".to_string()]);
        assert!(ignore.is_empty());
        assert!(is_ignored("0000:01:00.0", &ignore, &exact));
        assert!(!is_ignored("10000:01:00.0", &ignore, &exact));
    }

    #[test]
    fn test_a_full_freebsd_config_selector_matches_only_itself() {
        let (ignore, exact) = split_ignore(&["pci0:1:0:0".to_string()]);
        assert!(ignore.is_empty());
        assert!(is_ignored("pci0:1:0:0", &ignore, &exact));
        assert!(!is_ignored("pci0:1:0:1", &ignore, &exact));
        assert!(!is_ignored("pci1:1:0:0", &ignore, &exact));

        let (ignore, exact) = split_ignore(&["pci0:1:0:1".to_string()]);
        assert!(ignore.is_empty());
        assert!(is_ignored("pci0:1:0:1", &ignore, &exact));
        assert!(!is_ignored("pci0:1:0:10", &ignore, &exact));
    }

    #[test]
    fn test_a_configured_full_selector_is_exact_after_parsing_toml() {
        let cfg = crate::config::parse("[pci]\nignore = [\"0000:01:00.0\"]\n").unwrap();
        let (ignore, exact) = split_ignore(&cfg.pci.ignore);
        assert!(ignore.is_empty());
        assert!(is_ignored("0000:01:00.0", &ignore, &exact));
        assert!(!is_ignored("10000:01:00.0", &ignore, &exact));
    }

    #[test]
    fn test_output_within_kills_a_command_that_hangs() {
        use std::time::{Duration, Instant};
        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("30");
        let start = Instant::now();
        let err = output_within(cmd, Duration::from_millis(200)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "gave up after {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn test_output_within_returns_stdout() {
        let mut cmd = std::process::Command::new("echo");
        cmd.arg("nvme0@pci0:1:0:0:");
        let (status, stdout) = output_within(cmd, std::time::Duration::from_secs(5)).unwrap();
        assert!(status.success());
        assert_eq!(stdout, b"nvme0@pci0:1:0:0:\n");
    }

    /// FreeBSD selectors, so the order by string shows: `pci0:10:0:0` comes
    /// before `pci0:2:0:0`.
    #[test]
    fn test_changes_lists_every_addition_then_every_removal_by_selector() {
        let baseline = snap(&["pci0:0:2:0", "pci0:3:0:0", "pci0:1:0:0"]);
        let current = snap(&["pci0:0:2:0", "pci0:2:0:0", "pci0:10:0:0"]);

        let changes = current.changes(&baseline);

        assert_eq!(
            changes,
            vec![
                PciChange::Added("pci0:10:0:0".to_string()),
                PciChange::Added("pci0:2:0:0".to_string()),
                PciChange::Removed("pci0:1:0:0".to_string()),
                PciChange::Removed("pci0:3:0:0".to_string()),
            ]
        );
        assert_eq!(current.detect_changes(&baseline), changes.first().cloned());
    }

    #[test]
    fn test_changes_is_empty_when_nothing_changed() {
        let baseline = snap(&["0000:00:02.0", "0000:01:00.0"]);
        assert!(baseline.changes(&baseline).is_empty());
        assert_eq!(baseline.detect_changes(&baseline), None);
    }
}
