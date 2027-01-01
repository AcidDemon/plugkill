//! The start record: the count of starts and a kill that has started.
//!
//! It has to stay readable when the state file is not, so it shares nothing
//! with that loader: a fixed layout of `START_FILE_SIZE` bytes, read by hand.
//!
//! ```text
//! offset  size  field
//!      0     8  magic "PKSTARTS"
//!      8     4  version, u32 little endian
//!     12     1  boot id present, 0 or 1
//!     13    16  boot id, zero when absent
//!     29     8  count of starts, u64 little endian
//!     37     1  kill recorded, 0 or 1
//!     38     8  kill start on the boot clock, seconds, u64 little endian
//!     46     4  kill start, nanoseconds, u32 little endian, below 10^9
//!     50     2  reason length in bytes, u16 little endian
//!     52   204  reason, UTF-8, zero after its length
//! ```
//!
//! Every byte that a field does not use is zero, and the loader refuses a file
//! where one is not. A kill start later than now is loaded as it is: the
//! caller treats it as a deadline that has passed, which a refusal here would
//! turn into a forgotten kill.

use super::{BootId, PersistError, cut, open_for_load, remove_file, replace_file};
use crate::clock::BootInstant;
use std::io;
use std::path::Path;
use std::time::Duration;

pub const START_FILE_NAME: &str = "starts";
pub const START_VERSION: u32 = 1;
pub const START_FILE_SIZE: usize = 256;
/// Bytes of the reason of a kill. A longer one is cut at a character boundary.
pub const MAX_REASON_LEN: usize = START_FILE_SIZE - REASON;

const MAGIC: [u8; 8] = *b"PKSTARTS";
const VERSION: usize = 8;
const HAS_BOOT_ID: usize = 12;
const BOOT_ID: usize = 13;
const STARTS: usize = 29;
const HAS_KILL: usize = 37;
const KILL_SECS: usize = 38;
const KILL_NANOS: usize = 46;
const REASON_LEN: usize = 50;
const REASON: usize = 52;

/// A kill that has started: when, on the boot clock, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillRecord {
    started_at: BootInstant,
    reason: String,
}

impl KillRecord {
    /// Cuts `reason` to `MAX_REASON_LEN` bytes at a character boundary.
    pub fn new(started_at: BootInstant, reason: &str) -> Self {
        Self {
            started_at,
            reason: cut(reason, MAX_REASON_LEN).to_owned(),
        }
    }

    pub fn started_at(&self) -> BootInstant {
        self.started_at
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartRecord {
    /// `None` where the kernel has no boot id (FreeBSD before 13.0).
    pub boot_id: Option<BootId>,
    pub starts: u64,
    pub kill: Option<KillRecord>,
}

impl StartRecord {
    pub fn encode(&self) -> [u8; START_FILE_SIZE] {
        let mut out = [0u8; START_FILE_SIZE];
        out[..VERSION].copy_from_slice(&MAGIC);
        out[VERSION..HAS_BOOT_ID].copy_from_slice(&START_VERSION.to_le_bytes());
        if let Some(id) = &self.boot_id {
            out[HAS_BOOT_ID] = 1;
            out[BOOT_ID..STARTS].copy_from_slice(id.as_bytes());
        }
        out[STARTS..HAS_KILL].copy_from_slice(&self.starts.to_le_bytes());
        if let Some(kill) = &self.kill {
            let at = kill.started_at.to_duration();
            out[HAS_KILL] = 1;
            out[KILL_SECS..KILL_NANOS].copy_from_slice(&at.as_secs().to_le_bytes());
            out[KILL_NANOS..REASON_LEN].copy_from_slice(&at.subsec_nanos().to_le_bytes());
            // `KillRecord::new` has cut it already; cut again so a reason
            // can never run past the end of the layout.
            let reason = cut(&kill.reason, MAX_REASON_LEN).as_bytes();
            let len = u16::try_from(reason.len()).unwrap_or(0);
            out[REASON_LEN..REASON].copy_from_slice(&len.to_le_bytes());
            out[REASON..REASON + reason.len()].copy_from_slice(reason);
        }
        out
    }

    /// Read a start record written in the boot `boot_id`. Never panics.
    pub fn decode(bytes: &[u8], boot_id: Option<&BootId>) -> Result<Self, PersistError> {
        let bytes: &[u8; START_FILE_SIZE] =
            bytes.try_into().map_err(|_| PersistError::WrongSize {
                size: bytes.len(),
                expected: START_FILE_SIZE,
            })?;
        let field = |from: usize, to: usize| &bytes[from..to];
        if field(0, VERSION) != MAGIC {
            return Err(bad("not a start record"));
        }
        let version = u32::from_le_bytes(array(field(VERSION, HAS_BOOT_ID)));
        if version != START_VERSION {
            return Err(PersistError::WrongVersion(u64::from(version)));
        }
        let file_boot_id = match bytes[HAS_BOOT_ID] {
            0 if all_zero(field(BOOT_ID, STARTS)) => None,
            1 => Some(BootId::from_bytes(array(field(BOOT_ID, STARTS)))),
            _ => return Err(bad("the boot id field is damaged")),
        };
        if file_boot_id.as_ref() != boot_id {
            return Err(PersistError::OtherBoot);
        }
        let starts = u64::from_le_bytes(array(field(STARTS, HAS_KILL)));
        let kill = match bytes[HAS_KILL] {
            0 if all_zero(field(KILL_SECS, START_FILE_SIZE)) => None,
            1 => Some(decode_kill(bytes)?),
            _ => return Err(bad("the kill field is damaged")),
        };
        Ok(Self {
            boot_id: file_boot_id,
            starts,
            kill,
        })
    }
}

fn decode_kill(bytes: &[u8; START_FILE_SIZE]) -> Result<KillRecord, PersistError> {
    let secs = u64::from_le_bytes(array(&bytes[KILL_SECS..KILL_NANOS]));
    let nanos = u32::from_le_bytes(array(&bytes[KILL_NANOS..REASON_LEN]));
    if nanos >= 1_000_000_000 {
        return Err(bad("the kill start is damaged"));
    }
    let len = usize::from(u16::from_le_bytes(array(&bytes[REASON_LEN..REASON])));
    if len > MAX_REASON_LEN {
        return Err(bad("the reason is longer than its field"));
    }
    let (reason, rest) = bytes[REASON..].split_at(len);
    if !all_zero(rest) {
        return Err(bad("bytes after the reason"));
    }
    let reason = std::str::from_utf8(reason).map_err(|_| bad("the reason is not UTF-8"))?;
    Ok(KillRecord {
        started_at: BootInstant::from_duration(Duration::new(secs, nanos)),
        reason: reason.to_owned(),
    })
}

/// Callers hand in a slice of exactly `N` bytes, cut from a fixed size array.
fn array<const N: usize>(slice: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    out
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn bad(why: &str) -> PersistError {
    PersistError::Malformed(why.to_owned())
}

/// Write the start record in `dir`, replacing the old one in one step. One
/// writer at a time, see [`super::replace_file`].
pub fn save_start_record(dir: &Path, record: &StartRecord) -> io::Result<()> {
    replace_file(dir, START_FILE_NAME, &record.encode())
}

/// Load the start record in `dir`. `None` when there is none. The file has to
/// belong to `owner`, which is root for the daemon.
pub fn load_start_record(
    dir: &Path,
    owner: u32,
    boot_id: Option<&BootId>,
) -> Result<Option<StartRecord>, PersistError> {
    let limit = u64::try_from(START_FILE_SIZE).unwrap_or(u64::MAX);
    match open_for_load(&dir.join(START_FILE_NAME), owner, limit)? {
        None => Ok(None),
        Some(bytes) => StartRecord::decode(&bytes, boot_id).map(Some),
    }
}

pub fn remove_start_record(dir: &Path) -> io::Result<()> {
    remove_file(dir, START_FILE_NAME)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;

    fn with_kill() -> StartRecord {
        StartRecord {
            boot_id: Some(boot_id(7)),
            starts: 3,
            kill: Some(KillRecord::new(
                BootInstant::from_duration(Duration::new(12_345, 678_900_000)),
                "unauthorized device added: usb 046d:c52b (Unifying Receiver)",
            )),
        }
    }

    #[test]
    fn test_the_layout_fills_the_fixed_size() {
        assert_eq!(MAX_REASON_LEN, 204);
        assert_eq!(with_kill().encode().len(), START_FILE_SIZE);
    }

    #[test]
    fn test_a_record_loads_back_equal() {
        let records = [
            with_kill(),
            StartRecord {
                boot_id: Some(boot_id(7)),
                starts: 0,
                kill: None,
            },
            StartRecord {
                boot_id: None,
                starts: u64::MAX,
                kill: Some(KillRecord::new(
                    BootInstant::from_duration(Duration::new(u64::MAX, 999_999_999)),
                    "",
                )),
            },
            StartRecord {
                boot_id: Some(boot_id(7)),
                starts: 1,
                kill: Some(KillRecord::new(at(1), &"r".repeat(MAX_REASON_LEN))),
            },
        ];
        for r in records {
            let bytes = r.encode();
            assert_eq!(StartRecord::decode(&bytes, r.boot_id.as_ref()).unwrap(), r);
        }
    }

    #[test]
    fn test_a_reason_over_its_limit_is_cut_at_a_character_boundary() {
        // Three bytes each, starting one byte in: the limit of 204 falls
        // inside a character.
        let long = format!("x{}", "\u{20ac}".repeat(100));
        let kill = KillRecord::new(at(5), &long);
        assert_eq!(kill.reason().len(), 202);
        assert!(long.starts_with(kill.reason()));
        let r = StartRecord {
            boot_id: None,
            starts: 1,
            kill: Some(kill),
        };
        assert_eq!(StartRecord::decode(&r.encode(), None).unwrap(), r);
    }

    #[test]
    fn test_a_file_of_another_size_is_refused() {
        let bytes = with_kill().encode();
        let mut longer = bytes.to_vec();
        longer.push(0);
        for input in [&bytes[..START_FILE_SIZE - 1], &longer[..], &[][..]] {
            assert!(matches!(
                StartRecord::decode(input, Some(&boot_id(7))),
                Err(PersistError::WrongSize { .. })
            ));
        }
    }

    #[test]
    fn test_another_version_is_refused() {
        for v in [0u32, 2, u32::MAX] {
            let mut bytes = with_kill().encode();
            bytes[VERSION..HAS_BOOT_ID].copy_from_slice(&v.to_le_bytes());
            assert!(matches!(
                StartRecord::decode(&bytes, Some(&boot_id(7))),
                Err(PersistError::WrongVersion(found)) if found == u64::from(v)
            ));
        }
    }

    #[test]
    fn test_another_boot_is_refused() {
        let bytes = with_kill().encode();
        for boot in [Some(boot_id(8)), None] {
            assert!(matches!(
                StartRecord::decode(&bytes, boot.as_ref()),
                Err(PersistError::OtherBoot)
            ));
        }
        let no_boot = StartRecord {
            boot_id: None,
            ..with_kill()
        };
        assert!(matches!(
            StartRecord::decode(&no_boot.encode(), Some(&boot_id(7))),
            Err(PersistError::OtherBoot)
        ));
    }

    #[test]
    fn test_a_kill_started_later_than_now_still_loads() {
        let far = BootInstant::from_duration(Duration::new(u64::MAX, 0));
        let r = StartRecord {
            kill: Some(KillRecord::new(far, "relay")),
            ..with_kill()
        };
        let back = StartRecord::decode(&r.encode(), Some(&boot_id(7))).unwrap();
        assert_eq!(back.kill.unwrap().started_at(), far);
    }

    #[test]
    fn test_damaged_fields_are_refused() {
        let good = with_kill().encode();
        let no_kill = StartRecord {
            kill: None,
            ..with_kill()
        }
        .encode();
        let set = |base: &[u8; START_FILE_SIZE], at: usize, with: &[u8]| {
            let mut b = *base;
            b[at..at + with.len()].copy_from_slice(with);
            b
        };
        let cases = [
            ("magic", set(&good, 0, b"PKSTARTZ")),
            ("boot id flag", set(&good, HAS_BOOT_ID, &[2])),
            ("kill flag", set(&good, HAS_KILL, &[2])),
            (
                "nanos",
                set(&good, KILL_NANOS, &1_000_000_000u32.to_le_bytes()),
            ),
            (
                "reason length",
                set(&good, REASON_LEN, &u16::MAX.to_le_bytes()),
            ),
            (
                "byte after the reason",
                set(&good, START_FILE_SIZE - 1, &[1]),
            ),
            ("invalid UTF-8", set(&good, REASON, &[0xff])),
            ("kill fields without a kill", set(&no_kill, KILL_SECS, &[1])),
            (
                "reason without a kill",
                set(&no_kill, START_FILE_SIZE - 1, &[1]),
            ),
        ];
        for (what, bytes) in cases {
            assert!(
                StartRecord::decode(&bytes, Some(&boot_id(7))).is_err(),
                "{what} was accepted"
            );
        }
        let mut absent = StartRecord {
            boot_id: None,
            ..with_kill()
        }
        .encode();
        absent[BOOT_ID] = 1;
        assert!(StartRecord::decode(&absent, None).is_err());
    }

    /// The minimum the loader has to meet: an error, or a record that
    /// encodes back to the same bytes, and no panic.
    fn assert_safe(bytes: &[u8], boot: Option<&BootId>) {
        if let Ok(r) = StartRecord::decode(bytes, boot) {
            assert_eq!(&r.encode()[..], bytes);
        }
    }

    #[test]
    fn test_every_prefix_is_refused() {
        let bytes = with_kill().encode();
        for end in 0..bytes.len() {
            assert!(StartRecord::decode(&bytes[..end], Some(&boot_id(7))).is_err());
        }
    }

    #[test]
    fn test_every_single_byte_changed_to_every_value_never_panics() {
        for record in [
            with_kill(),
            StartRecord {
                boot_id: None,
                starts: 9,
                kill: None,
            },
        ] {
            let bytes = record.encode();
            let mut changed = bytes;
            for i in 0..START_FILE_SIZE {
                for value in 0..=u8::MAX {
                    changed[i] = value;
                    assert_safe(&changed, record.boot_id.as_ref());
                }
                changed[i] = bytes[i];
            }
        }
    }

    #[test]
    fn test_hostile_inputs_never_panic() {
        let mut inputs: Vec<Vec<u8>> = vec![
            vec![],
            vec![0; START_FILE_SIZE],
            vec![0xff; START_FILE_SIZE],
            vec![0; 1 << 16],
            b"PKSTARTS".to_vec(),
        ];
        let mut header = [0u8; START_FILE_SIZE];
        header[..8].copy_from_slice(&MAGIC);
        header[VERSION..HAS_BOOT_ID].copy_from_slice(&START_VERSION.to_le_bytes());
        inputs.push(header.to_vec());
        let mut all_ones = [0xffu8; START_FILE_SIZE];
        all_ones[..12].copy_from_slice(&header[..12]);
        inputs.push(all_ones.to_vec());
        let mut longest = with_kill().encode();
        longest[REASON_LEN..REASON].copy_from_slice(&204u16.to_le_bytes());
        longest[REASON..].fill(b'a');
        inputs.push(longest.to_vec());
        for input in &inputs {
            for boot in [None, Some(boot_id(7)), Some(boot_id(0))] {
                assert_safe(input, boot.as_ref());
            }
        }
        // The one valid input in the list: the header with nothing else.
        assert!(StartRecord::decode(&header, None).is_ok());
        assert!(StartRecord::decode(&longest, Some(&boot_id(7))).is_ok());
    }

    #[test]
    fn test_random_mutations_never_panic() {
        let valid = with_kill().encode();
        let mut rng = Rng::new(0x5eed_0002);
        for _ in 0..50_000 {
            let input = mutate(&valid, &mut rng, &[]);
            assert_safe(&input, Some(&boot_id(7)));
        }
    }

    #[test]
    fn test_save_and_load_through_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let uid = my_uid(dir.path());
        assert!(
            load_start_record(dir.path(), uid, Some(&boot_id(7)))
                .unwrap()
                .is_none()
        );
        save_start_record(dir.path(), &with_kill()).unwrap();
        let back = load_start_record(dir.path(), uid, Some(&boot_id(7))).unwrap();
        assert_eq!(back, Some(with_kill()));
        // The open checks apply here too.
        assert!(matches!(
            load_start_record(dir.path(), uid.wrapping_add(1), Some(&boot_id(7))),
            Err(PersistError::WrongOwner { .. })
        ));
        std::fs::write(dir.path().join(START_FILE_NAME), [0u8; START_FILE_SIZE + 1]).unwrap();
        assert!(matches!(
            load_start_record(dir.path(), uid, Some(&boot_id(7))),
            Err(PersistError::TooLarge { .. })
        ));
        remove_start_record(dir.path()).unwrap();
        remove_start_record(dir.path()).unwrap();
        assert!(
            load_start_record(dir.path(), uid, Some(&boot_id(7)))
                .unwrap()
                .is_none()
        );
    }
}
