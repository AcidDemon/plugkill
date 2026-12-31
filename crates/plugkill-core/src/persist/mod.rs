//! The two files that carry the daemon's state across a crash, and the
//! opening, replacing and removing they share.
//!
//! The state file (`state_file`) holds everything that decides between
//! "accepted" and "violation". The start record (`start_file`) holds the count
//! of starts and a kill that has started, and has to stay readable when the
//! state file is not, so it has a fixed layout and a loader of its own.
//!
//! Nothing here picks a directory or reads a clock: every function takes the
//! directory, the time and the boot id from the caller.

mod start_file;
mod state_file;

#[cfg(test)]
mod test_support;

pub use start_file::{
    KillRecord, MAX_REASON_LEN, START_FILE_NAME, START_FILE_SIZE, START_VERSION, StartRecord,
    load_start_record, remove_start_record, save_start_record,
};
pub use state_file::{
    BusState, MAX_ALLOWANCES, MAX_BASELINE_ENTRIES, MAX_ID_LEN, MAX_NAME_LEN, MAX_SELECTOR_LEN,
    MAX_SETTING_ENTRIES, MAX_STATE_FILE_SIZE, STATE_FILE_NAME, STATE_VERSION, SavedBuses,
    SavedNetworkHold, SavedPairing, SavedState, decode_state, encode_state, load_state,
    remove_state, save_state,
};

use crate::clock::BootInstant;
use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Why a file was not loaded or a state was not written.
#[derive(Debug)]
pub enum PersistError {
    Io(io::Error),
    NotRegularFile,
    NotADirectory,
    Symlink,
    WrongOwner {
        found: u32,
        expected: u32,
    },
    WritableByOthers {
        mode: u32,
    },
    OpenToOthers {
        mode: u32,
    },
    TooLarge {
        size: u64,
        max: u64,
    },
    WrongSize {
        size: usize,
        expected: usize,
    },
    Malformed(String),
    MissingVersion,
    WrongVersion(u64),
    OtherBoot,
    FromTheFuture,
    /// A list or an identifying string over its limit, or a value that would
    /// not load back as the same value. The writer refuses such a state.
    NotWritable(String),
}

impl fmt::Display for PersistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::NotRegularFile => write!(f, "not a regular file"),
            Self::NotADirectory => write!(f, "not a directory"),
            Self::Symlink => write!(f, "a symlink"),
            Self::WrongOwner { found, expected } => {
                write!(f, "owned by uid {found}, expected uid {expected}")
            }
            Self::WritableByOthers { mode } => {
                write!(f, "mode {mode:o} lets a group or others write it")
            }
            Self::OpenToOthers { mode } => {
                write!(f, "mode {mode:o} gives a group or others access")
            }
            Self::TooLarge { size, max } => write!(f, "{size} bytes, over the limit of {max}"),
            Self::WrongSize { size, expected } => {
                write!(f, "{size} bytes, expected exactly {expected}")
            }
            Self::Malformed(why) => write!(f, "malformed: {why}"),
            Self::MissingVersion => write!(f, "no version"),
            Self::WrongVersion(v) => write!(f, "version {v}, this daemon reads another"),
            Self::OtherBoot => write!(f, "written in another boot"),
            Self::FromTheFuture => write!(f, "written later on the boot clock than now"),
            Self::NotWritable(why) => write!(f, "cannot be written: {why}"),
        }
    }
}

impl std::error::Error for PersistError {}

impl From<io::Error> for PersistError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The kernel's id of the running boot, 16 bytes. Linux has one in
/// `/proc/sys/kernel/random/boot_id`, FreeBSD from 13.0 on in `kern.boot_id`.
/// For an older FreeBSD kernel the caller hands in `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BootId([u8; 16]);

impl BootId {
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The form the kernel prints: 8-4-4-4-12 hex digits.
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != 36 {
            return None;
        }
        let mut out = [0u8; 16];
        let mut nibbles = 0usize;
        for (i, &c) in b.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != b'-' {
                    return None;
                }
                continue;
            }
            let v = char::from(c).to_digit(16)?;
            let byte = out.get_mut(nibbles / 2)?;
            *byte = (*byte << 4) | u8::try_from(v).ok()?;
            nibbles += 1;
        }
        Some(Self(out))
    }
}

impl fmt::Display for BootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Read the boot id from `path`, which is `/proc/sys/kernel/random/boot_id`
/// on Linux.
pub fn read_boot_id(path: &Path) -> Result<BootId, PersistError> {
    let mut text = String::new();
    File::open(path)?.take(64).read_to_string(&mut text)?;
    BootId::parse(text.trim_end())
        .ok_or_else(|| PersistError::Malformed(format!("'{}' is not a boot id", text.trim_end())))
}

/// The boot id from a read of FreeBSD's `kern.boot_id`: 16 raw bytes, and
/// `None` from a kernel before 13.0, which has no such sysctl.
pub fn boot_id_from_sysctl(read: io::Result<Vec<u8>>) -> Result<Option<BootId>, PersistError> {
    match read {
        Ok(bytes) => <[u8; 16]>::try_from(bytes.as_slice())
            .map(|b| Some(BootId(b)))
            .map_err(|_| PersistError::WrongSize {
                size: bytes.len(),
                expected: 16,
            }),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(PersistError::Io(e)),
    }
}

/// The checks of a file itself: written in this boot, and not later on the
/// boot clock than `now`. The boot id alone would pass a file written by a
/// clock that was moved; "not later than now" alone would pass a file from the
/// last boot that was written early in that boot.
pub fn check_written(
    file_boot_id: Option<&BootId>,
    written_at: BootInstant,
    boot_id: Option<&BootId>,
    now: BootInstant,
) -> Result<(), PersistError> {
    if file_boot_id != boot_id {
        return Err(PersistError::OtherBoot);
    }
    if written_at > now {
        return Err(PersistError::FromTheFuture);
    }
    Ok(())
}

/// Check the directory the two files live in, before anything in it is read
/// or written: a directory and not a symlink, owned by `owner`, and no bit for
/// a group or others in its mode. `O_NOFOLLOW` in `open_for_load` covers only
/// the last part of a path. A directory that fails is not repaired: what is in
/// it cannot be trusted either.
pub fn check_dir(dir: &Path, owner: u32) -> Result<(), PersistError> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() {
        return Err(PersistError::Symlink);
    }
    if !meta.file_type().is_dir() {
        return Err(PersistError::NotADirectory);
    }
    if meta.uid() != owner {
        return Err(PersistError::WrongOwner {
            found: meta.uid(),
            expected: owner,
        });
    }
    if meta.mode() & 0o077 != 0 {
        return Err(PersistError::OpenToOthers { mode: meta.mode() });
    }
    Ok(())
}

/// Open `path` for a load and read it whole. `None` when there is no file.
///
/// The path alone is not trusted. A symlink is not followed, a FIFO does not
/// block the open, and a terminal does not become the controlling terminal.
/// The checks run on the open file: a regular file, owned
/// by `owner`, not writable by a group or others, and at most `max_size`
/// bytes, checked before anything is read.
pub fn open_for_load(
    path: &Path,
    owner: u32,
    max_size: u64,
) -> Result<Option<Vec<u8>>, PersistError> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(PersistError::Io(e)),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(PersistError::NotRegularFile);
    }
    if meta.uid() != owner {
        return Err(PersistError::WrongOwner {
            found: meta.uid(),
            expected: owner,
        });
    }
    if meta.mode() & 0o022 != 0 {
        return Err(PersistError::WritableByOthers { mode: meta.mode() });
    }
    if meta.len() > max_size {
        return Err(PersistError::TooLarge {
            size: meta.len(),
            max: max_size,
        });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    // One byte past the limit, so a file that grew after the fstat is caught.
    file.take(max_size.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if size > max_size {
        return Err(PersistError::TooLarge {
            size,
            max: max_size,
        });
    }
    Ok(Some(bytes))
}

/// Replace `dir/name` with `bytes` in one step: write a new temporary file in
/// the same directory, then rename it over the real one. A write that fails
/// leaves the real file as it was.
///
/// One writer per file: the temporary name is fixed, so two writers of the
/// same file at once can lose a write while both report success. The daemon
/// must hold its state lock around every write.
pub fn replace_file(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    replace_with(dir, name, |f| f.write_all(bytes))
}

fn temp_name(name: &str) -> String {
    format!(".{name}.tmp")
}

fn replace_with(
    dir: &Path,
    name: &str,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let tmp = dir.join(temp_name(name));
    // A temporary file a crash left behind would fail the O_EXCL below.
    // Unlinking a symlink removes the link, never its target.
    remove_if_present(&tmp)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    let written = file
        .set_permissions(Permissions::from_mode(0o600))
        .and_then(|()| write(&mut file));
    drop(file);
    let result = written.and_then(|()| fs::rename(&tmp, dir.join(name)));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// The longest prefix of `s` of at most `max` bytes that ends on a character
/// boundary.
fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Remove `dir/name`. A file that is not there is no error.
pub fn remove_file(dir: &Path, name: &str) -> io::Result<()> {
    remove_if_present(&dir.join(name))
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::Duration;

    #[test]
    fn test_boot_id_parses_the_kernel_form_and_prints_it_back() {
        let text = "4f3c1b2a-9d8e-4c7b-a6f5-0123456789ab";
        let id = BootId::parse(text).unwrap();
        assert_eq!(id.to_string(), text);
        assert_eq!(BootId::from_bytes(*id.as_bytes()), id);
    }

    #[test]
    fn test_boot_id_refuses_what_is_not_one() {
        for bad in [
            "",
            "4f3c1b2a9d8e4c7ba6f50123456789ab",
            "4f3c1b2a-9d8e-4c7b-a6f5-0123456789a",
            "4f3c1b2a-9d8e-4c7b-a6f5-0123456789abc",
            "4f3c1b2a-9d8e-4c7b-a6f5-0123456789ag",
            "4f3c1b2a+9d8e-4c7b-a6f5-0123456789ab",
            "4f3c1b2a-9d8e-4c7b-a6f5-0123456789\u{e9}",
        ] {
            assert!(BootId::parse(bad).is_none(), "{bad:?} parsed");
        }
    }

    #[test]
    fn test_read_boot_id_takes_the_path_and_trims_the_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("boot_id");
        let text = "4f3c1b2a-9d8e-4c7b-a6f5-0123456789ab";
        fs::write(&path, format!("{text}\n")).unwrap();
        assert_eq!(read_boot_id(&path).unwrap(), BootId::parse(text).unwrap());
        fs::write(&path, "garbage\n").unwrap();
        assert!(matches!(
            read_boot_id(&path),
            Err(PersistError::Malformed(_))
        ));
    }

    fn sysctl_error(errno: i32) -> io::Result<Vec<u8>> {
        Err(io::Error::from_raw_os_error(errno))
    }

    #[test]
    fn test_boot_id_from_sysctl_takes_16_bytes_as_the_id() {
        let bytes: Vec<u8> = (1..=16).collect();
        let id = boot_id_from_sysctl(Ok(bytes.clone())).unwrap().unwrap();
        assert_eq!(id.as_bytes().as_slice(), bytes.as_slice());
    }

    #[test]
    fn test_boot_id_from_sysctl_takes_no_sysctl_as_no_boot_id() {
        assert_eq!(
            boot_id_from_sysctl(sysctl_error(libc::ENOENT)).unwrap(),
            None
        );
    }

    /// The kernel refuses the first read before its random generator is
    /// seeded.
    #[test]
    fn test_boot_id_from_sysctl_refuses_an_unseeded_generator() {
        assert!(matches!(
            boot_id_from_sysctl(sysctl_error(libc::ENXIO)),
            Err(PersistError::Io(e)) if e.raw_os_error() == Some(libc::ENXIO)
        ));
    }

    #[test]
    fn test_boot_id_from_sysctl_refuses_another_length() {
        for size in [0, 15, 17] {
            assert!(matches!(
                boot_id_from_sysctl(Ok(vec![7; size])),
                Err(PersistError::WrongSize { size: s, expected: 16 }) if s == size
            ));
        }
    }

    #[test]
    fn test_check_written_refuses_another_boot_and_the_future() {
        let a = boot_id(1);
        let b = boot_id(2);
        let now = at(100);
        assert!(check_written(Some(&a), at(100), Some(&a), now).is_ok());
        assert!(check_written(Some(&a), at(5), Some(&a), now).is_ok());
        assert!(check_written(None, at(5), None, now).is_ok());
        for (file, ours) in [(Some(&a), Some(&b)), (Some(&a), None), (None, Some(&a))] {
            assert!(matches!(
                check_written(file, at(5), ours, now),
                Err(PersistError::OtherBoot)
            ));
        }
        let later = BootInstant::from_duration(Duration::new(100, 1));
        assert!(matches!(
            check_written(Some(&a), later, Some(&a), now),
            Err(PersistError::FromTheFuture)
        ));
    }

    #[test]
    fn test_open_reads_a_good_file_and_reports_none_for_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        assert!(
            open_for_load(&path, my_uid(dir.path()), 100)
                .unwrap()
                .is_none()
        );
        write_mode(&path, b"hello", 0o600);
        let got = open_for_load(&path, my_uid(dir.path()), 100).unwrap();
        assert_eq!(got.as_deref(), Some(&b"hello"[..]));
        // Read only for a group is fine; only write is refused.
        write_mode(&path, b"hello", 0o644);
        assert!(open_for_load(&path, my_uid(dir.path()), 100).is_ok());
    }

    #[test]
    fn test_open_refuses_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        write_mode(&target, b"x", 0o600);
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(matches!(
            open_for_load(&link, my_uid(dir.path()), 100),
            Err(PersistError::Io(_))
        ));
        // A dangling one too, which must not read as "no file".
        let dangling = dir.path().join("dangling");
        symlink(dir.path().join("nowhere"), &dangling).unwrap();
        assert!(open_for_load(&dangling, my_uid(dir.path()), 100).is_err());
    }

    #[test]
    fn test_open_refuses_a_fifo_without_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        make_fifo(&path);
        // A blocking open of a FIFO with no writer would hang here for ever.
        assert!(matches!(
            open_for_load(&path, my_uid(dir.path()), 100),
            Err(PersistError::NotRegularFile)
        ));
    }

    #[test]
    fn test_open_refuses_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        assert!(matches!(
            open_for_load(&sub, my_uid(dir.path()), 100),
            Err(PersistError::NotRegularFile)
        ));
    }

    #[test]
    fn test_open_refuses_a_file_of_another_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        write_mode(&path, b"x", 0o600);
        let other = my_uid(dir.path()).wrapping_add(1);
        assert!(matches!(
            open_for_load(&path, other, 100),
            Err(PersistError::WrongOwner { .. })
        ));
    }

    #[test]
    fn test_open_refuses_a_file_a_group_or_others_can_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        for mode in [0o620, 0o602, 0o666] {
            write_mode(&path, b"x", mode);
            assert!(
                matches!(
                    open_for_load(&path, my_uid(dir.path()), 100),
                    Err(PersistError::WritableByOthers { .. })
                ),
                "mode {mode:o} was accepted"
            );
        }
    }

    #[test]
    fn test_open_refuses_a_file_over_the_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        write_mode(&path, &[b'x'; 11], 0o600);
        assert!(matches!(
            open_for_load(&path, my_uid(dir.path()), 10),
            Err(PersistError::TooLarge { size: 11, max: 10 })
        ));
        assert!(open_for_load(&path, my_uid(dir.path()), 11).is_ok());
    }

    #[test]
    fn test_check_dir_accepts_a_private_directory_of_its_owner() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        check_dir(dir.path(), my_uid(dir.path())).unwrap();
    }

    #[test]
    fn test_check_dir_refuses_what_is_not_a_private_directory_of_its_owner() {
        let base = tempfile::tempdir().unwrap();
        let uid = my_uid(base.path());
        let private = base.path().join("private");
        fs::create_dir(&private).unwrap();
        fs::set_permissions(&private, Permissions::from_mode(0o700)).unwrap();
        let link = base.path().join("link");
        symlink(&private, &link).unwrap();
        let file = base.path().join("file");
        write_mode(&file, b"x", 0o600);

        assert!(matches!(check_dir(&link, uid), Err(PersistError::Symlink)));
        assert!(matches!(
            check_dir(&file, uid),
            Err(PersistError::NotADirectory)
        ));
        assert!(matches!(
            check_dir(&private, uid.wrapping_add(1)),
            Err(PersistError::WrongOwner { .. })
        ));
        assert!(matches!(
            check_dir(&base.path().join("missing"), uid),
            Err(PersistError::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
        for mode in [0o750, 0o707, 0o701, 0o710, 0o777] {
            fs::set_permissions(&private, Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(
                    check_dir(&private, uid),
                    Err(PersistError::OpenToOthers { .. })
                ),
                "mode {mode:o} was accepted"
            );
        }
    }

    #[test]
    fn test_replace_writes_mode_0600_and_replaces_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        replace_file(dir.path(), "f", b"one").unwrap();
        replace_file(dir.path(), "f", b"two").unwrap();
        let path = dir.path().join("f");
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(!dir.path().join(temp_name("f")).exists());
    }

    #[test]
    fn test_replace_sets_0600_whatever_the_umask() {
        // umask is per process, so this runs in a child of this test binary,
        // where it cannot touch the files of tests running beside it.
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "persist::tests::umask_child",
                "--test-threads=1",
                "--quiet",
            ])
            .env(UMASK_CHILD_DIR, dir.path())
            .status()
            .unwrap();
        assert!(status.success());
        let mode = fs::metadata(dir.path().join("f")).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    const UMASK_CHILD_DIR: &str = "PLUGKILL_TEST_UMASK_CHILD_DIR";

    /// Does nothing unless `test_replace_sets_0600_whatever_the_umask` starts
    /// it. 0o277 would turn a mode left to the umask into 0400, and 0o000
    /// into 0600 regardless, so both are tried.
    #[test]
    fn umask_child() {
        let Some(dir) = std::env::var_os(UMASK_CHILD_DIR) else {
            return;
        };
        let dir = Path::new(&dir);
        for mask in [0o277, 0o000, 0o077] {
            // SAFETY: umask only swaps the process file mode mask.
            unsafe { libc::umask(mask) };
            replace_file(dir, "f", b"x").unwrap();
            let mode = fs::metadata(dir.join("f")).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o600, "umask {mask:o} gave {mode:o}");
        }
    }

    #[test]
    fn test_a_write_that_fails_leaves_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        replace_file(dir.path(), "f", b"old contents").unwrap();
        let err = replace_with(dir.path(), "f", |f| {
            f.write_all(b"new")?;
            Err(io::Error::other("disk full"))
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "disk full");
        assert_eq!(fs::read(dir.path().join("f")).unwrap(), b"old contents");
        assert!(!dir.path().join(temp_name("f")).exists());
    }

    #[test]
    fn test_a_temp_path_that_cannot_be_cleared_fails_and_leaves_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        replace_file(dir.path(), "f", b"old").unwrap();
        fs::create_dir(dir.path().join(temp_name("f"))).unwrap();
        assert!(replace_file(dir.path(), "f", b"new").is_err());
        assert_eq!(fs::read(dir.path().join("f")).unwrap(), b"old");
    }

    #[test]
    fn test_a_temp_file_left_behind_does_not_fail_the_next_write() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join(temp_name("f"));
        write_mode(&tmp, b"half a file", 0o644);
        replace_file(dir.path(), "f", b"whole").unwrap();
        assert_eq!(fs::read(dir.path().join("f")).unwrap(), b"whole");

        // A symlink left at the temp path is removed, not followed.
        let target = dir.path().join("target");
        write_mode(&target, b"untouched", 0o600);
        symlink(&target, &tmp).unwrap();
        replace_file(dir.path(), "f", b"again").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
        assert_eq!(fs::read(dir.path().join("f")).unwrap(), b"again");
    }

    #[test]
    fn test_remove_takes_a_missing_file_as_done() {
        let dir = tempfile::tempdir().unwrap();
        remove_file(dir.path(), "f").unwrap();
        replace_file(dir.path(), "f", b"x").unwrap();
        remove_file(dir.path(), "f").unwrap();
        assert!(!dir.path().join("f").exists());
    }
}
