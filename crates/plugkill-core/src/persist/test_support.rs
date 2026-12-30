//! Helpers for the tests of the two files, and a small mutation fuzzer that
//! needs no dependency: a seeded generator, so a failure repeats.

use super::BootId;
use crate::clock::BootInstant;
use std::ffi::CString;
use std::fs::{self, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

pub fn boot_id(n: u8) -> BootId {
    BootId::from_bytes([n; 16])
}

pub fn at(secs: u64) -> BootInstant {
    BootInstant::from_duration(Duration::from_secs(secs))
}

/// The uid the tests run as: the owner of a directory they created.
pub fn my_uid(dir: &Path) -> u32 {
    fs::metadata(dir).unwrap().uid()
}

/// Write `bytes` to `path` and set `mode` outright, past the umask.
pub fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

pub fn make_fifo(path: &Path) {
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c` is a valid NUL terminated path for the duration of the call.
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
}

/// xorshift64*: small, fast and good enough to pick mutations.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number below `n`, which must not be zero.
    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

/// Pieces of JSON that make a mutation more likely to reach past the parser.
pub const JSON_TOKENS: &[&[u8]] = &[
    b"{",
    b"}",
    b"[",
    b"]",
    b",",
    b":",
    b"\"",
    b"null",
    b"true",
    b"0",
    b"-1",
    b"1e309",
    b"18446744073709551616",
    b"\"version\":1,",
    b"\"\\u0000\"",
    b"\"\\ud800\"",
    b"{\"secs\":0,\"nanos\":0}",
];

/// One to eight random edits of `input`: flip a bit, set a byte, insert or
/// delete a run, copy a run elsewhere, or splice in a token.
pub fn mutate(input: &[u8], rng: &mut Rng, tokens: &[&[u8]]) -> Vec<u8> {
    let mut out = input.to_vec();
    for _ in 0..=rng.below(8) {
        let len = out.len();
        let pos = if len == 0 { 0 } else { rng.below(len) };
        match rng.below(6) {
            0 if len > 0 => out[pos] ^= 1 << rng.below(8),
            1 if len > 0 => out[pos] = u8::try_from(rng.below(256)).unwrap(),
            2 => {
                let n = rng.below(16) + 1;
                for _ in 0..n {
                    out.insert(pos, u8::try_from(rng.below(256)).unwrap());
                }
            }
            3 if len > 0 => {
                let end = (pos + rng.below(32) + 1).min(len);
                out.drain(pos..end);
            }
            4 if len > 0 => {
                let end = (pos + rng.below(64) + 1).min(len);
                let run = out[pos..end].to_vec();
                let to = rng.below(out.len() + 1);
                out.splice(to..to, run);
            }
            5 if !tokens.is_empty() => {
                let token = tokens[rng.below(tokens.len())];
                out.splice(pos..pos, token.iter().copied());
            }
            _ => {}
        }
    }
    out
}
