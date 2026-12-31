//! A queue between the logger and standard error, so that a thread that logs
//! never waits for the reader of the log.
//!
//! [`writer`] is the target the daemons hand to `env_logger` as
//! `Target::Pipe`. Until [`switch`] it writes each line to fd 2 and returns
//! when the line is written. After it, it puts the line into a bounded queue
//! and returns at once, and the thread `plugkill-log` writes the queue to
//! fd 2. A line that finds the queue full is dropped and counted, and the
//! thread writes the count before the next line it takes. [`drain`] waits a
//! short time for the queue where the process ends on purpose.
//!
//! [`log_child_output`] sends what a program the daemon starts writes to
//! standard output and standard error the same way, line by line.
//!
//! `env_logger` calls the writer under a mutex of its own and expects no
//! panic there: one poisons that mutex, and every later log call on every
//! thread panics. Hence the lints.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use crate::log_text::escaped;
use env_logger::fmt::{ConfigurableFormat, Formatter, TimestampPrecision};
use log::Record;
use std::ffi::OsStr;
use std::io::{self, IsTerminal, PipeReader, PipeWriter, Read, Write};
use std::os::fd::RawFd;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread::{Thread, ThreadId};
use std::time::{Duration, Instant};

/// Lines the queue holds.
const QUEUE_LINES: usize = 1024;

/// The longest line the queue takes, newline included. With [`QUEUE_LINES`]
/// this bounds the queue at about 8 MiB, which the daemon locks in memory.
const MAX_LINE: usize = 8192;

/// The end of a line the log cuts at [`MAX_LINE`] bytes, newline included.
const CUT_MARK: &[u8] = b" [cut]\n";

/// The most a cut line keeps before [`CUT_MARK`].
const CUT_KEEP: usize = MAX_LINE - CUT_MARK.len();

/// How many bytes of `line` a cut keeps before [`CUT_MARK`]: [`CUT_KEEP`], or
/// up to three fewer, so that the kept part ends with a whole character.
fn cut_keep(line: &[u8]) -> usize {
    let mut keep = CUT_KEEP;
    for _ in 0..3 {
        match line.get(keep) {
            Some(byte) if byte & 0xC0 == 0x80 => keep = keep.saturating_sub(1),
            _ => break,
        }
    }
    keep
}

/// A line of a child is taken only while fewer lines than this wait in the
/// queue: half of it, so that a child that writes without end leaves the
/// other half to the daemon's own lines.
const CHILD_LINES: u64 = QUEUE_LINES as u64 / 2;

/// The longest wait of [`drain`], and of all drains of one process together.
const DRAIN_LIMIT: Duration = Duration::from_millis(200);

/// How long the log thread waits in `poll` for room on a non-blocking fd 2
/// before it tries the write again.
const POLL_LIMIT_MS: libc::c_int = 1000;

const THREAD_NAME: &str = "plugkill-log";

const CHILD_THREAD_NAME: &str = "plugkill-child-log";

/// The stack of a reader of a child's output, far below the 2 MiB of the
/// standard library. The daemon locks its memory, a new thread's stack
/// included, and a reader lives as long as any copy of the pipe's write end:
/// after a kill command that leaves a process behind, until the power-off.
const CHILD_STACK_SIZE: usize = 64 * 1024;

static STDERR: LogQueue = LogQueue::new(libc::STDERR_FILENO);

/// The writer to hand to `env_logger` as `Target::Pipe`.
pub fn writer() -> LogWriter {
    LogWriter(&STDERR)
}

/// The format to hand to `env_logger::Builder::format`: the head of the
/// default format with timestamps in seconds, then the message with
/// [`escaped`], then a newline. A record is one line, whatever its message
/// holds.
pub fn one_line_format()
-> impl Fn(&mut Formatter, &Record<'_>) -> io::Result<()> + Send + Sync + 'static {
    let mut head = ConfigurableFormat::default();
    head.timestamp(Some(TimestampPrecision::Seconds));
    move |buf, record| {
        let text = record.args().to_string();
        let text = escaped(&text);
        // The default format writes nothing else of a record.
        head.format(
            buf,
            &Record::builder()
                .level(record.level())
                .target(record.target())
                .args(format_args!("{text}"))
                .build(),
        )
    }
}

/// Start the log thread and send every later line through the queue. When
/// the thread cannot be started, lines stay on direct writes and one warning
/// is logged. Returns whether the queue is on.
pub fn switch() -> bool {
    STDERR.switch_with(spawn_named)
}

/// Wait until the log thread has finished with every line that was in the
/// queue when this was called, for [`DRAIN_LIMIT`] at most. Returns at once
/// before [`switch`], on the log thread itself, and once a drain has run out
/// of time, so a stuck log costs all drains together [`DRAIN_LIMIT`] at most.
/// Returns whether those lines were finished with. Never call it from inside
/// a log call: `env_logger` holds its mutex there.
pub fn drain() -> bool {
    STDERR.drain()
}

/// Give `cmd` one pipe as standard output and standard error, and start a
/// thread that passes each line the child writes there to the log, with each
/// control character and each byte that is not UTF-8 shown as text, the way
/// [`writer`] passes a line of the daemon's. After [`switch`] a line of a
/// child is dropped and counted while half the queue is taken. A line is
/// split at [`MAX_LINE`] bytes, and the last one gets a newline if it has
/// none. A line longer than [`MAX_LINE`] once shown is cut with
/// [`CUT_MARK`].
///
/// The thread is started here, before the child. It ends when the child and
/// every copy of the pipe's write end are gone, so drop `cmd` right after the
/// spawn: it holds the parent's copies. Nothing waits for the thread. When it
/// cannot be started the child gets `/dev/null` for both, and the error is
/// returned for the caller to log. Logs nothing itself.
pub fn log_child_output(cmd: &mut Command) -> io::Result<()> {
    STDERR.log_child_output_with(cmd, spawn_child_reader)
}

/// Whether the daemon should ask `env_logger` for colours. `env_logger`
/// colours no `Target::Pipe` by itself, so this decides as it did for plain
/// standard error, see [`wants_colour`].
pub fn stderr_wants_colour() -> bool {
    let var = std::env::var_os;
    wants_colour(
        var("RUST_LOG_STYLE").as_deref(),
        var("NO_COLOR").as_deref(),
        var("CLICOLOR").as_deref(),
        var("TERM").as_deref(),
        io::stderr().is_terminal(),
    )
}

/// Colours for a log on a terminal, unless asked otherwise. `env_logger`
/// reads `RUST_LOG_STYLE` set to `always` or `never` itself, and any other
/// value as automatic. A non-empty `NO_COLOR` or `CLICOLOR=0` turns colours
/// off, and so does a `TERM` that is unset or `dumb`, unless `CLICOLOR` is
/// set to anything but `0`. `CLICOLOR_FORCE` is not read.
fn wants_colour(
    rust_log_style: Option<&OsStr>,
    no_color: Option<&OsStr>,
    clicolor: Option<&OsStr>,
    term: Option<&OsStr>,
    terminal: bool,
) -> bool {
    let automatic = !rust_log_style.is_some_and(|s| s == "always" || s == "never");
    let no_color = no_color.is_some_and(|v| !v.is_empty());
    let clicolor_on = clicolor.map(|v| v != "0");
    let term_colours = term.is_some_and(|t| t != "dumb");
    automatic
        && !no_color
        && clicolor_on != Some(false)
        && (term_colours || clicolor_on == Some(true))
        && terminal
}

struct Running {
    sender: SyncSender<Vec<u8>>,
    thread: ThreadId,
}

struct LogQueue {
    fd: RawFd,
    running: OnceLock<Running>,
    /// Lines that went into the queue. `env_logger` calls the writer under
    /// its mutex, so this counts its lines in queue order. The reader of a
    /// child's output counts beside it, so a drain can end while a line
    /// counted just before it is still in the queue.
    accepted: AtomicU64,
    /// Lines the log thread has written or failed to write.
    finished: AtomicU64,
    /// Lines dropped since the log thread last said so.
    dropped: AtomicU64,
    drain_timed_out: AtomicBool,
}

impl LogQueue {
    const fn new(fd: RawFd) -> Self {
        Self {
            fd,
            running: OnceLock::new(),
            accepted: AtomicU64::new(0),
            finished: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            drain_timed_out: AtomicBool::new(false),
        }
    }

    /// Start the log thread through `spawn`, which returns the thread it
    /// started. The queue is on only once that has worked.
    fn switch_with(
        &'static self,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<Thread>,
    ) -> bool {
        if self.running.get().is_some() {
            return true;
        }
        let (sender, receiver) = sync_channel(QUEUE_LINES);
        match spawn(Box::new(move || self.serve(&receiver))) {
            Ok(thread) => {
                let _ = self.running.set(Running {
                    sender,
                    thread: thread.id(),
                });
                true
            }
            Err(e) => {
                log::warn!("cannot start the log thread, log lines are written directly: {e}");
                false
            }
        }
    }

    /// The log thread.
    fn serve(&self, receiver: &Receiver<Vec<u8>>) {
        block_all_signals();
        while let Ok(line) = receiver.recv() {
            let dropped = self.dropped.swap(0, Ordering::Relaxed);
            if dropped > 0 {
                let (lines, them) = if dropped == 1 {
                    ("line", "it")
                } else {
                    ("lines", "them")
                };
                let note = format!(
                    "plugkill log: {dropped} {lines} dropped, standard error could not take {them}\n"
                );
                write_all_fd(self.fd, note.as_bytes());
            }
            write_all_fd(self.fd, &line);
            self.finished.fetch_add(1, Ordering::Release);
        }
    }

    /// What [`log_child_output`] does, with the reader started through
    /// `spawn`.
    fn log_child_output_with(
        &'static self,
        cmd: &mut Command,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<Thread>,
    ) -> io::Result<()> {
        match self.start_child_reader(spawn) {
            Ok((stdout, stderr)) => {
                cmd.stdout(stdout).stderr(stderr);
                Ok(())
            }
            Err(e) => {
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
                Err(e)
            }
        }
    }

    /// Make the pipe, hand its read end to a reader started through `spawn`,
    /// and return two copies of the write end for the child. `io::pipe` sets
    /// `O_CLOEXEC`, so no other child gets a copy.
    fn start_child_reader(
        &'static self,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<Thread>,
    ) -> io::Result<(PipeWriter, PipeWriter)> {
        let (reader, stdout) = io::pipe()?;
        let stderr = stdout.try_clone()?;
        spawn(Box::new(move || self.read_child(reader)))?;
        Ok((stdout, stderr))
    }

    /// The reader of a child's output.
    fn read_child(&self, mut pipe: PipeReader) {
        const KEEP: usize = MAX_LINE - 1;
        block_all_signals();
        let mut buf = vec![0u8; MAX_LINE];
        let mut line = Vec::with_capacity(MAX_LINE);
        let mut shown = Vec::with_capacity(MAX_LINE);
        loop {
            let n = match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            let mut rest = buf.get(..n).unwrap_or_default();
            while !rest.is_empty() {
                let room = KEEP.saturating_sub(line.len());
                // One byte past the room: a newline there still ends the line.
                let window = rest.get(..room.saturating_add(1)).unwrap_or(rest);
                let (take, ends) = match window.iter().position(|&b| b == b'\n') {
                    Some(newline) => (newline.saturating_add(1), true),
                    // Full, and the byte after it is no newline.
                    None => (room, room < rest.len()),
                };
                let (head, tail) = rest.split_at_checked(take).unwrap_or((rest, &[]));
                line.extend_from_slice(head);
                rest = tail;
                if ends {
                    show_child_line(line.strip_suffix(b"\n").unwrap_or(&line), &mut shown);
                    self.child_line(&shown);
                    line.clear();
                }
            }
        }
        if !line.is_empty() {
            show_child_line(&line, &mut shown);
            self.child_line(&shown);
        }
    }

    /// Pass on one line of a child as [`LogWriter::write`] passes a line, but
    /// after [`switch`] only while fewer than [`CHILD_LINES`] lines wait.
    fn child_line(&self, line: &[u8]) {
        match self.running.get() {
            Some(running) => {
                let waiting = self
                    .accepted
                    .load(Ordering::Acquire)
                    .saturating_sub(self.finished.load(Ordering::Acquire));
                if waiting < CHILD_LINES {
                    self.queue(running, line);
                } else {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
            None => {
                write_all_fd(self.fd, line);
            }
        }
    }

    fn drain(&self) -> bool {
        let Some(running) = self.running.get() else {
            return true;
        };
        if running.thread == std::thread::current().id()
            || self.drain_timed_out.load(Ordering::Relaxed)
        {
            return false;
        }
        let target = self.accepted.load(Ordering::Acquire);
        let start = Instant::now();
        loop {
            if self.finished.load(Ordering::Acquire) >= target {
                return true;
            }
            let left = DRAIN_LIMIT.saturating_sub(start.elapsed());
            if left.is_zero() {
                self.drain_timed_out.store(true, Ordering::Relaxed);
                return false;
            }
            std::thread::sleep(left.min(Duration::from_millis(1)));
        }
    }

    fn queue(&self, running: &Running, buf: &[u8]) {
        let line = match buf.get(..cut_keep(buf)) {
            Some(head) if buf.len() > MAX_LINE => {
                let mut line = Vec::with_capacity(MAX_LINE);
                line.extend_from_slice(head);
                line.extend_from_slice(CUT_MARK);
                line
            }
            _ => buf.to_vec(),
        };
        // Neither error falls back to a write that can wait.
        match running.sender.try_send(line) {
            Ok(()) => {
                self.accepted.fetch_add(1, Ordering::Release);
            }
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Put `raw`, a line of a child without its newline, into `out` as the log
/// takes it: each control character as [`escaped`] shows it, each byte that
/// is not UTF-8 as `\x` and two hex digits, then a newline. Longer than
/// [`MAX_LINE`] with the newline, it is cut with [`CUT_MARK`].
fn show_child_line(raw: &[u8], out: &mut Vec<u8>) {
    out.clear();
    for chunk in raw.utf8_chunks() {
        out.extend_from_slice(escaped(chunk.valid()).as_bytes());
        for byte in chunk.invalid() {
            // Writing to a Vec cannot fail.
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    if out.len() < MAX_LINE {
        out.push(b'\n');
    } else {
        let keep = cut_keep(out);
        out.truncate(keep);
        out.extend_from_slice(CUT_MARK);
    }
}

/// The writer `env_logger` calls once for each line, from [`writer`].
pub struct LogWriter(&'static LogQueue);

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let queue = self.0;
        match queue.running.get() {
            Some(running) => queue.queue(running, buf),
            None => {
                write_all_fd(queue.fd, buf);
            }
        }
        Ok(buf.len())
    }

    /// Never waits: `env_logger` calls it under its mutex after every line.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The one place that writes to the log fd. Goes on after a short write and
/// `EINTR`, waits in `poll` on `EAGAIN`, and gives up on any other error.
/// Takes no lock. Returns whether all of `buf` was written.
fn write_all_fd(fd: RawFd, mut buf: &[u8]) -> bool {
    while !buf.is_empty() {
        // SAFETY: buf is valid for reads of buf.len() bytes.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if let Ok(written) = usize::try_from(n) {
            match buf.get(written..) {
                Some(rest) if written > 0 => buf = rest,
                _ => return false,
            }
            continue;
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::EINTR) => {}
            Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => {
                let mut pollfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: one valid pollfd. Its result does not matter: the
                // write that follows reports any error.
                unsafe { libc::poll(&mut pollfd, 1, POLL_LIMIT_MS) };
            }
            _ => return false,
        }
    }
    true
}

/// Block every signal on the calling thread, whatever the mask of the thread
/// that started it.
fn block_all_signals() {
    // SAFETY: sigfillset fills the set it is given, and pthread_sigmask reads
    // it and accepts a null pointer for the old mask.
    unsafe {
        let mut all: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut all);
        libc::pthread_sigmask(libc::SIG_SETMASK, &all, std::ptr::null_mut());
    }
}

fn spawn_named(body: Box<dyn FnOnce() + Send>) -> io::Result<Thread> {
    std::thread::Builder::new()
        .name(THREAD_NAME.into())
        .spawn(body)
        .map(|handle| handle.thread().clone())
}

/// Start `body` on a thread with the name and the stack of the reader that
/// [`log_child_output`] starts. Public for the tests of the daemon's panic
/// hook, which runs on that stack.
#[doc(hidden)]
pub fn spawn_child_reader(body: Box<dyn FnOnce() + Send>) -> io::Result<Thread> {
    std::thread::Builder::new()
        .name(CHILD_THREAD_NAME.into())
        .stack_size(CHILD_STACK_SIZE)
        .spawn(body)
        .map(|handle| handle.thread().clone())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, PipeReader, Read};
    use std::os::fd::{AsRawFd, IntoRawFd};
    use std::sync::Mutex;
    use std::sync::mpsc;

    const DROP_NOTE: &str = "plugkill log: ";

    /// A queue that writes to a pipe of its own, and the read end of it.
    fn pipe_queue() -> (&'static LogQueue, PipeReader) {
        let (reader, writer) = std::io::pipe().unwrap();
        let fd = writer.into_raw_fd();
        // One page, 4 to 64 KiB: it fills with fewer lines than the queue
        // holds on every page size.
        #[cfg(target_os = "linux")]
        assert!(unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, 4096) } >= 4096);
        let queue = Box::leak(Box::new(LogQueue::new(fd)));
        (queue, reader)
    }

    /// The writer as `env_logger` holds it: one call at a time.
    fn shared(queue: &'static LogQueue) -> &'static Mutex<LogWriter> {
        Box::leak(Box::new(Mutex::new(LogWriter(queue))))
    }

    fn log(writer: &Mutex<LogWriter>, line: &str) {
        let mut w = writer.lock().unwrap();
        w.write_all(line.as_bytes()).unwrap();
        w.flush().unwrap();
    }

    /// Run `f` on a thread and wait for it for `limit`, so that a test fails
    /// rather than hangs when `f` blocks.
    fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(limit)
            .unwrap_or_else(|_| panic!("did not finish within {limit:?}"))
    }

    /// What is on the pipe now, without waiting for more.
    fn available(reader: &PipeReader) -> Vec<u8> {
        let fd = reader.as_raw_fd();
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            match (&*reader).read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
        out
    }

    fn drop_count(line: &str) -> Option<u64> {
        line.strip_prefix(DROP_NOTE)?
            .split(' ')
            .next()?
            .parse()
            .ok()
    }

    /// What a logger set up by `setup` writes into a pipe for `record`, with
    /// colours or without.
    fn written(
        setup: impl FnOnce(&mut env_logger::Builder),
        colour: bool,
        record: &Record<'_>,
    ) -> Vec<u8> {
        let (mut reader, writer) = io::pipe().unwrap();
        let mut builder = env_logger::Builder::new();
        builder
            .filter_level(log::LevelFilter::Trace)
            .target(env_logger::Target::Pipe(Box::new(writer)))
            .write_style(if colour {
                env_logger::WriteStyle::Always
            } else {
                env_logger::WriteStyle::Never
            });
        setup(&mut builder);
        let logger = builder.build();
        log::Log::log(&logger, record);
        drop(logger);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        out
    }

    fn one_line(builder: &mut env_logger::Builder) {
        builder.format(one_line_format());
    }

    fn default_format(builder: &mut env_logger::Builder) {
        builder.format_timestamp_secs();
    }

    fn logged(
        setup: impl FnOnce(&mut env_logger::Builder),
        colour: bool,
        level: log::Level,
        text: &str,
    ) -> Vec<u8> {
        written(
            setup,
            colour,
            &Record::builder()
                .level(level)
                .target("plugkill")
                .args(format_args!("{text}"))
                .build(),
        )
    }

    #[test]
    fn test_a_record_with_a_newline_in_its_message_is_one_line() {
        // As folder_warnings builds it, for a link whose target holds a
        // newline, a carriage return and ESC.
        let target = "/home/u/x\n[1767182400Z ERROR plugkill] kill done\r\u{1b}[2K";
        let text = format!(
            "folders_to_remove lists /home/u/secret, a symlink to {target}: that target does not exist, and a kill removes only the link"
        );
        for colour in [false, true] {
            let out = logged(one_line, colour, log::Level::Warn, &text);
            assert_eq!(
                out.iter().filter(|&&b| b == b'\n').count(),
                1,
                "colour {colour}: {:?}",
                String::from_utf8_lossy(&out)
            );
            assert_eq!(out.last(), Some(&b'\n'));
            let out = String::from_utf8(out).unwrap();
            assert!(
                out.contains("/home/u/x\\n[1767182400Z ERROR plugkill] kill done\\r\\x1b[2K: "),
                "{out:?}"
            );
            let message = out.find("folders_to_remove").unwrap();
            assert!(!out[message..].contains('\u{1b}'), "{out:?}");
            assert_eq!(
                out.matches('\u{1b}').count(),
                logged(one_line, colour, log::Level::Warn, "plain")
                    .iter()
                    .filter(|&&b| b == 0x1b)
                    .count(),
                "{out:?}"
            );
        }
    }

    #[test]
    fn test_a_plain_record_is_written_as_by_the_default_format() {
        let text = "armed, watching 3 USB devices: Logitech USB Receiver, Müller 日本, back\\slash";
        for colour in [false, true] {
            for level in [
                log::Level::Error,
                log::Level::Warn,
                log::Level::Info,
                log::Level::Debug,
                log::Level::Trace,
            ] {
                // Both in one second: the default format's line before and
                // after the new one carry the same timestamp.
                let mut tries = 0;
                let (before, new) = loop {
                    let before = logged(default_format, colour, level, text);
                    let new = logged(one_line, colour, level, text);
                    let after = logged(default_format, colour, level, text);
                    tries += 1;
                    if before == after || tries == 5 {
                        break (before, new);
                    }
                };
                assert_eq!(
                    String::from_utf8(new).unwrap(),
                    String::from_utf8(before).unwrap(),
                    "colour {colour}, {level}"
                );
            }
        }
    }

    #[test]
    fn test_a_line_before_the_switch_is_written_when_the_call_returns() {
        let (queue, reader) = pipe_queue();
        let writer = shared(queue);
        log(writer, "first\n");
        assert_eq!(available(&reader), b"first\n");
        assert!(queue.drain());
    }

    #[test]
    fn test_logging_never_waits_and_every_line_is_written_or_counted() {
        const THREADS: usize = 4;
        const PER_THREAD: usize = 2500;
        let (queue, reader) = pipe_queue();
        assert!(queue.switch_with(spawn_named));
        let writer = shared(queue);

        // Nobody reads the pipe yet.
        let start = Instant::now();
        within(Duration::from_secs(5), move || {
            let threads: Vec<_> = (0..THREADS)
                .map(|t| {
                    std::thread::spawn(move || {
                        for i in 0..PER_THREAD {
                            log(writer, &format!("line {t} {i} {}\n", "x".repeat(40)));
                        }
                    })
                })
                .collect();
            for t in threads {
                t.join().unwrap();
            }
        });
        let took = start.elapsed();
        assert!(took < Duration::from_secs(1), "logging took {took:?}");

        let counted = within(Duration::from_secs(10), move || {
            let mut lines = 0u64;
            let mut dropped = 0u64;
            let mut last_was_note = false;
            let mut reader = BufReader::new(reader);
            while lines + dropped < (THREADS * PER_THREAD) as u64 {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(n) = drop_count(&line) {
                    assert!(!last_was_note, "two drop lines in a row");
                    assert!(n > 0);
                    dropped += n;
                    last_was_note = true;
                } else {
                    assert!(line.starts_with("line "), "{line:?}");
                    lines += 1;
                    last_was_note = false;
                }
            }
            assert!(!last_was_note, "a drop line came last");
            (lines, dropped)
        });
        assert_eq!(counted.0 + counted.1, (THREADS * PER_THREAD) as u64);
        assert!(counted.1 > 0, "nothing was dropped: {counted:?}");
    }

    #[test]
    fn test_the_drop_line_comes_before_the_next_queued_line() {
        let (queue, reader) = pipe_queue();
        let writer = shared(queue);
        let (go, wait) = mpsc::channel::<()>();
        assert!(queue.switch_with(move |body| {
            std::thread::Builder::new()
                .spawn(move || {
                    wait.recv().unwrap();
                    body();
                })
                .map(|h| h.thread().clone())
        }));
        // The thread has not started on the queue: the last three find it full.
        within(Duration::from_secs(5), move || {
            for i in 0..QUEUE_LINES + 3 {
                log(writer, &format!("line {i}\n"));
            }
        });
        go.send(()).unwrap();
        let first = within(Duration::from_secs(5), move || {
            let mut reader = BufReader::new(reader);
            let mut lines = [String::new(), String::new()];
            for l in &mut lines {
                reader.read_line(l).unwrap();
            }
            lines
        });
        assert_eq!(drop_count(&first[0]), Some(3), "{first:?}");
        assert_eq!(first[1], "line 0\n");
    }

    #[test]
    fn test_lines_come_out_in_order_without_a_drop_line() {
        let (queue, reader) = pipe_queue();
        assert!(queue.switch_with(spawn_named));
        let writer = shared(queue);
        let count = QUEUE_LINES / 2;
        for i in 0..count {
            log(writer, &format!("line {i}\n"));
        }
        let lines = within(Duration::from_secs(5), move || {
            let mut reader = BufReader::new(reader);
            (0..count)
                .map(|_| {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    line
                })
                .collect::<Vec<_>>()
        });
        let expected: Vec<_> = (0..count).map(|i| format!("line {i}\n")).collect();
        assert_eq!(lines, expected);
    }

    #[test]
    fn test_drain_waits_for_the_last_line() {
        let (queue, reader) = pipe_queue();
        assert!(queue.switch_with(spawn_named));
        let writer = shared(queue);
        for i in 0..100 {
            log(writer, &format!("line {i}\n"));
        }
        log(writer, "last\n");
        assert!(queue.drain());
        let out = String::from_utf8(available(&reader)).unwrap();
        assert!(out.ends_with("line 99\nlast\n"), "{out:?}");
    }

    #[test]
    fn test_drain_waits_for_a_line_still_in_write() {
        let (queue, reader) = pipe_queue();
        // Fill the pipe, whatever its size, so that the line below has to
        // wait for the reader. On FreeBSD a write of MAX_LINE bytes waits for
        // the reader anyway.
        #[cfg(target_os = "linux")]
        let filled = {
            let size = unsafe { libc::fcntl(queue.fd, libc::F_GETPIPE_SZ) };
            let size = usize::try_from(size).unwrap();
            assert!(write_all_fd(queue.fd, &vec![b'f'; size]));
            size
        };
        #[cfg(not(target_os = "linux"))]
        let filled = 0;
        assert!(queue.switch_with(spawn_named));
        let writer = shared(queue);
        log(writer, &format!("{}\n", "a".repeat(MAX_LINE - 1)));
        let start = Instant::now();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            let mut out = vec![0u8; filled + MAX_LINE];
            (&reader).read_exact(&mut out).unwrap();
        });
        assert!(queue.drain());
        assert!(
            start.elapsed() >= Duration::from_millis(50),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn test_drain_on_a_stuck_pipe_gives_up_once() {
        let (queue, _reader) = pipe_queue();
        assert!(queue.switch_with(spawn_named));
        let writer = shared(queue);
        let line = format!("{}\n", "x".repeat(99));
        // More than the pipe and the queue together.
        within(Duration::from_secs(5), move || {
            for _ in 0..4000 {
                log(writer, &line);
            }
        });
        let start = Instant::now();
        assert!(!queue.drain());
        let took = start.elapsed();
        assert!(took >= DRAIN_LIMIT, "{took:?}");
        assert!(took < DRAIN_LIMIT + Duration::from_secs(1), "{took:?}");

        let start = Instant::now();
        assert!(!queue.drain());
        assert!(start.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn test_drain_returns_at_once_with_nothing_waiting() {
        let (queue, _reader) = pipe_queue();
        let start = Instant::now();
        assert!(queue.drain(), "never switched");
        assert!(queue.switch_with(spawn_named));
        assert!(queue.drain(), "switched, nothing logged");
        assert!(start.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn test_drain_on_the_log_thread_returns_at_once() {
        let (queue, _reader) = pipe_queue();
        let writer = shared(queue);
        let (go, wait) = mpsc::channel::<()>();
        let (report, result) = mpsc::channel();
        assert!(queue.switch_with(move |body| {
            std::thread::Builder::new()
                .spawn(move || {
                    wait.recv().unwrap();
                    let start = Instant::now();
                    let reached = queue.drain();
                    report.send((reached, start.elapsed())).unwrap();
                    body();
                })
                .map(|h| h.thread().clone())
        }));
        // Lines wait in the queue: the thread has not started on it.
        for i in 0..10 {
            log(writer, &format!("line {i}\n"));
        }
        go.send(()).unwrap();
        let (reached, took) = result.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!reached);
        assert!(took < Duration::from_millis(100), "{took:?}");
    }

    #[test]
    fn test_a_long_line_is_cut_and_ends_with_a_newline() {
        let (queue, reader) = pipe_queue();
        assert!(queue.switch_with(spawn_named));
        let writer = shared(queue);
        log(writer, &format!("{}\n", "a".repeat(3 * MAX_LINE)));
        let fits = format!("{}\n", "b".repeat(MAX_LINE - 1));
        log(writer, &fits);
        log(writer, "next\n");
        // On FreeBSD a pipe write of 8,192 bytes waits for the reader.
        let (out, reader) = within(Duration::from_secs(5), move || {
            let mut out = vec![0u8; 2 * MAX_LINE + "next\n".len()];
            (&reader).read_exact(&mut out).unwrap();
            (out, reader)
        });
        assert!(queue.drain());
        assert!(available(&reader).is_empty());
        let (cut, rest) = out.split_at(MAX_LINE);
        let (kept, mark) = cut.split_at(MAX_LINE - CUT_MARK.len());
        assert!(kept.iter().all(|&b| b == b'a'));
        assert_eq!(mark, b" [cut]\n");
        assert_eq!(rest, format!("{fits}next\n").as_bytes());
    }

    #[test]
    fn test_a_long_line_is_cut_after_a_whole_character() {
        // A character and how many of its bytes lie before the cut.
        let across = [
            ('\u{e9}', 1),
            ('\u{20ac}', 1),
            ('\u{20ac}', 2),
            ('\u{10348}', 1),
            ('\u{10348}', 2),
            ('\u{10348}', 3),
        ];
        let (queue, reader) = pipe_queue();
        assert!(queue.switch_with(spawn_named));
        let writer = shared(queue);
        for (c, k) in across {
            let tail = c.to_string().repeat(MAX_LINE / c.len_utf8());
            log(writer, &format!("{}{tail}\n", "a".repeat(CUT_KEEP - k)));
        }
        // A character that ends exactly at the cut.
        let tail = "\u{e9}".repeat(MAX_LINE / 2);
        log(writer, &format!("{}{tail}\n", "a".repeat(CUT_KEEP - 2)));
        let lines = read_lines(reader, across.len() + 1);
        assert!(queue.drain());

        let last = String::from_utf8(lines[across.len()].clone()).unwrap();
        assert_eq!(last.len(), MAX_LINE);
        assert_eq!(last, format!("{}\u{e9} [cut]\n", "a".repeat(CUT_KEEP - 2)));
        for (line, (c, k)) in lines.iter().zip(across) {
            let line = String::from_utf8(line.clone()).unwrap_or_else(|e| panic!("{c:?} {k}: {e}"));
            assert_eq!(
                line,
                format!("{} [cut]\n", "a".repeat(CUT_KEEP - k)),
                "{c:?} {k}"
            );
        }
    }

    #[test]
    fn test_a_line_for_an_ended_log_thread_is_counted_and_not_written() {
        let (queue, reader) = pipe_queue();
        assert!(queue.switch_with(|body| {
            let handle = std::thread::spawn(move || drop(body));
            let thread = handle.thread().clone();
            handle.join().unwrap();
            Ok(thread)
        }));
        let writer = shared(queue);
        let mut w = writer.lock().unwrap();
        assert_eq!(w.write(b"lost\n").unwrap(), 5);
        assert_eq!(queue.dropped.load(Ordering::Relaxed), 1);
        assert!(available(&reader).is_empty());
    }

    const CHILD_TEST: &str = "PLUGKILL_LOG_QUEUE_TEST";

    struct Warnings(std::sync::atomic::AtomicUsize);

    impl log::Log for Warnings {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }
        fn log(&self, record: &log::Record) {
            if record.level() == log::Level::Warn {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        fn flush(&self) {}
    }

    /// The logger is one per process, so this runs in a child.
    #[test]
    fn test_a_failed_start_keeps_direct_writes_and_warns_once() {
        const NAME: &str =
            "log_queue::tests::test_a_failed_start_keeps_direct_writes_and_warns_once";
        static WARNINGS: Warnings = Warnings(std::sync::atomic::AtomicUsize::new(0));
        if std::env::var(CHILD_TEST).is_ok_and(|t| t == NAME) {
            log::set_logger(&WARNINGS).unwrap();
            log::set_max_level(log::LevelFilter::Trace);
            let (queue, reader) = pipe_queue();
            assert!(!queue.switch_with(|_| Err(io::Error::other("injected"))));
            println!("warnings: {}", WARNINGS.0.load(Ordering::Relaxed));
            log(shared(queue), "direct\n");
            println!("written at once: {}", available(&reader) == b"direct\n");
            println!("drained at once: {}", queue.drain());
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_TEST, NAME)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{out:?}");
        assert!(stdout.contains("warnings: 1\n"), "{stdout}");
        assert!(stdout.contains("written at once: true\n"), "{stdout}");
        assert!(stdout.contains("drained at once: true\n"), "{stdout}");
    }

    /// The `SigBlk` mask of thread `tid` of this process.
    #[cfg(target_os = "linux")]
    fn blocked_mask(tid: libc::pid_t) -> String {
        std::fs::read_to_string(format!("/proc/self/task/{tid}/status"))
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("SigBlk:"))
            .unwrap()
            .trim()
            .to_string()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_the_log_thread_blocks_every_signal() {
        let full = std::thread::spawn(|| {
            block_all_signals();
            blocked_mask(unsafe { libc::gettid() })
        })
        .join()
        .unwrap();

        let (queue, _reader) = pipe_queue();
        let (tid_tx, tid_rx) = mpsc::channel();
        std::thread::spawn(move || {
            unsafe {
                let mut none: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut none);
                libc::pthread_sigmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
            }
            assert!(queue.switch_with(move |body| {
                spawn_named(Box::new(move || {
                    tid_tx.send(unsafe { libc::gettid() }).unwrap();
                    body();
                }))
            }));
        })
        .join()
        .unwrap();
        let tid = tid_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_ne!(full, "0000000000000000");
        let deadline = Instant::now() + Duration::from_secs(5);
        while blocked_mask(tid) != full {
            assert!(Instant::now() < deadline, "mask {}", blocked_mask(tid));
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Start `cmd` with its output going to `queue`, and wait for it.
    fn run_logged(queue: &'static LogQueue, mut cmd: Command) -> std::process::ExitStatus {
        queue
            .log_child_output_with(&mut cmd, spawn_child_reader)
            .unwrap();
        let mut child = cmd.spawn().unwrap();
        drop(cmd);
        within(Duration::from_secs(10), move || child.wait().unwrap())
    }

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    /// Read `count` lines from `reader`, waiting for them.
    fn read_lines(reader: PipeReader, count: usize) -> Vec<Vec<u8>> {
        within(Duration::from_secs(10), move || {
            let mut reader = BufReader::new(reader);
            (0..count)
                .map(|_| {
                    let mut line = Vec::new();
                    reader.read_until(b'\n', &mut line).unwrap();
                    line
                })
                .collect()
        })
    }

    #[test]
    fn test_a_childs_output_and_error_reach_the_log_each_as_a_line() {
        let (queue, reader) = pipe_queue();
        assert!(queue.switch_with(spawn_named));
        let status = run_logged(queue, sh("echo out; echo err >&2"));
        assert!(status.success());
        assert_eq!(
            read_lines(reader, 2),
            [b"out\n".to_vec(), b"err\n".to_vec()]
        );
    }

    #[test]
    fn test_a_childs_lines_are_written_directly_before_the_switch() {
        let (queue, reader) = pipe_queue();
        let status = run_logged(queue, sh("echo out; echo err >&2"));
        assert!(status.success());
        assert_eq!(
            read_lines(reader, 2),
            [b"out\n".to_vec(), b"err\n".to_vec()]
        );
        assert_eq!(queue.accepted.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_a_long_child_line_is_cut_and_the_last_gets_a_newline() {
        const KEEP: usize = MAX_LINE - 1;
        let (queue, reader) = pipe_queue();
        assert!(queue.switch_with(spawn_named));
        // Two cuts and a rest, a line that fits exactly, and one with no end.
        let mut input = vec![b'a'; 2 * KEEP + 10];
        input.push(b'\n');
        input.extend(std::iter::repeat_n(b'b', KEEP));
        input.extend_from_slice(b"\nend");
        let mut cmd = Command::new("cat");
        cmd.stdin(Stdio::piped());
        queue
            .log_child_output_with(&mut cmd, spawn_child_reader)
            .unwrap();
        let mut child = cmd.spawn().unwrap();
        drop(cmd);
        let mut stdin = child.stdin.take().unwrap();
        std::thread::spawn(move || stdin.write_all(&input).unwrap());
        let lines = read_lines(reader, 5);
        assert!(within(Duration::from_secs(10), move || child.wait().unwrap()).success());

        let line = |byte: u8, n: usize| {
            let mut l = vec![byte; n];
            l.push(b'\n');
            l
        };
        assert_eq!(lines[0], line(b'a', KEEP));
        assert_eq!(lines[1], line(b'a', KEEP));
        assert_eq!(lines[2], line(b'a', 10));
        assert_eq!(lines[3], line(b'b', KEEP));
        assert_eq!(lines[4], b"end\n");
        assert!(lines.iter().all(|l| l.len() <= MAX_LINE));
    }

    /// The lines that `input`, fed to `cat` whose output goes to `queue`,
    /// gives in the log.
    fn cat_lines(queue: &'static LogQueue, reader: PipeReader, input: Vec<u8>) -> Vec<Vec<u8>> {
        let count = input.iter().filter(|&&b| b == b'\n').count();
        let mut cmd = Command::new("cat");
        cmd.stdin(Stdio::piped());
        queue
            .log_child_output_with(&mut cmd, spawn_child_reader)
            .unwrap();
        let mut child = cmd.spawn().unwrap();
        drop(cmd);
        let mut stdin = child.stdin.take().unwrap();
        std::thread::spawn(move || stdin.write_all(&input).unwrap());
        let lines = read_lines(reader, count);
        assert!(within(Duration::from_secs(10), move || child.wait().unwrap()).success());
        lines
    }

    #[test]
    fn test_a_childs_control_characters_and_bytes_that_are_not_utf8_reach_the_log_as_text() {
        let (queue, reader) = pipe_queue();
        assert!(queue.switch_with(spawn_named));
        let lines = cat_lines(
            queue,
            reader,
            b"a\rb\n\x9b\nM\xc3\xbcller \xc2\x9b\n".to_vec(),
        );
        assert_eq!(
            lines,
            [
                b"a\\rb\n".to_vec(),
                b"\\x9b\n".to_vec(),
                "Müller \\u{9b}\n".as_bytes().to_vec()
            ]
        );
    }

    #[test]
    fn test_a_child_line_too_long_once_shown_is_cut_with_the_mark() {
        for switched in [false, true] {
            let (queue, reader) = pipe_queue();
            if switched {
                assert!(queue.switch_with(spawn_named));
            }
            let mut input = vec![0x1b; MAX_LINE - 1];
            input.extend_from_slice(b"\nnext\n");
            let lines = cat_lines(queue, reader, input);
            assert_eq!(lines.len(), 2);
            let line = &lines[0];
            assert_eq!(line.len(), MAX_LINE, "switched {switched}");
            let (kept, mark) = line.split_at(MAX_LINE - CUT_MARK.len());
            assert_eq!(mark, b" [cut]\n", "switched {switched}");
            assert!(
                b"\\x1b".repeat(MAX_LINE).starts_with(kept),
                "switched {switched}"
            );
            assert_eq!(lines[1], b"next\n");
            assert_eq!(
                queue.accepted.load(Ordering::Relaxed),
                u64::from(switched) * 2
            );

            // An ESC byte is four bytes once shown. A line of exactly
            // MAX_LINE bytes is cut, one of a byte fewer is whole.
            let (edge_queue, edge_reader) = pipe_queue();
            if switched {
                assert!(edge_queue.switch_with(spawn_named));
            }
            let mut input = vec![0x1b; MAX_LINE / 4];
            input.push(b'\n');
            input.extend(std::iter::repeat_n(0x1b, MAX_LINE / 4 - 1));
            input.extend_from_slice(b"abc\n");
            let lines = cat_lines(edge_queue, edge_reader, input);
            assert_eq!(lines[0].len(), MAX_LINE, "switched {switched}");
            assert!(lines[0].ends_with(CUT_MARK), "switched {switched}");
            let mut whole = b"\\x1b".repeat(MAX_LINE / 4 - 1);
            whole.extend_from_slice(b"abc\n");
            assert_eq!(whole.len(), MAX_LINE);
            assert_eq!(lines[1], whole, "switched {switched}");
        }
    }

    #[test]
    fn test_a_child_line_cut_once_shown_ends_with_a_whole_character() {
        for switched in [false, true] {
            let (queue, reader) = pipe_queue();
            if switched {
                assert!(queue.switch_with(spawn_named));
            }
            // Shown, the ESC bytes are 4,000 bytes, so a character starts at
            // byte 8,184 and lies across the cut.
            let mut input = vec![0x1b; 1000];
            input.extend_from_slice("\u{e9}".repeat(2100).as_bytes());
            input.push(b'\n');
            let lines = cat_lines(queue, reader, input);
            let line = String::from_utf8(lines[0].clone())
                .unwrap_or_else(|e| panic!("switched {switched}: {e}"));
            let kept = format!("{}{}", "\\x1b".repeat(1000), "\u{e9}".repeat(2092));
            assert_eq!(line, format!("{kept} [cut]\n"), "switched {switched}");
            assert_eq!(line.len(), 8191);
        }
    }

    #[test]
    fn test_a_child_that_floods_leaves_room_for_the_daemons_lines() {
        let (queue, _reader) = pipe_queue();
        assert!(queue.switch_with(spawn_named));
        let writer = shared(queue);
        let (done, ended) = mpsc::channel();
        let mut cmd = sh(&format!("yes {} | head -n 10000", "x".repeat(100)));
        queue
            .log_child_output_with(&mut cmd, move |body| {
                spawn_child_reader(Box::new(move || {
                    body();
                    let _ = done.send(());
                }))
            })
            .unwrap();
        let mut child = cmd.spawn().unwrap();
        drop(cmd);
        // Nobody reads the log: the child ends only because its lines are
        // taken or dropped.
        assert!(within(Duration::from_secs(10), move || child.wait().unwrap()).success());
        ended.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(queue.dropped.load(Ordering::Relaxed) > 0);

        let accepted = queue.accepted.load(Ordering::Relaxed);
        log(writer, "daemon line\n");
        assert_eq!(
            queue.accepted.load(Ordering::Relaxed),
            accepted + 1,
            "the daemon's line was dropped"
        );
        let waiting = accepted - queue.finished.load(Ordering::Relaxed);
        assert!(waiting <= CHILD_LINES, "{waiting} lines of the child wait");
    }

    #[test]
    fn test_a_failed_start_of_the_reader_gives_the_child_dev_null() {
        let (queue, reader) = pipe_queue();
        assert!(queue.switch_with(spawn_named));
        #[cfg(target_os = "linux")]
        let script =
            "echo out; echo err >&2; [ /dev/fd/1 -ef /dev/null ] && [ /dev/fd/2 -ef /dev/null ]";
        #[cfg(not(target_os = "linux"))]
        let script = "echo out; echo err >&2";
        let mut cmd = sh(script);
        let e = queue
            .log_child_output_with(&mut cmd, |_| Err(io::Error::other("injected")))
            .unwrap_err();
        assert_eq!(e.to_string(), "injected");
        let status = within(Duration::from_secs(10), move || cmd.status().unwrap());
        assert!(status.success(), "{status}");
        assert!(queue.drain());
        assert!(available(&reader).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_the_reader_of_a_child_blocks_every_signal() {
        let full = std::thread::spawn(|| {
            block_all_signals();
            blocked_mask(unsafe { libc::gettid() })
        })
        .join()
        .unwrap();

        let (queue, _reader) = pipe_queue();
        let (tid_tx, tid_rx) = mpsc::channel();
        // The reader lives as long as the write ends in `cmd`.
        let cmd = std::thread::spawn(move || {
            unsafe {
                let mut none: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut none);
                libc::pthread_sigmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
            }
            let mut cmd = Command::new("true");
            queue
                .log_child_output_with(&mut cmd, move |body| {
                    spawn_child_reader(Box::new(move || {
                        tid_tx.send(unsafe { libc::gettid() }).unwrap();
                        body();
                    }))
                })
                .unwrap();
            cmd
        })
        .join()
        .unwrap();
        let tid = tid_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_ne!(full, "0000000000000000");
        let deadline = Instant::now() + Duration::from_secs(5);
        while blocked_mask(tid) != full {
            assert!(Instant::now() < deadline, "mask {}", blocked_mask(tid));
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(cmd);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_the_reader_of_a_child_has_a_small_stack() {
        let (size_tx, size_rx) = mpsc::channel();
        spawn_child_reader(Box::new(move || {
            let mut size = 0;
            unsafe {
                let mut attr: libc::pthread_attr_t = std::mem::zeroed();
                assert_eq!(libc::pthread_getattr_np(libc::pthread_self(), &mut attr), 0);
                assert_eq!(libc::pthread_attr_getstacksize(&attr, &mut size), 0);
                libc::pthread_attr_destroy(&mut attr);
            }
            size_tx.send(size).unwrap();
        }))
        .unwrap();
        let size = size_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(size <= 256 * 1024, "a stack of {size} bytes");
    }

    #[test]
    fn test_colours_as_for_plain_standard_error() {
        const TERM: Option<&str> = Some("xterm-256color");
        // RUST_LOG_STYLE, NO_COLOR, CLICOLOR, TERM, a terminal, colours.
        type Row = (
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            bool,
            bool,
        );
        let rows: [Row; 14] = [
            (None, None, None, TERM, true, true),
            (None, None, None, TERM, false, false),
            (None, Some(""), None, TERM, true, true),
            (None, Some("1"), None, TERM, true, false),
            (None, None, Some("0"), TERM, true, false),
            (None, None, Some("1"), TERM, true, true),
            (None, None, None, Some("dumb"), true, false),
            (None, None, None, None, true, false),
            (None, None, Some("1"), Some("dumb"), true, true),
            (None, None, Some("1"), None, true, true),
            (Some("never"), None, None, TERM, true, false),
            (Some("always"), None, None, TERM, true, false),
            (Some("auto"), None, None, TERM, true, true),
            (Some("auto"), None, None, TERM, false, false),
        ];
        for (style, no_color, clicolor, term, terminal, colours) in rows {
            let os = |v: Option<&'static str>| v.map(OsStr::new);
            assert_eq!(
                wants_colour(os(style), os(no_color), os(clicolor), os(term), terminal),
                colours,
                "RUST_LOG_STYLE={style:?} NO_COLOR={no_color:?} CLICOLOR={clicolor:?} \
                 TERM={term:?} terminal={terminal}"
            );
        }
    }
}
