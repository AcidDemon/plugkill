# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [semantic versioning](https://semver.org/spec/v2.0.0.html).
While the major version is 0 the control protocol and the config schema may
change between minor versions, and any such change is listed here.

## [Unreleased]

### Added

- The daemon saves its state in `/run/plugkill-state`, or
  `/var/run/plugkill-state` on FreeBSD, set with the new `--state-dir`.
  A start after a crash loads it and compares against the baselines from
  before the crash. A deliberate stop removes it. The NixOS module and
  the FreeBSD rc script make the directory; a systemd unit of your own
  needs it in `ReadWritePaths` with the `-` prefix and a tmpfiles rule,
  see the README.
- `--status` fields `state_saved` and `state_not_saved_reason`, which say
  whether the state on disk is current, and `state_start` and
  `state_start_reason`, which say whether the start loaded the saved
  state (`loaded`), took fresh baselines (`fresh`) or could not read it
  (`unreadable`).
- Linux: plugkill warns at start and on reload when `swap_device` is held
  by another block device, such as a mapping in `/dev/mapper`.
- A warning when the power check or the lid check waits: a power baseline
  of battery with policy `trigger-once` or `ac-required`, or a lid
  baseline of closed with policy `kill`. It comes at start, after new
  baselines, and on each reload while the check waits. A line at info
  says when AC is connected or the lid is opened and the check starts.

### Changed

- A crash, a watchdog kill or an OOM kill no longer accepts what was
  plugged in or pulled while the daemon was down: the restarted daemon
  compares against the saved baselines, so that change is a violation.
  Allowances, a pairing window, disarm, the mode and a running grace
  period carry over a crash too. On FreeBSD the display baseline does not.
- The allowance table holds at most 256 allowances. `--allow-last` refuses
  the 257th, `--pair` opens no window while the table is full, and a
  window still open when it fills admits nothing.
- A command that changes the state answers after the state is written,
  and says so when it could not be written.
- With `[power] policy = "trigger-once"` or `"ac-required"`, a laptop that
  was armed on battery now kills at the first unplug after AC was
  connected, with the grace period and `require_locked` as configured.
  With `[lid] policy = "kill"`, a laptop that was armed with the lid closed
  now kills at the first close after the lid was opened. Armed means at
  start, at a re-arm, or when a disarm or learning mode runs out, and a
  reload that switches the check on, or its policy away from `monitor`,
  counts as well. Before, both checks stayed off until the next re-arm
  with AC connected or the lid open. To pull the cable or close the lid
  without a kill, disarm first, as with a baseline taken on AC or with the
  lid open.
- Learning mode switched on over the control socket ends after an hour at
  most, the cap disarm has. That includes the Learn switch of plugkill-gui.
  `learn` takes an optional `timeout_secs` and `plugkill --learn` an
  optional number of seconds, both 3600 when left out, and a longer time is
  refused. When the time is up plugkill re-captures its baselines, as when
  a disarm runs out, switches back to enforce mode and logs a warning.
  Running out of time never kills by itself. The cost is the same as after
  a disarm: a device plugged in during learning mode and still connected
  when the time is up is accepted from then on. `learn` now lets a device
  through just as `disarm` does, so a polkit rule of your own for
  `net.acidnetworks.plugkill.learn` should be no looser than the one for
  `net.acidnetworks.plugkill.disarm`. `enforce` keeps the
  baselines, as before. On Linux the time also runs out while the machine
  is suspended. `status` reports the time left as `learn_remaining_secs`.
  Learning mode started with `--learn-mode` has no limit, as before, and a
  `learn` sent to it changes nothing.
- NixOS module: `services.plugkill.requireAuth` is on by default. Every
  install that does not set it asks for a password for disarm, learn,
  reload and allowing a device after its next rebuild. With no polkit agent
  in the session, from an ssh login that keeps its own session, or on a
  kernel older than 6.5, a non-root caller is refused without a prompt;
  root is never asked, so `sudo plugkill --disarm` keeps working. The
  module asserts `security.polkit.enable` for it, so a system without
  polkit stops building until it either sets
  `security.polkit.enable = true` or sets
  `services.plugkill.requireAuth = false`, and the assertion message names
  both. The default in the config file, `require_auth = false`, has not
  changed, so a config file written by hand keeps its meaning.
- plugkill-gui follows the GTK theme, light or dark variant included, and
  picks up a theme change without a restart. The dashboard and the settings
  window take their colours from the theme, the status colours, the
  countdown ring and the editor's syntax colours included, and the theme
  draws their buttons and switches. The fixed dark and light palettes are
  gone.
- The tray menu no longer shows the time since the daemon's last poll.
  That count was new in every status reply, so the menu changed once a
  second even while nothing else did, and the panel was sent each change.
  The Diagnostics panel in Settings still shows it as "Last poll".
- Linux: the swap wipe refuses a `swap_device` that is in use at the kill,
  such as the partition under an encrypted swap or under LVM, or a mounted
  filesystem, where it used to overwrite it. The kill logs
  `swap wipe failed` and goes on to the power-off. For an encrypted swap or
  a swap on LVM, set `swap_device` to the mapped device in `/dev/mapper`.
- FreeBSD: the swap wipe runs only after a `swapoff` that succeeded. A swap
  device that is off at the kill is no longer overwritten.
- `swapon` no longer runs after the swap wipe, so swap stays off until the
  power-off, and plugkill no longer looks for `swapon` at start.

### Fixed

- Re-arming after a disarm restarts the poll age that `status` reports as
  `last_poll_ms_ago`. Before, a status taken between the re-arm and the next
  poll showed `armed` with the poll age left over from before the disarm, and
  after a disarm of more than 30 seconds plugkill-gui showed the daemon as
  stalled for a moment.
- With `[lid] policy = "monitor"`, every lid close and every lid open is
  logged. Before, only the first close was, and a reload to
  `policy = "kill"` after it left the lid check off with the lid open.

## [0.2.0] - 2026-09-30

### Added

- plugkill-gui ships a desktop entry and an app icon, both named for the GTK
  application id, so it has a launcher entry and the compositor can match the
  dashboard window to it.
- `services.plugkill.tray.enable` on the NixOS module installs plugkill-gui
  and starts it with the graphical session through `/etc/xdg/autostart`.
  `services.plugkill.tray.autostart = false` installs it without the autostart
  entry, for a session that spawns the tray itself. Neither option touches
  group membership: a user still needs to be in
  `services.plugkill.socketGroup` to reach the control socket.
- CI builds the `gui` package, not just the crate, so the packaging is
  exercised too.

### Changed

- Gated commands need Linux 6.5 or newer for `SO_PEERPIDFD`. On an older
  kernel a non-root caller is refused with a reason that says so. The pidfd
  also closes the pid-reuse window that the session subject had been chosen to
  avoid, so the bare `(pid, start-time)` subject is not used as a fallback.

### Fixed

- `require_auth` no longer takes polkitd down with it. The daemon named the
  caller with a `unix-session` subject, which polkit accepts on the wire and
  then hands to a JS authority that knows only `unix-process` and
  `system-bus-name`. A session subject reached `g_assert_not_reached()` in
  `push_subject` and polkitd dumped core on every gated command, so the client
  got `org.freedesktop.DBus.Error.NoReply: Remote peer disconnected` and no
  prompt ever appeared. The caller is now named as a `unix-process`, by the
  pidfd the control socket reads with `SO_PEERPIDFD`. Nothing else about the
  behaviour changes: polkit runs the same session lookup the daemon used to
  walk by hand, down to asking the display session of the caller's uid when
  the caller has no session of its own.

## [0.1.0] - 2026-09-20

First release.

### Watching

- Eight buses: USB, Thunderbolt/USB4, SD/MMC/SDIO, power supply, network,
  lid, PCI and display. Power, network and lid are off by default.
- Whitelists per device for USB (`vendor_id`, `product_id` and a count),
  Thunderbolt (`unique_id`) and SD card (`serial`). Ignore lists for PCI
  addresses and display connectors. Policies with a grace period for power,
  network and lid, which are events rather than devices.
- Displays are identified by the monitor's EDID rather than by the connector,
  so a monitor moved between ports is the same monitor and a different monitor
  on the same port is a change.
- A baseline is captured at startup and again on `--arm`, on `--reload` for a
  bus that was just switched on, and when a disarm expires.

### Killing

- Mask signals, shred the configured files, run the configured commands, sync,
  wipe swap, delete the binary, power off.
- Learning mode logs and counts a violation instead of acting on it. It covers
  locally detected violations only: a signature-verified `kill` from a relay
  peer is logged and refused, and the relay answers a refusal by powering its
  own machine off.
- `--dry-run` logs the whole sequence without running any of it.

### Control

- A line-delimited JSON protocol on a Unix socket, spoken by the same binary:
  `--status`, `--disarm`, `--arm`, `--learn`, `--enforce`, `--reload`.
- Disarm always takes a timeout, at most an hour. There is no indefinite
  disarm.
- The socket is root-only unless `--socket-group` names a group. `kill` is
  refused unless the peer's uid is 0.
- `[general] require_auth` puts disarm, learn, reload, `--pair` and
  `--allow-last` behind polkit, which asks for the caller's own password and
  caches nothing. Arm, enforce and revoking an allowance only make the daemon
  stricter, so they stay open. The subject asked about is the caller's logind
  session, not its pid.
- Runtime allowances let one device through without disarming every bus:
  `--pair` for the next device to appear, `--allow-last` for the one that
  caused the last violation, both revocable and both optionally expiring. An
  allowed device is kept out of the baseline, so revoking it means something.
  Allowances live in memory and are cleared by a restart.
- The last 50 violations are kept in memory for `--violations` and for the
  GUI. They are never written to disk.
- `--allowances --toml` and `--allowances --nix` print config text to paste.
  Nothing writes a config file.

### Interfaces

- `plugkill-gui`, an optional tray icon that never runs as root and sends only
  commands a socket group member may send. The icon carries the state in its
  shape; left click opens a dashboard with a tile per bus; right click opens a
  menu with the disarm presets, the mode switch and a per-bus reading.
- A settings window for building a config by clicking: every section, the
  devices the daemon can see nested by the port they hang off, the violation
  history, the allowance table and a diagnostics page. It writes no files. The
  TOML and Nix it shows are parsed back through the daemon's own loader before
  they are displayed, and you copy them out yourself.
- `plugkill-relay`, which fans out ed25519-signed kill messages to configured
  peers over UDP, so one machine going down can take its mesh with it.

### Platforms

- Linux on x86_64 and aarch64, FreeBSD on x86_64, from one codebase with the
  backend chosen at compile time.
- Not available on FreeBSD: Thunderbolt monitoring, which has no per-device
  `unique_id` to enumerate; `require_locked`, which needs logind; connector
  identity for displays, because the devd event does not name the connector;
  and polkit, so `require_auth` there refuses every non-root caller rather
  than prompting.

### Packaging

- A Nix flake with the daemon and the GUI as separate outputs, and NixOS
  modules for both the daemon and the relay.
- rc.d scripts for FreeBSD, a systemd unit in the README, and a polkit action
  file for `require_auth`.

[Unreleased]: https://github.com/AcidDemon/plugkill/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/AcidDemon/plugkill/releases/tag/v0.2.0
[0.1.0]: https://github.com/AcidDemon/plugkill/releases/tag/v0.1.0
