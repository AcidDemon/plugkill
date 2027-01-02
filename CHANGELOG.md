# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [semantic versioning](https://semver.org/spec/v2.0.0.html).
While the major version is 0 the control protocol and the config schema may
change between minor versions, and any such change is listed here.

<!-- A new entry goes next to the entry closest to it in subject, and not
first or last in its section: two entries added there conflict. -->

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
- Two warnings at start and on reload for `folders_to_remove` and
  `files_to_remove`. One is for a listed folder that is a symlink: it names
  the target, or says that the target does not exist. The other is for a
  listed folder or file with a directory on the way to it that somebody
  other than root can write, the directories behind a symlink on the way
  included. It names each such directory from `/` down and why it counts,
  and says what a writer there can do: swap the folder before a kill, move
  the file away so that the kill misses it, or create a path that does not
  exist yet.
- Linux: plugkill warns at start and on reload when `swap_device` is held
  by another block device, such as a mapping in `/dev/mapper`.
- A warning when the power check or the lid check waits: a power baseline
  of battery or unknown with policy `trigger-once` or `ac-required`, or a
  lid baseline of closed or unknown with policy `kill`. It comes at start,
  after new baselines, and on each reload while the check waits. For a
  baseline of unknown it says that plugkill could not read the state when
  it took the baseline. A line at info says when AC or an open lid is read
  and the check starts.
- plugkill warns at startup and on reload when power is watched with
  `trigger-once` or `ac-required` on a machine where it cannot see the
  charger come out: a Linux machine with no mains supply, or a FreeBSD
  machine without `hw.acpi.acline`. The power check never kills on such a
  machine. That was true before, and nothing said so.
- A warning at start and on reload when `do_wipe_swap` is on and
  `swap_device` does not exist or is a type of file the swap wipe refuses.
  It says "a kill that finds it like this wipes no swap", and the daemon
  starts all the same. After the update, look for it in the log and
  correct `swap_device` if it is there.
- An error at start and on reload when `do_wipe_swap` is on and `swapoff`
  or `dd` is not on the daemon's `PATH`, such as "do_wipe_swap is on but dd
  is not in PATH; the swap wipe will not run". Before, that showed only at
  the kill.
- A warning at start and on reload for each bus that is switched on with
  policy `monitor`, which logs a change and never kills for it.
- With `melt_self` on, plugkill logs a warning at start, on reload and at
  the kill when the config directory is a symlink, and a dry run says that
  only the link would be removed. What a kill removes has not changed.
- The `status` reply has three more fields: `bus_states`, which gives each
  bus as `watching`, `monitor_only`, `no_baseline`, `blind`, `waiting` or
  `off`;
  `kill_started`, true once a kill has started; and `sleep_ms` from the
  config. The answer to `learn` gives the length of learning mode in
  seconds as `learn_until_secs`.
- Each entry of the `violations` reply has two more fields: `standing`,
  true when the last poll found the violation, and `appeared`, true when
  it is a device that appeared. The reply has `not_listed`: for each bus
  where the last poll found more than 8 changes, the number it did not
  list. It is `{}` when there are none.
- `plugkill --violations` prints the violation history, one line per
  entry: `stands` or `gone`, how long ago a poll last saw it, its selector
  or, for an event, its bus, and the message, with the device name when
  the message does not hold it. A line for each bus in `not_listed`
  follows. With `--json` it prints the reply as it came.
- `plugkill --allow <selector>` and the request `allow`, with `selector`
  and an optional `for_secs`. It allows a device that the violation
  history names, with the selector as `--violations` prints it, when the
  newest entry for the device is the device appearing. It refuses a device
  the history does not name and one that was removed. `--for` works with
  it as with `--allow-last`, and with `require_auth` on it asks for a
  password under the polkit action `net.acidnetworks.plugkill.allow`. A
  daemon from before this version refuses it as a command it does not
  know.
- plugkill-gui: the read-only section "Commands and destruction" in the
  Settings ends with the kill deadline, as
  `Kill deadline: powers off 30 s after a kill starts`, or as
  `Kill deadline: off` when `deadline_secs` is 0.
- `plugkill --status`, the tray menu and the dashboard show how long
  learning mode has left when it has a time limit:
  `Learning, nothing is killed, enforces again in 52m 3s`.
  `plugkill --status` also prints `Learn ends: in 52m 3s`. Learning mode
  started with `--learn-mode` has no time limit and shows none.

### Changed

- A crash, a watchdog kill or an OOM kill no longer accepts what was
  plugged in or pulled while the daemon was down: the restarted daemon
  compares against the saved baselines, so that change is a violation.
  Allowances, a pairing window, disarm, the mode and a running grace
  period carry over a crash too. On FreeBSD the display baseline does not.
  Linux: a grace period that was counting down fires at the first check
  when the machine slept while the daemon was down, as it would have at
  the suspend.
- A kill goes on at the next start when the daemon dies during it, by
  SIGKILL or by a crash that is not a panic, whatever the config and the
  command line say now. Its deadline counts from the recorded start, and
  the machine powers off at once when that has passed, when the config
  does not load, or at the fourth start in a row that goes on with the
  kill. `kill -9` alone no longer stops the rest of a kill; the README
  says how root calls one off. A kill from a relay peer that the daemon
  has accepted also goes on at the next start, and now runs also when
  learning mode is switched on, or a reload switches dry run on, before
  the next poll.
- On FreeBSD the rc script removes the record of a started kill only at
  boot. `service plugkill start` and `service plugkill restart` keep it
  and go on with the kill, as a start under systemd does. To call the
  kill off, remove `/var/run/plugkill-state/starts` after the stop and
  before the next start.
- On FreeBSD 13.0 and later the daemon reads the boot ID in
  `kern.boot_id`, and refuses a saved state and a record of a started kill
  from an earlier boot, whatever cleans `/var/run`. The first start of this
  version drops, once, the state and the record that an older version
  wrote in the same boot, because they carry no boot ID: a kill the older
  version recorded does not go on at that start.
- A kill from a relay peer that comes in while the daemon stops is
  refused, and the relay powers the machine off at once. It used to be
  answered as accepted and never ran: with a relay the machine went off
  about 2 seconds late, and a root caller without one got no kill.
- The allowance table holds at most 256 allowances. `--allow` and
  `--allow-last` refuse the 257th, `--pair` opens no window while the
  table is full, and a window still open when it fills admits nothing.
- A poll goes on after a pairing window admits a device. Any other
  violation in that poll, such as a second new device, a removal or a
  closed lid, is handled in that same poll, so in enforce mode it kills one
  poll sooner than before. Before, the poll ended at the admission and the
  next poll found it.
- A command that changes the state answers after the state is written,
  and says so when it could not be written.
- A listed folder that is a symlink is no longer followed: a kill removes
  the link and leaves its target alone, as it already did for a listed
  file. If `folders_to_remove` names a link, put the real path there.
- Each entry of `files_to_remove` and `folders_to_remove` loads without a
  trailing `/` or `/.`, a doubled `/` or a `/./`, so `/srv//key/` loads as
  `/srv/key`. A listed file written with a trailing `/` or `/.` was skipped
  by a kill before and is now shredded. A listed symlink written that way
  is now removed and its target kept, where a kill used to follow a link to
  a directory in `folders_to_remove` and shred what lay behind it.
- Linux, with `watch_lid` on: when plugkill finds nothing to act on at
  logind's suspend signal, it gives its delay inhibitor back and the
  machine sleeps at once. plugkill takes a new one after the resume.
  Before, every suspend waited the full `InhibitDelayMaxSec`. A kill that
  starts on the way to sleep keeps the inhibitor. The NixOS module sets
  `services.logind.settings.Login.InhibitDelayMaxSec` to `deadline_secs`
  plus 5, 35 by default, with `lib.mkDefault`, so that such a kill runs to
  its end before the machine sleeps. Off NixOS, set `InhibitDelayMaxSec` to
  at least `deadline_secs` plus 5 in
  `/etc/systemd/logind.conf.d/plugkill.conf`, as the README shows.
  logind takes the new value at the next boot, or at once with
  `systemctl reload systemd-logind`. The limit applies to the delay
  inhibitors of every program, at a shutdown as well as at a suspend, so
  a slow program can then hold either that long. plugkill warns at start
  and on reload while logind's limit is shorter than `deadline_secs`
  plus 5 seconds.
- An entry of `[pci] ignore` that is a full selector, `0000:01:00.0` on
  Linux or `pci0:1:0:0` on FreeBSD, matches only that device. Before, it
  matched every selector that contains it, so `0000:01:00.0` also hid
  `10000:01:00.0`, a device behind a VMD controller, and on FreeBSD
  `pci0:1:0:1` also hid `pci0:1:0:10` to `pci0:1:0:19` and `pci0:1:0:100`
  to `pci0:1:0:199`. A shorter entry such as `0000:01:00` matches as
  before. If you counted on a full selector to hide another device as well,
  add that device's own selector: with `[pci] policy = "kill"` a change on
  it now kills. In the Settings of plugkill-gui the Devices panel follows
  the same rule, and the PCI section says so.
- `plugkill --default-config` no longer calls the shredding a secure delete:
  its comments say that the old data can stay on ZFS, btrfs or flash
  storage, and that `melt_self` removes the directory of the `--config`
  path only when it is named `plugkill`. What a kill does has not changed.
- A kill has a deadline, `[destruction] deadline_secs`, 30 seconds by
  default. When it runs out the machine powers off, whatever the kill
  sequence is doing, so a long shred or swap wipe can now end early, and
  what it has not overwritten yet stays on the disk. Every install that
  does not set it gets the deadline with this update. Raise it if the kill
  sequence needs longer, or set `deadline_secs = 0` to switch it off. With
  the deadline on, the shredding of the listed files and folders stops when
  half of `deadline_secs` has passed, 15 seconds by default, and starts no
  fsync after that, so that the kill commands and the swap wipe still get
  their turn, and the log names each listed path that was not finished. At
  the deadline plugkill tries the power-off command last, after the ways to
  power off that start no program: `reboot(2)` power-off, sysrq on Linux,
  and `reboot(2)` autoboot.
- The steps of a kill have limits of their own. `sync` and `swapoff` are
  given up after 5 minutes each and each `dd` run of the swap wipe after
  30 minutes, and a kill command keeps its 30 seconds. The kill then goes
  on with the next step. With the default deadline of 30 seconds the
  deadline comes first. A longer deadline does not lift these limits.
- What a kill command, `swapoff` or the power-off command writes goes to
  the log through the queue of plugkill's own lines, so a log that nobody
  reads no longer holds them until their limit. Their lines are dropped
  while the queue is half full. The power-off command of plugkill-relay
  gets the same, with `/dev/null` as standard input, and is killed after
  5 seconds; before, the relay waited for it without a limit.
- A real kill logs the violation's description once, in
  `KILL SEQUENCE INITIATED: ...` at error, after the kill deadline is
  armed. Before, the description had a line of its own at error, and
  `KILL SEQUENCE INITIATED: ...` followed at info. A journal alert or
  filter that looks for `KILL SEQUENCE INITIATED` at info, or for the line
  that held only the description, has to change. A filter on the description
  at error still matches. Learning mode and a dry run log as before.
- A SIGTERM or SIGINT stops the daemon at its next sleep, after the pass it
  is in, and a kill that pass starts runs to its end. A second signal ends
  the daemon at once, unless a kill has started. Stopping while armed logs
  a warning that nothing is monitored until plugkill runs again, and the
  control socket is removed. Before, the first signal ended the daemon at
  once.
- The shredder no longer overwrites a file that has more than one hard
  link. It removes the listed name and logs an error, and the data stays
  reachable under the other name. Before, the overwrite destroyed it under
  every name. If you keep hard-link copies of a listed folder elsewhere,
  list those folders as well.
- Below a listed folder the shredder goes 256 levels deep. What lies
  deeper is logged at error and stays on disk.
- When another process holds a lease on a file that the shredder
  overwrites, plugkill waits for the lease, at most 15 seconds for all
  files of a kill together. A file whose lease is not given up in that time
  stays on disk, and the log names it. Before, plugkill waited on each such
  file until the kernel broke the lease after `lease-break-time`, 45
  seconds by default, and then overwrote it.
- Linux: a power, network or lid grace period that is counting down when
  the machine goes to sleep fires, and so does a lid close that suspends
  the machine. A suspend that no check saw before the machine slept still
  ends a grace period at the first check after the resume: a lid grace
  period always, and a power or network one if the cable is still out or
  the link still down then. A lid that this check is the first to see
  closed fires without a grace period, where it used to start one. A grace
  period fires at logind's suspend signal even when logind then calls the
  suspend off. After a resume plugkill checks at once. A network link that
  goes down after the suspend signal gets its whole `grace_secs` from the
  resume, where it used to run out during the sleep and kill at the resume.
  It starts again once: a second suspend before the link is back kills. If
  the state cannot be written when a network grace period that waited for
  the end of a suspend starts again, it fires instead. A daemon that saves
  nothing in this run starts it again without a write.
- Linux: a kill that has started blocks sleep. With `watch_lid` on, a kill
  that starts on the way to sleep has logind's `InhibitDelayMaxSec` before
  the machine sleeps, 5 seconds by default and `deadline_secs` plus 5 under
  the NixOS module. What is left of it runs after the resume, and until
  then the keys stay in memory. With `general.relay_socket` set, up to
  300 ms of that time go to the notice for the relay. With `watch_lid` off,
  logind does not wait for such a kill, which then runs after the resume,
  and raising `InhibitDelayMaxSec` changes nothing. A reload that switches
  `watch_lid` on takes the delay inhibitor, which needed a restart before.
  FreeBSD has no logind and behaves as before.
- With `[network] policy = "kill"` and an empty `network.interfaces`, a
  physical link that comes up after the baseline is watched from then on,
  such as a dock's Ethernet port, USB tethering or Wi-Fi switched on later.
  Undocking or switching that Wi-Fi off then starts the grace period, or
  kills at once with `grace_secs = 0`. To watch only some links, list
  them, as in `interfaces = ["eth0"]`; plugkill then reads no other link.
  A listed interface that is not up at the baseline is logged with a
  warning and watched once it comes up.
- `[power] policy = "trigger-once"`: the one trigger is used up only by a
  real kill. An unplug that was only logged in learning mode or simulated
  in dry run fires again after `enforce`, and in learning mode and in dry
  run it stays a violation until AC is back, logged or simulated once per
  unplug.
- In learning mode and in a dry run a violation that stays is logged once,
  and again when it has gone and come back, where it was logged on every
  poll. A dry run simulates no second kill for it. The violation count of
  learning mode now counts occurrences, not polls.
- In learning mode and in a dry run a poll goes on through every bus and
  reports each violation it finds, up to 8 per bus. Before, it stopped at
  the first, so a charger pulled while a USB stick was plugged in went
  unreported until the stick was allowed or pulled. When a bus has more
  than 8 changes, a line such as `USB: 4 more changes not listed` says how
  many were left out. It is logged again only when that number changes,
  and not when the bus drops back to 8 or fewer. Power, network and lid
  are checked in these polls too, so their grace periods start when the
  event happens. A dry run simulates one kill per poll, for the first
  violation it has not reported before; before, each device got a
  simulated kill of its own. Enforce mode still kills at the first
  violation and reads no further bus.
- With policy `monitor` the PCI and display checks log every change they
  see, one line each, and then take the new baseline. Before, they logged
  the first change only.
- The violation history, which the `violations` command and the Settings
  window of plugkill-gui show, holds each violation once. One that comes
  back after a poll without it moves to the top with its new time, where it
  got a second entry before. One that stays keeps its place, also under a
  newer entry, and only its time changes.
- A Thunderbolt host router that shows up after the start is a violation
  like any other new device. On a machine whose controller appears only
  when a device is plugged in, the first plug kills in enforce mode until
  the host router is on `[thunderbolt_whitelist]`. To get its `unique_id`,
  plug a device in while plugkill is disarmed and run
  `plugkill --list-devices`. Otherwise switch `watch_thunderbolt` off.
- The tray, the dashboard and `plugkill --status` count a bus as watched
  only when it is compared against a baseline. A bus that is switched on
  but has policy `monitor` or no baseline is left out of "Watching N of
  8", of the tooltip's list of buses and of the `Watching:` line. So is
  a power check that cannot see the charger come out, which reads `blind`
  and makes the state Degraded, and a power or lid check that waits for
  AC or an open lid, which reads `waiting` and leaves the state Armed.
  Both show an amber tile. A docked laptop with the lid closed and lid
  policy `kill` now reads `waiting` for the lid, with an amber tile. So
  does a power or lid baseline of unknown, except that power reads
  `blind` on a machine with no supply to read.
  `plugkill --status` starts with a line `Protection:` and has a block
  `Buses:` with the state of each bus, and a line `Waiting:` that names
  each check that waits and what starts it. In learning mode the tray
  tooltip reads "violations are logged, nothing is killed", as in dry
  run, instead of the number of violations, which stays in the menu and
  in the dashboard footer.
- At start the daemon logs how many entries each whitelist has, and when
  it captures a baseline, at start, on re-arm and on reload, how many
  devices each bus has. The entries and the devices themselves are logged
  only with `RUST_LOG=debug`. Before, every whitelist entry and every
  connected USB, Thunderbolt and SD card device was in the log at the
  default level. `plugkill --list-devices` still prints the devices.
- `plugkill --reload` reports a config file that does not load and exits
  non-zero, and the running config stays as it was. Only root reads the
  reason in the answer; every other caller is pointed to the daemon log. A
  reload that lowers protection logs a warning for each such change, such
  as `reload switched dry_run on`, `reload stopped watching USB` or
  `reload switched the kill deadline off`.
- NixOS module: the plugkill unit has `Restart=always`, a watchdog of
  `deadline_secs` plus 30 seconds, 120 s to stop and `LimitCORE=0`, is
  exempt from the OOM killer, and lets plugkill lock its memory. It puts
  `swapoff` and `dd` on the unit's `PATH` for `do_wipe_swap`. A destruction
  path that does not exist no longer keeps the unit from starting. The build
  fails when `services.plugkill.settings.destruction` names a path under
  `/tmp` or `/var/tmp`: the unit has its own `/tmp`, so plugkill would shred
  its empty copy and leave the real file. Move such paths elsewhere.
- plugkill locks its memory at start, which it can do only when
  `LimitMEMLOCK` is unlimited. Otherwise it logs a warning and runs on
  without the lock, and the kill path may be paged out. Off NixOS, copy the
  new lines of the example unit in the README into your unit:
  `Restart=always`, `WatchdogSec=60` with `NotifyAccess=main` and
  `WatchdogSignal=SIGKILL`, `LimitCORE=0`, `TimeoutStopSec=120`,
  `OOMScoreAdjust=-1000`, `LimitNOFILE=4096` and `LimitMEMLOCK=infinity`.
- Under systemd, plugkill pings the watchdog on every round of its poll
  loop, disarmed or not, so that a unit with `WatchdogSec` restarts a
  daemon whose poll loop is stuck. A ping waits for systemd for 1 second
  at most. When a kill starts, plugkill moves the watchdog's limit a day
  out, so that the watchdog does not end the kill. When that message does
  not go through at once, the kill starts all the same, and a thread sends
  it again until it is taken. Until then the watchdog counts from the last
  ping, so `WatchdogSec` has to be at least 30 s above `deadline_secs`, or
  it can restart the daemon before the deadline powers the machine off. The
  NixOS module sets it that way. plugkill takes `NOTIFY_SOCKET` out of its
  environment at start, so the kill commands and the other programs it
  starts do not get it.
- FreeBSD rc scripts: the output of plugkill and plugkill-relay goes to
  syslog at `authpriv`, so to `/var/log/auth.log`, which only root can
  read. Before, it went to the console. `service plugkill status` and
  `service plugkill stop` work, and so do those of the relay.
  `plugkill_flags`, `plugkill_relay_flags` and a `flags=` override of
  `service -E` reach the program. The new `plugkill_socket_group` names
  the group for `--socket-group`.
- plugkill and plugkill-relay no longer read `CLICOLOR_FORCE`, and
  `RUST_LOG_STYLE=always` forces colours.
- On Linux the test suite needs `dbus-daemon` on the `PATH`: the tests of
  the suspend watch fail without it. The flake adds `dbus` to the check
  inputs; packagers who run the tests elsewhere need it as well.
- plugkill tells plugkill-relay when a kill starts, over the relay's new
  `general.notify_socket`, so the peers hear of a kill in enforce mode. The
  relay no longer polls plugkill's status, and its
  `general.poll_interval_ms` and `services.plugkill-relay.pollIntervalMs`
  are no longer used. They are still accepted from 50 to 10000, as before,
  and a value outside that range still keeps the relay from starting. Off
  NixOS, set `general.relay_socket` in plugkill's config to the relay's
  `notify_socket`, by default `/run/plugkill-relay/notify.sock`, or
  `/var/run/plugkill-relay/notify.sock` on FreeBSD. Without it the peers do
  not hear of a kill that starts on this machine. The NixOS module sets it
  when the relay is enabled. With the setting, a kill spends at most
  300 ms on the notice before the shredding starts.
- `plugkill-relay --trigger REASON` takes down the machine it runs on,
  every time and in a mesh of any size. It sends the KILL to the peers and
  then asks the local plugkill for its kill sequence. If plugkill is not
  running, or runs in dry run or learning mode, the command powers the
  machine off directly, without the kill sequence. Before, that machine
  stayed up in a mesh of two. To test the delivery, run
  `plugkill-relay --trigger test --peers-only`, which sends to the peers
  only. With the relay's `--dry-run`, `--trigger` sends nothing.
- plugkill-relay resends a KILL to a peer that does not answer for up to
  `[retry] retry_deadline_secs`, 30 seconds by default and 3600 at most.
  `plugkill-relay --trigger` waits that long for such a peer and then
  exits non-zero; before, it gave up after about 200 ms. It also exits
  non-zero when no peer has an address. When a peer is given by hostname,
  it waits before it sends until the first lookup of every peer hostname
  has finished, 1 second at most; with IP addresses only nothing changes.
  A peer whose hostname has no answer by then gets the KILL on a retry if
  the name gets an answer before `retry_deadline_secs` runs out, and none
  when the command powers the machine off directly.
- A relay that gets a KILL from a peer powers the machine off directly when
  plugkill there runs in dry run, or does not report the kill as started
  within 2 seconds, or within `sleep_ms` plus 1 second when that is
  longer. Before, a plugkill in dry run answered `ok`, and the machine
  stayed up. In a test only the relay's own dry run keeps the machine up,
  and the relay warns at its start when plugkill runs in dry run and the
  relay does not.
- When plugkill does not take a kill, because it is not running or runs in
  learning mode or dry run, the relay's direct power-off waits up to 200 ms
  with the default config, and 1 second at most, while the relay sends the
  KILL to its peers up to `max_retries + 1` times. That holds for
  `plugkill-relay --trigger` and for a relay that gets a KILL from a peer.
- plugkill-relay refuses a config in which no peer has an address, unless
  `general.listen_only = true` allows it; a peer with an address still gets
  KILLs then. A peer address needs a port from 1 to 65535. An IPv6 literal
  is refused, and so is a host made only of digits and dots that is no
  IPv4 address, such as `10.0.0.256:7654` or `010.0.0.1:7654`, and a peer
  name with control characters. `general.notify_socket` must be an
  absolute path other than `plugkill_socket`. Before, an address only had
  to contain a colon. A relay whose config is refused does not start, so
  check the config before the update.
- plugkill-relay looks peer hostnames up in the background, and no longer
  at the moment of a kill. While a hostname has no answer, it is looked up
  again after 1, 2 and 4 seconds and then every 5 seconds, and the failure
  is logged once a minute at most.
- For 60 seconds after a relay has sent a KILL, its own or a peer's that it
  passed on, it acknowledges every other KILL and passes none on. In a
  mesh of three or more the peers only acknowledge each other's pass-ons.
- NixOS module of the relay: the new options `openFirewall`, off by
  default, `listenOnly` and `retryDeadlineSecs`. A default NixOS firewall
  drops the KILLs of the peers, so set `openFirewall = true` unless the
  port is open another way. The build fails when no peer in
  `services.plugkill-relay.peers` has an address and `listenOnly` is
  false. The unit has `Restart=always` and no longer waits for
  `network-online.target`.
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
- With `[power] policy = "trigger-once"` or `"ac-required"`, a power
  baseline of unknown waits for the first poll that reads AC, as a
  baseline of battery does. With `[lid] policy = "kill"`, a lid baseline
  of unknown waits for the first poll that reads the lid open, as a
  baseline of closed does. A baseline is unknown on a Linux machine with
  no mains supply whose battery reads neither charging nor full, on
  FreeBSD without `hw.acpi.acline`, after a read that failed, and on Linux
  for the lid when logind did not answer in time. Before, the first poll that read battery,
  or the lid closed, was a violation, so a laptop that started on battery
  before the kernel listed its charger, or docked with the lid closed
  before logind answered, was killed although nobody pulled a cable or
  closed a lid. When plugkill cannot read the power state or the lid at
  the moment it takes the baseline, a charger pulled or a lid closed
  before a poll has read AC or the lid open is not a violation. On a
  machine with a mains supply that window is one poll.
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
  countdown ring and the editor's syntax colours included. plugkill draws
  its keys and its wells itself, in the theme's colours, and the theme
  draws the switches, entries and drop downs. A key changes its face at once
  when the pointer reaches it or presses it: a theme's own fade or press
  effect does not apply to the keys. The fixed dark and light palettes are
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
  power-off.
- NixOS module: `TimeoutStopSec` is `deadline_secs` plus 30 s and at least
  120 s, so a shutdown during a kill no longer ends it before its deadline.
- The plugkill and plugkill-relay daemons no longer wait for whatever reads
  their standard error. When it stops taking lines, the lines are dropped,
  and once it takes them again one line says how many, such as
  `plugkill log: 17 lines dropped, standard error could not take them`.

### Fixed

- A panic on another thread during a kill no longer powers off at once. The
  thread ends and the kill goes on to its own power-off. A panic on the kill
  thread, the deadline thread or the watchdog hold thread still powers off.
- Re-arming after a disarm restarts the poll age that `status` reports as
  `last_poll_ms_ago`. Before, a status taken between the re-arm and the next
  poll showed `armed` with the poll age left over from before the disarm, and
  after a disarm of more than 30 seconds plugkill-gui showed the daemon as
  stalled for a moment.
- While the daemon is disarmed, the Diagnostics panel in the Settings of
  plugkill-gui shows "Last poll" as unknown, with "no passes run while the
  daemon is disarmed". Before, it showed a problem there once a disarm had
  lasted 30 seconds, with a hint to read the journal, although a disarmed
  daemon runs no passes on purpose. With the daemon armed the row is as
  before.
- With `[lid] policy = "monitor"`, every lid close and every lid open is
  logged. Before, only the first close was, and a reload to
  `policy = "kill"` after it left the lid check off with the lid open.
- A reload that changes the power or lid policy from `monitor` to one that
  kills takes that baseline at the reload. Before, the check compared with
  the last reading under `monitor`, so a cable pulled, or a lid closed,
  just before the reload could kill.
- A kill that has started no longer ends with the daemon exiting while the
  machine stays up. When a way to power off fails, plugkill tries the next
  one, and starts over after the last. From the start of the kill no
  signal but SIGKILL ends the daemon. Before, a failed power-off ended the
  daemon with an error, and only SIGINT and SIGTERM were ignored during
  the kill.
- A power, lid or link state that plugkill cannot read no longer ends a
  grace period that is counting down. Before, an unknown reading ended it,
  which held off the kill.
- Linux: the `online` value of a mains supply decides whether AC is
  connected. A battery's status counts only when there is no mains supply,
  and the battery of a device such as a mouse never counts. Before, any
  battery that reported charging or full meant AC.
- A bus whose baseline cannot be captured is retried on every poll and
  watched once the capture works, with a warning once a minute at most
  until then. Before, a Thunderbolt, SD card or PCI bus whose baseline
  failed, or a USB bus whose baseline failed on reload or re-arm, stayed
  unmonitored until the next re-arm, reload or restart.
- With two or more devices on one bus that are not allowed, every poll
  takes them in the order of their IDs, so the first it reports is the
  same from poll to poll. Before, each poll reported one of
  them at random, so the violation history alternated between them and
  `--allow-last` allowed whichever the last poll had picked.
- `--allow-last` allows the one device that stands, a device the last
  poll found appearing. With several standing, or with more changes on a
  device bus than the poll listed, it refuses and lists their selectors,
  and `--allow` takes the one you mean. With none standing it refuses and
  points to `--violations` and `--allow`. Before, it allowed the first
  violation of the last poll, or the newest entry of the history when the
  last poll found none, even a device that had been removed or was gone.
  No command allows a removed device now. The button "Allow the newest
  violation" in the Settings window sends the same request and gets the
  same answers.
- `--revoke` takes a selector as `--allowances` prints it, also when it
  shows a control character as text, such as `sdcard:ab\x1bcd` for a
  serial with an escape character in it. Before, that text named a serial
  with the four characters `\x1b` in it, and the daemon answered that no
  allowance existed. When the text fits more than one allowance, because
  a backslash prints as it is and two selectors print alike, `--revoke`
  refuses and revokes nothing. `--allow` does the same for the history.
- Linux, with `watch_lid` on: when logind does not grant the sleep
  inhibitor, plugkill now asks again 30 seconds after a failed try and
  after the next resume, until it holds one. The first failure of an
  outage logs at warning, later failures at debug, and the first success
  after a failure logs that it holds one again. At start plugkill asks
  for the inhibitor before reading `InhibitDelayMaxSec` for the warning,
  so a slow logind no longer delays the request. The warning now comes
  below `deadline_secs` plus 5 seconds, where it came below
  `deadline_secs`, and names that value, which the NixOS module sets.
- A logind or, on FreeBSD, a `pciconf` that does not answer no longer
  holds the poll loop: plugkill gives up on it after 2 seconds.
- The swap wipe keeps a swap file and its size. On Linux `swap_device` can
  name a swap file, which is overwritten in place. Before, a kill cut a
  swap file to 0 bytes and then wrote until the filesystem was full. On
  FreeBSD a regular file is refused.
- On ext4 with `data=journal` and a kernel before 6.6 (measured on 6.1),
  the swap wipe of a swap file and the shredder now get the overwrite into
  the file's own blocks before the power-off.
- The swap wipe no longer creates a `swap_device` that does not exist.
  Before, `dd` created a file there, and under `/dev` on Linux that file
  lies in RAM. A directory, a FIFO, a socket, a character device on Linux
  and a target of size 0 are refused before `dd` starts. The kill then
  logs `swap wipe failed: ...` at error and goes on with no swap
  overwritten. A `dd` that fails is logged the same way. Before, a `dd`
  that failed was not reported as a failure.
- `plugkill --revoke` takes a PCI selector in the FreeBSD form, such as
  `pci:pci0:1:0:0`, and a Linux selector whose domain has five to eight hex
  digits, such as `pci:10000:01:00.0` for a device behind a VMD
  controller. Before, both were refused as "not a PCI selector", and such
  an allowance went away only with all the others or at its expiry.
  `plugkill --allowances --toml` and `--nix` print such allowances now,
  and in the Settings of plugkill-gui such a device can be added to the
  config from the device list and the violation history.
- `plugkill --revoke` reads a Linux PCI selector typed with uppercase hex
  digits as the same device, such as `pci:0000:0A:00.0` for
  `0000:0a:00.0`. Before, it answered that no allowance existed for it. It
  also refuses a function of 8 to f, which no device has; before, such a
  selector was accepted and matched nothing. A FreeBSD selector whose `pci`
  is typed with capital letters, such as `pci:PCI0:1:0:0`, is read as
  `pci0:1:0:0`; before, it was refused as "not a PCI selector".
- plugkill-relay exits with an error when its UDP listener cannot bind or
  stops, and when its notify socket stops, so that the service manager can
  restart it. Before, a failed bind ended only the listener, and the relay
  ran on without receiving KILLs.
- plugkill-gui: the dashboard footer gives the uptime and the number of
  violations on two lines. Before, a long uptime cut the line off.
- plugkill-gui: the tray icon shows in Quickshell panels in every state.
  Before, only the armed icon did, and learning mode, a disarm, a pending
  kill and a stopped daemon all showed the panel's missing-image
  placeholder.
- plugkill-gui: in the Violations panel of the settings window, the note
  "runtime allow is only offered on the newest violation" wraps, and the
  panel fits the window at its default width of 960 px. Before, the note
  stayed on one line and made the panel wider than the window, so the
  right edge of the "Allow the newest violation" button and the end of
  the note were cut off until you scrolled sideways.
- plugkill-gui: the dashboard shows the name of every bus in full, and a
  reading that does not fit beside the name goes under it. Before, the
  tile cut the name, so under a wide font Power read "Po..." beside "on
  battery".
- plugkill-gui: the text at the top of the Devices panel in the settings
  window wraps, and the panel fits the window at its default width of
  960 px. Before, the text stayed on one line and made the panel wider
  than the window, so the buttons beside the devices were out of view
  until you scrolled sideways.
- An allowance for a PCI device hides that device and no other. Before, an
  allowance for `0000:01:00.0` on Linux also hid `10000:01:00.0`, a device
  behind a VMD controller, and one for `pci0:1:0:1` on FreeBSD also hid
  `pci0:1:0:10` to `pci0:1:0:19` and `pci0:1:0:100` to `pci0:1:0:199`: no
  change on such a device counted while the allowance lasted, and if the
  device was in the baseline, the next check reported it as removed, a kill
  under `[pci] policy = "kill"`.

### Security

- The control socket takes at most 32 connections at once. 4 of them are
  kept for root, so a `kill` from the relay gets through a flood; a user
  other than root holds at most 8, and all such users together 28. The
  limit of 8 counts user ids, so a member of the socket group who has
  several, for example through rootless containers, can fill all 28 places
  and lock the trays of the other users out, while root's 4 stay free. A
  connection lives 30 seconds at most, and a request is one line of at most
  4096 bytes. `pair` and `allow_last` refuse an expiry longer than 30 days,
  `--for 720h`; a very large one used to crash the daemon.
- The shredder no longer follows a symlink out of a listed folder: a link
  inside it is removed and its target is kept. Before, a link to a
  directory was walked, and what lay behind it was shredded. A listed
  folder that is itself a symlink is no longer followed either. At start
  and on reload plugkill warns for each entry of `files_to_remove` and
  `folders_to_remove` that is a symlink, and says what a kill does with it.
- plugkill sets its core dump size to 0 at start, so a crash leaves no copy
  of its memory on disk. The NixOS unit and the example unit in the README
  add `LimitCORE=0` and `WatchdogSignal=SIGKILL`, so that a watchdog
  timeout dumps no core either.
- Linux: a disarm, a pairing window and an allowance with an expiry run
  out while the machine sleeps. Before, their time stood still during a
  suspend, so a disarm with ten minutes left when the lid closed still had
  ten minutes at the resume.
- A control character in a log line of plugkill or plugkill-relay, in a
  line of a program that a kill starts and in the kill log file is shown as
  text, such as `\n` for a newline, so a device name or a file name can no
  longer add a line of its own to the log. A message of several lines, such
  as a TOML error at start, is now one line with `\n` in it. A log line
  longer than 8192 bytes ends with ` [cut]`.
- The direction marks and the line and paragraph separators in a name are
  shown as text too, such as `\u{202e}` for the right-to-left override, in
  what plugkill prints and in the logs of plugkill and plugkill-relay. They
  are not control characters, but a terminal or an editor may draw the rest
  of a line in another order after a direction mark, and an editor may draw
  a separator as a line break.
- plugkill-relay does not start when the folder of its `notify_socket`
  belongs to another user or gives other users any access, because that
  user could put a socket of their own in its place. The folder must have
  mode 0700 and belong to the user the relay runs as, and the error names
  it. The relay creates a missing folder that way.
- A control character in the name of a device is shown as text, such as
  `\n` for a newline, in what `--generate-whitelist` and `--list-devices`
  print, so a name can no longer add a line to the text you paste into the
  config. `--allowances` gets each name from the daemon as one line of at
  most 80 characters, with the control characters left out; that holds for
  the table, `--json`, `--toml` and `--nix`. A quote or a backslash in a
  Thunderbolt `unique_id` or an SD card `serial` no longer ends its string,
  and `--allowances --nix` leaves out a device whose `unique_id` or
  `serial` holds a control character that Nix cannot quote and says so in
  a comment. `--status` and the replies to `--allow-last` and `--revoke`
  show a control character in a selector as text. Before, a device could
  name itself so that the pasted block added whitelist entries or a
  `[commands]` table, or, from `--allowances --nix`, Nix code. If you
  pasted such a block before, read your whitelist and your `[commands]`
  table, and on NixOS what you pasted into `configuration.nix`.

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
