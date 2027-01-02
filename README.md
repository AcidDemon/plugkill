<img alt="plugkill" src="assets/Banner-Plugkill_exact-1800.png" width="900">

A hardware kill-switch daemon for Linux and FreeBSD. It watches the physical state of the machine and powers it off when something changes that you did not authorize: a USB stick appears, the Thunderbolt bus grows a device, the power cable is pulled, the Ethernet cable is unplugged, the lid closes, a monitor is attached.

Before it shuts down it can shred files, run your own commands, wipe swap and delete its own binary.

## What it watches

Each bus can be turned off in the config (`watch_usb = false`) or on the command line (`--no-usb`).

| Bus | Where it reads | Whitelist key | Config section |
|-----|----------------|---------------|----------------|
| USB | `/sys/bus/usb/devices` | `vendor_id` + `product_id`, with a count | `[whitelist]` |
| Thunderbolt/USB4 | `/sys/bus/thunderbolt/devices` | `unique_id` (UUID) | `[thunderbolt_whitelist]` |
| SD/MMC/SDIO | `/sys/bus/mmc/devices` | `serial` (hex) | `[sdcard_whitelist]` |
| Power supply | `/sys/class/power_supply` | none, policy based | `[power]` |
| Network | `/sys/class/net` | none, interface filter | `[network]` |
| Lid | D-Bus logind, `/proc/acpi` fallback | none, policy based | `[lid]` |
| PCI | `/sys/bus/pci/devices` | none, ignore list | `[pci]` |
| Display | `/sys/class/drm` | none, ignore list | `[display]` |

Power, network and lid monitoring are off by default. The PCI monitor is worth enabling on machines with Thunderbolt: a TB device that tunnels PCIe shows up as a new PCI device, so PCI catches it even where per-device whitelisting is not available.

## Quick start

```bash
git clone https://github.com/AcidDemon/plugkill.git
cd plugkill
cargo build --release
sudo install -m 755 target/release/plugkill /usr/local/bin/
```

Find out what is currently plugged in. Neither command needs root:

```bash
plugkill --list-devices          # USB, Thunderbolt and SD devices with details
plugkill --generate-whitelist    # the same devices as TOML you can paste into the config
```

Write a config and paste the whitelist into it:

```bash
sudo mkdir -p /etc/plugkill /var/log/plugkill /run/plugkill
sudo install -d -m 0700 -o root -g root /run/plugkill-state
plugkill --default-config | sudo tee /etc/plugkill/config.toml > /dev/null
sudo chmod 600 /etc/plugkill/config.toml
```

Review `[destruction]` and `[commands]` before going any further, then try it without the consequences:

```bash
sudo plugkill --dry-run     # logs what it would do, shreds nothing, shuts nothing down
```

Plug or unplug something to see it trigger. Once the whitelist looks right, learning mode runs the real daemon but never fires the kill sequence, which is the safer way to validate a whitelist in production:

```bash
sudo plugkill --learn-mode
```

Then run it for real with `sudo plugkill`, or under systemd (see below).

## Runtime control

The daemon listens on a Unix socket at `/run/plugkill/plugkill.sock`, and the same binary talks to it:

```bash
sudo plugkill --status              # human-readable: armed, mode, uptime, device counts, etc.
sudo plugkill --status --json       # the same status as JSON
sudo plugkill --disarm 300          # disarm for 5 minutes
sudo plugkill --arm                 # re-arm a disarmed daemon, re-capturing baselines
sudo plugkill --learn               # switch to learning mode for an hour
sudo plugkill --learn 600           # switch to learning mode for 10 minutes
sudo plugkill --enforce             # switch back
sudo plugkill --reload              # reload the config without restarting
```

There is no indefinite disarm. A timeout is mandatory and the maximum is 3600 seconds. When the timeout expires, or when you re-arm by hand, plugkill re-captures its baselines from whatever is connected at that moment. `--arm` re-captures baselines only when the daemon is disarmed. On an armed daemon it answers `already armed` and changes nothing: it asks for no password, so it must not accept what was plugged in since the last baseline, or end a grace period that is running. To take new baselines on an armed daemon, disarm it first, for example `--disarm 60`, and then `--arm`. That re-arm accepts whatever is connected then, so unplug anything you do not want accepted before you send `--arm`.

Learning mode switched on over the socket has the same cap. `--learn` takes an optional number of seconds, at most 3600, and lasts 3600 without one; a longer time is refused. When the time is up, plugkill re-captures its baselines from whatever is connected at that moment, as when a disarm runs out, goes back to enforce mode and logs a warning. Running out of time never kills by itself. The cost is the same as after a disarm: a device plugged in during learning mode and still connected when the time is up is accepted from then on, and a device unplugged during it counts as new when it is plugged back in. `--enforce` ends learning mode sooner but keeps the baselines as they were, so a change from learning mode that is still there can kill on the next poll. Another `--learn` starts the time again. On Linux the time keeps running while the machine is suspended. `--status`, the tray menu and the dashboard show what is left, and `--status --json` has it as `learn_remaining_secs`. Learning mode started with `--learn-mode` has no time limit and lasts until `--enforce`, and a `--learn` sent to it changes nothing.

The protocol is line-delimited JSON, so scripting it directly works too:

```bash
echo '{"command":"status"}' | sudo socat - UNIX-CONNECT:/run/plugkill/plugkill.sock
```

`kill`, the command the relay sends, is the one command the daemon restricts by caller. It reads the peer's uid off the socket and refuses `kill` unless it is 0, so only root can fire the kill sequence this way. Every other command stays reachable to any user who can open the socket, which is how members of the socket group use the GUI and CLI, unless `require_auth` is on: see Asking for a password first below.

### Runtime allowances

An allowance lets one device through without disarming anything. Disarm switches every bus off at once and re-captures baselines when it ends, so whatever was plugged in during the window becomes accepted state for good, and nothing records that it happened. An allowance is narrower on every axis: one device, listed in `--status`, and revocable.

There are four ways to make one: `--pair`, `--allow` and `--allow-last` at runtime, and the config whitelist for a device you want back after a reboot or that plugkill has not seen.

```bash
sudo plugkill --pair                    # admit the next new device, 60 second window
sudo plugkill --pair 300                # a longer window, up to 3600 seconds
sudo plugkill --allow usb:0951:1666     # allow a device that --violations lists
sudo plugkill --allow-last              # allow the one device that stands
```

`--pair` closes on the first device it admits or when the window runs out, whichever comes first, so one window admits one device and not everything plugged in during the next minute. A second `--pair` while a window is open moves the deadline instead of stacking, and `--pair 0` closes it. `--allow` and `--allow-last` are for a device that is already plugged in: you saw the violation go by, and now you want that device allowed without retyping its IDs. `--allow <selector>` allows the device you name, with the selector as `--violations` prints it. The violation history has to hold the device, and its newest entry there has to be the device appearing, because an allowance covers a device that is plugged in: a device that was removed is refused, and so is one the daemon has not reported. In learning mode and in a dry run a poll reports each device that is not allowed, up to 8 per bus. `--allow-last` looks at the devices the last poll reported appearing, which `--violations` marks `stands`; a removal, or an event such as a closed lid, does not count. With one such device `--allow-last` allows it. With several, or with more changes on a device bus than the poll listed, it refuses and lists the selectors, and you name the one you mean with `--allow`. With none, for instance when the last poll found only a pulled charger, or found nothing because the device you saw is gone, it refuses and points to `--violations` and `--allow`. Both answer with the selector of the device they allowed. Pass `--for <DURATION>` with `--pair`, `--allow` or `--allow-last` for an allowance that expires on its own; without it, an allowance lasts until you revoke it or the daemon stops. A crash keeps it, see [A crash and a restart](#a-crash-and-a-restart). The longest expiry is 30 days, `--for 720h`, and a longer one is refused.

`--violations` lists the violations the daemon remembers, each once, up to the last 50. A line says whether the last poll still found it (`stands`) or not (`gone`), how long ago a poll last saw it, its selector and the message, followed by the device name in brackets when the message does not hold it. The age is not the time the device was plugged in: a violation that stays is seen again at every poll. An event such as a closed lid has no selector and shows its bus there. After the entries comes a line for each bus where the last poll found more changes than the 8 it lists. The list is in the order of the history, which puts a new violation on top and leaves one that stays where it is, so it is not sorted by age. The history is kept in memory only, and a restart empties it. `--violations --json` prints the daemon's reply as it came.

```console
$ sudo plugkill --violations
stands  seen 2s ago        usb:0951:1666           USB VIOLATION: unauthorized device added: 0951:1666 [DataTraveler 3.0]
gone    seen 1h 2m 5s ago  lid                     LID VIOLATION: laptop lid closed
gone    seen 40s ago       display:DEL:a0b1:12345  DISPLAY VIOLATION: DP-1 connected [DELL U2720Q]
USB: 4 more changes not listed
```

The table holds at most 256 allowances, the most the saved state can carry. The 257th is refused: `--allow` and `--allow-last` say so, `--pair` opens no window while the table is full, and a window that is still open when the table fills admits nothing, so the device it would have admitted is a violation like any other, and in enforce mode a kill. A replacement for a device already in the table is never refused.

```bash
sudo plugkill --allowances              # table of what is allowed right now
sudo plugkill --allowances --json       # the same as JSON
sudo plugkill --allowances --toml       # the same as config text to paste
sudo plugkill --revoke usb:1d6b:0002    # drop one
sudo plugkill --revoke-all              # drop all of them
```

Selectors are `<bus>:<identity>`, the way `--allowances` prints them: `usb:1d6b:0002`, `thunderbolt:<uuid>`, `sdcard:<serial>`, `pci:0000:01:00.0`, `display:SAM:772d:811021873`. `--revoke` and `--allow` take a selector as `--allowances` and `--violations` print it, also when it shows a control character as text, such as `sdcard:ab\x1bcd` for a serial with an escape character in it. A backslash prints as it is, so a serial with the four characters `\x1b` in that place prints the same; when the text fits more than one device, both commands refuse and change nothing. The settings window and the tray send the exact selector, which gets a serial with a control character through, and `--revoke-all` revokes every allowance. Revocation takes effect on the next poll. An allowed device is kept out of the baseline while the allowance stands, which is what makes revoking mean anything: the device then reads as newly appeared rather than as something the daemon already accepted. So a revoked device that is still plugged in is a violation on the next poll, and in enforce mode that is a kill: unplug it before you revoke it.

Allowances are part of the saved state, so a start after a crash, a watchdog kill or an OOM kill brings them back with their expiry. A deliberate stop or restart clears them, and so does a reboot, which is a clean slate on purpose, see [A crash and a restart](#a-crash-and-a-restart). Only root can write the saved state: the daemon loads nothing from a state directory that root does not own or that group or others can open. To keep a device for good, put it in the config whitelist. `--allowances --toml` prints the TOML for that and `--allowances --nix` the NixOS form, both to paste yourself; neither writes anything, and on NixOS the config is a read-only store path in any case.

Allowances cover USB, Thunderbolt, SD card, PCI and display. Power, network and lid have none: those are events rather than devices, so there is nothing for an allowance to name, and a command naming one of them is refused. Disarm is still the tool there.

A display allowance follows the monitor, not the port. An allowed monitor moved to another connector stays allowed, and a different monitor on that connector is a violation, which is the swap allowing a port would have let through. Where the platform reports no connector data, which is FreeBSD, a display allowance is refused with an error saying so.

With `require_auth` on, `--pair`, `--allow` and `--allow-last` ask for a password, the same way disarm does. `--revoke` and `--revoke-all` never do: they only take an allowance away, and the safer direction must not be the harder one.

### Config reload behavior

`--reload` makes the daemon re-read the config file from the path it started with, re-check the file's ownership and permissions, and validate it. If any of those fail, the daemon logs the error and keeps running on the config it already has.

A reload applies:

- `general.sleep_ms`, from the next poll onward
- `general.log_file`, used by the next kill event
- The three whitelist sections, from the next poll onward
- The `watch_*` switches. A bus you turn off stops being checked and drops its baseline, and a bus you turn on gets a fresh baseline captured during the reload. If that capture fails, the daemon warns and leaves the bus unmonitored instead of exiting
- The `[power]`, `[network]`, `[lid]`, `[pci]` and `[display]` sections, from the next poll onward
- The `[destruction]` and `[commands]` sections, read when a kill fires
- Lid monitoring switched on by a reload takes the logind sleep inhibitor, as the startup does, if the daemon does not hold one yet and no suspend is running. If a suspend is running, the try comes when it ends: at once after a resume, and 30 seconds after an end without one. With lid monitoring on, every reload compares logind's `InhibitDelayMaxSec` with `deadline_secs` plus 5 seconds again

A reload does not:

- Re-capture baselines for buses that were already being watched, except power and lid when the reload changes their policy from `monitor`. A baseline of battery, or closed, is kept, since the check already waits on it. Use `--disarm` and then `--arm` to take the baselines again
- Re-capture the baseline that `network.interfaces`, `pci.ignore` or `display.ignore` is compared against, so narrowing one of those filters can read as a device change on the next poll. Make such a change while disarmed: `--disarm` for longer than the change takes, the change, `--reload`, and `--arm` once the daemon log says `configuration reloaded successfully` after your `--reload`. The daemon applies a reload at its next poll, and a re-arm before that, by `--arm` or by the disarm running out, takes the baselines under the old filters
- Re-arm a `trigger-once` power policy that has fired, as long as power stays watched: the policy stays spent, through `monitor` and back as well. Use `--disarm` and then `--arm` for that. It takes new baselines on every watched bus as well, and the policy can fire again on the next unplug
- Undo CLI flags. `--dry-run` and the `--no-*` flags keep overriding the file for the life of the process
- Change the control socket path, which comes from `--socket` and has no config key

## Tray and dashboard

`plugkill-gui` is an optional tray icon. It talks to the control socket like the CLI does, and sends only commands any socket group member may send, so it never runs as root.

The icon is a goose that follows the panel's foreground colour, and its shape carries the state: plain while armed, with a ring badge in the corner while learning or in a dry run, with a pause badge while disarmed, a solid block that blinks while a kill counts down, and faded with a line through it when the daemon does not answer, or answers but has not polled for 30 seconds. The learning and disarm badges are drawn in the theme's warning colour, and a pending kill turns the whole icon into the theme's error colour.

Right click opens a menu. State and uptime at the top, then open dashboard and settings, a one-click Disarm for 5 minutes, a Disarm for submenu with all the presets (1m, 5m, 15m, 30m, 1h), a Mode submenu with enforce and learn, a Watching submenu listing every bus with its current reading, the violation count when it is above zero, and a Maintenance submenu with reload config and quit. While it is disarmed those two disarm entries become Arm now and Extend disarm. While the daemon is not reporting, the menu holds only the state, open dashboard, settings and quit.

Left click opens the dashboard, or closes it if it is already up. It repeats the state header, adds the enforce and learn switch, and below that shows one of four things. The disarm presets. A ring counting down to re-arming. The kill warning, which carries the reason, how to undo it, and a Disarm 5 min button that stops the countdown at once. Or a line saying why nothing is being checked, while the daemon is not reporting. Then the eight bus tiles, each with a lamp, lit in the theme's success colour when the bus is watched and unlit when it is not, with the tile text greyed out to match. An amber lamp means the bus is switched on but not enforced right now, and the tile says why: `monitor only` for policy `monitor`, `no baseline` when the baseline failed to capture, `blind` when plugkill cannot see the charger come out, and `waits for AC` or `waits for open lid` for a power or lid check that starts by itself later. An amber bus is not counted in "Watching N of 8". Hover a tile to see what that bus is watching right now. The footer carries uptime, the violation count, settings, reload and close.

While the daemon is not reporting, the mode switch, the tiles and the footer are hidden, so a first launch before the daemon is up looks bare on purpose.

Left click, in three of its states:

| Armed | Disarmed | Kill pending |
|---|---|---|
| ![The dashboard while armed](assets/screenshots/dashboard-armed.png) | ![The dashboard while disarmed, counting down to re-arming](assets/screenshots/dashboard-disarmed.png) | ![The dashboard with a kill counting down](assets/screenshots/dashboard-kill-pending.png) |

Right click, closed and with the bus list open. The green dot marks a watched bus, so six of eight can be counted without reading a word:

| The menu | Watching |
|---|---|
| ![The tray menu](assets/screenshots/tray-menu.png) | ![The Watching submenu, listing every bus with its reading](assets/screenshots/tray-menu-watching.png) |

All five shots come from headless sway under GTK's built-in dark theme (`GTK_THEME=Adwaita:dark`), the menu ones with waybar as the panel, against the test daemon in `crates/plugkill-gui/examples/fake_daemon.rs`, which is why the device counts are the same in each. The menu is drawn by the panel, so it takes the panel's theme, which here greys out the rows that cannot be clicked, and it opens the submenu on whichever side has room.

The dashboard and the settings window follow the GTK theme, its light or dark variant included, and pick up a theme change without a restart. On Wayland GTK reads the theme name from gsettings, set with `gsettings set org.gnome.desktop.interface gtk-theme <name>`, and on X11 from XSettings, which a settings daemon such as xsettingsd serves. `~/.config/gtk-4.0/settings.ini` is read only at start, and on Wayland the gsettings value wins over it when the `org.gnome.desktop.interface` schema is installed. `GTK_THEME=<name>` sets the theme for one process and pins it there, so a later gsettings or XSettings change does not reach that process.

plugkill-gui is a GTK 4 program, so qt5ct, qt6ct and Kvantum themes cannot style it. If you theme with Qt only, install the GTK 4 version of your palette or set `GTK_THEME`. In nixpkgs, `catppuccin-gtk`, `dracula-theme` and `nordic` are full GTK 4 themes for Catppuccin, Dracula and Nord, and give the whole look. A palette that ships only a colour file for `~/.config/gtk-4.0/gtk.css`, as Rose Pine does with `rose-pine-gtk-theme`, gives the windows its colours, the keys and the mode switch included. GTK's own controls, such as the switches, entries and drop downs, stay on the base theme, and so does any border it draws around a button.

It needs GTK 4 and gtk4-layer-shell, and your user in the group that owns the control socket (see Installing below for how the group gets set). On NixOS that is `services.plugkill.socketGroup`, `plugkill` by default. Anywhere else you have to pass `--socket-group <group>` to the daemon yourself and put your user in that group, because plugkill leaves the socket root-only otherwise.

Building it needs the GTK 4 and gtk4-layer-shell development packages and pkg-config, not just the runtime libraries.

```bash
nix run github:AcidDemon/plugkill#gui
cargo build --release -p plugkill-gui     # anywhere else
```

The `-p` matters. plugkill-gui is not a workspace default member, so a plain `cargo build` skips it and the rest of the tree builds without GTK.

On NixOS the module installs it. `services.plugkill.tray.enable = true` puts plugkill-gui on the system path and starts it with the graphical session through an XDG autostart entry. Set `services.plugkill.tray.autostart = false` if your compositor already spawns it, because the GUI is not single instance and two launchers give two tray icons. Group membership stays yours to set: add yourself to `services.plugkill.socketGroup` with `users.users.<name>.extraGroups`.

The package also installs a desktop entry and an app icon, both named for the GTK application id, so the launcher shows plugkill and the compositor matches the dashboard window to it. A source install wants the same two files:

```bash
sudo install -Dm444 assets/io.github.aciddemon.plugkill.desktop -t /usr/share/applications
sudo install -Dm444 assets/plugkill-icon.svg \
  /usr/share/icons/hicolor/scalable/apps/io.github.aciddemon.plugkill.svg
```

Copy `target/release/plugkill-gui` onto your path as well, and put the same desktop file in `/etc/xdg/autostart` if you want the session to start it. plugkill-gui takes one optional argument, the control socket path, which you need if the daemon runs with a non-default `--socket`.

On Wayland compositors that implement wlr-layer-shell (Hyprland, Sway, KWin) the dashboard anchors next to the tray icon. On GNOME and on any X11 session it opens as an ordinary window, and the GNOME panel needs the AppIndicator extension before it shows tray icons at all.

### Asking for a password first

Group membership alone is the whole check, which does not help if the machine is unlocked and unattended: whoever sits down disarms it and walks off with it. `[general] require_auth = true` puts the commands that can stop a kill behind polkit, which asks the caller for their own password every time and caches nothing: disarm, learn and reload, and the three that let a device through, `--pair`, `--allow` and `--allow-last`. Learning mode ends with new baselines when it runs out, as a disarm does, so `learn` lets a device through just as `disarm` does: give `net.acidnetworks.plugkill.learn` no looser polkit rule than `net.acidnetworks.plugkill.disarm`. Arm, enforce and revoking an allowance only make the daemon stricter and stay open. On NixOS it is `services.plugkill.requireAuth`, which is on by default and needs `security.polkit.enable`, see NixOS below.

Polkit has to know the actions before it can be asked about them, so a source install needs the action file as well. The Nix package installs it already:

```bash
sudo install -Dm444 assets/net.acidnetworks.plugkill.policy /usr/share/polkit-1/actions/net.acidnetworks.plugkill.policy
```

Without that file polkit has no such action and refuses every gated command outright, with no prompt at all.

It needs a polkit agent running in your session, the same one `pkexec` and GNOME or KDE settings use; the prompt comes from there, and the tray waits up to two minutes for you to answer it. That two-minute wait is how long the CLI and the tray give disarm, learn and reload whether or not `require_auth` is on: the client cannot know whether the daemon gates them, so it always allows for a prompt. With no agent to ask, the gated commands are refused. A caller with no session of its own, the tray and anything else the systemd user manager starts, is asked as the session you are sitting at, so the prompt appears on the local screen; a remote caller that leaves its ssh session, `systemd-run --user` for instance, takes that same path. A remote login that keeps its own session counts as inactive and is refused, as is a user with no display session at all. The tray and the dashboard then say so under the state, and the state stays what the daemon reports, so a refused disarm still reads armed, because it is. root is never asked, so `sudo plugkill --disarm` works on a headless machine with no session at all.

The daemon names the caller to polkit by a pidfd, which it reads off the control socket with `SO_PEERPIDFD`. That needs Linux 6.5 or newer. On an older kernel there is no handle to name the caller with, and every gated command from a non-root caller is refused rather than falling back to a bare pid, which another process could be holding by the time polkit looks at it. Root is not affected, because root is never asked.

It is off by default in the config file and on by default in the NixOS module. It is not a lock on the hardware: someone who knows your password still gets in, and nothing stops them from pulling the plug, which is what the kill switch is for.

## Configuration

`plugkill --default-config` prints a commented starting point. The interesting parts:

```toml
[general]
sleep_ms = 250                                    # polling interval, 50-10000
log_file = "/var/log/plugkill/plugkill.log"
watch_usb = true
watch_thunderbolt = true
watch_sdcard = true
watch_power = false
watch_network = false
watch_lid = false
watch_pci = false
watch_display = false
require_auth = false                              # authenticate disarm, learn and reload

[whitelist]
devices = [
  { vendor_id = "1d6b", product_id = "0002", count = 3 },
]

[thunderbolt_whitelist]
devices = []                     # { unique_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" }

[sdcard_whitelist]
devices = []                     # { serial = "0x12345678" }

[power]
policy = "monitor"               # trigger-once, ac-required, monitor
grace_secs = 0                   # 0-300
require_locked = false           # only trigger while the session is locked

[network]
policy = "monitor"               # kill, monitor
grace_secs = 0
interfaces = ["eth0"]            # empty means all physical NICs

[lid]
policy = "monitor"               # kill, monitor
grace_secs = 0

[pci]
policy = "monitor"               # kill, monitor
# On Linux a selector is the name of the device's directory under
# /sys/bus/pci/devices, in lowercase and with the domain, such as
# "0000:01:00.0". On FreeBSD it is what pciconf -l prints between the @ and
# the last colon, such as "pci0:1:0:0". A full selector matches only that
# device. A shorter entry matches any selector that contains it, so
# "0000:00:1f" also matches "10000:00:1f.0" and "pci0:1:1" also matches
# "pci0:1:10:0". An address without the domain, such as "01:00.0", is a
# shorter entry and matches that address in every domain.
ignore = []                      # selectors to ignore

[display]
policy = "monitor"               # kill, monitor
ignore = []                      # connectors to ignore, e.g. "eDP" (no effect on FreeBSD)

[destruction]
files_to_remove = []             # overwritten 3 times with random data, then removed (see the limits below)
folders_to_remove = []           # every file in them and their subfolders is overwritten and removed the same way, then the folders are removed
melt_self = false                # delete the binary, the dir holding this config, and /var/log/plugkill (not the journal or syslog, see below)
do_sync = true
do_wipe_swap = false
# swap_device = "/dev/sda2"      # required when do_wipe_swap = true; a swap partition, or on Linux a swap file
deadline_secs = 30               # power off this long after a kill starts, whatever is still running; 0 = off

[commands]
kill_commands = []               # [["/usr/bin/truecrypt", "--dismount"]]
```

`deadline_secs` puts a limit on the whole kill. When it has passed since the kill started, plugkill powers the machine off, whatever the kill is doing at that moment: shredding, waiting for a kill command, syncing or wiping swap. A shred or swap wipe that takes longer than that ends early, and what it has not overwritten yet stays on the disk. The shredding of the listed files and folders stops at half of `deadline_secs`, so the kill commands and the swap wipe still get their turn, and the log names each listed path it did not finish. A kill command that unmounts or dismounts a volume holding a listed path can find it busy when the shredding was cut short: on FreeBSD `umount -f` forcibly unmounts the busy filesystem, while on Linux `umount -f` is documented only for an unreachable NFS system, so there the command fails and the kill goes on with its next step. `deadline_secs = 0` switches the deadline off. Each step that runs a program or syncs has a limit of its own as well, with or without the deadline: 30 seconds for a kill command, 5 minutes for `sync` and for `swapoff`, and 30 minutes for each of the at most two dd runs of the swap wipe. A step that runs past its limit is given up, and the kill goes on with the next one. What a kill command, `swapoff` or the power-off command writes to standard output or standard error goes to the log of plugkill, and is dropped when the log cannot be written.

Overwriting a file only destroys its old data where the filesystem and the drive write over it in place. ZFS and btrfs are copy-on-write: they put the new data in other blocks and leave the old ones on the disk until they are reused, or for as long as a snapshot holds them. On FreeBSD, ZFS is the usual case, because the installer offers it first. ext4 mounted with `data=journal` also writes file data to its journal, where old copies stay until the journal wraps around. Flash storage such as an SSD or an SD card writes new data to other cells and keeps the old ones until it erases them. Shredding covers only the listed paths, so a copy in a backup survives it, and so does one in swap unless `do_wipe_swap` is set. Lines added to a listed log file once the shredder has opened it, such as those plugkill logs about the kill when its output goes to `/var/log/auth.log` on FreeBSD, are never overwritten and stay on the disk until something reuses their blocks. plugkill does not overwrite a file that has more than one hard link: it removes the name and logs an error, and the data is still there under the other names, for example in a snapshot made with `cp -al`. If every name of the file is listed or lies in a listed folder, plugkill overwrites the file once it reaches the last name. On FreeBSD, set `security.bsd.hardlink_check_uid=1` and `security.bsd.hardlink_check_gid=1` in `/etc/sysctl.conf`: without them any local user can link a listed file into another folder on the same filesystem, and the file is then removed without being overwritten. On Linux, `fs.protected_hardlinks=1`, which systemd sets by default, limits this to files the user can already read and write. plugkill shreds a listed folder 256 directory levels deep: a directory further down is named in the log and stays on disk with everything in it. A listed folder or file that is a symlink is not followed: plugkill removes the link and leaves the target alone, so list the real path. plugkill warns at start and on reload when a directory on the way to a listed folder or file can be written by somebody other than root, the directories behind a symlink on the way included. Whoever can write there can swap the folder for another one before a kill, move the file away so that the kill misses it, or create the path when it does not exist yet.

When another process holds a lease on a file that plugkill shreds, plugkill waits for the lease to be released, for at most 15 seconds for all files of a kill together; a file whose lease is not released in that time stays on disk, and the log names it.

Whether or not you shred them, keep the files on an encrypted volume that needs a passphrase to unlock, such as one the FreeBSD installer can set up with GELI: every kill takes the machine down, and the volume stays locked after that.

`melt_self` removes the directory that holds the loaded config only when the `--config` path (the default `/etc/plugkill/config.toml` when `--config` is omitted) is absolute, has no `..`, and that directory is named `plugkill`, as `/etc/plugkill` and `/usr/local/etc/plugkill` are. plugkill checks the path as it was given: a relative path, or a path that reaches the directory through a symlink with another name, does not count, even when `--status --json` shows the config in `/etc/plugkill` as `config_path`. With a config anywhere else, a real kill logs a warning and leaves the directory on the disk, with the config in it. When that directory is itself a symlink, for example `/etc/plugkill` pointing to a directory on another volume, `melt_self` removes the link and not the directory it points to, so the config stays on the disk. With `melt_self` on, plugkill logs a warning at start and on reload; a real kill logs it too, and a dry run says that only the link would go. To have that directory shredded and removed as well, list its real path in `folders_to_remove`. To have the config file itself overwritten, also list its path in `files_to_remove`, if plugkill can write to it.

With `do_wipe_swap` set, a kill runs `swapoff` on `swap_device` and overwrites the whole swap area once with random data before the machine powers off. plugkill does not switch swap back on after the wipe. `swap_device` names the device the swap is on: for an encrypted swap or a swap on LVM that is the mapped device in `/dev/mapper`, and not the partition under it. On Linux a `swap_device` that is in use at the kill is not overwritten: a device still active as swap because `swapoff` failed, a mounted one, or one under a mapping. The kill then logs `swap wipe failed` and goes on to the power-off. A device that a loop device reads from, or that a program has open without claiming it, does not count as in use and is overwritten. On Linux older than 5.4 a device in use is refused as well, but a swap file whose `swapoff` failed is overwritten while it is still active. On FreeBSD the swap area is overwritten only after a `swapoff` that succeeded, so a swap device that is not in use at the kill is left as it is. On Linux the overwrite removes the swap signature and the UUID too, so the area needs `mkswap` before it can be used again. Plain `mkswap` writes a new UUID: where `swap_device` or the system's swap entry names the area by UUID, run it with `-U` and the old one. As with files, old data is only gone where it is written over in place: a swap area on a ZFS volume or on flash storage keeps its old blocks until they are reused or erased. The power-off waits until the overwrite is done, which takes longer the larger the swap area is, but not past `deadline_secs`. Swap encrypted with a new random key at every boot needs no wipe, because the key exists only in memory and is lost at power-off. On NixOS that is `swapDevices.*.randomEncryption`, and on FreeBSD a `.eli` suffix on the device in the swap line of `/etc/fstab`. plugkill logs a warning at start and on reload when `swap_device` does not exist or is a type of file the wipe refuses, such as a directory or, on FreeBSD, a regular file. On Linux it also warns when `swap_device` is held by another block device, such as a mapping in `/dev/mapper` or an md array, and the warning names the holders. A kill that finds `swap_device` in one of these states logs `swap wipe failed`, wipes no swap and goes on to the power-off. On FreeBSD the wipe is tested on a disk that goes through GEOM, the memory disk of the CI job, and not on an NVMe namespace device (`/dev/nvmeXnsY`) or a ZFS volume with `volmode=dev`; if a write fails there, the kill logs it and goes on to the power-off with the swap area overwritten in part or not at all.

plugkill refuses to start on a config that fails any of these:

- owned by root
- not group- or world-writable
- every path absolute, with no `..` in it
- every kill command binary given by absolute path

## CLI

```
plugkill [OPTIONS]

Daemon:
  -c, --config <PATH>       Config file [default: /etc/plugkill/config.toml]
      --dry-run             Log actions instead of executing them
      --learn-mode          Start in learning mode, with no time limit
      --no-usb              Disable USB monitoring
      --no-thunderbolt      Disable Thunderbolt monitoring
      --no-sdcard           Disable SD card monitoring
      --no-power            Disable power supply monitoring
      --no-network          Disable network link monitoring
      --no-lid              Disable lid close monitoring
      --no-pci              Disable PCI bus monitoring
      --no-display          Disable external display monitoring
      --socket <PATH>       Control socket [default: /run/plugkill/plugkill.sock]
      --socket-group <NAME> Group name for socket ownership (non-root GUI access)
      --state-dir <PATH>    Directory of the saved state, which a crash keeps and a stop removes
                            [default: /run/plugkill-state, /var/run/plugkill-state on FreeBSD]

Client, against a running daemon:
      --status              Print daemon status
      --json                Print client responses as JSON instead of text
      --disarm <SECONDS>    Disarm for N seconds (1-3600)
      --arm                 Re-arm and re-capture baselines
      --learn [SECONDS]     Learning mode for N seconds (default and max 3600)
      --enforce             Switch to enforce mode
      --reload              Reload the configuration
      --pair [SECONDS]      Admit the next new device (default 60, max 3600)
      --allow <SELECTOR>    Allow a device from the violation history, by its selector
      --allow-last          Allow the one device that stands, refused for several or none
      --for <DURATION>      Expiry for --pair, --allow or --allow-last (default: none, max 720h)
      --revoke <SELECTOR>   Revoke one allowance, by its selector
      --revoke-all          Revoke every allowance
      --violations          List the violations the daemon remembers
      --allowances          List active allowances

No root required:
      --default-config      Print the default configuration
      --list-devices        List connected devices with details
      --generate-whitelist  Generate whitelist TOML from connected devices

  -h, --help
  -V, --version
```

## Installing

### A release build

Each release carries a tarball per target with both binaries, the polkit
action file, the FreeBSD service scripts and the licence. The archives are
built by a workflow rather than uploaded by hand, so GitHub holds a provenance
attestation for each one, and that is the thing worth checking: a SHA256SUMS
file sitting beside the archives only proves they match themselves.

```bash
gh release download v0.1.0 -R AcidDemon/plugkill -p '*x86_64-unknown-linux-gnu*'
gh attestation verify plugkill-v0.1.0-x86_64-unknown-linux-gnu.tar.gz -R AcidDemon/plugkill
tar -xzf plugkill-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
```

There is no prebuilt `plugkill-gui`: it links GTK 4 and gtk4-layer-shell, which
a portable archive cannot carry. Build it from source or run it from the flake.

### NixOS

```nix
{
  inputs.plugkill.url = "github:AcidDemon/plugkill";

  outputs = { self, nixpkgs, plugkill, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        plugkill.nixosModules.default
        {
          security.polkit.enable = true;
          services.plugkill = {
            enable = true;
            tray.enable = true;
            settings = {
              general.sleep_ms = 250;
              general.watch_power = true;
              general.watch_lid = true;
              whitelist.devices = [
                { vendor_id = "1d6b"; product_id = "0002"; count = 3; }
              ];
              power = {
                policy = "trigger-once";
                grace_secs = 30;
                require_locked = true;
              };
              lid = {
                policy = "kill";
                grace_secs = 5;
              };
              destruction.files_to_remove = [ "/home/user/secrets.tar.gpg" ];
            };
          };
        }
      ];
    };
  };
}
```

`services.plugkill.requireAuth` is on by default, so disarm, learn, reload and allowing a device ask for a password, as described in Asking for a password first. That needs polkit, and the module refuses to build without `security.polkit.enable`, which is why the example sets it. The GNOME, Xfce and Cinnamon modules turn polkit on, and so does NetworkManager. On a machine without polkit, set either `security.polkit.enable = true` or `services.plugkill.requireAuth = false`. With `requireAuth = false` every member of `services.plugkill.socketGroup` can run those commands without a password.

The module runs plugkill as a hardened systemd service: restricted capabilities, filesystem protections, no network beyond `AF_UNIX`, and a `RuntimeDirectory` for the control socket.

It also makes `/run/plugkill-state` at mode 0700 with a tmpfiles rule and adds it to `ReadWritePaths`, for the state a crash keeps, see [A crash and a restart](#a-crash-and-a-restart).

It always passes `--socket-group`, set from `services.plugkill.socketGroup` (default `plugkill`). plugkill then chowns the socket to that group and sets it mode 0660, so the group is the intended way to reach the socket without root. The module ships `/run/plugkill` at mode 0755, so group members can traverse it and connect. The socket's own 0660 mode and group ownership are what restrict access.

The service has `util-linux` and `coreutils` on its `PATH`, so `do_wipe_swap` finds `swapoff` and `dd`. plugkill logs an error at start and on reload when `do_wipe_swap` is on and one of them is missing. It locks its memory with `mlockall` so the kill path stays in RAM even when the disk it pages from is pulled; the unit sets `LimitMEMLOCK=infinity` for that, and plugkill logs a warning and runs on without the lock when the limit is finite. The unit restarts on any exit, sets `OOMScoreAdjust=-1000`, and gives the daemon `deadline_secs` plus 30 s to stop, and at least 120 s. A kill blocks SIGTERM, so a shutdown during one waits that long before it ends the daemon with SIGKILL.

Each destruction path goes into `ReadWritePaths` with a `-` prefix, so a missing file does not stop the unit from starting. The parent directories stay read-only, so under this unit a shredded file is overwritten but its directory entry may remain, and a shredded folder is emptied but not removed. The unit runs with `PrivateTmp`, so a destruction path under `/tmp` or `/var/tmp` would name the daemon's own empty copy; the module refuses such a path at evaluation.

With `general.watch_lid` on, the module sets logind's `InhibitDelayMaxSec` to `destruction.deadline_secs` plus 5 seconds, so that a kill that starts as the machine goes to sleep runs to the end first (see [How it works](#how-it-works)). With `deadline_secs = 0` that is 5 seconds, logind's default; set `services.logind.settings.Login.InhibitDelayMaxSec` yourself in that case. The limit holds for the delay inhibitors of every program, and for a shutdown as well as a sleep, so a slow program can hold either that long. NixOS 26.05 and 26.11 do not reload logind when `logind.conf` changes, and neither does nixos-unstable in December 2026, so the new limit takes effect at the next boot, or at once with `systemctl reload systemd-logind`.

Under the module, `melt_self` removes only the contents of the log directory: plugkill refuses to remove the config directory because the module passes a `/nix/store` config path, and it cannot remove its own binary because that is a read-only store path too.

The systemd journal keeps plugkill's output, and `melt_self` does not remove it. See [What the journal keeps after a kill](#what-the-journal-keeps-after-a-kill).

### systemd on other distributions

Build and install as in the quick start, including the `/run/plugkill-state` directory. The unit below does not make it: a `RuntimeDirectory` would not do, because systemd removes those on every stop, a crash included. `/run` is emptied at boot, so make it come back with a tmpfiles rule:

```bash
echo "d /run/plugkill-state 0700 root root -" | sudo tee /etc/tmpfiles.d/plugkill.conf > /dev/null
```

Once the unit below runs, check that `sudo plugkill --status --json` shows `"state_saved": true`.

If you want the tray, or any non-root client, to reach the control socket, create the group and add yourself to it first:

```bash
sudo groupadd -r plugkill
sudo usermod -aG plugkill "$USER"
```

If you are turning on `require_auth`, install the polkit action file too, or polkit refuses disarm, learn and reload with no prompt:

```bash
sudo install -Dm444 assets/net.acidnetworks.plugkill.policy /usr/share/polkit-1/actions/net.acidnetworks.plugkill.policy
```

Then create `/etc/systemd/system/plugkill.service`:

```ini
[Unit]
Description=plugkill hardware kill-switch daemon
After=multi-user.target

[Service]
Type=simple
ExecStart=/usr/local/bin/plugkill --config /etc/plugkill/config.toml --socket-group plugkill
Restart=always
RestartSec=5
WatchdogSec=60
NotifyAccess=main
WatchdogSignal=SIGKILL
LimitCORE=0
TimeoutStopSec=120
OOMScoreAdjust=-1000
LimitNOFILE=4096
LimitMEMLOCK=infinity
RuntimeDirectory=plugkill
RuntimeDirectoryMode=0755
Environment=RUST_LOG=info

ProtectSystem=strict
ReadWritePaths=/var/log/plugkill /run/plugkill
# Keep the "-": if the directory is missing the unit still starts, and the daemon runs without saving.
ReadWritePaths=-/run/plugkill-state
# One line per entry in files_to_remove, folders_to_remove and swap_device.
# Keep the "-": without it the unit does not start once one of them is gone.
# No paths under /tmp or /var/tmp: PrivateTmp gives the daemon its own empty copy.
#ReadWritePaths=-/home/user/secrets.tar.gpg
PrivateTmp=true
NoNewPrivileges=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX
MemoryDenyWriteExecute=true
UMask=0077

[Install]
WantedBy=multi-user.target
```

`WatchdogSec` has to be larger than `deadline_secs`, because the watchdog counts from the last ping before a kill started while the deadline counts from the arming, and a watchdog that expires first restarts the daemon before the deadline powers the machine off. With the default `deadline_secs` of 30, `WatchdogSec=60` costs a hung poll loop being noticed after 60 s instead of 30 s; if you raise `deadline_secs`, raise `WatchdogSec` to at least 30 s more than it.

A kill blocks SIGTERM, so a `systemctl poweroff` or a press of the power key during one waits `TimeoutStopSec` and then ends the daemon with SIGKILL, wherever the kill has got to. 120 s covers the default `deadline_secs` of 30: if you raise `deadline_secs`, raise `TimeoutStopSec` to at least 30 s more than it. The shutdown job has a limit of its own: `poweroff.target`, `reboot.target` and `halt.target` set `JobTimeoutSec=30min` with a forced power-off, reboot or halt, so a shutdown ends a kill 30 minutes after the shutdown started, whatever `TimeoutStopSec` says. With `deadline_secs = 0` nothing else limits the kill, and a shutdown cuts the kill off 120 s after the shutdown started.

The power-off tries `reboot(2)` first, which works with the `CAP_SYS_BOOT` the daemon has as root, and that is the step that powers off. The `Sysrq` step after it does not work under this unit or the NixOS one: `ProtectKernelTunables=true` makes `/proc/sysrq-trigger` read-only, so its write fails.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now plugkill.service
```

With `watch_lid` on, give logind's `InhibitDelayMaxSec` at least `deadline_secs` plus 5 seconds, so that a kill that starts as the machine goes to sleep runs to the end before the machine sleeps (see [How it works](#how-it-works)). For the default deadline of 30 seconds, create `/etc/systemd/logind.conf.d/plugkill.conf`:

```ini
[Login]
InhibitDelayMaxSec=35
```

logind reads it at the next boot, or at once with `systemctl reload systemd-logind`. plugkill logs a warning at start while the limit is still shorter than `deadline_secs` plus 5 seconds. The limit holds for the delay inhibitors of every program, and for a shutdown as well as a sleep, so a slow program can hold either that long.

### What the journal keeps after a kill

Under the NixOS module and under the unit above, plugkill's output goes to the systemd journal: every violation and allowance with its device, the kill reason, and with `RUST_LOG=debug` the whitelist and every connected device. `melt_self` does not remove it. Members of `systemd-journal`, `wheel` and `adm` can read it without a password. The kernel's own log of attached USB devices is in the same journal.

Once started, the plugkill and plugkill-relay daemons never wait for the journal or whatever else reads their standard error. When it stops taking lines, they drop the lines, and once it takes them again they write one line that says how many were dropped.

A control character in a log line, in a line of a program that a kill starts and in the kill log file is shown as text, such as `\n` for a newline, so a message of several lines, such as a TOML error at start, is one line with `\n` in it. A log line longer than 8192 bytes is cut and ends with ` [cut]`.

To keep the journal off the disk, set `Storage=volatile` in the `[Journal]` section of `/etc/systemd/journald.conf` and restart `systemd-journald`. On NixOS, set `services.journald.settings.Journal.Storage = "volatile";`, or `services.journald.storage = "volatile";` on 26.05 and earlier. The price is that the journal of the whole machine, not only plugkill's, is gone at every reboot and power-off, including the record of why a kill ran. The setting does not delete journal files already in `/var/log/journal`; remove them after the switch. If a syslog daemon such as rsyslog or syslog-ng is installed, it writes its own copy of the same lines, usually to `/var/log/syslog` or `/var/log/messages`, and the kernel's USB lines to `/var/log/kern.log` on some systems. `Storage=volatile` does not keep that copy off the disk, and `melt_self` does not remove it. `systemctl status syslog rsyslog syslog-ng` shows whether one is running. On NixOS no syslog daemon runs unless `services.rsyslogd.enable`, `services.syslogd.enable` or `services.syslog-ng.enable` is set. To keep that copy off the disk, disable or uninstall the syslog daemon, then delete its old files, rotated copies included (`/var/log/syslog*`, `/var/log/messages*`, `/var/log/kern.log*`, `/var/log/warn*`). Deleted files, `/var/log/plugkill` included, can be recovered from an unencrypted disk. Only full-disk encryption makes them unreadable once the machine is off.

### FreeBSD

Same source tree. USB enumeration links against the libusb in the base system, and `pkgconf` lets the build find it, so the Rust toolchain is the only thing you need to install.

```sh
pkg install rust pkgconf

git clone https://github.com/AcidDemon/plugkill.git
cd plugkill
cargo build --release
install -m 755 target/release/plugkill /usr/local/bin/
install -m 755 target/release/plugkill-relay /usr/local/bin/   # optional

mkdir -p /usr/local/etc/plugkill /var/log/plugkill /var/run/plugkill
plugkill --default-config > /usr/local/etc/plugkill/config.toml
chmod 600 /usr/local/etc/plugkill/config.toml

install -m 755 freebsd/rc.d/plugkill /usr/local/etc/rc.d/plugkill
sysrc plugkill_enable=YES
service plugkill start
```

Test with `plugkill_flags="--dry-run"` in `/etc/rc.conf` first, or run `plugkill --dry-run` by hand. Set `plugkill_socket_group` to a group name to pass `--socket-group` to plugkill, making the control socket accessible to that group. The rc script sends the daemon's output to syslog at the `authpriv` facility under the `plugkill` tag, so warnings go to `/var/log/auth.log`, which only root can read. The copy in `/var/log/auth.log` and the rotated copies next to it, `/var/log/auth.log.0.bz2` through `/var/log/auth.log.6.bz2`, stay after `melt_self`. To remove them, list them in `files_to_remove` under `[destruction]`; the kill sequence shreds that list first, and a file that does not exist costs one error line and nothing more. The relay has its own script at `freebsd/rc.d/plugkill-relay` with the `plugkill_relay_enable` knob; its output goes to `/var/log/auth.log` under the `plugkill_relay` tag.

Config lives in `/usr/local/etc/plugkill`, the control socket in `/var/run/plugkill` and the saved state in `/var/run/plugkill-state`, which `service plugkill start` makes at mode 0700.

A shutdown gives a running kill at most about 100 s: the rc script waits for plugkill, which blocks SIGTERM during a kill, until `rcshutdown_timeout` (90 s by default) ends `rc.shutdown`, and init sends SIGKILL 10 s after that. With `deadline_secs` above 60, set `rcshutdown_timeout` in `/etc/rc.conf` to at least 30 more than `deadline_secs`, and `kern.init_shutdown_timeout` in `/etc/sysctl.conf`, which is init's own limit on `rc.shutdown` and 120 by default, above `rcshutdown_timeout`.

Lid monitoring needs the machine awake long enough for plugkill to see the close, so hand the event to plugkill instead of ACPI:

```sh
sysrc -f /etc/sysctl.conf hw.acpi.lid_switch_state=NONE
sysctl hw.acpi.lid_switch_state=NONE
```

Lid state comes from devd's event socket at `/var/run/devd.pipe`, and devd runs by default.

## Development

`nix develop` opens a shell with the Rust toolchain, pkg-config, GTK 4 and gtk4-layer-shell.

To evaluate the flake from a checkout or a git worktree, use the flake reference `.`:

```sh
nix eval .#packages.x86_64-linux.default.drvPath
```

To call `builtins.getFlake`, pass it a `git+file` reference and add `--impure`. In the command below the shell fills in `$PWD`, because the expression is in double quotes:

```sh
nix eval --impure --expr "(builtins.getFlake \"git+file://$PWD\").packages.x86_64-linux.default.drvPath"
```

Nix does not expand `$PWD` itself, so in a `.nix` file write `builtins.getFlake ("git+file://" + builtins.getEnv "PWD")` and evaluate it with `--impure`.

All of these copy only the files git tracks into the Nix store, about 3 MiB. Never use a plain path, such as `builtins.getFlake (toString ./.)` or `path:$PWD`: Nix then copies the whole directory, `target/` and `.git` included, which can exceed 1.5 GiB after a build and test run. Nix includes uncommitted edits to tracked files, but leaves a new file out until you `git add` it.

## A crash and a restart

The daemon saves its state in `/run/plugkill-state` (`/var/run/plugkill-state` on FreeBSD, `--state-dir` to change it): armed or disarmed and until when, the mode, an open pairing window, the allowances, the start of a running grace period, whether a trigger-once policy has fired, and the baselines. It writes the state whenever it changes, and a command that changes it, such as `--disarm`, `--pair` or `--revoke`, answers once it is written. A start after a crash, a watchdog kill or an OOM kill loads it, so the first poll compares against the baselines from before the crash, and whatever was plugged in or pulled while the daemon was down is a violation. A start that cannot load it takes a fresh baseline, which accepts what is plugged in at that moment, and never kills for it. A grace period that was running when the daemon crashed goes on from its start. On Linux it fires at the first check if the machine slept while the daemon was down. If the state cannot be written when a network grace period that waited for the end of a suspend starts again, it fires instead. A daemon that saves nothing in this run starts it again without a write.

A deliberate stop, `systemctl stop`, `systemctl restart` or `service plugkill stop`, removes the saved state, but not a kill that is recorded, see [A kill that had started](#a-kill-that-had-started). The next start takes a fresh baseline, as a start after a reboot does, so a device plugged in during the second or so of a deliberate restart is accepted. A stop that systemd had to end with SIGKILL keeps the saved state, so the next start loads it as after a crash. On FreeBSD `service plugkill start` removes the state file as well, or starts the daemon without a saved state when it cannot, and a restart by daemon(8) after a crash loads it. The rc script cleans the default path only: a `--state-dir` set in `plugkill_flags` is not cleaned at a start.

What the start did is in the journal and in `--status`: `state_start` is `loaded`, `fresh` or `unreadable`, with the reason in `state_start_reason`, and `state_saved` says whether the state on disk is current, with the reason in `state_not_saved_reason` when it is not. A command answered while the state cannot be written still takes effect and says it was not saved. The daemon tries again at every poll.

Some things a crash does not keep, or keeps only in part:

- The violation history is not saved, so after any restart `--allow` answers that no entry names the device and `--allow-last` that no device stands. Use `--pair` and plug the device in again.
- The display baseline is not loaded on FreeBSD, where it is a counter of the daemon process. A start there takes a fresh display baseline, so a display connected or removed while the daemon was down goes unnoticed.
- A bus whose settings changed in the config or on the command line while the daemon was down gets a fresh baseline: a watch flag, a `--no-*` flag, `[pci] ignore`, `[display] ignore` or `[network] interfaces`.
- Disarm or learning mode that ran out while the daemon was down ends at the first poll with fresh baselines, as it does when it runs out with the daemon up. An allowance keeps its expiry, a pairing window its end and a grace period its start. The saved mode wins over `--learn-mode`.
- The saved state holds at most 256 allowances, 256 entries in each of `[pci] ignore`, `[display] ignore` and `[network] interfaces`, 512 devices on each bus, PCI functions included, and IDs of up to 64 bytes. A machine beyond them is not saved, and after a crash it starts with a fresh baseline.
- The fourth start in a row without a completed poll does not load the saved state, so a state that crashes the daemon cannot keep it in a crash loop.

The directory must be a directory, not a symlink, owned by root and with no access for group or others. The daemon does not create or repair it: with anything else it saves nothing, loads nothing and says so in the journal and `--status`. When only the mode is wrong, it also removes the saved state, so a start after the mode is set back loads nothing older. It checks the directory only at a start, so a directory that is set right takes effect at the next start. On Linux it also saves nothing and loads nothing when it cannot read the boot id.

The saved state lives on the `/run` tmpfs. If a non-root user can write to a directory on that file system (check with `find /run -xdev -type d -perm -0002`), they can fill it. A crash then starts with a fresh baseline. Mount a small tmpfs at `/run/plugkill-state` to close this. On FreeBSD the saved state is on the disk that holds `/var/run`, so if that disk stalls, the write of the state waits for it, and so does the next poll. A tmpfs mounted at `/var/run/plugkill-state` keeps the state off the disk.

### A kill that had started

A real kill writes "kill started", with its reason and the time it started, into `starts` in the state directory. A kill that a relay peer sends is written there when the daemon accepts it, before the daemon answers the relay. A dry run and learning mode write nothing, and a record that is there is never replaced. When the daemon dies before the kill is done, by SIGKILL or by a crash that is not a panic, the next start in the same boot goes on with the kill. It does so whatever the config and the command line say now, `--dry-run` and `--learn-mode` included. The deadline counts from the recorded start, so a kill that goes on after a crash gets only what is left of `deadline_secs`, and the shredding gets half of that. The machine powers off at once, with no step run, when the deadline has passed, when the config does not load, when the count of starts cannot be written, and at the fourth start in a row that goes on with the kill. The count is the one in `starts`, the starts in a row without a completed poll, so a start from before the kill was recorded counts too, and fewer than three starts may go on with the kill. With `deadline_secs = 0` a start runs the whole kill sequence again.

So `kill -9` alone no longer stops the rest of a kill: systemd or daemon(8) starts the daemon again, and the new daemon goes on with the kill. A deliberate stop keeps `starts` when it holds a kill, which happens when the stop comes while a peer's kill waits for the next poll. A peer's kill that the daemon has accepted also runs when learning mode is switched on, or a reload switches dry run on, before that poll.

root calls a kill off in one of two ways:

- Stop the daemon and leave it stopped for the rest of this boot. The record is bound to the boot, so the next boot starts fresh.
- Stop the daemon, end it with SIGKILL, and remove the record before the next start. With systemd: `systemctl stop plugkill`. The stop waits up to `TimeoutStopSec`, 120 seconds by default, because a running kill blocks the stop signal. To end it sooner, run `systemctl kill --signal=SIGKILL plugkill` from a second shell while the stop is waiting. Then remove `/run/plugkill-state/starts` before you start the daemon again.

On FreeBSD the second way is `service plugkill stop`. A running kill blocks the stop signal, and outside a shutdown the rc script waits for the daemon with no time limit, so the stop waits until the kill is done. To end it sooner, run `pkill -9 -x plugkill` from a second shell while the stop is waiting. daemon(8) does not start the daemon again once it has been told to stop. Once the daemon is gone, remove `/var/run/plugkill-state/starts` before you start it again, as on Linux. The rc script removes the record only at boot: `service plugkill start` and `service plugkill restart` keep it and go on with the kill. On FreeBSD 13.0 and later the record is bound to the boot, as on Linux: it carries the boot ID in `kern.boot_id`, and a start after a reboot drops it and starts fresh. On an older kernel with `cleanvar_enable="NO"`, remove `/var/run/plugkill-state/starts` before the first start by hand after a boot, or that start powers the machine off, at once or after it runs the whole kill again.

## How it works

At startup plugkill takes a baseline snapshot of every device on every active bus. Every 250 ms by default it polls again and compares against that baseline plus your whitelists. An unauthorized change fires the kill sequence: mask signals, shred the configured files, run the configured commands, sync, wipe swap, delete itself, power off. In learning mode the violation is logged and counted instead. Enforce mode kills at the first violation of a poll. In learning mode and in a dry run a poll goes on through every bus and logs each violation, up to 8 per bus. If a bus has more, a line such as `USB: 4 more changes not listed` says how many, and it is logged again only when that number changes. A dry run simulates one kill per poll, for the first violation it has not logged before. In learning mode and in a dry run a violation that stays is logged once, and again when it has gone and come back. Learn mode covers locally detected violations only: the daemon logs a signature-verified `kill` from a relay peer and then refuses it, and the relay answers a refusal by powering the machine off itself, so learn mode is not a safe audit mode for a node inside a relay mesh.

Once a bus has a baseline, plugkill treats USB, Thunderbolt or SD card enumeration failure as tampering; PCI enumeration failure only logs a warning. A Thunderbolt or MMC bus directory that disappears is not an enumeration failure: it reads as a bus with no devices, so it is a violation if the baseline had devices and nothing if the baseline was empty. A baseline that fails to capture is a separate case: a USB failure at startup exits, while a USB failure on reload or re-arm, and a Thunderbolt, SD card or PCI failure, leave that bus unmonitored and retry it on every poll until it captures, with a warning at most once a minute meanwhile. A Thunderbolt or MMC bus directory that does not exist at baseline time (no controller yet, or its module loads later) is an empty baseline, with one warning: that bus is still checked every poll, so a controller or device that appears later is a violation. If your Thunderbolt controller only shows up when a device is plugged in, the first plug is a violation until its host router is on `[thunderbolt_whitelist]`. To get the host router's `unique_id`, plug a device in while plugkill is disarmed, then run `plugkill --list-devices`. Otherwise turn `watch_thunderbolt` off.

`--status` prints the buses that are switched on but not enforced, with a `Waiting:` line for a check that waits, and `--status --json` reports each bus under `bus_states` as `watching`, `monitor_only` (switched on with policy `monitor`: changes are logged, never killed for), `no_baseline` (switched on, but its baseline failed to capture; the daemon tries again at every poll), `blind` (power only: pulling the charger cannot be seen on this machine), `waiting` (power or lid: the check starts when a poll reads AC, or the lid open) or `off`. Only `blind`, `monitor_only` and `no_baseline` make the first line of `--status` and the tray read Degraded. The `*_watching` fields only read the config flag. Power, network, lid, PCI and display default to policy `monitor`, and the daemon warns at startup and on reload for every bus switched on that way.

Power monitoring tracks AC and battery transitions, with a grace period and optional session lock detection through logind. AC is any charger the kernel reports as mains power, which on most USB-C laptops includes a dock or a monitor that charges the laptop. On Linux a machine with no mains supply counts as on AC while its battery reads charging or full. On such a machine pulling the charger cannot be seen: the battery then reads discharging, which counts as unknown, and the power check counts unknown as on battery only while a countdown already runs. No countdown starts, so the power check never kills there, whatever the policy. On FreeBSD the same holds where `hw.acpi.acline` does not exist, since every reading is unknown. plugkill logs a warning at startup and on reload when power is watched on such a machine with `trigger-once` or `ac-required`. The check behind that warning runs only at startup and on reload, but the power check reads the power state at every poll. If the kernel lists a mains supply later, as with a driver that loads late in the boot, the power check reads AC and battery from then on. A baseline taken before that while the battery was charging or full is AC, and pulling the charger is a violation from then on, with the grace period and `require_locked` as configured. A baseline taken while the battery was discharging is unknown, and the check waits for the first poll that reads AC, as described below. The warning from the start is still in the log. A supply that goes away later gets the warning at the next reload. The status reply looks for the supply at every request, so it shows such a machine as it is now: power reads `blind` in `bus_states`, the first line of `--status` and the tray read Degraded, and the power tile on the dashboard is amber. Once a poll has recorded the charger coming out, power reads `watching` there instead, because a reading of unknown then counts as on battery and the check can still kill. With policy `trigger-once` or `ac-required`, a power baseline taken on battery has no cable to watch, so the power check waits. A baseline of unknown waits the same way. It is unknown on a Linux machine with no mains supply whose battery reads neither charging nor full, on FreeBSD where `hw.acpi.acline` does not exist, and when the read fails. That happens at startup, at a re-arm, or when a disarm or learning mode runs out, whenever the machine is on battery or its power state cannot be read at that moment, and after a reload at such a moment that switches `watch_power` on or changes the policy from `monitor`. The check starts at the first poll that reads AC. From then on pulling AC is a violation, with the grace period and `require_locked` as configured, so a laptop that was armed on battery, plugged in to charge and unplugged again kills. On a Linux machine with no mains supply, a battery that reads charging or full counts as AC and starts the check, but pulling the charger still cannot be seen there, as above. plugkill logs a warning when the check is left waiting, again at each reload while it waits, and a line when it starts. While it waits, power reads `waiting` in `bus_states`, `--status` names it on its `Waiting:` line and the power tile is amber. The state stays Armed, because there is no cable to pull until AC is read, and the check starts by itself. On a machine with no supply to read, power reads `blind` instead of `waiting`, as above. The lid check with policy `kill` is the same: a baseline taken with the lid closed, as on a docked laptop, waits until the lid is read open, and the next close is a violation. A lid baseline of unknown waits the same way. On Linux it is unknown when logind does not answer in time and `/proc/acpi/button/lid/LID0/state` does not exist. When plugkill cannot read the power state or the lid at the moment it takes the baseline, a charger pulled or a lid closed before a poll has read AC or the lid open is not a violation. On a machine with a mains supply that window is one poll. While it waits, the lid reads `waiting` the same way. Network monitoring watches operstate on physical NICs for link-down. With `network.interfaces` empty, that includes every physical link that comes up after the baseline is taken, such as a dock's Ethernet port, USB tethering or Wi-Fi switched on later. With policy `kill`, such a link going down is a violation like any other, so undocking or switching Wi-Fi off starts the grace period, or kills at once when `grace_secs` is 0. To watch only some links, list them, as in `interfaces = ["eth0"]`; plugkill then reads no other link. Lid monitoring takes a sleep inhibitor so it has a window to act before the machine suspends.

On Linux the daemon also listens for logind's suspend signal. A power, network or lid grace period that is counting down when the machine goes to sleep ends there and fires, because nothing can be checked while the machine sleeps. A suspend that no check saw before the machine slept still ends a pending grace period at the first check after the resume: a lid grace fires even when the lid reads open again, and a power or network grace fires if the AC is still out or the link still down at that check. A lid that is first seen closed on the check after the signal fires too, because that lid close is what puts the machine to sleep. A lid check that waits for the lid to be read open does not fire there. A power grace period that starts after the signal counts down as usual. A network link that goes down after the signal, as network managers take links down before a suspend, gets its grace period from the resume: the grace period does not count down until the suspend is over, and then starts with the whole `grace_secs`. The suspend is over at logind's resume signal, at the first check that reads from the clocks that the machine has slept, when logind's bus name changes its owner or the suspend watch fails, or after 5 minutes awake if the machine never sleeps. The grace period starts again only once. A suspend signal that comes while it waits or counts down ends it and fires, so opening the lid and closing it again before the link is back kills. Somebody who can close the lid of an awake, locked laptop that suspends on a lid close (`HandleLidSwitch=suspend`) can use this to get `grace_secs` awake at a time and place of their choice. `[lid] policy = "kill"` closes that. A suspend key (`HandleSuspendKey=suspend`, logind's default) and an idle suspend (logind's `IdleAction`, or the desktop's power settings) give the same, and the lid policy does not close those: set `HandleSuspendKey=ignore` and turn idle suspend off, or set the network `grace_secs` to 0. On a laptop that is on AC, a power watch limits all three to the power `grace_secs`. This is not new: a link unplugged while the machine sleeps has always had `grace_secs` from the resume. With suspend-then-hibernate the machine wakes between the two phases, without a signal from logind. If a check runs in that short window, the grace period starts again there and keeps counting during the hibernation, so the kill comes at the final resume when the hibernation lasted longer than `grace_secs`. If no check runs in it, the grace period starts at the final resume, as after a plain suspend. With `grace_secs = 0` a link that goes down kills at once, also during a suspend. After a resume the daemon checks at once instead of waiting for the next poll. Once a kill has started, plugkill asks logind to block suspend, hibernate and logind's handling of the lid switch and the sleep keys, without waiting for the answer. The inhibitor is held until the machine is off. A dry run asks for none.

With `watch_lid` on, plugkill holds a logind delay inhibitor, and logind waits for it before the machine sleeps. When the check on the going-to-sleep signal finds nothing to act on, plugkill gives the inhibitor back and the machine sleeps at once, so a suspend waits only for that one check. plugkill takes a new inhibitor after the resume. If logind does not grant it, plugkill logs a warning once and asks again every 30 seconds and after each resume, while no suspend is running; the first success after a failure logs that it holds one again. Until it holds one, a suspend does not wait for plugkill. Once plugkill has given the inhibitor back, logind no longer waits for it. A change that no check sees before the machine sleeps is judged at the first check after the resume, by what holds then: a lid that was closed in that time and is open again at the resume goes unnoticed, and a power grace period starts at the resume. A kill that a check starts in that time has no delay inhibitor, so it stops where the suspend catches it and goes on after the resume. When the check starts a kill, plugkill keeps the inhibitor, and logind holds the suspend until the machine is off or `InhibitDelayMaxSec` has passed. That is the time such a kill has before the machine sleeps. With `general.relay_socket` set, at most 300 ms of it go to the notice for the relay. What is left of the kill sequence when the machine sleeps runs after the resume, and until then the keys stay in memory. logind's default `InhibitDelayMaxSec` is 5 seconds. The NixOS module sets it to `deadline_secs` plus 5 seconds, 35 by default, which is time for the whole sequence: the deadline powers the machine off within `deadline_secs`. It sets `services.logind.settings.Login.InhibitDelayMaxSec` with `lib.mkDefault`, so a value of your own takes its place. On other distributions set `InhibitDelayMaxSec` in `logind.conf`, as described under [systemd on other distributions](#systemd-on-other-distributions). plugkill gives its own inhibitor back after the check, so the higher limit does not slow a suspend where no kill starts. The limit is logind's for every delay inhibitor on the machine, though, and for a shutdown as well as a sleep: another program that holds a delay inhibitor and is slow to give it back can now hold a suspend, or a shutdown through logind, that long, where it was 5 seconds. With `watch_lid` on, plugkill logs a warning at start and on reload when logind's `InhibitDelayMaxSec` is shorter than `deadline_secs` plus 5 seconds.

Without `watch_lid`, plugkill holds no delay inhibitor and logind does not wait for it: a grace period that ends because the machine goes to sleep fires at the first check after the resume. If that check still runs before the machine sleeps, the kill it starts stops where the suspend catches it and goes on after the resume.

## Relay

`plugkill-relay` passes a kill on to other machines. When plugkill starts a kill, it tells the relay on `general.notify_socket`, and the relay sends a signed KILL over UDP to every peer in its config. A relay that gets a KILL from a peer starts the local kill and passes the KILL on. If it has to power its machine off directly, it first waits until each peer it passes the KILL on to has ACKed or has had `max_retries + 1` transmissions, 1 second at most, as `--trigger` does below. `plugkill-relay --default-config` prints a commented config. Set plugkill's `general.relay_socket` to the relay's `general.notify_socket`. The default is `/run/plugkill-relay/notify.sock` on Linux and `/var/run/plugkill-relay/notify.sock` on FreeBSD. The socket has to lie in folders that only root can write to.

The relay refuses to start unless at least one peer has an address, or `general.listen_only = true` allows a config without one. A peer that has an address still gets KILLs with `listen_only` set. An address is `host:port` with a port from 1 to 65535. IPv6 addresses are not supported yet. The relay looks up hostnames when it starts and again every minute, and a kill uses the last answer it got. Until a hostname has an answer, for example while the network comes up at boot, the relay tries again after 1 second and doubles the wait up to 5 seconds. It logs a hostname that does not resolve once a minute at most. With a hostname, DNS becomes part of the delivery: a wrong answer sends the KILL to the wrong place until the next lookup, about a minute later. A wrong answer cannot fake an ACK, so the retries go on until the deadline. Give a peer that must be reached an IP address.

Each peer has to reach this node's `listen_port` (UDP, default 7654). On NixOS set `services.plugkill-relay.openFirewall = true`, or open the port some other way. Without that, the default firewall drops every KILL. `ss -ulnp | grep 7654` on a peer shows whether its relay listens. `plugkill-relay --trigger test` sends a real KILL to every peer in the config and also starts the kill on the machine it runs on. A relay that is not in dry-run mode starts the full kill on its machine and passes the KILL on to all of its own peers, and they do the same. The KILL can come back to this node too. One relay left out of dry-run mode can therefore start the kill on every machine in the mesh. To check that the KILLs get through, first put every relay in the mesh in dry-run mode, this node's included: stop its relay service and run `plugkill-relay --dry-run` instead, or set `services.plugkill-relay.dryRun = true` on NixOS. A relay in dry-run mode answers a KILL but neither acts on it nor passes it on. Then run `plugkill-relay --trigger test --peers-only` on this node. It lists each peer as `ACKed` or `timed out`.

`plugkill-relay --trigger REASON` sends the KILL to every peer and then starts the kill on the machine it runs on. It asks plugkill over `plugkill_socket`. If plugkill is not running, refuses the kill (as in learn mode), runs in dry run or does not start the kill in time, the command powers the machine off directly, without the kill sequence. plugkill refuses a kill that comes in while a deliberate stop is under way, because no poll follows that would run it. A relay service in dry-run mode on the same machine does not change that. Before it sends, the command waits up to 1 second until the first lookup of every peer hostname has finished, with an answer or without one. A peer whose hostname has no answer by then gets the KILL on a retry, once there is an answer. Before the command powers the machine off directly, it waits until every peer has ACKed or has had `max_retries + 1` transmissions, 200 ms with the default config and 1 second at most. After the power-off there is no retry, so a peer that the KILL did not reach in that time gets none from this machine. A peer that does not answer gets the KILL again until it does or until `retry_deadline_secs` (default 30) have passed. The command waits that long, and then exits non-zero. It also exits non-zero when no peer has an address.

`plugkill-relay --trigger REASON --peers-only` sends the KILL to the peers and does not ask plugkill. In a mesh of three or more a peer can still pass the KILL back to this machine, and its relay then starts the kill. Only a relay that is stopped or in dry-run mode keeps this machine up for certain.

`plugkill-relay --trigger REASON --dry-run` sends nothing and starts nothing.

## Platform support

| Platform | Architecture | Status |
|----------|--------------|--------|
| Linux | x86_64 | Supported |
| Linux | aarch64 | Supported |
| FreeBSD | x86_64 | Supported |

One codebase, hardware backend picked at compile time. Linux reads sysfs, asks logind about session lock and lid state, and shuts down through `reboot(2)`. FreeBSD reads USB through libusb, AC through `hw.acpi.acline`, link state through the `SIOCGIFMEDIA` ioctl, PCI through `pciconf -l`, lid and display through devd events, and shuts down through `reboot(RB_POWEROFF)`.

Four things are missing on FreeBSD. Thunderbolt monitoring is unavailable, because there is no per-device `unique_id` to enumerate; the bus reports nothing, warns once, and `watch_thunderbolt` does nothing. `require_locked` depends on logind, so lock state always reads as unknown. Display monitoring has no connector identity: FreeBSD reports DRM hotplug through devd without naming the connector, so plugkill can tell that the display topology changed but not which connector moved or which monitor is attached. And there is no logind, so plugkill takes no sleep inhibitor, does not see a suspend coming and cannot block one during a kill. `hw.acpi.lid_switch_state=NONE` keeps a lid close from suspending the machine, but a suspend started any other way freezes the daemon, a running kill included.

plugkill does not talk to polkit on FreeBSD, whatever the ports tree has installed: the authorization check is compiled Linux-only, and the FreeBSD peer-credentials sockopt carries no pid to identify the caller with. So with `require_auth` on, every non-root disarm, learn, reload and allowance is refused there. That is the documented fallback rather than a bug. Run those as root on FreeBSD, or leave `require_auth` off.

Two display caveats there as well: the connector `ignore` list has no effect, since the devd event does not name the connector and any connector change trips, and HDMI hotplug has historically been less reliable than DisplayPort under drm-kmod.

SD card serials on FreeBSD are best-effort, read from `dev.mmcsd.N.%pnpinfo`. Check that your card's serial actually appears in `plugkill --list-devices` before you rely on `[sdcard_whitelist]`.

## Origin

A from-scratch Rust rewrite of [usbkill](https://github.com/hephaest0s/usbkill) by [Hephaestos](https://github.com/hephaest0s), with Thunderbolt and SD card monitoring, runtime control, learning mode and config hot-reload added.

## License

GPL-3.0. See [LICENSE](LICENSE).
