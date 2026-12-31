flake:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.plugkill;
  tomlFormat = pkgs.formats.toml { };
  # The relay module is optional: `or` covers a system that does not import it.
  relayCfg = config.services.plugkill-relay or { };
  # requireAuth is an option rather than a settings key, so it is written into
  # the generated config here. So is the relay's notify socket, when the relay
  # runs on this machine.
  configFile = tomlFormat.generate "plugkill-config.toml" (
    lib.recursiveUpdate cfg.settings {
      general = {
        require_auth = cfg.requireAuth;
      }
      // lib.optionalAttrs (relayCfg.enable or false) {
        relay_socket = relayCfg.notifySocket;
      };
    }
  );
  defaultPackage = flake.packages.${pkgs.stdenv.hostPlatform.system}.default;

  # Collect paths that need write access from the destruction config
  destruction = cfg.settings.destruction or {};
  destructionPaths =
    (destruction.files_to_remove or [ ])
    ++ (destruction.folders_to_remove or [ ])
    ++ lib.optional (destruction ? swap_device && destruction.swap_device != null)
      destruction.swap_device;
  # systemd refuses to start a unit whose ReadWritePaths entry is missing
  # unless it carries the "-" prefix, so one rotated key file would leave the
  # machine unprotected from boot on.
  destructionWritePaths = map (p: "-${p}") destructionPaths;
  # PrivateTmp gives the daemon its own /tmp and /var/tmp, so a path there
  # names the daemon's empty copy, not the file on the host.
  destructionPathsInTmp = lib.filter (
    p: lib.any (dir: p == dir || lib.hasPrefix "${dir}/" p) [ "/tmp" "/var/tmp" ]
  ) destructionPaths;
  # The kill deadline, 30 s when unset as in plugkill-core's config, 0 when off.
  deadlineSecs = destruction.deadline_secs or 30;
  # A kill blocks SIGTERM, so a shutdown during one waits TimeoutStopSec and
  # then sends SIGKILL. The wait has to outlast the deadline.
  timeoutStopSec = lib.max 120 (deadlineSecs + 30);

  watchLid = cfg.settings.general.watch_lid or false;
in
{
  options.services.plugkill = {
    enable = lib.mkEnableOption "plugkill, a hardware kill-switch daemon that shuts down the system on hardware changes (USB, Thunderbolt, SD, PCI, power, network, lid, display)";

    package = lib.mkOption {
      type = lib.types.package;
      default = defaultPackage;
      description = "The plugkill package to use.";
    };

    learnMode = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Start in learning mode (log violations without triggering kill sequence).";
    };

    dryRun = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Log actions without executing them.";
    };

    socketGroup = lib.mkOption {
      type = lib.types.str;
      default = "plugkill";
      description = "Group that owns the control socket (members can use the GUI and CLI).";
    };

    tray = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Install plugkill-gui, the tray icon and dashboard. It is an ordinary
          socket client and never runs as root, so it only works for a user who
          is in `services.plugkill.socketGroup`. Put them there with
          `users.users.<name>.extraGroups`; this option does not touch group
          membership.
        '';
      };

      package = lib.mkOption {
        type = lib.types.package;
        default = flake.packages.${pkgs.stdenv.hostPlatform.system}.gui;
        defaultText = lib.literalExpression "plugkill.packages.\${system}.gui";
        description = "The plugkill-gui package to use.";
      };

      autostart = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Start the tray with the graphical session, through an XDG autostart
          entry in `/etc/xdg/autostart`. Turn it off if the session already
          starts it some other way: the GUI is deliberately not single
          instance, so two launchers give two tray icons.
        '';
      };
    };

    requireAuth = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Ask the caller for their own password before disarm, learn, reload and
        allowing a device, so that someone at an unlocked machine cannot simply
        turn plugkill off. Needs `security.polkit.enable` and a polkit agent in
        the session: with no agent to ask, every non-root caller is refused.
        root is always allowed, so `sudo plugkill --disarm` keeps working.
        Set it to false to let every member of `services.plugkill.socketGroup`
        run those commands without a password.
      '';
    };

    settings = lib.mkOption {
      type = tomlFormat.type;
      default = {
        general = {
          sleep_ms = 250;
          log_file = "/var/log/plugkill/plugkill.log";
          watch_usb = true;
          watch_thunderbolt = true;
          watch_sdcard = true;
          watch_power = false;
          watch_network = false;
          watch_lid = false;
        };
        whitelist = {
          devices = [ ];
        };
        destruction = {
          files_to_remove = [ ];
          folders_to_remove = [ ];
          melt_self = false;
          do_sync = true;
          do_wipe_swap = false;
        };
        thunderbolt_whitelist = {
          devices = [ ];
        };
        sdcard_whitelist = {
          devices = [ ];
        };
        power = {
          policy = "monitor";
          grace_secs = 0;
          require_locked = false;
        };
        network = {
          policy = "monitor";
          grace_secs = 0;
          interfaces = [ ];
        };
        lid = {
          policy = "monitor";
          grace_secs = 0;
        };
        commands = {
          kill_commands = [ ];
        };
      };
      description = ''
        Configuration for plugkill, serialized to TOML.
        See the project documentation for available options.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        # requireAuth is written into the generated config on top of settings,
        # so the same key in settings would be dropped without a word. Say so
        # at build time instead of handing out a config that reads false.
        assertion = !((cfg.settings.general or { }) ? require_auth);
        message = "services.plugkill.settings.general.require_auth is overwritten by services.plugkill.requireAuth. Set services.plugkill.requireAuth instead.";
      }
      {
        assertion = !cfg.requireAuth || config.security.polkit.enable;
        message = "services.plugkill.requireAuth is on by default and needs security.polkit.enable; without polkit every non-root disarm, learn, reload and allowance is refused. Either set security.polkit.enable = true, or set services.plugkill.requireAuth = false, which lets every member of services.plugkill.socketGroup run those commands without a password.";
      }
      {
        assertion = destructionPathsInTmp == [ ];
        message = "services.plugkill.settings.destruction has paths under /tmp or /var/tmp: ${lib.concatStringsSep ", " destructionPathsInTmp}. The unit runs with PrivateTmp, so plugkill would shred its own private copy and leave the real file. Move them elsewhere.";
      }
    ];

    # logind waits for plugkill's delay inhibitor at most this long before a
    # suspend. A kill that starts as the machine goes to sleep needs the whole
    # deadline; plugkill gives the inhibitor back at once when it finds nothing.
    services.logind.settings.Login.InhibitDelayMaxSec = lib.mkIf watchLid (
      lib.mkDefault (deadlineSecs + 5)
    );

    # Create the plugkill group so GUI/CLI users can access the control socket
    users.groups.${cfg.socketGroup} = {};

    # polkit reads actions out of the system path, which security.polkit.enable
    # links; the package carries share/polkit-1/actions. This also puts the CLI
    # on the path, which is where a person answers the prompt from.
    environment.systemPackages =
      lib.optional cfg.requireAuth cfg.package
      ++ lib.optional cfg.tray.enable cfg.tray.package;

    # The package ships the entry under share/applications, which is a
    # launcher and nothing more. Autostart is a policy choice, so it is a
    # separate link the module makes rather than something installing the
    # package decides for you. systemd-xdg-autostart-generator turns this into
    # a unit under xdg-desktop-autostart.target.
    environment.etc."xdg/autostart/io.github.aciddemon.plugkill.desktop" =
      lib.mkIf (cfg.tray.enable && cfg.tray.autostart) {
        source = "${cfg.tray.package}/share/applications/io.github.aciddemon.plugkill.desktop";
      };

    # Create directories with correct ownership. RuntimeDirectory= below
    # re-applies owner and mode to /run/plugkill on every start, so keep this
    # rule in sync with RuntimeDirectoryMode rather than fighting it.
    # /run/plugkill-state holds the saved state. It is not a RuntimeDirectory,
    # because systemd removes those on every stop, a crash included, and the
    # state is there for the start after a crash.
    systemd.tmpfiles.rules = [
      "d /var/log/plugkill 0750 root root -"
      "d /run/plugkill 0755 root root -"
      "d /run/plugkill-state 0700 root root -"
    ];

    systemd.services.plugkill = {
      description = "plugkill hardware kill-switch daemon";
      after = [ "local-fs.target" "sysinit.target" ];
      wantedBy = [ "multi-user.target" ];
      # wipe_swap runs swapoff and dd by bare name.
      path = [ pkgs.util-linux pkgs.coreutils ];

      serviceConfig = {
        Type = "simple";
        ExecStart = lib.concatStringsSep " " ([
          "${lib.getExe cfg.package}"
          "--config ${configFile}"
          "--socket-group ${cfg.socketGroup}"
        ]
          ++ lib.optional cfg.learnMode "--learn-mode"
          ++ lib.optional cfg.dryRun "--dry-run");
        Restart = "always";
        RestartSec = 5;
        # The daemon pings after every poll; a poll loop stuck for the
        # watchdog window is restarted instead of looking alive with nothing
        # watching. The watchdog has to outlast the kill deadline, which
        # counts from the arming after the last ping, so it is deadline + 30.
        WatchdogSec = deadlineSecs + 30;
        NotifyAccess = "main";
        # The default SIGABRT would core dump the daemon's memory, config and
        # device lists included, to disk where melt_self does not reach.
        WatchdogSignal = "SIGKILL";
        # Nor may any other crash write one; systemd-coredump honours this.
        LimitCORE = 0;
        TimeoutStopSec = timeoutStopSec;
        # The OOM killer must not take the daemon before the machine it guards.
        OOMScoreAdjust = -1000;
        LimitNOFILE = 4096;
        # The daemon only locks its memory when this is unlimited.
        LimitMEMLOCK = "infinity";

        # Must run as root for shutdown capability, sysfs access, and file shredding
        User = "root";
        Group = "root";

        # Capabilities the daemon needs
        AmbientCapabilities = [
          "CAP_SYS_BOOT"          # reboot(2) syscall for shutdown
          "CAP_SYS_ADMIN"         # swapoff
          "CAP_DAC_READ_SEARCH"   # read sysfs
          "CAP_DAC_OVERRIDE"      # write log files, shred files
          "CAP_KILL"              # kill processes during shutdown
          "CAP_CHOWN"             # chown control socket to socketGroup
        ];
        CapabilityBoundingSet = [
          "CAP_SYS_BOOT"
          "CAP_SYS_ADMIN"
          "CAP_DAC_READ_SEARCH"
          "CAP_DAC_OVERRIDE"
          "CAP_KILL"
          "CAP_CHOWN"
        ];

        # Filesystem hardening: ProtectSystem=strict makes / read-only,
        # then we selectively open the paths the tool needs to write to.
        ProtectSystem = "strict";
        ProtectHome = false;  # tool may need to shred files anywhere
        PrivateTmp = true;
        # Prefix with '-' so systemd ignores paths that don't exist on this machine
        ReadOnlyPaths = [ "-/sys/bus/usb/devices" "-/sys/bus/thunderbolt/devices" "-/sys/bus/mmc/devices" "-/sys/class/power_supply" "-/sys/class/net" "-/proc/acpi" ];
        RuntimeDirectory = "plugkill";
        # 0755, not 0750: the unit runs as root:root, so a 0750 directory
        # gives socketGroup members no traverse bit and they cannot reach the
        # socket inside it. systemd chowns RuntimeDirectory to the unit's own
        # user and group on every start, so the tmpfiles rule above cannot
        # grant that traversal instead. The directory holds only the socket,
        # whose 0660 mode and group ownership are the real access control, so
        # traversal permission leaks nothing.
        RuntimeDirectoryMode = "0755";
        ReadWritePaths = [
          "/var/log/plugkill"
          "/run/plugkill"
          # "-": a missing directory must not stop the unit. The daemon then
          # runs without saving and says so in its status.
          "-/run/plugkill-state"
        ] ++ destructionWritePaths;

        # Process hardening
        NoNewPrivileges = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        RestrictSUIDSGID = true;
        MemoryDenyWriteExecute = true;
        LockPersonality = true;
        RestrictNamespaces = true;
        RestrictRealtime = true;

        # Network hardening: plugkill needs no network access
        RestrictAddressFamilies = [ "AF_UNIX" ];
        IPAddressDeny = "any";

        # Syscall filtering
        SystemCallArchitectures = "native";

        UMask = "0077";

        # Lock log level
        Environment = "RUST_LOG=info";
      };
    };
  };
}
