# Evaluates the NixOS module against a minimal system and checks the unit and
# the config file it generates. The package is a stub, so nothing is compiled.
{
  nixpkgs,
  pkgs,
  module,
}:
let
  inherit (pkgs) lib;

  evalWith =
    extra:
    nixpkgs.lib.nixosSystem {
      modules = [
        module
        {
          nixpkgs.hostPlatform = pkgs.stdenv.hostPlatform.system;
          system.stateVersion = "25.05";
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "none";
            fsType = "tmpfs";
          };
          services.plugkill = {
            enable = true;
            package = pkgs.writeShellScriptBin "plugkill" "";
          };
        }
        extra
      ];
    };

  # logind's InhibitDelayMaxSec as the module sets it, null when unset.
  inhibitDelay =
    extra: (evalWith extra).config.services.logind.settings.Login.InhibitDelayMaxSec or null;
  lidOn = {
    services.plugkill.settings.general.watch_lid = true;
  };
  lidOnSystem = evalWith lidOn;
  delayLidOn = inhibitDelay lidOn;
  delayLidOnDeadline60 = inhibitDelay {
    imports = [ lidOn ];
    services.plugkill.settings.destruction.deadline_secs = 60;
  };
  delayAdmin = inhibitDelay {
    imports = [ lidOn ];
    services.logind.settings.Login.InhibitDelayMaxSec = 120;
  };
  delayLidOff = inhibitDelay {
    services.plugkill.settings.general.watch_lid = false;
  };

  # Polkit on, because requireAuth is on by default and needs it.
  withDestruction =
    destruction:
    evalWith {
      security.polkit.enable = true;
      services.plugkill.settings.destruction = destruction;
    };

  failedAssertions = eval: map (a: a.message) (lib.filter (a: !a.assertion) eval.config.assertions);

  good = withDestruction {
    files_to_remove = [ "/root/key.gpg" ];
    folders_to_remove = [ "/srv/secrets" ];
    do_wipe_swap = true;
    swap_device = "/dev/sda2";
  };
  svc = good.config.systemd.services.plugkill;
  sc = svc.serviceConfig;

  timeoutStop =
    deadline:
    (withDestruction { deadline_secs = deadline; })
    .config.systemd.services.plugkill.serviceConfig.TimeoutStopSec;

  watchdogSec =
    deadline:
    (withDestruction { deadline_secs = deadline; })
    .config.systemd.services.plugkill.serviceConfig.WatchdogSec;

  inTmp = withDestruction { files_to_remove = [ "/tmp/key.gpg" "/var/tmp" "/tmpfoo/ok" ]; };
  inTmpFailed = failedAssertions inTmp;
  tmpMessage = lib.findFirst (m: lib.hasInfix "/tmp/key.gpg" m) null inTmpFailed;

  # requireAuth left at its default, with polkit and without, and turned off
  # on a system without polkit.
  authDefault = evalWith { security.polkit.enable = true; };
  noPolkit = evalWith { };
  noPolkitFailed = failedAssertions noPolkit;
  polkitMessage = lib.findFirst (m: lib.hasInfix "security.polkit.enable" m) null noPolkitFailed;
  authOff = evalWith { services.plugkill.requireAuth = false; };
  execStart = eval: eval.config.systemd.services.plugkill.serviceConfig.ExecStart;

  expect = cond: msg: if cond then null else throw "module check: ${msg}";
  checks = [
    (expect (failedAssertions good == [ ]) "a valid config fails: ${toString (failedAssertions good)}")
    (expect (lib.elem pkgs.util-linux svc.path) "util-linux is not on the unit's path")
    (expect (lib.elem pkgs.coreutils svc.path) "coreutils is not on the unit's path")
    (expect (lib.all (p: lib.elem p sc.ReadWritePaths) [
      "-/root/key.gpg"
      "-/srv/secrets"
      "-/dev/sda2"
    ]) "destruction paths lack the '-' prefix: ${toString sc.ReadWritePaths}")
    (expect (lib.elem "d /run/plugkill-state 0700 root root -" good.config.systemd.tmpfiles.rules)
      "no tmpfiles rule makes /run/plugkill-state at 0700: ${toString good.config.systemd.tmpfiles.rules}")
    (expect (lib.elem "-/run/plugkill-state" sc.ReadWritePaths)
      "-/run/plugkill-state is not in ReadWritePaths: ${toString sc.ReadWritePaths}")
    (expect (sc.Restart == "always") "Restart is ${sc.Restart}")
    (expect (sc.WatchdogSec == 60) "WatchdogSec is ${toString sc.WatchdogSec} for the default deadline")
    (expect (watchdogSec 60 == 90) "WatchdogSec is ${toString (watchdogSec 60)} for deadline_secs = 60")
    (expect (watchdogSec 0 == 30) "WatchdogSec is ${toString (watchdogSec 0)} for deadline_secs = 0")
    (expect (sc.NotifyAccess == "main") "NotifyAccess")
    (expect (sc.WatchdogSignal == "SIGKILL") "WatchdogSignal")
    (expect (sc.LimitCORE == 0) "LimitCORE")
    (expect (sc.TimeoutStopSec == 120) "TimeoutStopSec is ${toString sc.TimeoutStopSec} for the default deadline")
    (expect (timeoutStop 300 == 330) "TimeoutStopSec is ${toString (timeoutStop 300)} for deadline_secs = 300")
    (expect (timeoutStop 0 == 120) "TimeoutStopSec is ${toString (timeoutStop 0)} for deadline_secs = 0")
    (expect (sc.OOMScoreAdjust == -1000) "OOMScoreAdjust")
    (expect (sc.LimitNOFILE == 4096) "LimitNOFILE")
    (expect (sc.LimitMEMLOCK == "infinity") "LimitMEMLOCK")
    (expect (!lib.elem "CAP_IPC_LOCK" sc.AmbientCapabilities) "CAP_IPC_LOCK is ambient")
    (expect (!lib.elem "CAP_IPC_LOCK" sc.CapabilityBoundingSet) "CAP_IPC_LOCK is in the bounding set")
    (expect (tmpMessage != null) "a destruction path under /tmp passed: ${toString inTmpFailed}")
    (expect (lib.hasInfix "/var/tmp" tmpMessage) "/var/tmp itself is not refused: ${tmpMessage}")
    (expect (!lib.hasInfix "/tmpfoo" tmpMessage) "/tmpfoo is refused as if it were /tmp")
    (expect (!(builtins.tryEval inTmp.config.system.build.toplevel.drvPath).success)
      "a system with a destruction path under /tmp still evaluates"
    )
    (expect (delayLidOn == 35) "InhibitDelayMaxSec with watch_lid is ${toString delayLidOn}, not 35")
    (expect (delayLidOnDeadline60 == 65) "InhibitDelayMaxSec with deadline_secs = 60 is ${toString delayLidOnDeadline60}, not 65")
    (expect (delayAdmin == 120) "the admin's InhibitDelayMaxSec is replaced by ${toString delayAdmin}")
    (expect (delayLidOff == null) "InhibitDelayMaxSec is set without watch_lid: ${toString delayLidOff}")
    (expect (lib.hasInfix "InhibitDelayMaxSec=35"
      (lidOnSystem.config.environment.etc."systemd/logind.conf".text)
    ) "logind.conf lacks InhibitDelayMaxSec=35")
    (expect (failedAssertions authDefault == [ ])
      "requireAuth on its default fails with polkit on: ${toString (failedAssertions authDefault)}"
    )
    (expect (polkitMessage != null) "requireAuth on its default passes without polkit: ${toString noPolkitFailed}")
    (expect (lib.hasInfix "set security.polkit.enable = true" polkitMessage)
      "the polkit assertion does not name enabling polkit: ${polkitMessage}"
    )
    (expect (lib.hasInfix "set services.plugkill.requireAuth = false" polkitMessage)
      "the polkit assertion does not name turning requireAuth off: ${polkitMessage}"
    )
    (expect (!(builtins.tryEval noPolkit.config.system.build.toplevel.drvPath).success)
      "a system without polkit still evaluates"
    )
    (expect (failedAssertions authOff == [ ])
      "requireAuth = false fails without polkit: ${toString (failedAssertions authOff)}"
    )
  ];
in
builtins.deepSeq checks (
  pkgs.runCommand "plugkill-module-check"
    {
      # The unit's command lines carry the generated config files in their
      # context, so those are built before this runs.
      authDefaultExec = execStart authDefault;
      authOffExec = execStart authOff;
      report = builtins.unsafeDiscardStringContext ''
        serviceConfig:
        ${builtins.toJSON sc}

        plugkill.service:
        ${good.config.systemd.units."plugkill.service".text}

        /tmp assertion:
        ${tmpMessage}

        polkit assertion:
        ${polkitMessage}
      '';
    }
    ''
      config_of() {
        printf '%s\n' "$1" | sed -n 's/.* --config \([^ ]*\) .*/\1/p'
      }
      on=$(config_of "$authDefaultExec")
      off=$(config_of "$authOffExec")
      if ! grep -qx 'require_auth = true' "$on"; then
        echo "requireAuth on its default does not write require_auth = true:" >&2
        cat "$on" >&2
        exit 1
      fi
      if ! grep -qx 'require_auth = false' "$off"; then
        echo "requireAuth = false does not write require_auth = false:" >&2
        cat "$off" >&2
        exit 1
      fi
      {
        printf '%s\n' "$report"
        echo "config, requireAuth on its default:"
        cat "$on"
        echo
        echo "config, requireAuth = false:"
        cat "$off"
      } > "$out"
    ''
)
