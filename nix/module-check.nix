# Evaluates the NixOS module against a minimal system and checks the unit it
# generates. Evaluation only: the package is a stub, so nothing is compiled.
{
  nixpkgs,
  pkgs,
  module,
}:
let
  inherit (pkgs) lib;

  evalWithModule =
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
  evalWith = destruction: evalWithModule { services.plugkill.settings.destruction = destruction; };

  # logind's InhibitDelayMaxSec as the module sets it, null when unset.
  inhibitDelay =
    extra: (evalWithModule extra).config.services.logind.settings.Login.InhibitDelayMaxSec or null;
  lidOn = {
    services.plugkill.settings.general.watch_lid = true;
  };
  lidOnSystem = evalWithModule lidOn;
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

  failedAssertions = eval: map (a: a.message) (lib.filter (a: !a.assertion) eval.config.assertions);

  good = evalWith {
    files_to_remove = [ "/root/key.gpg" ];
    folders_to_remove = [ "/srv/secrets" ];
    do_wipe_swap = true;
    swap_device = "/dev/sda2";
  };
  svc = good.config.systemd.services.plugkill;
  sc = svc.serviceConfig;

  inTmp = evalWith { files_to_remove = [ "/tmp/key.gpg" "/var/tmp" "/tmpfoo/ok" ]; };
  inTmpFailed = failedAssertions inTmp;
  tmpMessage = lib.findFirst (m: lib.hasInfix "/tmp/key.gpg" m) null inTmpFailed;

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
    (expect (sc.Restart == "always") "Restart is ${sc.Restart}")
    (expect (sc.WatchdogSec == 30) "WatchdogSec")
    (expect (sc.NotifyAccess == "main") "NotifyAccess")
    (expect (sc.WatchdogSignal == "SIGKILL") "WatchdogSignal")
    (expect (sc.LimitCORE == 0) "LimitCORE")
    (expect (sc.TimeoutStopSec == 120) "TimeoutStopSec")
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
  ];
in
builtins.deepSeq checks (
  pkgs.writeText "plugkill-module-check" (
    builtins.unsafeDiscardStringContext ''
      serviceConfig:
      ${builtins.toJSON sc}

      plugkill.service:
      ${good.config.systemd.units."plugkill.service".text}

      /tmp assertion:
      ${tmpMessage}
    ''
  )
)
