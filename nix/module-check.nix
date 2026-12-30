# Evaluates the NixOS module against a minimal system and checks the unit it
# generates. Evaluation only: the package is a stub, so nothing is compiled.
{
  nixpkgs,
  pkgs,
  module,
}:
let
  inherit (pkgs) lib;

  evalWith =
    destruction:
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
            settings.destruction = destruction;
          };
        }
      ];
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
