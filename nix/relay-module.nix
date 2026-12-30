flake:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.plugkill-relay;
  tomlFormat = pkgs.formats.toml { };

  relayConfig = {
    general = {
      listen_port = cfg.listenPort;
      plugkill_socket = cfg.plugkillSocket;
      poll_interval_ms = cfg.pollIntervalMs;
      private_key_file = cfg.privateKeyFile;
      notify_socket = cfg.notifySocket;
      listen_only = cfg.listenOnly;
    };
    retry = {
      ack_timeout_ms = cfg.ackTimeoutMs;
      max_retries = cfg.maxRetries;
      retry_deadline_secs = cfg.retryDeadlineSecs;
    };
    peers = map (p: {
      inherit (p) name pubkey addresses;
    }) cfg.peers;
  };

  configFile = tomlFormat.generate "plugkill-relay-config.toml" relayConfig;
  defaultPackage = flake.packages.${pkgs.stdenv.hostPlatform.system}.default;

  inherit (lib) mkEnableOption mkOption mkIf types;
in
{
  options.services.plugkill-relay = {
    enable = mkEnableOption "plugkill-relay, a kill signal relay mesh for plugkill";

    package = mkOption {
      type = types.package;
      default = defaultPackage;
      description = "The plugkill package to use (provides plugkill-relay binary).";
    };

    dryRun = mkOption {
      type = types.bool;
      default = false;
      description = "Log actions without triggering kills.";
    };

    listenPort = mkOption {
      type = types.port;
      default = 7654;
      description = "UDP port to listen for kill signals.";
    };

    openFirewall = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Open `listenPort` for UDP in the firewall. Without it, or another rule
        that lets the peers' KILLs in, a default NixOS firewall drops them.
      '';
    };

    listenOnly = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Allow a config in which no peer has an address. A peer that has one
        still gets KILLs. Without it, at least one peer needs an address, or
        the build fails.
      '';
    };

    plugkillSocket = mkOption {
      type = types.str;
      default = "/run/plugkill/plugkill.sock";
      description = "Path to plugkill's Unix control socket.";
    };

    pollIntervalMs = mkOption {
      type = types.int;
      default = 250;
      description = "No longer used: plugkill tells the relay when a kill starts. Kept so existing configurations still evaluate.";
    };

    notifySocket = mkOption {
      type = types.str;
      default = "/run/plugkill-relay/notify.sock";
      readOnly = true;
      description = ''
        Where the relay listens for plugkill's kill notice. plugkill is pointed
        at it whenever both services are enabled.
      '';
    };

    privateKeyFile = mkOption {
      type = types.path;
      description = "Path to this node's ed25519 private key (base64, managed via SOPS).";
    };

    ackTimeoutMs = mkOption {
      type = types.int;
      default = 50;
      description = "Time to wait for peer ACK before retrying (ms).";
    };

    maxRetries = mkOption {
      type = types.int;
      default = 3;
      description = "Maximum retry attempts per peer.";
    };

    retryDeadlineSecs = mkOption {
      type = types.ints.between 0 3600;
      default = 30;
      description = ''
        After the first retries, keep resending to a peer that has not ACKed
        until this many seconds have passed since the first send.
      '';
    };

    peers = mkOption {
      type = types.listOf (types.submodule {
        options = {
          name = mkOption {
            type = types.str;
            description = "Human-readable peer name.";
          };
          pubkey = mkOption {
            type = types.str;
            description = "Base64-encoded ed25519 public key.";
          };
          addresses = mkOption {
            type = types.listOf types.str;
            default = [ ];
            description = "List of host:port addresses (IPs or hostnames).";
          };
        };
      });
      default = [ ];
      description = "Peer nodes to relay kill signals to.";
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = config.services.plugkill.enable or false;
        message = "plugkill-relay requires services.plugkill.enable = true";
      }
      {
        assertion = cfg.listenOnly || lib.any (p: p.addresses != [ ]) cfg.peers;
        message = "plugkill-relay: no peer in services.plugkill-relay.peers has an address. Add one, or set services.plugkill-relay.listenOnly = true to allow that.";
      }
    ];

    systemd.tmpfiles.rules = [
      "d /etc/plugkill-relay 0700 root root -"
    ];

    environment.etc."plugkill-relay/config.toml".source = configFile;

    networking.firewall.allowedUDPPorts = lib.optional cfg.openFirewall cfg.listenPort;

    # Not ordered after network-online.target: it must be up before the network.
    systemd.services.plugkill-relay = {
      description = "plugkill-relay kill signal mesh";
      after = [ "plugkill.service" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        Type = "simple";
        ExecStart = lib.concatStringsSep " " ([
          "${cfg.package}/bin/plugkill-relay"
          "--config ${configFile}"
        ] ++ lib.optional cfg.dryRun "--dry-run");
        Restart = "always";
        RestartSec = 5;

        User = "root";
        Group = "root";

        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ReadOnlyPaths = [ "/etc/plugkill-relay" ];
        ReadWritePaths = [ "-/run/plugkill" ];
        # Its own runtime directory: /run/plugkill goes away whenever the
        # daemon stops. Only root may reach the notify socket inside.
        RuntimeDirectory = "plugkill-relay";
        RuntimeDirectoryMode = "0700";

        NoNewPrivileges = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        RestrictNamespaces = true;
        RestrictRealtime = true;

        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
        ];
        SystemCallArchitectures = "native";
        UMask = "0077";

        Environment = "RUST_LOG=info";
      };
    };
  };
}
