//! Each setting has one confirmation line, the same whichever command changed
//! it.

use super::*;

/// The confirmation line for a global key, rendered from the config as it
/// stands after the write. `reset` is set by `ConfigUnset`.
///
/// The keys that used to own an IPC variant keep the exact string their handler
/// produced: collapsing the handlers was the point of this refactor, changing
/// what the user reads was not. The rest get the generic wording `ray config
/// set` has always used.
///
/// The "Restart the daemon" clause on `download-dir`/`download-user` is
/// inherited verbatim and is not actually true (`resolve_download_target` reads
/// the config on every accept, so both take effect immediately). Correcting it
/// is a user-visible improvement and belongs in its own change, not smuggled
/// into a refactor whose whole constraint is that nothing user-visible moves.
pub(super) fn global_set_message(cfg: &AppConfig, key: GlobalKey, reset: bool) -> String {
    let restart = "Restart the daemon for changes to take effect.";
    match key {
        GlobalKey::FileAutoAcceptPeers => "File auto-accept peers updated.".to_string(),
        GlobalKey::Inbound => "Inbound policy updated.".to_string(),
        GlobalKey::Blocked => "Block list updated.".to_string(),
        GlobalKey::Mdns => format!(
            "mDNS discovery {}.",
            if cfg.mdns_enabled {
                "enabled"
            } else {
                "disabled"
            }
        ),
        GlobalKey::Dns => match cfg.dns_mode {
            config::DnsMode::On => "DNS enabled.".to_string(),
            config::DnsMode::Partial => "DNS limited to .ray names.".to_string(),
            config::DnsMode::Off => "DNS disabled.".to_string(),
        },
        GlobalKey::QuicEngine => {
            format!("QUIC engine set to {}. {restart}", cfg.quic_engine.as_ref())
        }
        GlobalKey::MeshOffload => {
            let value = config::settings::render_global(cfg, key);
            format!("Linux mesh offload set to {value}. {restart}")
        }
        GlobalKey::TcpCongestion => {
            format!(
                "Linux mesh TCP congestion policy set to {}. {restart}",
                cfg.tcp_congestion.as_ref()
            )
        }
        GlobalKey::QuicWindowMib => format!(
            "QUIC congestion-window ceiling set to {} MiB. {restart}",
            cfg.quic_window_mib
        ),
        // "cleared" vs "set" keys off the resulting value, not off `reset`, so
        // `config set download-dir ""` reads the same as `--clear`.
        GlobalKey::DownloadDir if cfg.download_dir.is_none() => {
            format!("download-dir cleared. {restart}")
        }
        GlobalKey::DownloadDir => format!("download-dir set. {restart}"),
        GlobalKey::DownloadUser if cfg.download_user.is_none() => {
            format!("download-user cleared. {restart}")
        }
        GlobalKey::DownloadUser => format!("download-user set. {restart}"),
        // Spelled out rather than caught by `_`, so a new global key cannot
        // inherit this generic wording (and its "Restart the daemon" claim) by
        // default. `Ssh` and `V4Bridge` never reach here (`config_apply` routes
        // them to their own setters, as does `PfPassthrough`); they are listed
        // only to keep the match exhaustive.
        k @ (GlobalKey::Relay
        | GlobalKey::DiscoveryDns
        | GlobalKey::DnsUpstreams
        | GlobalKey::AutoUpdate
        | GlobalKey::OnDemand
        | GlobalKey::Ssh
        | GlobalKey::SshPort
        | GlobalKey::V4Bridge
        | GlobalKey::PfPassthrough) => {
            if reset {
                format!("Reset {k} to default. {restart}")
            } else {
                format!("Set {k}. {restart}")
            }
        }
    }
}

/// The confirmation line for a per-network key, rendered from the network
/// config as it stands after the write. Each key keeps the exact string its old
/// handler produced, and, as with the firewall keys, without a "restart" clause:
/// all three take effect immediately.
pub(super) fn net_set_message(net: &NetworkConfig, network: &str, key: NetworkKey) -> String {
    let on_off = |v: bool| if v { "enabled" } else { "disabled" };
    match key {
        NetworkKey::AutoAcceptFirewall => format!(
            "auto-accept firewall suggestions {} for '{network}'",
            on_off(net.auto_accept_firewall)
        ),
        NetworkKey::AutoAcceptFiles => format!(
            "auto-accept files from your own devices {} for '{network}'",
            on_off(net.auto_accept_files)
        ),
        NetworkKey::EphemeralTtl => match net.ephemeral_ttl_secs {
            Some(s) => format!("ephemeral policy on '{network}' set to {s}s"),
            None => format!("ephemeral policy on '{network}' disabled"),
        },
        NetworkKey::Group => match net.group.as_deref() {
            Some(g) => format!("network '{network}' assigned to group '{g}'"),
            None => format!("network '{network}' removed from its group"),
        },
    }
}

/// Every confirmation line a migrated command prints, pinned byte-for-byte.
///
/// Collapsing fourteen IPC variants onto the settings registry was allowed to
/// delete handlers; it was not allowed to change a single character the user
/// reads. These strings used to live in the deleted handlers, where nothing
/// guarded them, and the first pass of this refactor did silently regress five
/// of them to the generic "Set {key}." wording. Anyone editing a `*_set_message`
/// function should have to update this test on purpose.
#[cfg(test)]
mod tests {
    use super::*;

    fn mdns(v: bool) -> AppConfig {
        AppConfig {
            mdns_enabled: v,
            ..Default::default()
        }
    }

    fn download_dir(v: Option<&str>) -> AppConfig {
        AppConfig {
            download_dir: v.map(str::to_string),
            ..Default::default()
        }
    }

    fn download_user(v: Option<u32>) -> AppConfig {
        AppConfig {
            download_user: v,
            ..Default::default()
        }
    }

    #[test]
    fn global_keys_keep_the_exact_wording_their_handlers_printed() {
        assert_eq!(
            global_set_message(&AppConfig::default(), GlobalKey::Inbound, false),
            "Inbound policy updated."
        );
        assert_eq!(
            global_set_message(&AppConfig::default(), GlobalKey::Blocked, false),
            "Block list updated."
        );
        assert_eq!(
            global_set_message(&mdns(true), GlobalKey::Mdns, false),
            "mDNS discovery enabled."
        );
        assert_eq!(
            global_set_message(&mdns(false), GlobalKey::Mdns, false),
            "mDNS discovery disabled."
        );

        assert_eq!(
            global_set_message(
                &download_dir(Some("/srv/inbox")),
                GlobalKey::DownloadDir,
                false
            ),
            "download-dir set. Restart the daemon for changes to take effect."
        );
        assert_eq!(
            global_set_message(&download_dir(None), GlobalKey::DownloadDir, true),
            "download-dir cleared. Restart the daemon for changes to take effect."
        );

        assert_eq!(
            global_set_message(&download_user(Some(501)), GlobalKey::DownloadUser, false),
            "download-user set. Restart the daemon for changes to take effect."
        );
        assert_eq!(
            global_set_message(&download_user(None), GlobalKey::DownloadUser, true),
            "download-user cleared. Restart the daemon for changes to take effect."
        );

        // A key that never had a handler of its own keeps `ray config set`'s
        // generic wording, set and unset.
        let cfg = AppConfig::default();
        assert_eq!(
            global_set_message(&cfg, GlobalKey::Relay, false),
            "Set relay. Restart the daemon for changes to take effect."
        );
        assert_eq!(
            global_set_message(&cfg, GlobalKey::Relay, true),
            "Reset relay to default. Restart the daemon for changes to take effect."
        );
    }

    /// `cleared` follows the resulting value, not the `reset` flag, so setting
    /// an empty value reads the same as `--clear`.
    #[test]
    fn download_keys_report_cleared_whenever_the_value_ends_up_unset() {
        let cfg = AppConfig::default();
        assert!(cfg.download_dir.is_none());
        assert_eq!(
            global_set_message(&cfg, GlobalKey::DownloadDir, false),
            "download-dir cleared. Restart the daemon for changes to take effect."
        );
    }

    #[test]
    fn network_keys_keep_the_exact_wording_their_handlers_printed() {
        let mut net = config::empty_network_config("gaming");
        net.auto_accept_firewall = true;
        assert_eq!(
            net_set_message(&net, "gaming", NetworkKey::AutoAcceptFirewall),
            "auto-accept firewall suggestions enabled for 'gaming'"
        );
        net.auto_accept_firewall = false;
        assert_eq!(
            net_set_message(&net, "gaming", NetworkKey::AutoAcceptFirewall),
            "auto-accept firewall suggestions disabled for 'gaming'"
        );

        net.auto_accept_files = true;
        assert_eq!(
            net_set_message(&net, "gaming", NetworkKey::AutoAcceptFiles),
            "auto-accept files from your own devices enabled for 'gaming'"
        );
        net.auto_accept_files = false;
        assert_eq!(
            net_set_message(&net, "gaming", NetworkKey::AutoAcceptFiles),
            "auto-accept files from your own devices disabled for 'gaming'"
        );

        net.ephemeral_ttl_secs = Some(7200);
        assert_eq!(
            net_set_message(&net, "gaming", NetworkKey::EphemeralTtl),
            "ephemeral policy on 'gaming' set to 7200s"
        );
        net.ephemeral_ttl_secs = None;
        assert_eq!(
            net_set_message(&net, "gaming", NetworkKey::EphemeralTtl),
            "ephemeral policy on 'gaming' disabled"
        );

        net.group = Some("Company A".to_string());
        assert_eq!(
            net_set_message(&net, "gaming", NetworkKey::Group),
            "network 'gaming' assigned to group 'Company A'"
        );
        net.group = None;
        assert_eq!(
            net_set_message(&net, "gaming", NetworkKey::Group),
            "network 'gaming' removed from its group"
        );
    }

    /// None of the live-effect keys may claim a restart is needed: the firewall
    /// ones hot-swap the `ArcSwap` and the network ones are read on next use.
    #[test]
    fn live_keys_never_claim_a_restart_is_needed() {
        let net = config::empty_network_config("gaming");
        for &key in NetworkKey::ALL {
            let msg = net_set_message(&net, "gaming", key);
            assert!(!msg.contains("Restart"), "{key}: {msg}");
        }
    }
}
