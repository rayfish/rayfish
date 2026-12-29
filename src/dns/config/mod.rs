//! Every backend points the OS at the same address, the IPv6 one from
//! `resolver_addr`.
//!
//! OS-level DNS resolver configuration for Magic DNS.
//!
//! Configures the system to route `.ray` queries to our local resolver at
//! `[200::53]:53`.
//! macOS: SCDynamicStore with session keys (auto-cleanup on process exit).
//! Linux: systemd-resolved / resolvconf / direct /etc/resolv.conf.
//! FreeBSD: private resolvconf registration through local_unbound.

mod backend;
#[cfg(any(target_os = "freebsd", test))]
mod freebsd;
#[cfg(target_os = "illumos")]
mod illumos;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "linux", test))]
mod resolv_conf;
#[cfg(any(target_os = "linux", target_os = "illumos"))]
mod resolv_file;
#[cfg(windows)]
mod windows;

use std::net::{IpAddr, Ipv6Addr};
#[cfg(target_os = "macos")]
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::time::Duration;

use anyhow::Result;

#[cfg(target_os = "linux")]
pub use backend::SearchDomains;
pub use backend::{DnsConfigurator, SearchDomain, resolver_addr, search_domains_for};
#[cfg(target_os = "linux")]
pub(crate) use linux::nm_quiet_remove;
#[cfg(target_os = "linux")]
pub use linux::{
    Recapture, emergency_restore_resolv_conf, emergency_withdraw_resolvconf, run_resolv_reassert,
};
#[cfg(target_os = "macos")]
pub use macos::{DnsKeyState, dns_key_state, remove_dns_config};

#[cfg(target_os = "macos")]
use crate::DNS_DOMAIN;

/// Find this platform's DNS backend and apply it.
///
/// `mesh_v6` is this node's mesh IPv6: macOS publishes it as the address of the
/// service its resolver belongs to, which is what gets that resolver asked for
/// AAAA records at all (see `macos::write_service_config`). The other backends
/// have no use for it, and illumos has none for `tun_name` either.
// The allows are for those platforms, and for one with no backend at all.
#[allow(unreachable_code, unused_variables, clippy::diverging_sub_expression)]
pub async fn detect_and_configure(
    tun_name: &str,
    mesh_v6: Ipv6Addr,
) -> Result<Box<dyn DnsConfigurator>> {
    let configurator: Box<dyn DnsConfigurator> = {
        #[cfg(target_os = "macos")]
        {
            Box::new(macos::MacosDynamicStoreDns::new(
                live_system_upstreams(),
                tun_name.to_string(),
                mesh_v6,
            ))
        }
        #[cfg(target_os = "linux")]
        {
            linux::detect(tun_name).await
        }
        #[cfg(windows)]
        {
            Box::new(windows::WindowsDns::new(tun_name).await?)
        }
        #[cfg(target_os = "freebsd")]
        {
            Box::new(freebsd::FreeBsdLocalUnbound::new(tun_name))
        }
        #[cfg(target_os = "illumos")]
        {
            Box::new(illumos::IllumosResolvConf::new().await)
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            windows,
            target_os = "freebsd",
            target_os = "illumos"
        )))]
        anyhow::bail!("DNS configuration not supported on this platform");
    };
    configurator.apply().await?;
    Ok(configurator)
}

pub fn restore_stale_backups() {
    // macOS: clean up leftover /etc/resolver/pi from the old file-based approach.
    // SCDynamicStore session keys self-clean, so this is only needed once after upgrade.
    #[cfg(target_os = "macos")]
    {
        let resolver_file = PathBuf::from(format!("/etc/resolver/{DNS_DOMAIN}"));
        let backup = PathBuf::from(format!("/etc/resolver/{DNS_DOMAIN}.before-rayfish"));
        if backup.exists() {
            tracing::info!("removing stale /etc/resolver backup from old DNS approach");
            let _ = std::fs::copy(&backup, &resolver_file);
            let _ = std::fs::remove_file(&backup);
        }
        if resolver_file.exists()
            && let Ok(content) = std::fs::read_to_string(&resolver_file)
            && content.contains("rayfish")
        {
            tracing::info!("removing old /etc/resolver/{DNS_DOMAIN} (migrated to SCDynamicStore)");
            let _ = std::fs::remove_file(&resolver_file);
        }
    }

    #[cfg(target_os = "linux")]
    linux::restore_stale_backups();
    #[cfg(target_os = "illumos")]
    illumos::restore_stale_backup();
}

/// Remove all rayfish search domains (called on daemon shutdown).
///
/// Only the manager path needs this. The backends that own a file undo their
/// domains by undoing the file: direct mode restores the backup, resolvconf
/// withdraws the whole stanza.
pub async fn clear_search_domains(tun_name: &str) {
    // macOS clears by *removing* the keys, not by writing an empty search list.
    // The only caller is `DnsService::revert`, which has already run the
    // backend's own revert, and on macOS the sole way to set search domains is
    // `write_dns_config`, which rewrites `ServerAddresses` and (while the tunnel
    // flag is still up, which it is at this point in `deactivate`) the empty
    // catch-all match domain. Routing a *clear* through the *set* path therefore
    // re-armed the whole host's resolver, pointed at a `200::53` that stops
    // answering the moment the TUN goes down.
    #[cfg(target_os = "macos")]
    macos::remove_dns_config();
    // Linux clears the same way, for the same reason: the set path always
    // carries `~ray`, so an empty list sent through it re-registered `.ray` on
    // the link right after the backend's revert dropped it. Reverting the link
    // is what "no domains" means to resolved, and it is a no-op on a host where
    // resolved never held it.
    #[cfg(target_os = "linux")]
    linux::revert_resolved_link(tun_name).await;
    // Windows likewise: its set path always routes `.ray` too.
    #[cfg(windows)]
    if let Err(e) = windows::clear_search_domains_windows().await {
        tracing::warn!(error = %e, "failed to clear search domains");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = tun_name;
}

/// Hand the search domains to the OS DNS manager that already holds `.ray`
/// (resolved on Linux, SCDynamicStore on macOS), for a caller that holds no
/// backend. A no-op on a host with no manager at all.
pub(crate) async fn set_manager_search_domains(
    rayfish_domains: &[SearchDomain],
    tun_name: &str,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        macos::write_dns_config(rayfish_domains, tun_name)
    }
    #[cfg(target_os = "linux")]
    {
        linux::set_search_domains_linux(rayfish_domains, tun_name).await
    }
    #[cfg(windows)]
    {
        windows::set_search_domains_windows(rayfish_domains, tun_name).await
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (rayfish_domains, tun_name);
        Ok(())
    }
}

/// The system's default resolvers *right now*, read from `scutil --dns`, as
/// opposed to the set captured when the backend was detected.
///
/// [`DnsConfigurator::captured_upstreams`] is a snapshot taken once, before we
/// install our own configuration, and it stays frozen for the life of the
/// backend. That is wrong the moment the host's DNS moves under it: joining
/// another network, or another VPN connecting or disconnecting, replaces the
/// resolvers the snapshot names, and the forwarder keeps sending every non-`.ray`
/// name to addresses that have stopped answering. Connecting a VPN and then
/// restarting is the worst version, because the snapshot then holds *that VPN's*
/// resolvers and they become black holes the moment it disconnects.
///
/// See [`crate::daemon::dns_service::DnsService::run_upstream_refresh`], which
/// polls this and re-points the forwarder at whatever currently answers.
#[cfg(target_os = "macos")]
pub fn live_system_upstreams() -> Vec<IpAddr> {
    let out = crate::child::stdout_of("scutil", &["--dns"]).unwrap_or_default();
    parse_scutil_dns_upstreams(&out)
}

/// The nameservers of `resolver #1` (macOS's primary resolver) in
/// `scutil --dns` output, IPv4 and IPv6 alike, minus our own magic addresses.
/// A scoped link-local address (`fe80::1%en0`) is skipped: an `IpAddr` cannot
/// carry the zone, and without it the address is unreachable.
#[cfg(any(target_os = "macos", test))]
fn parse_scutil_dns_upstreams(out: &str) -> Vec<IpAddr> {
    let magic = [
        IpAddr::V4(crate::dns::MAGIC_DNS_V4),
        IpAddr::V6(crate::dns::MAGIC_DNS_V6),
    ];
    let mut ups = Vec::new();
    let mut in_first = false;
    for line in out.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("resolver #") {
            // Stop once we pass the first resolver block; take only #1.
            if in_first {
                break;
            }
            in_first = rest.trim() == "1";
            continue;
        }
        // `nameserver[0] : 2001:db8::1`: split at the first colon only, since
        // an IPv6 address is full of them.
        if in_first
            && t.starts_with("nameserver[")
            && let Some(ip) = t
                .split_once(':')
                .and_then(|(_, v)| v.trim().parse::<IpAddr>().ok())
            && !magic.contains(&ip)
            && !ups.contains(&ip)
        {
            ups.push(ip);
        }
    }
    ups
}

/// How often the macOS re-assert pass reads its own key back.
///
/// A plain delay, not a deadline like the Linux `REASSERT_TICK`: nothing else
/// drives that loop, so the interval is also the worst case for how long `.ray`
/// stays unresolvable after another VPN drops our key. The pass is one Mach IPC
/// round trip to configd, so it is cheap enough to ask often.
#[cfg(target_os = "macos")]
pub const SC_REASSERT_TICK: Duration = Duration::from_secs(5);

/// The host's own DNS servers, read the way this platform stores them.
///
/// This is not the Magic DNS forwarder's upstream set (that one is captured by
/// whichever backend takes DNS over, and only when one does). It answers a
/// different question: which resolvers does the *daemon* use for its own names,
/// the relay and the pkarr server. Called once, before the endpoint binds, so
/// what it reads is the host's configuration rather than ours.
///
/// `None` on a platform where we have no way to read them (Android keeps its
/// resolvers behind JNI, Windows behind the registry); the caller leaves such a
/// host on iroh's own system-defaults reader. `Some(vec![])` is the different
/// answer "we read the host's configuration and it holds nothing we can use",
/// which is a host the daemon must still work on.
/// A missing or unreadable resolv.conf also uses that empty set, so desktop
/// startup can use public fallbacks without depending on the file.
pub(crate) fn system_nameservers() -> Option<Vec<IpAddr>> {
    #[cfg(target_os = "linux")]
    let found = Some(resolv_conf::parse_resolv_nameserver_ips(
        &std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default(),
    ));
    #[cfg(target_os = "macos")]
    let found = Some(live_system_upstreams());
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let found: Option<Vec<IpAddr>> = None;

    // Nothing inside an overlay range is a resolver we can lean on: ours would
    // ask itself, and another VPN's answers only for as long as that VPN is up.
    // Both magic addresses live in those ranges, so this is also what keeps the
    // daemon's own lookups off its own data plane.
    Some(
        found?
            .into_iter()
            .filter(|ip| {
                !crate::membership::is_overlay_ip(*ip)
                    && !matches!(ip, IpAddr::V4(v4) if crate::membership::is_cgnat_range(*v4))
            })
            .collect(),
    )
}

/// No-op on non-Linux: only the direct `/etc/resolv.conf` takeover has artifacts
/// to restore.
#[cfg(not(target_os = "linux"))]
pub fn emergency_restore_resolv_conf() {}

/// No-op off Linux: no other platform registers a resolvconf stanza that a
/// crash can leave behind (FreeBSD's goes through local_unbound).
#[cfg(not(target_os = "linux"))]
pub fn emergency_withdraw_resolvconf() {}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn scutil_upstreams_include_ipv6() {
        let out = "\
DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.1.1
  nameserver[1] : 2001:db8::53
  nameserver[2] : fe80::1%en0
  nameserver[3] : 200::53
  nameserver[4] : 100.100.100.53
  flags    : Request A records, Request AAAA records

resolver #2
  domain   : local
  nameserver[0] : 10.0.0.1
";
        assert_eq!(
            parse_scutil_dns_upstreams(out),
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                "2001:db8::53".parse::<IpAddr>().unwrap(),
            ]
        );
    }
}
