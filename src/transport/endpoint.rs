//! Every endpoint of this node is bound with the same relay, discovery and QUIC
//! settings.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(feature = "tor")]
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::address_lookup::{PkarrPublisher, PkarrResolver};
use iroh::endpoint::{BindOpts, Builder, Connection, PortmapperConfig, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey};

use super::control_plane_dns::{
    configured_hosts, control_plane_nameservers, control_plane_resolver,
};
use super::protocol::{mesh_alpn, mesh_alpns};
use super::quic_config::quic_transport_config_with_window;
use super::underlay::UnderlayMonitor;
use crate::config::{AppConfig, QuicEngine, ServerOverride};
use crate::dht::mainline::{EndpointLookup, Mainline};
use crate::endpoint_hints::WarmLookup;
use crate::exit_node::LoopPrevention;

/// Fixed UDP port the endpoint binds so users can port-forward a stable, known
/// port for guaranteed direct reachability (Tailscale-style). Unlike an ephemeral
/// port, this stays the same across daemon restarts, so a manual router forward
/// keeps working and the external NAT mapping doesn't churn. iroh still does
/// automatic NAT traversal (UPnP/NAT-PMP/PCP), discovery, and relay fallback on
/// top of this. If the port is already taken, the endpoint falls back to an
/// ephemeral port (see `create_endpoint_with_alpns`).
pub const RAYFISH_LISTEN_PORT: u16 = 41383;

/// Some home routers take 1 to 4 seconds to answer a UPnP search and about 2 more
/// for each of the two documents it downloads. The portmapper's default of 1
/// second never finds them, and they then get no port mapping.
const UPNP_SEARCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Creates an iroh endpoint with the N0 preset (NAT traversal + relay fallback).
/// When `tor` is true and the `tor` feature is enabled, adds the Tor custom transport
/// alongside the default relay transport.
///
/// `settings` supplies the relay, discovery and DNS overrides, the warm path
/// hints and the congestion controller, all read once for this bind.
pub async fn create_endpoint_with_alpns(
    secret_key: SecretKey,
    alpns: Vec<Vec<u8>>,
    tor: bool,
    settings: &AppConfig,
) -> Result<(Endpoint, WarmLookup)> {
    let (endpoint, warm_lookup, _) =
        create_endpoint_with_discovery(secret_key, alpns, tor, settings).await?;
    Ok((endpoint, warm_lookup))
}

pub(crate) async fn create_endpoint_with_discovery(
    secret_key: SecretKey,
    alpns: Vec<Vec<u8>>,
    tor: bool,
    settings: &AppConfig,
) -> Result<(Endpoint, WarmLookup, Option<Mainline>)> {
    // Bind the fixed port so the daemon is reachable on a known, forwardable UDP
    // port across restarts. The builder is consumed by `.bind()`, so we rebuild
    // it for the ephemeral fallback. Falling back to port 0 keeps the guarantee
    // that the daemon always starts even if the fixed port is already in use.
    // Read the host's resolvers once, here, rather than per bind attempt: the
    // second attempt runs after the first failed, and this must be the host's
    // configuration as it stood before anything of ours touched it.
    let nameservers = control_plane_nameservers(
        &settings.dns_upstreams,
        crate::dns::config::system_nameservers(),
    );
    tracing::debug!(?nameservers, "control-plane DNS");

    // This lookup is intentionally additive to pkarr/mDNS, never a replacement.
    // Hints came from paths that previously completed an identity-authenticated
    // QUIC handshake; if an address has gone stale, iroh tries discovery as usual.
    let warm_lookup = WarmLookup::from_hints(settings.endpoint_hints.clone())?;
    let mainline = Mainline::start(&settings.discovery_dns);
    let bind = BindConfig {
        secret_key: &secret_key,
        alpns: &alpns,
        tor,
        relay: &settings.relay,
        discovery: &settings.discovery_dns,
        mainline: mainline.as_ref(),
        nameservers: &nameservers,
        dns_replace: settings.dns_upstreams.replace,
        warm_lookup: &warm_lookup,
        quic_engine: settings.quic_engine,
        quic_window: settings.quic_window_mib.bytes(),
        mesh_offload: settings.mesh_quic_offload_enabled(),
    };
    let ep = match bind_endpoint(&bind, RAYFISH_LISTEN_PORT).await {
        Ok(ep) => ep,
        Err(e) => {
            tracing::warn!(
                port = RAYFISH_LISTEN_PORT,
                error = %e,
                "fixed UDP port unavailable; falling back to an ephemeral port"
            );
            bind_endpoint(&bind, 0)
                .await
                .context("failed to bind iroh endpoint")?
        }
    };

    tracing::info!(id = %ep.id().fmt_short(), "iroh endpoint ready");

    Ok((ep, warm_lookup, mainline))
}

/// Everything a bind attempt needs except the port. The port is the one value
/// that differs between the fixed-port attempt and the ephemeral retry, so it
/// stays a plain argument and the rest travels as one named group.
#[derive(Clone, Copy)]
pub(super) struct BindConfig<'a> {
    pub(super) secret_key: &'a SecretKey,
    pub(super) alpns: &'a [Vec<u8>],
    pub(super) tor: bool,
    pub(super) relay: &'a ServerOverride,
    pub(super) discovery: &'a ServerOverride,
    pub(super) mainline: Option<&'a Mainline>,
    pub(super) nameservers: &'a [IpAddr],
    pub(super) dns_replace: bool,
    pub(super) warm_lookup: &'a WarmLookup,
    pub(super) quic_engine: QuicEngine,
    pub(super) quic_window: u64,
    pub(super) mesh_offload: bool,
}

/// Builds and binds an iroh endpoint on `port` with the N0 preset and (when
/// requested + compiled in) the Tor custom transport. Factored out so the caller
/// can retry with a different port after a collision. Port `0` means ephemeral.
///
/// Both families are bound, on the unspecified address of each: `0.0.0.0:port`
/// and `[::]:port`. Clearing the preset's IP transports to pin the port drops
/// *both* of the sockets it pre-configures, so re-adding only the v4 one would
/// leave the node without a v6 underlay: no direct v6 path, no v6 candidate
/// published, and a peer on an IPv6-only network reachable through a relay only.
/// The v6 bind is best-effort (`set_is_required(false)`), matching the preset,
/// since a host with IPv6 disabled must still start.
pub(super) async fn bind_endpoint(cfg: &BindConfig<'_>, port: u16) -> Result<Endpoint> {
    let BindConfig {
        secret_key,
        alpns,
        tor,
        relay,
        discovery,
        mainline,
        nameservers,
        dns_replace,
        warm_lookup,
        quic_engine,
        quic_window,
        mesh_offload,
    } = *cfg;
    let mut builder = Endpoint::builder(presets::N0)
        .secret_key(secret_key.clone())
        .alpns(alpns.to_vec())
        .clear_ip_transports()
        .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
        .context("invalid IPv4 bind address")?
        .bind_addr_with_opts(
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
            BindOpts::default().set_is_required(false),
        )
        .context("invalid IPv6 bind address")?
        // Rayfish's data plane is one QUIC connection per peer carrying TUN
        // packets in DATAGRAM frames, with a few reliable control streams on the
        // same connection. Tune the transport config for that shape:
        //   - `send_fairness(false)`: no competing data streams of equal priority
        //     to round-robin, so fairness scheduling is pure overhead. (Affects
        //     stream scheduling only, not datagrams, but is the correct setting and
        //     removes a small amount of per-packet work.)
        //   - QUIC segmentation offload coalesces same-destination segments
        //     into one sendmsg. When the kernel refuses a GSO send, the socket
        //     falls back to single datagrams for every connection on it.
        //   - Datagrams enabled (iroh/noq default `Some` receive buffer), with a
        //     bounded send buffer. The forwarding path never waits for capacity;
        //     when the queue is full, noQ discards older datagrams.
        // Both forwarding engines use loss-tolerant congestion control.
        .transport_config(quic_transport_config_with_window(
            quic_engine,
            quic_window,
            mesh_offload,
        ))
        // Hide overlay and unroutable addresses from iroh's view of the local
        // network, so a mesh IP bound on the TUN is never published, offered as a
        // holepunch candidate, or kept as a path after a network change (and so
        // never dialed by a peer, which would loop the underlay back through the
        // tunnel). Stays bound to `0.0.0.0`, so multi-homing / roaming is
        // unaffected.
        .network_monitor(UnderlayMonitor::new().await?)
        .portmapper_config(PortmapperConfig::with_upnp_search_timeout(
            UPNP_SEARCH_TIMEOUT,
        ));

    builder = builder.dns_resolver(control_plane_resolver(
        nameservers,
        dns_replace,
        configured_hosts(relay, discovery),
    )?);

    // Loop prevention for the exit-node client full-tunnel: keep iroh's own sockets
    // (the underlay UDP sockets and the relay connection) off the default route that
    // `ray up` points into the TUN, instead of looping the transport back through the
    // tunnel it is carrying. See `exit_node::LoopPrevention`.
    builder = builder.configure_socket(LoopPrevention::hook());

    // Override the N0 preset's relay / discovery defaults when configured.
    builder = builder.relay_mode(RelayMode::Custom(preferred_relays(relay)?));
    builder = apply_discovery(builder, discovery)?;
    if let Some(mainline) = mainline {
        builder = builder.address_lookup(EndpointLookup::new(mainline.clone(), secret_key.clone()));
    }
    // `discovery-dns = replace` clears the preset lookup chain above, so add
    // this after `apply_discovery`: warm hints must remain available regardless
    // of whether the operator replaces the public discovery service.
    builder = builder.address_lookup(warm_lookup.clone());

    #[cfg(feature = "tor")]
    if tor {
        let tor_transport = iroh_tor_transport::TorCustomTransport::builder()
            .build(secret_key.clone())
            .await
            .context("failed to create Tor transport — is Tor running with ControlPort 9051?")?;
        builder = builder
            .add_custom_transport(
                tor_transport.clone() as Arc<dyn iroh::endpoint::transports::CustomTransport>
            )
            .address_lookup(tor_transport.discovery());
        tracing::info!("Tor transport enabled");
    }

    #[cfg(not(feature = "tor"))]
    if tor {
        anyhow::bail!("Tor support requires building with --features tor");
    }

    builder.bind().await.context("failed to bind iroh endpoint")
}

/// The relays an endpoint is bound with: the configured ones, or iroh's defaults
/// when none are configured. Each call returns its own map, because a bound
/// endpoint edits the one it was given.
pub(crate) fn preferred_relays(o: &ServerOverride) -> Result<RelayMap> {
    let urls = crate::config::relay_urls(o)?;
    if urls.is_empty() {
        return Ok(iroh::endpoint::default_relay_mode().relay_map());
    }
    let relays: Vec<RelayUrl> = urls
        .iter()
        .map(|u| u.parse().with_context(|| format!("invalid relay URL: {u}")))
        .collect::<Result<_>>()?;
    Ok(RelayMode::custom(relays).relay_map())
}

/// The relays to use while no preferred one connects: iroh's defaults, unless
/// they are already preferred or the override replaces them.
pub(crate) fn fallback_relays(o: &ServerOverride) -> Option<RelayMap> {
    (!o.is_unset() && !o.replace).then(|| iroh::endpoint::default_relay_mode().relay_map())
}

/// Every relay this node can move to by itself, for routing them all around a
/// full tunnel.
#[cfg(target_os = "macos")]
pub(crate) fn every_relay(o: &ServerOverride) -> Result<RelayMap> {
    let relays = preferred_relays(o)?;
    if let Some(fallback) = fallback_relays(o) {
        relays.extend(&fallback);
    }
    Ok(relays)
}

/// Apply a discovery-DNS override to the endpoint builder. Each configured URL
/// is registered as a pkarr publisher + resolver. Replace mode first clears the
/// preset's address-lookup services (n0 pkarr/DNS); augment mode stacks on top.
fn apply_discovery(mut builder: Builder, o: &ServerOverride) -> Result<Builder> {
    let urls = crate::config::discovery_urls(o)?;
    if urls.is_empty() {
        return Ok(builder);
    }
    if o.replace {
        builder = builder.clear_address_lookup();
    }
    for u in urls {
        let url: url::Url = u
            .parse()
            .with_context(|| format!("invalid discovery URL: {u}"))?;
        builder = builder
            .address_lookup(PkarrPublisher::builder(url.clone()))
            .address_lookup(PkarrResolver::builder(url));
    }
    Ok(builder)
}

/// Connects to a peer by EndpointId with a specific ALPN. iroh handles
/// NAT traversal and falls back to relay if direct connection fails.
pub async fn connect_to_peer_with_alpn(
    ep: &Endpoint,
    id: EndpointId,
    alpn: &[u8],
) -> Result<Connection> {
    let addr: EndpointAddr = id.into();
    let mut candidates = vec![alpn.to_vec()];
    if alpn == mesh_alpn() {
        candidates.extend(mesh_alpns().into_iter().skip(1));
    }
    let mut mismatch = None;
    for candidate in candidates {
        match ep.connect(addr.clone(), &candidate).await {
            Ok(conn) => {
                tracing::info!(
                    peer = %conn.remote_id().fmt_short(),
                    alpn = %String::from_utf8_lossy(&candidate),
                    "connected to peer"
                );
                return Ok(conn);
            }
            Err(e) if is_alpn_mismatch(&e.to_string()) => mismatch = Some(e),
            Err(e) => return Err(e).context("failed to connect to peer"),
        }
    }
    let error = mismatch.expect("at least one ALPN candidate was tried");
    Err(error).context(
        "no shared protocol with peer; it may be running an incompatible rayfish version (run `ray update`)",
    )
}

/// Heuristic: does a connect error look like an ALPN mismatch (no protocol the
/// two peers share)? iroh/quinn surfaces this as "peer doesn't support any known
/// protocol" / a TLS `no_application_protocol` alert. Matching the message keeps
/// us robust across iroh patch releases without depending on exact error enums.
pub(crate) fn is_alpn_mismatch(err: &str) -> bool {
    let e = err.to_lowercase();
    e.contains("known protocol") || e.contains("application protocol")
}

/// Heuristic: did a connect fail because whoever answered is not the endpoint
/// we dialed? iroh surfaces this as rustls' "invalid peer certificate"
/// (`UnknownIssuer`), since TLS pins the endpoint id. Matched on the message for
/// the same reason as [`is_alpn_mismatch`].
///
/// It means a direct address we hold for the peer now reaches someone else,
/// typically a NAT mapping that moved to another device. iroh sends the first
/// handshake packet to every known path at once, so that one stale address
/// fails the whole dial even when the relay path would have worked.
pub(crate) fn is_wrong_peer(err: &str) -> bool {
    err.to_lowercase().contains("invalid peer certificate")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerOverride;
    use iroh::RelayUrl;

    #[test]
    fn default_relays_are_a_fallback_unless_replaced() {
        let custom: RelayUrl = "https://relay.example.com".parse().unwrap();
        let defaults = iroh::endpoint::default_relay_mode().relay_map();
        let configured = |replace| ServerOverride {
            servers: vec![custom.to_string()],
            replace,
        };

        let unset = ServerOverride::default();
        assert_eq!(preferred_relays(&unset).unwrap(), defaults);
        assert_eq!(fallback_relays(&unset), None);

        for (replace, fallback) in [(false, Some(defaults)), (true, None)] {
            let relays = preferred_relays(&configured(replace)).unwrap();
            assert_eq!(
                relays.urls::<Vec<RelayUrl>>(),
                std::slice::from_ref(&custom)
            );
            assert_eq!(fallback_relays(&configured(replace)), fallback);
        }
    }

    #[test]
    fn alpn_mismatch_classifier() {
        // iroh/quinn phrasings for "no shared ALPN".
        assert!(is_alpn_mismatch(
            "connection closed: peer doesn't support any known protocol"
        ));
        assert!(is_alpn_mismatch(
            "the cryptographic handshake failed: no application protocol"
        ));
        // Unrelated failures must not be misclassified as version mismatches.
        assert!(!is_alpn_mismatch("connection timed out"));
        assert!(!is_alpn_mismatch("connection refused"));
    }
}
