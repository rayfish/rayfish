//! iroh endpoint setup and peer connection management.
//!
//! One iroh [`Endpoint`] handles all networks. Mesh ALPNs select the wire
//! version; network selection happens inside each connection.

use std::collections::HashSet;
use std::io::{self, ErrorKind};
use std::iter;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result};
#[cfg(test)]
use iroh::address_lookup::memory::MemoryLookup;
use iroh::dns::DnsResolver;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use iroh::dns::NameserverConfig;
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey,
    address_lookup::{PkarrPublisher, PkarrResolver},
    endpoint::Connection,
    endpoint::presets,
    endpoint::{
        BindOpts, Builder, DefaultNetworkMonitor, NetworkChange, NetworkMonitor, NetworkState,
        QuicTransportConfig, SocketConfigurator,
    },
};
use socket2::{Domain, Protocol, SockRef, Socket, Type};

use crate::config::{AppConfig, QuicEngine, ServerOverride};
use crate::dht::mainline::{EndpointLookup, Mainline};
use crate::endpoint_hints::WarmLookup;
use crate::exit_node::{LoopPrevention, is_transitable};

mod congestion;

use congestion::LossTolerantConfig;
use std::sync::Arc;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod dns;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod dns_socket;
mod encrypted_first;

/// ALPN for the file-transfer protocol. Version 3 adds offer identities,
/// receipt replies, and acknowledged decline notifications. Bump on a breaking
/// change to the file wire protocol. iroh negotiates the ALPN at the QUIC
/// handshake, so a peer on a different version shares no common ALPN and the
/// transfer simply can't connect: the version gate needs no in-band check.
pub const FILES_ALPN: &[u8] = b"rayfish/files/3";

/// Identity-level ALPN for the `ray connect` friend-request handshake. Unlike
/// `network_alpn`, this is not per-network: it accepts connection requests
/// addressed to this node's identity. The trailing `/1` is its protocol
/// version, **bump it on any breaking change to the `ConnectMsg` handshake**;
/// peers on different versions can't negotiate a connection (transport-enforced).
pub const CONNECT_ALPN: &[u8] = b"rayfish/connect/2";

/// ALPN for delivering a private invitation (`ConnectMsg::InviteOffer`) to a
/// user's identity. Separate from [`CONNECT_ALPN`] so a node too old to read
/// an offer fails the handshake instead of the message: the sender can tell
/// it apart from an offline or refusing recipient and stop retrying.
pub const INVITE_ALPN: &[u8] = b"rayfish/invite/1";

/// Fixed UDP port the endpoint binds so users can port-forward a stable, known
/// port for guaranteed direct reachability (Tailscale-style). Unlike an ephemeral
/// port, this stays the same across daemon restarts, so a manual router forward
/// keeps working and the external NAT mapping doesn't churn. iroh still does
/// automatic NAT traversal (UPnP/NAT-PMP/PCP), discovery, and relay fallback on
/// top of this. If the port is already taken, the endpoint falls back to an
/// ephemeral port (see `create_endpoint_with_alpns`).
pub const RAYFISH_LISTEN_PORT: u16 = 41383;

/// Latest mesh wire-protocol version. The endpoint also accepts v6 and v5 so old
/// peers can connect during the rollouts. Bump this on breaking changes; keep
/// each supported older ALPN bound to its own wire behavior.
///
/// Bumped to 2 for the single-connection-per-identity change: one mesh ALPN carries
/// every shared network (network selection is now in-band, a `ControlFrame.net`
/// per control message and a `u16` handle tag per datagram, not encoded in the
/// ALPN as it was in v1's `rayfish/net/<v>/<prefix>`). Version 2 is an unreleased,
/// in-flight breaking batch (the last released version is 1), so later breaking
/// wire changes on this branch fold into 2 rather than bumping again: e.g.
/// `ControlMsg::SignedRecord`, by which a coordinator hands a (re)connecting member
/// its current network-key-signed pkarr record over the mesh so the member
/// converges to the live roster in ~1s instead of waiting out a stale DHT lookup
/// plus the group poll; and `Welcome.direct_key`, which folds a direct
/// (`ray connect`) network's co-coordinator key grant into the join handshake's
/// Welcome (deterministic) instead of a separate best-effort `AdminGrant` stream.
///
/// A new *variant* does not bump this version: the frame reader skips any frame
/// it cannot decode (so an unknown `ControlMsg` variant is dropped, not fatal)
/// and nacks it with `ControlMsg::NotSupported` so the mismatch shows in the
/// sender's log (builds before the nack existed skip silently). A new *field*
/// does. Every frame and blob is msgpack array-encoded (`to_vec`), so a struct's
/// slot count is part of the wire: a new build reads an older peer's shorter
/// array and defaults the tail (`serde(default)`), but the older peer reads the
/// longer one and rejects it whole. Both ends of a connection share this ALPN,
/// so an un-bumped field addition leaves the old side dropping and nacking every
/// frame that carries it, on a connection that stays up and no longer works.
/// Under the map encoding this was free, and exit nodes are what that bought: a
/// v2 peer predating `ControlMsg::ExitNodeOffer` and `Member.exit_node` stayed
/// connected and simply could not offer or discover exit nodes until updated.
/// Compact gave that up. Bump for anything that changes a struct's shape, and
/// for anything an old peer would *misinterpret* (removed or repurposed fields
/// and variants, changed semantics of existing ones).
///
/// Version 6 adds fragmentation below IP so a 1280-byte IPv6 packet survives
/// paths whose QUIC datagram budget is smaller. A v5 connection sends whole
/// packets only; its reader cannot decode fragment framing.
///
/// Version 7 tells a device which pairing an unpair notice ends
/// (`ControlMsg::PairingRevoked`), so a notice read after the device paired
/// again is not taken for one about the new pairing. A v6 or v5 connection
/// carries the bare `ControlMsg::Unpaired` instead; nothing else differs from
/// v6.
/// Version 8 appends network DNS policy to the signed group blob.
/// Older builds reject the longer array, so they must upgrade before joining.
pub const MESH_PROTOCOL_VERSION: u32 = 8;
/// Older mesh versions this build speaks, newest first. Add a version here only
/// after its connection-scoped wire behavior is implemented and tested.
pub const MESH_BACKWARDS_COMPAT: &[u32] = &[6, 5];
/// Group blobs now carry DNS policy. Older peers may still receive compatible
/// control messages, but new joins must understand the signed roster format.
pub const MESH_RECORD_VERSION: u32 = MESH_PROTOCOL_VERSION;
pub const MESH_V6_ALPN: &[u8] = b"rayfish/mesh/6";
pub const MESH_V5_ALPN: &[u8] = b"rayfish/mesh/5";

/// Capability bits a peer advertises in its `MeshHello.features`. These are
/// negotiated inside each mesh connection, so adding one needs no version bump:
/// a peer acts on a bit only if the other side set it, and an absent `features`
/// field decodes to `0` (a peer on a build that predates the bit). This is how
/// idle-close coexists with v0.2.0 peers, which speak mesh v2 but do not
/// understand [`forward::IDLE_CODE`](crate::forward::IDLE_CODE): we simply never
/// idle-close a connection whose peer did not advertise `FEATURE_IDLE_CLOSE`.
pub const FEATURE_IDLE_CLOSE: u64 = 1 << 0;
/// IPv4 exit datagrams use a local client address and gateway NAT leases.
pub const FEATURE_EXIT_IPV4: u64 = 1 << 1;

/// The preferred mesh ALPN. Unlike the old per-network `rayfish/net/<v>/<prefix>`,
/// a peer holds one QUIC connection carrying all networks we share.
/// The accept loop dispatches every mesh connection to one connection handler,
/// which routes each control message to the right network by its `ControlFrame.net`.
pub fn mesh_alpn() -> Vec<u8> {
    format!("rayfish/mesh/{MESH_PROTOCOL_VERSION}").into_bytes()
}

pub fn mesh_alpns() -> Vec<Vec<u8>> {
    iter::once(MESH_PROTOCOL_VERSION)
        .chain(MESH_BACKWARDS_COMPAT.iter().copied())
        .map(|version| format!("rayfish/mesh/{version}").into_bytes())
        .collect()
}

/// Public resolvers appended to the endpoint's nameserver list so the daemon can
/// still find the relay and the pkarr server when the host's own DNS is down.
///
/// This is not a second resolver for the user's traffic: the endpoint's resolver
/// is only ever asked for iroh's public infrastructure names, so nothing about
/// the mesh or the names on it goes here. An operator who names their own
/// upstreams with `replace` gets exactly those instead (see
/// [`control_plane_nameservers`]).
pub(crate) const PUBLIC_FALLBACK_DNS: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
];

/// At most this many nameservers are handed to the endpoint, so a host with a
/// long resolv.conf doesn't turn every lookup into a fan-out. Keep at least one
/// server from each family when both are available.
const MAX_CONTROL_PLANE_NAMESERVERS: usize = 4;

/// The nameservers the daemon uses for its *own* lookups: the operator's
/// configured upstreams, then the host's, then a public fallback.
///
/// The fallback is the point. Without it the daemon inherits whatever the host's
/// resolv.conf claims, and a machine whose only nameserver stopped answering
/// takes rayfish down with it: no relay, no pkarr, `ray join` reporting a DNS
/// failure the user cannot act on (#111). `replace` suppresses it, because an
/// operator who said "only these servers" means it.
///
/// `system` has already had overlay addresses filtered out
/// ([`dns::config::system_nameservers`](crate::dns::config::system_nameservers)),
/// which is what keeps our own magic IP out of this list: pointing the daemon at
/// its own Magic DNS makes the control plane depend on the data plane it is
/// there to bring up. `None` means the platform keeps its resolvers somewhere we
/// cannot read (Android, Windows), which is a different thing from a host that
/// has none: with nothing configured either, the answer is an empty list and the
/// platform's own reader stays behind encrypted DNS. Naming a plain public
/// server there would step over Android's Private DNS with cleartext.
fn control_plane_nameservers(o: &ServerOverride, system: Option<Vec<IpAddr>>) -> Vec<IpAddr> {
    if system.is_none() && o.servers.is_empty() {
        return Vec::new();
    }
    let mut out = crate::config::resolve_upstreams(o, system.unwrap_or_default());
    if !o.replace {
        out.extend(PUBLIC_FALLBACK_DNS);
    }
    let mut seen = HashSet::new();
    out.retain(|ip| {
        !crate::membership::is_overlay_ip(*ip)
            && !matches!(ip, IpAddr::V4(v4) if crate::membership::is_cgnat_range(*v4))
            && !is_foreign_overlay_ip(*ip)
            && seen.insert(*ip)
    });
    let other_family = out.first().and_then(|first| {
        out.iter()
            .copied()
            .find(|ip| ip.is_ipv4() != first.is_ipv4())
    });
    out.truncate(MAX_CONTROL_PLANE_NAMESERVERS);
    if let Some(ip) = other_family
        && out.iter().all(|kept| kept.is_ipv4() != ip.is_ipv4())
    {
        out.truncate(MAX_CONTROL_PLANE_NAMESERVERS - 1);
        out.push(ip);
    }
    out
}

/// The resolver for the endpoint's own names (the relay, the pkarr server).
///
/// Encrypted public DNS comes first and `nameservers` only when it fails; see
/// [`encrypted_first`] for why plain DNS cannot go first or race it. Names
/// under `local_names`, the configured relay and discovery hosts, ask
/// `nameservers` first. With `replace`, the operator's servers are the only
/// ones asked.
///
/// On Linux and macOS both tiers send from sockets kept off the exit tunnel,
/// and name explicit servers instead of iroh's default, which reads resolv.conf
/// at bind and keeps it for the endpoint's life: a resolv.conf that already
/// points at our magic IP (a restart before the revert, a crash) would make
/// the control plane wait on the data plane it exists to bring up. Elsewhere an
/// empty list leaves the platform's own resolver behind encrypted DNS (Android
/// reads it over JNI).
fn control_plane_resolver(
    nameservers: &[IpAddr],
    dns_replace: bool,
    local_names: Vec<String>,
) -> Result<DnsResolver> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if dns_replace {
            return dns::plain(nameservers);
        }
        let fallback = if nameservers.is_empty() {
            DnsResolver::new()
        } else {
            dns::plain(nameservers)?
        };
        Ok(encrypted_first::resolver(
            dns::encrypted()?,
            fallback,
            local_names,
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let plain = DnsResolver::builder()
            .add_nameserver_configs(nameservers.iter().copied().map(NameserverConfig::udp));
        if dns_replace {
            // Honour an explicit replacement even when every entry was an
            // overlay address. DNS failure must not select a public resolver.
            return Ok(plain.disable_fallback().build());
        }
        let fallback = if nameservers.is_empty() {
            DnsResolver::new()
        } else {
            plain.build()
        };
        // HTTPS before TLS: the resolver starts the first few servers in this
        // order, and a network that drops port 853 must not hold every slot.
        let encrypted = PUBLIC_ENCRYPTED_DNS
            .into_iter()
            .map(NameserverConfig::https)
            .chain(PUBLIC_ENCRYPTED_DNS.into_iter().map(NameserverConfig::tls));
        let encrypted = DnsResolver::builder()
            .add_nameserver_configs(encrypted)
            .disable_fallback()
            .build();
        Ok(encrypted_first::resolver(encrypted, fallback, local_names))
    }
}

/// The DNS names of the relay and discovery servers the operator configured.
/// The `rayfish` presets are public names, so they stay encrypted-first.
fn configured_hosts(relay: &ServerOverride, discovery: &ServerOverride) -> Vec<String> {
    relay
        .servers
        .iter()
        .chain(&discovery.servers)
        .filter(|entry| entry.as_str() != "rayfish")
        .filter_map(|entry| match url::Url::parse(entry).ok()?.host()? {
            url::Host::Domain(name) => Some(name.to_owned()),
            url::Host::Ipv4(_) | url::Host::Ipv6(_) => None,
        })
        .collect()
}

/// Public resolvers for encrypted DNS where hickory's server groups are not
/// used. Their certificates name these addresses.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const PUBLIC_ENCRYPTED_DNS: [IpAddr; 6] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    IpAddr::V6(Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe)),
];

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
struct BindConfig<'a> {
    secret_key: &'a SecretKey,
    alpns: &'a [Vec<u8>],
    tor: bool,
    relay: &'a ServerOverride,
    discovery: &'a ServerOverride,
    mainline: Option<&'a Mainline>,
    nameservers: &'a [IpAddr],
    dns_replace: bool,
    warm_lookup: &'a WarmLookup,
    quic_engine: QuicEngine,
    quic_window: u64,
    mesh_offload: bool,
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
async fn bind_endpoint(cfg: &BindConfig<'_>, port: u16) -> Result<Endpoint> {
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
    #[allow(unused_mut)]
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
        .network_monitor(UnderlayMonitor::new().await?);

    builder = builder.dns_resolver(control_plane_resolver(
        nameservers,
        dns_replace,
        configured_hosts(relay, discovery),
    )?);

    // Loop prevention for the exit-node client full-tunnel: keep iroh's own sockets
    // (the underlay UDP sockets and the relay connection) off the default route that
    // `ray up` points into the TUN, instead of looping the transport back through the
    // tunnel it is carrying. See `exit_node::LoopPrevention`.
    builder = builder.configure_socket(LoopPrevention);

    // Override the N0 preset's relay / discovery defaults when configured.
    if let Some(mode) = build_relay_mode(relay)? {
        builder = builder.relay_mode(mode);
    }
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

/// Tailscale's IPv6 ULA range. Its IPv4 half is inside `100.64.0.0/10`, which
/// [`crate::membership::is_overlay_ip`] already covers, but the v6 half looks
/// like an ordinary private address to iroh. Named here rather than in
/// `membership` because it is not *our* overlay: this is only about what we
/// publish, not about what counts as a mesh address.
const TAILSCALE_ULA: (u16, u16, u16) = (0xfd7a, 0x115c, 0xa1e0);

/// True for an address belonging to another VPN's overlay, which we must not
/// advertise as a way to reach this node.
fn is_foreign_overlay_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0], s[1], s[2]) == TAILSCALE_ULA
        }
        std::net::IpAddr::V4(_) => false,
    }
}

/// A [`NetworkMonitor`] that hides rayfish overlay addresses (`200::/7`) and
/// `100.64.0.0/10` from iroh. The mesh IP is bound on the TUN device; without this
/// iroh would discover it, advertise it (pkarr/DNS and in-band NAT-traversal), and
/// peers would dial it, looping the underlay back through the tunnel we carry.
///
/// Another VPN's overlay is hidden too. A host running rayfish alongside
/// Tailscale would otherwise publish its tailnet address in a public pkarr
/// record: it names a network no rayfish peer can route to, and it leaks the
/// fact (and address) of that tailnet to anyone who reads the record.
///
/// A *global* address whose family this host cannot currently route goes too. A
/// co-resident VPN that takes one family down (Mullvad with IPv6 disabled removes
/// the v6 default, and every v6 send then fails with `EHOSTUNREACH`) leaves the
/// addresses of that family bound and discoverable, so without this we keep
/// publishing them and peers keep dialling them: each dial opens a path we cannot
/// answer on, it closes, and the pair churns for as long as the VPN is up.
///
/// The monitor is iroh's only view of local addresses, so a hidden address is
/// also out of path recovery after a network change. It does not see addresses
/// iroh learns elsewhere: QAD reflexive addresses, port mappings, and configured
/// external addresses.
///
/// The default monitor only reports a change when the interface state differs,
/// and losing only the v6 default route (the Mullvad case) is not one. So the
/// routability probe also runs every [`EGRESS_RECHECK`] and on
/// [`Endpoint::network_change`], which rayfish calls when it changes routing
/// itself, and a change is emitted when the filtered state differs.
#[derive(Debug)]
struct UnderlayMonitor {
    inner: DefaultNetworkMonitor,
    recheck: tokio::sync::watch::Sender<()>,
}

/// How often the routability probe runs without a network change. iroh re-ran
/// the old direct address filter on its periodic re-stun, every 20 to 26 seconds.
const EGRESS_RECHECK: std::time::Duration = std::time::Duration::from_secs(20);

impl UnderlayMonitor {
    async fn new() -> Result<Self> {
        let inner = DefaultNetworkMonitor::new()
            .await
            .context("failed to watch the local network")?;
        Ok(Self {
            inner,
            recheck: tokio::sync::watch::channel(()).0,
        })
    }
}

impl NetworkMonitor for UnderlayMonitor {
    fn state(&self) -> NetworkState {
        underlay_state(self.inner.state(), family_can_egress)
    }

    fn changes(&self) -> futures::stream::BoxStream<'static, NetworkChange> {
        use futures::StreamExt;
        use tokio::time::{Instant, MissedTickBehavior, interval_at};

        struct Changes {
            inner: DefaultNetworkMonitor,
            changes: futures::stream::BoxStream<'static, NetworkChange>,
            recheck: tokio::sync::watch::Receiver<()>,
            ticks: tokio::time::Interval,
            last: NetworkState,
        }

        let mut ticks = interval_at(Instant::now() + EGRESS_RECHECK, EGRESS_RECHECK);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let changes = Changes {
            changes: self.inner.changes(),
            last: self.state(),
            inner: self.inner.clone(),
            recheck: self.recheck.subscribe(),
            ticks,
        };
        futures::stream::unfold(changes, |mut c| async move {
            loop {
                let (mut change, from_inner) = tokio::select! {
                    change = c.changes.next() => (change?, true),
                    _ = c.ticks.tick() => (NetworkChange::new(c.inner.state(), false), false),
                    Ok(()) = c.recheck.changed() => {
                        (NetworkChange::new(c.inner.state(), false), false)
                    }
                };
                change.state = underlay_state(change.state, family_can_egress);
                // A change from the default monitor is always passed on, a recheck
                // only when it found something different.
                if from_inner || change.state != c.last {
                    c.last = change.state.clone();
                    return Some((change, c));
                }
            }
        })
        .boxed()
    }

    fn network_change(&self) -> futures::future::BoxFuture<'static, ()> {
        let inner = self.inner.network_change();
        let recheck = self.recheck.clone();
        Box::pin(async move {
            inner.await;
            recheck.send_replace(());
        })
    }
}

/// `state` with the addresses [`keeps_addr`] rejects removed.
///
/// A family whose global addresses were dropped as unroutable is also marked
/// absent, so iroh stops probing it with QAD. Nothing else lowers the flags: a
/// host whose only v4 address is a carrier `100.64.0.0/10` one still reaches the
/// internet over v4, and QAD is what finds its public address.
fn underlay_state(mut state: NetworkState, can_egress: impl Fn(IpAddr) -> bool) -> NetworkState {
    let mut v4 = None;
    let mut v6 = None;
    state.addrs.retain(|addr| {
        keeps_addr(addr.ip, |ip| {
            let verdict = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
            *verdict.get_or_insert_with(|| can_egress(ip))
        })
    });
    state.have_v4 &= v4 != Some(false);
    state.have_v6 &= v6 != Some(false);
    state
}

/// Whether an address stays visible to iroh, with the routability probe passed in so it can be tested
/// without depending on the host's routing table, and so it runs only when the
/// answer can matter.
fn keeps_addr(ip: IpAddr, can_egress: impl FnOnce(IpAddr) -> bool) -> bool {
    if crate::membership::is_overlay_ip(ip)
        || matches!(ip, IpAddr::V4(v4) if crate::membership::is_cgnat_range(v4))
        || is_foreign_overlay_ip(ip)
    {
        return false;
    }
    // Only a globally routable candidate is probed. A LAN-scope one (ULA,
    // link-local, private v4) is a path to an on-link peer, and whether this host
    // has a *global* route for the family says nothing about whether that path
    // works. Probing anyway would drop a working LAN address on the common home
    // network that has ULA addressing and no IPv6 from its ISP, trading the churn
    // this fixes for a direct path lost. `is_transitable` is the same
    // "public, globally routable unicast" question the exit node asks of a transit
    // destination, asked here of our own candidate.
    !is_transitable(ip) || can_egress(ip)
}

/// Destinations the probe below looks up. Both are documentation ranges (RFC 3849,
/// RFC 5737): `connect` on a UDP socket only consults the routing table and sends
/// nothing, and a range reserved for documentation could not reach a real host even
/// if that ever stopped being true.
const PROBE_DST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const PROBE_DST_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// Whether this host can currently route `ip`'s family off-link.
///
/// The question is asked per family rather than per address, so one probe
/// answers for every global address of that family.
///
/// The probe carries [`LoopPrevention`] because iroh's own sockets do. Without it
/// the lookup consults a different routing table than the transport actually uses
/// (on Linux the fwmark rule sends marked traffic to `main`), and the answer would
/// describe a path no real socket takes.
///
/// Fails open: only an explicit "no route" verdict drops an address. Every other
/// error keeps it, because a probe that cannot run is not evidence that the family
/// is dead, and the cost of being wrong here is a node that publishes no addresses
/// at all. `EADDRNOTAVAIL` is deliberately on the keep side: it means the kernel
/// found no *source* address for the family, which is a host with no such address
/// at all rather than one whose route was taken away, and that host has no global
/// candidate of that family to filter in the first place.
fn family_can_egress(ip: IpAddr) -> bool {
    let (domain, dst) = match ip {
        IpAddr::V4(_) => (Domain::IPV4, SocketAddr::from((PROBE_DST_V4, 9))),
        IpAddr::V6(_) => (Domain::IPV6, SocketAddr::from((PROBE_DST_V6, 9))),
    };
    let Ok(sock) = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)) else {
        return true;
    };
    let _ = LoopPrevention.configure(SockRef::from(&sock), domain);
    match sock.connect(&dst.into()) {
        Ok(()) => true,
        Err(e) => !is_unroutable(&e),
    }
}

/// Whether a `connect` error means the kernel has no route for the family, as
/// opposed to anything else that can go wrong while probing.
fn is_unroutable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable
    )
}

/// The FQ-CoDel scheduler fills only part of this; see `forward::fq_codel`.
const FQ_CODEL_SEND_BUFFER_SIZE: usize = if cfg!(target_os = "linux") {
    256 * 1024
} else {
    16 * 1024
};
const STANDALONE_SEND_BUFFER_SIZE: usize = 1024 * 1024;
const STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const CONNECTION_RECEIVE_WINDOW: u32 = 32 * 1024 * 1024;

/// Keep FQ-CoDel's backlog in its scheduler and allow standalone traffic bursts.
pub(crate) fn datagram_send_buffer_size(engine: QuicEngine) -> usize {
    match engine {
        QuicEngine::FqCodel => FQ_CODEL_SEND_BUFFER_SIZE,
        QuicEngine::Standalone => STANDALONE_SEND_BUFFER_SIZE,
    }
}

/// Builds the [`QuicTransportConfig`] for rayfish's data-plane shape (one QUIC
/// connection carrying DATAGRAM frames per peer, plus reliable control streams).
///
/// Starts from iroh's builder defaults (which carry the multipath / NAT-traversal
/// / heartbeat settings required for holepunching) and only overrides the
/// datagram-relevant knobs. See `bind_endpoint` for the rationale.
#[cfg(test)]
pub(crate) fn quic_transport_config(engine: QuicEngine) -> QuicTransportConfig {
    quic_transport_config_with_window(
        engine,
        crate::config::QuicWindowMiB::default().bytes(),
        AppConfig::default().mesh_quic_offload_enabled(),
    )
}

fn quic_transport_config_with_window(
    engine: QuicEngine,
    max_window: u64,
    mesh_offload: bool,
) -> QuicTransportConfig {
    tracing::info!(
        engine = engine.as_ref(),
        mesh_quic_segmentation_offload = mesh_offload,
        max_window,
        "mesh QUIC transport config"
    );
    QuicTransportConfig::builder()
        .congestion_controller_factory(Arc::new(
            LossTolerantConfig::default().with_max_window(max_window),
        ))
        // Reliable transfers need enough credit to fill high-bandwidth,
        // high-latency paths without opening extra streams to gain credit.
        .stream_receive_window(STREAM_RECEIVE_WINDOW.into())
        .receive_window(CONNECTION_RECEIVE_WINDOW.into())
        // There are no competing data streams of equal priority, so disable
        // round-robin fairness scheduling. This removes overhead from the few
        // reliable control streams; DATAGRAM frames are scheduled separately.
        .send_fairness(false)
        // Linux before 6.11 refuses GSO sends when the NIC lacks TX checksum
        // offload. noq-udp then drops the socket to one datagram per send, and
        // the patched iroh reads that limit on every transmit, so open
        // connections fall back too (n0-computer/iroh#4555).
        .enable_segmentation_offload(mesh_offload)
        // When this bounded queue fills, noQ discards older datagrams rather
        // than making the forwarding path wait behind stale traffic.
        .datagram_send_buffer_size(datagram_send_buffer_size(engine))
        .build()
}

/// Build a custom [`RelayMode`] from a relay override, or `None` when unset (in
/// which case the N0 preset's default relays are kept). Replace mode uses only
/// the configured relays; augment mode appends n0's default relay URLs so the
/// node keeps the n0 fallback.
pub fn build_relay_mode(o: &ServerOverride) -> Result<Option<RelayMode>> {
    let urls = crate::config::relay_urls(o)?;
    if urls.is_empty() {
        return Ok(None);
    }
    let mut parsed: Vec<RelayUrl> = urls
        .iter()
        .map(|u| u.parse().with_context(|| format!("invalid relay URL: {u}")))
        .collect::<Result<_>>()?;
    if !o.replace {
        parsed.extend(RelayMode::Default.relay_map().urls::<Vec<RelayUrl>>());
    }
    Ok(Some(RelayMode::custom(parsed)))
}

/// The relays an endpoint built from `o` starts with: the override, or the N0
/// preset's default when unset. Phones drop these while idle and restore them
/// on wake.
pub fn configured_relay_map(o: &ServerOverride) -> Result<RelayMap> {
    let mode = build_relay_mode(o)?.unwrap_or_else(iroh::endpoint::default_relay_mode);
    Ok(mode.relay_map())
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

pub async fn accept_connection_with_alpn(ep: &Endpoint) -> Result<(Connection, Vec<u8>)> {
    let incoming = ep.accept().await.context("no incoming connection")?;
    let conn = incoming.await.context("failed to accept connection")?;
    let alpn = conn.alpn().to_vec();
    tracing::info!(
        peer = %conn.remote_id().fmt_short(),
        alpn = %String::from_utf8_lossy(&alpn),
        "peer connected"
    );
    Ok((conn, alpn))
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
    use iroh::TransportAddr;

    /// A family this host cannot route is dropped whole, however ordinary the
    /// address looks. This is the co-resident-VPN case: Mullvad with IPv6 off
    /// leaves the v6 addresses bound and discoverable while every v6 send returns
    /// `EHOSTUNREACH`, and publishing them makes peers dial a path we cannot
    /// answer on.
    #[test]
    fn an_unroutable_family_drops_its_global_addresses() {
        let v6: IpAddr = "2a02:6ea0:c318:2::e023".parse().unwrap();
        let v4: IpAddr = "51.15.139.151".parse().unwrap();
        assert!(keeps_addr(v6, |_| true));
        assert!(!keeps_addr(v6, |_| false));
        assert!(keeps_addr(v4, |_| true));
        assert!(!keeps_addr(v4, |_| false));

        // And a routable family does not rescue an overlay address: the two
        // reasons to drop one are independent.
        let overlay: IpAddr = "200::1".parse().unwrap();
        assert!(!keeps_addr(overlay, |_| true));
    }

    fn state_with(addrs: &[&str]) -> NetworkState {
        let mut state = NetworkState::default();
        state.addrs = addrs
            .iter()
            .map(|a| iroh::endpoint::LocalAddr::new(a.parse().unwrap()))
            .collect();
        state.has_default_route = true;
        state.have_v4 = true;
        state.have_v6 = true;
        state
    }

    fn ips(state: &NetworkState) -> Vec<String> {
        state.addrs.iter().map(|a| a.ip.to_string()).collect()
    }

    /// iroh sees the filtered addresses, and a family the probe calls
    /// unroutable is reported absent, probed once however many addresses it has.
    #[test]
    fn underlay_state_hides_addresses_and_unroutable_families() {
        let probes = std::cell::Cell::new(0);
        let state = underlay_state(
            state_with(&[
                "51.15.139.151",
                "192.168.1.104",
                "2a02:6ea0:c318:2::e023",
                "2a02:6ea0:c318:2::1",
                "fd00:1234:5678::1",
                "200::1",
            ]),
            |ip| {
                probes.set(probes.get() + 1);
                ip.is_ipv4()
            },
        );
        assert_eq!(
            ips(&state),
            ["51.15.139.151", "192.168.1.104", "fd00:1234:5678::1"]
        );
        assert!(state.have_v4);
        assert!(!state.have_v6);
        assert_eq!(probes.get(), 2);
    }

    /// Hiding a carrier `100.64.0.0/10` address must not mark v4 absent: the
    /// host still reaches the internet over it, and v4 QAD finds its public
    /// address.
    #[test]
    fn underlay_state_keeps_the_family_of_a_hidden_cgnat_address() {
        let state = underlay_state(state_with(&["100.124.253.88"]), |_| true);
        assert!(state.addrs.is_empty());
        assert!(state.have_v4);
        assert!(state.have_v6);
    }

    /// The probe answers a question about reaching the internet, so it must not
    /// be allowed to drop a LAN path. A home network with ULA addressing and no
    /// IPv6 from its ISP is exactly this case, and dropping the ULA there would
    /// cost a working direct path to an on-link peer.
    #[test]
    fn a_lan_scope_address_survives_an_unroutable_family() {
        for lan in ["fd00:1234:5678::1", "192.168.1.104", "169.254.3.4"] {
            let ip: IpAddr = lan.parse().unwrap();
            assert!(
                keeps_addr(ip, |_| false),
                "{lan} is on-link, the global route says nothing about it"
            );
        }
        // And the probe is not even consulted for those, so no syscall is made
        // for a LAN candidate.
        let ula: IpAddr = "fd00:1234:5678::1".parse().unwrap();
        assert!(keeps_addr(ula, |_| panic!("probed a LAN-scope candidate")));
    }

    /// The probe fails open, so only an explicit "no route" verdict may drop an
    /// address. A probe that cannot run says nothing about the family, and
    /// treating it as a failure would publish no addresses at all.
    #[test]
    fn only_a_routing_failure_counts_as_unroutable() {
        assert!(is_unroutable(&io::Error::from(
            ErrorKind::NetworkUnreachable
        )));
        assert!(is_unroutable(&io::Error::from(ErrorKind::HostUnreachable)));
        // Anything else is the probe failing, not the family being down.
        assert!(!is_unroutable(&io::Error::from(
            ErrorKind::PermissionDenied
        )));
        assert!(!is_unroutable(&io::Error::from(ErrorKind::AddrInUse)));
        assert!(!is_unroutable(&io::Error::from(ErrorKind::Other)));
    }

    #[test]
    fn overlay_addr_filter_keeps_only_non_overlay() {
        use std::net::IpAddr;
        // The routability half is covered above; this pins the overlay half, so
        // the probe's answer is held at "routable" throughout.
        let keeps = |s: &str| keeps_addr(s.parse::<IpAddr>().unwrap(), |_| true);
        // Real underlay / LAN addresses are kept.
        assert!(keeps("51.15.139.151"));
        assert!(keeps("192.168.1.104"));
        // An ordinary ULA is a real (if private) underlay path, so it stays.
        assert!(keeps("fd00:1234:5678::1"));
        // Overlay v4 (100.64.0.0/10) and v6 (200::/7) are dropped.
        assert!(!keeps("100.124.253.88"));
        assert!(!keeps("200::1"));
        // So is another VPN's overlay: a tailnet address names a network no
        // rayfish peer can route to, and publishing it leaks the tailnet.
        assert!(!keeps("fd7a:115c:a1e0::1"));
        assert!(!keeps("fd7a:115c:a1e0:ab12:4843:cd96:1234:5678"));
    }

    /// The one property that must hold whatever the host's file says: the
    /// daemon never asks our own resolver for the names it needs to reach the
    /// network. Anything else and a restart that finds our own resolv.conf still
    /// in place waits on the data plane it is trying to bring up.
    #[test]
    fn configured_hosts_are_custom_domain_names() {
        let relay = ServerOverride {
            servers: vec![
                "rayfish".into(),
                "https://relay.home.example".into(),
                "http://192.0.2.7:3340".into(),
            ],
            replace: false,
        };
        let discovery = ServerOverride {
            servers: vec![
                "http://[2001:db8::1]:8080".into(),
                "https://dns.home.example/pkarr".into(),
            ],
            replace: true,
        };
        assert_eq!(
            configured_hosts(&relay, &discovery),
            ["relay.home.example", "dns.home.example"]
        );
    }

    #[test]
    fn control_plane_never_points_at_an_overlay_resolver() {
        let overlays: Vec<IpAddr> = [
            "100.100.100.53",
            "100.100.100.100",
            "200::53",
            "200::1",
            "fd7a:115c:a1e0::53",
        ]
        .map(|ip| ip.parse().unwrap())
        .to_vec();
        let got = control_plane_nameservers(&ServerOverride::default(), Some(overlays.clone()));
        assert_eq!(got, PUBLIC_FALLBACK_DNS);
        let configured = ServerOverride {
            servers: overlays.iter().map(ToString::to_string).collect(),
            replace: true,
        };
        assert!(control_plane_nameservers(&configured, None).is_empty());
    }

    #[test]
    fn control_plane_falls_back_to_public_when_the_host_has_no_resolver() {
        let got = control_plane_nameservers(&ServerOverride::default(), Some(vec![]));
        assert_eq!(got, PUBLIC_FALLBACK_DNS.to_vec());
    }

    /// A platform whose resolvers we cannot read is not a host without any: it
    /// keeps iroh's own reader, which on Android goes through JNI and honours
    /// the device's Private DNS. Naming a public server there would downgrade
    /// those lookups to cleartext.
    #[test]
    fn control_plane_defers_where_the_host_config_is_unreadable() {
        assert!(control_plane_nameservers(&ServerOverride::default(), None).is_empty());

        // Unless the operator named servers, which is an explicit instruction
        // and applies on every platform.
        let custom: IpAddr = "9.9.9.9".parse().unwrap();
        let o = ServerOverride {
            servers: vec![custom.to_string()],
            replace: false,
        };
        assert_eq!(control_plane_nameservers(&o, None)[0], custom);
    }

    #[test]
    fn control_plane_prefers_the_host_then_the_fallback() {
        let lan: IpAddr = "192.168.1.1".parse().unwrap();
        let got = control_plane_nameservers(&ServerOverride::default(), Some(vec![lan]));
        assert_eq!(got[0], lan, "the host's own resolver is asked first");
        assert_eq!(got[1..], PUBLIC_FALLBACK_DNS[..3]);
    }

    #[test]
    fn control_plane_honors_the_operator() {
        let lan: IpAddr = "192.168.1.1".parse().unwrap();
        let custom: IpAddr = "9.9.9.9".parse().unwrap();

        // Augment: the operator's server first, then the host's, then public.
        let aug = ServerOverride {
            servers: vec![custom.to_string()],
            replace: false,
        };
        let got = control_plane_nameservers(&aug, Some(vec![lan]));
        assert_eq!(
            got,
            vec![custom, lan, PUBLIC_FALLBACK_DNS[0], PUBLIC_FALLBACK_DNS[1]]
        );

        // Replace means only these: no host resolver, and no public fallback
        // added behind the operator's back.
        let rep = ServerOverride {
            servers: vec![custom.to_string()],
            replace: true,
        };
        assert_eq!(
            control_plane_nameservers(&rep, Some(vec![lan])),
            vec![custom]
        );
    }

    #[test]
    fn control_plane_dedupes_and_caps() {
        let lan: IpAddr = "192.168.1.1".parse().unwrap();
        // A host that already lists a public resolver must not get it twice.
        let got = control_plane_nameservers(
            &ServerOverride::default(),
            Some(vec![lan, PUBLIC_FALLBACK_DNS[0], lan]),
        );
        assert_eq!(
            got,
            vec![
                lan,
                PUBLIC_FALLBACK_DNS[0],
                PUBLIC_FALLBACK_DNS[1],
                PUBLIC_FALLBACK_DNS[2]
            ]
        );

        // A long resolv.conf is truncated rather than fanned out over.
        let many: Vec<IpAddr> = (1..=8)
            .map(|i| Ipv4Addr::new(192, 0, 2, i).into())
            .collect();
        let got = control_plane_nameservers(&ServerOverride::default(), Some(many.clone()));
        assert_eq!(got.len(), MAX_CONTROL_PLANE_NAMESERVERS);
        assert_eq!(&got[..3], &many[..3]);
        assert!(got[3].is_ipv6());
        let configured = ServerOverride {
            servers: many.iter().map(ToString::to_string).collect(),
            replace: true,
        };
        assert_eq!(
            control_plane_nameservers(&configured, None),
            many[..MAX_CONTROL_PLANE_NAMESERVERS]
        );
    }

    #[test]
    fn control_plane_keeps_configured_ipv6_resolvers() {
        let v6: IpAddr = "2001:db8::53".parse().unwrap();
        for replace in [false, true] {
            let configured = ServerOverride {
                servers: vec![v6.to_string()],
                replace,
            };
            let got = control_plane_nameservers(&configured, Some(vec![]));
            assert_eq!(got.first(), Some(&v6));
            if replace {
                assert_eq!(got, vec![v6]);
            }
        }
    }

    #[test]
    fn control_plane_has_ipv6_fallback_with_ipv4_system_resolvers() {
        for count in [0, 2, 8] {
            let system = (1..=count)
                .map(|i| Ipv4Addr::new(192, 0, 2, i).into())
                .collect();
            let got = control_plane_nameservers(&ServerOverride::default(), Some(system));
            assert!(got.iter().any(IpAddr::is_ipv6));
            assert!(got.len() <= MAX_CONTROL_PLANE_NAMESERVERS);
        }
    }

    #[test]
    fn control_plane_keeps_system_ipv6_resolvers_and_both_families_when_capped() {
        let v6: IpAddr = "2001:db8::53".parse().unwrap();
        let got = control_plane_nameservers(&ServerOverride::default(), Some(vec![v6]));
        assert_eq!(got[0], v6);

        let mut system: Vec<IpAddr> = (1..=8)
            .map(|i| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i).into())
            .collect();
        let v4: IpAddr = "192.0.2.53".parse().unwrap();
        system.push(v4);
        let got = control_plane_nameservers(&ServerOverride::default(), Some(system.clone()));
        assert_eq!(&got[..3], &system[..3]);
        assert_eq!(got[3], v4);
    }

    #[tokio::test]
    async fn endpoint_starts_and_accepts_direct_connections_without_dns() {
        use std::time::Duration;
        use tokio::time::timeout;

        let key = SecretKey::generate();
        let lookup = WarmLookup::default();
        let alpns = mesh_alpns();
        let offline = ServerOverride {
            servers: vec!["https://relay.invalid".into()],
            replace: true,
        };
        let discovery = ServerOverride {
            servers: vec!["https://discovery.invalid".into()],
            replace: true,
        };
        let bind = BindConfig {
            secret_key: &key,
            alpns: &alpns,
            tor: false,
            relay: &offline,
            discovery: &discovery,
            mainline: None,
            nameservers: &[],
            dns_replace: true,
            warm_lookup: &lookup,
            quic_engine: QuicEngine::default(),
            quic_window: crate::config::QuicWindowMiB::default().bytes(),
            mesh_offload: AppConfig::default().mesh_quic_offload_enabled(),
        };
        timeout(Duration::from_secs(5), async {
            let endpoint = bind_endpoint(&bind, 0).await.unwrap();
            let resolver = endpoint.dns_resolver().unwrap();
            assert!(
                resolver
                    .lookup_ipv4("relay.invalid", Duration::from_secs(1))
                    .await
                    .is_err()
            );

            let peer = Endpoint::builder(presets::N0)
                .alpns(alpns.clone())
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            lookup.add_endpoint_info(peer.addr());
            let accept = async {
                let incoming = peer.accept().await.unwrap();
                incoming.await.unwrap()
            };
            let alpn = mesh_alpn();
            let (connected, accepted) = tokio::join!(
                connect_to_peer_with_alpn(&endpoint, peer.id(), &alpn),
                accept,
            );
            assert_eq!(connected.unwrap().remote_id(), peer.id());
            assert_eq!(accepted.remote_id(), endpoint.id());
            endpoint.close().await;
            peer.close().await;
        })
        .await
        .unwrap();
    }

    /// A direct hint that now reaches a different endpoint fails the dial
    /// outright, and the error must be recognised so its direct hints are dropped.
    #[tokio::test]
    async fn a_hint_reaching_another_endpoint_is_recognised() {
        use std::time::Duration;
        use tokio::time::timeout;

        let warm = WarmLookup::default();
        let bind = |lookup: Option<WarmLookup>| async move {
            let mut builder = Endpoint::builder(presets::N0)
                .alpns(mesh_alpns())
                .relay_mode(RelayMode::Disabled)
                .clear_address_lookup();
            if let Some(lookup) = lookup {
                builder = builder.address_lookup(lookup);
            }
            builder.bind().await.unwrap()
        };
        let dialer = bind(Some(warm.clone())).await;
        let peer = bind(None).await;
        let impostor = bind(None).await;
        let accept = impostor.clone();
        let acceptor = tokio::spawn(async move {
            while let Some(incoming) = accept.accept().await {
                let _ = incoming.await;
            }
        });
        let stale = impostor
            .addr()
            .addrs
            .into_iter()
            .filter(TransportAddr::is_ip);
        warm.add_endpoint_info(EndpointAddr::from_parts(peer.id(), stale));

        let alpn = mesh_alpn();
        let err = timeout(
            Duration::from_secs(5),
            connect_to_peer_with_alpn(&dialer, peer.id(), &alpn),
        )
        .await
        .unwrap()
        .unwrap_err();
        let err = format!("{err:#}");
        assert!(is_wrong_peer(&err), "{err}");
        assert!(!is_alpn_mismatch(&err), "{err}");

        acceptor.abort();
        dialer.close().await;
        peer.close().await;
        impostor.close().await;
    }

    #[test]
    fn test_mesh_alpn() {
        // The mesh ALPN is a single node-wide protocol id, no per-network suffix.
        let expected = format!("rayfish/mesh/{MESH_PROTOCOL_VERSION}");
        assert_eq!(mesh_alpn(), expected.as_bytes());
        assert_eq!(mesh_alpns()[1..], [MESH_V6_ALPN, MESH_V5_ALPN]);
    }

    #[tokio::test]
    async fn mesh_dial_falls_back_to_older_versions() {
        use iroh::endpoint::presets;
        use std::time::Duration;
        use tokio::time::timeout;

        for version in [MESH_V6_ALPN, MESH_V5_ALPN] {
            let lookup = MemoryLookup::new();
            let newer = Endpoint::builder(presets::N0)
                .alpns(mesh_alpns())
                .address_lookup(lookup.clone())
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            let older = Endpoint::builder(presets::N0)
                .alpns(vec![version.to_vec()])
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            lookup.add_endpoint_info(older.addr());
            let preferred = mesh_alpn();
            let dial = connect_to_peer_with_alpn(&newer, older.id(), &preferred);
            let accept = async {
                loop {
                    let incoming = older.accept().await.unwrap();
                    if let Ok(conn) = incoming.await {
                        return conn;
                    }
                }
            };
            let (dialed, accepted) =
                timeout(Duration::from_secs(5), async { tokio::join!(dial, accept) })
                    .await
                    .unwrap();
            assert_eq!(dialed.unwrap().alpn(), version);
            assert_eq!(accepted.alpn(), version);
            newer.close().await;
            older.close().await;
        }
    }

    #[test]
    fn relay_mode_augment_vs_replace() {
        // Unset: keep the preset default (None).
        assert!(
            build_relay_mode(&ServerOverride::default())
                .unwrap()
                .is_none()
        );

        // A parseable relay URL (iroh RelayUrl requires a host).
        let custom = "https://relay.example.com".to_string();

        // Replace: only the custom relay.
        let rep = ServerOverride {
            servers: vec![custom.clone()],
            replace: true,
        };
        let mode = build_relay_mode(&rep).unwrap().expect("some mode");
        assert_eq!(mode.relay_map().urls::<Vec<RelayUrl>>().len(), 1);

        // Augment: custom + n0 defaults (more than one).
        let aug = ServerOverride {
            servers: vec![custom],
            replace: false,
        };
        let mode = build_relay_mode(&aug).unwrap().expect("some mode");
        assert!(mode.relay_map().urls::<Vec<RelayUrl>>().len() > 1);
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
