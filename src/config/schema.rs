//! Config files written by older versions still load, because the fields added
//! since then have defaults.
//!
//! The shape of the persisted config: per-network and global entries, the
//! enums they hold, and the helpers that resolve their relay, discovery and
//! DNS overrides.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::{EndpointId, SecretKey};
use ray_proto::TransportMode;
use ray_proto::ipc::{MachineHostname, UnixTimestampSecs};
use serde::{Deserialize, Deserializer, Serialize};

use super::settings;
use crate::endpoint_hints::{self, EndpointHint};
use crate::management::EnrollmentReceipt;
use crate::membership::{DeviceCert, GroupMode};

pub use ray_proto::ipc::NetworkGroup;

/// How Rayfish integrates its resolver with the host.
///
/// - [`On`](Self::On): `.ray` routes to us and the `<network>.ray` and `ray`
///   search domains are installed, so bare `host` and `host.<network>` resolve.
/// - [`Partial`](Self::Partial), the default: `.ray` routes to us and nothing
///   else. No search domains, so the host's own search path is left alone.
/// - [`Off`](Self::Off): the host's resolver is not touched.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    strum::AsRefStr,
    strum::EnumString,
    strum::IntoStaticStr,
)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum DnsMode {
    On,
    #[default]
    Partial,
    Off,
}

impl DnsMode {
    pub fn enabled(self) -> bool {
        self != Self::Off
    }

    /// Whether names outside `.ray` are answered. Only [`On`](Self::On)
    /// installs the search domains that make them meaningful.
    pub fn short_names(self) -> bool {
        self == Self::On
    }
}

/// Who may reach this node on the connect channel (`ray connect` requests and
/// invitations). "Known" means sharing a network with this node.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    strum::AsRefStr,
    strum::EnumString,
)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum InboundPolicy {
    #[default]
    Anyone,
    Known,
    #[serde(rename = "none")]
    #[strum(serialize = "none")]
    Nobody,
}

/// Packet forwarding engine, selected when the endpoint binds. Both engines
/// use loss-tolerant QUIC congestion control.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, strum::AsRefStr, strum::EnumString,
)]
#[serde(rename_all = "kebab-case")]
#[strum(serialize_all = "kebab-case")]
pub enum QuicEngine {
    /// Send packets directly to QUIC without per-flow scheduling.
    #[default]
    Standalone,
    /// FQ-CoDel scheduling of inner IP flows. Experimental.
    FqCodel,
}

/// Host TCP policy on Linux overlay routes. Other platforms keep their host policy.
///
/// BBR stays opt-in. On a 145 ms home link (2026-12-05) it moved one TCP
/// stream about 20% faster than Cubic and held up under random loss, but four
/// BBR uploads overran the uplink's short buffer and lost 7 to 8% of other
/// traffic (pings) against 1 to 2% with Cubic. Loss-driven Cubic leaves room
/// for calls and keystrokes beside a bulk upload.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    strum::AsRefStr,
    strum::EnumString,
)]
#[serde(rename_all = "kebab-case")]
#[strum(serialize_all = "kebab-case")]
pub enum TcpCongestion {
    #[default]
    System,
    Bbr,
}

/// Validated outer QUIC congestion-window ceiling, in MiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct QuicWindowMiB(u16);

#[derive(Debug, thiserror::Error)]
#[error("QUIC window must be an integer from 1 to 256 MiB")]
pub struct InvalidQuicWindow;

impl Default for QuicWindowMiB {
    /// Roughly the bandwidth-delay product of 1 Gbit/s at 130 ms. It bounds the
    /// queue one peer can build at a bottleneck when the inner traffic does not
    /// back off on its own (UDP, or a misbehaving sender).
    fn default() -> Self {
        Self(16)
    }
}
impl QuicWindowMiB {
    pub fn bytes(self) -> u64 {
        u64::from(self.0) * 1024 * 1024
    }
}
impl TryFrom<u16> for QuicWindowMiB {
    type Error = InvalidQuicWindow;
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        if (1..=256).contains(&value) {
            Ok(Self(value))
        } else {
            Err(InvalidQuicWindow)
        }
    }
}
impl From<QuicWindowMiB> for u16 {
    fn from(value: QuicWindowMiB) -> Self {
        value.0
    }
}
impl std::str::FromStr for QuicWindowMiB {
    type Err = InvalidQuicWindow;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value
            .parse::<u16>()
            .map_err(|_| InvalidQuicWindow)?
            .try_into()
    }
}
impl std::fmt::Display for QuicWindowMiB {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Accept legacy saved controller choices while writing only the engine name.
pub(super) fn deserialize_quic_engine<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<QuicEngine, D::Error> {
    let value = String::deserialize(deserializer)?;
    if matches!(value.trim(), "cubic" | "loss-tolerant") {
        return Ok(QuicEngine::Standalone);
    }
    Ok(value.trim().parse().unwrap_or_else(|_| {
        tracing::warn!(%value, "unknown quic_engine in settings.toml; using default engine");
        QuicEngine::default()
    }))
}

pub(super) fn deserialize_dns_mode<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<DnsMode, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum SavedMode {
        Legacy(bool),
        Named(String),
    }
    use serde::de::Error;
    match SavedMode::deserialize(deserializer)? {
        SavedMode::Legacy(true) => Ok(DnsMode::On),
        SavedMode::Legacy(false) => Ok(DnsMode::Off),
        SavedMode::Named(value) => value
            .trim()
            .parse()
            .map_err(|_| Error::custom("DNS mode must be on, partial, or off")),
    }
}

pub(super) mod secret_key_hex {
    use iroh::SecretKey;
    use serde::{self, Serializer};

    pub fn serialize<S>(key: &SecretKey, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(key.to_bytes()))
    }
}

pub(super) mod option_secret_key_hex {
    use iroh::SecretKey;
    use serde::de::Error;
    use serde::{self, Deserializer, Serializer};

    pub fn serialize<S>(key: &Option<SecretKey>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match key {
            Some(k) => super::secret_key_hex::serialize(k, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<SecretKey>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<String> = serde::Deserialize::deserialize(deserializer)?;
        match opt {
            Some(s) => {
                let bytes: [u8; 32] = hex::decode(&s)
                    .map_err(Error::custom)?
                    .try_into()
                    .map_err(|_| Error::custom("secret key must be 32 bytes"))?;
                Ok(Some(SecretKey::from(bytes)))
            }
            None => Ok(None),
        }
    }
}

/// Info about a member in a saved network config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEntry {
    pub identity: EndpointId,
    #[serde(default)]
    pub is_coordinator: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

/// A pre-approved peer that hasn't connected yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedConfigEntry {
    pub identity: EndpointId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

/// A single saved network membership.
///
/// `Default` is for tests that care about two or three fields: the struct has
/// twenty, and spelling them all out buries what a case is actually about.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Human-friendly network alias (local only, not used for discovery).
    pub name: String,
    /// Membership mode: open or restricted.
    #[serde(default)]
    pub group_mode: GroupMode,
    /// Our hostname in this network (persisted so it survives daemon restarts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub my_hostname: Option<String>,
    /// A locally-requested rename not yet confirmed by the signed blob. Set by
    /// `ray hostname` on a member; the durable "deliver this rename to the
    /// coordinator" intent. Survives daemon restarts and is *not* clobbered when
    /// a reconverge applies a stale blob (unlike `my_hostname`), so the rename
    /// keeps being re-sent until the coordinator publishes it. Cleared once the
    /// blob reflects the new name (`rename_satisfied`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_hostname: Option<String>,
    /// Known members in this network.
    #[serde(default)]
    pub members: Vec<MemberEntry>,
    /// Pre-approved peers that haven't connected yet.
    #[serde(default)]
    pub approved: Vec<ApprovedConfigEntry>,
    #[serde(default, with = "option_secret_key_hex")]
    pub network_secret_key: Option<SecretKey>,
    #[serde(default)]
    pub network_public_key: Option<EndpointId>,
    /// The primary whose certificate was presented on this device's first join.
    /// Absent for networks created or joined independently, including configs
    /// saved before this field existed. Reconnects must not change this origin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_certificate_issuer: Option<EndpointId>,
    /// Devices that were already members when this coordinator paired them.
    /// Revoking their certificate must keep their independent membership.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub independent_paired_devices: Vec<EndpointId>,
    /// Hash of the last complete GroupBlob this node verified or authored.
    /// Coordinator restore uses it only when the signed pkarr record is
    /// unreachable, so an expired record can be republished without rebuilding
    /// the roster from the deliberately lossy `members` config projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_group_hash: Option<blake3::Hash>,
    /// Whether `last_group_hash` has been confirmed published. `false` marks a
    /// locally authored generation durably stored before its pkarr write; restore
    /// must prefer that hash over an older live record after a crash. Existing
    /// configs default to `true` because their pointers predate this marker and
    /// were written only by already-running publishers/reconvergence.
    #[serde(default = "default_true")]
    pub last_group_hash_published: bool,
    /// The replay floor (`NetworkState::last_record_timestamp`) as last raised,
    /// so a restart keeps refusing records older than one already applied or
    /// published. Absent in configs written before it existed, which start open
    /// as they always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_record_timestamp: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportMode>,
    /// This node auto-installs coordinator-suggested firewall rules without a
    /// manual review queue. Set per-network by `ray join --auto-accept-firewall`
    /// or toggled later with `ray firewall auto-accept <net> on|off`.
    #[serde(default, alias = "allow_trusted")]
    pub auto_accept_firewall: bool,
    /// Auto-accept incoming file offers from our own paired devices on this
    /// network (no manual `ray files accept`). Own-devices-only (the sender's
    /// user identity must match ours), so it is safe on by default. Opt out per
    /// network with `ray join --no-auto-accept-files` or `ray files auto-accept
    /// <net> off`.
    #[serde(default = "default_true")]
    pub auto_accept_files: bool,
    /// Identities this coordinator has granted the per-network secret key to
    /// (`ray admin add`). Local tracking only: the key is shared and not
    /// attributable, so this is the coordinator's record of grants, not a
    /// verifiable roster. Never published in the GroupBlob.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admins: Vec<EndpointId>,
    /// Identities queued to receive the per-network secret key as soon as a
    /// live mesh connection to them is established (`ray admin add`). Persisted
    /// across restarts and cleared once the peer confirms saving the key or is
    /// no longer a member of the network.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_admins: Vec<EndpointId>,
    /// This is an auto-minted 2-peer "direct connection" network (`ray connect`),
    /// not a user-created mesh. Tagged so `ray status` can label it `[direct]`
    /// and suppress its (non-shareable) room id.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct: bool,
    /// The one peer this direct network was minted for, recorded at
    /// `ray connect approve` time.
    ///
    /// Admission hands the network *secret key* to a pre-approved peer on a
    /// direct network, because a direct link is symmetric and both ends
    /// coordinate it. `direct` alone is a property of the network, so that rule
    /// read as "any peer ever approved here becomes a co-coordinator", and a
    /// later `ray requests accept` on the same network would silently give away
    /// the key.
    /// Naming the peer keeps the grant to the link it was meant for.
    ///
    /// `None` on networks minted before this field existed. See the fallback in
    /// `admit_peer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_peer: Option<EndpointId>,
    /// Peers authorized to SSH into this node over this network's mesh link
    /// (`ray firewall ssh allow <net> <peer>`). Only consulted when the global
    /// `ssh_enabled` toggle is on. Empty = no peer may SSH in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_allow: Vec<SshRule>,
    /// SSH grants installed by a controller's deploy spec. Local grants remain
    /// separate so a later apply cannot remove them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_ssh_allow: Vec<SshRule>,
    /// The controller that installed `managed_ssh_allow`, so revoking it
    /// removes them. Absent on grants saved before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_ssh_controller: Option<EndpointId>,
    /// Node-local, per-network aliases (`alias name -> identity string`), set via
    /// `ray alias`. Display-only convenience: shown inline in `ray status` and
    /// used to seed `ray apply`'s `aliases:` map. Never published in the
    /// GroupBlob.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aliases: BTreeMap<String, String>,
    /// Coordinator-local ephemeral policy: auto-remove a member offline
    /// longer than this many seconds. `None` = off (default). The 1-hour floor
    /// is enforced by the settings registry (`settings::apply_network`), so it
    /// binds every writer; the CLI's duration parser rejects it earlier only to
    /// give a nicer message. Local only (only the coordinator enforces);
    /// never rides the signed blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_ttl_secs: Option<u64>,
    /// Users permitted to route their internet-bound traffic out through this
    /// node as an exit node (`ray exit-node allow <net> <user|*>`). Each entry
    /// is a peer's user-identity (hex [`EndpointId`]) or `"*"` (any member).
    /// A non-empty list means this node offers itself as an exit node on this
    /// network and is what gates real forwarding; the offer is also advertised
    /// in the signed blob (`Member.exit_node`) so peers can discover it. Local
    /// policy, never published as an allow-list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit_allow: Vec<String>,
    /// The peer this node routes all non-mesh traffic through as an exit node
    /// (`ray exit-node use <net> <peer>`), stored as the peer's user-identity or
    /// endpoint-id string. `None` = direct egress (default). Local only; drives
    /// default-route install and forward-loop routing on `ray up`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node_use: Option<String>,
    /// Local folder/group name for organizing this network in UIs and CLI.
    /// Stored on this device only, never shared over the mesh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Local creation/join timestamp on this device (Unix seconds), used to
    /// sort networks by creation order by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<UnixTimestampSecs>,
}

impl NetworkConfig {
    /// The network's public key: the saved one, else the one its secret key
    /// derives.
    pub fn key(&self) -> Option<EndpointId> {
        self.network_public_key
            .or_else(|| self.network_secret_key.as_ref().map(SecretKey::public))
    }

    /// Whether this network is in the local group `name`. Group names ignore
    /// ASCII case.
    pub(super) fn in_group(&self, name: &str) -> bool {
        self.group
            .as_deref()
            .is_some_and(|group| group.eq_ignore_ascii_case(name))
    }
}

/// One mesh-SSH authorization entry: a peer and the local unix users it may log
/// in as. `peer` is a peer's user-identity (hex [`EndpointId`]) or `"*"` (any
/// peer on the network). `users` lists the permitted login accounts; an **empty
/// list means any non-root user** (the secure default), and `"*"` in the list
/// means any user including root. Setting a peer's rule replaces its `users`
/// (last write wins); the SSH server folds rules across shared networks at
/// login (see [`crate::ssh`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshRule {
    pub peer: String,
    #[serde(default)]
    pub users: Vec<String>,
}

pub(super) fn default_true() -> bool {
    true
}

pub(crate) const fn default_ssh_port() -> u16 {
    22
}

/// A global server override (relay / discovery-DNS / DNS-upstreams). `servers`
/// holds preset keywords (`rayfish`, `n0`) or literal URLs/IPs as the user typed
/// them; an empty list means unset (use the iroh n0 defaults). `replace` swaps
/// the defaults out instead of augmenting them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerOverride {
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub replace: bool,
}

impl ServerOverride {
    pub fn is_unset(&self) -> bool {
        self.servers.is_empty()
    }
}

/// Preset URL for the rayfish-operated iroh transport relay.
pub const RELAY_PRESET_RAYFISH: &str = "http://relay.iroh.rayfish.xyz:3340";
/// Preset URL for the rayfish-operated discovery-DNS / pkarr server.
pub const DISCOVERY_PRESET_RAYFISH: &str = "http://dns.iroh.rayfish.xyz:8080";

/// Default idle timeout for on-demand nodes: no data-plane or control traffic for
/// this long closes a peer connection so the node returns to zero connections.
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 120;

pub(super) fn validate_http_url(s: &str) -> Result<()> {
    let u = url::Url::parse(s).with_context(|| format!("invalid URL: {s}"))?;
    anyhow::ensure!(
        matches!(u.scheme(), "http" | "https"),
        "URL must be http or https: {s}"
    );
    Ok(())
}

/// Resolve one relay/discovery entry: the `rayfish` keyword maps to `preset`,
/// anything else must be a valid http(s) URL (returned as-is).
pub(crate) fn resolve_url_entry(entry: &str, preset: &str) -> Result<String> {
    match entry {
        "rayfish" => Ok(preset.to_string()),
        other => {
            validate_http_url(other)?;
            Ok(other.to_string())
        }
    }
}

/// Resolve the relay override to concrete URL strings (presets expanded,
/// validated). Empty when unset.
pub fn relay_urls(o: &ServerOverride) -> Result<Vec<String>> {
    o.servers
        .iter()
        .map(|e| resolve_url_entry(e, RELAY_PRESET_RAYFISH))
        .collect()
}

/// Resolve the discovery-DNS override to concrete URL strings. Empty when unset.
pub fn discovery_urls(o: &ServerOverride) -> Result<Vec<String>> {
    o.servers
        .iter()
        .map(|e| resolve_url_entry(e, DISCOVERY_PRESET_RAYFISH))
        .collect()
}

/// Merge configured DNS upstreams with the system-captured ones. `replace`
/// drops the captured set; otherwise custom upstreams are tried first, then the
/// captured ones. When present, Tailscale's Magic DNS resolver is preferred over
/// every other upstream. Unset returns the captured set unchanged.
///
/// Both families: configured IPv6 addresses are retained so an overlay peer
/// running a resolver can receive ordinary DNS queries over the mesh, and a
/// host's own IPv6 servers are captured like its IPv4 ones. A captured server
/// the operator also named is listed once.
pub fn resolve_upstreams(o: &ServerOverride, captured: Vec<IpAddr>) -> Vec<IpAddr> {
    let upstreams = if o.servers.is_empty() {
        captured
    } else {
        let mut custom: Vec<IpAddr> = o.servers.iter().filter_map(|s| s.parse().ok()).collect();
        if !o.replace {
            for ip in captured {
                if !custom.contains(&ip) {
                    custom.push(ip);
                }
            }
        }
        custom
    };
    prefer_tailscale_dns(upstreams)
}

/// Tailscale's Magic DNS resolver owns its split-DNS rules. Keep it first when
/// present while Rayfish intercepts `.ray` queries and forwards other names.
pub(super) fn prefer_tailscale_dns(mut upstreams: Vec<IpAddr>) -> Vec<IpAddr> {
    let tailscale = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100));
    if let Some(index) = upstreams.iter().position(|ip| *ip == tailscale) {
        let resolver = upstreams.remove(index);
        upstreams.insert(0, resolver);
    }
    upstreams
}

/// Whether `o` contributes anything to [`resolve_upstreams`], i.e. names at least
/// one server the captured-upstream path can actually use.
///
/// This is what lets an operator's setting waive the refusal to take over
/// `/etc/resolv.conf` with no verified upstream. Waiving it on entries that
/// `resolve_upstreams` then filters out would take the host's DNS down.
pub fn has_usable_upstream(o: &ServerOverride) -> bool {
    o.servers.iter().any(|s| s.parse::<IpAddr>().is_ok())
}

/// Parse a comma list of entries (trimmed, empties dropped).
pub(crate) fn parse_entries(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// A minimal saved network, for tests that need a `NetworkConfig` to apply
/// settings to or render messages from. Every field is at its default; only the
/// name is meaningful.
#[cfg(test)]
pub(crate) fn empty_network_config(name: &str) -> NetworkConfig {
    NetworkConfig {
        name: name.to_string(),
        group_mode: GroupMode::Open,
        last_group_hash_published: true,
        auto_accept_files: true,
        ..Default::default()
    }
}

/// Apply a `ray config set`/`unset` to the in-memory config. Delegates to the
/// settings registry; kept as a thin wrapper so existing callers don't need to
/// know about `settings::apply_global`.
pub fn config_set(
    cfg: &mut AppConfig,
    key: settings::GlobalKey,
    value: &str,
    replace: bool,
) -> Result<()> {
    settings::apply_global(cfg, key, value, replace)
}

pub(crate) fn render_override(o: &ServerOverride) -> String {
    if o.is_unset() {
        "<default>".to_string()
    } else {
        let mode = if o.replace { "replace" } else { "augment" };
        format!("{} ({mode})", o.servers.join(","))
    }
}

/// Render global settings as `(key, value)` rows for `ray config get`. With a
/// key, returns just that one; without, every global key. Driven off
/// `GlobalKey::ALL` rather than a hand-kept list, so a new key shows up here
/// the moment it exists instead of being silently unlistable.
pub fn config_get(cfg: &AppConfig, key: Option<settings::GlobalKey>) -> Vec<(String, String)> {
    use settings::GlobalKey;
    let row = |k: GlobalKey| (k.name().to_string(), settings::render_global(cfg, k));
    match key {
        Some(k) => vec![row(k)],
        None => GlobalKey::ALL.iter().copied().map(row).collect(),
    }
}

/// A closed-network join that was queued for coordinator approval and has not
/// yet been admitted. Persisted so the background retry survives a restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingJoinEntry {
    /// The network public key (bare room id) we asked to join.
    pub network_key: String,
    /// The local display name to use once admitted, if the user gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The transport asked for (`ray join --tor`), saved on the network once
    /// admitted. Absent in entries written before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportMode>,
}

/// A `ray connect` request this node sent that the peer has not approved or
/// denied yet. The daemon keeps retrying it, across restarts, until the peer
/// answers or `ray connect cancel` drops it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutgoingConnectEntry {
    /// The peer endpoint the request goes to.
    pub peer: EndpointId,
    /// Our hostname on the direct network, sent with the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// When the request was first sent.
    pub since: UnixTimestampSecs,
}

/// An unpair of this device from its primary that has not finished. See
/// [`AppConfig::pending_unpairs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUnpair {
    /// The certificate given up. Kept after the stored copy is deleted: the
    /// primary checks the request against it.
    pub cert: DeviceCert,
    pub phase: UnpairPhase,
}

/// How far a [`PendingUnpair`] got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnpairPhase {
    /// The local cleanup has not finished: networks joined with the
    /// certificate, and the stored certificate itself, may remain.
    Cleanup,
    /// The cleanup is saved. The primary has not yet confirmed that it
    /// recorded the revocation.
    Request,
}

/// A device `ray unpair` revoked that has yet to confirm its cleanup. See
/// [`AppConfig::pending_unpair_notices`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUnpairNotice {
    pub device: EndpointId,
    /// The generation of the pairing revoked, which the notice names.
    pub generation: u64,
}

/// A primary's pairings with one device. See
/// [`AppConfig::device_generations`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGeneration {
    pub device: EndpointId,
    /// The generation of the latest certificate signed for it.
    pub issued: u64,
    /// The generation of the latest certificate it confirmed it saved
    /// (`PairMsg::CertificateSaved`), if it confirmed one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<u64>,
}

/// A controller this machine has explicitly authorized to issue management
/// requests. Authority is bound to the controller's transport endpoint id,
/// which iroh authenticates during the QUIC handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerGrant {
    pub identity: EndpointId,
    pub enrolled_at: UnixTimestampSecs,
    /// Missing on enrollments made before management protocol v2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<EnrollmentReceipt>,
}

/// A machine enrolled with this controller. `hostname` is the stable name used
/// by delegated commands and by `ray apply` when matching a missing host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedMachine {
    pub identity: EndpointId,
    pub hostname: MachineHostname,
    pub enrolled_at: UnixTimestampSecs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<UnixTimestampSecs>,
}

/// A controller-side enrollment credential. Only its hash is persisted.
/// Reusable credentials may enroll multiple machines until revoked or expired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentCredential {
    pub id: ray_proto::ipc::EnrollmentCredentialId,
    pub secret_hash: blake3::Hash,
    pub expires_at: UnixTimestampSecs,
    pub reusable: bool,
    #[serde(default)]
    pub enrolled_machines: Vec<EndpointId>,
    #[serde(default)]
    pub revoked: bool,
}

/// In-memory aggregate of the on-disk config. Reads assemble this from
/// `settings.toml` (globals) + one `networks/<name>.toml` per network; writes
/// are targeted (`update_settings` / `save_network` / `delete_network`) so a
/// write to one network can never clobber another.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_true")]
    pub mdns_enabled: bool,
    /// Local UID authorized to control the daemon without root (Tailscale's
    /// `--operator` model). `None` means root-only for mutating commands.
    #[serde(default)]
    pub operator_uid: Option<u32>,
    /// Personal default hostname used when creating/joining a network without an
    /// explicit `--hostname`. Set via `ray up --hostname <name>`. `None` falls
    /// back to a random generated name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_hostname: Option<String>,
    /// Custom iroh transport relay servers (NAT-traversal fallback).
    #[serde(default)]
    pub relay: ServerOverride,
    /// Custom iroh discovery-DNS / pkarr server for endpoint and network
    /// records. With `replace`, public discovery uses the configured servers.
    #[serde(default)]
    pub discovery_dns: ServerOverride,
    /// Custom Magic DNS upstream forwarders for non-`.ray` queries.
    #[serde(default)]
    pub dns_upstreams: ServerOverride,
    /// Whether Magic DNS resolves short names, only `.ray` names, or nothing.
    #[serde(
        default,
        alias = "dns_enabled",
        deserialize_with = "deserialize_dns_mode"
    )]
    pub dns_mode: DnsMode,
    /// QUIC forwarding engine (`ray config set quic-engine`).
    #[serde(
        default,
        alias = "quic_congestion",
        deserialize_with = "deserialize_quic_engine"
    )]
    pub quic_engine: QuicEngine,
    /// Enable Linux TUN offload and mesh QUIC UDP segmentation together.
    #[serde(default = "default_true")]
    pub mesh_offload: bool,
    /// Linux overlay TCP policy. BBR falls back to the system policy if unavailable.
    #[serde(default)]
    pub tcp_congestion: TcpCongestion,
    #[serde(default)]
    pub quic_window_mib: QuicWindowMiB,
    /// Recently successful peer transport paths.  These are only connection
    /// hints: iroh still authenticates the endpoint identity in TLS and falls
    /// back to its normal discovery services when a hint is stale.  Keeping
    /// them lets a restart try a known LAN/direct path or relay immediately,
    /// before a pkarr lookup completes.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "endpoint_hints::deserialize"
    )]
    pub endpoint_hints: Vec<EndpointHint>,
    /// Global toggle for the embedded mesh SSH server (`ray firewall ssh on`).
    /// When on, the daemon listens on each mesh IP's configured SSH port and admits peers
    /// authorized in `ssh_allow` or a network's local or managed SSH allow list. Off by default.
    #[serde(default)]
    pub ssh_enabled: bool,
    /// Peers authorized to SSH into this node across all shared networks
    /// (`ray ssh allow '*' <peer>`). A peer must still share at least one
    /// verified network with this node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_allow: Vec<SshRule>,
    /// Port peers use to reach the embedded SSH server over the mesh.
    #[serde(default = "default_ssh_port")]
    pub ssh_port: u16,
    /// Global toggle for bridging this host's IPv4-only listeners onto the mesh
    /// address (`ray config set v4-bridge off`). On by default: the mesh
    /// firewall still denies inbound by default, so the only ports it changes
    /// are ones a rule already opened and which silently did not answer. See
    /// `crate::v4bridge`.
    #[serde(default = "default_true")]
    pub v4_bridge: bool,
    /// macOS only: load a pf anchor that passes traffic on the mesh interface
    /// (`ray config set pf-passthrough off`). On by default. Another VPN's kill
    /// switch ends in a catch-all block and its allow-list names private ranges
    /// the overlay is not in, so without this the mesh dies the moment that VPN
    /// connects. See `crate::hostfw`.
    #[serde(default = "default_true")]
    pub pf_passthrough: bool,
    /// On-demand connection mode (battery-minimizing, Tailscale-style). When on,
    /// the node does not eagerly dial peers at startup: it restores memberships and
    /// the roster locally, dials a peer lazily on the first outgoing packet that
    /// needs it, and tears down connections idle past [`idle_timeout_secs`].
    ///
    /// On by default; a latency-sensitive server or always-push coordinator can turn
    /// it off (`ray config set on-demand off`) to stay eagerly connected.
    #[serde(default = "default_true")]
    pub on_demand: bool,
    /// Seconds of no traffic before an on-demand node closes a peer connection.
    /// `None` uses [`DEFAULT_IDLE_TIMEOUT_SECS`]. Only consulted when `on_demand`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u64>,
    /// Opt-in automatic updates: when on, the daemon periodically checks for a
    /// newer stable release, swaps the binary, and restarts itself onto it. Off
    /// by default; enable via `ray install --auto-update` or `ray config set auto-update on`.
    #[serde(default)]
    pub auto_update: bool,
    /// Last release tag the auto-updater attempted (e.g. `v0.2.0`). Persisted so a
    /// swapped binary that keeps mis-reporting its version can't tight-loop: the
    /// same target is retried at most once per backoff window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update_last_target: Option<String>,
    /// Unix seconds of the last auto-update attempt, paired with
    /// `auto_update_last_target` for the backoff guard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update_last_attempt: Option<i64>,
    /// Exact device identities allowed to send files without approval.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_auto_accept_peers: Vec<EndpointId>,
    /// Who may send connect requests and invitations.
    #[serde(default)]
    pub inbound: InboundPolicy,
    /// Refused on the connect channel. Shared networks are unaffected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<EndpointId>,
    /// Absolute directory where auto-accepted files are written.
    /// `None` falls back to `download_user`, then the operator's ~/Downloads.
    /// Set via `ray files download-dir <path>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_dir: Option<String>,
    /// Unix uid that owns auto-accepted files (and whose ~/Downloads receives
    /// them when `download_dir` is unset). Set via `ray files download-user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_user: Option<u32>,
    #[serde(default)]
    pub networks: Vec<NetworkConfig>,
    /// Closed-network joins queued for coordinator approval, awaiting
    /// admission. See [`PendingJoinEntry`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_joins: Vec<PendingJoinEntry>,
    /// `ray connect` requests sent and not yet answered. Persisted so the
    /// retry survives a restart. See [`OutgoingConnectEntry`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outgoing_connects: Vec<OutgoingConnectEntry>,
    /// The generation certificates carried before pairings were numbered, left
    /// from an earlier revocation scheme and normally `0`. A device paired
    /// before then still holds it, so it counts as that device's generation
    /// until the device pairs again. Nothing raises it now.
    #[serde(default)]
    pub cert_generation: u64,
    /// This primary's pairings with each device: the generation of the latest
    /// certificate signed for it, and of the latest one it confirmed it saved.
    /// A pairing is issued one above the device's last (or above
    /// `cert_generation`) and saved here before the device gets the
    /// certificate, so a notice or request about an earlier pairing of it is
    /// told apart from the current one. Only a confirmed pairing makes a
    /// request about an earlier one obsolete: the reply carrying a certificate
    /// can be lost. Kept after an unpair, so a later pairing still numbers
    /// above it. See `daemon::mesh::unpairing`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_generations: Vec<DeviceGeneration>,
    /// Device keys this user has nullified (hex `EndpointId`), by `ray unpair` or
    /// at a paired device's own request (`PairMsg::UnpairRequest`). The
    /// coordinator's durable nullifier seed: it survives a restart and is unioned
    /// into every coordinated network's signed blob (`GroupBlob.nullifiers`) at seal
    /// time, so a listed device's cert is rejected mesh-wide. A device is removed
    /// here when it re-pairs (re-auth). See `Daemon::unpair`/`reauth_device_locked`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_devices: Vec<String>,
    /// This device's unpairs from a primary that have not finished, each saved
    /// before any of its work so that a restart resumes it. An entry holds the
    /// certificate given up and how far the unpair got: the local cleanup first,
    /// then the request asking the primary to record the revocation. It is
    /// complete, and removed, only once the primary confirms the revocation is
    /// saved (`PairMsg::UnpairRecorded`), or once a new pairing with that primary
    /// is saved, which cancels it. See `daemon::mesh::unpairing`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_unpairs: Vec<PendingUnpair>,
    /// Devices `ray unpair` revoked that have not yet confirmed their cleanup,
    /// each with the generation of the pairing revoked. Saved with the
    /// revocation, before the device is told (`ControlMsg::PairingRevoked`).
    /// The notice is repeated, after a restart too, until the device confirms
    /// by asking this primary to record its unpair (`PairMsg::UnpairRequest`),
    /// or until it pairs here again. See `daemon::mesh::unpairing`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_unpair_notices: Vec<PendingUnpairNotice>,
    /// Remote controllers authorized by this machine.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controllers: Vec<ControllerGrant>,
    /// Machines that enrolled with this node as their controller.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_machines: Vec<ManagedMachine>,
    /// Prevent a signed hello from restoring an explicitly forgotten machine.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forgotten_machines: Vec<EndpointId>,
    /// Pending and reusable machine-enrollment credentials minted here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enrollment_credentials: Vec<EnrollmentCredential>,
    /// Local network groups/folders in creation order (stored on this device
    /// only, never shared over the mesh).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_groups: Vec<NetworkGroup>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            mdns_enabled: true,
            operator_uid: None,
            default_hostname: None,
            relay: ServerOverride::default(),
            discovery_dns: ServerOverride::default(),
            dns_upstreams: ServerOverride::default(),
            dns_mode: DnsMode::default(),
            quic_engine: QuicEngine::default(),
            mesh_offload: true,
            tcp_congestion: TcpCongestion::default(),
            quic_window_mib: QuicWindowMiB::default(),
            endpoint_hints: Vec::new(),
            ssh_enabled: false,
            ssh_allow: Vec::new(),
            ssh_port: default_ssh_port(),
            v4_bridge: true,
            pf_passthrough: true,
            on_demand: true,
            idle_timeout_secs: None,
            auto_update: false,
            auto_update_last_target: None,
            auto_update_last_attempt: None,
            file_auto_accept_peers: Vec::new(),
            inbound: InboundPolicy::default(),
            blocked: Vec::new(),
            download_dir: None,
            download_user: None,
            networks: Vec::new(),
            pending_joins: Vec::new(),
            outgoing_connects: Vec::new(),
            cert_generation: 0,
            device_generations: Vec::new(),
            revoked_devices: Vec::new(),
            pending_unpairs: Vec::new(),
            pending_unpair_notices: Vec::new(),
            controllers: Vec::new(),
            managed_machines: Vec::new(),
            forgotten_machines: Vec::new(),
            enrollment_credentials: Vec::new(),
            network_groups: Vec::new(),
        }
    }
}

impl AppConfig {
    pub(crate) fn mesh_quic_offload_enabled(&self) -> bool {
        !cfg!(target_os = "linux") || self.mesh_offload
    }

    /// Idle timeout for on-demand teardown, falling back to
    /// [`DEFAULT_IDLE_TIMEOUT_SECS`] when unset.
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs.unwrap_or(DEFAULT_IDLE_TIMEOUT_SECS))
    }
}

/// Parse the persisted revoked device keys (`revoked_devices`) into
/// `EndpointId`s, skipping any malformed entry.
pub fn revoked_device_ids(config: &AppConfig) -> Vec<EndpointId> {
    config
        .revoked_devices
        .iter()
        .filter_map(|s| s.parse::<EndpointId>().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::settings;
    use crate::config::testing::net;
    use crate::membership::{GroupMode, test_id};
    use iroh::SecretKey;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// A bare `ray config get` used to print a hand-kept list of five keys, so a
    /// new setting was reachable but invisible. It now lists the whole enum.
    #[test]
    fn the_bare_listing_covers_every_global_key() {
        let rows = config_get(&AppConfig::default(), None);
        let names: Vec<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
        for k in settings::GlobalKey::ALL {
            assert!(names.contains(&k.name()), "{} not listed", k.name());
        }
        assert_eq!(rows.len(), settings::GlobalKey::ALL.len());
    }

    #[test]
    fn relay_urls_expands_rayfish_preset() {
        let o = ServerOverride {
            servers: vec!["rayfish".into()],
            replace: false,
        };
        assert_eq!(
            relay_urls(&o).unwrap(),
            vec![RELAY_PRESET_RAYFISH.to_string()]
        );
        let d = ServerOverride {
            servers: vec!["rayfish".into()],
            replace: false,
        };
        assert_eq!(
            discovery_urls(&d).unwrap(),
            vec![DISCOVERY_PRESET_RAYFISH.to_string()]
        );
    }

    #[test]
    fn url_entry_rejects_bad() {
        assert!(
            relay_urls(&ServerOverride {
                servers: vec!["ftp://x".into()],
                replace: false
            })
            .is_err()
        );
        assert!(
            relay_urls(&ServerOverride {
                servers: vec!["not a url".into()],
                replace: false
            })
            .is_err()
        );
        // A real http URL passes through unchanged.
        let ok = ServerOverride {
            servers: vec!["http://r:1".into()],
            replace: false,
        };
        assert_eq!(relay_urls(&ok).unwrap(), vec!["http://r:1".to_string()]);
    }

    #[test]
    fn resolve_upstreams_augment_and_replace() {
        let captured = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))];
        let one = Ipv4Addr::new(1, 1, 1, 1);

        // Unset: captured unchanged.
        assert_eq!(
            resolve_upstreams(&ServerOverride::default(), captured.clone()),
            captured
        );

        // Augment: custom first, then captured.
        let aug = ServerOverride {
            servers: vec!["1.1.1.1".into()],
            replace: false,
        };
        assert_eq!(
            resolve_upstreams(&aug, captured.clone()),
            vec![IpAddr::V4(one), captured[0]]
        );

        // Replace: custom only.
        let rep = ServerOverride {
            servers: vec!["1.1.1.1".into()],
            replace: true,
        };
        assert_eq!(
            resolve_upstreams(&rep, captured.clone()),
            vec![IpAddr::V4(one)]
        );

        // Tailscale remains the preferred upstream even when the user added a
        // different resolver, while Rayfish itself still intercepts `.ray`.
        let tailscale = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100));
        assert_eq!(
            resolve_upstreams(&aug, vec![captured[0], tailscale]),
            vec![tailscale, IpAddr::V4(one), captured[0]]
        );
    }

    /// A host whose resolv.conf names an IPv6 server keeps forwarding to it,
    /// under the same override rules as its IPv4 ones.
    #[test]
    fn captured_v6_upstreams_follow_the_override_rules() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            resolve_upstreams(&ServerOverride::default(), vec![v4, v6]),
            vec![v4, v6]
        );
        let replace = ServerOverride {
            servers: vec!["9.9.9.9".into()],
            replace: true,
        };
        assert_eq!(
            resolve_upstreams(&replace, vec![v4, v6]),
            vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]
        );
        // Already listed (the operator named it too): not twice.
        let augment = ServerOverride {
            servers: vec![v6.to_string()],
            replace: false,
        };
        assert_eq!(resolve_upstreams(&augment, vec![v6]), vec![v6]);
    }

    /// An IPv6 upstream can be a resolver on a mesh peer. `--replace` must leave
    /// that address intact so it receives every non-`.ray` lookup.
    #[test]
    fn replace_with_only_ipv6_uses_the_configured_peer() {
        let captured = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))];
        let peer: Ipv6Addr = "200::1234".parse().unwrap();
        let v6_only = ServerOverride {
            servers: vec![peer.to_string()],
            replace: true,
        };
        assert_eq!(
            resolve_upstreams(&v6_only, captured.clone()),
            vec![IpAddr::V6(peer)]
        );

        // Both families retain their order under `--replace`.
        let mixed = ServerOverride {
            servers: vec![peer.to_string(), "1.1.1.1".into()],
            replace: true,
        };
        assert_eq!(
            resolve_upstreams(&mixed, captured),
            vec![IpAddr::V6(peer), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
        );
    }

    /// `has_usable_upstream` has to agree with what `resolve_upstreams` keeps.
    ///
    /// It waives the refusal to take over `/etc/resolv.conf` with no verified
    /// upstream of our own. Answering yes on a setting that then narrows to
    /// nothing would take the file, install the re-assert watcher, and leave the
    /// forwarder with an empty list: the host loses every name outside `.ray`,
    /// and repairing the file by hand is undone by the watcher. That is worse
    /// than the refusal it bypassed, so the two must not disagree.
    #[test]
    fn only_a_usable_upstream_waives_the_takeover_guard() {
        let captured: Vec<IpAddr> = Vec::new();
        for (servers, usable) in [
            (vec!["2606:4700:4700::1111"], true),
            (vec!["2606:4700:4700::1111", "2001:4860:4860::8888"], true),
            (vec!["1.1.1.1"], true),
            (vec!["2606:4700:4700::1111", "1.1.1.1"], true),
            (vec!["not-an-address"], false),
            (vec![], false),
        ] {
            for replace in [false, true] {
                let o = ServerOverride {
                    servers: servers.iter().map(|s| s.to_string()).collect(),
                    replace,
                };
                assert_eq!(has_usable_upstream(&o), usable, "{servers:?}");
                // The claim this guard makes, stated the other way round: saying
                // yes must mean the forwarder actually gets a server.
                assert_eq!(
                    !resolve_upstreams(&o, captured.clone()).is_empty(),
                    usable,
                    "{servers:?} replace={replace}"
                );
            }
        }
    }

    #[test]
    fn config_set_n0_resets() {
        let mut cfg = AppConfig::default();
        config_set(&mut cfg, settings::GlobalKey::Relay, "rayfish", true).unwrap();
        assert!(!cfg.relay.is_unset());
        config_set(&mut cfg, settings::GlobalKey::Relay, "n0", false).unwrap();
        assert!(cfg.relay.is_unset());
    }

    #[test]
    fn config_set_dns_upstreams_rejects_non_ip() {
        let mut cfg = AppConfig::default();
        assert!(
            config_set(
                &mut cfg,
                settings::GlobalKey::DnsUpstreams,
                "1.1.1.1",
                false
            )
            .is_ok()
        );
        assert!(
            config_set(
                &mut cfg,
                settings::GlobalKey::DnsUpstreams,
                "not-an-ip",
                false
            )
            .is_err()
        );
        // rayfish is not a valid upstream keyword.
        assert!(
            config_set(
                &mut cfg,
                settings::GlobalKey::DnsUpstreams,
                "rayfish",
                false
            )
            .is_err()
        );
    }

    #[test]
    fn test_serialize_roundtrip() {
        let config = AppConfig {
            networks: vec![
                NetworkConfig {
                    name: "gaming".to_string(),
                    group_mode: GroupMode::Open,
                    members: vec![
                        MemberEntry {
                            identity: test_id(2),
                            is_coordinator: true,
                            hostname: None,
                        },
                        MemberEntry {
                            identity: test_id(3),
                            is_coordinator: false,
                            hostname: None,
                        },
                    ],
                    last_group_hash_published: true,
                    ..Default::default()
                },
                NetworkConfig {
                    name: "work".to_string(),
                    last_group_hash_published: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed: AppConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.networks.len(), 2);
        assert_eq!(parsed.networks[0].name, "gaming");
        assert_eq!(parsed.networks[0].members.len(), 2);
        assert_eq!(parsed.networks[1].name, "work");
    }

    #[test]
    fn test_deserialize_empty() {
        let config: AppConfig = toml::from_str("").unwrap();
        assert!(config.networks.is_empty());
    }

    #[test]
    fn test_serialize_with_approved() {
        let id1 = test_id(1);
        let id2 = test_id(2);
        let config = AppConfig {
            networks: vec![NetworkConfig {
                name: "gaming".to_string(),
                members: vec![MemberEntry {
                    identity: id1,
                    is_coordinator: true,
                    hostname: None,
                }],
                approved: vec![ApprovedConfigEntry {
                    identity: id2,
                    hostname: None,
                }],
                last_group_hash_published: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed: AppConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.networks[0].approved.len(), 1);
        assert_eq!(parsed.networks[0].approved[0].identity, id2);
    }

    #[test]
    fn test_serialize_with_network_key() {
        let secret = SecretKey::generate();
        let public = secret.public();
        let config = AppConfig {
            networks: vec![NetworkConfig {
                name: "gaming".to_string(),
                network_secret_key: Some(secret.clone()),
                network_public_key: Some(public),
                last_group_hash_published: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed: AppConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.networks[0].network_public_key, Some(public));
        assert!(parsed.networks[0].network_secret_key.is_some());
    }

    #[test]
    fn test_direct_flag_default_false() {
        let toml_str = r#"
[[networks]]
name = "team-alice"
"#;
        let config: AppConfig = toml::from_str(toml_str).unwrap();
        assert!(!config.networks[0].direct);
    }

    #[test]
    fn test_deserialize_minimal() {
        let toml_str = r#"
[[networks]]
name = "test"
"#;
        let config: AppConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.networks.len(), 1);
        assert_eq!(config.networks[0].name, "test");
        assert_eq!(config.networks[0].group_mode, GroupMode::Restricted);
        assert!(config.networks[0].members.is_empty());
        assert!(config.networks[0].approved.is_empty());
        assert!(config.networks[0].network_secret_key.is_none());
        assert!(config.networks[0].network_public_key.is_none());
    }

    #[test]
    fn ephemeral_ttl_roundtrips_and_defaults_none() {
        let mut n = net("eph");
        n.ephemeral_ttl_secs = Some(3600);
        let text = toml::to_string(&n).unwrap();
        let back: NetworkConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.ephemeral_ttl_secs, Some(3600));
        // A config written before the field existed omits the key -> None.
        let minimal: NetworkConfig = toml::from_str("name = \"x\"").unwrap();
        assert_eq!(minimal.ephemeral_ttl_secs, None);
    }

    #[test]
    fn last_group_hash_roundtrips_and_defaults_none() {
        let hash = blake3::hash(b"complete signed roster");
        let mut n = net("cached");
        n.last_group_hash = Some(hash);
        n.last_group_hash_published = false;
        let text = toml::to_string(&n).unwrap();
        let back: NetworkConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.last_group_hash, Some(hash));
        assert!(!back.last_group_hash_published);

        let minimal: NetworkConfig = toml::from_str("name = \"x\"").unwrap();
        assert_eq!(minimal.last_group_hash, None);
        assert!(minimal.last_group_hash_published);
    }

    #[test]
    fn last_record_timestamp_roundtrips_and_defaults_none() {
        let mut n = net("floored");
        n.last_record_timestamp = Some(1_700_000_000_000_000);
        let text = toml::to_string(&n).unwrap();
        let back: NetworkConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.last_record_timestamp, Some(1_700_000_000_000_000));

        let minimal: NetworkConfig = toml::from_str("name = \"x\"").unwrap();
        assert_eq!(minimal.last_record_timestamp, None);
        assert!(
            !toml::to_string(&minimal)
                .unwrap()
                .contains("last_record_timestamp")
        );
    }

    #[test]
    fn legacy_controller_grant_loads_without_a_receipt() {
        let settings: AppConfig = toml::from_str(&format!(
            "[[controllers]]\nidentity = '{}'\nenrolled_at = 100\n",
            test_id(31)
        ))
        .unwrap();
        assert!(settings.controllers[0].receipt.is_none());
        assert!(settings.forgotten_machines.is_empty());
    }

    #[test]
    fn dns_mode_accepts_only_named_values() {
        for (value, mode) in [
            ("on", DnsMode::On),
            ("partial", DnsMode::Partial),
            ("off", DnsMode::Off),
        ] {
            assert_eq!(value.parse::<DnsMode>().expect("named mode"), mode);
        }
        for value in [
            "1", "yes", "true", "0", "no", "false", "ON", "OFF", "PARTIAL",
        ] {
            assert!(
                value.parse::<DnsMode>().is_err(),
                "{value} must be rejected"
            );
        }
    }

    /// A pending join saved before the transport was recorded still loads.
    #[test]
    fn a_pending_join_without_a_transport_loads() {
        let entry: PendingJoinEntry =
            toml::from_str("network_key = \"abc123\"\nname = \"homelab\"\n").unwrap();
        assert_eq!(entry.name.as_deref(), Some("homelab"));
        assert_eq!(entry.transport, None);
    }
}
