//! Local device firewall for VPN traffic flowing through the TUN device.
//!
//! ## Scope: what is and isn't filtered
//!
//! This firewall only inspects **IP packets carried inside the VPN** (datagrams
//! read from the TUN device on the outbound side, and QUIC datagrams from peers
//! on the inbound side, see `forward::MeshForwarder::run` / `forward::evaluate_inbound`).
//!
//! The rayfish/iroh **control plane** (`Welcome`, `MemberSync`, `BlobUpdated`,
//! `MeshHello`, …) travels over QUIC *bidirectional streams*,
//! not datagrams, and the iroh transport itself runs on the host's real network
//! interfaces, neither ever enters the TUN device. **The firewall therefore
//! cannot block rayfish/iroh connections**, regardless of rules. Blocking the VPN
//! transport itself is deliberately impossible from the firewall policy.
//!
//! ## Default posture (no user rules)
//!
//! Out of the box, with an empty `firewall.toml`, the defaults are **direction-
//! aware and secure-by-default for inbound**:
//!
//! | Traffic              | Default |
//! |----------------------|---------|
//! | Inbound ICMP (v4+v6) | allow (so `ping`/reachability works) |
//! | Inbound TCP          | deny  (no listening port is exposed) |
//! | Inbound UDP          | deny  |
//! | Outbound (any proto) | allow (you initiate freely) |
//! | Return traffic       | allow (conntrack, see below) |
//!
//! So joining a public/open network never exposes a local service port to peers.
//! `ray firewall default allow` flips inbound TCP/UDP back to permissive (the old
//! behaviour); `ray firewall default deny` restores the secure inbound default.
//! The outbound default starts at `allow` and is not affected by
//! `ray firewall default`. Change it with `ray config set firewall.default-out`.
//!
//! Inbound ICMP-allow is **not** a hard-coded special case: a fresh config ships
//! a seeded, ordinary `allow in icmp` rule (`default_icmp_rule`) that the rule
//! scan matches first. It shows up in `ray firewall show` like any other rule, so
//! a user who wants to deny ICMP simply removes it (`ray firewall remove <i>`),
//! after which inbound ICMP falls through to the deny default. (An explicit
//! `deny in icmp` rule ordered before it also blocks it: explicit rules always
//! win, first-match.)
//!
//! ## Stateful behaviour
//!
//! The firewall is **stateful for TCP and UDP**: when this device initiates an
//! outbound connection, the flow is tracked, and return traffic for that flow is
//! allowed in even under a `deny` default policy or a targeted inbound deny. This
//! means:
//!
//! - `default allow` + `deny in tcp port 22` → blocks unsolicited inbound to SSH
//!   while leaving all your own outbound connections (and their return traffic)
//!   working. This is the recommended pattern for "allow basic traffic, block
//!   specific ports".
//! - `default deny` + `allow out ...` rules → lets you initiate exactly the
//!   outbound connections you permit; their return traffic is auto-allowed, and
//!   all unsolicited inbound is denied.
//!
//! Explicit rules always win (first-match). Established return traffic only
//! bypasses the *default* action, never an explicit rule.
//!
//! A TCP write-half-close keeps return traffic allowed. After both FINs, a fixed
//! closing window admits final acknowledgments and retransmissions; RST removes
//! tracking immediately. The table holds [`MAX_FLOWS`] flows at most. This is a
//! flow tracker, not TCP sequence validation:
//! after eviction, permitted outbound traffic can create a fresh entry.

use std::convert::Infallible;
#[cfg(test)]
use std::net::Ipv4Addr;
use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::exit_node::ipv4;
use crate::peers::FastDashMap;
use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use dashmap::mapref::entry::Entry;
use iroh::EndpointId;
use ray_proto::SuggestedFirewall;
use ray_proto::ipc::{FirewallRuleView, MachineHostname};
use serde::{Deserialize, Serialize};
use tokio::runtime::RuntimeFlavor;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

mod packet;

#[cfg(test)]
pub(crate) use packet::IPV6_AH;
pub(crate) use packet::IPV6_FRAGMENT;
pub(crate) use packet::is_icmp_echo_reply;
pub use packet::{
    FragmentKey, IPV6_EXTENSION_HEADERS, Ipv6Fragment, PacketInfo, is_link_scoped_v6,
    parse_ipv6_fragment, parse_packet_info,
};
use packet::{is_icmp, is_icmp_echo_request};

// Direction / Protocol / Action live in `ray-proto` so the IPC layer carries them
// typed (not stringified); re-exported here so the daemon keeps its original
// `firewall::Action` paths.
pub use ray_proto::{Action, Direction, Protocol};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerFilter {
    Any,
    Identity(EndpointId),
    Except {
        hostnames: Vec<MachineHostname>,
        identities: Vec<EndpointId>,
    },
}

/// Parse the terms of a wildcard exclusion. `ray apply` expands group and alias
/// names before validating the resulting hostnames.
pub fn parse_excluded_peer_terms(selector: &str) -> Result<Option<Vec<&str>>> {
    let Some(terms) = selector.strip_prefix("*-") else {
        return Ok(None);
    };
    let exclusions: Vec<&str> = terms.split(',').collect();
    anyhow::ensure!(
        exclusions.iter().all(|term| !term.is_empty()),
        "invalid excluded-peer selector '{selector}'"
    );
    Ok(Some(exclusions))
}

/// Parse `*-host-a,host-b` as a wildcard with excluded peer hostnames.
/// Ordinary peer selectors return `None`.
pub fn parse_excluded_peers(selector: &str) -> Result<Option<Vec<MachineHostname>>> {
    let Some(terms) = parse_excluded_peer_terms(selector)? else {
        return Ok(None);
    };
    let mut hosts = terms
        .into_iter()
        .map(|host| {
            host.parse::<MachineHostname>()
                .with_context(|| format!("invalid excluded peer '{host}' in '{selector}'"))
        })
        .collect::<Result<Vec<_>>>()?;
    hosts.sort();
    hosts.dedup();
    Ok(Some(hosts))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

/// Where a [`FirewallRule`] came from. `Local` rules are hand-added by this
/// device (`ray firewall add`) and are never touched by trusted-network
/// reconvergence. `Network(net)` rules were materialized from a coordinator's
/// suggestions for that network; the node replaces the whole `Network(net)` set
/// on each blob update, so the blob stays authoritative for what it manages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleOrigin {
    #[default]
    Local,
    Network(String),
    /// Auto-seeded passthrough rule for the embedded mesh SSH server: when
    /// `ray firewall ssh on` is set, the daemon installs an allow rule on the
    /// configured port with this origin so SSH packets reach the listener under
    /// the deny-inbound default. `ssh off` removes exactly this rule, and
    /// reconvergence never touches it. The SSH allow-list (per-network) is the
    /// real authorization gate; this only opens the port at the packet layer.
    Ssh,
}

impl RuleOrigin {
    pub fn is_local(&self) -> bool {
        matches!(self, RuleOrigin::Local)
    }
}

/// The auto-seeded passthrough rule installed while mesh SSH
/// is enabled (see [`RuleOrigin::Ssh`]). Opens the configured port at the packet layer so
/// the embedded SSH listener can receive connections; per-network `ssh_allow`
/// is what actually authorizes a session.
pub fn ssh_passthrough_rule(port: u16) -> FirewallRule {
    FirewallRule {
        direction: Direction::In,
        action: Action::Allow,
        protocol: Protocol::Tcp,
        port: Some(PortRange {
            start: port,
            end: port,
        }),
        peer: PeerFilter::Any,
        network: None,
        origin: RuleOrigin::Ssh,
    }
}

/// Two rules have the same *selector* if they match the same traffic:
/// direction, protocol, port, peer, and network, regardless of `action` or
/// `origin`. Used by `ray firewall add` to merge a contradicting/duplicate rule
/// (drop the old same-selector entry, keep only the new one) so the rule list
/// stays bounded instead of accumulating shadowed rules on every toggle.
/// Exclusions compare by hostname: the identities behind them change as peers
/// join, and the rule is still the same suggestion.
pub fn same_selector(a: &FirewallRule, b: &FirewallRule) -> bool {
    let same_peer = match (&a.peer, &b.peer) {
        (PeerFilter::Except { hostnames: a, .. }, PeerFilter::Except { hostnames: b, .. }) => {
            a == b
        }
        (a, b) => a == b,
    };
    a.direction == b.direction
        && a.protocol == b.protocol
        && a.port == b.port
        && same_peer
        && a.network == b.network
}

/// Where a suggested rule goes among the rules of its network. The first match
/// wins, so the more specific rule goes first: one that names a peer, then one
/// for all peers except some, then one for any peer. At the same level the rule
/// for fewer ports goes first, and on equal terms a deny. So these all work:
/// "allow bob, deny everyone else", "allow everyone, deny eve", and "allow port
/// 22, deny the rest".
fn suggestion_rank(rule: &FirewallRule) -> (u8, u32, bool) {
    let peer = match rule.peer {
        PeerFilter::Identity(_) => 0,
        PeerFilter::Except { .. } => 1,
        PeerFilter::Any => 2,
    };
    let ports = match (rule.protocol, &rule.port) {
        (Protocol::Any, None) => u32::MAX,
        (_, None) => u32::from(u16::MAX) + 1,
        (_, Some(range)) => u32::from(range.end.saturating_sub(range.start)) + 1,
    };
    (peer, ports, rule.action.is_allow())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub direction: Direction,
    pub action: Action,
    pub protocol: Protocol,
    pub port: Option<PortRange>,
    pub peer: PeerFilter,
    /// Restrict the rule to peers sharing this network, regardless of the
    /// packet's transport handle. `None` matches any reachable peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Provenance: hand-added (`Local`) vs. materialized from a network's
    /// coordinator suggestions (`Network(net)`). Defaults to `Local` so older
    /// `firewall.toml` files keep working.
    #[serde(default, skip_serializing_if = "RuleOrigin::is_local")]
    pub origin: RuleOrigin,
}

impl FirewallRule {
    /// Whether this installed rule already does what `suggested` asks: the same
    /// action on the same selector, with no exclusion missing.
    pub fn covers(&self, suggested: &FirewallRule) -> bool {
        let excluded = match (&self.peer, &suggested.peer) {
            (
                PeerFilter::Except {
                    identities: have, ..
                },
                PeerFilter::Except {
                    identities: want, ..
                },
            ) => want.iter().all(|id| have.contains(id)),
            _ => true,
        };
        self.action == suggested.action && same_selector(self, suggested) && excluded
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallConfig {
    /// Catch-all action for *inbound* traffic that matches no explicit rule.
    /// Defaults to `Deny` (secure posture: no listening port is exposed to peers
    /// out of the box). Inbound ICMP is allowed-by-default *before* this falls
    /// through (so `ping`/reachability works), unless an explicit `deny in icmp`
    /// rule overrides it. Older `firewall.toml` files that predate the split (and
    /// carried a single `default_action`) deserialize with this serde default,
    /// i.e. they too become deny-inbound on upgrade.
    #[serde(default = "default_inbound_action")]
    pub default_inbound: Action,
    /// Catch-all action for *outbound* traffic that matches no explicit rule.
    /// Defaults to `Allow` (you initiate connections freely; conntrack then lets
    /// their return traffic back in).
    #[serde(default = "default_outbound_action")]
    pub default_outbound: Action,
    /// "Fail fast" REJECT mode. When `true`, a denied packet gets a synthetic
    /// reply (TCP RST or ICMP unreachable, see [`crate::reject`]) so the initiator
    /// fails immediately instead of hanging; when `false` (the default), denied
    /// packets other than SSH are silently dropped. Denied TCP connections to
    /// port 22 or the configured mesh SSH port always receive a reset. Opt-in via
    /// `ray firewall reject on`; `#[serde(default)]` keeps existing
    /// `firewall.toml` files on the silent-drop posture for other traffic.
    #[serde(default)]
    pub reject: bool,
    /// Global kill switch. When `true`, the firewall stops enforcing: every packet
    /// is allowed regardless of rules or defaults (the ingress anti-spoof check in
    /// [`crate::forward::evaluate_inbound`] still runs, it is upstream of this).
    /// Set via `ray firewall off`; `#[serde(default)]` keeps existing
    /// `firewall.toml` files enforcing on upgrade.
    #[serde(default)]
    pub disabled: bool,
    pub rules: Vec<FirewallRule>,
}

fn default_inbound_action() -> Action {
    Action::Deny
}

fn default_outbound_action() -> Action {
    Action::Allow
}

/// The seeded "allow inbound ICMP from any peer" rule that ships in a fresh
/// firewall config. It is an ordinary `Local`, first-match rule (not a magic
/// default), so `ray firewall show` lists it and `ray firewall remove <i>`
/// deletes it: removing it makes the inbound default deny ICMP too.
pub fn default_icmp_rule() -> FirewallRule {
    FirewallRule {
        direction: Direction::In,
        action: Action::Allow,
        protocol: Protocol::Icmp,
        port: None,
        peer: PeerFilter::Any,
        network: None,
        origin: RuleOrigin::Local,
    }
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            default_inbound: default_inbound_action(),
            default_outbound: default_outbound_action(),
            reject: false,
            disabled: false,
            // Ship inbound TCP/UDP denied but inbound ICMP allowed, as a visible,
            // removable rule rather than a hard-coded special case.
            rules: vec![default_icmp_rule()],
        }
    }
}

impl FirewallConfig {
    fn rejects_denied(&self, info: &PacketInfo) -> bool {
        self.reject
            || (info.protocol == 6
                && (info.dst_port == crate::forward::SSH_PORT
                    || info.dst_port == crate::forward::ssh_port()))
    }

    /// Replace the rules installed from network `net`'s suggestions with
    /// `new_rules`, leaving `Local` rules and other networks' rules untouched.
    /// The new rules are stored in [`suggestion_rank`] order.
    pub fn replace_network_rules(&mut self, net: &str, mut new_rules: Vec<FirewallRule>) {
        new_rules.sort_by_key(suggestion_rank);
        self.rules
            .retain(|r| !matches!(&r.origin, RuleOrigin::Network(n) if n == net));
        self.rules.extend(new_rules);
    }

    /// Add rules accepted from network `net`'s suggestions to the ones already
    /// installed from it. The queue holds only the rules that are not installed,
    /// so to replace the set would drop earlier accepts, denies included.
    ///
    /// An accepted rule replaces an installed one for the same traffic, which
    /// covers a suggestion whose action changed. The installed one stays if
    /// `current`, what the network suggests now, still has it: a network can
    /// suggest both an allow and a deny for the same traffic, and the deny wins
    /// by [`suggestion_rank`].
    pub fn merge_network_rules(
        &mut self,
        net: &str,
        accepted: Vec<FirewallRule>,
        current: &[FirewallRule],
    ) {
        let suggested = |rule: &FirewallRule| {
            current
                .iter()
                .any(|c| c.action == rule.action && same_selector(c, rule))
        };
        let mut rules: Vec<FirewallRule> = self
            .rules
            .iter()
            .filter(|r| matches!(&r.origin, RuleOrigin::Network(n) if n == net))
            .filter(|r| {
                !accepted
                    .iter()
                    .any(|a| same_selector(a, r) && (a.action == r.action || !suggested(r)))
            })
            .cloned()
            .collect();
        for rule in accepted {
            if !rules
                .iter()
                .any(|r| r.action == rule.action && same_selector(r, &rule))
            {
                rules.push(rule);
            }
        }
        self.replace_network_rules(net, rules);
    }

    /// Bring the rules accepted from `net` up to date with `current`, what the
    /// network suggests now, without consent: only changes that narrow access.
    ///
    /// - An allow that `current` no longer has is removed. A deny is never
    ///   removed.
    /// - An allow for a named peer stays while `named` says its identity has no
    ///   hostname on the roster. Then a withdrawn suggestion and a gap in the
    ///   roster look the same, and a removed rule would need a new accept.
    /// - An exclusion list gains the identities that `current` excludes and
    ///   keeps the ones it has, so a gap cannot shorten it.
    ///
    /// Also restores [`suggestion_rank`] order. Returns whether anything changed.
    pub fn retire_suggestions(
        &mut self,
        net: &str,
        current: &[FirewallRule],
        named: impl Fn(&EndpointId) -> bool,
    ) -> bool {
        let before = self.rules.clone();
        self.rules.retain_mut(|rule| {
            if !matches!(&rule.origin, RuleOrigin::Network(n) if n == net) {
                return true;
            }
            let suggested = current
                .iter()
                .find(|c| c.action == rule.action && same_selector(c, rule));
            if let (
                PeerFilter::Except { identities, .. },
                Some(PeerFilter::Except {
                    identities: now, ..
                }),
            ) = (&mut rule.peer, suggested.map(|c| &c.peer))
            {
                for id in now {
                    if !identities.contains(id) {
                        identities.push(*id);
                    }
                }
            }
            let gap = matches!(&rule.peer, PeerFilter::Identity(id) if !named(id));
            rule.action.is_deny() || suggested.is_some() || gap
        });
        self.order_network_rules();
        self.rules != before
    }

    /// Put each network's suggested rules in [`suggestion_rank`] order, in the
    /// positions they hold now. For a file saved by a build that kept allows
    /// first.
    fn order_network_rules(&mut self) {
        let mut networks: Vec<(usize, String)> = self
            .rules
            .iter()
            .enumerate()
            .filter_map(|(index, rule)| match &rule.origin {
                RuleOrigin::Network(net) => Some((index, net.clone())),
                _ => None,
            })
            .collect();
        // Stable, so the positions of one network stay in ascending order.
        networks.sort_by(|a, b| a.1.cmp(&b.1));
        for group in networks.chunk_by(|a, b| a.1 == b.1) {
            let mut rules: Vec<FirewallRule> = group
                .iter()
                .map(|(index, _)| self.rules[*index].clone())
                .collect();
            rules.sort_by_key(suggestion_rank);
            for ((index, _), rule) in group.iter().zip(rules) {
                self.rules[*index] = rule;
            }
        }
    }

    /// Remove the suggested rules of every network that is `gone`: one deleted
    /// while no firewall was running. Returns whether any rule was removed.
    pub fn drop_suggestions_of(&mut self, gone: impl Fn(&str) -> bool) -> bool {
        let before = self.rules.len();
        self.rules
            .retain(|rule| !matches!(&rule.origin, RuleOrigin::Network(n) if gone(n)));
        self.rules.len() != before
    }

    /// Follow a network renamed on this node from `from` to `to`: rules scoped
    /// to it and rules installed from its suggestions name it by its local name,
    /// and without this a scoped rule would stop matching while the suggested
    /// ones were never replaced again. Returns whether any rule named it.
    pub fn rename_network(&mut self, from: &str, to: &str) -> bool {
        let mut renamed = false;
        for rule in &mut self.rules {
            if rule.network.as_deref() == Some(from) {
                rule.network = Some(to.to_string());
                renamed = true;
            }
            if matches!(&rule.origin, RuleOrigin::Network(n) if n == from) {
                rule.origin = RuleOrigin::Network(to.to_string());
                renamed = true;
            }
        }
        renamed
    }
}

/// How long an idle TCP flow with traffic in both directions stays established:
/// the minimum of RFC 5382. A command that runs for an hour without output must
/// still get its result.
const TCP_ESTABLISHED_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60 + 4 * 60);
/// Flows the tracker holds at most. A local process that opens this many can
/// push out other flows: unanswered ones go first, so a flood that gets no reply
/// does not touch answered flows, but one that gets replies can. A pushed out
/// flow gets no more return traffic under a deny default until this host sends
/// on it again.
const MAX_FLOWS: usize = 65_536;
/// How long an idle TCP flow stays "established" (return traffic still allowed)
/// while the peer has not answered, or after one side closed.
const TCP_FLOW_TIMEOUT: Duration = Duration::from_secs(300);
/// Keep final ACKs and retransmitted FINs admissible for a fixed closing window.
const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(30);
/// UDP is connectionless: use a short window so return traffic for a recent
/// outbound query/datagram is allowed, but stale entries expire quickly.
const UDP_FLOW_TIMEOUT: Duration = Duration::from_secs(30);

/// A normalized connection flow, keyed by protocol + the local and peer
/// (ip, port) endpoints. Direction-agnostic: both directions of one connection
/// map to the same `Flow`, so return traffic matches the outbound entry.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
struct Flow {
    proto: u8,
    local_ip: IpAddr,
    local_port: u16,
    peer_ip: IpAddr,
    peer_port: u16,
    /// ICMP echo identifier (0 for TCP/UDP and non-echo ICMP). ICMP has no
    /// ports, so this is what distinguishes one ping session's flow from
    /// another's; an echo-request and its reply share it, so the reply matches.
    icmp_id: u16,
}

impl Flow {
    /// The flow `info` belongs to, seen from this host in `direction`.
    fn of(direction: Direction, info: &PacketInfo) -> Self {
        let (local_ip, local_port, peer_ip, peer_port) = match direction {
            Direction::Out => (info.src_ip, info.src_port, info.dst_ip, info.dst_port),
            Direction::In => (info.dst_ip, info.dst_port, info.src_ip, info.src_port),
        };
        Self {
            proto: info.protocol,
            local_ip,
            local_port,
            peer_ip,
            peer_port,
            icmp_id: info.icmp_id,
        }
    }
}

/// One-sided TCP close still permits data from the other side. Once both FINs
/// arrive, a fixed grace period admits the final ACK and retransmissions.
#[derive(Clone, Copy)]
enum FlowState {
    Active { last_seen: Instant, replied: bool },
    HalfClosed { last_seen: Instant, fin: Direction },
    Closing { since: Instant },
}

impl FlowState {
    /// A flow this host just opened.
    fn opened(now: Instant) -> Self {
        Self::Active {
            last_seen: now,
            replied: false,
        }
    }

    fn answered(&self) -> bool {
        matches!(
            self,
            Self::Active { replied: true, .. } | Self::HalfClosed { .. }
        )
    }

    fn active(&self, protocol: u8, now: Instant) -> bool {
        let (seen, timeout) = match self {
            Self::Active { last_seen, replied } => (
                *last_seen,
                match (protocol, replied) {
                    (6, true) => TCP_ESTABLISHED_TIMEOUT,
                    (6, false) => TCP_FLOW_TIMEOUT,
                    _ => UDP_FLOW_TIMEOUT,
                },
            ),
            Self::HalfClosed { last_seen, .. } => (
                *last_seen,
                if protocol == 6 {
                    TCP_FLOW_TIMEOUT
                } else {
                    UDP_FLOW_TIMEOUT
                },
            ),
            Self::Closing { since } => (*since, TCP_CLOSING_TIMEOUT),
        };
        now.saturating_duration_since(seen) < timeout
    }

    fn record(&mut self, direction: Direction, info: &PacketInfo, now: Instant) {
        if info.protocol == 6 && direction == Direction::Out && info.tcp_flags & 0x02 != 0 {
            // A new handshake can reuse the tuple of a previously closed connection.
            *self = Self::opened(now);
            return;
        }
        let fin = info.protocol == 6 && info.tcp_flags & 0x01 != 0;
        match self {
            Self::Active { last_seen, replied } if !fin => {
                *last_seen = now;
                // Only outbound packets open a flow, so an inbound one answers.
                *replied |= direction == Direction::In;
            }
            Self::Active { .. } => {
                *self = Self::HalfClosed {
                    last_seen: now,
                    fin: direction,
                }
            }
            Self::HalfClosed { fin: first, .. } if fin && *first != direction => {
                *self = Self::Closing { since: now };
            }
            Self::HalfClosed { last_seen, .. } => *last_seen = now,
            // Closing traffic must not keep an otherwise closed connection alive.
            Self::Closing { .. } => {}
        }
    }
}

/// The identities one peer goes by. An inbound rule that names either of them
/// names the peer: suggested rules resolve a hostname to the device, and a rule
/// added by hand may hold the user. Outbound rules see the device only.
#[derive(Debug, Clone, Copy)]
pub struct PeerIds<'a> {
    /// The transport identity of the connection.
    pub device: &'a EndpointId,
    /// The user a paired device belongs to, or `device` again.
    pub user: &'a EndpointId,
}

impl<'a> From<&'a EndpointId> for PeerIds<'a> {
    fn from(id: &'a EndpointId) -> Self {
        Self {
            device: id,
            user: id,
        }
    }
}

/// What decided a [`Verdict`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecidedBy {
    /// The firewall is off (`ray firewall off`), so nothing was checked.
    Disabled,
    /// The first matching rule, at `index` in [`FirewallConfig::rules`], which
    /// is also its number in `ray firewall show`.
    Rule { index: usize, rule: FirewallRule },
    /// No rule matched, so the direction's default applied.
    Default,
}

/// [`SharedFirewall::explain`]'s answer: how a packet would be treated, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub action: Action,
    pub decided_by: DecidedBy,
    /// Denied with REJECT mode on, so the sender gets a TCP RST or ICMP
    /// unreachable instead of a silent drop.
    pub reject: bool,
    /// Denied by the inbound default, which conntrack lifts for return traffic
    /// of a flow this device opened. Never set when a rule decided: return
    /// traffic bypasses only the default.
    pub return_traffic: bool,
}

#[derive(Clone)]
pub struct SharedFirewall {
    inner: Arc<ArcSwap<FirewallConfig>>,
    /// Stateful connection tracker: outbound-initiated flows whose return
    /// traffic is allowed in even under a deny default.
    conntrack: Arc<FastDashMap<Flow, FlowState>>,
    /// Serializes read-modify-write edits (see [`Self::try_edit`]). The data
    /// path never takes it: packets read `inner` lock-free.
    edits: Arc<Mutex<()>>,
}

impl SharedFirewall {
    pub fn new(config: FirewallConfig) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(config)),
            conntrack: Arc::new(FastDashMap::default()),
            edits: Arc::new(Mutex::new(())),
        }
    }

    /// Apply `edit` to the live config and `persist` the result, as one step.
    /// Edits are serialized: two that ran concurrently used to start from the
    /// same snapshot, and whichever stored last dropped the other's change.
    /// `persist` runs before the next edit starts, so the saved file ends in
    /// the same state as the live config. An `Err` from `edit` leaves both
    /// untouched.
    ///
    /// Waiting for the lock and the save are blocking work, and the callers are
    /// async IPC and reconverge handlers. On a multi-thread runtime the worker
    /// is handed off for the duration, so other tasks keep running.
    pub fn try_edit<T, E>(
        &self,
        edit: impl FnOnce(&mut FirewallConfig) -> std::result::Result<T, E>,
        persist: impl FnOnce(&FirewallConfig),
    ) -> std::result::Result<T, E> {
        let run = || {
            let _serialized = self.edits.lock().unwrap_or_else(PoisonError::into_inner);
            let mut config = (*self.inner.load_full()).clone();
            let out = edit(&mut config)?;
            let config = Arc::new(config);
            self.inner.store(Arc::clone(&config));
            persist(&config);
            Ok(out)
        };
        // `block_in_place` panics on a current-thread runtime; there, and
        // outside any runtime, there is no other worker to hand off to.
        let multi_thread = tokio::runtime::Handle::try_current()
            .is_ok_and(|h| h.runtime_flavor() == RuntimeFlavor::MultiThread);
        if multi_thread {
            tokio::task::block_in_place(run)
        } else {
            run()
        }
    }

    /// [`Self::try_edit`] for an edit that cannot fail.
    pub fn edit<T>(
        &self,
        edit: impl FnOnce(&mut FirewallConfig) -> T,
        persist: impl FnOnce(&FirewallConfig),
    ) -> T {
        let result: std::result::Result<T, Infallible> =
            self.try_edit(|config| Ok(edit(config)), persist);
        match result {
            Ok(out) => out,
            Err(never) => match never {},
        }
    }

    /// First matching explicit rule and its index in `config.rules`, or `None`
    /// if no rule matches.
    fn match_rule<'c>(
        config: &'c FirewallConfig,
        direction: Direction,
        protocol: u8,
        dst_port: u16,
        peer: PeerIds<'_>,
        shares_network: impl Fn(&str) -> bool,
    ) -> Option<(usize, &'c FirewallRule)> {
        let user = match direction {
            Direction::In => peer.user,
            Direction::Out => peer.device,
        };
        for (index, rule) in config.rules.iter().enumerate() {
            if rule.direction != direction {
                continue;
            }
            if !protocol_matches(rule.protocol, protocol) {
                continue;
            }
            if let Some(ref range) = rule.port
                && !range.contains(dst_port)
            {
                continue;
            }
            match &rule.peer {
                PeerFilter::Any => {}
                PeerFilter::Identity(id) => {
                    if id != peer.device && id != user {
                        continue;
                    }
                }
                PeerFilter::Except { identities, .. } => {
                    // Listing either identity excludes the peer.
                    if identities.contains(peer.device) || identities.contains(user) {
                        continue;
                    }
                }
            }
            // Last, since it is the only check that consults the peer table.
            if let Some(ref rule_net) = rule.network
                && !shares_network(rule_net)
            {
                continue;
            }
            return Some((index, rule));
        }
        None
    }

    /// The default action for a packet that matched no explicit rule, by
    /// direction. Inbound ICMP is *not* special-cased here: it is allowed by a
    /// seeded, removable `allow in icmp` rule (see [`default_icmp_rule`]) that the
    /// rule scan matches first, so the user can delete it to deny ICMP.
    fn default_for(config: &FirewallConfig, direction: Direction) -> Action {
        match direction {
            Direction::Out => config.default_outbound,
            Direction::In => config.default_inbound,
        }
    }

    /// Stateless rule + default evaluation (no connection tracking), for direct
    /// rule tests. The data plane uses [`Self::evaluate_packet`], which is stateful.
    #[cfg(test)]
    pub fn evaluate(
        &self,
        direction: Direction,
        protocol: u8,
        dst_port: u16,
        peer: &EndpointId,
    ) -> Action {
        let config = self.inner.load();
        Self::match_rule(&config, direction, protocol, dst_port, peer.into(), |_| {
            false
        })
        .map(|(_, rule)| rule.action)
        .unwrap_or_else(|| Self::default_for(&config, direction))
    }

    /// Denied SSH always fails fast, including when general REJECT mode is off.
    pub(crate) fn rejects_denied(&self, info: &PacketInfo) -> bool {
        self.inner.load().rejects_denied(info)
    }

    /// Stateful evaluation of a fully-parsed packet against the peer's shared
    /// networks. Rules keep their configured order across networks, so an
    /// explicit deny cannot be bypassed by choosing another transport handle.
    pub fn evaluate_packet<'p>(
        &self,
        direction: Direction,
        info: &PacketInfo,
        peer: impl Into<PeerIds<'p>>,
        shares_network: impl Fn(&str) -> bool,
    ) -> Action {
        // Hold one immutable firewall generation for this packet. A concurrent
        // configuration update is allowed to affect the next packet, but never
        // makes one packet evaluate its rules and default against different
        // generations. This also keeps the forwarding hot path to one ArcSwap
        // load instead of up to three.
        let config = self.inner.load();
        // Global kill switch (`ray firewall off`): allow everything, skip rules,
        // defaults, and conntrack. The ingress anti-spoof check runs upstream in
        // `forward::evaluate_inbound`, so spoofed sources are still dropped.
        if config.disabled {
            return Action::Allow;
        }
        let proto = info.protocol;
        let flow = Flow::of(direction, info);

        // 1. Explicit rules always win.
        if let Some((_, rule)) = Self::match_rule(
            &config,
            direction,
            proto,
            info.dst_port,
            peer.into(),
            shares_network,
        ) {
            let action = rule.action;
            if action.is_allow() {
                self.track_packet(direction, &flow, info);
            }
            return action;
        }

        match direction {
            Direction::Out => {
                let default = Self::default_for(&config, Direction::Out);
                if default.is_allow() {
                    self.track_packet(Direction::Out, &flow, info);
                }
                default
            }
            Direction::In => {
                // No explicit inbound rule. Allow established return traffic so
                // the inbound default deny (or targeted inbound denies) don't
                // sever this device's own outbound connections.
                //
                // ICMP is the exception: an echo-*request* is always new inbound
                // (someone pinging us), never return traffic: only an
                // echo-*reply* answers a ping we sent. So conntrack may rescue an
                // inbound ICMP packet only when it's a reply; a request must face
                // the rules/default. Without this, a request and reply share a
                // flow (ICMP has no ports) and a recent outbound ping would
                // wrongly whitelist the peer's inbound pings.
                if conntrack_eligible(info) && self.track_packet(Direction::In, &flow, info) {
                    Action::Allow
                } else {
                    Self::default_for(&config, Direction::In)
                }
            }
        }
    }

    /// Whether an inbound packet answers a flow this host opened. Exit-node
    /// replies come from internet hosts no rule names, so they are admitted on
    /// conntrack alone: an allow rule for the gateway peer must not let a flow
    /// started on the gateway's side reach a local port.
    pub fn admits_reply(&self, info: &PacketInfo) -> bool {
        self.inner.load().disabled
            || self.track_packet(Direction::In, &Flow::of(Direction::In, info), info)
    }

    /// Whether `packet` is an ICMP error about a flow this host opened, such as
    /// a port unreachable or a packet too big. A router sends it, so only the
    /// packet it quotes can name the flow: that packet must have left from the
    /// address the error is sent to. The flow is not refreshed.
    pub fn admits_error(&self, info: &PacketInfo, packet: &[u8]) -> bool {
        // ICMPv4: unreachable, time exceeded, parameter problem. ICMPv6 has
        // these and packet too big as types 1 to 4.
        if !matches!(
            (info.protocol, info.icmp_type),
            (1, 3 | 11 | 12) | (58, 1..=4)
        ) {
            return false;
        }
        // The quoted packet follows the 8-byte ICMP header.
        let Some(mut quoted) = info
            .transport_offset
            .checked_add(8)
            .and_then(|start| packet.get(start..))
            .and_then(parse_packet_info)
        else {
            return false;
        };
        // An IPv4 exit return still quotes the wire client address.
        if quoted.src_ip == IpAddr::V4(ipv4::WIRE_CLIENT_ADDR) {
            quoted.src_ip = IpAddr::V4(ipv4::LOCAL_CLIENT_ADDR);
        }
        // The mesh is not reached through an exit, so an exit peer has no
        // say about flows to other mesh peers.
        !crate::membership::is_overlay_ip(quoted.dst_ip)
            && quoted.src_ip == info.dst_ip
            && self
                .conntrack
                .get(&Flow::of(Direction::Out, &quoted))
                .is_some_and(|state| state.active(quoted.protocol, Instant::now()))
    }

    /// How [`Self::evaluate_packet`] would decide `info` as a new packet, and
    /// what decided it, without recording anything: an allowed outbound packet
    /// opens no conntrack flow here. `ray firewall test` asks this, so its answer
    /// comes from the matcher and defaults the data path enforces, not a copy of
    /// them. Conntrack is not consulted, since a new packet has no flow;
    /// [`Verdict::return_traffic`] says whether it would rescue a reply.
    pub fn explain<'p>(
        &self,
        direction: Direction,
        info: &PacketInfo,
        peer: impl Into<PeerIds<'p>>,
        shares_network: impl Fn(&str) -> bool,
    ) -> Verdict {
        // One generation for the whole answer, as in `evaluate_packet`: the rule
        // index and the rule it names must come from the same config.
        let config = self.inner.load();
        if config.disabled {
            return Verdict {
                action: Action::Allow,
                decided_by: DecidedBy::Disabled,
                reject: false,
                return_traffic: false,
            };
        }
        if let Some((index, rule)) = Self::match_rule(
            &config,
            direction,
            info.protocol,
            info.dst_port,
            peer.into(),
            shares_network,
        ) {
            return Verdict {
                action: rule.action,
                decided_by: DecidedBy::Rule {
                    index,
                    rule: rule.clone(),
                },
                reject: config.rejects_denied(info) && rule.action.is_deny(),
                return_traffic: false,
            };
        }
        let action = Self::default_for(&config, direction);
        Verdict {
            action,
            decided_by: DecidedBy::Default,
            reject: config.rejects_denied(info) && action.is_deny(),
            return_traffic: direction == Direction::In
                && action.is_deny()
                && conntrack_eligible(info),
        }
    }

    /// Keep the table under [`MAX_FLOWS`] before a new flow goes in. Drops
    /// expired flows, then unanswered ones, then any, until an eighth is free,
    /// so that the scans run once per many new flows.
    fn make_room(&self) {
        if self.conntrack.len() < MAX_FLOWS {
            return;
        }
        let now = Instant::now();
        self.conntrack
            .retain(|flow, state| state.active(flow.proto, now));
        let target = MAX_FLOWS - MAX_FLOWS / 8;
        let mut excess = self.conntrack.len().saturating_sub(target);
        for keep_answered in [true, false] {
            if excess == 0 {
                return;
            }
            self.conntrack.retain(|_, state| {
                let keep = excess == 0 || (keep_answered && state.answered());
                if !keep {
                    excess -= 1;
                }
                keep
            });
        }
    }

    /// Only outbound traffic opens a flow. Admission and updates share one entry
    /// guard, so a packet cannot recreate state concurrently removed by a reset.
    fn track_packet(&self, direction: Direction, flow: &Flow, info: &PacketInfo) -> bool {
        if (direction == Direction::In && !conntrack_eligible(info))
            || (direction == Direction::Out
                && is_icmp(flow.proto)
                && !is_icmp_echo_request(flow.proto, info.icmp_type))
        {
            return false;
        }
        match self.conntrack.entry(*flow) {
            Entry::Occupied(mut entry) => {
                let now = Instant::now();
                let active = entry.get().active(flow.proto, now);
                if flow.proto == 6 && info.tcp_flags & 0x04 != 0 {
                    entry.remove();
                    return direction == Direction::Out || active;
                }
                if direction == Direction::In
                    && (!active
                        || (matches!(entry.get(), FlowState::Closing { .. })
                            && info.tcp_flags & 0x02 != 0))
                {
                    return false;
                }
                if !active && flow.proto == 6 && info.tcp_flags & 0x01 != 0 {
                    return false;
                }
                entry.get_mut().record(direction, info, now);
                true
            }
            Entry::Vacant(entry) => {
                if direction == Direction::In || (flow.proto == 6 && info.tcp_flags & 0x05 != 0) {
                    return false;
                }
                // Free the shard first: to make room locks them all.
                drop(entry);
                self.make_room();
                self.conntrack
                    .entry(*flow)
                    .or_insert_with(|| FlowState::opened(Instant::now()));
                true
            }
        }
    }

    /// Periodically evicts idle flows so the tracker doesn't grow unbounded.
    /// Call once from the daemon with the daemon's cancellation token.
    pub fn spawn_evictor(self, token: CancellationToken) {
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = token.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {
                        let now = Instant::now();
                        self.conntrack.retain(|flow, state| state.active(flow.proto, now));
                    }
                }
            }
        });
    }

    pub fn update(&self, config: FirewallConfig) {
        let _serialized = self.edits.lock().unwrap_or_else(PoisonError::into_inner);
        self.inner.store(Arc::new(config));
    }

    pub fn get_config(&self) -> Arc<FirewallConfig> {
        self.inner.load_full()
    }

    /// Replace the set of rules suggested by trusted network `net` with
    /// `new_rules`, leaving `Local` rules and other networks' rules untouched.
    /// The blob is authoritative for what it manages, so each reconverge swaps
    /// the whole `Network(net)` set. `persist` saves it (see [`Self::try_edit`]).
    pub fn replace_network_rules(
        &self,
        net: &str,
        new_rules: Vec<FirewallRule>,
        persist: impl FnOnce(&FirewallConfig),
    ) {
        self.edit(
            |config| config.replace_network_rules(net, new_rules),
            persist,
        );
    }

    /// [`FirewallConfig::rename_network`] on the live rules, saved by `persist`.
    /// Returns false, and persists nothing, when no rule names the network.
    pub fn rename_network(
        &self,
        from: &str,
        to: &str,
        persist: impl FnOnce(&FirewallConfig),
    ) -> bool {
        self.try_edit(
            |config| config.rename_network(from, to).then_some(()).ok_or(()),
            persist,
        )
        .is_ok()
    }

    /// Install or remove the auto-seeded SSH passthrough rule
    /// ([`RuleOrigin::Ssh`]) so the embedded mesh SSH listener can receive
    /// connections under the deny-inbound default. Idempotent: enabling twice
    /// keeps a single rule, disabling removes exactly the seeded rule and leaves
    /// any hand-added rules alone. `persist` saves it (see [`Self::try_edit`]).
    pub fn set_ssh_passthrough(
        &self,
        enabled: bool,
        port: u16,
        persist: impl FnOnce(&FirewallConfig),
    ) {
        self.edit(
            |config| {
                config
                    .rules
                    .retain(|r| !matches!(&r.origin, RuleOrigin::Ssh));
                if enabled {
                    // Front-insert so it wins over a stale deny, matching `firewall add`.
                    config.rules.insert(0, ssh_passthrough_rule(port));
                }
            },
            persist,
        );
    }
}

fn protocol_matches(filter: Protocol, ip_proto: u8) -> bool {
    match filter {
        Protocol::Any => true,
        Protocol::Tcp => ip_proto == 6,
        Protocol::Udp => ip_proto == 17,
        Protocol::Icmp => ip_proto == 1 || ip_proto == 58, // ICMPv4 + ICMPv6
    }
}

/// Whether conntrack may admit `info` inbound as return traffic: any TCP or UDP
/// packet, but of ICMP only an echo reply (see `evaluate_packet`).
fn conntrack_eligible(info: &PacketInfo) -> bool {
    !is_icmp(info.protocol) || is_icmp_echo_reply(info.protocol, info.icmp_type)
}

pub fn firewall_path() -> Result<PathBuf> {
    Ok(crate::config::config_dir()?.join("firewall.toml"))
}

pub fn load_firewall() -> Result<FirewallConfig> {
    let path = firewall_path()?;
    if !path.exists() {
        return Ok(FirewallConfig::default());
    }
    let content =
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let mut config: FirewallConfig =
        toml::from_str(&content).with_context(|| format!("parse {}", path.display()))?;
    config.order_network_rules();
    Ok(config)
}

pub fn save_firewall(config: &FirewallConfig) -> Result<()> {
    let path = firewall_path()?;
    let content = toml::to_string_pretty(config).context("serialize firewall config")?;
    // Not secret-bearing → 0640 root:rayfish, written atomically.
    crate::config::write_file(&path, content.as_bytes(), false)
}

pub fn parse_port_range(s: &str) -> Result<PortRange> {
    // `*` = wildcard = all ports. Accepted anywhere a port spec is expected
    // (local `ray firewall add --port '*'` and suggested-firewall tokens).
    if s.trim() == "*" {
        return Ok(PortRange {
            start: 0,
            end: u16::MAX,
        });
    }
    if let Some((start, end)) = s.split_once('-') {
        let start: u16 = start.parse().context("invalid start port")?;
        let end: u16 = end.parse().context("invalid end port")?;
        if start > end {
            bail!("start port ({start}) must be <= end port ({end})");
        }
        Ok(PortRange { start, end })
    } else {
        let port: u16 = s.parse().context("invalid port number")?;
        Ok(PortRange {
            start: port,
            end: port,
        })
    }
}

/// Parse a comma-separated port list into one `PortRange` per item.
///
/// Each item is a single port, a `start-end` range, or `*` (see
/// `parse_port_range`); empty items (e.g. a trailing comma) are skipped. Used by
/// `ray firewall add --port 80,443`, which turns each range into its own rule.
/// Errors if no usable item remains.
pub fn parse_port_list(s: &str) -> Result<Vec<PortRange>> {
    let ranges = s
        .split(',')
        .map(str::trim)
        .filter(|i| !i.is_empty())
        .map(parse_port_range)
        .collect::<Result<Vec<_>>>()?;
    if ranges.is_empty() {
        bail!("no valid port given");
    }
    Ok(ranges)
}

/// Parse a single suggested-firewall spec token into (protocol, optional port).
///
/// Grammar (protocol is always explicit, no bare-number back-compat):
/// - `tcp:22`, `tcp:80-443`, `tcp:*` → TCP with a port / range / wildcard
/// - `udp:53`, `udp:*`              → UDP
/// - `icmp` / `icmp:*`              → ICMP (port-less; a port is an error)
/// - `any` / `any:*`                → every protocol, every port
/// - bare `tcp` / `udp`             → all ports of that protocol
///
/// A bare number (`"22"`) is rejected: use `tcp:22`. Comma-separated tokens
/// (`tcp:22,icmp`) are split by the caller, which produces one rule each.
pub fn parse_spec_token(tok: &str) -> Result<(Protocol, Option<PortRange>)> {
    let tok = tok.trim();
    match tok.split_once(':') {
        Some((proto_str, port_str)) => {
            let proto = proto_str.parse::<Protocol>().map_err(anyhow::Error::msg)?;
            match proto {
                // No port to match. To drop one would turn `any:443` into
                // every port.
                Protocol::Icmp | Protocol::Any => {
                    if !matches!(port_str.trim(), "" | "*") {
                        bail!("'{tok}': {proto} takes no port; use tcp:<port> or udp:<port>");
                    }
                    Ok((proto, None))
                }
                Protocol::Tcp | Protocol::Udp => {
                    let range = parse_port_range(port_str)?;
                    Ok((proto, Some(range)))
                }
            }
        }
        None => {
            // Bare token: must be a protocol keyword. A bare number is a
            // missing-protocol error, not an implicit TCP default.
            if tok.parse::<u16>().is_ok() {
                bail!("missing protocol prefix for '{tok}'; use e.g. 'tcp:{tok}' or 'icmp'");
            }
            let proto = tok.parse::<Protocol>().map_err(anyhow::Error::msg)?;
            match proto {
                Protocol::Icmp | Protocol::Any => Ok((proto, None)),
                // Bare `tcp`/`udp` = all ports of that protocol.
                Protocol::Tcp | Protocol::Udp => Ok((
                    proto,
                    Some(PortRange {
                        start: 0,
                        end: u16::MAX,
                    }),
                )),
            }
        }
    }
}

/// The protocol of an `any:<port>` or `icmp:<port>` token, which
/// [`parse_spec_token`] refuses.
fn portless_protocol(tok: &str) -> Option<(Protocol, Option<PortRange>)> {
    let (name, _) = tok.split_once(':')?;
    match name.parse() {
        Ok(proto @ (Protocol::Any | Protocol::Icmp)) => Some((proto, None)),
        _ => None,
    }
}

/// Check every token of a comma-separated spec list, as it is written in a
/// suggestion.
pub fn validate_spec_list(list: &str) -> Result<()> {
    for tok in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        parse_spec_token(tok)?;
    }
    Ok(())
}

/// Parse the packet `ray firewall test` asks about: `tcp:<port>`, `udp:<port>`,
/// or `icmp`, in the [`parse_spec_token`] grammar. A spec there can cover many
/// packets; this one names a single packet, so TCP and UDP need exactly one port
/// and `any` is refused.
pub fn parse_probe(spec: &str) -> Result<(Protocol, Option<u16>)> {
    match parse_spec_token(spec)? {
        (Protocol::Any, _) => {
            bail!("'{spec}' names no single protocol; use tcp:<port>, udp:<port>, or icmp")
        }
        (Protocol::Icmp, _) => Ok((Protocol::Icmp, None)),
        (protocol, Some(range)) if range.start == range.end => Ok((protocol, Some(range.start))),
        (protocol, _) => bail!("'{spec}' is not a single port; use e.g. {protocol}:22"),
    }
}

/// The opening packet of a new exchange with a peer, as the data path would see
/// it: a TCP SYN, a UDP datagram, or an ICMPv6 echo request (the overlay is
/// IPv6-only), to `port` on the receiving end. Inbound runs from `peer` to
/// `local`, outbound the other way. Only what the rules and conntrack read is
/// filled in.
pub fn probe_packet(
    direction: Direction,
    protocol: Protocol,
    port: Option<u16>,
    local: Ipv6Addr,
    peer: Ipv6Addr,
) -> Result<PacketInfo> {
    const TCP_SYN: u8 = 0x02;
    const ICMPV6: u8 = 58;
    const ICMPV6_ECHO_REQUEST: u8 = 128;
    let (proto, dst_port, tcp_flags, icmp_type) = match (protocol, port) {
        (Protocol::Tcp, Some(port)) => (6, port, TCP_SYN, 0),
        (Protocol::Udp, Some(port)) => (17, port, 0, 0),
        (Protocol::Icmp, None) => (ICMPV6, 0, 0, ICMPV6_ECHO_REQUEST),
        (Protocol::Tcp | Protocol::Udp, None) => bail!("{protocol} needs a port"),
        (Protocol::Icmp, Some(_)) => bail!("icmp has no port"),
        (Protocol::Any, _) => bail!("name one protocol: tcp, udp, or icmp"),
    };
    let (src, dst) = match direction {
        Direction::In => (peer, local),
        Direction::Out => (local, peer),
    };
    Ok(PacketInfo {
        src_ip: IpAddr::V6(src),
        dst_ip: IpAddr::V6(dst),
        protocol: proto,
        src_port: 0,
        dst_port,
        tcp_flags,
        icmp_type,
        icmp_id: 0,
        // A bare IPv6 header: no extension headers precede the transport header.
        transport_offset: 40,
    })
}

/// Build the concrete local firewall rules a node enforces for network `net`,
/// from `suggestions` targeting `my_hostname`. Two subjects apply to a node: its
/// own hostname and the wildcard `*` subject (which targets every node, e.g.
/// "everyone opens 6969"). Peer hostnames are resolved to identities via
/// `resolve` (the blob's member list); unresolved peers are skipped, their rules
/// materialize once they join. The `*` peer key means any peer, and
/// `*-host-a,host-b` means any peer except those hostnames. Every rule is inbound,
/// network-scoped to `net`, and tagged
/// `origin: Network(net)`. Suggestions are purely additive: each token yields
/// exactly one rule (allow or deny) and nothing is synthesized: the node's own
/// `default_inbound` (Deny by default) already covers anything an allow-list
/// leaves out, so no catch-all deny is appended. Each port spec token is
/// `proto:ports` or a bare proto keyword (`icmp`, `any`, `tcp`); a comma-separated
/// value yields one rule per token. The rules come in [`suggestion_rank`] order.
pub fn materialize_suggestions(
    net: &str,
    my_hostname: &str,
    suggestions: &SuggestedFirewall,
    resolve: &dyn Fn(&str) -> Option<EndpointId>,
) -> Vec<FirewallRule> {
    materialize_suggestions_with_exclusion_resolver(net, my_hostname, suggestions, resolve, resolve)
}

/// Exclusions resolve to a paired device's user identity, so that to exclude one
/// device excludes all the devices of that user.
pub(crate) fn materialize_suggestions_with_exclusion_resolver(
    net: &str,
    my_hostname: &str,
    suggestions: &SuggestedFirewall,
    resolve: &dyn Fn(&str) -> Option<EndpointId>,
    resolve_excluded: &dyn Fn(&str) -> Option<EndpointId>,
) -> Vec<FirewallRule> {
    let mut rules = Vec::new();
    // The wildcard `*` subject applies to every node, alongside its own subject
    // (deduped so a node literally named "*" isn't counted twice).
    let mut keys = vec!["*"];
    if my_hostname != "*" {
        keys.push(my_hostname);
    }
    let applicable: Vec<_> = keys.iter().filter_map(|k| suggestions.get(*k)).collect();
    if applicable.is_empty() {
        return rules;
    }
    for host in &applicable {
        for (action, list) in [(Action::Allow, &host.allows), (Action::Deny, &host.denies)] {
            for (peer, ports) in list {
                let filter = match parse_excluded_peers(peer) {
                    Ok(Some(hostnames)) if action == Action::Allow => PeerFilter::Except {
                        identities: hostnames
                            .iter()
                            .filter_map(|hostname| resolve_excluded(hostname.as_ref()))
                            .collect(),
                        hostnames,
                    },
                    Ok(Some(_)) => {
                        tracing::warn!(selector = %peer, "excluded-peer selector is only valid in allows");
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(selector = %peer, %error, "skipping invalid peer selector");
                        continue;
                    }
                    Ok(None) if peer == "*" => PeerFilter::Any,
                    Ok(None) => match resolve(peer) {
                        Some(id) => PeerFilter::Identity(id),
                        None => continue,
                    },
                };
                for tok in ports.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let parsed = parse_spec_token(tok).or_else(|error| match action {
                        // An older coordinator can publish `any:443`, which
                        // meant every port. A deny keeps that reading: to skip
                        // it would open what it closes today.
                        Action::Deny => portless_protocol(tok).ok_or(error),
                        Action::Allow => Err(error),
                    });
                    match parsed {
                        Ok((proto, port)) => rules.push(FirewallRule {
                            direction: Direction::In,
                            action,
                            protocol: proto,
                            port,
                            peer: filter.clone(),
                            network: Some(net.to_string()),
                            origin: RuleOrigin::Network(net.to_string()),
                        }),
                        Err(e) => tracing::warn!(
                            token = %tok, network = %net, error = %e,
                            "skipping invalid firewall spec token"
                        ),
                    }
                }
            }
        }
    }
    // Suggestions are purely additive: each token becomes one rule, allow or
    // deny, and nothing else is synthesized. A node's own `default_inbound`
    // (Deny by default) already drops everything an allow-list doesn't cover,
    // so we don't append a network-scoped catch-all deny, it would only be
    // redundant under the deny default and would surprise operators reviewing
    // `ray firewall pending` with a rule they never suggested.
    rules.sort_by_key(suggestion_rank);
    rules
}

/// Build a display-oriented [`FirewallRuleView`] for one rule, resolving the
/// peer identity to a short id via `short_id`. Used for IPC (the CLI renders /
/// serializes the view) and for value-matching queued suggestions.
pub fn rule_view(rule: &FirewallRule) -> FirewallRuleView {
    let peer = match &rule.peer {
        PeerFilter::Any => "any".to_string(),
        PeerFilter::Identity(id) => id.fmt_short().to_string(),
        PeerFilter::Except { hostnames, .. } => format!(
            "any except {}",
            hostnames
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ),
    };
    let port = match &rule.port {
        None => "*".to_string(),
        Some(r) if r.start == r.end => r.start.to_string(),
        Some(r) => format!("{}-{}", r.start, r.end),
    };
    let network = rule.network.clone().unwrap_or_else(|| "any".to_string());
    let suggested_by = match &rule.origin {
        RuleOrigin::Local => None,
        RuleOrigin::Network(n) => Some(n.clone()),
        RuleOrigin::Ssh => Some("ssh".to_string()),
    };
    FirewallRuleView {
        direction: rule.direction,
        action: rule.action,
        protocol: rule.protocol,
        port,
        peer,
        network,
        suggested_by,
    }
}

/// Build the views for every rule in `config`, in order.
pub fn rule_views(rules: &[FirewallRule]) -> Vec<FirewallRuleView> {
    rules.iter().map(rule_view).collect()
}

/// Short constructors shared by the unit tests of this module and `forward`.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// A local rule with no network scope. `port` is an inclusive range.
    pub(crate) fn rule(
        direction: Direction,
        action: Action,
        protocol: Protocol,
        port: Option<(u16, u16)>,
        peer: PeerFilter,
    ) -> FirewallRule {
        FirewallRule {
            direction,
            action,
            protocol,
            port: port.map(|(start, end)| PortRange { start, end }),
            peer,
            network: None,
            origin: RuleOrigin::Local,
        }
    }

    pub(crate) fn config(
        default_inbound: Action,
        default_outbound: Action,
        rules: Vec<FirewallRule>,
    ) -> FirewallConfig {
        FirewallConfig {
            default_inbound,
            default_outbound,
            reject: false,
            disabled: false,
            rules,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Action::{Allow, Deny};
    use super::Direction::{In, Out};
    use super::Protocol::{Icmp, Tcp, Udp};
    use super::testing::{config, rule};
    use super::*;

    fn test_id(seed: u8) -> EndpointId {
        let mut key_bytes = [0u8; 32];
        key_bytes[0] = seed;
        iroh::SecretKey::from(key_bytes).public()
    }

    #[test]
    fn parse_valid_ipv4_tcp() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20] = 0x1F; // src port 8080
        pkt[21] = 0x90;
        pkt[22] = 0x01; // dst port 443
        pkt[23] = 0xBB;

        let info = parse_packet_info(&pkt).unwrap();
        assert_eq!(info.src_ip, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(info.dst_ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(info.protocol, 6);
        assert_eq!(info.src_port, 8080);
        assert_eq!(info.dst_port, 443);
    }

    #[test]
    fn parse_udp_packet() {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[9] = 17; // UDP
        pkt[20] = 0x00;
        pkt[21] = 53; // src port 53
        pkt[22] = 0x04;
        pkt[23] = 0xD2; // dst port 1234

        let info = parse_packet_info(&pkt).unwrap();
        assert_eq!(info.protocol, 17);
        assert_eq!(info.src_port, 53);
        assert_eq!(info.dst_port, 1234);
    }

    #[test]
    fn parse_icmp_no_ports() {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[9] = 1; // ICMP

        let info = parse_packet_info(&pkt).unwrap();
        assert_eq!(info.protocol, 1);
        assert_eq!(info.src_port, 0);
        assert_eq!(info.dst_port, 0);
    }

    #[test]
    fn parse_too_short() {
        assert!(parse_packet_info(&[0x45; 10]).is_none());
    }

    #[test]
    fn parse_ipv6_basic() {
        // 48 bytes, not 40: a UDP packet carries a UDP header, and one that does
        // not has no ports to key a conntrack entry on. See `parse_ipv6`.
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60; // IPv6
        pkt[6] = 17; // UDP next header
        pkt[24] = 0x02; // dst starts with 0x02 (200::/7)
        let info = parse_packet_info(&pkt).unwrap();
        assert!(info.dst_ip.is_ipv6());
        assert_eq!(info.protocol, 17);

        // The header alone is refused rather than reported with ports of zero.
        assert!(parse_packet_info(&pkt[..40]).is_none());
    }

    #[test]
    fn parse_not_ip() {
        let pkt = vec![0x30; 40]; // version nibble 3
        assert!(parse_packet_info(&pkt).is_none());
    }

    /// An extension header is walked past rather than read as the upper-layer
    /// protocol, and the transport offset records where the walk ended. See
    /// [`IPV6_EXTENSION_HEADERS`].
    #[test]
    fn an_ipv6_extension_header_is_walked_past_to_the_real_protocol() {
        // Hop-by-hop, then TCP. The `hdr_ext_len` of 0 means 8 octets, so the
        // TCP header starts at 48 and its ports are there, not at 40.
        let mut pkt = ipv6_tcp(&[(0u8, 0u8)], 48);
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.src_port, i.dst_port)),
            Some((6, 4444, 443)),
            "byte 6 is the chain's first link, not the protocol"
        );
        assert_eq!(
            parse_packet_info(&pkt).map(|i| i.transport_offset),
            Some(48)
        );

        // Two links deep: hop-by-hop, destination options, then TCP at 56.
        pkt = ipv6_tcp(&[(0u8, 0u8), (60u8, 0u8)], 56);
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.dst_port)),
            Some((6, 443))
        );

        // The upper-layer protocols with no chain at all still parse.
        for nh in [6u8, 17, 58] {
            let mut pkt = vec![0u8; 60];
            pkt[0] = 0x60;
            pkt[6] = nh;
            pkt[24] = 0x02;
            assert_eq!(parse_packet_info(&pkt).map(|i| i.protocol), Some(nh));
        }
    }

    /// The Authentication Header is the one link measured in 4-octet units, and
    /// minus 2 rather than plus 1 (RFC 4302 §2.2). Applying the ordinary formula
    /// walks into the middle of the payload and reads two arbitrary bytes as the
    /// ports, so the arithmetic is pinned rather than left to review.
    #[test]
    fn the_authentication_headers_length_is_in_its_own_units() {
        // `hdr_ext_len` 4 means (4 + 2) * 4 = 24 octets, so TCP starts at 64.
        // The TLV formula would say (4 + 1) * 8 = 40 and look at 80.
        let pkt = ipv6_tcp(&[(IPV6_AH, 4u8)], 64);
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.dst_port)),
            Some((6, 443))
        );
    }

    /// A TLV link is not always 8 octets, and every other test here happens to
    /// use one that is.
    ///
    /// `hdr_ext_len` counts 8-octet units *after* the first 8, so it is zero on
    /// the minimum-size header a fixture reaches for by default. Treating the
    /// length as the constant 8 therefore passes every one of those and still
    /// reads the ports out of the middle of a hop-by-hop header carrying a single
    /// option, which is ordinary traffic (a jumbogram, an MLD router alert).
    #[test]
    fn a_tlv_links_length_is_read_and_not_assumed() {
        // Hop-by-hop with `hdr_ext_len` 2, so (2 + 1) * 8 = 24 octets and TCP
        // starts at 64. Assuming 8 would look at 48, inside the option data.
        let pkt = ipv6_tcp(&[(0u8, 2u8)], 64);
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.dst_port)),
            Some((6, 443))
        );

        // The same, one link further in: a destination-options header behind it,
        // so a chain of two differently-sized TLVs has to be walked, not counted.
        let pkt = ipv6_tcp(&[(0u8, 2u8), (60u8, 1u8)], 80);
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.dst_port)),
            Some((6, 443))
        );
    }

    /// Every fragment is refused as a whole packet, whichever end of the
    /// datagram it is.
    ///
    /// The later ones have to be: they carry no L4 header, so keying them meant
    /// inventing `(44, 0, 0)`, which is the wildcard this whole walk exists to
    /// stop. The first one could be classified, but on its own it only buys
    /// permission to forward one fragment of a datagram whose siblings are
    /// dropped. Fragments take their own path instead (`parse_ipv6_fragment`,
    /// then `forward::fragment_verdicts`), where the first decides for the rest.
    #[test]
    fn every_fragment_of_a_datagram_is_refused() {
        // Fragment header (8 octets), then TCP at 48. Offset 0, more-fragments
        // set: the first fragment of a large datagram.
        let mut first = ipv6_tcp(&[(IPV6_FRAGMENT, 0u8)], 48);
        first[42..44].copy_from_slice(&1u16.to_be_bytes()); // offset 0, M = 1
        assert!(
            parse_packet_info(&first).is_none(),
            "a first fragment is deliverable only if its siblings are, and they are not"
        );

        // The same datagram's second fragment: offset 185 (1480 octets in).
        let mut later = first.clone();
        later[42..44].copy_from_slice(&(185u16 << 3).to_be_bytes());
        assert!(
            parse_packet_info(&later).is_none(),
            "a non-first fragment has no ports to read, so it cannot be classified"
        );

        // The same packet without the fragment header still parses: it is the
        // fragmentation that is refused, not the traffic.
        let whole = ipv6_tcp(&[], 40);
        assert_eq!(
            parse_packet_info(&whole).map(|i| (i.protocol, i.dst_port)),
            Some((6, 443))
        );
    }

    /// The bypass itself, end to end: one outbound fragment must not open a hole
    /// that inbound traffic can walk through. Before the chain walk both packets
    /// parsed as `(proto 44, ports 0/0)`, which is the same `Flow`, so
    /// `track_outbound` whitelisted every fragment the peer cared to send.
    #[test]
    fn an_outbound_fragment_does_not_whitelist_inbound_traffic() {
        let fw = SharedFirewall::new(FirewallConfig::default());
        let peer = test_id(1);
        let mut us = [0u8; 16];
        us[0] = 0x02;
        us[15] = 1;
        let mut them = [0u8; 16];
        them[0] = 0x02;
        them[15] = 2;
        // A later fragment of a large UDP send, in each direction.
        let frag = |src: [u8; 16], dst: [u8; 16]| {
            let mut pkt = ipv6_tcp(&[(IPV6_FRAGMENT, 0u8)], 48);
            pkt[42..44].copy_from_slice(&(185u16 << 3).to_be_bytes());
            pkt[8..24].copy_from_slice(&src);
            pkt[24..40].copy_from_slice(&dst);
            pkt
        };

        let out = parse_packet_info(&frag(us, them));
        assert!(out.is_none(), "an unclassifiable packet opens no flow");

        // Inbound from the same peer: must not be rescued by conntrack.
        let inbound = parse_packet_info(&frag(them, us));
        assert!(inbound.is_none(), "and none is waiting to rescue this one");

        // The default inbound policy is what such a packet now meets instead.
        assert_eq!(fw.evaluate(Direction::In, 6, 22, &peer), Action::Deny);

        // Nor does the first fragment open one. It could be classified, but the
        // datagram behind it cannot be delivered, so forwarding it would open a
        // conntrack entry on the strength of a send that never completes.
        let mut first = ipv6_tcp(&[(IPV6_FRAGMENT, 0u8)], 48);
        first[42..44].copy_from_slice(&1u16.to_be_bytes());
        first[8..24].copy_from_slice(&us);
        first[24..40].copy_from_slice(&them);
        assert!(
            parse_packet_info(&first).is_none(),
            "a first fragment opens no flow either"
        );

        // The same send under the MTU is unaffected: it is fragmentation that is
        // refused, and it keys on its own port, so a flow to :443 never admits :22.
        let mut whole = ipv6_tcp(&[], 40);
        whole[8..24].copy_from_slice(&us);
        whole[24..40].copy_from_slice(&them);
        let info = parse_packet_info(&whole).expect("an unfragmented send is classifiable");
        assert_eq!((info.protocol, info.dst_port), (6, 443));
    }

    /// A chain that never reaches a protocol must not be walked forever, and a
    /// chain that runs off the end of the packet must not be read past it.
    #[test]
    fn a_chain_that_goes_nowhere_is_refused_rather_than_followed() {
        // Every link says "hop-by-hop next", so the walk never terminates.
        let mut pkt = vec![0u8; 200];
        pkt[0] = 0x60;
        pkt[6] = 0;
        pkt[24] = 0x02;
        assert!(parse_packet_info(&pkt).is_none(), "the depth cap must hold");

        // A length that points past the last byte.
        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x60;
        pkt[6] = 0;
        pkt[24] = 0x02;
        pkt[40] = 6; // next = TCP
        pkt[41] = 200; // ... 1608 octets away, which is not in this packet
        assert!(parse_packet_info(&pkt).is_none());

        // `No Next Header` (59) ends the chain, but it is a protocol number
        // rather than a link: it keys as `(59, 0, 0)`, which is per-protocol and
        // not the cross-protocol wildcard the walk exists to stop.
        let mut pkt = ipv6_tcp(&[(0u8, 0u8)], 48);
        pkt[40] = 59;
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.src_port, i.dst_port)),
            Some((59, 0, 0))
        );
    }

    /// A non-first IPv4 fragment has the same missing L4 header as its IPv6 twin.
    /// Nothing on the mesh produces IPv4 any more, so this guards the path rather
    /// than fixing a live bug, and it costs one comparison to keep it guarded.
    #[test]
    fn a_non_first_ipv4_fragment_is_refused() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[100, 64, 0, 5]);
        pkt[16..20].copy_from_slice(&[100, 64, 0, 9]);
        pkt[22] = 1;
        pkt[23] = 0xbb; // "dst port" 443, which is payload on a later fragment
        assert!(parse_packet_info(&pkt).is_some(), "offset 0 parses");

        // Fragment offset 185, i.e. 1480 octets into the datagram.
        pkt[6..8].copy_from_slice(&185u16.to_be_bytes());
        assert!(parse_packet_info(&pkt).is_none());
    }

    /// An IPv6 packet whose extension chain is `links` in wire order, each
    /// `(kind, hdr_ext_len)`, followed by a TCP header at `tcp_off`. Ports are
    /// 4444 and 443, so a walk that lands anywhere else reads zeros and the
    /// caller's assertion fails rather than passing on a coincidence.
    ///
    /// `tcp_off` is passed rather than returned so the fixture and the test agree
    /// on where the header should be; a mismatch is the fixture's own bug and is
    /// asserted here.
    fn ipv6_tcp(links: &[(u8, u8)], tcp_off: usize) -> Vec<u8> {
        let mut pkt = vec![0u8; tcp_off + 20];
        pkt[0] = 0x60;
        pkt[24] = 0x02; // an overlay destination, so callers take the firewall path
        pkt[6] = links.first().map(|(kind, _)| *kind).unwrap_or(6);
        let mut off = 40;
        for (i, (kind, len)) in links.iter().enumerate() {
            // The next link, or the upper-layer protocol once the chain runs out.
            pkt[off] = links.get(i + 1).map(|(k, _)| *k).unwrap_or(6);
            // Reserved on a Fragment header, a length everywhere else.
            pkt[off + 1] = *len;
            off += match *kind {
                IPV6_FRAGMENT => 8,
                IPV6_AH => (usize::from(*len) + 2) * 4,
                _ => (usize::from(*len) + 1) * 8,
            };
        }
        assert_eq!(off, tcp_off, "the fixture disagrees with its own tcp_off");
        pkt[tcp_off..tcp_off + 2].copy_from_slice(&4444u16.to_be_bytes());
        pkt[tcp_off + 2..tcp_off + 4].copy_from_slice(&443u16.to_be_bytes());
        pkt
    }

    #[test]
    fn default_config_is_secure_inbound() {
        // The built-in default: inbound TCP/UDP denied, inbound ICMP allowed,
        // outbound (any proto) allowed.
        let fw = SharedFirewall::new(FirewallConfig::default());
        // Inbound TCP and UDP to a service port -> denied.
        assert_eq!(fw.evaluate(Direction::In, 6, 22, &test_id(1)), Action::Deny);
        assert_eq!(
            fw.evaluate(Direction::In, 17, 53, &test_id(1)),
            Action::Deny
        );
        // Inbound ICMPv4 and ICMPv6 -> allowed (reachability out of the box).
        assert_eq!(fw.evaluate(Direction::In, 1, 0, &test_id(1)), Action::Allow);
        assert_eq!(
            fw.evaluate(Direction::In, 58, 0, &test_id(1)),
            Action::Allow
        );
        // Outbound any proto -> allowed.
        assert_eq!(
            fw.evaluate(Direction::Out, 6, 443, &test_id(1)),
            Action::Allow
        );
        assert_eq!(
            fw.evaluate(Direction::Out, 17, 53, &test_id(1)),
            Action::Allow
        );
    }

    #[test]
    fn default_config_seeds_one_removable_icmp_rule() {
        // The ICMP-allow is an ordinary visible rule, not a hidden default.
        let config = FirewallConfig::default();
        assert_eq!(config.rules.len(), 1);
        let r = &config.rules[0];
        assert_eq!(r.direction, Direction::In);
        assert_eq!(r.action, Action::Allow);
        assert_eq!(r.protocol, Protocol::Icmp);
        assert_eq!(r.peer, PeerFilter::Any);
        assert_eq!(r.origin, RuleOrigin::Local); // hand-removable, survives reconverge
    }

    #[test]
    fn removing_seeded_icmp_rule_denies_icmp() {
        // The whole point of seeding it as a rule: delete it and ICMP falls
        // through to the deny-inbound default.
        let mut config = FirewallConfig::default();
        config.rules.clear();
        let fw = SharedFirewall::new(config);
        assert_eq!(fw.evaluate(Direction::In, 1, 0, &test_id(1)), Action::Deny);
        assert_eq!(fw.evaluate(Direction::In, 58, 0, &test_id(1)), Action::Deny);
    }

    #[test]
    fn same_selector_ignores_action_and_origin_but_not_match_fields() {
        let allow_icmp = default_icmp_rule();
        let deny_icmp = FirewallRule {
            action: Action::Deny,
            ..default_icmp_rule()
        };
        // Same direction/proto/port/peer/network, opposite action -> same selector.
        assert!(same_selector(&allow_icmp, &deny_icmp));
        // A peer-scoped variant is a *different* selector (narrower), so it layers
        // rather than replacing the broad rule.
        let deny_icmp_peer = FirewallRule {
            action: Action::Deny,
            peer: PeerFilter::Identity(test_id(7)),
            ..default_icmp_rule()
        };
        assert!(!same_selector(&allow_icmp, &deny_icmp_peer));
    }

    #[test]
    fn merge_same_selector_then_prepend_makes_latest_win() {
        // Mirrors what the `firewall add` IPC handler does: drop the old
        // same-selector rule and prepend the new one. Adding `deny in icmp` over
        // the seeded `allow in icmp` must (a) leave exactly one ICMP rule and
        // (b) make deny prevail.
        let mut rules = vec![default_icmp_rule()];
        let deny_icmp = FirewallRule {
            action: Action::Deny,
            ..default_icmp_rule()
        };
        rules.retain(|r| !same_selector(r, &deny_icmp));
        rules.insert(0, deny_icmp);
        assert_eq!(rules.len(), 1, "merged, not accumulated");
        let fw = SharedFirewall::new(FirewallConfig {
            rules,
            ..FirewallConfig::default()
        });
        assert_eq!(fw.evaluate(Direction::In, 1, 0, &test_id(1)), Action::Deny);
    }

    /// Accepting a suggestion must not stack a duplicate, must follow a suggestion
    /// whose action changed, and must not lose a deny that is still suggested.
    #[test]
    fn accepted_rules_replace_only_what_is_no_longer_suggested() {
        use std::slice::from_ref;

        let suggested = |action, port| FirewallRule {
            network: Some("homelab".into()),
            origin: RuleOrigin::Network("homelab".into()),
            ..rule(In, action, Tcp, Some((port, port)), PeerFilter::Any)
        };
        let (allow, deny, other) = (
            suggested(Allow, 22),
            suggested(Deny, 22),
            suggested(Allow, 80),
        );
        let merge = |installed: &[&FirewallRule],
                     accepted: &[&FirewallRule],
                     current: &[&FirewallRule]| {
            let list =
                |rules: &[&FirewallRule]| rules.iter().map(|r| (*r).clone()).collect::<Vec<_>>();
            let mut firewall = config(Deny, Allow, list(installed));
            firewall.merge_network_rules("homelab", list(accepted), &list(current));
            firewall.rules
        };
        // The same rule again.
        assert_eq!(
            merge(&[&allow, &other], &[&allow], &[&allow, &other]).len(),
            2
        );
        // The network changed its mind, in either direction.
        assert_eq!(merge(&[&allow], &[&deny], &[&deny]), from_ref(&deny));
        assert_eq!(merge(&[&deny], &[&allow], &[&allow]), from_ref(&allow));
        // It suggests both: accepted together or one after the other, the deny wins.
        let both = [deny.clone(), allow.clone()];
        assert_eq!(merge(&[], &[&deny, &allow], &[&deny, &allow]), both);
        assert_eq!(merge(&[&deny], &[&allow], &[&deny, &allow]), both);
        assert_eq!(merge(&[&allow], &[&deny], &[&deny, &allow]), both);
    }

    /// Blobs signed by an older coordinator can hold `any:443`, read as every port.
    #[test]
    fn a_port_on_any_still_denies_and_no_longer_allows() {
        let mut suggestions = suggest("me", &[("*", "any:443")]);
        let host = suggestions.get_mut("me").unwrap();
        host.denies.insert("*".into(), "any:443,icmp:8".into());
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolver(&[]));
        let kept: Vec<_> = rules.iter().map(|r| (r.action, r.protocol)).collect();
        assert_eq!(kept, [(Deny, Icmp), (Deny, Protocol::Any)]);
    }

    #[test]
    fn default_allow_override_permits_inbound_tcp() {
        // `ray firewall default allow` flips the inbound default back to
        // permissive.
        let fw = SharedFirewall::new(FirewallConfig {
            default_inbound: Action::Allow,
            ..FirewallConfig::default()
        });
        assert_eq!(
            fw.evaluate(Direction::In, 6, 22, &test_id(1)),
            Action::Allow
        );
    }

    #[test]
    fn explicit_deny_in_icmp_ordered_before_seed_wins() {
        // A user-added `deny in icmp` placed ahead of the seeded allow rule blocks
        // ICMP: first-match wins. (Equivalently, removing the seed rule denies it
        // too; see `removing_seeded_icmp_rule_denies_icmp`.)
        let deny_icmp = rule(In, Deny, Icmp, None, PeerFilter::Any);
        let fw = SharedFirewall::new(FirewallConfig {
            // deny first, then the seeded allow: the deny must win.
            rules: vec![deny_icmp, default_icmp_rule()],
            ..FirewallConfig::default()
        });
        assert_eq!(fw.evaluate(Direction::In, 1, 0, &test_id(1)), Action::Deny);
        assert_eq!(fw.evaluate(Direction::In, 58, 0, &test_id(1)), Action::Deny);
    }

    #[test]
    fn default_config_denies_unsolicited_inbound_but_allows_return() {
        // End-to-end of the secure default through the stateful path: an
        // unsolicited inbound TCP SYN is denied, but return traffic for an
        // outbound flow we initiated is allowed.
        let fw = SharedFirewall::new(FirewallConfig::default());
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let peer = Ipv4Addr::new(100, 64, 0, 3);
        let peer_id = test_id(1);

        // Unsolicited inbound -> denied.
        let unsolicited = tcp_pkt(peer, 51000, me, 8080, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &unsolicited, &peer_id, |_| false),
            Action::Deny
        );

        // We initiate outbound -> allowed (default_outbound), and tracked.
        let out = tcp_pkt(me, 50000, peer, 443, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::Out, &out, &peer_id, |_| false),
            Action::Allow
        );
        // Its return traffic -> allowed via conntrack despite deny-inbound.
        let ret = tcp_pkt(peer, 443, me, 50000, SYN | ACK);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &ret, &peer_id, |_| false),
            Action::Allow
        );

        // Inbound ICMP under the default config -> allowed.
        let mut icmp = vec![0u8; 28];
        icmp[0] = 0x45;
        icmp[9] = 1; // ICMP
        icmp[12..16].copy_from_slice(&peer.octets());
        icmp[16..20].copy_from_slice(&me.octets());
        let icmp = parse_packet_info(&icmp).unwrap();
        assert_eq!(
            fw.evaluate_packet(Direction::In, &icmp, &peer_id, |_| false),
            Action::Allow
        );
    }

    #[test]
    fn disabled_allows_everything_both_directions() {
        // `ray firewall off`: the kill switch allows every packet regardless of
        // the deny-inbound default, bypassing rules entirely.
        let fw = SharedFirewall::new(FirewallConfig {
            disabled: true,
            ..FirewallConfig::default()
        });
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let peer = Ipv4Addr::new(100, 64, 0, 3);
        let peer_id = test_id(1);
        // Unsolicited inbound TCP would be denied when enforcing; here it passes.
        let unsolicited = tcp_pkt(peer, 51000, me, 8080, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &unsolicited, &peer_id, |_| false),
            Action::Allow
        );
        // Outbound also allowed (trivially, but confirms the short-circuit path).
        let out = tcp_pkt(me, 50000, peer, 443, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::Out, &out, &peer_id, |_| false),
            Action::Allow
        );
    }

    #[test]
    fn disabled_ignores_explicit_deny_rule() {
        // An explicit deny is bypassed while disabled.
        let fw = SharedFirewall::new(FirewallConfig {
            disabled: true,
            rules: vec![rule(In, Deny, Tcp, Some((22, 22)), PeerFilter::Any)],
            ..FirewallConfig::default()
        });
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let peer = Ipv4Addr::new(100, 64, 0, 3);
        let ssh = tcp_pkt(peer, 51000, me, 22, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &ssh, &test_id(1), |_| false),
            Action::Allow
        );
    }

    #[test]
    fn evaluate_default_deny() {
        let fw = SharedFirewall::new(config(Action::Deny, Action::Deny, vec![]));
        assert_eq!(fw.evaluate(Direction::In, 6, 22, &test_id(1)), Action::Deny);
    }

    #[test]
    fn evaluate_deny_specific_port() {
        let fw = SharedFirewall::new(config(
            Action::Allow,
            Action::Allow,
            vec![rule(In, Deny, Tcp, Some((22, 22)), PeerFilter::Any)],
        ));
        assert_eq!(fw.evaluate(Direction::In, 6, 22, &test_id(1)), Action::Deny);
        assert_eq!(
            fw.evaluate(Direction::In, 6, 80, &test_id(1)),
            Action::Allow
        );
        assert_eq!(
            fw.evaluate(Direction::Out, 6, 22, &test_id(1)),
            Action::Allow
        );
    }

    #[test]
    fn rule_scoped_to_shared_network() {
        // A scoped rule applies to every packet from a peer sharing its network.
        let fw = SharedFirewall::new(FirewallConfig {
            default_inbound: Action::Allow,
            default_outbound: Action::Allow,
            reject: false,
            disabled: false,
            rules: vec![FirewallRule {
                network: Some("db".to_string()),
                ..rule(In, Deny, Tcp, Some((22, 22)), PeerFilter::Any)
            }],
        });
        let info = PacketInfo {
            src_ip: std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            protocol: 6,
            src_port: 40000,
            dst_port: 22,
            tcp_flags: 0,
            icmp_type: 0,
            icmp_id: 0,
            transport_offset: 20,
        };
        let peer = test_id(1);
        // The peer shares both networks, so the scoped deny applies.
        assert_eq!(
            fw.evaluate_packet(Direction::In, &info, &peer, |name| {
                ["db", "dev"].contains(&name)
            }),
            Action::Deny
        );
        // A peer sharing only another network does not match.
        assert_eq!(
            fw.evaluate_packet(Direction::In, &info, &peer, |name| name == "dev"),
            Action::Allow
        );
        // No shared network means the scoped rule cannot match.
        assert_eq!(
            fw.evaluate_packet(Direction::In, &info, &peer, |_| false),
            Action::Allow
        );
    }

    #[test]
    fn shared_network_rules_keep_order_and_peer_filters() {
        let peer = test_id(1);
        let other = test_id(2);
        let packet = tcp_pkt(
            Ipv4Addr::new(100, 64, 0, 1),
            40000,
            Ipv4Addr::new(100, 64, 0, 2),
            8080,
            SYN,
        );
        let allow = FirewallRule {
            network: Some("allowed".to_string()),
            ..rule(In, Allow, Protocol::Any, None, PeerFilter::Identity(peer))
        };
        let deny = FirewallRule {
            action: Action::Deny,
            network: Some("restricted".to_string()),
            ..allow.clone()
        };
        let fw = SharedFirewall::new(FirewallConfig {
            rules: vec![deny.clone(), allow.clone()],
            ..Default::default()
        });
        let evaluate = |peer, networks: &[&str]| {
            fw.evaluate_packet(Direction::In, &packet, peer, |name| {
                networks.contains(&name)
            })
        };
        assert_eq!(evaluate(&peer, &["allowed"]), Action::Allow);
        assert_eq!(evaluate(&other, &["allowed"]), Action::Deny);
        assert_eq!(evaluate(&peer, &["unrelated"]), Action::Deny);
        assert_eq!(evaluate(&peer, &["allowed", "restricted"]), Action::Deny);
        fw.update(FirewallConfig {
            rules: vec![allow, deny],
            ..Default::default()
        });
        assert_eq!(evaluate(&peer, &["allowed", "restricted"]), Action::Allow);
    }

    #[test]
    fn evaluate_port_range() {
        let fw = SharedFirewall::new(config(
            Action::Deny,
            Action::Deny,
            vec![rule(
                In,
                Allow,
                Protocol::Any,
                Some((80, 443)),
                PeerFilter::Any,
            )],
        ));
        assert_eq!(
            fw.evaluate(Direction::In, 6, 80, &test_id(1)),
            Action::Allow
        );
        assert_eq!(
            fw.evaluate(Direction::In, 17, 443, &test_id(1)),
            Action::Allow
        );
        assert_eq!(fw.evaluate(Direction::In, 6, 22, &test_id(1)), Action::Deny);
    }

    #[test]
    fn evaluate_peer_filter() {
        let fw = SharedFirewall::new(config(
            Action::Deny,
            Action::Deny,
            vec![rule(
                In,
                Allow,
                Protocol::Any,
                None,
                PeerFilter::Identity(test_id(1)),
            )],
        ));
        assert_eq!(
            fw.evaluate(Direction::In, 6, 22, &test_id(1)),
            Action::Allow
        );
        assert_eq!(fw.evaluate(Direction::In, 6, 22, &test_id(2)), Action::Deny);
    }

    #[test]
    fn evaluate_first_match_wins() {
        let fw = SharedFirewall::new(config(
            Action::Deny,
            Action::Deny,
            vec![
                rule(In, Deny, Tcp, Some((22, 22)), PeerFilter::Any),
                rule(In, Allow, Protocol::Any, None, PeerFilter::Any),
            ],
        ));
        // SSH denied by first rule even though second allows all
        assert_eq!(fw.evaluate(Direction::In, 6, 22, &test_id(1)), Action::Deny);
        // Other ports allowed by second rule
        assert_eq!(
            fw.evaluate(Direction::In, 6, 80, &test_id(1)),
            Action::Allow
        );
    }

    #[test]
    fn port_range_parsing() {
        let r = parse_port_range("80").unwrap();
        assert_eq!(r, PortRange { start: 80, end: 80 });

        let r = parse_port_range("80-443").unwrap();
        assert_eq!(
            r,
            PortRange {
                start: 80,
                end: 443
            }
        );

        assert!(parse_port_range("443-80").is_err());
        assert!(parse_port_range("abc").is_err());
        // wildcard = all ports
        assert_eq!(
            parse_port_range("*").unwrap(),
            PortRange {
                start: 0,
                end: u16::MAX
            }
        );
    }

    #[test]
    fn port_list_parsing() {
        // Single item behaves like parse_port_range.
        assert_eq!(
            parse_port_list("80").unwrap(),
            vec![PortRange { start: 80, end: 80 }]
        );
        // Comma list of discrete ports and a range, mixed.
        assert_eq!(
            parse_port_list("80,443,8000-9000").unwrap(),
            vec![
                PortRange { start: 80, end: 80 },
                PortRange {
                    start: 443,
                    end: 443
                },
                PortRange {
                    start: 8000,
                    end: 9000
                },
            ]
        );
        // Whitespace and a trailing comma are tolerated.
        assert_eq!(
            parse_port_list(" 22 , 80 ,").unwrap(),
            vec![
                PortRange { start: 22, end: 22 },
                PortRange { start: 80, end: 80 },
            ]
        );
        // One bad item fails the whole list.
        assert!(parse_port_list("80,abc").is_err());
        // Nothing usable.
        assert!(parse_port_list(",").is_err());
    }

    #[test]
    fn config_serialization_roundtrip() {
        let config = config(
            Action::Deny,
            Action::Deny,
            vec![rule(In, Allow, Tcp, Some((443, 443)), PeerFilter::Any)],
        );
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let decoded: FirewallConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(decoded.default_inbound, Action::Deny);
        assert_eq!(decoded.default_outbound, Action::Deny);
        assert_eq!(decoded.rules.len(), 1);
        assert_eq!(decoded.rules[0].port.as_ref().unwrap().start, 443);
    }

    // -- Stateful connection tracking -----------------------------------------

    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const FIN: u8 = 0x01;
    const RST: u8 = 0x04;

    /// Builds a 40-byte IPv4/TCP packet with the given 5-tuple and flags.
    fn tcp_pkt(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        flags: u8,
    ) -> PacketInfo {
        let mut p = vec![0u8; 40];
        p[0] = 0x45; // IPv4, IHL=5
        p[9] = 6; // TCP
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20] = (src_port >> 8) as u8;
        p[21] = src_port as u8;
        p[22] = (dst_port >> 8) as u8;
        p[23] = dst_port as u8;
        p[32] = 0x50; // data offset 5
        p[33] = flags;
        parse_packet_info(&p).unwrap()
    }

    fn udp_pkt(src: Ipv4Addr, src_port: u16, dst: Ipv4Addr, dst_port: u16) -> PacketInfo {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[9] = 17; // UDP
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20] = (src_port >> 8) as u8;
        p[21] = src_port as u8;
        p[22] = (dst_port >> 8) as u8;
        p[23] = dst_port as u8;
        parse_packet_info(&p).unwrap()
    }

    #[test]
    fn default_allow_plus_deny_in_22_blocks_ssh_but_allows_return() {
        // Recommended pattern: allow basic traffic, block specific ports.
        let fw = SharedFirewall::new(config(
            Action::Allow,
            Action::Allow,
            vec![rule(In, Deny, Tcp, Some((22, 22)), PeerFilter::Any)],
        ));
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let peer = Ipv4Addr::new(100, 64, 0, 3);
        let peer_id = test_id(1);

        // Unsolicited inbound to port 22 -> blocked.
        let inbound_ssh = tcp_pkt(peer, 51000, me, 22, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &inbound_ssh, &peer_id, |_| false),
            Action::Deny
        );

        // Outbound SSH to a peer's port 22 -> allowed (default allow).
        let outbound_ssh = tcp_pkt(me, 54321, peer, 22, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::Out, &outbound_ssh, &peer_id, |_| false),
            Action::Allow
        );

        // Return traffic peer:22 -> me:54321 -> allowed (not matched by deny-in-22,
        // and would be allowed by default anyway).
        let ret = tcp_pkt(peer, 22, me, 54321, ACK);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &ret, &peer_id, |_| false),
            Action::Allow
        );
    }

    #[test]
    fn default_deny_allows_return_traffic_for_initiated_connections() {
        // Strict policy: default deny everywhere, allow outbound HTTPS only.
        let fw = SharedFirewall::new(config(
            Action::Deny,
            Action::Deny,
            vec![rule(Out, Allow, Tcp, Some((443, 443)), PeerFilter::Any)],
        ));
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let peer = Ipv4Addr::new(100, 64, 0, 3);
        let peer_id = test_id(1);

        // We initiate HTTPS: outbound SYN me:50000 -> peer:443, allowed by rule.
        let syn = tcp_pkt(me, 50000, peer, 443, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::Out, &syn, &peer_id, |_| false),
            Action::Allow
        );

        // Return traffic peer:443 -> me:50000: no explicit rule matches, but the
        // flow is established from our outbound SYN -> allowed.
        let ret = tcp_pkt(peer, 443, me, 50000, SYN | ACK);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &ret, &peer_id, |_| false),
            Action::Allow
        );

        // Unsolicited inbound to some other port -> denied by default.
        let unsolicited = tcp_pkt(peer, 1234, me, 8080, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &unsolicited, &peer_id, |_| false),
            Action::Deny
        );

        // Outbound to a non-allowed port -> denied by default, and NOT tracked
        // (so its would-be return traffic is also denied).
        let blocked_out = tcp_pkt(me, 40000, peer, 6667, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::Out, &blocked_out, &peer_id, |_| false),
            Action::Deny
        );
        let blocked_ret = tcp_pkt(peer, 6667, me, 40000, ACK);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &blocked_ret, &peer_id, |_| false),
            Action::Deny
        );
    }

    #[test]
    fn tcp_half_close_keeps_return_traffic_allowed() {
        let fw = SharedFirewall::new(config(
            Action::Deny,
            Action::Deny,
            vec![rule(Out, Allow, Tcp, Some((443, 443)), PeerFilter::Any)],
        ));
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let peer = Ipv4Addr::new(100, 64, 0, 3);
        let peer_id = test_id(2);

        // Establish the flow.
        let syn = tcp_pkt(me, 50000, peer, 443, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::Out, &syn, &peer_id, |_| false),
            Action::Allow
        );
        let ret = tcp_pkt(peer, 443, me, 50000, ACK);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &ret, &peer_id, |_| false),
            Action::Allow
        );

        // Closing our write half must still allow the peer to send its reply.
        let fin = tcp_pkt(me, 50000, peer, 443, FIN | ACK);
        assert_eq!(
            fw.evaluate_packet(Direction::Out, &fin, &peer_id, |_| false),
            Action::Allow
        );

        let after = tcp_pkt(peer, 443, me, 50000, ACK);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &after, &peer_id, |_| false),
            Action::Allow
        );
    }

    #[test]
    fn udp_return_traffic_tracked_within_flow() {
        let fw = SharedFirewall::new(config(
            Action::Deny,
            Action::Deny,
            vec![rule(Out, Allow, Udp, Some((53, 53)), PeerFilter::Any)],
        ));
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let peer = Ipv4Addr::new(100, 64, 0, 3);
        let peer_id = test_id(3);

        // Outbound DNS query me:53000 -> peer:53.
        let q = udp_pkt(me, 53000, peer, 53);
        assert_eq!(
            fw.evaluate_packet(Direction::Out, &q, &peer_id, |_| false),
            Action::Allow
        );

        // Return response peer:53 -> me:53000 allowed via established flow.
        let resp = udp_pkt(peer, 53, me, 53000);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &resp, &peer_id, |_| false),
            Action::Allow
        );

        // Unsolicited inbound UDP -> denied.
        let unsolicited = udp_pkt(peer, 9999, me, 53);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &unsolicited, &peer_id, |_| false),
            Action::Deny
        );
    }

    #[test]
    fn explicit_inbound_rule_still_wins_over_established() {
        // If a peer is explicitly denied inbound, established-bypass must NOT
        // override it (explicit rules always win).
        let fw = SharedFirewall::new(config(
            Action::Allow,
            Action::Allow,
            vec![rule(In, Deny, Tcp, None, PeerFilter::Identity(test_id(9)))],
        ));
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let peer = Ipv4Addr::new(100, 64, 0, 3);
        let bad_peer = test_id(9);

        // Even if we (somehow) had an outbound flow to bad_peer, inbound from
        // them hits the explicit deny first.
        let syn = tcp_pkt(me, 50000, peer, 443, SYN);
        fw.evaluate_packet(Direction::Out, &syn, &bad_peer, |_| false); // track
        let ret = tcp_pkt(peer, 443, me, 50000, ACK);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &ret, &bad_peer, |_| false),
            Action::Deny
        );
    }

    #[test]
    fn parse_packet_extracts_tcp_flags() {
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let peer = Ipv4Addr::new(100, 64, 0, 3);
        let syn = tcp_pkt(me, 1000, peer, 443, SYN);
        assert_eq!(syn.tcp_flags & SYN, SYN);
        assert_eq!(syn.tcp_flags & ACK, 0);
        let synack = tcp_pkt(peer, 443, me, 1000, SYN | ACK);
        assert_eq!(synack.tcp_flags & (SYN | ACK), SYN | ACK);
    }

    #[test]
    fn tcp_rst_evicts_flow() {
        let fw = SharedFirewall::new(config(
            Action::Deny,
            Action::Deny,
            vec![rule(Out, Allow, Tcp, Some((443, 443)), PeerFilter::Any)],
        ));
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let peer = Ipv4Addr::new(100, 64, 0, 3);
        let peer_id = test_id(4);

        let syn = tcp_pkt(me, 50000, peer, 443, SYN);
        assert_eq!(
            fw.evaluate_packet(Direction::Out, &syn, &peer_id, |_| false),
            Action::Allow
        );
        let ret = tcp_pkt(peer, 443, me, 50000, ACK);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &ret, &peer_id, |_| false),
            Action::Allow
        );

        // Peer sends RST (inbound). We don't track inbound-eviction, but our own
        // outbound RST should evict. Send an outbound RST.
        let rst = tcp_pkt(me, 50000, peer, 443, RST | ACK);
        assert_eq!(
            fw.evaluate_packet(Direction::Out, &rst, &peer_id, |_| false),
            Action::Allow
        );

        let after = tcp_pkt(peer, 443, me, 50000, ACK);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &after, &peer_id, |_| false),
            Action::Deny
        );
    }

    // -- ICMP connection tracking ---------------------------------------------

    const ECHO_REQUEST_V4: u8 = 8;
    const ECHO_REPLY_V4: u8 = 0;
    const ECHO_REQUEST_V6: u8 = 128;
    const ECHO_REPLY_V6: u8 = 129;

    /// Builds a 28-byte IPv4/ICMP packet with the given type + echo identifier.
    fn icmp_pkt(src: Ipv4Addr, dst: Ipv4Addr, icmp_type: u8, id: u16) -> PacketInfo {
        let mut p = vec![0u8; 28];
        p[0] = 0x45; // IPv4, IHL=5
        p[9] = 1; // ICMP
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20] = icmp_type; // ICMP type (offset 0 of the ICMP header)
        p[24] = (id >> 8) as u8; // identifier (offset 4..6)
        p[25] = id as u8;
        parse_packet_info(&p).unwrap()
    }

    /// Builds a 48-byte IPv6/ICMPv6 packet with the given type + echo identifier.
    fn icmp6_pkt(src: Ipv6Addr, dst: Ipv6Addr, icmp_type: u8, id: u16) -> PacketInfo {
        let mut p = vec![0u8; 48];
        p[0] = 0x60; // IPv6
        p[6] = 58; // ICMPv6 next header
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p[40] = icmp_type; // ICMPv6 type (offset 0 of the ICMPv6 header)
        p[44] = (id >> 8) as u8; // identifier
        p[45] = id as u8;
        parse_packet_info(&p).unwrap()
    }

    /// Deny-inbound, allow-outbound, with the seeded allow-icmp rule removed.
    fn deny_inbound_fw() -> SharedFirewall {
        SharedFirewall::new(config(Action::Deny, Action::Allow, vec![]))
    }

    /// The firewall plus two IPv4 mesh addresses for the ping tests.
    fn ping_setup() -> (SharedFirewall, Ipv4Addr, Ipv4Addr) {
        (
            deny_inbound_fw(),
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(100, 64, 0, 3),
        )
    }

    /// Evaluate `packet` against `fw` as traffic with peer `test_id(1)`.
    fn eval(fw: &SharedFirewall, direction: Direction, packet: &PacketInfo) -> Action {
        fw.evaluate_packet(direction, packet, &test_id(1), |_| false)
    }

    #[test]
    fn inbound_echo_request_not_masked_by_prior_outbound_ping() {
        // The conntrack ICMP leak: with the allow-icmp rule removed and a
        // deny-inbound default, a recent *outbound* ping to a peer must NOT let
        // that peer ping us back in. An inbound echo-request is always new
        // inbound traffic, never "return traffic", even with the same echo id.
        let (fw, me, peer) = ping_setup();

        // We ping the peer: outbound echo-request, allowed (default) + tracked.
        let out_req = icmp_pkt(me, peer, ECHO_REQUEST_V4, 0x1234);
        assert_eq!(eval(&fw, Direction::Out, &out_req), Action::Allow);

        // Peer pings us: inbound echo-request (same echo id). Must be denied by
        // the default, not masked by the tracked outbound flow.
        let in_req = icmp_pkt(peer, me, ECHO_REQUEST_V4, 0x1234);
        assert_eq!(eval(&fw, Direction::In, &in_req), Action::Deny);
    }

    #[test]
    fn inbound_echo_reply_allowed_for_our_outbound_ping() {
        // The legitimate case the tracking exists for: under deny-inbound, the
        // reply to a ping *we* sent must come back in. Matched by echo id.
        let (fw, me, peer) = ping_setup();

        let out_req = icmp_pkt(me, peer, ECHO_REQUEST_V4, 0x1234);
        assert_eq!(eval(&fw, Direction::Out, &out_req), Action::Allow);
        // Inbound echo-reply with the matching id -> allowed return traffic.
        let in_reply = icmp_pkt(peer, me, ECHO_REPLY_V4, 0x1234);
        assert_eq!(eval(&fw, Direction::In, &in_reply), Action::Allow);
    }

    #[test]
    fn inbound_echo_reply_for_unrelated_id_is_not_return_traffic() {
        // A reply whose echo id we never sent isn't return traffic for any flow
        // we initiated -> denied under deny-inbound (spoofed-reply hardening).
        let (fw, me, peer) = ping_setup();

        let out_req = icmp_pkt(me, peer, ECHO_REQUEST_V4, 0x1111);
        eval(&fw, Direction::Out, &out_req);
        let in_reply = icmp_pkt(peer, me, ECHO_REPLY_V4, 0x2222);
        assert_eq!(eval(&fw, Direction::In, &in_reply), Action::Deny);
    }

    #[test]
    fn replying_to_a_ping_does_not_whitelist_the_pinger() {
        // Sending an outbound echo-*reply* (because someone pinged us) must NOT
        // create a flow that lets that peer's next echo-request in. Only
        // echo-requests we initiate are trackable.
        let (fw, me, peer) = ping_setup();

        // We emit an outbound echo-reply (id chosen by the original requester).
        let out_reply = icmp_pkt(me, peer, ECHO_REPLY_V4, 0x1234);
        assert_eq!(eval(&fw, Direction::Out, &out_reply), Action::Allow);
        // The peer's subsequent unsolicited echo-request stays denied.
        let in_req = icmp_pkt(peer, me, ECHO_REQUEST_V4, 0x1234);
        assert_eq!(eval(&fw, Direction::In, &in_req), Action::Deny);
    }

    #[test]
    fn icmpv6_echo_request_not_masked_by_prior_outbound_ping() {
        // Same leak, ICMPv6 (types 128/129).
        let fw = deny_inbound_fw();
        let me = Ipv6Addr::new(0x2, 0, 0, 0, 0, 0, 0, 2);
        let peer = Ipv6Addr::new(0x2, 0, 0, 0, 0, 0, 0, 3);

        let out_req = icmp6_pkt(me, peer, ECHO_REQUEST_V6, 0x1234);
        assert_eq!(eval(&fw, Direction::Out, &out_req), Action::Allow);
        let in_req = icmp6_pkt(peer, me, ECHO_REQUEST_V6, 0x1234);
        assert_eq!(eval(&fw, Direction::In, &in_req), Action::Deny);
        // The matching reply still gets in.
        let in_reply = icmp6_pkt(peer, me, ECHO_REPLY_V6, 0x1234);
        assert_eq!(eval(&fw, Direction::In, &in_reply), Action::Allow);
    }

    // -- Suggested firewall materialization -----------------------------------

    use ray_proto::{HostSuggestions, SuggestedFirewall};

    /// Build a one-entry suggestion map for `subject` with the given allows.
    fn suggest(subject: &str, allows: &[(&str, &str)]) -> SuggestedFirewall {
        let mut entry = HostSuggestions::default();
        for (peer, ports) in allows {
            entry
                .allows
                .insert((*peer).to_string(), (*ports).to_string());
        }
        let mut map = SuggestedFirewall::new();
        map.insert(subject.to_string(), entry);
        map
    }

    #[test]
    fn excluded_peers_allow_other_members_and_follow_roster_changes() {
        let excluded = test_id(2);
        let other = test_id(3);
        let suggestions = suggest("sample-net", &[("*-a,b", "tcp:12345,tcp:23456")]);
        let resolve = |host: &str| match host {
            "a" => Some(excluded),
            "b" => None,
            _ => None,
        };
        let rules = materialize_suggestions("prod", "sample-net", &suggestions, &resolve);
        assert_eq!(rules.len(), 2);
        assert_eq!(rule_view(&rules[0]).peer, "any except a,b");
        let config = FirewallConfig {
            rules,
            ..FirewallConfig::default()
        };
        assert_eq!(
            SharedFirewall::match_rule(
                &config,
                Direction::In,
                6,
                12345,
                (&excluded).into(),
                |name| name == "prod"
            ),
            None
        );
        assert_eq!(
            SharedFirewall::match_rule(&config, Direction::In, 6, 12345, (&other).into(), |name| {
                name == "prod"
            })
            .map(|(_, rule)| rule.action),
            Some(Action::Allow)
        );

        let resolve_after_join = |host: &str| match host {
            "a" => Some(excluded),
            "b" => Some(other),
            _ => None,
        };
        let updated =
            materialize_suggestions("prod", "sample-net", &suggestions, &resolve_after_join);
        let config = FirewallConfig {
            rules: updated,
            ..FirewallConfig::default()
        };
        assert_eq!(
            SharedFirewall::match_rule(&config, Direction::In, 6, 12345, (&other).into(), |name| {
                name == "prod"
            }),
            None
        );
    }

    #[test]
    fn inbound_rules_match_either_identity_of_a_paired_device() {
        let device = test_id(2);
        let user = test_id(3);
        let ids = PeerIds {
            device: &device,
            user: &user,
        };
        for named in [device, user] {
            let fw = SharedFirewall::new(config(
                Allow,
                Allow,
                vec![rule(In, Deny, Tcp, None, PeerFilter::Identity(named))],
            ));
            let syn =
                probe_packet(In, Tcp, Some(22), Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST).unwrap();
            assert_eq!(fw.evaluate_packet(In, &syn, ids, |_| false), Deny);
        }
    }

    #[test]
    fn an_exclusion_of_either_identity_excludes_the_peer() {
        let device = test_id(2);
        let user = test_id(3);
        for excluded in [device, user] {
            let config = config(
                Deny,
                Allow,
                vec![rule(
                    In,
                    Allow,
                    Tcp,
                    None,
                    PeerFilter::Except {
                        identities: vec![excluded],
                        hostnames: Vec::new(),
                    },
                )],
            );
            let ids = PeerIds {
                device: &device,
                user: &user,
            };
            assert_eq!(
                SharedFirewall::match_rule(&config, In, 6, 22, ids, |_| false),
                None
            );
        }
    }

    #[test]
    fn outbound_rules_match_the_device_identity_only() {
        let device = test_id(2);
        let user = test_id(3);
        let config = config(
            Allow,
            Allow,
            vec![rule(Out, Deny, Tcp, None, PeerFilter::Identity(user))],
        );
        let ids = PeerIds {
            device: &device,
            user: &user,
        };
        assert_eq!(
            SharedFirewall::match_rule(&config, Out, 6, 22, ids, |_| false),
            None
        );
    }

    fn decides(rules: Vec<FirewallRule>, peer: EndpointId) -> Action {
        let config = config(Deny, Allow, rules);
        SharedFirewall::match_rule(&config, In, 6, 22, (&peer).into(), |_| true)
            .map_or(Deny, |(_, rule)| rule.action)
    }

    #[test]
    fn suggested_rules_order_named_peers_first() {
        let bob = test_id(2);
        let eve = test_id(3);
        let resolve = resolver(&[("bob", bob), ("eve", eve)]);

        let mut suggestions = suggest("me", &[("*", "any")]);
        suggestions
            .get_mut("me")
            .unwrap()
            .denies
            .insert("eve".into(), "any".into());
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        assert_eq!(decides(rules.clone(), eve), Deny);
        assert_eq!(decides(rules, bob), Allow);

        let mut suggestions = suggest("me", &[("bob", "tcp:22")]);
        suggestions
            .get_mut("me")
            .unwrap()
            .denies
            .insert("*".into(), "any".into());
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        assert_eq!(decides(rules.clone(), bob), Allow);
        assert_eq!(decides(rules, eve), Deny);
    }

    /// "Only port 22 for everyone" is a narrow allow with a wide deny, and "all but
    /// port 23" is the reverse.
    #[test]
    fn suggested_rules_order_fewer_ports_first() {
        let peer = test_id(2);
        let resolve = resolver(&[]);
        let action = |allow: &str, deny: &str, port| {
            let mut suggestions = suggest("me", &[("*", allow)]);
            let host = suggestions.get_mut("me").unwrap();
            host.denies.insert("*".into(), deny.into());
            let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
            let firewall = SharedFirewall::new(config(Deny, Allow, rules));
            firewall
                .explain(In, &probe(In, Tcp, Some(port)), &peer, |_| true)
                .action
        };
        assert_eq!(action("tcp:22", "any", 22), Allow);
        assert_eq!(action("tcp:22", "any", 23), Deny);
        assert_eq!(action("any", "tcp:23", 23), Deny);
        assert_eq!(action("any", "tcp:23", 22), Allow);
        assert_eq!(action("tcp:22", "tcp:22", 22), Deny);
    }

    #[test]
    fn rules_of_a_network_that_is_gone_are_removed() {
        let suggested = |net: &str| FirewallRule {
            origin: RuleOrigin::Network(net.into()),
            ..rule(In, Allow, Tcp, Some((22, 22)), PeerFilter::Any)
        };
        let local = rule(In, Allow, Icmp, None, PeerFilter::Any);
        let mut firewall = config(
            Deny,
            Allow,
            vec![local.clone(), suggested("gone"), suggested("home")],
        );
        assert!(firewall.drop_suggestions_of(|net| net == "gone"));
        assert_eq!(firewall.rules, vec![local, suggested("home")]);
        assert!(!firewall.drop_suggestions_of(|net| net == "gone"));
    }

    #[test]
    fn loading_reorders_suggested_rules_saved_allows_first() {
        let _env = crate::config::TestConfigDir::new();
        let eve = test_id(3);
        let suggested = |action, peer| FirewallRule {
            network: Some("prod".into()),
            origin: RuleOrigin::Network("prod".into()),
            ..rule(In, action, Tcp, Some((22, 22)), peer)
        };
        let allow = suggested(Allow, PeerFilter::Any);
        let deny = suggested(Deny, PeerFilter::Identity(eve));
        let local = rule(In, Allow, Icmp, None, PeerFilter::Any);
        save_firewall(&config(
            Deny,
            Allow,
            vec![allow.clone(), local.clone(), deny.clone()],
        ))
        .unwrap();

        assert_eq!(load_firewall().unwrap().rules, vec![deny, local, allow]);
    }

    #[test]
    fn malformed_excluded_peer_selector_is_rejected() {
        assert!(parse_excluded_peers("*-").is_err());
        assert!(parse_excluded_peers("*-a,").is_err());
        assert!(parse_excluded_peers("*-a,,b").is_err());
        assert!(parse_excluded_peers("*-A").is_err());
    }

    #[test]
    fn excluded_paired_device_matches_its_packet_identity() {
        let device = test_id(2);
        let user = test_id(3);
        let other = test_id(4);
        let suggestions = suggest("sample-net", &[("*-phone", "tcp:12345")]);
        let rules = materialize_suggestions_with_exclusion_resolver(
            "prod",
            "sample-net",
            &suggestions,
            &|hostname| (hostname == "phone").then_some(device),
            &|hostname| (hostname == "phone").then_some(user),
        );
        let config = FirewallConfig {
            rules,
            ..FirewallConfig::default()
        };
        assert_eq!(
            SharedFirewall::match_rule(
                &config,
                Direction::In,
                6,
                12345,
                (&user).into(),
                |name| name == "prod"
            ),
            None
        );
        assert_eq!(
            SharedFirewall::match_rule(&config, Direction::In, 6, 12345, (&other).into(), |name| {
                name == "prod"
            })
            .map(|(_, rule)| rule.action),
            Some(Action::Allow)
        );
    }

    /// Hostname resolver over a fixed set of `(hostname, identity)` pairs.
    fn resolver(
        known: &[(&'static str, EndpointId)],
    ) -> impl Fn(&str) -> Option<EndpointId> + use<> {
        let known = known.to_vec();
        move |h| known.iter().find(|(name, _)| *name == h).map(|(_, id)| *id)
    }

    #[test]
    fn materialize_resolves_peer_hostnames_and_expands_comma_ports() {
        let me = test_id(1);
        let peer = test_id(2);
        let resolve = resolver(&[("me", me), ("peer", peer)]);
        let suggestions = suggest("me", &[("peer", "tcp:9000,tcp:8123")]);
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        // Two allow rules (one per port), all inbound, network-scoped, origin prod.
        let allows: Vec<_> = rules.iter().filter(|r| r.action == Action::Allow).collect();
        assert_eq!(allows.len(), 2);
        for r in &allows {
            assert_eq!(r.direction, Direction::In);
            assert_eq!(r.network.as_deref(), Some("prod"));
            assert_eq!(r.origin, RuleOrigin::Network("prod".to_string()));
            assert_eq!(r.peer, PeerFilter::Identity(peer));
            assert_eq!(r.protocol, Protocol::Tcp);
        }
        let ports: Vec<u16> = allows
            .iter()
            .map(|r| r.port.as_ref().unwrap().start)
            .collect();
        assert!(ports.contains(&9000));
        assert!(ports.contains(&8123));
    }

    #[test]
    fn materialize_allow_list_is_additive_no_catch_all() {
        let me = test_id(1);
        let peer = test_id(2);
        let resolve = resolver(&[("me", me), ("peer", peer)]);
        // An allow-list yields exactly its allow rules, no synthesized catch-all
        // deny. The node's own `default_inbound` already drops the rest.
        let suggestions = suggest("me", &[("peer", "tcp:9000")]);
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        assert_eq!(rules.len(), 1, "only the suggested allow rule");
        assert_eq!(rules[0].action, Action::Allow);
        assert_eq!(rules[0].peer, PeerFilter::Identity(peer));
        assert!(
            rules.iter().all(|r| r.action != Action::Deny),
            "no catch-all deny should be appended"
        );
    }

    #[test]
    fn materialize_deny_only_blacklist_no_catch_all() {
        // A subject with only `denies` (blacklist mode) does NOT get a
        // catch-all deny: the listed peer is blocked, the rest stays open.
        let me = test_id(1);
        let eve = test_id(3);
        let resolve = resolver(&[("me", me), ("eve", eve)]);
        let entry = HostSuggestions {
            denies: [("eve".to_string(), "any".to_string())].into(),
            ..Default::default()
        };
        let mut suggestions = SuggestedFirewall::new();
        suggestions.insert("me".to_string(), entry);
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        // One deny rule for eve, no catch-all deny.
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, Action::Deny);
        assert_eq!(rules[0].peer, PeerFilter::Identity(eve));
        assert!(rules.iter().all(|r| r.peer != PeerFilter::Any));
    }

    #[test]
    fn materialize_no_allow_list_no_default_keeps_open() {
        let me = test_id(1);
        let resolve = resolver(&[("me", me)]);
        // Subject present but no allows and no default ⇒ no catch-all deny.
        let mut suggestions = SuggestedFirewall::new();
        suggestions.insert("me".to_string(), HostSuggestions::default());
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        assert!(rules.is_empty(), "expected no rules for an open subject");
    }

    #[test]
    fn materialize_skips_unresolved_peers() {
        // No resolver ever returns an identity for "ghost".
        let resolve = |_: &str| None;
        let suggestions = suggest("me", &[("ghost", "tcp:9000")]);
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        // The allow rule is dropped (peer not joined) and nothing is synthesized,
        // so no rules materialize at all.
        assert!(rules.is_empty());
    }

    #[test]
    fn materialize_no_rules_for_unknown_subject() {
        let me = test_id(1);
        let resolve = resolver(&[("me", me)]);
        // Suggestions target a different subject.
        let suggestions = suggest("other", &[("me", "tcp:9000")]);
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        assert!(rules.is_empty());
    }

    #[test]
    fn materialize_icmp_udp_and_wildcard_tokens() {
        let me = test_id(1);
        let peer = test_id(2);
        let resolve = resolver(&[("me", me), ("peer", peer)]);
        // One peer, mixed protocols in a single comma-list.
        let suggestions = suggest("me", &[("peer", "icmp,tcp:*,udp:53,any")]);
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        let allows: Vec<_> = rules.iter().filter(|r| r.action == Action::Allow).collect();
        // icmp + tcp:* + udp:53 + any = 4 rules.
        assert_eq!(allows.len(), 4);
        let icmp = allows
            .iter()
            .find(|r| r.protocol == Protocol::Icmp)
            .unwrap();
        assert!(icmp.port.is_none(), "icmp rule must be port-less");
        let tcp_any = allows.iter().find(|r| r.protocol == Protocol::Tcp).unwrap();
        assert_eq!(tcp_any.port.as_ref().unwrap().end, u16::MAX);
        let udp = allows.iter().find(|r| r.protocol == Protocol::Udp).unwrap();
        assert_eq!(udp.port.as_ref().unwrap().start, 53);
        let any = allows.iter().find(|r| r.protocol == Protocol::Any).unwrap();
        assert!(any.port.is_none());
    }

    #[test]
    fn materialize_wildcard_subject_applies_to_any_host() {
        // A `*` subject targets every node, even one whose own hostname has no
        // dedicated entry. The Minecraft case: "everyone opens 6969 to anyone".
        let me = test_id(1);
        let resolve = resolver(&[("me", me)]);
        let mut suggestions = SuggestedFirewall::new();
        let mut entry = HostSuggestions::default();
        entry.allows.insert("*".to_string(), "tcp:6969".to_string());
        suggestions.insert("*".to_string(), entry);
        // "me" has no own subject, only the wildcard.
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        let allow = rules
            .iter()
            .find(|r| r.action == Action::Allow)
            .expect("wildcard subject should materialize for any host");
        assert_eq!(allow.peer, PeerFilter::Any, "`*` peer ⇒ any peer");
        assert_eq!(allow.protocol, Protocol::Tcp);
        assert_eq!(allow.port.as_ref().unwrap().start, 6969);
        assert_eq!(allow.network.as_deref(), Some("prod"));
        // Additive: only the suggested allow, no synthesized catch-all deny.
        assert!(rules.iter().all(|r| r.action != Action::Deny));
    }

    #[test]
    fn materialize_any_peer_star_bypasses_resolution() {
        // A `*` peer key opens the port to anyone, without resolving a hostname.
        let resolve = |_: &str| None; // resolves nothing
        let suggestions = suggest("me", &[("*", "udp:53")]);
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        let allow = rules
            .iter()
            .find(|r| r.action == Action::Allow)
            .expect("`*` peer must not be dropped by the resolver");
        assert_eq!(allow.peer, PeerFilter::Any);
        assert_eq!(allow.protocol, Protocol::Udp);
        assert_eq!(allow.port.as_ref().unwrap().start, 53);
    }

    #[test]
    fn materialize_merges_own_subject_and_wildcard() {
        // A node with its own subject AND a wildcard subject gets both rule sets.
        let me = test_id(1);
        let peer = test_id(2);
        let resolve = resolver(&[("me", me), ("peer", peer)]);
        let mut suggestions = suggest("me", &[("peer", "tcp:22")]);
        let mut wild = HostSuggestions::default();
        wild.allows.insert("*".to_string(), "tcp:6969".to_string());
        suggestions.insert("*".to_string(), wild);
        let rules = materialize_suggestions("prod", "me", &suggestions, &resolve);
        let allows: Vec<_> = rules.iter().filter(|r| r.action == Action::Allow).collect();
        assert_eq!(allows.len(), 2, "own subject + wildcard subject");
        assert!(
            allows
                .iter()
                .any(|r| r.peer == PeerFilter::Identity(peer)
                    && r.port.as_ref().unwrap().start == 22)
        );
        assert!(
            allows
                .iter()
                .any(|r| r.peer == PeerFilter::Any && r.port.as_ref().unwrap().start == 6969)
        );
    }

    #[test]
    fn parse_spec_token_grammar() {
        // proto:port
        let (p, r) = parse_spec_token("tcp:22").unwrap();
        assert_eq!(p, Protocol::Tcp);
        assert_eq!(r.unwrap().start, 22);
        // proto:range
        let (p, r) = parse_spec_token("tcp:80-443").unwrap();
        assert_eq!(p, Protocol::Tcp);
        assert_eq!(r.unwrap().end, 443);
        // proto:wildcard
        let (p, r) = parse_spec_token("udp:*").unwrap();
        assert_eq!(p, Protocol::Udp);
        assert_eq!(r.unwrap().end, u16::MAX);
        // bare icmp → port-less
        let (p, r) = parse_spec_token("icmp").unwrap();
        assert_eq!(p, Protocol::Icmp);
        assert!(r.is_none());
        // icmp:* == icmp (port ignored)
        let (p, r) = parse_spec_token("icmp:*").unwrap();
        assert_eq!(p, Protocol::Icmp);
        assert!(r.is_none());
        // bare any → port-less
        let (p, r) = parse_spec_token("any").unwrap();
        assert_eq!(p, Protocol::Any);
        assert!(r.is_none());
        // bare tcp → all ports
        let (p, r) = parse_spec_token("tcp").unwrap();
        assert_eq!(p, Protocol::Tcp);
        assert_eq!(r.unwrap().end, u16::MAX);
        // bare number → error (no implicit tcp)
        assert!(parse_spec_token("22").is_err());
        // unknown proto → error
        assert!(parse_spec_token("foo:22").is_err());
        // empty port after colon → error
        assert!(parse_spec_token("tcp:").is_err());
    }

    #[test]
    fn parse_spec_token_refuses_a_port_for_icmp_and_any() {
        assert!(parse_spec_token("any:443").is_err());
        assert!(parse_spec_token("icmp:8").is_err());
        assert!(parse_spec_token("any:").is_ok());
        assert!(parse_spec_token("any:*").is_ok());
    }

    #[test]
    fn replace_network_rules_swaps_network_set_keeps_local() {
        let local_rule = rule(In, Allow, Tcp, Some((22, 22)), PeerFilter::Any);
        let stale_net = FirewallRule {
            network: Some("prod".to_string()),
            origin: RuleOrigin::Network("prod".to_string()),
            ..rule(
                In,
                Allow,
                Tcp,
                Some((9000, 9000)),
                PeerFilter::Identity(test_id(9)),
            )
        };
        // A rule from a *different* network must survive a prod replace.
        let other_net = FirewallRule {
            network: Some("dev".to_string()),
            origin: RuleOrigin::Network("dev".to_string()),
            ..rule(In, Allow, Tcp, Some((8080, 8080)), PeerFilter::Any)
        };
        let config = config(
            Action::Allow,
            Action::Allow,
            vec![local_rule.clone(), stale_net, other_net.clone()],
        );
        let fw = SharedFirewall::new(config);

        let fresh = FirewallRule {
            network: Some("prod".to_string()),
            origin: RuleOrigin::Network("prod".to_string()),
            ..rule(In, Deny, Protocol::Any, None, PeerFilter::Any)
        };
        fw.replace_network_rules("prod", vec![fresh.clone()], |_| {});
        let updated = fw.get_config();

        // Local + other-network rules preserved; prod set fully replaced.
        assert!(updated.rules.iter().any(|r| r.origin == RuleOrigin::Local));
        assert!(
            updated
                .rules
                .iter()
                .any(|r| matches!(&r.origin, RuleOrigin::Network(n) if n == "dev"))
        );
        let prod: Vec<_> = updated
            .rules
            .iter()
            .filter(|r| matches!(&r.origin, RuleOrigin::Network(n) if n == "prod"))
            .collect();
        assert_eq!(prod.len(), 1);
        assert_eq!(prod[0].action, Action::Deny);
        assert_eq!(prod[0].peer, PeerFilter::Any);
    }

    /// A network renamed on this node keeps its rules: the ones scoped to it
    /// and the ones installed from its suggestions follow the new name, while
    /// local rules and other networks' rules stay as they were.
    #[test]
    fn renaming_a_network_moves_its_rules_to_the_new_name() {
        let rule = |network: Option<&str>, origin: RuleOrigin| FirewallRule {
            direction: Direction::In,
            action: Action::Deny,
            protocol: Protocol::Tcp,
            port: Some(PortRange { start: 22, end: 22 }),
            peer: PeerFilter::Any,
            network: network.map(str::to_string),
            origin,
        };
        let suggested = |net: &str| RuleOrigin::Network(net.to_string());
        let fw = SharedFirewall::new(FirewallConfig {
            rules: vec![
                rule(Some("home"), RuleOrigin::Local),
                rule(Some("home"), suggested("home")),
                rule(None, suggested("home")),
                rule(Some("work"), suggested("work")),
                rule(None, RuleOrigin::Local),
            ],
            ..FirewallConfig::default()
        });

        assert!(fw.rename_network("home", "lab", |_| {}));
        let expected = vec![
            rule(Some("lab"), RuleOrigin::Local),
            rule(Some("lab"), suggested("lab")),
            rule(None, suggested("lab")),
            rule(Some("work"), suggested("work")),
            rule(None, RuleOrigin::Local),
        ];
        assert_eq!(fw.get_config().rules, expected);
        assert!(!fw.rename_network("home", "office", |_| {}));
    }

    /// Concurrent edits each keep their change. They used to clone the same
    /// snapshot, and the last store dropped the rules the others added.
    #[test]
    fn concurrent_edits_are_not_lost() {
        const THREADS: u16 = 8;
        const EDITS: u16 = 50;
        let fw = SharedFirewall::new(FirewallConfig {
            rules: Vec::new(),
            ..FirewallConfig::default()
        });
        let start = std::sync::Barrier::new(usize::from(THREADS));
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let (fw, start) = (&fw, &start);
                scope.spawn(move || {
                    start.wait();
                    for edit in 0..EDITS {
                        let port = thread * EDITS + edit + 1;
                        fw.edit(
                            |c| {
                                c.rules.push(rule(
                                    In,
                                    Allow,
                                    Tcp,
                                    Some((port, port)),
                                    PeerFilter::Any,
                                ))
                            },
                            |_| {},
                        );
                    }
                });
            }
        });
        assert_eq!(fw.get_config().rules.len(), usize::from(THREADS * EDITS));
    }

    /// An edit's blocking save does not hold up the async worker it was called
    /// on. With one worker, a task queued behind the edit can only run if the
    /// edit hands that worker off; the save waits for it, so a stalled worker
    /// never sees the message.
    #[test]
    fn edit_hands_off_the_async_worker_while_it_saves() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .expect("a one-worker runtime builds");
        let fw = SharedFirewall::new(FirewallConfig::default());
        let saw_queued_task = runtime.block_on(async move {
            tokio::spawn(async move {
                let (tx, rx) = std::sync::mpsc::channel();
                tokio::spawn(async move { tx.send(()).expect("the save is waiting") });
                let mut received = false;
                fw.edit(
                    |_| {},
                    // A bound so a regression fails instead of hanging the suite.
                    |_| received = rx.recv_timeout(Duration::from_secs(10)).is_ok(),
                );
                received
            })
            .await
            .expect("the edit task does not panic")
        });
        assert!(saw_queued_task);
    }

    #[test]
    fn ssh_passthrough_toggles_a_single_managed_rule() {
        let fw = SharedFirewall::new(FirewallConfig::default());
        // A hand-added tcp:22 deny that ssh on/off must never touch.
        let local_22 = rule(In, Deny, Tcp, Some((22, 22)), PeerFilter::Any);
        let mut cfg = (*fw.get_config()).clone();
        cfg.rules.push(local_22.clone());
        fw.update(cfg);

        // Changing ports replaces the old managed rule without touching local rules.
        fw.set_ssh_passthrough(true, 22, |_| {});
        fw.set_ssh_passthrough(true, 2222, |_| {});
        let cfg = fw.get_config();
        let ssh_rules: Vec<_> = cfg
            .rules
            .iter()
            .filter(|r| r.origin == RuleOrigin::Ssh)
            .collect();
        assert_eq!(ssh_rules.len(), 1);
        assert_eq!(ssh_rules[0].action, Action::Allow);
        assert_eq!(
            ssh_rules[0].port,
            Some(PortRange {
                start: 2222,
                end: 2222
            })
        );
        // The managed rule wins (front-inserted) and the Local rule survives.
        assert_eq!(cfg.rules[0].origin, RuleOrigin::Ssh);
        assert!(cfg.rules.contains(&local_22));

        // Disabling removes the managed rule but keeps the Local one.
        fw.set_ssh_passthrough(false, 2222, |_| {});
        let cfg = fw.get_config();
        assert!(!cfg.rules.iter().any(|r| r.origin == RuleOrigin::Ssh));
        assert!(cfg.rules.contains(&local_22));
    }

    // -- `ray firewall test` -------------------------------------------------

    const LOCAL_V6: Ipv6Addr = Ipv6Addr::new(0x200, 0, 0, 0, 0, 0, 0, 1);
    const PEER_V6: Ipv6Addr = Ipv6Addr::new(0x200, 0, 0, 0, 0, 0, 0, 2);

    fn probe(direction: Direction, protocol: Protocol, port: Option<u16>) -> PacketInfo {
        probe_packet(direction, protocol, port, LOCAL_V6, PEER_V6).unwrap()
    }

    fn tcp_rule(action: Action, port: u16, peer: PeerFilter) -> FirewallRule {
        rule(In, action, Tcp, Some((port, port)), peer)
    }

    #[test]
    fn explain_names_the_rule_or_default_that_decides() {
        let fw = SharedFirewall::new(FirewallConfig::default());
        let peer = test_id(1);

        // The seeded rule, #0 in `ray firewall show`, admits pings.
        let ping = probe(Direction::In, Protocol::Icmp, None);
        let verdict = fw.explain(Direction::In, &ping, &peer, |_| false);
        assert_eq!(verdict.action, Action::Allow);
        assert_eq!(
            verdict.decided_by,
            DecidedBy::Rule {
                index: 0,
                rule: default_icmp_rule()
            }
        );

        // Inbound TCP falls to the deny default, which still lets replies to
        // this device's own connections in.
        let ssh = probe(Direction::In, Protocol::Tcp, Some(22));
        let verdict = fw.explain(Direction::In, &ssh, &peer, |_| false);
        assert_eq!(verdict.action, Action::Deny);
        assert_eq!(verdict.decided_by, DecidedBy::Default);
        assert!(verdict.return_traffic);
        assert!(verdict.reject);

        let web = probe(Direction::Out, Protocol::Tcp, Some(443));
        let verdict = fw.explain(Direction::Out, &web, &peer, |_| false);
        assert_eq!(verdict.action, Action::Allow);
        assert_eq!(verdict.decided_by, DecidedBy::Default);
        assert!(!verdict.return_traffic);
    }

    #[test]
    fn explain_reports_the_first_match_by_its_show_index() {
        let peer = test_id(1);
        let deny_peer = tcp_rule(Action::Deny, 22, PeerFilter::Identity(peer));
        let allow_all = tcp_rule(Action::Allow, 22, PeerFilter::Any);
        let fw = SharedFirewall::new(FirewallConfig {
            rules: vec![default_icmp_rule(), deny_peer.clone(), allow_all.clone()],
            ..FirewallConfig::default()
        });
        let ssh = probe(Direction::In, Protocol::Tcp, Some(22));

        // The peer meets its own deny first; anyone else falls through to #2.
        assert_eq!(
            fw.explain(Direction::In, &ssh, &peer, |_| false).decided_by,
            DecidedBy::Rule {
                index: 1,
                rule: deny_peer
            }
        );
        assert_eq!(
            fw.explain(Direction::In, &ssh, &test_id(2), |_| false)
                .decided_by,
            DecidedBy::Rule {
                index: 2,
                rule: allow_all
            }
        );
    }

    #[test]
    fn explain_matches_a_network_scoped_rule_only_on_a_shared_network() {
        let rule = FirewallRule {
            network: Some("home".into()),
            origin: RuleOrigin::Network("home".into()),
            ..tcp_rule(Action::Allow, 8080, PeerFilter::Any)
        };
        let fw = SharedFirewall::new(FirewallConfig {
            rules: vec![rule.clone()],
            ..FirewallConfig::default()
        });
        let info = probe(Direction::In, Protocol::Tcp, Some(8080));
        let peer = test_id(1);

        let shared = fw.explain(Direction::In, &info, &peer, |net| net == "home");
        assert_eq!(shared.decided_by, DecidedBy::Rule { index: 0, rule });
        let elsewhere = fw.explain(Direction::In, &info, &peer, |net| net == "work");
        assert_eq!(elsewhere.decided_by, DecidedBy::Default);
        assert_eq!(elsewhere.action, Action::Deny);
    }

    #[test]
    fn explain_reports_ssh_reject_without_general_reject() {
        let peer = test_id(1);
        let fw = SharedFirewall::new(FirewallConfig::default());
        let ssh = probe(Direction::In, Protocol::Tcp, Some(22));
        assert!(fw.explain(Direction::In, &ssh, &peer, |_| false).reject);
        let https = probe(Direction::In, Protocol::Tcp, Some(443));
        assert!(!fw.explain(Direction::In, &https, &peer, |_| false).reject);
        let udp = probe(Direction::In, Protocol::Udp, Some(22));
        assert!(!fw.explain(Direction::In, &udp, &peer, |_| false).reject);
    }

    #[test]
    fn explain_reports_reject_for_denials_only_and_nothing_when_off() {
        let peer = test_id(1);
        let ssh = probe(Direction::In, Protocol::Tcp, Some(22));
        let fw = SharedFirewall::new(FirewallConfig {
            reject: true,
            ..FirewallConfig::default()
        });
        assert!(fw.explain(Direction::In, &ssh, &peer, |_| false).reject);
        let ping = probe(Direction::In, Protocol::Icmp, None);
        assert!(!fw.explain(Direction::In, &ping, &peer, |_| false).reject);

        let fw = SharedFirewall::new(FirewallConfig {
            reject: true,
            disabled: true,
            ..FirewallConfig::default()
        });
        let off = fw.explain(Direction::In, &ssh, &peer, |_| false);
        assert_eq!(off.action, Action::Allow);
        assert_eq!(off.decided_by, DecidedBy::Disabled);
        assert!(!off.reject && !off.return_traffic);
    }

    #[test]
    fn explain_records_no_conntrack_flow() {
        let fw = SharedFirewall::new(FirewallConfig::default());
        let peer = test_id(1);
        let syn = probe(Direction::Out, Protocol::Tcp, Some(22));
        let reply = PacketInfo {
            src_ip: syn.dst_ip,
            dst_ip: syn.src_ip,
            src_port: syn.dst_port,
            dst_port: syn.src_port,
            tcp_flags: SYN | ACK,
            ..syn
        };

        // Asking about the SYN does not open its flow, so the reply stays out...
        assert_eq!(
            fw.explain(Direction::Out, &syn, &peer, |_| false).action,
            Action::Allow
        );
        assert_eq!(
            fw.evaluate_packet(Direction::In, &reply, &peer, |_| false),
            Action::Deny
        );
        // ...where sending it would have let the reply in.
        fw.evaluate_packet(Direction::Out, &syn, &peer, |_| false);
        assert_eq!(
            fw.evaluate_packet(Direction::In, &reply, &peer, |_| false),
            Action::Allow
        );
    }

    #[test]
    fn an_inbound_ping_is_never_return_traffic() {
        let mut config = FirewallConfig::default();
        config.rules.clear();
        let fw = SharedFirewall::new(config);
        let ping = probe(Direction::In, Protocol::Icmp, None);
        let verdict = fw.explain(Direction::In, &ping, &test_id(1), |_| false);
        assert_eq!(verdict.action, Action::Deny);
        assert!(!verdict.return_traffic);
    }

    #[test]
    fn a_probe_spec_names_one_packet() {
        assert_eq!(parse_probe("tcp:22").unwrap(), (Protocol::Tcp, Some(22)));
        assert_eq!(parse_probe("udp:53").unwrap(), (Protocol::Udp, Some(53)));
        assert_eq!(parse_probe("icmp").unwrap(), (Protocol::Icmp, None));
        for spec in ["any", "any:*", "tcp", "tcp:*", "udp:80-443", "22", "ftp:21"] {
            assert!(parse_probe(spec).is_err(), "{spec} is not one packet");
        }
    }

    #[test]
    fn a_probe_packet_opens_an_exchange_in_the_asked_direction() {
        let syn = probe(Direction::In, Protocol::Tcp, Some(22));
        assert_eq!(syn.src_ip, IpAddr::V6(PEER_V6));
        assert_eq!(syn.dst_ip, IpAddr::V6(LOCAL_V6));
        assert_eq!((syn.protocol, syn.dst_port, syn.tcp_flags), (6, 22, SYN));
        assert_eq!(syn.transport_offset, 40);

        let ping = probe(Direction::Out, Protocol::Icmp, None);
        assert_eq!(ping.src_ip, IpAddr::V6(LOCAL_V6));
        assert_eq!(ping.dst_ip, IpAddr::V6(PEER_V6));
        assert!(is_icmp_echo_request(ping.protocol, ping.icmp_type));

        for (protocol, port) in [
            (Protocol::Tcp, None),
            (Protocol::Icmp, Some(1)),
            (Protocol::Any, None),
        ] {
            assert!(probe_packet(Direction::In, protocol, port, LOCAL_V6, PEER_V6).is_err());
        }
    }

    mod conntrack {
        use super::*;
        use tokio::time::advance;

        fn firewall() -> SharedFirewall {
            SharedFirewall::new(config(Action::Deny, Action::Allow, Vec::new()))
        }

        fn evaluate(firewall: &SharedFirewall, direction: Direction, flags: u8) -> Action {
            let local = Ipv4Addr::new(192, 0, 2, 1);
            let remote = Ipv4Addr::new(192, 0, 2, 2);
            let packet = match direction {
                Direction::Out => tcp_pkt(local, 50000, remote, 443, flags),
                Direction::In => tcp_pkt(remote, 443, local, 50000, flags),
            };
            firewall.evaluate_packet(direction, &packet, &test_id(2), |_| false)
        }

        fn inbound_rule(action: Action) -> FirewallRule {
            rule(In, action, Tcp, None, PeerFilter::Any)
        }

        #[tokio::test(start_paused = true)]
        async fn both_fin_orders_allow_final_ack_and_retransmissions_for_a_fixed_grace() {
            for first in [Direction::In, Direction::Out] {
                let firewall = firewall();
                let second = match first {
                    Direction::In => Direction::Out,
                    Direction::Out => Direction::In,
                };
                assert_eq!(evaluate(&firewall, Direction::Out, SYN), Action::Allow);
                assert_eq!(evaluate(&firewall, first, FIN | ACK), Action::Allow);
                assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Allow);
                assert_eq!(evaluate(&firewall, Direction::Out, ACK), Action::Allow);
                assert_eq!(evaluate(&firewall, second, FIN | ACK), Action::Allow);
                assert_eq!(evaluate(&firewall, Direction::Out, ACK), Action::Allow);
                assert_eq!(evaluate(&firewall, Direction::In, FIN | ACK), Action::Allow);
                // A new incoming handshake must not reuse a closing return allowance.
                assert_eq!(evaluate(&firewall, Direction::In, SYN), Action::Deny);
                advance(TCP_CLOSING_TIMEOUT - Duration::from_secs(1)).await;
                assert_eq!(evaluate(&firewall, Direction::In, FIN | ACK), Action::Allow);
                assert_eq!(evaluate(&firewall, Direction::Out, ACK), Action::Allow);
                advance(Duration::from_secs(1)).await;
                assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Deny);
                // A final ACK or retransmitted FIN cannot extend this closing entry's grace.
                assert_eq!(evaluate(&firewall, Direction::Out, ACK), Action::Allow);
                assert_eq!(
                    evaluate(&firewall, Direction::Out, FIN | ACK),
                    Action::Allow
                );
                assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Deny);
            }
        }

        #[tokio::test(start_paused = true)]
        async fn one_sided_close_keeps_the_normal_idle_timeout() {
            let firewall = firewall();
            assert_eq!(evaluate(&firewall, Direction::Out, SYN), Action::Allow);
            assert_eq!(
                evaluate(&firewall, Direction::Out, FIN | ACK),
                Action::Allow
            );
            for _ in 0..2 {
                advance(TCP_FLOW_TIMEOUT - Duration::from_secs(1)).await;
                assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Allow);
            }
            advance(TCP_FLOW_TIMEOUT).await;
            assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Deny);
            assert_eq!(
                evaluate(&firewall, Direction::Out, FIN | ACK),
                Action::Allow
            );
            assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Deny);
        }

        #[test]
        fn resets_in_either_direction_remove_the_return_allowance() {
            for direction in [Direction::In, Direction::Out] {
                let firewall = firewall();
                assert_eq!(evaluate(&firewall, Direction::Out, SYN), Action::Allow);
                assert_eq!(evaluate(&firewall, direction, RST | ACK), Action::Allow);
                assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Deny);
            }
        }

        #[test]
        fn stray_fin_and_reset_do_not_open_a_return_allowance() {
            for flags in [FIN | ACK, RST | ACK, SYN | RST] {
                let firewall = firewall();
                assert_eq!(evaluate(&firewall, Direction::Out, flags), Action::Allow);
                assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Deny);
            }
        }

        #[tokio::test(start_paused = true)]
        async fn explicitly_allowed_inbound_fin_and_reset_update_existing_tracking() {
            for flags in [FIN | ACK, RST | ACK] {
                let firewall = firewall();
                let mut config = (*firewall.get_config()).clone();
                config.rules.push(inbound_rule(Action::Allow));
                firewall.update(config.clone());
                assert_eq!(evaluate(&firewall, Direction::Out, SYN), Action::Allow);
                assert_eq!(evaluate(&firewall, Direction::In, flags), Action::Allow);
                config.rules.clear();
                firewall.update(config);
                if flags & FIN != 0 {
                    assert_eq!(
                        evaluate(&firewall, Direction::Out, FIN | ACK),
                        Action::Allow
                    );
                    assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Allow);
                    advance(TCP_CLOSING_TIMEOUT).await;
                }
                assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Deny);
            }
        }

        #[test]
        fn an_explicitly_denied_inbound_reset_cannot_remove_tracking() {
            let firewall = firewall();
            assert_eq!(evaluate(&firewall, Direction::Out, SYN), Action::Allow);
            let mut config = (*firewall.get_config()).clone();
            config.rules.push(inbound_rule(Action::Deny));
            firewall.update(config.clone());
            assert_eq!(evaluate(&firewall, Direction::In, RST | ACK), Action::Deny);
            config.rules.clear();
            firewall.update(config);
            assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Allow);
        }

        #[tokio::test(start_paused = true)]
        async fn a_new_outbound_handshake_reuses_the_tuple_with_fresh_tracking() {
            for flags in [SYN, SYN | ACK] {
                let firewall = firewall();
                assert_eq!(evaluate(&firewall, Direction::Out, SYN), Action::Allow);
                assert_eq!(
                    evaluate(&firewall, Direction::Out, FIN | ACK),
                    Action::Allow
                );
                assert_eq!(evaluate(&firewall, Direction::In, FIN | ACK), Action::Allow);
                advance(TCP_CLOSING_TIMEOUT).await;
                assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Deny);
                assert_eq!(evaluate(&firewall, Direction::Out, flags), Action::Allow);
                assert_eq!(evaluate(&firewall, Direction::In, SYN | ACK), Action::Allow);
                advance(TCP_CLOSING_TIMEOUT).await;
                assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Allow);
            }
        }

        #[tokio::test(start_paused = true)]
        async fn eviction_releases_closed_state_and_preserves_outbound_midstream_tracking() {
            let firewall = firewall();
            let token = CancellationToken::new();
            firewall.clone().spawn_evictor(token.clone());
            tokio::task::yield_now().await;
            assert_eq!(evaluate(&firewall, Direction::Out, SYN), Action::Allow);
            assert_eq!(
                evaluate(&firewall, Direction::Out, FIN | ACK),
                Action::Allow
            );
            assert_eq!(evaluate(&firewall, Direction::In, FIN | ACK), Action::Allow);
            advance(Duration::from_secs(60)).await;
            tokio::task::yield_now().await;
            assert!(
                firewall.conntrack.is_empty(),
                "the evictor releases closed entries"
            );
            assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Deny);
            // Existing policy permits resuming an idle outbound flow without a new SYN.
            assert_eq!(evaluate(&firewall, Direction::Out, ACK), Action::Allow);
            assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Allow);
            token.cancel();
        }

        #[tokio::test(start_paused = true)]
        async fn exit_replies_follow_tcp_close_and_reset_tracking() {
            let local = Ipv4Addr::new(192, 0, 2, 1);
            let remote = Ipv4Addr::new(203, 0, 113, 1);
            for reset in [false, true] {
                let firewall = firewall();
                let outbound = tcp_pkt(local, 50000, remote, 443, SYN);
                let reply = |flags| tcp_pkt(remote, 443, local, 50000, flags);
                assert!(!firewall.admits_reply(&reply(SYN)));
                assert_eq!(
                    firewall.evaluate_packet(Direction::Out, &outbound, &test_id(2), |_| false),
                    Action::Allow
                );
                assert!(firewall.admits_reply(&reply(SYN | ACK)));
                let fin = tcp_pkt(local, 50000, remote, 443, FIN | ACK);
                assert_eq!(
                    firewall.evaluate_packet(Direction::Out, &fin, &test_id(2), |_| false),
                    Action::Allow
                );
                advance(TCP_CLOSING_TIMEOUT).await;
                assert!(
                    firewall.admits_reply(&reply(ACK)),
                    "half-close permits replies"
                );
                if reset {
                    assert!(firewall.admits_reply(&reply(RST | ACK)));
                } else {
                    assert!(firewall.admits_reply(&reply(FIN | ACK)));
                    assert!(!firewall.admits_reply(&reply(SYN)));
                    advance(TCP_CLOSING_TIMEOUT).await;
                }
                assert!(
                    !firewall.admits_reply(&reply(ACK)),
                    "closed flows reject replies"
                );
            }
        }

        #[tokio::test(start_paused = true)]
        async fn an_answered_flow_survives_a_long_idle_period() {
            let firewall = firewall();
            assert_eq!(evaluate(&firewall, Direction::Out, SYN), Action::Allow);
            assert_eq!(evaluate(&firewall, Direction::In, SYN | ACK), Action::Allow);
            for _ in 0..2 {
                advance(Duration::from_secs(2 * 60 * 60)).await;
                assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Allow);
            }
            advance(Duration::from_secs(124 * 60)).await;
            assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Deny);
        }

        #[tokio::test(start_paused = true)]
        async fn an_unanswered_flow_expires_after_five_minutes() {
            let firewall = firewall();
            assert_eq!(evaluate(&firewall, Direction::Out, SYN), Action::Allow);
            advance(Duration::from_secs(300)).await;
            assert_eq!(evaluate(&firewall, Direction::In, SYN | ACK), Action::Deny);
        }

        #[tokio::test(start_paused = true)]
        async fn a_full_table_pushes_out_unanswered_flows_first() {
            let firewall = firewall();
            assert_eq!(evaluate(&firewall, Direction::Out, SYN), Action::Allow);
            assert_eq!(evaluate(&firewall, Direction::In, SYN | ACK), Action::Allow);
            let local = Ipv4Addr::new(192, 0, 2, 1);
            for n in 0..MAX_FLOWS as u32 + 100 {
                let remote = Ipv4Addr::from(0x0a00_0000 + n);
                let packet = tcp_pkt(local, 50000, remote, 443, SYN);
                firewall.evaluate_packet(Direction::Out, &packet, &test_id(2), |_| false);
            }
            assert!(firewall.conntrack.len() <= MAX_FLOWS);
            assert_eq!(evaluate(&firewall, Direction::In, ACK), Action::Allow);
        }

        #[test]
        fn an_icmp_error_is_admitted_only_for_a_flow_this_host_opened() {
            // A port unreachable from `router` that quotes a UDP datagram from `src`.
            fn unreachable(router: [u8; 4], to: [u8; 4], src: [u8; 4], port: u8) -> Vec<u8> {
                let mut p = vec![0u8; 56];
                (p[0], p[9], p[20], p[21]) = (0x45, 1, 3, 3);
                p[12..16].copy_from_slice(&router);
                p[16..20].copy_from_slice(&to);
                (p[28], p[37]) = (0x45, 17);
                p[40..44].copy_from_slice(&src);
                p[44..48].copy_from_slice(&[192, 0, 2, 2]);
                (p[48], p[49], p[51]) = (0xc3, 0x50, port);
                p
            }

            let firewall = firewall();
            let (local, router) = ([192, 0, 2, 1], [192, 0, 2, 9]);
            let out = udp_pkt(local.into(), 50000, [192, 0, 2, 2].into(), 53);
            firewall.evaluate_packet(Direction::Out, &out, &test_id(2), |_| false);
            let admits =
                |packet: &[u8]| firewall.admits_error(&parse_packet_info(packet).unwrap(), packet);

            assert!(admits(&unreachable(router, local, local, 53)));
            assert!(
                !admits(&unreachable(router, local, local, 54)),
                "no such flow"
            );
            assert!(
                !admits(&unreachable(router, router, local, 53)),
                "not sent to the host that opened the flow"
            );
            assert!(
                !admits(&unreachable(router, local, local, 53)[..40]),
                "truncated"
            );
        }
    }
}
