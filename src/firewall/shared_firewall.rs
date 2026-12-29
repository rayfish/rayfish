//! A packet is judged against one immutable snapshot of the rules, so an edit
//! never applies to half a decision.

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwap;
use dashmap::mapref::entry::Entry;
use iroh::EndpointId;
use ray_proto::{Action, Direction, Protocol};
use tokio::runtime::RuntimeFlavor;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::config::{FirewallConfig, FirewallRule, PeerFilter, RuleOrigin, ssh_passthrough_rule};
use super::conntrack::{Flow, FlowState, MAX_FLOWS};
use super::packet::{
    PacketInfo, is_icmp, is_icmp_echo_reply, is_icmp_echo_request, parse_packet_info,
};
use crate::exit_node::ipv4;
use crate::peers::FastDashMap;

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
    pub(super) fn match_rule<'c>(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::Action::{Allow, Deny};
    use crate::firewall::Direction::{In, Out};
    use crate::firewall::Protocol::{Tcp, Udp};
    use crate::firewall::config::{
        FirewallConfig, FirewallRule, PeerFilter, PortRange, RuleOrigin,
    };
    use crate::firewall::conntrack::{MAX_FLOWS, TCP_CLOSING_TIMEOUT, TCP_FLOW_TIMEOUT};
    use crate::firewall::packet::{IPV6_FRAGMENT, PacketInfo, parse_packet_info};
    use crate::firewall::testing::{SYN, config, ipv6_tcp, probe, rule, tcp_rule, test_id};
    use ray_proto::{Action, Direction, Protocol};
    use std::net::{Ipv4Addr, Ipv6Addr};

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
