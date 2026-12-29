//! While the firewall is on, the first rule that matches a packet decides;
//! connection tracking and the default apply only when no rule matches.
//!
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

mod config;
mod conntrack;
mod packet;
mod rule_spec;
mod rule_view;
mod shared_firewall;
mod suggestions;
#[cfg(test)]
pub(crate) mod testing;

pub(crate) use packet::IPV6_FRAGMENT;
#[cfg(any(target_os = "android", target_os = "ios", test))]
pub(crate) use packet::is_icmp_echo_reply;
pub use packet::{
    FragmentKey, IPV6_EXTENSION_HEADERS, Ipv6Fragment, PacketInfo, is_link_scoped_v6,
    parse_ipv6_fragment, parse_packet_info,
};
// Direction / Protocol / Action live in `ray-proto` so the IPC layer carries them
// typed (not stringified); re-exported here so the daemon keeps its original
// `firewall::Action` paths.
pub use config::{
    FirewallConfig, FirewallRule, PeerFilter, PortRange, RuleOrigin, default_icmp_rule,
    firewall_path, load_firewall, same_selector, save_firewall, ssh_passthrough_rule,
};
pub use ray_proto::{Action, Direction, Protocol};
pub use rule_spec::{
    parse_excluded_peer_terms, parse_excluded_peers, parse_port_list, parse_port_range,
    parse_probe, parse_spec_token, probe_packet, validate_spec_list,
};
pub use rule_view::{rule_view, rule_views};
pub use shared_firewall::{DecidedBy, PeerIds, SharedFirewall, Verdict};
pub use suggestions::materialize_suggestions;
pub(crate) use suggestions::materialize_suggestions_with_exclusion_resolver;
