//! Plain-English formatting and grouping for firewall rules in CLI output.
//!
//! Shared by `ray firewall show`, `ray firewall pending` (both the interactive
//! picker and piped output), and `ray firewall test` so every view describes
//! rules in the same readable form.

use std::collections::BTreeSet;

use ray_proto::{
    firewall::{Action, Direction, Protocol},
    ipc::FirewallRuleView,
};

use super::{layout, style};

/// Maximum concrete peer names shown inline in a collapsed summary before
/// trailing peers fold into `and N others`.
const MAX_SUMMARY_PEERS: usize = 5;

/// Paired plain and ANSI-styled text so callers can compute visible widths
/// without stripping escape sequences.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StyledText {
    pub plain: String,
    pub styled: String,
}

impl StyledText {
    pub fn push_plain(&mut self, s: &str) {
        self.plain.push_str(s);
        self.styled.push_str(s);
    }

    pub fn push_bold(&mut self, s: &str) {
        let safe = style::printable(s);
        self.plain.push_str(&safe);
        self.styled.push_str(&style::bold(&safe));
    }

    pub fn push_faint(&mut self, s: &str) {
        let safe = style::printable(s);
        self.plain.push_str(&safe);
        self.styled.push_str(&style::faint(&safe));
    }

    pub fn push_action(&mut self, action: Action) {
        let word = action.to_string();
        self.plain.push_str(&word);
        self.styled.push_str(&style_action(action, &word));
    }

    pub fn into_cell(self) -> layout::Cell {
        layout::Cell::new(self.plain, self.styled)
    }
}

/// How a rule's peer selector should be presented to a human.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerDisplay {
    /// Matches every peer in scope (`"any"` or `"*"`).
    All,
    /// Matches every peer except the listed hostnames (`"any except a,b"`).
    AllExcept(Vec<String>),
    /// Resolved against the daemon roster or local aliases, keeping the short id.
    Named { name: String, id: String },
    /// Lookup ran against the daemon roster, but no matching peer or alias exists.
    Unknown { id: String },
    /// Raw peer string (used when daemon status was not fetched).
    Raw(String),
}

impl PeerDisplay {
    /// Classify a rule's raw `peer` string alongside an optional resolved name.
    ///
    /// Pass `Some(name)` when a roster/alias lookup ran (with `name == raw_peer`
    /// indicating the lookup found no match) and `None` when no lookup ran.
    pub fn from_resolved(raw_peer: &str, resolved: Option<&str>) -> Self {
        if raw_peer == "any" || raw_peer == "*" {
            return Self::All;
        }
        if let Some(rest) = raw_peer.strip_prefix("any except ") {
            let excluded = rest
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            return Self::AllExcept(excluded);
        }
        match resolved {
            Some(name) if name != raw_peer => Self::Named {
                name: name.to_string(),
                id: raw_peer.to_string(),
            },
            Some(_) => Self::Unknown {
                id: raw_peer.to_string(),
            },
            None => Self::Raw(raw_peer.to_string()),
        }
    }
}

/// Styled `allow` (green) or `deny` (red) cell for aligned columns.
pub fn action_cell(action: Action) -> layout::Cell {
    let word = action.to_string();
    let styled = style_action(action, &word);
    layout::Cell::new(word, styled)
}

/// Aligned plain-English cells for one rule (without its leading action verb):
/// `[protocol, (optional) port, direction+peer, network]`.
///
/// Pass `include_port = rules.iter().any(|r| r.protocol != Protocol::Icmp)` so
/// ICMP rows align with TCP/UDP/Any rows while an all-ICMP list skips the empty
/// port column.
pub fn describe_rule_cells(
    rule: &FirewallRuleView,
    peer: &PeerDisplay,
    include_port: bool,
) -> Vec<layout::Cell> {
    let mut proto = StyledText::default();
    push_protocol(&mut proto, rule.protocol);

    let mut who = StyledText::default();
    push_direction_word(&mut who, rule.direction);
    who.push_plain(" ");
    push_peer(&mut who, peer);

    let mut net = StyledText::default();
    push_network_phrase(&mut net, &rule.network);

    let mut cells = Vec::with_capacity(if include_port { 4 } else { 3 });
    cells.push(proto.into_cell());
    if include_port {
        let mut port = StyledText::default();
        if rule.protocol != Protocol::Icmp {
            port.push_plain("on ");
            push_ports(&mut port, &[rule.port.as_str()]);
        }
        cells.push(port.into_cell());
    }
    cells.push(who.into_cell());
    cells.push(net.into_cell());
    cells
}

/// Plain-English description of a rule without its leading action verb:
/// `tcp traffic on port 22 from build-box (1122334455) in work`.
pub fn describe_rule_body(rule: &FirewallRuleView, peer: &PeerDisplay) -> StyledText {
    let mut out = StyledText::default();
    push_traffic(&mut out, rule.protocol, &[rule.port.as_str()]);
    push_direction(&mut out, rule.direction);
    push_peer(&mut out, peer);
    push_network(&mut out, &rule.network);
    out
}

/// Plain-English sentence for a single rule, including its action verb.
pub fn describe_rule(rule: &FirewallRuleView, peer: &PeerDisplay) -> StyledText {
    let mut out = StyledText::default();
    out.push_action(rule.action);
    out.push_plain(" ");
    let body = describe_rule_body(rule, peer);
    out.plain.push_str(&body.plain);
    out.styled.push_str(&body.styled);
    out
}

/// Collapse rules that share traffic/peer structure into concise plain-English
/// sentences, preserving first-seen order.
///
/// Pass 1 merges ports for rules with the same `(direction, action, protocol,
/// peer, network)`. Pass 2 merges concrete peers that share the exact same
/// `(direction, action, protocol, port set, network)`. Wildcard (`All`) and
/// exclusion (`AllExcept`) rules never merge with concrete peers so the wording
/// stays unambiguous.
pub fn summarize_rules(rules: &[FirewallRuleView], peers: &[PeerDisplay]) -> Vec<StyledText> {
    struct PerPeer<'a> {
        direction: Direction,
        action: Action,
        protocol: Protocol,
        network: &'a str,
        raw_peer: &'a str,
        peer: PeerDisplay,
        ports: Vec<&'a str>,
        any_port: bool,
    }

    let mut per_peer: Vec<PerPeer<'_>> = Vec::new();
    for (i, rule) in rules.iter().enumerate() {
        let peer = peers
            .get(i)
            .cloned()
            .unwrap_or_else(|| PeerDisplay::from_resolved(&rule.peer, None));
        let wildcard = rule.protocol == Protocol::Icmp || is_any_port(&rule.port);
        if let Some(entry) = per_peer.iter_mut().find(|e| {
            e.direction == rule.direction
                && e.action == rule.action
                && e.protocol == rule.protocol
                && e.network == rule.network
                && e.raw_peer == rule.peer
        }) {
            if wildcard {
                entry.any_port = true;
                entry.ports.clear();
            } else if !entry.any_port && !entry.ports.contains(&rule.port.as_str()) {
                entry.ports.push(rule.port.as_str());
            }
        } else {
            per_peer.push(PerPeer {
                direction: rule.direction,
                action: rule.action,
                protocol: rule.protocol,
                network: &rule.network,
                raw_peer: &rule.peer,
                peer,
                ports: if wildcard {
                    Vec::new()
                } else {
                    vec![rule.port.as_str()]
                },
                any_port: wildcard,
            });
        }
    }

    #[derive(PartialEq, Eq)]
    enum PeerBucket {
        All,
        AllExcept(Vec<String>),
        Concrete,
    }

    struct Group<'a> {
        direction: Direction,
        action: Action,
        protocol: Protocol,
        network: &'a str,
        ports: Vec<&'a str>,
        port_key: BTreeSet<&'a str>,
        any_port: bool,
        bucket: PeerBucket,
        concrete_names: Vec<String>,
    }

    let mut groups: Vec<Group<'_>> = Vec::new();
    for entry in per_peer {
        let port_key: BTreeSet<&str> = if entry.any_port {
            BTreeSet::new()
        } else {
            entry.ports.iter().copied().collect()
        };
        let bucket = match &entry.peer {
            PeerDisplay::All => PeerBucket::All,
            PeerDisplay::AllExcept(hosts) => PeerBucket::AllExcept(hosts.clone()),
            PeerDisplay::Named { .. } | PeerDisplay::Unknown { .. } | PeerDisplay::Raw(_) => {
                PeerBucket::Concrete
            }
        };
        if let Some(group) = groups.iter_mut().find(|g| {
            g.direction == entry.direction
                && g.action == entry.action
                && g.protocol == entry.protocol
                && g.network == entry.network
                && g.any_port == entry.any_port
                && g.port_key == port_key
                && g.bucket == bucket
        }) {
            push_summary_peer_names(&mut group.concrete_names, &entry.peer);
        } else {
            let mut concrete_names = Vec::new();
            push_summary_peer_names(&mut concrete_names, &entry.peer);
            groups.push(Group {
                direction: entry.direction,
                action: entry.action,
                protocol: entry.protocol,
                network: entry.network,
                ports: entry.ports,
                port_key,
                any_port: entry.any_port,
                bucket,
                concrete_names,
            });
        }
    }

    groups
        .into_iter()
        .map(|g| {
            let mut out = StyledText::default();
            out.push_action(g.action);
            out.push_plain(" ");
            if g.any_port {
                push_traffic(&mut out, g.protocol, &["*"]);
            } else {
                push_traffic(&mut out, g.protocol, &g.ports);
            }
            push_direction(&mut out, g.direction);
            match &g.bucket {
                PeerBucket::All => out.push_bold("all peers"),
                PeerBucket::AllExcept(hosts) => {
                    out.push_bold("all peers");
                    if !hosts.is_empty() {
                        out.push_plain(" except ");
                        push_name_list(&mut out, hosts, None);
                    }
                }
                PeerBucket::Concrete => {
                    push_name_list(&mut out, &g.concrete_names, Some(MAX_SUMMARY_PEERS));
                }
            }
            push_network(&mut out, g.network);
            out
        })
        .collect()
}

fn push_summary_peer_names(dest: &mut Vec<String>, peer: &PeerDisplay) {
    match peer {
        PeerDisplay::Named { name, .. } => {
            // `firewall_peer_name` joins multi-device user grants with `", "`.
            // Splitting and deduplicating avoids repeating a device when both a
            // user identity rule and a per-device rule appear in the same batch.
            for part in name.split(", ").map(str::trim).filter(|s| !s.is_empty()) {
                if !dest.iter().any(|existing| existing == part) {
                    dest.push(part.to_string());
                }
            }
        }
        PeerDisplay::Unknown { id } | PeerDisplay::Raw(id) => {
            if !dest.iter().any(|existing| existing == id) {
                dest.push(id.clone());
            }
        }
        PeerDisplay::All | PeerDisplay::AllExcept(_) => {}
    }
}

fn style_action(action: Action, word: &str) -> String {
    if action.is_deny() {
        style::red(word)
    } else {
        style::green(word)
    }
}

fn is_any_port(port: &str) -> bool {
    port == "*" || port == "0-65535"
}

fn push_protocol(out: &mut StyledText, protocol: Protocol) {
    match protocol {
        Protocol::Icmp => {
            out.push_bold("icmp");
            out.push_plain(" traffic");
        }
        Protocol::Any => {
            out.push_bold("any");
            out.push_plain(" protocol");
        }
        Protocol::Tcp | Protocol::Udp => {
            out.push_bold(&protocol.to_string());
            out.push_plain(" traffic");
        }
    }
}

fn push_traffic(out: &mut StyledText, protocol: Protocol, ports: &[&str]) {
    push_protocol(out, protocol);
    if protocol != Protocol::Icmp {
        out.push_plain(" on ");
        push_ports(out, ports);
    }
}

fn push_ports(out: &mut StyledText, ports: &[&str]) {
    if ports.is_empty() || ports.iter().any(|p| is_any_port(p)) {
        out.push_bold("any");
        out.push_plain(" port");
    } else if ports.len() == 1 && !ports[0].contains('-') {
        out.push_plain("port ");
        out.push_bold(ports[0]);
    } else {
        out.push_plain("ports ");
        for (i, port) in ports.iter().enumerate() {
            if i > 0 {
                out.push_plain(", ");
            }
            out.push_bold(port);
        }
    }
}

fn push_direction_word(out: &mut StyledText, direction: Direction) {
    match direction {
        Direction::In => out.push_plain("from"),
        Direction::Out => out.push_plain("to"),
    }
}

fn push_direction(out: &mut StyledText, direction: Direction) {
    out.push_plain(" ");
    push_direction_word(out, direction);
    out.push_plain(" ");
}

fn push_peer(out: &mut StyledText, peer: &PeerDisplay) {
    match peer {
        PeerDisplay::All => out.push_bold("all peers"),
        PeerDisplay::AllExcept(hosts) => {
            out.push_bold("all peers");
            if !hosts.is_empty() {
                out.push_plain(" except ");
                push_name_list(out, hosts, None);
            }
        }
        PeerDisplay::Named { name, id } => {
            out.push_bold(name);
            out.push_plain(" ");
            out.push_faint(&format!("({id})"));
        }
        PeerDisplay::Unknown { id } => {
            out.push_plain("unknown peer ");
            out.push_faint(&format!("({id})"));
        }
        PeerDisplay::Raw(id) => out.push_bold(id),
    }
}

fn push_network_phrase(out: &mut StyledText, network: &str) {
    if network == "any" || network == "*" {
        out.push_plain("across ");
        out.push_bold("all networks");
    } else {
        out.push_plain("in ");
        out.push_bold(network);
    }
}

fn push_network(out: &mut StyledText, network: &str) {
    out.push_plain(" ");
    push_network_phrase(out, network);
}

fn push_name_list(out: &mut StyledText, names: &[String], max_shown: Option<usize>) {
    if names.is_empty() {
        return;
    }
    if let Some(cap) = max_shown
        && names.len() > cap
        && cap >= 2
    {
        let shown = cap - 1;
        let rest = names.len() - shown;
        for (i, name) in names[..shown].iter().enumerate() {
            if i > 0 {
                out.push_plain(", ");
            }
            out.push_bold(name);
        }
        out.push_plain(" and ");
        out.push_bold(&format!("{rest} others"));
        return;
    }
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            if i + 1 == names.len() {
                out.push_plain(" and ");
            } else {
                out.push_plain(", ");
            }
        }
        out.push_bold(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(
        direction: Direction,
        action: Action,
        protocol: Protocol,
        port: &str,
        peer: &str,
        network: &str,
    ) -> FirewallRuleView {
        FirewallRuleView {
            direction,
            action,
            protocol,
            port: port.to_string(),
            peer: peer.to_string(),
            network: network.to_string(),
            suggested_by: None,
        }
    }

    #[test]
    fn describes_single_rules_in_plain_english() {
        let r = rule(
            Direction::In,
            Action::Allow,
            Protocol::Any,
            "*",
            "any",
            "team",
        );
        assert_eq!(
            describe_rule(&r, &PeerDisplay::from_resolved(&r.peer, Some("any"))).plain,
            "allow any protocol on any port from all peers in team"
        );

        let r = rule(
            Direction::In,
            Action::Allow,
            Protocol::Any,
            "0-65535",
            "any",
            "home",
        );
        assert_eq!(
            describe_rule(&r, &PeerDisplay::from_resolved(&r.peer, Some("any"))).plain,
            "allow any protocol on any port from all peers in home"
        );

        let r = rule(
            Direction::In,
            Action::Allow,
            Protocol::Tcp,
            "4000-4004",
            "abcd1234ef",
            "staging",
        );
        assert_eq!(
            describe_rule(&r, &PeerDisplay::from_resolved(&r.peer, Some("abcd1234ef"))).plain,
            "allow tcp traffic on ports 4000-4004 from unknown peer (abcd1234ef) in staging"
        );

        let r = rule(
            Direction::In,
            Action::Allow,
            Protocol::Tcp,
            "22",
            "1122334455",
            "work",
        );
        assert_eq!(
            describe_rule(&r, &PeerDisplay::from_resolved(&r.peer, Some("build-box"))).plain,
            "allow tcp traffic on port 22 from build-box (1122334455) in work"
        );

        let r = rule(
            Direction::Out,
            Action::Deny,
            Protocol::Icmp,
            "*",
            "any except gpu-box,build-box",
            "any",
        );
        assert_eq!(
            describe_rule(&r, &PeerDisplay::from_resolved(&r.peer, Some(&r.peer))).plain,
            "deny icmp traffic to all peers except gpu-box and build-box across all networks"
        );
    }

    #[test]
    fn summarizes_shared_ports_and_peers() {
        let rules = [
            rule(
                Direction::In,
                Action::Allow,
                Protocol::Tcp,
                "8080",
                "aaa",
                "team",
            ),
            rule(
                Direction::In,
                Action::Allow,
                Protocol::Tcp,
                "1234",
                "aaa",
                "team",
            ),
            rule(
                Direction::In,
                Action::Allow,
                Protocol::Tcp,
                "1234",
                "bbb",
                "team",
            ),
            rule(
                Direction::In,
                Action::Allow,
                Protocol::Tcp,
                "8080",
                "bbb",
                "team",
            ),
        ];
        let peers = [
            PeerDisplay::from_resolved("aaa", Some("userA")),
            PeerDisplay::from_resolved("aaa", Some("userA")),
            PeerDisplay::from_resolved("bbb", Some("userB")),
            PeerDisplay::from_resolved("bbb", Some("userB")),
        ];
        let summary = summarize_rules(&rules, &peers);
        assert_eq!(summary.len(), 1);
        assert_eq!(
            summary[0].plain,
            "allow tcp traffic on ports 8080, 1234 from userA and userB in team"
        );
    }

    #[test]
    fn summary_deduplicates_multi_device_user_grants_and_caps_long_lists() {
        let rules = [
            rule(
                Direction::In,
                Action::Allow,
                Protocol::Any,
                "*",
                "id1",
                "team",
            ),
            rule(
                Direction::In,
                Action::Allow,
                Protocol::Any,
                "*",
                "id2",
                "team",
            ),
            rule(
                Direction::In,
                Action::Allow,
                Protocol::Any,
                "*",
                "id3",
                "team",
            ),
        ];
        let peers = [
            PeerDisplay::from_resolved("id1", Some("laptop, phone, tablet")),
            PeerDisplay::from_resolved("id2", Some("phone")),
            PeerDisplay::from_resolved("id3", Some("tablet")),
        ];
        let summary = summarize_rules(&rules, &peers);
        assert_eq!(summary.len(), 1);
        assert_eq!(
            summary[0].plain,
            "allow any protocol on any port from laptop, phone and tablet in team"
        );

        let many_rules: Vec<_> = (1..=7)
            .map(|i| {
                rule(
                    Direction::In,
                    Action::Allow,
                    Protocol::Tcp,
                    "22",
                    &format!("id{i}"),
                    "team",
                )
            })
            .collect();
        let many_peers: Vec<_> = (1..=7)
            .map(|i| PeerDisplay::from_resolved(&format!("id{i}"), Some(&format!("host{i}"))))
            .collect();
        let summary = summarize_rules(&many_rules, &many_peers);
        assert_eq!(summary.len(), 1);
        assert_eq!(
            summary[0].plain,
            "allow tcp traffic on port 22 from host1, host2, host3, host4 and 3 others in team"
        );
    }

    #[test]
    fn summary_keeps_all_and_except_separate_from_concrete_peers() {
        let rules = [
            rule(
                Direction::In,
                Action::Allow,
                Protocol::Tcp,
                "22",
                "any",
                "team",
            ),
            rule(
                Direction::In,
                Action::Allow,
                Protocol::Tcp,
                "22",
                "id1",
                "team",
            ),
            rule(
                Direction::In,
                Action::Allow,
                Protocol::Tcp,
                "22",
                "any except build-box",
                "team",
            ),
        ];
        let peers = [
            PeerDisplay::from_resolved("any", Some("any")),
            PeerDisplay::from_resolved("id1", Some("gpu-box")),
            PeerDisplay::from_resolved("any except build-box", Some("any except build-box")),
        ];
        let summary = summarize_rules(&rules, &peers);
        assert_eq!(summary.len(), 3);
        assert_eq!(
            summary[0].plain,
            "allow tcp traffic on port 22 from all peers in team"
        );
        assert_eq!(
            summary[1].plain,
            "allow tcp traffic on port 22 from gpu-box in team"
        );
        assert_eq!(
            summary[2].plain,
            "allow tcp traffic on port 22 from all peers except build-box in team"
        );
    }
}
