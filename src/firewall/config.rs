//! The first matching rule decides, and a configuration without rules falls
//! back to its default action for that direction.

use std::path::PathBuf;

use anyhow::{Context, Result};
use iroh::EndpointId;
use ray_proto::ipc::MachineHostname;
use ray_proto::{Action, Direction, Protocol};
use serde::{Deserialize, Serialize};

use super::packet::PacketInfo;
use super::suggestions::suggestion_rank;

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
    pub(super) fn rejects_denied(&self, info: &PacketInfo) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::Action::{Allow, Deny};
    use crate::firewall::Direction::In;
    use crate::firewall::Protocol::{Icmp, Tcp};
    use crate::firewall::shared_firewall::{DecidedBy, SharedFirewall};
    use crate::firewall::testing::{config, probe, rule, tcp_rule, test_id};
    use ray_proto::{Action, Direction, Protocol};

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
}
