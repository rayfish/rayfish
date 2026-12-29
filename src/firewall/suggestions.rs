//! A suggested rule only reaches the firewall for peers the signed roster
//! resolves, and never replaces a rule the user wrote.

use iroh::EndpointId;
use ray_proto::{Action, Direction, Protocol, SuggestedFirewall};

use super::config::{FirewallRule, PeerFilter, RuleOrigin};
use super::rule_spec::{parse_excluded_peers, parse_spec_token, portless_protocol};

/// Where a suggested rule goes among the rules of its network. The first match
/// wins, so the more specific rule goes first: one that names a peer, then one
/// for all peers except some, then one for any peer. At the same level the rule
/// for fewer ports goes first, and on equal terms a deny. So these all work:
/// "allow bob, deny everyone else", "allow everyone, deny eve", and "allow port
/// 22, deny the rest".
pub(super) fn suggestion_rank(rule: &FirewallRule) -> (u8, u32, bool) {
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

/// [`materialize_suggestions_with_exclusion_resolver`] with one resolver for both
/// uses, for tests without paired devices.
pub fn materialize_suggestions(
    net: &str,
    my_hostname: &str,
    suggestions: &SuggestedFirewall,
    resolve: &dyn Fn(&str) -> Option<EndpointId>,
) -> Vec<FirewallRule> {
    materialize_suggestions_with_exclusion_resolver(net, my_hostname, suggestions, resolve, resolve)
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
///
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::Action::{Allow, Deny};
    use crate::firewall::Direction::In;
    use crate::firewall::Protocol::{Icmp, Tcp};
    use crate::firewall::config::{FirewallConfig, FirewallRule, PeerFilter, RuleOrigin};
    use crate::firewall::rule_view::rule_view;
    use crate::firewall::shared_firewall::SharedFirewall;
    use crate::firewall::testing::{config, probe, test_id};
    use ray_proto::{Action, Direction, HostSuggestions, Protocol, SuggestedFirewall};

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
}
