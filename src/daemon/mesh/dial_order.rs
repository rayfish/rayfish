//! Every choice here depends only on its arguments, so the same roster always
//! gives the same dial order.
//!
//! Pure decision helpers for the join/gossip paths: coordinator dial order,
//! gossip targets, and connection-path classification.

use super::super::*;

/// Compute the order in which a joiner should dial coordinators.
/// Returns the minter first (if present and not `me`), then every other
/// `is_coordinator` member except `me`, de-duplicated, preserving order.
/// Consumed by the join dial-fallback loop.
pub(crate) fn coordinator_dial_order(
    minter: EndpointId,
    members: &MemberList,
    me: EndpointId,
) -> Vec<EndpointId> {
    let mut order = Vec::new();
    let is_coord = |id: EndpointId| members.iter().any(|m| m.identity == id && m.is_coordinator);
    if minter != me && is_coord(minter) {
        order.push(minter);
    }
    for m in members {
        if m.is_coordinator && m.identity != me && !order.contains(&m.identity) {
            order.push(m.identity);
        }
    }
    order
}

/// The coordinator a fresh join was told to dial, from an invite or pairing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JoinCoordinator {
    /// Dial it first, then the roster's other coordinators. It is tried even
    /// when the fetched roster does not flag it, so a stale roster cannot
    /// strand an invite or pairing join.
    Preferred(EndpointId),
    /// Dial only it, and only when the signed roster flags it a coordinator.
    /// A controller's delegated join uses this: falling through to the
    /// network's other coordinators would let a controller that holds some
    /// network's invite secret enroll the machine in a network it does not run.
    Required(EndpointId),
}

impl JoinCoordinator {
    pub(crate) fn id(self) -> EndpointId {
        match self {
            Self::Preferred(id) | Self::Required(id) => id,
        }
    }
}

/// The coordinators a fresh join dials, in order. Errors when there is no one
/// to dial, or when a required coordinator is not one in the signed roster.
pub(crate) fn fresh_join_dial_order(
    coordinator: Option<JoinCoordinator>,
    members: &MemberList,
    me: EndpointId,
) -> Result<Vec<EndpointId>> {
    let order = match coordinator {
        Some(JoinCoordinator::Required(required)) => {
            anyhow::ensure!(
                required != me
                    && members
                        .iter()
                        .any(|m| m.identity == required && m.is_coordinator),
                "{} is not a coordinator of this network",
                required.fmt_short()
            );
            vec![required]
        }
        Some(JoinCoordinator::Preferred(preferred)) => {
            let mut order = coordinator_dial_order(preferred, members, me);
            if preferred != me && !order.contains(&preferred) {
                order.insert(0, preferred);
            }
            order
        }
        // No minter: every roster coordinator but us, in roster order.
        None => coordinator_dial_order(me, members, me),
    };
    anyhow::ensure!(!order.is_empty(), "no coordinator found in network record");
    Ok(order)
}

/// Pick the peers to gossip single-use invite state to: every other
/// `is_coordinator` member, excluding ourselves. Only coordinators (network-key
/// holders) can admit, so only they need the shared invite ledger; a
/// non-coordinator is never a target.
pub(crate) fn gossip_targets(members: &MemberList, me: EndpointId) -> Vec<EndpointId> {
    members
        .iter()
        .filter(|m| m.is_coordinator && m.identity != me)
        .map(|m| m.identity)
        .collect()
}

/// Pick which connection path to report in `ray status`. Prefers the path iroh
/// has selected; otherwise falls back to the best concrete path so a live
/// connection never renders as `Unknown` (`?`). Priority Direct > Relay > Tor.
/// Returns the index into `classes`, or `None` only when there are no paths.
pub(crate) fn choose_path_index(classes: &[(ipc::ConnType, bool)]) -> Option<usize> {
    if let Some(i) = classes.iter().position(|(_, selected)| *selected) {
        return Some(i);
    }
    for want in [
        ipc::ConnType::Direct,
        ipc::ConnType::Relay,
        ipc::ConnType::Tor,
    ] {
        if let Some(i) = classes.iter().position(|(ct, _)| *ct == want) {
            return Some(i);
        }
    }
    // A path with no IP/relay/custom classification (none today) or, really,
    // only reached when `classes` is empty.
    (!classes.is_empty()).then_some(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::{Member, test_id};

    #[test]
    fn dial_order_puts_minter_first_then_other_coordinators() {
        let (a, b, c, me) = (test_id(1), test_id(2), test_id(3), test_id(9));
        let mk = |id, coord| Member {
            is_coordinator: coord,
            ..Member::for_test(id)
        };
        let members = MemberList::from(vec![mk(a, true), mk(b, true), mk(c, false), mk(me, true)]);
        // minter = b: b first, then the other coordinator a, never c (not coord), never me.
        assert_eq!(super::coordinator_dial_order(b, &members, me), vec![b, a]);
    }

    #[test]
    fn dial_order_edge_cases() {
        let (a, b, me) = (test_id(1), test_id(2), test_id(9));
        let mk = |id, coord| Member {
            is_coordinator: coord,
            ..Member::for_test(id)
        };

        // No coordinators in the roster ⇒ empty order (caller bails).
        let none_coord = MemberList::from(vec![mk(a, false), mk(b, false)]);
        assert!(super::coordinator_dial_order(a, &none_coord, me).is_empty());

        // Minter == me (the no-invite case where we pass our own id): we are
        // filtered out, leaving just the other coordinators.
        let members = MemberList::from(vec![mk(a, true), mk(me, true)]);
        assert_eq!(super::coordinator_dial_order(me, &members, me), vec![a]);

        // Minter isn't a coordinator in the blob: it is not promoted to the
        // front, but real coordinators still get dialed.
        let members = MemberList::from(vec![mk(a, true), mk(b, false)]);
        assert_eq!(super::coordinator_dial_order(b, &members, me), vec![a]);

        // Minter is a coordinator AND also appears in the member scan: listed
        // once (front), no duplicate.
        let members = MemberList::from(vec![mk(a, true), mk(b, true)]);
        assert_eq!(super::coordinator_dial_order(a, &members, me), vec![a, b]);
    }

    #[test]
    fn gossip_targets_are_coordinator_peers_only() {
        let (a, b, c) = (test_id(1), test_id(2), test_id(3));
        let mk = |id, coord| Member {
            is_coordinator: coord,
            ..Member::for_test(id)
        };
        let members = MemberList::from(vec![mk(a, true), mk(b, false), mk(c, true)]);
        let me = a;
        // gossip to other coordinators only: c (not b, not me).
        assert_eq!(super::gossip_targets(&members, me), vec![c]);
    }

    #[test]
    fn gossip_targets_empty_when_sole_coordinator() {
        let me = test_id(1);
        let mk = |id, coord| Member {
            is_coordinator: coord,
            ..Member::for_test(id)
        };
        // Only members are us (coordinator) and a plain member: nobody to gossip to.
        let members = MemberList::from(vec![mk(me, true), mk(test_id(2), false)]);
        assert!(super::gossip_targets(&members, me).is_empty());
    }

    #[test]
    fn choose_path_prefers_selected() {
        use ipc::ConnType::*;
        // The selected path wins even when it isn't the "best" type.
        let classes = [(Relay, false), (Direct, true)];
        assert_eq!(super::choose_path_index(&classes), Some(1));
    }

    #[test]
    fn choose_path_falls_back_to_best_unselected() {
        use ipc::ConnType::*;
        // No path selected: report a concrete path (Direct > Relay > Tor)
        // instead of Unknown, so a live connection never shows `?`.
        let classes = [(Relay, false), (Direct, false), (Tor, false)];
        assert_eq!(super::choose_path_index(&classes), Some(1));

        let only_relay = [(Relay, false)];
        assert_eq!(super::choose_path_index(&only_relay), Some(0));
    }

    #[test]
    fn choose_path_empty_is_none() {
        assert_eq!(super::choose_path_index(&[]), None);
    }
}
