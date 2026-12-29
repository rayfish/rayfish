//! A name or id prefix selects a peer only when it matches exactly one.

use super::*;

/// From this length a selector is taken to name an identity as well as a
/// hostname.
pub(crate) const MIN_ID_SELECTOR: usize = 8;

/// Resolve an exact hostname or an unambiguous identity prefix from a small
/// user-visible queue. Exact names win, which keeps a hostname made only of hex
/// digits usable even when it also happens to prefix an identity. A name that is
/// also 8 or more characters of another entry's identity is ambiguous: peers
/// choose their names, so one could otherwise take another's id.
pub(crate) fn resolve_named_identity(
    selector: &str,
    candidates: impl IntoIterator<Item = (EndpointId, Option<String>)>,
) -> Result<Option<EndpointId>, ()> {
    let candidates: Vec<_> = candidates.into_iter().collect();
    let names: Vec<EndpointId> = candidates
        .iter()
        .filter(|(_, hostname)| hostname.as_deref() == Some(selector))
        .map(|(identity, _)| *identity)
        .collect();
    match names.as_slice() {
        [identity]
            if selector.len() >= MIN_ID_SELECTOR
                && candidates.iter().any(|(other, _)| {
                    other != identity && other.to_string().starts_with(selector)
                }) =>
        {
            return Err(());
        }
        [identity] => return Ok(Some(*identity)),
        [] => {}
        _ => return Err(()),
    }

    let identities: Vec<EndpointId> = candidates
        .iter()
        .filter(|(identity, _)| {
            identity.to_string().starts_with(selector)
                || identity.fmt_short().to_string().starts_with(selector)
        })
        .map(|(identity, _)| *identity)
        .collect();
    match identities.as_slice() {
        [] => Ok(None),
        [identity] => Ok(Some(*identity)),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::test_id as id;

    #[test]
    fn resolves_exact_name_or_unambiguous_identity_prefix() {
        let alice = id(1);
        let bob = id(2);
        let candidates = || {
            vec![
                (alice, Some("alice".to_string())),
                (bob, Some("bob".to_string())),
            ]
        };

        assert_eq!(
            resolve_named_identity("alice", candidates()),
            Ok(Some(alice))
        );
        assert_eq!(
            resolve_named_identity(&bob.fmt_short().to_string(), candidates()),
            Ok(Some(bob))
        );
        assert_eq!(resolve_named_identity("missing", candidates()), Ok(None));
        assert_eq!(resolve_named_identity("", candidates()), Err(()));
    }

    #[test]
    fn rejects_duplicate_names() {
        assert_eq!(
            resolve_named_identity(
                "same",
                [
                    (id(1), Some("same".to_string())),
                    (id(2), Some("same".to_string()))
                ],
            ),
            Err(())
        );
    }

    /// A queued peer chooses its own name, so it can take another one's short id.
    #[test]
    fn a_name_that_is_another_identity_is_ambiguous() {
        let (victim, attacker) = (id(1), id(2));
        for selector in [victim.fmt_short().to_string(), victim.to_string()] {
            let candidates = [(victim, None), (attacker, Some(selector.clone()))];
            assert_eq!(resolve_named_identity(&selector, candidates), Err(()));
        }
    }

    #[test]
    fn a_short_hex_name_still_wins_over_an_identity_prefix() {
        let (other, named) = (id(1), id(2));
        let selector = other.to_string()[..4].to_string();
        let candidates = [(other, None), (named, Some(selector.clone()))];
        assert_eq!(
            resolve_named_identity(&selector, candidates),
            Ok(Some(named))
        );
    }
}
