//! A mesh peer is refused unless a rule for a network it shares with this node
//! grants it, and a rule that names no account never grants root.
//!
//! Mesh SSH authorization snapshots and login policy resolution.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use iroh::EndpointId;
use smol_str::SmolStr;

use crate::daemon::NetworkRegistry;

pub type SshAuthz = Arc<ArcSwap<HashMap<String, Vec<crate::config::SshRule>>>>;

pub fn new_authz() -> SshAuthz {
    Arc::new(ArcSwap::from_pointee(HashMap::new()))
}

#[derive(Default, Debug, PartialEq)]
#[cfg_attr(
    any(target_os = "macos", test),
    derive(serde::Serialize, serde::Deserialize)
)]
pub(super) struct UserPolicy {
    #[cfg(any(unix, test))]
    local_uid: Option<u32>,
    matched: bool,
    any: bool,
    nonroot: bool,
    users: HashSet<String>,
}

impl UserPolicy {
    #[cfg(any(unix, test))]
    pub(super) fn local(uid: u32) -> Self {
        Self {
            local_uid: Some(uid),
            matched: true,
            ..Self::default()
        }
    }

    pub(super) fn add(&mut self, users: &[String]) {
        self.matched = true;
        if users.iter().any(|user| user == "*") {
            self.any = true;
        } else if users.is_empty() {
            self.nonroot = true;
        } else {
            self.users.extend(users.iter().cloned());
        }
    }

    pub(super) fn authorized(&self) -> bool {
        self.matched
    }

    #[cfg(any(unix, test))]
    pub(super) fn permits(&self, name: &str, uid: u32) -> bool {
        if let Some(local_uid) = self.local_uid {
            return local_uid == 0 || local_uid == uid;
        }
        self.permits_account(uid == 0, |user| user == name)
    }

    pub(super) fn permits_account(&self, privileged: bool, matches: impl Fn(&str) -> bool) -> bool {
        self.any || self.users.iter().any(|user| matches(user)) || (self.nonroot && !privileged)
    }
}

pub(super) fn auth_banner(
    policy: &UserPolicy,
    peer: &EndpointId,
    networks: &[SmolStr],
) -> Option<String> {
    if policy.authorized() {
        return None;
    }
    let network = networks
        .iter()
        .min()
        .map(ToString::to_string)
        .unwrap_or_else(|| "<network>".to_string());
    Some(format!(
        "rayfish mesh SSH: peer {} is not authorized on this node.\r\n\
         Authorize it here with: ray firewall ssh allow {network} {} [-u <users>]\r\n\
         A password prompt after this line comes from the system sshd, not rayfish.\r\n",
        peer.fmt_short(),
        peer.fmt_short(),
    ))
}

#[cfg(all(test, unix))]
pub(super) fn resolve_user_policy(
    authz: &SshAuthz,
    user: &EndpointId,
    networks: &[SmolStr],
) -> UserPolicy {
    resolve_user_policy_with_hostnames(authz, user, networks, &|_, _| None)
}

/// Who a mesh SSH connection logs in as, what its grants allow, and the banner
/// that explains a refusal.
pub(super) struct SshAuthorization {
    pub(super) user_identity: EndpointId,
    pub(super) policy: UserPolicy,
    #[cfg_attr(
        windows,
        allow(dead_code, reason = "Windows SSH builds its own banner")
    )]
    pub(super) banner: Option<String>,
}

/// Resolve a mesh peer's user identity and the login policy its grants on
/// `networks` (the networks it shares with this node) give it.
pub(super) fn peer_policy(
    registry: &NetworkRegistry,
    authz: &SshAuthz,
    peer: EndpointId,
    networks: &[SmolStr],
) -> SshAuthorization {
    let user = registry.device_user_map.resolve(&peer);
    let resolve = |network: &str, hostname: &str| {
        registry
            .resolve_grant_peer(network, hostname)
            .map(|id| registry.device_user_map.resolve(&id))
    };
    let policy = resolve_user_policy_with_hostnames(authz, &user, networks, &resolve);
    let banner = auth_banner(&policy, &user, networks);
    SshAuthorization {
        user_identity: user,
        policy,
        banner,
    }
}

fn resolve_user_policy_with_hostnames(
    authz: &SshAuthz,
    user: &EndpointId,
    networks: &[SmolStr],
    resolve_hostname: &dyn Fn(&str, &str) -> Option<EndpointId>,
) -> UserPolicy {
    if networks.is_empty() {
        return UserPolicy::default();
    }
    let rules_by_network = authz.load();
    let identity = user.to_string();
    let mut policy = UserPolicy::default();
    if let Some(rules) = rules_by_network.get("*") {
        for rule in rules {
            if rule.peer == "*" || rule.peer == identity {
                policy.add(&rule.users);
            }
        }
    }
    for network in networks {
        if let Some(rules) = rules_by_network.get(network.as_str()) {
            for rule in rules {
                if rule.peer == "*"
                    || rule.peer == identity
                    || resolve_hostname(network, &rule.peer) == Some(*user)
                {
                    policy.add(&rule.users);
                }
            }
        }
    }
    policy
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::new_authz;
    use iroh::SecretKey;
    use smol_str::SmolStr;
    use std::collections::HashMap;
    use std::sync::Arc;

    #[test]
    fn local_login_is_limited_to_the_socket_owner() {
        let mut policy = UserPolicy::local(1000);
        assert!(policy.authorized());
        assert!(policy.permits("user", 1000));
        assert!(policy.permits("alias", 1000));
        assert!(!policy.permits("other", 1001));
        assert!(!policy.permits("root", 0));
        policy.add(&["*".to_string()]);
        assert!(!policy.permits("root", 0));
        assert!(UserPolicy::local(0).permits("root", 0));
        assert!(UserPolicy::local(0).permits("user", 1000));
    }

    #[test]
    fn hostname_grant_resolves_at_login_time() {
        let peer = SecretKey::generate().public();
        let authz = new_authz();
        authz.store(Arc::new(HashMap::from([(
            "infra".to_string(),
            vec![crate::config::SshRule {
                peer: "laptop".to_string(),
                users: vec!["deploy".to_string()],
            }],
        )])));
        let networks = [SmolStr::new("infra")];
        let missing = resolve_user_policy_with_hostnames(&authz, &peer, &networks, &|_, _| None);
        assert!(!missing.authorized());
        let joined = resolve_user_policy_with_hostnames(&authz, &peer, &networks, &|net, host| {
            (net == "infra" && host == "laptop").then_some(peer)
        });
        assert!(joined.permits("deploy", 1000));
        assert!(!joined.permits("root", 0));
    }

    /// A hostname grant is for the member with that hostname. A member whose
    /// id only starts with the name must not get it.
    #[cfg(unix)]
    #[tokio::test]
    async fn hostname_grant_never_matches_an_identity_prefix() {
        use crate::daemon::testing::{hold_network, test_registry};
        use crate::membership::{ExitFamilies, Member};
        use ray_proto::ipc::NetworkRole;

        let env = crate::config::TestConfigDir::new();
        let (endpoint, registry) = test_registry(env.dir.path()).await;
        let peer = SecretKey::generate().public();
        let member = |hostname: Option<&str>| Member {
            identity: peer,
            is_coordinator: false,
            hostname: hostname.map(str::to_string),
            user_identity: None,
            device_cert: None,
            last_seen: None,
            exit_node: false,
            exit_families: ExitFamilies::Neither,
        };
        let hold = |hostname: Option<&str>| {
            let members = vec![member(hostname)];
            hold_network(&registry, "home", NetworkRole::Member, members, Vec::new());
        };
        hold(None);
        let name = peer.to_string()[..2].to_string();
        let authz = new_authz();
        authz.store(Arc::new(HashMap::from([(
            "home".to_string(),
            vec![crate::config::SshRule {
                peer: name.clone(),
                users: Vec::new(),
            }],
        )])));
        let authorized = || {
            peer_policy(&registry, &authz, peer, &[SmolStr::new("home")])
                .policy
                .authorized()
        };
        assert!(!authorized());
        hold(Some(&name));
        assert!(authorized());
        endpoint.close().await;
    }

    #[test]
    fn wildcard_network_requires_shared_membership_and_unions_accounts() {
        let peer = SecretKey::generate().public();
        let stranger = SecretKey::generate().public();
        let authz = new_authz();
        authz.store(Arc::new(HashMap::from([
            (
                "*".to_string(),
                vec![crate::config::SshRule {
                    peer: peer.to_string(),
                    users: vec!["deploy".to_string()],
                }],
            ),
            (
                "infra".to_string(),
                vec![crate::config::SshRule {
                    peer: peer.to_string(),
                    users: vec!["audit".to_string()],
                }],
            ),
        ])));

        let unshared = resolve_user_policy_with_hostnames(&authz, &peer, &[], &|_, _| None);
        assert!(!unshared.authorized());

        let direct = [SmolStr::new("direct-link")];
        let on_direct = resolve_user_policy_with_hostnames(&authz, &peer, &direct, &|_, _| None);
        assert!(on_direct.permits("deploy", 1000));
        assert!(!on_direct.permits("audit", 1001));
        assert!(!on_direct.permits("root", 0));

        let infra = [SmolStr::new("infra")];
        let on_infra = resolve_user_policy_with_hostnames(&authz, &peer, &infra, &|_, _| None);
        assert!(on_infra.permits("deploy", 1000));
        assert!(on_infra.permits("audit", 1001));

        let other_peer =
            resolve_user_policy_with_hostnames(&authz, &stranger, &infra, &|_, _| None);
        assert!(!other_peer.authorized());
    }

    #[test]
    fn wildcard_network_does_not_match_bare_hostnames() {
        let peer = SecretKey::generate().public();
        let authz = new_authz();
        authz.store(Arc::new(HashMap::from([(
            "*".to_string(),
            vec![crate::config::SshRule {
                peer: "laptop".to_string(),
                users: vec!["*".to_string()],
            }],
        )])));
        let networks = [SmolStr::new("open-net")];
        let policy = resolve_user_policy_with_hostnames(&authz, &peer, &networks, &|_, host| {
            (host == "laptop").then_some(peer)
        });
        assert!(!policy.authorized());
    }

    #[cfg(unix)]
    mod user_policy {
        use super::*;
        use crate::ssh::unix::testing::id;

        #[test]
        fn banner_tells_an_unauthorized_peer_why_and_how_to_fix_it() {
            // The whole point: without this the client only sees a password prompt
            // from the system sshd and reads the refusal as a network problem.
            let peer = id(7);
            let nets = [SmolStr::new("trade"), SmolStr::new("homelab")];
            let banner = auth_banner(&UserPolicy::default(), &peer, &nets)
                .expect("an unauthorized peer must be told");
            assert!(banner.contains("not authorized"));
            assert!(banner.contains(&peer.fmt_short().to_string()));
            assert!(banner.contains("ray firewall ssh allow homelab"));
            assert!(banner.contains("system sshd"));
        }

        #[test]
        fn no_banner_for_authorized_peers() {
            let peer = id(8);
            let mut policy = UserPolicy::default();
            policy.add(&[]);
            assert_eq!(auth_banner(&policy, &peer, &[SmolStr::new("trade")]), None);

            let mut named = UserPolicy::default();
            named.add(&["deploy".to_string(), "ci".to_string()]);
            assert_eq!(auth_banner(&named, &peer, &[SmolStr::new("trade")]), None);

            let mut any = UserPolicy::default();
            any.add(&["*".to_string()]);
            assert_eq!(auth_banner(&any, &peer, &[SmolStr::new("trade")]), None);
        }

        fn rule(peer: &str, users: &[&str]) -> crate::config::SshRule {
            crate::config::SshRule {
                peer: peer.to_string(),
                users: users.iter().map(|u| u.to_string()).collect(),
            }
        }

        #[test]
        fn authz_matches_identity_and_wildcard_per_network() {
            let alice = id(1);
            let bob = id(2);
            let authz = new_authz();
            let mut map = HashMap::new();
            // `net1` authorizes alice explicitly; `net2` authorizes any peer.
            map.insert("net1".to_string(), vec![rule(&alice.to_string(), &[])]);
            map.insert("net2".to_string(), vec![rule("*", &[])]);
            authz.store(Arc::new(map));

            let authorized = |u, nets: &[&str]| {
                let nets: Vec<SmolStr> = nets.iter().map(SmolStr::new).collect();
                resolve_user_policy(&authz, u, &nets).authorized()
            };
            // alice on net1 → allowed; bob on net1 → denied.
            assert!(authorized(&alice, &["net1"]));
            assert!(!authorized(&bob, &["net1"]));
            // wildcard on net2 → anyone allowed.
            assert!(authorized(&bob, &["net2"]));
            // a network with no allow list → denied.
            assert!(!authorized(&alice, &["net3"]));
            // union across shared networks: alice shares net3 (no rule) + net2 (*).
            assert!(authorized(&alice, &["net3", "net2"]));
        }

        #[test]
        fn user_policy_default_is_nonroot() {
            // An allow rule with no explicit users grants any non-root user but not
            // root, enforced by uid (so a uid-0 account under any name is blocked).
            let alice = id(1);
            let authz = new_authz();
            authz.store(Arc::new(HashMap::from([(
                "net".to_string(),
                vec![rule(&alice.to_string(), &[])],
            )])));
            let p = resolve_user_policy(&authz, &alice, &[SmolStr::new("net")]);
            assert!(p.permits("deploy", 1000), "non-root user allowed");
            assert!(!p.permits("root", 0), "root (uid 0) blocked by default");
            assert!(
                !p.permits("toor", 0),
                "any uid-0 account blocked, not just 'root'"
            );
        }

        #[test]
        fn user_policy_explicit_and_wildcard() {
            let alice = id(1);
            let authz = new_authz();
            // net1: alice may only be `deploy`; net2: alice may be any user (`*`).
            authz.store(Arc::new(HashMap::from([
                (
                    "net1".to_string(),
                    vec![rule(&alice.to_string(), &["deploy"])],
                ),
                ("net2".to_string(), vec![rule(&alice.to_string(), &["*"])]),
            ])));

            // Only net1 shared → just `deploy`, root and others denied.
            let p = resolve_user_policy(&authz, &alice, &[SmolStr::new("net1")]);
            assert!(p.permits("deploy", 1000));
            assert!(!p.permits("ci", 1001));
            assert!(!p.permits("root", 0));

            // net2 shared → `*` wins, even root.
            let p = resolve_user_policy(&authz, &alice, &[SmolStr::new("net2")]);
            assert!(p.permits("root", 0));

            // Union: explicit `deploy` (net1) + `*` (net2) → `*` dominates.
            let p = resolve_user_policy(
                &authz,
                &alice,
                &[SmolStr::new("net1"), SmolStr::new("net2")],
            );
            assert!(p.permits("root", 0));
            assert!(p.permits("anyone", 1234));
        }
    }
}
