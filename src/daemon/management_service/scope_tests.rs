//! A controller may only make a machine join or leave networks it coordinates.
//! Each test drives the production handler over real QUIC, on the current ALPN
//! and on v1, which old controllers still speak.

use std::slice;

use super::compatibility_tests::{V1Action, V1Message, exchange_v1};
use super::recovery_tests::{exchange, peer, test_config};
use super::*;

/// Install a live network on the machine whose signed roster holds `members`.
fn hold_network(daemon: &Daemon, name: &str, members: &[(EndpointId, bool)]) {
    let network_key = SecretKey::generate().public();
    let mut list = MemberList::new();
    for &(identity, is_coordinator) in members {
        list.add(Member {
            is_coordinator,
            ..Member::for_test(identity)
        });
    }
    let mut state = NetworkState::for_test(
        GroupBlob {
            members: list,
            name: Some(name.to_string()),
            ..Default::default()
        },
        network_key,
        name,
    );
    state.refresh_snapshot();
    daemon.registry.networks.insert(
        name.to_string(),
        NetworkHandle {
            name: name.to_string(),
            network_key,
            role: NetworkRole::Member,
            state: Arc::new(RwLock::new(state)),
            dht_notify: None,
            cancel: CancellationToken::new(),
            tasks: vec![],
            invite_lock: Arc::new(AsyncMutex::new(())),
            incompatible: None,
        },
    );
}

fn authorize(controller: EndpointId) {
    config::update_settings(|settings| {
        settings.controllers.push(config::ControllerGrant {
            identity: controller,
            enrolled_at: now(),
            receipt: None,
        });
        Ok(())
    })
    .unwrap();
}

fn request(action: ManagementAction) -> ManagementMsg {
    ManagementMsg::Request {
        request_id: ManagementRequestId::generate(),
        action,
    }
}

fn leave(name: &str) -> ManagementAction {
    ManagementAction::Leave {
        network_name: NetworkName::new(name.to_string()),
    }
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn controller_can_only_leave_networks_it_coordinates() {
    let remote = peer(&SecretKey::generate()).await;
    let _config = test_config(&remote);
    let daemon = build_headless(true).await.unwrap();
    let server = &daemon.transport.endpoint;
    authorize(remote.id());
    let other_coordinator = SecretKey::generate().public();
    // The controller is an ordinary member here, which is not enough.
    hold_network(
        &daemon,
        "foreign",
        &[(other_coordinator, true), (remote.id(), false)],
    );
    hold_network(&daemon, "managed", &[(remote.id(), true)]);

    let reply = exchange(&remote, server, request(leave("foreign"))).await;
    let ManagementMsg::Response {
        result: ManagementResult::Error { message },
        ..
    } = reply
    else {
        panic!("leave of a foreign network was not refused: {reply:?}");
    };
    assert!(message.contains("does not coordinate"), "{message}");
    let v1 = exchange_v1(
        &remote,
        server,
        &V1Message::Request {
            request_id: ManagementRequestId::generate(),
            action: V1Action::Leave {
                network_name: NetworkName::new("foreign".to_string()),
            },
        },
    )
    .await;
    assert!(
        matches!(
            v1,
            V1Message::Response {
                result: ManagementResult::Error { .. },
                ..
            }
        ),
        "{v1:?}"
    );
    assert!(daemon.registry.networks.contains_key("foreign"));

    let reply = exchange(&remote, server, request(leave("managed"))).await;
    assert!(
        matches!(
            reply,
            ManagementMsg::Response {
                result: ManagementResult::Applied { .. },
                ..
            }
        ),
        "{reply:?}"
    );
    assert!(!daemon.registry.networks.contains_key("managed"));
    assert!(daemon.registry.networks.contains_key("foreign"));
    daemon.shutdown_and_close().await;
    remote.close().await;
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn controller_cannot_join_a_machine_with_a_foreign_invite() {
    let remote = peer(&SecretKey::generate()).await;
    let _config = test_config(&remote);
    let daemon = build_headless(true).await.unwrap();
    let server = &daemon.transport.endpoint;
    authorize(remote.id());
    let invite = crate::invite::encode_invite_code(
        &SecretKey::generate().public(),
        &SecretKey::generate().public(),
        &[7; 16],
    );
    let join = |invite: &str| ManagementAction::Join {
        invite: NetworkInvite::new(invite.to_string()),
        network_name: NetworkName::new("elsewhere".to_string()),
        hostname: "managed-test".parse().unwrap(),
        auto_accept_firewall: false,
        auto_accept_files: false,
    };

    let reply = exchange(&remote, server, request(join(&invite))).await;
    let ManagementMsg::Response {
        result: ManagementResult::Error { message },
        ..
    } = reply
    else {
        panic!("join with a foreign invite was not refused: {reply:?}");
    };
    assert!(
        message.contains("not issued by this controller"),
        "{message}"
    );
    let v1 = exchange_v1(
        &remote,
        server,
        &V1Message::Request {
            request_id: ManagementRequestId::generate(),
            action: V1Action::Join {
                invite: NetworkInvite::new(invite.clone()),
                network_name: NetworkName::new("elsewhere".to_string()),
                hostname: "managed-test".parse().unwrap(),
                auto_accept_firewall: false,
                auto_accept_files: false,
            },
        },
    )
    .await;
    assert!(
        matches!(
            v1,
            V1Message::Response {
                result: ManagementResult::Error { .. },
                ..
            }
        ),
        "{v1:?}"
    );
    let settings = config::load().unwrap();
    assert!(settings.pending_joins.is_empty());
    assert!(config::load_network("elsewhere").unwrap().is_none());
    assert!(daemon.registry.networks.is_empty());
    daemon.shutdown_and_close().await;
    remote.close().await;
}

fn roster(members: &[(EndpointId, bool)]) -> MemberList {
    let mut list = MemberList::new();
    for &(identity, is_coordinator) in members {
        list.add(Member {
            is_coordinator,
            ..Member::for_test(identity)
        });
    }
    list
}

/// A delegated join goes through the controller alone. A controller holding
/// another network's invite secret (a reusable key, or an unredeemed invite)
/// can write itself into the invite's coordinator field and pass the check in
/// the handler. If the dial then fell through to the network's real
/// coordinators once the controller refused, they would admit the machine on
/// that secret. Reaching the dial from the handler needs the network's signed
/// record from discovery, so the dial is covered in `create_join`'s lifecycle
/// tests and this checks the order it dials.
#[test]
fn a_delegated_join_dials_only_a_controller_the_roster_names_a_coordinator() {
    let controller = SecretKey::generate().public();
    let real = SecretKey::generate().public();
    let me = SecretKey::generate().public();
    let required = Some(JoinCoordinator::Required(controller));

    for foreign in [
        roster(&[(real, true), (controller, false)]),
        roster(&[(real, true)]),
    ] {
        let error = fresh_join_dial_order(required, &foreign, me)
            .expect_err("a controller that does not coordinate the network");
        assert!(
            error.to_string().contains("is not a coordinator"),
            "{error}"
        );
        // An ordinary invite join still tries the named coordinator, then
        // the roster's.
        assert_eq!(
            fresh_join_dial_order(Some(JoinCoordinator::Preferred(controller)), &foreign, me)
                .unwrap(),
            vec![controller, real]
        );
    }

    let managed = roster(&[(real, true), (controller, true)]);
    assert_eq!(
        fresh_join_dial_order(required, &managed, me).unwrap(),
        vec![controller]
    );
}

fn managed_grants(name: &str) -> Vec<config::SshRule> {
    config::load_network(name)
        .unwrap()
        .unwrap()
        .managed_ssh_allow
}

/// Revocation removes what the controller installed, and nothing another one
/// did. A grant saved before the controller was recorded goes with the last one.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn revoking_a_controller_removes_its_ssh_grants() {
    let remote = peer(&SecretKey::generate()).await;
    let _config = test_config(&remote);
    let daemon = build_headless(true).await.unwrap();
    let other = SecretKey::generate().public();
    authorize(remote.id());
    authorize(other);
    hold_network(&daemon, "managed", &[(remote.id(), true)]);
    config::save_network(&config::empty_network_config("managed")).unwrap();
    let rule = config::SshRule {
        peer: "*".into(),
        users: vec!["root".into()],
    };
    let mut unrecorded = config::empty_network_config("unrecorded");
    unrecorded.managed_ssh_allow.push(rule.clone());
    config::save_network(&unrecorded).unwrap();

    let apply = ManagementAction::ApplySsh {
        network_name: NetworkName::new("managed".to_string()),
        grants: BTreeMap::from([("*".to_string(), vec!["root".to_string()])]),
    };
    let reply = exchange(&remote, &daemon.transport.endpoint, request(apply)).await;
    assert!(
        matches!(
            reply,
            ManagementMsg::Response {
                result: ManagementResult::Applied { .. },
                ..
            }
        ),
        "{reply:?}"
    );
    assert_eq!(managed_grants("managed"), slice::from_ref(&rule));

    let selector = remote.id().to_string().parse().unwrap();
    daemon.management.revoke_controller(Some(&selector)).await;
    assert!(managed_grants("managed").is_empty());
    assert_eq!(managed_grants("unrecorded"), slice::from_ref(&rule));
    assert!(!daemon.ssh_authz.load().contains_key("managed"));

    daemon.management.revoke_controller(None).await;
    assert!(managed_grants("unrecorded").is_empty());
    daemon.shutdown_and_close().await;
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn an_exact_machine_hostname_wins_over_an_identity_prefix() {
    let remote = peer(&SecretKey::generate()).await;
    let _config = test_config(&remote);
    let daemon = build_headless(true).await.unwrap();
    let named = SecretKey::generate().public();
    let other = SecretKey::generate().public();
    // A short hex name that the other machine's identity starts with.
    let name = other.to_string()[..4].to_string();
    config::update_settings(|settings| {
        for (identity, hostname) in [(named, name.as_str()), (other, "other")] {
            settings.managed_machines.push(config::ManagedMachine {
                identity,
                hostname: hostname.parse()?,
                enrolled_at: now(),
                last_seen: None,
            });
        }
        Ok(())
    })
    .unwrap();

    let selector = name.parse().unwrap();
    let found = daemon.management.resolve_machine(&selector).unwrap();
    assert_eq!(found.identity, named);
    daemon.shutdown_and_close().await;
}
