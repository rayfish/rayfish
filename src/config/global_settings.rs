//! Node-wide settings and the networks load as one configuration, and a missing
//! file means the defaults.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use iroh::EndpointId;
use ray_proto::ipc::UnixTimestampSecs;

use super::durable_file::write_file;
use super::networks::{NETWORKS_SUBDIR, NetworkUpdateScope, read_lock, write_lock};
use super::old_layout::migrate_legacy;
use super::paths::*;
use super::schema::*;

pub(super) const SETTINGS_FILE: &str = "settings.toml";

/// Load the full config, assembling it from `settings.toml` + `networks/*.toml`.
/// Returns a default config if nothing is stored yet. Runs the legacy migration
/// on first call after an upgrade.
pub fn load() -> Result<AppConfig> {
    let dir = config_dir()?;
    {
        let _guard = write_lock()?;
        migrate_legacy(&dir)?;
    }
    let _guard = read_lock()?;
    load_in(&dir)
}

/// The two settings the connect channel checks on every inbound dial.
#[derive(Debug, Clone, Default)]
pub struct InboundSettings {
    pub inbound: InboundPolicy,
    pub blocked: Vec<EndpointId>,
}

/// [`InboundSettings`] from `settings.toml` alone. It runs on every inbound
/// connect dial, strangers included, so it skips the network files and the
/// legacy migration [`load`] performs.
pub fn load_inbound() -> Result<InboundSettings> {
    let dir = config_dir()?;
    let _guard = read_lock()?;
    let settings = load_settings_in(&dir)?;
    Ok(InboundSettings {
        inbound: settings.inbound,
        blocked: settings.blocked,
    })
}

/// [`load`] for a process that only reads the daemon's config (the CLI when the
/// daemon is down). Creates nothing and runs no migration; a config tree that
/// isn't there, or isn't readable by this user, reads as an empty config.
pub fn load_for_read() -> Result<AppConfig> {
    let _guard = read_lock()?;
    load_in(&config_dir_for_read()?)
}

/// `settings.toml` holds every global; a missing file is a fresh install.
fn load_settings_in(dir: &Path) -> Result<AppConfig> {
    let path = dir.join(SETTINGS_FILE);
    if !path.exists() {
        return Ok(AppConfig::default());
    }
    let contents = std::fs::read_to_string(&path).context("reading settings.toml")?;
    toml::from_str(&contents).context("parsing settings.toml")
}

pub(super) fn load_in(dir: &Path) -> Result<AppConfig> {
    let mut config = load_settings_in(dir)?;

    let mut networks = Vec::new();
    let ndir = dir.join(NETWORKS_SUBDIR);
    if ndir.is_dir() {
        let mut paths: Vec<PathBuf> = std::fs::read_dir(&ndir)
            .with_context(|| format!("reading {}", ndir.display()))?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "toml").unwrap_or(false))
            .collect();
        paths.sort();
        for p in paths {
            let s =
                std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
            // Atomic writes make a torn file unreachable, but be defensive: skip
            // an unparseable network rather than failing the whole load.
            match toml::from_str::<NetworkConfig>(&s) {
                Ok(nc) => networks.push(nc),
                Err(e) => {
                    tracing::warn!(path = %p.display(), error = %e, "skipping unreadable network config")
                }
            }
        }
    }

    config.networks = networks;
    Ok(config)
}

/// Atomically load, synchronously mutate, and save the globals. The read and the
/// write happen under one exclusive guard, so two tasks changing different
/// globals cannot lose each other's field the way a `load` + `save_settings`
/// pair does. Returns the saved config.
///
/// Same contract as [`update_network`]: the callback must not call another
/// config API, and the guard is deliberately never held across an await.
pub fn update_settings(update: impl FnOnce(&mut AppConfig) -> Result<()>) -> Result<AppConfig> {
    update_settings_in(&config_dir()?, update)
}

fn update_settings_in(
    dir: &Path,
    update: impl FnOnce(&mut AppConfig) -> Result<()>,
) -> Result<AppConfig> {
    let _guard = write_lock()?;
    let mut config = load_in(dir)?;
    let before = settings_toml(&config)?;
    let update_scope = NetworkUpdateScope::enter()?;
    let applied = update(&mut config);
    drop(update_scope);
    applied?;
    // A callback that decided there was nothing to do must not cost a write:
    // every save fsyncs the file and its directory entry.
    if settings_toml(&config)? != before {
        save_settings_in(dir, &config)?;
    }
    Ok(config)
}

pub(super) fn save_settings_in(dir: &Path, config: &AppConfig) -> Result<()> {
    let path = dir.join(SETTINGS_FILE);
    let contents = settings_toml(config)?;
    // Owner-only: it names the operator and trusted peers.
    write_file(&path, contents.as_bytes(), true)
}

/// The `settings.toml` projection of `config`, serialized. Also the change
/// detector for [`update_settings`]: identical text means nothing to write.
fn settings_toml(config: &AppConfig) -> Result<String> {
    // Every global, minus the networks, which live in their own files.
    let mut settings = toml::Table::try_from(config).context("serializing settings")?;
    settings.remove("networks");
    toml::to_string_pretty(&settings).context("serializing settings")
}

/// Record a queued join so its background retry survives a daemon restart.
/// Idempotent: a second call with the same key updates the stored name and
/// transport but does not duplicate the entry.
pub fn add_pending_join(entry: PendingJoinEntry) -> Result<()> {
    add_pending_join_in(&config_dir()?, entry)
}

fn add_pending_join_in(dir: &Path, entry: PendingJoinEntry) -> Result<()> {
    update_settings_in(dir, |cfg| {
        if let Some(existing) = cfg
            .pending_joins
            .iter_mut()
            .find(|e| e.network_key == entry.network_key)
        {
            existing.name = entry.name;
            existing.transport = entry.transport;
        } else {
            cfg.pending_joins.push(entry);
        }
        Ok(())
    })?;
    Ok(())
}

/// Drop a pending-join marker once the network is admitted (or abandoned).
pub fn remove_pending_join(network_key: &str) -> Result<()> {
    remove_pending_join_in(&config_dir()?, network_key)
}

fn remove_pending_join_in(dir: &Path, network_key: &str) -> Result<()> {
    update_settings_in(dir, |cfg| {
        cfg.pending_joins.retain(|e| e.network_key != network_key);
        Ok(())
    })?;
    Ok(())
}

/// Record an outgoing `ray connect` request so its retry survives a restart.
/// Idempotent per peer: asking again keeps the original `since` and updates
/// the hostname.
pub fn add_outgoing_connect(peer: EndpointId, hostname: Option<String>) -> Result<()> {
    add_outgoing_connect_in(&config_dir()?, peer, hostname)
}

fn add_outgoing_connect_in(dir: &Path, peer: EndpointId, hostname: Option<String>) -> Result<()> {
    update_settings_in(dir, |cfg| {
        if let Some(existing) = cfg.outgoing_connects.iter_mut().find(|e| e.peer == peer) {
            existing.hostname = hostname;
        } else {
            cfg.outgoing_connects.push(OutgoingConnectEntry {
                peer,
                hostname,
                since: now_unix_secs(),
            });
        }
        Ok(())
    })?;
    Ok(())
}

/// Drop an outgoing `ray connect` request once it is answered or cancelled.
/// Returns whether one was stored.
pub fn remove_outgoing_connect(peer: EndpointId) -> Result<bool> {
    remove_outgoing_connect_in(&config_dir()?, peer)
}

fn remove_outgoing_connect_in(dir: &Path, peer: EndpointId) -> Result<bool> {
    let mut removed = false;
    update_settings_in(dir, |cfg| {
        let before = cfg.outgoing_connects.len();
        cfg.outgoing_connects.retain(|e| e.peer != peer);
        removed = cfg.outgoing_connects.len() != before;
        Ok(())
    })?;
    Ok(removed)
}

/// Current wall-clock time as whole seconds since the Unix epoch.
pub fn now_unix_secs() -> UnixTimestampSecs {
    UnixTimestampSecs::from_secs(crate::membership::now_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::old_layout::LEGACY_FILE;
    use crate::config::testing::net;
    use crate::endpoint_hints::{self, EndpointHint};
    use crate::management::EnrollmentReceipt;
    use crate::membership::test_id;
    use iroh::{EndpointAddr, SecretKey, TransportAddr};
    use ray_proto::TransportMode;
    use serde::Serialize;

    #[test]
    fn settings_download_fields_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let cfg = AppConfig {
            file_auto_accept_peers: vec![SecretKey::from([41; 32]).public()],
            download_dir: Some("/srv/incoming".to_string()),
            download_user: Some(1000),
            ..Default::default()
        };
        save_settings_in(dir, &cfg).unwrap();

        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.download_dir.as_deref(), Some("/srv/incoming"));
        assert_eq!(loaded.download_user, Some(1000));
        assert_eq!(loaded.file_auto_accept_peers, cfg.file_auto_accept_peers);
    }

    #[test]
    fn settings_inbound_and_blocked_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = AppConfig {
            inbound: InboundPolicy::Known,
            blocked: vec![SecretKey::from([45; 32]).public()],
            ..Default::default()
        };
        save_settings_in(tmp.path(), &cfg).unwrap();
        let loaded = load_in(tmp.path()).unwrap();
        assert_eq!(loaded.inbound, InboundPolicy::Known);
        assert_eq!(loaded.blocked, cfg.blocked);
    }

    #[test]
    fn ssh_port_defaults_to_22_and_persists() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(load_in(tmp.path()).unwrap().ssh_port, 22);
        let cfg = AppConfig {
            ssh_port: 2222,
            ..Default::default()
        };
        save_settings_in(tmp.path(), &cfg).unwrap();
        assert_eq!(load_in(tmp.path()).unwrap().ssh_port, 2222);
    }

    #[test]
    fn v4_bridge_defaults_on_and_preserves_explicit_off() {
        let tmp = tempfile::tempdir().expect("create config directory");
        assert!(load_in(tmp.path()).expect("load fresh settings").v4_bridge);
        std::fs::write(tmp.path().join(SETTINGS_FILE), "mdns_enabled = false\n")
            .expect("write settings without the bridge key");
        assert!(load_in(tmp.path()).expect("load older settings").v4_bridge);

        let cfg = AppConfig {
            v4_bridge: false,
            ..Default::default()
        };
        save_settings_in(tmp.path(), &cfg).expect("save the disabled bridge");
        assert!(!load_in(tmp.path()).expect("reload settings").v4_bridge);
    }

    #[test]
    fn management_state_roundtrips_with_typed_values() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let controller_key = SecretKey::generate();
        let controller = controller_key.public();
        let machine = test_id(32);
        let enrolled_at = UnixTimestampSecs::from_secs(100);
        let last_seen = UnixTimestampSecs::from_secs(200);
        let cfg = AppConfig {
            controllers: vec![ControllerGrant {
                identity: controller,
                enrolled_at,
                receipt: Some(EnrollmentReceipt::issue(
                    &controller_key,
                    machine,
                    enrolled_at,
                )),
            }],
            managed_machines: vec![ManagedMachine {
                identity: machine,
                hostname: "build-box".parse().unwrap(),
                enrolled_at,
                last_seen: Some(last_seen),
            }],
            forgotten_machines: vec![test_id(33)],
            enrollment_credentials: vec![EnrollmentCredential {
                id: ray_proto::ipc::EnrollmentCredentialId::new("abc123".to_string()),
                secret_hash: blake3::hash(b"fabricated enrollment secret"),
                expires_at: UnixTimestampSecs::from_secs(300),
                reusable: true,
                enrolled_machines: vec![machine],
                revoked: false,
            }],
            ..Default::default()
        };
        save_settings_in(dir, &cfg).unwrap();

        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.controllers, cfg.controllers);
        assert_eq!(loaded.managed_machines, cfg.managed_machines);
        assert_eq!(loaded.forgotten_machines, cfg.forgotten_machines);
        assert_eq!(loaded.enrollment_credentials, cfg.enrollment_credentials);
    }

    #[test]
    fn settings_endpoint_hints_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let hint = EndpointHint {
            peer: test_id(7),
            addr: TransportAddr::Ip("203.0.113.7:1234".parse().unwrap()),
            last_success: UnixTimestampSecs::from_secs(100),
        };
        let cfg = AppConfig {
            endpoint_hints: vec![hint.clone()],
            ..Default::default()
        };
        save_settings_in(dir, &cfg).unwrap();

        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.endpoint_hints, vec![hint]);
    }

    #[test]
    fn legacy_endpoint_hints_are_removed_when_startup_prunes() {
        #[derive(Serialize)]
        struct LegacySettings {
            endpoint_hints: Vec<EndpointAddr>,
        }
        let tmp = tempfile::tempdir().unwrap();
        let legacy = LegacySettings {
            endpoint_hints: vec![
                EndpointAddr::new(test_id(7))
                    .with_ip_addr("192.0.2.1:1234".parse().unwrap())
                    .with_relay_url("https://relay.example.com".parse().unwrap()),
            ],
        };
        std::fs::write(
            tmp.path().join(SETTINGS_FILE),
            toml::to_string(&legacy).unwrap(),
        )
        .unwrap();
        let loaded = load_in(tmp.path()).unwrap();
        assert_eq!(loaded.endpoint_hints.len(), 2);
        assert!(
            loaded
                .endpoint_hints
                .iter()
                .all(|hint| hint.last_success.as_secs() == 0)
        );
        update_settings_in(tmp.path(), |cfg| {
            endpoint_hints::prune(&mut cfg.endpoint_hints, UnixTimestampSecs::from_secs(100));
            Ok(())
        })
        .unwrap();
        assert!(load_in(tmp.path()).unwrap().endpoint_hints.is_empty());
        assert!(
            !std::fs::read_to_string(tmp.path().join(SETTINGS_FILE))
                .unwrap()
                .contains("endpoint_hints")
        );
    }

    /// The IPv6-only cutover deleted the `ipv6-only` setting, and the release
    /// notes promise a `settings.toml` still carrying it upgrades rather than
    /// failing to parse. Nothing in `Settings` names the key any more, so what
    /// keeps that promise is the absence of `deny_unknown_fields`, which is
    /// exactly the kind of thing a later tidy-up adds without noticing.
    #[test]
    fn a_stale_ipv6_only_key_still_loads() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join(SETTINGS_FILE),
            "mdns_enabled = false\nipv6_only = true\n",
        )
        .unwrap();
        let loaded = load_in(tmp.path()).expect("a settings.toml from an older build still loads");
        assert!(!loaded.mdns_enabled, "the keys we do know are still read");
    }

    /// Contact keys are gone; a settings.toml that still has one loads, and the
    /// key is not written back.
    #[test]
    fn a_stale_contact_key_still_loads() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join(SETTINGS_FILE),
            format!(
                "mdns_enabled = false\ncontact_secret_key = \"{}\"\n",
                "ab".repeat(32)
            ),
        )
        .unwrap();
        let loaded = load_in(tmp.path()).expect("a settings.toml with a contact key still loads");
        assert!(!loaded.mdns_enabled);
        assert!(
            !settings_toml(&loaded)
                .unwrap()
                .contains("contact_secret_key")
        );
    }

    #[test]
    fn settings_download_fields_default_none() {
        let tmp = tempfile::tempdir().unwrap();
        // No settings.toml written: fields default to None.
        let loaded = load_in(tmp.path()).unwrap();
        assert_eq!(loaded.download_dir, None);
        assert_eq!(loaded.download_user, None);
    }

    #[test]
    fn fresh_install_defaults_to_partial_dns() {
        let tmp = tempfile::tempdir().unwrap();
        let loaded = load_in(tmp.path()).unwrap();
        assert_eq!(loaded.dns_mode, DnsMode::Partial);
        assert!(loaded.dns_mode.enabled());
        assert!(!loaded.dns_mode.short_names());
    }

    #[test]
    fn a_settings_file_without_a_dns_key_uses_partial() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(SETTINGS_FILE), "mdns_enabled = true\n").unwrap();
        assert_eq!(load_in(tmp.path()).unwrap().dns_mode, DnsMode::Partial);
    }

    #[test]
    fn fresh_install_matches_an_empty_settings_file() {
        let fresh = tempfile::tempdir().expect("create config directory");
        let empty = tempfile::tempdir().expect("create config directory");
        std::fs::write(empty.path().join(SETTINGS_FILE), "").expect("write empty settings");
        let fresh = load_in(fresh.path()).expect("load fresh install");
        let empty = load_in(empty.path()).expect("load empty settings");
        assert!(fresh.on_demand && empty.on_demand);
        assert!(fresh.pf_passthrough && empty.pf_passthrough);
    }

    #[test]
    fn legacy_dns_bool_and_partial_mode_load() {
        let tmp = tempfile::tempdir().expect("create config directory");
        let path = tmp.path().join(SETTINGS_FILE);
        std::fs::write(&path, "dns_enabled = false\n").expect("write old setting");
        assert_eq!(
            load_in(tmp.path()).expect("load old setting").dns_mode,
            DnsMode::Off
        );
        std::fs::write(&path, "dns_mode = 'partial'\n").expect("write new setting");
        assert_eq!(
            load_in(tmp.path()).expect("load new setting").dns_mode,
            DnsMode::Partial
        );
    }

    #[test]
    fn quic_engine_round_trips_and_tolerates_unknown_values() {
        use std::fs::write;

        let tmp = tempfile::tempdir().expect("create config directory");
        let path = tmp.path().join(SETTINGS_FILE);
        assert_eq!(
            load_in(tmp.path()).expect("fresh install").quic_engine,
            QuicEngine::Standalone
        );
        write(&path, "").expect("write settings without a controller");
        assert_eq!(
            load_in(tmp.path())
                .expect("load unset controller")
                .quic_engine,
            QuicEngine::Standalone
        );
        for controller in [QuicEngine::Standalone, QuicEngine::FqCodel] {
            let value = controller.as_ref();
            write(&path, format!("quic_engine = '{value}'\n")).expect("write setting");
            let loaded = load_in(tmp.path()).expect("load setting");
            assert_eq!(loaded.quic_engine, controller);
            assert!(
                settings_toml(&loaded)
                    .expect("serialize")
                    .contains(&format!("quic_engine = \"{value}\""))
            );
        }
        for (legacy, engine) in [
            ("cubic", QuicEngine::Standalone),
            ("loss-tolerant", QuicEngine::Standalone),
            ("fq-codel", QuicEngine::FqCodel),
        ] {
            write(&path, format!("quic_congestion = '{legacy}'\n")).expect("write legacy setting");
            let loaded = load_in(tmp.path()).expect("load legacy setting");
            assert_eq!(loaded.quic_engine, engine);
            let saved = settings_toml(&loaded).expect("serialize migrated setting");
            assert!(saved.contains(&format!("quic_engine = \"{}\"", engine.as_ref())));
            assert!(!saved.contains("quic_congestion"));
        }
        // A removed or hand-typed controller must not stop the daemon loading.
        write(&path, "quic_engine = 'bbr3'\n").expect("write unknown");
        assert_eq!(
            load_in(tmp.path()).expect("load unknown").quic_engine,
            QuicEngine::Standalone
        );
    }

    #[test]
    fn settings_roundtrip_server_overrides() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        // A fresh dir (no settings.toml) loads all three overrides as unset.
        let fresh = load_in(dir).unwrap();
        assert!(fresh.relay.is_unset());
        assert!(fresh.discovery_dns.is_unset());
        assert!(fresh.dns_upstreams.is_unset());

        let cfg = AppConfig {
            relay: ServerOverride {
                servers: vec!["http://r:1".into()],
                replace: true,
            },
            dns_upstreams: ServerOverride {
                servers: vec!["1.1.1.1".into()],
                replace: false,
            },
            ..Default::default()
        };
        save_settings_in(dir, &cfg).unwrap();

        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.relay, cfg.relay);
        assert_eq!(loaded.dns_upstreams, cfg.dns_upstreams);
        assert!(loaded.discovery_dns.is_unset());
    }

    /// The network shards got a transaction boundary but `settings.toml` did
    /// not, so the ten `load()` -> mutate one global -> `save_settings()` sites
    /// still raced: each wrote back the whole file, reverting whatever another
    /// task had changed in between.
    #[test]
    fn concurrent_settings_updates_preserve_unrelated_globals() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let barrier = std::sync::Barrier::new(3);

        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                update_settings_in(&dir, |cfg| {
                    cfg.operator_uid = Some(1234);
                    Ok(())
                })
                .unwrap();
            });
            scope.spawn(|| {
                barrier.wait();
                update_settings_in(&dir, |cfg| {
                    cfg.default_hostname = Some("umbrel".into());
                    Ok(())
                })
                .unwrap();
            });
            barrier.wait();
        });

        let loaded = load_in(&dir).unwrap();
        assert_eq!(loaded.operator_uid, Some(1234));
        assert_eq!(loaded.default_hostname.as_deref(), Some("umbrel"));
    }

    /// A failing callback must leave the file as it was, not write a
    /// half-applied config.
    #[test]
    fn a_failed_settings_update_saves_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        update_settings_in(&dir, |cfg| {
            cfg.operator_uid = Some(7);
            Ok(())
        })
        .unwrap();

        let err = update_settings_in(&dir, |cfg| {
            cfg.operator_uid = Some(9);
            anyhow::bail!("callback failed")
        });

        assert!(err.is_err());
        assert_eq!(load_in(&dir).unwrap().operator_uid, Some(7));
    }

    #[test]
    fn migrate_legacy_splits_and_backs_up() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        // Write a legacy single-file config (the pre-shard format).
        let legacy = AppConfig {
            default_hostname: Some("laptop".into()),
            networks: vec![net("homelab"), net("genesis")],
            ..Default::default()
        };
        std::fs::write(
            dir.join(LEGACY_FILE),
            toml::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();

        migrate_legacy(dir).unwrap();

        // Legacy file preserved as a backup, original gone.
        assert!(!dir.join(LEGACY_FILE).exists());
        assert!(dir.join("networks.toml.bak").exists());

        // Both networks + globals are now in the sharded layout.
        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.networks.len(), 2);
        assert_eq!(loaded.default_hostname.as_deref(), Some("laptop"));

        // Idempotent: a second migrate (no legacy file) is a no-op.
        migrate_legacy(dir).unwrap();
        assert_eq!(load_in(dir).unwrap().networks.len(), 2);
    }

    #[test]
    fn pending_join_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        // Start from an empty settings file.
        save_settings_in(dir, &AppConfig::default()).unwrap();

        add_pending_join_in(
            dir,
            PendingJoinEntry {
                network_key: "abc123".to_string(),
                name: Some("homelab".to_string()),
                transport: Some(TransportMode::Tor),
            },
        )
        .unwrap();

        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.pending_joins.len(), 1);
        assert_eq!(loaded.pending_joins[0].network_key, "abc123");
        assert_eq!(loaded.pending_joins[0].transport, Some(TransportMode::Tor));

        // Adding the same key again does not duplicate it.
        add_pending_join_in(
            dir,
            PendingJoinEntry {
                network_key: "abc123".to_string(),
                name: None,
                transport: None,
            },
        )
        .unwrap();
        assert_eq!(load_in(dir).unwrap().pending_joins.len(), 1);

        remove_pending_join_in(dir, "abc123").unwrap();
        assert!(load_in(dir).unwrap().pending_joins.is_empty());
    }

    #[test]
    fn settings_file_leaves_the_networks_to_their_own_files() {
        let config = AppConfig {
            networks: vec![empty_network_config("lab")],
            ..Default::default()
        };
        let text = settings_toml(&config).expect("serialize settings");
        let parsed: AppConfig = toml::from_str(&text).expect("parse settings");
        assert!(parsed.networks.is_empty());
        assert_eq!(parsed.ssh_port, config.ssh_port);
    }

    #[test]
    fn outgoing_connect_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        save_settings_in(dir, &AppConfig::default()).unwrap();
        let peer = SecretKey::from([51; 32]).public();
        let other = SecretKey::from([52; 32]).public();

        add_outgoing_connect_in(dir, peer, Some("laptop".into())).unwrap();
        add_outgoing_connect_in(dir, other, None).unwrap();
        let first = load_in(dir).unwrap().outgoing_connects;
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].peer, peer);
        assert_eq!(first[0].hostname.as_deref(), Some("laptop"));

        // Asking again keeps one entry and its first-sent time.
        add_outgoing_connect_in(dir, peer, Some("desk".into())).unwrap();
        let again = load_in(dir).unwrap().outgoing_connects;
        assert_eq!(again.len(), 2);
        assert_eq!(again[0].since, first[0].since);
        assert_eq!(again[0].hostname.as_deref(), Some("desk"));

        assert!(remove_outgoing_connect_in(dir, peer).unwrap());
        assert!(!remove_outgoing_connect_in(dir, peer).unwrap());
        let left = load_in(dir).unwrap().outgoing_connects;
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].peer, other);
    }
}
