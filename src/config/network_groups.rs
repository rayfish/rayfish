//! A saved network is in at most one group, and deleting a group keeps its
//! networks.

use anyhow::Result;
use ray_proto::ipc::UnixTimestampSecs;

use super::global_settings::{load, load_in, now_unix_secs, save_settings_in};
use super::networks::{save_network_unlocked, write_lock};
use super::paths::*;
use super::schema::*;

/// Validate a local network group name: trimmed, non-empty, <= 64 chars, no
/// control characters.
pub fn validate_group_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    anyhow::ensure!(!trimmed.is_empty(), "group name cannot be empty");
    anyhow::ensure!(
        trimmed.chars().count() <= 64,
        "group name must be at most 64 characters"
    );
    anyhow::ensure!(
        !trimmed.chars().any(char::is_control),
        "group name cannot contain control characters"
    );
    Ok(trimmed.to_string())
}

/// Default sort key for networks: creation timestamp ascending (legacy networks
/// without `created_at` sort first as 0), then name ascending.
pub fn network_sort_key(created_at: Option<UnixTimestampSecs>, name: &str) -> (u64, String) {
    (
        created_at.map(UnixTimestampSecs::as_secs).unwrap_or(0),
        name.to_ascii_lowercase(),
    )
}

/// Order network names oldest first (see [`network_sort_key`]), which decides
/// who answers a hostname that several networks hold.
pub fn sort_by_age(names: &mut [String], networks: &[NetworkConfig]) {
    names.sort_by_cached_key(|name| {
        let config = networks.iter().find(|network| &network.name == name);
        network_sort_key(config.and_then(|network| network.created_at), name)
    });
}

/// Return all local network groups in display order: explicit groups from
/// `settings.toml` sorted stably by `created_at` ascending, followed by any
/// group name referenced only on a network config.
pub fn effective_network_groups(cfg: &AppConfig) -> Vec<NetworkGroup> {
    let mut groups = cfg.network_groups.clone();
    groups.sort_by_key(|g| g.created_at);
    let mut nets: Vec<&NetworkConfig> = cfg.networks.iter().collect();
    nets.sort_by_key(|n| network_sort_key(n.created_at, &n.name));
    for net in nets {
        if let Some(group) = net.group.as_deref()
            && !groups.iter().any(|g| g.name.eq_ignore_ascii_case(group))
        {
            groups.push(NetworkGroup {
                name: group.to_string(),
                created_at: UnixTimestampSecs::from_secs(0),
            });
        }
    }
    groups
}

/// Read all local network groups in display order.
pub fn list_network_groups() -> Result<Vec<NetworkGroup>> {
    let cfg = load()?;
    Ok(effective_network_groups(&cfg))
}

/// Create a local network group in `settings.toml`, rejecting case-insensitive
/// duplicates.
pub fn create_network_group(raw_name: &str) -> Result<NetworkGroup> {
    let name = validate_group_name(raw_name)?;
    let dir = config_dir()?;
    let _guard = write_lock()?;
    let mut cfg = load_in(&dir)?;
    if let Some(existing) = cfg
        .network_groups
        .iter()
        .find(|g| g.name.eq_ignore_ascii_case(&name))
    {
        anyhow::bail!("group '{}' already exists", existing.name);
    }
    if let Some(existing) = cfg
        .networks
        .iter()
        .filter_map(|n| n.group.as_deref())
        .find(|g| g.eq_ignore_ascii_case(&name))
    {
        anyhow::bail!("group '{existing}' already exists");
    }
    let group = NetworkGroup {
        name,
        created_at: now_unix_secs(),
    };
    cfg.network_groups.push(group.clone());
    save_settings_in(&dir, &cfg)?;
    Ok(group)
}

/// Rename a local network group and update every network assigned to it.
pub fn rename_network_group(raw_old: &str, raw_new: &str) -> Result<NetworkGroup> {
    let old_name = raw_old.trim();
    anyhow::ensure!(!old_name.is_empty(), "group name cannot be empty");
    let new_name = validate_group_name(raw_new)?;
    let dir = config_dir()?;
    let _guard = write_lock()?;
    let mut cfg = load_in(&dir)?;
    let existing_idx = cfg
        .network_groups
        .iter()
        .position(|g| g.name.eq_ignore_ascii_case(old_name));
    let used_by_net = cfg.networks.iter().any(|n| n.in_group(old_name));
    if existing_idx.is_none() && !used_by_net {
        anyhow::bail!("group '{old_name}' not found");
    }
    let conflict = cfg
        .network_groups
        .iter()
        .enumerate()
        .find(|(i, g)| Some(*i) != existing_idx && g.name.eq_ignore_ascii_case(&new_name));
    if let Some((_, other)) = conflict {
        anyhow::bail!("group '{}' already exists", other.name);
    }
    if let Some(other) = cfg
        .networks
        .iter()
        .filter_map(|n| n.group.as_deref())
        .find(|g| !g.eq_ignore_ascii_case(old_name) && g.eq_ignore_ascii_case(&new_name))
    {
        anyhow::bail!("group '{other}' already exists");
    }

    let renamed = if let Some(idx) = existing_idx {
        cfg.network_groups[idx].name = new_name.clone();
        cfg.network_groups[idx].clone()
    } else {
        let group = NetworkGroup {
            name: new_name.clone(),
            created_at: now_unix_secs(),
        };
        cfg.network_groups.push(group.clone());
        group
    };
    save_settings_in(&dir, &cfg)?;

    for net in &mut cfg.networks {
        if net.in_group(old_name) {
            net.group = Some(new_name.clone());
            save_network_unlocked(&dir, net)?;
        }
    }
    Ok(renamed)
}

/// Delete a local network group and unassign any networks in it (keeping the
/// networks themselves intact). Returns the number of unassigned networks.
pub fn delete_network_group(raw_name: &str) -> Result<usize> {
    let name = raw_name.trim();
    anyhow::ensure!(!name.is_empty(), "group name cannot be empty");
    let dir = config_dir()?;
    let _guard = write_lock()?;
    let mut cfg = load_in(&dir)?;
    let before = cfg.network_groups.len();
    cfg.network_groups
        .retain(|g| !g.name.eq_ignore_ascii_case(name));
    let removed_entry = cfg.network_groups.len() != before;
    let mut unassigned = 0usize;
    for net in &mut cfg.networks {
        if net.in_group(name) {
            net.group = None;
            save_network_unlocked(&dir, net)?;
            unassigned += 1;
        }
    }
    if !removed_entry && unassigned == 0 {
        anyhow::bail!("group '{name}' not found");
    }
    if removed_entry {
        save_settings_in(&dir, &cfg)?;
    }
    Ok(unassigned)
}

/// Assign a saved network to a local group (auto-creating the group if needed),
/// or clear its group when `raw_group` is `None` or empty.
pub fn assign_network_group(network: &str, raw_group: Option<&str>) -> Result<Option<String>> {
    let dir = config_dir()?;
    let _guard = write_lock()?;
    let mut cfg = load_in(&dir)?;
    let Some(net_idx) = cfg.networks.iter().position(|n| n.name == network) else {
        anyhow::bail!("network '{network}' not found");
    };
    let canonical = match raw_group.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let valid = validate_group_name(raw)?;
            let canonical = if let Some(existing) = cfg
                .network_groups
                .iter()
                .find(|g| g.name.eq_ignore_ascii_case(&valid))
            {
                existing.name.clone()
            } else {
                cfg.network_groups.push(NetworkGroup {
                    name: valid.clone(),
                    created_at: now_unix_secs(),
                });
                save_settings_in(&dir, &cfg)?;
                valid
            };
            Some(canonical)
        }
        None => None,
    };
    let net = &mut cfg.networks[net_idx];
    if net.group != canonical {
        net.group = canonical.clone();
        save_network_unlocked(&dir, net)?;
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::global_settings::update_settings;
    use crate::config::networks::{load_network, save_network};

    #[test]
    fn network_groups_lifecycle_and_created_at_order() {
        let tmp = tempfile::tempdir().unwrap();
        set_thread_config_dir(tmp.path().to_path_buf());

        save_network(&empty_network_config("acme-prod")).unwrap();
        save_network(&empty_network_config("acme-staging")).unwrap();
        save_network(&empty_network_config("home-lab")).unwrap();

        // Create groups, rejecting case-insensitive duplicates and empty names.
        let work = create_network_group("Work").unwrap();
        assert_eq!(work.name, "Work");
        assert!(create_network_group("work").is_err());
        assert!(create_network_group("   ").is_err());
        assert!(create_network_group("bad\nname").is_err());

        // Assign with different casing canonicalizes to the existing group.
        let assigned = assign_network_group("acme-prod", Some("work")).unwrap();
        assert_eq!(assigned.as_deref(), Some("Work"));
        // Assign to a new group auto-creates it.
        let personal = assign_network_group("home-lab", Some("Personal")).unwrap();
        assert_eq!(personal.as_deref(), Some("Personal"));

        // Rename updates settings and every assigned network.
        let renamed = rename_network_group("work", "Company A").unwrap();
        assert_eq!(renamed.name, "Company A");
        assert_eq!(
            load_network("acme-prod").unwrap().unwrap().group.as_deref(),
            Some("Company A")
        );
        assert_eq!(
            load_network("home-lab").unwrap().unwrap().group.as_deref(),
            Some("Personal")
        );

        // Explicit created_at ordering is respected (not alphabetical).
        update_settings(|cfg| {
            cfg.network_groups = vec![
                NetworkGroup {
                    name: "Personal".to_string(),
                    created_at: UnixTimestampSecs::from_secs(200),
                },
                NetworkGroup {
                    name: "Company A".to_string(),
                    created_at: UnixTimestampSecs::from_secs(100),
                },
                NetworkGroup {
                    name: "Alpha Later".to_string(),
                    created_at: UnixTimestampSecs::from_secs(300),
                },
            ];
            Ok(())
        })
        .unwrap();
        let names: Vec<String> = list_network_groups()
            .unwrap()
            .into_iter()
            .map(|g| g.name)
            .collect();
        assert_eq!(names, vec!["Company A", "Personal", "Alpha Later"]);

        // Delete unassigns networks without deleting the networks themselves.
        let unassigned = delete_network_group("Company A").unwrap();
        assert_eq!(unassigned, 1);
        assert!(load_network("acme-prod").unwrap().unwrap().group.is_none());
        assert!(delete_network_group("Company A").is_err());

        // Clear assignment directly.
        assert!(assign_network_group("home-lab", None).unwrap().is_none());
        assert!(load_network("home-lab").unwrap().unwrap().group.is_none());
    }

    #[test]
    fn networks_are_ordered_by_age_and_then_name() {
        let networks: Vec<NetworkConfig> = [("work", 10), ("home", 20), ("lab", 10)]
            .into_iter()
            .map(|(name, created)| NetworkConfig {
                name: name.to_string(),
                created_at: Some(UnixTimestampSecs::from_secs(created)),
                ..Default::default()
            })
            .collect();
        let mut names = ["home", "work", "lab"].map(String::from).to_vec();
        sort_by_age(&mut names, &networks);
        assert_eq!(names, ["lab", "work", "home"]);
    }
}
