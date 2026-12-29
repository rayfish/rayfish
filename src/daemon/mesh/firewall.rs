//! A firewall edit applies to live traffic at once, and a failed save is logged
//! without undoing the edit.

use super::super::ipc_dispatch::save_global;
use super::super::*;

/// Persist firewall config to disk, logging (not failing) on a write error. The
/// in-memory `ArcSwap` already holds the new rules; a failed write only means
/// they won't survive a daemon restart.
fn save_firewall_warn(config: &firewall::FirewallConfig) {
    if let Err(e) = firewall::save_firewall(config) {
        tracing::warn!(error = %e, "failed to persist firewall config");
    }
}

impl NetworkRegistry {
    // -----------------------------------------------------------------------
    // Firewall handlers
    // -----------------------------------------------------------------------

    pub async fn firewall_add(
        &self,
        direction: firewall::Direction,
        action: firewall::Action,
        protocol: firewall::Protocol,
        port: Option<&str>,
        peer: Option<&str>,
        network: Option<&str>,
    ) -> OpResult<Done> {
        // ICMP has no ports, so such a rule would never match.
        if protocol == firewall::Protocol::Icmp && port.is_some() {
            return op_err("icmp has no ports; remove --port");
        }
        // A port spec may be a comma-separated list (e.g. `80,443` or
        // `22,8000-9000`): each item is its own range and becomes its own rule,
        // since a FirewallRule carries a single contiguous PortRange. `None` (no
        // --port) yields a single port-agnostic rule.
        let ports: Vec<Option<firewall::PortRange>> = match port {
            Some(s) => match firewall::parse_port_list(s) {
                Ok(ranges) => ranges.into_iter().map(Some).collect(),
                Err(e) => {
                    return op_err(e.to_string());
                }
            },
            None => vec![None],
        };
        // Resolve the peer to its **device** endpoint id (accepts hostname, mesh
        // IPv4/IPv6, short id, full endpoint id, or a paired user identity). An
        // `in` rule stores the user identity when it is known, so that it names
        // every device of that user. Inbound matching also accepts the device id
        // (see `firewall::PeerIds`), which is what is stored when the pairing is
        // not known yet. Outbound matches the device id only.
        let peer = match peer {
            Some(s) => match self.resolve_peer_flexible(s).await {
                Some(device_id) => {
                    let id = match direction {
                        firewall::Direction::In => self.device_user_map.resolve(&device_id),
                        firewall::Direction::Out => device_id,
                    };
                    firewall::PeerFilter::Identity(id)
                }
                None => {
                    return op_err(format!(
                        "unknown peer '{s}' (try a hostname, mesh IP, short id, or identity)"
                    ));
                }
            },
            None => firewall::PeerFilter::Any,
        };

        // The `network` field is a match filter, not a reference that must
        // resolve now: a rule scoped to a network this node hasn't joined yet
        // (or has temporarily left) is kept and simply never matches until the
        // node is on that network. We only warn on an unknown name so typos
        // are still surfaced without rejecting the rule.
        let unknown_network = network.filter(|net| !self.networks.contains_key(*net));
        if let Some(net) = unknown_network {
            tracing::warn!(network = %net, "firewall rule scoped to a network this node is not on");
        }
        self.edit_firewall(|config| {
            for port in ports.iter().cloned() {
                let rule = firewall::FirewallRule {
                    direction,
                    action,
                    protocol,
                    port,
                    peer: peer.clone(),
                    network: network.map(str::to_string),
                    origin: firewall::RuleOrigin::Local,
                };
                // A new rule supersedes a contradicting one with the *same selector*
                // (direction/proto/port/peer/network, ignoring action): drop the old
                // entry, then insert at the front so it wins under first-match. So
                // `deny in icmp` after the seeded `allow in icmp` makes deny prevail
                // (and re-adding `allow` flips it back) without leaving dead rules. A
                // narrower selector (e.g. `deny in icmp --peer X`) keeps the broader
                // rule and just layers ahead of it. With a comma list each range
                // inserts at the front, so they end up in reverse spec order; order
                // doesn't matter between same-action rules that differ only by port.
                config.rules.retain(|r| !firewall::same_selector(r, &rule));
                config.rules.insert(0, rule);
            }
        });
        let count = ports.len();
        let plural = if count == 1 { "rule" } else { "rules" };
        let message = match unknown_network {
            Some(net) => {
                format!("{count} {plural} added (note: not currently on network '{net}')")
            }
            None => format!("{count} {plural} added"),
        };
        Ok(Done(message))
    }

    pub fn firewall_remove(&self, index: usize) -> OpResult<Done> {
        // The bound is checked inside the edit: checked first, a concurrent
        // removal could shrink the list before this one ran.
        let removed = self.firewall.try_edit(
            |c| {
                let len = c.rules.len();
                if index >= len {
                    return Err(format!("index {index} out of range (have {len} rules)"));
                }
                c.rules.remove(index);
                Ok(())
            },
            save_firewall_warn,
        );
        removed.map_err(OpError::msg)?;
        Ok(Done("rule removed".to_string()))
    }

    pub fn firewall_show(&self) -> FirewallView {
        let config = self.firewall.get_config();
        FirewallView {
            default_inbound: config.default_inbound,
            default_outbound: config.default_outbound,
            reject: config.reject,
            disabled: config.disabled,
            rules: firewall::rule_views(&config.rules),
        }
    }

    /// `ray firewall test`: how the firewall would treat a new packet from or to
    /// `peer`. [`firewall::SharedFirewall::explain`] decides it from the inputs
    /// the data path would pass for that packet (`forward::spawn_peer_reader`
    /// inbound, `forward::prepare_datagrams` outbound). Read-only.
    pub(crate) async fn firewall_test(
        &self,
        peer: &str,
        direction: firewall::Direction,
        protocol: firewall::Protocol,
        port: Option<u16>,
        network: Option<&str>,
    ) -> IpcMessage {
        let device = match network {
            Some(net) if !self.networks.contains_key(net) => {
                return ipc_err(format!("network '{net}' not found"));
            }
            Some(net) => self.resolve_peer_in_network(net, peer),
            None => self.resolve_peer_flexible(peer).await,
        };
        let Some(device) = device else {
            return ipc_err(format!(
                "unknown peer '{peer}' (try a hostname, mesh IP, short id, or identity)"
            ));
        };
        let me = self.transport.endpoint.id();
        if device == me {
            return ipc_err(format!(
                "'{peer}' is this node; the firewall only checks traffic to and from peers"
            ));
        }
        let peer_ip = derive_ipv6(&device);
        let info =
            match firewall::probe_packet(direction, protocol, port, derive_ipv6(&me), peer_ip) {
                Ok(info) => info,
                Err(e) => return ipc_err(e.to_string()),
            };
        let connected = self.peers.ipv6_for_id(&device).is_some();
        // Inbound also sees the peer as its user identity. An offline peer has no
        // entry in the live map, so take what it will say on connecting from the
        // roster.
        let mut user = self.device_user_map.resolve(&device);
        if user == device && !connected {
            user = self
                .networks
                .iter()
                .find_map(|entry| {
                    let state = entry.state.read().unwrap();
                    state.group.members.get(&device)?.user_identity
                })
                .unwrap_or(device);
        }
        let matched = match direction {
            firewall::Direction::In => user,
            firewall::Direction::Out => device,
        };
        // A network-scoped rule asks whether we share the network with the peer,
        // which the data path answers from the live connection. An offline peer
        // has none, so answer for the networks it would share on connecting: the
        // ones whose roster lists it.
        let shares = |net: &str| {
            if connected {
                self.peers.shares_network_v6(&peer_ip, net)
            } else {
                self.networks.get(net).is_some_and(|handle| {
                    handle
                        .state
                        .read()
                        .unwrap()
                        .group
                        .members
                        .is_member(&device)
                })
            }
        };
        let ids = firewall::PeerIds {
            device: &device,
            user: &user,
        };
        let verdict = self.firewall.explain(direction, &info, ids, shares);

        // Collected before filtering: `shares` reads `self.networks`, and holding
        // an iterator into a DashMap while reading it again can deadlock.
        let mut names: Vec<String> = self
            .networks
            .iter()
            .map(|entry| entry.key().clone())
            .collect();
        names.sort();
        let networks = names.into_iter().filter(|net| shares(net)).collect();
        let peer_name = self
            .networks
            .iter()
            .find_map(|entry| {
                let state = entry.state.read().unwrap();
                state
                    .group
                    .members
                    .get(&device)
                    .and_then(|m| m.hostname.clone())
            })
            .unwrap_or_else(|| device.fmt_short().to_string());
        let (rule_index, rule) = match &verdict.decided_by {
            firewall::DecidedBy::Rule { index, rule } => {
                (Some(*index), Some(firewall::rule_view(rule)))
            }
            firewall::DecidedBy::Disabled | firewall::DecidedBy::Default => (None, None),
        };
        IpcMessage::FirewallTestResult {
            peer_name,
            identity: matched.fmt_short().to_string(),
            action: verdict.action,
            rule_index,
            rule,
            disabled: verdict.decided_by == firewall::DecidedBy::Disabled,
            reject: verdict.reject,
            return_traffic: verdict.return_traffic,
            networks,
            connected,
        }
    }

    /// Coordinator-only: replace a network's suggested firewall rules and
    /// republish the signed blob. Authority comes from holding the per-network
    /// secret key (so any admin granted the key can suggest). Suggestions are
    /// advisory on every network; each node queues or auto-accepts them.
    pub(crate) async fn firewall_suggest(
        self: &Arc<Self>,
        network: &str,
        suggestions: SuggestedFirewall,
    ) -> IpcMessage {
        let Some(h) = self.networks.get(network) else {
            return ipc_err(format!("network '{network}' not found"));
        };
        let has_key = h.state.read().unwrap().network_secret_key.is_some();
        let (state, dht_notify) = (Arc::clone(&h.state), h.dht_notify.clone());
        drop(h);
        if !has_key {
            return ipc_err("only a coordinator (network key holder) can suggest firewall rules");
        }
        let count: usize = suggestions.len();
        {
            let mut s = state.write().unwrap();
            s.group.suggested_firewall = suggestions;
        }
        // The suggestions are live either way, and the publisher retries a
        // failed save, so still nudge members and apply them here.
        let saved =
            update_snapshot_and_publish(&state, &self.transport.blob_store, &dht_notify).await;
        // Nudge connected members to reconverge from the freshly-published signed
        // record now, instead of waiting for the group poller. Like the
        // rename flow, this is a payload-free trigger, the suggestions still come
        // exclusively from the network-key-signed blob, never from this message.
        let net_pubkey = state.read().unwrap().network_public_key;
        broadcast_member_sync(self, net_pubkey, network, None).await;
        // The coordinator is the blob's source, so the group poller's hash
        // check (local == published) short-circuits and it never re-applies its
        // own authored suggestions. Materialize them here so the coordinator is
        // subject to its own rules like any other member (auto-take or queue).
        apply_suggested_firewall(
            &self.firewall,
            self.transport.endpoint.id(),
            network,
            &state,
        );
        let message = if saved {
            format!("published firewall suggestions for '{network}' ({count} subjects)")
        } else {
            format!(
                "set firewall suggestions for '{network}' ({count} subjects)\n{}",
                unsaved_snapshot_warning(network)
            )
        };
        IpcMessage::Ok { message }
    }

    pub(crate) fn firewall_suggestions(&self, network: &str) -> IpcMessage {
        let Some(h) = self.networks.get(network) else {
            return ipc_err(format!("network '{network}' not found"));
        };
        let suggestions = h.state.read().unwrap().group.suggested_firewall.clone();
        IpcMessage::FirewallSuggestionsResponse { suggestions }
    }

    /// Materialized suggested rules awaiting manual review (`ray firewall
    /// pending`). Returns the rules as structured views; the CLI renders them as
    /// an interactive picker on a TTY or a static table otherwise.
    pub(crate) fn firewall_pending(&self, network: &str) -> OpResult<Vec<FirewallRuleView>> {
        let Some(h) = self.networks.get(network) else {
            return op_err(format!("network '{network}' not found"));
        };
        let pending = h.state.read().unwrap().pending_suggestions.clone();
        Ok(firewall::rule_views(&pending))
    }

    /// Resolve individual queued suggestions from the interactive picker: install
    /// the rules whose view is in `accept`, drop both `accept`+`deny` from the
    /// queue, and persist. Matching is by view value so it's robust to queue
    /// reordering between fetch and resolve.
    pub(crate) fn firewall_resolve_suggestions(
        &self,
        network: &str,
        accept: &[FirewallRuleView],
        deny: &[FirewallRuleView],
    ) -> IpcMessage {
        let Some(h) = self.networks.get(network) else {
            return ipc_err(format!("network '{network}' not found"));
        };
        let accept_set: HashSet<&FirewallRuleView> = accept.iter().collect();
        let deny_set: HashSet<&FirewallRuleView> = deny.iter().collect();

        // Partition the queue: keep the still-undecided rules; collect accepted.
        let mut accepted_rules = Vec::new();
        {
            let mut s = h.state.write().unwrap();
            let mut remaining = Vec::new();
            for rule in std::mem::take(&mut s.pending_suggestions) {
                let view = firewall::rule_view(&rule);
                if accept_set.contains(&view) {
                    accepted_rules.push(rule);
                } else if deny_set.contains(&view) {
                    // dropped
                } else {
                    remaining.push(rule);
                }
            }
            s.pending_suggestions = remaining;
        }
        let current = self.suggested_now(network, &h.state);

        let n_accept = accepted_rules.len();
        let n_deny = deny.len();
        if !accepted_rules.is_empty() {
            // Read and replace in one edit, so a concurrent one is not lost.
            self.edit_firewall(|c| c.merge_network_rules(network, accepted_rules, &current));
        }
        IpcMessage::Ok {
            message: format!(
                "accepted {n_accept}, denied {n_deny} suggested rules for '{network}'"
            ),
        }
    }

    /// What `network` suggests for this node now. Without a hostname that cannot
    /// be told, so the installed rules count as still suggested and none is lost.
    fn suggested_now(
        &self,
        network: &str,
        state: &SharedNetworkState,
    ) -> Vec<firewall::FirewallRule> {
        suggested_rules(self.transport.endpoint.id(), network, state).map_or_else(
            || self.firewall.get_config().rules.clone(),
            |(rules, _)| rules,
        )
    }

    /// Accept the queued suggested rules for a network: add them to the installed
    /// `Network(net)` set, persist, and clear the queue.
    pub(crate) fn firewall_accept(&self, network: &str) -> OpResult<Done> {
        let Some(h) = self.networks.get(network) else {
            return op_err(format!("network '{network}' not found"));
        };
        let rules = std::mem::take(&mut h.state.write().unwrap().pending_suggestions);
        let current = self.suggested_now(network, &h.state);
        drop(h);
        if rules.is_empty() {
            return op_err(format!("no pending suggested rules for '{network}'"));
        }
        let count = rules.len();
        self.edit_firewall(|c| c.merge_network_rules(network, rules, &current));
        Ok(Done(format!(
            "accepted {count} suggested rules from '{network}'"
        )))
    }

    /// Discard the queued suggested rules for a network without installing them.
    pub(crate) fn firewall_deny(&self, network: &str) -> OpResult<Done> {
        let Some(h) = self.networks.get(network) else {
            return op_err(format!("network '{network}' not found"));
        };
        let mut s = h.state.write().unwrap();
        let count = s.pending_suggestions.len();
        s.pending_suggestions.clear();
        Ok(Done(format!(
            "discarded {count} pending suggested rules for '{network}'"
        )))
    }

    /// Re-materialize a network's coordinator-suggested rules under this node's
    /// current consent setting: with `net.auto-accept-firewall` on it installs
    /// the queued set, with it off it just (re)queues. Called after the setting
    /// is persisted so turning it on takes effect immediately rather than at the
    /// next suggestion.
    pub(crate) fn reapply_suggested_firewall(&self, network: &str) {
        if let Some(h) = self.networks.get(network) {
            apply_suggested_firewall(
                &self.firewall,
                self.transport.endpoint.id(),
                network,
                &h.state,
            );
        }
    }

    /// `ray firewall default allow|deny` flips the **inbound** default (the
    /// outbound default stays `Allow`, you always initiate freely). `allow`
    /// restores the old permissive inbound posture; `deny` is the secure default.
    /// Inbound ICMP-allow is a separate built-in default and is unaffected.
    pub fn firewall_default(&self, action: firewall::Action) -> OpResult<Done> {
        self.firewall_config_set(FirewallKey::DefaultIn, &action.to_string())
    }

    /// Read-modify-write the live firewall config and persist it (logging on
    /// write error), serialized with every other edit. See
    /// [`firewall::SharedFirewall::try_edit`].
    fn edit_firewall(&self, edit: impl FnOnce(&mut firewall::FirewallConfig)) {
        self.firewall.edit(edit, save_firewall_warn);
    }

    /// Apply one firewall settings key (`ray firewall on|off|reject|default`,
    /// or `ray config set firewall.*`).
    ///
    /// Hot-swaps rather than doing a load/mutate/save: the packet path reads the
    /// config from a lock-free `ArcSwap`, so the edit has to be swapped into it
    /// for `ray firewall off` to take effect now instead of at the next daemon
    /// restart. A rejected value never reaches the swap. Parsing and validation belong to
    /// the registry (`settings::apply_firewall`); this method owns the live swap,
    /// the persist, and the per-key confirmation message.
    pub(crate) fn firewall_config_set(&self, key: FirewallKey, value: &str) -> OpResult<Done> {
        let applied: Result<String> = self.firewall.try_edit(
            |config| {
                settings::apply_firewall(config, key, value)?;
                Ok(firewall_set_message(config, key))
            },
            save_firewall_warn,
        );
        applied.map(Done).map_err(|e| OpError::msg(e.to_string()))
    }

    /// Render one firewall settings key from the live config.
    pub(crate) fn firewall_config_get(&self, key: FirewallKey) -> IpcMessage {
        IpcMessage::ConfigValues {
            rows: self.firewall_config_rows(Some(key)),
        }
    }

    /// Firewall settings as `(key, value)` rows, read from the live config so a
    /// get agrees with what the packet path is enforcing. `None` renders every
    /// key, which is how the bare `ray config get` picks them up alongside the
    /// globals.
    pub(crate) fn firewall_config_rows(&self, key: Option<FirewallKey>) -> Vec<(String, String)> {
        let config = self.firewall.get_config();
        let keys: Vec<FirewallKey> = match key {
            Some(k) => vec![k],
            None => FirewallKey::ALL.to_vec(),
        };
        keys.into_iter()
            .map(|k| (k.name().to_string(), settings::render_firewall(&config, k)))
            .collect()
    }
}

impl Daemon {
    // Thin delegates so the `ray-mobile` FFI (which can only reach public
    // Daemon methods, not the pub(crate) registry) keeps its firewall
    // surface. The logic lives on NetworkRegistry.
    pub async fn firewall_add(
        &self,
        direction: firewall::Direction,
        action: firewall::Action,
        protocol: firewall::Protocol,
        port: Option<&str>,
        peer: Option<&str>,
        network: Option<&str>,
    ) -> OpResult<Done> {
        self.registry
            .firewall_add(direction, action, protocol, port, peer, network)
            .await
    }

    pub fn firewall_remove(&self, index: usize) -> OpResult<Done> {
        self.registry.firewall_remove(index)
    }

    pub fn firewall_show(&self) -> FirewallView {
        self.registry.firewall_show()
    }

    pub fn firewall_default(&self, action: firewall::Action) -> OpResult<Done> {
        self.registry.firewall_default(action)
    }

    pub fn firewall_default_outbound(&self, action: firewall::Action) -> OpResult<Done> {
        self.registry
            .firewall_config_set(FirewallKey::DefaultOut, &action.to_string())
    }

    pub fn firewall_set_enabled(&self, enabled: bool) -> OpResult<Done> {
        self.registry
            .firewall_config_set(FirewallKey::Enabled, if enabled { "on" } else { "off" })
    }

    pub fn firewall_set_reject(&self, reject: bool) -> OpResult<Done> {
        self.registry
            .firewall_config_set(FirewallKey::Reject, if reject { "on" } else { "off" })
    }

    pub fn firewall_pending_rules(&self, network: &str) -> OpResult<Vec<FirewallRuleView>> {
        self.registry.firewall_pending(network)
    }

    pub fn firewall_accept_suggestions(&self, network: &str) -> OpResult<Done> {
        self.registry.firewall_accept(network)
    }

    pub fn firewall_deny_suggestions(&self, network: &str) -> OpResult<Done> {
        self.registry.firewall_deny(network)
    }

    /// Apply the `ssh` settings key (`ray firewall ssh on|off`, `ray config set
    /// ssh <on|off>`), which is more than a config write: it also seeds/removes
    /// the port's passthrough so SSH packets reach the listener under
    /// the deny-inbound default, and starts/stops the listeners if the data plane
    /// is active. The key is served here, not by the generic `config_apply` path,
    /// precisely so those side effects cannot be bypassed: `ssh_enabled` written
    /// on its own leaves the node advertising SSH with nothing listening.
    pub fn ssh_config_set(self: &Arc<Self>, value: &str) -> OpResult<Done> {
        // Where there is no SSH server to start, turning it on would write
        // `ssh_enabled = true` and open its port for a listener that never
        // arrives. Rejected before anything is persisted, so the config and the
        // firewall stay consistent with what the daemon can actually do.
        // `off` still goes through, so a config carried over from another
        // platform can be turned back off here.
        if let Some(reason) = mesh_ssh_unavailable(crate::instance::is_rootless())
            && settings::parse_bool(value, false).unwrap_or(false)
        {
            return op_err(format!("{reason}; nothing was changed"));
        }
        // The registry parses and writes the field; everything below is the side
        // effects it deliberately does not do.
        let app_config = save_global(GlobalKey::Ssh, value, false)?;
        let enabled = app_config.ssh_enabled;
        // Open/close the configured port at the packet layer.
        self.registry.firewall.set_ssh_passthrough(
            enabled,
            app_config.ssh_port,
            save_firewall_warn,
        );
        // Reflect immediately if the data plane is up (else activate() starts it).
        #[cfg(feature = "desktop")]
        if self.active.load(Ordering::SeqCst) {
            if enabled {
                self.start_ssh();
            } else {
                self.stop_ssh();
            }
        }
        // Nudge: enabling the server does nothing until a peer is authorized. If
        // no network or global rule has any `ssh_allow` entry yet, tell the user
        // the next step.
        let has_allow = !app_config.ssh_allow.is_empty()
            || app_config
                .networks
                .iter()
                .any(|n| !n.ssh_allow.is_empty() || !n.managed_ssh_allow.is_empty());
        // Only the desktop build appends the host-firewall warning below.
        #[cfg_attr(not(feature = "desktop"), allow(unused_mut))]
        let mut message = if enabled && !has_allow {
            "mesh SSH on. No peer is authorized yet. Grant access with \
             `ray firewall ssh allow <network> <peer>` (use `*` for all shared \
             networks, and `*` for any peer)."
                .to_string()
        } else {
            format!("mesh SSH {}", if enabled { "on" } else { "off" })
        };
        // A host firewall that allows "22/tcp" does not allow the port mesh SSH
        // actually listens on, and the resulting failure looks like a network
        // problem rather than a firewall one. Permit it on the mesh interface
        // through UFW or ip6tables, or report the remaining host firewall block.
        // Desktop-only: the embedded SSH server (and the port NAT it needs) is
        // not part of the Android library, so there is nothing to warn about.
        //
        // The probe shells out, and this sync handler runs on an async worker,
        // so hand the worker's other tasks off while it runs. A current-thread
        // runtime cannot do that and has no other worker to starve.
        #[cfg(feature = "desktop")]
        if enabled
            && let Some(warning) = {
                let tun_name = self.registry.tun_name.load().as_str().to_owned();
                let port = crate::forward::SSH_LISTEN_PORT;
                let probe =
                    move || crate::hostfw::ensure_inbound_tcp(&tun_name, port).warning(port);
                match tokio::runtime::Handle::try_current() {
                    Ok(handle)
                        if handle.runtime_flavor()
                            == tokio::runtime::RuntimeFlavor::MultiThread =>
                    {
                        tokio::task::block_in_place(probe)
                    }
                    _ => probe(),
                }
            }
        {
            tracing::warn!("{warning}");
            message.push_str("\n\n");
            message.push_str(&warning);
        }
        Ok(Done(message))
    }

    /// Change the port peers dial for mesh SSH without restarting its internal
    /// listener. The packet rewrite and managed firewall rule change together.
    pub fn ssh_port_config_set(self: &Arc<Self>, value: &str) -> OpResult<Done> {
        let app_config = save_global(GlobalKey::SshPort, value, false)?;
        self.registry.firewall.set_ssh_passthrough(
            app_config.ssh_enabled,
            app_config.ssh_port,
            save_firewall_warn,
        );
        crate::forward::set_ssh_nat_port(app_config.ssh_port);
        #[cfg(feature = "desktop")]
        if self.active.load(Ordering::SeqCst) && app_config.ssh_enabled {
            self.stop_ssh();
            self.start_ssh();
        }
        #[cfg(all(target_os = "macos", feature = "desktop"))]
        if self.active.load(Ordering::SeqCst)
            && self.app_ssh_helper.load(Ordering::SeqCst)
            && app_config.v4_bridge
        {
            self.stop_v4_bridge();
            self.start_v4_bridge();
        }
        Ok(Done(format!(
            "mesh SSH port set to {}. Connect with `ssh -p {} <user>@<host>.ray`.",
            app_config.ssh_port, app_config.ssh_port
        )))
    }

    /// Write the `pf-passthrough` setting and make the live pf anchor follow it.
    ///
    /// Its own setter for the same reason `v4-bridge` has one, with more at
    /// stake: a write that waited for the next restart would leave the mesh dead
    /// for the rest of the session on a host whose other VPN is already
    /// default-denying.
    pub(crate) fn pf_passthrough_config_set(self: &Arc<Self>, value: &str) -> OpResult<Done> {
        let enabled = save_global(GlobalKey::PfPassthrough, value, false)?.pf_passthrough;
        // Reflect immediately if the data plane is up (else activate() loads it).
        #[cfg(all(target_os = "macos", feature = "desktop"))]
        if self.active.load(Ordering::SeqCst) {
            if enabled {
                let tun = self.registry.tun_name.load().as_str().to_owned();
                if let Err(e) = crate::hostfw::install_tun_passthrough(&tun) {
                    return op_err(format!("failed to load the pf passthrough anchor: {e:#}"));
                }
            } else {
                crate::hostfw::remove_tun_passthrough();
            }
        }
        Ok(Done(format!(
            "pf passthrough {}. {}",
            if enabled { "on" } else { "off" },
            if enabled {
                "Mesh traffic is passed ahead of any other VPN's pf ruleset, so the \
                     mesh keeps working while that VPN is connected. Nothing leaves this \
                     host in the clear: the rule matches the mesh interface only, and what \
                     the daemon sends on is still routed by the table that VPN owns."
            } else {
                "Another VPN whose ruleset ends in a catch-all block will drop mesh \
                     traffic on this host while it is connected."
            }
        )))
    }

    /// The IPv4 listener bridge's setting and, while it runs, the address and
    /// ports it is bridging, read from the bridge itself.
    pub(crate) fn v4_bridge_show(&self) -> IpcMessage {
        let enabled = config::load().map(|c| c.v4_bridge).unwrap_or(true);
        let idle = ray_proto::ipc::V4BridgeView {
            enabled,
            running: false,
            host_v4: None,
            ports: Vec::new(),
            in_app_helper: false,
        };
        #[cfg(feature = "desktop")]
        let view = match self.v4_bridge.lock().unwrap().as_ref() {
            None => idle,
            Some(bridge) => match &bridge.state {
                Some(state) => ray_proto::ipc::V4BridgeView {
                    running: true,
                    host_v4: state.host_v4(),
                    ports: state.ports(),
                    ..idle
                },
                None => ray_proto::ipc::V4BridgeView {
                    running: true,
                    in_app_helper: true,
                    ..idle
                },
            },
        };
        #[cfg(not(feature = "desktop"))]
        let view = idle;
        IpcMessage::V4BridgeState(view)
    }

    /// Write the `v4-bridge` setting and make the running bridge follow it.
    ///
    /// A plain config write would leave the listeners up until the next restart,
    /// which is the `ssh` bug in a second place, so this key gets its own setter
    /// for the same reason that one does.
    pub(crate) fn v4_bridge_config_set(self: &Arc<Self>, value: &str) -> OpResult<Done> {
        let enabled = save_global(GlobalKey::V4Bridge, value, false)?.v4_bridge;
        // Reflect immediately if the data plane is up (else activate() starts it).
        #[cfg(feature = "desktop")]
        if self.active.load(Ordering::SeqCst) {
            if enabled {
                self.start_v4_bridge();
            } else {
                self.stop_v4_bridge();
            }
        }
        Ok(Done(format!(
            "IPv4 listener bridge {}. {}",
            if enabled { "on" } else { "off" },
            if enabled {
                "A service listening on 0.0.0.0 now answers at this node's mesh \
                     address, for the peers the firewall allows. Services bound to \
                     127.0.0.1 are not bridged."
            } else {
                "Services that listen on IPv4 only are no longer reachable over \
                     the mesh."
            }
        )))
    }

    /// Add or remove a peer from a network's SSH allow list, or across all
    /// shared networks when `network` is `*`. `peer` is `*` (any peer) or a
    /// name/ip/short-id/identity resolved to a user identity. On allow, `users`
    /// is the set of local accounts the peer may log in as (empty = any
    /// non-root user; `"*"` = any incl. root) and **replaces** the peer's prior
    /// users. On deny, the peer's rule is dropped (`users` ignored).
    pub async fn firewall_ssh_allow(
        &self,
        network: &str,
        peer: &str,
        users: Vec<String>,
        allow: bool,
    ) -> OpResult<Done> {
        if !allow {
            return self.firewall_ssh_deny(network, peer).await;
        }
        let app_config = match config::load() {
            Ok(c) => c,
            Err(e) => {
                return op_err(format!("failed to load config: {e}"));
            }
        };
        let ssh_enabled = app_config.ssh_enabled;
        let existing_rule = if network == "*" {
            app_config.ssh_allow.iter().any(|rule| rule.peer == peer)
        } else {
            app_config.networks.iter().any(|net| {
                net.name == network
                    && net
                        .ssh_allow
                        .iter()
                        .chain(&net.managed_ssh_allow)
                        .any(|rule| rule.peer == peer)
            })
        };
        // Resolve the peer to a stored allow-entry: `*` stays literal, otherwise
        // resolve to the peer's **user identity** hex. Accepting a full
        // `EndpointId` directly lets callers pre-authorize an identity before
        // any network or peer join has completed.
        let entry = if peer == "*" || existing_rule {
            // Stored selectors stay recognizable while a peer is offline,
            // including controller-owned grants that must report their owner.
            peer.to_string()
        } else {
            match self.resolve_ssh_peer(network, peer).await {
                Some(id) => self.registry.device_user_map.resolve(&id).to_string(),
                None => return op_err(format!("could not resolve peer: {peer}")),
            }
        };
        let (saved_rule, managed_overlap) = if network == "*" {
            let cfg = match config::update_settings(|cfg| {
                apply_ssh_rule_list(&mut cfg.ssh_allow, &entry, users);
                Ok(())
            }) {
                Ok(cfg) => cfg,
                Err(e) => return op_err(format!("failed to persist SSH settings: {e}")),
            };
            (cfg.ssh_allow.into_iter().find(|r| r.peer == entry), false)
        } else {
            let net =
                match config::update_network(network, |net| apply_ssh_rule(net, &entry, users)) {
                    Ok(Some(net)) => net,
                    Ok(None) => return op_err(format!("no such network: {network}")),
                    Err(error) if error.is::<ManagedSshRule>() => return op_err(error.to_string()),
                    Err(e) => return op_err(format!("failed to persist network config: {e}")),
                };
            let managed_overlap = net.managed_ssh_allow.iter().any(|rule| rule.peer == entry);
            (
                net.ssh_allow.into_iter().find(|r| r.peer == entry),
                managed_overlap,
            )
        };
        // Push the change to any live listener.
        #[cfg(feature = "desktop")]
        self.rebuild_ssh_authz();
        let mut detail = {
            let as_users = match saved_rule.as_ref().map(|r| r.users.as_slice()) {
                Some([]) | None => " as any non-root user".to_string(),
                Some(u) if u.iter().any(|x| x == "*") => " as any user".to_string(),
                Some(u) => format!(" as {}", u.join(",")),
            };
            format!("ssh allow {peer} on {network}{as_users}")
        };
        if managed_overlap {
            detail.push_str(MANAGED_OVERLAP);
        }
        // Mirror of the `ssh on` nudge: a rule with the server off looks like it
        // took effect, but the port still falls through to the host service (which
        // asks for a password), so the failure doesn't point back here.
        if !ssh_enabled {
            detail.push_str(
                "\n\nmesh SSH is off, so this rule is not in effect yet. \
                 Start the server with `ray firewall ssh on`.",
            );
        }
        Ok(Done(detail))
    }

    /// The device an SSH rule names. A full id works before the peer has joined.
    async fn resolve_ssh_peer(&self, network: &str, peer: &str) -> Option<EndpointId> {
        if network == "*" {
            match peer.parse() {
                Ok(id) => Some(id),
                Err(_) => self.registry.resolve_peer_flexible(peer).await,
            }
        } else {
            self.registry
                .resolve_peer_in_network(network, peer)
                .or_else(|| peer.parse().ok())
        }
    }

    /// Remove the local SSH grants of `peer`, in every form they can be stored.
    async fn firewall_ssh_deny(&self, network: &str, peer: &str) -> OpResult<Done> {
        let scope = (network != "*").then_some(network);
        let id = if peer == "*" {
            None
        } else {
            self.resolve_ssh_peer(network, peer).await
        };
        let forms = self.registry.allow_entry_forms(scope, peer, id);
        let mut removed = false;
        let mut managed = false;
        let mut remove = |rules: &mut Vec<config::SshRule>| {
            let before = rules.len();
            rules.retain(|rule| !forms.contains(&rule.peer));
            removed = rules.len() != before;
            removed
        };
        if let Some(network) = scope {
            match config::update_network(network, |net| {
                managed = net
                    .managed_ssh_allow
                    .iter()
                    .any(|rule| forms.contains(&rule.peer));
                if !remove(&mut net.ssh_allow) && managed {
                    return Err(ManagedSshRule.into());
                }
                Ok(())
            }) {
                Ok(Some(_)) => {}
                Ok(None) => return op_err(format!("no such network: {network}")),
                Err(error) if error.is::<ManagedSshRule>() => return op_err(error.to_string()),
                Err(e) => return op_err(format!("failed to persist network config: {e}")),
            }
        } else if let Err(e) = config::update_settings(|cfg| {
            remove(&mut cfg.ssh_allow);
            Ok(())
        }) {
            return op_err(format!("failed to persist SSH settings: {e}"));
        }
        if !removed {
            return op_err(format!("no SSH rule for {peer} on {network}"));
        }
        #[cfg(feature = "desktop")]
        self.rebuild_ssh_authz();
        let mut detail = format!("ssh deny {peer} on {network}");
        if managed {
            detail.push_str(MANAGED_OVERLAP);
        }
        Ok(Done(detail))
    }

    /// Report the SSH server state + global and per-network allow lists.
    pub(crate) fn firewall_ssh_show(&self) -> IpcMessage {
        let (enabled, port, networks) = match config::load() {
            Ok(c) => {
                let mut networks = Vec::new();
                if !c.ssh_allow.is_empty() {
                    let allow = c
                        .ssh_allow
                        .into_iter()
                        .map(|r| ray_proto::ipc::SshAllowView {
                            peer: r.peer,
                            users: r.users,
                        })
                        .collect();
                    networks.push(("*".to_string(), allow));
                }
                networks.extend(
                    c.networks
                        .into_iter()
                        .filter(|n| !n.ssh_allow.is_empty() || !n.managed_ssh_allow.is_empty())
                        .map(|n| {
                            let allow = n
                                .ssh_allow
                                .into_iter()
                                .chain(n.managed_ssh_allow)
                                .map(|r| ray_proto::ipc::SshAllowView {
                                    peer: r.peer,
                                    users: r.users,
                                })
                                .collect();
                            (n.name, allow)
                        }),
                );
                (c.ssh_enabled, c.ssh_port, networks)
            }
            Err(error) => return ipc_err(format!("failed to load SSH settings: {error}")),
        };
        IpcMessage::FirewallSshState {
            enabled,
            port,
            networks,
        }
    }
}

const MANAGED_OVERLAP: &str = "\n\nController policy still grants access to this peer. Local changes do not modify that policy.";

/// The confirmation line for a firewall key, rendered from the config
/// as it stands after the write. Each key keeps the exact string its old handler
/// produced. Note the absence of the global keys' "Restart the daemon" clause:
/// these edits are live the moment the `ArcSwap` swap lands, so claiming
/// otherwise would be false.
fn firewall_set_message(config: &firewall::FirewallConfig, key: FirewallKey) -> String {
    match key {
        FirewallKey::Enabled if config.disabled => {
            "firewall off (all packets allowed on this device)".to_string()
        }
        FirewallKey::Enabled => "firewall on (enforcing rules and defaults)".to_string(),
        FirewallKey::Reject => format!(
            "fail-fast reject {}",
            if config.reject { "on" } else { "off" }
        ),
        FirewallKey::DefaultIn => format!("inbound default set to {}", config.default_inbound),
        FirewallKey::DefaultOut => format!("outbound default set to {}", config.default_outbound),
    }
}

/// Why this node cannot run mesh SSH, or `None` when it can. A build without
/// `desktop` (Android, iOS) has no embedded server, and a rootless instance
/// cannot bind the mesh address.
fn mesh_ssh_unavailable(rootless: bool) -> Option<&'static str> {
    if !cfg!(feature = "desktop") {
        Some("mesh SSH is not available on this device")
    } else if rootless {
        Some("mesh SSH is unavailable in rootless mode")
    } else {
        None
    }
}

/// Normalize an SSH allow rule's user list: a `*` (any user incl. root) collapses
/// the whole list to just `*`; otherwise sort + dedupe. An empty list is left
/// empty, meaning "any non-root user" (the secure default).
fn normalize_ssh_users(mut users: Vec<String>) -> Vec<String> {
    if users.iter().any(|u| u == "*") {
        return vec!["*".to_string()];
    }
    users.sort();
    users.dedup();
    users
}

#[derive(Debug, thiserror::Error)]
#[error("This SSH access rule is managed by a controller. Change it in the controller's policy.")]
struct ManagedSshRule;

/// Allow `peer` to log in as `users`, replacing its earlier rule.
fn apply_ssh_rule_list(rules: &mut Vec<config::SshRule>, peer: &str, users: Vec<String>) {
    let users = normalize_ssh_users(users);
    match rules.iter_mut().find(|rule| rule.peer == peer) {
        Some(rule) => rule.users = users,
        None => rules.push(config::SshRule {
            peer: peer.into(),
            users,
        }),
    }
}

fn apply_ssh_rule(net: &mut config::NetworkConfig, peer: &str, users: Vec<String>) -> Result<()> {
    let local = net.ssh_allow.iter().any(|rule| rule.peer == peer);
    if !local && net.managed_ssh_allow.iter().any(|rule| rule.peer == peer) {
        return Err(ManagedSshRule.into());
    }
    apply_ssh_rule_list(&mut net.ssh_allow, peer, users);
    Ok(())
}

#[cfg(test)]
mod tests {
    mod firewall_message {
        use super::super::*;

        /// Pinned byte-for-byte: these strings used to live in `firewall_reject`,
        /// `firewall_set_enabled` and `firewall_default`, and the settings-registry
        /// migration was not allowed to change what the user reads. See the matching
        /// test in `daemon::confirmation_message_tests` for the global keys.
        fn disabled(v: bool) -> firewall::FirewallConfig {
            firewall::FirewallConfig {
                disabled: v,
                ..Default::default()
            }
        }

        fn reject(v: bool) -> firewall::FirewallConfig {
            firewall::FirewallConfig {
                reject: v,
                ..Default::default()
            }
        }

        fn default_in(v: firewall::Action) -> firewall::FirewallConfig {
            firewall::FirewallConfig {
                default_inbound: v,
                ..Default::default()
            }
        }

        #[test]
        fn firewall_keys_keep_the_exact_wording_their_handlers_printed() {
            assert_eq!(
                firewall_set_message(&disabled(false), FirewallKey::Enabled),
                "firewall on (enforcing rules and defaults)"
            );
            assert_eq!(
                firewall_set_message(&disabled(true), FirewallKey::Enabled),
                "firewall off (all packets allowed on this device)"
            );

            assert_eq!(
                firewall_set_message(&reject(true), FirewallKey::Reject),
                "fail-fast reject on"
            );
            assert_eq!(
                firewall_set_message(&reject(false), FirewallKey::Reject),
                "fail-fast reject off"
            );

            assert_eq!(
                firewall_set_message(&default_in(firewall::Action::Deny), FirewallKey::DefaultIn),
                "inbound default set to deny"
            );
            assert_eq!(
                firewall_set_message(&default_in(firewall::Action::Allow), FirewallKey::DefaultIn),
                "inbound default set to allow"
            );
        }

        /// A firewall edit hot-swaps the `ArcSwap` the packet path reads, so it is
        /// in force before the reply is written. Telling the user to restart would
        /// be false, and would also mask a regression back to load/mutate/save.
        #[test]
        fn firewall_messages_never_claim_a_restart_is_needed() {
            let fw = firewall::FirewallConfig::default();
            for &key in FirewallKey::ALL {
                let msg = firewall_set_message(&fw, key);
                assert!(!msg.contains("Restart"), "{key}: {msg}");
            }
        }
    }

    mod ssh_user {
        use super::super::*;

        fn v(users: &[&str]) -> Vec<String> {
            users.iter().map(|s| s.to_string()).collect()
        }

        /// `*` means "any user, root included", so it must collapse the list
        /// rather than sit alongside named users: leaving both would let a later
        /// reader match on a name and miss that everything is already allowed.
        #[test]
        fn wildcard_collapses_the_list() {
            assert_eq!(normalize_ssh_users(v(&["alice", "*", "bob"])), v(&["*"]));
            assert_eq!(normalize_ssh_users(v(&["*"])), v(&["*"]));
            assert_eq!(normalize_ssh_users(v(&["*", "*"])), v(&["*"]));
        }

        /// An empty list is the secure default (any non-root user) and must not
        /// silently become a wildcard.
        #[test]
        fn empty_list_stays_empty() {
            assert!(normalize_ssh_users(Vec::new()).is_empty());
        }

        /// Sorted and deduped, so the same allow-list written in any order
        /// produces the same stored rule.
        #[test]
        fn named_users_are_sorted_and_deduped() {
            assert_eq!(
                normalize_ssh_users(v(&["carol", "alice", "bob", "alice"])),
                v(&["alice", "bob", "carol"]),
            );
        }

        /// `ssh on` must fail where there is no listener to start, so it never
        /// seeds a passthrough for nothing. A rootless instance is one such node:
        /// `start_ssh` returns early there.
        #[test]
        fn mesh_ssh_is_unavailable_where_no_listener_can_start() {
            assert!(mesh_ssh_unavailable(true).is_some());
            let expected = !cfg!(feature = "desktop");
            assert_eq!(mesh_ssh_unavailable(false).is_some(), expected);
        }

        /// A name that merely contains an asterisk is not the wildcard.
        #[test]
        fn only_a_bare_asterisk_is_the_wildcard() {
            let got = normalize_ssh_users(v(&["ro*t", "alice"]));
            assert_eq!(got, v(&["alice", "ro*t"]));
        }

        #[test]
        fn managed_only_ssh_grants_cannot_be_edited_locally() {
            let mut network = config::empty_network_config("example");
            let managed = config::SshRule {
                peer: "example-peer".into(),
                users: v(&["example-user"]),
            };
            network.managed_ssh_allow.push(managed.clone());
            let error =
                apply_ssh_rule(&mut network, "example-peer", v(&["another-user"])).unwrap_err();
            assert!(error.is::<ManagedSshRule>());
            assert!(network.ssh_allow.is_empty());
            assert_eq!(network.managed_ssh_allow, [managed]);
        }

        #[test]
        fn editing_local_ssh_grants_preserves_controller_policy() {
            let mut network = config::empty_network_config("example");
            let managed = config::SshRule {
                peer: "example-peer".into(),
                users: v(&["managed-user"]),
            };
            network.managed_ssh_allow.push(managed.clone());
            network.ssh_allow.push(config::SshRule {
                peer: "example-peer".into(),
                users: v(&["local-user"]),
            });
            apply_ssh_rule(&mut network, "example-peer", v(&["another-user"])).unwrap();
            assert_eq!(network.ssh_allow[0].users, v(&["another-user"]));
            assert_eq!(network.managed_ssh_allow, [managed]);
        }
    }

    #[cfg(all(windows, feature = "desktop"))]
    mod windows_ssh_config {
        use super::super::*;
        use std::ffi::OsString;
        use std::path::Path;
        use std::{fs, slice};
        use tokio::time::timeout;

        struct ConfigEnvironment {
            previous: Option<OsString>,
        }

        impl ConfigEnvironment {
            fn set(directory: &Path) -> Self {
                let previous = std::env::var_os("RAYFISH_CONFIG_DIR");
                // SAFETY: Windows environment updates are thread-safe. The shared
                // test lock serializes config fixtures, and no daemon is running yet.
                unsafe {
                    std::env::set_var("RAYFISH_CONFIG_DIR", directory);
                }
                Self { previous }
            }
        }

        impl Drop for ConfigEnvironment {
            fn drop(&mut self) {
                // SAFETY: The daemon has shut down before this guard is released,
                // and the shared fixture lock is still held.
                unsafe {
                    match &self.previous {
                        Some(previous) => std::env::set_var("RAYFISH_CONFIG_DIR", previous),
                        None => std::env::remove_var("RAYFISH_CONFIG_DIR"),
                    }
                }
            }
        }

        #[allow(clippy::await_holding_lock)]
        #[tokio::test]
        async fn windows_ssh_config_dispatch_enables_and_disables() -> Result<()> {
            // The lock coordinates the temporary process-wide config override; it
            // protects no daemon I/O and is never acquired by its background tasks.
            let _lock = config::CONFIG_ENV_LOCK
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let directory = tempfile::tempdir()?;
            let _environment = ConfigEnvironment::set(directory.path());
            anyhow::ensure!(
                config::config_dir_for_read()? == directory.path(),
                "The daemon fixture must use its temporary config."
            );
            let daemon = timeout(Duration::from_secs(30), build_headless(false)).await??;
            let result = async {
                // Stay on standby: this tests real request dispatch and persistence
                // without starting a host listener or changing Windows networking.
                anyhow::ensure!(!daemon.active.load(Ordering::SeqCst), "The daemon fixture must start on standby.");
                for (value, enabled) in [("on", true), ("on", true), ("off", false)] {
                    let response = daemon.handle_authorized_request(
                        IpcMessage::ConfigSet { key: NodeKey::Global(GlobalKey::Ssh), value: value.into(), replace: false },
                        None,
                        Vec::new(),
                    ).await;
                    anyhow::ensure!(matches!(response, IpcMessage::Ok { .. }), "The Windows daemon rejected SSH {value}: {response:?}");
                    anyhow::ensure!(config::load()?.ssh_enabled == enabled, "SSH {value} did not persist its setting.");
                    let state = daemon.handle_authorized_request(IpcMessage::FirewallSshShow, None, Vec::new()).await;
                    anyhow::ensure!(matches!(state, IpcMessage::FirewallSshState { enabled: actual, .. } if actual == enabled), "SSH status does not reflect the settings request.");
                    let managed = |rules: &[firewall::FirewallRule]| rules.iter().filter(|rule| rule.origin == firewall::RuleOrigin::Ssh).count();
                    anyhow::ensure!(managed(&daemon.registry.firewall.get_config().rules) == usize::from(enabled), "SSH {value} did not update its live passthrough rule.");
                    anyhow::ensure!(managed(&firewall::load_firewall()?.rules) == usize::from(enabled), "SSH {value} did not persist its passthrough rule.");
                    anyhow::ensure!(daemon.ssh_token.lock().unwrap_or_else(|error| error.into_inner()).is_none(), "Standby SSH settings must not start a listener.");
                }
                let mut network = config::empty_network_config("example");
                let managed = config::SshRule { peer: "example-peer".into(), users: vec!["example-user".into()] };
                network.managed_ssh_allow.push(managed.clone());
                config::save_network(&network)?;
                for allow in [true, false] {
                    let response = daemon.handle_authorized_request(IpcMessage::FirewallSshAllow {
                        network: network.name.clone(), peer: managed.peer.clone(), users: vec!["another-user".into()], allow,
                    }, None, Vec::new()).await;
                    anyhow::ensure!(matches!(response, IpcMessage::Error { message } if message.contains("managed by a controller")), "Managed-only SSH edits must report their owner even when the peer is offline.");
                    let saved = config::load_network(&network.name)?.context("The fixture network must remain saved.")?;
                    anyhow::ensure!(saved.ssh_allow.is_empty() && saved.managed_ssh_allow.as_slice() == slice::from_ref(&managed), "Rejected SSH edits must preserve controller policy without adding local grants.");
                }
                network.ssh_allow.push(config::SshRule { peer: managed.peer.clone(), users: vec!["local-user".into()] });
                config::save_network(&network)?;
                let response = daemon.handle_authorized_request(IpcMessage::FirewallSshAllow {
                    network: network.name.clone(), peer: managed.peer.clone(), users: Vec::new(), allow: false,
                }, None, Vec::new()).await;
                anyhow::ensure!(matches!(response, IpcMessage::Ok { message } if message.contains("Controller policy still grants access")), "Removing a local SSH grant must warn when controller policy still grants access.");
                let saved = config::load_network(&network.name)?.context("The fixture network must remain saved.")?;
                anyhow::ensure!(saved.ssh_allow.is_empty() && saved.managed_ssh_allow == [managed], "Local SSH removal must preserve controller policy.");
                let path = directory.path().join("settings.toml");
                let settings = fs::read(&path)?;
                fs::write(&path, "ssh_enabled = [")?;
                let state = daemon.handle_authorized_request(IpcMessage::FirewallSshShow, None, Vec::new()).await;
                fs::write(&path, settings)?;
                anyhow::ensure!(matches!(state, IpcMessage::Error { message } if message.contains("failed to load SSH settings")), "An unreadable SSH configuration must not look like disabled SSH with no grants.");
                Ok::<_, anyhow::Error>(())
            }.await;
            daemon.shutdown_and_close().await;
            result
        }
    }

    mod edit_race {
        use super::super::*;
        use crate::daemon::mesh::reconvergence::tests::apply::MemberFixture;

        /// Concurrent removals of the same index each see the list as it is when
        /// they run. The bound used to be checked before the edit, so two removals
        /// of the last rule both passed it and the second panicked.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn concurrent_removals_check_the_index_they_remove() {
            const RULES: usize = 4;
            const REMOVALS: usize = 16;
            let fx = MemberFixture::start().await;
            let registry = Arc::clone(&fx.daemon.registry);
            registry.firewall.update(firewall::FirewallConfig {
                rules: vec![firewall::default_icmp_rule(); RULES],
                ..firewall::FirewallConfig::default()
            });
            let start = std::sync::Barrier::new(REMOVALS);
            let removed = std::thread::scope(|scope| {
                let workers: Vec<_> = (0..REMOVALS)
                    .map(|_| {
                        let (registry, start) = (&registry, &start);
                        scope.spawn(move || {
                            start.wait();
                            registry.firewall_remove(0).is_ok()
                        })
                    })
                    .collect();
                workers
                    .into_iter()
                    .map(|w| w.join().expect("a removal must not panic"))
                    .filter(|ok| *ok)
                    .count()
            });
            assert_eq!(removed, RULES);
            assert!(registry.firewall.get_config().rules.is_empty());
            fx.finish().await;
        }
    }

    mod suggestion {
        use super::super::*;
        use crate::daemon::mesh::reconvergence::tests::apply::{MemberFixture, NETWORK};

        fn suggested(action: firewall::Action, port: u16) -> firewall::FirewallRule {
            firewall::FirewallRule {
                direction: firewall::Direction::In,
                action,
                protocol: firewall::Protocol::Tcp,
                port: Some(firewall::PortRange {
                    start: port,
                    end: port,
                }),
                peer: firewall::PeerFilter::Any,
                network: Some(NETWORK.to_string()),
                origin: firewall::RuleOrigin::Network(NETWORK.to_string()),
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn accept_keeps_the_rules_accepted_before() {
            let fx = MemberFixture::start().await;
            let registry = fx.registry();
            let deny = suggested(firewall::Action::Deny, 22);
            let allow = suggested(firewall::Action::Allow, 80);
            registry.firewall.update(firewall::FirewallConfig {
                rules: vec![deny.clone()],
                ..firewall::FirewallConfig::default()
            });
            fx.state.write().unwrap().pending_suggestions = vec![allow.clone()];

            assert!(registry.firewall_accept(NETWORK).is_ok());

            assert_eq!(registry.firewall.get_config().rules, vec![deny, allow]);
            fx.finish().await;
        }

        /// Publish `allows` and `denies` for every node and apply them.
        fn suggest(fx: &MemberFixture, allows: &[(&str, &str)], denies: &[(&str, &str)]) {
            let list = |rules: &[(&str, &str)]| {
                rules
                    .iter()
                    .map(|(peer, ports)| (peer.to_string(), ports.to_string()))
                    .collect()
            };
            let host = ray_proto::HostSuggestions {
                allows: list(allows),
                denies: list(denies),
            };
            fx.state.write().unwrap().group.suggested_firewall =
                SuggestedFirewall::from([("*".to_string(), host)]);
            fx.registry().reapply_suggested_firewall(NETWORK);
        }

        fn add_member(fx: &MemberFixture, hostname: Option<&str>, id: EndpointId) {
            fx.state
                .write()
                .unwrap()
                .group
                .members
                .add(crate::membership::Member {
                    hostname: hostname.map(str::to_string),
                    ..crate::membership::Member::for_test(id)
                });
        }

        /// The installed suggested rules, as (action, port).
        fn installed(fx: &MemberFixture) -> Vec<(firewall::Action, u16)> {
            fx.registry()
                .firewall
                .get_config()
                .rules
                .iter()
                .filter(|r| matches!(r.origin, firewall::RuleOrigin::Network(_)))
                .map(|r| (r.action, r.port.as_ref().map_or(0, |p| p.start)))
                .collect()
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_withdrawn_allow_is_removed_and_a_deny_stays() {
            use firewall::Action::{Allow, Deny};
            let fx = MemberFixture::start().await;
            let alice = iroh::SecretKey::generate().public();
            add_member(&fx, Some("alice"), alice);
            suggest(
                &fx,
                &[("*", "tcp:22"), ("alice", "tcp:80")],
                &[("*", "tcp:23")],
            );
            assert!(fx.registry().firewall_accept(NETWORK).is_ok());
            assert_eq!(installed(&fx).len(), 3);

            // The peer lost its hostname: that is no withdrawal.
            add_member(&fx, None, alice);
            suggest(
                &fx,
                &[("*", "tcp:22"), ("alice", "tcp:80")],
                &[("*", "tcp:23")],
            );
            assert_eq!(installed(&fx).len(), 3);

            add_member(&fx, Some("alice"), alice);
            suggest(&fx, &[], &[]);
            assert_eq!(installed(&fx), vec![(Deny, 23)]);
            assert!(!installed(&fx).contains(&(Allow, 22)));
            fx.finish().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn an_excluded_peer_that_joins_is_denied_without_an_accept() {
            let fx = MemberFixture::start().await;
            let registry = fx.registry();
            let bob = iroh::SecretKey::generate().public();
            suggest(&fx, &[("*-bob", "tcp:22")], &[]);
            assert!(registry.firewall_accept(NETWORK).is_ok());

            add_member(&fx, Some("bob"), bob);
            suggest(&fx, &[("*-bob", "tcp:22")], &[]);

            let syn = firewall::probe_packet(
                firewall::Direction::In,
                firewall::Protocol::Tcp,
                Some(22),
                derive_ipv6(&registry.transport.endpoint.id()),
                derive_ipv6(&bob),
            )
            .unwrap();
            let verdict = registry
                .firewall
                .explain(firewall::Direction::In, &syn, &bob, |_| true);
            assert_eq!(verdict.action, firewall::Action::Deny);
            assert!(fx.state.read().unwrap().pending_suggestions.is_empty());
            assert_eq!(installed(&fx).len(), 1);
            fx.finish().await;
        }
    }

    mod revoke {
        use super::super::*;
        use crate::daemon::mesh::reconvergence::tests::apply::{MemberFixture, NETWORK};

        /// Put a paired device named `phone` on the roster, as a restarted daemon
        /// holds it before the device says hello: no entry in the live map. Returns
        /// its user identity.
        fn add_offline_phone(fx: &MemberFixture) -> EndpointId {
            let user = iroh::SecretKey::generate().public();
            let device = iroh::SecretKey::generate().public();
            fx.state
                .write()
                .unwrap()
                .group
                .members
                .add(crate::membership::Member {
                    hostname: Some("phone".to_string()),
                    user_identity: Some(user),
                    ..crate::membership::Member::for_test(device)
                });
            user
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn exit_disallow_removes_an_offline_paired_device() {
            let fx = MemberFixture::start().await;
            let registry = fx.registry();
            let user = add_offline_phone(&fx);
            config::update_network(NETWORK, |net| {
                net.exit_allow = vec![user.to_string()];
                Ok(())
            })
            .unwrap();

            let reply = registry.exit_node_allow(NETWORK, "phone", false);

            assert!(matches!(reply, IpcMessage::Ok { .. }), "{reply:?}");
            let saved = config::load_network(NETWORK).unwrap().unwrap();
            assert!(saved.exit_allow.is_empty());
            let again = registry.exit_node_allow(NETWORK, "phone", false);
            assert!(matches!(again, IpcMessage::Error { .. }), "{again:?}");
            fx.finish().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn ssh_deny_removes_an_offline_paired_device() {
            let fx = MemberFixture::start().await;
            let user = add_offline_phone(&fx);
            config::update_network(NETWORK, |net| {
                net.ssh_allow = vec![config::SshRule {
                    peer: user.to_string(),
                    users: Vec::new(),
                }];
                Ok(())
            })
            .unwrap();
            let deny = || {
                fx.daemon
                    .firewall_ssh_allow(NETWORK, "phone", Vec::new(), false)
            };

            assert!(deny().await.is_ok());

            let saved = config::load_network(NETWORK).unwrap().unwrap();
            assert!(saved.ssh_allow.is_empty());
            assert!(deny().await.is_err());
            fx.finish().await;
        }
    }

    mod leave {
        use super::super::*;
        use crate::daemon::mesh::reconvergence::tests::apply::{MemberFixture, NETWORK};

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn leaving_removes_the_suggested_rules_and_keeps_local_ones() {
            let fx = MemberFixture::start().await;
            let registry = fx.registry();
            let local = firewall::FirewallRule {
                network: Some(NETWORK.to_string()),
                ..firewall::default_icmp_rule()
            };
            let suggested = firewall::FirewallRule {
                origin: firewall::RuleOrigin::Network(NETWORK.to_string()),
                ..local.clone()
            };
            registry.firewall.update(firewall::FirewallConfig {
                rules: vec![local.clone(), suggested],
                ..firewall::FirewallConfig::default()
            });

            assert!(registry.leave_network(NETWORK).await.is_ok());

            assert_eq!(registry.firewall.get_config().rules, vec![local]);
            fx.finish().await;
        }
    }

    mod add {
        use super::super::*;
        use crate::daemon::mesh::reconvergence::tests::apply::MemberFixture;

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_port_with_icmp_is_refused() {
            let fx = MemberFixture::start().await;
            let registry = fx.registry();
            let before = registry.firewall.get_config().rules.clone();

            let added = registry
                .firewall_add(
                    firewall::Direction::In,
                    firewall::Action::Deny,
                    firewall::Protocol::Icmp,
                    Some("22"),
                    None,
                    None,
                )
                .await;

            assert!(added.is_err());
            assert_eq!(registry.firewall.get_config().rules, before);
            fx.finish().await;
        }
    }

    mod packet_verdict {
        use super::super::*;
        use crate::daemon::testing::{
            make_network_state, sample_registry, sample_test_endpoint, seated,
        };

        /// `ray firewall test` matches the identity the data path would: a paired
        /// device's user inbound, the device itself outbound. The device is offline,
        /// so the network-scoped rule matching at all shows that its roster stands
        /// in for the live connection.
        #[tokio::test]
        async fn firewall_test_matches_the_identity_the_data_path_sees() {
            use firewall::{Action, Direction, PeerFilter, PortRange, Protocol, RuleOrigin};

            let tmp = tempfile::tempdir().unwrap();
            let endpoint = sample_test_endpoint().await;
            let registry = sample_registry(
                endpoint.clone(),
                IrohIdentityProvider::new(endpoint.id()),
                FsStore::load(tmp.path()).await.unwrap(),
            );
            let user = SecretKey::from_bytes(&[51; 32]).public();
            let device = SecretKey::from_bytes(&[52; 32]).public();
            registry.device_user_map.insert(device, user);
            let state = make_network_state();
            state.write().unwrap().group.members.add(Member {
                hostname: Some("phone".into()),
                user_identity: Some(user),
                ..seated(device)
            });
            registry.networks.insert(
                "home".into(),
                NetworkHandle {
                    name: "home".into(),
                    network_key: state.read().unwrap().network_public_key,
                    role: NetworkRole::Coordinator,
                    state: Arc::clone(&state),
                    dht_notify: None,
                    cancel: CancellationToken::new(),
                    tasks: Vec::new(),
                    invite_lock: Arc::new(AsyncMutex::new(())),
                    incompatible: None,
                },
            );
            let ssh_rule =
                |direction, action, peer, network: Option<&str>| firewall::FirewallRule {
                    direction,
                    action,
                    protocol: Protocol::Tcp,
                    port: Some(PortRange { start: 22, end: 22 }),
                    peer: PeerFilter::Identity(peer),
                    network: network.map(str::to_string),
                    origin: RuleOrigin::Local,
                };
            registry.firewall.update(firewall::FirewallConfig {
                rules: vec![
                    ssh_rule(Direction::In, Action::Allow, user, Some("home")),
                    ssh_rule(Direction::Out, Action::Deny, device, None),
                ],
                ..firewall::FirewallConfig::default()
            });
            let test = |peer: String, direction, network: Option<&'static str>| {
                let registry = Arc::clone(&registry);
                async move {
                    registry
                        .firewall_test(&peer, direction, Protocol::Tcp, Some(22), network)
                        .await
                }
            };

            match test(device.to_string(), Direction::In, None).await {
                IpcMessage::FirewallTestResult {
                    peer_name,
                    identity,
                    action,
                    rule_index,
                    networks,
                    connected,
                    ..
                } => {
                    assert_eq!(peer_name, "phone");
                    assert_eq!(identity, user.fmt_short().to_string());
                    assert_eq!((action, rule_index), (Action::Allow, Some(0)));
                    assert_eq!(networks, ["home"]);
                    assert!(!connected);
                }
                other => panic!("expected a result, got {other:?}"),
            }
            // By hostname, scoped to the network that names it.
            match test("phone".into(), Direction::Out, Some("home")).await {
                IpcMessage::FirewallTestResult {
                    identity,
                    action,
                    rule_index,
                    ..
                } => {
                    assert_eq!(identity, device.fmt_short().to_string());
                    assert_eq!((action, rule_index), (Action::Deny, Some(1)));
                }
                other => panic!("expected a result, got {other:?}"),
            }

            for (peer, network) in [
                ("phone".to_string(), Some("work")),
                ("nobody".to_string(), None),
                ("self".to_string(), None),
            ] {
                assert!(matches!(
                    test(peer, Direction::In, network).await,
                    IpcMessage::Error { .. }
                ));
            }
            endpoint.close().await;
        }
    }
}
