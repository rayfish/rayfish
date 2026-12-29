//! On the system socket, reads are open to any local user, and a change needs
//! root, an administrator or the configured operator.
//!
//! Local IPC authorization and request dispatch.

use super::*;

/// The refusal a non-root caller gets for [`Daemon::is_root_only_setting`].
#[cfg(unix)]
pub(crate) const ROOT_ONLY_DOWNLOAD_SETTING: &str = "permission denied: download-dir and download-user decide where the daemon \
     writes received files, so only root may set them (re-run with sudo)";

/// A path send makes the daemon open the path with its own privileges.
pub(crate) const ROOT_ONLY_PATH_SEND: &str = "permission denied: sending a file by path requires root; \
     update the ray CLI, which sends an open file instead";

impl Daemon {
    pub(crate) fn is_open_read(req: &IpcMessage) -> bool {
        matches!(
            req,
            IpcMessage::Status
                | IpcMessage::Report
                | IpcMessage::Logs { .. }
                | IpcMessage::FirewallShow
                | IpcMessage::FirewallTest { .. }
                | IpcMessage::FirewallSuggestions { .. }
                | IpcMessage::FirewallPending { .. }
                | IpcMessage::FirewallSshShow
                | IpcMessage::ExitNodeStatus { .. }
                | IpcMessage::V4BridgeShow
                | IpcMessage::ListFiles
                | IpcMessage::Connections
                | IpcMessage::Invitations
                | IpcMessage::Requests { .. }
                | IpcMessage::AdminList { .. }
                | IpcMessage::Ping { .. }
                | IpcMessage::Netcheck
                | IpcMessage::AliasList { .. }
                | IpcMessage::GroupList
                | IpcMessage::ListPairedDevices
                | IpcMessage::MachineEnrollmentList
                | IpcMessage::ControllerList
                | IpcMessage::ManagedMachines { .. }
                | IpcMessage::ListLanPeers
                | IpcMessage::ConfigGet { .. }
                | IpcMessage::NetConfigGet { .. }
        )
    }

    /// Tailscale-style access control. Read-only queries are open to any local
    /// user; mutating commands require the caller to be root or the configured
    /// operator UID; setting the operator itself is root-only. Returns `None`
    /// when the request is permitted, or `Some(error)` to short-circuit it.
    ///
    /// Identity is taken from the connecting socket's `SO_PEERCRED` (the kernel
    /// vouches for it, it can't be forged by the client), so the socket file
    /// mode only has to permit the connection, not gate authority.
    pub(crate) fn check_authorized(
        req: &IpcMessage,
        peer: Option<&PeerIdentity>,
    ) -> Option<IpcMessage> {
        // Reads are available to everyone.
        if Self::is_open_read(req) {
            return None;
        }

        #[cfg(unix)]
        let uid = peer.map(|p| match p {
            PeerIdentity::Unix { uid, .. } => *uid,
        });
        // Root may do anything.
        #[cfg(unix)]
        if uid == Some(0) {
            return None;
        }

        // A path-based send makes the daemon open the path with its own
        // privileges, so an operator could send any file on the machine. Only
        // root, who could read it anyway, may use it; everyone else passes an
        // open descriptor (`SendFileFd`) or the bytes (`SendFileBegin`).
        if matches!(req, IpcMessage::SendFile { .. }) {
            return Some(ipc_err(ROOT_ONLY_PATH_SEND));
        }

        // Granting operator access is reserved for root.
        if matches!(req, IpcMessage::SetOperator { .. }) {
            #[cfg(unix)]
            return Some(ipc_err(
                "permission denied: granting operator access requires root \
                          (re-run with sudo)"
                    .to_string(),
            ));
            // There is no root here to be, and `ray set-operator` does not use
            // this path on Windows: it writes the SID itself from an elevated
            // process (see `cmd_set_operator`). A frame arriving here is either
            // an older CLI or something hand-rolled, so say which command works
            // rather than naming a privilege that does not exist.
            #[cfg(windows)]
            return Some(ipc_err(
                "permission denied: set the operator from an Administrator \
                 terminal with: ray set-operator <user>"
                    .to_string(),
            ));
        }

        // Where auto-accepted files land, and whose they become, steer the
        // daemon's own writes. An operator who could set them could have a peer
        // drop a file anywhere root can write, so they are root's to set.
        if Self::is_root_only_setting(req) {
            #[cfg(unix)]
            return Some(ipc_err(ROOT_ONLY_DOWNLOAD_SETTING.to_string()));
            #[cfg(windows)]
            if !windows_peer_authorized(peer, None) {
                return Some(ipc_err(
                    "permission denied: set download-dir and download-user from an \
                     Administrator terminal"
                        .to_string(),
                ));
            }
        }

        #[cfg(windows)]
        if windows_peer_authorized(peer, config::operator_sid().ok().flatten().as_deref()) {
            return None;
        }

        // Otherwise the caller must be the configured operator.
        #[cfg(unix)]
        {
            let operator = config::load().ok().and_then(|c| c.operator_uid);
            if uid.is_some() && uid == operator {
                return None;
            }
        }

        // The one error a non-operator is most likely to see, so it has to name a
        // command that exists on the platform reading it. Windows has no sudo,
        // and its `set-operator` needs an elevated terminal rather than a prefix.
        #[cfg(unix)]
        return Some(ipc_err(
            "permission denied: this user is not authorized to control rayfish.\n\
                      Grant access with: sudo ray set-operator <user>"
                .to_string(),
        ));
        #[cfg(windows)]
        Some(ipc_err(
            "permission denied: this user is not authorized to control rayfish.\n\
             Grant access from an Administrator terminal with: ray set-operator <user>"
                .to_string(),
        ))
    }

    /// Settings only root may change, even when an operator is configured:
    /// the auto-accept target directory and the user it writes for.
    pub(crate) fn is_root_only_setting(req: &IpcMessage) -> bool {
        matches!(
            req,
            IpcMessage::ConfigSet { key, .. } | IpcMessage::ConfigUnset { key }
                if matches!(
                    key,
                    NodeKey::Global(GlobalKey::DownloadDir | GlobalKey::DownloadUser)
                )
        )
    }

    /// Persist the operator UID so that user can run mutating `ray` commands
    /// without root. Authorization (root-only) is enforced in `check_authorized`.
    pub(crate) fn set_operator(&self, uid: u32) -> IpcMessage {
        if let Err(e) = config::update_settings(|cfg| {
            cfg.operator_uid = Some(uid);
            Ok(())
        }) {
            return ipc_err(format!("failed to save config: {e}"));
        }
        IpcMessage::Ok {
            message: format!("operator set to uid {uid}; that user can now run ray without sudo"),
        }
    }

    /// The nodes mDNS has seen on this LAN, newest sighting first, each marked
    /// with a network already shared with it (if any). Shared by `ray mdns scan`
    /// and the nearby block in `ray status`, so the two never disagree.
    pub(crate) fn lan_peer_infos(&self) -> Vec<LanPeerInfo> {
        let me = self.transport.endpoint.id();
        let mut peers: Vec<LanPeerInfo> = self
            .transport
            .lan_peers
            .snapshot()
            .into_iter()
            .filter(|(id, _)| *id != me)
            .map(|(id, peer)| LanPeerInfo {
                endpoint_id: id,
                short_id: id.fmt_short().to_string(),
                addrs: peer.addrs.iter().map(|a| a.to_string()).collect(),
                last_seen_secs: peer.last_seen.elapsed().as_secs(),
                shared_network: self.registry.network_shared_with(&id),
            })
            .collect();
        peers.sort_by_key(|p| p.last_seen_secs);
        peers
    }

    /// `ray mdns scan`: every LAN sighting, connected or not.
    pub(crate) fn list_lan_peers(&self) -> IpcMessage {
        IpcMessage::LanPeersList {
            peers: self.lan_peer_infos(),
            mdns_enabled: self.mdns.enabled(),
        }
    }

    /// Persist an exact peer's file auto-accept permission and apply it now.
    pub async fn set_file_auto_accept(self: &Arc<Self>, peer: &str, allow: bool) -> OpResult<Done> {
        if peer.trim().is_empty() || peer.contains(',') || peer.starts_with('-') {
            return op_err("a single peer name or identity is required");
        }
        self.config_apply(
            NodeKey::Global(GlobalKey::FileAutoAcceptPeers),
            &format!("{}{peer}", if allow { "" } else { "-" }),
            false,
            false,
        )
        .await
    }

    /// `ray config set <key> <value>` for an embedder, with the same live
    /// effects as the CLI.
    pub async fn config_set(self: &Arc<Self>, key: GlobalKey, value: &str) -> OpResult<Done> {
        self.config_apply(NodeKey::Global(key), value, false, false)
            .await
    }

    /// `ray block <peer>` and friends for an embedder: add or remove exactly
    /// one peer in a peer-list key. Blocking drops what the peer has queued.
    pub async fn edit_peer_list(
        self: &Arc<Self>,
        key: GlobalKey,
        peer: &str,
        remove: bool,
    ) -> OpResult<Done> {
        if !key.is_peer_list() {
            return op_err(format!("{} is not a peer list", key.name()));
        }
        match settings::peer_list_edit(peer, remove) {
            Ok(value) => self.config_set(key, &value).await,
            Err(e) => op_err(e.to_string()),
        }
    }

    /// Apply one settings key and persist it. Serves `ray config set|unset` and
    /// every single-value command that used to carry its own IPC variant
    /// (`ray mdns`, `ray firewall on|off|reject|default`, `ray firewall ssh
    /// on|off`, `ray files download-dir|download-user`, and the hidden
    /// `ray auto-update`, whose only spelling is now the key itself).
    ///
    /// Dispatch is on the key's store, because the two a [`NodeKey`] can name
    /// are not interchangeable: a firewall key writes the live `ArcSwap` the
    /// packet path reads (a load/mutate/save there would silently turn `ray
    /// firewall off` into "restart required"), and `ssh` carries listener +
    /// passthrough side effects. Only a plain global key takes the
    /// load/mutate/save below. A per-network key cannot reach here: `ConfigSet`
    /// carries a `NodeKey`, which has no variant for one.
    async fn config_apply(
        self: &Arc<Self>,
        key: NodeKey,
        value: &str,
        replace: bool,
        reset: bool,
    ) -> OpResult<Done> {
        let resolved_value;
        let value =
            if matches!(key, NodeKey::Global(k) if k.is_peer_list()) && !value.trim().is_empty() {
                let mut identities = Vec::new();
                for entry in config::parse_entries(value) {
                    let (remove, name) = match entry.strip_prefix('-') {
                        Some(name) => (true, name),
                        None => (false, entry.as_str()),
                    };
                    let peer = match name.parse::<EndpointId>() {
                        Ok(peer) => peer,
                        Err(_) => match self.registry.resolve_peer_flexible(name).await {
                            Some(peer) => peer,
                            None => return op_err(format!("unknown peer '{name}'")),
                        },
                    };
                    identities.push(format!("{}{peer}", if remove { "-" } else { "" }));
                }
                resolved_value = identities.join(",");
                resolved_value.as_str()
            } else {
                value
            };
        let key = match key {
            NodeKey::Firewall(k) => return self.registry.firewall_config_set(k, value),
            NodeKey::Global(GlobalKey::Dns) => return self.dns_config_set(value).await,
            NodeKey::Global(GlobalKey::Mdns) => return self.mdns_config_set(value).await,
            // Not a plain config write: see `Daemon::ssh_config_set`.
            NodeKey::Global(GlobalKey::Ssh) => return self.ssh_config_set(value),
            NodeKey::Global(GlobalKey::SshPort) => return self.ssh_port_config_set(value),
            // Likewise: the bridge's listeners follow the setting live.
            NodeKey::Global(GlobalKey::V4Bridge) => return self.v4_bridge_config_set(value),
            // Likewise: the pf anchor follows the setting live, and on this key
            // a write that waits for a restart leaves the mesh dead meanwhile.
            NodeKey::Global(GlobalKey::PfPassthrough) => {
                return self.pf_passthrough_config_set(value);
            }
            // Spelled out rather than caught by `_`, so a new global key cannot
            // land here by default. Falling through silently is precisely the
            // `ssh` bug: a key whose write needs a live side effect, getting
            // none, with nothing to notice it. Adding a variant breaks this
            // match and forces the choice.
            NodeKey::Global(
                k @ (GlobalKey::Relay
                | GlobalKey::DiscoveryDns
                | GlobalKey::DnsUpstreams
                | GlobalKey::AutoUpdate
                | GlobalKey::OnDemand
                | GlobalKey::QuicEngine
                | GlobalKey::MeshOffload
                | GlobalKey::TcpCongestion
                | GlobalKey::QuicWindowMib
                | GlobalKey::DownloadDir
                | GlobalKey::DownloadUser
                | GlobalKey::FileAutoAcceptPeers
                | GlobalKey::Inbound
                | GlobalKey::Blocked),
            ) => k,
        };
        let app_config = save_global(key, value, replace)?;
        if key == GlobalKey::FileAutoAcceptPeers {
            self.files.drain_auto_acceptable().await;
        }
        if key == GlobalKey::Blocked {
            self.connect.drop_blocked(&app_config.blocked).await;
        }
        Ok(Done(global_set_message(&app_config, key, reset)))
    }

    async fn mdns_config_set(&self, value: &str) -> OpResult<Done> {
        let mut requested = AppConfig::default();
        if let Err(error) = settings::apply_global(&mut requested, GlobalKey::Mdns, value, false) {
            return op_err(error.to_string());
        }
        match self.set_mdns_enabled(requested.mdns_enabled).await {
            Ok(()) => Ok(Done(global_set_message(&requested, GlobalKey::Mdns, false))),
            Err(error) => op_err(error.to_string()),
        }
    }

    /// Persist the setting and change discovery on the existing endpoint.
    pub async fn set_mdns_enabled(&self, enabled: bool) -> Result<()> {
        self.mdns
            .set_enabled(enabled, &self.registry.shutdown_token)
            .await
    }

    /// Apply `ray dns on|off` immediately. Unlike the other settings, DNS owns
    /// host state that must be restored before the command reports success.
    async fn dns_config_set(self: &Arc<Self>, value: &str) -> OpResult<Done> {
        let mode = save_global(GlobalKey::Dns, value, false)?.dns_mode;
        let tun_name = self.registry.tun_name.load().as_str().to_owned();
        self.registry
            .dns
            .resolver
            .set_short_names(mode.short_names());
        if !mode.enabled() {
            self.registry.dns.revert(&tun_name).await;
            return Ok(Done(
                "DNS disabled and Rayfish's system DNS configuration removed.".to_string(),
            ));
        }
        self.registry.refresh_search_domains().await;
        let state = if mode == config::DnsMode::Partial {
            "DNS limited to .ray names."
        } else {
            "DNS enabled."
        };
        if !self.active.load(Ordering::SeqCst) {
            return Ok(Done(format!(
                "{state} It will be configured when Rayfish is up."
            )));
        }
        let mut warnings = Vec::new();
        self.registry.dns.configure(&tun_name, &mut warnings).await;
        let mut message = state.to_string();
        if !warnings.is_empty() {
            message.push(' ');
            message.push_str(&warnings.join(" "));
        }
        Ok(Done(message))
    }

    /// Read node config rows for `ray config get` from the daemon's own config.
    /// Firewall-scoped keys are read from the live config, not from disk, so a
    /// get always agrees with what the packet path is enforcing.
    ///
    /// Without a key this lists both stores, globals first: the two live in
    /// different files behind different handlers, but the user typed one
    /// command and expects every node setting back.
    fn config_get(&self, key: Option<NodeKey>) -> IpcMessage {
        let key = match key {
            Some(NodeKey::Firewall(k)) => return self.registry.firewall_config_get(k),
            Some(NodeKey::Global(k)) => Some(k),
            None => None,
        };
        let app_config = match config::load() {
            Ok(c) => c,
            Err(e) => return ipc_err(format!("failed to load config: {e}")),
        };
        let mut rows = config::config_get(&app_config, key);
        if key.is_none() {
            rows.extend(self.registry.firewall_config_rows(None));
        }
        IpcMessage::ConfigValues { rows }
    }

    /// Apply one per-network setting and persist just that network's file, then
    /// run whatever live re-materialization the key implies (the registry's
    /// `apply_network` is pure and deliberately does none of it). `NetConfigSet`
    /// and embedders both come here.
    pub async fn net_config_set(
        self: &Arc<Self>,
        network: &str,
        key: NetworkKey,
        value: &str,
    ) -> OpResult<Done> {
        if key == NetworkKey::Group {
            let group = (!value.trim().is_empty()).then_some(value);
            return self.assign_network_group(network, group);
        }
        let mut validation_error = None;
        let updated = config::update_network(network, |net| {
            settings::apply_network(net, key, value).inspect_err(|e| {
                validation_error = Some(e.to_string());
            })
        });
        if let Some(error) = validation_error {
            return op_err(error);
        }
        let net = match updated {
            Ok(Some(net)) => net,
            Ok(None) => return op_err(format!("network '{network}' not found")),
            Err(e) => return op_err(format!("failed to save config: {e}")),
        };
        // Run the live re-materialization the key implies, then confirm.
        match key {
            NetworkKey::AutoAcceptFirewall => self.registry.reapply_suggested_firewall(network),
            NetworkKey::AutoAcceptFiles if net.auto_accept_files => {
                self.files.drain_auto_acceptable().await
            }
            // The pruner re-reads the TTL each tick, so there is nothing to do
            // beyond the write.
            NetworkKey::AutoAcceptFiles | NetworkKey::EphemeralTtl | NetworkKey::Group => {}
        }
        Ok(Done(net_set_message(&net, network, key)))
    }

    /// Read one or every per-network setting.
    fn net_config_get(&self, network: &str, key: Option<NetworkKey>) -> IpcMessage {
        let net = match config::load_network(network) {
            Ok(Some(n)) => n,
            Ok(None) => return ipc_err(format!("network '{network}' not found")),
            Err(e) => return ipc_err(format!("failed to load network: {e}")),
        };
        let keys: Vec<NetworkKey> = match key {
            Some(k) => vec![k],
            None => NetworkKey::ALL.to_vec(),
        };
        let rows = keys
            .into_iter()
            .map(|k| (k.name().to_string(), settings::render_network(&net, k)))
            .collect();
        IpcMessage::ConfigValues { rows }
    }

    pub(crate) async fn handle_request(
        self: &Arc<Self>,
        req: IpcMessage,
        peer: Option<PeerIdentity>,
        fds: Vec<IpcOwnedFd>,
    ) -> IpcMessage {
        if let Some(denied) = Self::check_authorized(&req, peer.as_ref()) {
            return denied;
        }
        self.handle_authorized_request(req, peer, fds).await
    }

    /// Dispatch only after the transport has checked its caller's authority.
    /// Keep the real peer credentials for file ownership, even for app-owned IPC.
    pub(crate) async fn handle_authorized_request(
        self: &Arc<Self>,
        req: IpcMessage,
        peer: Option<PeerIdentity>,
        fds: Vec<IpcOwnedFd>,
    ) -> IpcMessage {
        if crate::instance::is_rootless() && !rootless_request_supported(&req) {
            return ipc_err(
                "this operation is unavailable in rootless mode; use the SOCKS5 proxy or explicit port exposure",
            );
        }
        match req {
            IpcMessage::Create {
                mode,
                name,
                hostname,
                transport,
            } => {
                if let Err(e) = ensure_transport_supported(transport.as_ref()) {
                    return ipc_err(format!("{e:#}"));
                }
                let created = match self.create_network(mode, name, hostname).await {
                    Ok(created) => created,
                    Err(e) => return e.into(),
                };
                if let Err(e) = save_network_transport(&created.name, transport.as_ref()) {
                    return ipc_err(format!("created, but could not save the transport: {e:#}"));
                }
                created.into()
            }
            IpcMessage::Join {
                network_key,
                name,
                hostname,
                transport,
                invite,
                coordinator,
                auto_accept_firewall,
                auto_accept_files,
            } => {
                if let Err(e) = ensure_transport_supported(transport.as_ref()) {
                    return ipc_err(format!("{e:#}"));
                }
                reply(
                    self.registry
                        .join_network(
                            &network_key,
                            name.as_deref(),
                            hostname,
                            invite,
                            coordinator.map(JoinCoordinator::Preferred),
                            auto_accept_firewall,
                            auto_accept_files,
                            transport,
                        )
                        .await,
                )
            }
            IpcMessage::Leave { name } => reply(self.leave_network(&name).await),
            IpcMessage::RenameNetwork { network, new_name } => {
                let resp = self.registry.rename_network(&network, &new_name).await;
                // The live SSH allow-lists are filed under the network's name.
                #[cfg(feature = "desktop")]
                if matches!(resp, IpcMessage::Ok { .. }) {
                    self.rebuild_ssh_authz();
                }
                resp
            }
            IpcMessage::Nuke { name, force } => self.registry.nuke_network(&name, force).await,
            IpcMessage::Kick {
                network,
                peer,
                confirm,
            } => self.registry.kick_member(&network, &peer, confirm).await,
            IpcMessage::Status => IpcMessage::StatusResponse(self.status()),
            IpcMessage::Report => self.build_report(peer.as_ref()).await,
            IpcMessage::Up { hostname } => self.activate(hostname).await,
            IpcMessage::Down => self.deactivate().await,
            IpcMessage::Shutdown => {
                self.registry.shutdown_token.cancel();
                IpcMessage::Ok {
                    message: "shutting down".to_string(),
                }
            }
            IpcMessage::FirewallAdd {
                direction,
                action,
                protocol,
                port,
                peer,
                network,
            } => reply(
                self.registry
                    .firewall_add(
                        direction,
                        action,
                        protocol,
                        port.as_deref(),
                        peer.as_deref(),
                        network.as_deref(),
                    )
                    .await,
            ),
            IpcMessage::FirewallRemove { index } => reply(self.registry.firewall_remove(index)),
            IpcMessage::FirewallShow => self.registry.firewall_show().into(),
            IpcMessage::FirewallTest {
                peer,
                direction,
                protocol,
                port,
                network,
            } => {
                self.registry
                    .firewall_test(&peer, direction, protocol, port, network.as_deref())
                    .await
            }
            IpcMessage::FirewallSuggest {
                network,
                suggestions,
            } => self.registry.firewall_suggest(&network, suggestions).await,
            IpcMessage::FirewallSuggestions { network } => {
                self.registry.firewall_suggestions(&network)
            }
            IpcMessage::FirewallPending { network } => {
                reply_with(self.registry.firewall_pending(&network), |rules| {
                    IpcMessage::FirewallPendingResponse {
                        network: network.clone(),
                        rules,
                    }
                })
            }
            IpcMessage::FirewallAccept { network } => {
                reply(self.registry.firewall_accept(&network))
            }
            IpcMessage::FirewallDeny { network } => reply(self.registry.firewall_deny(&network)),
            IpcMessage::FirewallResolveSuggestions {
                network,
                accept,
                deny,
            } => self
                .registry
                .firewall_resolve_suggestions(&network, &accept, &deny),
            IpcMessage::FirewallSshAllow {
                network,
                peer,
                users,
                allow,
            } => reply(self.firewall_ssh_allow(&network, &peer, users, allow).await),
            IpcMessage::FirewallSshShow => self.firewall_ssh_show(),
            IpcMessage::ExitNodeAllow {
                network,
                peer,
                allow,
            } => {
                let resp = self.registry.exit_node_allow(&network, &peer, allow);
                // If the data plane is up, reconcile the runtime state and kernel
                // plumbing now; otherwise `activate()` picks it up on `ray up`.
                self.reconcile_exit_node(resp).await
            }
            IpcMessage::ExitNodeUse { network, peer } => {
                // The packet tunnel installs the capture routes for a selection
                // it makes itself, and never hears of one made here.
                #[cfg(target_os = "macos")]
                if self.external_exit_tun.load(Ordering::Acquire) {
                    return ipc_err(
                        "the Rayfish app owns exit routing here: select the exit node from its menu",
                    );
                }
                let resp = self.registry.exit_node_use(&network, peer);
                self.reconcile_exit_node(resp).await
            }
            IpcMessage::ExitNodeStatus { network } => self.registry.exit_node_status(network),
            IpcMessage::V4BridgeShow => self.v4_bridge_show(),
            IpcMessage::SetHostname { network, hostname } => {
                reply(self.set_hostname(&network, &hostname).await)
            }
            IpcMessage::AliasSet {
                network,
                identity,
                alias,
            } => self.registry.set_alias(&network, &identity, &alias),
            IpcMessage::AliasRemove { network, alias } => {
                self.registry.remove_alias(&network, &alias)
            }
            IpcMessage::AliasList { network } => self.registry.list_aliases(&network),
            IpcMessage::GroupCreate { name } => reply(self.create_network_group(&name)),
            IpcMessage::GroupRename { name, new_name } => {
                reply(self.rename_network_group(&name, &new_name))
            }
            IpcMessage::GroupDelete { name } => reply(self.delete_network_group(&name)),
            IpcMessage::GroupList => reply_with(self.list_network_groups(), |groups| {
                IpcMessage::GroupListResponse { groups }
            }),
            IpcMessage::SendFile { path, peer } => reply(self.send_file(&path, &peer).await),
            IpcMessage::SendFileStaged {
                path,
                filename,
                peer,
            } => reply(
                self.files
                    .send_file_named(&path, Some(&filename), &peer)
                    .await,
            ),
            IpcMessage::SendFileFd { filename, peer } => {
                #[cfg(unix)]
                {
                    let mut fds = fds;
                    match fds.pop() {
                        Some(fd) => reply(self.files.send_file_fd(fd, &filename, &peer).await),
                        None => ipc_err("SendFileFd request carried no file descriptor"),
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = (filename, peer, fds);
                    ipc_err("SendFileFd is unavailable on this platform")
                }
            }
            IpcMessage::CancelSend { id } => reply(self.files.cancel_send(id)),
            IpcMessage::CancelTransfer { id } => reply(self.files.cancel_transfer(id)),
            IpcMessage::ListFiles => self.list_files().into(),
            IpcMessage::AcceptFile { id, output } => {
                let recipient = file_service::Recipient::caller(peer.as_ref());
                reply(self.files.accept_file_for(id, output, recipient).await)
            }
            IpcMessage::RejectFile { id } => reply(self.files.reject_file(id)),
            IpcMessage::StartPairing => reply_with(self.start_pairing(), |ticket| {
                IpcMessage::PairingTicket { ticket }
            }),
            IpcMessage::PairWithDevice {
                endpoint_id,
                secret,
            } => reply_with(
                self.pair_with_device(endpoint_id, secret).await,
                |user_identity| IpcMessage::PairingComplete { user_identity },
            ),
            IpcMessage::ListPairedDevices => self.list_paired_devices(),
            IpcMessage::BackupIdentity {
                password,
                onepassword,
            } => {
                let backup = if onepassword {
                    crate::keybackup::backup_current_identity_for_onepassword()
                } else {
                    let Some(password) = password.as_deref() else {
                        return ipc_err("backup password is required");
                    };
                    crate::keybackup::backup_current_identity(password)
                };
                match backup {
                    Ok(backup) => IpcMessage::IdentityBackup {
                        code: backup.code,
                        public_key: backup.public_key,
                    },
                    Err(error) => ipc_err(error.to_string()),
                }
            }
            IpcMessage::RestoreIdentity { backup, password } => {
                match crate::keybackup::restore_current_identity(&backup, password.as_deref()) {
                    Ok(restored) => {
                        let skipped = if restored.destroyed.is_empty() {
                            String::new()
                        } else {
                            format!(
                                " Skipped destroyed networks: {}.",
                                restored.destroyed.join(", ")
                            )
                        };
                        IpcMessage::Ok {
                            message: format!(
                                "Restored user identity: {}.{skipped} Restart the daemon for changes to take effect.",
                                restored.public_key
                            ),
                        }
                    }
                    Err(error) => ipc_err(error.to_string()),
                }
            }
            IpcMessage::Unpair { device } => reply(self.unpair(&device).await),
            IpcMessage::MachineEnrollmentCreate {
                expires_in,
                reusable,
            } => self.management.create_enrollment(expires_in, reusable),
            IpcMessage::MachineEnrollmentList => self.management.list_enrollments(),
            IpcMessage::MachineEnrollmentRevoke { credential } => {
                self.management.revoke_enrollment(&credential)
            }
            IpcMessage::EnrollController { ticket } => {
                self.management.enroll_with_ticket(&ticket).await
            }
            IpcMessage::ControllerList => self.management.list_controllers(),
            IpcMessage::ControllerRevoke { identity } => {
                self.management.revoke_controller(identity.as_ref()).await
            }
            IpcMessage::ManagedMachines { probe } => {
                reply_with(self.management.list_machines(probe).await, |machines| {
                    IpcMessage::ManagedMachinesResponse { machines }
                })
            }
            IpcMessage::ManagedMachineConfirm { machine } => {
                self.management.confirm_machine(machine).await
            }
            IpcMessage::ManagedMachineForget { machine } => {
                self.management.forget_machine(&machine)
            }
            IpcMessage::DelegatedJoin {
                machine,
                network,
                hostname,
                auto_accept_firewall,
                auto_accept_files,
            } => {
                self.management
                    .delegated_join(
                        &machine,
                        &network,
                        hostname,
                        auto_accept_firewall,
                        auto_accept_files,
                    )
                    .await
            }
            IpcMessage::DelegatedLeave { machine, network } => {
                self.management.delegated_leave(&machine, &network).await
            }
            IpcMessage::DelegatedSshApply {
                machine,
                network,
                grants,
            } => {
                self.management
                    .delegated_ssh_apply(machine, &network, grants)
                    .await
            }
            IpcMessage::SetOperator { uid } => self.set_operator(uid),
            IpcMessage::ListLanPeers => self.list_lan_peers(),
            IpcMessage::ConfigSet {
                key,
                value,
                replace,
            } => reply(self.config_apply(key, &value, replace, false).await),
            IpcMessage::ConfigUnset { key } => reply(self.config_apply(key, "", false, true).await),
            IpcMessage::ConfigGet { key } => self.config_get(key),
            IpcMessage::NetConfigSet {
                network,
                key,
                value,
            } => reply(self.net_config_set(&network, key, &value).await),
            IpcMessage::NetConfigGet { network, key } => self.net_config_get(&network, key),
            IpcMessage::InviteCreate {
                network,
                expires_secs,
                hostname,
                reusable,
            } => reply(
                self.registry
                    .invite_create(&network, expires_secs, hostname, reusable)
                    .await,
            ),
            IpcMessage::InviteList { network } => self.registry.invite_list(&network).await,
            IpcMessage::InviteRevoke { network, id } => {
                self.registry.invite_revoke(&network, &id).await
            }
            IpcMessage::Requests { network } => {
                reply_with(self.registry.list_requests(&network), |requests| {
                    IpcMessage::PendingRequests {
                        requests,
                        outgoing: Vec::new(),
                    }
                })
            }
            IpcMessage::AcceptRequest { network, id } => {
                reply(self.registry.accept_request(&network, &id).await)
            }
            IpcMessage::DenyRequest { network, id } => {
                reply(self.registry.deny_request(&network, &id))
            }
            IpcMessage::AdminAdd { network, identity } => {
                self.registry.admin_add(&network, &identity).await
            }
            IpcMessage::AdminCancel { network, identity } => {
                self.registry.admin_cancel(&network, &identity)
            }
            IpcMessage::AdminList { network } => self.registry.admin_list(&network),
            IpcMessage::Connect { peer, hostname } => reply(self.connect(&peer, hostname).await),
            IpcMessage::Connections => IpcMessage::PendingRequests {
                requests: self.list_connections(),
                outgoing: self.connect.list_outgoing(),
            },
            IpcMessage::ApproveConnection { id } => reply(self.approve_connection(&id).await),
            IpcMessage::ConnectDeny { id } => reply(self.connect.deny_connection(&id).await),
            IpcMessage::ConnectReject { id } => reply(self.connect.reject_connection(&id)),
            IpcMessage::ConnectCancel { peer } => reply(self.connect.cancel_connect(&peer)),
            IpcMessage::Invitations => {
                reply_with(self.connect.list_invitations().await, |invitations| {
                    IpcMessage::InvitationsResponse { invitations }
                })
            }
            IpcMessage::InviteDeliver { network, recipient } => reply(
                self.connect
                    .deliver_invite(network.as_ref(), recipient)
                    .await,
            ),
            IpcMessage::InvitationAccept { id, hostname } => {
                reply(self.connect.accept_invitation(&id, hostname).await)
            }
            IpcMessage::InvitationDecline { id } => {
                reply(self.connect.decline_invitation(&id).await)
            }
            IpcMessage::Ping {
                peer,
                count,
                interval_ms,
            } => self.ping(&peer, count, interval_ms).await,
            IpcMessage::Netcheck => self.netcheck().await,
            other => ipc_err(format!("unexpected message: {:?}", other)),
        }
    }
}

/// Validate and persist one global key. A rejected value is reported as-is,
/// ahead of any save failure, so the user sees why the value was wrong rather
/// than a generic write error.
pub(super) fn save_global(key: GlobalKey, value: &str, replace: bool) -> OpResult<AppConfig> {
    let mut set_err = None;
    let saved = config::update_settings(|cfg| {
        if let Err(e) = config::config_set(cfg, key, value, replace) {
            set_err = Some(e.to_string());
            anyhow::bail!("rejected");
        }
        Ok(())
    });
    if let Some(e) = set_err {
        return op_err(e);
    }
    saved.map_err(|e| OpError::msg(format!("failed to save config: {e}")))
}

/// Host listeners, exit routing and service updates belong to the system instance.
/// `ssh` is not listed: its setter refuses `on` in rootless mode and lets `off`
/// through, the same as on any node without mesh SSH.
fn rootless_request_supported(req: &IpcMessage) -> bool {
    match req {
        IpcMessage::SetOperator { .. }
        | IpcMessage::ExitNodeAllow { .. }
        | IpcMessage::ExitNodeUse { .. }
        | IpcMessage::FirewallSshAllow { .. } => false,
        IpcMessage::ConfigSet { key, .. } | IpcMessage::ConfigUnset { key } => !matches!(
            key,
            NodeKey::Global(
                GlobalKey::SshPort
                    | GlobalKey::V4Bridge
                    | GlobalKey::AutoUpdate
                    | GlobalKey::PfPassthrough
                    | GlobalKey::DownloadUser
                    | GlobalKey::Dns
            )
        ),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rootless_rejects_host_network_mutations() {
        for key in [
            GlobalKey::V4Bridge,
            GlobalKey::AutoUpdate,
            GlobalKey::Dns,
            GlobalKey::DownloadUser,
        ] {
            assert!(!rootless_request_supported(&IpcMessage::ConfigSet {
                key: NodeKey::Global(key),
                value: "on".into(),
                replace: false
            }));
        }
        assert!(!rootless_request_supported(&IpcMessage::ExitNodeUse {
            network: "mesh".into(),
            peer: None
        }));
        assert!(rootless_request_supported(&IpcMessage::Status));
        assert!(rootless_request_supported(&IpcMessage::Down));
    }

    /// `ssh off` and `config unset ssh` reach `ssh_config_set` in rootless mode,
    /// which accepts them as a no-op and refuses `on` itself. The blanket
    /// rootless rejection used to fail `off` too.
    #[test]
    fn rootless_passes_ssh_to_its_setter() {
        for value in ["on", "off"] {
            assert!(rootless_request_supported(&IpcMessage::ConfigSet {
                key: NodeKey::Global(GlobalKey::Ssh),
                value: value.into(),
                replace: false
            }));
        }
        assert!(rootless_request_supported(&IpcMessage::ConfigUnset {
            key: NodeKey::Global(GlobalKey::Ssh)
        }));
    }

    #[test]
    fn invitation_listing_is_open_but_answers_need_authorization() {
        assert!(Daemon::is_open_read(&IpcMessage::Invitations));
        for request in [
            IpcMessage::InvitationAccept {
                id: "example-id".into(),
                hostname: None,
            },
            IpcMessage::InvitationDecline {
                id: "example-id".into(),
            },
            IpcMessage::ConnectDeny {
                id: "example-id".into(),
            },
            IpcMessage::ConnectReject {
                id: "example-id".into(),
            },
            IpcMessage::ConnectCancel {
                peer: "example-id".into(),
            },
            IpcMessage::InviteDeliver {
                network: ipc::NetworkName::new("sample-net".into()),
                recipient: SecretKey::from([7; 32]).public(),
            },
        ] {
            assert!(!Daemon::is_open_read(&request));
        }
    }

    /// A service owner checking which source address to allowlist need not be
    /// root to ask.
    #[test]
    fn v4_bridge_show_is_an_open_read() {
        assert!(Daemon::is_open_read(&IpcMessage::V4BridgeShow));
        assert!(Daemon::check_authorized(&IpcMessage::V4BridgeShow, None).is_none());
        assert!(rootless_request_supported(&IpcMessage::V4BridgeShow));
    }

    /// Like `ray firewall show`, a test only reads the rules, so any local user
    /// may run it.
    #[test]
    fn firewall_test_is_an_open_read() {
        let request = IpcMessage::FirewallTest {
            peer: "laptop".to_string(),
            direction: firewall::Direction::In,
            protocol: firewall::Protocol::Tcp,
            port: Some(22),
            network: None,
        };
        assert!(Daemon::is_open_read(&request));
        assert!(Daemon::check_authorized(&request, None).is_none());
    }

    /// An operator may change most settings, but not the ones that choose
    /// where the root daemon writes auto-accepted files.
    #[cfg(unix)]
    #[test]
    fn download_target_settings_are_root_only() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().to_path_buf());
        config::update_settings(|cfg| {
            cfg.operator_uid = Some(4242);
            Ok(())
        })
        .unwrap();
        let operator = PeerIdentity::Unix {
            uid: 4242,
            gid: 4242,
        };
        let root = PeerIdentity::Unix { uid: 0, gid: 0 };
        for key in [GlobalKey::DownloadDir, GlobalKey::DownloadUser] {
            for request in [
                IpcMessage::ConfigSet {
                    key: NodeKey::Global(key),
                    value: "/etc".into(),
                    replace: false,
                },
                IpcMessage::ConfigUnset {
                    key: NodeKey::Global(key),
                },
            ] {
                let Some(IpcMessage::Error { message }) =
                    Daemon::check_authorized(&request, Some(&operator))
                else {
                    panic!("an operator must not set {key:?}");
                };
                assert!(message.contains("only root"), "{message}");
                assert!(Daemon::check_authorized(&request, Some(&root)).is_none());
            }
        }
        let other = IpcMessage::ConfigSet {
            key: NodeKey::Global(GlobalKey::AutoUpdate),
            value: "on".into(),
            replace: false,
        };
        assert!(Daemon::check_authorized(&other, Some(&operator)).is_none());
    }

    mod authorization {
        use super::super::*;

        /// A global or firewall key reaching the per-network handlers would write a
        /// key into `networks/<name>.toml` that nothing ever reads back, and (for
        /// the firewall keys) skip the live `ArcSwap` swap entirely. `NetConfigSet`
        /// carries a `NetworkKey`, which has no variant for either, so the mistake
        /// is unrepresentable rather than rejected at runtime; the parse that
        /// rejects the name (and names the command that does serve it) is tested in
        /// `ray-proto`.
        #[test]
        fn a_node_key_cannot_be_parsed_as_a_per_network_one() {
            for key in ["mdns", "ssh", "download-dir", "firewall.enabled"] {
                assert!(key.parse::<NetworkKey>().is_err(), "{key}");
            }
            assert_eq!(
                "net.ephemeral-ttl".parse::<NetworkKey>().unwrap(),
                NetworkKey::EphemeralTtl
            );
        }

        #[cfg(unix)]
        #[test]
        fn net_config_set_is_a_mutation_and_net_config_get_is_an_open_read() {
            let unprivileged = PeerIdentity::Unix {
                uid: 1000,
                gid: 1000,
            };
            let root = PeerIdentity::Unix { uid: 0, gid: 0 };
            let set = IpcMessage::NetConfigSet {
                network: "gaming".into(),
                key: NetworkKey::AutoAcceptFiles,
                value: "off".into(),
            };
            // Non-root, non-operator UID: mutations are refused, reads are not.
            assert!(Daemon::check_authorized(&set, Some(&unprivileged)).is_some());
            assert!(Daemon::check_authorized(&set, Some(&root)).is_none());

            let get = IpcMessage::NetConfigGet {
                network: "gaming".into(),
                key: None,
            };
            assert!(Daemon::check_authorized(&get, Some(&unprivileged)).is_none());
        }

        /// A path send has the daemon open the path itself, so only root may ask
        /// for one; the operator sends an open descriptor instead.
        #[cfg(unix)]
        #[test]
        fn only_root_may_send_a_file_by_path() {
            let tmp = tempfile::tempdir().unwrap();
            config::set_thread_config_dir(tmp.path().to_path_buf());
            config::update_settings(|cfg| {
                cfg.operator_uid = Some(1000);
                Ok(())
            })
            .unwrap();
            let operator = PeerIdentity::Unix {
                uid: 1000,
                gid: 1000,
            };
            let root = PeerIdentity::Unix { uid: 0, gid: 0 };
            let by_path = IpcMessage::SendFile {
                path: "/etc/shadow".into(),
                peer: "laptop".into(),
            };
            let by_fd = IpcMessage::SendFileFd {
                filename: "notes.txt".into(),
                peer: "laptop".into(),
            };
            assert!(Daemon::check_authorized(&by_path, Some(&operator)).is_some());
            assert!(Daemon::check_authorized(&by_path, Some(&root)).is_none());
            assert!(Daemon::check_authorized(&by_fd, Some(&operator)).is_none());
        }

        /// The Windows half of the same rule, which has no root to fall back on: an
        /// unelevated client that is not the stored operator gets refused, and each
        /// of the three ways to be authorized is enough on its own.
        #[cfg(windows)]
        #[test]
        fn windows_authorization_accepts_operator_system_and_elevated_admin_only() {
            let peer = |sid: &str, system: bool, admin: bool| PeerIdentity::Windows {
                sid: sid.to_owned(),
                is_local_system: system,
                is_elevated_admin: admin,
                token: None,
            };
            let operator = "S-1-5-21-1-2-3-1001";
            let stranger = peer("S-1-5-21-1-2-3-1002", false, false);

            assert!(!windows_peer_authorized(None, Some(operator)));
            assert!(!windows_peer_authorized(Some(&stranger), Some(operator)));
            // No operator claimed yet: only the elevated bootstrap gets in.
            assert!(!windows_peer_authorized(Some(&stranger), None));

            assert!(windows_peer_authorized(
                Some(&peer(operator, false, false)),
                Some(operator)
            ));
            assert!(windows_peer_authorized(
                Some(&peer("S-1-5-18", true, false)),
                None
            ));
            assert!(windows_peer_authorized(
                Some(&peer("S-1-5-21-1-2-3-500", false, true)),
                None
            ));
        }

        #[cfg(unix)]
        #[test]
        fn admin_list_is_an_open_read() {
            let unprivileged = PeerIdentity::Unix {
                uid: 1000,
                gid: 1000,
            };
            let list = IpcMessage::AdminList {
                network: "gaming".into(),
            };
            assert!(Daemon::check_authorized(&list, Some(&unprivileged)).is_none());
        }
    }
}
