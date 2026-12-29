//! Enrollment and direct management of machines controlled by this node.

use super::*;
use crate::config::now_unix_secs as now;
use crate::management::{
    EnrollmentReceipt, EnrollmentSecret, ManagementAction, ManagementMsg, ManagementRequestId,
    ManagementResult, NetworkInvite,
};
use futures::future::join_all;
use iroh::EndpointAddr;
use iroh::endpoint::ConnectOptions;
use ray_proto::ipc::{
    ControllerSelector, EnrollmentCredentialSelector, MachineHostname, ManagedMachineSelector,
    NetworkName, UnixTimestampSecs,
};
use std::sync::{OnceLock, Weak};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

const MANAGEMENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MANAGEMENT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
const MANAGEMENT_FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
const MANAGEMENT_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROLLER_HELLO_INTERVAL: Duration = Duration::from_secs(5 * 60);
const CONTROLLER_HELLO_TIMEOUT: Duration = Duration::from_secs(15);

impl Daemon {
    /// Inventory for embedders, including machines outside the local networks.
    pub async fn list_managed_machines(
        &self,
        probe: bool,
    ) -> OpResult<Vec<ipc::ManagedMachineInfo>> {
        self.management.list_machines(probe).await
    }
}

/// Negotiate once, offering v2 and v1 for peers that have not upgraded.
/// Versioned operations check the selected ALPN before sending application data.
async fn connect_management(
    endpoint: &Endpoint,
    address: EndpointAddr,
) -> anyhow::Result<Connection> {
    let options = ConnectOptions::new().with_additional_alpns(vec![
        crate::management::V2_ALPN.to_vec(),
        crate::management::LEGACY_ALPN.to_vec(),
    ]);
    let connecting = endpoint
        .connect_with_opts(address, crate::management::ALPN, options)
        .await?;
    Ok(connecting.await?)
}

fn record_enrollment(
    settings: &mut config::AppConfig,
    machine: EndpointId,
    secret_hash: blake3::Hash,
    hostname: &MachineHostname,
    enrolled_at: UnixTimestampSecs,
) -> anyhow::Result<()> {
    let credential = settings
        .enrollment_credentials
        .iter_mut()
        .find(|credential| credential.secret_hash == secret_hash)
        .ok_or_else(|| anyhow::anyhow!("enrollment credential not found"))?;
    anyhow::ensure!(!credential.revoked, "enrollment credential revoked");
    anyhow::ensure!(
        credential.expires_at > enrolled_at,
        "enrollment credential expired"
    );
    anyhow::ensure!(
        credential.reusable
            || credential.enrolled_machines.is_empty()
            || credential.enrolled_machines.contains(&machine),
        "enrollment credential already used"
    );
    if !credential.enrolled_machines.contains(&machine) {
        credential.enrolled_machines.push(machine);
    }
    settings.forgotten_machines.retain(|id| *id != machine);
    record_machine(settings, machine, hostname, enrolled_at, enrolled_at)
}

fn record_machine(
    settings: &mut config::AppConfig,
    machine: EndpointId,
    hostname: &MachineHostname,
    enrolled_at: UnixTimestampSecs,
    seen_at: UnixTimestampSecs,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !settings
            .managed_machines
            .iter()
            .any(|entry| entry.hostname == *hostname && entry.identity != machine),
        "managed hostname '{hostname}' is already enrolled"
    );
    if let Some(entry) = settings
        .managed_machines
        .iter_mut()
        .find(|entry| entry.identity == machine)
    {
        entry.hostname = hostname.clone();
        entry.last_seen = Some(seen_at);
    } else {
        settings.managed_machines.push(config::ManagedMachine {
            identity: machine,
            hostname: hostname.clone(),
            enrolled_at,
            last_seen: Some(seen_at),
        });
    }
    Ok(())
}

fn record_hello(
    settings: &mut config::AppConfig,
    controller: EndpointId,
    remote: EndpointId,
    receipt: &EnrollmentReceipt,
    hostname: &MachineHostname,
    seen_at: UnixTimestampSecs,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        receipt.verify(controller, remote),
        "invalid enrollment receipt"
    );
    anyhow::ensure!(
        !settings.forgotten_machines.contains(&remote),
        "machine was explicitly forgotten; confirm or enroll it again"
    );
    record_machine(settings, remote, hostname, receipt.enrolled_at, seen_at)
}

fn forget_record(settings: &mut config::AppConfig, machine: EndpointId) {
    settings
        .managed_machines
        .retain(|entry| entry.identity != machine);
    if !settings.forgotten_machines.contains(&machine) {
        settings.forgotten_machines.push(machine);
    }
}

/// Confirmation can attach a receipt to an existing grant, never create a grant.
fn confirm_controller_grant(
    settings: &mut config::AppConfig,
    controller: EndpointId,
    machine: EndpointId,
    receipt: EnrollmentReceipt,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        receipt.verify(controller, machine),
        "invalid enrollment receipt"
    );
    let grant = settings
        .controllers
        .iter_mut()
        .find(|grant| grant.identity == controller)
        .ok_or_else(|| anyhow::anyhow!("controller is not authorized"))?;
    grant.receipt = Some(receipt);
    Ok(())
}

/// The IPC reply for a remote action that answers `Applied` on success. `what`
/// names the action when the machine answers with something else.
fn applied_reply(result: Result<ManagementResult, String>, what: &str) -> IpcMessage {
    match result {
        Ok(ManagementResult::Applied { message }) => IpcMessage::Ok { message },
        Ok(ManagementResult::Unauthorized) => {
            ipc_err("managed machine has revoked this controller")
        }
        Ok(ManagementResult::Error { message }) => ipc_err(message),
        Ok(other) => ipc_err(format!("unexpected {what} response: {other:?}")),
        Err(error) => ipc_err(error),
    }
}

/// Handles enrollment, controller authorization, and delegated network actions.
pub(crate) struct ManagementService {
    transport: Arc<Transport>,
    registry: Arc<NetworkRegistry>,
    secret_key: SecretKey,
    /// Serializes controller authorization changes with remote actions. Once a
    /// local revoke returns, no request from that controller is still running.
    controller_gate: AsyncMutex<()>,
    hello_notify: Notify,
    hello_task: Mutex<Option<JoinHandle<()>>>,
    owner: OnceLock<Weak<Daemon>>,
}

impl ManagementService {
    /// Creates the management service for the process-wide transport and registry.
    pub(crate) fn new(
        transport: Arc<Transport>,
        registry: Arc<NetworkRegistry>,
        secret_key: SecretKey,
    ) -> Self {
        Self {
            transport,
            registry,
            secret_key,
            controller_gate: AsyncMutex::new(()),
            hello_notify: Notify::new(),
            hello_task: Mutex::new(None),
            owner: OnceLock::new(),
        }
    }

    pub(crate) fn bind_daemon(&self, daemon: &Arc<Daemon>) {
        let _ = self.owner.set(Arc::downgrade(daemon));
    }

    /// Start immediately, retry while offline, and repeat to recover a controller
    /// that lost its inventory while the machine remained connected.
    pub(crate) fn start_announcements(self: &Arc<Self>, token: CancellationToken) {
        let service = Arc::clone(self);
        let task = tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = token.cancelled() => {},
                _ = async {
                    let mut interval = tokio::time::interval(CONTROLLER_HELLO_INTERVAL);
                    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
                    loop {
                        tokio::select! {
                            _ = interval.tick() => {},
                            _ = service.hello_notify.notified() => {},
                        }
                        if let Err(error) = service.announce_controllers().await {
                            tracing::debug!(%error, "controller announcement failed");
                        }
                    }
                } => {},
            }
        });
        *self.hello_task.lock().unwrap() = Some(task);
    }

    pub(crate) async fn stop_announcements(&self) {
        let task = self.hello_task.lock().unwrap().take();
        if let Some(task) = task {
            let _ = task.await;
        }
    }

    /// A mesh reconnect is an opportunity to repair inventory immediately. The
    /// timer also covers controllers that share no network with this machine.
    pub(crate) fn connection_established(&self, peer: EndpointId) {
        if config::load().is_ok_and(|settings| {
            settings
                .controllers
                .iter()
                .any(|grant| grant.identity == peer && grant.receipt.is_some())
        }) {
            self.hello_notify.notify_one();
        }
    }

    async fn announce_controllers(&self) -> anyhow::Result<()> {
        let settings = config::load()?;
        if !settings
            .controllers
            .iter()
            .any(|grant| grant.receipt.is_some())
        {
            return Ok(());
        }
        let hostname = self.local_hostname()?;
        // Bound each exchange independently, so one offline controller cannot
        // prevent the others from learning about this machine.
        let machine = self.transport.endpoint.id();
        let receipts = settings.controllers.into_iter().filter_map(|grant| {
            grant
                .receipt
                .filter(|receipt| receipt.verify(grant.identity, machine))
        });
        join_all(receipts
            .map(|receipt| {
                let hostname = hostname.clone();
                async move {
                    let controller = receipt.controller;
                    let outcome = tokio::time::timeout(
                        CONTROLLER_HELLO_TIMEOUT, self.announce_controller(receipt, hostname)
                    ).await;
                    match outcome {
                        Ok(Ok(())) => {},
                        Ok(Err(error)) => tracing::debug!(peer = %controller.fmt_short(), %error, "controller hello failed"),
                        Err(_) => tracing::debug!(peer = %controller.fmt_short(), "controller hello timed out"),
                    }
                }
            })).await;
        Ok(())
    }

    async fn announce_controller(
        &self,
        receipt: EnrollmentReceipt,
        hostname: MachineHostname,
    ) -> anyhow::Result<()> {
        let controller = receipt.controller;
        let connection =
            connect_management(&self.transport.endpoint, EndpointAddr::from(controller)).await?;
        anyhow::ensure!(
            connection.alpn() != crate::management::LEGACY_ALPN,
            "management v2 required for controller recovery"
        );
        let (mut send, mut recv) = connection.open_bi().await?;
        {
            // Re-read under the revocation gate: a receipt captured before a
            // local revoke must not be sent afterwards. Release before waiting
            // for the reply so a slow controller does not block other hellos.
            let _guard = self.controller_gate.lock().await;
            let authorized = config::load()?.controllers.iter().any(|grant| {
                grant.identity == controller && grant.receipt.as_ref() == Some(&receipt)
            });
            if !authorized {
                return Ok(());
            }
            control::send_framed(
                &mut send,
                &ManagementMsg::ControllerHello { receipt, hostname },
            )
            .await?;
        }
        let reply = control::recv_framed::<ManagementMsg>(&mut recv).await?;
        connection.close(0u32.into(), b"hello received");
        match reply {
            ManagementMsg::HelloAccepted => Ok(()),
            ManagementMsg::HelloRejected { message } => anyhow::bail!("{message}"),
            _ => anyhow::bail!("unexpected controller hello response"),
        }
    }

    /// Creates and persists a machine-enrollment credential.
    pub(crate) fn create_enrollment(&self, expires_in: Duration, reusable: bool) -> IpcMessage {
        let secret = EnrollmentSecret::generate();
        let secret_hash = secret.hash();
        let id = ipc::EnrollmentCredentialId::new(secret_hash.to_hex()[..12].to_string());
        let expires_at = now().saturating_add(expires_in);
        let credential = config::EnrollmentCredential {
            id: id.clone(),
            secret_hash,
            expires_at,
            reusable,
            enrolled_machines: Vec::new(),
            revoked: false,
        };
        if let Err(error) = config::update_settings(|settings| {
            settings.enrollment_credentials.push(credential);
            Ok(())
        }) {
            return ipc_err(format!("failed to save enrollment credential: {error}"));
        }
        IpcMessage::MachineEnrollmentCreated {
            id,
            ticket: ipc::EnrollmentTicket::new(self.transport.endpoint.addr(), secret.to_bytes()),
            expires_at,
            reusable,
        }
    }

    /// Lists enrollment credentials without exposing their secrets.
    pub(crate) fn list_enrollments(&self) -> IpcMessage {
        let now = now();
        match config::load() {
            Ok(settings) => IpcMessage::MachineEnrollments {
                enrollments: settings
                    .enrollment_credentials
                    .into_iter()
                    .map(|credential| ipc::MachineEnrollmentInfo {
                        id: credential.id,
                        expires_at: credential.expires_at,
                        reusable: credential.reusable,
                        uses: credential.enrolled_machines.len() as u64,
                        status: if credential.revoked {
                            ipc::MachineEnrollmentStatus::Revoked
                        } else if credential.expires_at <= now {
                            ipc::MachineEnrollmentStatus::Expired
                        } else if !credential.reusable && !credential.enrolled_machines.is_empty() {
                            ipc::MachineEnrollmentStatus::Used
                        } else {
                            ipc::MachineEnrollmentStatus::Pending
                        },
                    })
                    .collect(),
            },
            Err(error) => ipc_err(format!("failed to load enrollment credentials: {error}")),
        }
    }

    /// Revokes the unique enrollment credential matching `selector`.
    pub(crate) fn revoke_enrollment(&self, selector: &EnrollmentCredentialSelector) -> IpcMessage {
        let result = config::update_settings(|settings| {
            let matches: Vec<usize> = settings
                .enrollment_credentials
                .iter()
                .enumerate()
                .filter(|(_, credential)| credential.id.as_ref().starts_with(selector.as_ref()))
                .map(|(index, _)| index)
                .collect();
            anyhow::ensure!(!matches.is_empty(), "enrollment credential not found");
            anyhow::ensure!(matches.len() == 1, "enrollment credential id is ambiguous");
            settings.enrollment_credentials[matches[0]].revoked = true;
            Ok(())
        });
        match result {
            Ok(_) => IpcMessage::Ok {
                message: format!("revoked enrollment credential '{selector}'"),
            },
            Err(error) => ipc_err(error.to_string()),
        }
    }

    /// Enrolls this machine with the controller named by `ticket`.
    pub(crate) async fn enroll_with_ticket(&self, ticket: &ipc::EnrollmentTicket) -> IpcMessage {
        let controller = ticket.controller().id;
        let secret = EnrollmentSecret::from_bytes(*ticket.secret());
        if controller == self.transport.endpoint.id() {
            return ipc_err("a machine cannot control itself");
        }
        let hostname = match self.local_hostname() {
            Ok(hostname) => hostname,
            Err(error) => return ipc_err(format!("failed to choose machine hostname: {error}")),
        };
        let connection = match tokio::time::timeout(
            MANAGEMENT_CONNECT_TIMEOUT,
            connect_management(&self.transport.endpoint, ticket.controller().clone()),
        )
        .await
        {
            Ok(Ok(connection)) => connection,
            Ok(Err(error)) => return ipc_err(format!("failed to reach controller: {error}")),
            Err(_) => return ipc_err("timed out reaching controller"),
        };
        let legacy = connection.alpn() == crate::management::LEGACY_ALPN;
        let (mut send, mut recv) = match connection.open_bi().await {
            Ok(streams) => streams,
            Err(error) => return ipc_err(format!("failed to open controller stream: {error}")),
        };
        if let Err(error) = control::send_framed(
            &mut send,
            &ManagementMsg::Enroll {
                secret,
                hostname: hostname.clone(),
            },
        )
        .await
        {
            return ipc_err(format!("failed to send enrollment: {error}"));
        }
        let response = tokio::time::timeout(
            MANAGEMENT_RESPONSE_TIMEOUT,
            control::recv_framed::<ManagementMsg>(&mut recv),
        )
        .await;
        let receipt = match response {
            Err(_) => return ipc_err("timed out waiting for controller enrollment response"),
            Ok(Ok(ManagementMsg::Enrolled)) if legacy => None,
            Ok(Ok(ManagementMsg::EnrolledWithReceipt { receipt })) if !legacy => {
                if !receipt.verify(controller, self.transport.endpoint.id()) {
                    return ipc_err("controller returned an invalid enrollment receipt");
                }
                Some(receipt)
            }
            Ok(Ok(ManagementMsg::EnrollmentRejected { message }))
            | Ok(Ok(ManagementMsg::ProtocolError { message })) => return ipc_err(message),
            Ok(Ok(other)) => return ipc_err(format!("unexpected enrollment response: {other:?}")),
            Ok(Err(error)) => {
                return ipc_err(format!("failed to read enrollment response: {error}"));
            }
        };
        let _guard = self.controller_gate.lock().await;
        let saved = config::update_settings(|settings| {
            if let Some(grant) = settings
                .controllers
                .iter_mut()
                .find(|grant| grant.identity == controller)
            {
                if receipt.is_some() {
                    grant.receipt = receipt.clone();
                }
            } else {
                settings.controllers.push(config::ControllerGrant {
                    identity: controller,
                    enrolled_at: receipt
                        .as_ref()
                        .map_or_else(now, |receipt| receipt.enrolled_at),
                    receipt: receipt.clone(),
                });
            }
            Ok(())
        });
        match saved {
            Ok(_) => {
                self.hello_notify.notify_one();
                IpcMessage::Ok {
                    message: format!(
                        "enrolled '{hostname}' with controller {}",
                        controller.fmt_short()
                    ),
                }
            }
            Err(error) => ipc_err(format!("failed to save controller grant: {error}")),
        }
    }

    /// The networks this node is currently on, as reported in a status reply.
    fn local_networks(&self) -> Vec<NetworkName> {
        self.registry
            .networks
            .iter()
            .map(|entry| NetworkName::new(entry.key().clone()))
            .collect()
    }

    fn local_hostname(&self) -> anyhow::Result<MachineHostname> {
        let settings = config::load()?;
        if let Some(hostname) = settings.default_hostname {
            return Ok(hostname.parse()?);
        }
        let hostname =
            crate::hostname::system_hostname().unwrap_or_else(crate::hostname::generate_hostname);
        config::update_settings(|settings| {
            if settings.default_hostname.is_none() {
                settings.default_hostname = Some(hostname.clone());
            }
            Ok(())
        })?;
        Ok(hostname.parse()?)
    }

    /// Lists controllers authorized to manage this machine.
    pub(crate) fn list_controllers(&self) -> IpcMessage {
        match config::load() {
            Ok(settings) => IpcMessage::Controllers {
                controllers: settings
                    .controllers
                    .into_iter()
                    .map(|grant| ipc::ControllerInfo {
                        identity: grant.identity,
                        enrolled_at: grant.enrolled_at,
                    })
                    .collect(),
            },
            Err(error) => ipc_err(format!("failed to load controllers: {error}")),
        }
    }

    /// The grants go first: a failure then leaves the controller listed, so the
    /// revocation can be run again. Callers hold `controller_gate`.
    fn remove_controllers(&self, identity_prefix: Option<&ControllerSelector>) -> Result<()> {
        let settings = config::load()?;
        let (revoked, remaining): (Vec<EndpointId>, Vec<EndpointId>) = settings
            .controllers
            .iter()
            .map(|grant| grant.identity)
            .partition(|identity| {
                identity_prefix.is_none_or(|selector| {
                    let prefix = selector.as_ref();
                    identity.to_string().starts_with(prefix)
                        || identity.fmt_short().to_string().starts_with(prefix)
                })
            });
        if identity_prefix.is_some() {
            anyhow::ensure!(!revoked.is_empty(), "controller not found");
            anyhow::ensure!(revoked.len() == 1, "controller identity is ambiguous");
        }
        for network in &settings.networks {
            let installed_by_revoked = match network.managed_ssh_controller {
                Some(controller) => !remaining.contains(&controller),
                None => remaining.is_empty(),
            };
            if network.managed_ssh_allow.is_empty() || !installed_by_revoked {
                continue;
            }
            config::update_network(&network.name, |network| {
                network.managed_ssh_allow.clear();
                network.managed_ssh_controller = None;
                Ok(())
            })?;
        }
        #[cfg(feature = "desktop")]
        if let Some(owner) = self.owner.get().and_then(Weak::upgrade) {
            owner.rebuild_ssh_authz();
        }
        config::update_settings(|settings| {
            settings
                .controllers
                .retain(|grant| !revoked.contains(&grant.identity));
            Ok(())
        })?;
        Ok(())
    }

    /// Revokes one matching controller, or every controller when no selector is given.
    pub(crate) async fn revoke_controller(
        &self,
        identity_prefix: Option<&ControllerSelector>,
    ) -> IpcMessage {
        let _guard = self.controller_gate.lock().await;
        let result = self.remove_controllers(identity_prefix);
        match result {
            Ok(_) => IpcMessage::Ok {
                message: match identity_prefix {
                    Some(selector) => format!("revoked controller '{selector}'"),
                    None => "revoked all controllers".to_string(),
                },
            },
            Err(error) => ipc_err(error.to_string()),
        }
    }

    /// Lists enrolled machines and optionally probes their current status.
    pub(crate) async fn list_machines(
        &self,
        probe: bool,
    ) -> OpResult<Vec<ipc::ManagedMachineInfo>> {
        let machines = match config::load() {
            Ok(settings) => settings.managed_machines,
            Err(error) => return op_err(format!("failed to load managed machines: {error}")),
        };
        if !probe {
            return Ok(machines
                .into_iter()
                .map(|machine| ipc::ManagedMachineInfo {
                    identity: machine.identity,
                    hostname: machine.hostname,
                    enrolled_at: machine.enrolled_at,
                    last_seen: machine.last_seen,
                    state: ipc::ManagedMachineState::Unknown,
                    networks: Vec::new(),
                })
                .collect());
        }
        let results = join_all(machines.into_iter().map(|machine| async move {
            let status = tokio::time::timeout(
                MANAGEMENT_STATUS_TIMEOUT,
                self.send_request(machine.identity, ManagementAction::Status),
            )
            .await;
            // Unreachable or failed probes keep the recorded last-seen time.
            let mut info = ipc::ManagedMachineInfo {
                identity: machine.identity,
                hostname: machine.hostname,
                enrolled_at: machine.enrolled_at,
                last_seen: machine.last_seen,
                state: ipc::ManagedMachineState::Offline,
                networks: Vec::new(),
            };
            match status {
                Ok(Ok(ManagementResult::Status { networks, .. })) => {
                    info.state = ipc::ManagedMachineState::Online;
                    info.last_seen = Some(now());
                    info.networks = networks;
                }
                Ok(Ok(ManagementResult::Unauthorized)) => {
                    info.state = ipc::ManagedMachineState::Unauthorized;
                    info.last_seen = Some(now());
                }
                _ => {}
            }
            info
        }))
        .await;
        Ok(results)
    }

    /// Asks an enrolled machine to join a network controlled by this node.
    pub(crate) async fn delegated_join(
        &self,
        machine: &ManagedMachineSelector,
        network: &NetworkName,
        hostname: Option<MachineHostname>,
        auto_accept_firewall: bool,
        auto_accept_files: bool,
    ) -> IpcMessage {
        let target = match self.resolve_machine(machine) {
            Ok(target) => target,
            Err(error) => return ipc_err(error),
        };
        let network = match self.registry.active_network_name(network.as_ref()) {
            Some(name) => NetworkName::new(name),
            None => return ipc_err(format!("network '{network}' not active")),
        };
        let hostname = hostname.unwrap_or_else(|| target.hostname.clone());
        let invite = match self
            .registry
            .invite_create(
                network.as_ref(),
                7 * 24 * 60 * 60,
                Some(hostname.to_string()),
                false,
            )
            .await
        {
            Ok(invite) => invite.code,
            Err(e) => return e.into(),
        };
        let result = self
            .send_request(
                target.identity,
                ManagementAction::Join {
                    invite: NetworkInvite::new(invite),
                    network_name: network,
                    hostname,
                    auto_accept_firewall,
                    auto_accept_files,
                },
            )
            .await;
        applied_reply(result, "delegated join")
    }

    /// Asks an enrolled machine to leave a network controlled by this node.
    pub(crate) async fn delegated_leave(
        &self,
        machine: &ManagedMachineSelector,
        network: &NetworkName,
    ) -> IpcMessage {
        let target = match self.resolve_machine(machine) {
            Ok(target) => target,
            Err(error) => return ipc_err(error),
        };
        // As for a join: the machine knows the network by the exact name it
        // joined under, not by however the operator typed it here.
        let network = &match self.registry.active_network_name(network.as_ref()) {
            Some(name) => NetworkName::new(name),
            None => return ipc_err(format!("network '{network}' not active")),
        };
        let remote_result = self
            .send_request(
                target.identity,
                ManagementAction::Leave {
                    network_name: network.clone(),
                },
            )
            .await;

        match remote_result {
            Ok(ManagementResult::Applied { message }) => {
                // Make the controller-side roster converge even if the target's
                // best-effort LeaveNetwork notice was lost. Open networks and a
                // roster that already processed the notice may reject the kick;
                // the target's successful local leave is still authoritative.
                let _ = self
                    .registry
                    .kick_member(network.as_ref(), &target.identity.to_string(), true)
                    .await;
                IpcMessage::Ok { message }
            }
            // If the machine cannot be reached, a coordinator can still revoke
            // its network access immediately. Local cleanup will converge when
            // the target next sees the signed roster or accepts a request.
            Err(remote_error)
            | Ok(ManagementResult::Error {
                message: remote_error,
            }) => {
                match self
                    .registry
                    .kick_member(network.as_ref(), &target.identity.to_string(), true)
                    .await
                {
                    IpcMessage::Ok { .. } => IpcMessage::Ok {
                        message: format!(
                            "removed '{}' from '{}'; managed machine cleanup is pending",
                            target.hostname, network
                        ),
                    },
                    IpcMessage::Error {
                        message: kick_error,
                    } => ipc_err(format!(
                        "managed leave failed: {remote_error}; network removal failed: {kick_error}"
                    )),
                    other => ipc_err(format!(
                        "managed leave failed: {remote_error}; unexpected removal response: {other:?}"
                    )),
                }
            }
            Ok(ManagementResult::Unauthorized) => {
                ipc_err("managed machine has revoked this controller")
            }
            Ok(other) => ipc_err(format!("unexpected delegated leave response: {other:?}")),
        }
    }

    pub(crate) async fn delegated_ssh_apply(
        &self,
        machine: EndpointId,
        network: &NetworkName,
        grants: BTreeMap<String, Vec<String>>,
    ) -> IpcMessage {
        match config::load() {
            Ok(settings)
                if settings
                    .managed_machines
                    .iter()
                    .any(|m| m.identity == machine) => {}
            Ok(_) => return ipc_err("managed machine not found"),
            Err(error) => return ipc_err(format!("failed to load managed machines: {error}")),
        }
        let Some(name) = self.registry.active_network_name(network.as_ref()) else {
            return ipc_err(format!("network '{network}' not active"));
        };
        let result = self
            .send_request(
                machine,
                ManagementAction::ApplySsh {
                    network_name: NetworkName::new(name),
                    grants,
                },
            )
            .await;
        applied_reply(result, "SSH apply")
    }

    /// Removes an enrolled machine from this controller's local inventory.
    pub(crate) fn forget_machine(&self, machine: &ManagedMachineSelector) -> IpcMessage {
        let target = match self.resolve_machine(machine) {
            Ok(target) => target,
            Err(error) => return ipc_err(error),
        };
        match config::update_settings(|settings| {
            forget_record(settings, target.identity);
            Ok(())
        }) {
            Ok(_) => IpcMessage::Ok {
                message: format!("forgot managed machine '{}'", target.hostname),
            },
            Err(error) => ipc_err(format!("failed to forget managed machine: {error}")),
        }
    }

    /// Explicit operator confirmation for legacy grants, including machines whose
    /// controller-side entry was lost. The target must already trust our identity.
    pub(crate) async fn confirm_machine(&self, machine: EndpointId) -> IpcMessage {
        if machine == self.transport.endpoint.id() {
            return ipc_err("a machine cannot control itself");
        }
        let receipt = EnrollmentReceipt::issue(&self.secret_key, machine, now());
        match self
            .send_request(
                machine,
                ManagementAction::ConfirmEnrollment {
                    receipt: receipt.clone(),
                },
            )
            .await
        {
            Ok(ManagementResult::Status { hostname, .. }) => {
                let saved = config::update_settings(|settings| {
                    // A local confirmation is an explicit decision to restore a
                    // forgotten entry, unlike an unsolicited hello.
                    record_machine(settings, machine, &hostname, receipt.enrolled_at, now())?;
                    settings.forgotten_machines.retain(|id| *id != machine);
                    Ok(())
                });
                match saved {
                    Ok(_) => IpcMessage::Ok {
                        message: format!("confirmed '{hostname}'; inventory recovery enabled"),
                    },
                    Err(error) => ipc_err(format!("failed to save confirmed machine: {error}")),
                }
            }
            Ok(ManagementResult::Unauthorized) => {
                ipc_err("machine does not authorize this controller; enroll it with a ticket first")
            }
            Ok(ManagementResult::Error { message }) => ipc_err(message),
            Ok(_) => ipc_err("unexpected confirmation response"),
            Err(error) => ipc_err(error),
        }
    }

    fn resolve_machine(
        &self,
        selector: &ManagedMachineSelector,
    ) -> Result<config::ManagedMachine, String> {
        let name = selector.as_ref();
        let settings = config::load().map_err(|error| error.to_string())?;
        let found = resolve_named_identity(
            name,
            settings
                .managed_machines
                .iter()
                .map(|machine| (machine.identity, Some(machine.hostname.to_string()))),
        )
        .map_err(|()| format!("managed machine '{name}' is ambiguous"))?;
        settings
            .managed_machines
            .into_iter()
            .find(|machine| Some(machine.identity) == found)
            .ok_or_else(|| format!("managed machine '{name}' not found"))
    }

    async fn send_request(
        &self,
        target: EndpointId,
        action: ManagementAction,
    ) -> Result<ManagementResult, String> {
        let connection = tokio::time::timeout(
            MANAGEMENT_CONNECT_TIMEOUT,
            connect_management(&self.transport.endpoint, EndpointAddr::from(target)),
        )
        .await
        .map_err(|_| "timed out reaching managed machine".to_string())?
        .map_err(|error| format!("failed to reach managed machine: {error}"))?;
        if connection.alpn() == crate::management::LEGACY_ALPN
            && matches!(action, ManagementAction::ConfirmEnrollment { .. })
        {
            connection.close(0u32.into(), b"management v2 required");
            return Err(
                "inventory recovery requires management v2; upgrade the managed machine first"
                    .to_string(),
            );
        }
        if connection.alpn() != crate::management::ALPN
            && matches!(action, ManagementAction::ApplySsh { .. })
        {
            if matches!(&action, ManagementAction::ApplySsh { grants, .. } if grants.is_empty()) {
                return Ok(ManagementResult::Applied {
                    message: "mesh SSH: no grants to apply on older machine".to_string(),
                });
            }
            connection.close(0u32.into(), b"management v3 required");
            return Err(
                "SSH apply requires management v3; upgrade the managed machine first".to_string(),
            );
        }
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|error| format!("failed to open management stream: {error}"))?;
        let request_id = ManagementRequestId::generate();
        control::send_framed(&mut send, &ManagementMsg::Request { request_id, action })
            .await
            .map_err(|error| format!("failed to send management request: {error}"))?;
        match tokio::time::timeout(
            MANAGEMENT_RESPONSE_TIMEOUT,
            control::recv_framed::<ManagementMsg>(&mut recv),
        )
        .await
        {
            Ok(Ok(ManagementMsg::Response {
                request_id: response_id,
                result,
            })) if response_id == request_id => {
                let _ = config::update_settings(|settings| {
                    if let Some(machine) = settings
                        .managed_machines
                        .iter_mut()
                        .find(|machine| machine.identity == target)
                    {
                        machine.last_seen = Some(now());
                    }
                    Ok(())
                });
                Ok(result)
            }
            Ok(Ok(other)) => Err(format!("unexpected management response: {other:?}")),
            Ok(Err(error)) => Err(format!("failed to read management response: {error}")),
            Err(_) => Err("timed out waiting for managed machine response".to_string()),
        }
    }

    /// Handles one inbound enrollment or authenticated management request.
    pub(crate) async fn accept_connection(&self, connection: Connection) {
        let remote = connection.remote_id();
        let legacy = connection.alpn() == crate::management::LEGACY_ALPN;
        let Ok((mut send, mut recv)) = connection.accept_bi().await else {
            return;
        };
        let message = match tokio::time::timeout(
            MANAGEMENT_FIRST_FRAME_TIMEOUT,
            control::recv_framed::<ManagementMsg>(&mut recv),
        )
        .await
        {
            Ok(Ok(message)) => message,
            Ok(Err(error)) => {
                tracing::warn!(peer = %remote.fmt_short(), %error, "invalid management request");
                return;
            }
            Err(_) => {
                tracing::warn!(peer = %remote.fmt_short(), "management request timed out");
                return;
            }
        };
        let reply = if legacy && !message.supported_by_v1() {
            ManagementMsg::ProtocolError {
                message: "this operation requires management v2".to_string(),
            }
        } else if connection.alpn() != crate::management::ALPN && !message.supported_by_v2() {
            ManagementMsg::ProtocolError {
                message: "this operation requires management v3".to_string(),
            }
        } else {
            match message {
                ManagementMsg::Enroll { secret, hostname } => {
                    match self.accept_enrollment(remote, &secret, &hostname) {
                        Ok(_) if legacy => ManagementMsg::Enrolled,
                        Ok(receipt) => ManagementMsg::EnrolledWithReceipt { receipt },
                        Err(message) => ManagementMsg::EnrollmentRejected { message },
                    }
                }
                ManagementMsg::ControllerHello { receipt, hostname } => {
                    match config::update_settings(|settings| {
                        record_hello(
                            settings,
                            self.transport.endpoint.id(),
                            remote,
                            &receipt,
                            &hostname,
                            now(),
                        )
                    }) {
                        Ok(_) => ManagementMsg::HelloAccepted,
                        Err(error) => ManagementMsg::HelloRejected {
                            message: error.to_string(),
                        },
                    }
                }
                ManagementMsg::Request { request_id, action } => {
                    let _guard = self.controller_gate.lock().await;
                    let authorized = config::load().is_ok_and(|settings| {
                        settings
                            .controllers
                            .iter()
                            .any(|grant| grant.identity == remote)
                    });
                    let result = if authorized {
                        self.apply_action(remote, action)
                            .await
                            .unwrap_or_else(|message| ManagementResult::Error { message })
                    } else {
                        ManagementResult::Unauthorized
                    };
                    ManagementMsg::Response { request_id, result }
                }
                _ => ManagementMsg::ProtocolError {
                    message: "unexpected management message".to_string(),
                },
            }
        };
        if let Err(error) = control::send_framed(&mut send, &reply).await {
            tracing::warn!(peer = %remote.fmt_short(), %error, "failed to send management response");
            return;
        }
        // Keep the connection alive until the caller reads the reply. Returning
        // drops it and can reset the stream before the frame header arrives.
        let _ = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
    }

    fn accept_enrollment(
        &self,
        machine: EndpointId,
        secret: &EnrollmentSecret,
        hostname: &MachineHostname,
    ) -> Result<EnrollmentReceipt, String> {
        let secret_hash = secret.hash();
        let enrolled_at = now();
        config::update_settings(|settings| {
            record_enrollment(settings, machine, secret_hash, hostname, enrolled_at)
        })
        .map(|settings| {
            let machine = settings
                .managed_machines
                .iter()
                .find(|entry| entry.identity == machine)
                .expect("enrollment recorded the machine");
            EnrollmentReceipt::issue(&self.secret_key, machine.identity, machine.enrolled_at)
        })
        .map_err(|error| error.to_string())
    }

    #[cfg(feature = "desktop")]
    fn apply_ssh_grants(
        &self,
        controller: EndpointId,
        network_name: NetworkName,
        grants: BTreeMap<String, Vec<String>>,
    ) -> std::result::Result<String, String> {
        let owner = self
            .owner
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| "daemon is not ready".to_string())?;
        let is_coordinator = {
            let handle = self
                .registry
                .networks
                .get(network_name.as_ref())
                .ok_or_else(|| format!("network '{network_name}' not active"))?;
            handle
                .state
                .read()
                .unwrap()
                .group
                .members
                .get(&controller)
                .is_some_and(|member| member.is_coordinator)
        };
        if !is_coordinator {
            return Err("controller is not a coordinator of this network".to_string());
        }
        for (peer, users) in &grants {
            if peer != "*" && peer.parse::<MachineHostname>().is_err() {
                return Err(format!("invalid SSH peer hostname '{peer}'"));
            }
            if users.iter().any(String::is_empty) {
                return Err("SSH login users cannot be empty strings".to_string());
            }
        }
        let enable_note = if grants.is_empty() {
            None
        } else {
            let Done(message) = owner
                .ssh_config_set("on")
                .map_err(|error| error.to_string())?;
            message
                .split_once("\n\n")
                .map(|(_, warning)| warning.to_string())
        };
        let count = grants.len();
        config::update_network(network_name.as_ref(), |network| {
            network.managed_ssh_controller = (!grants.is_empty()).then_some(controller);
            network.managed_ssh_allow = grants
                .into_iter()
                .map(|(peer, users)| config::SshRule { peer, users })
                .collect();
            Ok(())
        })
        .map_err(|error| format!("failed to save SSH grants: {error}"))?
        .ok_or_else(|| format!("network '{network_name}' not found"))?;
        owner.rebuild_ssh_authz();
        let mut message = format!("mesh SSH: {count} grant(s) applied on '{network_name}'");
        if let Some(warning) = enable_note {
            message.push_str("\n\n");
            message.push_str(&warning);
        }
        Ok(message)
    }

    /// Whether `controller` is a coordinator in the signed roster this machine
    /// holds for `network`. The management connection's remote id is the
    /// controller's endpoint id, which is also the key its roster entry is
    /// stored under. A network that is not active has no roster to check, so it
    /// counts as not coordinated, and so does a poisoned state lock.
    fn coordinates(&self, network: &str, controller: EndpointId) -> bool {
        self.registry.networks.get(network).is_some_and(|handle| {
            handle.state.read().is_ok_and(|state| {
                state
                    .group
                    .members
                    .get(&controller)
                    .is_some_and(|member| member.is_coordinator)
            })
        })
    }

    async fn apply_action(
        &self,
        controller: EndpointId,
        action: ManagementAction,
    ) -> Result<ManagementResult, String> {
        match action {
            ManagementAction::ConfirmEnrollment { receipt } => {
                // The caller holds controller_gate through this write and reply
                // construction, so a concurrent revoke cannot recreate a grant.
                let hostname = self.local_hostname().map_err(|error| error.to_string())?;
                config::update_settings(|settings| {
                    confirm_controller_grant(
                        settings,
                        controller,
                        self.transport.endpoint.id(),
                        receipt,
                    )
                })
                .map_err(|error| error.to_string())?;
                self.hello_notify.notify_one();
                Ok(ManagementResult::Status {
                    hostname,
                    networks: self.local_networks(),
                })
            }
            ManagementAction::Status => {
                let hostname = self
                    .local_hostname()
                    .map_err(|error| format!("failed to read machine hostname: {error}"))?;
                Ok(ManagementResult::Status {
                    hostname,
                    networks: self.local_networks(),
                })
            }
            ManagementAction::Join {
                invite,
                network_name,
                hostname,
                auto_accept_firewall,
                auto_accept_files,
            } => {
                let crate::invite::DecodedInvite {
                    network_key,
                    coordinator,
                    secret,
                } = crate::invite::decode_invite_code(invite.expose())
                    .map_err(|error| error.to_string())?;
                // `delegated_join` always mints the invite itself, so its
                // coordinator field is the controller's own endpoint. Anything
                // else would let a controller enroll this machine in a network
                // it does not run. The field alone proves nothing, since the
                // controller wrote it: `Required` makes the join dial only the
                // controller, and only if the signed roster names it a
                // coordinator.
                if coordinator != controller {
                    return Err("invite was not issued by this controller; a controller can only join networks it coordinates".to_string());
                }
                let outcome = self
                    .registry
                    .join_network(
                        &network_key.to_string(),
                        Some(network_name.as_ref()),
                        Some(hostname.into()),
                        Some(secret),
                        Some(JoinCoordinator::Required(coordinator)),
                        auto_accept_firewall,
                        auto_accept_files,
                        None,
                    )
                    .await
                    .map_err(|error| error.to_string())?;
                let message = match outcome {
                    JoinOutcome::Joined(joined) => {
                        format!("managed machine joined '{}'", joined.name)
                    }
                    JoinOutcome::Queued(Done(message)) => message,
                };
                Ok(ManagementResult::Applied { message })
            }
            ManagementAction::Leave { network_name } => {
                if !self.coordinates(network_name.as_ref(), controller) {
                    return Err(format!(
                        "controller does not coordinate network '{network_name}'"
                    ));
                }
                let Done(message) = self
                    .registry
                    .leave_network(network_name.as_ref())
                    .await
                    .map_err(|error| error.to_string())?;
                Ok(ManagementResult::Applied { message })
            }
            ManagementAction::ApplySsh {
                network_name,
                grants,
            } => {
                #[cfg(not(feature = "desktop"))]
                {
                    let _ = (network_name, grants);
                    Err("mesh SSH is unavailable on this machine".to_string())
                }
                #[cfg(feature = "desktop")]
                self.apply_ssh_grants(controller, network_name, grants)
                    .map(|message| ManagementResult::Applied { message })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::test_id as endpoint;
    use iroh::SecretKey;

    fn settings_with_credential(reusable: bool) -> (config::AppConfig, blake3::Hash) {
        let secret_hash = blake3::hash(b"fabricated enrollment secret");
        let mut settings = config::AppConfig::default();
        settings
            .enrollment_credentials
            .push(config::EnrollmentCredential {
                id: ipc::EnrollmentCredentialId::new("abc123".to_string()),
                secret_hash,
                expires_at: UnixTimestampSecs::from_secs(200),
                reusable,
                enrolled_machines: Vec::new(),
                revoked: false,
            });
        (settings, secret_hash)
    }

    #[test]
    fn one_time_enrollment_allows_only_same_machine_to_retry() {
        let (mut settings, secret_hash) = settings_with_credential(false);
        let first = endpoint(1);
        let other = endpoint(2);
        let hostname: MachineHostname = "build-box".parse().unwrap();
        let at = UnixTimestampSecs::from_secs(100);

        record_enrollment(&mut settings, first, secret_hash, &hostname, at).unwrap();
        record_enrollment(&mut settings, first, secret_hash, &hostname, at).unwrap();
        let other_hostname = "gpu-box".parse().unwrap();
        let error =
            record_enrollment(&mut settings, other, secret_hash, &other_hostname, at).unwrap_err();
        assert!(error.to_string().contains("already used"));
        assert_eq!(
            settings.enrollment_credentials[0].enrolled_machines,
            [first]
        );
    }

    #[test]
    fn reusable_enrollment_accepts_distinct_machines() {
        let (mut settings, secret_hash) = settings_with_credential(true);
        let first = endpoint(1);
        let other = endpoint(2);
        let at = UnixTimestampSecs::from_secs(100);

        record_enrollment(
            &mut settings,
            first,
            secret_hash,
            &"build-box".parse().unwrap(),
            at,
        )
        .unwrap();
        record_enrollment(
            &mut settings,
            other,
            secret_hash,
            &"gpu-box".parse().unwrap(),
            at,
        )
        .unwrap();

        assert_eq!(
            settings.enrollment_credentials[0].enrolled_machines,
            [first, other]
        );
    }

    #[test]
    fn signed_hello_recovers_inventory_without_an_enrollment_secret() {
        let key = SecretKey::generate();
        let machine = endpoint(2);
        let enrolled_at = UnixTimestampSecs::from_secs(100);
        let receipt = EnrollmentReceipt::issue(&key, machine, enrolled_at);
        let mut settings = config::AppConfig::default();
        for hostname in ["build-box", "renamed-box"] {
            record_hello(
                &mut settings,
                key.public(),
                machine,
                &receipt,
                &hostname.parse().unwrap(),
                UnixTimestampSecs::from_secs(200),
            )
            .unwrap();
        }
        assert_eq!(settings.managed_machines.len(), 1);
        assert_eq!(
            settings.managed_machines[0].hostname.as_ref(),
            "renamed-box"
        );
        assert_eq!(settings.managed_machines[0].enrolled_at, enrolled_at);
        assert!(settings.enrollment_credentials.is_empty());
        assert!(
            settings.controllers.is_empty(),
            "inventory recovery grants no authority"
        );
    }

    #[test]
    fn stolen_receipt_and_hostname_collision_cannot_replace_inventory() {
        let key = SecretKey::generate();
        let machine = endpoint(2);
        let other = endpoint(3);
        let at = UnixTimestampSecs::from_secs(100);
        let receipt = EnrollmentReceipt::issue(&key, machine, at);
        let hostname = "build-box".parse().unwrap();
        let mut settings = config::AppConfig::default();
        assert!(record_hello(&mut settings, key.public(), other, &receipt, &hostname, at).is_err());
        assert!(settings.managed_machines.is_empty());
        record_hello(
            &mut settings,
            key.public(),
            machine,
            &receipt,
            &hostname,
            at,
        )
        .unwrap();
        let other_receipt = EnrollmentReceipt::issue(&key, other, at);
        assert!(
            record_hello(
                &mut settings,
                key.public(),
                other,
                &other_receipt,
                &hostname,
                at
            )
            .is_err()
        );
        assert_eq!(settings.managed_machines.len(), 1);
        assert_eq!(settings.managed_machines[0].identity, machine);
    }

    #[test]
    fn forgotten_machine_stays_forgotten_until_explicit_reenrollment() {
        let key = SecretKey::generate();
        let machine = endpoint(2);
        let at = UnixTimestampSecs::from_secs(100);
        let hostname = "build-box".parse().unwrap();
        let receipt = EnrollmentReceipt::issue(&key, machine, at);
        let (mut settings, secret_hash) = settings_with_credential(false);
        record_enrollment(&mut settings, machine, secret_hash, &hostname, at).unwrap();
        forget_record(&mut settings, machine);
        forget_record(&mut settings, machine);
        assert_eq!(settings.forgotten_machines, [machine]);
        let mut settings: config::AppConfig =
            toml::from_str(&toml::to_string(&settings).unwrap()).unwrap();
        assert!(
            record_hello(
                &mut settings,
                key.public(),
                machine,
                &receipt,
                &hostname,
                at
            )
            .is_err()
        );
        assert!(settings.managed_machines.is_empty());
        record_enrollment(&mut settings, machine, secret_hash, &hostname, at).unwrap();
        assert!(settings.forgotten_machines.is_empty());
        record_hello(
            &mut settings,
            key.public(),
            machine,
            &receipt,
            &hostname,
            at,
        )
        .unwrap();
    }

    #[test]
    fn legacy_confirmation_requires_an_existing_grant_and_cannot_undo_revocation() {
        let key = SecretKey::generate();
        let machine = endpoint(2);
        let at = UnixTimestampSecs::from_secs(100);
        let receipt = EnrollmentReceipt::issue(&key, machine, at);
        let mut settings = config::AppConfig::default();
        assert!(
            confirm_controller_grant(&mut settings, key.public(), machine, receipt.clone())
                .is_err()
        );
        settings.controllers.push(config::ControllerGrant {
            identity: key.public(),
            enrolled_at: at,
            receipt: None,
        });
        assert!(
            confirm_controller_grant(&mut settings, endpoint(3), machine, receipt.clone()).is_err()
        );
        confirm_controller_grant(&mut settings, key.public(), machine, receipt.clone()).unwrap();
        assert_eq!(settings.controllers[0].receipt.as_ref(), Some(&receipt));
        settings.controllers.clear();
        assert!(confirm_controller_grant(&mut settings, key.public(), machine, receipt).is_err());
        assert!(settings.controllers.is_empty());
    }

    mod compatibility {
        use super::super::*;
        use super::recovery::{peer, test_config};
        use crate::management::{ALPN, LEGACY_ALPN};
        use serde::{Deserialize, Serialize};

        // Frozen v1 shapes. In particular, Enrolled must remain a unit variant and
        // Request must never contain one of the receipt-only actions on this ALPN.
        #[derive(Debug, Serialize, Deserialize)]
        pub(super) enum V1Message {
            Enroll {
                secret: EnrollmentSecret,
                hostname: MachineHostname,
            },
            Enrolled,
            EnrollmentRejected {
                message: String,
            },
            ProtocolError {
                message: String,
            },
            Request {
                request_id: ManagementRequestId,
                action: V1Action,
            },
            Response {
                request_id: ManagementRequestId,
                result: ManagementResult,
            },
        }

        #[derive(Debug, Serialize, Deserialize)]
        pub(super) enum V1Action {
            Status,
            Join {
                invite: NetworkInvite,
                network_name: NetworkName,
                hostname: MachineHostname,
                auto_accept_firewall: bool,
                auto_accept_files: bool,
            },
            Leave {
                network_name: NetworkName,
            },
        }

        pub(super) async fn exchange_v1<M: Serialize>(
            peer: &Endpoint,
            server: &Endpoint,
            message: &M,
        ) -> V1Message {
            tokio::time::timeout(Duration::from_secs(10), async {
                let connection = peer.connect(server.addr(), LEGACY_ALPN).await.unwrap();
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                control::send_framed(&mut send, message).await.unwrap();
                let reply = control::recv_framed(&mut recv).await.unwrap();
                connection.close(0u32.into(), b"test received v1 reply");
                reply
            })
            .await
            .unwrap()
        }

        #[allow(clippy::await_holding_lock)]
        #[tokio::test]
        async fn old_peers_can_enroll_and_manage_new_nodes_but_cannot_use_receipts_on_v1() {
            let key = SecretKey::generate();
            let remote = peer(&key).await;
            let _config = test_config(&remote);
            let daemon = build_headless(true).await.unwrap();
            let server = &daemon.transport.endpoint;
            let preferred = connect_management(&remote, server.addr()).await.unwrap();
            assert_eq!(preferred.alpn(), ALPN, "updated peers must prefer receipts");
            preferred.close(0u32.into(), b"negotiation checked");
            let IpcMessage::MachineEnrollmentCreated { ticket, .. } = daemon
                .management
                .create_enrollment(Duration::from_secs(60), false)
            else {
                panic!("expected ticket");
            };
            let enrolled = exchange_v1(
                &remote,
                server,
                &V1Message::Enroll {
                    secret: EnrollmentSecret::from_bytes(*ticket.secret()),
                    hostname: "old-machine".parse().unwrap(),
                },
            )
            .await;
            assert!(matches!(enrolled, V1Message::Enrolled), "{enrolled:?}");
            assert_eq!(
                config::load().unwrap().managed_machines[0].identity,
                remote.id()
            );
            let status = V1Message::Request {
                request_id: ManagementRequestId::generate(),
                action: V1Action::Status,
            };
            assert!(matches!(
                exchange_v1(&remote, server, &status).await,
                V1Message::Response {
                    result: ManagementResult::Unauthorized,
                    ..
                }
            ));
            config::update_settings(|settings| {
                settings.controllers.push(config::ControllerGrant {
                    identity: remote.id(),
                    enrolled_at: now(),
                    receipt: None,
                });
                Ok(())
            })
            .unwrap();
            assert!(matches!(
                exchange_v1(&remote, server, &status).await,
                V1Message::Response {
                    result: ManagementResult::Status { .. },
                    ..
                }
            ));
            // Invalid input reaches the existing handlers, rather than failing to decode.
            for action in [
                V1Action::Join {
                    invite: NetworkInvite::new("invalid".to_string()),
                    network_name: NetworkName::new("missing".to_string()),
                    hostname: "old-machine".parse().unwrap(),
                    auto_accept_firewall: false,
                    auto_accept_files: false,
                },
                V1Action::Leave {
                    network_name: NetworkName::new("missing".to_string()),
                },
            ] {
                let request = V1Message::Request {
                    request_id: ManagementRequestId::generate(),
                    action,
                };
                assert!(matches!(
                    exchange_v1(&remote, server, &request).await,
                    V1Message::Response {
                        result: ManagementResult::Error { .. },
                        ..
                    }
                ));
            }
            let receipt = EnrollmentReceipt::issue(&key, server.id(), now());
            let confirm = ManagementMsg::Request {
                request_id: ManagementRequestId::generate(),
                action: ManagementAction::ConfirmEnrollment { receipt },
            };
            assert!(matches!(
                exchange_v1(&remote, server, &confirm).await,
                V1Message::ProtocolError { .. }
            ));
            assert!(config::load().unwrap().controllers[0].receipt.is_none());
            let receipt =
                EnrollmentReceipt::issue(&daemon.management.secret_key, remote.id(), now());
            let hello = ManagementMsg::ControllerHello {
                receipt,
                hostname: "changed".parse().unwrap(),
            };
            assert!(matches!(
                exchange_v1(&remote, server, &hello).await,
                V1Message::ProtocolError { .. }
            ));
            assert_eq!(
                config::load().unwrap().managed_machines[0]
                    .hostname
                    .as_ref(),
                "old-machine"
            );
            daemon.shutdown_and_close().await;
            remote.close().await;
        }

        #[allow(clippy::await_holding_lock)]
        #[tokio::test]
        async fn new_nodes_negotiate_v1_for_old_peers_without_claiming_receipt_support() {
            let remote = peer(&SecretKey::generate()).await;
            remote.set_alpns(vec![LEGACY_ALPN.to_vec()]);
            let _config = test_config(&remote);
            let daemon = build_headless(true).await.unwrap();
            let secret = EnrollmentSecret::generate();
            let ticket = ipc::EnrollmentTicket::new(remote.addr(), secret.to_bytes());
            let old_controller = async {
                let connection = remote.accept().await.unwrap().await.unwrap();
                assert_eq!(connection.alpn(), LEGACY_ALPN);
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let V1Message::Enroll {
                    secret: received, ..
                } = control::recv_framed(&mut recv).await.unwrap()
                else {
                    panic!("expected v1 enrollment");
                };
                assert_eq!(received.hash(), secret.hash());
                control::send_framed(&mut send, &V1Message::Enrolled)
                    .await
                    .unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::join!(
                    daemon.management.enroll_with_ticket(&ticket),
                    old_controller
                )
            })
            .await
            .unwrap();
            assert!(matches!(result, IpcMessage::Ok { .. }), "{result:?}");
            let grants = config::load().unwrap().controllers;
            assert_eq!(grants.len(), 1);
            assert!(grants[0].receipt.is_none());

            for action in [
                ManagementAction::Status,
                ManagementAction::Join {
                    invite: NetworkInvite::new("test-invite".to_string()),
                    network_name: NetworkName::new("test-net".to_string()),
                    hostname: "old-machine".parse().unwrap(),
                    auto_accept_firewall: true,
                    auto_accept_files: false,
                },
                ManagementAction::Leave {
                    network_name: NetworkName::new("test-net".to_string()),
                },
            ] {
                let old_machine = async {
                    let connection = remote.accept().await.unwrap().await.unwrap();
                    assert_eq!(connection.alpn(), LEGACY_ALPN);
                    let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                    let V1Message::Request { request_id, action } =
                        control::recv_framed(&mut recv).await.unwrap()
                    else {
                        panic!("expected v1 request");
                    };
                    let result = match action {
                        V1Action::Status => ManagementResult::Status {
                            hostname: "old-machine".parse().unwrap(),
                            networks: Vec::new(),
                        },
                        V1Action::Join { .. } | V1Action::Leave { .. } => {
                            ManagementResult::Applied {
                                message: "applied".to_string(),
                            }
                        }
                    };
                    control::send_framed(&mut send, &V1Message::Response { request_id, result })
                        .await
                        .unwrap();
                    let _ = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
                };
                let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                    tokio::join!(
                        daemon.management.send_request(remote.id(), action),
                        old_machine
                    )
                })
                .await
                .unwrap();
                assert!(
                    matches!(
                        result,
                        Ok(ManagementResult::Status { .. } | ManagementResult::Applied { .. })
                    ),
                    "{result:?}"
                );
            }
            let no_confirmation = async {
                let connection = remote.accept().await.unwrap().await.unwrap();
                assert_eq!(connection.alpn(), LEGACY_ALPN);
                assert!(
                    connection.accept_bi().await.is_err(),
                    "must not send v2 actions to v1 peers"
                );
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::join!(
                    daemon.management.confirm_machine(remote.id()),
                    no_confirmation
                )
            })
            .await
            .unwrap();
            assert!(matches!(result, IpcMessage::Error { message } if message.contains("upgrade")));
            assert!(config::load().unwrap().managed_machines.is_empty());
            daemon.shutdown_and_close().await;
            remote.close().await;
        }

        #[allow(clippy::await_holding_lock)]
        #[tokio::test]
        async fn unsigned_v1_acknowledgement_is_not_accepted_on_v2() {
            let remote = peer(&SecretKey::generate()).await;
            let _config = test_config(&remote);
            let daemon = build_headless(true).await.unwrap();
            let ticket =
                ipc::EnrollmentTicket::new(remote.addr(), EnrollmentSecret::generate().to_bytes());
            let unsigned_controller = async {
                let connection = remote.accept().await.unwrap().await.unwrap();
                assert_eq!(connection.alpn(), ALPN);
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let _: V1Message = control::recv_framed(&mut recv).await.unwrap();
                control::send_framed(&mut send, &V1Message::Enrolled)
                    .await
                    .unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::join!(
                    daemon.management.enroll_with_ticket(&ticket),
                    unsigned_controller
                )
            })
            .await
            .unwrap();
            assert!(matches!(result, IpcMessage::Error { .. }));
            assert!(config::load().unwrap().controllers.is_empty());
            daemon.shutdown_and_close().await;
            remote.close().await;
        }
    }

    mod recovery {
        //! Real QUIC exchanges against the production management handler and worker.
        //! One daemon per test keeps its process-wide config isolated; the other endpoint
        //! speaks the wire protocol directly. Neither endpoint needs a TUN or a network.

        use super::super::*;
        use crate::endpoint_hints::{self, EndpointHint};
        use iroh::RelayMode;
        use iroh::endpoint::presets;

        /// A temp config dir holding the settings every management test starts from,
        /// with `peer` as the only endpoint hint.
        pub(super) fn test_config(peer: &Endpoint) -> config::TestConfigDir {
            let env = config::TestConfigDir::new();
            config::update_settings(|settings| {
                settings.mdns_enabled = false;
                settings.dns_mode = config::DnsMode::Off;
                settings.default_hostname = Some("managed-test".to_string());
                settings.endpoint_hints = peer
                    .addr()
                    .addrs
                    .into_iter()
                    .map(|addr| EndpointHint {
                        peer: peer.id(),
                        addr,
                        last_success: endpoint_hints::now().unwrap(),
                    })
                    .collect();
                Ok(())
            })
            .unwrap();
            env
        }

        pub(super) async fn peer(key: &SecretKey) -> Endpoint {
            Endpoint::builder(presets::N0)
                .secret_key(key.clone())
                .alpns(vec![crate::management::ALPN.to_vec()])
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap()
        }

        pub(super) async fn exchange(
            peer: &Endpoint,
            server: &Endpoint,
            message: ManagementMsg,
        ) -> ManagementMsg {
            tokio::time::timeout(Duration::from_secs(10), async {
                let connection = peer
                    .connect(server.addr(), crate::management::ALPN)
                    .await
                    .unwrap();
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                control::send_framed(&mut send, &message).await.unwrap();
                let reply = control::recv_framed(&mut recv).await.unwrap();
                connection.close(0u32.into(), b"test received reply");
                reply
            })
            .await
            .expect("management exchange timed out")
        }

        async fn receive_hello(peer: &Endpoint, machine: EndpointId) {
            tokio::time::timeout(Duration::from_secs(10), async {
                let connection = peer.accept().await.unwrap().await.unwrap();
                assert_eq!(connection.remote_id(), machine);
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let ManagementMsg::ControllerHello { receipt, hostname } =
                    control::recv_framed(&mut recv).await.unwrap()
                else {
                    panic!("expected automatic controller hello");
                };
                assert!(receipt.verify(peer.id(), machine));
                assert_eq!(hostname.as_ref(), "managed-test");
                control::send_framed(&mut send, &ManagementMsg::HelloAccepted)
                    .await
                    .unwrap();
                connection.closed().await;
            })
            .await
            .expect("machine did not announce itself")
        }

        #[allow(clippy::await_holding_lock)]
        #[tokio::test]
        async fn enrollment_receipt_recovers_lost_inventory_but_not_forgotten_inventory() {
            let remote = peer(&SecretKey::generate()).await;
            let _config = test_config(&remote);
            let daemon = build_headless(true).await.unwrap();
            assert!(
                Daemon::check_authorized(
                    &IpcMessage::ManagedMachineConfirm {
                        machine: remote.id()
                    },
                    None
                )
                .is_some()
            );
            let IpcMessage::MachineEnrollmentCreated { ticket, .. } = daemon
                .management
                .create_enrollment(Duration::from_secs(60), false)
            else {
                panic!("expected enrollment ticket");
            };
            let ManagementMsg::EnrolledWithReceipt { receipt } = exchange(
                &remote,
                &daemon.transport.endpoint,
                ManagementMsg::Enroll {
                    secret: EnrollmentSecret::from_bytes(*ticket.secret()),
                    hostname: "remote-test".parse().unwrap(),
                },
            )
            .await
            else {
                panic!("expected signed enrollment receipt");
            };
            assert!(receipt.verify(daemon.transport.endpoint.id(), remote.id()));
            // Reproduce the reported failure: identity survives, inventory and enrollment
            // credentials disappear. Recovery must not need the original ticket.
            config::update_settings(|settings| {
                settings.managed_machines.clear();
                settings.enrollment_credentials.clear();
                Ok(())
            })
            .unwrap();
            let hello = ManagementMsg::ControllerHello {
                receipt: receipt.clone(),
                hostname: "remote-test".parse().unwrap(),
            };
            let stranger = peer(&SecretKey::generate()).await;
            assert!(matches!(
                exchange(&stranger, &daemon.transport.endpoint, hello.clone()).await,
                ManagementMsg::HelloRejected { .. }
            ));
            assert!(config::load().unwrap().managed_machines.is_empty());
            for _ in 0..2 {
                assert!(matches!(
                    exchange(&remote, &daemon.transport.endpoint, hello.clone()).await,
                    ManagementMsg::HelloAccepted
                ));
            }
            assert_eq!(config::load().unwrap().managed_machines.len(), 1);
            assert!(matches!(
                daemon
                    .management
                    .forget_machine(&"remote-test".parse().unwrap()),
                IpcMessage::Ok { .. }
            ));
            daemon.shutdown_and_close().await;
            let daemon = build_headless(true).await.unwrap();
            assert!(matches!(
                exchange(&remote, &daemon.transport.endpoint, hello).await,
                ManagementMsg::HelloRejected { .. }
            ));
            assert!(config::load().unwrap().managed_machines.is_empty());

            // The explicit confirmation command can restore a forgotten or legacy entry.
            let confirm_target = async {
                let connection = remote.accept().await.unwrap().await.unwrap();
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let ManagementMsg::Request {
                    request_id,
                    action: ManagementAction::ConfirmEnrollment { receipt },
                } = control::recv_framed(&mut recv).await.unwrap()
                else {
                    panic!("expected explicit enrollment confirmation");
                };
                assert!(receipt.verify(connection.remote_id(), remote.id()));
                control::send_framed(
                    &mut send,
                    &ManagementMsg::Response {
                        request_id,
                        result: ManagementResult::Status {
                            hostname: "remote-test".parse().unwrap(),
                            networks: Vec::new(),
                        },
                    },
                )
                .await
                .unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::join!(
                    daemon.management.confirm_machine(remote.id()),
                    confirm_target
                )
            })
            .await
            .unwrap();
            assert!(matches!(result, IpcMessage::Ok { .. }), "{result:?}");
            let settings = config::load().unwrap();
            assert!(settings.forgotten_machines.is_empty());
            assert_eq!(settings.managed_machines.len(), 1);
            daemon.shutdown_and_close().await;
            remote.close().await;
            stranger.close().await;
        }

        #[allow(clippy::await_holding_lock)]
        #[tokio::test]
        async fn legacy_confirmation_announces_on_receipt_reconnect_and_restart() {
            let controller_key = SecretKey::generate();
            let remote = peer(&controller_key).await;
            let _config = test_config(&remote);
            let daemon = build_headless(true).await.unwrap();
            let machine = daemon.transport.endpoint.id();
            let receipt = EnrollmentReceipt::issue(&controller_key, machine, now());
            let confirm = ManagementMsg::Request {
                request_id: ManagementRequestId::generate(),
                action: ManagementAction::ConfirmEnrollment {
                    receipt: receipt.clone(),
                },
            };
            // A signed receipt alone must never grant its signer control of this machine.
            assert!(matches!(
                exchange(&remote, &daemon.transport.endpoint, confirm.clone()).await,
                ManagementMsg::Response {
                    result: ManagementResult::Unauthorized,
                    ..
                }
            ));
            config::update_settings(|settings| {
                settings.controllers.push(config::ControllerGrant {
                    identity: remote.id(),
                    enrolled_at: now(),
                    receipt: None,
                });
                Ok(())
            })
            .unwrap();
            let (reply, ()) = tokio::join!(
                exchange(&remote, &daemon.transport.endpoint, confirm.clone()),
                receive_hello(&remote, machine),
            );
            assert!(matches!(
                reply,
                ManagementMsg::Response {
                    result: ManagementResult::Status { .. },
                    ..
                }
            ));
            assert_eq!(
                config::load().unwrap().controllers[0].receipt.as_ref(),
                Some(&receipt)
            );

            daemon.management.connection_established(remote.id());
            receive_hello(&remote, machine).await;
            daemon.shutdown_and_close().await;
            let daemon = build_headless(true).await.unwrap();
            assert_eq!(daemon.transport.endpoint.id(), machine);
            receive_hello(&remote, machine).await;

            assert!(matches!(
                daemon.management.revoke_controller(None).await,
                IpcMessage::Ok { .. }
            ));
            assert!(matches!(
                exchange(&remote, &daemon.transport.endpoint, confirm).await,
                ManagementMsg::Response {
                    result: ManagementResult::Unauthorized,
                    ..
                }
            ));
            daemon.management.announce_controllers().await.unwrap();
            assert!(config::load().unwrap().controllers.is_empty());
            daemon.shutdown_and_close().await;
            assert!(daemon.management.hello_task.lock().unwrap().is_none());
            remote.close().await;
        }

        #[allow(clippy::await_holding_lock)]
        #[tokio::test]
        async fn enrollment_persists_only_a_valid_receipt_and_announces_it() {
            let controller_key = SecretKey::generate();
            let remote = peer(&controller_key).await;
            let _config = test_config(&remote);
            let daemon = build_headless(true).await.unwrap();
            let machine = daemon.transport.endpoint.id();
            let secret = EnrollmentSecret::generate();
            let ticket = ipc::EnrollmentTicket::new(remote.addr(), secret.to_bytes());
            for valid in [false, true] {
                let target = if valid {
                    machine
                } else {
                    SecretKey::generate().public()
                };
                let receipt = EnrollmentReceipt::issue(&controller_key, target, now());
                let controller = async {
                    let connection = remote.accept().await.unwrap().await.unwrap();
                    assert_eq!(connection.remote_id(), machine);
                    let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                    let ManagementMsg::Enroll {
                        secret: received, ..
                    } = control::recv_framed(&mut recv).await.unwrap()
                    else {
                        panic!("expected enrollment request");
                    };
                    assert_eq!(received.hash(), secret.hash());
                    control::send_framed(
                        &mut send,
                        &ManagementMsg::EnrolledWithReceipt {
                            receipt: receipt.clone(),
                        },
                    )
                    .await
                    .unwrap();
                    let _ = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
                    if valid {
                        receive_hello(&remote, machine).await;
                    }
                };
                let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                    tokio::join!(daemon.management.enroll_with_ticket(&ticket), controller)
                })
                .await
                .unwrap();
                let grants = config::load().unwrap().controllers;
                if valid {
                    assert!(matches!(result, IpcMessage::Ok { .. }), "{result:?}");
                    assert_eq!(grants.len(), 1);
                    assert_eq!(grants[0].receipt.as_ref(), Some(&receipt));
                } else {
                    assert!(matches!(result, IpcMessage::Error { .. }));
                    assert!(grants.is_empty());
                }
            }
            daemon.shutdown_and_close().await;
            remote.close().await;
        }

        #[allow(clippy::await_holding_lock)]
        #[tokio::test]
        async fn machine_enrolls_with_multiple_controllers_and_revokes_independently() {
            let first_key = SecretKey::generate();
            let second_key = SecretKey::generate();
            let first = peer(&first_key).await;
            let second = peer(&second_key).await;
            let _config = test_config(&first);
            config::update_settings(|settings| {
                settings
                    .endpoint_hints
                    .extend(second.addr().addrs.into_iter().map(|addr| EndpointHint {
                        peer: second.id(),
                        addr,
                        last_success: endpoint_hints::now().unwrap(),
                    }));
                Ok(())
            })
            .unwrap();

            let daemon = build_headless(true).await.unwrap();
            let machine = daemon.transport.endpoint.id();
            async fn accept_enrollment(
                controller: &Endpoint,
                machine: EndpointId,
                expected_hash: blake3::Hash,
                receipt: EnrollmentReceipt,
            ) {
                let connection = controller.accept().await.unwrap().await.unwrap();
                assert_eq!(connection.remote_id(), machine);
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let ManagementMsg::Enroll {
                    secret: received, ..
                } = control::recv_framed(&mut recv).await.unwrap()
                else {
                    panic!("expected enrollment request");
                };
                assert_eq!(received.hash(), expected_hash);
                control::send_framed(&mut send, &ManagementMsg::EnrolledWithReceipt { receipt })
                    .await
                    .unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
            }

            // Enroll first controller and receive its automatic hello.
            let first_secret = EnrollmentSecret::generate();
            let first_ticket = ipc::EnrollmentTicket::new(first.addr(), first_secret.to_bytes());
            let first_receipt = EnrollmentReceipt::issue(&first_key, machine, now());
            let (first_result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::join!(daemon.management.enroll_with_ticket(&first_ticket), async {
                    accept_enrollment(&first, machine, first_secret.hash(), first_receipt).await;
                    receive_hello(&first, machine).await;
                })
            })
            .await
            .unwrap();
            assert!(
                matches!(first_result, IpcMessage::Ok { .. }),
                "{first_result:?}"
            );

            // Enroll second controller; the background announcer notifies both controllers.
            let second_secret = EnrollmentSecret::generate();
            let second_ticket = ipc::EnrollmentTicket::new(second.addr(), second_secret.to_bytes());
            let second_receipt = EnrollmentReceipt::issue(&second_key, machine, now());
            let (second_result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::join!(
                    daemon.management.enroll_with_ticket(&second_ticket),
                    async {
                        accept_enrollment(&second, machine, second_secret.hash(), second_receipt)
                            .await;
                        tokio::join!(
                            receive_hello(&first, machine),
                            receive_hello(&second, machine),
                        );
                    },
                )
            })
            .await
            .unwrap();
            assert!(
                matches!(second_result, IpcMessage::Ok { .. }),
                "{second_result:?}"
            );

            let grants = config::load().unwrap().controllers;
            assert_eq!(grants.len(), 2);
            assert!(
                grants
                    .iter()
                    .any(|g| g.identity == first.id() && g.receipt.is_some())
            );
            assert!(
                grants
                    .iter()
                    .any(|g| g.identity == second.id() && g.receipt.is_some())
            );

            // Both controllers are authorized to query status.
            for controller in [&first, &second] {
                let reply = exchange(
                    controller,
                    &daemon.transport.endpoint,
                    ManagementMsg::Request {
                        request_id: ManagementRequestId::generate(),
                        action: ManagementAction::Status,
                    },
                )
                .await;
                assert!(
                    matches!(
                        reply,
                        ManagementMsg::Response {
                            result: ManagementResult::Status { .. },
                            ..
                        }
                    ),
                    "{reply:?}"
                );
            }

            // Revoking the first controller leaves the second authorized.
            let selector: ControllerSelector = first.id().to_string().parse().unwrap();
            assert!(matches!(
                daemon.management.revoke_controller(Some(&selector)).await,
                IpcMessage::Ok { .. }
            ));
            let first_reply = exchange(
                &first,
                &daemon.transport.endpoint,
                ManagementMsg::Request {
                    request_id: ManagementRequestId::generate(),
                    action: ManagementAction::Status,
                },
            )
            .await;
            assert!(matches!(
                first_reply,
                ManagementMsg::Response {
                    result: ManagementResult::Unauthorized,
                    ..
                }
            ));
            let second_reply = exchange(
                &second,
                &daemon.transport.endpoint,
                ManagementMsg::Request {
                    request_id: ManagementRequestId::generate(),
                    action: ManagementAction::Status,
                },
            )
            .await;
            assert!(matches!(
                second_reply,
                ManagementMsg::Response {
                    result: ManagementResult::Status { .. },
                    ..
                }
            ));

            daemon.shutdown_and_close().await;
            first.close().await;
            second.close().await;
        }
    }

    mod scope {
        //! A controller may only make a machine join or leave networks it coordinates.
        //! Each test drives the production handler over real QUIC, on the current ALPN
        //! and on v1, which old controllers still speak.

        use std::slice;

        use super::super::*;
        use super::compatibility::{V1Action, V1Message, exchange_v1};
        use super::recovery::{exchange, peer, test_config};

        /// Install a live network on the machine whose signed roster holds `members`.
        fn hold_network(daemon: &Daemon, name: &str, members: &[(EndpointId, bool)]) {
            let network_key = SecretKey::generate().public();
            let mut state = NetworkState::new(
                GroupBlob {
                    members: roster(members),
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
        /// record from discovery, so the dial is covered in `network_setup`'s lifecycle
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
                    fresh_join_dial_order(
                        Some(JoinCoordinator::Preferred(controller)),
                        &foreign,
                        me
                    )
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
    }
}
