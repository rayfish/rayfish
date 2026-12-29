//! A snapshot needs the node status; any other answer that fails is kept as its
//! own error.

use std::path::Path;
use std::time::Duration;

use anyhow::{Result, bail};
use ray_proto::NetworkKey;
use ray_proto::ipc::{IpcMessage, PendingRequestInfo};
use tokio_util::sync::CancellationToken;

use super::child_process::{STARTUP_TASK, process_with_timeout};
use super::rpc::Client;
use crate::model::{
    Firewall, PendingItem, PendingKind, Snapshot, SshState, auto_accept_firewall_from_response,
    config_from_response, pending_rules_from_response, status_from_response, visible_networks,
    words,
};

pub(super) fn snapshot(
    client: &Client,
    cancelled: &CancellationToken,
    start_service: bool,
) -> Result<Snapshot> {
    if cancelled.is_cancelled() {
        bail!("The operation was cancelled.");
    }
    #[cfg(windows)]
    if start_service {
        crate::service::ensure_running()?;
    }
    #[cfg(not(windows))]
    let _ = start_service;
    let status = status_from_response(client.read(IpcMessage::Status, cancelled)?)?;
    let config = client
        .read(IpcMessage::ConfigGet { key: None }, cancelled)
        .and_then(config_from_response)
        .map_err(|error| format!("{error:#}"));
    let mut firewall = client
        .read(IpcMessage::FirewallShow, cancelled)
        .and_then(Firewall::from_response)
        .map_err(|error| format!("{error:#}"));
    let ssh = client
        .read(IpcMessage::FirewallSshShow, cancelled)
        .and_then(SshState::from_response)
        .map_err(|error| format!("{error:#}"));
    let mut pending = Vec::new();
    let mut warnings = Vec::new();
    for network in &status.networks {
        if network.pending_requests > 0 {
            let requests = client
                .read(
                    IpcMessage::Requests {
                        network: network.name.clone(),
                    },
                    cancelled,
                )
                .and_then(pending_requests);
            match requests {
                Ok(requests) => {
                    for request in requests {
                        pending.push(PendingItem {
                            description: format!(
                                "{} asks to join {} (waiting {}s)",
                                request.hostname.as_deref().unwrap_or(&request.short_id),
                                network.name,
                                request.waiting_secs
                            ),
                            kind: PendingKind::Join {
                                network: network.name.clone(),
                                id: request.short_id,
                            },
                        });
                    }
                }
                Err(error) => warnings.push(format!("Could not read join requests: {error:#}")),
            }
        }
        if network.pending_suggestions > 0 {
            pending.push(PendingItem {
                description: format!(
                    "Firewall rules suggested for {}. Review before accepting.",
                    network.name
                ),
                kind: PendingKind::Firewall {
                    network: network.name.clone(),
                },
            });
            if let Ok(fw) = &mut firewall
                && let Ok(rules) = client
                    .read(
                        IpcMessage::FirewallPending {
                            network: network.name.clone(),
                        },
                        cancelled,
                    )
                    .and_then(pending_rules_from_response)
            {
                fw.pending_rules.insert(network.name.clone(), rules);
            }
        }
    }
    if let Ok(fw) = &mut firewall {
        for network in visible_networks(&status) {
            if let Ok(auto_accept) = client
                .read(
                    IpcMessage::NetConfigGet {
                        network: network.name.clone(),
                        key: Some(NetworkKey::AutoAcceptFirewall),
                    },
                    cancelled,
                )
                .and_then(auto_accept_firewall_from_response)
            {
                fw.auto_accept_firewall
                    .insert(network.name.clone(), auto_accept);
            }
        }
    }
    if status.pending_connects > 0 {
        match client
            .read(IpcMessage::Connections, cancelled)
            .and_then(pending_requests)
        {
            Ok(requests) => {
                for request in requests {
                    pending.push(PendingItem {
                        description: format!(
                            "{} wants a direct connection (waiting {}s)",
                            request.hostname.as_deref().unwrap_or(&request.short_id),
                            request.waiting_secs
                        ),
                        kind: PendingKind::Connect {
                            id: request.short_id,
                        },
                    });
                }
            }
            Err(error) => warnings.push(format!("Could not read connection requests: {error:#}")),
        }
    }
    if status.pending_files > 0 {
        match client.read(IpcMessage::ListFiles, cancelled) {
            Ok(IpcMessage::FileList { files, .. }) => {
                for file in files {
                    pending.push(PendingItem {
                        description: format!(
                            "{} sends {} ({} bytes)",
                            file.from, file.filename, file.size
                        ),
                        kind: PendingKind::File { id: file.id },
                    });
                }
            }
            Ok(_) => warnings.push(
                "Could not read file offers: the service returned an unexpected response.".into(),
            ),
            Err(error) => warnings.push(format!("Could not read file offers: {error:#}")),
        }
    }
    let mut managed_machines = Vec::new();
    match client.read(IpcMessage::ManagedMachines { probe: false }, cancelled) {
        Ok(IpcMessage::ManagedMachinesResponse { machines }) => managed_machines = machines,
        Ok(_) => warnings.push(
            "Could not read managed machines: the service returned an unexpected response.".into(),
        ),
        Err(error) => warnings.push(format!("Could not read managed machines: {error:#}")),
    }
    let launch_at_login = match process_with_timeout(
        Path::new("schtasks.exe"),
        &words(&["/Query", "/TN", STARTUP_TASK]),
        cancelled,
        Duration::from_secs(5),
    ) {
        Ok(output) => output.success,
        Err(error) => {
            warnings.push(format!("Could not read Start at login: {error:#}"));
            false
        }
    };
    Ok(Snapshot {
        status,
        managed_machines,
        config,
        firewall,
        ssh,
        pending,
        warnings,
        launch_at_login,
    })
}

fn pending_requests(response: IpcMessage) -> Result<Vec<PendingRequestInfo>> {
    match response {
        IpcMessage::PendingRequests { requests, .. } => Ok(requests),
        _ => bail!("The Rayfish service returned an unexpected pending request response."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::worker::{Update, Work, Worker};
    use ray_proto::ipc::IpcMessage;
    use std::sync::mpsc::{TryRecvError, sync_channel};
    use std::thread::{self};

    #[test]
    fn worker_delivers_failures_and_shuts_down_without_a_daemon() {
        let (sender, receiver) = sync_channel(1);
        let mut worker = Worker::start_with(
            |id, _, _| Update {
                id,
                snapshot: Err("Example service unavailable.".into()),
                output: None,
                quit: false,
            },
            move || {
                sender.send(()).unwrap();
            },
        )
        .unwrap();
        let id = worker.submit(Work::Refresh).unwrap();
        receiver.recv_timeout(Duration::from_secs(5)).unwrap();
        let update = worker.take_update().unwrap().unwrap();
        assert_eq!(update.id, id);
        assert!(update.snapshot.is_err());
        assert!(update.output.is_none());
        assert!(!update.quit);
        drop(worker);
    }

    #[test]
    fn disconnect_and_quit_preempt_a_running_command_and_discard_its_result() {
        for priority in [Work::Disconnect, Work::Quit] {
            let (started, waiting) = sync_channel(1);
            let (done, completed) = sync_channel(1);
            let mut worker = Worker::start_with(
                move |id, work, cancelled| match work {
                    Work::Request(_) => {
                        started.send(()).unwrap();
                        while !cancelled.is_cancelled() {
                            thread::park();
                        }
                        Update {
                            id,
                            snapshot: Err("cancelled".into()),
                            output: Some(Err("cancelled".into())),
                            quit: false,
                        }
                    }
                    Work::Disconnect | Work::Quit => Update {
                        id,
                        snapshot: Ok(Box::new(crate::preview::fixture(false))),
                        output: Some(Ok("Disconnected.".into())),
                        quit: matches!(work, Work::Quit),
                    },
                    _ => panic!("unexpected work"),
                },
                move || {
                    done.send(()).unwrap();
                },
            )
            .unwrap();
            worker
                .submit(Work::Request(Box::new(IpcMessage::Connect {
                    peer: "example-peer".into(),
                    hostname: None,
                })))
                .unwrap();
            waiting.recv_timeout(Duration::from_secs(5)).unwrap();
            let quitting = matches!(priority, Work::Quit);
            let id = worker.interrupt(priority).unwrap();
            completed.recv_timeout(Duration::from_secs(5)).unwrap();
            let update = worker.take_update().unwrap().unwrap();
            assert_eq!(update.id, id);
            assert_eq!(update.quit, quitting);
            assert_eq!(update.output.unwrap().unwrap(), "Disconnected.");
            assert_eq!(completed.try_recv(), Err(TryRecvError::Empty));
        }
    }

    #[test]
    fn dropping_a_busy_worker_cancels_and_joins_its_thread() {
        let (started, waiting) = sync_channel(1);
        let worker = Worker::start_with(
            move |id, _, cancelled| {
                started.send(()).unwrap();
                while !cancelled.is_cancelled() {
                    thread::park();
                }
                Update {
                    id,
                    snapshot: Err("cancelled".into()),
                    output: None,
                    quit: false,
                }
            },
            || panic!("a cancelled result must not reach the UI"),
        )
        .unwrap();
        let mut worker = worker;
        worker.submit(Work::Refresh).unwrap();
        waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(worker);
    }
}
