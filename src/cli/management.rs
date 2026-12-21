//! Managed-machine enrollment, inventory, and delegated network operations.

use std::fmt::{self, Display, Formatter};
use std::time::Duration;

use crate::*;

#[derive(serde::Serialize)]
#[serde(transparent)]
struct ManagedMachinesOutput<'a>(&'a [ipc::ManagedMachineInfo]);

impl Display for ManagedMachinesOutput<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return writeln!(f, "no enrolled machines");
        }
        let rows = self
            .0
            .iter()
            .map(|machine| {
                let short_id = machine.identity.fmt_short().to_string();
                let networks = machine
                    .networks
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let state = <&str>::from(machine.state);
                vec![
                    layout::Cell::new(
                        machine.hostname.to_string(),
                        style::value(machine.hostname.as_ref()),
                    ),
                    layout::Cell::new(short_id.clone(), style::rose(&short_id)),
                    layout::Cell::new(state, style::faint(state)),
                    layout::Cell::new(networks.clone(), style::faint(&networks)),
                ]
            })
            .collect();
        write!(
            f,
            "{}",
            table(&["machine", "id", "state", "networks"], rows, 2)
        )
    }
}

#[derive(serde::Serialize)]
struct MachineEnrollmentCreatedOutput<'a> {
    id: &'a ipc::EnrollmentCredentialId,
    ticket: &'a ipc::EnrollmentTicket,
    expires_at: ipc::UnixTimestampSecs,
    reusable: bool,
}

impl Display for MachineEnrollmentCreatedOutput<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        writeln!(f, "enrollment {}", self.id)?;
        writeln!(f, "{}", self.ticket)?;
        writeln!(
            f,
            "run on the managed machine: ray up --controller {}",
            self.ticket
        )
    }
}

#[derive(serde::Serialize)]
#[serde(transparent)]
struct MachineEnrollmentsOutput<'a>(&'a [ipc::MachineEnrollmentInfo]);

impl Display for MachineEnrollmentsOutput<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        for enrollment in self.0 {
            let kind = if enrollment.reusable {
                "reusable"
            } else {
                "one-time"
            };
            let status = <&str>::from(enrollment.status);
            writeln!(
                f,
                "{}  {}  {}  uses {}",
                enrollment.id, kind, status, enrollment.uses
            )?;
        }
        Ok(())
    }
}

#[derive(serde::Serialize)]
#[serde(transparent)]
struct ControllersOutput<'a>(&'a [ipc::ControllerInfo]);

impl Display for ControllersOutput<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return writeln!(f, "no authorized controllers");
        }
        for controller in self.0 {
            writeln!(
                f,
                "{}  {}",
                controller.identity.fmt_short(),
                controller.identity
            )?;
        }
        Ok(())
    }
}

pub(crate) async fn ipc_machines(action: Option<MachinesAction>) -> Result<()> {
    let request = match action {
        None => ipc::IpcMessage::ManagedMachines { probe: true },
        Some(MachinesAction::Enroll { reusable, expires }) => {
            let expires_in = enrollment_ttl(reusable, expires.as_deref())?;
            ipc::IpcMessage::MachineEnrollmentCreate {
                expires_in,
                reusable,
            }
        }
        Some(MachinesAction::Enrollments) => ipc::IpcMessage::MachineEnrollmentList,
        Some(MachinesAction::RevokeEnrollment { credential }) => {
            ipc::IpcMessage::MachineEnrollmentRevoke { credential }
        }
        Some(MachinesAction::Forget { machine }) => {
            ipc::IpcMessage::ManagedMachineForget { machine }
        }
        Some(MachinesAction::Confirm { machine }) => {
            ipc::IpcMessage::ManagedMachineConfirm { machine }
        }
    };
    let response = ipc_request(request).await?;
    match response {
        ipc::IpcMessage::ManagedMachinesResponse { machines } => {
            printout(&ManagedMachinesOutput(&machines))?;
        }
        ipc::IpcMessage::MachineEnrollmentCreated {
            id,
            ticket,
            expires_at,
            reusable,
        } => {
            printout(&MachineEnrollmentCreatedOutput {
                id: &id,
                ticket: &ticket,
                expires_at,
                reusable,
            })?;
        }
        ipc::IpcMessage::MachineEnrollments { enrollments } => {
            printout(&MachineEnrollmentsOutput(&enrollments))?;
        }
        ipc::IpcMessage::Ok { message } => print_message(&message)?,
        other => fail_reply("error", other),
    }
    Ok(())
}

pub(crate) async fn ipc_controller(action: Option<ControllerAction>) -> Result<()> {
    match action.unwrap_or(ControllerAction::List) {
        ControllerAction::Add { tickets } => ipc_enroll_controllers(&tickets).await,
        ControllerAction::List => {
            let response = ipc_request(ipc::IpcMessage::ControllerList).await?;
            match response {
                ipc::IpcMessage::Controllers { controllers } => {
                    printout(&ControllersOutput(&controllers))?;
                }
                other => fail_reply("error", other),
            }
            Ok(())
        }
        ControllerAction::Revoke { identity, all } => {
            if !all && identity.is_none() {
                anyhow::bail!("controller identity is required, or pass --all");
            }
            ipc_mutate(ipc::IpcMessage::ControllerRevoke {
                identity: if all { None } else { identity },
            })
            .await
        }
    }
}

struct BatchEnrollOutcome {
    enrolled: Vec<String>,
    failed: Vec<(iroh::EndpointId, String)>,
    unexpected: Option<ipc::IpcMessage>,
}

async fn enroll_controllers_with<F, Fut>(
    tickets: &[ipc::EnrollmentTicket],
    mut send: F,
) -> Result<BatchEnrollOutcome>
where
    F: FnMut(ipc::EnrollmentTicket) -> Fut,
    Fut: std::future::Future<Output = Result<ipc::IpcMessage>>,
{
    let mut enrolled = Vec::new();
    let mut failed = Vec::new();
    for ticket in tickets {
        let controller_id = ticket.controller().id;
        match send(ticket.clone()).await? {
            ipc::IpcMessage::Ok { message } => enrolled.push(message),
            ipc::IpcMessage::Error { message } => failed.push((controller_id, message)),
            other => {
                return Ok(BatchEnrollOutcome {
                    enrolled,
                    failed,
                    unexpected: Some(other),
                });
            }
        }
    }
    Ok(BatchEnrollOutcome {
        enrolled,
        failed,
        unexpected: None,
    })
}

fn format_enroll_failures(total_tickets: usize, failed: &[(iroh::EndpointId, String)]) -> String {
    if total_tickets == 1 && failed.len() == 1 {
        return failed[0].1.clone();
    }
    failed
        .iter()
        .map(|(id, message)| format!("controller {}: {message}", id.fmt_short()))
        .collect::<Vec<_>>()
        .join("; ")
}

pub(crate) async fn ipc_enroll_controllers(tickets: &[ipc::EnrollmentTicket]) -> Result<()> {
    if tickets.is_empty() {
        return Ok(());
    }
    let outcome = enroll_controllers_with(tickets, |ticket| {
        ipc_request(ipc::IpcMessage::EnrollController { ticket })
    })
    .await?;
    if !json_enabled()
        && !outcome.enrolled.is_empty()
        && (outcome.unexpected.is_some() || !outcome.failed.is_empty())
    {
        for message in &outcome.enrolled {
            println!("{}", style::printable_lines(message));
        }
    }
    if let Some(unexpected) = outcome.unexpected {
        fail_unexpected(&unexpected);
    }
    if !outcome.failed.is_empty() {
        let detail = format_enroll_failures(tickets.len(), &outcome.failed);
        fail_with("error", &detail);
    }
    print_message(&outcome.enrolled.join("\n"))
}

pub(crate) async fn ipc_delegated_join_request(
    machine: &ipc::ManagedMachineSelector,
    network: &ipc::NetworkName,
    hostname: Option<ipc::MachineHostname>,
    auto_accept_firewall: bool,
    auto_accept_files: bool,
) -> Result<String> {
    let response = ipc_request(ipc::IpcMessage::DelegatedJoin {
        machine: machine.clone(),
        network: network.clone(),
        hostname,
        auto_accept_firewall,
        auto_accept_files,
    })
    .await?;
    result_message(response)
}

pub(crate) async fn ipc_delegated_leave_request(
    machine: &ipc::ManagedMachineSelector,
    network: &ipc::NetworkName,
) -> Result<String> {
    let response = ipc_request(ipc::IpcMessage::DelegatedLeave {
        machine: machine.clone(),
        network: network.clone(),
    })
    .await?;
    result_message(response)
}

pub(crate) async fn ipc_management_overview(
    show_machines: bool,
) -> (Vec<ipc::ControllerInfo>, Vec<ipc::ManagedMachineInfo>) {
    let controllers = async {
        match ipc_request(ipc::IpcMessage::ControllerList).await {
            Ok(ipc::IpcMessage::Controllers { controllers }) => controllers,
            _ => Vec::new(),
        }
    };
    let machines = async {
        if !show_machines {
            return Vec::new();
        }
        match ipc_request(ipc::IpcMessage::ManagedMachines { probe: true }).await {
            Ok(ipc::IpcMessage::ManagedMachinesResponse { machines }) => machines,
            _ => Vec::new(),
        }
    };
    tokio::join!(controllers, machines)
}

fn enrollment_ttl(reusable: bool, expires: Option<&str>) -> Result<Duration> {
    let default = if reusable { "30d" } else { "7d" };
    let expires_secs = parse_duration_secs(expires.unwrap_or(default))?;
    anyhow::ensure!(
        expires_secs > 0,
        "enrollment expiration must be greater than zero"
    );
    Ok(Duration::from_secs(expires_secs))
}

fn result_message(response: ipc::IpcMessage) -> Result<String> {
    match response {
        ipc::IpcMessage::Ok { message } => Ok(message),
        ipc::IpcMessage::Error { message } => anyhow::bail!(message),
        other => anyhow::bail!(unexpected_detail(&other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_ttl_rejects_zero() {
        let error = enrollment_ttl(false, Some("0s")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "enrollment expiration must be greater than zero"
        );
    }

    #[test]
    fn enrollment_ttl_uses_kind_specific_default() {
        assert_eq!(
            enrollment_ttl(false, None).unwrap(),
            Duration::from_secs(7 * 24 * 60 * 60)
        );
        assert_eq!(
            enrollment_ttl(true, None).unwrap(),
            Duration::from_secs(30 * 24 * 60 * 60)
        );
    }

    #[tokio::test]
    async fn batch_enrollment_attempts_every_ticket_and_collects_failures() {
        let first_id = iroh::SecretKey::generate().public();
        let second_id = iroh::SecretKey::generate().public();
        let third_id = iroh::SecretKey::generate().public();
        let tickets = vec![
            ipc::EnrollmentTicket::new(iroh::EndpointAddr::from(first_id), [1; 32]),
            ipc::EnrollmentTicket::new(iroh::EndpointAddr::from(second_id), [2; 32]),
            ipc::EnrollmentTicket::new(iroh::EndpointAddr::from(third_id), [3; 32]),
        ];
        let mut seen = Vec::new();
        let outcome = enroll_controllers_with(&tickets, |ticket| {
            let id = ticket.controller().id;
            seen.push(id);
            async move {
                if id == first_id {
                    Ok(ipc::IpcMessage::Error {
                        message: "timed out reaching controller".to_string(),
                    })
                } else {
                    Ok(ipc::IpcMessage::Ok {
                        message: format!("enrolled 'box' with controller {}", id.fmt_short()),
                    })
                }
            }
        })
        .await
        .unwrap();

        assert_eq!(seen, vec![first_id, second_id, third_id]);
        assert!(outcome.unexpected.is_none());
        assert_eq!(outcome.enrolled.len(), 2);
        assert_eq!(
            outcome.failed,
            vec![(first_id, "timed out reaching controller".to_string())]
        );
        assert_eq!(
            format_enroll_failures(tickets.len(), &outcome.failed),
            format!(
                "controller {}: timed out reaching controller",
                first_id.fmt_short()
            )
        );
        assert_eq!(
            format_enroll_failures(1, &outcome.failed),
            "timed out reaching controller"
        );
    }
}
