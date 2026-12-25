//! CLI invite + join-request handlers: mint/list/revoke, requests/accept/deny.

use crate::*;

#[derive(serde::Serialize)]
#[serde(transparent)]
struct InviteListOutput<'a>(Vec<InviteRow<'a>>);

#[derive(serde::Serialize)]
struct InviteRow<'a> {
    id: &'a str,
    status: &'a str,
    redeemer: &'a Option<String>,
    hostname: &'a Option<String>,
    reusable: bool,
    created: u64,
    expires: u64,
}

impl<'a> From<&'a [ipc::InviteInfo]> for InviteListOutput<'a> {
    fn from(invites: &'a [ipc::InviteInfo]) -> Self {
        Self(
            invites
                .iter()
                .map(|inv| InviteRow {
                    id: &inv.id,
                    status: &inv.status,
                    redeemer: &inv.redeemer,
                    hostname: &inv.hostname,
                    reusable: inv.reusable,
                    created: inv.created,
                    expires: inv.expires,
                })
                .collect(),
        )
    }
}

impl DisplayOut for InviteListOutput<'_> {
    fn print_human(&self) {
        if self.0.is_empty() {
            println!("\n  {}\n", style::faint("no invites"));
            return;
        }
        let rows = self
            .0
            .iter()
            .map(|inv| {
                let kind = if inv.reusable {
                    "reusable"
                } else {
                    "single-use"
                };
                let host = inv
                    .hostname
                    .as_deref()
                    .map_or_else(|| "—".to_string(), |h| style::printable(h).into_owned());
                let who = inv
                    .redeemer
                    .as_deref()
                    .map_or_else(|| "—".to_string(), |h| style::printable(h).into_owned());
                vec![
                    layout::Cell::new(inv.id.to_string(), style::rose(inv.id)),
                    layout::Cell::new(inv.status.to_string(), style::value(inv.status)),
                    layout::Cell::new(kind, style::faint(kind)),
                    layout::Cell::new(host.clone(), style::faint(&host)),
                    layout::Cell::new(who.clone(), style::faint(&who)),
                ]
            })
            .collect();
        println!();
        print!(
            "{}",
            table(&["id", "status", "kind", "host", "redeemer"], rows, 2)
        );
        println!();
    }
}

/// Parse a duration like `30m`, `24h`, `7d`, `90s` into seconds.
pub(crate) fn parse_duration_secs(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, mult) = if let Some(rest) = s.strip_suffix('s') {
        (rest, 1u64)
    } else if let Some(rest) = s.strip_suffix('m') {
        (rest, 60)
    } else if let Some(rest) = s.strip_suffix('h') {
        (rest, 3600)
    } else if let Some(rest) = s.strip_suffix('d') {
        (rest, 86400)
    } else {
        (s, 1)
    };
    let value: u64 = num
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid duration '{s}': use e.g. 30m, 24h, 7d"))?;
    value
        .checked_mul(mult)
        .ok_or_else(|| anyhow::anyhow!("duration '{s}' is too large"))
}

pub(crate) async fn ipc_invite(network: &str, action: Option<InviteAction>) -> Result<()> {
    let show_qr = matches!(&action, Some(InviteAction::Create { qr: true, .. }));
    let action = action.unwrap_or(InviteAction::Create {
        expires: None,
        hostname: None,
        reusable: false,
        qr: false,
    });
    let hostname_opt = match &action {
        InviteAction::Create { hostname, .. } => hostname.clone(),
        _ => None,
    };
    let reusable_requested = matches!(&action, InviteAction::Create { reusable: true, .. });
    let req = match action {
        InviteAction::Create {
            expires,
            hostname,
            reusable,
            qr: _,
        } => {
            // Reusable keys default to a longer 30d TTL; single-use to 7d.
            let ttl = expires.unwrap_or_else(|| {
                if reusable {
                    "30d".to_string()
                } else {
                    "7d".to_string()
                }
            });
            ipc::IpcMessage::InviteCreate {
                network: network.to_string(),
                expires_secs: parse_duration_secs(&ttl)?,
                hostname,
                reusable,
            }
        }
        InviteAction::List => ipc::IpcMessage::InviteList {
            network: network.to_string(),
        },
        InviteAction::Revoke { id } => ipc::IpcMessage::InviteRevoke {
            network: network.to_string(),
            id,
        },
    };
    match ipc_request(req).await? {
        ipc::IpcMessage::InviteCreated {
            code,
            id,
            expires_secs,
        } => printout(&InviteCreatedOutput {
            code: &code,
            id: &id,
            expires_secs,
            reusable: reusable_requested,
            hostname: hostname_opt.as_deref(),
            show_qr,
        })?,
        ipc::IpcMessage::InviteListResponse { invites } => {
            printout(&InviteListOutput::from(invites.as_slice()))?
        }
        ipc::IpcMessage::Ok { message } => print_message(&message)?,
        other => fail_reply("error", other),
    }
    Ok(())
}

/// A freshly minted invite, as JSON under `--json` or the styled block.
#[derive(serde::Serialize)]
struct InviteCreatedOutput<'a> {
    code: &'a str,
    id: &'a str,
    expires_secs: u64,
    reusable: bool,
    hostname: Option<&'a str>,
    #[serde(skip)]
    show_qr: bool,
}

const QR_HINT: &str = "for a scannable QR code: ray invite <network> create --qr";

impl DisplayOut for InviteCreatedOutput<'_> {
    fn print_human(&self) {
        let InviteCreatedOutput {
            code,
            id,
            expires_secs,
            reusable: reusable_requested,
            hostname: hostname_opt,
            show_qr,
        } = *self;
        println!();
        println!(
            "  {} {} {}",
            style::check(),
            style::value("invite"),
            style::faint(id)
        );
        println!();
        println!("  {}", style::bold(code));
        println!();
        if show_qr {
            qr2term::print_qr(code).ok();
        }
        print_next(&[(&format!("ray join {code}"), "the holder runs this to join")]);
        if !show_qr {
            println!("  {}", style::faint(QR_HINT));
        }
        println!();
        let ttl = format_ttl(expires_secs);
        if reusable_requested {
            println!("  reusable (multi-use), expires in {ttl}");
            println!(
                "  servers join unattended with: {}",
                style::faint(&format!(
                    "ray join {code} --hostname <h> --auto-accept-firewall"
                ))
            );
        } else {
            println!("  single-use, expires in {ttl}");
        }
        if let Some(h) = hostname_opt {
            println!("  binds hostname: {}", style::bold(h));
        }
    }
}

/// Render the invite ledger as JSON (when `--json`) or an aligned table.
pub(crate) async fn ipc_requests(network: &str) -> Result<()> {
    match ipc_request(ipc::IpcMessage::Requests {
        network: network.to_string(),
    })
    .await?
    {
        ipc::IpcMessage::PendingRequests { requests, .. } => print_pending_requests(
            &requests,
            "no pending join requests",
            &format!("admit with: ray requests {network} accept <name>"),
        )?,
        other => fail_reply("error", other),
    }
    Ok(())
}

pub(crate) async fn ipc_accept_request(network: &str, id: &str) -> Result<()> {
    ipc_mutate(ipc::IpcMessage::AcceptRequest {
        network: network.to_string(),
        id: id.to_string(),
    })
    .await
}

pub(crate) async fn ipc_deny_request(network: &str, id: &str) -> Result<()> {
    ipc_mutate(ipc::IpcMessage::DenyRequest {
        network: network.to_string(),
        id: id.to_string(),
    })
    .await
}

#[derive(serde::Serialize)]
#[serde(transparent)]
struct InvitationsOutput(Vec<ipc::InvitationInfo>);

impl DisplayOut for InvitationsOutput {
    fn print_human(&self) {
        if self.0.is_empty() {
            println!("\n  {}\n", style::faint("no invitations"));
            return;
        }
        let now = rayfish::membership::now_secs();
        let rows = self
            .0
            .iter()
            .map(|invitation| {
                let from = invitation.coordinator.fmt_short().to_string();
                let age = format!("{}s", now.saturating_sub(invitation.received));
                let status = invitation.status.to_string();
                vec![
                    layout::Cell::new(&invitation.id, style::rose(&invitation.id)),
                    layout::Cell::new(
                        invitation.network.as_ref(),
                        style::value(invitation.network.as_ref()),
                    ),
                    layout::Cell::new(&from, style::faint(&from)),
                    layout::Cell::new(&status, style::value(&status)),
                    layout::Cell::right(age.clone(), style::faint(&age)),
                ]
            })
            .collect();
        println!();
        print!(
            "{}",
            table(&["id", "network", "from", "status", "age"], rows, 2)
        );
        println!(
            "\n  {}",
            style::faint(
                "join with: ray invitations accept <id>, or refuse with: ray invitations decline <id>"
            )
        );
    }
}

/// `ray invitations [accept|decline]`: review private invitations and answer
/// them. Nothing joins until the recipient accepts.
pub(crate) async fn ipc_invitations(action: Option<InvitationAction>) -> Result<()> {
    let request = match action {
        None => ipc::IpcMessage::Invitations,
        Some(InvitationAction::Accept { id, hostname }) => {
            ipc::IpcMessage::InvitationAccept { id, hostname }
        }
        Some(InvitationAction::Decline { id }) => ipc::IpcMessage::InvitationDecline { id },
    };
    match ipc_request(request).await? {
        ipc::IpcMessage::InvitationsResponse { invitations } => {
            printout(&InvitationsOutput(invitations))
        }
        ipc::IpcMessage::Joined { name, my_ipv6, .. } => printout(&JoinedOutput {
            network: &name,
            ipv6: my_ipv6,
            direct: false,
        }),
        response => print_ok_reply(response),
    }
}

#[cfg(test)]
mod tests {
    use super::{InviteCreatedOutput, QR_HINT, format_ttl, parse_duration_secs};

    #[test]
    fn the_qr_hint_parses() {
        let (_, command) = QR_HINT.split_once(": ").unwrap();
        let words = command
            .split_whitespace()
            .map(|w| w.trim_matches(['<', '>']));
        crate::cli::help::command()
            .try_get_matches_from(words)
            .unwrap();
    }

    #[test]
    fn invite_expiry_keeps_the_remainder() {
        assert_eq!(format_ttl(129_600), "36h");
        assert_eq!(format_ttl(5_400), "90m");
        assert_eq!(format_ttl(172_800), "2d");
        assert_eq!(format_ttl(61), "61s");
    }

    #[test]
    fn created_invites_serialize_for_json() {
        let output = InviteCreatedOutput {
            code: "code",
            id: "id",
            expires_secs: 60,
            reusable: true,
            hostname: Some("server"),
            show_qr: true,
        };
        assert_eq!(
            serde_json::to_value(&output).unwrap(),
            serde_json::json!({
                "code": "code",
                "id": "id",
                "expires_secs": 60,
                "reusable": true,
                "hostname": "server",
            })
        );
    }

    #[test]
    fn invite_durations_parse_and_reject_overflow() {
        assert_eq!(parse_duration_secs("30m").unwrap(), 1800);
        assert_eq!(parse_duration_secs("7d").unwrap(), 604_800);
        assert!(parse_duration_secs("18446744073709551615d").is_err());
    }
}
