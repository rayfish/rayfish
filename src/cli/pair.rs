//! CLI device-pairing handlers: pair, accept, backup/restore.

use crate::*;

#[derive(serde::Serialize)]
#[serde(transparent)]
struct PairedDevicesOutput<'a>(&'a [ipc::PairedDeviceInfo]);

impl DisplayOut for PairedDevicesOutput<'_> {
    fn print_human(&self) {
        if self.0.is_empty() {
            println!("\n  {}\n", style::faint("no paired devices"));
            return;
        }
        let rows = self
            .0
            .iter()
            .map(|d| {
                let host = d
                    .hostname
                    .as_deref()
                    .map_or_else(|| "—".to_string(), |h| style::printable(h).into_owned());
                let nets = if d.networks.is_empty() {
                    "—".to_string()
                } else {
                    d.networks.join(", ")
                };
                vec![
                    layout::Cell::new(host.clone(), style::value(&host)),
                    layout::Cell::new(d.short_id.clone(), style::rose(&d.short_id)),
                    layout::Cell::new(nets.clone(), style::faint(&nets)),
                ]
            })
            .collect();
        println!();
        print!("{}", table(&["device", "id", "networks"], rows, 2));
        println!(
            "\n  {}",
            style::faint("revoke one with: ray unpair <device>")
        );
    }
}

/// `ray pair` on the primary: the ticket for the other device.
#[derive(serde::Serialize)]
struct PairingTicketOutput {
    ticket: String,
}

impl DisplayOut for PairingTicketOutput {
    fn print_human(&self) {
        let ticket = &self.ticket;
        println!("Pairing ticket: {ticket}");
        println!();
        qr2term::print_qr(ticket).ok();
        println!();
        println!("On the other device, run:");
        println!("  ray pair {ticket}");
        println!();
        println!("Waiting for device to connect (this ticket expires in 5 minutes)...");
    }
}

/// `ray pair <ticket>`: the user identity this device now holds a cert for.
#[derive(serde::Serialize)]
struct PairedOutput {
    user_identity: String,
}

impl DisplayOut for PairedOutput {
    fn print_human(&self) {
        println!("Paired successfully!");
        println!("  User identity: {}", self.user_identity);
        println!("  Device certificate stored.");
        println!();
        println!("This device will present its certificate when joining networks.");
    }
}

pub(crate) async fn cmd_pair(action: Option<PairAction>, ticket: Option<String>) -> Result<()> {
    // The bare ticket is shorthand for `ray pair accept <ticket>`, so with a
    // subcommand it would be dropped without a word.
    anyhow::ensure!(
        action.is_none() || ticket.is_none(),
        "a pairing ticket cannot be combined with a pair subcommand; \
         use `ray pair <ticket>` or `ray pair accept <ticket>`"
    );
    match (action, ticket) {
        // `ray pair <ticket>` shorthand
        (None, Some(ticket)) | (Some(PairAction::Accept { ticket }), _) => {
            ipc_pair_accept(&ticket).await
        }
        // `ray pair list`
        (Some(PairAction::List), _) => ipc_pair_list().await,
        // `ray pair`: start pairing on primary device
        (None, None) => ipc_pair_start().await,
        // `ray pair backup`
        (
            Some(PairAction::Backup {
                onepassword,
                vault,
                item,
            }),
            _,
        ) => cmd_pair_backup(onepassword, vault.as_deref(), &item).await,
        // `ray pair restore <backup>`
        (
            Some(PairAction::Restore {
                backup,
                onepassword,
                vault,
                item,
            }),
            _,
        ) => cmd_pair_restore(backup.as_deref(), onepassword, vault.as_deref(), &item).await,
    }
}

pub(crate) async fn ipc_pair_start() -> Result<()> {
    let resp = ipc_request(ipc::IpcMessage::StartPairing).await?;
    match resp {
        // The daemon handles the pairing asynchronously via the accept loop.
        // We could poll for completion, but the daemon logs when it happens.
        // For now, just tell the user it's ready.
        ipc::IpcMessage::PairingTicket { ticket } => printout(&PairingTicketOutput { ticket })?,
        other => fail_reply("error", other),
    }
    Ok(())
}

pub(crate) async fn ipc_pair_accept(ticket: &str) -> Result<()> {
    let (endpoint_id, secret) = rayfish::control::decode_pairing_ticket(ticket)?;
    let secret = secret.to_vec();

    let resp = ipc_request(ipc::IpcMessage::PairWithDevice {
        endpoint_id,
        secret,
    })
    .await?;
    match resp {
        ipc::IpcMessage::PairingComplete { user_identity } => printout(&PairedOutput {
            user_identity: user_identity.to_string(),
        })?,
        other => fail_reply("error", other),
    }
    Ok(())
}

pub(crate) async fn ipc_pair_list() -> Result<()> {
    match ipc_request(ipc::IpcMessage::ListPairedDevices).await? {
        ipc::IpcMessage::PairedDevices { devices } => printout(&PairedDevicesOutput(&devices))?,
        other => fail_reply("error", other),
    }
    Ok(())
}

pub(crate) async fn ipc_unpair(device: &str) -> Result<()> {
    ipc_mutate(ipc::IpcMessage::Unpair {
        device: device.to_string(),
    })
    .await
}

/// Produce the encrypted `enc1…` backup blob for the local identity, prompting
/// for (and confirming) a backup password. The blob format lives in
/// [`keybackup`]; this only handles the terminal side of it.
pub(crate) fn backup_password() -> Result<String> {
    let password = rpassword::prompt_password("Enter backup password: ")?;
    if password.is_empty() {
        anyhow::bail!("password cannot be empty");
    }
    let confirm = rpassword::prompt_password("Confirm password: ")?;
    if password != confirm {
        anyhow::bail!("passwords do not match");
    }
    Ok(password)
}

pub(crate) async fn cmd_pair_backup(
    onepassword: bool,
    vault: Option<&str>,
    item: &str,
) -> Result<()> {
    // Fail fast if `op` is missing before prompting for a password.
    if onepassword {
        onepassword::op_available()?;
    }

    let password = (!onepassword).then(backup_password).transpose()?;
    let (code, public_key) = match ipc_request(ipc::IpcMessage::BackupIdentity {
        password,
        onepassword,
    })
    .await?
    {
        ipc::IpcMessage::IdentityBackup { code, public_key } => (code, public_key),
        other => fail_reply("error", other),
    };

    if onepassword {
        onepassword::store(vault, item, &code, &public_key)?;
        return printout(&BackupOutput {
            code: None,
            onepassword_item: Some(item),
            public_key: &public_key,
        });
    }

    printout(&BackupOutput {
        code: Some(&code),
        onepassword_item: None,
        public_key: &public_key,
    })
}

/// The result of `pair backup`: the code, or where it was stored.
#[derive(serde::Serialize)]
struct BackupOutput<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    onepassword_item: Option<&'a str>,
    public_key: &'a str,
}

impl DisplayOut for BackupOutput<'_> {
    fn print_human(&self) {
        if let Some(item) = self.onepassword_item {
            println!("Stored encrypted backup in 1Password item \"{item}\".");
            println!();
            println!("To restore on a new device:");
            println!("  ray pair restore --1p");
        }
        if let Some(code) = self.code {
            println!("Backup code: {code}");
            println!();
            println!("Store this safely. To restore on a new device:");
            println!("  ray pair restore {code}");
        }
    }
}

pub(crate) async fn cmd_pair_restore(
    backup: Option<&str>,
    onepassword: bool,
    vault: Option<&str>,
    item: &str,
) -> Result<()> {
    let backup = if onepassword {
        if backup.is_some() {
            anyhow::bail!("provide either a backup code or --1p, not both");
        }
        onepassword::op_available()?;
        onepassword::read(vault, item)?
    } else {
        backup
            .map(|b| b.to_string())
            .context("provide a backup code, or use --1p to read it from 1Password")?
    };

    let password = if onepassword {
        None
    } else {
        Some(rpassword::prompt_password("Enter backup password: ")?)
    };
    ipc_mutate(ipc::IpcMessage::RestoreIdentity { backup, password }).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_ticket_with_a_subcommand_is_rejected() {
        let cli = Cli::try_parse_from(["ray", "pair", "ticket", "list"]).unwrap();
        let Command::Pair { action, ticket, .. } = cli.command else {
            panic!("wrong command");
        };
        let error = cmd_pair(action, ticket).await.unwrap_err();
        assert!(error.to_string().contains("cannot be combined"), "{error}");
    }

    #[test]
    fn pairing_results_serialize_for_json() {
        let ticket = PairingTicketOutput {
            ticket: "ticket".into(),
        };
        assert_eq!(
            serde_json::to_value(&ticket).unwrap(),
            serde_json::json!({ "ticket": "ticket" })
        );
        let paired = PairedOutput {
            user_identity: "identity".into(),
        };
        assert_eq!(
            serde_json::to_value(&paired).unwrap(),
            serde_json::json!({ "user_identity": "identity" })
        );
    }
}
