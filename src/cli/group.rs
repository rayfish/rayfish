//! `ray group` handlers: create, rename, delete, list, and assign local
//! network groups/folders. Stored on this device only, never shared over the
//! mesh.

use std::fmt::{self, Display, Formatter};

use crate::*;
use ipc::NetworkKey;

#[derive(serde::Serialize)]
#[serde(transparent)]
struct GroupsOutput<'a>(&'a [ipc::NetworkGroup]);

impl Display for GroupsOutput<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return write!(f, "\n  {}\n\n", style::faint("no groups yet"));
        }
        let rows: Vec<Vec<layout::Cell>> = self
            .0
            .iter()
            .map(|group| {
                vec![layout::Cell::new(
                    group.name.clone(),
                    style::value(&group.name),
                )]
            })
            .collect();
        write!(f, "\n{}\n", indent(&layout::columns(&rows, 2), 2))
    }
}

pub(crate) async fn cmd_group(action: GroupAction) -> Result<()> {
    match action {
        GroupAction::Create { name } => {
            let resp = ipc_request(ipc::IpcMessage::GroupCreate { name }).await?;
            print_ok_reply(resp)
        }
        GroupAction::Rename { name, new_name } => {
            let resp = ipc_request(ipc::IpcMessage::GroupRename { name, new_name }).await?;
            print_ok_reply(resp)
        }
        GroupAction::Delete { name } => {
            let resp = ipc_request(ipc::IpcMessage::GroupDelete { name }).await?;
            print_ok_reply(resp)
        }
        GroupAction::List => match ipc_request(ipc::IpcMessage::GroupList).await? {
            ipc::IpcMessage::GroupListResponse { groups } => {
                printout(&GroupsOutput(&groups))?;
                Ok(())
            }
            ipc::IpcMessage::Error { message } => fail_with("error", &message),
            other => fail_unexpected(&other),
        },
        GroupAction::Assign { network, group } => {
            let resp = ipc_request(ipc::IpcMessage::NetConfigSet {
                network,
                key: NetworkKey::Group,
                value: group,
            })
            .await?;
            print_ok_reply(resp)
        }
        GroupAction::Unassign { network } => {
            let resp = ipc_request(ipc::IpcMessage::NetConfigSet {
                network,
                key: NetworkKey::Group,
                value: String::new(),
            })
            .await?;
            print_ok_reply(resp)
        }
    }
}
