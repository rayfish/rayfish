//! `ray blocked`: the connect-channel block list, kept in the `blocked` setting
//! so it rides the generic settings path. `ray block` and `ray unblock` edit it
//! through [`edit_peer_list`].

use crate::*;
use ipc::GlobalKey;

pub(crate) async fn ipc_blocked() -> Result<()> {
    printout(&PeerListOutput {
        peers: peer_list(GlobalKey::Blocked).await?,
        empty: Some("no blocked peers"),
    })
}
