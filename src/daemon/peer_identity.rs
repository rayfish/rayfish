//! A caller is who the operating system says is on the other end of the IPC
//! connection, never who it claims to be.

use super::*;

#[cfg(unix)]
pub(super) type IpcOwnedFd = OwnedFd;

#[cfg(not(unix))]
pub(super) type IpcOwnedFd = ();

#[derive(Clone, Debug)]
pub(crate) enum PeerIdentity {
    #[cfg(unix)]
    Unix { uid: u32, gid: u32 },
    #[cfg(windows)]
    Windows {
        sid: String,
        is_local_system: bool,
        is_elevated_admin: bool,
        /// The caller's token, for asking Windows what they may write.
        /// `None` when only the SID is known, which refuses a destination
        /// directory the caller chose.
        token: Option<Arc<crate::windows_security::identity::ClientToken>>,
    },
}

#[cfg(windows)]
pub(super) fn windows_peer_authorized(peer: Option<&PeerIdentity>, operator: Option<&str>) -> bool {
    peer.is_some_and(|peer| match peer {
        PeerIdentity::Windows {
            sid,
            is_local_system,
            is_elevated_admin,
            ..
        } => {
            *is_local_system
                || *is_elevated_admin
                || operator.is_some_and(|operator| operator == sid)
        }
    })
}

impl PeerIdentity {
    #[cfg(unix)]
    pub(super) fn unix_cred(&self) -> Option<(u32, u32)> {
        let Self::Unix { uid, gid } = self;
        Some((*uid, *gid))
    }

    #[cfg(not(unix))]
    pub(super) fn unix_cred(&self) -> Option<(u32, u32)> {
        None
    }

    /// This caller in the form [`create_report_bundle`] opens the bundle to.
    pub(super) fn report_requester(&self) -> ReportRequester {
        match self {
            #[cfg(unix)]
            Self::Unix { uid, gid } => ReportRequester::Unix {
                uid: *uid,
                gid: *gid,
            },
            #[cfg(windows)]
            Self::Windows { sid, .. } => ReportRequester::Windows { sid: sid.clone() },
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::{PeerIdentity, windows_peer_authorized};

    fn peer(sid: &str, system: bool, admin: bool) -> PeerIdentity {
        PeerIdentity::Windows {
            sid: sid.to_owned(),
            is_local_system: system,
            is_elevated_admin: admin,
            token: None,
        }
    }

    #[test]
    fn zombie_authorization_matrix_fails_closed() {
        let operator = "S-1-5-21-1-2-3-1001";
        assert!(!windows_peer_authorized(None, Some(operator)));
        assert!(!windows_peer_authorized(
            Some(&peer("S-1-5-21-1-2-3-1002", false, false)),
            Some(operator)
        ));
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
}
