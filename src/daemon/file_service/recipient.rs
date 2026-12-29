//! A file is handed only to the user who asked for it, and only in a directory
//! that user could write.

use serde::{Deserialize, Serialize};

use crate::daemon::*;

/// Who an accepted file is for, and how far the directory it lands in is
/// trusted.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(not(windows), derive(PartialEq, Eq))]
pub(crate) struct Recipient {
    /// The user the file (and any directory created for it) is handed to.
    /// `None` leaves it owned by the daemon. Unix only in effect: Windows
    /// grants the file to `caller` instead.
    #[cfg_attr(windows, allow(dead_code))]
    pub(crate) owner: Option<(u32, u32)>,
    /// `owner` named the directory, so it must be one they own. Off for the
    /// root-configured auto-accept target, which is trusted as long as no
    /// link redirects it.
    pub(crate) caller_chose_dir: bool,
    /// Who asked, on Windows, where there is no uid to compare: the daemon
    /// asks Windows whether this caller could write the directory themselves.
    /// Saved only as whether it was LocalSystem: a user's token cannot
    /// outlive the daemon, so that receive is not saved at all (see
    /// [`Recipient::survives_restart`]) and anything else loads as `Unknown`.
    #[cfg(windows)]
    #[serde(default, rename = "caller_is_system", with = "saved_caller")]
    pub(crate) caller: WindowsCaller,
}

/// The Windows caller behind an accept, as far as the destination check
/// needs to know.
#[cfg(windows)]
#[derive(Clone, Debug, Default)]
pub(crate) enum WindowsCaller {
    /// LocalSystem, the daemon's own account: it could write there anyway.
    System,
    /// A user whose token decides, through the directory's ACL.
    User(Arc<crate::windows_security::identity::ClientToken>),
    /// Nothing identified the caller. A directory they chose is refused.
    #[default]
    Unknown,
}

/// [`WindowsCaller`] in `pending-files.json`: whether it was LocalSystem.
#[cfg(windows)]
mod saved_caller {
    use super::WindowsCaller;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(in crate::daemon) fn serialize<S: Serializer>(
        caller: &WindowsCaller,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(matches!(caller, WindowsCaller::System))
    }

    pub(in crate::daemon) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<WindowsCaller, D::Error> {
        Ok(if bool::deserialize(deserializer)? {
            WindowsCaller::System
        } else {
            WindowsCaller::Unknown
        })
    }
}

impl Recipient {
    /// Whether a receive for this recipient can restart after the daemon does.
    /// On Windows a directory the caller chose is checked against their token,
    /// which is gone after a restart, so such a receive is not saved and its
    /// offer comes back to the queue instead.
    pub(crate) fn survives_restart(&self) -> bool {
        #[cfg(windows)]
        {
            !self.caller_chose_dir || matches!(self.caller, WindowsCaller::System)
        }
        #[cfg(not(windows))]
        {
            true
        }
    }

    /// A local caller accepting a file into a directory they named (or the
    /// CLI defaulted to their Downloads).
    pub(crate) fn caller(peer: Option<&PeerIdentity>) -> Self {
        Self {
            owner: peer.and_then(PeerIdentity::unix_cred),
            caller_chose_dir: true,
            #[cfg(windows)]
            caller: match peer {
                Some(PeerIdentity::Windows {
                    is_local_system: true,
                    ..
                }) => WindowsCaller::System,
                Some(PeerIdentity::Windows {
                    token: Some(token), ..
                }) => WindowsCaller::User(Arc::clone(token)),
                _ => WindowsCaller::Unknown,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::daemon::file_service::saved_offers::{AcceptedReceive, PendingFile};
    #[cfg(unix)]
    use crate::daemon::file_service::testing::pending;

    #[cfg(not(windows))]
    #[test]
    fn pending_files_saved_without_an_accepted_destination_still_load() {
        let old = serde_json::to_string(&[pending(1)]).unwrap();
        assert!(!old.contains("accepted"), "{old}");
        let loaded: Vec<PendingFile> = serde_json::from_str(&old).unwrap();
        assert_eq!(loaded[0].accepted, None);
        let mut file = pending(2);
        file.accepted = Some(AcceptedReceive {
            output: Some("/path/to/work".into()),
            recipient: Recipient {
                owner: Some((1000, 1000)),
                caller_chose_dir: true,
            },
            saved_as: None,
        });
        let saved = serde_json::to_string(&[file.clone()]).unwrap();
        assert!(!saved.contains("saved_as"), "{saved}");
        if let Some(accepted) = file.accepted.as_mut() {
            accepted.saved_as = Some("report.pdf".into());
        }
        let saved = serde_json::to_vec(&[file.clone()]).unwrap();
        let loaded: Vec<PendingFile> = serde_json::from_slice(&saved).unwrap();
        assert_eq!(loaded[0].accepted, file.accepted);
    }

    /// LocalSystem's receive is saved to resume after a restart, so it has
    /// to come back as LocalSystem's, or the resumed receive downloads the
    /// whole file and is then refused.
    #[cfg(windows)]
    #[test]
    fn a_saved_system_caller_loads_as_system() {
        let saved = |caller| {
            let recipient = Recipient {
                owner: None,
                caller_chose_dir: true,
                caller,
            };
            let json = serde_json::to_string(&recipient).unwrap();
            serde_json::from_str::<Recipient>(&json).unwrap().caller
        };
        assert!(matches!(
            saved(WindowsCaller::System),
            WindowsCaller::System
        ));
        assert!(matches!(
            saved(WindowsCaller::Unknown),
            WindowsCaller::Unknown
        ));
        let older: Recipient =
            serde_json::from_str(r#"{"owner":null,"caller_chose_dir":true}"#).unwrap();
        assert!(matches!(older.caller, WindowsCaller::Unknown));
    }
}
