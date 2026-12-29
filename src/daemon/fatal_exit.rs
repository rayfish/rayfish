//! The first fatal reason stops the daemon and is the one reported.

use super::*;

/// A failure that should end the daemon process with an error, so the service
/// manager restarts it (the unit uses `Restart=on-failure`). Armed only by
/// [`run_daemon`]: an embedder owns its own lifecycle and gets a log line
/// instead of a cancelled node.
///
/// The case it exists for is the TUN read loop stopping on a device error, for
/// example after the interface was deleted out from under us. Nothing restarts
/// that loop, so without this the daemon would keep its links up and report the
/// VPN as up while carrying nothing in either direction.
#[derive(Default)]
pub(crate) struct FatalExit {
    pub(super) armed: AtomicBool,
    pub(super) reason: Mutex<Option<String>>,
}

impl FatalExit {
    /// Only the desktop daemon arms it, after creating its own TUN; Android
    /// and iOS get theirs from the embedding app.
    #[cfg(any(not(embedded_tun), test))]
    pub(crate) fn arm(&self) {
        self.armed.store(true, Ordering::Relaxed);
    }

    /// Record `reason` and cancel `token`, which ends [`run_daemon`]. Returns
    /// false, doing nothing, when not armed. The first reason wins.
    pub(crate) fn trigger(&self, token: &CancellationToken, reason: String) -> bool {
        if !self.armed.load(Ordering::Relaxed) {
            return false;
        }
        self.reason
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get_or_insert(reason);
        token.cancel();
        true
    }

    pub(crate) fn take(&self) -> Option<String> {
        self.reason
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An embedder never armed it, so a failed TUN loop must not cancel its node.
    #[test]
    fn an_unarmed_fatal_exit_leaves_the_daemon_running() {
        let fatal = FatalExit::default();
        let token = CancellationToken::new();
        assert!(!fatal.trigger(&token, "gone".into()));
        assert!(!token.is_cancelled());
        assert_eq!(fatal.take(), None);
    }

    #[test]
    fn an_armed_fatal_exit_stops_the_daemon_with_the_first_reason() {
        let fatal = FatalExit::default();
        fatal.arm();
        let token = CancellationToken::new();
        assert!(fatal.trigger(&token, "first".into()));
        assert!(fatal.trigger(&token, "second".into()));
        assert!(token.is_cancelled());
        assert_eq!(fatal.take().as_deref(), Some("first"));
    }
}
