//! A mesh peer gets a session only as a local account its grants allow, and as
//! root only when a grant says so.
//!
//! Embedded mesh SSH server (`ray firewall ssh on`), Tailscale-style.
//!
//! The daemon runs a small SSH server on each mesh IP's configured SSH port
//! (22 by default). A stock `ssh` client connecting to `<peer>.ray` (or the mesh IP)
//! lands here. There are no SSH keys: the connecting peer is already
//! cryptographically identified by the QUIC mesh link, and the kernel TCP stack
//! delivers the connection with the peer's mesh IP as the socket source (the
//! ingress anti-spoof check in [`crate::forward`] guarantees that IP is really
//! the peer's). We map that IP back to the peer identity via [`crate::peers::PeerTable`] and
//! admit the session iff the peer is in a shared network's `ssh_allow` list.
//! Grants are checked across verified memberships, not the network handles on
//! the current connection. Reconnecting through another network cannot hide a grant.
//!
//! Authorization is the only gate; SSH auth itself is the `none` method (the
//! identity is already proven). Which local accounts a peer may log in as comes
//! from its `SshRule.users` (see [`UserPolicy`]): empty grants any non-root
//! account, an explicit list grants exactly those, `*` grants any including root.
//!
//! An authorized peer gets what a stock sshd session gives it: shells, `exec`,
//! sftp (so `scp` works), forwarding in both directions (`ssh -L`, `-D`,
//! `ProxyJump`, `-R`, and the unix-socket forms of both), agent forwarding
//! (`ssh -A`), locale environment variables, and signals. X11 forwarding is the
//! one thing missing, and it is refused explicitly rather than left hanging.
//!
//! An interactive session is handed to `login(1)` where the host has one, so
//! the things a directly-spawned shell silently skips come from the system
//! instead of from us: the PAM account check (a locked or expired account is
//! refused), the PAM session (logind session, `XDG_RUNTIME_DIR`, resource
//! limits), the utmp/wtmp records behind `who` and `last`, `/etc/nologin` and
//! the motd. Root is the exception: `login` refuses a root session on a tty
//! outside `/etc/securetty`, and refuses it by hanging, so root (and every
//! non-interactive session, which has no login record either way) still spawns
//! the shell directly.
//!
//! Forwarding runs in the daemon, which is root, so it must not be worth more
//! than a shell on the same host. A TCP forward goes anywhere the host can
//! reach (loopback services included), exactly like a shell would, and a
//! non-root account cannot reverse-forward a privileged port. Every unix-socket
//! connect, bind and cleanup (`-L`, `-R` and agent sockets) runs in a forked
//! child that has become the login account ([`account_socket`]): there the
//! filesystem *is* the access control, and a listening service reads the
//! caller's uid from `SO_PEERCRED`. Forwards and connections are
//! capped so one peer cannot exhaust the daemon.
//!
//! Authorization is evaluated once, when the connection is accepted, so
//! `ray firewall ssh allow/deny` changes apply to *new* sessions; an
//! already-established session is not torn down by a later `deny`.
//!
//! Self-connections use a separate listener on the configured mesh SSH port.
//! The client socket's local UID authorizes login to that same account; root
//! may select any account. Mesh grants do not give local users extra privileges.
//! An IPv6 host sshd already occupying that port continues to handle self-SSH.

mod account_socket;
#[cfg(any(target_os = "macos", test))]
pub mod app_helper;
mod handler;
mod host_keys;
mod local;
mod login;
mod server;
mod session;
mod session_env;
#[cfg(test)]
pub(crate) mod testing;

pub use server::SshServer;
