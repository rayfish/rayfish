//! A client leaves through at most one gateway, the one the user chose.

use std::net::Ipv6Addr;
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use iroh::EndpointId;
use smol_str::SmolStr;

use super::server::ExitServer;
use crate::membership::ExitFamilies;

/// Client-side exit-node selection: the peer this node routes all its non-mesh
/// traffic through, on a specific network. Consulted by the forwarding loop
/// (outbound routing to the exit peer) and the inbound path (accepting the exit
/// peer's return traffic). Cheap to clone (Arc-backed); `None` == direct egress.
#[derive(Clone, Default)]
pub struct ExitClient {
    inner: Arc<ArcSwapOption<ExitSelection>>,
}

/// The resolved exit peer for the client role.
#[derive(Clone)]
pub struct ExitSelection {
    /// The exit peer's user identity, matched against a datagram sender to accept
    /// its return traffic. (Folds multi-device peers via the device/user map.)
    pub peer_user: EndpointId,
    /// The exit peer's mesh IPv6, used to look up its live route and to dial it.
    pub ipv6: Ipv6Addr,
    /// The network we route through the exit peer on (so we tag the datagram with
    /// that network's handle, which its allow-list is scoped to).
    pub network: SmolStr,
    /// Which families this tunnel carries: [`ExitFamilies::tunnelled`] of the
    /// gateway's claim and our own data plane. Never `Unknown` or `Neither`, since
    /// a selection that carries nothing is refused rather than installed.
    ///
    /// Routing claims both families either way, so a family the tunnel does not
    /// carry is dropped rather than leaked. This is what the data plane, the DNS
    /// override and status read, held here so they describe the same tunnel.
    pub carries: ExitFamilies,
}

impl ExitClient {
    pub fn new() -> Self {
        Self::default()
    }

    /// The current exit selection, if any.
    pub fn selection(&self) -> Option<Arc<ExitSelection>> {
        self.inner.load_full()
    }

    /// Whether we route non-mesh traffic through an exit peer.
    pub fn is_active(&self) -> bool {
        self.inner.load().is_some()
    }

    /// Whether return traffic arriving from a peer whose verified mesh address is
    /// `peer_v6` is our own exit-node return traffic. The sender's address is
    /// derived by the reader from our own roster (so it cannot be forged), which
    /// makes it a more robust match than the resolved user identity (a
    /// device-vs-user-key mismatch would wrongly reject every reply). Matches by
    /// identity *or* address.
    pub fn is_return_from(&self, peer_user: &EndpointId, peer_v6: Ipv6Addr) -> bool {
        self.inner
            .load()
            .as_ref()
            .is_some_and(|s| &s.peer_user == peer_user || s.ipv6 == peer_v6)
    }

    /// Set (or with `None`, clear) the exit selection.
    pub fn set(&self, selection: Option<ExitSelection>) {
        self.inner.store(selection.map(Arc::new));
    }

    /// Follow a network renamed on this node: a selection on `from` now tags its
    /// traffic with, and routes it on, `to`.
    pub fn rename_network(&self, from: &str, to: &str) {
        self.inner.rcu(|selection| match selection {
            Some(s) if s.network == from => Some(Arc::new(ExitSelection {
                network: SmolStr::new(to),
                ..ExitSelection::clone(s)
            })),
            other => other.clone(),
        });
    }
}

/// This node's exit-node state as the inbound data path needs it: the gateway allow
/// policy, our own client selection, and our mesh addresses (to confirm that return
/// traffic from the exit peer is really addressed to us). Cheap to clone; built per
/// peer reader from the daemon's registry.
#[derive(Clone)]
pub struct ExitContext {
    pub server: ExitServer,
    pub client: ExitClient,
    pub my_v6: Ipv6Addr,
}

impl Default for ExitContext {
    fn default() -> Self {
        Self {
            server: ExitServer::new(),
            client: ExitClient::new(),
            my_v6: Ipv6Addr::UNSPECIFIED,
        }
    }
}
