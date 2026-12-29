//! The bridge holds a mesh port only while an IPv4-only wildcard listener on
//! the host needs it.
//!
//! Bridging the host's IPv4-only listeners onto this node's mesh address.
//!
//! The overlay is IPv6-only, so a peer reaches a service here as
//! `[<mesh-v6>]:<port>`. A service listening on `0.0.0.0` has an IPv4-only
//! socket and the kernel will never deliver an IPv6 packet to it, so the
//! connection is refused on a port the operator has already opened in `ray
//! firewall`, with nothing to say why. No packet filter can help: neither
//! nftables nor pf translates between address families, so the crossing has to
//! happen in this process.
//!
//! It happens as a bridge, not as a translation. We bind `[<mesh-v6>]:<port>`
//! ourselves and splice each accepted connection to `<host-v4>:<port>` over
//! IPv4, where `<host-v4>` is one of the host's own non-loopback IPv4
//! addresses. The alternative, rewriting the IPv6 header to IPv4 in the
//! forwarding path, would need a synthetic IPv4 source pool, IPv4 on the TUN,
//! ICMP translation and fragmentation handling, and would end the overlay's
//! IPv6-only invariant, all to buy one thing: a distinct source address per
//! peer for the local service to see. Here the service sees the host's own
//! address instead, and per-peer policy lives in `ray firewall` rather than in
//! the app.
//!
//! Not loopback: plenty of services trust a loopback client more than any
//! other (Redis protected mode, a `trust` line for `127.0.0.1` in pg_hba), and
//! a mesh peer must not inherit that. A wildcard listener accepts on every
//! address, so dialing the host's own LAN address reaches the same socket, and
//! the kernel picks that address as the source. A host with no IPv4 address
//! but loopback bridges nothing, and binds nothing: its wildcard service is
//! local-only in fact.
//!
//! Three rules keep this from widening what the host exposes:
//!
//! - **Only a wildcard listener is bridged.** A service bound to `127.0.0.1` is
//!   meant to be local and is left alone. A service on `0.0.0.0` already
//!   answers on every other interface the host has, so putting it on the mesh
//!   address adds no reachability the operator had not already granted.
//! - **The service never sees a loopback client.** See above.
//! - **The firewall is upstream of the socket.** `forward::evaluate_inbound`
//!   runs the mesh firewall and the ingress anti-spoof check before a packet
//!   reaches the TUN, so a bridged port is denied by default like any other and
//!   the SYN for one the rules do not name never arrives here. That is why this
//!   module binds every qualifying port instead of consulting the firewall, and
//!   it is the same property that lets mesh SSH read a peer's identity off the
//!   source address.
//!
//! In macOS app mode this runs in the launchd helper, because NetworkExtension
//! cannot receive mesh connections on sockets created inside the provider.

mod bridge;
mod host_address;
mod listen_events;
mod socket_table;
#[cfg(test)]
pub(crate) mod testing;

pub use bridge::{V4Bridge, V4BridgeState};
