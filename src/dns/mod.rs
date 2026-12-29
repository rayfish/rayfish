//! An A query for a `.ray` name the roster holds gets an empty answer, not
//! NXDOMAIN, so the AAAA lookup beside it still works.
//!
//! Magic DNS for the `.ray` TLD.
//!
//! This module (`mod.rs`) is the roster responder: it answers A, AAAA, PTR, and
//! SOA queries for peer names. The resolver is reached via a magic IP
//! (`MAGIC_DNS_V4` = 100.100.100.53) routed through the TUN, no host-level port
//! 53 bind is made: `forward::MeshForwarder::run` intercepts UDP DNS packets destined for
//! the magic IP and hands them to [`resolver::Resolver`], which calls
//! [`handle_query_with_short_names`] and forwards whatever it declines to the system upstreams.
//!
//! Outside `.ray` a name is answered only when the roster actually holds it: a
//! `<host>.<network>` whose host is not a peer is declined so it can fall back
//! to the real DNS. Inside `.ray` every name is answered here, a miss included,
//! because no upstream can resolve a `.ray` name and only we can say it is gone.
//!
//! Submodules: [`config`] (OS resolver integration), [`resolver`] (in-daemon
//! resolver reached via the magic IP), [`packet`] (UDP reply synthesis).

mod answer;
pub mod config;
mod hostname_table;
pub mod packet;
pub mod resolver;
#[cfg(test)]
pub(crate) mod testing;

pub(crate) use answer::{handle_query_with_short_names, nxdomain_if_in_zone};
pub use hostname_table::{
    HostnameEntry, HostnameTable, MAGIC_DNS_V4, MAGIC_DNS_V6, ReverseLookupTable,
    new_hostname_table, new_reverse_table, remove_hostname_by_ip, remove_network, resolve_name,
    sync_network_hostnames, update_hostname,
};
