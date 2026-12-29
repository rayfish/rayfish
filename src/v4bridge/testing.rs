//! Fixtures shared by the tests of this folder. They never reach the network or
//! the host configuration.

use std::net::Ipv6Addr;

pub(crate) const MESH: Ipv6Addr = Ipv6Addr::new(0x200, 0, 0, 0, 0, 0, 0, 0xbeef);
