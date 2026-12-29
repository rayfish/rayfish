//! Loopback, private, link-local, multicast and overlay destinations are never
//! forwarded for a peer.
//!
//! Platform-neutral destination policy for exit-node transit.

use std::net::IpAddr;

use crate::membership::{is_cgnat_range, is_overlay_ip};

/// Whether an exit node will transit a packet to `destination`. An exit node is
/// an *internet* gateway, so it forwards to globally-routable addresses only.
///
/// Everything the gateway can reach but the internet cannot is refused: its own
/// loopback, its private LAN (RFC 1918 / unique-local), link-local (which on a
/// cloud host includes `169.254.169.254`, the instance metadata service handing
/// out credentials), multicast, and the unspecified/broadcast addresses. Without
/// this, permitting a peer to route out through us would silently also hand it the
/// inside of our network and our cloud identity. Reaching a gateway's LAN is a
/// separate capability (a subnet router), not something an exit-node offer should
/// imply.
///
/// The overlay's own ranges are refused too. The data path never asks about them
/// (it routes an overlay destination to its peer long before considering transit),
/// but this is the whole answer to "may we forward this?", so it should not depend
/// on its caller having already checked.
pub fn is_transitable(destination: IpAddr) -> bool {
    if is_overlay_ip(destination) || matches!(destination, IpAddr::V4(ip) if is_cgnat_range(ip)) {
        return false;
    }

    match destination {
        IpAddr::V4(ip) => {
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_unspecified()
                || ip.is_documentation()
                || ip.octets()[..3] == [192, 0, 0]
                || (ip.octets()[0] == 198 && ip.octets()[1] & 0xfe == 18)
                || ip.octets()[0] == 0
                || ip.octets()[0] >= 240)
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified()
                || (ip.segments()[0] & 0xffc0) == 0xfe80
                || (ip.segments()[0] & 0xfe00) == 0xfc00)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::exit_node::policy::is_transitable;
    #[cfg(target_os = "freebsd")]
    use anyhow::Context as _;

    #[test]
    fn only_globally_routable_destinations_transit() {
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
        ] {
            assert!(
                is_transitable(ip.parse().unwrap()),
                "{ip} is on the internet and should transit"
            );
        }
        for ip in [
            "169.254.169.254", // cloud instance metadata
            "192.168.1.1",     // LAN
            "10.0.0.1",        // LAN
            "172.16.0.1",      // LAN
            "127.0.0.1",       // loopback
            "0.0.0.0",         // unspecified
            "255.255.255.255", // broadcast
            "224.0.0.1",       // multicast
            "::1",             // v6 loopback
            "fe80::1",         // v6 link-local
            "fd00::1",         // v6 unique-local
            "ff02::1",         // v6 multicast
            "100.64.0.1",      // the overlay itself: routed to its peer, never transited
            "200::1",
        ] {
            assert!(
                !is_transitable(ip.parse().unwrap()),
                "{ip} is reachable only from inside the gateway and must not transit"
            );
        }
    }
}
