//! The bridge never dials a loopback, link-local or unspecified address.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::membership::is_cgnat_range;

/// The host address bridged connections dial: picked on every scan pass rather
/// than per connection, and again after a dial fails, so a DHCP renumbering is
/// followed without listing the host's interfaces for each connection. Stored
/// as its `u32`, with `0.0.0.0` (which [`pick_host_v4`] never picks) for none.
#[derive(Default)]
pub(super) struct HostV4(AtomicU32);

impl HostV4 {
    pub(super) fn get(&self) -> Option<Ipv4Addr> {
        let addr = Ipv4Addr::from(self.0.load(Ordering::Relaxed));
        (!addr.is_unspecified()).then_some(addr)
    }

    pub(super) fn set(&self, addr: Option<Ipv4Addr>) {
        let bits = addr.map_or(0, u32::from);
        self.0.store(bits, Ordering::Relaxed);
    }

    /// After a failed dial: the address may have changed since the last scan.
    pub(super) async fn refresh(&self) {
        if let Ok(addr) = tokio::task::spawn_blocking(|| pick_host_v4(host_v4_addrs())).await {
            self.set(addr);
        }
    }
}

/// The address to dial a wildcard IPv4 service on: a private or global one if
/// there is one, a shared-address-space (`100.64.0.0/10`) one if that is all,
/// never loopback, link-local or unspecified. First of the best rank wins, so
/// the choice is stable while the host's addresses are.
pub(super) fn pick_host_v4(addrs: impl IntoIterator<Item = Ipv4Addr>) -> Option<Ipv4Addr> {
    let rank = |addr: &Ipv4Addr| {
        if addr.is_loopback()
            || addr.is_link_local()
            || addr.is_unspecified()
            || addr.is_broadcast()
            || addr.is_multicast()
        {
            None
        } else if is_cgnat_range(*addr) {
            Some(1)
        } else {
            Some(0)
        }
    };
    let mut best: Option<(u8, Ipv4Addr)> = None;
    for addr in addrs {
        if let Some(r) = rank(&addr)
            && best.is_none_or(|(b, _)| r < b)
        {
            best = Some((r, addr));
        }
    }
    best.map(|(_, addr)| addr)
}

/// The IPv4 addresses on the host's interfaces that are up and not loopback.
#[cfg(unix)]
pub(super) fn host_v4_addrs() -> Vec<Ipv4Addr> {
    use libc::{AF_INET, IFF_LOOPBACK, IFF_UP, freeifaddrs, getifaddrs, ifaddrs, sockaddr_in};

    let mut head: *mut ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` writes a list head it allocated, freed below.
    if unsafe { getifaddrs(&mut head) } != 0 {
        return Vec::new();
    }
    let mut addrs = Vec::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: `cursor` is a node of the list `getifaddrs` returned, which
        // stays valid until `freeifaddrs`.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        let flags = entry.ifa_flags as i32;
        if entry.ifa_addr.is_null() || flags & IFF_UP == 0 || flags & IFF_LOOPBACK != 0 {
            continue;
        }
        // SAFETY: `ifa_addr` is non-null and points at a sockaddr whose family
        // field is valid to read for every family.
        if i32::from(unsafe { (*entry.ifa_addr).sa_family }) != AF_INET {
            continue;
        }
        // SAFETY: the family is AF_INET, so the address is a `sockaddr_in`.
        let sin = unsafe { &*entry.ifa_addr.cast::<sockaddr_in>() };
        addrs.push(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
    }
    // SAFETY: `head` came from a successful `getifaddrs` and is freed once.
    unsafe { freeifaddrs(head) };
    addrs
}

#[cfg(not(unix))]
pub(super) fn host_v4_addrs() -> Vec<Ipv4Addr> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Loopback would let a mesh peer pass for a local client.
    #[test]
    fn the_bridge_never_dials_loopback() {
        let addr = |s: &str| s.parse::<Ipv4Addr>().expect("address");
        assert_eq!(
            pick_host_v4([addr("127.0.0.1"), addr("169.254.1.1"), addr("0.0.0.0")]),
            None
        );
        assert_eq!(
            pick_host_v4([addr("127.0.0.1"), addr("192.168.1.10"), addr("10.0.0.2")]),
            Some(addr("192.168.1.10"))
        );
        // Shared address space (another VPN's) only when nothing else is there.
        assert_eq!(
            pick_host_v4([addr("100.101.102.103"), addr("203.0.113.5")]),
            Some(addr("203.0.113.5"))
        );
        assert_eq!(
            pick_host_v4([addr("100.101.102.103")]),
            Some(addr("100.101.102.103"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_addresses_exclude_loopback() {
        assert!(host_v4_addrs().iter().all(|a| !a.is_loopback()));
    }
}
