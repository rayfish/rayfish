//! The mesh SSH port and the port the server listens on are swapped both ways,
//! with the checksum kept valid.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use bytes::{Bytes, BytesMut};

use crate::firewall::{self};

/// The default port a stock `ssh` client targets (`ssh user@host.ray`). Defined here in
/// the always-compiled forward core because the userspace SSH NAT below rewrites
/// it on every platform, including Android, where the desktop-only `crate::ssh`
/// module (which re-exports this) is gated out.
pub(crate) const SSH_PORT: u16 = 22;

/// Internal port the embedded SSH server binds. The configured mesh port is translated
/// to/from this port by the userspace NAT below. Chosen below the ephemeral
/// source-port ranges so the outbound NAT (which matches `src_port == this`)
/// can't collide with a kernel-assigned ephemeral port. See `crate::ssh`.
pub(crate) const SSH_LISTEN_PORT: u16 = 30022;

/// Userspace NAT that maps this node's configured mesh SSH port to/from the embedded SSH
/// server's internal listen port ([`SSH_LISTEN_PORT`]). The kernel
/// won't let us bind `<mesh-ip>:22` alongside a host sshd on `0.0.0.0:22`, so
/// instead of an OS-firewall redirect (which would be Linux-only) we translate
/// the port inside our own forwarding path, portable across every platform the
/// TUN runs on. Inbound (peer -> us) rewrites dest `22 -> listen`; outbound
/// (us -> peer) rewrites source `listen -> 22`. Active only while `ray firewall
/// ssh` is on.
struct SshNat {
    active: AtomicBool,
    v6: Ipv6Addr,
    mesh_port: AtomicU16,
}

static SSH_NAT: OnceLock<SshNat> = OnceLock::new();

/// Register this node's mesh address. Called once at daemon
/// start; the NAT stays inactive until [`set_ssh_nat_active`].
pub fn init_ssh_nat(v6: Ipv6Addr) {
    let _ = SSH_NAT.set(SshNat {
        active: AtomicBool::new(false),
        v6,
        mesh_port: AtomicU16::new(SSH_PORT),
    });
}

/// Toggle the SSH port NAT (on when the mesh SSH server is running).
pub fn set_ssh_nat_active(on: bool) {
    if let Some(nat) = SSH_NAT.get() {
        nat.active.store(on, Ordering::Relaxed);
    }
}

pub fn set_ssh_nat_port(port: u16) {
    if let Some(nat) = SSH_NAT.get() {
        nat.mesh_port.store(port, Ordering::Relaxed);
    }
}

pub fn ssh_port() -> u16 {
    SSH_NAT
        .get()
        .map_or(SSH_PORT, |nat| nat.mesh_port.load(Ordering::Relaxed))
}

/// The NAT config, or `None` when unset or inactive.
fn ssh_nat() -> Option<&'static SshNat> {
    SSH_NAT.get().filter(|n| n.active.load(Ordering::Relaxed))
}

impl SshNat {
    fn is_ours(&self, ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V6(v) if v == self.v6)
    }
}

/// RFC 1624 incremental checksum update for a single changed 16-bit word:
/// `HC' = ~(~HC + ~m + m')`. Used so a port rewrite doesn't require recomputing
/// the whole TCP checksum.
pub(crate) fn csum_replace2(check: u16, old: u16, new: u16) -> u16 {
    let mut sum = (!check as u32) + (!old as u32 & 0xffff) + new as u32;
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// `packet` with its TCP port translated for the SSH NAT and the checksum fixed.
/// Inbound maps the configured mesh port to [`SSH_LISTEN_PORT`]; outbound maps
/// it back. Any other packet, or any packet while the NAT is off, is returned
/// as it is, without a copy.
///
/// `None` when the packet is for the NAT but too short to hold the TCP checksum.
/// It must be dropped: forwarded unrewritten, an inbound one would reach
/// whatever listens on the mesh port on the host itself, such as its own sshd.
pub(super) fn rewrite_ssh_port(
    packet: Bytes,
    info: &firewall::PacketInfo,
    inbound: bool,
) -> Option<Bytes> {
    let Some(nat) = ssh_nat().filter(|_| info.protocol == 6) else {
        return Some(packet);
    };
    // The parser already walked any IPv6 extension headers, so this is where
    // the TCP header really starts.
    let tcp = info.transport_offset;
    let mesh_port = nat.mesh_port.load(Ordering::Relaxed);
    let (our_ip, port, port_off, old, new) = if inbound {
        (
            info.dst_ip,
            info.dst_port,
            tcp + 2,
            mesh_port,
            SSH_LISTEN_PORT,
        )
    } else {
        (info.src_ip, info.src_port, tcp, SSH_LISTEN_PORT, mesh_port)
    };
    if port != old || !nat.is_ours(our_ip) {
        return Some(packet);
    }
    if packet.len() < tcp + 18 {
        return None;
    }
    // A packet nobody else holds is rewritten in place.
    let mut bytes = packet
        .try_into_mut()
        .unwrap_or_else(|shared| BytesMut::from(&shared[..]));
    bytes[port_off..port_off + 2].copy_from_slice(&new.to_be_bytes());
    let ck_off = tcp + 16;
    let old_ck = u16::from_be_bytes([bytes[ck_off], bytes[ck_off + 1]]);
    let new_ck = csum_replace2(old_ck, old, new);
    bytes[ck_off..ck_off + 2].copy_from_slice(&new_ck.to_be_bytes());
    Some(bytes.freeze())
}

/// Whether a first IPv6 fragment is TCP to the mesh SSH port. Such fragments
/// are refused, and with them the rest of their packet: SSH segments are sized
/// to the path and never fragmented in practice, and a fragmented one is the
/// shape an attempt to slip past the port rewrite would take.
pub(super) fn is_ssh_fragment(info: &firewall::PacketInfo, mesh_port: u16) -> bool {
    info.protocol == 6 && info.dst_port == mesh_port
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{self};
    use crate::forward::testing::{SSH_NAT_PORT_TEST, tcp_csum_v6, tcp_csum_v6_at};
    use std::net::Ipv6Addr;

    /// [`rewrite_ssh_port`] on a packet the NAT must not refuse.
    fn rewritten(packet: &[u8], info: &firewall::PacketInfo, inbound: bool) -> Vec<u8> {
        rewrite_ssh_port(Bytes::copy_from_slice(packet), info, inbound)
            .expect("the packet holds a TCP checksum")
            .to_vec()
    }

    #[test]
    fn ssh_nat_rewrites_port_and_keeps_checksum_valid() {
        let _port = SSH_NAT_PORT_TEST.lock().unwrap_or_else(|e| e.into_inner());
        // `SSH_NAT` is a process-global `OnceLock`, so another test in this binary
        // (e.g. the headless daemon build) may seed it first, making our
        // `init_ssh_nat` a no-op. Read the addresses the NAT actually holds and
        // build the packet from those, so the test is independent of run order.
        init_ssh_nat(Ipv6Addr::LOCALHOST);
        set_ssh_nat_port(2222);
        set_ssh_nat_active(true);
        let our_v6 = ssh_nat().expect("nat active").v6;

        // IPv6 TCP packet from a peer to our configured mesh port.
        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes()); // payload = TCP header
        pkt[6] = 6; // next header = TCP
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9).octets());
        pkt[24..40].copy_from_slice(&our_v6.octets()); // dst (us)
        pkt[40..42].copy_from_slice(&5000u16.to_be_bytes()); // src port
        pkt[42..44].copy_from_slice(&2222u16.to_be_bytes());
        pkt[52] = 0x50; // data offset = 5 (20-byte TCP header)
        let ck = tcp_csum_v6(&pkt);
        pkt[56..58].copy_from_slice(&ck.to_be_bytes());

        let info = firewall::parse_packet_info(&pkt).unwrap();
        let mut pkt = rewritten(&pkt, &info, true);
        let info2 = firewall::parse_packet_info(&pkt).unwrap();
        assert_eq!(
            info2.dst_port, SSH_LISTEN_PORT,
            "dest port rewritten from the configured port to listen"
        );
        // The incrementally-updated checksum must equal a freshly computed one.
        let field = u16::from_be_bytes([pkt[56], pkt[57]]);
        assert_eq!(
            field,
            tcp_csum_v6(&pkt),
            "checksum stays valid after rewrite"
        );

        pkt[8..24].copy_from_slice(&our_v6.octets());
        pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9).octets());
        pkt[40..42].copy_from_slice(&SSH_LISTEN_PORT.to_be_bytes());
        pkt[42..44].copy_from_slice(&5000u16.to_be_bytes());
        let reply_ck = tcp_csum_v6(&pkt);
        pkt[56..58].copy_from_slice(&reply_ck.to_be_bytes());
        let reply = firewall::parse_packet_info(&pkt).unwrap();
        let pkt = rewritten(&pkt, &reply, false);
        assert_eq!(firewall::parse_packet_info(&pkt).unwrap().src_port, 2222);
        assert_eq!(u16::from_be_bytes([pkt[56], pkt[57]]), tcp_csum_v6(&pkt));

        // A hop-by-hop header before TCP: the port and checksum live past it, at
        // the offset the parser found, and the extension header is left alone.
        // Kept in this test because the NAT config is process-global.
        let mut ext = vec![0u8; 68];
        ext[0] = 0x60;
        ext[4..6].copy_from_slice(&28u16.to_be_bytes()); // 8 hop-by-hop + 20 TCP
        ext[6] = 0; // next header = hop-by-hop
        ext[7] = 64;
        ext[8..24].copy_from_slice(&Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9).octets());
        ext[24..40].copy_from_slice(&our_v6.octets());
        ext[40] = 6; // hop-by-hop next header = TCP
        ext[41] = 0; // 8 octets
        ext[42] = 1; // PadN option filling the rest
        ext[43] = 4;
        ext[48..50].copy_from_slice(&5000u16.to_be_bytes());
        ext[50..52].copy_from_slice(&2222u16.to_be_bytes());
        ext[60] = 0x50;
        let ck = tcp_csum_v6_at(&ext, 48);
        ext[64..66].copy_from_slice(&ck.to_be_bytes());
        let hop_by_hop: [u8; 8] = ext[40..48].try_into().expect("8-byte slice");

        let info = firewall::parse_packet_info(&ext).unwrap();
        assert_eq!(info.transport_offset, 48);
        let ext = rewritten(&ext, &info, true);
        assert_eq!(ext[40..48], hop_by_hop, "extension header untouched");
        assert_eq!(
            firewall::parse_packet_info(&ext).unwrap().dst_port,
            SSH_LISTEN_PORT
        );
        assert_eq!(
            u16::from_be_bytes([ext[64], ext[65]]),
            tcp_csum_v6_at(&ext, 48),
            "checksum stays valid behind an extension header"
        );

        // A packet to the mesh port too short to hold the checksum cannot be
        // rewritten, and says so, so the caller drops it rather than handing
        // it to the host on the mesh port.
        let mut short = pkt[..40 + 16].to_vec();
        short[8..24].copy_from_slice(&Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9).octets());
        short[24..40].copy_from_slice(&our_v6.octets());
        short[42..44].copy_from_slice(&2222u16.to_be_bytes());
        let short_info = firewall::parse_packet_info(&short).unwrap();
        assert!(rewrite_ssh_port(Bytes::copy_from_slice(&short), &short_info, true).is_none());
        // Another port is left alone, however short.
        short[42..44].copy_from_slice(&80u16.to_be_bytes());
        let short_info = firewall::parse_packet_info(&short).unwrap();
        assert_eq!(rewritten(&short, &short_info, true), short);

        // Inactive -> no rewrite.
        set_ssh_nat_active(false);
        let mut inbound = pkt.clone();
        inbound[24..40].copy_from_slice(&our_v6.octets());
        inbound[42..44].copy_from_slice(&2222u16.to_be_bytes());
        let inbound_info = firewall::parse_packet_info(&inbound).unwrap();
        assert_eq!(rewritten(&inbound, &inbound_info, true), inbound);
        set_ssh_nat_port(SSH_PORT);
    }

    #[test]
    fn csum_replace2_round_trips() {
        // Swapping a field value and swapping it back restores the checksum.
        let c = 0x1234u16;
        assert_eq!(csum_replace2(csum_replace2(c, 22, 41384), 41384, 22), c);
    }
}
