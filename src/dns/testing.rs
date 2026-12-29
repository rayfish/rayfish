//! Fixtures shared by the tests of this folder. They never reach the network or
//! the host configuration.

use std::net::Ipv6Addr;

use simple_dns::{CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, Question, TYPE};

/// A mesh address in `200::/7`, distinct per `n`.
pub(crate) fn v6(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, n)
}

/// A recursive query with one question.
pub(crate) fn query(name: &str, qtype: TYPE) -> Vec<u8> {
    let mut pkt = Packet::new_query(1);
    pkt.set_flags(PacketFlag::RECURSION_DESIRED);
    pkt.questions.push(Question::new(
        Name::new_unchecked(name),
        QTYPE::TYPE(qtype),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    pkt.build_bytes_vec().expect("build query")
}
