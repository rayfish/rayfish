//! A packet read from the TUN is whole or refused, and reads and writes never
//! share a lock.

use std::future::Future;
#[cfg(any(not(target_os = "android"), target_os = "macos"))]
use std::sync::Arc;

#[cfg(not(target_os = "android"))]
use anyhow::anyhow;
use bytes::Bytes;
#[cfg(not(target_os = "android"))]
use bytes::BytesMut;
#[cfg(target_os = "linux")]
use futures::SinkExt;
#[cfg(not(target_os = "android"))]
use futures::StreamExt;
#[cfg(any(not(target_os = "android"), target_os = "macos"))]
use tun_rs::AsyncDevice;
#[cfg(target_os = "linux")]
use tun_rs::async_framed::DeviceFramedWrite;
#[cfg(any(not(target_os = "android"), target_os = "macos"))]
use tun_rs::async_framed::{BytesCodec, DeviceFramedRead};

#[cfg(target_os = "macos")]
use super::apple;
use super::interface::TUN_MTU;

/// Read side of a packet interface. Returns one owned IP packet. Abstracts the
/// concrete TUN device so the forwarding loop can run over any packet source:
/// the desktop TUN, an Android `VpnService` fd, or an in-memory fake in tests.
/// The packet's allocation passes directly to the forwarding loop and transport.
///
/// Contract: an empty packet means "no packet this time, retry". End-of-stream
/// must surface as `Err`, never as a stream of empty packets, or the forwarding
/// loop would busy-spin. A packet the device delivered but the reader could not
/// decode surfaces as [`UnreadablePacket`], and the loop keeps reading. Any
/// other error stops the loop.
///
/// **`read_packet` MUST be cancel-safe.** The forwarding loop races it in a `select!` against
/// dial-completion and shutdown, so the future can be dropped before it resolves.
/// A dropped read must leave the reader ready for the next call. Readers should
/// keep their receive allocation internally until a complete packet is ready.
pub trait TunRead: Send + 'static {
    fn read_packet(&mut self) -> impl Future<Output = anyhow::Result<Bytes>> + Send;
}

/// A packet the device delivered that the reader could not decode, such as a
/// Linux offload record that needs more segments than tun-rs can split it into
/// (#237). That entire record is lost, potentially containing multiple IP
/// packets. The next read starts clean; the forwarding loop counts one failed
/// record and keeps reading.
#[derive(Debug, thiserror::Error)]
#[error("unreadable TUN packet: {0}")]
pub struct UnreadablePacket(pub std::io::Error);

/// Write side of a packet interface. Writes one IP packet to the device.
pub trait TunWrite: Send + 'static {
    /// Largest IP packet this interface can accept.
    fn mtu(&self) -> u16 {
        TUN_MTU
    }

    /// Whether the interface accepted TCP segmentation/receive offload.
    fn tcp_gso_enabled(&self) -> bool {
        false
    }

    /// Whether the interface accepted UDP segmentation/receive offload.
    fn udp_gso_enabled(&self) -> bool {
        false
    }

    fn write_packet(&mut self, packet: &[u8]) -> impl Future<Output = anyhow::Result<()>> + Send;

    /// Preferred number of packets for one write operation. Implementations
    /// that can coalesce packets should override this together with
    /// [`Self::write_packets`].
    fn write_batch_size(&self) -> usize {
        1
    }

    /// Writes a packet batch. The default preserves the single-packet contract
    /// for platforms without a batching API.
    fn write_packets<'a>(
        &'a mut self,
        packets: &'a [Bytes],
    ) -> impl Future<Output = anyhow::Result<()>> + Send + 'a {
        async move {
            for packet in packets {
                self.write_packet(packet).await?;
            }
            Ok(())
        }
    }
}

/// Read half of the TUN device. Owned by [`crate::forward::MeshForwarder::run`].
#[cfg(not(target_os = "android"))]
pub struct TunReader {
    #[cfg(not(target_os = "macos"))]
    framed: DeviceFramedRead<BytesCodec, Arc<AsyncDevice>>,
    #[cfg(target_os = "macos")]
    pub(super) inner: MacTunReader,
}

#[cfg(target_os = "macos")]
pub(super) enum MacTunReader {
    Framed(DeviceFramedRead<BytesCodec, Arc<AsyncDevice>>),
    Batched(apple::Reader),
}

/// Write half of the TUN device. Owned by [`forward::spawn_tun_writer`].
#[cfg(not(target_os = "android"))]
pub struct TunWriter {
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    dev: Arc<AsyncDevice>,
    #[cfg(target_os = "linux")]
    framed: DeviceFramedWrite<BytesCodec, Arc<AsyncDevice>>,
    #[cfg(target_os = "linux")]
    tcp_gso: bool,
    #[cfg(target_os = "linux")]
    udp_gso: bool,
    #[cfg(target_os = "macos")]
    pub(super) inner: MacTunWriter,
    pub(super) mtu: u16,
}

#[cfg(target_os = "macos")]
pub(super) enum MacTunWriter {
    Device(Arc<AsyncDevice>),
    Batched(apple::Writer),
}

#[cfg(not(target_os = "android"))]
pub(super) fn split_device(device: AsyncDevice, mtu: u16) -> (TunReader, TunWriter) {
    #[cfg(target_os = "linux")]
    let tcp_gso = device.tcp_gso();
    #[cfg(target_os = "linux")]
    let udp_gso = device.udp_gso();
    let dev = Arc::new(device);
    #[cfg(not(target_os = "macos"))]
    let framed = framed_reader(Arc::clone(&dev));
    #[cfg(target_os = "linux")]
    let writer = TunWriter {
        framed: DeviceFramedWrite::new(dev, BytesCodec::new()),
        tcp_gso,
        udp_gso,
        mtu,
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let writer = TunWriter { dev, mtu };
    #[cfg(target_os = "macos")]
    let writer = TunWriter {
        inner: MacTunWriter::Device(Arc::clone(&dev)),
        mtu,
    };
    #[cfg(target_os = "macos")]
    let reader = TunReader {
        inner: MacTunReader::Framed(framed_reader(dev)),
    };
    #[cfg(not(target_os = "macos"))]
    let reader = TunReader { framed };
    (reader, writer)
}

#[cfg(not(target_os = "android"))]
fn framed_reader(dev: Arc<AsyncDevice>) -> DeviceFramedRead<BytesCodec, Arc<AsyncDevice>> {
    let mut reader = DeviceFramedRead::new(dev, BytesCodec::new());
    // tun-rs sizes its buffer from the initial device MTU. Keep room for every
    // supported packet if the interface MTU increases while this reader lives.
    reader.set_read_buffer_size(reader.read_buffer_size().max(usize::from(TUN_MTU)));
    reader
}

#[cfg(not(target_os = "android"))]
impl TunRead for TunReader {
    async fn read_packet(&mut self) -> anyhow::Result<Bytes> {
        #[cfg(target_os = "macos")]
        match &mut self.inner {
            MacTunReader::Framed(framed) => framed_packet(framed.next().await),
            MacTunReader::Batched(reader) => reader.read_packet().await.map_err(Into::into),
        }
        #[cfg(not(target_os = "macos"))]
        framed_packet(self.framed.next().await)
    }
}

/// One item from a tun-rs framed reader. `None` means the device closed.
#[cfg(not(target_os = "android"))]
fn framed_packet(item: Option<std::io::Result<BytesMut>>) -> anyhow::Result<Bytes> {
    let packet = item.ok_or_else(|| anyhow!("TUN device closed"))?;
    #[cfg(target_os = "linux")]
    let packet = packet.map_err(read_error)?;
    #[cfg(not(target_os = "linux"))]
    let packet = packet?;
    Ok(packet.freeze())
}

/// Sorts a Linux framed read error. A failed read of the device carries an OS
/// error code and stops the forwarding loop. tun-rs raises its own errors,
/// without one, for a record it read but could not split or decode, and its
/// next read starts clean. Other platforms keep every error fatal: their
/// readers have not been checked for this.
#[cfg(any(target_os = "linux", test))]
fn read_error(error: std::io::Error) -> anyhow::Error {
    if error.raw_os_error().is_none() {
        UnreadablePacket(error).into()
    } else {
        error.into()
    }
}

#[cfg(not(target_os = "android"))]
impl TunWrite for TunWriter {
    fn mtu(&self) -> u16 {
        self.mtu
    }

    #[cfg(target_os = "linux")]
    fn tcp_gso_enabled(&self) -> bool {
        self.tcp_gso
    }

    #[cfg(target_os = "linux")]
    fn udp_gso_enabled(&self) -> bool {
        self.udp_gso
    }

    async fn write_packet(&mut self, packet: &[u8]) -> anyhow::Result<()> {
        #[cfg(target_os = "linux")]
        self.framed.send(Bytes::copy_from_slice(packet)).await?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        self.dev.send(packet).await?;
        #[cfg(target_os = "macos")]
        match &mut self.inner {
            MacTunWriter::Device(dev) => {
                dev.send(packet).await?;
            }
            MacTunWriter::Batched(writer) => {
                writer
                    .write_packets(&[Bytes::copy_from_slice(packet)])
                    .await?
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn write_batch_size(&self) -> usize {
        tun_rs::IDEAL_BATCH_SIZE
    }

    #[cfg(target_os = "macos")]
    fn write_batch_size(&self) -> usize {
        match self.inner {
            MacTunWriter::Device(_) => 1,
            MacTunWriter::Batched(_) => apple::BATCH_SIZE,
        }
    }

    #[cfg(target_os = "linux")]
    async fn write_packets(&mut self, packets: &[Bytes]) -> anyhow::Result<()> {
        let Some((last, packets)) = packets.split_last() else {
            return Ok(());
        };
        for packet in packets {
            self.framed.feed(packet.clone()).await?;
        }
        self.framed.send(last.clone()).await?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn write_packets(&mut self, packets: &[Bytes]) -> anyhow::Result<()> {
        match &mut self.inner {
            MacTunWriter::Device(dev) => {
                for packet in packets {
                    dev.send(packet).await?;
                }
                Ok(())
            }
            MacTunWriter::Batched(writer) => {
                writer.write_packets(packets).await.map_err(Into::into)
            }
        }
    }
}

#[cfg(test)]
mod tests {

    #[cfg(target_os = "linux")]
    use crate::tun::MIN_TUN_MTU;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires root, /dev/net/tun, and an isolated network namespace"]
    async fn framed_reader_preserves_packets_after_mtu_increase() {
        use futures::StreamExt;
        use std::net::{Ipv4Addr, SocketAddrV4};
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::net::UdpSocket;
        use tun_rs::DeviceBuilder;

        let address = Ipv4Addr::new(192, 0, 2, 1);
        let peer = Ipv4Addr::new(192, 0, 2, 2);
        let dev = Arc::new(
            DeviceBuilder::new()
                .name("mtu-test")
                .mtu(MIN_TUN_MTU)
                .ipv4(address, 24, None)
                .offload(false)
                .build_async()
                .unwrap(),
        );
        let mut reader = super::framed_reader(Arc::clone(&dev));
        dev.set_mtu(super::TUN_MTU).unwrap();
        let socket = UdpSocket::bind(SocketAddrV4::new(address, 0))
            .await
            .unwrap();
        let payload = vec![0x42; usize::from(super::TUN_MTU) - 20 - 8];
        socket
            .send_to(&payload, SocketAddrV4::new(peer, 12345))
            .await
            .unwrap();
        let receive = async {
            loop {
                let packet = reader.next().await.unwrap().unwrap();
                if packet.first().is_some_and(|byte| byte >> 4 == 4) && packet.get(9) == Some(&17) {
                    return packet;
                }
            }
        };
        let packet = tokio::time::timeout(Duration::from_secs(5), receive)
            .await
            .unwrap();
        assert_eq!(packet.len(), usize::from(super::TUN_MTU));
        assert_eq!(&packet[28..], payload);
    }

    /// A Linux read error with an OS error code means the device failed, so it
    /// still stops the forwarding loop. tun-rs's own errors are about one packet
    /// it read but could not split, which the loop drops and reads past (#237).
    #[test]
    fn only_device_read_errors_are_fatal() {
        let device = super::read_error(std::io::Error::from_raw_os_error(libc::EBADF));
        assert!(!device.is::<super::UnreadablePacket>());
        let packet = super::read_error(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "too many GSO segments",
        ));
        assert!(packet.is::<super::UnreadablePacket>());
        assert_eq!(
            packet.to_string(),
            "unreadable TUN packet: too many GSO segments"
        );
    }
}
