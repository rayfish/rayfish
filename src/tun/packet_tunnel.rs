//! The utun descriptor belongs to NetworkExtension: it is duplicated, never
//! closed or reconfigured.

#[cfg(any(target_os = "macos", any(target_os = "macos", target_os = "ios")))]
use std::mem::size_of;
use std::mem::zeroed;
use std::os::fd::{BorrowedFd, IntoRawFd, OwnedFd, RawFd};

#[cfg(not(target_os = "android"))]
use anyhow::Context;
use anyhow::{Result, anyhow};
#[cfg(target_os = "linux")]
use futures::SinkExt;
#[cfg(any(target_os = "linux", windows, target_os = "freebsd"))]
use futures::StreamExt;
use libc::{AF_SYSTEM, c_char, getpeername, ioctl, sockaddr, socklen_t};
use tun_rs::AsyncDevice;

#[cfg(target_os = "macos")]
use super::apple;
#[cfg(target_os = "macos")]
use super::device::{MacTunReader, MacTunWriter};
use super::device::{TunReader, TunWriter, split_device};
use super::interface::TUN_MTU;

/// Opens the utun interface owned by `NEPacketTunnelProvider` without routing
/// packets through Swift. The provider keeps its descriptor; Rayfish owns a
/// duplicate that is closed when the attached data plane stops.
///
/// Only macOS takes the batched `sendmsg_x`/`recvmsg_x` path: those are private
/// symbols, and App Store review rejects iOS apps that look them up.
pub fn open_packet_tunnel() -> Result<(TunReader, TunWriter)> {
    let fd = packet_tunnel_fd()?;
    #[cfg(target_os = "macos")]
    if let Some(syscalls) = apple::batch_syscalls() {
        let (reader, writer) =
            apple::split(fd, syscalls).context("enable batched packet tunnel I/O")?;
        return Ok((
            TunReader {
                inner: MacTunReader::Batched(reader),
            },
            TunWriter {
                inner: MacTunWriter::Batched(writer),
                mtu: TUN_MTU,
            },
        ));
    }
    let raw_fd = fd.into_raw_fd();
    // SAFETY: `raw_fd` is an owned duplicate of the provider's open utun fd.
    let device = unsafe { AsyncDevice::from_fd(raw_fd) }.context("open packet tunnel utun fd")?;
    Ok(split_device(device, TUN_MTU))
}

/// `struct ctl_info` from `<sys/kern_control.h>`. libc declares it for macOS only,
/// but iOS has the same kernel ABI and needs it to find the utun fd.
#[repr(C)]
#[allow(dead_code)] // Mirrors the C layout; not every field is read.
struct ctl_info {
    ctl_id: u32,
    ctl_name: [c_char; 96],
}

/// `struct sockaddr_ctl` from `<sys/kern_control.h>`, see [`ctl_info`].
#[repr(C)]
#[allow(dead_code)] // Mirrors the C layout; not every field is read.
struct sockaddr_ctl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

/// `_IOWR('N', 3, struct ctl_info)`.
const CTLIOCGINFO: libc::c_ulong = 0xc0644e03;

// The macOS build checks the copies against libc's declarations.
#[cfg(target_os = "macos")]
const _: () = {
    assert!(size_of::<ctl_info>() == size_of::<libc::ctl_info>());
    assert!(size_of::<sockaddr_ctl>() == size_of::<libc::sockaddr_ctl>());
    assert!(CTLIOCGINFO == libc::CTLIOCGINFO);
};

fn packet_tunnel_fd() -> Result<OwnedFd> {
    const MAX_FD: RawFd = 1024;
    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

    // Both C structs are plain integer arrays and are valid when zeroed.
    let mut info: ctl_info = unsafe { zeroed() };
    for (destination, source) in info
        .ctl_name
        .iter_mut()
        .zip(UTUN_CONTROL_NAME.iter().copied())
    {
        *destination = source as c_char;
    }

    for fd in 0..=MAX_FD {
        // `getpeername` initializes the address and updates its length on success.
        let mut address: sockaddr_ctl = unsafe { zeroed() };
        let mut address_len = size_of::<sockaddr_ctl>() as socklen_t;
        // SAFETY: both pointers refer to writable values of the advertised size.
        let result = unsafe {
            getpeername(
                fd,
                (&mut address as *mut sockaddr_ctl).cast::<sockaddr>(),
                &mut address_len,
            )
        };
        if result != 0
            || (address_len as usize) < size_of::<sockaddr_ctl>()
            || i32::from(address.sc_family) != AF_SYSTEM
        {
            continue;
        }

        if info.ctl_id == 0 {
            // SAFETY: `info` is writable and has the layout required by CTLIOCGINFO.
            if unsafe { ioctl(fd, CTLIOCGINFO, &mut info) } != 0 {
                continue;
            }
        }
        if address.sc_id != info.ctl_id {
            continue;
        }

        // SAFETY: `fd` was accepted by `getpeername`, so it is open here.
        return unsafe { BorrowedFd::borrow_raw(fd) }
            .try_clone_to_owned()
            .context("duplicate packet tunnel utun fd");
    }

    Err(anyhow!("packet tunnel utun fd was not found"))
}
