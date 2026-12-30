//! `ray down` never stops the daemon: standby stops packet forwarding, while
//! the endpoint, IPC and network connections stay up.
//!
//! The rayfish daemon: a long-lived, root-owned process that holds the iroh
//! [`Endpoint`], the TUN device, the [`PeerTable`], and the [`ProtocolRouter`],
//! and serves the unprivileged CLI over a Unix-socket IPC channel.
//!
//! # Two lifecycles
//!
//! The daemon deliberately separates two concepts that are easy to conflate:
//!
//! - **Process / infrastructure lifecycle**: the iroh endpoint, IPC socket,
//!   accept loop, blob store, DNS resolver, metrics server, and the TUN *file
//!   descriptor*. These are built once in [`run_daemon`] and live for the whole
//!   process. They are torn down only by the daemon-wide `shutdown_token`
//!   (real shutdown / `IpcMessage::Shutdown`).
//! - **Active VPN state**: the TUN link being *up*, system DNS being
//!   configured, and packets being forwarded. This is toggled at runtime by
//!   [`Daemon::activate`] / [`Daemon::deactivate`], driven by the `Up` / `Down`
//!   IPC commands, and tracked by [`Daemon::active`]. Networks stay connected
//!   on standby.
//!
//! This mirrors Tailscale's split between the always-running `tailscaled`
//! daemon and the `tailscale up` / `tailscale down` client toggles: `down`
//! puts the daemon on *standby* (VPN state torn down) without killing the
//! process, so the next `up` is a cheap, unprivileged IPC call rather than a
//! root service restart.
//!
//! # Cancellation tokens
//!
//! There are two tiers, and the distinction is what makes standby work:
//!
//! - `shutdown_token` (the token passed into [`run_daemon`]) gates all the
//!   always-on infrastructure. Cancelling it stops the **process**. `Down`
//!   never touches it, otherwise the IPC accept loop would die and there would
//!   be nothing left to receive the next `Up`.
//! - Each active network owns a `shutdown_token.child_token()` stored on its
//!   [`NetworkHandle`]. Leaving, nuking or renaming the network cancels it to
//!   stop that network's background tasks; standby does not.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
#[cfg(unix)]
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use dashmap::{DashMap, DashSet};
use iroh::endpoint::{Connection, Endpoint, VarInt};
use iroh::{EndpointId, SecretKey};
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::{BlobsProtocol, HashAndFormat};
use iroh_dns::pkarr::SignedPacket;
use iroh_metrics::service::MetricsServer;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::settings::{self, FirewallKey, GlobalKey, NetworkKey, NodeKey};
use crate::config::{AppConfig, NetworkConfig};
use crate::control::{self, ControlMsg};
use crate::dht::{self, PkarrClient};
use crate::dns::config as dns_config;
use crate::firewall::{self, SharedFirewall};
use crate::ipc::{
    self, FirewallRuleView, InactiveNetwork, IpcMessage, LanPeerInfo, MeshVersionMismatch,
    NetworkRole, NetworkStatus, NodeStatus, PeerState, PeerStatus, ipc_err,
};
use crate::membership::{
    ApprovedEntry, ApprovedList, ExitFamilies, GroupBlob, GroupMode, IrohIdentityProvider, Member,
    MemberList, canonical_group_bytes, derive_ipv6, group_blob_hash, verify_group_blob,
};
use crate::peers::{self, PeerTable};
use crate::stats::ForwardMetrics;
use crate::{AsyncMutex, audit, config, dns, forward, identity, network_name, transport};

// The desktop TUN device and its CGNAT pre-flight check don't exist on Android
// or iOS, where the platform supplies the packet interface.
use ray_proto::SuggestedFirewall;
use smol_str::SmolStr;

#[cfg(not(embedded_tun))]
use crate::tun;
use crate::tun::{TunRead, TunWrite};

mod connect_service;
// The per-peer mesh connections: shared dials, the frame demux, and one driver
// per live connection.
mod connection;
mod control_reply;
mod daemon_state;
mod dns_service;
mod fatal_exit;
mod file_description;
mod file_service;
// The process-lifetime network + storage foundation every service depends on.
mod foundation;
mod host_state;
mod identity_selector;
#[cfg(any(target_os = "android", target_os = "ios"))]
mod idle_transport;
mod inbound;
mod invitations;
mod ipc_dispatch;
mod lan;
mod management_service;
mod member_sync;
// `Daemon`'s IPC operations, one additional `impl Daemon` block per domain. A
// level down so the module names can be the clean domain names without colliding
// with the `use crate::{firewall, dns, ...}` aliases above.
mod mesh;
mod network_registry;
mod network_state;
mod operation_result;
mod pairing_connection;
mod peer_identity;
mod relay_pool;
mod report;
mod setting_messages;
#[cfg(test)]
pub(crate) mod testing;
/// In-flight transfer state, for progress reporting on both sides of a send.
pub mod transfers;

// Public API: the process entry points and the state embedders hold.
pub use daemon_state::{Daemon, DaemonState};
pub use host_state::restore_host_state;
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub use mesh::run_rootless;
#[cfg(unix)]
pub use mesh::{CleanupOutcome, cleanup_after_exit, start_embedded_ipc};
pub use mesh::{build_headless, run_daemon};
pub use network_state::NetworkHandle;
pub use operation_result::*;

// Crate-visible services and the types other concerns name.
pub(crate) use connect_service::ConnectService;
pub(crate) use connection::{
    ConnectionManager, DialClaim, DialedPeer, MESH_DIAL_TIMEOUT, MeshConnection, MeshDialer,
    MeshDispatch,
};
pub(crate) use dns_service::DnsService;
pub(crate) use file_service::FileService;
pub(crate) use foundation::{Transport, TransportBootstrap};
pub(crate) use lan::LanPeers;
pub(crate) use management_service::ManagementService;
pub(crate) use mesh::*;
pub(crate) use network_registry::{
    DialTarget, NameOwner, NetworkRegistry, RegistryHandles, finish_interrupted_rename,
    missing_networks,
};

// Names the submodules reach by bare name through `use super::*`.
use control_reply::*;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use daemon_state::*;
use fatal_exit::*;
use file_description::*;
use identity_selector::*;
use lan::MdnsDiscovery;
use member_sync::*;
use network_state::*;
use pairing_connection::*;
use peer_identity::*;
use report::*;
use setting_messages::*;

const BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
