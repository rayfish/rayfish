//! Each peer has one entry and one current connection, however many networks it
//! shares with this node.

mod activity;
mod device_user_map;
mod entry;
mod reachability;
mod roster_routes;
mod route;
mod table;
#[cfg(test)]
pub(crate) mod testing;

pub use device_user_map::DeviceUserMap;
pub(crate) use entry::LinkState;
pub use entry::PeerEntry;
pub use reachability::Reachability;
pub use roster_routes::{RosterRouteMap, RouteTarget};
pub use route::PeerRoute;
pub(crate) use route::SendQueue;
pub use table::{FastDashMap, PeerTable};
