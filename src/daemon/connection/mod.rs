//! One mesh connection per peer: [`MeshDialer`] shares an outbound dial between
//! its callers, [`ConnectionManager`] routes frames to networks, and
//! [`MeshConnection`] drives one connection for its whole lifetime.

mod dialer;
mod driver;
mod manager;

pub(crate) use dialer::{DialClaim, DialedPeer, MESH_DIAL_TIMEOUT, MeshDialer};
pub(crate) use driver::MeshConnection;
pub(crate) use manager::{ConnectionManager, MeshDispatch};
