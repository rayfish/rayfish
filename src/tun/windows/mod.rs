//! The Windows interface's own firewall rule and route, keyed by its LUID so
//! neither can land on another adapter.

mod firewall;
mod routes;

pub(crate) use firewall::ensure_echo_request_access;
pub(super) use routes::ensure as ensure_route;
