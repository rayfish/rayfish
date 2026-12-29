//! One command runs at a time, at most one more waits, and the result of a
//! command cancelled while it runs never reaches the UI.

mod child_process;
mod rpc;
mod snapshot;
mod worker;

#[cfg(windows)]
pub(crate) use worker::{Update, Work, WorkId, Worker};
