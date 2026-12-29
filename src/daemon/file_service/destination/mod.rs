//! A file is never written through a link at its name, and a directory a local
//! user names must be one they could write to.

pub(super) mod name;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub(crate) use unix::configured_dir_owner;
#[cfg(unix)]
pub(super) use unix::{Staged, check, create};
#[cfg(windows)]
pub(super) use windows::{Staged, check, create};
