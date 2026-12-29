//! Where an accepted file lands. A receive never writes through a link, never
//! into a directory its recipient could not write themselves, and never over an
//! existing file.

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
