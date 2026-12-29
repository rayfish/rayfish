//! A child process started here is always waited on with a time limit, so a
//! host tool that hangs cannot hang the daemon. One runner per platform family.

#[cfg(any(unix, test))]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(any(unix, test))]
#[cfg_attr(not(target_os = "linux"), allow(unused_imports))]
pub(crate) use unix::{stdout_of, wait_bounded};
#[cfg(windows)]
pub(crate) use windows::{WindowsProcessRunner, kill_on_close_job};
