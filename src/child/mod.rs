//! Host tools run through one module for each platform family; `wait_bounded`
//! and the Windows runner put a time limit on the wait.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(any(target_os = "linux", all(unix, feature = "desktop")))]
pub(crate) use unix::wait_bounded;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub(crate) use unix::{run_with_stdin, stdout_of};
#[cfg(windows)]
pub(crate) use windows::{WindowsProcessRunner, kill_on_close_job};
