//! One service definition per platform: the init script or unit on Linux, the
//! SCM entry on Windows. macOS launchd is a `#[cfg]` branch at the call site.

#[cfg(all(feature = "desktop", target_os = "linux"))]
pub mod appimage;
// Linux init-system abstraction (systemd / OpenRC / SysV) behind the service
// management commands. Desktop-only: Android has no `ray` service to install.
#[cfg(all(feature = "desktop", target_os = "linux"))]
pub mod linux;
#[cfg(windows)]
pub mod windows;
