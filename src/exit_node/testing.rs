//! Fixtures shared by the tests of this folder. They never reach the network or
//! the host configuration.

#[cfg(target_os = "freebsd")]
use anyhow::Context as _;

pub(crate) fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}
