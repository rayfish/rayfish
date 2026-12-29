//! Fixtures shared by the tests of this folder. They never reach the network or
//! the host configuration.

pub(crate) fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}
