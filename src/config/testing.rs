//! Fixtures shared by the tests of this folder. They never reach the network or
//! the host configuration.

use iroh::SecretKey;

use super::schema::*;

pub(crate) fn net(name: &str) -> NetworkConfig {
    NetworkConfig {
        name: name.to_string(),
        network_secret_key: Some(SecretKey::generate()),
        last_group_hash_published: true,
        ..Default::default()
    }
}
