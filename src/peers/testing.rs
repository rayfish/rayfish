//! Fixtures shared by the tests of this folder. They never reach the network or
//! the host configuration.

use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};

pub(crate) const MESH_TEST_ALPN: &[u8] = b"rayfish/test/mesh";

pub(crate) async fn loopback_endpoint() -> Endpoint {
    Endpoint::builder(presets::N0)
        .secret_key(SecretKey::generate())
        .alpns(vec![MESH_TEST_ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .expect("bind loopback endpoint")
}

/// Establish one real mesh connection between two fresh endpoints and return
/// `(server, client, server_side_conn, client_side_conn)`. `dial` re-uses the
/// given client to open an additional connection to the same server.
pub(crate) async fn connected_pair() -> (Endpoint, Endpoint, Connection, Connection) {
    let server = loopback_endpoint().await;
    let client = loopback_endpoint().await;
    let (conn_server, conn_client) = dial(&server, &client).await;
    (server, client, conn_server, conn_client)
}

/// Open one more connection from `client` to `server`; returns
/// `(server_side, client_side)` `Connection`s.
pub(crate) async fn dial(server: &Endpoint, client: &Endpoint) -> (Connection, Connection) {
    let server_addr: EndpointAddr = server.addr();
    let accept = {
        let server = server.clone();
        tokio::spawn(async move {
            server
                .accept()
                .await
                .expect("incoming")
                .await
                .expect("accept connection")
        })
    };
    let conn_client = client
        .connect(server_addr, MESH_TEST_ALPN)
        .await
        .expect("client connect");
    let conn_server = accept.await.expect("accept task");
    (conn_server, conn_client)
}
