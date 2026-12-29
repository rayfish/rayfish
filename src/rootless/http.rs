//! The client's hop-by-hop headers and proxy credentials are never forwarded to
//! the upstream server.
//!
//! HTTP/1 forward proxy and CONNECT tunnels, sharing the SOCKS5 credentials.
//! Hyper owns HTTP framing; every upstream connection is owned by its client task.

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::body::Incoming;
use hyper::client::conn::http1::{self as client, Connection};
use hyper::header::{
    CONNECTION, HOST, HeaderMap, HeaderName, HeaderValue, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION,
};
use hyper::server::conn::http1 as server;
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::Target;
use super::proxy::Password;

const MAX_UPSTREAMS: usize = 16;
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);
type ProxyBody = UnsyncBoxBody<Bytes, hyper::Error>;

struct Tunnel<R> {
    upgrade: OnUpgrade,
    remote: R,
}

pub(super) async fn serve<S, D, F, R>(io: S, password: Option<Arc<Password>>, dial: D) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: Fn(Target) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = Result<R>> + Send,
{
    let (upstreams, mut upstream_rx) = mpsc::channel::<Connection<TokioIo<R>, Incoming>>(1);
    let (tunnels, mut tunnel_rx) = mpsc::channel(1);
    let service = service_fn(move |request| {
        let password = password.clone();
        let dial = dial.clone();
        let upstreams = upstreams.clone();
        let tunnels = tunnels.clone();
        async move {
            Ok::<_, Infallible>(proxy(request, password.as_deref(), dial, upstreams, tunnels).await)
        }
    });
    let connection = server::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_headers(64)
        .max_buf_size(16 * 1024)
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades();
    tokio::pin!(connection);
    let mut tasks = JoinSet::new();
    let result = loop {
        tokio::select! {
            result = &mut connection => break result,
            Some(upstream) = upstream_rx.recv(), if tasks.len() < MAX_UPSTREAMS => { tasks.spawn(upstream); },
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                match result {
                    Ok(Err(error)) => tracing::debug!(%error, "HTTP upstream connection ended"),
                    Err(error) => return Err(error).context("HTTP upstream task failed"),
                    Ok(Ok(())) => {},
                }
            }
        }
    };
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    result.context("HTTP proxy client connection ended")?;
    if let Ok(Tunnel {
        upgrade,
        mut remote,
    }) = tunnel_rx.try_recv()
    {
        let mut client = TokioIo::new(upgrade.await?);
        copy_bidirectional(&mut client, &mut remote).await?;
    }
    Ok(())
}

async fn proxy<D, F, R>(
    mut request: Request<Incoming>,
    password: Option<&Password>,
    dial: D,
    upstreams: mpsc::Sender<Connection<TokioIo<R>, Incoming>>,
    tunnels: mpsc::Sender<Tunnel<R>>,
) -> Response<ProxyBody>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: Fn(Target) -> F,
    F: Future<Output = Result<R>>,
{
    if let Some(password) = password
        && !authenticated(request.headers(), password)
    {
        let mut response = failure(
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            "Proxy authentication required\n",
        );
        response.headers_mut().insert(
            PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"Rayfish\""),
        );
        return response;
    }
    let Ok(target) = target(&request) else {
        return failure(
            StatusCode::BAD_REQUEST,
            "Expected an HTTP URL or CONNECT authority\n",
        );
    };
    let Ok(Ok(remote)) = tokio::time::timeout(DIAL_TIMEOUT, dial(target)).await else {
        return failure(
            StatusCode::BAD_GATEWAY,
            "Unable to connect to the mesh destination\n",
        );
    };
    if request.method() == Method::CONNECT {
        if tunnels
            .send(Tunnel {
                upgrade: hyper::upgrade::on(&mut request),
                remote,
            })
            .await
            .is_err()
        {
            return failure(StatusCode::BAD_GATEWAY, "Proxy connection closed\n");
        }
        return Response::new(body(Bytes::new()));
    }
    // The URI authority selects both the mesh destination and the upstream Host header.
    let Some(host) = request
        .uri()
        .authority()
        .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
    else {
        return failure(StatusCode::BAD_REQUEST, "Invalid HTTP authority\n");
    };
    *request.uri_mut() = request
        .uri()
        .path_and_query()
        .cloned()
        .map(Uri::from)
        .unwrap_or_default();
    strip_hop_headers(request.headers_mut());
    request.headers_mut().insert(HOST, host);
    request
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    let Ok((mut sender, connection)) = client::handshake(TokioIo::new(remote)).await else {
        return failure(
            StatusCode::BAD_GATEWAY,
            "Unable to open an HTTP connection\n",
        );
    };
    if upstreams.send(connection).await.is_err() {
        return failure(StatusCode::BAD_GATEWAY, "Proxy connection closed\n");
    }
    match sender.send_request(request).await {
        Ok(mut response) => {
            strip_hop_headers(response.headers_mut());
            response.map(BodyExt::boxed_unsync)
        }
        Err(_) => failure(StatusCode::BAD_GATEWAY, "Mesh HTTP request failed\n"),
    }
}

fn target(request: &Request<Incoming>) -> Result<Target> {
    let uri = request.uri();
    let authority = uri.authority().context("missing proxy authority")?;
    anyhow::ensure!(
        !authority.as_str().contains('@'),
        "userinfo is not supported"
    );
    if request.method() == Method::CONNECT {
        anyhow::ensure!(
            uri.scheme().is_none() && uri.path_and_query().is_none(),
            "CONNECT requires authority form"
        );
        anyhow::ensure!(
            !request.headers().contains_key("transfer-encoding")
                && request
                    .headers()
                    .get("content-length")
                    .is_none_or(|value| value == "0"),
            "CONNECT cannot have a body"
        );
        return authority.as_str().parse();
    }
    anyhow::ensure!(uri.scheme_str() == Some("http"), "HTTPS requires CONNECT");
    if authority.port().is_some() {
        authority.as_str().parse()
    } else {
        format!("{authority}:80").parse()
    }
}

fn authenticated(headers: &HeaderMap, password: &Password) -> bool {
    let mut values = headers.get_all(PROXY_AUTHORIZATION).iter();
    let Some(header) = values.next().and_then(|value| value.to_str().ok()) else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Some((scheme, encoded)) = header.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("Basic") {
        return false;
    }
    let Ok(credentials) = STANDARD.decode(encoded.trim()) else {
        return false;
    };
    credentials
        .strip_prefix(b"ray:")
        .is_some_and(|candidate| password.matches(candidate))
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "proxy-authenticate",
        "proxy-authorization",
    ] {
        headers.remove(name);
    }
}

fn body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn failure(status: StatusCode, message: &'static str) -> Response<ProxyBody> {
    let mut response = Response::new(body(Bytes::from_static(message.as_bytes())));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    fn authorization() -> String {
        format!(
            "Proxy-Authorization: Basic {}\r\n",
            STANDARD.encode("ray:test-password")
        )
    }

    async fn read_head(stream: &mut DuplexStream) -> String {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(stream.read_u8().await.unwrap());
            assert!(bytes.len() <= 16 * 1024);
        }
        String::from_utf8(bytes).unwrap()
    }

    #[tokio::test]
    async fn rejects_missing_or_wrong_credentials_before_dialling() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for auth in [String::new(), "Proxy-Authorization: Basic cmF5Ondyb25n\r\n".into()] {
                let (mut client, server) = duplex(4096);
                let attempts = Arc::new(AtomicUsize::new(0));
                let observed = Arc::clone(&attempts);
                let proxy = tokio::spawn(serve(server, Some(Arc::new(Password::for_test(b"test-password"))), move |_| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    async { Err::<DuplexStream, _>(anyhow::anyhow!("unauthenticated request must not dial")) }
                }));
                client.write_all(format!("CONNECT peer.network.ray:443 HTTP/1.1\r\nHost: peer.network.ray:443\r\n{auth}\r\n").as_bytes()).await.unwrap();
                let mut response = String::new();
                client.read_to_string(&mut response).await.unwrap();
                assert!(response.starts_with("HTTP/1.1 407"));
                assert!(response.to_ascii_lowercase().contains("proxy-authenticate: basic"));
                assert_eq!(attempts.load(Ordering::SeqCst), 0);
                proxy.await.unwrap().unwrap();
            }
        }).await.unwrap();
    }

    #[tokio::test]
    async fn forwards_streamed_http_bodies_and_routes_keepalive_requests_independently() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut client, server) = duplex(4096);
            let (remotes, mut connections) = mpsc::channel(2);
            let fixture = tokio::spawn(async move {
                for expected_host in ["first.network.ray:8080", "second.network.ray"] {
                    let remote = connections.recv().await.unwrap();
                    let service = service_fn(move |request: Request<Incoming>| async move {
                        assert_eq!(request.uri(), "/path?query=value");
                        assert_eq!(request.headers()[HOST], expected_host);
                        for name in ["proxy-authorization", "proxy-connection", "x-request-hop"] {
                            assert!(!request.headers().contains_key(name));
                        }
                        let payload = request.into_body().collect().await.unwrap().to_bytes();
                        let mut response = Response::new(Full::new(payload));
                        response.headers_mut().insert(PROXY_AUTHENTICATE, HeaderValue::from_static("remove-me"));
                        Ok::<_, Infallible>(response)
                    });
                    server::Builder::new().serve_connection(TokioIo::new(remote), service).await.unwrap();
                }
            });
            let attempts = Arc::new(AtomicUsize::new(0));
            let observed = Arc::clone(&attempts);
            let proxy = tokio::spawn(serve(server, Some(Arc::new(Password::for_test(b"test-password"))), move |target| {
                let remotes = remotes.clone();
                let index = observed.fetch_add(1, Ordering::SeqCst);
                assert_eq!(target.to_string(), ["first.network.ray:8080", "second.network.ray:80"][index]);
                async move {
                    let (local, remote) = duplex(4096);
                    remotes.send(remote).await.unwrap();
                    Ok(local)
                }
            }));
            let payload = vec![b'x'; 512 * 1024];
            client.write_all(format!("POST http://first.network.ray:8080/path?query=value HTTP/1.1\r\nHost: wrong.network.ray\r\n{}Connection: x-request-hop\r\nX-Request-Hop: remove-me\r\nProxy-Connection: keep-alive\r\nContent-Length: {}\r\n\r\n", authorization(), payload.len()).as_bytes()).await.unwrap();
            client.write_all(&payload).await.unwrap();
            let response = read_head(&mut client).await;
            assert!(response.starts_with("HTTP/1.1 200"));
            assert!(!response.to_ascii_lowercase().contains("proxy-authenticate"));
            let mut echoed = vec![0; payload.len()];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload);
            // The same proxy connection can carry another authority and a chunked upload.
            client.write_all(format!("POST http://second.network.ray/path?query=value HTTP/1.1\r\nHost: wrong.network.ray\r\n{}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n", authorization()).as_bytes()).await.unwrap();
            assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200"));
            let mut echoed = [0; 5];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"hello");
            let mut remaining = Vec::new();
            client.read_to_end(&mut remaining).await.unwrap();
            assert!(remaining.is_empty());
            proxy.await.unwrap().unwrap();
            fixture.await.unwrap();
            assert_eq!(attempts.load(Ordering::SeqCst), 2);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn connect_preserves_buffered_tunnel_bytes_and_half_closes() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, server) = duplex(4096);
            let (sender, mut receiver) = mpsc::channel::<DuplexStream>(1);
            let fixture = tokio::spawn(async move {
                let mut remote = receiver.recv().await.unwrap();
                let mut request = Vec::new();
                remote.read_to_end(&mut request).await.unwrap();
                assert_eq!(request, b"\x16\x03\x03opaque-tls-bytes");
                remote.write_all(&request).await.unwrap();
                remote.shutdown().await.unwrap();
            });
            let proxy = tokio::spawn(serve(
                server,
                Some(Arc::new(Password::for_test(b"test-password"))),
                move |target| {
                    assert_eq!(target.to_string(), "[200::1]:443");
                    let sender = sender.clone();
                    async move {
                        let (local, remote) = duplex(4096);
                        sender.send(remote).await.unwrap();
                        Ok(local)
                    }
                },
            ));
            let mut request = format!(
                "CONNECT [200::1]:443 HTTP/1.1\r\nHost: [200::1]:443\r\n{}\r\n",
                authorization()
            )
            .into_bytes();
            request.extend_from_slice(b"\x16\x03\x03opaque-tls-bytes");
            client.write_all(&request).await.unwrap();
            assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200"));
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"\x16\x03\x03opaque-tls-bytes");
            proxy.await.unwrap().unwrap();
            fixture.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reports_connection_failures_without_accepting_the_tunnel() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, server) = duplex(4096);
            let proxy = tokio::spawn(serve(
                server,
                Some(Arc::new(Password::for_test(b"test-password"))),
                |_| async { Err::<DuplexStream, _>(anyhow::anyhow!("peer unreachable")) },
            ));
            client
                .write_all(
                    format!(
                        "CONNECT peer.network.ray:443 HTTP/1.1\r\nHost: peer.network.ray:443\r\n{}\r\n",
                        authorization()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with("HTTP/1.1 502"));
            proxy.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn removes_hop_headers_named_by_each_side() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, server) = duplex(4096);
            let (sender, mut receiver) = mpsc::channel::<DuplexStream>(1);
            let fixture = tokio::spawn(async move {
                let mut remote = receiver.recv().await.unwrap();
                let request = read_head(&mut remote).await.to_ascii_lowercase();
                for header in ["x-request-hop", "proxy-authorization", "proxy-connection"] {
                    assert!(!request.contains(header));
                }
                remote.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close, x-response-hop\r\nX-Response-Hop: remove-me\r\nProxy-Authenticate: remove-me\r\n\r\nok").await.unwrap();
                remote.shutdown().await.unwrap();
            });
            let proxy = tokio::spawn(serve(server, Some(Arc::new(Password::for_test(b"test-password"))), move |_| {
                let sender = sender.clone();
                async move {
                    let (local, remote) = duplex(4096);
                    sender.send(remote).await.unwrap();
                    Ok(local)
                }
            }));
            client.write_all(format!("GET http://peer.network.ray/ HTTP/1.1\r\nHost: peer.network.ray\r\n{}Connection: close, x-request-hop\r\nX-Request-Hop: remove-me\r\nProxy-Connection: keep-alive\r\n\r\n", authorization()).as_bytes()).await.unwrap();
            let response = read_head(&mut client).await.to_ascii_lowercase();
            assert!(response.starts_with("http/1.1 200"));
            assert!(!response.contains("x-response-hop"));
            assert!(!response.contains("proxy-authenticate"));
            let mut body = Vec::new();
            client.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"ok");
            fixture.await.unwrap();
            proxy.await.unwrap().unwrap();
        }).await.unwrap();
    }

    #[tokio::test]
    async fn rejects_invalid_proxy_targets_before_dialling() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for request in [
                "GET / HTTP/1.1\r\nHost: peer.network.ray\r\n",
                "GET https://peer.network.ray/ HTTP/1.1\r\nHost: peer.network.ray\r\n",
                "CONNECT peer.network.ray:0 HTTP/1.1\r\nHost: peer.network.ray\r\n",
                "CONNECT user@peer.network.ray:443 HTTP/1.1\r\nHost: peer.network.ray\r\n",
            ] {
                let (mut client, server) = duplex(4096);
                let attempts = Arc::new(AtomicUsize::new(0));
                let observed = Arc::clone(&attempts);
                let proxy = tokio::spawn(serve(
                    server,
                    Some(Arc::new(Password::for_test(b"test-password"))),
                    move |_| {
                        observed.fetch_add(1, Ordering::SeqCst);
                        async {
                            Err::<DuplexStream, _>(anyhow::anyhow!("invalid request must not dial"))
                        }
                    },
                ));
                client
                    .write_all(
                        format!("{request}{}Connection: close\r\n\r\n", authorization()).as_bytes(),
                    )
                    .await
                    .unwrap();
                let mut response = String::new();
                client.read_to_string(&mut response).await.unwrap();
                assert!(response.starts_with("HTTP/1.1 400"), "{response}");
                assert_eq!(attempts.load(Ordering::SeqCst), 0);
                proxy.await.unwrap().unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn allows_unauthenticated_connect_when_auth_is_disabled() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, server) = duplex(4096);
            let (remotes, mut connections) = mpsc::channel(1);
            let proxy = tokio::spawn(serve(server, None, move |target| {
                let remotes = remotes.clone();
                assert_eq!(target.to_string(), "peer.network.ray:443");
                async move {
                    let (local, remote) = duplex(4096);
                    remotes.send(remote).await.unwrap();
                    Ok(local)
                }
            }));
            client
                .write_all(
                    b"CONNECT peer.network.ray:443 HTTP/1.1\r\nHost: peer.network.ray:443\r\n\r\n",
                )
                .await
                .unwrap();
            let response = read_head(&mut client).await;
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            let mut remote = connections.recv().await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut buf = [0; 4];
            remote.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            drop(remote);
            drop(client);
            proxy.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
}
