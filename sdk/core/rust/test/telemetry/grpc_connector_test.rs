// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use enforcer_proto::enforcer::v1::ez_isolate_bridge_client::EzIsolateBridgeClient;
use enforcer_proto::enforcer::v1::ez_isolate_bridge_server::EzIsolateBridgeServer;
use enforcer_proto::enforcer::v1::InvokeIsolateRequest;
use rust_core::telemetry::grpc_connector::try_parse_grpc_timeout;
use rust_core::telemetry::grpc_connector::GrpcChannelPool;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tempfile::tempdir;
use test_utils::MockEzIsolateBridge;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::oneshot;
use tokio_stream::wrappers::UnixListenerStream;
use tokio_stream::StreamExt;
use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::transport::{server::Connected, Server};

#[tokio::test]
async fn test_connect_tcp_success() {
    let (addr, shutdown_tx) = setup_tcp_server().await.unwrap();
    let result = GrpcChannelPool::new(addr, 1, 1, 10, 2).await;
    assert!(result.is_ok());
    let _ = shutdown_tx.send(());
}

#[tokio::test]
async fn test_connect_uds_success() {
    let (addr, shutdown_tx, _temp_dir) = setup_uds_server().await.unwrap();
    let result = GrpcChannelPool::new(addr, 1, 1, 10, 2).await;
    assert!(result.is_ok());
    let _ = shutdown_tx.send(());
}

#[tokio::test]
async fn test_connect_tcp_failure() {
    let result = GrpcChannelPool::new("http://127.0.0.1:1".to_string(), 1, 2, 10, 2).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_connect_uds_failure() {
    let temp_dir = tempdir().unwrap();
    let missing_path = temp_dir.path().join("nonexistent-socket.sock");
    let result =
        GrpcChannelPool::new(format!("unix:{}", missing_path.to_string_lossy()), 1, 2, 10, 2).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_new_tls_fails_with_non_tls_server() {
    let (addr, shutdown_tx, _temp_dir) = setup_uds_server().await.unwrap();
    let connector =
        boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).unwrap().build();
    let result = GrpcChannelPool::new_tls(
        addr,
        /*pool_size=*/ 1,
        /*retry_count=*/ 1,
        /*retry_multiplier=*/ 2,
        /*retry_initial_delay_ms=*/ 10,
        connector,
        /*sni=*/ "localhost".to_string(),
    )
    .await;
    assert!(result.is_err());
    let _ = shutdown_tx.send(());
}

#[tokio::test]
async fn test_connect_tcp_retry_and_succeed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_address = format!("http://{}", addr);
    drop(listener); // Close the listener to ensure the first connection fails.

    let connect_handle = tokio::spawn(GrpcChannelPool::new(
        server_address,
        /*pool_size=*/ 1,
        /*retry_count=*/ 5,
        /*retry_delay_ms=*/ 100,
        /*retry_scaling=*/ 2,
    ));

    // Give it time to fail once.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Now start the real server.
    let (tx, rx) = oneshot::channel();
    let listener = TcpListener::bind(addr).await.unwrap();
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(EzIsolateBridgeServer::from_arc(Arc::new(MockEzIsolateBridge::default())))
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::TcpListenerStream::new(listener),
                async {
                    rx.await.ok();
                },
            )
            .await;
    });

    let result = tokio::time::timeout(Duration::from_secs(2), connect_handle)
        .await
        .expect("TCP retry timed out")
        .expect("connect task panicked");
    assert!(result.is_ok(), "Connection should eventually succeed with retries");

    let _ = tx.send(());
}

#[tokio::test]
async fn test_connect_uds_retry_and_succeed() {
    let temp_dir = tempdir().unwrap();
    let uds_path = temp_dir.path().join("test-retry.sock");
    let server_address = format!("unix:{}", uds_path.to_string_lossy());

    // The file doesn't exist, so the first connection will fail.
    let connect_handle = tokio::spawn(GrpcChannelPool::new(
        server_address,
        /*pool_size=*/ 1,
        /*retry_count=*/ 5,
        /*retry_delay_ms=*/ 100,
        /*retry_scaling=*/ 2,
    ));

    // Give it time to fail once.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Now start the real server.
    let (tx, rx) = oneshot::channel();
    let listener = UnixListener::bind(&uds_path).unwrap();
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(EzIsolateBridgeServer::from_arc(Arc::new(MockEzIsolateBridge::default())))
            .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                rx.await.ok();
            })
            .await;
    });

    let result = tokio::time::timeout(Duration::from_secs(2), connect_handle)
        .await
        .expect("UDS retry timed out")
        .expect("connect task panicked");
    assert!(result.is_ok(), "Connection should eventually succeed with retries");

    let _ = tx.send(());
}

#[tokio::test]
async fn test_connect_uds_tls_retry_and_succeed() {
    let temp_dir = tempdir().unwrap();
    let uds_path = temp_dir.path().join("test-tls-retry.sock");
    let server_address = format!("unix:{}", uds_path.to_string_lossy());
    let (acceptor, connector) = create_test_tls_acceptor_and_connector().unwrap();

    let connect_handle = tokio::spawn(GrpcChannelPool::new_tls(
        server_address,
        /*pool_size=*/ 1,
        /*retry_count=*/ 5,
        /*retry_multiplier=*/ 2,
        /*retry_initial_delay_ms=*/ 50,
        connector,
        /*sni=*/ "localhost".to_string(),
    ));

    // Wait long enough for the initial attempt (0ms) and first retry (~100ms) to fail.
    tokio::time::sleep(Duration::from_millis(180)).await;

    let mock_service = Arc::new(MockEzIsolateBridge::default());
    let service_for_server = mock_service.clone();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let listener = UnixListener::bind(&uds_path).unwrap();
    let acceptor = Arc::new(acceptor);
    let tls_stream = UnixListenerStream::new(listener).then(move |conn| {
        let acceptor = acceptor.clone();
        async move {
            let stream = conn?;
            let tls =
                tokio_boring::accept(&acceptor, stream).await.map_err(std::io::Error::other)?;
            Ok::<_, std::io::Error>(TestTlsStream(tls))
        }
    });
    let server_handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(EzIsolateBridgeServer::from_arc(service_for_server))
            .serve_with_incoming_shutdown(tls_stream, async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let pool = tokio::time::timeout(Duration::from_secs(2), connect_handle)
        .await
        .expect("TLS UDS retry timed out (exponential backoff may be misconfigured)")
        .expect("connect task panicked")
        .expect("TLS UDS connection should succeed after retries");

    let mut client = EzIsolateBridgeClient::new(pool.next_channel());
    tokio::time::timeout(
        Duration::from_secs(2),
        client.invoke_isolate(InvokeIsolateRequest::default()),
    )
    .await
    .expect("RPC over retried TLS UDS channel timed out")
    .expect("RPC over retried TLS UDS channel failed");
    assert_eq!(mock_service.call_count(), 1);

    let _ = shutdown_tx.send(());
    let _ = server_handle.await;
}

#[test]
fn test_parse_valid_timeouts() {
    assert_eq!(
        try_parse_grpc_timeout(&make_meta("grpc-timeout", "1H")).unwrap(),
        Some(Duration::from_secs(3600))
    );
    assert_eq!(
        try_parse_grpc_timeout(&make_meta("grpc-timeout", "2M")).unwrap(),
        Some(Duration::from_secs(120))
    );
    assert_eq!(
        try_parse_grpc_timeout(&make_meta("grpc-timeout", "3S")).unwrap(),
        Some(Duration::from_secs(3))
    );
    assert_eq!(
        try_parse_grpc_timeout(&make_meta("grpc-timeout", "4m")).unwrap(),
        Some(Duration::from_millis(4))
    );
    assert_eq!(
        try_parse_grpc_timeout(&make_meta("grpc-timeout", "5u")).unwrap(),
        Some(Duration::from_micros(5))
    );
    assert_eq!(
        try_parse_grpc_timeout(&make_meta("grpc-timeout", "6n")).unwrap(),
        Some(Duration::from_nanos(6))
    );
    assert_eq!(
        try_parse_grpc_timeout(&make_meta("grpc-timeout", "100S")).unwrap(),
        Some(Duration::from_secs(100))
    );
}

#[test]
fn test_parse_missing_header() {
    assert_eq!(try_parse_grpc_timeout(&MetadataMap::new()).unwrap(), None);
}

#[test]
fn test_parse_invalid_values() {
    assert!(try_parse_grpc_timeout(&make_meta("grpc-timeout", "")).is_err()); // Empty
    assert!(try_parse_grpc_timeout(&make_meta("grpc-timeout", "S")).is_err()); // No number
    assert!(try_parse_grpc_timeout(&make_meta("grpc-timeout", "1")).is_err()); // No unit
    assert!(try_parse_grpc_timeout(&make_meta("grpc-timeout", "abcS")).is_err()); // Invalid number
    assert!(try_parse_grpc_timeout(&make_meta("grpc-timeout", "1X")).is_err()); // Invalid unit
    assert!(try_parse_grpc_timeout(&make_meta("grpc-timeout", "1SS")).is_err());
    // Invalid format
}

#[test]
fn test_parse_large_values() {
    assert_eq!(
        try_parse_grpc_timeout(&make_meta("grpc-timeout", "18446744073709551615S")).unwrap(),
        Some(Duration::from_secs(u64::MAX))
    );
}

/// Sets up a mock gRPC server on a Unix Domain Socket.
async fn setup_uds_server() -> anyhow::Result<(String, oneshot::Sender<()>, tempfile::TempDir)> {
    let (tx, rx) = oneshot::channel();
    let temp_dir = tempdir()?;
    let uds_path = temp_dir.path().join("test-connector.sock");
    let uds = UnixListener::bind(&uds_path)?;
    let uds_stream = UnixListenerStream::new(uds);

    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(EzIsolateBridgeServer::from_arc(Arc::new(MockEzIsolateBridge::default())))
            .serve_with_incoming_shutdown(uds_stream, async {
                rx.await.ok();
            })
            .await;
    });

    let address = format!("unix:{}", uds_path.to_string_lossy());
    Ok((address, tx, temp_dir))
}

/// Sets up a mock gRPC server on a TCP socket.
async fn setup_tcp_server() -> anyhow::Result<(String, oneshot::Sender<()>)> {
    let (tx, rx) = oneshot::channel();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(EzIsolateBridgeServer::from_arc(Arc::new(MockEzIsolateBridge::default())))
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::TcpListenerStream::new(listener),
                async {
                    rx.await.ok();
                },
            )
            .await;
    });

    Ok((format!("http://{}", addr), tx))
}

fn make_meta(key: &'static str, value: &'static str) -> MetadataMap {
    let mut meta = MetadataMap::new();
    meta.insert(key, MetadataValue::from_static(value));
    meta
}

struct TestTlsStream<S>(tokio_boring::SslStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TestTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TestTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: Connected> Connected for TestTlsStream<S> {
    type ConnectInfo = S::ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.0.get_ref().connect_info()
    }
}

fn create_test_tls_acceptor_and_connector(
) -> anyhow::Result<(boring::ssl::SslAcceptor, boring::ssl::SslConnector)> {
    let group = boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1)?;
    let ec_key = boring::ec::EcKey::generate(&group)?;
    let pkey = boring::pkey::PKey::from_ec_key(ec_key)?;

    let mut x509_builder = boring::x509::X509::builder()?;
    x509_builder.set_version(2)?;
    x509_builder.set_pubkey(&pkey)?;
    let not_before = boring::asn1::Asn1Time::days_from_now(0)?;
    let not_after = boring::asn1::Asn1Time::days_from_now(1)?;
    x509_builder.set_not_before(&not_before)?;
    x509_builder.set_not_after(&not_after)?;
    x509_builder.sign(&pkey, boring::hash::MessageDigest::sha256())?;
    let cert = x509_builder.build();

    let mut acceptor =
        boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls())?;
    acceptor.set_private_key(&pkey)?;
    acceptor.set_certificate(&cert)?;
    acceptor.set_alpn_protos(b"\x02h2")?;
    acceptor.set_alpn_select_callback(|_ssl, client_protos| {
        boring::ssl::select_next_proto(b"\x02h2", client_protos)
            .ok_or(boring::ssl::AlpnError::NOACK)
    });

    let mut connector = boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls())?;
    connector.set_verify(boring::ssl::SslVerifyMode::NONE);
    connector.set_alpn_protos(b"\x02h2")?;

    Ok((acceptor.build(), connector.build()))
}
