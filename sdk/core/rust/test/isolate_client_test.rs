// Copyright 2026 Google LLC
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
//

#![allow(clippy::unwrap_used, clippy::expect_used)]

use anyhow::Context;
use enforcer_proto::data_scope_proto::enforcer::v1::DataScopeType;
use enforcer_proto::enforcer::v1::isolate_ez_bridge_server::IsolateEzBridgeServer;
use enforcer_proto::enforcer::v1::{
    ControlPlaneMetadata, EzPayloadIsolateScope, InvokeEzRequest, IsolateDataScope, IsolateState,
};
use once_cell::sync::Lazy;
use payload_proto::enforcer::v1::{
    ez_hybrid_payload::DeliveryMethod, EzHybridPayload, EzPayloadData,
};
use prost::Message;

use rust_core::{IsolateEzBridgeSdkClient, RpcHandler};
use std::env;
use std::error::Error;
use std::path::Path;
use std::sync::Arc;
use test_message_proto::test_message::TestMessage;
use test_utils::{MockIsolateEzBridgeServer, NotifyStateBehavior, TestShmSlabPools};
use tokio::fs::{create_dir_all, remove_file, try_exists};
use tokio::net::UnixListener;
use tokio::sync::mpsc::channel;
use tokio::sync::mpsc::Sender;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnixListenerStream;
use tokio_stream::{self as stream, StreamExt};
use tonic::transport::Server;
use tonic::{Code, Request, Status};

const EXPECTED_NOTIFY_STATE_MAX_ATTEMPTS: usize = 5;
const TRANSIENT_UNAVAILABLE_FAILURES: usize = 2;

static CLIENT_UDS_PATH: Lazy<String> =
    Lazy::new(|| env::var("CLIENT_UDS_PATH").expect("Required env var"));

struct TestHarness {
    client: Arc<IsolateEzBridgeSdkClient>,
    mock_enforcer_server: MockIsolateEzBridgeServer,
    mock_enforcer_handle: Option<JoinHandle<Result<(), anyhow::Error>>>,
    mock_enforcer_shutdown_tx: Sender<()>,
}

impl TestHarness {
    async fn start() -> Result<Self, Box<dyn Error>> {
        rust_core::setup_logging("isolate_client_test", true);
        // Spawn the mock enforcer in a separate thread.
        let socket_path = Path::new(CLIENT_UDS_PATH.as_str());
        // Clean up any old socket file that might exist.
        if let Some(parent) = socket_path.parent() {
            create_dir_all(parent).await.map_err(|e| {
                anyhow::anyhow!("Failed to create parent dir {}: {}", parent.display(), e)
            })?;
        }
        // Clean up any old socket/FIFO files that might exist.
        if try_exists(socket_path).await? {
            remove_file(socket_path).await.context("Failed to remove file")?;
        }

        let uds = UnixListener::bind(socket_path).expect("Failed to bind to socket path");
        let uds_stream = UnixListenerStream::new(uds);

        let (mock_enforcer_shutdown_tx, mut mock_enforcer_shutdown_rx) = channel(1);
        let mock_enforcer_server = MockIsolateEzBridgeServer::default();
        let mock_enforcer_clone = mock_enforcer_server.clone();
        let mock_enforcer_handle = tokio::spawn(async move {
            let mock_enforcer_server = IsolateEzBridgeServer::new(mock_enforcer_clone);
            Server::builder()
                .add_service(mock_enforcer_server)
                .serve_with_incoming_shutdown(uds_stream, async move {
                    mock_enforcer_shutdown_rx.recv().await;
                })
                .await
                .context("Failed to start mock enforcer")
        });

        Ok(Self {
            client: Arc::new(IsolateEzBridgeSdkClient::new().await?),
            mock_enforcer_server,
            mock_enforcer_handle: Some(mock_enforcer_handle),
            mock_enforcer_shutdown_tx,
        })
    }

    async fn stop(mut self) -> Result<(), Box<dyn Error>> {
        self.mock_enforcer_shutdown_tx.send(()).await.context("Failed to send shutdown signal")?;
        if let Some(handle) = self.mock_enforcer_handle.take() {
            handle
                .await
                .context("Failed to wait for mock enforcer to shut down")?
                .context("Mock enforcer failed")?;
        }
        Ok(())
    }
}

#[tokio::test]
async fn test_isolate_client_unary() {
    let harness = TestHarness::start().await.expect("Test harness should start");

    let response = harness
        .client
        .invoke_ez(InvokeEzRequest {
            control_plane_metadata: Some(ControlPlaneMetadata {
                ipc_message_id: 1234,
                destination_ez_instance_id: "test_instance_id".to_string(),
                destination_method_name: "test_method_name".to_string(),
                destination_operator_domain: "test_operator_domain".to_string(),
                destination_service_name: "test_service_name".to_string(),
                requester_is_local: true,
                ..Default::default()
            }),
            isolate_request_payload: Some(EzHybridPayload {
                delivery_method: Some(DeliveryMethod::InlineData(EzPayloadData {
                    datagrams: vec![b"test_payload".to_vec()],
                })),
            }),
            isolate_request_iscope: Some(EzPayloadIsolateScope {
                datagram_iscopes: vec![IsolateDataScope {
                    scope_type: DataScopeType::UserPrivate as i32,
                    ..Default::default()
                }],
            }),
        })
        .await
        .expect("Failed to invoke isolate");

    let response_control_plane_metadata = response.control_plane_metadata.unwrap();
    assert_eq!(response_control_plane_metadata.ipc_message_id, 1234);
    assert_eq!(response_control_plane_metadata.destination_ez_instance_id, "mock_instance_id");
    assert_eq!(response_control_plane_metadata.destination_method_name, "mock_method_name");
    assert_eq!(response_control_plane_metadata.destination_operator_domain, "mock_operator_domain");
    assert_eq!(response_control_plane_metadata.destination_service_name, "mock_service_name");
    assert!(response_control_plane_metadata.responder_is_local);
    let DeliveryMethod::InlineData(output_data) =
        response.ez_response_payload.unwrap().delivery_method.unwrap()
    else {
        panic!("Expected InlineData");
    };
    assert_eq!(output_data.datagrams, vec![b"test_payload".to_vec()]);

    assert_eq!(harness.mock_enforcer_server.unary_call_count(), 1);
    assert_eq!(harness.mock_enforcer_server.stream_call_count(), 0);
    assert_eq!(harness.mock_enforcer_server.stream_message_count(), 0);

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_isolate_client_stream() {
    let harness = TestHarness::start().await.expect("Test harness should start");

    let stream_request = InvokeEzRequest {
        control_plane_metadata: Some(ControlPlaneMetadata {
            ipc_message_id: 1230,
            destination_ez_instance_id: "test_instance_id".to_string(),
            destination_method_name: "test_method_name".to_string(),
            destination_operator_domain: "test_operator_domain".to_string(),
            destination_service_name: "test_service_name".to_string(),
            requester_is_local: true,
            ..Default::default()
        }),
        isolate_request_payload: Some(EzHybridPayload {
            delivery_method: Some(DeliveryMethod::InlineData(EzPayloadData {
                datagrams: vec![b"test_payload".to_vec()],
            })),
        }),
        isolate_request_iscope: Some(EzPayloadIsolateScope {
            datagram_iscopes: vec![IsolateDataScope {
                scope_type: DataScopeType::UserPrivate as i32,
                ..Default::default()
            }],
        }),
    };

    let requests = vec![stream_request.clone(); 5];
    let input_stream = stream::iter(requests);

    let mut response_stream = harness
        .client
        .stream_invoke_ez(input_stream)
        .await
        .expect("Failed to stream invoke isolate");

    let mut responses = Vec::new();
    while let Some(response) = response_stream.next().await {
        responses.push(response.expect("Failed to get response"));
    }

    assert_eq!(responses.len(), 5);
    assert_eq!(harness.mock_enforcer_server.unary_call_count(), 0);
    assert_eq!(harness.mock_enforcer_server.stream_call_count(), 1);
    assert_eq!(harness.mock_enforcer_server.stream_message_count(), 5);

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_isolate_client_notify_state() {
    let harness = TestHarness::start().await.expect("Test harness should start");

    harness
        .client
        .new_isolate_state(IsolateState::Ready)
        .await
        .expect("Failed to notify isolate state");
    let last_known_state = harness.mock_enforcer_server.last_known_state().await;
    assert_eq!(last_known_state, Some(IsolateState::Ready as i32));

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_isolate_client_notify_state_behavior() {
    let harness = TestHarness::start().await.expect("Test harness should start");

    harness
        .client
        .new_isolate_state(IsolateState::Retiring)
        .await
        .expect("Failed to notify Retiring state");
    assert_eq!(
        harness.mock_enforcer_server.last_known_state().await,
        Some(IsolateState::Retiring as i32)
    );

    harness.mock_enforcer_server.reset_notify_state_call_count();
    harness
        .mock_enforcer_server
        .set_notify_state_behavior(NotifyStateBehavior::StreamError(Status::aborted(
            "Failed to update isolate state",
        )))
        .await;
    let err = harness
        .client
        .new_isolate_state(IsolateState::Ready)
        .await
        .expect_err("Expected stream error from Enforcer");
    assert_eq!(err.code(), Code::Aborted);
    assert_eq!(err.message(), "Failed to update isolate state");
    assert_eq!(harness.mock_enforcer_server.notify_state_call_count(), 1);
    assert_eq!(
        harness.mock_enforcer_server.last_known_state().await,
        Some(IsolateState::Retiring as i32)
    );

    harness.mock_enforcer_server.reset_notify_state_call_count();
    harness
        .mock_enforcer_server
        .set_notify_state_behavior(NotifyStateBehavior::CloseWithoutAck)
        .await;
    let err = harness
        .client
        .new_isolate_state(IsolateState::Ready)
        .await
        .expect_err("Expected error when Enforcer closes stream without ack");
    assert_eq!(err.code(), Code::Internal);
    assert_eq!(
        err.message(),
        "IsolateEzBridge closed NotifyIsolateState stream without acknowledging state"
    );
    assert_eq!(harness.mock_enforcer_server.notify_state_call_count(), 1);
    assert_eq!(
        harness.mock_enforcer_server.last_known_state().await,
        Some(IsolateState::Retiring as i32)
    );

    harness.mock_enforcer_server.reset_notify_state_call_count();
    harness
        .mock_enforcer_server
        .set_notify_state_behavior(NotifyStateBehavior::FailTimes {
            remaining: TRANSIENT_UNAVAILABLE_FAILURES,
            status: Status::unavailable("Isolate not registered"),
        })
        .await;
    harness
        .client
        .new_isolate_state(IsolateState::Ready)
        .await
        .expect("NotifyIsolateState should retry UNAVAILABLE and succeed");
    assert_eq!(
        harness.mock_enforcer_server.notify_state_call_count(),
        TRANSIENT_UNAVAILABLE_FAILURES + 1
    );
    assert_eq!(
        harness.mock_enforcer_server.last_known_state().await,
        Some(IsolateState::Ready as i32)
    );

    harness.mock_enforcer_server.reset_notify_state_call_count();
    harness
        .mock_enforcer_server
        .set_notify_state_behavior(NotifyStateBehavior::StreamError(Status::unavailable(
            "Isolate still unregistered",
        )))
        .await;
    let err = harness
        .client
        .new_isolate_state(IsolateState::Retiring)
        .await
        .expect_err("Expected UNAVAILABLE error after exhausting retries");
    assert_eq!(err.code(), Code::Unavailable);
    assert_eq!(err.message(), "Isolate still unregistered");
    assert_eq!(
        harness.mock_enforcer_server.notify_state_call_count(),
        EXPECTED_NOTIFY_STATE_MAX_ATTEMPTS
    );
    assert_eq!(
        harness.mock_enforcer_server.last_known_state().await,
        Some(IsolateState::Ready as i32)
    );

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_rpc_handler_unary() {
    let harness = TestHarness::start().await.expect("Test harness should start");

    let rpc_handler = RpcHandler::new(
        harness.client.clone(),
        "test_operator_domain".to_string(),
        "test_service_name".to_string(),
        DataScopeType::UserPrivate,
    );
    let response = rpc_handler
        .isolate_rpc_call::<TestMessage, TestMessage>(
            "test_method",
            TestMessage { field1: "test1".to_string(), field2: "test2".to_string() },
        )
        .await
        .expect("Failed to invoke rpc call");

    assert_eq!(response, TestMessage { field1: "test1".to_string(), field2: "test2".to_string() });

    assert_eq!(harness.mock_enforcer_server.unary_call_count(), 1);
    assert_eq!(harness.mock_enforcer_server.stream_call_count(), 0);
    assert_eq!(harness.mock_enforcer_server.stream_message_count(), 0);

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_rpc_handler_unary_vec() {
    let harness = TestHarness::start().await.expect("Test harness should start");

    let rpc_handler = RpcHandler::new(
        harness.client.clone(),
        "test_operator_domain".to_string(),
        "test_service_name".to_string(),
        DataScopeType::UserPrivate,
    );
    let response = rpc_handler
        .isolate_rpc_call_vec("test_method", vec![3, 1, 4, 1, 5, 9])
        .await
        .expect("Failed to invoke rpc call");

    assert_eq!(response, vec![3, 1, 4, 1, 5, 9]);

    assert_eq!(harness.mock_enforcer_server.unary_call_count(), 1);
    assert_eq!(harness.mock_enforcer_server.stream_call_count(), 0);
    assert_eq!(harness.mock_enforcer_server.stream_message_count(), 0);

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_rpc_handler_stream() {
    let harness = TestHarness::start().await.expect("Test harness should start");

    let rpc_handler = RpcHandler::new(
        harness.client.clone(),
        "test_operator_domain".to_string(),
        "test_service_name".to_string(),
        DataScopeType::UserPrivate,
    );

    let stream_test_request =
        TestMessage { field1: "test1".to_string(), field2: "test2".to_string() };
    let request_stream = tokio_stream::iter(vec![stream_test_request.clone(); 5]);

    let mut response_stream = rpc_handler
        .stream_isolate_rpc_call::<TestMessage, TestMessage>(
            "test_method",
            Request::new(request_stream),
        )
        .await
        .expect("Failed to invoke rpc stream call")
        .into_inner();

    let mut responses = Vec::new();
    while let Some(response) = response_stream.next().await {
        responses.push(response.expect("Failed to get response"));
    }

    assert_eq!(responses.len(), 5);
    assert_eq!(harness.mock_enforcer_server.unary_call_count(), 0);
    assert_eq!(harness.mock_enforcer_server.stream_call_count(), 1);
    assert_eq!(harness.mock_enforcer_server.stream_message_count(), 5);

    assert_eq!(
        responses[0],
        TestMessage { field1: "test1".to_string(), field2: "test2".to_string() }
    );

    harness.stop().await.expect("Test harness should stop");
}

/// Tests the round-trip shared memory capability of the RpcHandler:
/// 1. Outbound Request: Verifies that when a unary request payload exceeds the threshold,
///    the RpcHandler writes it to the `/isolate-writes` shared memory pool and sends
///    a `ShmData` delivery method in the `InvokeEzRequest`.
/// 2. Inbound Response: Verifies that when the enforcer mock responds with a `ShmData`
///    delivery method, the RpcHandler successfully reads and decodes the response payload
///    from the `/enforcer-writes` shared memory pool.
#[tokio::test]
async fn test_rpc_handler_unary_with_shm() {
    let dir = tempfile::tempdir().unwrap();
    let shm_pools = TestShmSlabPools::new(dir.path(), 4, 1024);
    std::env::set_var("EZ_SHM_PAYLOAD_THRESHOLD", "0");

    let harness = TestHarness::start().await.expect("Test harness should start");
    harness.mock_enforcer_server.set_force_shm_response(true).await;

    let rpc_handler = RpcHandler::new(
        harness.client.clone(),
        "test_operator_domain".to_string(),
        "test_service_name".to_string(),
        DataScopeType::UserPrivate,
    );

    let payload = TestMessage {
        field1: "test_payload_large_exceeding_shm_threshold_test".to_string(),
        field2: "".to_string(),
    };

    let _response = rpc_handler
        .isolate_rpc_call::<TestMessage, TestMessage>("test_method", payload)
        .await
        .expect("Failed to invoke rpc call");

    let received_request = harness
        .mock_enforcer_server
        .last_received_request()
        .await
        .expect("Mock server should have captured the request");

    let delivery_method = received_request
        .isolate_request_payload
        .as_ref()
        .and_then(|p| p.delivery_method.as_ref())
        .expect("Should have request payload delivery method");

    let DeliveryMethod::ShmData(shm_data) = delivery_method else {
        panic!("Expected ShmData request payload");
    };

    let read_bytes = shm_pools.isolate_pool.read_from_pool(&shm_data.slots).unwrap();
    let decoded_message = TestMessage::decode(read_bytes.as_slice()).unwrap();
    assert_eq!(decoded_message.field1, "test_payload_large_exceeding_shm_threshold_test");

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_rpc_handler_unary_with_shm_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let shm_pools = TestShmSlabPools::new(dir.path(), 4, 1024);
    std::env::set_var("EZ_SHM_PAYLOAD_THRESHOLD", "0");

    let harness = TestHarness::start().await.expect("Test harness should start");

    let rpc_handler = RpcHandler::new(
        harness.client.clone(),
        "test_operator_domain".to_string(),
        "test_service_name".to_string(),
        DataScopeType::UserPrivate,
    );

    // Allocate all 64 slots in the isolate writes pool to force write_to_enforcer to fail!
    for _ in 0..64 {
        shm_pools.isolate_pool.write_to_pool(b"dummy").await.unwrap();
    }

    let payload = TestMessage {
        field1: "test_payload_fallback_to_inline_when_shm_full_test".to_string(),
        field2: "".to_string(),
    };

    let _response = rpc_handler
        .isolate_rpc_call::<TestMessage, TestMessage>("test_method", payload)
        .await
        .expect("Failed to invoke rpc call");

    let received_request = harness
        .mock_enforcer_server
        .last_received_request()
        .await
        .expect("Mock server should have captured the request");

    let delivery_method = received_request
        .isolate_request_payload
        .as_ref()
        .and_then(|p| p.delivery_method.as_ref())
        .expect("Should have request payload delivery method");

    let DeliveryMethod::InlineData(inline_data) = delivery_method else {
        panic!("Expected InlineData request payload due to UDS fallback");
    };

    let decoded_message = TestMessage::decode(inline_data.datagrams[0].as_slice()).unwrap();
    assert_eq!(decoded_message.field1, "test_payload_fallback_to_inline_when_shm_full_test");

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_rpc_handler_stream_with_shm() {
    let dir = tempfile::tempdir().unwrap();
    let enforcer_path = dir.path().join("enforcer_writes").to_string_lossy().to_string();
    let isolate_path = dir.path().join("isolate_writes").to_string_lossy().to_string();

    let _enforcer_pool_creator =
        rust_core::shm_slab_pool::ShmSlabPool::new(rust_core::shm_slab_pool::ShmSlabPoolOptions {
            file_name: enforcer_path.clone(),
            number_of_slots: 4,
            slot_size: 1024,
            writer: true,
            create: true,
        })
        .unwrap();

    let _isolate_pool_creator =
        rust_core::shm_slab_pool::ShmSlabPool::new(rust_core::shm_slab_pool::ShmSlabPoolOptions {
            file_name: isolate_path.clone(),
            number_of_slots: 4,
            slot_size: 1024,
            writer: true,
            create: true,
        })
        .unwrap();

    std::env::set_var("EZ_SHM_NUM_SLOTS", "4");
    std::env::set_var("EZ_SHM_SLOT_SIZE", "1024");
    std::env::set_var("EZ_SHM_ENFORCER_WRITES_PATH", &enforcer_path);
    std::env::set_var("EZ_SHM_ISOLATE_WRITES_PATH", &isolate_path);
    std::env::set_var("EZ_SHM_THRESHOLD", "10");

    let harness = TestHarness::start().await.expect("Test harness should start");
    harness.mock_enforcer_server.set_force_shm_response(true).await;

    let rpc_handler = RpcHandler::new(
        harness.client.clone(),
        "test_operator_domain".to_string(),
        "test_service_name".to_string(),
        DataScopeType::UserPrivate,
    );

    let stream_test_request = TestMessage {
        field1: "test_payload_large_exceeding_shm_threshold_stream_test".to_string(),
        field2: "".to_string(),
    };
    let request_stream = tokio_stream::iter(vec![stream_test_request.clone(); 5]);

    let mut response_stream = rpc_handler
        .stream_isolate_rpc_call::<TestMessage, TestMessage>(
            "test_method",
            Request::new(request_stream),
        )
        .await
        .expect("Failed to invoke rpc stream call")
        .into_inner();

    let mut responses = Vec::new();
    while let Some(response) = response_stream.next().await {
        responses.push(response.expect("Failed to get response"));
    }

    assert_eq!(responses.len(), 5);
    for resp in responses {
        assert_eq!(resp.field1, "test_payload_large_exceeding_shm_threshold_stream_test");
    }

    harness.stop().await.expect("Test harness should stop");

    std::env::remove_var("EZ_SHM_NUM_SLOTS");
    std::env::remove_var("EZ_SHM_SLOT_SIZE");
    std::env::remove_var("EZ_SHM_ENFORCER_WRITES_PATH");
    std::env::remove_var("EZ_SHM_ISOLATE_WRITES_PATH");
    std::env::remove_var("EZ_SHM_THRESHOLD");
}

#[tokio::test]
async fn test_rpc_handler_stream_vec() {
    let harness = TestHarness::start().await.expect("Test harness should start");

    let rpc_handler = RpcHandler::new(
        harness.client.clone(),
        "test_operator_domain".to_string(),
        "test_service_name".to_string(),
        DataScopeType::UserPrivate,
    );

    let request_stream = tokio_stream::iter(vec![vec![1, 2, 3], vec![4, 5, 6], vec![7, 8, 9]]);

    let mut response_stream = rpc_handler
        .stream_isolate_rpc_call_vec("test_method", Request::new(request_stream))
        .await
        .expect("Failed to invoke rpc stream vec call")
        .into_inner();

    let mut responses = Vec::new();
    while let Some(response) = response_stream.next().await {
        responses.push(response.expect("Failed to get response"));
    }

    assert_eq!(responses.len(), 3);
    assert_eq!(responses[0], vec![1, 2, 3]);
    assert_eq!(responses[1], vec![4, 5, 6]);
    assert_eq!(responses[2], vec![7, 8, 9]);

    assert_eq!(harness.mock_enforcer_server.unary_call_count(), 0);
    assert_eq!(harness.mock_enforcer_server.stream_call_count(), 1);
    assert_eq!(harness.mock_enforcer_server.stream_message_count(), 3);

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_rpc_handler_propagates_request_metadata_and_extensions() {
    let harness = TestHarness::start().await.expect("Test harness should start");

    let rpc_handler = RpcHandler::new(
        harness.client.clone(),
        "test_operator_domain".to_string(),
        "test_service_name".to_string(),
        DataScopeType::UserPrivate,
    );

    let mut expected_metadata = std::collections::HashMap::new();
    expected_metadata.insert("X-Geo-Location".to_string(), b"US".to_vec());
    let expected_extensions = b"serialized_http_header_context".to_vec();
    let forwarded_meta = rust_core::ForwardedControlPlaneMetadata {
        request_metadata: expected_metadata.clone(),
        extensions: expected_extensions.clone(),
    };

    // 1. Unary RPC propagation
    let mut unary_req =
        Request::new(TestMessage { field1: "unary_meta".to_string(), field2: "test".to_string() });
    unary_req.extensions_mut().insert(forwarded_meta.clone());

    let _ = rpc_handler
        .isolate_rpc_call::<TestMessage, TestMessage>("test_method", unary_req)
        .await
        .expect("Unary call with forwarded metadata should succeed");

    let received_unary = harness
        .mock_enforcer_server
        .last_received_request()
        .await
        .expect("Mock server should have captured unary request");
    let unary_cp_meta = received_unary
        .control_plane_metadata
        .expect("ControlPlaneMetadata should be present on unary request");
    assert_eq!(unary_cp_meta.request_metadata, expected_metadata);
    assert_eq!(unary_cp_meta.extensions, expected_extensions);

    // 2. Streaming RPC propagation
    let stream_msg = TestMessage { field1: "stream_meta".to_string(), field2: "test".to_string() };
    let mut stream_req = Request::new(tokio_stream::iter(vec![stream_msg]));
    stream_req.extensions_mut().insert(forwarded_meta);

    let mut response_stream = rpc_handler
        .stream_isolate_rpc_call::<TestMessage, TestMessage>("test_method", stream_req)
        .await
        .expect("Streaming call with forwarded metadata should succeed")
        .into_inner();
    while let Some(resp) = response_stream.next().await {
        resp.expect("Stream response should succeed");
    }

    let received_stream = harness
        .mock_enforcer_server
        .last_received_request()
        .await
        .expect("Mock server should have captured stream request");
    let stream_cp_meta = received_stream
        .control_plane_metadata
        .expect("ControlPlaneMetadata should be present on stream request");
    assert_eq!(stream_cp_meta.request_metadata, expected_metadata);
    assert_eq!(stream_cp_meta.extensions, expected_extensions);

    harness.stop().await.expect("Test harness should stop");
}

struct ScopedEnvVar {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

impl ScopedEnvVar {
    fn set(key: &'static str, value: &str) -> Self {
        let previous = env::var_os(key);
        env::set_var(key, value);
        Self { key, previous }
    }

    fn unset(key: &'static str) -> Self {
        let previous = env::var_os(key);
        env::remove_var(key);
        Self { key, previous }
    }
}

impl Drop for ScopedEnvVar {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => env::set_var(self.key, value),
            None => env::remove_var(self.key),
        }
    }
}

async fn call_unary_and_capture_metadata(
    harness: &TestHarness,
    target: &str,
    service: &str,
    method: &str,
) -> Result<ControlPlaneMetadata, Status> {
    let handler = RpcHandler::new(
        harness.client.clone(),
        target.to_string(),
        service.to_string(),
        DataScopeType::UserPrivate,
    );
    let _ = handler
        .isolate_rpc_call::<TestMessage, TestMessage>(
            method,
            TestMessage { field1: "k".to_string(), field2: "v".to_string() },
        )
        .await?;
    Ok(harness
        .mock_enforcer_server
        .last_received_request()
        .await
        .expect("Mock server should capture request")
        .control_plane_metadata
        .expect("ControlPlaneMetadata should be present"))
}

#[tokio::test]
async fn test_manifest_v2_unary_internal_route() {
    let _v2 = ScopedEnvVar::set("EZ_USE_MANIFEST_V2", "true");
    let _deps = ScopedEnvVar::set(
        "EZ_BACKEND_DEPENDENCIES",
        r#"ez_backend_dependencies:[{publisher_id:"backend_pub",isolate_name:"backend_iso",service_name:"test_service",method_name:"unary",route_type:ROUTE_TYPE_INTERNAL}]"#,
    );
    let harness = TestHarness::start().await.expect("Test harness should start");

    let meta = call_unary_and_capture_metadata(&harness, "backend_iso", "test_service", "unary")
        .await
        .expect("Internal unary call should succeed");
    assert_eq!(meta.destination_operator_domain, "");
    assert_eq!(meta.destination_isolate_name, "backend_iso");
    assert_eq!(meta.destination_publisher_id, "backend_pub");

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_manifest_v2_streaming_internal_route() {
    let _v2 = ScopedEnvVar::set("EZ_USE_MANIFEST_V2", "true");
    let _deps = ScopedEnvVar::set(
        "EZ_BACKEND_DEPENDENCIES",
        r#"ez_backend_dependencies:[{publisher_id:"backend_pub",isolate_name:"backend_iso",service_name:"test_service",method_name:"stream",route_type:ROUTE_TYPE_INTERNAL}]"#,
    );
    let harness = TestHarness::start().await.expect("Test harness should start");

    let handler = RpcHandler::new(
        harness.client.clone(),
        "backend_iso".to_string(),
        "test_service".to_string(),
        DataScopeType::UserPrivate,
    );
    let req = Request::new(tokio_stream::iter(vec![TestMessage {
        field1: "k".to_string(),
        field2: "v".to_string(),
    }]));
    let mut responses = handler
        .stream_isolate_rpc_call::<TestMessage, TestMessage>("stream", req)
        .await
        .expect("Internal stream call should succeed")
        .into_inner();
    while let Some(resp) = responses.next().await {
        resp.expect("Stream response should succeed");
    }

    let meta = harness
        .mock_enforcer_server
        .last_received_request()
        .await
        .expect("Mock server should capture stream request")
        .control_plane_metadata
        .expect("ControlPlaneMetadata should be present");
    assert_eq!(meta.destination_operator_domain, "");
    assert_eq!(meta.destination_isolate_name, "backend_iso");
    assert_eq!(meta.destination_publisher_id, "backend_pub");

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_manifest_v2_remote_route() {
    let _v2 = ScopedEnvVar::set("EZ_USE_MANIFEST_V2", "true");
    let _deps = ScopedEnvVar::set(
        "EZ_BACKEND_DEPENDENCIES",
        r#"ez_backend_dependencies:[{operator_domain:"peer_domain",publisher_id:"remote_pub",isolate_name:"remote_iso",service_name:"remote_service",method_name:"call",route_type:ROUTE_TYPE_REMOTE}]"#,
    );
    let harness = TestHarness::start().await.expect("Test harness should start");

    let meta = call_unary_and_capture_metadata(&harness, "remote_iso", "remote_service", "call")
        .await
        .expect("Remote call should succeed");
    assert_eq!(meta.destination_operator_domain, "peer_domain");
    assert_eq!(meta.destination_isolate_name, "remote_iso");
    assert_eq!(meta.destination_publisher_id, "remote_pub");

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_manifest_v2_external_route() {
    let _v2 = ScopedEnvVar::set("EZ_USE_MANIFEST_V2", "true");
    let _deps = ScopedEnvVar::set(
        "EZ_BACKEND_DEPENDENCIES",
        r#"ez_backend_dependencies:[{operator_domain:"external_domain",service_name:"external_service",method_name:"call",route_type:ROUTE_TYPE_EXTERNAL}]"#,
    );
    let harness = TestHarness::start().await.expect("Test harness should start");

    let meta =
        call_unary_and_capture_metadata(&harness, "external_domain", "external_service", "call")
            .await
            .expect("External call should succeed");
    assert_eq!(meta.destination_operator_domain, "external_domain");
    assert_eq!(meta.destination_isolate_name, "");
    assert_eq!(meta.destination_publisher_id, "");

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_manifest_v2_empty_service_name_is_skipped() {
    let _v2 = ScopedEnvVar::set("EZ_USE_MANIFEST_V2", "true");
    let _deps = ScopedEnvVar::set(
        "EZ_BACKEND_DEPENDENCIES",
        r#"ez_backend_dependencies:[{operator_domain:"thick/avs-proxy",service_name:"",method_name:"",route_type:ROUTE_TYPE_EXTERNAL}]"#,
    );
    let harness = TestHarness::start().await.expect("Test harness should start");

    let err = call_unary_and_capture_metadata(&harness, "thick/avs-proxy", "", "")
        .await
        .expect_err("Empty service_name entry should not be indexed");
    assert_eq!(err.code(), Code::FailedPrecondition);

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_manifest_v2_duplicate_service_uses_first_entry() {
    let _v2 = ScopedEnvVar::set("EZ_USE_MANIFEST_V2", "true");
    let _deps = ScopedEnvVar::set(
        "EZ_BACKEND_DEPENDENCIES",
        r#"ez_backend_dependencies:[
            {publisher_id:"pub_a",isolate_name:"iso_a",service_name:"shared_service",method_name:"m1",route_type:ROUTE_TYPE_INTERNAL},
            {publisher_id:"pub_b",isolate_name:"iso_b",service_name:"shared_service",method_name:"m2",route_type:ROUTE_TYPE_INTERNAL}
        ]"#,
    );
    let harness = TestHarness::start().await.expect("Test harness should start");

    let meta = call_unary_and_capture_metadata(&harness, "EZ_Trusted", "shared_service", "m1")
        .await
        .expect("Call should resolve to first entry for service_name");
    assert_eq!(meta.destination_isolate_name, "iso_a");
    assert_eq!(meta.destination_publisher_id, "pub_a");

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_manifest_v2_undeclared_unary_fails_precondition() {
    let _v2 = ScopedEnvVar::set("EZ_USE_MANIFEST_V2", "true");
    let _deps = ScopedEnvVar::set(
        "EZ_BACKEND_DEPENDENCIES",
        r#"ez_backend_dependencies:[{publisher_id:"pub_a",isolate_name:"iso_a",service_name:"declared_service",method_name:"call",route_type:ROUTE_TYPE_INTERNAL}]"#,
    );
    let harness = TestHarness::start().await.expect("Test harness should start");

    let err =
        call_unary_and_capture_metadata(&harness, "unknown_iso", "undeclared_service", "call")
            .await
            .expect_err("Undeclared unary call should fail");
    assert_eq!(err.code(), Code::FailedPrecondition);

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_manifest_v2_undeclared_stream_fails_precondition() {
    let _v2 = ScopedEnvVar::set("EZ_USE_MANIFEST_V2", "true");
    let _deps = ScopedEnvVar::set(
        "EZ_BACKEND_DEPENDENCIES",
        r#"ez_backend_dependencies:[{publisher_id:"pub_a",isolate_name:"iso_a",service_name:"declared_service",method_name:"call",route_type:ROUTE_TYPE_INTERNAL}]"#,
    );
    let harness = TestHarness::start().await.expect("Test harness should start");

    let handler = RpcHandler::new(
        harness.client.clone(),
        "unknown_iso".to_string(),
        "undeclared_service".to_string(),
        DataScopeType::UserPrivate,
    );
    let req = Request::new(tokio_stream::iter(vec![TestMessage {
        field1: "k".to_string(),
        field2: "v".to_string(),
    }]));
    let err = handler
        .stream_isolate_rpc_call::<TestMessage, TestMessage>("call", req)
        .await
        .err()
        .expect("Undeclared stream call should fail");
    assert_eq!(err.code(), Code::FailedPrecondition);

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_manifest_v2_unset_deps_fails_precondition() {
    let _v2 = ScopedEnvVar::set("EZ_USE_MANIFEST_V2", "true");
    let _deps = ScopedEnvVar::unset("EZ_BACKEND_DEPENDENCIES");
    let harness = TestHarness::start().await.expect("Test harness should start");

    let err = call_unary_and_capture_metadata(&harness, "backend_iso", "test_service", "call")
        .await
        .expect_err("Call without declared dependencies should fail");
    assert_eq!(err.code(), Code::FailedPrecondition);

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_manifest_v2_invalid_deps_textproto_fails_init() {
    let _v2 = ScopedEnvVar::set("EZ_USE_MANIFEST_V2", "true");
    let _deps = ScopedEnvVar::set("EZ_BACKEND_DEPENDENCIES", "not { valid textproto");

    let err = IsolateEzBridgeSdkClient::new()
        .await
        .expect_err("Malformed EZ_BACKEND_DEPENDENCIES should fail client init");
    assert!(
        err.to_string().contains("EZ_BACKEND_DEPENDENCIES"),
        "expected EZ_BACKEND_DEPENDENCIES parse error, got: {err:#}"
    );
}

#[tokio::test]
async fn test_manifest_v2_disabled_preserves_v1_routing() {
    let _v2 = ScopedEnvVar::set("EZ_USE_MANIFEST_V2", "false");
    let _deps = ScopedEnvVar::set("EZ_BACKEND_DEPENDENCIES", "not { valid textproto");
    let harness = TestHarness::start().await.expect("Test harness should start");

    let meta = call_unary_and_capture_metadata(&harness, "v1_domain", "test_service", "call")
        .await
        .expect("Manifest v1 call should succeed");
    assert_eq!(meta.destination_operator_domain, "v1_domain");
    assert_eq!(meta.destination_isolate_name, "");
    assert_eq!(meta.destination_publisher_id, "");

    harness.stop().await.expect("Test harness should stop");
}

struct ChainingIsolateRpcService {
    rpc_handler: RpcHandler,
    barrier: Option<Arc<tokio::sync::Barrier>>,
}

#[tonic::async_trait]
impl rust_core::IsolateRpcService for ChainingIsolateRpcService {
    async fn unary_rpc_handler(
        &self,
        method_name: &str,
        request_bytes: &[u8],
        shm_pool: Option<&rust_core::EzShmSlabPool>,
    ) -> Result<enforcer_proto::enforcer::v1::InvokeIsolateResponse, tonic::Status> {
        if let Some(barrier) = &self.barrier {
            barrier.wait().await;
        }
        let response_bytes = match method_name {
            "chain_typed" => {
                let req_msg = TestMessage::decode(request_bytes)
                    .map_err(|e| tonic::Status::invalid_argument(e.to_string()))?;
                // Construct a fresh Request::new(req_msg) without manual extension insertion;
                // RpcHandler should fall back to task-local CURRENT_FORWARDED_METADATA.
                let resp_msg = self
                    .rpc_handler
                    .isolate_rpc_call::<TestMessage, TestMessage>(
                        "downstream_typed",
                        Request::new(req_msg),
                    )
                    .await?;
                resp_msg.encode_to_vec()
            }
            "chain_vec" => {
                self.rpc_handler
                    .isolate_rpc_call_vec("downstream_vec", Request::new(request_bytes.to_vec()))
                    .await?
            }
            _ => return Err(tonic::Status::unimplemented("Unsupported method")),
        };
        Ok(rust_core::payload_bytes_to_invoke_isolate_response(
            response_bytes,
            DataScopeType::UserPrivate,
            shm_pool,
        )
        .await)
    }

    async fn streaming_rpc_handler(
        &self,
        _method_name: &str,
        _request_stream: Request<rust_core::PeekableInvokeIsolateRequestStream>,
        _shm_pool: Option<rust_core::EzShmSlabPool>,
    ) -> Result<tonic::Response<rust_core::PinBoxInvokeIsolateResponseStream>, tonic::Status> {
        Err(tonic::Status::unimplemented("Streaming not used in this test"))
    }

    fn service_name(&self) -> &str {
        "chaining_service"
    }
}

#[tokio::test]
async fn test_end_to_end_chaining_propagates_task_local_metadata() {
    use enforcer_proto::enforcer::v1::ez_isolate_bridge_server::EzIsolateBridge;
    use enforcer_proto::enforcer::v1::InvokeIsolateRequest;

    let harness = TestHarness::start().await.expect("Test harness should start");

    let rpc_handler = RpcHandler::new(
        harness.client.clone(),
        "downstream_domain".to_string(),
        "downstream_service".to_string(),
        DataScopeType::UserPrivate,
    );
    let chaining_service = Arc::new(ChainingIsolateRpcService { rpc_handler, barrier: None });
    let dispatcher = rust_core::RpcDispatcher::new(chaining_service);

    let mut expected_metadata = std::collections::HashMap::new();
    expected_metadata.insert("X-Geo-Location".to_string(), b"DE".to_vec());
    let expected_extensions = b"chained_http_header_context".to_vec();

    // 1. Chained typed isolate_rpc_call via Request::new(out_msg) without manual extensions
    let payload_bytes =
        TestMessage { field1: "chained_typed".to_string(), field2: "ok".to_string() }
            .encode_to_vec();
    let incoming_typed = InvokeIsolateRequest {
        control_plane_metadata: Some(ControlPlaneMetadata {
            destination_operator_domain: "upstream_domain".to_string(),
            destination_service_name: "chaining_service".to_string(),
            destination_method_name: "chain_typed".to_string(),
            ipc_message_id: 42,
            request_metadata: expected_metadata.clone(),
            extensions: expected_extensions.clone(),
            ..Default::default()
        }),
        isolate_input: Some(EzHybridPayload {
            delivery_method: Some(DeliveryMethod::InlineData(EzPayloadData {
                datagrams: vec![payload_bytes],
            })),
        }),
        ..Default::default()
    };

    dispatcher
        .invoke_isolate(Request::new(incoming_typed))
        .await
        .expect("Chained typed RPC should succeed");

    let captured_typed = harness
        .mock_enforcer_server
        .last_received_request()
        .await
        .expect("Mock enforcer bridge should have captured downstream typed request");
    let typed_cp_meta = captured_typed
        .control_plane_metadata
        .expect("ControlPlaneMetadata should be present on downstream typed request");
    assert_eq!(typed_cp_meta.request_metadata, expected_metadata);
    assert_eq!(typed_cp_meta.extensions, expected_extensions);

    // 2. Chained isolate_rpc_call_vec via Request::new(out_bytes) without manual extensions
    let incoming_vec = InvokeIsolateRequest {
        control_plane_metadata: Some(ControlPlaneMetadata {
            destination_operator_domain: "upstream_domain".to_string(),
            destination_service_name: "chaining_service".to_string(),
            destination_method_name: "chain_vec".to_string(),
            ipc_message_id: 43,
            request_metadata: expected_metadata.clone(),
            extensions: expected_extensions.clone(),
            ..Default::default()
        }),
        isolate_input: Some(EzHybridPayload {
            delivery_method: Some(DeliveryMethod::InlineData(EzPayloadData {
                datagrams: vec![b"raw_vec_payload".to_vec()],
            })),
        }),
        ..Default::default()
    };

    dispatcher
        .invoke_isolate(Request::new(incoming_vec))
        .await
        .expect("Chained vec RPC should succeed");

    let captured_vec = harness
        .mock_enforcer_server
        .last_received_request()
        .await
        .expect("Mock enforcer bridge should have captured downstream vec request");
    let vec_cp_meta = captured_vec
        .control_plane_metadata
        .expect("ControlPlaneMetadata should be present on downstream vec request");
    assert_eq!(vec_cp_meta.request_metadata, expected_metadata);
    assert_eq!(vec_cp_meta.extensions, expected_extensions);

    harness.stop().await.expect("Test harness should stop");
}

#[tokio::test]
async fn test_concurrent_interleaved_unary_rpcs_preserve_distinct_extensions() {
    use enforcer_proto::enforcer::v1::ez_isolate_bridge_server::EzIsolateBridge;
    use enforcer_proto::enforcer::v1::InvokeIsolateRequest;

    let harness = TestHarness::start().await.expect("Test harness should start");

    let rpc_handler = RpcHandler::new(
        harness.client.clone(),
        "downstream_domain".to_string(),
        "downstream_service".to_string(),
        DataScopeType::UserPrivate,
    );

    let num_tasks = 8usize;
    let barrier = Arc::new(tokio::sync::Barrier::new(num_tasks));
    let chaining_service = Arc::new(ChainingIsolateRpcService {
        rpc_handler: rpc_handler.clone(),
        barrier: Some(barrier),
    });
    let dispatcher = Arc::new(rust_core::RpcDispatcher::new(chaining_service));

    // Spawn concurrent, interleaved unary RPCs through RpcDispatcher -> ChainingIsolateRpcService -> RpcHandler.
    // All tasks synchronize at the barrier inside unary_rpc_handler while their distinct
    // task-local CURRENT_FORWARDED_METADATA scopes are active across .await points.
    let mut handles = Vec::with_capacity(num_tasks);
    for i in 0..num_tasks {
        let dispatcher = dispatcher.clone();
        handles.push(tokio::spawn(async move {
            let mut req_meta = std::collections::HashMap::new();
            req_meta.insert("X-Task-Id".to_string(), format!("meta_{i}").into_bytes());
            let ext = format!("ext_{i}").into_bytes();
            let payload =
                TestMessage { field1: format!("task_{i}"), field2: "concurrent".to_string() }
                    .encode_to_vec();

            let incoming = InvokeIsolateRequest {
                control_plane_metadata: Some(ControlPlaneMetadata {
                    destination_operator_domain: "upstream_domain".to_string(),
                    destination_service_name: "chaining_service".to_string(),
                    destination_method_name: "chain_typed".to_string(),
                    ipc_message_id: (1000 + i) as u64,
                    request_metadata: req_meta,
                    extensions: ext,
                    ..Default::default()
                }),
                isolate_input: Some(EzHybridPayload {
                    delivery_method: Some(DeliveryMethod::InlineData(EzPayloadData {
                        datagrams: vec![payload],
                    })),
                }),
                ..Default::default()
            };

            dispatcher
                .invoke_isolate(Request::new(incoming))
                .await
                .expect("Concurrent chained unary RPC should succeed");
        }));
    }

    for handle in handles {
        handle.await.expect("Task should complete without panicking");
    }

    let captured_requests = harness.mock_enforcer_server.received_requests().await;
    assert_eq!(captured_requests.len(), num_tasks);

    let mut seen_tasks = std::collections::HashSet::new();
    for req in captured_requests {
        let cp_meta = req
            .control_plane_metadata
            .expect("ControlPlaneMetadata should be present on captured request");
        let Some(DeliveryMethod::InlineData(data)) =
            req.isolate_request_payload.and_then(|p| p.delivery_method)
        else {
            panic!("Expected InlineData payload");
        };
        let decoded = TestMessage::decode(data.datagrams[0].as_slice())
            .expect("Payload should decode as TestMessage");
        let task_idx: usize = decoded
            .field1
            .strip_prefix("task_")
            .expect("field1 should start with task_")
            .parse()
            .expect("task index should parse");

        let mut expected_meta = std::collections::HashMap::new();
        expected_meta.insert("X-Task-Id".to_string(), format!("meta_{task_idx}").into_bytes());
        let expected_ext = format!("ext_{task_idx}").into_bytes();

        assert_eq!(cp_meta.request_metadata, expected_meta);
        assert_eq!(cp_meta.extensions, expected_ext);
        assert!(seen_tasks.insert(task_idx), "Duplicate task index {task_idx}");
    }
    assert_eq!(seen_tasks.len(), num_tasks);

    harness.stop().await.expect("Test harness should stop");
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        let path = Path::new(CLIENT_UDS_PATH.as_str());
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir(parent);
        }
    }
}
