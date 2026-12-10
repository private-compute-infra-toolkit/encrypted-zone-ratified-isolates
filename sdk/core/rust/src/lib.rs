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

mod backend_dependencies;
mod isolate_ez_bridge_client;
mod isolate_server;
pub mod logging;
mod retry;
pub mod rpc_dispatcher;
mod rpc_handler;
pub mod shm_slab_pool;
pub mod telemetry;
pub use logging::setup_logging;
pub use telemetry::grpc_connector;
pub use telemetry::traces;
mod utils;

pub use isolate_ez_bridge_client::IsolateEzBridgeSdkClient;
pub use isolate_server::IsolateRpcServer;
pub use rpc_dispatcher::current_forwarded_control_plane_metadata;
pub use rpc_dispatcher::IsolateRpcService;
pub use rpc_dispatcher::RpcDispatcher;
pub use rpc_handler::ForwardedControlPlaneMetadata;
pub use rpc_handler::RpcHandler;
pub use shm_slab_pool::EzShmSlabPool;

pub use utils::invoke_isolate_stream_to_message_stream;
pub use utils::message_stream_to_invoke_isolate_stream;
pub use utils::message_to_invoke_isolate_response;
pub use utils::payload_bytes_to_invoke_isolate_response;

pub use utils::GrpcClientRequestStream;
pub use utils::GrpcRequestStream;
pub use utils::GrpcResponseStream;
pub use utils::InvokeIsolateRequestStream;
pub use utils::InvokeIsolateResponseStream;
pub use utils::PeekableInvokeIsolateRequestStream;
pub use utils::PinBoxGrpcResponseStream;
pub use utils::PinBoxInvokeIsolateResponseStream;
