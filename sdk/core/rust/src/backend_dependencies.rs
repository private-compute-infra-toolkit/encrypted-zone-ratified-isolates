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

use anyhow::Context;
use manifest_descriptor::MANIFEST_DESCRIPTOR_SET;
use manifest_proto::enforcer::v1::EzBackendDependencies;
use prost_reflect::{DescriptorPool, DynamicMessage};
use std::collections::HashMap;
use std::env;
use tonic::Status;

const USE_MANIFEST_V2_ENV_VAR: &str = "EZ_USE_MANIFEST_V2";
const BACKEND_DEPENDENCIES_ENV_VAR: &str = "EZ_BACKEND_DEPENDENCIES";

/// Destination routing fields written to `ControlPlaneMetadata` for an outbound RPC.
#[derive(Debug, Clone, Default)]
pub(crate) struct IsolateDestination {
    pub(crate) operator_domain: String,
    pub(crate) isolate_name: String,
    pub(crate) publisher_id: String,
}

/// Manifest v2 backend routes keyed by `service_name`, keeping the first declared
/// entry when multiple dependencies share a service name.
// TODO(b/591560022): Index routes by complete keys (isolate_name, labels, or both).
#[derive(Debug, Default)]
pub(crate) struct BackendDependencies {
    routes: HashMap<String, IsolateDestination>,
}

impl BackendDependencies {
    /// Loads Manifest v2 backend dependencies from `EZ_BACKEND_DEPENDENCIES` when
    /// `EZ_USE_MANIFEST_V2` is `"true"`, or returns `Ok(None)` in Manifest v1 mode.
    pub(crate) fn new() -> anyhow::Result<Option<Self>> {
        if env::var(USE_MANIFEST_V2_ENV_VAR).as_deref() != Ok("true") {
            return Ok(None);
        }
        Ok(Some(Self::from_env()?))
    }

    fn from_env() -> anyhow::Result<Self> {
        let textproto = match env::var(BACKEND_DEPENDENCIES_ENV_VAR) {
            Ok(textproto) => textproto,
            // Omitted when no backend dependencies are declared.
            Err(env::VarError::NotPresent) => return Ok(Self::default()),
            Err(err) => return Err(err).context("Failed to read EZ_BACKEND_DEPENDENCIES"),
        };
        let pool = DescriptorPool::decode(MANIFEST_DESCRIPTOR_SET)
            .context("Failed to decode manifest descriptor set")?;
        let descriptor = pool
            .get_message_by_name("enforcer.v1.EzBackendDependencies")
            .context("Missing descriptor for enforcer.v1.EzBackendDependencies")?;
        let dynamic_message = DynamicMessage::parse_text_format(descriptor, &textproto)
            .context("Failed to parse EZ_BACKEND_DEPENDENCIES textproto")?;
        let deps: EzBackendDependencies =
            dynamic_message.transcode_to().context("Failed to decode EZ_BACKEND_DEPENDENCIES")?;
        Ok(Self::from_proto(deps))
    }

    fn from_proto(deps: EzBackendDependencies) -> Self {
        let mut routes: HashMap<String, IsolateDestination> = HashMap::new();
        for dep in deps.ez_backend_dependencies {
            if dep.service_name.is_empty() {
                continue;
            }
            routes.entry(dep.service_name).or_insert(IsolateDestination {
                operator_domain: dep.operator_domain,
                isolate_name: dep.isolate_name,
                publisher_id: dep.publisher_id,
            });
        }
        Self { routes }
    }

    /// Resolves the Manifest v2 destination for `service_name`, returning
    /// `Status::failed_precondition` if no matching dependency was declared.
    pub(crate) fn resolve(&self, service_name: &str) -> Result<&IsolateDestination, Status> {
        self.routes.get(service_name).ok_or_else(|| {
            Status::failed_precondition(format!(
                "No backend dependency for service '{service_name}' in \
                 {BACKEND_DEPENDENCIES_ENV_VAR}"
            ))
        })
    }
}
