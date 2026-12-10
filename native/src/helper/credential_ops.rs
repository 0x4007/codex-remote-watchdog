//! Access-only credential verb dispatch. A legacy full-token payload never
//! reaches a promotion, adoption, or export implementation.

use super::{envelope, refusal, HelperScope};
use crate::credentials::{
    adopt_shared_access, export_shared_access, import_shared_access, parse_access_only_request,
    AccessOperation, SharedAccessError,
};
use crate::host::ProfileId;
use crate::protocol::HelperEnvelope;
use crate::runtime::{Clock, RuntimeError, RuntimePort};
use serde_json::{Map, Value};

fn access_error_detail(error: SharedAccessError) -> String {
    match error {
        SharedAccessError::Detail(detail) => detail.to_owned(),
        SharedAccessError::Runtime(RuntimeError::Denied) => {
            "access operation capability denied".to_owned()
        }
        SharedAccessError::Runtime(RuntimeError::Deadline) => {
            "access operation timed out".to_owned()
        }
        SharedAccessError::Runtime(_) => "access operation runtime failed".to_owned(),
        SharedAccessError::Io(_) => "access storage failed".to_owned(),
        SharedAccessError::Protocol => "access protocol failed".to_owned(),
    }
}

fn request(
    stdin: Option<&[u8]>,
    expected: AccessOperation,
) -> Option<crate::credentials::AccessEnvelope> {
    let bytes = stdin?;
    parse_access_only_request(bytes, expected).ok()
}

pub async fn adopt<R: RuntimePort, C: Clock>(
    scope: &HelperScope,
    stdin: Option<Vec<u8>>,
    runtime: &mut R,
    clock: &C,
) -> HelperEnvelope {
    let Some(envelope_request) = request(stdin.as_deref(), AccessOperation::Adopt) else {
        return refusal("adopt");
    };
    match adopt_shared_access(&scope.home, &envelope_request, runtime, clock.wall_ms()).await {
        Ok(result) => {
            let mut fields = serde_json::to_value(result)
                .ok()
                .and_then(|value| value.as_object().cloned())
                .unwrap_or_default();
            fields.remove("op");
            fields.remove("ok");
            envelope("adopt", true, None, fields)
        }
        Err(error) => envelope("adopt", false, Some(access_error_detail(error)), Map::new()),
    }
}

pub async fn export<R: RuntimePort, C: Clock>(
    scope: &HelperScope,
    profile: ProfileId,
    stdin: Option<Vec<u8>>,
    runtime: &mut R,
    clock: &C,
) -> HelperEnvelope {
    let Some(envelope_request) = request(stdin.as_deref(), AccessOperation::Export) else {
        return refusal("export");
    };
    match export_shared_access(
        &scope.home,
        profile,
        &envelope_request,
        runtime,
        clock.wall_ms(),
    )
    .await
    {
        Ok(bytes) => {
            let value = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
            let mut fields = Map::new();
            fields.insert(
                "profile".to_owned(),
                Value::String(profile.as_str().to_owned()),
            );
            fields.insert(
                "sharing".to_owned(),
                Value::String(crate::credentials::ACCESS_SHARING.to_owned()),
            );
            fields.insert("access".to_owned(), value);
            envelope("export", true, None, fields)
        }
        Err(error) => envelope(
            "export",
            false,
            Some(access_error_detail(error)),
            Map::new(),
        ),
    }
}

pub async fn import<R: RuntimePort, C: Clock>(
    scope: &HelperScope,
    profile: ProfileId,
    expected_sha256: Option<&str>,
    account_hash: &str,
    stdin: Option<Vec<u8>>,
    runtime: &mut R,
    clock: &C,
) -> HelperEnvelope {
    let Some(envelope_request) = request(stdin.as_deref(), AccessOperation::Import) else {
        return refusal("import");
    };
    match import_shared_access(
        &scope.home,
        scope.target,
        profile,
        expected_sha256,
        account_hash,
        &envelope_request,
        runtime,
        clock.wall_ms(),
    )
    .await
    {
        Ok(result) => {
            let value = serde_json::to_value(&result).unwrap_or(Value::Null);
            let mut fields = value.as_object().cloned().unwrap_or_default();
            fields.remove("op");
            fields.remove("ok");
            envelope("import", result.ok, None, fields)
        }
        Err(error) => envelope(
            "import",
            false,
            Some(access_error_detail(error)),
            Map::new(),
        ),
    }
}

pub async fn gateway_pool_repair<R: RuntimePort, C: Clock>(
    scope: &HelperScope,
    stdin: Option<Vec<u8>>,
    runtime: &mut R,
    clock: &C,
) -> HelperEnvelope {
    if request(stdin.as_deref(), AccessOperation::GatewayPoolRepair).is_none() {
        return refusal("gateway-pool-repair");
    }
    super::gateway_ops::gateway_pool_repair(scope, runtime, clock).await
}
