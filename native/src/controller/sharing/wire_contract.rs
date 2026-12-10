use super::export_owner;
use crate::credentials::{
    access_identity, account_hash, auth_bytes, credential_tokens, project_access, sha256_hex,
    user_hash, AccessBinding, AccessEnvelope, AccessOperation, AccessOwnerHost, OwnerHandover,
    SharedProfile, ACCESS_SHARING,
};
use crate::helper::{run_scope, HelperRequest, HelperScope};
use crate::host::{profile_config, profile_path, ExecutionTarget, HostId, ProfileId};
use crate::process::ProcessOutput;
use crate::protocol::HelperEnvelope;
use crate::rpc::RpcSession;
use crate::runtime::{
    Clock, FixedOperation, HelperRun, HttpReply, NetworkRequest, RuntimeError, RuntimePort,
};
use crate::verb::{verb_needs, HelperInvocation};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::TempDir;

const NOW: i64 = 1_900_000_000_000;
const ACCOUNT: &str = "fabricated-account";
const USER: &str = "fabricated-user";

struct FakeClock;

impl Clock for FakeClock {
    fn wall_ms(&self) -> i64 {
        NOW
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

struct UsageRuntime;

impl RuntimePort for UsageRuntime {
    fn run_helper(
        &mut self,
        _target: ExecutionTarget,
        _invocation: HelperInvocation,
        _stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl Future<Output = Result<HelperRun, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn network(
        &mut self,
        request: NetworkRequest,
    ) -> impl Future<Output = Result<HttpReply, RuntimeError>> + Send {
        let reply = match request {
            NetworkRequest::Usage { .. } | NetworkRequest::UsageCandidate { .. } => HttpReply {
                status: 200,
                body: br#"{"plan_type":"plus","rate_limit":{}}"#.to_vec(),
                headers: Default::default(),
                truncated: false,
            },
            _ => HttpReply {
                status: 403,
                body: Vec::new(),
                headers: Default::default(),
                truncated: false,
            },
        };
        async move { Ok(reply) }
    }

    fn rpc(
        &mut self,
        _profile: ProfileId,
    ) -> impl Future<Output = Result<RpcSession, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn socket_state(
        &mut self,
        profile: ProfileId,
    ) -> impl Future<Output = Result<bool, RuntimeError>> + Send {
        let state = if profile == ProfileId::Primary {
            Ok(false)
        } else {
            Err(RuntimeError::Denied)
        };
        async move { state }
    }

    fn fixed_operation(
        &mut self,
        _operation: FixedOperation,
    ) -> impl Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }
}

struct RealHelperRuntime {
    home: PathBuf,
    export_ok: bool,
}

impl RuntimePort for RealHelperRuntime {
    fn run_helper(
        &mut self,
        _target: ExecutionTarget,
        invocation: HelperInvocation,
        stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl Future<Output = Result<HelperRun, RuntimeError>> + Send {
        async move {
            if !matches!(invocation, HelperInvocation::Export { .. }) {
                return Err(RuntimeError::Denied);
            }
            let request = HelperRequest::new(invocation.clone(), stdin)
                .map_err(|_| RuntimeError::InvalidRequest)?;
            let envelope = run_scope(
                &scope(&self.home, invocation),
                request,
                &mut UsageRuntime,
                &FakeClock,
            )
            .await
            .map_err(|_| RuntimeError::Protocol)?;
            self.export_ok = envelope.ok == Some(true);
            let process = output(0, serde_json::to_vec(&envelope).unwrap());
            Ok(HelperRun {
                process,
                envelope: Some(envelope),
            })
        }
    }

    fn network(
        &mut self,
        _request: NetworkRequest,
    ) -> impl Future<Output = Result<HttpReply, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn rpc(
        &mut self,
        _profile: ProfileId,
    ) -> impl Future<Output = Result<RpcSession, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn fixed_operation(
        &mut self,
        _operation: FixedOperation,
    ) -> impl Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }
}

struct OneRunRuntime {
    run: Option<HelperRun>,
}

impl RuntimePort for OneRunRuntime {
    fn run_helper(
        &mut self,
        _target: ExecutionTarget,
        _invocation: HelperInvocation,
        _stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl Future<Output = Result<HelperRun, RuntimeError>> + Send {
        let run = self.run.take().unwrap_or_else(|| HelperRun {
            process: output(1, Vec::new()),
            envelope: None,
        });
        async move { Ok(run) }
    }

    fn network(
        &mut self,
        _request: NetworkRequest,
    ) -> impl Future<Output = Result<HttpReply, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn rpc(
        &mut self,
        _profile: ProfileId,
    ) -> impl Future<Output = Result<RpcSession, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn fixed_operation(
        &mut self,
        _operation: FixedOperation,
    ) -> impl Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }
}

fn output(code: i32, stdout: impl Into<Vec<u8>>) -> ProcessOutput {
    ProcessOutput {
        code: Some(code),
        timed_out: false,
        stdout: stdout.into(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 1,
    }
}

fn claims() -> String {
    let payload = json!({
        "exp": (NOW + 3_600_000) / 1000,
        "https://api.openai.com/auth": {
            "chatgpt_account_id": ACCOUNT,
            "chatgpt_user_id": USER
        }
    });
    format!(
        "e30.{}.fabricated",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
    )
}

fn native_store() -> Value {
    json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "access_token": claims(),
            "account_id": ACCOUNT,
            "refresh_token": "FABRICATED-NONFUNCTIONAL-REFRESH"
        },
        "last_refresh": "2027-01-15T07:00:00.000Z"
    })
}

fn binding_for(store: &Value) -> (AccessBinding, Vec<u8>, Vec<u8>) {
    let source = serde_json::to_vec(store).unwrap();
    let auth = project_access(&source, NOW).unwrap();
    let leaf = auth_bytes(&auth).unwrap();
    let identity = access_identity(&leaf).unwrap();
    (
        AccessBinding {
            owner_host: AccessOwnerHost::Vps,
            owner_profile: SharedProfile::Primary,
            source_sha256: sha256_hex(&source),
            leaf_sha256: sha256_hex(&leaf),
            account_id_hash: account_hash(&identity.account),
            user_id_hash: user_hash(&identity.user),
            extra: Map::new(),
        },
        source,
        leaf,
    )
}

fn scope(home: &Path, invocation: HelperInvocation) -> HelperScope {
    let needs: Vec<_> = verb_needs(invocation.verb()).to_vec();
    HelperScope::fixture(
        ExecutionTarget::LocalPi,
        home,
        invocation,
        needs.into_iter(),
    )
}

fn write_native(home: &Path) {
    let path = profile_path(home, ProfileId::Primary);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let bytes = serde_json::to_vec(&native_store()).unwrap();
    fs::write(&path, &bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let config_home = home.join(profile_config(ProfileId::Primary).config_home);
    fs::create_dir_all(&config_home).unwrap();
    fs::write(
        config_home.join("config.toml"),
        "cli_auth_credentials_store = \"file\"\n",
    )
    .unwrap();
}

fn write_destination_config(home: &Path) {
    let config_home = home.join(profile_config(ProfileId::Primary).config_home);
    fs::create_dir_all(&config_home).unwrap();
    fs::write(
        config_home.join("config.toml"),
        "cli_auth_credentials_store = \"file\"\n",
    )
    .unwrap();
}

fn valid_access(binding: &AccessBinding) -> AccessEnvelope {
    let auth = project_access(&serde_json::to_vec(&native_store()).unwrap(), NOW).unwrap();
    AccessEnvelope {
        binding: binding.clone(),
        sharing: ACCESS_SHARING.to_owned(),
        op: AccessOperation::Import,
        auth: Some(auth),
        handover: None,
    }
}

fn envelope_run(op: &str, ok: bool, fields: Value, stdout: Vec<u8>) -> HelperRun {
    HelperRun {
        process: output(0, stdout),
        envelope: Some(HelperEnvelope {
            op: Some(op.to_owned()),
            ok: Some(ok),
            detail: None,
            fields: fields.as_object().cloned().unwrap_or_default(),
        }),
    }
}

fn export_fields(binding: &AccessBinding, access: Option<Value>) -> Value {
    let mut fields = json!({
        "profile": "primary",
        "sharing": ACCESS_SHARING,
    });
    if let Some(access) = access {
        fields
            .as_object_mut()
            .unwrap()
            .insert("access".to_owned(), access);
    }
    let _ = binding;
    fields
}

#[tokio::test]
async fn actual_helper_export_is_accepted_then_actual_helper_import_promotes_exact_leaf() {
    let donor = TempDir::new().unwrap();
    let destination = TempDir::new().unwrap();
    let (binding, _, leaf) = binding_for(&native_store());
    write_native(donor.path());
    write_destination_config(destination.path());
    let mut runtime = RealHelperRuntime {
        home: donor.path().to_path_buf(),
        export_ok: false,
    };
    let auth = export_owner(
        &mut runtime,
        ExecutionTarget::Remote(HostId::Vps),
        ProfileId::Primary,
        &binding,
    )
    .await
    .expect("real H export envelope must feed the real C parser");
    assert!(runtime.export_ok);

    let invocation = HelperInvocation::Import {
        profile: ProfileId::Primary,
        expected_sha256: None,
        account_hash: binding.account_id_hash.clone(),
    };
    let request = AccessEnvelope {
        binding: binding.clone(),
        sharing: ACCESS_SHARING.to_owned(),
        op: AccessOperation::Import,
        auth: Some(auth),
        handover: None,
    };
    let imported = run_scope(
        &scope(destination.path(), invocation.clone()),
        HelperRequest::new(invocation, Some(serde_json::to_vec(&request).unwrap())).unwrap(),
        &mut UsageRuntime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(imported.ok, Some(true));
    let path = profile_path(destination.path(), ProfileId::Primary);
    assert_eq!(fs::read(&path).unwrap(), leaf);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(credential_tokens(&leaf).1.is_some());
    let stored: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(stored["tokens"]["refresh_token"], "");
}

#[tokio::test]
async fn malformed_missing_wrong_op_failed_and_old_raw_wire_are_refused() {
    let (binding, _, _) = binding_for(&native_store());
    let access = valid_access(&binding);
    let access_value = serde_json::to_value(&access).unwrap();
    let raw = serde_json::to_vec(&access).unwrap();

    let cases = vec![
        (
            "missing access",
            envelope_run("export", true, export_fields(&binding, None), Vec::new()),
        ),
        (
            "malformed access",
            envelope_run(
                "export",
                true,
                export_fields(&binding, Some(Value::Null)),
                Vec::new(),
            ),
        ),
        (
            "wrong op",
            envelope_run(
                "import",
                true,
                export_fields(&binding, Some(access_value.clone())),
                Vec::new(),
            ),
        ),
        (
            "failed helper",
            envelope_run(
                "export",
                false,
                export_fields(&binding, Some(access_value.clone())),
                Vec::new(),
            ),
        ),
        (
            "old raw stdout only",
            envelope_run("export", true, export_fields(&binding, None), raw.clone()),
        ),
        (
            "wrong profile field",
            envelope_run(
                "export",
                true,
                json!({
                    "profile": "pavlovcik",
                    "sharing": ACCESS_SHARING,
                    "access": access_value.clone()
                }),
                Vec::new(),
            ),
        ),
        (
            "wrong sharing field",
            envelope_run(
                "export",
                true,
                json!({
                    "profile": "primary",
                    "sharing": "legacy",
                    "access": access_value.clone()
                }),
                Vec::new(),
            ),
        ),
        ("identity mismatch", {
            let mut wrong = access.clone();
            wrong.binding.account_id_hash = "0".repeat(16);
            envelope_run(
                "export",
                true,
                export_fields(&binding, Some(serde_json::to_value(&wrong).unwrap())),
                Vec::new(),
            )
        }),
        ("leaf hash mismatch", {
            let mut wrong = access.clone();
            wrong.binding.leaf_sha256 = "1".repeat(64);
            envelope_run(
                "export",
                true,
                export_fields(&binding, Some(serde_json::to_value(&wrong).unwrap())),
                Vec::new(),
            )
        }),
    ];
    for (name, run) in cases {
        let mut runtime = OneRunRuntime { run: Some(run) };
        assert!(
            export_owner(
                &mut runtime,
                ExecutionTarget::Remote(HostId::Vps),
                ProfileId::Primary,
                &binding
            )
            .await
            .is_err(),
            "{name} must be refused"
        );
    }
}

#[tokio::test]
async fn actual_helper_import_preserves_a_native_destination() {
    let donor = TempDir::new().unwrap();
    let destination = TempDir::new().unwrap();
    let (binding, _, leaf) = binding_for(&native_store());
    write_native(donor.path());
    write_native(destination.path());
    let before = fs::read(profile_path(destination.path(), ProfileId::Primary)).unwrap();
    let mut runtime = RealHelperRuntime {
        home: donor.path().to_path_buf(),
        export_ok: false,
    };
    let auth = export_owner(
        &mut runtime,
        ExecutionTarget::Remote(HostId::Vps),
        ProfileId::Primary,
        &binding,
    )
    .await
    .unwrap();
    let invocation = HelperInvocation::Import {
        profile: ProfileId::Primary,
        expected_sha256: None,
        account_hash: binding.account_id_hash.clone(),
    };
    let request = AccessEnvelope {
        binding,
        sharing: ACCESS_SHARING.to_owned(),
        op: AccessOperation::Import,
        auth: Some(auth),
        handover: None,
    };
    let imported = run_scope(
        &scope(destination.path(), invocation.clone()),
        HelperRequest::new(invocation, Some(serde_json::to_vec(&request).unwrap())).unwrap(),
        &mut UsageRuntime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(imported.ok, Some(false));
    assert_eq!(
        imported.detail.as_deref(),
        Some("independent managed destination preserved")
    );
    assert_eq!(
        fs::read(profile_path(destination.path(), ProfileId::Primary)).unwrap(),
        before
    );
    assert_ne!(leaf.len(), 0);
}

#[tokio::test]
async fn owner_handover_demotes_the_failed_native_generation_to_the_working_leaf() {
    let donor = TempDir::new().unwrap();
    let destination = TempDir::new().unwrap();
    let (binding, _, leaf) = binding_for(&native_store());
    write_native(donor.path());
    write_native(destination.path());
    let destination_path = profile_path(destination.path(), ProfileId::Primary);
    let previous_sha256 = sha256_hex(fs::read(&destination_path).unwrap());
    let mut runtime = RealHelperRuntime {
        home: donor.path().to_path_buf(),
        export_ok: false,
    };
    let auth = export_owner(
        &mut runtime,
        ExecutionTarget::Remote(HostId::Vps),
        ProfileId::Primary,
        &binding,
    )
    .await
    .unwrap();
    let invocation = HelperInvocation::Import {
        profile: ProfileId::Primary,
        expected_sha256: Some(previous_sha256.clone()),
        account_hash: binding.account_id_hash.clone(),
    };
    let request = AccessEnvelope {
        binding,
        sharing: ACCESS_SHARING.to_owned(),
        op: AccessOperation::Import,
        auth: Some(auth),
        handover: Some(OwnerHandover {
            previous_owner_host: AccessOwnerHost::Pi,
            previous_owner_profile: SharedProfile::Primary,
            previous_sha256,
        }),
    };
    let imported = run_scope(
        &scope(destination.path(), invocation.clone()),
        HelperRequest::new(invocation, Some(serde_json::to_vec(&request).unwrap())).unwrap(),
        &mut UsageRuntime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(imported.ok, Some(true));
    let stored = fs::read(&destination_path).unwrap();
    assert_eq!(stored, leaf);
    let parsed: Value = serde_json::from_slice(&stored).unwrap();
    assert_eq!(parsed["tokens"]["refresh_token"], "");
    assert_eq!(parsed["auth_mode"], "chatgptAuthTokens");
    let owner =
        crate::credentials::read_access_binding(destination.path(), ProfileId::Primary, false)
            .expect("the destination records the new owner");
    assert_eq!(owner.owner_host, AccessOwnerHost::Vps);
}

#[tokio::test]
async fn owner_handover_refuses_a_stale_generation_witness() {
    let donor = TempDir::new().unwrap();
    let destination = TempDir::new().unwrap();
    let (binding, _, _) = binding_for(&native_store());
    write_native(donor.path());
    write_native(destination.path());
    let destination_path = profile_path(destination.path(), ProfileId::Primary);
    let before = fs::read(&destination_path).unwrap();
    let mut runtime = RealHelperRuntime {
        home: donor.path().to_path_buf(),
        export_ok: false,
    };
    let auth = export_owner(
        &mut runtime,
        ExecutionTarget::Remote(HostId::Vps),
        ProfileId::Primary,
        &binding,
    )
    .await
    .unwrap();
    let invocation = HelperInvocation::Import {
        profile: ProfileId::Primary,
        expected_sha256: None,
        account_hash: binding.account_id_hash.clone(),
    };
    let request = AccessEnvelope {
        binding,
        sharing: ACCESS_SHARING.to_owned(),
        op: AccessOperation::Import,
        auth: Some(auth),
        handover: Some(OwnerHandover {
            previous_owner_host: AccessOwnerHost::Pi,
            previous_owner_profile: SharedProfile::Primary,
            previous_sha256: "0".repeat(64),
        }),
    };
    let imported = run_scope(
        &scope(destination.path(), invocation.clone()),
        HelperRequest::new(invocation, Some(serde_json::to_vec(&request).unwrap())).unwrap(),
        &mut UsageRuntime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(imported.ok, Some(false));
    assert_eq!(
        imported.detail.as_deref(),
        Some("owner handover precondition failed")
    );
    assert_eq!(fs::read(&destination_path).unwrap(), before);
}
