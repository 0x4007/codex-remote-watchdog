use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs;
use std::future::Future;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::TempDir;
use watchdog_native::credentials::{
    account_hash, auth_bytes, project_access, sha256_hex, user_hash, AccessBinding, AccessEnvelope,
    AccessOperation, AccessOwnerHost, SharedProfile, ACCESS_SHARING,
};
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::{ExecutionTarget, ProfileId};
use watchdog_native::process::ProcessOutput;
use watchdog_native::rpc::RpcSession;
use watchdog_native::runtime::{
    Clock, FixedOperation, HelperRun, HttpReply, NetworkRequest, RuntimeError, RuntimePort,
    VersionReadKind,
};
use watchdog_native::verb::{HelperInvocation, ALL_VERBS};

const NOW: i64 = 1_900_000_000_000;

struct FakeClock;
impl Clock for FakeClock {
    fn wall_ms(&self) -> i64 {
        NOW
    }
    fn monotonic_ms(&self) -> u64 {
        0
    }
}

struct FakeRuntime {
    usage_calls: u32,
    rpc_calls: u32,
    fixed_calls: u32,
    body: Value,
    repair_outputs: VecDeque<ProcessOutput>,
    repair_profiles: Vec<ProfileId>,
    socket_present: bool,
    socket_error: Option<RuntimeError>,
}

impl FakeRuntime {
    fn new() -> Self {
        Self {
            usage_calls: 0,
            rpc_calls: 0,
            fixed_calls: 0,
            body: json!({"plan_type":"plus","rate_limit":{}}),
            repair_outputs: VecDeque::new(),
            repair_profiles: Vec::new(),
            socket_present: false,
            socket_error: None,
        }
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

impl RuntimePort for FakeRuntime {
    fn run_helper(
        &mut self,
        _target: ExecutionTarget,
        _invocation: HelperInvocation,
        _stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl Future<Output = Result<HelperRun, RuntimeError>> + Send {
        async { Err(RuntimeError::Unresolved) }
    }

    fn network(
        &mut self,
        request: NetworkRequest,
    ) -> impl Future<Output = Result<HttpReply, RuntimeError>> + Send {
        let reply = match request {
            NetworkRequest::Usage { .. } | NetworkRequest::UsageCandidate { .. } => {
                self.usage_calls += 1;
                HttpReply {
                    status: 200,
                    body: serde_json::to_vec(&self.body).unwrap(),
                    headers: Default::default(),
                    truncated: false,
                }
            }
            NetworkRequest::GatewayRead { .. } => HttpReply {
                status: 200,
                body: br#"{"auth":{"account_count":1,"accounts":[{"slot":1,"native_owner_codex_home":null,"access_token_expired":false}]}}"#.to_vec(),
                headers: Default::default(),
                truncated: false,
            },
            _ => HttpReply {
                status: 200,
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
        self.rpc_calls += 1;
        async { Err(RuntimeError::Unresolved) }
    }

    fn socket_state(
        &mut self,
        _profile: ProfileId,
    ) -> impl Future<Output = Result<bool, RuntimeError>> + Send {
        let result = match self.socket_error {
            Some(error) => Err(error),
            None => Ok(self.socket_present),
        };
        async move { result }
    }

    fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> impl Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        self.fixed_calls += 1;
        let result = match operation {
            FixedOperation::VersionRead {
                kind: VersionReadKind::Cli,
            } => output(0, "codex-cli 1.2.3\n"),
            FixedOperation::VersionRead {
                kind: VersionReadKind::ManagedPackage,
            } => output(0, br#"{"managedCodexVersion":"1.2.3"}"#.to_vec()),
            FixedOperation::GatewayListenerRead => {
                output(0, "COMMAND PID USER FD TYPE NAME\nx 1 nv 8u IPv4 127.0.0.1:7999 (LISTEN)\n")
            }
            FixedOperation::GatewayJobRead => output(
                0,
                "state = running\npath = /Users/nv/Library/LaunchAgents/com.ubiquity.ai.local.plist\nlast exit code = 0\narguments = {\n/usr/bin/x\n}\n",
            ),
            FixedOperation::ExternalOnlyGatewayPoolRepair { profile, .. } => {
                self.repair_profiles.push(profile);
                self.repair_outputs.pop_front().unwrap_or_else(|| output(0, Vec::new()))
            }
            _ => output(0, Vec::new()),
        };
        async move { Ok(result) }
    }
}

fn claims(expires_ms: i64, account: &str) -> String {
    let payload = json!({
        "exp": expires_ms / 1000,
        "https://api.openai.com/auth": {
            "chatgpt_account_id": account,
            "chatgpt_user_id": "fabricated-user"
        }
    });
    format!(
        "e30.{}.fabricated",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
    )
}

fn native_store(expires_ms: i64) -> Value {
    json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "access_token": claims(expires_ms, "fabricated-account"),
            "account_id": "fabricated-account",
            "refresh_token": "FABRICATED-NONFUNCTIONAL-REFRESH"
        },
        "last_refresh": "2027-01-15T07:00:00.000Z"
    })
}

fn binding_for(store: &Value) -> (AccessEnvelope, Vec<u8>, Vec<u8>) {
    let source = serde_json::to_vec(store).unwrap();
    let auth = project_access(&source, NOW).unwrap();
    let leaf = auth_bytes(&auth).unwrap();
    let binding = AccessBinding {
        owner_host: AccessOwnerHost::Vps,
        owner_profile: SharedProfile::Primary,
        source_sha256: sha256_hex(&source),
        leaf_sha256: sha256_hex(&leaf),
        account_id_hash: account_hash("fabricated-account"),
        user_id_hash: user_hash("fabricated-user"),
        extra: Default::default(),
    };
    (
        AccessEnvelope {
            binding,
            sharing: ACCESS_SHARING.to_owned(),
            op: AccessOperation::Import,
            auth: Some(auth),
            handover: None,
        },
        source,
        leaf,
    )
}

fn bound_adopt_state(home: &Path) -> (AccessEnvelope, Vec<u8>, PathBuf, PathBuf) {
    let profile = ProfileId::Primary;
    let (mut envelope, _, leaf) = binding_for(&native_store(NOW + 3_600_000));
    envelope.op = AccessOperation::Adopt;
    envelope.binding.owner_profile = SharedProfile::Primary;
    let auth_path = watchdog_native::host::profile_path(home, profile);
    fs::create_dir_all(auth_path.parent().unwrap()).unwrap();
    fs::write(&auth_path, &leaf).unwrap();
    fs::set_permissions(&auth_path, fs::Permissions::from_mode(0o600)).unwrap();
    watchdog_native::credentials::write_access_binding(home, profile, &envelope.binding, false)
        .unwrap();
    let binding_path =
        watchdog_native::host::state_root(home).join(format!("access-{profile}.json"));
    (envelope, leaf, auth_path, binding_path)
}

fn scope(home: &Path, invocation: HelperInvocation) -> HelperScope {
    let needs = watchdog_native::verb::verb_needs(invocation.verb());
    HelperScope::fixture(
        ExecutionTarget::Remote(watchdog_native::HostId::Vps),
        home,
        invocation,
        needs.iter().copied(),
    )
}

fn write_native(home: &Path, profile: ProfileId, store: &Value) {
    let path = watchdog_native::host::profile_path(home, profile);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, serde_json::to_vec(store).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::create_dir_all(home.join(watchdog_native::host::profile_config(profile).config_home))
        .unwrap();
    fs::write(
        home.join(watchdog_native::host::profile_config(profile).config_home)
            .join("config.toml"),
        "cli_auth_credentials_store = \"file\"\n",
    )
    .unwrap();
}

fn file_backend(home: &Path) {
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::write(
        home.join(".codex/config.toml"),
        "cli_auth_credentials_store = \"file\"\n",
    )
    .unwrap();
}

fn optional_bytes(path: &Path) -> Option<Vec<u8>> {
    fs::read(path).ok()
}

async fn run_import_fixture(
    home: &Path,
    envelope: &AccessEnvelope,
    runtime: &mut FakeRuntime,
) -> watchdog_native::protocol::HelperEnvelope {
    let invocation = HelperInvocation::Import {
        profile: ProfileId::Primary,
        expected_sha256: None,
        account_hash: envelope.binding.account_id_hash.clone(),
    };
    let request = HelperRequest::new(
        invocation.clone(),
        Some(serde_json::to_vec(envelope).unwrap()),
    )
    .unwrap();
    run_scope(&scope(home, invocation), request, runtime, &FakeClock)
        .await
        .unwrap()
}

async fn run_adopt_fixture(
    home: &Path,
    envelope: &AccessEnvelope,
    runtime: &mut FakeRuntime,
) -> watchdog_native::protocol::HelperEnvelope {
    let invocation = HelperInvocation::Adopt;
    let request = HelperRequest::new(
        invocation.clone(),
        Some(serde_json::to_vec(envelope).unwrap()),
    )
    .unwrap();
    run_scope(&scope(home, invocation), request, runtime, &FakeClock)
        .await
        .unwrap()
}

#[tokio::test]
async fn access_only_import_promotes_0600_leaf_and_never_the_refresh_token() {
    let temp = TempDir::new().unwrap();
    fs::create_dir_all(temp.path().join(".codex")).unwrap();
    fs::write(
        temp.path().join(".codex/config.toml"),
        "cli_auth_credentials_store = \"file\"\n",
    )
    .unwrap();
    let (envelope, _, leaf) = binding_for(&native_store(NOW + 3_600_000));
    let mut runtime = FakeRuntime::new();
    let invocation = HelperInvocation::Import {
        profile: ProfileId::Primary,
        expected_sha256: None,
        account_hash: envelope.binding.account_id_hash.clone(),
    };
    let request = HelperRequest::new(
        invocation.clone(),
        Some(serde_json::to_vec(&envelope).unwrap()),
    )
    .unwrap();
    let result = run_scope(
        &scope(temp.path(), invocation),
        request,
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(true), "{result:?}");
    let path = watchdog_native::host::profile_path(temp.path(), ProfileId::Primary);
    let written = fs::read(&path).unwrap();
    assert_eq!(written, leaf);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let value: Value = serde_json::from_slice(&written).unwrap();
    assert_eq!(value["tokens"]["refresh_token"], "");
    assert!(!String::from_utf8_lossy(&written).contains("FABRICATED-NONFUNCTIONAL-REFRESH"));
    assert!(temp
        .path()
        .join(".local/state/codex-remote-watchdog/access-primary.pending.json")
        .exists());
    assert!(temp
        .path()
        .join(".local/state/codex-remote-watchdog/access-primary.json")
        .exists());
}

#[tokio::test]
async fn native_chain_is_preserved_even_when_validation_would_be_invalid() {
    let temp = TempDir::new().unwrap();
    let destination = native_store(NOW + 3_600_000);
    write_native(temp.path(), ProfileId::Primary, &destination);
    let path = watchdog_native::host::profile_path(temp.path(), ProfileId::Primary);
    let before = fs::read(&path).unwrap();
    let before_mtime = fs::metadata(&path).unwrap().modified().unwrap();
    let (envelope, _, _) = binding_for(&native_store(NOW + 3_600_000));
    let mut runtime = FakeRuntime::new();
    runtime.body = json!({"unexpected": true});
    let invocation = HelperInvocation::Import {
        profile: ProfileId::Primary,
        expected_sha256: Some(sha256_hex(&before)),
        account_hash: envelope.binding.account_id_hash.clone(),
    };
    let request = HelperRequest::new(
        invocation.clone(),
        Some(serde_json::to_vec(&envelope).unwrap()),
    )
    .unwrap();
    let result = run_scope(
        &scope(temp.path(), invocation),
        request,
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(false));
    assert_eq!(
        result.detail.as_deref(),
        Some("independent managed destination preserved")
    );
    assert_eq!(runtime.usage_calls, 0);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(
        fs::metadata(&path).unwrap().modified().unwrap(),
        before_mtime
    );
}

#[tokio::test]
async fn export_projects_only_the_live_leaf_and_import_request() {
    let temp = TempDir::new().unwrap();
    let source = native_store(NOW + 3_600_000);
    write_native(temp.path(), ProfileId::Primary, &source);
    let source_bytes = fs::read(watchdog_native::host::profile_path(
        temp.path(),
        ProfileId::Primary,
    ))
    .unwrap();
    let auth = project_access(&source_bytes, NOW).unwrap();
    let leaf = auth_bytes(&auth).unwrap();
    let envelope = AccessEnvelope {
        binding: AccessBinding {
            owner_host: AccessOwnerHost::Vps,
            owner_profile: SharedProfile::Primary,
            source_sha256: sha256_hex(&source_bytes),
            leaf_sha256: sha256_hex(&leaf),
            account_id_hash: account_hash("fabricated-account"),
            user_id_hash: user_hash("fabricated-user"),
            extra: Default::default(),
        },
        sharing: ACCESS_SHARING.to_owned(),
        op: AccessOperation::Export,
        auth: None,
        handover: None,
    };
    let invocation = HelperInvocation::Export {
        profile: ProfileId::Primary,
    };
    let request = HelperRequest::new(
        invocation.clone(),
        Some(serde_json::to_vec(&envelope).unwrap()),
    )
    .unwrap();
    let mut runtime = FakeRuntime::new();
    let result = run_scope(
        &scope(temp.path(), invocation),
        request,
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(true), "{result:?}");
    let access = result.fields.get("access").unwrap();
    assert_eq!(access["op"], "import");
    assert_eq!(access["auth"]["tokens"]["refresh_token"], "");
    assert_eq!(
        access["auth"]["tokens"]["id_token"],
        access["auth"]["tokens"]["access_token"]
    );
    assert!(!serde_json::to_string(access)
        .unwrap()
        .contains("FABRICATED-NONFUNCTIONAL-REFRESH"));
}

#[test]
fn promotion_refuses_symlink_and_cas_changes_without_writing() {
    let temp = TempDir::new().unwrap();
    let destination = temp.path().join("auth.json");
    let target = temp.path().join("target.json");
    fs::write(&target, b"original").unwrap();
    symlink(&target, &destination).unwrap();
    let store = native_store(NOW + 3_600_000);
    let bytes =
        auth_bytes(&project_access(&serde_json::to_vec(&store).unwrap(), NOW).unwrap()).unwrap();
    let result = watchdog_native::credentials::promote_bytes(
        temp.path(),
        ProfileId::Primary,
        &destination,
        None,
        &account_hash("fabricated-account"),
        &bytes,
    );
    assert_eq!(
        result.code,
        watchdog_native::credentials::PromoteCode::SymlinkRejected
    );
    assert_eq!(fs::read(&target).unwrap(), b"original");

    let real = temp.path().join("real.json");
    fs::write(&real, b"original").unwrap();
    let zero = "0".repeat(64);
    let result = watchdog_native::credentials::promote_bytes(
        temp.path(),
        ProfileId::Primary,
        &real,
        Some(&zero),
        &account_hash("fabricated-account"),
        &bytes,
    );
    assert_eq!(
        result.code,
        watchdog_native::credentials::PromoteCode::CasMismatch
    );
    assert_eq!(fs::read(&real).unwrap(), b"original");
}

#[tokio::test]
async fn config_ensure_adds_only_absent_keys_and_preserves_an_explicit_false() {
    let temp = TempDir::new().unwrap();
    fs::create_dir_all(temp.path().join(".codex")).unwrap();
    let path = temp.path().join(".codex/config.toml");
    fs::write(
        &path,
        "model_provider = \"uos\"\n\n[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1\"\n",
    )
    .unwrap();
    let invocation = HelperInvocation::ConfigEnsure;
    let request = HelperRequest::new(invocation.clone(), None).unwrap();
    let result = run_scope(
        &scope(temp.path(), invocation),
        request,
        &mut FakeRuntime::new(),
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(true));
    let changed = result.fields["changed"].as_array().unwrap();
    assert_eq!(changed.len(), 2);
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("model_catalog_url"));
    assert!(text.contains("api_key_model_discovery = true"));
    assert_eq!(
        fs::read_dir(temp.path().join(".codex"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry
                .file_name()
                .to_string_lossy()
                .contains("bak-config-ensure"))
            .count(),
        1
    );

    let before = fs::read(&path).unwrap();
    let before_mtime = fs::metadata(&path).unwrap().modified().unwrap();
    let invocation = HelperInvocation::ConfigEnsure;
    let result = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, None).unwrap(),
        &mut FakeRuntime::new(),
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(true));
    assert!(result.fields["changed"].as_array().unwrap().is_empty());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(
        fs::metadata(&path).unwrap().modified().unwrap(),
        before_mtime
    );

    let explicit_false = "model_provider = \"uos\"\n\n[model_providers.uos]\nmodel_catalog_url = \"http://127.0.0.1:7999/v1/models\"\n\n[features]\napi_key_model_discovery = false\n";
    fs::write(&path, explicit_false).unwrap();
    let before_mtime = fs::metadata(&path).unwrap().modified().unwrap();
    let invocation = HelperInvocation::ConfigEnsure;
    let result = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, None).unwrap(),
        &mut FakeRuntime::new(),
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(true));
    assert!(result.fields["changed"].as_array().unwrap().is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), explicit_false);
    assert_eq!(
        fs::metadata(&path).unwrap().modified().unwrap(),
        before_mtime
    );
}

#[tokio::test]
async fn all_nineteen_verbs_leave_the_unresolved_foundation_path() {
    let temp = TempDir::new().unwrap();
    write_native(
        temp.path(),
        ProfileId::Primary,
        &native_store(NOW + 3_600_000),
    );
    fs::create_dir_all(temp.path().join(".codex/app-server-control")).unwrap();
    fs::write(
        temp.path()
            .join(".codex/app-server-control/app-server-control.sock"),
        b"fixture-not-a-live-socket",
    )
    .unwrap();
    let (envelope, _, _) = binding_for(&native_store(NOW + 3_600_000));
    let invocations = vec![
        HelperInvocation::Inspect,
        HelperInvocation::Probe,
        HelperInvocation::Cycle,
        HelperInvocation::Validate {
            profile: ProfileId::Primary,
        },
        HelperInvocation::ValidateAll,
        HelperInvocation::RefreshProfile {
            profile: ProfileId::Pavlovcik,
        },
        HelperInvocation::Adopt,
        HelperInvocation::Export {
            profile: ProfileId::Primary,
        },
        HelperInvocation::Import {
            profile: ProfileId::Primary,
            expected_sha256: Some(sha256_hex(b"missing-generation")),
            account_hash: envelope.binding.account_id_hash.clone(),
        },
        HelperInvocation::Recover,
        HelperInvocation::RestartDaemon,
        HelperInvocation::Logs { lines: 40 },
        HelperInvocation::Update,
        HelperInvocation::ConfigEnsure,
        HelperInvocation::GatewayReload,
        HelperInvocation::GatewayPool,
        HelperInvocation::GatewayPoolRepair,
        HelperInvocation::GatewayEnsure,
        HelperInvocation::GatewayRestart,
    ];
    assert_eq!(invocations.len(), ALL_VERBS.len());
    for invocation in invocations {
        let stdin = match invocation.verb() {
            watchdog_native::Verb::Adopt => {
                let mut adopt = envelope.clone();
                adopt.op = AccessOperation::Adopt;
                Some(serde_json::to_vec(&adopt).unwrap())
            }
            watchdog_native::Verb::Export => {
                let mut export = envelope.clone();
                export.op = AccessOperation::Export;
                export.auth = None;
                Some(serde_json::to_vec(&export).unwrap())
            }
            watchdog_native::Verb::Import => Some(serde_json::to_vec(&envelope).unwrap()),
            watchdog_native::Verb::GatewayPoolRepair => {
                let mut repair = envelope.clone();
                repair.op = AccessOperation::GatewayPoolRepair;
                repair.auth = None;
                Some(serde_json::to_vec(&repair).unwrap())
            }
            _ => None,
        };
        let request = HelperRequest::new(invocation.clone(), stdin).unwrap();
        let result = run_scope(
            &scope(temp.path(), invocation.clone()),
            request,
            &mut FakeRuntime::new(),
            &FakeClock,
        )
        .await;
        let envelope = result.unwrap_or_else(|error| panic!("{invocation:?}: {error}"));
        let expected_op = if invocation.verb() == watchdog_native::Verb::ValidateAll {
            "validate"
        } else {
            invocation.verb().as_str()
        };
        assert_eq!(envelope.op.as_deref(), Some(expected_op));
        if invocation.verb() == watchdog_native::Verb::Cycle {
            assert!(envelope.fields.contains_key("authHealthCause"));
            assert!(envelope.fields.contains_key("capacityRead"));
            assert!(envelope.fields.contains_key("identityRead"));
        }
    }
}

#[tokio::test]
async fn missing_service_read_is_reported_unknown_not_a_healthy_listener() {
    let temp = TempDir::new().unwrap();
    let invocation = HelperInvocation::Cycle;
    let missing = watchdog_native::verb::verb_needs(invocation.verb())
        .iter()
        .copied()
        .filter(|need| *need != watchdog_native::verb::VerbNeed::ServiceRead);
    let denied_scope = HelperScope::fixture(
        ExecutionTarget::Remote(watchdog_native::HostId::Vps),
        temp.path(),
        invocation.clone(),
        missing,
    );
    let denied =
        watchdog_native::helper::host_gateway_evaluation(&denied_scope, &mut FakeRuntime::new())
            .await;
    assert_eq!(
        denied.status,
        watchdog_native::gateway::GatewayStatus::Unknown
    );
    assert_eq!(
        denied.listener,
        watchdog_native::gateway::GatewayListenerState::Unknown
    );
    assert!(denied
        .detail
        .as_deref()
        .is_some_and(|detail| detail.contains("serviceRead")));
    assert!(!denied.recovery_eligible);

    let allowed_scope = HelperScope::fixture(
        ExecutionTarget::Remote(watchdog_native::HostId::Vps),
        temp.path(),
        invocation.clone(),
        watchdog_native::verb::verb_needs(invocation.verb())
            .iter()
            .copied(),
    );
    let allowed =
        watchdog_native::helper::host_gateway_evaluation(&allowed_scope, &mut FakeRuntime::new())
            .await;
    assert!(allowed
        .detail
        .as_deref()
        .is_none_or(|detail| !detail.contains("capability denied")));
    assert_eq!(
        allowed.listener,
        watchdog_native::gateway::GatewayListenerState::Ok
    );
}

#[tokio::test]
async fn legacy_full_token_payloads_are_refused_before_any_usage_or_storage_effect() {
    let temp = TempDir::new().unwrap();
    let legacy = br#"{"tokens":{"access_token":"secret","refresh_token":"rotating"}}"#;
    for (invocation, expected_op) in [
        (HelperInvocation::Adopt, "adopt"),
        (
            HelperInvocation::Export {
                profile: ProfileId::Primary,
            },
            "import",
        ),
        (
            HelperInvocation::Import {
                profile: ProfileId::Primary,
                expected_sha256: None,
                account_hash: "a".repeat(16),
            },
            "import",
        ),
        (HelperInvocation::GatewayPoolRepair, "gateway-pool-repair"),
    ] {
        let expected_op = if invocation.verb() == watchdog_native::Verb::Export {
            "export"
        } else {
            expected_op
        };
        let mut runtime = FakeRuntime::new();
        let result = run_scope(
            &scope(temp.path(), invocation.clone()),
            HelperRequest::new(invocation, Some(legacy.to_vec())).unwrap(),
            &mut runtime,
            &FakeClock,
        )
        .await
        .unwrap();
        assert_eq!(result.op.as_deref(), Some(expected_op));
        assert_eq!(result.ok, Some(false));
        assert_eq!(
            result.detail.as_deref(),
            Some(watchdog_native::credentials::LEGACY_CREDENTIAL_REFUSAL)
        );
        assert_eq!(runtime.usage_calls, 0);
    }
}

#[tokio::test]
async fn gateway_pool_repair_uses_only_the_bound_primary_consumer() {
    let temp = TempDir::new().unwrap();
    write_native(
        temp.path(),
        ProfileId::Primary,
        &native_store(NOW + 3_600_000),
    );
    let (primary, _, primary_leaf) = binding_for(&native_store(NOW + 3_600_000));
    fs::write(
        watchdog_native::host::profile_path(temp.path(), ProfileId::Primary),
        &primary_leaf,
    )
    .unwrap();
    watchdog_native::credentials::write_access_binding(
        temp.path(),
        ProfileId::Primary,
        &primary.binding,
        false,
    )
    .unwrap();
    let bytes = fs::read(watchdog_native::host::profile_path(
        temp.path(),
        ProfileId::Primary,
    ))
    .unwrap();
    assert!(watchdog_native::credentials::inspect_access_binding(
        temp.path(),
        ProfileId::Primary,
        &bytes
    )
    .is_some());
    let (mut access, _, _) = binding_for(&native_store(NOW + 3_600_000));
    access.op = AccessOperation::GatewayPoolRepair;
    access.auth = None;
    let access = serde_json::to_vec(&access).unwrap();
    let invocation = HelperInvocation::GatewayPoolRepair;
    let mut runtime = FakeRuntime::new();
    runtime.repair_outputs.push_back(output(0, "repaired"));
    let result = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, Some(access.clone())).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(runtime.repair_profiles, vec![ProfileId::Primary]);
    assert_eq!(result.fields["repair"]["attempted"], true);
    assert_eq!(result.fields["repair"]["ok"], true);

    let mut all_fail = FakeRuntime::new();
    all_fail
        .repair_outputs
        .push_back(output(1, "primary failed"));
    let invocation = HelperInvocation::GatewayPoolRepair;
    let result = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, Some(access)).unwrap(),
        &mut all_fail,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(all_fail.repair_profiles, vec![ProfileId::Primary]);
    assert_eq!(result.fields["repair"]["ok"], false);
}

#[tokio::test]
async fn gateway_pool_repair_without_a_bound_external_consumer_is_not_attempted() {
    let temp = TempDir::new().unwrap();
    write_native(
        temp.path(),
        ProfileId::Primary,
        &native_store(NOW + 3_600_000),
    );
    let (mut envelope, _, _) = binding_for(&native_store(NOW + 3_600_000));
    envelope.op = AccessOperation::GatewayPoolRepair;
    envelope.auth = None;
    let invocation = HelperInvocation::GatewayPoolRepair;
    let mut runtime = FakeRuntime::new();
    let result = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, Some(serde_json::to_vec(&envelope).unwrap())).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(false));
    assert_eq!(result.detail.as_deref(), Some("no bound external consumer"));
    assert_eq!(runtime.usage_calls, 0);
}

#[tokio::test]
async fn restart_without_proven_stale_credential_evidence_spawns_no_launcher() {
    let temp = TempDir::new().unwrap();
    write_native(
        temp.path(),
        ProfileId::Primary,
        &native_store(NOW + 3_600_000),
    );
    let invocation = HelperInvocation::RestartDaemon;
    let mut runtime = FakeRuntime::new();
    let result = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, None).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(false));
    assert_eq!(
        result.detail.as_deref(),
        Some("credential-mtime daemon restart requires proven stale evidence")
    );
    assert_eq!(runtime.fixed_calls, 0);
}

#[tokio::test]
async fn restart_with_proven_stale_evidence_uses_only_the_fixed_launcher_port() {
    let temp = TempDir::new().unwrap();
    write_native(
        temp.path(),
        ProfileId::Primary,
        &native_store(NOW + 3_600_000),
    );
    let pid_dir = temp.path().join(".codex/app-server-daemon");
    fs::create_dir_all(&pid_dir).unwrap();
    fs::write(
        pid_dir.join("app-server.pid"),
        br#"{"pid":77,"processIdentity":{"startSeconds":1}}"#,
    )
    .unwrap();
    let invocation = HelperInvocation::RestartDaemon;
    let mut runtime = FakeRuntime::new();
    let result = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, None).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(
        result.ok,
        Some(false),
        "no real RPC round trip is available"
    );
    assert!(runtime.fixed_calls > 0);
    assert_eq!(result.fields["startedBy"], "launcher");
}

#[tokio::test]
async fn managed_update_uses_the_selected_package_version_not_a_cli_or_latest_fallback() {
    let temp = TempDir::new().unwrap();
    let invocation = HelperInvocation::Update;
    let mut runtime = FakeRuntime::new();
    let result = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, None).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(true));
    assert_eq!(result.fields["before"], "1.2.3");
    assert_eq!(result.fields["after"], "1.2.3");
    assert_eq!(result.fields["changed"], false);
    assert_eq!(result.fields["managedBefore"], "1.2.3");
    assert_eq!(result.fields["managedAfter"], "1.2.3");
    assert_eq!(result.detail.as_deref(), Some("already current"));
}

#[tokio::test]
async fn logs_returns_only_the_requested_nonempty_tail() {
    let temp = TempDir::new().unwrap();
    let log_path = temp
        .path()
        .join(".codex/app-server-daemon/app-server.stderr.log");
    fs::create_dir_all(log_path.parent().unwrap()).unwrap();
    let content = (0..300)
        .map(|index| format!("line {index}"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&log_path, content).unwrap();
    let invocation = HelperInvocation::Logs { lines: 200 };
    let mut runtime = FakeRuntime::new();
    let result = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, None).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(true));
    assert_eq!(result.fields["lines"], 200);
    let text = result.fields["text"].as_str().unwrap();
    assert!(text.starts_with("line 100\n"));
    assert!(text.ends_with("line 299"));
}
#[tokio::test]
async fn inspect_keeps_unknown_socket_state_explicit() {
    let temp = TempDir::new().unwrap();
    let mut runtime = FakeRuntime::new();
    runtime.socket_error = Some(RuntimeError::Protocol);
    let invocation = HelperInvocation::Inspect;
    let result = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, None).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(true));
    assert!(result.fields["socketPresent"].is_null());
    assert_eq!(result.fields["socketState"], "unknown");
}

#[tokio::test]
async fn unknown_socket_state_never_starts_an_owner_or_counts_idle() {
    let temp = TempDir::new().unwrap();
    write_native(
        temp.path(),
        ProfileId::Primary,
        &native_store(NOW + 3_600_000),
    );
    let pid_dir = temp.path().join(".codex/app-server-daemon");
    fs::create_dir_all(&pid_dir).unwrap();
    fs::write(
        pid_dir.join("app-server.pid"),
        br#"{"pid":77,"processIdentity":{"startSeconds":1}}"#,
    )
    .unwrap();

    let mut refresh_runtime = FakeRuntime::new();
    refresh_runtime.socket_error = Some(RuntimeError::Transport);
    let invocation = HelperInvocation::RefreshProfile {
        profile: ProfileId::Primary,
    };
    let refresh = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, None).unwrap(),
        &mut refresh_runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(refresh.ok, Some(false));
    assert_eq!(refresh.fields["result"], "deferred");
    assert!(refresh.fields["mode"].is_null());
    assert_eq!(
        refresh.detail.as_deref(),
        Some("control socket state unknown")
    );
    assert_eq!(refresh_runtime.fixed_calls, 0);

    let mut restart_runtime = FakeRuntime::new();
    restart_runtime.socket_error = Some(RuntimeError::Transport);
    let invocation = HelperInvocation::RestartDaemon;
    let restart = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, None).unwrap(),
        &mut restart_runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(restart.ok, Some(false));
    assert_eq!(restart.detail.as_deref(), Some("idle gate indeterminate"));
    assert_eq!(restart_runtime.fixed_calls, 0);
}

#[tokio::test]
async fn import_unknown_metadata_never_validates_or_promotes() {
    let temp = TempDir::new().unwrap();
    file_backend(temp.path());
    let (envelope, _, _) = binding_for(&native_store(NOW + 3_600_000));
    let auth_path = watchdog_native::host::profile_path(temp.path(), ProfileId::Primary);
    let binding_path = watchdog_native::host::state_root(temp.path()).join("access-primary.json");
    assert!(!auth_path.exists());
    assert!(!binding_path.exists());

    for error in [RuntimeError::Denied, RuntimeError::Io] {
        let mut runtime = FakeRuntime::new();
        runtime.socket_error = Some(error);
        let result = run_import_fixture(temp.path(), &envelope, &mut runtime).await;
        assert_eq!(result.ok, Some(false));
        assert!(!auth_path.exists());
        assert!(!binding_path.exists());
        assert_eq!(runtime.usage_calls, 0);
        assert_eq!(runtime.rpc_calls, 0);
        assert_eq!(runtime.fixed_calls, 0);
    }
}

#[tokio::test]
async fn import_present_but_local_hidden_requires_destination_identity() {
    let temp = TempDir::new().unwrap();
    file_backend(temp.path());
    let (envelope, _, _) = binding_for(&native_store(NOW + 3_600_000));
    let mut runtime = FakeRuntime::new();
    runtime.socket_present = true;
    let result = run_import_fixture(temp.path(), &envelope, &mut runtime).await;
    assert_eq!(result.ok, Some(false));
    assert_eq!(
        result.detail.as_deref(),
        Some("running destination identity is unproven")
    );
    assert!(!watchdog_native::host::profile_path(temp.path(), ProfileId::Primary).exists());
    assert_eq!(runtime.usage_calls, 0);
    assert_eq!(runtime.rpc_calls, 0);
    assert_eq!(runtime.fixed_calls, 0);
}

#[tokio::test]
async fn adopt_unknown_metadata_never_reports_stored_for_startup() {
    let temp = TempDir::new().unwrap();
    let (envelope, leaf, auth_path, binding_path) = bound_adopt_state(temp.path());
    let before_auth = optional_bytes(&auth_path);
    let before_binding = optional_bytes(&binding_path);
    assert_eq!(before_auth.as_deref(), Some(leaf.as_slice()));
    for error in [RuntimeError::Denied, RuntimeError::Io] {
        let mut runtime = FakeRuntime::new();
        runtime.socket_error = Some(error);
        let result = run_adopt_fixture(temp.path(), &envelope, &mut runtime).await;
        assert_eq!(result.ok, Some(false));
        assert!(result.fields.get("result").is_none());
        assert_eq!(optional_bytes(&auth_path), before_auth);
        assert_eq!(optional_bytes(&binding_path), before_binding);
        assert_eq!(runtime.usage_calls, 0);
        assert_eq!(runtime.rpc_calls, 0);
        assert_eq!(runtime.fixed_calls, 0);
    }
}

#[tokio::test]
async fn adopt_genuine_absence_refuses_the_primary_consumer() {
    let primary = TempDir::new().unwrap();
    let (primary_envelope, _, primary_auth, primary_binding) = bound_adopt_state(primary.path());
    let before_auth = optional_bytes(&primary_auth);
    let before_binding = optional_bytes(&primary_binding);
    let mut runtime = FakeRuntime::new();
    let result = run_adopt_fixture(primary.path(), &primary_envelope, &mut runtime).await;
    assert_eq!(result.ok, Some(false));
    assert_eq!(
        result.detail.as_deref(),
        Some("primary daemon is not running")
    );
    assert_eq!(runtime.rpc_calls, 0);
    assert_eq!(runtime.usage_calls, 0);
    assert_eq!(runtime.fixed_calls, 0);
    assert_eq!(optional_bytes(&primary_auth), before_auth);
    assert_eq!(optional_bytes(&primary_binding), before_binding);
}

#[tokio::test]
async fn adopt_present_but_local_hidden_takes_rpc_path() {
    let temp = TempDir::new().unwrap();
    let (envelope, _, auth_path, binding_path) = bound_adopt_state(temp.path());
    let before_auth = optional_bytes(&auth_path);
    let before_binding = optional_bytes(&binding_path);
    let mut runtime = FakeRuntime::new();
    runtime.socket_present = true;
    let result = run_adopt_fixture(temp.path(), &envelope, &mut runtime).await;
    assert_eq!(result.ok, Some(false));
    assert!(result.fields.get("result").is_none());
    assert_eq!(runtime.rpc_calls, 1);
    assert_eq!(runtime.usage_calls, 0);
    assert_eq!(runtime.fixed_calls, 0);
    assert_eq!(optional_bytes(&auth_path), before_auth);
    assert_eq!(optional_bytes(&binding_path), before_binding);
}

#[tokio::test]
async fn missing_record_presence_does_not_start_or_stop_a_native_owner() {
    let temp = TempDir::new().unwrap();
    write_native(
        temp.path(),
        ProfileId::Primary,
        &native_store(NOW + 3_600_000),
    );
    let mut runtime = FakeRuntime::new();
    runtime.socket_present = true;
    let invocation = HelperInvocation::RefreshProfile {
        profile: ProfileId::Primary,
    };
    let result = run_scope(
        &scope(temp.path(), invocation.clone()),
        HelperRequest::new(invocation, None).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(false));
    assert_eq!(runtime.rpc_calls, 1);
    assert_eq!(runtime.fixed_calls, 0);
}
