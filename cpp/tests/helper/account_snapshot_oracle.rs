//! Regenerate the synthetic helper wire fixture with the pinned Rust library.
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    time::{Duration, UNIX_EPOCH},
};
use watchdog_native::{
    credentials::{account_hash, auth_bytes, project_access, sha256_hex, user_hash},
    helper::{run_scope, HelperRequest, HelperScope},
    host::{
        profile_config_home, profile_path, profile_socket, ExecutionTarget, HostId, ProfileId,
        PROFILES,
    },
    process::ProcessOutput,
    rpc::RpcSession,
    runtime::{
        Clock, FixedOperation, GatewayReadKind, HelperRun, HttpReply, NetworkRequest, RuntimeError,
        RuntimePort, VersionReadKind,
    },
    verb::{verb_needs, HelperInvocation},
};

struct FixtureClock;
impl Clock for FixtureClock {
    fn wall_ms(&self) -> i64 {
        1_800_000_000_000
    }
    fn monotonic_ms(&self) -> u64 {
        0
    }
}

#[derive(Default)]
struct Runtime {
    sockets: Vec<ProfileId>,
    usage: Vec<ProfileId>,
}
impl RuntimePort for Runtime {
    async fn run_helper(
        &mut self,
        _: ExecutionTarget,
        _: HelperInvocation,
        _: Option<Vec<u8>>,
        _: Duration,
    ) -> Result<HelperRun, RuntimeError> {
        panic!("unexpected nested helper dispatch")
    }
    async fn network(&mut self, request: NetworkRequest) -> Result<HttpReply, RuntimeError> {
        match request {
            NetworkRequest::Usage { profile, .. } => {
                self.usage.push(profile);
                Ok(HttpReply {
                    status: 200,
                    body: br#"{"plan_type":"plus","rate_limit":{}}"#.to_vec(),
                    headers: Default::default(),
                    truncated: false,
                })
            }
            NetworkRequest::GatewayRead {
                kind: GatewayReadKind::UpstreamHealth,
            } => {
                let payload = json!({"auth": {"account_count": 1, "accounts": [{
                    "slot": 1, "access_token_expired": false,
                    "refresh_sha256": sha256_hex(b"FABRICATED-NONFUNCTIONAL-REFRESH"),
                }]}});
                Ok(HttpReply {
                    status: 200,
                    body: serde_json::to_vec(&payload).unwrap(),
                    headers: Default::default(),
                    truncated: false,
                })
            }
            NetworkRequest::GatewayRead { .. } => Err(RuntimeError::Denied),
            _ => panic!("unexpected network request"),
        }
    }
    async fn rpc(&mut self, _: ProfileId) -> Result<RpcSession, RuntimeError> {
        panic!("unexpected RPC dispatch")
    }
    async fn socket_state(&mut self, profile: ProfileId) -> Result<bool, RuntimeError> {
        self.sockets.push(profile);
        Ok(false)
    }
    async fn fixed_operation(&mut self, op: FixedOperation) -> Result<ProcessOutput, RuntimeError> {
        let data = match op {
            FixedOperation::VersionRead {
                kind: VersionReadKind::Cli,
            } => "codex-cli 1.2.3\n",
            FixedOperation::VersionRead {
                kind: VersionReadKind::ManagedPackage,
            } => r#"{"managedCodexVersion":"1.2.3"}"#,
            _ => panic!("unexpected fixed operation {:?}", op),
        };
        Ok(ProcessOutput {
            code: Some(0),
            timed_out: false,
            stdout: data.as_bytes().to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 1,
        })
    }
}

fn write(path: &Path, data: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
    let file = fs::File::open(path).unwrap();
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
    file.set_modified(UNIX_EPOCH + Duration::from_secs(1_799_999_990))
        .unwrap();
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let home = std::env::args_os().nth(1).unwrap();
    let home = Path::new(&home);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(home)
        .expect("supply a new fixture directory");
    let primary = ProfileId::Primary;
    let sibling = ProfileId::Pavlovcik;
    let paths: Vec<Value> = PROFILES
        .iter()
        .map(|profile| {
            json!([
                profile.id,
                profile_config_home(home, profile.id)
                    .strip_prefix(home)
                    .unwrap(),
                profile_path(home, profile.id).strip_prefix(home).unwrap(),
                profile_socket(home, profile.id).strip_prefix(home).unwrap(),
            ])
        })
        .collect();
    let auth = |last_refresh| {
        serde_json::to_vec(&json!({
            "auth_mode": "chatgpt",
            "last_refresh": last_refresh,
            "tokens": {
                "access_token": "e30.eyJleHAiOjQxMDI0NDQ4MDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X2FjY291bnRfaWQiOiJmYWJyaWNhdGVkLWFjY291bnQiLCJjaGF0Z3B0X3VzZXJfaWQiOiJmYWJyaWNhdGVkLXVzZXIifX0.fabricated",
                "account_id": "fabricated-account",
                "refresh_token": "FABRICATED-NONFUNCTIONAL-REFRESH",
            },
        })).unwrap()
    };
    let native = auth("2027-01-14T07:00:00.000Z");
    let secondary = auth("2027-01-15T07:00:00.000Z");
    write(&profile_path(home, primary), &native);
    write(&profile_path(home, sibling), &secondary);
    write(
        &profile_config_home(home, primary).join("config.toml"),
        b"cli_auth_credentials_store = \"file\"\n",
    );
    write(
        &home.join(".local/bin/codex"),
        b"fixture CLI file, never executed",
    );
    let projected = project_access(&native, FixtureClock.wall_ms()).unwrap();
    let leaf = auth_bytes(&projected).unwrap();
    let expected_sha = sha256_hex(&native);
    let account = account_hash("fabricated-account");
    let user = user_hash("fabricated-user");
    let request = |op, with_auth| {
        let mut json = json!({
            "op": op, "sharing": "access-only-v1", "ownerHost": "vps",
            "ownerProfile": "primary", "sourceSha256": expected_sha, "leafSha256": sha256_hex(&leaf),
            "accountIdHash": account, "userIdHash": user,
        });
        if with_auth {
            json["auth"] = serde_json::to_value(&projected).unwrap();
        }
        Some(serde_json::to_vec(&json).unwrap())
    };
    let cases = [
        ("inspect", HelperInvocation::Inspect, None),
        ("probe", HelperInvocation::Probe, None),
        ("cycle", HelperInvocation::Cycle, None),
        (
            "validate-primary",
            HelperInvocation::Validate { profile: primary },
            None,
        ),
        (
            "validate-pavlovcik",
            HelperInvocation::Validate { profile: sibling },
            None,
        ),
        ("validate-all", HelperInvocation::ValidateAll, None),
        (
            "refresh-primary",
            HelperInvocation::RefreshProfile { profile: primary },
            None,
        ),
        (
            "refresh-pavlovcik",
            HelperInvocation::RefreshProfile { profile: sibling },
            None,
        ),
        ("adopt", HelperInvocation::Adopt, request("adopt", true)),
        (
            "export",
            HelperInvocation::Export { profile: primary },
            request("export", false),
        ),
        (
            "import",
            HelperInvocation::Import {
                profile: primary,
                expected_sha256: Some(expected_sha.clone()),
                account_hash: account.clone(),
            },
            request("import", true),
        ),
        ("restart-daemon", HelperInvocation::RestartDaemon, None),
        (
            "gateway-pool-repair",
            HelperInvocation::GatewayPoolRepair,
            request("gateway-pool-repair", false),
        ),
    ];
    let mut records = serde_json::Map::new();
    for (key, invocation, stdin) in cases {
        let scope = HelperScope::fixture(
            ExecutionTarget::Remote(HostId::Mac),
            home,
            invocation.clone(),
            verb_needs(invocation.verb()).iter().copied(),
        );
        let mut runtime = Runtime::default();
        let result = run_scope(
            &scope,
            HelperRequest::new(invocation, stdin).unwrap(),
            &mut runtime,
            &FixtureClock,
        )
        .await
        .unwrap();
        let stdout = format!("{}\n", serde_json::to_string(&result).unwrap())
            .replace(home.to_str().unwrap(), "$FIXTURE_HOME");
        records.insert(
            key.into(),
            json!({
                "wire": result, "stdoutSha256": sha256_hex(stdout.as_bytes()),
                "socketProfiles": runtime.sockets, "usageProfiles": runtime.usage,
            }),
        );
    }
    let wire = serde_json::to_string_pretty(&json!({"records": records, "paths": paths})).unwrap();
    println!("// Synthetic Mac run_scope responses from Rust 992fd045. The fixture root is substituted at test time.");
    println!("constexpr std::string_view rust_account_wire = R\"oracle(");
    println!(
        "{}",
        wire.replace(&home.to_string_lossy().into_owned(), "$FIXTURE_HOME")
    );
    println!(")oracle\";");
}
