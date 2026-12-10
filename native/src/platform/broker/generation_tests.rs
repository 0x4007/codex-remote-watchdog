use super::*;
use crate::credentials::sha256_hex;
use std::os::unix::fs::symlink;

#[tokio::test]
async fn round1_usage_generation_and_token_mismatches_refuse_before_http() {
    let original =
        br#"{"tokens":{"account_id":"snapshot-account","access_token":"snapshot-token"}}"#;
    let other_token =
        br#"{"tokens":{"account_id":"snapshot-account","access_token":"replacement-token"}}"#;
    let other_account =
        br#"{"tokens":{"account_id":"replacement-account","access_token":"snapshot-token"}}"#;
    for case in [
        "digest",
        "missing-digest",
        "token",
        "rotated-token",
        "rotated-account",
        "symlink",
        "missing",
    ] {
        let fixture = tempfile::tempdir().unwrap();
        let home = fixture.path().join("home");
        let profile_home = home.join(".codex");
        std::fs::create_dir_all(&profile_home).unwrap();
        let path = profile_home.join("auth.json");
        std::fs::write(&path, original).unwrap();
        let mut expected = sha256_hex(original);
        let mut token = "snapshot-token";
        match case {
            "digest" => expected = "b".repeat(64),
            "missing-digest" => expected.clear(),
            "token" => token = "caller-token",
            "rotated-token" => std::fs::write(&path, other_token).unwrap(),
            "rotated-account" => std::fs::write(&path, other_account).unwrap(),
            "symlink" => {
                let target = fixture.path().join("outside-auth.json");
                std::fs::write(&target, original).unwrap();
                std::fs::remove_file(&path).unwrap();
                symlink(&target, &path).unwrap();
            }
            "missing" => std::fs::remove_file(&path).unwrap(),
            _ => unreachable!(),
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let grant = crate::platform::grant_for_fixture(
            home,
            ExecutionTarget::Remote(HostId::Vps),
            PlatformRole::Controller,
            HelperInvocation::Inspect,
            vec![profile_home],
            Vec::new(),
        );
        let mut supervisor = Supervisor::fixture(
            grant,
            fixture_release(NativeTarget::LinuxArm64),
            Transport::new(Endpoints::fixture(base)).unwrap(),
        );
        let result = supervisor
            .dispatch(BrokerRequest::NetworkUsage {
                profile: "primary".to_owned(),
                access_token: token.to_owned(),
                expected_sha256: expected,
            })
            .await;
        assert!(result.is_err(), "{case}: unbound snapshot must refuse");
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "{case}: refused request reached HTTP"
        );
    }
}

#[test]
fn round1_usage_wire_requires_digest_and_never_accepts_account_headers() {
    let valid = serde_json::json!({"id":1,"op":"network-usage","profile":"primary","access_token":"fixture-token","expected_sha256":"a".repeat(64)});
    assert!(serde_json::from_value::<BrokerEnvelope>(valid.clone()).is_ok());
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("expected_sha256");
    assert!(serde_json::from_value::<BrokerEnvelope>(missing).is_err());
    for key in ["account_id", "headers", "url"] {
        let mut extra = valid.clone();
        extra[key] = serde_json::json!("caller-controlled");
        assert!(
            serde_json::from_value::<BrokerEnvelope>(extra).is_err(),
            "{key}"
        );
    }
}
