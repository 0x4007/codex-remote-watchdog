use serde_json::{json, Map, Value};
use watchdog_native::protocol::HelperEnvelope;

fn canary_envelope() -> HelperEnvelope {
    let mut fields = Map::new();
    fields.insert("FIELD_KEY_CANARY".to_owned(), json!("FIELD_VALUE_CANARY"));
    fields.insert("access_token".to_owned(), json!("ACCESS_CANARY"));
    fields.insert("refresh_token".to_owned(), json!("REFRESH_CANARY"));
    fields.insert(
        "nested".to_owned(),
        json!({"deep": "NESTED_CANARY", "items": ["ARRAY_CANARY"]}),
    );
    fields.insert(
        "array".to_owned(),
        json!(["ARRAY_VALUE_CANARY", {"inside": "NESTED_VALUE_CANARY"}]),
    );
    fields.insert("explicitNull".to_owned(), Value::Null);
    HelperEnvelope {
        op: Some("UNKNOWN_OP_CANARY".to_owned()),
        ok: Some(true),
        detail: Some("DETAIL_CANARY".to_owned()),
        fields,
    }
}

#[test]
fn helper_envelope_debug_redacts_all_values_unknown_keys_and_operations() {
    let envelope = canary_envelope();
    let ordinary = format!("{envelope:?}");
    let pretty = format!("{envelope:#?}");
    for output in [&ordinary, &pretty] {
        for canary in [
            "UNKNOWN_OP_CANARY",
            "DETAIL_CANARY",
            "FIELD_KEY_CANARY",
            "FIELD_VALUE_CANARY",
            "ACCESS_CANARY",
            "REFRESH_CANARY",
            "NESTED_CANARY",
            "ARRAY_CANARY",
            "ARRAY_VALUE_CANARY",
            "NESTED_VALUE_CANARY",
        ] {
            assert!(!output.contains(canary), "leaked {canary}: {output}");
        }
        assert!(output.contains("<unrecognized>"));
        assert!(output.contains("detail_present"));
        assert!(output.contains("field_count"));
    }
}

#[test]
fn helper_envelope_debug_keeps_only_recognized_operation_and_safe_counts() {
    let mut fields = Map::new();
    fields.insert("canary".to_owned(), json!("VALUE_CANARY"));
    let envelope = HelperEnvelope {
        op: Some("cycle".to_owned()),
        ok: Some(false),
        detail: Some("DETAIL_CANARY".to_owned()),
        fields,
    };
    let ordinary = format!("{envelope:?}");
    assert!(ordinary.contains("cycle"));
    assert!(ordinary.contains("ok: Some(false)"));
    assert!(ordinary.contains("detail_present: true"));
    assert!(ordinary.contains("field_count: 1"));
    assert!(!ordinary.contains("DETAIL_CANARY"));
    assert!(!ordinary.contains("VALUE_CANARY"));
}

#[test]
fn helper_envelope_serialization_remains_the_exact_wire_shape() {
    let envelope = canary_envelope();
    let value = serde_json::to_value(&envelope).unwrap();
    assert_eq!(value["op"], "UNKNOWN_OP_CANARY");
    assert_eq!(value["ok"], true);
    assert_eq!(value["detail"], "DETAIL_CANARY");
    assert_eq!(value["access_token"], "ACCESS_CANARY");
    assert_eq!(value["refresh_token"], "REFRESH_CANARY");
    assert_eq!(value["nested"]["deep"], "NESTED_CANARY");
    assert_eq!(value["array"][0], "ARRAY_VALUE_CANARY");
    assert!(value["explicitNull"].is_null());

    let decoded: HelperEnvelope = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(decoded, envelope);
    let roundtrip = serde_json::to_value(decoded).unwrap();
    assert_eq!(roundtrip, value);
}
