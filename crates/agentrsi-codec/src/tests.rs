use super::*;

#[test]
fn legacy_json_matches_python_separators_and_sorting() {
    let mut map = BTreeMap::new();
    map.insert("b".to_string(), LegacyValue::Int(2));
    map.insert("a".to_string(), LegacyValue::Str("x".into()));
    let value = LegacyValue::Object(map);
    assert_eq!(legacy_json_dumps(&value), r#"{"a": "x", "b": 2}"#);
}

#[test]
fn legacy_json_non_ascii_uses_ensure_ascii() {
    assert_eq!(
        legacy_json_dumps(&LegacyValue::Str("中".into())),
        r#""\u4e2d""#
    );
}

#[test]
fn python_float_repr_cases() {
    assert_eq!(python_float_repr(0.5), "0.5");
    assert_eq!(python_float_repr(1.0), "1.0");
    assert_eq!(python_float_repr(0.0000004), "0.0");
}

#[test]
fn canonical_value_rejects_float() {
    let v = serde_json::json!({"a": 1.5});
    assert!(to_canonical(&v).is_err());
}

#[test]
fn canonical_enforces_depth_and_collection_limits() {
    let mut nested = serde_json::json!(0);
    for _ in 0..(MAX_CANON_DEPTH + 5) {
        nested = serde_json::json!([nested]);
    }
    assert!(matches!(
        to_canonical(&nested),
        Err(CodecError::DepthExceeded(_))
    ));
    let wide = serde_json::json!(vec![0u64; MAX_CANON_ITEMS + 1]);
    assert!(matches!(
        to_canonical(&wide),
        Err(CodecError::LimitExceeded(_))
    ));
    let long_key = "k".repeat(MAX_CANON_KEY_LEN + 1);
    let map = serde_json::json!({ long_key: 1 });
    assert!(matches!(
        to_canonical(&map),
        Err(CodecError::LimitExceeded(_))
    ));
}
