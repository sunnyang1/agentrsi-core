use super::*;

#[test]
fn fixed_unit_round_half_even() {
    assert_eq!(FixedUnit::from_f64_clamped(0.0000005).micros(), 0); // 0.5 -> even 0
    assert_eq!(FixedUnit::from_f64_clamped(0.0000015).micros(), 2); // 1.5 -> even 2
    assert_eq!(FixedUnit::from_f64_clamped(-1.0), FixedUnit::ZERO);
    assert_eq!(FixedUnit::from_f64_clamped(2.0), FixedUnit::ONE);
    assert_eq!(FixedUnit::from_f64_clamped(f64::NAN), FixedUnit::ZERO);
}

#[test]
fn hash_hex_roundtrip_and_validation() {
    let h = Hash256::from_bytes([0xab; 32]);
    assert_eq!(Hash256::from_hex(&h.to_hex()).unwrap(), h);
    assert!(Hash256::from_hex("abc").is_err());
    assert!(Hash256::from_hex(&"z".repeat(64)).is_err());
}

#[test]
fn id_validation() {
    assert!(StreamId::new("task:abc").is_ok());
    assert!(StreamId::new("").is_err());
    assert!(StreamId::new("a\u{0001}").is_err());
}
