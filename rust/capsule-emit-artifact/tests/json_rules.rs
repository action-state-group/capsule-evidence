//! The nesting rule of docs/json-rules.md for a record and its bound content.

use capsule_evidence_artifact::decode_strict_json;

#[test]
fn nesting_past_128_levels_is_refused_and_duplicates_are_found_at_128() {
    let arrays = |depth: usize| "[".repeat(depth) + &"]".repeat(depth);
    decode_strict_json(arrays(128).as_bytes()).unwrap();
    assert!(decode_strict_json(arrays(129).as_bytes()).is_err());
    // Far deeper is refused before anything recurses over it.
    assert!(decode_strict_json(arrays(100_000).as_bytes()).is_err());

    let twice = "[".repeat(127) + r#"{"a":1,"a":2}"# + &"]".repeat(127);
    assert!(decode_strict_json(twice.as_bytes())
        .unwrap_err()
        .contains("duplicate"));
}
