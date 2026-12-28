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
        .contains("repeated object member name"));
}

#[test]
fn duplicate_keys_are_compared_decoded_and_per_object() {
    for twice in [
        r#"{"a":1,"a":2}"#,
        r#"{"a":1,"\u0061":2}"#,
        r#"{"x":{"a":1},"x":2}"#,
        r#"[{"a\"b" : 1 , "a\"b":2}]"#,
    ] {
        assert!(
            decode_strict_json(twice.as_bytes())
                .unwrap_err()
                .contains("repeated object member name"),
            "{twice}"
        );
    }
    for once in [
        r#"[{"a":1},{"a":2}]"#,
        r#"{"a":{"a":"a"},"b":["a","a"]}"#,
        r#"{"a":"{\"a\":1,\"a\":2}","b":"}:","c\\":":"}"#,
    ] {
        decode_strict_json(once.as_bytes()).unwrap_or_else(|e| panic!("{once}: {e}"));
    }
}
