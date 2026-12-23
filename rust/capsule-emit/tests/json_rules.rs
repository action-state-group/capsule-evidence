//! The rules of docs/json-rules.md: the other languages test the same inputs.

use capsule_evidence::produce::{self, *};
use chrono::{TimeZone, Utc};
use serde_json::{json, Value};

fn input() -> Input {
    Input {
        action_id: "json-rules".into(),
        action_type: ACTION_TYPE_FYI.into(),
        operator: "example-org".into(),
        developer: "example-agent@v1".into(),
        timestamp: Some(Utc.with_ymd_and_hms(2026, 10, 1, 8, 0, 0).unwrap()),
        ..Input::default()
    }
}

/// JSON text of arrays nested `depth` levels deep.
fn nested(depth: usize) -> String {
    "[".repeat(depth) + &"]".repeat(depth)
}

fn digest_text(text: &str) -> Result<String, ProduceError> {
    digest_json(&Value::Object(decode_payload(text.as_bytes())?))
}

fn with_deep_member(depth: usize) -> Input {
    Input {
        extensions: vec![Extension {
            name: "deep".into(),
            value: nested(depth).into_bytes(),
        }],
        ..input()
    }
}

#[test]
fn a_byte_order_mark_is_refused() {
    let built = build(input()).unwrap();
    assert!(verify_capsule(&built.json).unwrap().ok);
    let marked = [b"\xef\xbb\xbf".as_slice(), &built.json].concat();
    assert!(decode_payload(&marked).is_err());
    assert!(verify_capsule(&marked).is_err());
}

#[test]
fn a_number_with_a_fraction_or_exponent_is_not_sealed() {
    for text in ["1.0", "1e0", "1.00000000000000001"] {
        assert!(digest_text(&format!("{{\"x\":{text}}}")).is_err(), "{text}");
    }
    // A native whole-number value is not JSON text: it digests as the integer.
    assert_eq!(
        produce::digest_json(&1.0f64).unwrap(),
        produce::digest_json(&json!(1)).unwrap()
    );
}

#[test]
fn nesting_past_128_levels_is_refused() {
    // The object around the arrays is one level.
    digest_text(&format!("{{\"x\":{}}}", nested(127))).unwrap();
    assert!(digest_text(&format!("{{\"x\":{}}}", nested(128))).is_err());

    let built = build(with_deep_member(127)).unwrap();
    assert!(verify_capsule(&built.json).unwrap().ok);
    assert!(build(with_deep_member(128)).is_err());

    // A Capsule one level too deep, made from the valid one: the decoder
    // itself refuses it.
    let too_deep = String::from_utf8(built.json)
        .unwrap()
        .replace(&nested(127), &nested(128));
    let refusal = verify_capsule(too_deep.as_bytes()).unwrap_err().to_string();
    assert!(refusal.contains("128"), "{refusal}");
    assert!(decode_payload(too_deep.as_bytes()).is_err());
}
