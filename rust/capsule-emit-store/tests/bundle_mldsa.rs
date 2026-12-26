//! `verify_bundle_with_keys` (Go `VerifyBundleWithKeys`) on a bundle capsule-evidence
//! wrote under its ML-DSA-65 default: its records and checkpoint name their key by
//! thumbprint and the bundle carries no public key. The fixture is the Go test's
//! (`go/store/testdata/mldsa_default_bundle.json`), a throwaway key.

use capsule_evidence_store::bundle::{
    verify_bundle, verify_bundle_with_keys, FINDING_RECORD_SIGNER_UNTRUSTED,
};
use serde_json::Value;

fn fixture() -> (Vec<u8>, String, Vec<u8>) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../go/store/testdata");
    let data = std::fs::read(dir.join("mldsa_default_bundle.json")).unwrap();
    let meta: Value =
        serde_json::from_slice(&std::fs::read(dir.join("mldsa_default_bundle.meta.json")).unwrap())
            .unwrap();
    let log_id = meta["log_id"].as_str().unwrap().to_string();
    let public = hex::decode(meta["public_key"].as_str().unwrap()).unwrap();
    (data, log_id, public)
}

#[test]
fn a_key_authenticates_an_ml_dsa_checkpoint() {
    let (data, log_id, public) = fixture();
    // From its bytes alone the checkpoint cannot be authenticated.
    if let Ok(bare) = verify_bundle(&data) {
        assert!(!bare.anchor_authenticated);
    }
    let verified = verify_bundle_with_keys(&data, &[public]).unwrap();
    assert!(verified.anchor_authenticated);
    assert_eq!(verified.log_id, log_id);
    assert!(!verified.anchor_key_id.is_empty());
}

#[test]
fn another_key_or_another_log_does_not_authenticate_it() {
    let (data, log_id, public) = fixture();
    let mut other = public.clone();
    other[0] ^= 0xff;
    if let Ok(verified) = verify_bundle_with_keys(&data, &[other]) {
        assert!(!verified.anchor_authenticated);
    }
    // A bundle that names another log is not vouched for by this key.
    let moved = String::from_utf8(data)
        .unwrap()
        .replace(&log_id, &format!("00{}", &log_id[2..]));
    if let Ok(verified) = verify_bundle_with_keys(moved.as_bytes(), &[public]) {
        assert!(!verified.anchor_authenticated);
    }
}

#[test]
fn a_key_of_no_known_size_is_refused() {
    let (data, _, _) = fixture();
    let err = verify_bundle_with_keys(&data, &[vec![1, 2, 3]]).unwrap_err();
    assert!(err.to_string().starts_with("invalid: public key"), "{err}");
}

#[test]
fn the_limits_apply_before_the_keys_are_read() {
    let deep = vec![b'['; 100];
    let err = verify_bundle_with_keys(&deep, &[vec![1, 2, 3]]).unwrap_err();
    assert!(err.0.contains("limit: bundle depth"), "{}", err.0);
}

#[test]
fn a_bundle_that_names_no_log_binds_no_checkpoint_key() {
    let (data, _, public) = fixture();
    let mut tree: Value = serde_json::from_slice(&data).unwrap();
    tree.as_object_mut().unwrap().remove("checkpoint");
    let bare = serde_json::to_vec(&tree).unwrap();
    match verify_bundle_with_keys(&bare, &[public]) {
        Ok(verified) => assert!(!verified.anchor_authenticated),
        Err(err) => assert!(!err.0.contains("names no checkpoint log"), "{}", err.0),
    }
}

#[test]
fn with_no_key_it_is_verify_bundle() {
    let (data, _, _) = fixture();
    let a = verify_bundle(&data);
    let b = verify_bundle_with_keys(&data, &[]);
    assert_eq!(a.is_ok(), b.is_ok());
    if let (Ok(a), Ok(b)) = (a, b) {
        assert_eq!(a.anchor_authenticated, b.anchor_authenticated);
    }
}

#[test]
fn a_flipped_record_signature_is_refused() {
    let (data, _, public) = fixture();
    verify_bundle_with_keys(&data, std::slice::from_ref(&public)).unwrap();

    let err = verify_bundle_with_keys(&flip_record_signature(&data), &[public]).unwrap_err();
    assert!(err.0.contains("record signatures"), "{}", err.0);
}

#[test]
fn a_key_does_not_turn_a_refusal_into_success() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../go/store/testdata/derived-report/bundle.json");
    let mut tree: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut cose = tree["checkpoint"]["cose"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    let at = cose.len() - 5;
    cose[at] = if cose[at] == b'A' { b'B' } else { b'A' };
    tree["checkpoint"]["cose"] = Value::String(String::from_utf8(cose).unwrap());
    let tampered = serde_json::to_vec(&tree).unwrap();
    assert!(verify_bundle(&tampered).is_err());

    let (_, _, public) = fixture();
    assert!(verify_bundle_with_keys(&tampered, &[public]).is_err());
}

/// The keyed call errs wherever the plain call errs: keys add authentication
/// and resolve more record signatures, and never make a refusal succeed.
#[test]
fn the_keyed_call_errs_where_the_plain_call_errs() {
    let (mldsa, _, public) = fixture();
    let ed = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../go/store/testdata/derived-report/bundle.json"),
    )
    .unwrap();
    let edit = |data: &[u8], f: &dyn Fn(&mut Value)| {
        let mut tree: Value = serde_json::from_slice(data).unwrap();
        f(&mut tree);
        serde_json::to_vec(&tree).unwrap()
    };
    let flip = |t: &mut Value| {
        let mut cose = t["checkpoint"]["cose"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec();
        let at = cose.len() - 5;
        cose[at] = if cose[at] == b'A' { b'B' } else { b'A' };
        t["checkpoint"]["cose"] = Value::String(String::from_utf8(cose).unwrap());
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("ml-dsa as written", mldsa.clone()),
        ("ed25519 as written", ed.clone()),
        (
            "ml-dsa no checkpoint",
            edit(&mldsa, &|t| {
                t.as_object_mut().unwrap().remove("checkpoint");
            }),
        ),
        ("ed25519 tampered cose", edit(&ed, &flip)),
        (
            "ed25519 other log id",
            edit(&ed, &|t| {
                t["checkpoint"]["log_id"] = Value::String("other-log".into())
            }),
        ),
        (
            "ml-dsa other log id",
            edit(&mldsa, &|t| {
                t["checkpoint"]["log_id"] = Value::String("other-log".into())
            }),
        ),
        (
            "ml-dsa flipped record",
            edit(&mldsa, &|t| {
                let mut sig = t["records"][0]["signature"].as_str().unwrap().to_string();
                let last = if sig.ends_with('0') { '1' } else { '0' };
                sig.pop();
                sig.push(last);
                t["records"][0]["signature"] = Value::String(sig);
            }),
        ),
        (
            "ed25519 mmr size changed",
            edit(&ed, &|t| t["checkpoint"]["mmr_size"] = Value::from(1)),
        ),
        ("not an object", b"[]".to_vec()),
    ];
    for (name, data) in cases {
        let plain = verify_bundle(&data);
        let keyed = verify_bundle_with_keys(&data, std::slice::from_ref(&public));
        if plain.is_err() {
            assert!(keyed.is_err(), "{name}: plain refuses, keyed does not");
        }
    }
    assert!(verify_bundle(&mldsa).is_ok());
}

/// Drops `checkpoint.cose` and nothing else.
fn without_checkpoint_cose(data: &[u8]) -> Vec<u8> {
    let mut tree: Value = serde_json::from_slice(data).unwrap();
    tree["checkpoint"]
        .as_object_mut()
        .unwrap()
        .remove("cose")
        .unwrap();
    serde_json::to_vec(&tree).unwrap()
}

#[test]
fn a_bundle_with_no_checkpoint_cose_is_not_fully_verified() {
    let (data, _, public) = fixture();
    // The signed original is the control: the same checks pass under its key.
    verify_bundle_with_keys(&data, std::slice::from_ref(&public))
        .unwrap()
        .fully_verified()
        .unwrap();
    let stripped = without_checkpoint_cose(&data);
    for verified in [
        verify_bundle(&stripped).unwrap(),
        verify_bundle_with_keys(&stripped, std::slice::from_ref(&public)).unwrap(),
    ] {
        assert!(!verified.anchor_authenticated);
        assert!(
            verified.fully_verified().is_err(),
            "interval coverage: {:?}",
            verified.claims.interval_coverage
        );
    }
}

/// Changes the last hex digit of the first record's producer signature.
fn flip_record_signature(data: &[u8]) -> Vec<u8> {
    let mut tree: Value = serde_json::from_slice(data).unwrap();
    let record = &mut tree["records"][0];
    let mut signature = record["signature"].as_str().unwrap().to_string();
    let last = if signature.ends_with('0') { '1' } else { '0' };
    signature.pop();
    signature.push(last);
    record["signature"] = Value::String(signature);
    serde_json::to_vec(&tree).unwrap()
}

#[test]
fn the_plain_call_refuses_a_failed_record_signature() {
    // An Ed25519 record carries its key, so the plain call judges it.
    let data = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../go/store/testdata/derived-report/bundle.json"),
    )
    .unwrap();
    verify_bundle(&data).unwrap();
    let err = verify_bundle(&flip_record_signature(&data)).unwrap_err();
    assert!(err.0.contains("record signatures"), "{}", err.0);
    assert!(err.0.contains("producer_signature_invalid"), "{}", err.0);
}

#[test]
fn the_plain_call_does_not_judge_an_unresolved_record_signature() {
    let (data, _, public) = fixture();
    let flipped = flip_record_signature(&data);
    verify_bundle(&flipped).unwrap();
    let err = verify_bundle_with_keys(&flipped, &[public]).unwrap_err();
    assert!(err.0.contains("record signatures"), "{}", err.0);
}

#[test]
fn unsigned_and_unchecked_records_are_named_in_findings() {
    let data = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../go/store/testdata/derived-report/bundle.json"),
    )
    .unwrap();
    let signed = verify_bundle(&data).unwrap();
    let mut tree: Value = serde_json::from_slice(&data).unwrap();
    let record = tree["records"][0].as_object_mut().unwrap();
    record.remove("signature");
    record.remove("key_id");
    let id = record["capsule_id"].as_str().unwrap().to_string();
    let verified = verify_bundle(&serde_json::to_vec(&tree).unwrap()).unwrap();
    let mut want = signed.findings.clone();
    want.push(format!("producer_signature_unclaimed:{id}"));
    assert_eq!(verified.findings, want);
    verified.fully_verified().unwrap();

    // One unchecked finding a record, in record order; none under the key.
    let (mldsa, _, public) = fixture();
    let signature_findings = |v: &capsule_evidence_store::bundle::VerifiedBundle| {
        v.findings
            .iter()
            .filter(|f| f.starts_with("producer_signature_"))
            .cloned()
            .collect::<Vec<_>>()
    };
    let verified = verify_bundle(&mldsa).unwrap();
    let want: Vec<String> = verified
        .records
        .iter()
        .map(|r| format!("producer_signature_unchecked:{}", r.record_id))
        .collect();
    assert!(!want.is_empty());
    assert_eq!(signature_findings(&verified), want);
    let verified = verify_bundle_with_keys(&mldsa, &[public]).unwrap();
    assert!(signature_findings(&verified).is_empty());
}

/// `data` with its ML-DSA-65 record key in a `record-keys/v1` block.
fn carrying_its_key(data: &[u8], public: &[u8]) -> Vec<u8> {
    // The deterministic COSE_Key {1: 7 (AKP), 3: -49 (ML-DSA-65), -1: public}.
    assert_eq!(public.len(), 1952);
    let mut key = vec![0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0];
    key.extend_from_slice(public);
    let mut tree: Value = serde_json::from_slice(data).unwrap();
    tree["extensions"] = serde_json::json!({"record-keys/v1": {"cose_keys": [hex::encode(key)]}});
    serde_json::to_vec(&tree).unwrap()
}

#[test]
fn a_record_verified_only_under_a_carried_key_is_named() {
    let (data, _, public) = fixture();
    let carrying = carrying_its_key(&data, &public);
    let mut wrong = public.clone();
    wrong[0] ^= 0xff;
    for (who, keys, trusted) in [
        ("no key", vec![], false),
        ("a wrong key", vec![wrong], false),
        ("the signer's key", vec![public], true),
    ] {
        let verified = verify_bundle_with_keys(&carrying, &keys).unwrap();
        let named: Vec<String> = verified
            .findings
            .iter()
            .filter(|f| {
                f.starts_with("producer_signature_")
                    || f.starts_with(FINDING_RECORD_SIGNER_UNTRUSTED)
            })
            .cloned()
            .collect();
        let want: Vec<String> = verified
            .records
            .iter()
            .filter(|_| !trusted)
            .flat_map(|r| {
                [
                    format!("producer_signature_unchecked:{}", r.record_id),
                    format!("record_signer_untrusted:{}", r.record_id),
                ]
            })
            .collect();
        assert!(!verified.records.is_empty(), "{who}");
        assert_eq!(named, want, "{who}");
    }
}

#[test]
fn a_bad_signature_a_carried_key_resolves_is_refused() {
    let (data, _, public) = fixture();
    let flipped = carrying_its_key(&flip_record_signature(&data), &public);
    for keys in [vec![], vec![public]] {
        let err = verify_bundle_with_keys(&flipped, &keys).unwrap_err();
        assert!(err.0.contains("producer_signature_invalid"), "{}", err.0);
    }
}
