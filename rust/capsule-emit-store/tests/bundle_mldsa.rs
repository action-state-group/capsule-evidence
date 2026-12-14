//! `verify_bundle_with_keys` (Go `VerifyBundleWithKeys`) on a bundle capsule-emit
//! wrote under its ML-DSA-65 default: its records and checkpoint name their key by
//! thumbprint and the bundle carries no public key. The fixture is the Go test's
//! (`go/store/testdata/mldsa_default_bundle.json`), a throwaway key.

use capsule_emit_store::bundle::{verify_bundle, verify_bundle_with_keys};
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

    let mut tree: Value = serde_json::from_slice(&data).unwrap();
    let record = &mut tree["records"][0];
    let mut signature = record["signature"].as_str().unwrap().to_string();
    let last = if signature.ends_with('0') { '1' } else { '0' };
    signature.pop();
    signature.push(last);
    record["signature"] = Value::String(signature);
    let err = verify_bundle_with_keys(&serde_json::to_vec(&tree).unwrap(), &[public]).unwrap_err();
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
