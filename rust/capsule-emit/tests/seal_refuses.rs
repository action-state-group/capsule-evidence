//! The sealing functions never return a record that Agent Action Capsule
//! Class 1 verification refuses (capsule-evidence#804).

mod common;

use agent_action_capsule::verify::verify;
use capsule_evidence::capsule::{
    capsule_reference, finish_seal, payload_bytes, seal, seal_body, seal_local_record_with_options,
    CapsuleInput, LocalRecordHeader, LocalRecordOptions, SealError,
    CITATION_PURPOSE_COUNTERPARTY_HALF,
};
use capsule_evidence::jcs::JcsError;
use capsule_evidence::settlement::{amount, build_leg, seal_leg, SealLegError};
use ed25519_dalek::SigningKey;
use serde_json::{json, Map, Value};

fn input() -> CapsuleInput {
    common::capsule_input("seal-refuses", 1, None)
}

fn header() -> LocalRecordHeader<'static> {
    LocalRecordHeader {
        operator: "op",
        developer: "dev",
        provider: "provider",
        model_id: "model",
    }
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn local(options: LocalRecordOptions<'_>, members: Map<String, Value>) -> Result<Value, SealError> {
    seal_local_record_with_options(
        &header(),
        "example/local/1".into(),
        Map::new(),
        members,
        None,
        None,
        &options,
        &key(),
    )
}

fn assert_refused(result: Result<Value, SealError>, code: &str) {
    match result {
        Err(SealError::Class1(err)) => assert!(
            err.findings
                .iter()
                .any(|f| f.code == code && f.severity == "error"),
            "{code} not in {err}"
        ),
        other => panic!("expected a Class 1 refusal for {code}, got {other:?}"),
    }
}

type Change = fn(&mut CapsuleInput);

#[test]
fn seal_refuses_what_the_verifier_refuses() {
    let rows: [(&str, Change); 3] = [
        ("action_type_invalid", |i| i.action_type = "other".into()),
        ("approver_invalid", |i| {
            i.disposition_approver = "someone".into()
        }),
        ("verdict_effect_conflict", |i| {
            i.disposition_verdict_class = "blocked".into()
        }),
    ];
    for (code, change) in rows {
        let mut i = input();
        change(&mut i);
        assert_refused(seal(&i), code);
    }
}

/// The bytes the crate writes, member order included.
#[test]
fn a_record_that_verifies_keeps_its_bytes_and_id() {
    let mut body = seal_body(&input()).unwrap();
    body.insert("x-profile".into(), json!({"k": 1}));
    let capsule = finish_seal(body).unwrap();
    let expected = concat!(
        r#"{"spec_version":"draft-mih-scitt-agent-action-capsule-05","format_version":"4","#,
        r#""capsule_id":"75b0f8aa966dda93939d9d01e49aca340cfa903a30b88dc75e0d6c5d93b3d29b","#,
        r#""canonicalization_id":"jcs","action_id":"example/seal-refuses/00000001","#,
        r#""action_type":"decide","operator":"example-operator","#,
        r#""developer":"capsule-emit/seal-refuses-test","timestamp":"2026-09-28T00:00:00Z","#,
        r#""domain":"action","provenance":"collector","model_attestation":{"#,
        r#""model_id":"example-model","provider":"example-provider","compute_attestation":{"#,
        r#""agent_input_digest":"0000000000000000000000000000000000000000000000000000000000000001","#,
        r#""agent_output_digest":"0000000000000000000000000000000000000000000000000000000000000002","#,
        r#""runtime":{"name":"seal-refuses-runtime"},"attestation_refs":[],"#,
        r#""store_nonce":"000000000000000000000000000000000000000000000000000000005eed0001"}},"#,
        r#""effect":{"status":"confirmed","type":"inference_completion","#,
        r#""irreversibility_class":"two_way","#,
        r#""effect_attestation":"gate_executed","#,
        r#""request_digest":"0000000000000000000000000000000000000000000000000000000000000001","#,
        r#""response_digest":"0000000000000000000000000000000000000000000000000000000000000002"},"#,
        r#""assurance":{"attestation_mode":"self_attested","effect_mode":"confirmed","#,
        r#""ledger_mode":"standalone"},"disposition":{"decision":"accept","approver":"policy","#,
        r#""human_disposed":false,"verdict_class":"executed"},"x-profile":{"k":1}}"#,
    );
    assert_eq!(
        String::from_utf8(payload_bytes(&capsule)).unwrap(),
        expected
    );
}

/// What a caller adds to a `seal_body` draft is verified when it is sealed.
#[test]
fn finish_seal_refuses_what_the_caller_added_to_the_draft() {
    let parent = "3".repeat(64);
    let mut i = input();
    i.chain = Some(common::follows(&parent));
    let mut body = seal_body(&i).unwrap();
    body.insert(
        "references".into(),
        json!([capsule_reference(
            &parent,
            CITATION_PURPOSE_COUNTERPARTY_HALF
        )]),
    );
    assert_refused(finish_seal(body), "reference_duplicates_chain_parent");
}

#[test]
fn a_local_record_is_refused_for_what_the_verifier_refuses() {
    assert_refused(
        local(
            LocalRecordOptions {
                action_type: Some("other"),
                ..Default::default()
            },
            Map::new(),
        ),
        "action_type_invalid",
    );
    assert_refused(
        local(
            LocalRecordOptions {
                approver: Some("someone"),
                ..Default::default()
            },
            Map::new(),
        ),
        "approver_invalid",
    );

    // `blocked` is fine on a record with no effect, and conflicts with one a
    // profile adds.
    let blocked = LocalRecordOptions {
        verdict_class: Some("blocked"),
        ..Default::default()
    };
    local(blocked, Map::new()).unwrap();
    let mut members = Map::new();
    members.insert(
        "effect".into(),
        json!({
            "status": "confirmed",
            "type": "inference_completion",
            "irreversibility_class": "two_way",
            "response_digest": "d".repeat(64),
            "effect_attestation": "gate_executed",
        }),
    );
    assert_refused(local(blocked, members), "verdict_effect_conflict");
}

/// Only an error finding refuses: a warning or an informational finding is
/// the reader's to weigh.
#[test]
fn warnings_and_informational_findings_do_not_refuse() {
    let mut unregistered = input();
    unregistered.disposition_verdict_class = "example-verdict".into();
    let mut dishonest = input();
    dishonest.disposition_human_disposed = true;
    for (i, code, severity) in [
        (unregistered, "unknown_registry_value", "info"),
        (dishonest, "dishonest_human_disposed", "warning"),
    ] {
        let result = verify(&seal(&i).unwrap(), None);
        assert!(result.ok);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.code == code && f.severity == severity),
            "{:?}",
            result.findings
        );
    }
}

#[test]
fn a_settlement_leg_is_refused_for_what_the_verifier_refuses() {
    let member = build_leg(
        "payee_observed",
        "payee",
        [
            ("terms_ref", json!("a".repeat(64))),
            ("received", amount(995, "BTC", 11)),
            ("receive_fee", amount(5, "BTC", 11)),
            (
                "payment_ref",
                json!({"type": "ln.payment_hash", "value": "b".repeat(64)}),
            ),
            ("status", json!("settled")),
            ("observed_at", json!("2026-10-02T02:41:16Z")),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
    )
    .unwrap();
    let parent = "3".repeat(64);
    let sealed = seal_leg(
        &header(),
        "example/settlement/1".into(),
        member,
        Some(json!([capsule_reference(
            &parent,
            CITATION_PURPOSE_COUNTERPARTY_HALF
        )])),
        Some(common::follows(&parent)),
        &key(),
    );
    match sealed {
        Err(SealLegError::Seal(err)) => {
            assert_refused(Err(err), "reference_duplicates_chain_parent")
        }
        other => panic!("expected a seal refusal, got {other:?}"),
    }
}

/// Numbers JCS cannot carry keep their own error.
#[test]
fn a_number_jcs_cannot_carry_is_still_a_canonicalization_error() {
    let sealed = |x: Value| {
        let mut i = input();
        i.runtime = json!({"name": "runtime", "x": x});
        seal(&i)
    };
    assert!(matches!(
        sealed(json!(1.5)),
        Err(SealError::Jcs(JcsError::FloatInDigest))
    ));
    assert!(matches!(
        sealed(json!(9_007_199_254_740_992_u64)),
        Err(SealError::Jcs(JcsError::UnsafeInteger))
    ));
}

fn dispatched_assurance() -> Value {
    json!({"attestation_mode": "self_attested", "effect_mode": "dispatched_unconfirmed",
           "ledger_mode": "standalone"})
}

fn assert_effect_refused(result: Result<Value, SealError>, text: &str, row: &str) {
    match result {
        Err(SealError::EffectInvariant(why)) => assert!(why.contains(text), "{row}: {why}"),
        other => panic!("{row}: expected a refusal, got {other:?}"),
    }
}

#[test]
fn seal_refuses_an_effect_without_a_class_or_with_an_unknown_status() {
    let mut i = input();
    i.effect_irreversibility_class = Some(String::new());
    assert_effect_refused(seal(&i), "irreversibility_class", "empty class");
    let mut i = input();
    i.effect_status = "done".into();
    assert_effect_refused(seal(&i), "effect status", "unknown status");
    let sealed = seal(&input()).unwrap();
    assert_eq!(sealed["effect"]["irreversibility_class"], "two_way");
    let mut i = input();
    i.effect_irreversibility_class = None;
    let not_stated = seal(&i).unwrap();
    let effect = not_stated["effect"].as_object().unwrap();
    assert!(!effect.contains_key("irreversibility_class"));
    assert_ne!(not_stated["capsule_id"], sealed["capsule_id"]);
}

/// The calls that take the effect as the caller wrote it: a local record's
/// member and a finished body.
#[test]
fn an_effect_the_caller_wrote_states_its_class_and_a_known_status() {
    let effect = json!({"type": "pay", "status": "dispatched", "effect_attestation": "runtime_claimed",
                        "irreversibility_class": "one_way_consequential"});
    let with = |name: &str, value: Option<Value>| {
        let mut changed = effect.clone();
        match value {
            Some(value) => changed[name] = value,
            None => drop(changed.as_object_mut().unwrap().remove(name)),
        }
        changed
    };
    let class = "irreversibility_class";
    let rows = [
        (with(class, None), class),
        (with(class, Some(json!(""))), class),
        (with(class, Some(json!(1))), class),
        (with("status", Some(json!("done"))), "effect status"),
        (with("status", None), "effect status"),
        (json!("done"), "effect status"),
    ];
    let options = LocalRecordOptions::default;
    let member = |effect: Value| Map::from_iter([("effect".to_string(), effect)]);
    for (changed, text) in rows {
        let row = changed.to_string();
        assert_effect_refused(local(options(), member(changed.clone())), text, &row);
        let mut body = seal_body(&input()).unwrap();
        body.insert("effect".into(), changed);
        assert_effect_refused(finish_seal(body), text, &row);
    }

    // Null: the caller does not know the class. The record has no such member.
    let not_known = with(class, Some(Value::Null));
    let sealed = local(options(), member(not_known.clone())).unwrap();
    assert_eq!(sealed["effect"], with(class, None));
    let mut body = seal_body(&input()).unwrap();
    body.insert("effect".into(), not_known);
    body.insert("assurance".into(), dispatched_assurance());
    assert_eq!(finish_seal(body).unwrap()["effect"], with(class, None));

    let without = local(options(), Map::new()).unwrap();
    assert!(without.get("effect").is_none());
}
