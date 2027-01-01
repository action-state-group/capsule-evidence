use capsule_evidence::capsule::{
    finish_seal, seal_local_record_with_options, LocalRecordHeader, LocalRecordOptions,
};
use capsule_evidence::jcs::compute_capsule_id;
use capsule_evidence::produce::{build, Disposition, Effect, Input};
use serde_json::{json, Map, Value};

fn input(effect: Option<Effect>) -> Input {
    Input {
        action_id: "a".into(),
        action_type: "decide".into(),
        operator: "o".into(),
        developer: "d".into(),
        timestamp: Some("2026-12-29T00:00:00Z".parse().unwrap()),
        epoch_id: String::new(),
        domain: String::new(),
        provenance: String::new(),
        disposition: Some(Disposition {
            decision: "accept".into(),
            approver: "policy".into(),
            human_disposed: false,
            verdict_class: "errored".into(),
            reason_digest: String::new(),
        }),
        effect,
        chain: None,
        references: None,
        model: None,
        compute: None,
        provenance_mode: None,
        extensions: vec![],
    }
}

#[test]
fn errored_needs_an_effect() {
    let refused = build(input(None)).map(|_| ()).unwrap_err().to_string();
    assert!(refused.contains("needs an effect"), "{refused}");
    let effect = Effect {
        effect_type: "pay".into(),
        status: "dispatched".into(),
        irreversibility_class: Some("reversible".into()),
        effect_attestation: "runtime_claimed".into(),
        ..Default::default()
    };
    let built = build(input(Some(effect))).unwrap();
    let record = serde_json::from_slice(&built.json).unwrap();
    assert!(agent_action_capsule::verify::verify(&record, None).ok);
}

/// The two calls that take the record's members as they are: a local record
/// (`verdict_class` option) and a finished body.
#[test]
fn errored_local_record_needs_the_effect_member() {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let header = LocalRecordHeader {
        operator: "o",
        developer: "d",
        model_id: "m",
        provider: "p",
    };
    let options = LocalRecordOptions {
        verdict_class: Some("errored"),
        ..Default::default()
    };
    let seal = |members: Map<String, Value>| {
        seal_local_record_with_options(
            &header,
            "a".into(),
            Map::new(),
            members,
            None,
            None,
            &options,
            &signing_key,
        )
    };
    let refused = seal(Map::new()).unwrap_err().to_string();
    assert!(refused.contains("needs an effect"), "{refused}");
    // An effect that states no status says nothing about what happened.
    let unstated = json!({"type": "pay", "effect_attestation": "runtime_claimed"});
    let refused = seal(Map::from_iter([("effect".to_string(), unstated)]))
        .unwrap_err()
        .to_string();
    assert!(refused.contains("needs an effect"), "{refused}");
    let planned = json!({"type": "pay", "status": "planned"});
    let confirmed = json!({"type": "pay", "status": "confirmed", "response_digest": "a".repeat(64),
                           "effect_attestation": "runtime_claimed"});
    for other in [planned.clone(), confirmed] {
        let refused = seal(Map::from_iter([("effect".to_string(), other)]))
            .unwrap_err()
            .to_string();
        assert!(refused.contains("needs an effect"), "{refused}");
    }
    let effect = json!({"type": "pay", "status": "dispatched", "irreversibility_class": "reversible",
                        "effect_attestation": "runtime_claimed"});
    let record = seal(Map::from_iter([("effect".to_string(), effect)])).unwrap();
    let result = agent_action_capsule::verify::verify(&record, None);
    assert_eq!(record["assurance"]["effect_mode"], "dispatched_unconfirmed");
    assert!(result.ok);
    let mut body = record.as_object().unwrap().clone();
    body.remove("effect");
    let refused = finish_seal(body.clone()).unwrap_err().to_string();
    assert!(refused.contains("needs an effect"), "{refused}");

    // The body's own effect_mode says nothing applied, beside a sent effect.
    let mut claims_none = record.as_object().unwrap().clone();
    claims_none["assurance"]["effect_mode"] = json!("not_applicable");
    let refused = finish_seal(claims_none).unwrap_err().to_string();
    assert!(refused.contains("needs an effect"), "{refused}");

    body.insert("effect".into(), planned);
    let refused = finish_seal(body.clone()).unwrap_err().to_string();
    assert!(refused.contains("needs an effect"), "{refused}");
    body.remove("effect");

    // Only sealing refuses: a record already written without the effect
    // still verifies.
    body.remove("capsule_id");
    body.remove("key_id");
    body.remove("signature");
    let mut written = Value::Object(body);
    written["capsule_id"] = json!(compute_capsule_id(&written).unwrap());
    assert!(agent_action_capsule::verify::verify(&written, None).ok);
}

/// Draft -07 5.5.2: an errored record derives `effect_mode`
/// `dispatched_unconfirmed`. `planned` and `confirmed` do not.
#[test]
fn errored_effect_statuses() {
    let effect = |status: &str| Effect {
        effect_type: "pay".into(),
        status: status.into(),
        irreversibility_class: Some("reversible".into()),
        effect_attestation: if status == "planned" {
            String::new()
        } else {
            "runtime_claimed".into()
        },
        response_digest: if status == "confirmed" {
            "a".repeat(64)
        } else {
            String::new()
        },
        ..Default::default()
    };
    for status in ["planned", "confirmed"] {
        let refused = build(input(Some(effect(status))))
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(refused.contains("needs an effect"), "{refused}");
    }
    for status in ["dispatched", "failed", "reverted"] {
        let built = build(input(Some(effect(status)))).unwrap();
        let record = serde_json::from_slice(&built.json).unwrap();
        assert!(
            agent_action_capsule::verify::verify(&record, None).ok,
            "{status}"
        );
    }
}
