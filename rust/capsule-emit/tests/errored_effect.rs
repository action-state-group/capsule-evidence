use capsule_evidence::produce::{build, Disposition, Effect, Input};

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
        irreversibility_class: "reversible".into(),
        effect_attestation: "runtime_claimed".into(),
        ..Default::default()
    };
    let built = build(input(Some(effect))).unwrap();
    let record = serde_json::from_slice(&built.json).unwrap();
    assert!(agent_action_capsule::verify::verify(&record, None).ok);
}
