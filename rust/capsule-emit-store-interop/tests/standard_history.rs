// SPDX-License-Identifier: Apache-2.0
//! `standard_history/1` answered by the crate's responder
//! (evidencebook#328), against the vectors Go writes
//! (`testdata/standard-history-respond/vectors.json`): the same recipe
//! (keys, clock, records) gives the same reply octets for each case, and a
//! staple built from the book is one the staple checker accepts.

use capsule_evidence_store::answer::anchor_digest;
use capsule_evidence_store::ask::Entry;
use capsule_evidence_store::derivation::Derivations;
use capsule_evidence_store::record::EpistemicType;
use capsule_evidence_store::respond::{
    respond, CardDerivation, DeriveInput, HeldRecord, RespondOptions, Responder, ResponderPolicy,
    SharePolicy,
};
use capsule_evidence_store::standard_history::{
    controller_class, derive_card, AsOf, Policy, StandardHistoryError, StandardHistorySource,
    Window,
};
use capsule_evidence_store::staple::{
    check_staple, check_staple_with, staple_standard_history, CardCheckError, CardChecker,
    CardState, CardVerdict, PropertyRow,
};
use capsule_evidence_store_interop::{epoch, Clock, MemBook};
use ed25519_dalek::SigningKey;
use evidence_request::envelope::{parse_reply, Binding, Reply};
use serde_json::{json, Value};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../go/store/testdata/standard-history-respond/vectors.json"
    ))
    .unwrap()
}

fn seed(v: &Value, key: &str) -> SigningKey {
    SigningKey::from_bytes(
        &hex::decode(v[key].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    )
}

fn book(v: &Value) -> MemBook {
    let clock = Clock::at(epoch(2026, 9, 26) + 12 * 3600);
    let mut book = MemBook::open(
        v["book_id"].as_str().unwrap(),
        v["operator"].as_str().unwrap(),
        seed(v, "signer_seed"),
        v["log_id"].as_str().unwrap(),
        seed(v, "log_seed"),
        clock,
    );
    for e in v["entries"].as_array().unwrap() {
        let counterparty = e["counterparty_ref"].as_str().map(str::to_string);
        let entry = Entry {
            record_type: e["record_type"].as_str().unwrap().into(),
            epistemic_type: match e["epistemic_type"].as_str().unwrap() {
                "producer_claim" => EpistemicType::ProducerClaim,
                _ => EpistemicType::ObservedEvent,
            },
            links: Vec::new(),
            statement: e.get("statement").cloned().unwrap_or(Value::Null),
        };
        book.append_with(&entry, |h| h.counterparty_ref = counterparty)
            .unwrap();
    }
    book
}

/// The test host of Go's `dealsOf`: one deal per `deal_terms` record, its
/// statement with the record id as the deal and the commit time as the
/// agreement.
fn source(v: &Value, holder_kind: &str) -> StandardHistorySource {
    let digest = v["policy_digest"].as_str().unwrap().to_string();
    let months = v["policy_months"].as_u64().unwrap();
    StandardHistorySource {
        holder_kind: holder_kind.into(),
        inputs: Box::new(move |_, records| {
            let deals = records
                .iter()
                .filter(|r| r.header["record_type"] == "deal_terms")
                .map(|r| {
                    let mut deal = r.header["statement"].clone();
                    deal["deal"] = json!(r.record.digest);
                    deal["agreed_at"] = r.header["committed_at"].clone();
                    deal
                })
                .collect();
            Ok((
                Policy {
                    digest: digest.clone(),
                    window: Window::Months(months),
                },
                deals,
            ))
        }),
    }
}

fn ask(
    book: &mut MemBook,
    responder: &Responder<'_>,
    request: &str,
    requester: Option<&str>,
) -> Vec<u8> {
    let opts = RespondOptions {
        authenticated_requester: requester,
        policy: SharePolicy::default(),
    };
    respond(book, responder, request.as_bytes(), Binding::Json, &opts)
        .unwrap()
        .0
}

#[test]
fn the_crate_answers_as_go_does() {
    let v = vectors();
    for scenario in v["scenarios"].as_array().unwrap() {
        let mut b = book(&v);
        let signer = b.signer().clone();
        let host = source(&v, scenario["holder_kind"].as_str().unwrap());
        let derivations = Derivations::new();
        let policy = ResponderPolicy {
            refusal_policy: capsule_evidence_store::respond::RefusalPolicy::Specific,
            ..Default::default()
        };
        let responder = Responder {
            signer: &signer,
            derivations: &derivations,
            policy: &policy,
            standard_history: scenario["source"].as_bool().unwrap().then_some(&host),
            card_derivation: None,
        };
        let pin = anchor_digest(&b.cut().unwrap());
        assert_eq!(pin, scenario["pin"], "{}", scenario["name"]);
        for case in scenario["cases"].as_array().unwrap() {
            let name = format!("{}/{}", scenario["name"], case["name"]);
            let requester = case["requester"].as_str().filter(|r| !r.is_empty());
            let reply = ask(
                &mut b,
                &responder,
                case["request"].as_str().unwrap(),
                requester,
            );
            assert_eq!(
                String::from_utf8(reply.clone()).unwrap(),
                case["reply"].as_str().unwrap(),
                "{name}"
            );
            match parse_reply(&reply, Binding::Json).unwrap() {
                Reply::Envelope(e) => {
                    assert_eq!(case["outcome"], "artifact", "{name}");
                    assert_eq!(
                        String::from_utf8(e.artifact).unwrap(),
                        case["artifact"].as_str().unwrap()
                    );
                }
                Reply::Refusal(r) => assert_eq!(case["outcome"], r["reason"], "{name}"),
            }
        }
    }
}

#[test]
fn a_stranger_never_reaches_the_hosts_inputs() {
    let v = vectors();
    let mut b = book(&v);
    let signer = b.signer().clone();
    let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = reads.clone();
    let inner = source(&v, "person");
    let host = StandardHistorySource {
        holder_kind: "person".into(),
        inputs: Box::new(move |anchor, records| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (inner.inputs)(anchor, records)
        }),
    };
    let derivations = Derivations::new();
    let policy = ResponderPolicy {
        refusal_policy: capsule_evidence_store::respond::RefusalPolicy::Specific,
        ..Default::default()
    };
    let responder = Responder {
        signer: &signer,
        derivations: &derivations,
        policy: &policy,
        standard_history: Some(&host),
        card_derivation: None,
    };
    let pin = anchor_digest(&b.cut().unwrap());
    let request = format!(
        r#"{{"coverage":{{"expected_pin":"{pin}"}},"derivation":"standard_history/1","profile":"evidence-interop/0","subject":{{"full_history":null}}}}"#
    );
    let refused = ask(&mut b, &responder, &request, None);
    assert!(matches!(
        parse_reply(&refused, Binding::Json).unwrap(),
        Reply::Refusal(r) if r["reason"] == "not_authorized"
    ));
    assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
    let answered = ask(&mut b, &responder, &request, Some("mallory"));
    assert!(matches!(
        parse_reply(&answered, Binding::Json).unwrap(),
        Reply::Envelope(_)
    ));
    assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn inputs_that_make_no_standard_card_are_an_error_never_a_card() {
    let v = vectors();
    let mut b = book(&v);
    let signer = b.signer().clone();
    let host = StandardHistorySource {
        holder_kind: "person".into(),
        inputs: Box::new(|_, _| Err(StandardHistoryError("no inputs".into()))),
    };
    let derivations = Derivations::new();
    let policy = ResponderPolicy {
        refusal_policy: capsule_evidence_store::respond::RefusalPolicy::Specific,
        ..Default::default()
    };
    let responder = Responder {
        signer: &signer,
        derivations: &derivations,
        policy: &policy,
        standard_history: Some(&host),
        card_derivation: None,
    };
    let pin = anchor_digest(&b.cut().unwrap());
    let request = format!(
        r#"{{"coverage":{{"expected_pin":"{pin}"}},"derivation":"standard_history/1","profile":"evidence-interop/0","subject":{{"full_history":null}}}}"#
    );
    let opts = RespondOptions {
        authenticated_requester: Some("carol"),
        policy: SharePolicy::default(),
    };
    let err = respond(&mut b, &responder, request.as_bytes(), Binding::Json, &opts).unwrap_err();
    assert!(err.to_string().contains("no inputs"), "{err}");
}

#[test]
fn a_responder_with_an_invalid_holder_kind_answers_nothing() {
    let v = vectors();
    let mut b = book(&v);
    let signer = b.signer().clone();
    let host = source(&v, "agent");
    let derivations = Derivations::new();
    let policy = ResponderPolicy {
        refusal_policy: capsule_evidence_store::respond::RefusalPolicy::Specific,
        ..Default::default()
    };
    let responder = Responder {
        signer: &signer,
        derivations: &derivations,
        policy: &policy,
        standard_history: Some(&host),
        card_derivation: None,
    };
    let opts = RespondOptions {
        authenticated_requester: Some("carol"),
        policy: SharePolicy::default(),
    };
    let pin = anchor_digest(&b.cut().unwrap());
    let request = format!(
        r#"{{"coverage":{{"expected_pin":"{pin}"}},"derivation":"standard_history/1","profile":"evidence-interop/0","subject":{{"full_history":null}}}}"#
    );
    let err = respond(&mut b, &responder, request.as_bytes(), Binding::Json, &opts).unwrap_err();
    assert!(err.to_string().contains("neither person nor node"), "{err}");
    assert!(staple_standard_history(&mut b, &responder).is_err());
}

#[test]
fn a_source_needs_a_holder_kind() {
    let v = vectors();
    assert!(source(&v, "person").validate().is_ok());
    assert!(source(&v, "node").validate().is_ok());
    assert!(source(&v, "agent").validate().is_err());
    assert!(source(&v, "").validate().is_err());
}

#[test]
fn a_staple_of_the_standard_card_passes_the_checker() {
    let v = vectors();
    let mut b = book(&v);
    let signer = b.signer().clone();
    let host = source(&v, "node");
    let derivations = Derivations::new();
    let policy = ResponderPolicy {
        refusal_policy: capsule_evidence_store::respond::RefusalPolicy::Specific,
        ..Default::default()
    };
    let responder = Responder {
        signer: &signer,
        derivations: &derivations,
        policy: &policy,
        standard_history: Some(&host),
        card_derivation: None,
    };
    let staple = staple_standard_history(&mut b, &responder).unwrap();
    let holder = hex::encode(signer.verifying_key().to_bytes());
    let checked = check_staple(&staple.request, &staple.reply, &holder).unwrap();
    assert_eq!(checked.derivation, "standard_history/1");
    let card: Value = serde_json::from_slice(&checked.artifact).unwrap();
    assert_eq!(card["holder_kind"], "node");
    assert_eq!(card["controller_class"], "node_declared");

    // A responder with no source refuses its own request.
    let bare = Responder {
        standard_history: None,
        ..responder
    };
    let err = staple_standard_history(&mut b, &bare).unwrap_err();
    assert!(err.to_string().contains("refused its own"), "{err}");
}

/// The host's side of Go's `dealsOf` as a registered derivation: the same
/// recipe as [`source`], from plain values only.
fn derivation(v: &Value, holder_kind: &str) -> Box<CardDerivation> {
    let digest = v["policy_digest"].as_str().unwrap().to_string();
    let months = v["policy_months"].as_u64().unwrap();
    let kind = holder_kind.to_string();
    Box::new(move |input: &DeriveInput| {
        let deals: Vec<Value> = input
            .records
            .iter()
            .filter(|r: &&HeldRecord| r.header["record_type"] == "deal_terms")
            .map(|r| {
                let mut deal = r.header["statement"].clone();
                deal["deal"] = json!(r.record.digest);
                deal["agreed_at"] = r.header["committed_at"].clone();
                deal
            })
            .collect();
        let as_of = AsOf {
            anchor: input.anchor.clone(),
            anchor_time: input.anchor_time.clone(),
            first_checkpoint_time: input.first_checkpoint_time.clone(),
        };
        let policy = Policy {
            digest: digest.clone(),
            window: Window::Months(months),
        };
        Ok(derive_card(
            &kind,
            controller_class(&kind)?,
            &as_of,
            &policy,
            &deals,
        )?)
    })
}

fn responder_with<'a>(
    signer: &'a SigningKey,
    derivations: &'a Derivations,
    policy: &'a ResponderPolicy,
    card_derivation: Option<&'a CardDerivation>,
) -> Responder<'a> {
    Responder {
        signer,
        derivations,
        policy,
        standard_history: None,
        card_derivation,
    }
}

fn specific() -> ResponderPolicy {
    ResponderPolicy {
        refusal_policy: capsule_evidence_store::respond::RefusalPolicy::Specific,
        ..Default::default()
    }
}

#[test]
fn a_registered_derivation_answers_the_reply_octets_byte_for_byte() {
    let v = vectors();
    for scenario in v["scenarios"].as_array().unwrap() {
        let mut b = book(&v);
        let signer = b.signer().clone();
        let host = derivation(&v, scenario["holder_kind"].as_str().unwrap());
        let derivations = Derivations::new();
        let policy = specific();
        let registered = scenario["source"].as_bool().unwrap();
        let responder = responder_with(
            &signer,
            &derivations,
            &policy,
            registered.then_some(host.as_ref()),
        );
        let pin = anchor_digest(&b.cut().unwrap());
        for case in scenario["cases"].as_array().unwrap() {
            let name = format!("{}/{}", scenario["name"], case["name"]);
            let requester = case["requester"].as_str().filter(|r| !r.is_empty());
            let reply = ask(
                &mut b,
                &responder,
                case["request"].as_str().unwrap(),
                requester,
            );
            assert_eq!(pin, scenario["pin"], "{name}");
            assert_eq!(
                String::from_utf8(reply).unwrap(),
                case["reply"].as_str().unwrap(),
                "{name}"
            );
        }
    }
}

#[test]
fn a_registered_derivation_keeps_the_gate_and_the_octets_check() {
    let v = vectors();
    let derivations = Derivations::new();
    let policy = specific();
    let mut b = book(&v);
    let signer = b.signer().clone();
    let pin = anchor_digest(&b.cut().unwrap());
    let request = format!(
        r#"{{"coverage":{{"expected_pin":"{pin}"}},"derivation":"standard_history/1","profile":"evidence-interop/0","subject":{{"full_history":null}}}}"#
    );
    let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = reads.clone();
    let inner = derivation(&v, "person");
    let counting: Box<CardDerivation> = Box::new(move |input| {
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        inner(input)
    });
    let responder = responder_with(&signer, &derivations, &policy, Some(counting.as_ref()));
    // A stranger never reaches the host's function.
    let refused = ask(&mut b, &responder, &request, None);
    assert!(matches!(
        parse_reply(&refused, Binding::Json).unwrap(),
        Reply::Refusal(r) if r["reason"] == "not_authorized"
    ));
    assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);

    let opts = RespondOptions {
        authenticated_requester: Some("carol"),
        policy: SharePolicy::default(),
    };
    for (octets, why) in [
        (&b"{\"b\":1,\"a\":2}"[..], "not canonical"),
        (&b"[1]"[..], "not an object"),
        (&b"nope"[..], "not JSON"),
    ] {
        let bad: Box<CardDerivation> = Box::new(move |_| Ok(octets.to_vec()));
        let responder = responder_with(&signer, &derivations, &policy, Some(bad.as_ref()));
        let err =
            respond(&mut b, &responder, request.as_bytes(), Binding::Json, &opts).unwrap_err();
        assert!(
            err.to_string().contains("not one JCS JSON object"),
            "{why}: {err}"
        );
    }
    let failing: Box<CardDerivation> = Box::new(|_| Err("no inputs".into()));
    let responder = responder_with(&signer, &derivations, &policy, Some(failing.as_ref()));
    let err = respond(&mut b, &responder, request.as_bytes(), Binding::Json, &opts).unwrap_err();
    assert!(err.to_string().contains("no inputs"), "{err}");
}

#[test]
fn a_staple_through_a_registered_derivation_passes_each_checker_state() {
    let v = vectors();
    let mut b = book(&v);
    let signer = b.signer().clone();
    let host = derivation(&v, "node");
    let derivations = Derivations::new();
    let policy = specific();
    let responder = responder_with(&signer, &derivations, &policy, Some(host.as_ref()));
    let staple = staple_standard_history(&mut b, &responder).unwrap();
    let holder = hex::encode(signer.verifying_key().to_bytes());
    let rows = vec![PropertyRow {
        name: "form".into(),
        status: "pass".into(),
    }];

    type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;
    let seen: Seen = Default::default();
    let verdict = |state: CardState, rows: Vec<PropertyRow>| -> Box<CardChecker> {
        let seen = seen.clone();
        Box::new(move |token, card| {
            seen.lock().unwrap().push((token.into(), card.to_vec()));
            Ok(CardVerdict {
                state,
                properties: rows.clone(),
            })
        })
    };

    let accept = verdict(CardState::Accept, rows.clone());
    let checked = check_staple_with(
        &staple.request,
        &staple.reply,
        &holder,
        Some(accept.as_ref()),
    )
    .unwrap();
    assert_eq!(checked.derivation, "standard_history/1");
    assert_eq!(checked.properties, rows);
    assert!(checked.card_form_checked);
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "standard_history/1");
        assert_eq!(seen[0].1, checked.artifact);
    }
    let card: Value = serde_json::from_slice(&checked.artifact).unwrap();
    assert_eq!(card["holder_kind"], "node");

    let refuse = verdict(CardState::Refuse, rows.clone());
    assert_eq!(
        check_staple_with(
            &staple.request,
            &staple.reply,
            &holder,
            Some(refuse.as_ref())
        )
        .unwrap_err(),
        CardCheckError::CardRefused {
            properties: rows.clone()
        }
    );
    let unchecked = verdict(CardState::NotChecked, rows.clone());
    assert_eq!(
        check_staple_with(
            &staple.request,
            &staple.reply,
            &holder,
            Some(unchecked.as_ref())
        )
        .unwrap_err(),
        CardCheckError::CardNotChecked {
            properties: rows.clone()
        }
    );
    let broken: Box<CardChecker> = Box::new(|_, _| Err("cannot run".into()));
    assert_eq!(
        check_staple_with(
            &staple.request,
            &staple.reply,
            &holder,
            Some(broken.as_ref())
        )
        .unwrap_err(),
        CardCheckError::CardCheckFailed("cannot run".into())
    );
    assert_eq!(
        check_staple_with(&staple.request, &staple.reply, &holder, None).unwrap_err(),
        CardCheckError::NoCardChecker
    );
    // The staple's own checks still apply before the checker runs.
    let err = check_staple_with(&staple.request, &staple.reply, "someone-else", None).unwrap_err();
    assert!(matches!(err, CardCheckError::Staple(_)), "{err}");
    // check_staple is unchanged.
    let plain = check_staple(&staple.request, &staple.reply, &holder).unwrap();
    assert!(!plain.card_form_checked && plain.properties.is_empty());
}

#[test]
fn a_registered_derivation_wins_over_a_source_and_reads_a_private_member_name() {
    let v = vectors();
    let mut b = book(&v);
    let signer = b.signer().clone();
    let derivations = Derivations::new();
    let policy = specific();
    let pin = anchor_digest(&b.cut().unwrap());
    let request = format!(
        r#"{{"coverage":{{"expected_pin":"{pin}"}},"derivation":"standard_history/1","profile":"evidence-interop/0","subject":{{"full_history":null}}}}"#
    );
    // Both set, with distinguishable cards: the registered one answers, and
    // a card using the member name serde_json's `arbitrary_precision` reads
    // as a number is still one canonical object.
    let registered: Box<CardDerivation> =
        Box::new(|_| Ok(br#"{"$serde_json::private::Number":"1"}"#.to_vec()));
    let host = source(&v, "node");
    let responder = Responder {
        standard_history: Some(&host),
        ..responder_with(&signer, &derivations, &policy, Some(registered.as_ref()))
    };
    let reply = ask(&mut b, &responder, &request, Some("carol"));
    match parse_reply(&reply, Binding::Json).unwrap() {
        Reply::Envelope(e) => assert_eq!(
            e.artifact,
            br#"{"$serde_json::private::Number":"1"}"#.to_vec()
        ),
        Reply::Refusal(r) => panic!("refused: {r}"),
    }
    // A card nested to the JCS limit (128 nested objects) is still one object.
    let deep = format!(
        "{}{}",
        r#"{"a":"#.repeat(128),
        "1".to_string() + &"}".repeat(128)
    );
    let deep_card = deep.clone().into_bytes();
    let nested: Box<CardDerivation> = Box::new(move |_| Ok(deep_card.clone()));
    let at_limit = responder_with(&signer, &derivations, &policy, Some(nested.as_ref()));
    match parse_reply(
        &ask(&mut b, &at_limit, &request, Some("carol")),
        Binding::Json,
    )
    .unwrap()
    {
        Reply::Envelope(e) => assert_eq!(e.artifact, deep.into_bytes()),
        Reply::Refusal(r) => panic!("refused: {r}"),
    }
    let staple = staple_standard_history(&mut b, &responder).unwrap();
    let holder = hex::encode(signer.verifying_key().to_bytes());
    let checked = check_staple(&staple.request, &staple.reply, &holder);
    // Only the registered card is stapled: the members check refuses it.
    assert!(checked.is_err());
    let accept: Box<CardChecker> = Box::new(|_, _| {
        Ok(CardVerdict {
            state: CardState::Accept,
            properties: Vec::new(),
        })
    });
    let checked = check_staple_with(
        &staple.request,
        &staple.reply,
        &holder,
        Some(accept.as_ref()),
    )
    .unwrap();
    assert_eq!(
        checked.artifact,
        br#"{"$serde_json::private::Number":"1"}"#.to_vec()
    );
}
