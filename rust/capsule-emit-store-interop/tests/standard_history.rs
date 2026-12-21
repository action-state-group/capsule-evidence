// SPDX-License-Identifier: Apache-2.0
//! `standard_history/1` answered by the crate's responder through a
//! registered [`CardDerivation`] (evidencebook#328, #1624), against the
//! vectors Go writes (`testdata/standard-history-respond/vectors.json`): the
//! same recipe (keys, clock, records) gives the same reply octets for each
//! case. What the card says is the host's: the cards served here are the
//! fixed ones of `cards.json` beside the vectors, and the registered
//! function asserts what the store hands it.

use capsule_evidence_store::answer::anchor_digest;
use capsule_evidence_store::ask::Entry;
use capsule_evidence_store::derivation::Derivations;
use capsule_evidence_store::record::EpistemicType;
use capsule_evidence_store::respond::{
    respond, CardDerivation, DeriveInput, HeldRecord, RespondOptions, Responder, ResponderPolicy,
    SharePolicy,
};
use capsule_evidence_store::staple::{
    check_staple, check_staple_with, staple_standard_history, CardCheckError, CardChecker,
    CardState, CardVerdict, PropertyRow,
};
use capsule_evidence_store_interop::{epoch, Clock, MemBook};
use ed25519_dalek::SigningKey;
use evidence_request::envelope::{parse_reply, Binding, Reply};
use serde_json::Value;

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

/// The fixed card of `cards.json` for a holder kind (Go's `testCard` reads
/// the same file): its anchor is the vectors' pin.
fn card_of(kind: &str) -> Vec<u8> {
    let cards: Value = serde_json::from_str(include_str!(
        "../../../go/store/testdata/standard-history-respond/cards.json"
    ))
    .unwrap();
    cards[kind].as_str().unwrap().as_bytes().to_vec()
}

/// A host's registration over the fixed card for `kind`. It asserts what the
/// store hands it: the anchor's wire pin, the profile times of the anchor
/// and of the first checkpoint, and the servable records the anchor covers
/// in log order (the vectors' entries, then the book's own `index_root`s).
fn derivation(kind: &str, pin: String, record_types: Vec<String>) -> Box<CardDerivation> {
    let card = card_of(kind);
    Box::new(move |input: &DeriveInput| {
        assert_eq!(input.anchor, pin);
        assert!(
            input.first_checkpoint_time <= input.anchor_time,
            "{} after {}",
            input.first_checkpoint_time,
            input.anchor_time
        );
        assert!(input.first_checkpoint_time.ends_with('Z'));
        let types: Vec<&str> = input
            .records
            .iter()
            .map(|r: &HeldRecord| r.header["record_type"].as_str().unwrap())
            .collect();
        // The book's own entries first, in log order, then the index roots
        // the book sealed itself.
        assert!(types.starts_with(&record_types.iter().map(String::as_str).collect::<Vec<_>>()));
        assert!(types[record_types.len()..]
            .iter()
            .all(|t| *t == "index_root"));
        Ok(card.clone())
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
        card_derivation,
    }
}

/// The record types of the vectors' entries, in log order.
fn record_types(v: &Value) -> Vec<String> {
    v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["record_type"].as_str().unwrap().to_owned())
        .collect()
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
        let derivations = Derivations::new();
        let policy = specific();
        let pin = anchor_digest(&b.cut().unwrap());
        let host = derivation(
            scenario["holder_kind"].as_str().unwrap(),
            pin.clone(),
            record_types(&v),
        );
        // `no-source` registers nothing: the derivation is unsupported.
        let registered = scenario["source"].as_bool().unwrap();
        let responder = responder_with(
            &signer,
            &derivations,
            &policy,
            registered.then_some(host.as_ref()),
        );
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
    let inner = derivation("person", pin.clone(), record_types(&v));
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
    let pin = anchor_digest(&b.cut().unwrap());
    let host = derivation("node", pin, record_types(&v));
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
    // check_staple has no checker, so it never passes the card.
    assert_eq!(
        check_staple(&staple.request, &staple.reply, &holder).unwrap_err(),
        CardCheckError::NoCardChecker
    );
    // A responder with no registered derivation refuses its own request.
    let bare = responder_with(&signer, &derivations, &policy, None);
    let err = staple_standard_history(&mut b, &bare).unwrap_err();
    assert!(err.to_string().contains("refused its own"), "{err}");
}

#[test]
fn a_registered_derivation_may_use_a_member_name_serde_json_reads_as_a_number() {
    let v = vectors();
    let mut b = book(&v);
    let signer = b.signer().clone();
    let derivations = Derivations::new();
    let policy = specific();
    let pin = anchor_digest(&b.cut().unwrap());
    let request = format!(
        r#"{{"coverage":{{"expected_pin":"{pin}"}},"derivation":"standard_history/1","profile":"evidence-interop/0","subject":{{"full_history":null}}}}"#
    );
    // A card using the member name serde_json's `arbitrary_precision` reads
    // as a number is still one canonical object.
    let registered: Box<CardDerivation> =
        Box::new(|_| Ok(br#"{"$serde_json::private::Number":"1"}"#.to_vec()));
    let responder = responder_with(&signer, &derivations, &policy, Some(registered.as_ref()));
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
    assert_eq!(
        check_staple(&staple.request, &staple.reply, &holder).unwrap_err(),
        CardCheckError::NoCardChecker
    );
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
