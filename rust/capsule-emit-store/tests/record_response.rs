//! `ask::record_response` against Go's `RecordResponse` (`request.go`,
//! `request_limits.go`): real answers from `respond` over a Checkpointed Local
//! Log, every way a reply is refused unrecorded or recorded as failed, and
//! the shared vectors Go and Python read.

use capsule_evidence_store::answer::{anchor_digest, Record, RecordSource};
use capsule_evidence_store::ask::{
    record_absence, record_response, request_sent, AskError, Book, Entry, ResponderKeys, SealError,
    Sealed, SentRequest, MAX_REPLY_BYTES, MAX_REPLY_DEPTH, MAX_REPLY_ITEMS, MAX_REPLY_RECEIPTS,
};
use capsule_evidence_store::derivation::Derivations;
use capsule_evidence_store::respond::{
    respond, RefusalPolicy, RespondOptions, Responder, ResponderPolicy, SharePolicy,
};
use capsule_evidence_store::store::CheckpointedLog;
use capsule_evidence_store::substrate::{CllSubstrate, StatedCheckpoint, SubstrateError};
use ed25519_dalek::{Signer as _, SigningKey};
use evidence_request::envelope::{
    parse_reply, AnchorFreshness, Binding, Envelope, Reply, VerificationEntry,
};
use evidence_request::refusal::signing_body;
use evidence_request::registry::Reason;
use evidence_request::request::Subject;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const LOG_ID: &str = "book-1";
const NOW: &str = "2026-10-27T01:00:00Z";

fn key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(label.as_bytes()).into())
}

fn public(label: &str) -> String {
    hex::encode(key(label).verifying_key().to_bytes())
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn keys() -> ResponderKeys {
    ResponderKeys {
        signer: public("responder"),
        checkpoint: public("log"),
        ..Default::default()
    }
}

/// The requester's book: its records, and the originals it was given.
#[derive(Default)]
struct Requester {
    records: Vec<(String, Entry, Option<Vec<u8>>)>,
}

impl Requester {
    fn push(&mut self, entry: &Entry, original: Option<&[u8]>) -> Sealed {
        let id = sha(format!("{}#{}", self.records.len(), entry.statement).as_bytes());
        self.records
            .push((id.clone(), entry.clone(), original.map(<[u8]>::to_vec)));
        Sealed {
            record_id: id,
            committed_at: "2026-10-27T00:00:00Z".into(),
        }
    }
}

impl RecordSource for Requester {
    fn record_by_digest(&self, digest: &str) -> Option<Record> {
        let at = self.records.iter().position(|(id, ..)| id == digest)?;
        self.record_at(at as u64)
    }
    fn record_at(&self, leaf_index: u64) -> Option<Record> {
        let (id, ..) = self.records.get(leaf_index as usize)?;
        Some(Record {
            leaf_index,
            digest: id.clone(),
            body: Vec::new(),
        })
    }
    fn correlation(&self, _: &str) -> Vec<u64> {
        Vec::new()
    }
    fn citing(&self, _: &str) -> Vec<u64> {
        Vec::new()
    }
    fn header_of(&self, record: &Record) -> Option<Map<String, Value>> {
        let (_, entry, _) = self.records.get(record.leaf_index as usize)?;
        let links: Vec<Value> = entry
            .links
            .iter()
            .map(|l| json!({"type": l.link_type.as_str(), "target": l.target}))
            .collect();
        json!({
            "record_type": entry.record_type,
            "committed_at": "2026-10-27T00:00:00Z",
            "links": links,
            "statement": entry.statement,
        })
        .as_object()
        .cloned()
    }
}

impl Book for Requester {
    fn len(&self) -> u64 {
        self.records.len() as u64
    }
    fn now(&self) -> String {
        NOW.into()
    }
    fn seal(&mut self, entry: &Entry) -> Result<Sealed, SealError> {
        Ok(self.push(entry, None))
    }
    fn seal_with_original(&mut self, entry: &Entry, original: &[u8]) -> Result<Sealed, SealError> {
        Ok(self.push(entry, Some(original)))
    }
    fn checkpoint(&mut self) -> Result<(), SealError> {
        Ok(())
    }
}

/// A book that does not override `seal_with_original`.
struct NoOriginals(Requester);

impl RecordSource for NoOriginals {
    fn record_by_digest(&self, digest: &str) -> Option<Record> {
        self.0.record_by_digest(digest)
    }
    fn record_at(&self, leaf_index: u64) -> Option<Record> {
        self.0.record_at(leaf_index)
    }
    fn correlation(&self, id: &str) -> Vec<u64> {
        self.0.correlation(id)
    }
    fn citing(&self, half: &str) -> Vec<u64> {
        self.0.citing(half)
    }
    fn header_of(&self, record: &Record) -> Option<Map<String, Value>> {
        self.0.header_of(record)
    }
}

impl Book for NoOriginals {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn now(&self) -> String {
        self.0.now()
    }
    fn seal(&mut self, entry: &Entry) -> Result<Sealed, SealError> {
        self.0.seal(entry)
    }
    fn checkpoint(&mut self) -> Result<(), SealError> {
        Ok(())
    }
}

/// The responder's book: four observations (two of them alice's) and a
/// checkpoint after each pair.
struct Holder {
    substrate: CllSubstrate,
    records: Vec<(Record, Map<String, Value>)>,
    ticks: u64,
    _dir: tempfile::TempDir,
}

impl Holder {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (substrate, _) = CllSubstrate::open(
            &dir.path().join("nodes"),
            &dir.path().join("checkpoints.jsonl"),
        )
        .unwrap();
        let mut holder = Holder {
            substrate,
            records: Vec::new(),
            ticks: 0,
            _dir: dir,
        };
        for pair in ["alice", "bob"] {
            for _ in 0..2 {
                holder.add(pair);
            }
            holder.cut();
        }
        holder
    }

    fn clock(&self) -> String {
        format!(
            "2026-10-27T00:{:02}:{:02}Z",
            self.ticks / 60,
            self.ticks % 60
        )
    }

    fn commit(&mut self, header: Value) -> Sealed {
        let body = serde_json::to_vec(&header).unwrap();
        let id: [u8; 32] = Sha256::digest(&body).into();
        let leaf_index = self.substrate.append_leaf(&id).unwrap();
        let record = Record {
            leaf_index,
            digest: hex::encode(id),
            body,
        };
        self.records
            .push((record, header.as_object().unwrap().clone()));
        Sealed {
            record_id: hex::encode(id),
            committed_at: self.clock(),
        }
    }

    fn add(&mut self, counterparty: &str) {
        self.ticks += 1;
        self.commit(json!({
            "v": 1, "book_id": LOG_ID, "seq": self.records.len() + 1,
            "record_type": "observation", "epistemic_type": "observed_event",
            "committed_at": self.clock(), "links": [], "counterparty_ref": counterparty,
        }));
    }

    fn cut(&mut self) {
        self.ticks += 1;
        let leaves = self.substrate.leaf_count().unwrap();
        let ts = self.clock();
        let prepared = self
            .substrate
            .prepare_checkpoint(leaves, LOG_ID, &ts, &key("log"))
            .unwrap();
        self.substrate.commit_checkpoint(prepared).unwrap();
    }

    fn statement(&self, i: usize) -> Vec<u8> {
        self.substrate.stated_checkpoints().unwrap()[i]
            .statement
            .clone()
    }

    fn pin(&self, i: usize) -> String {
        anchor_digest(&self.substrate.stated_checkpoints().unwrap()[i])
    }

    fn reply(&mut self, request: &[u8], binding: Binding) -> Vec<u8> {
        let signer = key("responder");
        let derivations = Derivations::new();
        let policy = ResponderPolicy {
            refusal_policy: RefusalPolicy::Specific,
            ..Default::default()
        };
        let responder = Responder {
            signer: &signer,
            derivations: &derivations,
            policy: &policy,
            card_derivation: None,
        };
        let opts = RespondOptions {
            authenticated_requester: Some("alice"),
            policy: SharePolicy::default(),
        };
        respond(self, &responder, request, binding, &opts)
            .unwrap()
            .0
    }
}

impl RecordSource for Holder {
    fn record_by_digest(&self, digest: &str) -> Option<Record> {
        self.records
            .iter()
            .map(|(r, _)| r)
            .find(|r| r.digest == digest)
            .cloned()
    }
    fn record_at(&self, leaf_index: u64) -> Option<Record> {
        self.records
            .get(leaf_index as usize)
            .map(|(r, _)| r.clone())
    }
    fn correlation(&self, _: &str) -> Vec<u64> {
        Vec::new()
    }
    fn citing(&self, _: &str) -> Vec<u64> {
        Vec::new()
    }
    fn header_of(&self, record: &Record) -> Option<Map<String, Value>> {
        self.records
            .get(record.leaf_index as usize)
            .map(|(_, h)| h.clone())
    }
}

impl CheckpointedLog for Holder {
    fn leaf_count(&self) -> Result<u64, SubstrateError> {
        self.substrate.leaf_count()
    }
    fn stated_checkpoints(&self) -> Result<Vec<StatedCheckpoint>, SubstrateError> {
        self.substrate.stated_checkpoints()
    }
    fn inclusion_path(&self, i: u64, size: u64) -> Result<Vec<[u8; 32]>, SubstrateError> {
        self.substrate.inclusion_path(i, size)
    }
    fn consistency_parts(
        &self,
        from: u64,
        to: u64,
    ) -> Result<capsule_evidence_store::store::ConsistencyParts, SubstrateError> {
        self.substrate.consistency_parts(from, to)
    }
}

impl Book for Holder {
    fn len(&self) -> u64 {
        self.records.len() as u64
    }
    fn now(&self) -> String {
        self.clock()
    }
    fn seal(&mut self, entry: &Entry) -> Result<Sealed, SealError> {
        self.ticks += 1;
        Ok(self.commit(json!({
            "v": 1, "book_id": LOG_ID, "seq": self.records.len() + 1,
            "record_type": entry.record_type, "epistemic_type": entry.epistemic_type.as_str(),
            "committed_at": self.clock(), "links": [], "statement": entry.statement,
        })))
    }
    fn checkpoint(&mut self) -> Result<(), SealError> {
        self.cut();
        Ok(())
    }
}

/// The request's JCS octets, naming `profile`.
fn request_octets(subject: Value, coverage: Value, derivation: &str, profile: &str) -> Vec<u8> {
    let mut map =
        json!({"subject": subject, "coverage": coverage, "profile": profile, "nonce": "n"});
    if !derivation.is_empty() {
        map["derivation"] = json!(derivation);
    }
    evidence_request::jcs::to_string(&map).unwrap().into_bytes()
}

fn checkpoints_request(pin: &str) -> Vec<u8> {
    request_octets(
        json!({"checkpoints": null}),
        json!({"expected_pin": pin}),
        "",
        "evidence-interop/0",
    )
}

fn sent(octets: &[u8]) -> (Requester, SentRequest) {
    let mut book = Requester::default();
    let sent = request_sent(&mut book, octets, "responder").unwrap();
    (book, sent)
}

/// Record `reply` to `request` in a fresh book and return the statement.
fn record(request: &[u8], reply: &[u8], binding: Binding, keys: &ResponderKeys) -> Value {
    let (mut book, sent) = sent(request);
    record_response(&mut book, &sent.record_id, reply, binding, keys).unwrap();
    let (_, entry, original) = book.records.last().unwrap();
    assert_eq!(entry.record_type, "evidence_response");
    assert_eq!(entry.links[0].target, sent.record_id);
    assert_eq!(original.as_deref(), Some(reply));
    entry.statement.clone()
}

/// Recording `reply` is refused with `why` and records nothing.
fn refused(request: &[u8], reply: &[u8], keys: &ResponderKeys, why: &str) {
    let (mut book, sent) = sent(request);
    let got = record_response(&mut book, &sent.record_id, reply, Binding::Json, keys);
    let error = got.expect_err("the reply must be refused").to_string();
    assert!(error.contains(why), "{error} does not say {why}");
    assert_eq!(book.records.len(), 1, "a refused reply records nothing");
}

fn envelope(reply: &[u8]) -> Envelope {
    match parse_reply(reply, Binding::Json).unwrap() {
        Reply::Envelope(e) => *e,
        Reply::Refusal(r) => panic!("a refusal: {r}"),
    }
}

/// `e` with its digests recomputed, signed by the responder.
fn resigned(mut e: Envelope) -> Vec<u8> {
    e.artifact_digest = sha(&e.artifact);
    e.verification = e
        .verification
        .iter()
        .zip(&e.verification_content)
        .map(|(entry, item)| VerificationEntry {
            kind: entry.kind.clone(),
            digest: sha(item),
        })
        .collect();
    e.sig = hex::encode(key("responder").sign(&e.signing_body()).to_bytes());
    e.encode(Binding::Json)
}

/// A signed envelope answering `request` with `artifact` at `anchor`.
fn answering(request: &[u8], subject: Subject, anchor: &str, artifact: Vec<u8>) -> Envelope {
    let mut holder = Holder::new();
    let served = holder.reply(&checkpoints_request(&holder.pin(1)), Binding::Json);
    let mut e = envelope(&served);
    e.request_digest = sha(request);
    e.subject = subject;
    e.anchor.digest = anchor.to_string();
    e.anchor.freshness = None;
    e.artifact = artifact;
    e.verification = Vec::new();
    e.verification_content = Vec::new();
    e
}

fn assert_artifact(statement: &Value) {
    assert_eq!(statement["outcome"], "artifact", "{statement}");
    assert_eq!(statement["witness"], "unwitnessed");
    assert!(statement.get("failure").is_none());
}

fn assert_failed(statement: &Value, why: &str) {
    assert_eq!(
        statement["outcome"], "artifact_verification_failed",
        "{why}: {statement}"
    );
    let failure = statement["failure"].as_str().unwrap();
    assert!(failure.contains(why), "{failure} does not say {why}");
    assert!(statement.get("witness").is_none());
    assert!(statement.get("reason").is_none());
}

/// The real answers `respond` serves, by subject form.
fn served(holder: &mut Holder, binding: Binding) -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    let pin = json!({"expected_pin": holder.pin(1)});
    let leaf = holder.records[0].0.digest.clone();
    [
        ("checkpoints", json!({"checkpoints": null}), ""),
        (
            "history_card/1",
            json!({"checkpoints": null}),
            "history_card/1",
        ),
        (
            "history_card/2",
            json!({"checkpoints": null}),
            "history_card/2",
        ),
        ("checkpoint_range", json!({"checkpoint_range": [0, 1]}), ""),
        ("short range", json!({"checkpoint_range": [0, 0]}), ""),
        ("record", json!({"record": leaf}), ""),
    ]
    .into_iter()
    .map(|(name, subject, derivation)| {
        let request = request_octets(subject, pin.clone(), derivation, "evidence-interop/0");
        let reply = holder.reply(&request, binding);
        (name, request, reply)
    })
    .collect()
}

#[test]
fn every_served_answer_is_recorded_as_a_verified_artifact() {
    let mut holder = Holder::new();
    for (name, request, reply) in served(&mut holder, Binding::Json) {
        let statement = record(&request, &reply, Binding::Json, &keys());
        assert_eq!(statement["outcome"], "artifact", "{name}: {statement}");
        let e = envelope(&reply);
        assert_eq!(
            statement,
            json!({
                "request_digest": sha(&request), "key_id": public("responder"),
                "checkpoint_key_id": public("log"), "outcome": "artifact",
                "artifact_digest": e.artifact_digest, "anchor": e.anchor.digest,
                "witness": "unwitnessed",
            }),
            "{name}"
        );
    }
}

#[test]
fn a_cbor_reply_is_checked_and_kept_byte_for_byte() {
    // The signature covers the members, not their encoding, so each served
    // envelope re-encodes to the CBOR binding.
    let mut holder = Holder::new();
    for (name, request, reply) in served(&mut holder, Binding::Json) {
        let reply = envelope(&reply).encode(Binding::Cbor);
        let statement = record(&request, &reply, Binding::Cbor, &keys());
        assert_eq!(statement["outcome"], "artifact", "{name}: {statement}");
    }
}

#[test]
fn a_record_set_answer_says_its_inclusion_was_not_checked() {
    let pin = "0".repeat(64);
    let request = request_octets(
        json!({"range": [0, 1]}),
        json!({"expected_pin": pin}),
        "",
        "evidence-interop/0",
    );
    let set = |anchor: &str, body: &[u8]| {
        let artifact = serde_json::to_vec(&json!({
            "anchor": anchor,
            "records": [{"digest": sha(b"one"), "body": hex::encode(body)}],
        }))
        .unwrap();
        resigned(answering(&request, Subject::Range(0, 1), &pin, artifact))
    };
    let statement = record(&request, &set(&pin, b"one"), Binding::Json, &keys());
    assert_artifact(&statement);
    assert_eq!(statement["not_checked"], json!(["anchor_inclusion"]));
    for (reply, why) in [
        (set(&"1".repeat(64), b"one"), "names another anchor"),
        (set(&pin, b"two"), "does not hash to its digest"),
    ] {
        assert_failed(&record(&request, &reply, Binding::Json, &keys()), why);
    }
}

#[test]
fn a_reply_not_signed_for_this_request_under_the_pinned_key_records_nothing() {
    let mut holder = Holder::new();
    let request = checkpoints_request(&holder.pin(1));
    let reply = holder.reply(&request, Binding::Json);
    let mut other = keys();
    other.signer = public("someone");
    refused(&request, &reply, &other, "pinned responder key");
    refused(
        &checkpoints_request(&holder.pin(0)),
        &reply,
        &keys(),
        "pinned responder key",
    );
    let mut forged = envelope(&reply);
    forged.issued_at = "2026-10-27T00:00:00Z".into();
    refused(
        &request,
        &forged.encode(Binding::Json),
        &keys(),
        "signature does not verify",
    );
    refused(&request, b"{}", &keys(), "reply:");
    refused(&request, &reply, &ResponderKeys::default(), "are required");

    let refusal = holder.reply(
        &request_octets(
            json!({"record": "0".repeat(64)}),
            json!({"expected_pin": holder.pin(1)}),
            "",
            "evidence-interop/0",
        ),
        Binding::Json,
    );
    refused(
        &request,
        &refusal,
        &keys(),
        "refusal is not for this request",
    );
}

#[test]
fn an_outcome_is_recorded_once_and_never_after_an_absence() {
    let mut holder = Holder::new();
    let request = checkpoints_request(&holder.pin(1));
    let reply = holder.reply(&request, Binding::Json);
    let (mut book, sent) = sent(&request);
    record_response(&mut book, &sent.record_id, &reply, Binding::Json, &keys()).unwrap();
    let second = record_response(&mut book, &sent.record_id, &reply, Binding::Json, &keys());
    assert!(second.unwrap_err().to_string().contains("already recorded"));
    assert_eq!(book.records.len(), 2);

    let (mut book, asked) = self::sent(&request);
    record_absence(&mut book, &asked.record_id, "2026-10-27T00:10:00Z", "").unwrap();
    let after = record_response(&mut book, &asked.record_id, &reply, Binding::Json, &keys());
    assert!(after.unwrap_err().to_string().contains("already recorded"));
    assert_eq!(book.records.len(), 2);

    let unknown = record_response(&mut book, "nope", &reply, Binding::Json, &keys());
    assert!(matches!(unknown, Err(AskError::NotFound(_))));
}

#[test]
fn a_book_that_keeps_no_originals_records_no_reply() {
    let mut holder = Holder::new();
    let request = checkpoints_request(&holder.pin(1));
    let reply = holder.reply(&request, Binding::Json);
    let (book, sent) = sent(&request);
    let mut book = NoOriginals(book);
    let got = record_response(&mut book, &sent.record_id, &reply, Binding::Json, &keys());
    assert!(matches!(got, Err(AskError::Seal(_))), "{got:?}");
    assert_eq!(book.len(), 1);
}

#[test]
fn a_checkpoint_of_another_key_is_never_accepted() {
    let mut holder = Holder::new();
    let mut other = keys();
    other.checkpoint = public("another log");
    for (name, request, reply) in served(&mut holder, Binding::Json) {
        let statement = record(&request, &reply, Binding::Json, &other);
        assert_eq!(
            statement["outcome"], "artifact_verification_failed",
            "{name}: {statement}"
        );
    }
}

#[test]
fn a_signed_artifact_that_fails_a_check_is_received_and_failed() {
    let mut holder = Holder::new();
    let answers = served(&mut holder, Binding::Json);
    let (_, request, reply) = &answers[0];
    let fail = |change: &dyn Fn(&mut Envelope), why: &str| {
        let mut e = envelope(reply);
        change(&mut e);
        assert_failed(&record(request, &resigned(e), Binding::Json, &keys()), why);
    };
    fail(
        &|e| e.profile = "evidence-interop/1".into(),
        "profile_version",
    );
    fail(&|e| e.issued_at = "today".into(), "issued_at_form");
    fail(&|e| e.subject = Subject::FullHistory, "subject_binding");
    fail(&|e| e.anchor.digest = "0".repeat(64), "anchor_match");
    fail(
        &|e| e.anchor.freshness = Some(AnchorFreshness::Size(9)),
        "anchor.freshness",
    );
    fail(&|e| e.artifact = b"[]".to_vec(), "not a JSON object");
    fail(
        &|e| e.artifact = br#"{"checkpoints":[]}"#.to_vec(),
        "no checkpoints",
    );
    let first = hex::encode(holder.statement(0));
    let second = hex::encode(holder.statement(1));
    let list = |items: &[&String]| serde_json::to_vec(&json!({ "checkpoints": items })).unwrap();
    fail(
        &|e| e.artifact = list(&[&second, &first]),
        "does not extend",
    );
    fail(
        &|e| e.artifact = list(&[&second, &second]),
        "does not extend",
    );
    fail(&|e| e.artifact = list(&[&first]), "not the anchor");

    let (_, request, reply) = &answers[5];
    let fail = |change: &dyn Fn(&mut Envelope), why: &str| {
        let mut e = envelope(reply);
        change(&mut e);
        assert_failed(&record(request, &resigned(e), Binding::Json, &keys()), why);
    };
    let at = |e: &Envelope| {
        e.verification
            .iter()
            .position(|v| v.kind == "cll-inclusion-proof")
            .unwrap()
    };
    fail(
        &|e| {
            let i = at(e);
            e.verification.remove(i);
            e.verification_content.remove(i);
        },
        "not present",
    );
    fail(
        &|e| {
            let i = at(e);
            e.verification_content[i] = vec![0x82, 0x00, 0x80];
        },
        "anchor_inclusion",
    );
    fail(
        &|e| {
            let i = at(e);
            e.verification.push(e.verification[i].clone());
            e.verification_content
                .push(e.verification_content[i].clone());
        },
        "appears more than once",
    );
    // Signed over its own digest, so the artifact is another record's.
    fail(
        &|e| e.artifact = b"other".to_vec(),
        "not named by its artifact digest",
    );

    let (_, request, reply) = &answers[3];
    let fail = |change: &dyn Fn(&mut Value), why: &str| {
        let mut e = envelope(reply);
        let mut card: Value = serde_json::from_slice(&e.artifact).unwrap();
        change(&mut card);
        e.artifact = serde_json::to_vec(&card).unwrap();
        assert_failed(&record(request, &resigned(e), Binding::Json, &keys()), why);
    };
    fail(
        &|c| c["history"][1]["position"] = json!(5),
        "is not at position",
    );
    fail(
        &|c| c["history"][1]["receipts"] = json!([1]),
        "lists receipts",
    );
    fail(
        &|c| c["history"][1]["consistency_from_previous"] = Value::Null,
        "consistency proof",
    );
    fail(
        &|c| c["extra"] = json!(1),
        "members history and consistency_to_anchor",
    );
}

#[test]
fn a_time_floor_is_met_only_by_a_time_the_checkpoint_commits() {
    let mut holder = Holder::new();
    let request = request_octets(
        json!({"checkpoints": null}),
        json!({"min_freshness": "2026-10-27T00:00:01Z"}),
        "",
        "evidence-interop/0",
    );
    let reply = holder.reply(&request, Binding::Json);
    assert_artifact(&record(&request, &reply, Binding::Json, &keys()));
    let mut e = envelope(&reply);
    e.anchor.freshness = Some(AnchorFreshness::Time("2026-10-27T00:59:00Z".into()));
    assert_failed(
        &record(&request, &resigned(e), Binding::Json, &keys()),
        "anchor.freshness",
    );
    let mut e = envelope(&reply);
    e.anchor.freshness = None;
    assert_failed(
        &record(&request, &resigned(e), Binding::Json, &keys()),
        "anchor_match",
    );
}

fn refusal(request: &[u8], reason: &str) -> Vec<u8> {
    let mut map = json!({
        "request_digest": sha(request), "reason": reason,
        "issued_at": "2026-10-27T00:00:00Z", "key_id": public("responder"),
    });
    let body = signing_body(map.as_object().unwrap()).unwrap();
    map["sig"] = json!(hex::encode(
        key("responder").sign(body.as_bytes()).to_bytes()
    ));
    serde_json::to_vec(&map).unwrap()
}

#[test]
fn a_refusal_conforms_only_under_the_profile_its_request_asked_for() {
    for (profile, reason, outcome) in [
        ("evidence-interop/0", "no_such_subject", "refusal"),
        ("evidence-interop/1", "no_such_subject", "refusal"),
        (
            "evidence-interop/0",
            Reason::ALL[8].token(),
            "refusal_nonconformant",
        ),
        ("evidence-interop/1", Reason::ALL[8].token(), "refusal"),
        ("evidence-interop/1", "because", "refusal_nonconformant"),
    ] {
        let request = request_octets(
            json!({"checkpoints": null}),
            json!({"expected_pin": "0".repeat(64)}),
            "",
            profile,
        );
        let statement = record(&request, &refusal(&request, reason), Binding::Json, &keys());
        assert_eq!(statement["outcome"], outcome, "{profile} {reason}");
        assert_eq!(statement["reason"], reason);
        assert!(statement.get("anchor").is_none() && statement.get("witness").is_none());
    }
    let request = checkpoints_request(&"0".repeat(64));
    let mut tampered: Value =
        serde_json::from_slice(&refusal(&request, "no_such_subject")).unwrap();
    tampered["reason"] = json!("policy_declined");
    refused(
        &request,
        &serde_json::to_vec(&tampered).unwrap(),
        &keys(),
        "signature does not verify",
    );
}

fn testdata(path: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../go/store/testdata")
        .join(path);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// A limit case's JSON text, as Go's `limitCase.octets` builds it.
fn limit_octets(build: &Value) -> Vec<u8> {
    let n = |name: &str| build[name].as_u64().unwrap_or(0) as usize;
    if build["utf16le"] == true {
        let text = format!(
            r#"{{"x":"\"","y":{}{}}}"#,
            "[".repeat(n("nest")),
            "]".repeat(n("nest"))
        );
        return text.bytes().flat_map(|c| [c, 0]).collect();
    }
    if n("nest") > 0 {
        let inner = n("nest") - 1;
        return format!(r#"{{"x":{}{}}}"#, "[".repeat(inner), "]".repeat(inner)).into_bytes();
    }
    if n("pad_to") > 0 {
        return format!(r#"{{"x":"{}"}}"#, "a".repeat(n("pad_to") - 8)).into_bytes();
    }
    if let Some(list) = build["list"].as_str() {
        let items = vec!["0"; n("count")].join(",");
        return format!(r#"{{"{list}":[{items}]}}"#).into_bytes();
    }
    build["text"].as_str().unwrap().as_bytes().to_vec()
}

#[test]
fn the_shared_limit_vectors_hold() {
    let v = testdata("asker-limits/limits.json");
    assert_eq!(
        v["limits"],
        json!({"reply_bytes": MAX_REPLY_BYTES, "depth": MAX_REPLY_DEPTH, "items": MAX_REPLY_ITEMS, "receipts": MAX_REPLY_RECEIPTS})
    );
    let cases = |name: &str| v[name].as_array().unwrap().clone();
    let request = checkpoints_request(&"0".repeat(64));

    // Over a limit on unauthenticated octets: refused, nothing recorded.
    let replies = cases("reply")
        .into_iter()
        .map(|c| (limit_octets(&c["build"]), c));
    let receipts = cases("receipts").into_iter().map(|c| {
        let mut reply: Value =
            serde_json::from_slice(&refusal(&request, "no_such_subject")).unwrap();
        reply["witness_receipts"] = json!(vec![json!({}); c["count"].as_u64().unwrap() as usize]);
        (serde_json::to_vec(&reply).unwrap(), c)
    });
    for (octets, c) in replies.chain(receipts) {
        let (mut book, sent) = sent(&request);
        let got = record_response(&mut book, &sent.record_id, &octets, Binding::Json, &keys());
        let error = got.err().map(|e| e.to_string()).unwrap_or_default();
        match c["error"].as_str() {
            Some(want) => {
                assert!(error.contains(want), "{}: {error}", c["name"]);
                assert_eq!(book.records.len(), 1, "{}", c["name"]);
            }
            None => assert!(!error.contains("limit:"), "{}: {error}", c["name"]),
        }
    }

    // Over a limit on signed content: received and failed, naming it.
    let artifact = answering(&request, Subject::Checkpoints, &"0".repeat(64), Vec::new());
    let artifacts = cases("artifact").into_iter().map(|c| {
        let mut e = artifact.clone();
        e.artifact = limit_octets(&c["build"]);
        (e, c)
    });
    let verifications = cases("verification").into_iter().map(|c| {
        let mut e = artifact.clone();
        let n = c["count"].as_u64().unwrap() as usize;
        e.artifact = b"{}".to_vec();
        e.verification = vec![
            VerificationEntry {
                kind: "cll-checkpoint".into(),
                digest: String::new(),
            };
            n
        ];
        e.verification_content = vec![Vec::new(); n];
        (e, c)
    });
    for (e, c) in artifacts.chain(verifications) {
        let statement = record(&request, &resigned(e), Binding::Json, &keys());
        assert_eq!(statement["outcome"], "artifact_verification_failed");
        let failure = statement["failure"].as_str().unwrap();
        match c["error"].as_str() {
            Some(want) => assert!(failure.contains(want), "{}: {failure}", c["name"]),
            None => assert!(!failure.contains("limit:"), "{}: {failure}", c["name"]),
        }
    }
}

#[test]
fn a_bare_record_artifact_is_not_decoded_for_limits() {
    let deep = limit_octets(&json!({"nest": MAX_REPLY_DEPTH + 1}));
    let request = request_octets(
        json!({"record": sha(&deep)}),
        json!({"expected_pin": "0".repeat(64)}),
        "",
        "evidence-interop/0",
    );
    let e = answering(&request, Subject::Record(sha(&deep)), &"0".repeat(64), deep);
    let statement = record(&request, &resigned(e), Binding::Json, &keys());
    assert_failed(&statement, "not present");
}

/// The JSON reply `reply` in the CBOR binding, its `witness_receipts` kept.
fn cbor_carrying(reply: &[u8]) -> Vec<u8> {
    use ciborium::Value as Cbor;
    let bare = envelope(reply).encode(Binding::Cbor);
    let Cbor::Map(mut members) = ciborium::from_reader(bare.as_slice()).unwrap() else {
        panic!("not a map");
    };
    let carried: Value =
        serde_json::from_slice::<Value>(reply).unwrap()["witness_receipts"].clone();
    let encode = |v: &Cbor| {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out).unwrap();
        out
    };
    fn value(v: &Value) -> Cbor {
        match v {
            Value::String(s) => Cbor::Text(s.clone()),
            Value::Number(n) => Cbor::Integer(n.as_u64().unwrap().into()),
            Value::Array(items) => Cbor::Array(items.iter().map(value).collect()),
            Value::Object(m) => {
                let mut members: Vec<(Cbor, Cbor)> = m
                    .iter()
                    .map(|(k, v)| (Cbor::Text(k.clone()), value(v)))
                    .collect();
                // Deterministic order: shorter keys first, then bytewise.
                members.sort_by_key(|(k, _)| {
                    let k = k.as_text().unwrap();
                    (k.len(), k.to_string())
                });
                Cbor::Map(members)
            }
            _ => Cbor::Null,
        }
    }
    members.push((Cbor::Text("witness_receipts".into()), value(&carried)));
    members.sort_by_key(|(k, _)| encode(k));
    encode(&Cbor::Map(members))
}

#[test]
fn the_shared_witness_vectors_hold() {
    let v = testdata("asker-limits/witness.json");
    let statement = hex::decode(v["statement"].as_str().unwrap()).unwrap();
    let anchor = sha(&statement);
    let checkpoint =
        capsule_evidence_store::substrate::checkpoint_from_statement(&statement, &[]).unwrap();
    let keys = ResponderKeys {
        checkpoint: checkpoint.key_id,
        witnesses: Some(v["directory"].clone()),
        ..keys()
    };
    let request = checkpoints_request(&anchor);
    let artifact = serde_json::to_vec(&json!({"checkpoints": [hex::encode(&statement)]})).unwrap();
    let served = resigned(answering(&request, Subject::Checkpoints, &anchor, artifact));
    for c in v["cases"].as_array().unwrap() {
        // A case with no statement in hand is a record set answer.
        if c["no_anchor"] == true {
            continue;
        }
        let mut reply: Value = serde_json::from_slice(&served).unwrap();
        let carried: Vec<Value> = c["carried"]
            .as_array()
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .map(|w| json!({"checkpoint": anchor, "witness": w}))
            .collect();
        reply["witness_receipts"] = json!(carried);
        let reply = serde_json::to_vec(&reply).unwrap();
        let got = record(&request, &reply, Binding::Json, &keys);
        assert_eq!(got["outcome"], "artifact", "{}: {got}", c["name"]);
        assert_eq!(got["witness"], c["want"], "{}", c["name"]);
        // The same carrier in the CBOR binding.
        let got = record(&request, &cbor_carrying(&reply), Binding::Cbor, &keys);
        assert_eq!(got["witness"], c["want"], "cbor {}", c["name"]);
    }
}

#[test]
fn the_shared_record_payload_replies_record_as_go_records_them() {
    let v = testdata("record_payload/replies.json");
    for c in v.as_array().unwrap() {
        let text = |name: &str| c[name].as_str().unwrap();
        let name = text("name");
        let keys = ResponderKeys {
            signer: text("responder_key").into(),
            checkpoint: text("checkpoint_key").into(),
            ..Default::default()
        };
        let statement = record(
            text("request").as_bytes(),
            text("reply").as_bytes(),
            Binding::Json,
            &keys,
        );
        // "substituted header" substitutes the header the caller holds, which
        // record_response has no input for: the reply itself verifies.
        let want = match (text("verdict"), name) {
            ("payload", _) | (_, "substituted header") => "artifact",
            ("refusal", _) => "refusal",
            _ => "artifact_verification_failed",
        };
        assert_eq!(statement["outcome"], want, "{name}: {statement}");
    }
}

#[cfg(feature = "shelf")]
#[test]
fn a_shelf_book_keeps_the_replys_octets() {
    use capsule_evidence_artifact::sqlite::SqliteStore;
    use capsule_evidence_artifact::Store as _;
    use capsule_evidence_store::shelf::{Shelf, ShelfConfig};
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shelf.db");
    let signer = key("signer");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let originals = SqliteStore::new(conn, "test", [signer.verifying_key().to_bytes()]).unwrap();
    originals.init().unwrap();
    let shelf = Shelf::open_sqlite(ShelfConfig {
        path,
        lock_path: None,
        held_lock: None,
        lock_timeout: None,
        random: None,
        operator: "test-operator".into(),
        developer: String::new(),
        signer: Arc::new(signer),
        checkpoint_key: key("checkpoint"),
        trusted_checkpoint_keys: Vec::new(),
        originals: Arc::new(originals),
        now: None,
        authenticated_indexes: None,
        correlation_members: Vec::new(),
        receive: Default::default(),
    })
    .unwrap();
    let mut book = shelf.open("deal-1").unwrap();
    let mut holder = Holder::new();
    let request = checkpoints_request(&holder.pin(1));
    let sent = request_sent(&mut book, &request, "responder").unwrap();
    let reply = holder.reply(&request, Binding::Json);
    let sealed =
        record_response(&mut book, &sent.record_id, &reply, Binding::Json, &keys()).unwrap();
    assert_eq!(
        book.resolve_payload(&sealed.record_id, &sha(&reply))
            .unwrap(),
        reply
    );
}

/// Go's answers to registered derivations, with and without proofs.
#[test]
fn the_shared_derivation_answers_are_recorded_under_their_proofs() {
    let v = testdata("derivation/proofs-vectors.json");
    let seed: [u8; 32] = hex::decode(v["responder_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let signer = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let (mut proven, mut unproven) = (0, 0);
    for case in v["cases"].as_array().unwrap() {
        if case["outcome"] != "artifact" {
            continue;
        }
        let request = case["request"].as_str().unwrap().as_bytes();
        let reply = case["reply"].as_str().unwrap().as_bytes();
        let e = envelope(reply);
        let checkpoint = e
            .verification
            .iter()
            .zip(&e.verification_content)
            .find(|(entry, _)| entry.kind == "cll-checkpoint")
            .map(|(_, item)| {
                capsule_evidence_store::substrate::checkpoint_from_statement(item, &[])
                    .unwrap()
                    .key_id
            });
        let keys = ResponderKeys {
            signer: hex::encode(signer),
            checkpoint: checkpoint.clone().unwrap_or_else(|| "0".repeat(64)),
            ..Default::default()
        };
        let statement = record(request, reply, Binding::Json, &keys);
        let name = &case["name"];
        assert_eq!(statement["outcome"], "artifact", "{name}: {statement}");
        if checkpoint.is_some() {
            proven += 1;
            assert!(statement.get("not_checked").is_none(), "{name}");
            let mut broken = keys.clone();
            broken.checkpoint = "0".repeat(64);
            let statement = record(request, reply, Binding::Json, &broken);
            assert_eq!(
                statement["outcome"], "artifact_verification_failed",
                "{name}"
            );
        } else {
            unproven += 1;
            assert_eq!(
                statement["not_checked"],
                json!(["anchor_inclusion"]),
                "{name}"
            );
        }
    }
    assert!(proven > 0, "no proven case ({unproven} unproven)");
}
