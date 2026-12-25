use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::*;
use crate::answer::{Record, RecordSource};
use crate::ask::{Entry, SealError, Sealed};
use crate::derivation::Derivations;
use crate::respond::{RefusalPolicy, WindowLimiter};
use crate::store::ConsistencyParts;
use crate::substrate::{CllSubstrate, StatedCheckpoint, SubstrateError};
use ed25519_dalek::SigningKey;

const LOG_ID: &str = "book-1";
const CARD: &[u8] = br#"{"counted":2}"#;

fn key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(label.as_bytes()).into())
}

/// A book over a real Checkpointed Local Log.
struct Mem {
    substrate: CllSubstrate,
    records: Vec<(Record, Map<String, Value>)>,
    ticks: i64,
    log_key: &'static str,
    /// How many more reads of the checkpoints succeed; `None` is all.
    reads: std::cell::Cell<Option<usize>>,
    _dir: tempfile::TempDir,
}

impl Mem {
    fn new() -> Self {
        Mem::on(crate::LogFormat::New)
    }

    fn on(format: crate::LogFormat) -> Self {
        let dir = tempfile::tempdir().unwrap();
        if format == crate::LogFormat::Older {
            std::fs::File::create(dir.path().join("nodes")).unwrap();
        }
        let (substrate, _) = CllSubstrate::open(
            &dir.path().join("nodes"),
            &dir.path().join("checkpoints.jsonl"),
        )
        .unwrap();
        Mem {
            substrate,
            records: Vec::new(),
            ticks: 0,
            log_key: "log",
            reads: std::cell::Cell::new(None),
            _dir: dir,
        }
    }

    /// `observations` records, then a checkpoint when `cut` is set.
    fn with(observations: usize, cut: bool) -> Self {
        let mut book = Mem::new();
        for _ in 0..observations {
            book.add("observation");
        }
        if cut {
            book.cut();
        }
        book
    }

    fn clock(&self) -> String {
        let s = self.ticks;
        format!(
            "2026-10-27T{:02}:{:02}:{:02}Z",
            s / 3600,
            s / 60 % 60,
            s % 60
        )
    }

    fn add(&mut self, record_type: &str) -> String {
        self.ticks += 1;
        let header = json!({
            "v": 1, "book_id": LOG_ID, "seq": self.records.len() + 1,
            "record_type": record_type, "committed_at": self.clock(),
        });
        let body = serde_json::to_vec(&header).unwrap();
        let id: [u8; 32] = Sha256::digest(&body).into();
        let leaf = self.substrate.append_leaf(&id).unwrap();
        let Value::Object(map) = header else {
            unreachable!()
        };
        self.records.push((
            Record {
                leaf_index: leaf,
                digest: hex::encode(id),
                body,
            },
            map,
        ));
        hex::encode(id)
    }

    fn cut(&mut self) {
        self.ticks += 1;
        let leaves = self.substrate.leaf_count().unwrap();
        let ts = self.clock();
        let prepared = self
            .substrate
            .prepare_checkpoint(leaves, LOG_ID, &ts, &key(self.log_key))
            .unwrap();
        self.substrate.commit_checkpoint(prepared).unwrap();
    }

    fn facts(&self) -> Facts {
        let cps = self
            .substrate
            .stated_checkpoints()
            .unwrap()
            .iter()
            .map(|cp| CheckpointFact {
                anchor: answer::anchor_digest(cp),
                entries: cp.checkpoint.leaf_count().unwrap(),
                tree_size: cp.checkpoint.mmr_size,
            })
            .collect();
        Facts {
            signer: hex::encode(key("book").verifying_key().to_bytes()),
            records: self.records.len(),
            log: Log::Checkpointed(cps),
            log_format: self.substrate.format(),
            witnesses: Some(Vec::new()),
            controller_binding: Some(ControllerBinding::Delivered(Vec::new())),
            unchecked: Some(Vec::new()),
            policy: SharePolicy::default(),
            commitment: Some(Commitment::NotPublished),
            derivations: Vec::new(),
            recipient_derivations: 0,
            standard_history: false,
        }
    }
}

impl RecordSource for Mem {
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

impl CheckpointedLog for Mem {
    fn log_format(&self) -> Result<crate::LogFormat, crate::substrate::SubstrateError> {
        CheckpointedLog::log_format(&self.substrate)
    }
    fn leaf_count(&self) -> Result<u64, SubstrateError> {
        self.substrate.leaf_count()
    }
    fn stated_checkpoints(&self) -> Result<Vec<StatedCheckpoint>, SubstrateError> {
        if let Some(left) = self.reads.get() {
            let left = left
                .checked_sub(1)
                .ok_or_else(|| SubstrateError::Store("unreadable".into()))?;
            self.reads.set(Some(left));
        }
        self.substrate.stated_checkpoints()
    }
    fn inclusion_path(&self, i: u64, size: u64) -> Result<Vec<[u8; 32]>, SubstrateError> {
        self.substrate.inclusion_path(i, size)
    }
    fn consistency_parts(&self, from: u64, to: u64) -> Result<ConsistencyParts, SubstrateError> {
        self.substrate.consistency_parts(from, to)
    }
}

impl Book for Mem {
    fn len(&self) -> u64 {
        self.records.len() as u64
    }
    fn now(&self) -> String {
        self.clock()
    }
    fn seal(&mut self, entry: &Entry) -> Result<Sealed, SealError> {
        let id = self.add(&entry.record_type);
        Ok(Sealed {
            record_id: id,
            committed_at: self.clock(),
        })
    }
    fn checkpoint(&mut self) -> Result<(), SealError> {
        self.cut();
        Ok(())
    }
}

struct Node {
    signer: SigningKey,
    derivations: Derivations,
    policy: ResponderPolicy,
}

impl Node {
    fn new() -> Self {
        Node {
            signer: key("book"),
            derivations: Derivations::new(),
            policy: ResponderPolicy::default(),
        }
    }

    fn responder(&self) -> Responder<'_> {
        Responder {
            signer: &self.signer,
            derivations: &self.derivations,
            policy: &self.policy,
            card_derivation: None,
        }
    }

    fn ask(&self, book: &mut Mem, ask: Ask) -> Answer {
        ask_responder(
            book,
            &self.responder(),
            &SharePolicy::default(),
            &ProbeKeys::default(),
            ask,
        )
    }
}

const BOTH: [Ask; 2] = [Ask::Checkpoints, Ask::HistoryCard];

fn states(found: &[Finding]) -> Vec<&str> {
    found.iter().map(|f| f.state).collect()
}

fn of<'a>(found: &'a [Finding], check: &str) -> &'a Finding {
    found
        .iter()
        .find(|f| f.check == check)
        .unwrap_or_else(|| panic!("no {check} finding"))
}

// --- The cases Go and Rust share (go/store/testdata/doctor) -------------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Cases {
    cases: Vec<Case>,
    probe_cases: Vec<ProbeCase>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeCase {
    name: String,
    checkpoints: usize,
    stranger_answers: Vec<String>,
    findings: Vec<Expected>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    observations: usize,
    /// How many records the checkpoint covers; zero is no checkpoint.
    #[serde(default)]
    checkpoint_covers: usize,
    #[serde(default)]
    unchecked: Vec<Vec<String>>,
    policy: Option<CasePolicy>,
    #[serde(default)]
    bindings: Vec<String>,
    #[serde(default)]
    witnesses: Vec<Delivery>,
    #[serde(default)]
    probe: bool,
    findings: Vec<Expected>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CasePolicy {
    record_at_completion: String,
    history_segments: String,
    adjudications: String,
    #[serde(default)]
    witness: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    witness: String,
    older: bool,
    receipt: bool,
}

#[derive(Debug, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    check: String,
    state: String,
    detail: String,
    #[serde(default)]
    records: Vec<String>,
}

#[test]
fn the_cases_shared_with_go() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../go/store/testdata/doctor/cases.json"
    );
    let file: Cases = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert!(!file.cases.is_empty() && !file.probe_cases.is_empty());
    for case in file.probe_cases {
        let mut book = Mem::new();
        for _ in 0..case.checkpoints {
            book.add("observation");
            book.cut();
        }
        let facts = book.facts();
        let asks = [
            Ask::checkpoints_form(&case.stranger_answers),
            Ask::HistoryCard,
        ];
        let node = Node::new();
        let anchor = facts.latest().unwrap().anchor.clone();
        let got: Vec<Expected> = probe(&facts, &asks, |ask| node.ask(&mut book, ask))
            .iter()
            .map(|f| Expected {
                check: f.check.to_string(),
                state: f.state.to_string(),
                detail: f.detail.clone(),
                records: f
                    .records
                    .iter()
                    .map(|r| r.replace(&anchor, "{anchor}"))
                    .collect(),
            })
            .collect();
        assert_eq!(got, case.findings, "{}", case.name);
    }
    for case in file.cases {
        let mut book = Mem::with(case.observations, false);
        if case.checkpoint_covers > 0 {
            while book.records.len() < case.checkpoint_covers {
                book.add("index_root");
            }
            book.cut();
        }
        let signer = hex::encode(key("book").verifying_key().to_bytes());
        let mut names = vec![(signer.clone(), "{signer}".to_string())];
        let answers: Vec<Unchecked> = case
            .unchecked
            .iter()
            .enumerate()
            .map(|(n, properties)| {
                let record_id = book.add("evidence_response");
                names.push((record_id.clone(), format!("{{answer {}}}", n + 1)));
                Unchecked {
                    record_id,
                    properties: properties.clone(),
                }
            })
            .collect();
        let mut facts = book.facts();
        facts.unchecked = Some(answers);
        if let Some(latest) = facts.latest() {
            names.push((latest.anchor.clone(), "{anchor}".into()));
            facts.witnesses = Some(
                case.witnesses
                    .iter()
                    .map(|w| Witness {
                        witness: w.witness.clone(),
                        tree_size: latest.tree_size - u64::from(w.older),
                        receipt: w.receipt,
                    })
                    .collect(),
            );
        }
        if let Some(p) = case.policy {
            facts.policy = SharePolicy {
                record_at_completion: p.record_at_completion,
                history_segments: p.history_segments,
                adjudications: p.adjudications,
                witness: p.witness,
            };
        }
        let records = case
            .bindings
            .iter()
            .map(|b| {
                let record: Value = serde_json::from_str(&b.replace("{signer}", &signer)).unwrap();
                if b.contains("{signer}") {
                    let mut body = record.as_object().unwrap().clone();
                    body.remove("sigs");
                    let jcs = crate::canonical::jcs(&Value::Object(body)).unwrap();
                    names.push((sha256_hex(&jcs), "{binding}".into()));
                }
                record
            })
            .collect();
        facts.controller_binding = Some(ControllerBinding::Delivered(records));

        let mut found = findings(&facts).unwrap();
        if case.probe {
            let mut node = Node::new();
            node.policy.refusal_policy = RefusalPolicy::Specific;
            found.extend(probe(&facts, &BOTH, |ask| {
                ask_responder(
                    &mut book,
                    &node.responder(),
                    &facts.policy,
                    &ProbeKeys::default(),
                    ask,
                )
            }));
        }
        let replace = |text: &str| {
            names
                .iter()
                .fold(text.to_string(), |t, (from, to)| t.replace(from, to))
        };
        let got: Vec<Expected> = found
            .iter()
            .map(|f| Expected {
                check: f.check.to_string(),
                state: f.state.to_string(),
                detail: replace(&f.detail),
                records: f.records.iter().map(|r| replace(r)).collect(),
            })
            .collect();
        assert_eq!(got, case.findings, "{}", case.name);
    }
}

// --- The probe -----------------------------------------------------------

#[test]
fn a_probe_seals_nothing_cuts_nothing_and_takes_no_limiter_slot() {
    let mut book = Mem::with(2, true);
    let mut node = Node::new();
    node.policy.limiter = Some(Box::new(WindowLimiter::new(0, 3600)));
    let facts = book.facts();
    let found = probe(&facts, &BOTH, |ask| node.ask(&mut book, ask));
    assert_eq!(states(&found), [STATE_MATCH, STATE_MATCH]);
    for f in &found {
        assert_eq!(f.records, [facts.latest().unwrap().anchor.clone()]);
    }
    assert_eq!(book.records.len(), 2);
    assert_eq!(book.stated_checkpoints().unwrap().len(), 1);
    // The limiter a real stranger meets is as it was.
    assert!(node.policy.limiter.is_some());

    let mut fresh = Mem::with(1, false);
    let facts = fresh.facts();
    let found = probe(&facts, &BOTH, |ask| node.ask(&mut fresh, ask));
    assert_eq!(states(&found), [STATE_NOT_CHECKED, STATE_NOT_CHECKED]);
    assert!(
        found[0].detail.contains("coverage_unsatisfiable")
            || found[0].detail.contains("policy_declined")
    );
    assert!(fresh.stated_checkpoints().unwrap().is_empty());
}

#[test]
fn an_advertised_checkpoint_range_is_asked_and_verified() {
    let mut book = Mem::with(2, true);
    let node = Node::new();
    for cut_again in [false, true] {
        if cut_again {
            book.add("observation");
            book.cut();
        }
        let facts = book.facts();
        let found = probe(&facts, &[Ask::CheckpointRange], |ask| {
            node.ask(&mut book, ask)
        });
        assert_eq!(states(&found), [STATE_MATCH], "{}", found[0].detail);
        assert_eq!(found[0].check, PROBE_CHECKPOINTS);
        assert!(found[0].detail.starts_with("checkpoint_range "));
    }
}

#[test]
fn another_nodes_answer_and_another_checkpoint_key_do_not_verify() {
    let mut book = Mem::with(2, true);
    let facts = book.facts();
    let other = Node {
        signer: key("other"),
        ..Node::new()
    };
    let keys = ProbeKeys {
        signer: Some(key("book").verifying_key()),
        ..ProbeKeys::default()
    };
    let found = probe(&facts, &BOTH, |ask| {
        ask_responder(
            &mut book,
            &other.responder(),
            &SharePolicy::default(),
            &keys,
            ask,
        )
    });
    assert_eq!(states(&found), [STATE_MISMATCH, STATE_MISMATCH]);
    assert!(found[0]
        .detail
        .contains("does not verify under the advertised responder key"));

    let node = Node::new();
    let keys = ProbeKeys {
        checkpoint: Some(hex::encode(key("other").verifying_key().to_bytes())),
        ..ProbeKeys::default()
    };
    let asks = [Ask::Checkpoints, Ask::CheckpointRange, Ask::HistoryCard];
    let found = probe(&facts, &asks, |ask| {
        ask_responder(
            &mut book,
            &node.responder(),
            &SharePolicy::default(),
            &keys,
            ask,
        )
    });
    assert_eq!(states(&found), [STATE_MISMATCH; 3]);
    for f in &found {
        assert!(f.detail.contains("fails verification"), "{}", f.detail);
    }
}

#[test]
fn an_older_anchor_is_stale_and_one_cut_during_the_probe_matches() {
    let mut book = Mem::with(2, true);
    let node = Node::new();
    let old = node.ask(&mut book, Ask::Checkpoints);
    book.add("observation");
    book.cut();
    let facts = book.facts();
    // An answer anchored before the latest checkpoint of the snapshot.
    let found = probe(&facts, &[Ask::Checkpoints], |_| Answer {
        outcome: old.outcome.clone(),
        anchors: anchor_digests(&book).unwrap(),
    });
    assert_eq!(states(&found), [STATE_MISMATCH]);
    assert!(found[0]
        .detail
        .contains("not this book's latest checkpoint"));
    // The first checkpoint, or a later one, cut after the snapshot.
    for observations in [0, 2] {
        let mut busy = Mem::with(observations.max(1), observations > 0);
        let facts = busy.facts();
        let found = probe(&facts, &BOTH, |ask| {
            busy.add("observation");
            busy.cut();
            node.ask(&mut busy, ask)
        });
        assert_eq!(states(&found), [STATE_MATCH, STATE_MATCH]);
    }
}

#[test]
fn a_tampered_card_a_made_up_reason_and_a_dead_transport_are_mismatches() {
    let mut book = Mem::with(2, true);
    let node = Node::new();
    let facts = book.facts();
    let pins = Pins {
        signer: node.signer.verifying_key(),
        checkpoint: hex::encode(key("log").verifying_key().to_bytes()),
        trusted: &[],
    };
    // A card signed correctly by the responder, with its history emptied.
    let request = br#"{"coverage":{"min_freshness":1},"derivation":"history_card/2","profile":"evidence-interop/3","subject":{"checkpoints":null}}"#;
    let (reply, _) = respond(
        &mut book,
        &node.responder(),
        request,
        Binding::Json,
        &RespondOptions::default(),
    )
    .unwrap();
    let Ok(Reply::Envelope(mut envelope)) = envelope::parse_reply(&reply, Binding::Json) else {
        panic!("no envelope")
    };
    assert_eq!(verify_artifact(Ask::HistoryCard, &envelope, &pins), Ok(()));
    let asked_other = verify_artifact(Ask::Checkpoints, &envelope, &pins);
    assert!(asked_other
        .unwrap_err()
        .contains("different subject or derivation"));
    let mut card: Value = serde_json::from_slice(&envelope.artifact).unwrap();
    card["history"] = json!([]);
    envelope.artifact = serde_json::to_vec(&card).unwrap();
    assert!(verify_artifact(Ask::HistoryCard, &envelope, &pins).is_err());

    let made_up = evidence_request::jcs::to_string(&json!({"reason": "made_up"})).unwrap();
    for (reply, wanted) in [
        (made_up.as_bytes(), "conforming"),
        (&b"not a reply"[..], "NotAReply"),
    ] {
        let got = format!(
            "{:?}",
            verify_reply(Ask::Checkpoints, request, reply, &pins)
        );
        assert!(got.contains(wanted) || got.contains("Unverified"), "{got}");
    }
    for outcome in [
        Outcome::Refusal {
            reason: "made_up".into(),
            conforming: false,
        },
        Outcome::Unanswered {
            why: "connection refused".into(),
        },
        Outcome::NotAReply { why: "junk".into() },
        Outcome::ArtifactFailed {
            anchor: "a".into(),
            why: "position_missing".into(),
        },
    ] {
        let found = probe(&facts, &[Ask::Checkpoints], |_| Answer {
            outcome: outcome.clone(),
            anchors: Vec::new(),
        });
        assert_eq!(states(&found), [STATE_MISMATCH], "{outcome:?}");
    }
}

#[test]
fn an_unreadable_log_is_no_answer_and_unreadable_after_it_is_not_checked() {
    let node = Node::new();
    // Checkpoints signed by another key than the answers, so a default key
    // lost to a failed read would show as a mismatch.
    let mut seen = Vec::new();
    for reads in 0..8 {
        let mut book = Mem::with(2, true);
        let facts = book.facts();
        book.reads.set(Some(reads));
        let found = probe(&facts, &[Ask::Checkpoints], |ask| node.ask(&mut book, ask));
        let f = &found[0];
        match f.state {
            STATE_MATCH => {}
            STATE_NOT_CHECKED => {
                assert!(f.detail.contains("cannot be read"), "{reads}: {}", f.detail)
            }
            _ => assert!(f.detail.contains("did not answer"), "{reads}: {}", f.detail),
        }
        seen.push(f.state);
    }
    assert_eq!(
        seen[0], STATE_MISMATCH,
        "respond itself cannot read the log"
    );
    assert!(seen.contains(&STATE_NOT_CHECKED), "{seen:?}");
    assert_eq!(seen.last(), Some(&STATE_MATCH), "{seen:?}");
}

#[test]
fn a_node_that_declines_a_stranger_is_a_mismatch() {
    let mut book = Mem::with(2, true);
    let mut node = Node::new();
    node.policy.refusal_policy = RefusalPolicy::Specific;
    node.policy.max_request_bytes = 1;
    let facts = book.facts();
    let found = probe(&facts, &BOTH, |ask| node.ask(&mut book, ask));
    assert_eq!(states(&found), [STATE_MISMATCH, STATE_MISMATCH]);
    assert!(
        found[0].detail.contains("refused capacity_exceeded"),
        "{}",
        found[0].detail
    );
}

/// A book on an older log answers nobody, and its report says so rather than
/// that a stranger gets its checkpoints.
#[test]
fn a_book_on_an_older_log_answers_refusals_only() {
    let mut book = Mem::on(crate::LogFormat::Older);
    book.add("observation");
    book.cut();
    let found = findings(&book.facts()).unwrap();
    let views: Vec<_> = found
        .iter()
        .filter(|f| [STRANGER_VIEW, IDENTIFIED_VIEW].contains(&f.check.as_ref()))
        .collect();
    assert_eq!(views.len(), 2);
    for view in views {
        assert_eq!(
            view.detail,
            format!("refusals only: {}", crate::log_format::OLDER_LOG_DETAIL)
        );
    }
}

// --- Facts a host did not supply, or knows more of -----------------------

#[test]
fn a_fact_not_supplied_is_not_checked_and_differs_from_an_empty_one() {
    let book = Mem::with(2, true);
    let mut facts = book.facts();
    let empty = findings(&facts).unwrap();
    facts.witnesses = None;
    facts.controller_binding = None;
    facts.unchecked = None;
    facts.commitment = None;
    let found = findings(&facts).unwrap();
    for check in [
        CONTROLLER_BINDING,
        WITNESS,
        NOT_CHECKED,
        POLICY_IN_COMMITMENT,
    ] {
        assert_eq!(of(&found, check).state, STATE_NOT_CHECKED, "{check}");
        assert_ne!(of(&found, check).detail, of(&empty, check).detail);
    }
    assert_eq!(of(&empty, WITNESS).state, STATE_UNWITNESSED);
    // With no checkpoint too, witnesses not supplied are not checked.
    facts.log = Log::Checkpointed(Vec::new());
    assert_eq!(
        of(&findings(&facts).unwrap(), WITNESS).state,
        STATE_NOT_CHECKED
    );
    assert_eq!(of(&empty, NOT_CHECKED).state, STATE_NONE);
}

#[test]
fn a_binding_and_a_commitment_read_as_the_host_says() {
    let book = Mem::with(2, true);
    let mut facts = book.facts();
    facts.controller_binding = Some(ControllerBinding::Verified {
        digest: "d1".into(),
    });
    facts.commitment = Some(Commitment::Present {
        policy_digest: "d2".into(),
    });
    let found = findings(&facts).unwrap();
    let bound = of(&found, CONTROLLER_BINDING);
    assert_eq!(
        (bound.state, &bound.records[..]),
        (STATE_BOUND, &["d1".to_string()][..])
    );
    assert!(bound.detail.contains("doctor does not re-verify it"));
    let carried = of(&found, POLICY_IN_COMMITMENT);
    assert_eq!(carried.state, STATE_PRESENT);
    assert!(carried.detail.contains("doctor does not re-verify it"));

    facts.controller_binding = Some(ControllerBinding::Refused {
        why: "expired".into(),
    });
    facts.commitment = Some(Commitment::Missing {
        why: "does not verify".into(),
    });
    let found = findings(&facts).unwrap();
    assert_eq!(of(&found, CONTROLLER_BINDING).state, STATE_UNBOUND);
    assert!(of(&found, CONTROLLER_BINDING).detail.contains("expired"));
    assert_eq!(of(&found, POLICY_IN_COMMITMENT).state, STATE_MISSING);
    for check in [CONTROLLER_BINDING, POLICY_IN_COMMITMENT] {
        let detail = &of(&found, check).detail;
        assert!(
            detail.ends_with("; the host checked this, doctor did not"),
            "{detail}"
        );
    }
}

#[test]
fn derivations_the_standard_card_and_an_unanchored_book_are_named() {
    let book = Mem::with(1, false);
    let mut facts = book.facts();
    facts.standard_history = true;
    facts.derivations = vec!["bb".into(), "aa".into()];
    facts.recipient_derivations = 1;
    let found = findings(&facts).unwrap();
    let unsupported = &of(&found, UNSUPPORTED).detail;
    assert!(unsupported.contains(
        "other than history_card/1, history_card/2, standard_history/1 and the 2 registered here is refused"
    ), "{unsupported}");
    assert!(unsupported.ends_with("by the digest of their definition: aa, bb"));
    let identified = &of(&found, IDENTIFIED_VIEW).detail;
    assert!(identified.contains("whatever the tier, standard_history/1"));
    assert!(identified.contains("1 recipient-specific derivations"));

    facts.log = Log::Unanchored;
    let found = findings(&facts).unwrap();
    assert!(of(&found, CHECKPOINT)
        .detail
        .contains("not a Checkpointed Local Log"));
    assert!(of(&found, UNSUPPORTED).detail.contains("serves no anchors"));
    for check in [STRANGER_VIEW, IDENTIFIED_VIEW] {
        assert!(of(&found, check).detail.starts_with("refusals only"));
    }
}

#[test]
fn an_invalid_policy_makes_no_report() {
    let mut facts = Mem::with(1, true).facts();
    facts.policy.history_segments = "everyone".into();
    assert!(matches!(findings(&facts), Err(DoctorError::Policy(_))));
}

// --- The standard history card -------------------------------------------

#[test]
fn the_standard_card_is_the_one_served_and_building_it_seals_nothing() {
    let card = |_: &crate::respond::DeriveInput| Ok(CARD.to_vec());
    let node = Node::new();
    let mut responder = node.responder();
    let policy = SharePolicy::default();
    let summary = |bytes: &[u8]| Some(format!("{} bytes", bytes.len()));

    let mut book = Mem::with(2, true);
    assert_eq!(
        probe_standard_history(&mut book, &responder, &policy, summary),
        None,
        "a responder that serves no card"
    );
    responder.card_derivation = Some(&card);

    for (records, says) in [(2, "would issue one"), (0, "no record")] {
        let mut fresh = Mem::with(records, false);
        let f = probe_standard_history(&mut fresh, &responder, &policy, summary).unwrap();
        assert_eq!((f.state, &f.card), (STATE_NOT_CHECKED, &None));
        assert!(f.detail.contains(says), "{}", f.detail);
        assert!(fresh.stated_checkpoints().unwrap().is_empty());
    }

    // A record past the checkpoint: a signed ask would still not need a new one.
    book.add("observation");
    let f = probe_standard_history(&mut book, &responder, &policy, summary).unwrap();
    assert_eq!(f.state, STATE_MATCH, "{}", f.detail);
    assert!(f.detail.ends_with("; 13 bytes"), "{}", f.detail);
    assert_eq!(f.records, [book.facts().latest().unwrap().anchor.clone()]);
    assert_eq!(book.records.len(), 3);
    assert_eq!(book.stated_checkpoints().unwrap().len(), 1);
    assert_eq!(
        serde_json::to_value(&f).unwrap()["card"],
        json!({"counted": 2})
    );

    let request = br#"{"coverage":{"min_freshness":1},"derivation":"standard_history/1","profile":"evidence-interop/3","subject":{"full_history":null}}"#;
    let opts = RespondOptions {
        authenticated_requester: Some("carol"),
        policy: policy.clone(),
    };
    let (reply, sealed) = respond(&mut book, &responder, request, Binding::Json, &opts).unwrap();
    assert!(sealed.is_some(), "a sent answer is recorded");
    let Ok(Reply::Envelope(served)) = envelope::parse_reply(&reply, Binding::Json) else {
        panic!("no envelope")
    };
    assert_eq!(f.card.as_deref(), Some(served.artifact.as_slice()));

    let broken = |_: &crate::respond::DeriveInput| Err("no card".into());
    responder.card_derivation = Some(&broken);
    let f = probe_standard_history(&mut book, &responder, &policy, summary).unwrap();
    assert_eq!(f.state, STATE_MISMATCH);
    assert!(f.detail.contains("cannot build"), "{}", f.detail);
}

#[test]
fn a_report_serializes_as_gos_does() {
    let facts = Mem::with(1, false).facts();
    for f in serde_json::to_value(findings(&facts).unwrap())
        .unwrap()
        .as_array()
        .unwrap()
    {
        let names: BTreeMap<_, _> = f.as_object().unwrap().iter().collect();
        for name in names.keys() {
            assert!(["check", "state", "detail", "records"].contains(&name.as_str()));
        }
    }
}

#[test]
fn only_checkpoint_range_alone_changes_the_checkpoints_form() {
    for (answers, form) in [
        (&[][..], Ask::Checkpoints),
        (&["history_card/2"][..], Ask::Checkpoints),
        (&["checkpoints"][..], Ask::Checkpoints),
        (&["checkpoint_range", "checkpoints"][..], Ask::Checkpoints),
        (&["checkpoint_range"][..], Ask::CheckpointRange),
    ] {
        assert_eq!(Ask::checkpoints_form(answers), form, "{answers:?}");
    }
}
