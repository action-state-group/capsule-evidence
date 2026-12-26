//! `respond` end to end over a real Checkpointed Local Log: the requester gate,
//! the `evidence_request_answered` record sealed only for an authenticated
//! requester, the checkpoint rule, the refusals and the cost policy, against
//! Go's `Respond` (`interop_respond.go`, `requester_gate_test.go`,
//! `interop_cost_test.go`, `interop_subject_scope_test.go`).

use capsule_evidence_store::answer::{Record, RecordSource};
use capsule_evidence_store::ask::{Book, Entry, SealError, Sealed};
use capsule_evidence_store::derivation::Derivations;
use capsule_evidence_store::respond::{
    respond, RefusalPolicy, RequestLimiter, RespondOptions, Responder, ResponderPolicy,
    SharePolicy, WindowLimiter, PROFILE_ID,
};
use capsule_evidence_store::store::CheckpointedLog;
use capsule_evidence_store::substrate::{CllSubstrate, Signer as CheckpointSigner};
use capsule_evidence_store::LogFormat;
use ed25519_dalek::SigningKey;
use evidence_request::envelope::{parse_reply, Binding, Reply};
use evidence_request::registry::Reason;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const LOG_ID: &str = "book-1";

fn key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(label.as_bytes()).into())
}

struct Mem {
    substrate: CllSubstrate,
    records: Vec<(Record, Map<String, Value>)>,
    ticks: i64,
    headerless: bool,
    typeless: bool,
    /// Cuts with this signer instead of `key("log")`.
    signer: Option<Box<dyn CheckpointSigner>>,
    _dir: tempfile::TempDir,
}

/// An ML-DSA checkpoint signer: checkpointed-local-log's, as the store's.
struct MlDsa(cll::checkpoint::MlDsaSigner);

impl MlDsa {
    fn new() -> Self {
        MlDsa(
            cll::checkpoint::MlDsaSigner::from_seed(
                cll::checkpoint::MlDsaAlgorithm::MlDsa65,
                &[3u8; 32],
            )
            .unwrap(),
        )
    }
}

impl CheckpointSigner for MlDsa {
    fn sign(
        &self,
        message: &[u8],
    ) -> Result<Vec<u8>, capsule_evidence_store::substrate::SignError> {
        cll::checkpoint::CheckpointSigner::sign(&self.0, message)
            .map(|s| s.0)
            .map_err(|e| capsule_evidence_store::substrate::SignError(e.to_string()))
    }

    fn key_id(&self) -> String {
        cll::checkpoint::CheckpointSigner::key_id(&self.0)
    }

    fn algorithm(&self) -> i64 {
        cll::checkpoint::CheckpointSigner::algorithm(&self.0)
    }

    fn public_key(&self) -> Vec<u8> {
        cll::checkpoint::CheckpointSigner::public_key(&self.0)
    }
}

impl Mem {
    fn new() -> Self {
        Mem::on(LogFormat::New)
    }

    /// A book whose log starts in `format`. An older log is one a version
    /// before this one started; only its first record makes a log one.
    fn on(format: LogFormat) -> Self {
        let dir = tempfile::tempdir().unwrap();
        if format == LogFormat::Older {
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
            headerless: false,
            typeless: false,
            signer: None,
            _dir: dir,
        }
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

    /// Commit one observation record, optionally naming a counterparty,
    /// held under the correlation key `deal-<counterparty>`.
    fn add(&mut self, record_type: &str, counterparty: Option<&str>) -> String {
        let key = format!("deal-{}", counterparty.unwrap_or("none"));
        self.add_under(record_type, counterparty, &key)
    }

    /// Commit one observation record that cites `half`, naming `counterparty`.
    fn add_citing(&mut self, counterparty: Option<&str>, half: &str) {
        self.add_under("observation", counterparty, "deal-cites");
        let (record, header) = self.records.last_mut().unwrap();
        header.insert("cites".into(), json!(half));
        let _ = record;
    }

    /// Commit one observation record held under the correlation key `key`.
    fn add_under(&mut self, record_type: &str, counterparty: Option<&str>, key: &str) -> String {
        self.ticks += 1;
        let mut header = json!({
            "v": 1, "book_id": LOG_ID, "seq": self.records.len() + 1,
            "record_type": record_type, "epistemic_type": "observed_event",
            "committed_at": self.clock(), "links": [], "subject_ref": key,
        });
        if let Some(c) = counterparty {
            header["counterparty_ref"] = json!(c);
        }
        let body = serde_json::to_vec(&header).unwrap();
        let id: [u8; 32] = Sha256::digest(&body).into();
        let leaf = self.substrate.append_leaf(&id).unwrap();
        let record = Record {
            leaf_index: leaf,
            digest: hex::encode(id),
            body,
        };
        let digest = record.digest.clone();
        let Value::Object(map) = header else {
            unreachable!()
        };
        self.records.push((record, map));
        digest
    }

    fn cut(&mut self) {
        self.ticks += 1;
        let leaves = self.substrate.leaf_count().unwrap();
        let ts = self.clock();
        let ed = key("log");
        let signer: &dyn CheckpointSigner = match &self.signer {
            Some(s) => s.as_ref(),
            None => &ed,
        };
        let prepared = self
            .substrate
            .prepare_checkpoint(leaves, LOG_ID, &ts, signer)
            .unwrap();
        self.substrate.commit_checkpoint(prepared).unwrap();
    }

    fn checkpoints(&self) -> usize {
        self.substrate.stated_checkpoints().unwrap().len()
    }

    fn pin(&self, i: usize) -> String {
        capsule_evidence_store::answer::anchor_digest(
            &self.substrate.stated_checkpoints().unwrap()[i],
        )
    }

    fn answered(&self) -> Vec<Value> {
        self.records
            .iter()
            .filter(|(_, h)| h["record_type"] == "evidence_request_answered")
            .map(|(_, h)| h["statement"].clone())
            .collect()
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
    fn correlation(&self, id: &str) -> Vec<u64> {
        // Exactly the key, as the store contract asks.
        self.records
            .iter()
            .filter(|(_, h)| h.get("subject_ref").and_then(Value::as_str) == Some(id))
            .map(|(r, _)| r.leaf_index)
            .collect()
    }
    fn citing(&self, half: &str) -> Vec<u64> {
        // A record cites a half through its header's `cites` member (test fixture).
        self.records
            .iter()
            .filter(|(_, h)| h.get("cites").and_then(Value::as_str) == Some(half))
            .map(|(r, _)| r.leaf_index)
            .collect()
    }
    fn header_of(&self, record: &Record) -> Option<Map<String, Value>> {
        if self.headerless {
            return None;
        }
        if self.typeless {
            return Some(Map::new());
        }
        self.records
            .get(record.leaf_index as usize)
            .map(|(_, h)| h.clone())
    }
}

impl CheckpointedLog for Mem {
    fn log_format(
        &self,
    ) -> Result<capsule_evidence_store::LogFormat, capsule_evidence_store::substrate::SubstrateError>
    {
        CheckpointedLog::log_format(&self.substrate)
    }
    fn leaf_count(&self) -> Result<u64, capsule_evidence_store::substrate::SubstrateError> {
        self.substrate.leaf_count()
    }
    fn stated_checkpoints(
        &self,
    ) -> Result<
        Vec<capsule_evidence_store::substrate::StatedCheckpoint>,
        capsule_evidence_store::substrate::SubstrateError,
    > {
        self.substrate.stated_checkpoints()
    }
    fn inclusion_path(
        &self,
        i: u64,
        size: u64,
    ) -> Result<Vec<[u8; 32]>, capsule_evidence_store::substrate::SubstrateError> {
        self.substrate.inclusion_path(i, size)
    }
    fn consistency_parts(
        &self,
        from: u64,
        to: u64,
    ) -> Result<
        capsule_evidence_store::store::ConsistencyParts,
        capsule_evidence_store::substrate::SubstrateError,
    > {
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
        self.ticks += 1;
        let mut header = json!({
            "v": 1, "book_id": LOG_ID, "seq": self.records.len() + 1,
            "record_type": entry.record_type, "epistemic_type": entry.epistemic_type.as_str(),
            "committed_at": self.clock(),
            "links": entry.links.iter().map(|l| json!({"type": l.link_type.as_str(), "target": l.target})).collect::<Vec<_>>(),
            "statement": entry.statement,
        });
        header["statement"] = entry.statement.clone();
        let body = serde_json::to_vec(&header).unwrap();
        let id: [u8; 32] = Sha256::digest(&body).into();
        let leaf = self
            .substrate
            .append_leaf(&id)
            .map_err(|e| SealError(e.to_string()))?;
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
        Ok(Sealed {
            record_id: hex::encode(id),
            committed_at: self.clock(),
        })
    }
    fn checkpoint(&mut self) -> Result<(), SealError> {
        self.cut();
        Ok(())
    }
}

/// Four observations (two naming alice, two bob) and a checkpoint after
/// each pair.
fn book() -> (Mem, Vec<String>) {
    let mut b = Mem::new();
    let mut ids = Vec::new();
    ids.push(b.add("observation", Some("alice")));
    ids.push(b.add("observation", Some("alice")));
    b.cut();
    ids.push(b.add("observation", Some("bob")));
    ids.push(b.add("observation", Some("bob")));
    b.cut();
    (b, ids)
}

struct Ask<'a> {
    requester: Option<&'a str>,
    policy: SharePolicy,
}

fn ask(requester: Option<&str>) -> Ask<'_> {
    Ask {
        requester,
        policy: SharePolicy::default(),
    }
}

fn run(
    b: &mut Mem,
    policy: &ResponderPolicy,
    request: &[u8],
    binding: Binding,
    who: &Ask<'_>,
) -> (Reply, Option<Sealed>) {
    let signer = key("responder");
    let derivations = Derivations::new();
    let responder = Responder {
        signer: &signer,
        derivations: &derivations,
        policy,
        card_derivation: None,
    };
    let opts = RespondOptions {
        authenticated_requester: who.requester,
        policy: who.policy.clone(),
    };
    let (octets, sealed) = respond(b, &responder, request, binding, &opts).unwrap();
    let reply = parse_reply(&octets, binding).expect("a reply reads back");
    if let Reply::Envelope(e) = &reply {
        e.verify_for(&signer.verifying_key(), request).unwrap();
    }
    (reply, sealed)
}

fn req(subject: Value, coverage: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"subject": subject, "coverage": coverage, "profile": "evidence-interop/3", "nonce": "n"})).unwrap()
}

/// A request naming `profile`, or none when it is empty.
fn req_under(subject: Value, coverage: Value, profile: &str, nonce: &str) -> Vec<u8> {
    let mut map = json!({"subject": subject, "coverage": coverage, "nonce": nonce});
    if !profile.is_empty() {
        map["profile"] = json!(profile);
    }
    serde_json::to_vec(&map).unwrap()
}

fn reason(reply: &Reply) -> Reason {
    match reply {
        Reply::Refusal(r) => Reason::from_token(r["reason"].as_str().unwrap()).unwrap(),
        Reply::Envelope(_) => panic!("expected a refusal"),
    }
}

#[test]
fn a_stranger_has_only_the_public_questions_answered_and_leaves_no_record() {
    let (mut b, ids) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let pin = json!({"expected_pin": b.pin(1)});
    let before = b.records.len();

    let (reply, sealed) = run(
        &mut b,
        &policy,
        &req(json!({"checkpoints": null}), pin.clone()),
        Binding::Json,
        &ask(None),
    );
    assert!(matches!(reply, Reply::Envelope(_)));
    assert!(sealed.is_none());

    let (reply, sealed) = run(
        &mut b,
        &policy,
        &req(json!({"record": ids[0]}), pin),
        Binding::Json,
        &ask(None),
    );
    assert_eq!(reason(&reply), Reason::NotAuthorized);
    assert!(sealed.is_none());
    assert_eq!(
        b.records.len(),
        before,
        "unauthenticated traffic never grows the log"
    );
}

#[test]
fn a_counterparty_is_answered_and_the_answer_is_sealed_without_naming_it() {
    let (mut b, ids) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let pin = b.pin(1);
    let request = req(json!({"record": ids[0]}), json!({"expected_pin": pin}));
    let (reply, sealed) = run(
        &mut b,
        &policy,
        &request,
        Binding::Json,
        &ask(Some("alice")),
    );
    let Reply::Envelope(envelope) = reply else {
        panic!("alice was refused")
    };
    let sealed = sealed.expect("an authenticated requester's answer is sealed");

    let (record, header) = b.records.last().unwrap();
    assert_eq!(record.digest, sealed.record_id);
    assert_eq!(header["record_type"], "evidence_request_answered");
    assert_eq!(header["epistemic_type"], "observed_event");
    assert_eq!(header["links"], json!([]));
    assert_eq!(
        header["statement"],
        json!({
            "request_digest": hex::encode(Sha256::digest(&request)),
            "subject_kind": "record",
            "outcome": "artifact",
            "relationship": "counterparty",
            "anchor": envelope.anchor.digest,
            "artifact_digest": envelope.artifact_digest,
        })
    );
    assert!(
        !Value::Object(header.clone()).to_string().contains("alice"),
        "the record names no requester"
    );
}

#[test]
fn a_record_is_refused_to_a_requester_it_does_not_name_but_the_asking_is_recorded() {
    let (mut b, ids) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let request = req(json!({"record": ids[0]}), json!({"expected_pin": b.pin(1)}));

    // Bob is a counterparty of this book, but record 0 names alice.
    let (reply, sealed) = run(&mut b, &policy, &request, Binding::Json, &ask(Some("bob")));
    assert_eq!(reason(&reply), Reason::NotAuthorized);
    assert!(sealed.is_some());
    // Carol is known to nobody: identified, not a counterparty.
    let (reply, _) = run(
        &mut b,
        &policy,
        &request,
        Binding::Json,
        &ask(Some("carol")),
    );
    assert_eq!(reason(&reply), Reason::NotAuthorized);
    let statements = b.answered();
    assert_eq!(statements[0]["relationship"], "counterparty");
    assert_eq!(statements[0]["outcome"], "refusal");
    assert_eq!(statements[0]["reason"], "not_authorized");
    assert_eq!(statements[1]["relationship"], "identified");

    // Declaring a counterparty_ref as the id grants nothing: only the
    // authenticated identity is read. `peers` is read as `counterparties`
    // (evidencebook#1532), so an authenticated outsider is refused too.
    let peers = Ask {
        requester: Some("carol"),
        policy: SharePolicy {
            history_segments: "peers".into(),
            ..SharePolicy::default()
        },
    };
    let (reply, _) = run(&mut b, &policy, &request, Binding::Json, &peers);
    assert_eq!(reason(&reply), Reason::NotAuthorized);
    let off = Ask {
        requester: Some("alice"),
        policy: SharePolicy {
            history_segments: "off".into(),
            ..SharePolicy::default()
        },
    };
    let (reply, _) = run(&mut b, &policy, &request, Binding::Json, &off);
    assert_eq!(reason(&reply), Reason::NotAuthorized);
}

/// Evidence Request -03: the ranged form is `checkpoint_range`; a range on
/// `checkpoints` is `request_malformed`, and `checkpoints` is content-free.
#[test]
fn a_checkpoint_range_request_is_answered_and_a_ranged_checkpoints_one_is_malformed() {
    let (mut b, _) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let pin = json!({"expected_pin": b.pin(1)});
    let (reply, _) = run(
        &mut b,
        &policy,
        &req(json!({"checkpoint_range": [0, 1]}), pin.clone()),
        Binding::Json,
        &ask(None),
    );
    assert!(
        matches!(reply, Reply::Envelope(_)),
        "checkpoint_range is answered"
    );
    let (reply, _) = run(
        &mut b,
        &policy,
        &req(json!({"checkpoints": [0, 1]}), pin),
        Binding::Json,
        &ask(None),
    );
    assert_eq!(reason(&reply), Reason::RequestMalformed);
}

#[test]
fn range_and_full_history_are_answered_to_no_one() {
    let (mut b, _) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let pin = json!({"expected_pin": b.pin(1)});
    for subject in [json!({"range": [0, 1]}), json!({"full_history": null})] {
        let (reply, _) = run(
            &mut b,
            &policy,
            &req(subject, pin.clone()),
            Binding::Json,
            &ask(Some("alice")),
        );
        assert_eq!(reason(&reply), Reason::NotAuthorized);
    }
}

fn tier<'a>(requester: Option<&'a str>, history_segments: &str) -> Ask<'a> {
    Ask {
        requester,
        policy: SharePolicy {
            history_segments: history_segments.into(),
            ..SharePolicy::default()
        },
    }
}

/// An exchange (citing-records) subject under `peers` is read as
/// `counterparties`: answered only when every citing record names the
/// requester, a mixed set and an outsider are refused, and an empty or
/// absent requester is anonymous, so nothing is sealed for it. Go:
/// `TestPeersIsReadAsCounterparties`.
#[test]
fn an_exchange_under_peers_is_answered_only_to_its_counterparty() {
    let (mut b, _) = book();
    let (mine, mixed) = ("ab".repeat(32), "cd".repeat(32));
    b.add_citing(Some("alice"), &mine);
    b.add_citing(Some("alice"), &mixed);
    b.add_citing(Some("bob"), &mixed);
    b.cut();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let coverage = json!({"expected_pin": b.pin(b.checkpoints() - 1)});
    let mut ask_exchange = |who: &Ask<'_>, half: &str| {
        run(
            &mut b,
            &policy,
            &req(json!({"exchange": half}), coverage.clone()),
            Binding::Json,
            who,
        )
    };
    for t in ["peers", "counterparties"] {
        let (reply, _) = ask_exchange(&tier(Some("alice"), t), &mine);
        assert!(
            matches!(reply, Reply::Envelope(_)),
            "{t}: alice, her exchange"
        );
        for (who, half) in [("alice", &mixed), ("bob", &mine), ("carol", &mine)] {
            let (reply, _) = ask_exchange(&tier(Some(who), t), half);
            assert_eq!(reason(&reply), Reason::NotAuthorized, "{t}: {who}");
        }
    }
    // An empty requester is anonymous, as None is: refused, and no record of
    // the answer is sealed for it.
    for who in [Some(""), None] {
        let (reply, sealed) = ask_exchange(&tier(who, "peers"), &mine);
        assert_eq!(reason(&reply), Reason::NotAuthorized, "{who:?}");
        assert!(
            sealed.is_none(),
            "{who:?}: nothing sealed for an anonymous requester"
        );
    }
}

/// A correlation subject is an exact-key lookup, so it is answered under the
/// rule of a record or citing-records subject (Steven's Q1 amendment on
/// evidencebook#114): by default only to a counterparty every matching
/// record names (`peers` is read as `counterparties`, evidencebook#1532), and
/// to a stranger never. Go: `TestCorrelationIsAnsweredPerRecord`.
#[test]
fn a_correlation_is_answered_per_record() {
    let (mut b, _) = book();
    b.add_under("observation", Some("alice"), "deal-both");
    b.add_under("observation", Some("bob"), "deal-both");
    b.add_under("observation", Some(""), "deal-empty");
    b.cut();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let pin = json!({"expected_pin": b.pin(2)});
    let mut ask_for = |who: &Ask<'_>, key: &str| {
        run(
            &mut b,
            &policy,
            &req(json!({"correlation": key}), pin.clone()),
            Binding::Json,
            who,
        )
        .0
    };
    for t in ["counterparties", "prospective"] {
        assert!(matches!(
            ask_for(&tier(Some("alice"), t), "deal-alice"),
            Reply::Envelope(_)
        ));
        assert!(matches!(
            ask_for(&tier(Some("bob"), t), "deal-bob"),
            Reply::Envelope(_)
        ));
        for (who, key) in [
            ("alice", "deal-bob"),
            ("bob", "deal-alice"),
            ("alice", "deal-both"),
            ("bob", "deal-both"),
            ("carol", "deal-alice"),
            ("carol", "deal-never"),
        ] {
            assert_eq!(
                reason(&ask_for(&tier(Some(who), t), key)),
                Reason::NotAuthorized,
                "{t}: {who} {key}"
            );
        }
    }
    // `peers` is read as `counterparties`: carol is no counterparty, so she
    // is refused whatever the key, and a counterparty gets only what names
    // her on every record, so a mixed set is refused.
    for key in ["deal-alice", "deal-both", "deal-bob", "deal-"] {
        assert_eq!(
            reason(&ask_for(&tier(Some("carol"), "peers"), key)),
            Reason::NotAuthorized,
            "peers: carol {key}"
        );
    }
    assert!(matches!(
        ask_for(&tier(Some("alice"), "peers"), "deal-alice"),
        Reply::Envelope(_)
    ));
    assert_eq!(
        reason(&ask_for(&tier(Some("alice"), "peers"), "deal-both")),
        Reason::NotAuthorized
    );
    // The key matches exactly: a prefix of every key names nothing.
    assert_eq!(
        reason(&ask_for(&tier(Some("alice"), "peers"), "deal-")),
        Reason::NoSuchSubject
    );
    // An empty requester is no identity: never answered, even where a
    // record carries an empty counterparty_ref.
    for t in ["counterparties", "peers"] {
        for key in ["deal-alice", "deal-empty"] {
            assert_eq!(
                reason(&ask_for(&tier(Some(""), t), key)),
                Reason::NotAuthorized,
                "{t}: empty requester {key}"
            );
        }
    }
    assert_eq!(
        reason(&ask_for(&tier(Some("alice"), "off"), "deal-alice")),
        Reason::NotAuthorized
    );
    for t in ["off", "counterparties", "prospective", "peers"] {
        assert_eq!(
            reason(&ask_for(&tier(None, t), "deal-alice")),
            Reason::NotAuthorized
        );
    }
}

#[test]
fn the_answered_records_are_never_served() {
    let (mut b, ids) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    // Seal one, then ask for it by digest as a peer: not held.
    let request = req(json!({"record": ids[0]}), json!({"expected_pin": b.pin(1)}));
    run(
        &mut b,
        &policy,
        &request,
        Binding::Json,
        &ask(Some("alice")),
    );
    let answered = b.records.last().unwrap().0.digest.clone();
    b.cut();
    let peers = Ask {
        requester: Some("alice"),
        policy: SharePolicy {
            history_segments: "peers".into(),
            ..SharePolicy::default()
        },
    };
    let latest = b.checkpoints() - 1;
    let pin = json!({"expected_pin": b.pin(latest)});
    let (reply, _) = run(
        &mut b,
        &policy,
        &req(json!({"record": answered}), pin),
        Binding::Json,
        &peers,
    );
    assert_eq!(reason(&reply), Reason::NoSuchSubject);
}

#[test]
fn only_an_authenticated_well_formed_request_may_force_a_checkpoint() {
    let (mut b, ids) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    b.add("observation", Some("alice"));
    let floor = json!({"min_freshness": 5});
    let request = req(json!({"record": ids[0]}), floor);
    let before = b.checkpoints();

    let (reply, _) = run(&mut b, &policy, &request, Binding::Json, &ask(None));
    assert_eq!(reason(&reply), Reason::NotAuthorized);
    assert_eq!(b.checkpoints(), before);

    // A floor more entries than the log holds is refused without work.
    let (reply, _) = run(
        &mut b,
        &policy,
        &req(json!({"record": ids[0]}), json!({"min_freshness": 99})),
        Binding::Json,
        &ask(Some("alice")),
    );
    assert_eq!(reason(&reply), Reason::CoverageUnsatisfiable);
    assert_eq!(b.checkpoints(), before);

    let (reply, sealed) = run(
        &mut b,
        &policy,
        &request,
        Binding::Json,
        &ask(Some("alice")),
    );
    assert!(matches!(reply, Reply::Envelope(_)));
    assert_eq!(
        b.checkpoints(),
        before + 1,
        "the authenticated request cut the checkpoint it needed"
    );
    // The answered record follows the checkpoint: the artifact it describes
    // was served under the new anchor, which does not contain it.
    assert_eq!(
        b.records.last().unwrap().0.digest,
        sealed.unwrap().record_id
    );
}

#[test]
fn a_malformed_request_is_refused_signed_and_leaves_no_record() {
    let (mut b, _) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let before = b.records.len();
    for binding in [Binding::Json, Binding::Cbor] {
        let (reply, sealed) = run(
            &mut b,
            &policy,
            b"\xff not a request",
            binding,
            &ask(Some("alice")),
        );
        assert_eq!(reason(&reply), Reason::RequestMalformed);
        assert!(sealed.is_none());
    }
    // A request naming no profile or another is malformed, and the refusal
    // says which one is answered.
    for named in [
        "evidence-interop/9",
        "evidence-interop/1",
        "evidence-interop/3x",
        "",
    ] {
        let other = serde_json::to_vec(&json!({"subject": {"checkpoints": null}, "coverage": {"min_freshness": 1}, "profile": named})).unwrap();
        let signer = key("responder");
        let derivations = Derivations::new();
        let responder = Responder {
            signer: &signer,
            derivations: &derivations,
            policy: &policy,
            card_derivation: None,
        };
        let (octets, sealed) = respond(
            &mut b,
            &responder,
            &other,
            Binding::Json,
            &RespondOptions {
                authenticated_requester: Some("alice"),
                policy: SharePolicy::default(),
            },
        )
        .unwrap();
        let object: Value = serde_json::from_slice(&octets).unwrap();
        assert_eq!(object["reason"], "request_malformed");
        let supported = "profiles supported: evidence-interop/3";
        // An empty profile is a named identifier nobody implements.
        assert_eq!(object["detail"], supported, "{named}");
        assert!(sealed.is_none());
    }
    assert_eq!(b.records.len(), before);
}

#[test]
fn a_cbor_request_is_answered_in_cbor() {
    let (mut b, _) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let (reply, _) = run(&mut b, &policy, &[0xa0], Binding::Cbor, &ask(None));
    assert_eq!(reason(&reply), Reason::RequestMalformed);
}

/// Profile §5.2 (agent-action-capsule go v0.20.0): a CBOR request is read only
/// in core deterministic encoding, so a request with a non-minimal length head
/// is refused as `request_malformed`, digested as received.
#[test]
fn a_non_deterministic_cbor_request_is_refused_over_its_octets() {
    use ciborium::Value as C;
    let (mut b, ids) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let text = |s: &str| C::Text(s.into());
    let mut deterministic = Vec::new();
    ciborium::into_writer(
        &C::Map(vec![
            (text("nonce"), text("n")),
            (text("profile"), text(PROFILE_ID)),
            (
                text("subject"),
                C::Map(vec![(text("record"), text(&ids[0]))]),
            ),
            (
                text("coverage"),
                C::Map(vec![(text("expected_pin"), text(&b.pin(1)))]),
            ),
        ]),
        &mut deterministic,
    )
    .unwrap();
    let (reply, _) = run(
        &mut b,
        &policy,
        &deterministic,
        Binding::Cbor,
        &ask(Some("alice")),
    );
    assert!(
        matches!(reply, Reply::Envelope(_)),
        "the deterministic form is answered"
    );
    // The same map with a non-minimal length head for its first key.
    let loose = [
        &[deterministic[0], 0x78, deterministic[1] - 0x60][..],
        &deterministic[2..],
    ]
    .concat();
    let (reply, sealed) = run(&mut b, &policy, &loose, Binding::Cbor, &ask(Some("alice")));
    assert_eq!(reason(&reply), Reason::RequestMalformed);
    let Reply::Refusal(r) = &reply else {
        unreachable!()
    };
    assert_eq!(r["request_digest"], hex::encode(Sha256::digest(&loose)));
    assert!(sealed.is_none());
}

#[test]
fn the_cost_policy_declines_before_any_work() {
    let (mut b, ids) = book();
    let request = req(json!({"record": ids[0]}), json!({"expected_pin": b.pin(1)}));

    let small = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        max_request_bytes: 10,
        ..Default::default()
    };
    let (reply, sealed) = run(&mut b, &small, &request, Binding::Json, &ask(Some("alice")));
    assert_eq!(reason(&reply), Reason::CapacityExceeded);
    assert!(
        sealed.is_none(),
        "declined before the request was read: nothing is known of it"
    );

    let limited = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        limiter: Some(Box::new(WindowLimiter::new(1, 60)) as Box<dyn RequestLimiter>),
        ..Default::default()
    };
    let (reply, _) = run(
        &mut b,
        &limited,
        &request,
        Binding::Json,
        &ask(Some("alice")),
    );
    assert!(matches!(reply, Reply::Envelope(_)));
    let (reply, _) = run(
        &mut b,
        &limited,
        &request,
        Binding::Json,
        &ask(Some("alice")),
    );
    assert_eq!(reason(&reply), Reason::CapacityExceeded);
    // Another requester has its own bucket.
    let (reply, _) = run(&mut b, &limited, &request, Binding::Json, &ask(Some("bob")));
    assert_eq!(reason(&reply), Reason::NotAuthorized);

    let capped = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        max_answer_items: 1,
        ..Default::default()
    };
    let peers = Ask {
        requester: Some("alice"),
        policy: SharePolicy {
            history_segments: "peers".into(),
            ..SharePolicy::default()
        },
    };
    let pin = json!({"expected_pin": b.pin(1)});
    let (reply, _) = run(
        &mut b,
        &capped,
        &req(json!({"checkpoints": null}), pin),
        Binding::Json,
        &peers,
    );
    assert_eq!(
        reason(&reply),
        Reason::CapacityExceeded,
        "two checkpoints are more than one item"
    );
}

/// An absent `profile` keeps its own detail; an empty one is an unsupported
/// identifier (profile §3.3 step 4), in either encoding, on either log format.
#[test]
fn an_empty_profile_is_not_told_it_names_none() {
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    for older in [false, true] {
        let mut b = if older {
            Mem::on(LogFormat::Older)
        } else {
            book().0
        };
        for (absent, mut request) in [(true, json!({})), (false, json!({"profile": ""}))] {
            request["subject"] = json!({"checkpoints": null});
            request["coverage"] = json!({"min_freshness": 1});
            // Built by hand: core deterministic order, and an integer however
            // serde_json's features spell a number.
            use ciborium::Value as Cbor;
            let text = |t: &str| Cbor::Text(t.into());
            let mut entries = vec![
                (
                    text("subject"),
                    Cbor::Map(vec![(text("checkpoints"), Cbor::Null)]),
                ),
                (
                    text("coverage"),
                    Cbor::Map(vec![(text("min_freshness"), Cbor::from(1))]),
                ),
            ];
            if !absent {
                entries.insert(0, (text("profile"), text("")));
            }
            let mut cbor = Vec::new();
            ciborium::into_writer(&Cbor::Map(entries), &mut cbor).unwrap();
            for (binding, octets) in [
                (Binding::Json, serde_json::to_vec(&request).unwrap()),
                (Binding::Cbor, cbor),
            ] {
                let (reply, sealed) = run(&mut b, &policy, &octets, binding, &ask(Some("alice")));
                assert_eq!(reason(&reply), Reason::RequestMalformed);
                assert!(sealed.is_none());
                let Reply::Refusal(refusal) = &reply else {
                    unreachable!()
                };
                let detail = refusal["detail"].as_str().unwrap();
                assert_eq!(detail.contains("names no profile"), absent, "{detail}");
                assert_eq!(detail.contains("profiles supported"), !older, "{detail}");
            }
        }
    }
}

/// One log has one format, set when it starts (profile P-75). A book on a log
/// in the older one answers no request under the profile and says so, neither
/// as a request that is malformed for another reason nor by a card (Go
/// `TestABookOnAnOlderLog`).
#[test]
fn a_book_on_an_older_log_answers_nothing_and_says_why() {
    let mut b = Mem::on(LogFormat::Older);
    let id = b.add("observation", Some("alice"));
    b.cut();
    let before = (b.len(), b.checkpoints());
    let policy = ResponderPolicy::default();
    let why = "this book cannot answer evidence-interop/3: its log uses the older log format. Its owner can start a new, empty log (with capsulectl: `capsulectl profile retire NAME --new-log LOG_ID`), and the old log stays readable";
    for profile in ["", "evidence-interop/1", PROFILE_ID] {
        for subject in [json!({"checkpoints": null}), json!({"record": id})] {
            for (binding, octets) in [
                (
                    Binding::Json,
                    req_under(subject.clone(), json!({"min_freshness": 1}), profile, "n"),
                ),
                (
                    Binding::Json,
                    req_under(subject, json!({"expected_pin": b.pin(0)}), profile, "n"),
                ),
            ] {
                let (reply, sealed) = run(&mut b, &policy, &octets, binding, &ask(Some("alice")));
                assert_eq!(reason(&reply), Reason::RequestMalformed);
                assert!(sealed.is_none());
                let Reply::Refusal(refusal) = &reply else {
                    unreachable!()
                };
                let detail = refusal["detail"].as_str().unwrap();
                assert!(detail.contains(why), "{detail}");
                assert!(!detail.contains("profiles supported"), "{detail}");
                assert_eq!(detail.contains("names no profile"), profile.is_empty());
            }
        }
    }
    let signer = key("responder");
    let derivations = Derivations::new();
    let responder = Responder {
        signer: &signer,
        derivations: &derivations,
        policy: &policy,
        card_derivation: None,
    };
    let refused = capsule_evidence_store::staple::staple_history_card_2(&mut b, &responder)
        .unwrap_err()
        .to_string();
    assert!(refused.contains(why), "{refused}");
    assert_eq!((b.len(), b.checkpoints()), before);
}

/// A limit of the book's own, the request size, the rate limiter or the
/// answer item cap, is `capacity_exceeded` whatever the refusal policy. The
/// size and the rate are judged before the request is read, so also for one
/// that names no profile or is not well formed.
#[test]
fn a_limit_is_refused_as_one() {
    for refusal_policy in [RefusalPolicy::Specific, RefusalPolicy::Uniform] {
        let want = Reason::CapacityExceeded;
        for profile in [PROFILE_ID, ""] {
            let (mut b, ids) = book();
            let request = req_under(
                json!({"record": ids[0]}),
                json!({"expected_pin": b.pin(1)}),
                profile,
                "n",
            );
            let small = ResponderPolicy {
                refusal_policy,
                max_request_bytes: 10,
                ..Default::default()
            };
            let (reply, _) = run(&mut b, &small, &request, Binding::Json, &ask(Some("alice")));
            assert_eq!(reason(&reply), want, "size, {profile:?}");
            let limited = ResponderPolicy {
                refusal_policy,
                limiter: Some(Box::new(WindowLimiter::new(0, 60)) as Box<dyn RequestLimiter>),
                ..Default::default()
            };
            let (reply, _) = run(
                &mut b,
                &limited,
                &request,
                Binding::Json,
                &ask(Some("alice")),
            );
            assert_eq!(reason(&reply), want, "rate, {profile:?}");
            let capped = ResponderPolicy {
                refusal_policy,
                max_answer_items: 1,
                ..Default::default()
            };
            let peers = Ask {
                requester: Some("alice"),
                policy: SharePolicy {
                    history_segments: "peers".into(),
                    ..SharePolicy::default()
                },
            };
            let checkpoints = req_under(
                json!({"checkpoints": null}),
                json!({"expected_pin": b.pin(1)}),
                profile,
                "n",
            );
            let (reply, _) = run(&mut b, &capped, &checkpoints, Binding::Json, &peers);
            let want_items = if profile.is_empty() {
                Reason::RequestMalformed
            } else {
                want
            };
            assert_eq!(reason(&reply), want_items, "items, {profile:?}");
            // The same in CBOR, in core deterministic encoding (keys
            // length-first): the profile is read from the CBOR map.
            let cbor = {
                use ciborium::Value as C;
                let text = |s: &str| C::Text(s.into());
                let mut map = vec![(text("nonce"), text("n"))];
                if !profile.is_empty() {
                    map.push((text("profile"), text(profile)));
                }
                map.push((
                    text("subject"),
                    C::Map(vec![(text("checkpoints"), C::Null)]),
                ));
                map.push((
                    text("coverage"),
                    C::Map(vec![(text("min_freshness"), C::Integer(1.into()))]),
                ));
                let mut out = Vec::new();
                ciborium::into_writer(&C::Map(map), &mut out).unwrap();
                out
            };
            let (reply, _) = run(&mut b, &small, &cbor, Binding::Cbor, &ask(Some("alice")));
            assert_eq!(reason(&reply), want, "size in CBOR, {profile:?}");
        }
    }
    let (mut b, _) = book();
    let small = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        max_request_bytes: 10,
        ..Default::default()
    };
    for malformed in [
        &br#"{"coverage":{"min_freshness":1},"profile":"evidence-interop/3","profile":"evidence-interop/3","subject":{"checkpoints":null}}"#[..],
        br#"{"profile":"evidence-interop/3"}"#,
    ] {
        let (reply, _) = run(&mut b, &small, malformed, Binding::Json, &ask(Some("alice")));
        assert_eq!(reason(&reply), Reason::CapacityExceeded);
    }
}

#[test]
fn the_uniform_policy_discloses_nothing_a_specific_token_would() {
    let (mut b, ids) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Uniform,
        ..Default::default()
    };
    let pin = json!({"expected_pin": b.pin(1)});
    for who in [ask(None), ask(Some("bob"))] {
        let (reply, _) = run(
            &mut b,
            &policy,
            &req(json!({"record": ids[0]}), pin.clone()),
            Binding::Json,
            &who,
        );
        assert_eq!(reason(&reply), Reason::PolicyDeclined);
    }
    let missing = hex::encode(Sha256::digest(b"missing"));
    let (reply, _) = run(
        &mut b,
        &policy,
        &req(json!({"record": missing}), pin),
        Binding::Json,
        &ask(Some("alice")),
    );
    assert_eq!(reason(&reply), Reason::PolicyDeclined);
}

#[test]
fn a_deadline_that_has_passed_is_unmet() {
    let (mut b, ids) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let request = serde_json::to_vec(&json!({
        "subject": {"record": ids[0]}, "coverage": {"expected_pin": b.pin(1)},
        "deadline": "2026-10-27T00:00:01Z", "profile": "evidence-interop/3",
    }))
    .unwrap();
    let (reply, _) = run(
        &mut b,
        &policy,
        &request,
        Binding::Json,
        &ask(Some("alice")),
    );
    assert_eq!(reason(&reply), Reason::DeadlineUnmet);
}

#[test]
fn an_invalid_share_policy_is_an_error_not_a_refusal() {
    let (mut b, _) = book();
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
    let bad = SharePolicy {
        history_segments: "everyone".into(),
        ..SharePolicy::default()
    };
    let err = respond(
        &mut b,
        &responder,
        b"{}",
        Binding::Json,
        &RespondOptions {
            authenticated_requester: None,
            policy: bad,
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("history_segments"));
}

fn respond_raw(b: &mut Mem, policy: &ResponderPolicy, request: &[u8], who: Option<&str>) -> Value {
    let signer = key("responder");
    let derivations = Derivations::new();
    let responder = Responder {
        signer: &signer,
        derivations: &derivations,
        policy,
        card_derivation: None,
    };
    let opts = RespondOptions {
        authenticated_requester: who,
        policy: SharePolicy::default(),
    };
    let (octets, _) = respond(b, &responder, request, Binding::Json, &opts).unwrap();
    serde_json::from_slice(&octets).unwrap()
}

#[test]
fn a_request_go_would_not_read_as_well_formed_is_refused_before_anything_is_recorded() {
    let (mut b, ids) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let pin = b.pin(1);
    let before = (b.records.len(), b.checkpoints());
    let base = |extra: &str| {
        format!(
            r#"{{"subject":{{"record":"{}"}},"coverage":{{"expected_pin":"{pin}"}},"profile":"evidence-interop/3"{extra}}}"#,
            ids[0]
        )
    };
    let repeated = format!(
        r#"{{"subject":{{"record":"{}"}},"subject":{{"record":"{}"}},"coverage":{{"expected_pin":"{pin}"}}}}"#,
        ids[0], ids[0]
    );
    for bad in [
        repeated,
        base("").replace(r#""evidence-interop/3""#, "7"),
        base("").replace(r#""evidence-interop/3""#, "null"),
        base("").replace("evidence-interop/3", ""),
        base(r#","derivation":"Foo/1""#),
        base(r#","derivation":"a/b/1""#),
        base(r#","derivation":"history_card/x""#),
    ] {
        let reply = respond_raw(&mut b, &policy, bad.as_bytes(), Some("alice"));
        assert_eq!(reply["reason"], "request_malformed", "{bad}");
    }
    assert_eq!((b.records.len(), b.checkpoints()), before);
    // A registered token form is read.
    let ok = base(r#","derivation":"history_card/1""#);
    let reply = respond_raw(&mut b, &policy, ok.as_bytes(), Some("alice"));
    assert_ne!(reply["reason"], "request_malformed", "{ok}");
}

#[test]
fn the_uniform_policy_leaves_the_derivation_checks_before_it_as_they_are() {
    let (mut b, ids) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Uniform,
        ..Default::default()
    };
    let pin = b.pin(1);
    // A history card over a record is no_such_subject, not folded (Go Decide).
    let card = format!(
        r#"{{"subject":{{"record":"{}"}},"coverage":{{"expected_pin":"{pin}"}},"profile":"evidence-interop/3","derivation":"history_card/1"}}"#,
        ids[0]
    );
    assert_eq!(
        respond_raw(&mut b, &policy, card.as_bytes(), Some("alice"))["reason"],
        "no_such_subject"
    );
    // An unknown token is derivation_unsupported.
    let unknown = format!(
        r#"{{"subject":{{"checkpoints":null}},"coverage":{{"expected_pin":"{pin}"}},"profile":"evidence-interop/3","derivation":"other/1"}}"#
    );
    assert_eq!(
        respond_raw(&mut b, &policy, unknown.as_bytes(), Some("alice"))["reason"],
        "derivation_unsupported"
    );
}

#[test]
fn a_book_without_headers_is_an_error_not_a_leak() {
    let (mut b, ids) = book();
    b.headerless = true;
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let signer = key("responder");
    let derivations = Derivations::new();
    let responder = Responder {
        signer: &signer,
        derivations: &derivations,
        policy: &policy,
        card_derivation: None,
    };
    let request = req(json!({"record": ids[0]}), json!({"expected_pin": b.pin(1)}));
    let opts = RespondOptions {
        authenticated_requester: Some("alice"),
        policy: SharePolicy::default(),
    };
    let err = respond(&mut b, &responder, &request, Binding::Json, &opts).unwrap_err();
    assert!(err.to_string().contains("header_of"), "{err}");
}

#[test]
fn an_unreadable_clock_is_an_error() {
    let (mut b, _) = book();
    b.ticks = -1; // formats as a time no RFC 3339 reader accepts
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let signer = key("responder");
    let derivations = Derivations::new();
    let responder = Responder {
        signer: &signer,
        derivations: &derivations,
        policy: &policy,
        card_derivation: None,
    };
    let opts = RespondOptions {
        authenticated_requester: None,
        policy: SharePolicy::default(),
    };
    assert!(respond(&mut b, &responder, b"{}", Binding::Json, &opts).is_err());
}

#[test]
fn a_header_without_a_record_type_is_an_error_too() {
    let (mut b, ids) = book();
    b.typeless = true;
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let signer = key("responder");
    let derivations = Derivations::new();
    let responder = Responder {
        signer: &signer,
        derivations: &derivations,
        policy: &policy,
        card_derivation: None,
    };
    let request = req(json!({"record": ids[0]}), json!({"expected_pin": b.pin(1)}));
    let opts = RespondOptions {
        authenticated_requester: Some("alice"),
        policy: SharePolicy::default(),
    };
    assert!(respond(&mut b, &responder, &request, Binding::Json, &opts).is_err());
}

#[test]
fn a_bad_member_wins_over_a_bad_coverage_count() {
    let (mut b, _) = book();
    let policy = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    for (extra, want) in [
        (r#","profile":7"#, "request_malformed"),
        (r#","derivation":"Foo/1""#, "request_malformed"),
        (r#","derivation":7"#, "request_malformed"),
        ("", "coverage_unsatisfiable"),
        (
            r#","derivation":"history_card/1""#,
            "coverage_unsatisfiable",
        ),
    ] {
        // No coverage member at all.
        let request = format!(r#"{{"subject":{{"checkpoints":null}}{extra}}}"#);
        assert_eq!(
            respond_raw(&mut b, &policy, request.as_bytes(), Some("alice"))["reason"],
            want,
            "{extra}"
        );
    }
}

/// The `history_card/1` staple a book no longer builds, built as the releases
/// that issued it did, so that reading it stays tested.
fn legacy_history_card_staple(
    b: &mut Mem,
    responder: &Responder<'_>,
) -> capsule_evidence_store::staple::Staple {
    static NONCE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let covered = b.stated_checkpoints().unwrap().pop();
    if covered.and_then(|c| c.checkpoint.leaf_count().ok()) != Some(b.leaf_count().unwrap()) {
        b.cut();
    }
    let newest = b.stated_checkpoints().unwrap().pop().unwrap();
    // Members in canonical order, as serde_json writes them.
    let request = serde_json::to_vec(&json!({
        "coverage": {"expected_pin": capsule_evidence_store::answer::anchor_digest(&newest)},
        "derivation": "history_card/1",
        "nonce": format!("{:032x}", NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)),
        "profile": "evidence-interop/3",
        "subject": {"checkpoints": null},
    }))
    .unwrap();
    let opts = RespondOptions {
        authenticated_requester: None,
        policy: Default::default(),
    };
    let (reply, _) = respond(b, responder, &request, Binding::Json, &opts).unwrap();
    capsule_evidence_store::staple::Staple { request, reply }
}

/// evidencebook#275: a `history_card/1` staple, the book's own answer, passes
/// the checker a reader runs; it grows no record.
#[test]
fn an_issued_history_card_staple_still_checks_and_grows_no_record() {
    use capsule_evidence_store::staple::check_staple;
    let (mut b, _) = book();
    b.add("observation", Some("carol")); // past the last checkpoint: stapling cuts one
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
    let holder = hex::encode(signer.verifying_key().to_bytes());
    let first = legacy_history_card_staple(&mut b, &responder);
    let len = b.len();
    let second = legacy_history_card_staple(&mut b, &responder);
    assert_eq!(b.len(), len, "a public card grows no record");
    let (a, c) = (
        check_staple(&first.request, &first.reply, &holder).unwrap(),
        check_staple(&second.request, &second.reply, &holder).unwrap(),
    );
    let newest = b.stated_checkpoints().unwrap().pop().unwrap();
    assert_eq!(
        a.anchor,
        capsule_evidence_store::answer::anchor_digest(&newest)
    );
    assert_eq!(a.anchor, c.anchor);
    assert_ne!(a.nonce, c.nonce);
    assert!(check_staple(&first.request, &first.reply, &"00".repeat(32)).is_err());
}

/// The holder's own staple is not counted by the caller's limiter.
#[test]
fn a_history_card_2_staple_is_not_counted_by_the_limiter() {
    use capsule_evidence_store::staple::{check_staple, staple_history_card_2};
    let (mut b, _) = book();
    let signer = key("responder");
    let derivations = Derivations::new();
    let policy = ResponderPolicy {
        limiter: Some(Box::new(WindowLimiter::new(0, 60)) as Box<dyn RequestLimiter>),
        ..ResponderPolicy {
            refusal_policy: RefusalPolicy::Specific,
            ..Default::default()
        }
    };
    let responder = Responder {
        signer: &signer,
        derivations: &derivations,
        policy: &policy,
        card_derivation: None,
    };
    let holder = hex::encode(signer.verifying_key().to_bytes());
    let s = staple_history_card_2(&mut b, &responder).unwrap();
    check_staple(&s.request, &s.reply, &holder).unwrap();
}

/// #206 row 8: the default policy answers uniformly; `specific` is an
/// explicit opt-in that still answers the specific reason.
#[test]
fn the_default_refusal_policy_is_uniform_and_specific_is_an_opt_in() {
    assert_eq!(RefusalPolicy::default(), RefusalPolicy::Uniform);
    let (mut b, ids) = book();
    let request = req(json!({"record": ids[0]}), json!({"expected_pin": b.pin(1)}));
    // Bob is a counterparty, but record 0 names alice.
    let (reply, _) = run(
        &mut b,
        &ResponderPolicy::default(),
        &request,
        Binding::Json,
        &ask(Some("bob")),
    );
    assert_eq!(reason(&reply), Reason::PolicyDeclined);
    let specific = ResponderPolicy {
        refusal_policy: RefusalPolicy::Specific,
        ..Default::default()
    };
    let (reply, _) = run(
        &mut b,
        &specific,
        &request,
        Binding::Json,
        &ask(Some("bob")),
    );
    assert_eq!(reason(&reply), Reason::NotAuthorized);
}

/// ER -03 §8.1.2: `history_card/2` over a book of many checkpoints.
mod history_card_2 {
    use super::*;
    use capsule_evidence_store::staple::{
        check_history_card_2, check_staple, staple_history_card_2,
    };
    use evidence_request::history_card::positions as history_card_positions;

    /// A book with `n + 1` checkpoints, positions 0 through `n`.
    fn many(n: usize) -> Mem {
        let mut b = Mem::new();
        b.add("observation", Some("alice"));
        b.cut();
        for _ in 0..n {
            b.add("observation", Some("alice"));
            b.cut();
        }
        b
    }

    fn ask_card(b: &mut Mem, policy: &ResponderPolicy, derivation: &str, subject: Value) -> Reply {
        let pin = b.pin(b.checkpoints() - 1);
        let request = serde_json::to_vec(&json!({
            "subject": subject, "derivation": derivation, "profile": "evidence-interop/3",
            "coverage": {"expected_pin": pin}, "nonce": "n",
        }))
        .unwrap();
        run(b, policy, &request, Binding::Json, &ask(None)).0
    }

    fn policy(window: usize, max_answer_items: usize) -> ResponderPolicy {
        ResponderPolicy {
            refusal_policy: RefusalPolicy::Specific,
            history_window: window,
            max_answer_items,
            ..Default::default()
        }
    }

    fn positions(artifact: &[u8]) -> (u64, Vec<u64>) {
        let card: Value = serde_json::from_slice(artifact).unwrap();
        (
            card["window"].as_u64().unwrap(),
            card["history"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["position"].as_u64().unwrap())
                .collect(),
        )
    }

    #[test]
    fn a_stranger_is_answered_at_p_over_either_subject() {
        let mut b = many(20);
        for subject in [json!({"checkpoints": null}), json!({"full_history": null})] {
            let reply = ask_card(&mut b, &policy(3, 0), "history_card/2", subject);
            let Reply::Envelope(e) = reply else {
                panic!("a refusal")
            };
            let (window, listed) = positions(&e.artifact);
            assert_eq!((window, listed.last().copied()), (3, Some(20)));
            assert_eq!(Some(listed), Some(history_card_positions(20, 3)));
            check_history_card_2(&e.artifact, &e.anchor.digest).unwrap();
        }
    }

    #[test]
    fn a_book_over_the_cap_for_card_one_still_serves_card_two() {
        let mut b = many(12);
        let capped = policy(4, 5);
        let one = ask_card(
            &mut b,
            &capped,
            "history_card/1",
            json!({"checkpoints": null}),
        );
        assert_eq!(reason(&one), Reason::CapacityExceeded);
        let Reply::Envelope(two) = ask_card(
            &mut b,
            &capped,
            "history_card/2",
            json!({"checkpoints": null}),
        ) else {
            panic!("a refusal")
        };
        check_history_card_2(&two.artifact, &two.anchor.digest).unwrap();
    }

    #[test]
    fn card_two_over_another_subject_is_no_such_subject() {
        let mut b = many(3);
        let reply = ask_card(
            &mut b,
            &policy(4, 0),
            "history_card/2",
            json!({"range": [0, 1]}),
        );
        assert_eq!(reason(&reply), Reason::NoSuchSubject);
    }

    #[test]
    fn one_checkpoint_lists_position_zero() {
        let mut b = many(0);
        let Reply::Envelope(e) = ask_card(
            &mut b,
            &policy(16, 0),
            "history_card/2",
            json!({"checkpoints": null}),
        ) else {
            panic!("a refusal")
        };
        assert_eq!(positions(&e.artifact).1, vec![0]);
        check_history_card_2(&e.artifact, &e.anchor.digest).unwrap();
    }

    /// An Ed25519 signer that names its algorithm -19 (CLL -04's "Ed25519").
    struct Ed19(SigningKey);

    impl CheckpointSigner for Ed19 {
        fn sign(
            &self,
            message: &[u8],
        ) -> Result<Vec<u8>, capsule_evidence_store::substrate::SignError> {
            CheckpointSigner::sign(&self.0, message)
        }

        fn key_id(&self) -> String {
            CheckpointSigner::key_id(&self.0)
        }

        fn algorithm(&self) -> i64 {
            -19
        }
    }

    /// A card of -19 checkpoints passes as a -8 one does, pinned to the first
    /// checkpoint's key with no key given; a card whose later checkpoint
    /// another key signs does not.
    #[test]
    fn an_ed25519_minus_19_card_passes_under_its_first_key() {
        let mut b = Mem::new();
        b.signer = Some(Box::new(Ed19(key("log"))));
        b.add("observation", Some("alice"));
        b.cut();
        b.add("observation", Some("alice"));
        b.cut();
        let ask_it = |b: &mut Mem| {
            let Reply::Envelope(e) = ask_card(
                b,
                &policy(16, 0),
                "history_card/2",
                json!({"checkpoints": null}),
            ) else {
                panic!("a refusal")
            };
            e
        };
        let e = ask_it(&mut b);
        assert_eq!(positions(&e.artifact).1, vec![0, 1]);
        check_history_card_2(&e.artifact, &e.anchor.digest).unwrap();

        b.signer = Some(Box::new(Ed19(key("other"))));
        b.add("observation", Some("alice"));
        b.cut();
        let e = ask_it(&mut b);
        assert!(check_history_card_2(&e.artifact, &e.anchor.digest).is_err());
    }

    /// A book whose checkpoints are signed with ML-DSA-65 answers a
    /// `history_card/2` that evidence-request's keyed check passes under the
    /// key trusted for the book's log, and under nothing else: the store cuts
    /// them in the profile's -01 form.
    #[test]
    fn an_ml_dsa_card_passes_evidence_requests_keyed_check() {
        use capsule_evidence_store::staple::check_history_card_2_with_keys;
        use capsule_evidence_store::substrate::TrustedCheckpointKey;
        use evidence_request::cll_material::{
            check_history_card_2_with_keys as er_check, TrustedKey,
        };

        let mut b = Mem::new();
        b.signer = Some(Box::new(MlDsa::new()));
        b.add("observation", Some("alice"));
        b.cut();
        for _ in 0..3 {
            b.add("observation", Some("alice"));
            b.cut();
        }
        let Reply::Envelope(e) = ask_card(
            &mut b,
            &policy(16, 0),
            "history_card/2",
            json!({"checkpoints": null}),
        ) else {
            panic!("a refusal")
        };
        assert_eq!(positions(&e.artifact).1, vec![0, 1, 2, 3]);
        let public_key = b.signer.as_ref().unwrap().public_key();
        let card: Value = serde_json::from_slice(&e.artifact).unwrap();
        let trusted = |log_id: &str| {
            vec![TrustedKey {
                log_id: log_id.into(),
                public_key: public_key.clone(),
            }]
        };
        assert_eq!(er_check(&card, &e.anchor.digest, &trusted(LOG_ID)), None);
        assert_eq!(
            er_check(&card, &e.anchor.digest, &trusted("another-log")),
            Some("checkpoint_invalid")
        );
        assert_eq!(
            er_check(&card, &e.anchor.digest, &[]),
            Some("checkpoint_invalid")
        );

        let ours = |log_id: &str| {
            vec![TrustedCheckpointKey {
                log_id: log_id.into(),
                public_key: public_key.clone(),
            }]
        };
        check_history_card_2_with_keys(&e.artifact, &e.anchor.digest, &ours(LOG_ID)).unwrap();
        assert!(check_history_card_2_with_keys(
            &e.artifact,
            &e.anchor.digest,
            &ours("another-log")
        )
        .is_err());
        assert!(check_history_card_2(&e.artifact, &e.anchor.digest).is_err());
    }

    #[test]
    fn a_staple_carries_card_two_and_grows_no_record() {
        let mut b = many(20);
        let signer = key("responder");
        let derivations = Derivations::new();
        let policy = policy(3, 0);
        let responder = Responder {
            signer: &signer,
            derivations: &derivations,
            policy: &policy,
            card_derivation: None,
        };
        let holder = hex::encode(signer.verifying_key().to_bytes());
        let len = b.len();
        let staple = staple_history_card_2(&mut b, &responder).unwrap();
        assert_eq!(b.len(), len);
        let got = check_staple(&staple.request, &staple.reply, &holder).unwrap();
        assert_eq!(got.derivation, "history_card/2");
        assert!(check_staple(&staple.request, &staple.reply, &"00".repeat(32)).is_err());
    }

    /// ER -03 §8.1.3: the checkpoints at positions a through b.
    fn ask_range(
        b: &mut Mem,
        policy: &ResponderPolicy,
        derivation: Option<&str>,
        range: Value,
    ) -> Reply {
        let pin = b.pin(b.checkpoints() - 1);
        let mut request = json!({
            "subject": {"checkpoint_range": range}, "profile": "evidence-interop/3",
            "coverage": {"expected_pin": pin}, "nonce": "n",
        });
        if let Some(d) = derivation {
            request["derivation"] = json!(d);
        }
        run(
            b,
            policy,
            &serde_json::to_vec(&request).unwrap(),
            Binding::Json,
            &ask(None),
        )
        .0
    }

    #[test]
    fn a_ranged_checkpoints_request_is_answered_with_entries_alone() {
        let mut b = many(20);
        for (a, z) in [(4u64, 12u64), (0, 20), (7, 7)] {
            let Reply::Envelope(e) = ask_range(&mut b, &policy(3, 0), None, json!([a, z])) else {
                panic!("a refusal")
            };
            let answer: Value = serde_json::from_slice(&e.artifact).unwrap();
            assert_eq!(answer.as_object().unwrap().len(), 2);
            assert_eq!(answer["consistency_to_anchor"].is_null(), z == 20);
            let history = answer["history"].as_array().unwrap();
            assert_eq!(history.len() as u64, z - a + 1);
            for (i, entry) in history.iter().enumerate() {
                assert_eq!(entry["position"], json!(a + i as u64));
                assert_eq!(entry["consistency_from_previous"].is_null(), i == 0);
                assert_eq!(entry["receipts"], json!([]));
            }
        }
    }

    #[test]
    fn a_ranged_checkpoints_request_is_refused_by_reason() {
        let mut b = many(20);
        let p = policy(3, 0);
        let past = ask_range(&mut b, &p, None, json!([5, 21]));
        assert_eq!(reason(&past), Reason::CoverageUnsatisfiable);
        for derivation in ["history_card/1", "history_card/2"] {
            let reply = ask_range(&mut b, &p, Some(derivation), json!([1, 2]));
            assert_eq!(reason(&reply), Reason::NoSuchSubject, "{derivation}");
        }
        let malformed = ask_range(&mut b, &p, None, json!([5, 2]));
        assert_eq!(reason(&malformed), Reason::RequestMalformed);
        // More checkpoints than the responder serves in one answer.
        let capped = policy(3, 3);
        assert!(matches!(
            ask_range(&mut b, &capped, None, json!([2, 4])),
            Reply::Envelope(_)
        ));
        assert_eq!(
            reason(&ask_range(&mut b, &capped, None, json!([0, 7]))),
            Reason::CapacityExceeded
        );
    }
}

/// A Terms Pack served with proofs carries the checkpoint and a proof per
/// record: rows + 1 verification entries, which count against the answer's item cap
/// as the records do (Go `buildArtifact`).
#[test]
fn a_pack_with_proofs_counts_its_material_against_the_item_cap() {
    use capsule_evidence_store::derivation::DerivationDefinition;
    use capsule_evidence_store::request::SubjectKind;
    let (mut b, _) = book();
    let served = |b: &mut Mem, proofs: bool, cap: usize| {
        let mut derivations = Derivations::new();
        let id = derivations
            .register(DerivationDefinition {
                document: format!(r#"{{"pack":"cap","proofs":{proofs}}}"#).into_bytes(),
                recipients: vec!["alice".into()],
                forms: vec![SubjectKind::Range],
                fields: vec!["record_type".into()],
                proofs,
                ..Default::default()
            })
            .unwrap();
        let signer = key("responder");
        let policy = ResponderPolicy {
            refusal_policy: RefusalPolicy::Specific,
            max_answer_items: cap,
            ..Default::default()
        };
        let responder = Responder {
            signer: &signer,
            derivations: &derivations,
            policy: &policy,
            card_derivation: None,
        };
        let request = serde_json::to_vec(&json!({
            "subject": {"range": [0, 1]}, "derivation": id,
            "coverage": {"expected_pin": b.pin(1)}, "nonce": "n", "profile": PROFILE_ID}))
        .unwrap();
        let opts = RespondOptions {
            authenticated_requester: Some("alice"),
            policy: SharePolicy::default(),
        };
        let (octets, _) = respond(b, &responder, &request, Binding::Json, &opts).unwrap();
        parse_reply(&octets, Binding::Json).unwrap()
    };
    // Two rows and no proofs: the cap is the rows alone.
    let Reply::Envelope(env) = served(&mut b, false, 2) else {
        panic!("two rows under a cap of two");
    };
    assert!(env.verification.is_empty());
    // With proofs: rows + 1 over the cap is refused for a limit, rows + 1 under
    // it is answered with the material.
    assert_eq!(reason(&served(&mut b, true, 2)), Reason::CapacityExceeded);
    let Reply::Envelope(env) = served(&mut b, true, 3) else {
        panic!("rows + 1 under a cap of three");
    };
    assert_eq!(env.verification.len(), 3, "the checkpoint and two proofs");
}
