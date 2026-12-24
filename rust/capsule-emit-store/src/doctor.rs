//! `doctor`: what a node would emit, and whether its own responder answers as
//! the node advertises (Go `Book.Doctor`).
//!
//! A report is a list of [`Finding`]s and nothing else: no score, rank or
//! grade is computed from it. Doctor seals nothing and cuts no checkpoint.
//!
//! [`findings`] reads plain [`Facts`] the host supplies, and takes the host's
//! word for them: it verifies no receipt, signature or commitment. A fact the
//! host did not supply (`None`) reads [`STATE_NOT_CHECKED`], which is not the
//! same as supplied and empty. A host that has more to say than the crate
//! (its own switches, rows only it knows) edits the returned list.
//!
//! [`probe`] asks checkpoints, then the `history_card/2`, as a stranger,
//! through a function the host supplies, and compares each verified answer
//! with what a stranger is answered. [`ask_responder`] is that function over
//! this crate's own responder, in process.

use std::borrow::Cow;

use ed25519_dalek::VerifyingKey;
use evidence_request::envelope::{self, AnchorFreshness, Binding, Envelope, Reply};
use rand_core::{OsRng, RngCore};
use serde::{Serialize, Serializer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::answer::{self, DERIVATION_HISTORY_CARD_2, DERIVATION_STANDARD_HISTORY};
use crate::ask::{Book, PROFILE_ID};
use crate::log_format::{LogFormat, OLDER_LOG_DETAIL};
use crate::respond::{preview, respond, RespondOptions, Responder, ResponderPolicy, SharePolicy};
use crate::staple::{check_history_card_2_with_keys, consistency_holds};
use crate::store::CheckpointedLog;
use crate::substrate::{verify_statement, StatedCheckpoint, SubstrateError, TrustedCheckpointKey};

/// Every record is sealed by the node's own signer.
pub const SELF_ATTESTED: &str = "self_attested";
/// Whether a controller binding names the signing key.
pub const CONTROLLER_BINDING: &str = "controller_binding";
/// Whether there is a checkpoint, and what it covers.
pub const CHECKPOINT: &str = "checkpoint";
/// Whether the latest checkpoint has a witness receipt.
pub const WITNESS: &str = "witness";
/// Properties of received answers the node could not check.
pub const NOT_CHECKED: &str = "not_checked";
/// What the responder refuses.
pub const UNSUPPORTED: &str = "unsupported";
/// The sharing switches.
pub const SHARING: &str = "sharing";
/// Whether the policy is in a commitment.
pub const POLICY_IN_COMMITMENT: &str = "policy_in_commitment";
/// What a stranger receives.
pub const STRANGER_VIEW: &str = "stranger_view";
/// What an authenticated requester no record names receives.
pub const IDENTIFIED_VIEW: &str = "identified_view";
/// The probe's `checkpoints` (or `checkpoint_range`) ask.
pub const PROBE_CHECKPOINTS: &str = "probe_checkpoints";
/// The probe's `history_card/2` ask.
pub const PROBE_HISTORY_CARD: &str = "probe_history_card";
/// The `standard_history/1` card a signed requester receives.
pub const PROBE_STANDARD_HISTORY: &str = "probe_standard_history";

/// State: the node's own statement only.
pub const STATE_SELF_ATTESTED: &str = "self_attested";
/// State: no binding counts.
pub const STATE_UNBOUND: &str = "unbound";
/// State: the host verified a binding that applies now.
pub const STATE_BOUND: &str = "bound";
/// State: nothing to report.
pub const STATE_NONE: &str = "none";
/// State: in place.
pub const STATE_PRESENT: &str = "present";
/// State: not in place.
pub const STATE_MISSING: &str = "missing";
/// State: a receipt is held.
pub const STATE_WITNESSED: &str = "witnessed";
/// State: no receipt is held.
pub const STATE_UNWITNESSED: &str = "unwitnessed";
/// State: the check was not run, never that it passed or failed.
pub const STATE_NOT_CHECKED: &str = "NOT_CHECKED";
/// State: refused to everyone.
pub const STATE_UNSUPPORTED: &str = "unsupported";
/// State: switched on.
pub const STATE_ON: &str = "on";
/// State: switched off.
pub const STATE_OFF: &str = "off";
/// State: a description of what is answered.
pub const STATE_ANSWERED: &str = "answered";
/// State: the answer is what the node advertises.
pub const STATE_MATCH: &str = "match";
/// State: it is not.
pub const STATE_MISMATCH: &str = "mismatch";

/// The requester the standard history card is built for. It names no real
/// party, and nothing is sent or sealed.
const PROBE_REQUESTER: &str = "doctor-probe";

/// One line of a report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub check: Cow<'static, str>,
    pub state: &'static str,
    pub detail: String,
    /// What shows the finding: record ids, a binding digest or an anchor.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<String>,
    /// The `standard_history/1` card exactly as a signed requester is served
    /// it ([`PROBE_STANDARD_HISTORY`] only): one JCS JSON object.
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "card_json")]
    pub card: Option<Vec<u8>>,
}

fn card_json<S: Serializer>(card: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
    card.as_deref()
        .map(serde_json::from_slice::<Value>)
        .transpose()
        .map_err(serde::ser::Error::custom)?
        .serialize(s)
}

impl Finding {
    /// A finding with no records and no card.
    pub fn new(
        check: impl Into<Cow<'static, str>>,
        state: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Finding {
            check: check.into(),
            state,
            detail: detail.into(),
            records: Vec::new(),
            card: None,
        }
    }

    fn with(mut self, record: impl Into<String>) -> Self {
        self.records.push(record.into());
        self
    }
}

/// One checkpoint of the node's log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointFact {
    /// The anchor digest: SHA-256 of the signed statement.
    pub anchor: String,
    /// How many records it covers.
    pub entries: u64,
    /// Its tree size, as witness deliveries name it.
    pub tree_size: u64,
}

/// The node's commitment history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Log {
    /// The substrate is not a Checkpointed Local Log: it serves no anchors.
    Unanchored,
    /// The checkpoints, oldest first; none yet is an empty list.
    Checkpointed(Vec<CheckpointFact>),
}

/// One witness delivery of a checkpoint, as the host knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    pub witness: String,
    pub tree_size: u64,
    pub receipt: bool,
}

/// What the host knows of a controller binding.
#[derive(Clone, Debug, PartialEq)]
pub enum ControllerBinding {
    /// `controller-binding/0` records as delivered, their signatures not
    /// checked: one naming the key reads [`STATE_NOT_CHECKED`].
    Delivered(Vec<Value>),
    /// The host checked both signatures and that the binding applies now.
    Verified { digest: String },
    /// The host checked the binding it holds and it does not count.
    Refused { why: String },
}

/// A received answer with properties the node could not check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unchecked {
    pub record_id: String,
    pub properties: Vec<String>,
}

/// What the host knows of the commitment that carries its policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Commitment {
    /// The node publishes no commitment document.
    NotPublished,
    /// The host verified the commitment it serves and it carries the policy.
    Present { policy_digest: String },
    /// The commitment it serves does not verify, or carries another policy.
    Missing { why: String },
}

/// What [`findings`] and [`probe`] read.
#[derive(Clone, Debug)]
pub struct Facts {
    /// The signing key, lowercase hex.
    pub signer: String,
    /// How many records the book holds.
    pub records: usize,
    pub log: Log,
    /// The log's format ([`CheckpointedLog::log_format`]): on an older log
    /// every request is refused.
    pub log_format: LogFormat,
    /// `None` is not supplied; empty is delivered to no witness.
    pub witnesses: Option<Vec<Witness>>,
    /// `None` is not supplied; `Delivered` with none is holding none.
    pub controller_binding: Option<ControllerBinding>,
    /// `None` is not inspected.
    pub unchecked: Option<Vec<Unchecked>>,
    /// The sharing policy the node advertises and answers under.
    pub policy: SharePolicy,
    pub commitment: Option<Commitment>,
    /// The definition digests of the registered derivations.
    pub derivations: Vec<String>,
    /// How many of them are answered to named recipients only.
    pub recipient_derivations: usize,
    /// The responder serves `standard_history/1`.
    pub standard_history: bool,
}

/// Why no report was made.
#[derive(Debug, thiserror::Error)]
pub enum DoctorError {
    #[error(transparent)]
    Policy(#[from] crate::respond::RespondError),
}

impl Facts {
    fn latest(&self) -> Option<&CheckpointFact> {
        match &self.log {
            Log::Unanchored => None,
            Log::Checkpointed(cps) => cps.last(),
        }
    }
}

/// Every finding but the probe's, in Go's order.
pub fn findings(facts: &Facts) -> Result<Vec<Finding>, DoctorError> {
    facts.policy.validate()?;
    let anchored = facts.log != Log::Unanchored;
    let latest = facts.latest();
    let mut out = vec![
        Finding::new(
            SELF_ATTESTED,
            STATE_SELF_ATTESTED,
            format!(
                "each of the {} records is sealed by this book's own signer and by no other \
                 party; its content is this node's own statement",
                facts.records
            ),
        ),
        controller_binding(&facts.signer, facts.controller_binding.as_ref()),
    ];
    out.push(match latest {
        _ if !anchored => Finding::new(
            CHECKPOINT,
            STATE_MISSING,
            "this book's substrate is not a Checkpointed Local Log, so it has no checkpoint a \
             responder can anchor an answer to",
        ),
        None => Finding::new(
            CHECKPOINT,
            STATE_MISSING,
            "the book has no checkpoint, so a stranger's checkpoints, history_card/1 and \
             history_card/2 requests are refused: a stranger's request never issues one",
        ),
        Some(cp) if cp.entries < facts.records as u64 => Finding::new(
            CHECKPOINT,
            STATE_PRESENT,
            format!(
                "the latest checkpoint covers {} of {} records; the rest are under no \
                 checkpoint yet",
                cp.entries, facts.records
            ),
        )
        .with(&cp.anchor),
        Some(cp) => Finding::new(
            CHECKPOINT,
            STATE_PRESENT,
            format!("the latest checkpoint covers all {} records", cp.entries),
        )
        .with(&cp.anchor),
    });
    out.push(witness(latest, facts.witnesses.as_deref()));
    out.push(not_checked(facts.unchecked.as_deref()));
    out.push(unsupported(facts));
    out.push(sharing(&facts.policy));
    out.push(commitment(facts.commitment.as_ref()));

    let stranger = if !anchored {
        "refusals only: this book serves no anchors, so every request is refused"
    } else if latest.is_none() {
        "refusals only: checkpoints, history_card/1 and history_card/2 are public, but there is \
         no checkpoint to answer with; every other subject is refused not_authorized"
    } else {
        "checkpoints, history_card/1 and history_card/2 (commitments only, no record); every \
         other subject is refused not_authorized"
    };
    let older = anchored && facts.log_format == LogFormat::Older;
    let refused = || format!("refusals only: {OLDER_LOG_DETAIL}");
    out.push(Finding::new(
        STRANGER_VIEW,
        STATE_ANSWERED,
        if older { refused() } else { stranger.into() },
    ));
    out.push(Finding::new(
        IDENTIFIED_VIEW,
        STATE_ANSWERED,
        if older {
            refused()
        } else if anchored {
            identified_view(facts)
        } else {
            "refusals only: this book serves no anchors, so every request is refused".into()
        },
    ));
    Ok(out)
}

/// Whether a controller binding names the signing key, and which record shows
/// it, never who holds either key.
fn controller_binding(signer: &str, binding: Option<&ControllerBinding>) -> Finding {
    let finding = |state, detail: String| Finding::new(CONTROLLER_BINDING, state, detail);
    match binding {
        None => finding(
            STATE_NOT_CHECKED,
            "what controller binding records this node holds was not supplied".into(),
        ),
        Some(ControllerBinding::Verified { digest }) => finding(
            STATE_BOUND,
            format!(
                "a controller binding binds the signing key {signer}: the host checked both \
                 signatures and that it applies now; doctor does not re-verify it"
            ),
        )
        .with(digest),
        Some(ControllerBinding::Refused { why }) => finding(
            STATE_UNBOUND,
            format!(
                "the controller binding this node holds does not count: {why}; the host \
                 checked this, doctor did not"
            ),
        ),
        Some(ControllerBinding::Delivered(records)) => {
            let names: Vec<String> = records
                .iter()
                .filter_map(|r| binding_digest(r, signer))
                .collect();
            if names.is_empty() {
                return finding(
                    STATE_UNBOUND,
                    format!("no controller binding record names the signing key {signer}"),
                );
            }
            let mut f = finding(
                STATE_NOT_CHECKED,
                format!(
                    "{} controller binding records name the signing key; their signatures are \
                     not checked, so the key is not shown bound",
                    names.len()
                ),
            );
            f.records = names;
            f
        }
    }
}

/// The digest of a `controller-binding/0` record that names `signer`: SHA-256
/// of the JCS of the record without `sigs` (Controller Binding v0 §4).
fn binding_digest(record: &Value, signer: &str) -> Option<String> {
    let fields = record.as_object()?;
    // Read as Go reads them: every key a string (a null is an empty one).
    let keys = fields.get("keys")?.as_array()?;
    if fields.get("binding_version")?.as_str()? != "controller-binding/0"
        || !keys.iter().all(|k| k.is_string() || k.is_null())
        || !keys.iter().any(|k| k.as_str() == Some(signer))
    {
        return None;
    }
    let mut body = fields.clone();
    body.remove("sigs");
    let jcs = crate::canonical::jcs(&Value::Object(body)).ok()?;
    Some(sha256_hex(&jcs))
}

fn witness(latest: Option<&CheckpointFact>, witnesses: Option<&[Witness]>) -> Finding {
    let unwitnessed = |detail: String| Finding::new(WITNESS, STATE_UNWITNESSED, detail);
    let Some(deliveries) = witnesses else {
        return Finding::new(
            WITNESS,
            STATE_NOT_CHECKED,
            "what this node's witnesses returned was not supplied",
        );
    };
    let Some(latest) = latest else {
        return unwitnessed("there is no checkpoint to witness".into());
    };
    if deliveries.is_empty() {
        return unwitnessed("no witness is configured: no checkpoint is delivered to one".into());
    }
    let held: Vec<&str> = deliveries
        .iter()
        .filter(|w| w.tree_size == latest.tree_size && w.receipt)
        .map(|w| w.witness.as_str())
        .collect();
    if held.is_empty() {
        return unwitnessed(format!(
            "no witness receipt is held for the latest checkpoint (tree size {})",
            latest.tree_size
        ));
    }
    Finding::new(
        WITNESS,
        STATE_WITNESSED,
        format!(
            "a receipt is held for the latest checkpoint (tree size {}) from {}; doctor does not \
             re-verify it",
            latest.tree_size,
            held.join(", ")
        ),
    )
}

fn not_checked(unchecked: Option<&[Unchecked]>) -> Finding {
    let Some(answers) = unchecked else {
        return Finding::new(
            NOT_CHECKED,
            STATE_NOT_CHECKED,
            "the answers this node received were not supplied, so they are not inspected",
        );
    };
    let carrying: Vec<&Unchecked> = answers
        .iter()
        .filter(|a| !a.properties.is_empty())
        .collect();
    if carrying.is_empty() {
        return Finding::new(
            NOT_CHECKED,
            STATE_NONE,
            "no received answer in this book carries an unchecked property",
        );
    }
    let mut properties: Vec<&str> = carrying
        .iter()
        .flat_map(|a| a.properties.iter().map(String::as_str))
        .collect();
    properties.sort_unstable();
    properties.dedup();
    let mut f = Finding::new(
        NOT_CHECKED,
        STATE_NOT_CHECKED,
        format!(
            "{} received answers carry properties this node could not check: {}",
            carrying.len(),
            properties.join(", ")
        ),
    );
    f.records = carrying.iter().map(|a| a.record_id.clone()).collect();
    f
}

fn unsupported(facts: &Facts) -> Finding {
    let mut detail = String::from(
        "range and full_history are answered to no one except through a recipient-specific \
         derivation",
    );
    let mut served = vec!["history_card/1".to_string(), "history_card/2".to_string()];
    if facts.standard_history {
        detail.push_str(" or, to an authenticated requester, standard_history/1");
        served.push(DERIVATION_STANDARD_HISTORY.into());
    }
    let mut registered = facts.derivations.clone();
    registered.sort_unstable();
    if !registered.is_empty() {
        served.push(format!("the {} registered here", registered.len()));
    }
    // There are always the two history cards, so there is a last to join on.
    let last = served.pop().unwrap_or_default();
    detail.push_str(&format!(
        "; every derivation other than {} and {last} is refused derivation_unsupported",
        served.join(", ")
    ));
    if !registered.is_empty() {
        detail.push_str(&format!(
            "; the registered derivations served, by the digest of their definition: {}",
            registered.join(", ")
        ));
    }
    if facts.log == Log::Unanchored {
        detail.push_str(
            "; this book's substrate is not a Checkpointed Local Log, so it serves no anchors and \
             every request is refused",
        );
    }
    Finding::new(UNSUPPORTED, STATE_UNSUPPORTED, detail)
}

fn sharing(p: &SharePolicy) -> Finding {
    let mut switches = format!(
        "record_at_completion={}, history_segments={}, adjudications={}",
        p.record_at_completion, p.history_segments, p.adjudications
    );
    if !p.witness.is_empty() {
        switches.push_str(&format!(", witness={}", p.witness));
    }
    let off = [
        &p.history_segments,
        &p.record_at_completion,
        &p.adjudications,
    ]
    .iter()
    .all(|v| *v == "off");
    if p.history_segments == "peers" {
        switches.push_str(
            "; history_segments=peers was narrowed to counterparties: record bodies go only to \
             the counterparty of every record a subject names; set history_segments to \
             counterparties so the published policy says what is answered",
        );
    }
    Finding::new(SHARING, if off { STATE_OFF } else { STATE_ON }, switches)
}

fn commitment(commitment: Option<&Commitment>) -> Finding {
    let finding = |state, detail: String| Finding::new(POLICY_IN_COMMITMENT, state, detail);
    match commitment {
        None => finding(
            STATE_NOT_CHECKED,
            "no commitment check was supplied, so whether the policy digest is in one is not \
             checked"
                .into(),
        ),
        Some(Commitment::NotPublished) => finding(
            STATE_NOT_CHECKED,
            "this book publishes no commitment document, so whether the policy digest is in one \
             is not checked"
                .into(),
        ),
        Some(Commitment::Present { policy_digest }) => finding(
            STATE_PRESENT,
            "the host verified the commitment this node serves and that it carries the policy the \
             node answers under; doctor does not re-verify it"
                .into(),
        )
        .with(policy_digest),
        Some(Commitment::Missing { why }) => finding(
            STATE_MISSING,
            format!("{why}; the host checked this, doctor did not"),
        ),
    }
}

/// What an authenticated requester that no record names as its counterparty
/// receives, by the gate `respond` applies.
fn identified_view(facts: &Facts) -> String {
    let mut view = match facts.policy.history_segments.as_str() {
        "counterparties" | "prospective" | "peers" => {
            "what a stranger receives; record, exchange and correlation subjects are refused \
             until a record names it as counterparty, and then it receives those records"
        }
        _ => {
            "what a stranger receives; record, exchange and correlation subjects are refused \
             (history_segments=off)"
        }
    }
    .to_string();
    if facts.standard_history {
        view.push_str(
            "; whatever the tier, standard_history/1: a card of deal counts, the same for every \
             requester",
        );
    }
    if facts.recipient_derivations > 0 {
        view.push_str(&format!(
            "; {} recipient-specific derivations are answered to their named recipients only",
            facts.recipient_derivations
        ));
    }
    view
}

/// One of the probe's questions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// The `checkpoints` subject.
    Checkpoints,
    /// The first checkpoint as a `checkpoint_range`: what a node advertises
    /// once its whole list no longer fits an answer.
    CheckpointRange,
    /// The `history_card/2` derivation.
    HistoryCard,
}

impl Ask {
    fn check(self) -> &'static str {
        match self {
            Ask::Checkpoints | Ask::CheckpointRange => PROBE_CHECKPOINTS,
            Ask::HistoryCard => PROBE_HISTORY_CARD,
        }
    }

    /// The checkpoints question in the form a node advertises to a stranger:
    /// the whole list, or `checkpoint_range` when that is the one it names.
    /// `stranger_answers` are the tokens the node's policy answers a stranger.
    pub fn checkpoints_form<S: AsRef<str>>(stranger_answers: &[S]) -> Ask {
        let names = |token| stranger_answers.iter().any(|a| a.as_ref() == token);
        if !names("checkpoints") && names("checkpoint_range") {
            Ask::CheckpointRange
        } else {
            Ask::Checkpoints
        }
    }

    /// The name a finding gives the question.
    pub fn name(self) -> &'static str {
        match self {
            Ask::Checkpoints => "checkpoints",
            Ask::CheckpointRange => "checkpoint_range",
            Ask::HistoryCard => DERIVATION_HISTORY_CARD_2,
        }
    }
}

/// What one question got back, verified by whoever asked it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// An artifact that verifies under the advertised keys, at `anchor`.
    Artifact { anchor: String },
    /// A signed envelope for this request whose artifact does not verify.
    ArtifactFailed { anchor: String, why: String },
    /// A signed refusal; `conforming` is whether its reason is one the
    /// profile registers.
    Refusal { reason: String, conforming: bool },
    /// The reply does not verify under the advertised key.
    Unverified { why: String },
    /// The octets are no reply.
    NotAReply { why: String },
    /// Nothing came back.
    Unanswered { why: String },
    /// The node's checkpoints could not be read after the question, so the
    /// answer could not be checked against them.
    Unread { why: String },
}

/// An answer, and the node's checkpoints as read after it came back: one may
/// have been cut while the question was out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub outcome: Outcome,
    /// Every anchor digest, oldest first.
    pub anchors: Vec<String>,
}

/// Ask each question through `send` and compare its answer with what a
/// stranger is answered: an artifact anchored at the latest checkpoint of
/// `facts`, or at one cut since. What `send` reports as verified is the word of
/// whoever wrote it: with [`ask_responder`] it is this crate's own check, and
/// with a host's own transport it is the host's.
pub fn probe(facts: &Facts, asks: &[Ask], mut send: impl FnMut(Ask) -> Answer) -> Vec<Finding> {
    asks.iter()
        .map(|&ask| compare(facts, ask, send(ask)))
        .collect()
}

fn compare(facts: &Facts, ask: Ask, answer: Answer) -> Finding {
    let (check, asked) = (ask.check(), ask.name());
    let mismatch = |detail: String| Finding::new(check, STATE_MISMATCH, detail);
    // The first anchor that still counts: the snapshot's latest.
    let from = match facts.latest() {
        None => Some(0),
        Some(latest) => answer.anchors.iter().position(|a| *a == latest.anchor),
    };
    let since = from.map_or(&[][..], |i| &answer.anchors[i..]);
    match answer.outcome {
        Outcome::Artifact { anchor } if since.contains(&anchor) => Finding::new(
            check,
            STATE_MATCH,
            format!(
                "{asked} is answered with an artifact that verifies, anchored at the latest \
                 checkpoint, as the advertised policy says"
            ),
        )
        .with(anchor),
        Outcome::Artifact { anchor } => mismatch(format!(
            "the artifact answering {asked} verifies, but its anchor is not this book's latest \
             checkpoint"
        ))
        .with(anchor),
        Outcome::ArtifactFailed { anchor, why } => mismatch(format!(
            "the artifact answering {asked} fails verification: {why}"
        ))
        .with(anchor),
        // With no checkpoint to verify against, a conforming refusal is what
        // the stranger view predicts, and the probe checked nothing.
        Outcome::Refusal {
            reason,
            conforming: true,
        } if answer.anchors.is_empty() => Finding::new(
            check,
            STATE_NOT_CHECKED,
            format!("{asked} is refused {reason}: there is no checkpoint to verify against"),
        ),
        Outcome::Refusal { reason, .. } => mismatch(format!(
            "{asked} is refused {reason}, but the advertised policy answers it to anyone"
        )),
        Outcome::Unverified { why } => mismatch(format!(
            "the answer to {asked} does not verify under the advertised responder key: {why}"
        )),
        Outcome::NotAReply { why } => {
            mismatch(format!("the answer to {asked} is not a reply: {why}"))
        }
        Outcome::Unanswered { why } => {
            mismatch(format!("the responder did not answer {asked}: {why}"))
        }
        Outcome::Unread { why } => Finding::new(
            check,
            STATE_NOT_CHECKED,
            format!("the answer to {asked} is not checked: the checkpoints cannot be read: {why}"),
        ),
    }
}

/// The keys a node advertises, which [`ask_responder`] verifies under. Each
/// left empty is the node's own.
#[derive(Clone, Debug, Default)]
pub struct ProbeKeys {
    /// The key that signs answers; the responder's signer when `None`.
    pub signer: Option<VerifyingKey>,
    /// The key that signs checkpoints, lowercase hex; the latest
    /// checkpoint's when `None`.
    pub checkpoint: Option<String>,
    /// The keys an ML-DSA checkpoint is verified under.
    pub trusted: Vec<TrustedCheckpointKey>,
}

/// The responder's policy without its limiter: a probe takes no requester's
/// place in it.
fn unlimited(policy: &ResponderPolicy) -> ResponderPolicy {
    ResponderPolicy {
        refusal_policy: policy.refusal_policy,
        limiter: None,
        max_request_bytes: policy.max_request_bytes,
        max_answer_items: policy.max_answer_items,
        history_window: policy.history_window,
    }
}

fn nonce() -> String {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    hex::encode(nonce)
}

fn anchor_digests(log: &dyn CheckpointedLog) -> Result<Vec<String>, SubstrateError> {
    Ok(anchor_digests_of(&log.stated_checkpoints()?))
}

fn anchor_digests_of(checkpoints: &[StatedCheckpoint]) -> Vec<String> {
    checkpoints.iter().map(answer::anchor_digest).collect()
}

/// Ask `ask` of this crate's own responder, in process, as a stranger, and
/// verify the reply under `keys`. A stranger's request seals nothing and
/// issues no checkpoint, and the responder's limiter is left out.
pub fn ask_responder<B: Book + CheckpointedLog>(
    book: &mut B,
    responder: &Responder<'_>,
    policy: &SharePolicy,
    keys: &ProbeKeys,
    ask: Ask,
) -> Answer {
    let mut request = json!({
        "coverage": {"min_freshness": 1},
        "nonce": nonce(),
        "profile": PROFILE_ID,
        "subject": {"checkpoints": null},
    });
    match ask {
        Ask::Checkpoints => {}
        Ask::CheckpointRange => request["subject"] = json!({"checkpoint_range": [0, 0]}),
        Ask::HistoryCard => request["derivation"] = json!(DERIVATION_HISTORY_CARD_2),
    }
    let request = request.to_string().into_bytes();
    let own_policy = unlimited(responder.policy);
    let own = Responder {
        signer: responder.signer,
        derivations: responder.derivations,
        policy: &own_policy,
        card_derivation: responder.card_derivation,
    };
    let opts = RespondOptions {
        authenticated_requester: None,
        policy: policy.clone(),
    };
    let (reply, _) = match respond(book, &own, &request, Binding::Json, &opts) {
        Ok(answered) => answered,
        Err(e) => {
            return Answer {
                outcome: Outcome::Unanswered { why: e.to_string() },
                anchors: anchor_digests(book).unwrap_or_default(),
            }
        }
    };
    // One read gives the anchors and the default checkpoint key.
    let checkpoints = match book.stated_checkpoints() {
        Ok(checkpoints) => checkpoints,
        Err(e) => {
            return Answer {
                outcome: Outcome::Unread { why: e.to_string() },
                anchors: Vec::new(),
            }
        }
    };
    let signer = keys
        .signer
        .unwrap_or_else(|| responder.signer.verifying_key());
    let checkpoint = keys
        .checkpoint
        .clone()
        .or_else(|| {
            let latest = checkpoints.last()?;
            let read = verify_statement(&latest.statement, &keys.trusted);
            read.verified.decoded.map(|cp| cp.key_id)
        })
        .unwrap_or_else(|| hex::encode(signer.to_bytes()));
    let pins = Pins {
        signer,
        checkpoint,
        trusted: &keys.trusted,
    };
    Answer {
        outcome: verify_reply(ask, &request, &reply, &pins),
        anchors: anchor_digests_of(&checkpoints),
    }
}

struct Pins<'a> {
    signer: VerifyingKey,
    checkpoint: String,
    trusted: &'a [TrustedCheckpointKey],
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn verify_reply(ask: Ask, request: &[u8], reply: &[u8], pins: &Pins<'_>) -> Outcome {
    let parsed = match envelope::parse_reply(reply, Binding::Json) {
        Ok(parsed) => parsed,
        Err(e) => return Outcome::NotAReply { why: e.to_string() },
    };
    match parsed {
        Reply::Refusal(refusal) => {
            let digest = sha256_hex(request);
            match evidence_request::refusal::verify_for(&refusal, &pins.signer, &digest) {
                Ok(reason) => Outcome::Refusal {
                    reason: reason.token().into(),
                    conforming: true,
                },
                Err(evidence_request::refusal::VerifyError::NotConformant) => Outcome::Refusal {
                    reason: refusal["reason"].as_str().unwrap_or_default().into(),
                    conforming: false,
                },
                Err(e) => Outcome::Unverified { why: e.to_string() },
            }
        }
        Reply::Envelope(envelope) => {
            if let Err(e) = envelope.verify_for(&pins.signer, request) {
                return Outcome::Unverified { why: e.to_string() };
            }
            let anchor = envelope.anchor.digest.clone();
            match verify_artifact(ask, &envelope, pins) {
                Ok(()) => Outcome::Artifact { anchor },
                Err(why) => Outcome::ArtifactFailed { anchor, why },
            }
        }
    }
}

type Checkpoint = cll::checkpoint::DecodedCheckpointCose;

/// A checkpoint statement that verifies under the pinned checkpoint key.
fn pinned_checkpoint(statement: &[u8], pins: &Pins<'_>) -> Result<Checkpoint, String> {
    let read = verify_statement(statement, pins.trusted);
    let strict = read.keyed || crate::ed25519::statement_verifies(statement);
    let cp = read
        .verified
        .decoded
        .filter(|_| read.verified.ok && strict)
        .ok_or("a checkpoint does not verify")?;
    if cp.key_id != pins.checkpoint {
        return Err("a checkpoint is signed by another key than the advertised one".into());
    }
    Ok(cp)
}

fn statement(value: &Value) -> Result<Vec<u8>, String> {
    value
        .as_str()
        .and_then(|h| hex::decode(h).ok())
        .ok_or_else(|| "a checkpoint is not hex".into())
}

/// The envelope answers the question asked, and its artifact's checkpoints
/// verify up to the anchor the envelope names.
fn verify_artifact(ask: Ask, envelope: &Envelope, pins: &Pins<'_>) -> Result<(), String> {
    use evidence_request::request::{Derivation, Subject};
    let subject_ok = match ask {
        Ask::Checkpoints | Ask::HistoryCard => envelope.subject == Subject::Checkpoints,
        Ask::CheckpointRange => envelope.subject == Subject::CheckpointRange(0, 0),
    };
    let derivation_ok = match &envelope.derivation {
        None => ask != Ask::HistoryCard,
        Some(Derivation::Token(t)) => ask == Ask::HistoryCard && t == DERIVATION_HISTORY_CARD_2,
        Some(_) => false,
    };
    if !subject_ok || !derivation_ok {
        return Err("it answers a different subject or derivation".into());
    }
    let artifact: Value = serde_json::from_slice(&envelope.artifact)
        .map_err(|_| "the artifact is not a JSON object")?;
    let anchor = &envelope.anchor.digest;
    let last = match ask {
        Ask::Checkpoints => {
            let list = artifact["checkpoints"].as_array().ok_or("no checkpoints")?;
            let mut previous: Option<(Checkpoint, Vec<u8>)> = None;
            for item in list {
                let raw = statement(item)?;
                let cp = pinned_checkpoint(&raw, pins)?;
                if previous
                    .as_ref()
                    .is_some_and(|(p, _)| p.log_id != cp.log_id || cp.mmr_size <= p.mmr_size)
                {
                    return Err("the checkpoints do not extend one log".into());
                }
                previous = Some((cp, raw));
            }
            let (cp, raw) = previous.ok_or("no checkpoints")?;
            if sha256_hex(&raw) != *anchor {
                return Err("the last checkpoint is not the anchor".into());
            }
            cp
        }
        Ask::HistoryCard => {
            check_history_card_2_with_keys(&envelope.artifact, anchor, pins.trusted)
                .map_err(|e| e.to_string())?;
            let entries = artifact["history"].as_array().ok_or("no history")?;
            let raw = statement(&entries.last().ok_or("no history")?["checkpoint"])?;
            pinned_checkpoint(&raw, pins)?
        }
        Ask::CheckpointRange => {
            let raw = envelope
                .verification_content
                .iter()
                .find(|item| sha256_hex(item) == *anchor)
                .ok_or("the anchor's checkpoint is not carried")?;
            let at = pinned_checkpoint(raw, pins)?;
            let [entry] = artifact["history"]
                .as_array()
                .map_or(&[][..], Vec::as_slice)
            else {
                return Err("the range does not hold the one checkpoint asked".into());
            };
            let first_raw = statement(&entry["checkpoint"])?;
            let first = pinned_checkpoint(&first_raw, pins)?;
            let to_anchor = &artifact["consistency_to_anchor"];
            let extends = if first_raw == *raw {
                to_anchor.is_null()
            } else {
                first.log_id == at.log_id && consistency_holds(&first, &at, &statement(to_anchor)?)
            };
            if entry["position"] != 0 || !extends {
                return Err("the range is not a prefix of the anchor's log".into());
            }
            at
        }
    };
    if let Some(AnchorFreshness::Size(size)) = envelope.anchor.freshness {
        if size != last.mmr_size {
            return Err("the anchor states a size its checkpoint does not".into());
        }
    }
    Ok(())
}

/// The `standard_history/1` card a signed requester is served now, built by
/// `respond`'s own decision at the latest checkpoint, without sending it: no
/// record is sealed and no checkpoint issued. `None` when the responder
/// serves no such card. `summary` is the host's reading of the card, added
/// to the detail.
pub fn probe_standard_history<B: Book + CheckpointedLog>(
    book: &mut B,
    responder: &Responder<'_>,
    policy: &SharePolicy,
    summary: impl FnOnce(&[u8]) -> Option<String>,
) -> Option<Finding> {
    responder.card_derivation?;
    let finding = |state, detail: String| Finding::new(PROBE_STANDARD_HISTORY, state, detail);
    match book.log_format() {
        Err(e) => {
            return Some(finding(
                STATE_NOT_CHECKED,
                format!("the log's format cannot be read: {e}"),
            ))
        }
        Ok(LogFormat::Older) => {
            return Some(finding(
                STATE_NOT_CHECKED,
                format!(
                    "standard_history/1 is served, but every request is refused: {OLDER_LOG_DETAIL}"
                ),
            ))
        }
        Ok(LogFormat::New) => {}
    }
    match book.stated_checkpoints() {
        Err(e) => {
            return Some(finding(
                STATE_NOT_CHECKED,
                format!("the checkpoints cannot be read: {e}"),
            ))
        }
        Ok(cps) if cps.is_empty() && book.is_empty() => {
            return Some(finding(
                STATE_NOT_CHECKED,
                "standard_history/1 is served, but the book has no record, so there is no \
                 checkpoint to build the card at and a signed requester is refused"
                    .into(),
            ))
        }
        Ok(cps) if cps.is_empty() => {
            return Some(finding(
                STATE_NOT_CHECKED,
                "standard_history/1 is served, but the book has no checkpoint to build the card \
                 at; a signed requester's ask would issue one, doctor does not"
                    .into(),
            ))
        }
        Ok(_) => {}
    }
    let request = json!({
        "coverage": {"min_freshness": 1},
        "derivation": DERIVATION_STANDARD_HISTORY,
        "nonce": nonce(),
        "profile": PROFILE_ID,
        "subject": {"full_history": null},
    })
    .to_string()
    .into_bytes();
    let own_policy = unlimited(responder.policy);
    let own = Responder {
        signer: responder.signer,
        derivations: responder.derivations,
        policy: &own_policy,
        card_derivation: responder.card_derivation,
    };
    let opts = RespondOptions {
        authenticated_requester: Some(PROBE_REQUESTER),
        policy: policy.clone(),
    };
    let reply = match preview(book, &own, &request, Binding::Json, &opts) {
        Ok(reply) => reply,
        Err(e) => {
            return Some(finding(
                STATE_MISMATCH,
                format!("the host cannot build the standard_history/1 card: {e}"),
            ))
        }
    };
    Some(match envelope::parse_reply(&reply, Binding::Json) {
        Ok(Reply::Envelope(envelope)) => {
            let mut detail = String::from(
                "the standard_history/1 card a signed requester receives, whatever the tier, at \
                 the latest checkpoint; built in-process, not sent, so no record was sealed",
            );
            if let Some(summary) = summary(&envelope.artifact) {
                detail.push_str("; ");
                detail.push_str(&summary);
            }
            let mut f = finding(STATE_MATCH, detail).with(envelope.anchor.digest.clone());
            f.card = Some(envelope.artifact.clone());
            f
        }
        Ok(Reply::Refusal(refusal)) => finding(
            STATE_MISMATCH,
            format!(
                "standard_history/1 is refused {} to a signed requester, but the book serves it",
                refusal["reason"].as_str().unwrap_or_default()
            ),
        ),
        Err(e) => finding(
            STATE_MISMATCH,
            format!("the standard_history/1 answer is not a reply: {e}"),
        ),
    })
}

#[cfg(test)]
mod tests;
