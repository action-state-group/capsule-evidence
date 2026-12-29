//! Recording the reply that came back for a request this book recorded (Go
//! `Book.RecordResponse`, `request.go`, with `request_limits.go`): the checks
//! of profile §7.2, the requester's limits and the witness standing, sealed
//! as the same `evidence_response` statement a Go book seals.
//!
//! I-D section: *Answering a Request*.
//!
//! A reply that is not signed under the pinned signer key for this request's
//! digest is refused and is not an outcome: an unauthenticated message can
//! neither become one nor foreclose the real one. It is noted beside the
//! request, which stays open. A reply the
//! responder did sign that fails a check is recorded as received-and-failed,
//! never as a grant and never as an absence.

use super::{sealed_outcome, sent_request, AskError, Book, Entry, Sealed, Sent, PROFILE_ID};
use crate::bundle::fold_key;
use crate::derivation::{
    decode_strict, decode_syntax, decode_syntax_exact, decode_syntax_unsigned,
};
use crate::derived::{
    check_freshness_committed, check_inclusion, prove, read_answer_checkpoint, record_body_matches,
    Answer,
};
use crate::record::{record_types, EpistemicType, Link, LinkType};
use crate::staple::{check_history_card_2_with_keys, consistency_holds};
use crate::substrate::{verify_statement, TrustedCheckpointKey};
use agent_action_capsule::witness;
use cll::checkpoint::DecodedCheckpointCose;
use ed25519_dalek::{Signature, VerifyingKey};
use evidence_request::cll_material::{
    check_anchor_inclusion, KeyDecision, LogKeyPolicy, Status, KIND_CHECKPOINT, KIND_INCLUSION,
    KIND_RECORD_HEADER as KIND_HEADER, KIND_RECORD_PREIMAGE as KIND_PREIMAGE,
};
use evidence_request::envelope::{
    is_profile_time, parse_reply, AnchorFreshness, Binding, Envelope, Reply, PROFILE,
};
use evidence_request::refusal::check_for_profile;
use evidence_request::registry::Reason;
use evidence_request::request::{Coverage, Derivation, Freshness, Request, Subject};
use evidence_request::time::parse_utc;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// A reply's octets may not be longer than this (Go `MaxReplyBytes`).
pub const MAX_REPLY_BYTES: usize = 8 << 20;
/// A JSON reply or artifact may not nest arrays and objects deeper than this
/// (Go `MaxReplyDepth`).
pub const MAX_REPLY_DEPTH: usize = 32;
/// Each list an answer carries may not be longer than this (Go
/// `MaxReplyItems`).
pub const MAX_REPLY_ITEMS: usize = crate::respond::DEFAULT_MAX_ANSWER_ITEMS;
/// A reply may not carry more witness receipts than this (Go
/// `MaxReplyReceipts`).
pub const MAX_REPLY_RECEIPTS: usize = 64;

/// The outcomes a response record states.
pub mod outcomes {
    /// A verified artifact.
    pub const ARTIFACT: &str = "artifact";
    /// A conforming refusal.
    pub const REFUSAL: &str = "refusal";
    /// A signed artifact that failed a check: received and failed.
    pub const ARTIFACT_FAILED: &str = "artifact_verification_failed";
    /// A signed refusal whose reason the request's profile does not register.
    pub const REFUSAL_NONCONFORMING: &str = "refusal_nonconformant";
}

const RECORD_PAYLOAD_DERIVATION: &str = "record_payload/1";
const HISTORY_CARD: &str = "history_card/1";
const HISTORY_CARD_2: &str = "history_card/2";

/// The envelope properties [`verify_content`] checks (profile §7.2).
const CONTENT_PROPERTIES: [&str; 7] = [
    "profile_version",
    "issued_at_form",
    "subject_binding",
    "artifact_digest",
    "verification_binding",
    "anchor_match",
    "anchor_inclusion",
];
const WITNESS_RECEIPTS: &str = "witness_receipts";

/// The responder's keys as the requester obtained them, independently of any
/// reply.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResponderKeys {
    /// Signs refusals and envelopes: an Ed25519 key, 64 lowercase hex.
    pub signer: String,
    /// Signs the checkpoints an artifact is anchored to (hex).
    pub checkpoint: String,
    /// Keys an ML-DSA-65 or ML-DSA-87 checkpoint verifies under; empty for
    /// Ed25519 checkpoints.
    pub trusted: Vec<TrustedCheckpointKey>,
    /// The requester's witness directory (the form
    /// [`agent_action_capsule::witness`] reads): the witnesses whose receipts
    /// it counts.
    pub witnesses: Option<Value>,
}

/// Verify the reply that came back for the request recorded as
/// `request_record_id` and record it, keeping the reply's octets as the
/// record's original ([`Book::seal_with_original`]).
///
/// An `Err` records no outcome: the reply is not one this request's pinned
/// responder signed, is over a limit on its unauthenticated octets, an
/// outcome is already recorded, or the book keeps no originals or refuses
/// these. A reply over such a limit, or one that decodes cleanly to an object
/// carrying `artifact_digest` or `reason` and does not verify, is noted once
/// on an open request (`unverified_reply`); any other refused reply is a
/// transport condition. The exception is [`AskError::Pending`]: the response
/// is stored and
/// the book's next write commits it.
///
/// A request sent under another profile version than [`PROFILE_ID`] is
/// refused as [`AskError::Invalid`] before the reply is read: nothing is
/// recorded or noted, the reply is not kept, and the request stays open.
pub fn record_response(
    book: &mut dyn Book,
    request_record_id: &str,
    reply: &[u8],
    binding: Binding,
    keys: &ResponderKeys,
) -> Result<Sealed, AskError> {
    if keys.signer.is_empty() || keys.checkpoint.is_empty() {
        return invalid("pinned responder signer and checkpoint keys are required");
    }
    // A request sent under another profile version is refused before the
    // reply is read, so nothing is recorded for it (capsule-evidence#1245). An
    // id that is no request of this book is reported below.
    if sent_request(book, request_record_id).is_ok() {
        refuse_other_profile(named_profile(book, request_record_id).as_deref())?;
    }
    // The limits on unauthenticated octets come before any decoding; over
    // one, the reply is noted without being read.
    let over = if reply.len() > MAX_REPLY_BYTES {
        invalid(format!(
            "limit: reply bytes: {} over {MAX_REPLY_BYTES}",
            reply.len()
        ))
    } else if binding == Binding::Json && depth_over(reply, MAX_REPLY_DEPTH) {
        invalid(format!("limit: reply depth: over {MAX_REPLY_DEPTH}"))
    } else {
        Ok(())
    };
    if let Err(why) = over {
        return Err(noted(book, request_record_id, None, why));
    }
    if let Err(why) = carried_receipts(reply, binding, "") {
        return Err(if clean_names(reply, binding).is_some() {
            noted(book, request_record_id, None, why)
        } else {
            why
        });
    }
    let digest = sha256_hex(reply);
    let mut unread = false;
    let read = match parse_reply(reply, binding) {
        Err(e) => match without_unread_detail(reply, binding) {
            Some(refusal) => {
                unread = true;
                Ok(refusal)
            }
            None => Err(e),
        },
        parsed => parsed,
    };
    let parsed = match read {
        Ok(parsed) => parsed,
        Err(e) => {
            let why = AskError::Invalid(format!("reply: {e}"));
            return Err(if claims_an_answer(reply, binding) {
                noted(book, request_record_id, Some(&digest), why)
            } else {
                why
            });
        }
    };
    let anchor = match &parsed {
        Reply::Envelope(e) => e.anchor.digest.as_str(),
        Reply::Refusal(_) => "",
    };
    let carried = carried_receipts(reply, binding, anchor)?;
    let sent = sent_request(book, request_record_id)?;
    let mut statement = match verify_reply(&sent, &parsed, keys, &carried) {
        Ok(statement) => statement,
        Err(why) => {
            return Err(if claims_an_answer(reply, binding) {
                noted(book, request_record_id, Some(&digest), why)
            } else {
                why
            })
        }
    };
    if unread {
        statement.insert("unread".into(), json!(["detail"]));
    }
    let entry = Entry {
        record_type: record_types::RESPONSE.into(),
        epistemic_type: EpistemicType::ObservedEvent,
        links: vec![Link {
            link_type: LinkType::Cites,
            target: request_record_id.to_string(),
        }],
        statement: Value::Object(statement),
    };
    let seal = book.seal_outcome(request_record_id, &entry, Some(reply))?;
    sealed_outcome(seal, &sent.digest)
}

/// A refusal whose `detail` is not a text string, read as the refusal without
/// it; `detail` is outside the signed members (profile §6.3).
fn without_unread_detail(reply: &[u8], binding: Binding) -> Option<Reply> {
    // Strictly first: no repeated member, nothing trailing.
    clean_names(reply, binding)?;
    let mut members = Map::new();
    let mut detail = false;
    // Every other member is text as carried: re-encoding would turn a CBOR
    // byte string into text and so mend a reply that is wrong elsewhere.
    match binding {
        Binding::Json => {
            for (name, value) in decode_syntax(reply).ok()?.as_object()? {
                match value {
                    _ if name == "detail" => detail = !value.is_string(),
                    Value::String(_) => {
                        members.insert(name.clone(), value.clone());
                    }
                    _ => return None,
                }
            }
        }
        Binding::Cbor => {
            let ciborium::Value::Map(entries) = ciborium::from_reader(reply).ok()? else {
                return None;
            };
            for (name, value) in entries {
                let name = name.into_text().ok()?;
                if name == "detail" {
                    detail = !value.is_text();
                } else {
                    members.insert(name, Value::String(value.into_text().ok()?));
                }
            }
        }
    }
    if !detail || members.contains_key("artifact_digest") {
        return None;
    }
    let octets = serde_json::to_vec(&members).ok()?;
    match parse_reply(&octets, Binding::Json) {
        Ok(refusal @ Reply::Refusal(_)) => Some(refusal),
        _ => None,
    }
}

/// The `profile` member of a recorded request, `None` when it has none.
fn named_profile(book: &dyn Book, record_id: &str) -> Option<String> {
    let header = book.header_of(&book.record_by_digest(record_id)?)?;
    let profile = header.get("statement")?.get("request")?.get("profile")?;
    Some(profile.as_str().unwrap_or_default().to_string())
}

/// Refuse to record an answer to a request that was not sent under
/// [`PROFILE_ID`]; a request naming no profile is `evidence-interop/0`.
fn refuse_other_profile(named: Option<&str>) -> Result<(), AskError> {
    // Only an absent member is `evidence-interop/0`: an empty one names a
    // version no release reads.
    let profile = named.unwrap_or("evidence-interop/0");
    if profile == PROFILE_ID {
        return Ok(());
    }
    let reader = match profile {
        "evidence-interop/0" | "evidence-interop/1" => "capsulectl v0.1.27 reads it",
        _ => "no release reads it",
    };
    invalid(format!(
        "profile_version: the request was sent under {profile}, which this store does not read, \
         so its answer is not recorded. This call keeps no copy of the reply, so keep the file; \
         {reader}"
    ))
}

/// Write the request's one note that a reply did not verify (nothing for a
/// request this book did not record), and return `why`, the reason the reply
/// was refused, or the note's own failure with it. The sender is unknown:
/// nothing the reply says about itself is taken.
fn noted(
    book: &mut dyn Book,
    request_record_id: &str,
    reply_digest: Option<&str>,
    why: AskError,
) -> AskError {
    let Ok(sent) = sent_request(book, request_record_id) else {
        return why;
    };
    let mut statement = Map::new();
    statement.insert("request_digest".into(), json!(sent.digest));
    if let Some(digest) = reply_digest {
        statement.insert("reply_digest".into(), json!(digest));
    }
    statement.insert("sender".into(), json!("unknown"));
    let entry = Entry {
        record_type: record_types::UNVERIFIED_REPLY.into(),
        epistemic_type: EpistemicType::ObservedEvent,
        links: vec![Link {
            link_type: LinkType::Cites,
            target: request_record_id.to_string(),
        }],
        statement: Value::Object(statement),
    };
    match book.seal_note(request_record_id, &entry) {
        Ok(()) => why,
        Err(e) => AskError::Invalid(format!("{why}; and noting it failed: {e}")),
    }
}

/// Whether a reply within the carrier limits decodes cleanly to an object
/// carrying a member that makes it an envelope or a refusal. A refused reply
/// that does not is a transport condition.
fn claims_an_answer(reply: &[u8], binding: Binding) -> bool {
    clean_names(reply, binding).is_some_and(|names| {
        names
            .iter()
            .any(|name| name == "artifact_digest" || name == "reason")
    })
}

/// The member names of a reply that decodes cleanly to an object, or `None`.
/// In CBOR that is core deterministic encoding of the items a reply is made of
/// (the same octets back: no repeated key, nothing trailing).
fn clean_names(reply: &[u8], binding: Binding) -> Option<Vec<String>> {
    if binding == Binding::Json {
        return Some(
            decode_syntax(reply)
                .ok()?
                .as_object()?
                .keys()
                .cloned()
                .collect(),
        );
    }
    let item = canonical_item(ciborium::from_reader(reply).ok()?, 0)?;
    let mut again = Vec::new();
    ciborium::into_writer(&item, &mut again).ok()?;
    if again != reply {
        return None;
    }
    let ciborium::Value::Map(members) = item else {
        return None;
    };
    members
        .into_iter()
        .map(|(key, _)| key.into_text().ok())
        .collect()
}

/// `item` with every map in deterministic key order, or `None` when it holds
/// anything but null, a boolean, a text or byte string, an unsigned integer up
/// to 2^53 - 1, or an array or text-keyed map of them, nested no more than 128
/// deep (`depth` containers are around it), or repeats a key.
fn canonical_item(item: ciborium::Value, depth: usize) -> Option<ciborium::Value> {
    use ciborium::Value as Item;
    Some(match item {
        Item::Null | Item::Bool(_) | Item::Text(_) | Item::Bytes(_) => item,
        Item::Integer(n) => {
            u64::try_from(n).ok().filter(|n| *n < 1 << 53)?;
            item
        }
        Item::Array(items) if depth < 128 => Item::Array(
            items
                .into_iter()
                .map(|each| canonical_item(each, depth + 1))
                .collect::<Option<_>>()?,
        ),
        Item::Map(members) if depth < 128 => {
            let mut members = members
                .into_iter()
                .map(|(key, value)| {
                    Some((key.into_text().ok()?, canonical_item(value, depth + 1)?))
                })
                .collect::<Option<Vec<_>>>()?;
            members.sort_by(|a, b| (a.0.len(), &a.0).cmp(&(b.0.len(), &b.0)));
            if members.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                return None;
            }
            Item::Map(
                members
                    .into_iter()
                    .map(|(key, value)| (Item::Text(key), value))
                    .collect(),
            )
        }
        _ => return None,
    })
}

fn decoded_reply(reply: &[u8], binding: Binding) -> Option<Value> {
    match binding {
        Binding::Json => decode_syntax(reply).ok(),
        Binding::Cbor => ciborium::from_reader::<ciborium::Value, _>(reply)
            .ok()
            .map(|v| cbor_to_json(&v)),
    }
}

fn invalid<T>(why: impl Into<String>) -> Result<T, AskError> {
    Err(AskError::Invalid(why.into()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn signed_by(key: &str, body: &[u8], sig: &str) -> bool {
    let key = hex::decode(key)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .and_then(|b| VerifyingKey::from_bytes(&b).ok());
    let sig = hex::decode(sig)
        .ok()
        .and_then(|b| <[u8; 64]>::try_from(b).ok());
    match (key, sig) {
        (Some(key), Some(sig)) => key
            .verify_strict(body, &Signature::from_bytes(&sig))
            .is_ok(),
        _ => false,
    }
}

/// The response statement for `parsed`, or the reason nothing may be
/// recorded.
fn verify_reply(
    sent: &Sent,
    parsed: &Reply,
    keys: &ResponderKeys,
    carried: &[Value],
) -> Result<Map<String, Value>, AskError> {
    let mut statement = Map::new();
    statement.insert("request_digest".into(), json!(sent.digest));
    statement.insert("key_id".into(), json!(keys.signer));
    statement.insert("checkpoint_key_id".into(), json!(keys.checkpoint));
    match parsed {
        Reply::Refusal(value) => {
            let map = value.as_object();
            let text = |name: &str| map.and_then(|m| m.get(name)).and_then(Value::as_str);
            if text("request_digest") != Some(sent.digest.as_str())
                || text("key_id") != Some(keys.signer.as_str())
            {
                return invalid("refusal is not for this request under the pinned responder key");
            }
            let (Some(map), Some(reason), Some(issued_at), Some(sig)) =
                (map, text("reason"), text("issued_at"), text("sig"))
            else {
                return invalid("refusal lacks a reason, issued_at or signature");
            };
            // The wire forms Go requires: lowercase hex, and `detail` and
            // `policy_digest` text when present, the digest never empty.
            if sig.bytes().any(|b| b.is_ascii_uppercase())
                || ["detail", "policy_digest"]
                    .iter()
                    .any(|name| map.get(*name).is_some_and(|v| !v.is_string()))
                || text("policy_digest") == Some("")
            {
                return invalid("refusal is not in its wire form");
            }
            // A refusal names no profile: which members its signature covers
            // follows from the one the request asked for (profile §6.3). Its
            // key is the pinned one, as checked above.
            if !check_for_profile(value, &sent.profile).signature_valid {
                return invalid("refusal signature does not verify");
            }
            let conforming = Reason::from_token(reason).is_some() && is_profile_time(issued_at);
            let outcome = if conforming {
                outcomes::REFUSAL
            } else {
                outcomes::REFUSAL_NONCONFORMING
            };
            statement.insert("outcome".into(), json!(outcome));
            insert_text(&mut statement, "reason", reason);
        }
        Reply::Envelope(envelope) => {
            if envelope.request_digest != sent.digest || envelope.responder != keys.signer {
                return invalid("envelope is not for this request under the pinned responder key");
            }
            if !signed_by(&keys.signer, &envelope.signing_body(), &envelope.sig) {
                return invalid("envelope signature does not verify");
            }
            insert_text(&mut statement, "artifact_digest", &envelope.artifact_digest);
            insert_text(&mut statement, "anchor", &envelope.anchor.digest);
            if envelope.profile == sent.profile && envelope.profile != PROFILE {
                // Not checked under any other version's rules (profile §3.3
                // step 5), and never recorded as an answer to rely on;
                // `not_checked` says it did not fail a check.
                let why = format!(
                    "invalid: profile_version: {} is not implemented, so the answer is not checked",
                    envelope.profile
                );
                statement.insert("outcome".into(), json!(outcomes::ARTIFACT_FAILED));
                statement.insert("not_checked".into(), json!(CONTENT_PROPERTIES));
                statement.insert("failure".into(), json!(why));
                return Ok(statement);
            }
            match verify_content(sent, envelope, keys) {
                Ok(checked) => {
                    statement.insert("outcome".into(), json!(outcomes::ARTIFACT));
                    if !checked.not_checked.is_empty() {
                        statement.insert("not_checked".into(), json!(checked.not_checked));
                    }
                    let standing = witness_standing(checked.statement.as_deref(), carried, keys);
                    statement.insert("witness".into(), json!(standing));
                }
                Err(why) => {
                    statement.insert("outcome".into(), json!(outcomes::ARTIFACT_FAILED));
                    statement.insert("failure".into(), json!(format!("invalid: {why}")));
                }
            }
        }
    }
    Ok(statement)
}

/// A member Go omits when empty.
fn insert_text(statement: &mut Map<String, Value>, name: &str, value: &str) {
    if !value.is_empty() {
        statement.insert(name.into(), json!(value));
    }
}

/// What the checks after the signature established.
#[derive(Default)]
struct Checked {
    /// The properties this requester could not check.
    not_checked: Vec<&'static str>,
    /// The anchor's signed checkpoint statement, when the material carried
    /// and verified it.
    statement: Option<Vec<u8>>,
}

impl Checked {
    fn anchored(statement: &[u8]) -> Self {
        Self {
            not_checked: Vec::new(),
            statement: Some(statement.to_vec()),
        }
    }
}

fn anchor_bad<T>(why: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("anchor_inclusion: {why}"))
}

/// The checks of profile §7.3 that follow the envelope signature, in order;
/// the error names the first that failed.
fn verify_content(sent: &Sent, e: &Envelope, keys: &ResponderKeys) -> Result<Checked, String> {
    let req = &sent.request;
    if e.profile != sent.profile {
        return Err(format!(
            "profile_version: requested {}, got {}",
            sent.profile, e.profile
        ));
    }
    if !is_profile_time(&e.issued_at) {
        return Err(format!("issued_at_form: {:?}", e.issued_at));
    }
    if e.subject != req.subject || e.derivation != req.derivation {
        return Err(
            "subject_binding: the envelope answers a different subject or derivation".into(),
        );
    }
    if sha256_hex(&e.artifact) != e.artifact_digest {
        return Err("artifact_digest: the artifact does not hash to the signed digest".into());
    }
    // The artifact is now what the responder signed, so a limit it exceeds
    // is the responder's, checked before any proof.
    check_limits(req, e)?;
    if e.verification.len() != e.verification_content.len() {
        return Err(format!(
            "verification_binding: {} entries, {} items",
            e.verification.len(),
            e.verification_content.len()
        ));
    }
    for (i, (entry, item)) in e
        .verification
        .iter()
        .zip(&e.verification_content)
        .enumerate()
    {
        if sha256_hex(item) != entry.digest {
            return Err(format!("verification_binding: item {i}"));
        }
    }
    check_anchor_match(req, e)?;
    if matches!(req.subject, Subject::Record(_)) && derivation(req) == RECORD_PAYLOAD_DERIVATION {
        return verify_record_payload(e, keys);
    }
    verify_anchor_inclusion(req, e, keys)
}

fn derivation(req: &Request) -> &str {
    match &req.derivation {
        Some(Derivation::Token(t) | Derivation::Digest(t)) => t,
        None => "",
    }
}

fn check_anchor_match(req: &Request, e: &Envelope) -> Result<(), String> {
    let fresh = &e.anchor.freshness;
    let met = match &req.coverage {
        Coverage::ExpectedPin(pin) if e.anchor.digest != *pin => {
            return Err("anchor_match: the anchor is not the pinned one".into());
        }
        Coverage::ExpectedPin(_) => true,
        Coverage::MinFreshness(Freshness::Size(floor)) => {
            matches!(fresh, Some(AnchorFreshness::Size(n)) if n >= floor)
        }
        Coverage::MinFreshness(Freshness::Time(floor)) => matches!(
            fresh,
            Some(AnchorFreshness::Time(t))
                if is_profile_time(t) && parse_utc(t).is_some_and(|t| t >= *floor)
        ),
    };
    if met {
        Ok(())
    } else {
        Err("anchor_match: the anchor does not state a size or time meeting the floor".into())
    }
}

/// The limits on what the responder signed. A bare record's artifact and a
/// `record_payload/1` payload are hashed and never decoded.
fn check_limits(req: &Request, e: &Envelope) -> Result<(), String> {
    let n = e.verification.len();
    if n > MAX_REPLY_ITEMS {
        return Err(format!("limit: verification: {n} over {MAX_REPLY_ITEMS}"));
    }
    if matches!(req.subject, Subject::Record(_))
        && matches!(derivation(req), "" | RECORD_PAYLOAD_DERIVATION)
    {
        return Ok(());
    }
    if depth_over(&e.artifact, MAX_REPLY_DEPTH) {
        return Err(format!("limit: artifact depth: over {MAX_REPLY_DEPTH}"));
    }
    // Not JSON: the content checks report it.
    let Ok(artifact) = decode_syntax(&e.artifact) else {
        return Ok(());
    };
    for list in ["checkpoints", "history", "records"] {
        let n = artifact
            .get(list)
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if n > MAX_REPLY_ITEMS {
            return Err(format!("limit: {list}: {n} over {MAX_REPLY_ITEMS}"));
        }
    }
    Ok(())
}

/// Whether JSON text nests arrays and objects deeper than `limit`, scanned
/// without decoding; it stops at the first bracket past the limit.
fn depth_over(data: &[u8], limit: usize) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &c in data {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
        } else if c == b'"' {
            in_string = true;
        } else if c == b'[' || c == b'{' {
            depth += 1;
            if depth > limit {
                return true;
            }
        } else if c == b']' || c == b'}' {
            depth = depth.saturating_sub(1);
        }
    }
    false
}

/// The pinned checkpoint key's signed checkpoint in `statement`.
fn pinned(statement: &[u8], keys: &ResponderKeys) -> Result<DecodedCheckpointCose, String> {
    read_answer_checkpoint(statement, &keys.checkpoint, &keys.trusted).map_err(|e| e.to_string())
}

/// The checkpoint key a requester pins, as the library's check asks for it.
impl LogKeyPolicy for ResponderKeys {
    fn resolve(&self, iss: &str, _sub: &str, kid: &[u8], _issued_at: &str) -> KeyDecision {
        if hex::encode(kid) != self.checkpoint {
            return KeyDecision::Reject;
        }
        // An ML-DSA key is found by its thumbprint; an Ed25519 one is its id.
        let key = crate::substrate::log_trusted_keys(&self.trusted)
            .into_iter()
            .find(|key| {
                key.log_id == iss
                    && [-49, -50]
                        .iter()
                        .any(|alg| key.key_id(*alg).as_deref() == Some(kid))
            });
        KeyDecision::Accept(key.map_or_else(|| kid.to_vec(), |key| key.public_key))
    }
}

/// The library's whole procedure on a single record's answer (profile §6.2.1
/// and §6.2.3), so nothing it refuses passes here.
fn check_by_library(e: &Envelope, keys: &ResponderKeys) -> Result<(), String> {
    let report = check_anchor_inclusion(e, keys);
    match report.status {
        Status::Pass => Ok(()),
        _ => anchor_bad(report.detail),
    }
}

fn freshness_committed(e: &Envelope, cp: &DecodedCheckpointCose) -> Result<(), String> {
    check_freshness_committed(e, cp).map_err(|e| e.to_string())
}

/// The verification items by kind, each at most once and each in `kinds`.
fn items_by_kind<'a>(
    e: &'a Envelope,
    kinds: &[&str],
) -> Result<std::collections::BTreeMap<&'a str, &'a [u8]>, String> {
    let mut items = std::collections::BTreeMap::new();
    for (entry, item) in e.verification.iter().zip(&e.verification_content) {
        if !kinds.contains(&entry.kind.as_str()) {
            return anchor_bad(format!(
                "kind {:?} is not one this requester implements",
                entry.kind
            ));
        }
        if items.insert(entry.kind.as_str(), item.as_slice()).is_some() {
            return anchor_bad(format!("kind {} appears more than once", entry.kind));
        }
    }
    Ok(items)
}

/// The zero-based leaf whose MMR node index an inclusion proof states.
fn proof_leaf(proof: &[u8]) -> Option<u64> {
    use ciborium::value::Value as Cbor;
    let Ok(Cbor::Array(parts)) = ciborium::from_reader::<Cbor, _>(proof) else {
        return None;
    };
    let Some(Cbor::Integer(index)) = parts.first() else {
        return None;
    };
    let index = u64::try_from(*index).ok().filter(|i| *i < 1 << 53)?;
    // Leaf n is node 2n - popcount(n), which grows with n.
    let (mut low, mut high) = (0u64, index + 1);
    while low < high {
        let mid = low + (high - low) / 2;
        if 2 * mid - u64::from(mid.count_ones()) < index {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    (2 * low - u64::from(low.count_ones()) == index).then_some(low)
}

/// Step 13 of §6.2.1: `entry` (a digest) is under the checkpoint.
fn check_entry(cp: &DecodedCheckpointCose, entry: &str, inclusion: &[u8]) -> Result<(), String> {
    let Some(leaf) = proof_leaf(inclusion) else {
        return anchor_bad("the inclusion proof is not [index, path]");
    };
    check_inclusion(cp, entry, leaf, inclusion).or_else(anchor_bad)
}

/// The `record_payload/1` procedure, for a requester holding no record
/// header of its own (Go `verifyRecordPayload`).
fn verify_record_payload(e: &Envelope, keys: &ResponderKeys) -> Result<Checked, String> {
    let items = items_by_kind(
        e,
        &[KIND_PREIMAGE, KIND_HEADER, KIND_CHECKPOINT, KIND_INCLUSION],
    )?;
    let (Some(preimage), Some(checkpoint), Some(inclusion)) = (
        items.get(KIND_PREIMAGE),
        items.get(KIND_CHECKPOINT),
        items.get(KIND_INCLUSION),
    ) else {
        return anchor_bad("the preimage, the checkpoint or the inclusion proof is not present");
    };
    if sha256_hex(checkpoint) != e.anchor.digest {
        return anchor_bad("the checkpoint is not the anchor");
    }
    let cp = pinned(checkpoint, keys)?;
    freshness_committed(e, &cp)?;
    let Subject::Record(subject) = &e.subject else {
        return anchor_bad("the subject is not a record");
    };
    if sha256_hex(preimage) != *subject {
        return anchor_bad("the preimage is not the subject record");
    }
    check_entry(&cp, subject, inclusion)?;
    let header = bound_header(preimage, items.get(KIND_HEADER).copied())
        .or_else(|why| anchor_bad(format!("the record header: {why}")))?;
    let header = crate::bundle::strict_header(&header)
        .or_else(|why| anchor_bad(format!("the record header: {why}")))?;
    let commitments = header
        .get("payload_commitments")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let [commitment] = commitments else {
        return anchor_bad(format!(
            "the record header names {} payloads, not one",
            commitments.len()
        ));
    };
    if commitment.as_str() != Some(sha256_hex(&e.artifact).as_str()) {
        return anchor_bad("the payload is not the one the record commits");
    }
    check_by_library(e, keys)?;
    Ok(Checked::anchored(checkpoint))
}

/// The one header the preimage binds: the one it carries, or, when it only
/// commits one, the header carried in the material, never both (profile
/// §6.2.3; Go `boundHeader`).
fn bound_header(preimage: &[u8], carried: Option<&[u8]>) -> Result<Value, String> {
    let capsule = decode_syntax_exact(preimage).map_err(|e| e.to_string())?;
    let jcs = |v: &Value| crate::canonical::jcs(v).map_err(|e| e.to_string());
    let carried = match carried {
        Some(octets) => Some(decode_syntax_exact(octets).map_err(|e| e.to_string())?),
        None => None,
    };
    let inline = capsule.get(crate::bundle::RECORD_HEADER_MEMBER);
    let header = match (inline, carried) {
        (Some(_), Some(_)) => {
            return Err("the material carries a header beside the one the record carries".into())
        }
        (Some(inline), None) => inline.clone(),
        (None, Some(carried)) => carried,
        (None, None) => {
            return Err(
                "the record only commits its header and the material does not carry it".into(),
            )
        }
    };
    let committed = input_digest(&capsule)? == sha256_hex(&jcs(&header)?);
    match (inline.is_some(), committed) {
        (true, true) => Err("it commits its header twice".into()),
        (false, false) => Err("it does not commit its header".into()),
        _ => Ok(header),
    }
}

/// The capsule's `agent_input_digest`, its binding members typed as Go's
/// decoding into `capsuleBinding` types them: each is absent, null or of its
/// type, under a name matched as Go's `encoding/json` folds it (`fold_key`).
fn input_digest(capsule: &Value) -> Result<String, String> {
    fn members<'a>(of: &'a Value, name: &str) -> Result<Vec<&'a Value>, String> {
        match of {
            Value::Null => Ok(Vec::new()),
            Value::Object(m) => Ok(m
                .iter()
                .filter(|(k, _)| fold_key(k) == fold_key(name))
                .map(|(_, v)| v)
                .collect()),
            _ => Err(format!("the capsule's {name} is not held in an object")),
        }
    }
    fn text<'a>(value: &'a Value, name: &str) -> Result<Option<&'a str>, String> {
        match value {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s)),
            _ => Err(format!("the capsule's {name} is not text")),
        }
    }
    for id in members(capsule, "capsule_id")? {
        text(id, "capsule_id")?;
    }
    let mut digest = String::new();
    // vocabulary-gate: AAC capsule member
    for model in members(capsule, "model_attestation")? {
        for compute in members(model, "compute_attestation")? {
            for value in members(compute, "agent_input_digest")? {
                if let Some(found) = text(value, "agent_input_digest")? {
                    digest = found.to_string();
                }
            }
        }
    }
    Ok(digest)
}

/// The artifact against its anchor by the method its form allows (profile
/// §6.2 point 4, §6.2.1).
fn verify_anchor_inclusion(
    req: &Request,
    e: &Envelope,
    keys: &ResponderKeys,
) -> Result<Checked, String> {
    let kind = derivation(req);
    match &req.subject {
        Subject::Record(_) if kind.is_empty() => return verify_record_inclusion(e, keys),
        Subject::CheckpointRange(a, b) if kind.is_empty() => {
            return verify_checkpoint_range(*a, *b, e, keys)
        }
        _ => {}
    }
    if kind == HISTORY_CARD_2 {
        return verify_history_card_2(e, keys);
    }
    if req.subject == Subject::Checkpoints || kind == HISTORY_CARD {
        return verify_checkpoint_chain(e, keys);
    }
    // Record sets and registered derivations: the profile defines no material
    // kind for them (P-13). Their bodies and their anchor member are checked,
    // and a registered derivation's proofs when the answer carries them.
    let half_pin = matches!((&req.subject, &req.coverage),
        (Subject::Exchange(half), Coverage::ExpectedPin(pin)) if pin == half);
    // A row's leaf_index is read only from an unsigned spelling.
    let artifact = match decode_syntax_unsigned(&e.artifact, false) {
        Ok(artifact) if artifact.is_object() => artifact,
        _ => return anchor_bad("the artifact is not a JSON object"),
    };
    let stated = artifact
        .get("anchor")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !half_pin && stated != e.anchor.digest {
        return anchor_bad("the artifact names another anchor");
    }
    let records = artifact.get("records").and_then(Value::as_array);
    if !kind.is_empty() && !e.verification.is_empty() && records.is_none() {
        return anchor_bad("the artifact holds no records list");
    }
    let rows = records.map_or(&[][..], Vec::as_slice);
    for (i, row) in rows.iter().enumerate() {
        let Some(body) = row.get("body") else {
            continue;
        };
        let digest = row
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let matches = body
            .as_str()
            .and_then(|text| hex::decode(text).ok())
            .is_some_and(|raw| record_body_matches(&raw, digest));
        if !matches {
            return anchor_bad(format!("record {i} does not hash to its digest"));
        }
    }
    if !kind.is_empty() && !e.verification.is_empty() {
        let want = if half_pin { stated } else { &e.anchor.digest };
        let answer = Answer {
            anchor: stated.to_string(),
            rows: rows.to_vec(),
            want: want.to_string(),
        };
        let proven =
            prove(e, &answer, &keys.checkpoint, &keys.trusted).map_err(|e| e.to_string())?;
        return Ok(Checked::anchored(&proven.statement));
    }
    Ok(Checked {
        not_checked: vec!["anchor_inclusion"],
        statement: None,
    })
}

fn verify_record_inclusion(e: &Envelope, keys: &ResponderKeys) -> Result<Checked, String> {
    let items = items_by_kind(e, &[KIND_CHECKPOINT, KIND_INCLUSION])?;
    let (Some(checkpoint), Some(inclusion)) =
        (items.get(KIND_CHECKPOINT), items.get(KIND_INCLUSION))
    else {
        return anchor_bad("the checkpoint or the inclusion proof is not present");
    };
    if !matches!(&e.subject, Subject::Record(d) if *d == e.artifact_digest) {
        return anchor_bad("the record is not named by its artifact digest");
    }
    if sha256_hex(checkpoint) != e.anchor.digest {
        return anchor_bad("the checkpoint is not the anchor");
    }
    let cp = pinned(checkpoint, keys)?;
    freshness_committed(e, &cp)?;
    check_entry(&cp, &e.artifact_digest, inclusion)?;
    check_by_library(e, keys)?;
    Ok(Checked::anchored(checkpoint))
}

/// A signed checkpoint as a list holds it.
struct Listed {
    cp: DecodedCheckpointCose,
    statement: Vec<u8>,
}

/// Whether `next` may follow `prev` in one log's list (CLL -02, Required
/// Constraints 1): the log grew, or `next` signs other content over the same
/// commitment and names `prev` as the one before it.
fn advances(prev: &Listed, next: &Listed) -> bool {
    let (a, b) = (&prev.cp, &next.cp);
    if a.mmr_size != b.mmr_size {
        return a.mmr_size < b.mmr_size;
    }
    a.root == b.root
        && b.prev_size == a.mmr_size
        && b.prev_root == a.root
        && crate::answer::signed_octets(&prev.statement)
            != crate::answer::signed_octets(&next.statement)
}

fn repeats_signed<'a>(listed: impl IntoIterator<Item = &'a Listed>) -> bool {
    let mut seen = std::collections::HashSet::new();
    !listed
        .into_iter()
        .all(|l| seen.insert(crate::answer::signed_octets(&l.statement)))
}

fn lower_hex(value: Option<&Value>) -> Option<Vec<u8>> {
    let text = value?.as_str()?;
    if text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(text).ok()
}

fn has_exactly(value: &Value, names: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|m| m.len() == names.len() && names.iter().all(|n| m.contains_key(*n)))
}

fn listed(statement: Vec<u8>, keys: &ResponderKeys, at: usize) -> Result<Listed, String> {
    let cp = pinned(&statement, keys).or_else(|why| anchor_bad(format!("entry {at}: {why}")))?;
    Ok(Listed { cp, statement })
}

/// `previous` extends to `next`, by the consistency proof octets.
fn step(previous: &Listed, next: &Listed, proof: &[u8], at: &str) -> Result<(), String> {
    if !consistency_holds(&previous.cp, &next.cp, proof) {
        return anchor_bad(format!(
            "{at} has a consistency proof that does not join the two checkpoints"
        ));
    }
    Ok(())
}

/// A `checkpoints` or `history_card/1` artifact, its own verification
/// material (ER §4.1).
fn verify_checkpoint_chain(e: &Envelope, keys: &ResponderKeys) -> Result<Checked, String> {
    let artifact = match decode_syntax(&e.artifact) {
        Ok(artifact) if artifact.is_object() => artifact,
        _ => return anchor_bad("the artifact is not a JSON object"),
    };
    let is_card = artifact.get("history").is_some();
    let list = |name: &str| {
        artifact
            .get(name)
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
    };
    let entries: Vec<(&Value, Option<&str>)> =
        match artifact.get("history").and_then(Value::as_array) {
            Some(history) => history
                .iter()
                .map(|entry| {
                    (
                        &entry["checkpoint"],
                        entry
                            .get("consistency_from_previous")
                            .and_then(Value::as_str),
                    )
                })
                .collect(),
            None => list("checkpoints").iter().map(|c| (c, None)).collect(),
        };
    if entries.is_empty() {
        return anchor_bad("no checkpoints");
    }
    let mut chain: Vec<Listed> = Vec::with_capacity(entries.len());
    for (i, (statement, proof)) in entries.iter().enumerate() {
        let Some(raw) = statement.as_str().and_then(|h| hex::decode(h).ok()) else {
            return anchor_bad(format!("checkpoint {i} is not hex"));
        };
        let next = listed(raw, keys, i)?;
        if let Some(previous) = chain.last() {
            if next.cp.log_id != previous.cp.log_id || !advances(previous, &next) {
                return anchor_bad(format!("checkpoint {i} does not extend the log"));
            }
            if is_card
                && (next.cp.prev_size != previous.cp.mmr_size
                    || next.cp.prev_root != previous.cp.root)
            {
                return anchor_bad(format!(
                    "checkpoint {i}'s signed prev_size and prev_root are not checkpoint {}'s",
                    i - 1
                ));
            }
            match proof.filter(|p| !p.is_empty()) {
                Some(proof) => {
                    let Ok(octets) = hex::decode(proof) else {
                        return anchor_bad(format!("consistency proof {i} is not hex"));
                    };
                    step(previous, &next, &octets, &format!("checkpoint {i}"))?;
                }
                None if is_card => {
                    return anchor_bad(format!("history entry {i} has no consistency proof"))
                }
                None => {}
            }
        }
        chain.push(next);
    }
    let last = &chain[chain.len() - 1];
    if sha256_hex(&last.statement) != e.anchor.digest {
        return anchor_bad("the last checkpoint is not the anchor");
    }
    if repeats_signed(&chain) {
        return anchor_bad("one signed checkpoint is listed twice");
    }
    freshness_committed(e, &last.cp)?;
    Ok(Checked::anchored(&last.statement))
}

/// A `history_card/2` artifact (ER -03 §8.1.2), every checkpoint under the
/// pinned key.
fn verify_history_card_2(e: &Envelope, keys: &ResponderKeys) -> Result<Checked, String> {
    check_history_card_2_with_keys(&e.artifact, &e.anchor.digest, &keys.trusted)
        .or_else(anchor_bad)?;
    let card = decode_strict(&e.artifact).or_else(anchor_bad)?;
    let history = card["history"].as_array().map_or(&[][..], Vec::as_slice);
    let mut chain: Vec<Listed> = Vec::with_capacity(history.len());
    for (i, entry) in history.iter().enumerate() {
        let Some(raw) = entry["checkpoint"]
            .as_str()
            .and_then(|h| hex::decode(h).ok())
        else {
            return anchor_bad(format!("entry {i}'s checkpoint does not parse"));
        };
        let next = listed(raw, keys, i)?;
        if chain.last().is_some_and(|p| !advances(p, &next)) {
            return anchor_bad(format!("entry {i} does not extend the log"));
        }
        chain.push(next);
    }
    let Some(last) = chain.last() else {
        return anchor_bad("no checkpoints");
    };
    freshness_committed(e, &last.cp)?;
    Ok(Checked::anchored(&last.statement))
}

/// The artifact of a checkpoints subject with a range (ER -03 §8.1.3).
fn verify_checkpoint_range(
    first: u64,
    last: u64,
    e: &Envelope,
    keys: &ResponderKeys,
) -> Result<Checked, String> {
    let bad = |why: String| anchor_bad::<()>(format!("the checkpoint range {why}")).unwrap_err();
    // The exact reader: a number read as null would pass for an absent proof.
    let card = match decode_syntax_unsigned(&e.artifact, true) {
        Ok(card) if has_exactly(&card, &["history", "consistency_to_anchor"]) => card,
        _ => {
            return Err(bad(
                "is not a map with the members history and consistency_to_anchor".into(),
            ))
        }
    };
    let history = card["history"].as_array().map_or(&[][..], Vec::as_slice);
    if last.checked_sub(first).and_then(|n| n.checked_add(1)) != Some(history.len() as u64) {
        return Err(bad("does not hold one entry per position".into()));
    }
    let mut chain: Vec<Listed> = Vec::with_capacity(history.len());
    for (i, entry) in history.iter().enumerate() {
        if !has_exactly(
            entry,
            &[
                "position",
                "checkpoint",
                "receipts",
                "consistency_from_previous",
            ],
        ) {
            return Err(bad(format!(
                "entry {i} has members other than a position, checkpoint, receipts and consistency proof"
            )));
        }
        let position = first + i as u64;
        if entry["position"].as_u64() != Some(position) {
            return Err(bad(format!("entry {i} is not at position {position}")));
        }
        // A receipt in a range cannot be judged here, so it fails closed.
        match entry["receipts"].as_array() {
            Some(receipts) if receipts.is_empty() => {}
            Some(_) => {
                return Err(bad(format!(
                    "entry {i} lists receipts, which this requester cannot check in a range"
                )))
            }
            None => return Err(bad(format!("entry {i}'s receipts are not a list"))),
        }
        let Some(raw) = lower_hex(entry.get("checkpoint")) else {
            return Err(bad(format!("entry {i}'s checkpoint is not hex")));
        };
        let next = listed(raw, keys, i)?;
        let proof = lower_hex(entry.get("consistency_from_previous"));
        match (chain.last(), proof) {
            (None, _) if entry["consistency_from_previous"].is_null() => {}
            (Some(previous), Some(proof)) => {
                if next.cp.log_id != previous.cp.log_id || !advances(previous, &next) {
                    return Err(bad(format!("entry {i} does not extend the log")));
                }
                step(previous, &next, &proof, &format!("entry {i}"))?;
            }
            _ => {
                return Err(bad(format!(
                    "entry {i} is not a checkpoint with its consistency proof"
                )))
            }
        }
        chain.push(next);
    }
    if repeats_signed(&chain) {
        return Err(bad("lists one signed checkpoint twice".into()));
    }
    let Some(end) = chain.last() else {
        return Err(bad("holds no entry".into()));
    };
    let to_anchor = &card["consistency_to_anchor"];
    if to_anchor.is_null() {
        if sha256_hex(&end.statement) != e.anchor.digest {
            return Err(bad(
                "ends before its anchor and carries no consistency_to_anchor".into(),
            ));
        }
        freshness_committed(e, &end.cp)?;
        return Ok(Checked::anchored(&end.statement));
    }
    let Some(proof) = lower_hex(Some(to_anchor)) else {
        return Err(bad("has a consistency_to_anchor that is not hex".into()));
    };
    let anchor = e
        .verification
        .iter()
        .zip(&e.verification_content)
        .filter(|(entry, _)| entry.kind == KIND_CHECKPOINT)
        .map(|(_, item)| item)
        .next_back()
        .filter(|item| sha256_hex(item) == e.anchor.digest);
    let Some(anchor) = anchor else {
        return Err(bad(
            "carries no anchor checkpoint to check consistency_to_anchor against".into(),
        ));
    };
    let anchor = listed(anchor.clone(), keys, chain.len())?;
    if anchor.cp.log_id != end.cp.log_id || !advances(end, &anchor) {
        return Err(bad("does not reach an anchor that extends it".into()));
    }
    if repeats_signed(chain.iter().chain([&anchor])) {
        return Err(bad("lists its anchor, which it does not end at".into()));
    }
    step(end, &anchor, &proof, "consistency_to_anchor")?;
    freshness_committed(e, &anchor.cp)?;
    Ok(Checked::anchored(&anchor.statement))
}

/// The reply's `witness_receipts` entries for `anchor`. Nothing signs them,
/// so anything malformed is skipped; only their number is refused.
fn carried_receipts(reply: &[u8], binding: Binding, anchor: &str) -> Result<Vec<Value>, AskError> {
    let root = decoded_reply(reply, binding);
    let Some(list) = root
        .as_ref()
        .and_then(|r| r.get(WITNESS_RECEIPTS))
        .and_then(Value::as_array)
    else {
        return Ok(Vec::new());
    };
    if list.len() > MAX_REPLY_RECEIPTS {
        return invalid(format!(
            "limit: witness receipts: {} over {MAX_REPLY_RECEIPTS}",
            list.len()
        ));
    }
    Ok(list
        .iter()
        .filter(|item| item.get("checkpoint").and_then(Value::as_str) == Some(anchor))
        .filter_map(|item| receipt_of(item.get("witness")?))
        .collect())
}

/// A CBOR value's JSON members; a byte string is no text, so it reads as
/// null.
fn cbor_to_json(value: &ciborium::Value) -> Value {
    use ciborium::Value as Cbor;
    match value {
        Cbor::Bool(b) => json!(b),
        Cbor::Text(s) => json!(s),
        Cbor::Integer(n) => i64::try_from(*n).map_or(Value::Null, |n| json!(n)),
        Cbor::Array(items) => Value::Array(items.iter().map(cbor_to_json).collect()),
        Cbor::Map(members) => Value::Object(
            members
                .iter()
                .filter_map(|(k, v)| Some((k.as_text()?.to_string(), cbor_to_json(v))))
                .collect(),
        ),
        _ => Value::Null,
    }
}

/// One `checkpoint.witnesses` entry, rebuilt from its exact member names.
fn receipt_of(witnessed: &Value) -> Option<Value> {
    let mut out = Map::new();
    for name in ["ts_url", "entry_hash", "receipt_b64"] {
        out.insert(name.into(), json!(witnessed.get(name)?.as_str()?));
    }
    // Positions are numbers, or numbers as text, as producers write them.
    for name in ["leaf_index", "tree_size"] {
        let position = match witnessed.get(name)? {
            Value::String(text) => text.parse::<i64>().ok()?,
            value => value.as_i64()?,
        };
        out.insert(name.into(), json!(position));
    }
    Some(Value::Object(out))
}

/// `witnessed` when a carried receipt covers the anchor's signed checkpoint
/// statement under a CLL witness in the requester's directory.
fn witness_standing(
    statement: Option<&[u8]>,
    carried: &[Value],
    keys: &ResponderKeys,
) -> &'static str {
    const UNWITNESSED: &str = "unwitnessed";
    let Some(statement) = statement else {
        return UNWITNESSED;
    };
    let Some(decoded) = verify_statement(statement, &keys.trusted).verified.decoded else {
        return UNWITNESSED;
    };
    let cll: Vec<Value> = carried
        .iter()
        .filter(|w| {
            w["ts_url"]
                .as_str()
                .is_some_and(|url| witness::binding_of(url) == "cll")
        })
        .cloned()
        .collect();
    if cll.is_empty() {
        return UNWITNESSED;
    }
    let directory = keys.witnesses.as_ref().map(without_empty_members);
    let report = witness::verify_witness_receipts(
        Some(&Value::Array(cll)),
        Some(&witness::SignedCheckpoint::from(&decoded)),
        Some(statement),
        directory.as_ref(),
    );
    if report.receipts.iter().any(|r| r.status == "pass") {
        "witnessed"
    } else {
        UNWITNESSED
    }
}

/// The directory without the members Go writes empty (`binding: ""`,
/// `public_keys: null`), which mean the same as absent.
fn without_empty_members(value: &Value) -> Value {
    match value {
        Value::Object(m) => Value::Object(
            m.iter()
                .filter(|(_, v)| !v.is_null() && v.as_str() != Some(""))
                .map(|(k, v)| (k.clone(), without_empty_members(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(without_empty_members).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's `encoding/json` also matches a member under U+017F for `s`.
    #[test]
    fn a_binding_member_is_folded_as_go_folds_it() {
        let capsule = json!({
            // vocabulary-gate: AAC capsule member
            "model_attestation": {"compute_attestation": {"agent_input_digest": "first"}},
            "model_atte\u{17f}tation": {"compute_atte\u{17f}tation": {"agent_input_dige\u{17f}t": "last"}},
        });
        assert_eq!(input_digest(&capsule).unwrap(), "last");
        let typed = json!({"model_atte\u{17f}tation": 5});
        assert!(input_digest(&typed).is_err());
    }
}
