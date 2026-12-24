//! A History card stapled to the holder's own message (evidencebook#275):
//! the check a reader runs on a staple it received, as the Go
//! `CheckStaple` and the Python `check_staple` do, and a `history_card/2`
//! staple built from a book.
//!
//! A staple is the holder's own evidence request (subject, derivation,
//! coverage pinned to its newest checkpoint, a fresh nonce) and the signed
//! envelope the holder's book answers it with. A book builds a
//! `history_card/2` over `checkpoints` and nothing else; the reader also
//! reads the `history_card/1` (over `checkpoints`), `standard_history/1` and
//! `/3` (over `full_history`) staples already issued. Where a staple sits, and
//! the witness Receipts beside a card, are the carrier's.
//!
//! What a `standard_history/1` or `/3` card means is the host's, as in Go and
//! Python: [`check_staple_with`] hands the card and its token to the host's
//! [`CardChecker`], which must validate the card it is handed (the
//! envelope's artifact, which the signed digest binds but whose form nobody
//! else checks) before it accepts; only an accept passes. [`check_staple`]
//! has no checker, so it never passes such a card ([`CardCheckError::NoCardChecker`]).

use crate::answer::signed_octets;
use crate::answer::{self, DERIVATION_HISTORY_CARD, DERIVATION_HISTORY_CARD_2};
use crate::ask::Book;
use crate::canonical::jcs;
use crate::derivation::{decode_strict, decode_syntax_unsigned};
use crate::log_format::{LogFormat, OLDER_LOG_DETAIL};
use crate::respond::{respond, RespondOptions, Responder, ResponderPolicy, SharePolicy};
use crate::store::CheckpointedLog;
use crate::substrate::{verify_statement, TrustedCheckpointKey};
use cll::checkpoint::DecodedCheckpointCose;
use evidence_request::envelope::{parse_reply, Binding, Reply, PROFILE};
use evidence_request::request::{self, Coverage, Derivation, Subject};
use rand_core::{OsRng, RngCore};
use serde_json::json;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The registered token of the standard card (agent-action-capsule
/// `spec/standard-history-v0.md`).
pub const DERIVATION_STANDARD_HISTORY: &str = "standard_history/1";

/// The registered token of the shelf card (SH §11), which the host counts
/// from a shelf's book facts: [`check_staple_with`] reads a staple of it
/// through the host's checker, and no book builds one.
pub const DERIVATION_STANDARD_HISTORY_3: &str = "standard_history/3";

/// What [`check_staple`] read from a staple that passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StapleCheck {
    pub derivation: String,
    /// The digest of the holder checkpoint the card is as of.
    pub anchor: String,
    /// The holder's nonce, for the reader's replay check.
    pub nonce: String,
    pub issued_at: String,
    /// The card, in its canonical octets.
    pub artifact: Vec<u8>,
    /// The property rows a [`check_staple_with`] checker accepted the card
    /// with; empty from [`check_staple`].
    pub properties: Vec<PropertyRow>,
}

/// A [`CardChecker`]'s answer about a card it was handed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardState {
    /// The card was checked and passes. Only this passes a staple.
    Accept,
    /// The card was checked and fails.
    Refuse,
    /// The checker could not check the card (a form or token it does not
    /// know); not a failure, and never a pass.
    NotChecked,
}

/// One named result a checker reports, passed through by the store without
/// reading its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropertyRow {
    pub name: String,
    pub status: String,
}

/// A [`CardChecker`]'s answer: a state and its property rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardVerdict {
    pub state: CardState,
    pub properties: Vec<PropertyRow>,
}

/// Why a [`CardChecker`] could not run.
pub type CardCheckerError = Box<dyn std::error::Error + Send + Sync>;

/// A host's check of a card someone else made, given its derivation token
/// (`standard_history/1` or `/3`) and the signed artifact's octets, whose
/// canonical form and card form the checker must validate itself before it
/// accepts. The error is for a checker that could not run (Go's
/// `CardChecker`).
pub type CardChecker = dyn Fn(&str, &[u8]) -> Result<CardVerdict, CardCheckerError> + Send + Sync;

/// Why [`check_staple_with`] refuses a staple: the staple's own checks, or
/// a card that did not pass its checker. Each card outcome is distinct and
/// none is success (Go's `ErrCardRefused`, `ErrCardNotChecked`,
/// `ErrCardCheckFailed` and `ErrNoCardChecker`).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CardCheckError {
    #[error(transparent)]
    Staple(#[from] StapleError),
    #[error("staple: the checker refused the stapled card")]
    CardRefused { properties: Vec<PropertyRow> },
    #[error("staple: the stapled card is not checked")]
    CardNotChecked { properties: Vec<PropertyRow> },
    #[error("staple: the stapled card's checker failed: {0}")]
    CardCheckFailed(String),
    #[error("staple: the stapled card is not checked: no checker")]
    NoCardChecker,
    /// The staple was issued under a profile this version has no check for.
    #[error("staple: the stapled card is not checked: it was issued under {0} and this version checks {PROFILE} only; its holder can issue a new one")]
    EarlierProfile(String),
}

/// Why a staple is refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("staple: {0}")]
pub struct StapleError(String);

fn refuse<T>(why: impl Into<String>) -> Result<T, StapleError> {
    Err(StapleError(why.into()))
}

/// Check that a staple, its request and reply both JSON, is presented by
/// `holder` (lowercase hex Ed25519) and stays inside the cap: the envelope
/// verifies under the holder's key and answers this very request, the
/// derivation and subject are one of the two pairs, and the anchor is the
/// one the request pinned, as is the profile. It does not check the
/// anchor's checkpoint, the card's properties or the nonce's freshness:
/// those are the reader's. A `history_card/1` artifact must have the card's
/// members and nothing else, and end at its anchor; a `history_card/2`
/// artifact passes [`check_history_card_2`].
///
/// A `standard_history/1` or `/3` staple is never passed here, whatever its
/// card says: with no checker it is [`CardCheckError::NoCardChecker`], after
/// the staple's own checks. [`check_staple_with`] is the way.
pub fn check_staple(
    request: &[u8],
    reply: &[u8],
    holder: &str,
) -> Result<StapleCheck, CardCheckError> {
    check_staple_with(request, reply, holder, None)
}

/// [`check_staple`] with the card of a `standard_history/1` or `/3` staple
/// checked by `checker`, a host's [`CardChecker`] (any other derivation is
/// checked as [`check_staple`] does). Only an [`CardState::Accept`] passes: a refusal,
/// a card not checked, a checker error and no checker are each a distinct
/// [`CardCheckError`], never a [`StapleCheck`]. The checker's property rows
/// come back in [`StapleCheck::properties`]. The checker is handed the
/// card by shared reference, so it cannot alter the signed bytes.
pub fn check_staple_with(
    request: &[u8],
    reply: &[u8],
    holder: &str,
    checker: Option<&CardChecker>,
) -> Result<StapleCheck, CardCheckError> {
    check_staple_with_keys(request, reply, holder, checker, &[])
}

/// [`check_staple_with`] for a card whose checkpoints are signed with
/// ML-DSA-65 or ML-DSA-87: each verifies under one of `keys` (an Ed25519
/// checkpoint is checked as before). A `history_card/2` is checked by
/// [`check_history_card_2_with_keys`].
pub fn check_staple_with_keys(
    request: &[u8],
    reply: &[u8],
    holder: &str,
    checker: Option<&CardChecker>,
    keys: &[TrustedCheckpointKey],
) -> Result<StapleCheck, CardCheckError> {
    // A staple issued under an earlier profile is not malformed: this version
    // has no check for it.
    if crate::respond::read_recorded_request(request).is_ok() {
        if let Some(asked) = crate::respond::requested_profile(request).filter(|p| p != PROFILE) {
            return Err(CardCheckError::EarlierProfile(asked));
        }
    }
    let mut checked = check_staple_core(request, reply, holder, keys)?;
    if checked.derivation != DERIVATION_STANDARD_HISTORY
        && checked.derivation != DERIVATION_STANDARD_HISTORY_3
    {
        return Ok(checked);
    }
    let Some(checker) = checker else {
        return Err(CardCheckError::NoCardChecker);
    };
    let verdict = checker(&checked.derivation, &checked.artifact)
        .map_err(|e| CardCheckError::CardCheckFailed(e.to_string()))?;
    match verdict.state {
        CardState::Accept => {
            checked.properties = verdict.properties;
            Ok(checked)
        }
        CardState::Refuse => Err(CardCheckError::CardRefused {
            properties: verdict.properties,
        }),
        CardState::NotChecked => Err(CardCheckError::CardNotChecked {
            properties: verdict.properties,
        }),
    }
}

/// The staple's own checks, which leave a `standard_history/1` or `/3`
/// card's meaning to a host's [`CardChecker`].
fn check_staple_core(
    request: &[u8],
    reply: &[u8],
    holder: &str,
    keys: &[TrustedCheckpointKey],
) -> Result<StapleCheck, StapleError> {
    let req = match request::parse_json(request) {
        Ok(req) => req,
        Err(e) => return refuse(format!("the request is malformed: {e}")),
    };
    if crate::respond::requested_profile(request).as_deref() != Some(PROFILE) {
        return refuse(format!("the request does not name {PROFILE}"));
    }
    let derivation = match &req.derivation {
        Some(Derivation::Token(t)) => t.as_str(),
        _ => "",
    };
    let capped = matches!(
        (derivation, &req.subject),
        (DERIVATION_HISTORY_CARD, Subject::Checkpoints)
            | (DERIVATION_HISTORY_CARD_2, Subject::Checkpoints)
            | (DERIVATION_STANDARD_HISTORY, Subject::FullHistory)
            | (DERIVATION_STANDARD_HISTORY_3, Subject::FullHistory)
    );
    if !capped {
        return refuse(format!(
            "a staple carries {DERIVATION_HISTORY_CARD} or {DERIVATION_HISTORY_CARD_2} over checkpoints or {DERIVATION_STANDARD_HISTORY} or {DERIVATION_STANDARD_HISTORY_3} over full_history, not {derivation:?}"
        ));
    }
    let (Coverage::ExpectedPin(pin), Some(nonce)) = (&req.coverage, &req.nonce) else {
        return refuse("the request pins its anchor and carries a nonce");
    };
    if nonce.is_empty() {
        return refuse("the request pins its anchor and carries a nonce");
    }
    let e = match parse_reply(reply, Binding::Json) {
        Ok(Reply::Envelope(e)) => e,
        Ok(Reply::Refusal(_)) => return refuse("the reply is a refusal"),
        Err(e) => return refuse(format!("the reply: {e}")),
    };
    if let Err(err) = e.verify() {
        return refuse(format!("the envelope: {err}"));
    }
    if e.responder != holder {
        return refuse("the staple is not presented by its holder");
    }
    if e.request_digest != hex::encode(Sha256::digest(request)) {
        return refuse("the envelope answers another request");
    }
    if e.derivation != req.derivation || e.subject != req.subject {
        return refuse("the envelope signs another derivation or subject");
    }
    if &e.anchor.digest != pin {
        return refuse("the envelope is as of another anchor");
    }
    // `verify` leaves the profile to its caller (profile §3.3 step 5).
    if e.profile != PROFILE {
        return refuse("the envelope names another profile");
    }
    if derivation == DERIVATION_HISTORY_CARD {
        history_card_form(&e.artifact, pin)?;
        history_card_chain(&e.artifact, keys)?;
    }
    if derivation == DERIVATION_HISTORY_CARD_2 {
        check_history_card_2_with_keys(&e.artifact, pin, keys)?;
    }
    Ok(StapleCheck {
        derivation: derivation.to_owned(),
        anchor: pin.clone(),
        nonce: nonce.clone(),
        issued_at: e.issued_at.clone(),
        artifact: e.artifact.clone(),
        properties: Vec::new(),
    })
}

/// A `history_card/1` artifact (ER §8.1) with the card's members and nothing
/// else, as Go's `historyCardForm` checks it: anchor, derivation,
/// evidence_stream, history and subject; each history entry exactly a
/// checkpoint and the consistency proof from the one before (null for the
/// first), as lowercase hex; the last checkpoint is the anchor. No signature
/// or proof is checked here: `history_card_chain` does.
fn history_card_form(artifact: &[u8], anchor: &str) -> Result<(), StapleError> {
    let bad = |why: &str| StapleError(format!("the stapled history_card/1 {why}"));
    let hex_text = |v: &Value| {
        v.as_str().is_some_and(|s| {
            !s.is_empty()
                && s.len() % 2 == 0
                && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        })
    };
    // A duplicate member is refused, as Go's DecodeJSON and Python's
    // strict_json refuse it; serde_json would keep the last one.
    let card = decode_strict(artifact).map_err(|_| bad("is not a JSON object"))?;
    let Some(members) = card.as_object() else {
        return Err(bad("is not a JSON object"));
    };
    let mut names: Vec<&str> = members.keys().map(String::as_str).collect();
    names.sort_unstable();
    if names
        != [
            "anchor",
            "derivation",
            "evidence_stream",
            "history",
            "subject",
        ]
    {
        return Err(bad("has members other than the card's"));
    }
    let stream_ok = members["evidence_stream"]
        .as_str()
        .is_some_and(|s| !s.is_empty());
    if members["derivation"] != DERIVATION_HISTORY_CARD
        || members["anchor"] != anchor
        || !stream_ok
        || members["subject"] != serde_json::json!({"checkpoints": null})
    {
        return Err(bad(
            "does not name its derivation, anchor, stream and subject",
        ));
    }
    let history = match members["history"].as_array() {
        Some(h) if !h.is_empty() => h,
        _ => return Err(bad("has no history")),
    };
    for (i, entry) in history.iter().enumerate() {
        let Some(entry) = entry.as_object() else {
            return Err(bad(&format!(
                "entry {i} has members other than a checkpoint and its consistency proof"
            )));
        };
        let mut names: Vec<&str> = entry.keys().map(String::as_str).collect();
        names.sort_unstable();
        if names != ["checkpoint", "consistency_from_previous"] {
            return Err(bad(&format!(
                "entry {i} has members other than a checkpoint and its consistency proof"
            )));
        }
        let proof = &entry["consistency_from_previous"];
        if !hex_text(&entry["checkpoint"])
            || proof.is_null() != (i == 0)
            || (i > 0 && !hex_text(proof))
        {
            return Err(bad(&format!(
                "entry {i} is not a hex checkpoint with its consistency proof"
            )));
        }
    }
    let last = history[history.len() - 1]["checkpoint"]
        .as_str()
        .unwrap_or_default();
    let raw = hex::decode(last).map_err(|_| bad("does not end at its anchor"))?;
    if hex::encode(Sha256::digest(raw)) != anchor {
        return Err(bad("does not end at its anchor"));
    }
    Ok(())
}

/// The card's checkpoints form one chain, as Go's `historyCardChain`
/// checks it: every checkpoint signed under the key of the first, one log,
/// each entry's signed `prev_size` and `prev_root` the one before's size and
/// root, the log growing, and each consistency proof (`[tree-size-1,
/// tree-size-2, consistency-paths, right-peaks]`) reaching the next
/// commitment. The checkpoint key is the reader's to judge, so the first
/// checkpoint names it. The form is already checked.
fn history_card_chain(artifact: &[u8], keys: &[TrustedCheckpointKey]) -> Result<(), StapleError> {
    let bad = |i: usize, why: &str| {
        StapleError(format!(
            "the stapled history_card/1's checkpoints are not one chain: entry {i} {why}"
        ))
    };
    let card = decode_strict(artifact).map_err(|_| bad(0, "is unreadable"))?;
    let history = card["history"].as_array().map_or(&[][..], Vec::as_slice);
    let mut previous: Option<DecodedCheckpointCose> = None;
    // Every signed checkpoint listed so far: none is listed twice.
    let mut listed = std::collections::HashSet::new();
    let mut key = String::new();
    for (i, entry) in history.iter().enumerate() {
        let statement = hex::decode(entry["checkpoint"].as_str().unwrap_or_default())
            .map_err(|_| bad(i, "is not hex"))?;
        let read = verify_statement(&statement, keys);
        // The strict signature check comes first for Ed25519 (#108); an
        // ML-DSA statement verified under a trusted key has none.
        if !read.keyed && !crate::ed25519::statement_verifies(&statement) {
            return Err(bad(i, "has a checkpoint that does not verify"));
        }
        let verified = read.verified;
        let cp = match verified.decoded {
            Some(cp) if verified.ok => cp,
            _ => return Err(bad(i, "has a checkpoint that does not verify")),
        };
        if !crate::derived::in_answer_form(&statement) {
            return Err(bad(i, "has a checkpoint not in the form of CLL -04"));
        }
        if i == 0 {
            key = cp.key_id.clone();
        } else if cp.key_id != key {
            return Err(bad(i, "is signed by another key than the first checkpoint"));
        }
        if let Some(prev) = &previous {
            // Equal sizes are a producer with no new entries (CLL -02): the
            // signed prev_size and prev_root below, and the proof, hold the
            // commitment. No time is compared.
            if cp.log_id != prev.log_id || cp.mmr_size < prev.mmr_size {
                return Err(bad(i, "does not extend the log"));
            }
            if cp.prev_size != prev.mmr_size || cp.prev_root != prev.root {
                return Err(bad(
                    i,
                    "has a signed prev_size and prev_root that are not the previous checkpoint's",
                ));
            }
            let proof = hex::decode(
                entry["consistency_from_previous"]
                    .as_str()
                    .unwrap_or_default(),
            )
            .map_err(|_| bad(i, "has a consistency proof that is not hex"))?;
            if !consistency_holds(prev, &cp, &proof) {
                return Err(bad(i, "has a consistency proof that does not verify"));
            }
        }
        if !listed.insert(signed_octets(&statement)) {
            return Err(bad(i, "does not extend the log: it is listed twice"));
        }
        previous = Some(cp);
    }
    Ok(())
}

/// A `history_card/2` artifact (ER -03 §8.1.2): the card's members and
/// nothing else, then the seven ordered checks, which are
/// `evidence_request::cll_material::check_history_card_2`'s, as Go's
/// `CheckHistoryCard2` runs them. The key every checkpoint must be signed by
/// is the first checkpoint's, which the reader judges; which receipts count
/// is the requester's policy.
pub fn check_history_card_2(artifact: &[u8], anchor: &str) -> Result<(), StapleError> {
    check_history_card_2_with_keys(artifact, anchor, &[])
}

/// What a history_card/2 check can end in once every entry's checkpoint has
/// passed succession (ER -05 §8.1.2 checks 5 to 7, or nothing).
const AFTER_SUCCESSION: [Option<&str>; 4] = [
    None,
    Some("proof_invalid"),
    Some("receipt_invalid"),
    Some("anchor_mismatch"),
];

/// [`check_history_card_2`] for a card whose checkpoints are signed with
/// ML-DSA-65 or ML-DSA-87: they verify only under one of `keys` trusted for
/// their log (`evidence_request::cll_material::check_history_card_2_with_keys`).
/// An Ed25519 card is checked as [`check_history_card_2`] checks it.
pub fn check_history_card_2_with_keys(
    artifact: &[u8],
    anchor: &str,
    keys: &[TrustedCheckpointKey],
) -> Result<(), StapleError> {
    let bad = |why: &str| StapleError(format!("the history_card/2 {why}"));
    let card = decode_strict(artifact).map_err(|_| bad("is not a JSON object"))?;
    let Some(members) = card.as_object() else {
        return Err(bad("is not a JSON object"));
    };
    let mut names: Vec<&str> = members.keys().map(String::as_str).collect();
    names.sort_unstable();
    if names
        != [
            "anchor",
            "derivation",
            "evidence_stream",
            "history",
            "subject",
            "window",
        ]
    {
        return Err(bad("has members other than the card's"));
    }
    let stream_ok = members["evidence_stream"]
        .as_str()
        .is_some_and(|s| !s.is_empty());
    let subject_ok = members["subject"] == serde_json::json!({"checkpoints": null})
        || members["subject"] == serde_json::json!({"full_history": null});
    if members["derivation"] != DERIVATION_HISTORY_CARD_2
        || members["anchor"] != anchor
        || !stream_ok
        || !subject_ok
    {
        return Err(bad(
            "does not name its derivation, anchor, stream and subject",
        ));
    }
    // The profile's entry has these members and no other.
    for (i, entry) in members["history"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .enumerate()
    {
        let mut names: Vec<&str> = entry
            .as_object()
            .map_or(Vec::new(), |m| m.keys().map(String::as_str).collect());
        names.sort_unstable();
        if names
            != [
                "checkpoint",
                "consistency_from_previous",
                "position",
                "receipts",
            ]
        {
            return Err(bad(&format!(
                "entry {i} has members other than a position, checkpoint, receipts and consistency proof"
            )));
        }
    }
    // Go takes a position only from an unsigned spelling, so `-0` is none: the
    // card is malformed.
    let spelled =
        decode_syntax_unsigned(artifact, false).map_err(|_| bad("is not a JSON object"))?;
    if spelled["history"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .any(|entry| entry["position"].as_u64().is_none())
    {
        return Err(bad("fails card_malformed"));
    }
    // An Ed25519 first checkpoint names its key: every checkpoint must be
    // signed by it, as -8 (evidence-request's unkeyed check) or -19 (its keyed
    // check, under that key alone). Any other first checkpoint is judged under
    // the caller's trusted keys.
    let first = members["history"][0]["checkpoint"]
        .as_str()
        .and_then(|h| hex::decode(h).ok())
        .map(|raw| verify_statement(&raw, &[]).verified);
    let keyed = |keys: &[cll::checkpoint::TrustedKey]| {
        evidence_request::cll_material::check_history_card_2_with_keys(&card, anchor, keys)
    };
    let finding = match first {
        Some(v) if v.ok => {
            let cp = v.decoded.expect("a verified checkpoint decodes");
            match evidence_request::cll_material::check_history_card_2(
                &card,
                anchor,
                std::slice::from_ref(&cp.key_id),
            ) {
                Some("checkpoint_invalid") => keyed(&[cll::checkpoint::TrustedKey {
                    log_id: cp.log_id,
                    public_key: hex::decode(&cp.key_id).unwrap_or_default(),
                }]),
                finding => finding,
            }
        }
        _ => keyed(&crate::substrate::log_trusted_keys(keys)),
    };
    // No signed checkpoint is listed twice anywhere: part of check 4, so it is
    // reported before a later check's finding. The released checker does not
    // yet look past the previous entry (agent-action-capsule#1090 does).
    let mut listed = std::collections::HashSet::new();
    let repeated = AFTER_SUCCESSION.contains(&finding)
        && members["history"]
            .as_array()
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter_map(|e| hex::decode(e["checkpoint"].as_str()?).ok())
            .any(|statement| !listed.insert(signed_octets(&statement)));
    if let Some(finding) = repeated.then_some("checkpoint_not_successor").or(finding) {
        return Err(bad(&format!("fails {finding}")));
    }
    Ok(())
}

/// Whether `proof` (consistency-proof octets, deterministic CBOR) shows
/// `next`'s commitment extends `prev`'s.
pub(crate) fn consistency_holds(
    prev: &DecodedCheckpointCose,
    next: &DecodedCheckpointCose,
    proof: &[u8],
) -> bool {
    use ciborium::value::Value as Cbor;
    // One item and nothing after it, as Go's strict CBOR decoder reads it.
    let mut rest = proof;
    let Ok(Cbor::Array(parts)) = ciborium::from_reader::<Cbor, _>(&mut rest) else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    let hashes = |v: &Cbor| -> Option<Vec<Vec<u8>>> {
        match v {
            Cbor::Array(items) => items
                .iter()
                .map(|i| match i {
                    Cbor::Bytes(b) => Some(b.clone()),
                    _ => None,
                })
                .collect(),
            _ => None,
        }
    };
    let size = |v: &Cbor| match v {
        Cbor::Integer(n) => u64::try_from(*n).ok(),
        _ => None,
    };
    let [size1, size2, paths, right] = parts.as_slice() else {
        return false;
    };
    let (Some(size1), Some(size2), Some(right), Cbor::Array(paths)) =
        (size(size1), size(size2), hashes(right), paths)
    else {
        return false;
    };
    if size1 != prev.mmr_size || size2 != next.mmr_size {
        return false;
    }
    let new_peaks = &next.new_peak_hashes;
    if right.len() > new_peaks.len()
        || !new_peaks[new_peaks.len() - right.len()..]
            .iter()
            .zip(&right)
            .all(|(a, b)| a.as_slice() == b.as_slice())
    {
        return false;
    }
    let Some(witness) = paths
        .iter()
        .map(|p| hashes(p).map(|h| h.iter().map(hex::encode).collect::<Vec<_>>()))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let (Ok(old_root), Ok(new_root)) = (hex_hash(&prev.root), hex_hash(&next.root)) else {
        return false;
    };
    let proof = cll::mmr::ConsistencyProof {
        v: 1,
        kind: "consistency".to_owned(),
        size_a: size1,
        size_b: size2,
        old_peaks: prev.new_peak_hashes.iter().map(hex::encode).collect(),
        witness,
        new_peaks: new_peaks.iter().map(hex::encode).collect(),
    };
    cll::mmr::verify_consistency(&old_root, size1, &new_root, size2, &proof)
}

fn hex_hash(s: &str) -> Result<cll::mmr::Hash, ()> {
    hex::decode(s).map_err(|_| ())?.try_into().map_err(|_| ())
}

/// A staple as built: the holder's own request and the reply its book
/// answered it with, both JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staple {
    pub request: Vec<u8>,
    pub reply: Vec<u8>,
}

/// Build a `history_card/2` staple from `book`, as of its newest checkpoint
/// (cut now if the book grew past it), as Go's `Book.Staple` does. A public
/// card grows no record. It is the only staple built (Steven u539):
/// [`check_staple`] and [`check_staple_with`] still read the `history_card/1`
/// and `standard_history/1` ones already issued.
pub fn staple_history_card_2<B: Book + CheckpointedLog>(
    book: &mut B,
    responder: &Responder<'_>,
) -> Result<Staple, StapleError> {
    let fail = |e: &dyn std::fmt::Display| StapleError(e.to_string());
    if book.log_format().map_err(|e| fail(&e))? == LogFormat::Older {
        return refuse(format!(
            "no {DERIVATION_HISTORY_CARD_2} to attach: {OLDER_LOG_DETAIL}"
        ));
    }
    let covered = answer::anchors(book)
        .map_err(|e| fail(&e))?
        .last()
        .map(|a| a.size);
    let leaves = book.leaf_count().map_err(|e| fail(&e))?;
    if covered != Some(leaves) {
        book.checkpoint().map_err(|e| fail(&e))?;
    }
    let Some(newest) = book.stated_checkpoints().map_err(|e| fail(&e))?.pop() else {
        return refuse("the book has no checkpoint to staple");
    };
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let request = jcs(&json!({
        "coverage": {"expected_pin": answer::anchor_digest(&newest)},
        "derivation": DERIVATION_HISTORY_CARD_2,
        "nonce": hex::encode(nonce),
        "profile": PROFILE,
        "subject": {"checkpoints": null},
    }))
    .map_err(|e| fail(&e))?;
    let opts = RespondOptions {
        authenticated_requester: None,
        policy: SharePolicy::default(),
    };
    // The holder's own request is not counted by the limiter, which is for
    // askers; the rest of the caller's policy applies.
    let own = ResponderPolicy {
        refusal_policy: responder.policy.refusal_policy,
        limiter: None,
        max_request_bytes: responder.policy.max_request_bytes,
        max_answer_items: responder.policy.max_answer_items,
        history_window: responder.policy.history_window,
    };
    let responder = Responder {
        signer: responder.signer,
        derivations: responder.derivations,
        policy: &own,
        card_derivation: responder.card_derivation,
    };
    let (reply, _) =
        respond(book, &responder, &request, Binding::Json, &opts).map_err(|e| fail(&e))?;
    if !matches!(parse_reply(&reply, Binding::Json), Ok(Reply::Envelope(_))) {
        return refuse(format!(
            "the book refused its own {DERIVATION_HISTORY_CARD_2} request"
        ));
    }
    Ok(Staple { request, reply })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vector {
        name: String,
        holder: String,
        request: String,
        reply: String,
        pass: bool,
        /// Broken only in a standard card's content: the store passes it to
        /// a checker that accepts, and a checker that refuses refuses it.
        #[serde(default)]
        members_only: bool,
        #[serde(default)]
        nonce: String,
        #[serde(default)]
        anchor: String,
    }

    /// The vectors broken only in a `standard_history/1` card's content
    /// (Go's `stapleCardLevelVectors`): what a card says is the host's
    /// checker's, so the store passes them to a checker that accepts.
    const CARD_LEVEL: [&str; 1] = ["a card with more than the standard card"];

    /// Go's `standardHistory3CardLevelVectors`.
    const CARD_LEVEL_3: [&str; 6] = [
        "a /1 card under a /3 request",
        "a /3 card under a /1 request, as a reader of /1 only reads it",
        "a card with more than the /3 card",
        "a card without its coverage start",
        "a /3 card with the card's members and a malformed value",
        "a card that names /1",
    ];

    fn accept_all() -> Box<CardChecker> {
        Box::new(|_, _| {
            Ok(CardVerdict {
                state: CardState::Accept,
                properties: Vec::new(),
            })
        })
    }

    fn answer_with(state: CardState) -> Box<CardChecker> {
        Box::new(move |_, _| {
            Ok(CardVerdict {
                state,
                properties: vec![PropertyRow {
                    name: "form".into(),
                    status: "x".into(),
                }],
            })
        })
    }

    fn read_vectors(path: &str) -> Vec<Vector> {
        serde_json::from_slice(&std::fs::read(path).expect("vectors")).expect("parse")
    }

    /// Each vector through the three checkers the store tells apart: none
    /// (a `standard_history` card never passes), one that accepts (the
    /// store's own refusals remain, the card's content is the checker's) and
    /// one that refuses.
    fn run_standard_vectors(path: &str, token: &str, card_level: &[&str]) {
        let vectors = read_vectors(path);
        let (accept, refuse) = (accept_all(), answer_with(CardState::Refuse));
        let mut passed = 0;
        for v in vectors {
            let (req, rep) = (v.request.as_bytes(), v.reply.as_bytes());
            let got = check_staple_with(req, rep, &v.holder, Some(accept.as_ref()));
            assert_eq!(
                got.is_ok(),
                v.pass || v.members_only || card_level.contains(&v.name.as_str()),
                "{}: {got:?}",
                v.name
            );
            if let Ok(c) = got {
                passed += 1;
                if v.pass {
                    assert_eq!((c.nonce, c.anchor), (v.nonce, v.anchor), "{}", v.name);
                    assert_eq!(c.derivation, token, "{}", v.name);
                }
                assert!(
                    matches!(
                        check_staple(req, rep, &v.holder),
                        Err(CardCheckError::NoCardChecker)
                    ),
                    "{}: passed with no checker",
                    v.name
                );
                assert!(
                    matches!(
                        check_staple_with(req, rep, &v.holder, Some(refuse.as_ref())),
                        Err(CardCheckError::CardRefused { .. })
                    ),
                    "{}",
                    v.name
                );
            }
        }
        assert!(passed >= 1, "no vector reached the checker");
    }

    /// The vectors Go writes (testdata/staple/staples.json).
    #[test]
    fn agrees_with_the_go_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../go/store/testdata/staple/staples.json"
        );
        let vectors = read_vectors(path);
        assert!(vectors.len() >= 2);
        let accept = accept_all();
        for v in vectors {
            let got = check_staple_with(
                v.request.as_bytes(),
                v.reply.as_bytes(),
                &v.holder,
                Some(accept.as_ref()),
            );
            assert_eq!(
                got.is_ok(),
                v.pass || CARD_LEVEL.contains(&v.name.as_str()),
                "{}: {got:?}",
                v.name
            );
            if let Ok(c) = got {
                if v.pass {
                    assert_eq!((c.nonce, c.anchor), (v.nonce, v.anchor), "{}", v.name);
                }
                if c.derivation == DERIVATION_STANDARD_HISTORY {
                    assert!(
                        matches!(
                            check_staple(v.request.as_bytes(), v.reply.as_bytes(), &v.holder),
                            Err(CardCheckError::NoCardChecker)
                        ),
                        "{}: passed with no checker",
                        v.name
                    );
                    let refuse = answer_with(CardState::Refuse);
                    assert!(
                        matches!(
                            check_staple_with(
                                v.request.as_bytes(),
                                v.reply.as_bytes(),
                                &v.holder,
                                Some(refuse.as_ref())
                            ),
                            Err(CardCheckError::CardRefused { .. })
                        ),
                        "{}",
                        v.name
                    );
                } else {
                    // A history card needs no checker and is checked by the store.
                    assert!(
                        check_staple(v.request.as_bytes(), v.reply.as_bytes(), &v.holder).is_ok()
                    );
                }
            }
        }
    }

    /// The `history_card/2` vectors Go writes (testdata/history-card-2): no
    /// checker is involved.
    #[test]
    fn agrees_with_the_go_history_card_2_vectors() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../go/store/testdata/history-card-2"
        );
        let vectors = read_vectors(&format!("{dir}/staples.json"));
        assert!(vectors.len() >= 10);
        for v in vectors {
            let got = check_staple(v.request.as_bytes(), v.reply.as_bytes(), &v.holder);
            assert_eq!(got.is_ok(), v.pass, "{}: {got:?}", v.name);
            if let Ok(c) = got {
                assert_eq!((c.nonce, c.anchor), (v.nonce, v.anchor), "{}", v.name);
            }
        }
    }

    /// The `standard_history/3` vectors Go writes (testdata/staple-3),
    /// among them a signed /3 card whose `window.months` is malformed: the
    /// store passes it to the host's checker, with no checker it is never
    /// success, and a checker that does not check it makes it not checked.
    #[test]
    fn agrees_with_the_go_standard_history_3_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../go/store/testdata/staple-3/staples.json"
        );
        assert!(read_vectors(path).len() >= 6);
        run_standard_vectors(path, DERIVATION_STANDARD_HISTORY_3, &CARD_LEVEL_3);
    }

    /// A checker is handed the requested token and the card's octets, and
    /// its answer decides: accept passes with its rows, refuse, not checked
    /// and an error are each their own error, and the malformed /3 card
    /// reaches the checker (which, answering not checked, leaves it so).
    #[test]
    fn a_checker_is_handed_the_token_and_the_card() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../go/store/testdata/staple-3/staples.json"
        );
        type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;
        let seen: Seen = Default::default();
        let log = seen.clone();
        let spy: Box<CardChecker> = Box::new(move |token, card| {
            log.lock().unwrap().push((token.to_owned(), card.to_vec()));
            Ok(CardVerdict {
                state: CardState::Accept,
                properties: vec![PropertyRow {
                    name: "form".into(),
                    status: "pass".into(),
                }],
            })
        });
        let not_checked = answer_with(CardState::NotChecked);
        let failing: Box<CardChecker> = Box::new(|_, _| Err("boom".into()));
        let vector = |name: &str| {
            read_vectors(path)
                .into_iter()
                .find(|v| v.name == name)
                .expect(name)
        };
        let good = vector("standard_history/3");
        let (req, rep) = (good.request.as_bytes(), good.reply.as_bytes());
        let got = check_staple_with(req, rep, &good.holder, Some(spy.as_ref())).unwrap();
        assert_eq!(got.properties.len(), 1);
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, DERIVATION_STANDARD_HISTORY_3);
            assert_eq!(seen[0].1, got.artifact);
        }
        assert_eq!(
            check_staple_with(req, rep, &good.holder, Some(not_checked.as_ref())),
            Err(CardCheckError::CardNotChecked {
                properties: vec![PropertyRow {
                    name: "form".into(),
                    status: "x".into()
                }]
            })
        );
        assert_eq!(
            check_staple_with(req, rep, &good.holder, Some(failing.as_ref())),
            Err(CardCheckError::CardCheckFailed("boom".into()))
        );
        // The signed /3 card with a malformed `window.months` is read by the
        // store (it is the checker's to judge) and never passes alone.
        let bad = vector("a /3 card with the card's members and a malformed value");
        let (req, rep) = (bad.request.as_bytes(), bad.reply.as_bytes());
        assert_eq!(
            check_staple(req, rep, &bad.holder),
            Err(CardCheckError::NoCardChecker)
        );
        let got = check_staple_with(req, rep, &bad.holder, Some(spy.as_ref())).unwrap();
        assert!(String::from_utf8_lossy(&got.artifact).contains(r#""months":"12""#));
        assert_eq!(
            check_staple_with(req, rep, &bad.holder, Some(not_checked.as_ref())),
            Err(CardCheckError::CardNotChecked {
                properties: vec![PropertyRow {
                    name: "form".into(),
                    status: "x".into()
                }]
            })
        );
        // The staple's own refusals come before the checker.
        let other = vector("another holder");
        assert!(matches!(
            check_staple_with(
                other.request.as_bytes(),
                other.reply.as_bytes(),
                &other.holder,
                Some(accept_all().as_ref())
            ),
            Err(CardCheckError::Staple(_))
        ));
    }
}
