// SPDX-License-Identifier: Apache-2.0

package store

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"math/bits"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// A staple is a History card the holder attaches to its own message (a
// deal opening, an offer, a commitment), so a counterparty with no way to
// ask back can still read it (evidencebook#275, frame 4 "Stapled"; the
// cross-ecosystem admission design, "The stapled history").
//
// It is built from the evidence request's own objects, so it adds no wire
// member: the holder's request names the derivation, pins the coverage to
// the holder's newest checkpoint (the staple's as-of) and carries a fresh
// nonce; the holder's book answers it with the signed envelope it would
// give any requester. A reader detects a replayed staple by the nonce and
// the anchor against its own min_freshness. Where the staple sits, and the
// witness Receipts that travel beside a card (SH-4), are the carrier's.
//
// A staple never carries more than the standard card. A book builds only
// history_card/2 staples (over the checkpoints subject; Steven u539).
// CheckStaple also reads the history_card/1, standard_history/1 and
// standard_history/3 staples already issued. Every card is recipient-free, so
// its bytes are the ones every requester it is answered to gets.
type Staple struct {
	// Request is the holder's own request, as JSON.
	Request Message
	// Reply is the holder's signed envelope answering Request, as JSON.
	Reply Reply
}

// stapleSubjects is the cap on what CheckStaple reads: each derivation a
// staple may carry and the one subject it is answered over.
var stapleSubjects = map[string]SubjectKind{
	DerivationHistoryCard:      SubjectCheckpoints,
	DerivationHistoryCard2:     SubjectCheckpoints,
	DerivationStandardHistory:  SubjectFullHistory,
	DerivationStandardHistory3: SubjectFullHistory,
}

// Staple builds a history_card/2 staple as of the book's newest checkpoint
// (cut now if the book grew). Any other derivation is ErrInvalid: offer
// staples carry history_card/2 only (Steven u539), so the history_card/1 and
// standard_history/1 staples are no longer built (CheckStaple still reads
// them, and Respond still answers both). Whether to staple at all is the
// host's disclosure setting ("attach it when I buy or sell"); the book has no
// default.
//
// The card is public, so the staple grows no record, and the book's own
// request is not counted by its limiter.
func (b *Book) Staple(ctx context.Context, derivation string) (Staple, error) {
	if err := b.load(ctx); err != nil {
		return Staple{}, err
	}
	if derivation != DerivationHistoryCard2 {
		return Staple{}, fmt.Errorf("%w: a book staples %s, not %q", ErrInvalid, DerivationHistoryCard2, derivation)
	}
	if older, err := b.onOlderLog(ctx); err != nil {
		return Staple{}, err
	} else if older {
		return Staple{}, fmt.Errorf("%w: no %s to attach", ErrOlderLog, derivation)
	}
	checkpoint, err := b.Checkpoint(ctx)
	if err != nil {
		return Staple{}, err
	}
	request, _, err := newProfileRequest(EvidenceRequest{
		Subject: Subject{Kind: SubjectCheckpoints}, Derivation: derivation, Coverage: Coverage{ExpectedPin: anchorDigest(checkpoint)},
	})
	if err != nil {
		return Staple{}, err
	}
	// The share policy gates record-naming subjects only; a card is not one.
	// No ConductPacks: a card is counts only and carries no record field, so
	// it names no conduct pack or row (the pack list is a responder option).
	reply, _, err := b.respond(ctx, request, RespondOptions{Policy: DefaultSharePolicy()}, true)
	if err != nil {
		return Staple{}, err
	}
	if reply.Envelope == nil {
		reason := ""
		if reply.Refusal != nil {
			reason = reply.Refusal.Reason
		}
		return Staple{}, fmt.Errorf("%w: the book refused its own %s request (%s)", ErrInvalid, derivation, reason)
	}
	return Staple{Request: request, Reply: reply}, nil
}

// StandardCardDeals lists, in order and without repeats, the deals this
// book's standard_history/1 staples were attached for: the deals the
// standard card left the book for through a staple. No staple records a deal
// any more, so it reads only the evidence_request_answered records already
// sealed, and seals nothing. A deal absent from the list had a history card
// only, or was stapled by a release that records no deal; the list never
// guesses a deal's level.
func (b *Book) StandardCardDeals(ctx context.Context) ([]string, error) {
	if err := b.load(ctx); err != nil {
		return nil, err
	}
	records, err := b.Query(ctx, Filter{RecordType: RecordTypeRequestAnswered})
	if err != nil {
		return nil, err
	}
	var deals []string
	for _, r := range records {
		var st AnsweredStatement
		if err := json.Unmarshal(r.Header.Statement, &st); err != nil {
			return nil, fmt.Errorf("%w: record %s is not an answered-request statement: %v", ErrInvalid, r.RecordID, err)
		}
		if st.Deal != "" && st.Outcome == OutcomeArtifact && !slices.Contains(deals, st.Deal) {
			deals = append(deals, st.Deal)
		}
	}
	return deals, nil
}

// StapleCheck is what CheckStaple read from a staple that passed.
type StapleCheck struct {
	Derivation string
	// Anchor is the digest of the holder checkpoint the card is as of.
	Anchor string
	// Nonce is the holder's nonce, for the reader's replay check.
	Nonce    string
	IssuedAt string
	// Artifact is the card, in its canonical octets.
	Artifact []byte
	// Properties are the property rows a CardChecker accepted the card
	// with (CheckStapleWith); nil for a history card.
	Properties []PropertyRow
}

// CheckStaple checks that a staple is presented by holder (the lowercase
// hex Ed25519 key the reader names for its counterparty) and stays inside
// the cap: the envelope verifies under holder's key and answers this very
// request, the derivation is history_card/1 or history_card/2 over
// checkpoints or standard_history/1 or standard_history/3 over full_history, the anchor and profile are the
// ones the request named, and a history_card/1 artifact has the card's
// members and nothing else (historyCardForm) and its checkpoints form one
// chain (historyCardChain). A standard_history card needs a host's checker:
// CheckStaple has none, so it returns a *CardCheckError wrapping
// ErrNoCardChecker for one, never success (CheckStapleWith). It does not
// check the anchor's checkpoint, the card's own properties or the nonce's
// freshness: those are the reader's verifier and policy.
func CheckStaple(s Staple, holder string) (StapleCheck, error) {
	return checkStaple(s, holder, nil)
}

// CheckStapleWith is CheckStaple with the card's own check made by check, a
// host's CardChecker. Only an Accept passes:
// a refusal, a card not checked, a checker error, an unknown answer and a
// nil check each return a *CardCheckError (see ErrCardRefused,
// ErrCardNotChecked and ErrCardCheckFailed), never a StapleCheck. The
// checker's property rows come back in StapleCheck.Properties.
func CheckStapleWith(s Staple, holder string, check CardChecker) (StapleCheck, error) {
	return checkStaple(s, holder, check)
}

func checkStaple(s Staple, holder string, check CardChecker) (StapleCheck, error) {
	if s.Request.MediaType != MediaTypeJSON || s.Reply.MediaType != MediaTypeJSON {
		return StapleCheck{}, fmt.Errorf("%w: a staple's request and reply are JSON", ErrInvalid)
	}
	parsed := readRequest(s.Request)
	if parsed.reason != "" {
		// A staple issued under an earlier profile is not malformed: this
		// version has no check for it.
		if old := readRecordedRequest(s.Request); old.reason == "" && old.request.Profile != "" {
			return StapleCheck{}, &CardCheckError{Err: fmt.Errorf("%w: it was issued under %s and this version checks %s only; its holder can issue a new one", ErrCardNotChecked, old.request.Profile, ProfileID)}
		}
		return StapleCheck{}, fmt.Errorf("%w: a staple's request is malformed: %s", ErrInvalid, parsed.why)
	}
	req := parsed.request
	var passed []PropertyRow
	subject, ok := stapleSubjects[req.Derivation]
	if !ok || req.Subject.Kind != subject {
		return StapleCheck{}, fmt.Errorf("%w: a staple carries %s or %s over %s, or %s or %s over %s, not %q over %s", ErrInvalid,
			DerivationHistoryCard, DerivationHistoryCard2, SubjectCheckpoints, DerivationStandardHistory, DerivationStandardHistory3, SubjectFullHistory, req.Derivation, req.Subject.Kind)
	}
	if req.Coverage.ExpectedPin == "" || req.Nonce == "" {
		return StapleCheck{}, fmt.Errorf("%w: a staple's request pins its anchor and carries a nonce", ErrInvalid)
	}
	reply, err := ParseReply(s.Reply.Message)
	if err != nil {
		return StapleCheck{}, err
	}
	e := reply.Envelope
	if e == nil {
		return StapleCheck{}, fmt.Errorf("%w: a staple's reply is a refusal", ErrInvalid)
	}
	if err := e.Verify(); err != nil {
		return StapleCheck{}, err
	}
	switch {
	case e.Responder != holder:
		return StapleCheck{}, fmt.Errorf("%w: the staple is not presented by its holder", ErrInvalid)
	case e.RequestDigest != digestBytes(s.Request.Octets):
		return StapleCheck{}, fmt.Errorf("%w: the staple's envelope answers another request", ErrInvalid)
	case e.Derivation != req.Derivation || e.Subject.Kind != req.Subject.Kind:
		return StapleCheck{}, fmt.Errorf("%w: the staple's envelope signs another derivation or subject", ErrInvalid)
	case e.Anchor.Digest != req.Coverage.ExpectedPin:
		return StapleCheck{}, fmt.Errorf("%w: the staple's envelope is as of another anchor", ErrInvalid)
	case e.Profile != cmp.Or(req.Profile, ProfileID):
		// Verify leaves the profile to its caller (profile §3.3 step 5).
		return StapleCheck{}, fmt.Errorf("%w: the staple's envelope names another profile", ErrInvalid)
	}
	if req.Derivation == DerivationHistoryCard {
		if err := historyCardForm(e.Artifact, e.Anchor.Digest); err != nil {
			return StapleCheck{}, err
		}
		if err := historyCardChain(*e); err != nil {
			return StapleCheck{}, err
		}
	}
	if req.Derivation == DerivationHistoryCard2 {
		if _, err := checkHistoryCard2(e.Artifact, e.Anchor.Digest, ""); err != nil {
			return StapleCheck{}, err
		}
	}
	if req.Derivation == DerivationStandardHistory || req.Derivation == DerivationStandardHistory3 {
		rows, err := applyChecker(check, req.Derivation, e.Artifact)
		if err != nil {
			return StapleCheck{}, err
		}
		passed = rows
	}
	return StapleCheck{Derivation: req.Derivation, Anchor: e.Anchor.Digest, Nonce: req.Nonce, IssuedAt: e.IssuedAt, Artifact: e.Artifact, Properties: passed}, nil
}

type historyCard1Wire struct {
	Anchor         jsontext.Value `json:"anchor"`
	Derivation     jsontext.Value `json:"derivation"`
	EvidenceStream jsontext.Value `json:"evidence_stream"`
	History        jsontext.Value `json:"history"`
	Subject        jsontext.Value `json:"subject"`
}

type historyCard1EntryWire struct {
	Checkpoint              jsontext.Value `json:"checkpoint"`
	ConsistencyFromPrevious jsontext.Value `json:"consistency_from_previous"`
}

type historyCardSubjectWire struct {
	Checkpoints jsontext.Value `json:"checkpoints"`
	FullHistory jsontext.Value `json:"full_history"`
}

// historyCardForm checks that a history_card/1 artifact (ER §8.1) has the
// card's members and nothing else: anchor, derivation, evidence_stream,
// history and subject, each history entry exactly a checkpoint and the
// consistency proof from the one before (null for the first), as lowercase
// hex, the last checkpoint being the anchor. It checks no signature or
// proof: historyCardChain does.
func historyCardForm(artifact []byte, anchor string) error {
	bad := func(why string) error { return fmt.Errorf("%w: the stapled history_card/1 %s", ErrInvalid, why) }
	if _, err := evidencerequest.DecodeJSON(artifact); err != nil || jsontext.Value(artifact).Kind() != '{' {
		return bad("is not a JSON object")
	}
	if !jsKeysExactly(artifact, "anchor", "derivation", "evidence_stream", "history", "subject") {
		return bad("has members other than the card's")
	}
	var card historyCard1Wire
	if err := jsonv2.Unmarshal(artifact, &card); err != nil {
		return bad("is not a JSON object")
	}
	derivation, _ := jsString(card.Derivation)
	cardAnchor, _ := jsString(card.Anchor)
	stream, _ := jsString(card.EvidenceStream)
	var subject historyCardSubjectWire
	subjectOK := jsKeysExactly(card.Subject, "checkpoints") && jsonv2.Unmarshal(card.Subject, &subject) == nil && subject.Checkpoints.Kind() == 'n'
	if derivation != DerivationHistoryCard || cardAnchor != anchor || stream == "" || !subjectOK {
		return bad("does not name its derivation, anchor, stream and subject")
	}
	var history []jsontext.Value
	if card.History.Kind() != '[' || jsonv2.Unmarshal(card.History, &history) != nil || len(history) == 0 {
		return bad("has no history")
	}
	for i, item := range history {
		if !jsKeysExactly(item, "checkpoint", "consistency_from_previous") {
			return bad(fmt.Sprintf("entry %d has members other than a checkpoint and its consistency proof", i))
		}
		var entry historyCard1EntryWire
		if err := jsonv2.Unmarshal(item, &entry); err != nil {
			return bad(fmt.Sprintf("entry %d has members other than a checkpoint and its consistency proof", i))
		}
		checkpoint, _ := jsString(entry.Checkpoint)
		proof, isText := jsString(entry.ConsistencyFromPrevious)
		if !lowerHex(checkpoint) || (i == 0) != (entry.ConsistencyFromPrevious.Kind() == 'n') || (i > 0 && (!isText || !lowerHex(proof))) {
			return bad(fmt.Sprintf("entry %d is not a hex checkpoint with its consistency proof", i))
		}
		if i == len(history)-1 {
			raw, _ := hex.DecodeString(checkpoint)
			if digestBytes(raw) != anchor {
				return bad("does not end at its anchor")
			}
		}
	}
	return nil
}

// historyCardChain checks that a history_card/1 artifact's checkpoints form
// one chain: every checkpoint signed under the key of the first, one log,
// each entry's signed prev_size and prev_root the one before's size and root,
// each consistency proof reaching the next commitment (verifyCheckpointChain).
// The checkpoint key is the reader's to judge, so the first checkpoint's names
// it; the form is already checked.
func historyCardChain(e Envelope) error {
	var card struct {
		History []struct {
			Checkpoint string `json:"checkpoint"`
		} `json:"history"`
	}
	if err := json.Unmarshal(e.Artifact, &card); err != nil || len(card.History) == 0 {
		return fmt.Errorf("%w: the stapled history_card/1 has no history", ErrInvalid)
	}
	first, err := hex.DecodeString(card.History[0].Checkpoint)
	if err != nil {
		return fmt.Errorf("%w: the stapled history_card/1's first checkpoint is not hex", ErrInvalid)
	}
	cp, err := checkpointFromStatement(first)
	if err != nil {
		return fmt.Errorf("%w: the stapled history_card/1's first checkpoint: %v", ErrInvalid, err)
	}
	if _, err := verifyCheckpointChain(e, cp.KeyID); err != nil {
		return fmt.Errorf("the stapled history_card/1's checkpoints are not one chain: %w", err)
	}
	return nil
}

// jsKeysExactly reports whether raw is a JSON object with exactly the members
// names (each once, no others).
func jsKeysExactly(raw jsontext.Value, names ...string) bool {
	var mask uint64
	ok := walkJSONObject(raw, func(name string, _ jsontext.Value) bool {
		idx := slices.Index(names, name)
		if idx < 0 || mask&(1<<idx) != 0 {
			return false
		}
		mask |= 1 << idx
		return true
	})
	return ok && bits.OnesCount64(mask) == len(names)
}

// lowerHex reports whether s is non-empty lowercase hex of whole octets.
func lowerHex(s string) bool {
	if s == "" || len(s)%2 != 0 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
