// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// DeriveInput is what a registered CardDerivation derives a card from, all in
// plain values so a host needs no store type but Record: the anchor's wire
// pin (the SHA-256 of its signed statement, the digest a request pins) and
// its profile time, the profile time of the same snapshot's first checkpoint
// (the card's `since`, SH §5.1), and the servable records the anchor covers,
// in log order.
type DeriveInput struct {
	Anchor              string
	AnchorTime          string
	FirstCheckpointTime string
	Records             []Record
}

// CompareResult is what a CardDerivation's Compare reports of a card against
// the policy in force: Mismatch is empty when they agree, and Window and
// Counted are the window and counted deals the doctor report prints.
type CompareResult struct {
	Mismatch string
	Window   string
	Counted  int
}

// CardDerivation is a host's implementation of one card derivation token
// (Config.CardDerivations). The store keeps the gate, the anchor, the reply
// envelope and the seal; the host owns what the card means.
type CardDerivation struct {
	// Derive returns the card's bytes as of in. Respond calls it without the
	// book's lock, possibly for several requests at once, and its result
	// must depend on its arguments only, so the card does not depend on who
	// asks (ER §5). The host checks the card with its own checker before
	// returning it: the store checks only that the bytes are one JCS JSON
	// object, never what the card says. Only a trusted host registers.
	Derive func(ctx context.Context, in DeriveInput) ([]byte, error)
	// Compare is Doctor's check of a card Derive built against the
	// canonical bytes of the disclosure policy in force, or nil when the
	// log holds none. An error, or an empty CompareResult, is reported as
	// not checked, never as a match.
	Compare func(card, policy []byte) (CompareResult, error)
}

func (c CardDerivation) validate() error {
	if c.Derive == nil || c.Compare == nil {
		return fmt.Errorf("%w: a card derivation needs Derive and Compare", ErrInvalid)
	}
	return nil
}

// hasStandardHistory reports whether the book answers standard_history/1:
// through a registered CardDerivation.
func (b *Book) hasStandardHistory() bool {
	return b.cardDerivations[DerivationStandardHistory].Derive != nil
}

// deriveInput is what a host derives the card from: the anchor's wire pin
// and time, the first checkpoint's time and the detached servable records.
func deriveInput(view *bookView, anchor Checkpoint, leaves []uint64) DeriveInput {
	records := make([]Record, len(leaves))
	for i, leaf := range leaves {
		records[i] = view.log[leaf].detached()
	}
	return DeriveInput{
		Anchor:              anchorDigest(anchor),
		AnchorTime:          evidencerequest.ProfileTime(anchor.IssuedAt),
		FirstCheckpointTime: evidencerequest.ProfileTime(view.checkpoints[0].IssuedAt),
		Records:             records,
	}
}

// standardHistoryCard builds the standard_history/1 card as of anchor through
// the host's registration; the caller has checked the registration exists.
// The card is the whole artifact (SH §3) and carries no verification
// material: anchor_inclusion is NOT_CHECKED for a derivation (IP P-13).
func (b *Book) standardHistoryCard(ctx context.Context, view *bookView, anchor Checkpoint, leaves []uint64) (builtArtifact, error) {
	card, err := b.cardDerivations[DerivationStandardHistory].Derive(ctx, deriveInput(view, anchor, leaves))
	if err != nil {
		return builtArtifact{}, err
	}
	if err := strictJCSObject(card); err != nil {
		return builtArtifact{}, fmt.Errorf("%w: the registered standard history card is not one JCS JSON object: %v", ErrInvalid, err)
	}
	return builtArtifact{artifact: card}, nil
}

// strictJCSObject checks that octets are one JCS (canonical) JSON object.
func strictJCSObject(octets []byte) error {
	decoded, err := evidencerequest.DecodeJSON(octets)
	if err != nil {
		return err
	}
	if _, ok := decoded.(map[string]any); !ok {
		return errors.New("not a JSON object")
	}
	again, err := evidencerequest.EncodeJCS(decoded)
	if err != nil {
		return err
	}
	if string(again) != string(octets) {
		return errors.New("not in canonical (JCS) form")
	}
	return nil
}

// CardState is a CardChecker's answer about a card it was handed.
type CardState string

const (
	// CardAccept: the card was checked and passes. Only this passes a staple.
	CardAccept CardState = "accept"
	// CardRefuse: the card was checked and fails.
	CardRefuse CardState = "refuse"
	// CardNotChecked: the checker could not check the card (a form or
	// token it does not know); not a failure, and never a pass.
	CardNotChecked CardState = "not_checked"
)

// PropertyRow is one named result a checker reports, passed through by the
// store without reading its name.
type PropertyRow struct {
	Name   string
	Status string
}

// CardVerdict is a CardChecker's answer: a state and its property rows.
type CardVerdict struct {
	State      CardState
	Properties []PropertyRow
}

// CardChecker checks a card someone else made, given its derivation token
// and canonical octets (a copy, so the checker cannot alter the signed
// bytes). The error is for a checker that could not run.
type CardChecker func(token string, card []byte) (CardVerdict, error)

// ErrCardRefused marks a staple whose card the checker refused (it wraps
// ErrInvalid); ErrCardNotChecked one the checker did not check;
// ErrCardCheckFailed one whose checker returned an error;
// ErrCardAnswerNotOne one whose checker answered in no known state; and
// ErrNoCardChecker a CheckStapleWith with no checker. None is success.
var (
	ErrCardRefused      = fmt.Errorf("%w: the checker refused the stapled card", ErrInvalid)
	ErrCardNotChecked   = errors.New("the stapled card is not checked")
	ErrCardCheckFailed  = errors.New("the stapled card's checker failed")
	ErrNoCardChecker    = errors.New("the stapled card is not checked: no checker")
	ErrCardAnswerNotOne = errors.New("the stapled card's checker answered in no known state")
)

// CardCheckError is the error a CheckStapleWith returns for a card that
// did not pass its checker, carrying the checker's property rows. It
// unwraps to one of the Err values above.
type CardCheckError struct {
	Err        error
	Properties []PropertyRow
}

// Error returns the underlying check failure message.
func (e *CardCheckError) Error() string { return e.Err.Error() }

// Unwrap returns Err. When the checker fails, Err wraps ErrCardCheckFailed and
// includes the checker's own error as text only (%v), so errors.Is and errors.As
// cannot match the checker's error.
func (e *CardCheckError) Unwrap() error { return e.Err }

// applyChecker turns a checker's answer for a stapled card into success or a
// CardCheckError: only Accept passes, and a nil checker, an error or an
// unknown state never does.
func applyChecker(check CardChecker, token string, artifact []byte) ([]PropertyRow, error) {
	if check == nil {
		return nil, &CardCheckError{Err: ErrNoCardChecker}
	}
	verdict, err := check(token, append([]byte(nil), artifact...))
	if err != nil {
		return nil, &CardCheckError{Err: fmt.Errorf("%w: %v", ErrCardCheckFailed, err)}
	}
	switch verdict.State {
	case CardAccept:
		return verdict.Properties, nil
	case CardRefuse:
		return nil, &CardCheckError{Err: ErrCardRefused, Properties: verdict.Properties}
	case CardNotChecked:
		return nil, &CardCheckError{Err: ErrCardNotChecked, Properties: verdict.Properties}
	}
	return nil, &CardCheckError{Err: fmt.Errorf("%w: %q", ErrCardAnswerNotOne, verdict.State)}
}
