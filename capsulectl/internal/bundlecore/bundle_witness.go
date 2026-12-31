// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"slices"
	"time"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/witness"
)

// EarlierForm is agent-action-capsule's label for a claim that rests on a
// checkpoint in the draft -01 claims form, whose signature was verified.
const EarlierForm = "checkpoint_earlier_form"

// WitnessReceipt is one witness receipt in the core report shape.
// Field order matches the JSON keys of the core witness receipt entries.
type WitnessReceipt struct {
	Binding                string  `json:"binding"`
	KeyID                  *string `json:"key_id"`
	Reason                 string  `json:"reason"`
	RegistrationTime       *int64  `json:"registration_time"`
	RegistrationTimeReason *string `json:"registration_time_reason"`
	RegistrationTimeText   string  `json:"registration_time_text"`
	Status                 string  `json:"status"`
	TSURL                  string  `json:"ts_url"`
}

// NewWitnessReceipt converts an AAC witness receipt result into the report shape.
func NewWitnessReceipt(r witness.ReceiptResult) WitnessReceipt {
	return WitnessReceipt{
		Binding:                r.Binding,
		KeyID:                  r.KeyID,
		Reason:                 r.Reason,
		RegistrationTime:       r.RegistrationTime,
		RegistrationTimeReason: r.RegistrationTimeReason,
		RegistrationTimeText:   RegistrationTimeText(r),
		Status:                 r.Status,
		TSURL:                  r.TSURL,
	}
}

func trustedDirectory(directory *witness.Directory) witness.Directory {
	if directory == nil {
		return witness.Directory{}
	}
	return *directory
}

// witnessClaim formats witness.VerifyReceipts' results and, as in AAC's strict
// check, carries EarlierForm onto a passing claim over an earlier-form checkpoint.
func witnessClaim(checkpoint aacbundle.ClaimResult, statement []byte, status string, receiptFindings []string, results []witness.ReceiptResult) (aacbundle.ClaimResult, []WitnessReceipt, []map[string]any) {
	claim := aacbundle.ClaimResult{Status: status, Findings: receiptFindings}
	if statement != nil && claim.Status == witness.StatusPass && slices.Contains(checkpoint.Findings, EarlierForm) {
		claim.Findings = append(slices.Clone(claim.Findings), EarlierForm)
	}
	typed := make([]WitnessReceipt, len(results))
	for i, r := range results {
		typed[i] = NewWitnessReceipt(r)
	}
	return claim, typed, receiptEntries(results)
}

// ReceiptsClaim is receiptsClaim on a statement alone, in the current claims form.
func ReceiptsClaim(entries interface{}, statement []byte, trusted *witness.Directory) (aacbundle.ClaimResult, []map[string]any) {
	var signed *witness.SignedCheckpoint
	if statement != nil {
		if parsed, err := witness.ParseSignedCheckpoint(statement); err == nil {
			signed = &parsed
		}
	}
	return receiptsClaim(entries, signed, statement, trusted)
}

// receiptsClaim is agent-action-capsule's witness.VerifyReceipts on one
// checkpoint's receipts, in this CLI's report shape. statement is the
// checkpoint's COSE statement and signed its fields, both nil when it did not verify; trusted is the
// witness directory, nil when none was given (no witness is trusted). The claim, its findings (malformed
// entries first) and each receipt's status and reason are AAC's.
func receiptsClaim(entries interface{}, signed *witness.SignedCheckpoint, statement []byte, trusted *witness.Directory) (aacbundle.ClaimResult, []map[string]any) {
	status, findings, results := witness.VerifyReceipts(entries, signed, statement, trustedDirectory(trusted))
	return aacbundle.ClaimResult{Status: status, Findings: findings}, receiptEntries(results)
}

// registrationTimeText says in words what AAC's checked registration time of
// one receipt is. The time is the iat the witness signed into a passing
// receipt; nothing checks it against the current time or the checkpoint's
// timestamp, and no unsigned time stands in for it. A Rekor entry carries a
// signed integratedTime of its own, so a missing iat on one is not "no time".
func RegistrationTimeText(r witness.ReceiptResult) string {
	if r.RegistrationTime != nil {
		return "signed by the witness at " + time.Unix(*r.RegistrationTime, 0).UTC().Format(time.RFC3339)
	}
	reason := ""
	if r.RegistrationTimeReason != nil {
		reason = *r.RegistrationTimeReason
	}
	if reason == witness.ReasonBindingWithoutIat {
		return "Rekor entry: time not reported (" + reason + ")"
	}
	return "no signed time (" + reason + ")"
}

// receiptEntries is AAC's receipt results in this CLI's report shape.
func receiptEntries(results []witness.ReceiptResult) []map[string]any {
	receipts := make([]map[string]any, 0, len(results))
	for _, r := range results {
		receipts = append(receipts, map[string]any{
			"ts_url": r.TSURL, "binding": r.Binding, "status": r.Status, "reason": r.Reason,
			"key_id": r.KeyID, "registration_time": r.RegistrationTime, "registration_time_reason": r.RegistrationTimeReason,
			"registration_time_text": RegistrationTimeText(r),
		})
	}
	return receipts
}
