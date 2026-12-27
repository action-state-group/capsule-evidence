// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"time"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/witness"
)

// witnessClaim checks every receipt in checkpoint.witnesses against the
// signed checkpoint statement (nil when it did not verify), under the keys
// of directory's row for the receipt's witness.
func witnessClaim(value map[string]interface{}, statement []byte, directory *witness.Directory) (aacbundle.ClaimResult, []map[string]any) {
	stated, _ := value["checkpoint"].(map[string]interface{})
	return ReceiptsClaim(stated["witnesses"], statement, directory)
}

// receiptsClaim is agent-action-capsule's witness.VerifyReceipts on one
// checkpoint's receipts, in this CLI's report shape. statement is the
// checkpoint's COSE statement, nil when it did not verify; trusted is the
// witness directory, nil when none was given (no witness is trusted). The claim, its findings (malformed
// entries first) and each receipt's status and reason are AAC's.
func ReceiptsClaim(entries interface{}, statement []byte, trusted *witness.Directory) (aacbundle.ClaimResult, []map[string]any) {
	var signed *witness.SignedCheckpoint
	if statement != nil {
		if parsed, err := witness.ParseSignedCheckpoint(statement); err == nil {
			signed = &parsed
		}
	}
	var directory witness.Directory
	if trusted != nil {
		directory = *trusted
	}
	status, findings, results := witness.VerifyReceipts(entries, signed, statement, directory)
	receipts := receiptEntries(results)
	return aacbundle.ClaimResult{Status: status, Findings: findings}, receipts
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
