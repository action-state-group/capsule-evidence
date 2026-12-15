// SPDX-License-Identifier: Apache-2.0
package aacexport

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"

	"github.com/action-state-group/capsule-evidence/adapters/dapr/daprhistory"
	"github.com/action-state-group/capsule-evidence/adapters/dapr/internal/testfixture"
)

// buildValidHistory returns a signed history. A non-empty result is attached
// to the terminal event as the workflow's output.
func buildValidHistory(t *testing.T, instanceID, terminal, result string) ([]daprhistory.HistoryEvent, []daprhistory.HistorySignature, []daprhistory.CertEntry) {
	t.Helper()
	signer, err := testfixture.NewSignerCert(0, "example.org", "default", "order-agent")
	if err != nil {
		t.Fatalf("NewSignerCert: %v", err)
	}
	start := time.Date(2026, 7, 16, 12, 0, 0, 0, time.UTC)
	events := testfixture.SimpleHistory(instanceID, "BookVenue", start, terminal)
	if result != "" {
		events[len(events)-1].Attributes = map[string]string{ResultAttribute: result}
	}
	sigs, err := testfixture.SignChain(events, []testfixture.Batch{{From: 0, To: uint64(len(events) - 1), Signer: signer}})
	if err != nil {
		t.Fatalf("SignChain: %v", err)
	}
	return events, sigs, []daprhistory.CertEntry{signer.CertEntry(false)}
}

// verifyFormat4 runs the capsule through emit.VerifyCapsule, the library's own
// Class 1 verifier, after a JSON round trip.
func verifyFormat4(t *testing.T, capsule map[string]interface{}) {
	t.Helper()
	data, err := json.Marshal(capsule)
	if err != nil {
		t.Fatalf("marshal capsule: %v", err)
	}
	if _, err := emit.VerifyCapsule(data); err != nil {
		t.Errorf("emit.VerifyCapsule: %v", err)
	}
}

func effectOf(t *testing.T, capsule map[string]interface{}) map[string]interface{} {
	t.Helper()
	effect, ok := capsule["effect"].(map[string]interface{})
	if !ok {
		t.Fatalf("effect = %v, want an object", capsule["effect"])
	}
	return effect
}

func TestFromSignedHistory_CompletedWithResultIsConfirmed(t *testing.T) {
	const result = `{"booked":true,"seats":2}`
	events, sigs, certs := buildValidHistory(t, "wf-happy-1", daprhistory.EventExecutionCompleted, result)

	capsule, id1, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{})
	if err != nil {
		t.Fatalf("FromSignedHistory: %v", err)
	}
	if id1 == "" {
		t.Fatal("capsule_id is empty")
	}

	// capsule_id must be stable across repeated builds of the same input.
	_, id2, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{})
	if err != nil {
		t.Fatalf("FromSignedHistory (second call): %v", err)
	}
	if id1 != id2 {
		t.Errorf("capsule_id not stable: %q vs %q", id1, id2)
	}

	if capsule["format_version"] != emit.FormatVersion || capsule["spec_version"] != emit.SpecVersion {
		t.Errorf("profile = %v / %v, want format %s and %s", capsule["format_version"], capsule["spec_version"], emit.FormatVersion, emit.SpecVersion)
	}
	if capsule["action_id"] != "wf-happy-1" {
		t.Errorf("action_id = %v, want wf-happy-1", capsule["action_id"])
	}
	// A signed history records execution, not a decision: it carries no
	// disposition, so the honest action_type is "fyi".
	if capsule["action_type"] != "fyi" {
		t.Errorf("action_type = %v, want fyi", capsule["action_type"])
	}
	if _, present := capsule["disposition"]; present {
		t.Errorf("disposition present: a Dapr history carries no disposition; got %v", capsule["disposition"])
	}

	effect := effectOf(t, capsule)
	if effect["status"] != "confirmed" {
		t.Fatalf("effect.status = %v, want confirmed", effect["status"])
	}
	wantDigest, err := emit.DigestJSON(map[string]any{"booked": true, "seats": 2})
	if err != nil {
		t.Fatalf("DigestJSON: %v", err)
	}
	if effect["response_digest"] != wantDigest {
		t.Errorf("response_digest = %v, want the JSON digest of the result %s", effect["response_digest"], wantDigest)
	}

	// The chain head stays in dapr_workflow and is not the response digest.
	wf := capsule["dapr_workflow"].(map[string]interface{})
	head, _ := wf["chain_head_digest"].(string)
	if _, err := hex.DecodeString(head); err != nil || len(head) != 64 {
		t.Errorf("dapr_workflow.chain_head_digest = %q, want 64 hex characters", head)
	}
	if head == effect["response_digest"] {
		t.Error("response_digest equals the signature-chain head; it must be a digest of the result")
	}
	if wf["last_event_type"] != daprhistory.EventExecutionCompleted {
		t.Errorf("dapr_workflow.last_event_type = %v, want %s", wf["last_event_type"], daprhistory.EventExecutionCompleted)
	}

	verifyFormat4(t, capsule)
}

// A completed workflow whose history holds no result cannot be confirmed: the
// capsule has nothing to bind a response digest to, so it stays dispatched and
// still says the workflow completed.
func TestFromSignedHistory_CompletedWithoutResultIsDispatched(t *testing.T) {
	events, sigs, certs := buildValidHistory(t, "wf-noresult-1", daprhistory.EventExecutionCompleted, "")

	capsule, _, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{})
	if err != nil {
		t.Fatalf("FromSignedHistory: %v", err)
	}
	effect := effectOf(t, capsule)
	if effect["status"] != "dispatched" {
		t.Errorf("effect.status = %v, want dispatched", effect["status"])
	}
	if _, has := effect["response_digest"]; has {
		t.Error("response_digest must be absent when the history holds no result")
	}
	wf := capsule["dapr_workflow"].(map[string]interface{})
	if wf["last_event_type"] != daprhistory.EventExecutionCompleted {
		t.Errorf("dapr_workflow.last_event_type = %v, want %s so a reader sees the workflow completed", wf["last_event_type"], daprhistory.EventExecutionCompleted)
	}
	verifyFormat4(t, capsule)
}

func TestFromSignedHistory_RefusesOnBrokenChain(t *testing.T) {
	events, sigs, certs := buildValidHistory(t, "wf-broken-1", daprhistory.EventExecutionCompleted, `{"ok":true}`)

	tampered := append([]daprhistory.HistoryEvent(nil), events...)
	tampered[1].Attributes = map[string]string{"activity": "charge_card", "amount": "999999"}

	capsule, _, err := FromSignedHistory(tampered, sigs, certs, daprhistory.VerifyOptions{}, Config{})
	if err == nil {
		t.Fatal("FromSignedHistory: expected an error for a tampered/broken chain, got nil")
	}
	if capsule != nil {
		t.Errorf("a refused export returned a capsule: %v", capsule)
	}
}

func TestFromSignedHistory_InProgressWorkflowStaysDispatched(t *testing.T) {
	// No terminal event yet: the workflow is still running.
	events, sigs, certs := buildValidHistory(t, "wf-running-1", "", "")

	capsule, _, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{})
	if err != nil {
		t.Fatalf("FromSignedHistory: %v", err)
	}
	effect := effectOf(t, capsule)
	if effect["status"] != "dispatched" {
		t.Errorf("effect.status = %v, want dispatched for an in-progress workflow", effect["status"])
	}
	if _, has := effect["response_digest"]; has {
		t.Error("response_digest must be absent for a non-confirmed effect")
	}
	verifyFormat4(t, capsule)
}

func TestFromSignedHistory_FailedAndTerminated(t *testing.T) {
	for _, terminal := range []string{daprhistory.EventExecutionFailed, daprhistory.EventExecutionTerminated} {
		events, sigs, certs := buildValidHistory(t, "wf-"+strings.ToLower(terminal), terminal, "")
		capsule, _, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{})
		if err != nil {
			t.Fatalf("%s: FromSignedHistory: %v", terminal, err)
		}
		if got := effectOf(t, capsule)["status"]; got != "failed" {
			t.Errorf("%s: effect.status = %v, want failed", terminal, got)
		}
		verifyFormat4(t, capsule)
	}
}

// A result that is not JSON must stop the export: guessing a digest of it
// would bind the capsule to something the workflow never returned.
func TestFromSignedHistory_RefusesResultThatIsNotJSON(t *testing.T) {
	for _, result := range []string{
		"not json",
		`{"a":1} {"b":2}`,
		`{"a":1}]`,
		`{"ratio":1.5}`,
		`{"a":1,"a":2}`,
		`{"a":"\ud800"}`,
	} {
		events, sigs, certs := buildValidHistory(t, "wf-badresult-1", daprhistory.EventExecutionCompleted, result)
		if capsule, _, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{}); err == nil {
			t.Errorf("result %q: expected a refusal, got capsule %v", result, capsule)
		}
	}
}

func TestFromSignedHistory_OperatorOverride(t *testing.T) {
	events, sigs, certs := buildValidHistory(t, "wf-override-1", daprhistory.EventExecutionCompleted, `{"ok":true}`)

	capsule, _, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{OperatorOverride: "tenant-42"})
	if err != nil {
		t.Fatalf("FromSignedHistory: %v", err)
	}
	if capsule["operator"] != "tenant-42" {
		t.Errorf("operator = %v, want tenant-42 (override)", capsule["operator"])
	}
}

func TestIrreversibilityClass(t *testing.T) {
	events, sigs, certs := buildValidHistory(t, "wf-class-1", daprhistory.EventExecutionCompleted, `{"ok":true}`)

	capsule, _, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{})
	if err != nil {
		t.Fatalf("FromSignedHistory: %v", err)
	}
	if got := effectOf(t, capsule)["irreversibility_class"]; got != string(DefaultIrreversibilityClass) {
		t.Errorf("irreversibility_class = %v, want the default %s", got, DefaultIrreversibilityClass)
	}

	capsule, _, err = FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{IrreversibilityClass: emit.IrreversibilityTwoWay})
	if err != nil {
		t.Fatalf("FromSignedHistory(override): %v", err)
	}
	if got := effectOf(t, capsule)["irreversibility_class"]; got != string(emit.IrreversibilityTwoWay) {
		t.Errorf("irreversibility_class = %v, want the override two_way", got)
	}
}

// "decide" needs a disposition, which a Dapr history does not carry, and an
// unknown action type is not valid either: both are refused by emit.Build.
func TestActionTypeOverride(t *testing.T) {
	events, sigs, certs := buildValidHistory(t, "wf-actiontype-1", daprhistory.EventExecutionCompleted, `{"ok":true}`)

	for _, actionType := range []emit.ActionType{emit.ActionTypeDecide, "maybe"} {
		if _, _, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{ActionType: actionType}); err == nil {
			t.Errorf("expected refusal for action_type %q, got nil error", actionType)
		}
	}
}

// VerifyChain sorts its own copy of the events, so a caller may hand them over
// in any order. The result must still come from the event with the highest
// index, not from the last element of the slice: here the activity event that
// also carries a "result" attribute is the last element.
func TestFromSignedHistory_EventsOutOfOrderUseTheLastEventByIndex(t *testing.T) {
	events, sigs, certs := buildValidHistory(t, "wf-order-1", daprhistory.EventExecutionCompleted, `{"booked":true}`)
	swapped := append([]daprhistory.HistoryEvent(nil), events...)
	n := len(swapped)
	swapped[n-1], swapped[n-2] = swapped[n-2], swapped[n-1]
	if swapped[n-1].EventType == daprhistory.EventExecutionCompleted {
		t.Fatal("test setup: the terminal event is still last in the slice")
	}

	capsule, _, err := FromSignedHistory(swapped, sigs, certs, daprhistory.VerifyOptions{}, Config{})
	if err != nil {
		t.Fatalf("FromSignedHistory(out of order): %v", err)
	}
	want, err := emit.DigestJSON(map[string]any{"booked": true})
	if err != nil {
		t.Fatalf("DigestJSON: %v", err)
	}
	if got := effectOf(t, capsule)["response_digest"]; got != want {
		t.Errorf("response_digest = %v, want the digest of the workflow result %s", got, want)
	}
	verifyFormat4(t, capsule)
}
