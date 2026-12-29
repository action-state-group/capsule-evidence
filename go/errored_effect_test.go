package emit_test

import (
	"strings"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
)

func TestErroredNeedsAnEffect(t *testing.T) {
	input := emit.Input{ActionID: "a", ActionType: emit.ActionTypeDecide, Operator: "o", Developer: "d",
		Timestamp:   time.Unix(0, 0).UTC(),
		Disposition: &emit.Disposition{Decision: "accept", Approver: "policy", VerdictClass: emit.VerdictErrored}}
	if _, err := emit.Build(input); err == nil || !strings.Contains(err.Error(), "needs an effect") {
		t.Fatalf("Build without an effect: %v", err)
	}
	input.Effect = &emit.Effect{Type: "pay", Status: "dispatched", IrreversibilityClass: "reversible", EffectAttestation: "runtime_claimed"}
	built, err := emit.Build(input)
	if err != nil {
		t.Fatalf("Build with an effect: %v", err)
	}
	if result, err := emit.VerifyCapsule(built.JSON); err != nil || !result.OK {
		t.Fatalf("the record does not verify: %v", err)
	}
}
