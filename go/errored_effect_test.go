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

// Draft -07 5.5.2: an errored record derives effect_mode
// dispatched_unconfirmed. "planned" and "confirmed" do not.
func TestErroredEffectStatuses(t *testing.T) {
	build := func(effect emit.Effect) (emit.BuiltPayload, error) {
		return emit.Build(emit.Input{ActionID: "a", ActionType: emit.ActionTypeDecide, Operator: "o", Developer: "d",
			Timestamp:   time.Unix(0, 0).UTC(),
			Disposition: &emit.Disposition{Decision: "accept", Approver: "policy", VerdictClass: emit.VerdictErrored},
			Effect:      &effect})
	}
	for _, other := range []emit.Effect{
		{Type: "pay", Status: emit.EffectPlanned, IrreversibilityClass: "reversible"},
		{Type: "pay", Status: emit.EffectConfirmed, IrreversibilityClass: "reversible",
			EffectAttestation: "runtime_claimed", ResponseDigest: strings.Repeat("a", 64)},
	} {
		if _, err := build(other); err == nil || !strings.Contains(err.Error(), "needs an effect") {
			t.Fatalf("%s: %v", other.Status, err)
		}
	}
	for _, status := range []emit.EffectStatus{"dispatched", "failed", "reverted"} {
		effect := emit.Effect{Type: "pay", Status: status, IrreversibilityClass: "reversible", EffectAttestation: "runtime_claimed"}
		built, err := build(effect)
		if err != nil {
			t.Fatalf("%s: %v", status, err)
		}
		if result, err := emit.VerifyCapsule(built.JSON); err != nil || !result.OK {
			t.Fatalf("%s does not verify: %v", status, err)
		}
	}
}
