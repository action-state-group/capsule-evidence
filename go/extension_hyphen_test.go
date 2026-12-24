// SPDX-License-Identifier: Apache-2.0

package emit_test

import (
	"encoding/json"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
)

func hyphenInput() emit.Input {
	return emit.Input{
		ActionID: "operation-123.attempt-1", ActionType: emit.ActionTypeFYI,
		Operator: "example-operator", Developer: "example-developer",
		Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
}

func buildWithComputeMember(name string) (emit.BuiltPayload, error) {
	input := hyphenInput()
	input.Compute = &emit.ComputeAttestation{Runtime: "example"}
	input.ComputeMembers = []emit.Extension{{Name: name, Value: json.RawMessage(`{"rubric_version":"1"}`)}}
	return emit.Build(input)
}

// A hyphen is allowed between characters of a compute member name's segment
// (capsule-evidence#1188), as x-judgment-v1 has it.
func TestComputeMemberNameWithAHyphen(t *testing.T) {
	for _, name := range []string{"x-judgment-v1", "ext.agent-gateway.trace_context", "a-1"} {
		built, err := buildWithComputeMember(name)
		if err != nil {
			t.Errorf("Build %q: %v", name, err)
			continue
		}
		if result, err := emit.VerifyCapsule(built.JSON); err != nil || !result.OK {
			t.Errorf("VerifyCapsule %q: %v", name, err)
		}
	}
}

func TestComputeMemberNameStillRefused(t *testing.T) {
	for _, name := range []string{"-x", "x-", "x--y", "x-.y", "x.-y", "X-judgment", "x-Judgment", "1-x", "_x", "x..y", "x.", "", "x y", "x/y"} {
		if _, err := buildWithComputeMember(name); err == nil {
			t.Errorf("Build %q: accepted", name)
		}
	}
}

func TestExtensionNameStillTakesNoHyphen(t *testing.T) {
	input := hyphenInput()
	input.Extensions = []emit.Extension{{Name: "x-judgment-v1", Value: json.RawMessage(`1`)}}
	if _, err := emit.Build(input); err == nil {
		t.Error("a top-level extension with a hyphen was accepted")
	}
}
