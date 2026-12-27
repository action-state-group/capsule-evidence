// SPDX-License-Identifier: Apache-2.0

package bundlecheck_test

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// The modules a library user of this package builds in. An addition is a
// decision: a command, database or signing-service module does not belong here.
var allowed = []string{
	"github.com/action-state-group/agent-action-capsule/go",
	"github.com/action-state-group/capsule-evidence/capsulectl",
	"github.com/action-state-group/capsule-evidence/go",
	"github.com/action-state-group/checkpointed-local-log/go",
	"github.com/btcsuite/btcd/btcec/v2",
	"github.com/btcsuite/btcd/chainhash/v2",
	"github.com/datatrails/go-datatrails-merklelog/mmr",
	"github.com/decred/dcrd/crypto/blake256",
	"github.com/decred/dcrd/dcrec/secp256k1/v4",
	"github.com/fxamacker/cbor/v2",
	"github.com/santhosh-tekuri/jsonschema/v6",
	"github.com/veraison/go-cose",
	"github.com/x448/float16",
	"golang.org/x/text",
}

func TestDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if .Module}}{{.Module.Path}}{{end}}", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, module := range strings.Fields(string(out)) {
		if !slices.Contains(allowed, module) {
			t.Errorf("bundlecheck builds in %s, which is not on the allow list", module)
		}
	}
}
