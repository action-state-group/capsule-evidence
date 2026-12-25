// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A jsonl profile cannot take --log-id alone: the message a reader follows
// must carry --log cll too, or the suggested command fails (issue 882, item 3).
func TestMissingLogIDReasonNamesTheWholeCommandForAJSONLProfile(t *testing.T) {
	jsonl := missingLogIDReason(Profile{Name: "demo", Type: "jsonl"})
	assert.Contains(t, jsonl, "`capsulectl profile update --profile demo --log-id NAME --log cll`")
	sqlite := missingLogIDReason(Profile{Name: "demo", Type: "sqlite"})
	assert.Contains(t, sqlite, "`capsulectl profile update --profile demo --log-id NAME`")
	assert.NotContains(t, sqlite, "--log cll")
}

// Cutting a checkpoint without a checkpoint signing key names the flag to set,
// not a malformed secret (issue 882 reader run).
func TestCheckpointKeyWithoutOneNamesTheFlag(t *testing.T) {
	_, err := checkpointKey(Profile{Name: "demo"})
	assert.ErrorContains(t, err, "--checkpoint-signing-key-file")
	assert.ErrorContains(t, err, "--checkpoint-trusted-key")
}

func TestCheckpointKeyRefusesAWriteTheProfileCannotMakeBeforeAskingForAKey(t *testing.T) {
	_, err := checkpointKey(Profile{Name: "demo", ReadOnly: true})
	assert.ErrorIs(t, err, ErrReadOnlyCLL)
}

func TestTrustedKeysErrorNamesBothKeyKindsAndTheReplace(t *testing.T) {
	// the message text lives with the check in storage.go; the ML-DSA test asserts the prefix.
	assert.Contains(t, trustedKeysHint("demo"), "--trusted-cose-key")
	assert.Contains(t, trustedKeysHint("demo"), "replaces")
}
