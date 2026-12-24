// SPDX-License-Identifier: Apache-2.0

package artifact_test

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A store that would accept nothing, everything by mistake, or an unusable
// limit is refused when it is built.
func TestNewConfigRefuses(t *testing.T) {
	_, pub := testutil.Record(t, "config")
	keys := []ed25519.PublicKey{pub}
	for name, c := range map[string]struct {
		namespace string
		trusted   []ed25519.PublicKey
		opts      []artifact.Option
	}{
		"namespace with a space":    {namespace: "a b", trusted: keys},
		"namespace too long":        {namespace: strings.Repeat("a", 65), trusted: keys},
		"no trusted key":            {namespace: "ns"},
		"key of the wrong size":     {namespace: "ns", trusted: []ed25519.PublicKey{pub[:31]}},
		"nil option":                {namespace: "ns", trusted: keys, opts: []artifact.Option{nil}},
		"unknown admitted class":    {namespace: "ns", trusted: keys, opts: []artifact.Option{artifact.Admit("other")}},
		"zero record limit":         {namespace: "ns", trusted: keys, opts: []artifact.Option{artifact.MaxRecordBytes(0)}},
		"record limit over the cap": {namespace: "ns", trusted: keys, opts: []artifact.Option{artifact.MaxRecordBytes(artifact.MaxRecordBytesCeiling + 1)}},
	} {
		_, err := artifact.NewConfig(c.namespace, c.trusted, c.opts...)
		assert.ErrorIs(t, err, artifact.ErrInvalid, name)
	}
}

// Prepare admits what Put may store: an admitted class, within the size limit,
// that verifies.
func TestConfigPrepare(t *testing.T) {
	record, pub := testutil.Record(t, "prepare-config")
	config, err := artifact.NewConfig("ns", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	assert.Equal(t, "ns", config.Namespace())
	got, err := config.Prepare(record)
	require.NoError(t, err)
	assert.Equal(t, record.CapsuleID, got.CapsuleID)

	entry := record
	entry.Class = artifact.ClassEntry
	_, err = config.Prepare(entry)
	assert.ErrorIs(t, err, artifact.ErrUnsupported, "entry records are not admitted by default")

	small, err := artifact.NewConfig("ns", []ed25519.PublicKey{pub}, artifact.MaxRecordBytes(16))
	require.NoError(t, err)
	_, err = small.Prepare(record)
	assert.Error(t, err, "a record over the limit")

	_, other := testutil.Record(t, "prepare-other")
	untrusting, err := artifact.NewConfig("ns", []ed25519.PublicKey{other})
	require.NoError(t, err)
	_, err = untrusting.Prepare(record)
	assert.Error(t, err, "a signer the store does not trust")
}

// A record of an unsigned class must not carry signature material, and an entry
// carries no originals.
func TestVerifyRefusesMisshapenRecords(t *testing.T) {
	record, pub := testutil.Record(t, "misshapen")
	trusted := []ed25519.PublicKey{pub}
	admit := artifact.Admit(artifact.ClassEntry, artifact.ClassUnsignedCapsule)
	for name, change := range map[string]func(*artifact.Record){
		"unsigned capsule with an envelope": func(r *artifact.Record) { r.Class = artifact.ClassUnsignedCapsule },
		"entry with originals":              func(r *artifact.Record) { r.Class = artifact.ClassEntry; r.ProducerEnvelope = nil },
		"capsule id not a digest":           func(r *artifact.Record) { r.CapsuleID = "abc" },
		"artifact name with a slash": func(r *artifact.Record) {
			r.Artifacts = append([]artifact.Artifact(nil), r.Artifacts...)
			r.Artifacts[2].Name = "a/b"
		},
		"artifact named twice": func(r *artifact.Record) {
			r.Artifacts = append(append([]artifact.Artifact(nil), r.Artifacts...), r.Artifacts[2])
		},
	} {
		changed := record
		change(&changed)
		_, err := artifact.Verify(changed, trusted, admit)
		assert.ErrorIs(t, err, artifact.ErrInvalid, name)
	}
}
