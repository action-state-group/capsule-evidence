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
		reason    string
	}{
		"namespace with a space":    {reason: "namespace", namespace: "a b", trusted: keys},
		"namespace too long":        {reason: "namespace", namespace: strings.Repeat("a", 65), trusted: keys},
		"no trusted key":            {reason: "no trusted keys", namespace: "ns"},
		"key of the wrong size":     {reason: "public key size", namespace: "ns", trusted: []ed25519.PublicKey{pub[:31]}},
		"nil option":                {reason: "nil option", namespace: "ns", trusted: keys, opts: []artifact.Option{nil}},
		"unknown admitted class":    {reason: "unknown record class", namespace: "ns", trusted: keys, opts: []artifact.Option{artifact.Admit("other")}},
		"zero record limit":         {reason: "max record bytes", namespace: "ns", trusted: keys, opts: []artifact.Option{artifact.MaxRecordBytes(0)}},
		"record limit over the cap": {reason: "max record bytes", namespace: "ns", trusted: keys, opts: []artifact.Option{artifact.MaxRecordBytes(artifact.MaxRecordBytesCeiling + 1)}},
	} {
		_, err := artifact.NewConfig(c.namespace, c.trusted, c.opts...)
		assert.ErrorIs(t, err, artifact.ErrInvalid, name)
		assert.ErrorContains(t, err, c.reason, name)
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
	assert.ErrorContains(t, err, "exceeds 16 bytes", "a record over the limit")

	_, other := testutil.Record(t, "prepare-other")
	untrusting, err := artifact.NewConfig("ns", []ed25519.PublicKey{other})
	require.NoError(t, err)
	_, err = untrusting.Prepare(record)
	assert.ErrorContains(t, err, "signer", "a signer the store does not trust")
}

// A record of an unsigned class must not carry signature material, and an entry
// carries no originals.
func TestVerifyRefusesMisshapenRecords(t *testing.T) {
	record, pub := testutil.Record(t, "misshapen")
	trusted := []ed25519.PublicKey{pub}
	admit := artifact.Admit(artifact.ClassEntry, artifact.ClassUnsignedCapsule)
	entry := artifact.Record{CapsuleID: record.CapsuleID, Capsule: record.Capsule, Class: artifact.ClassEntry}
	_, err := artifact.Verify(entry, trusted, admit)
	require.NoError(t, err, "the entry the cases below change")
	for name, c := range map[string]struct {
		from   artifact.Record
		change func(*artifact.Record)
		reason string
	}{
		"unsigned capsule with an envelope": {record, func(r *artifact.Record) { r.Class = artifact.ClassUnsignedCapsule }, "no producer envelope"},
		"entry with originals":              {entry, func(r *artifact.Record) { r.Artifacts = record.Artifacts }, "entry records have no artifacts"},
		"capsule id not a digest":           {entry, func(r *artifact.Record) { r.CapsuleID = "abc" }, "capsule id"},
		"artifact name with a slash": {record, func(r *artifact.Record) {
			r.Artifacts = append([]artifact.Artifact(nil), r.Artifacts...)
			r.Artifacts[2].Name = "a/b"
		}, "artifact name"},
		"artifact named twice": {record, func(r *artifact.Record) {
			r.Artifacts = append(append([]artifact.Artifact(nil), r.Artifacts...), r.Artifacts[2])
		}, "duplicate artifact"},
	} {
		changed := c.from
		c.change(&changed)
		_, err := artifact.Verify(changed, trusted, admit)
		assert.ErrorIs(t, err, artifact.ErrInvalid, name)
		assert.ErrorContains(t, err, c.reason, name)
	}
}
