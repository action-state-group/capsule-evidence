// SPDX-License-Identifier: Apache-2.0

package artifacttest

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RunStoredKeys checks, on every backend that serves Get, how a store opened with
// artifact.ResolveStoredKeys reads an ML-DSA record whose producer key it holds:
// a present stored key verifies; a purged one, with no key supplied, reports
// artifact.ErrKeyUnresolvable (which also matches artifact.ErrInvalid), and so
// does a purged one with only another signer's key supplied; a wrong stored key
// reports artifact.ErrInvalid only. It skips a backend without
// OpenWithOptions, and, on a backend without a shared backing, only the cases
// that need two stores over one backing.
func RunStoredKeys[B any](t *testing.T, h Harness[B]) {
	t.Helper()
	t.Run("stored_keys", func(t *testing.T) { runStoredKeys(t, h) })
}

func runStoredKeys[B any](t *testing.T, h Harness[B]) {
	t.Helper()
	if h.OpenWithOptions == nil {
		t.Skip("backend lacks record_classes")
	}
	// A second store over one backing needs shared or durable storage.
	reopens := h.SharedBacking || h.Durable
	ctx := context.Background()
	signer := mustMLDSA(t)
	other := mustMLDSA(t)
	payload := []byte(`{"question": "where next?", "n": 2}`)
	sealed, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{ActionID: "stored-key", ActionType: emit.ActionTypeFYI, Operator: "test-operator",
			Developer: "test-developer", Timestamp: time.Date(2026, 9, 8, 1, 2, 3, 0, time.UTC)},
		Payload: json.RawMessage(payload), AgentOutput: json.RawMessage(`{"next_action":"inspect logs"}`), Identity: signer,
	})
	require.NoError(t, err)
	record := artifact.Record{CapsuleID: sealed.CapsuleID, Capsule: sealed.Payload, ProducerEnvelope: sealed.Envelope,
		Artifacts: []artifact.Artifact{
			{Name: "payload", Binding: artifact.PayloadDigest, Content: payload, State: artifact.Present},
			{Name: "agent_output", Binding: artifact.AgentOutputDigest, Content: []byte(`{"next_action":"inspect logs"}`), State: artifact.Present},
		}}
	withKey := func(key []byte) artifact.Record {
		r := record
		r.Artifacts = append(append([]artifact.Artifact(nil), record.Artifacts...),
			artifact.Artifact{Name: "producer_public_key", Content: key, State: artifact.Present})
		return r
	}
	// open returns an initialised store over backing.
	open := func(backing B, opts ...artifact.Option) artifact.Store {
		store, err := h.OpenWithOptions(t, backing, "conformance", nil, opts...)
		require.NoError(t, err)
		if init, ok := store.(interface{ Init(context.Context) error }); ok {
			require.NoError(t, init.Init(ctx))
		}
		return store
	}

	t.Run("purged key", func(t *testing.T) {
		backing := h.NewBacking(t)
		good := withKey(signer.PublicKey())
		reader := open(backing, artifact.AnySigner(), artifact.ResolveStoredKeys())
		require.NoError(t, reader.Put(ctx, good))
		_, err := reader.Get(ctx, good.CapsuleID)
		require.NoError(t, err, "the stored key resolves the signature")

		require.NoError(t, reader.Purge(ctx, good.CapsuleID))
		_, err = reader.Get(ctx, good.CapsuleID)
		assert.ErrorIs(t, err, artifact.ErrKeyUnresolvable)
		assert.ErrorIs(t, err, artifact.ErrInvalid)
		if !reopens {
			return
		}
		// A caller's own key still resolves it.
		keyed := open(backing, artifact.TrustMLDSA(signer.PublicKey()), artifact.ResolveStoredKeys())
		_, err = keyed.Get(ctx, good.CapsuleID)
		require.NoError(t, err)
		// Another signer's key matches no kid: still could not check.
		wrong := open(backing, artifact.TrustMLDSA(other.PublicKey()), artifact.ResolveStoredKeys())
		_, err = wrong.Get(ctx, good.CapsuleID)
		assert.ErrorIs(t, err, artifact.ErrInvalid)
		assert.ErrorIs(t, err, artifact.ErrKeyUnresolvable)
	})

	// The same case through one store, so a backend that cannot reopen its
	// backing (memory) runs it too.
	t.Run("purged key, another signer's key supplied", func(t *testing.T) {
		good := withKey(signer.PublicKey())
		reader := open(h.NewBacking(t), artifact.AnySigner(), artifact.ResolveKeys(other.PublicKey()), artifact.ResolveStoredKeys())
		require.NoError(t, reader.Put(ctx, good))
		require.NoError(t, reader.Purge(ctx, good.CapsuleID))
		_, err := reader.Get(ctx, good.CapsuleID)
		assert.ErrorIs(t, err, artifact.ErrInvalid)
		assert.ErrorIs(t, err, artifact.ErrKeyUnresolvable)
	})

	t.Run("wrong stored key", func(t *testing.T) {
		if !reopens {
			t.Skip("needs a second store over the same backing")
		}
		backing := h.NewBacking(t)
		bad := withKey(other.PublicKey())
		// Without ResolveStoredKeys the stored key is an ordinary attachment.
		require.NoError(t, open(backing, artifact.TrustMLDSA(signer.PublicKey())).Put(ctx, bad))
		reader := open(backing, artifact.AnySigner(), artifact.ResolveStoredKeys())
		_, err := reader.Get(ctx, bad.CapsuleID)
		assert.ErrorIs(t, err, artifact.ErrInvalid)
		assert.NotErrorIs(t, err, artifact.ErrKeyUnresolvable)
	})
}

func mustMLDSA(t *testing.T) emit.SigningIdentity {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	id, err := emit.NewMLDSA65SigningIdentity(key)
	require.NoError(t, err)
	return id
}
