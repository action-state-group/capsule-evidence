// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An inclusion proof names a leaf below the checkpoint's log_size (profile
// §6.2.1 step 13): a commitment holding a leaf past it proves nothing.
func TestAnInclusionIndexIsBelowTheLogSize(t *testing.T) {
	entry := sha256.Sum256([]byte("a record"))
	proof, err := evidencerequest.EncodeCBOR([]any{uint64(7), []any{}})
	require.NoError(t, err)
	cp := signedCheckpoint{commitment: [][]byte{evidencerequest.CLLLeafValue(7, entry[:])}}
	cp.TreeSize = 8
	require.NoError(t, checkAnswerInclusion(cp, entry[:], proof))
	require.NoError(t, checkIncluded(cp, entry[:], proof))
	cp.TreeSize = 7
	assert.ErrorContains(t, checkAnswerInclusion(cp, entry[:], proof), "log_size")
	assert.Error(t, checkIncluded(cp, entry[:], proof))
}

// openIn opens f's book, whose log starts in format when it is new.
func (f *bookFixture) openIn(t *testing.T, format mmr.LeafFormat) *Book {
	t.Helper()
	config := f.config(t)
	key, err := checkpoint.NewEd25519Signer(seededKey(f.seed + 100))
	require.NoError(t, err)
	require.NoError(t, config.Substrate.(*CLLSubstrate).run(key, format, nil))
	book, err := Open(context.Background(), config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = book.Release() })
	return book
}

// One log has one format, set when it starts (profile P-75). A book on a log
// in the older one keeps working, checkpoints and Bundles included, and says
// that it answers no request under the profile: neither as a request that is
// malformed for another reason nor by listing the profile.
func TestABookOnAnOlderLog(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "older", 61)
	first := f.openIn(t, logFormatOlder)
	mustAppend(t, first, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
	_, err := first.Checkpoint(ctx)
	require.NoError(t, err)
	require.NoError(t, first.Release())

	book := f.open(t) // as this version opens any book
	record := mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
	_, err = book.Checkpoint(ctx)
	require.NoError(t, err)
	format, err := book.commitments.(*CLLSubstrate).logFormat(ctx)
	require.NoError(t, err)
	require.Equal(t, logFormatOlder, format)

	bundle, err := book.Bundle(ctx, BundleRequest{Root: record.RecordID})
	require.NoError(t, err)
	verified, err := VerifyBundle(bundle.JSON)
	require.NoError(t, err)
	require.NoError(t, verified.FullyVerified())
	assert.NotContains(t, string(bundle.JSON), `"leaf"`)

	const why = "this book's log uses the older log format"
	for member, unnamed := range map[string]bool{"": true, `"profile":"evidence-interop/1",`: false, `"profile":"` + ProfileID + `",`: false} {
		octets := []byte(`{"coverage":{"min_freshness":1},` + member + `"subject":{"checkpoints":null}}`)
		refusal := mustRefusal(t, respondAs(t, book, Message{Octets: octets, MediaType: MediaTypeJSON}, ""), ReasonRequestMalformed)
		assert.Contains(t, refusal.Detail, why)
		assert.NotContains(t, refusal.Detail, "profiles supported")
		if unnamed {
			assert.Contains(t, refusal.Detail, "names no profile")
		} else {
			assert.NotContains(t, refusal.Detail, "names no profile")
		}
	}
	assert.Empty(t, manifestProfiles(t, book))

	assert.Equal(t, []string{ProfileID}, manifestProfiles(t, newFixture(t, "new", 62).open(t)))
}

func manifestProfiles(t *testing.T, book *Book) []string {
	t.Helper()
	data, err := book.Manifest(ManifestOptions{Bindings: []string{BindingHTTP}})
	require.NoError(t, err)
	var manifest struct {
		Profiles []string `json:"profiles"`
	}
	require.NoError(t, json.Unmarshal(data, &manifest))
	return manifest.Profiles
}
