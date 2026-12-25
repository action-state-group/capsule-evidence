// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The checkpoints ask is the form the member advertises to a stranger: the
// whole list, or checkpoint_range when that is the one it names.
func TestDoctorProbeAsksTheAdvertisedCheckpointForm(t *testing.T) {
	ctx := context.Background()
	for form, answers := range map[SubjectKind][]string{
		SubjectCheckpoints:     {string(SubjectCheckpoints), string(SubjectCheckpointRange), DerivationHistoryCard2},
		SubjectCheckpointRange: {string(SubjectCheckpointRange), DerivationHistoryCard2},
	} {
		cfg := newFixture(t, "form", 1).config(t)
		cfg.Responder = ResponderPolicy{Pack: hostPack(t, func(p *DisclosurePack) { p.Tiers.Stranger.Answers = slices.Clone(answers) })}
		book, err := Open(ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = book.Release() })
		// Several checkpoints, so the range's proof to the latest one is
		// not empty.
		for _, id := range []string{"1", "2", "3"} {
			mustAppend(t, book, observation("s", id))
			_, err = book.Checkpoint(ctx)
			require.NoError(t, err)
		}
		policy := DefaultSharePolicy()
		var asked []SubjectKind
		send := strangerTransport(book, policy)
		findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: func(ctx context.Context, request Message) (Message, error) {
			read := readRequest(request)
			if read.request.Derivation == "" {
				asked = append(asked, read.request.Subject.Kind)
				assert.Equal(t, [2]uint64{}, read.request.Subject.Range)
			}
			return send(ctx, request)
		}})
		require.NoError(t, err)
		assert.Equal(t, []SubjectKind{form}, asked)
		got := findingOf(t, findings, DoctorProbeCheckpoints)
		assert.Equal(t, DoctorStateMatch, got.State, got.Detail)
		assert.Contains(t, got.Detail, string(form))

		// An answer to another request does not verify.
		var first Message
		findings, err = book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: func(ctx context.Context, request Message) (Message, error) {
			if first.Octets == nil {
				reply, err := send(ctx, request)
				first = reply
				reply.Octets = bytes.Replace(reply.Octets, []byte("a"), []byte("b"), 1)
				return reply, err
			}
			return send(ctx, request)
		}})
		require.NoError(t, err)
		assert.Equal(t, DoctorStateMismatch, findingOf(t, findings, DoctorProbeCheckpoints).State)
	}
}
