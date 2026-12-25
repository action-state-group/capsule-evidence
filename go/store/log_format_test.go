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
// malformed for another reason, nor by a manifest or a card.
func TestABookOnAnOlderLog(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "older", 61)
	first := f.openIn(t, logFormatOlder)
	mustAppend(t, first, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
	cp, err := first.Checkpoint(ctx)
	require.NoError(t, err)
	_, err = evidencerequest.DecodeCLLCheckpoint(cp.Statement)
	require.Error(t, err, "the claims are in the older form from the first checkpoint on")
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

	const why = "this book cannot answer evidence-interop/3: its log uses the older log format"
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
	findings, err := book.Doctor(ctx, DoctorOptions{Policy: DefaultSharePolicy()})
	require.NoError(t, err)
	views := 0
	for _, finding := range findings {
		if finding.Check == DoctorStrangerView || finding.Check == DoctorIdentifiedView {
			views++
			assert.Equal(t, "refusals only: "+olderLogDetail, finding.Detail)
		}
	}
	assert.Equal(t, 2, views)
	_, err = book.Manifest(ManifestOptions{Bindings: []string{BindingHTTP}, RequestURL: testRequestURL})
	require.ErrorIs(t, err, ErrOlderLog)
	_, err = book.Staple(ctx, DerivationHistoryCard2)
	require.ErrorIs(t, err, ErrOlderLog)
}

// A carriage of a book on an older log advertises nothing, and still carries
// the refusal that says why.
func TestCarriagesOfABookOnAnOlderLog(t *testing.T) {
	book := newFixture(t, "older", 63).openIn(t, logFormatOlder)
	mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
	_, err := book.Checkpoint(context.Background())
	require.NoError(t, err)
	request := Message{Octets: []byte(`{"coverage":{"min_freshness":1},"profile":"` + ProfileID + `","subject":{"checkpoints":null}}`), MediaType: MediaTypeJSON}

	server := mcpServer(t, book, DefaultSharePolicy())
	listed := mcpCall(t, server, "tools/list", map[string]any{"_meta": mcpMeta}, "")
	assert.Equal(t, []any{}, listed["result"].(map[string]any)["tools"])
	called := mcpCall(t, server, "tools/call", map[string]any{"name": MCPToolManifest, "_meta": mcpMeta}, "")
	assert.Contains(t, called["error"].(map[string]any)["message"], olderLogDetail)
	assert.Contains(t, mustRefusal(t, mcpReply(t, server, request, ""), ReasonRequestMalformed).Detail, olderLogDetail)

	agent, err := book.A2A(A2AOptions{Manifest: ManifestOptions{Bindings: a2aBindings}, Policy: DefaultSharePolicy(), Name: "n", URL: "https://example.test/a2a"})
	require.NoError(t, err)
	var card struct {
		Capabilities struct {
			Extensions []any `json:"extensions"`
		} `json:"capabilities"`
	}
	require.NoError(t, json.Unmarshal(agent.AgentCard(), &card))
	assert.Equal(t, []any{}, card.Capabilities.Extensions)
	assert.Contains(t, mustRefusal(t, a2aReply(t, agent, request, ""), ReasonRequestMalformed).Detail, olderLogDetail)
}

// A cadence log is read as older only when it is: not one that has no entry
// yet, whose first entry will be in the newer format, nor one that has.
func TestANewCadenceLogIsNotOlder(t *testing.T) {
	ctx := context.Background()
	fixture := newShelfFixture(t)
	shelf := fixture.open(t)
	c, _ := newCadence(t, shelf)
	empty, err := c.OnOlderLog(ctx)
	require.NoError(t, err)
	require.False(t, empty)
	book := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, book, observation("a", "one"))
	mustTick(t, c, tickTime)
	older, err := c.OnOlderLog(ctx)
	require.NoError(t, err)
	require.False(t, older)
	_, err = c.HistoryCard2(ctx, 0, 0)
	require.NoError(t, err)
}

// A cadence card is an answer under the profile, so a cadence whose log is
// older makes none.
func TestACadenceOnAnOlderLogMakesNoCard(t *testing.T) {
	ctx := context.Background()
	fixture := newShelfFixture(t)
	shelf := fixture.open(t)
	c, _ := newCadence(t, shelf)
	key, err := checkpoint.NewEd25519Signer(fixture.cfg.CheckpointKey)
	require.NoError(t, err)
	require.NoError(t, c.log.run(key, logFormatOlder, nil))
	book := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, book, observation("a", "one"))
	mustTick(t, c, tickTime)
	older, err := c.OnOlderLog(ctx)
	require.NoError(t, err)
	require.True(t, older)
	_, err = c.HistoryCard2(ctx, 0, 0)
	require.ErrorIs(t, err, ErrOlderLog)
	require.ErrorContains(t, err, "the cadence log")
}

// Under the profile a refusal's signature covers a policy_digest it carries
// (profile §6.3), so one added, dropped or replaced after signing fails.
func TestARefusalsPolicyDigestIsSigned(t *testing.T) {
	ctx := context.Background()
	responder, asker := newFixture(t, "responder", 64).open(t), newFixture(t, "asker", 65).open(t)
	keys := ResponderKeys{Signer: KeyID(responder.signer), Checkpoint: KeyID(responder.signer)}
	digest, other := digestBytes([]byte("policy")), digestBytes([]byte("another"))
	for name, tc := range map[string]struct {
		signed, sent string
		ok           bool
	}{"none": {"", "", true}, "signed": {digest, digest, true}, "added": {"", digest, false}, "dropped": {digest, "", false}, "replaced": {digest, other, false}} {
		t.Run(name, func(t *testing.T) {
			sent, err := asker.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Coverage: fresh()}, "x")
			require.NoError(t, err)
			refusal, err := Refusal{RequestDigest: sent.Digest, Reason: ReasonPolicyDeclined, IssuedAt: "2026-12-23T00:00:00Z",
				KeyID: keys.Signer, PolicyDigest: tc.signed}.SignUnder(ctx, responder.signer, ProfileID)
			require.NoError(t, err)
			refusal.PolicyDigest = tc.sent
			reply, err := evidencerequest.EncodeReply(MediaTypeJSON, nil, &refusal)
			require.NoError(t, err)
			_, err = asker.RecordResponse(ctx, sent.RecordID, reply.Message, keys)
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrInvalid)
			}
		})
	}
}

// A nonce is read by its exact member name, whatever an extension member
// spells almost like it holds.
func TestARecordedNonceIsReadByItsExactName(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "asker", 66).open(t)
	sent := []byte(`{"Nonce":1,"coverage":{"min_freshness":1},"nonce":"used","profile":"` + ProfileID + `","subject":{"checkpoints":null}}`)
	_, err := book.recordRequest(ctx, RequestStatement{Request: sent}, "used")
	require.NoError(t, err)
	_, err = book.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Coverage: fresh(), Nonce: "used"}, "x")
	require.ErrorContains(t, err, "nonce already used")
}
