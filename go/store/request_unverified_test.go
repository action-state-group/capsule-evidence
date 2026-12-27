// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type unverifiedCase struct {
	f         *bookFixture
	responder *Book
	requester *Book
	sent      SentRequest
}

func newUnverifiedCase(t *testing.T) unverifiedCase {
	t.Helper()
	responder, records := linkedBookOf(t, "requester")
	f := newFixture(t, "requester", 30)
	requester := f.open(t)
	mustAppend(t, responder, Entry{RecordType: "exchange", EpistemicType: ObservedEvent, CounterpartyRef: "requester"})
	sent, err := requester.Request(context.Background(), EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: records[2].RecordID}, Coverage: fresh()}, "book-a")
	require.NoError(t, err)
	return unverifiedCase{f: f, responder: responder, requester: requester, sent: sent}
}

// reply is the responder's genuine answer, and unverified the same answer
// judged under another responder's pinned key.
func (c unverifiedCase) reply(t *testing.T) Reply {
	return respondAs(t, c.responder, c.sent.Message(), "requester")
}

func (c unverifiedCase) record(t *testing.T, message Message, signer byte) (Record, error) {
	return c.requester.RecordResponse(context.Background(), c.sent.RecordID, message, responderKeys(c.responder, signer))
}

func (c unverifiedCase) timeOut(t *testing.T) (Record, error) {
	c.f.clock.t = c.f.clock.t.Add(time.Hour)
	return c.requester.RecordAbsence(context.Background(), c.sent.RecordID, c.f.clock.t.Add(-time.Minute), "")
}

func (c unverifiedCase) notes(t *testing.T) []UnverifiedReplyStatement {
	t.Helper()
	require.NoError(t, c.requester.load(context.Background()))
	var out []UnverifiedReplyStatement
	for _, r := range c.requester.log {
		if r.Header.RecordType == RecordTypeUnverifiedReply {
			var s UnverifiedReplyStatement
			require.NoError(t, json.Unmarshal(r.Header.Statement, &s))
			assert.Equal(t, []string{c.sent.RecordID}, r.Header.LinksTo(Cites))
			assert.Empty(t, r.Header.PayloadCommitments, "a note keeps no payload")
			out = append(out, s)
		}
	}
	return out
}

func jsonReply(text string) Message {
	return Message{Octets: []byte(text), MediaType: MediaTypeJSON}
}

// An unverified reply is noted once and leaves the request open: the real
// answer is still recorded.
func TestAnUnverifiedReplyIsNotedAndTheRealAnswerStillLands(t *testing.T) {
	c := newUnverifiedCase(t)
	forged := jsonReply(`{"reason":"no_records"}`)
	_, err := c.record(t, forged, 1)
	require.ErrorIs(t, err, ErrInvalid)
	// A repeat, and another unverified reply, add nothing.
	_, err = c.record(t, forged, 1)
	require.Error(t, err)
	_, err = c.record(t, jsonReply(`{"artifact_digest":"x"}`), 1)
	require.Error(t, err)
	assert.Equal(t, []UnverifiedReplyStatement{{RequestDigest: c.sent.Digest, ReplyDigest: digestBytes(forged.Octets), Sender: SenderUnknown}}, c.notes(t))

	recorded, err := c.record(t, c.reply(t).Message, 1)
	require.NoError(t, err)
	assert.Equal(t, RecordTypeResponse, recorded.Header.RecordType)
	_, err = c.timeOut(t)
	require.ErrorIs(t, err, ErrInvalid, "an answered request has no timeout")
}

// A noted request that times out closes as "a reply arrived but failed
// verification", never as an absence, and takes nothing after it.
func TestANotedRequestNeverClosesAsAbsent(t *testing.T) {
	c := newUnverifiedCase(t)
	// The genuine answer, judged under another pinned responder key.
	keys := responderKeys(c.responder, 1)
	keys.Signer = strings.Repeat("ab", 32)
	_, err := c.requester.RecordResponse(context.Background(), c.sent.RecordID, c.reply(t).Message, keys)
	require.Error(t, err)
	require.Len(t, c.notes(t), 1)
	closed, err := c.timeOut(t)
	require.NoError(t, err)
	assert.Equal(t, RecordTypeReplyUnverifiedClose, closed.Header.RecordType)
	var shape AbsenceRecord
	require.NoError(t, json.Unmarshal(closed.Header.Statement, &shape))
	assert.Equal(t, RecordTypeReplyUnverifiedClose, shape.Outcome)
	assert.Equal(t, c.sent.Digest, shape.RequestDigest)

	_, err = c.record(t, c.reply(t).Message, 1)
	require.ErrorContains(t, err, "already recorded")
	_, err = c.timeOut(t)
	require.ErrorContains(t, err, "already recorded")
	_, err = c.requester.ShowAbsence(context.Background(), closed.RecordID, c.f.id, nil)
	require.Error(t, err)
}

// Which replies are noted.
func TestWhichRefusedRepliesAreNoted(t *testing.T) {
	// The table every store's test reads.
	raw, err := os.ReadFile(filepath.Join("testdata", "unverified-reply.json"))
	require.NoError(t, err)
	var vectors struct {
		Cases []struct {
			Name, Kind, Binding, Hex, Prefix, Repeat, Suffix string
			Count                                            int
			Noted, Digest                                    bool
		}
	}
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.NotEmpty(t, vectors.Cases)
	for _, tc := range vectors.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			octets, err := hex.DecodeString(tc.Hex)
			require.NoError(t, err)
			octets = append(octets, tc.Prefix+strings.Repeat(tc.Repeat, tc.Count)+tc.Suffix...)
			message := Message{Octets: octets, MediaType: MediaTypeJSON}
			if tc.Binding == "cbor" {
				message.MediaType = MediaTypeCBOR
			}
			c := newUnverifiedCase(t)
			_, err = c.record(t, message, 1)
			require.Error(t, err)
			notes := c.notes(t)
			if !tc.Noted {
				require.Empty(t, notes)
				closed, err := c.timeOut(t)
				require.NoError(t, err)
				assert.Equal(t, RecordTypeAbsence, closed.Header.RecordType)
				return
			}
			require.Len(t, notes, 1)
			if tc.Digest {
				assert.Equal(t, digestBytes(message.Octets), notes[0].ReplyDigest)
			} else {
				assert.Empty(t, notes[0].ReplyDigest)
			}
		})
	}

	// A local error notes nothing.
	c := newUnverifiedCase(t)
	_, err = c.requester.RecordResponse(context.Background(), c.sent.RecordID, jsonReply(`{"reason":"x"}`), ResponderKeys{})
	require.Error(t, err)
	_, err = c.requester.RecordResponse(context.Background(), "unknown", jsonReply(`{"reason":"x"}`), responderKeys(c.responder, 1))
	require.Error(t, err)
	assert.Empty(t, c.notes(t))
}

// A note left pending by a substrate failure is committed before the timeout
// chooses its record, so the request never closes as absent.
func TestAPendingNoteStillKeepsTheRequestFromClosingAsAbsent(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "requester", 32)
	cfg := f.config(t)
	flaky := &flakySubstrate{Substrate: cfg.Substrate}
	cfg.Substrate = flaky
	requester, err := Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = requester.Release() })
	sent, err := requester.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: strings.Repeat("a", 64)}, Coverage: fresh()}, "book-a")
	require.NoError(t, err)
	c := unverifiedCase{f: f, requester: requester, sent: sent}
	keys := ResponderKeys{Signer: strings.Repeat("ab", 32), Checkpoint: strings.Repeat("ab", 32)}

	flaky.failures = 1
	_, err = requester.RecordResponse(ctx, sent.RecordID, jsonReply(`{"reason":"no_records"}`), keys)
	require.Error(t, err)
	closure, err := c.timeOut(t)
	require.NoError(t, err)
	assert.Equal(t, RecordTypeReplyUnverifiedClose, closure.Header.RecordType)
}

// A closing record left pending is committed before a later reply looks for an
// outcome, so a request never gets two.
func TestAReplyAfterAPendingCloseIsRefused(t *testing.T) {
	ctx := context.Background()
	responder, records := linkedBookOf(t, "requester")
	f := newFixture(t, "requester", 33)
	cfg := f.config(t)
	flaky := &flakySubstrate{Substrate: cfg.Substrate}
	cfg.Substrate = flaky
	requester, err := Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = requester.Release() })
	sent, err := requester.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: records[2].RecordID}, Coverage: fresh()}, "book-a")
	require.NoError(t, err)
	c := unverifiedCase{f: f, responder: responder, requester: requester, sent: sent}
	_, err = c.record(t, jsonReply(`{"reason":"no_records"}`), 1)
	require.Error(t, err)

	flaky.failures = 1
	_, err = c.timeOut(t)
	require.Error(t, err)
	_, err = c.record(t, c.reply(t).Message, 1)
	require.ErrorContains(t, err, "already recorded")
}
