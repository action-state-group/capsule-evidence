// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The shared standard_history/3 staple vectors (evidencebook#579), read by
// the Go, Rust and Python checkers: a staple of the same form as
// testdata/staple/staples.json carrying a /3 card, and ones broken in a way
// every checker refuses. A Book builds no /3 card (the host counts it from a
// shelf), so the vectors are a /1 staple's holder re-signing a /3 request and
// card. EB_WRITE_STAPLE_VECTORS=1 writes them anew, for an intended change
// only: a staple carries a fresh nonce.
const standardHistory3StaplesPath = "testdata/staple-3/staples.json"

// What a store itself refuses of a vector is the staple's holder, request,
// anchor, nonce and signature; what a card says is the host's checker's
// (the form of a /3 card is checked by evidencebook, which owns it). The
// vectors broken only in their card are marked here: the store passes them
// to a checker that accepts, and they are refused by one that refuses.
var standardHistory3CardLevelVectors = map[string]bool{
	"a /1 card under a /3 request":                                  true,
	"a /3 card under a /1 request, as a reader of /1 only reads it": true,
	"a card with more than the /3 card":                             true,
	"a card without its coverage start":                             true,
	"a /3 card with the card's members and a malformed value":       true,
	"a card that names /1":                                          true,
}

func TestStandardHistory3StapleVectors(t *testing.T) {
	if os.Getenv("EB_WRITE_STAPLE_VECTORS") == "1" {
		writeStandardHistory3Vectors(t)
	}
	var staples []stapleVector
	readJSONFile(t, standardHistory3StaplesPath, &staples)
	require.GreaterOrEqual(t, len(staples), 6)
	refuse := func(string, []byte) (CardVerdict, error) { return CardVerdict{State: CardRefuse}, nil }
	for _, v := range staples {
		staple := Staple{Request: Message{Octets: []byte(v.Request), MediaType: MediaTypeJSON},
			Reply: Reply{Message: Message{Octets: []byte(v.Reply), MediaType: MediaTypeJSON}}}
		// No checker: a standard_history card never passes the store alone.
		_, err := CheckStaple(staple, v.Holder)
		assert.Error(t, err, "%s: passed with no checker", v.Name)
		got, err := CheckStapleWith(staple, v.Holder, acceptAll)
		assert.Equal(t, v.Pass || standardHistory3CardLevelVectors[v.Name], err == nil, "%s: %v", v.Name, err)
		if err == nil {
			if v.Pass {
				assert.Equal(t, v.Nonce, got.Nonce, v.Name)
				assert.Equal(t, v.Anchor, got.Anchor, v.Name)
				assert.Equal(t, DerivationStandardHistory3, got.Derivation, v.Name)
			}
			_, err = CheckStapleWith(staple, v.Holder, refuse)
			assert.ErrorIs(t, err, ErrCardRefused, v.Name)
		}
	}
}

// A Book does not build a /3 staple: it holds no shelf facts.
func TestStapleBuildsNoStandardHistory3(t *testing.T) {
	book := standardHistoryBook(t, "person", nil, nil)
	_, err := legacyStaple(context.Background(), book, DerivationStandardHistory3)
	assert.ErrorIs(t, err, ErrInvalid)
}

// standardHistory3Card is a /3 card, in its JCS octets, over no deals, as the
// host that counts it makes it (fixed: the store only carries it).
func standardHistory3Card(t *testing.T, anchor string) []byte {
	t.Helper()
	card := strings.Replace(standardHistory3CardTemplate, strings.Repeat("b", 64), anchor, 1)
	require.NoError(t, strictJCSObject([]byte(card)))
	return []byte(card)
}

const standardHistory3CardTemplate = `{"anchor":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","bands":[],"class_missing":{"count":0,"of":0},"controller_class":"person_declared","coverage_start":"2026-02","derivation":"standard_history/3","disputes":{"raised":{"by_forum":{"auto":0,"external":0,"network":0,"of":0,"rail":0},"by_outcome":{"against":0,"for":0,"no_finding":0,"of":0,"open":0,"split":0,"withdrawn":0},"of":0},"received":{"by_forum":{"auto":0,"external":0,"network":0,"of":0,"rail":0},"by_outcome":{"against":0,"for":0,"no_finding":0,"of":0,"open":0,"split":0,"withdrawn":0},"of":0}},"happened":{"no_record":0,"of":0,"receipt_only":0,"stamped_by_both":0},"holder_kind":"person","in_window":{"counted":0,"not_counted":0,"of":0},"local_times":{"count":0,"of":0},"not_counted":{"no_witness_time":0,"of":0,"shop_preauth":0},"not_honoured":{"count":0,"of":0},"outcomes":{"did_not_hold":0,"held":0,"of":0,"undecided":0},"policy":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","remedied":{"count":0,"of":0},"roles":{"bought":0,"of":0,"provided":0},"since":"2026-01","unpriced":{"did_not_hold":0,"held":0,"of":0,"undecided":0},"window":{"months":12}}`

// A requester can ask for a /3 card and record the holder's signed answer,
// as it does for /1: the card's inclusion is not checked (IP P-13).
func TestStandardHistory3IsRecordedByTheRequester(t *testing.T) {
	ctx := context.Background()
	responder := standardHistoryBook(t, "person", nil, nil)
	pin := anchorPin(t, responder)
	requester := newFixture(t, "requester", 31).open(t)
	sent, err := requester.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Derivation: DerivationStandardHistory3, Coverage: Coverage{ExpectedPin: pin}}, "book-sh")
	require.NoError(t, err)
	// The responder serves no /3 itself, so the host that counted the card
	// signs it, here with the responder's key.
	asked := respondAs(t, responder, jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Derivation: DerivationStandardHistory, Coverage: Coverage{ExpectedPin: pin}}), "requester")
	card := standardHistory3Card(t, pin)
	reply := resigned(t, responder, asked, func(e *Envelope) {
		e.Derivation, e.RequestDigest = DerivationStandardHistory3, digestBytes(sent.Message().Octets)
		e.Artifact, e.ArtifactDigest = card, digestBytes(card)
	})
	recorded, err := requester.RecordResponse(ctx, sent.RecordID, reply.Message, responderKeys(responder, 9))
	require.NoError(t, err)
	statement := string(recorded.Header.Statement)
	assert.Contains(t, statement, `"not_checked":["anchor_inclusion"]`)
	assert.Contains(t, statement, `"outcome":"artifact"`)
}

func writeStandardHistory3Vectors(t *testing.T) {
	ctx := context.Background()
	book := vectorCardBook(t)
	holder := KeyID(book.signer)
	base, err := legacyStaple(ctx, book, DerivationStandardHistory)
	require.NoError(t, err)
	got, err := CheckStapleWith(base, holder, acceptAll)
	require.NoError(t, err)
	request := func(derivation, nonce string) Message {
		return jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Derivation: derivation,
			Coverage: Coverage{ExpectedPin: got.Anchor}, Nonce: nonce, Profile: ProfileID})
	}
	derived := standardHistory3Card(t, got.Anchor)
	// The staple's reply: the holder signs the /3 request's digest and card.
	sign := func(req Message, derivation string, artifact []byte) Reply {
		return resigned(t, book, base.Reply, func(e *Envelope) {
			e.Derivation, e.RequestDigest = derivation, digestBytes(req.Octets)
			e.Artifact, e.ArtifactDigest = artifact, digestBytes(artifact)
		})
	}
	req3 := request(DerivationStandardHistory3, got.Nonce)
	good := sign(req3, DerivationStandardHistory3, derived)
	vector := func(name string, req Message, reply Reply, who string, pass bool) stapleVector {
		v := stapleVector{Name: name, Holder: who, Request: string(req.Octets), Reply: string(reply.Octets), Pass: pass}
		if pass {
			v.Nonce, v.Anchor = got.Nonce, got.Anchor
		}
		return v
	}
	broken := func(name string, edit func(map[string]any)) stapleVector {
		return vector(name, req3, widened(t, book, good, edit), holder, false)
	}
	other := standardHistoryBookSeed(t, 33)
	badValue := []byte(strings.Replace(string(derived), `"window":{"months":12}`, `"window":{"months":"12"}`, 1))
	require.NotEqual(t, string(derived), string(badValue))
	membersOnly := vector("a /3 card with the card's members and a malformed value", req3, sign(req3, DerivationStandardHistory3, badValue), holder, false)
	membersOnly.MembersOnly, membersOnly.Nonce, membersOnly.Anchor = true, got.Nonce, got.Anchor
	vectors := []stapleVector{
		vector("standard_history/3", req3, good, holder, true),
		vector("another holder", req3, good, KeyID(other.signer), false),
		vector("a /1 card under a /3 request", req3, sign(req3, DerivationStandardHistory3, base.Reply.Envelope.Artifact), holder, false),
		vector("a /3 card under a /1 request, as a reader of /1 only reads it", base.Request, sign(base.Request, DerivationStandardHistory, derived), holder, false),
		vector("a reply to another derivation", req3, base.Reply, holder, false),
		vector("another request", request(DerivationStandardHistory3, flipped(got.Nonce)), good, holder, false),
		broken("a card with more than the /3 card", func(c map[string]any) { c["counterparties"] = []any{"carol"} }),
		broken("a card without its coverage start", func(c map[string]any) { delete(c, "coverage_start") }),
		membersOnly,
		broken("a card that names /1", func(c map[string]any) { c["derivation"] = DerivationStandardHistory }),
	}
	require.NoError(t, os.MkdirAll("testdata/staple-3", 0o755))
	writeJSONFile(t, standardHistory3StaplesPath, vectors)
}
