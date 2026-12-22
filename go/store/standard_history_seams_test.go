// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// registeredDerive is a host's CardDerivation over testCard. seen records
// what it was handed.
func registeredDerive(seen *[]DeriveInput) CardDerivation {
	return CardDerivation{
		Derive: func(_ context.Context, in DeriveInput) ([]byte, error) {
			if seen != nil {
				*seen = append(*seen, in)
			}
			return testCard("person", in)
		},
		Compare: func(card, policy []byte) (CompareResult, error) {
			return CompareResult{Window: "3 months", Counted: 2}, nil
		},
	}
}

func registeredBook(t *testing.T, reg CardDerivation) *Book {
	t.Helper()
	return standardHistoryBookWith(t, map[string]CardDerivation{DerivationStandardHistory: reg}, true, nil)
}

func TestRegisteredCardIsServedToSignedRequestersWithItsInput(t *testing.T) {
	var seen []DeriveInput
	registered := registeredBook(t, registeredDerive(&seen))
	_ = anchorPin(t, registered)
	mustAppend(t, registered, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
	// The observation above is the one after the first checkpoint.
	pin := anchorPin(t, registered)

	// A stranger is refused and the host is never called.
	mustRefusal(t, askStandardHistory(t, registered, "", "peers", pin), ReasonNotAuthorized)
	assert.Empty(t, seen)

	got := mustEnvelope(t, askStandardHistory(t, registered, "carol", "counterparties", pin))
	assert.Empty(t, got.Verification)
	want, err := testCard("person", seen[0])
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got.Artifact))

	require.Len(t, seen, 1)
	assert.Equal(t, pin, seen[0].Anchor)
	assert.NotEmpty(t, seen[0].AnchorTime)
	assert.NotEmpty(t, seen[0].FirstCheckpointTime)
	// The two times are the first and the anchoring checkpoint's own.
	cps, err := registered.Checkpoints(context.Background())
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(cps), 2)
	assert.Equal(t, evidencerequest.ProfileTime(cps[0].IssuedAt), seen[0].FirstCheckpointTime)
	assert.Equal(t, evidencerequest.ProfileTime(cps[len(cps)-1].IssuedAt), seen[0].AnchorTime)
	assert.NotEqual(t, seen[0].FirstCheckpointTime, seen[0].AnchorTime)
	kinds := map[string]int{}
	for _, r := range seen[0].Records {
		kinds[r.Header.RecordType]++
	}
	assert.Equal(t, 3, kinds["deal_terms"])
	assert.Equal(t, 2, kinds["observation"])

	// What the host is given does not depend on who asks or at what tier,
	// so every asker gets the same card.
	again := mustEnvelope(t, askStandardHistory(t, registered, "dave", "peers", pin))
	require.Len(t, seen, 2)
	assert.Equal(t, seen[0], seen[1])
	assert.Equal(t, string(got.Artifact), string(again.Artifact))

	listed, err := registered.listsStandardHistory(SharePolicy{})
	require.NoError(t, err)
	assert.True(t, listed)
}

func TestRegisteredCardRefusesNonCanonicalBytes(t *testing.T) {
	// A registration makes the book serve the token; bytes that are
	// not one JCS object are never sealed.
	for name, card := range map[string][]byte{
		"not json":       []byte("nope"),
		"an array":       []byte("[]"),
		"not canonical":  []byte(`{"b":1, "a":2}`),
		"trailing bytes": []byte(`{"a":1}x`),
	} {
		t.Run(name, func(t *testing.T) {
			book := registeredBook(t, CardDerivation{
				Derive:  func(context.Context, DeriveInput) ([]byte, error) { return card, nil },
				Compare: func([]byte, []byte) (CompareResult, error) { return CompareResult{Window: "x"}, nil },
			})
			assertNotSealed(t, book)
		})
	}
	book := registeredBook(t, CardDerivation{
		Derive:  func(context.Context, DeriveInput) ([]byte, error) { return nil, errors.New("host failed") },
		Compare: func([]byte, []byte) (CompareResult, error) { return CompareResult{Window: "x"}, nil },
	})
	assertNotSealed(t, book)
}

// assertNotSealed asks for the card and checks Respond returns an error and
// no answer: a bad card is never served.
func assertNotSealed(t *testing.T, book *Book) {
	t.Helper()
	before, berr := book.Checkpoint(context.Background())
	require.NoError(t, berr)
	pin := anchorDigest(before)
	reply, _, err := book.Respond(context.Background(), jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Derivation: DerivationStandardHistory, Coverage: Coverage{ExpectedPin: pin}}),
		RespondOptions{AuthenticatedRequester: "carol", Policy: policyWith("counterparties")})
	require.Error(t, err)
	assert.Nil(t, reply.Envelope)
	after, cerr := book.Checkpoint(context.Background())
	require.NoError(t, cerr)
	assert.Equal(t, before.Entries, after.Entries, "nothing is sealed for a card that is refused")
}

func TestCardDerivationsAreValidatedWhenTheBookOpens(t *testing.T) {
	valid := registeredDerive(nil)
	for name, regs := range map[string]map[string]CardDerivation{
		"no derive":     {DerivationStandardHistory: {Compare: valid.Compare}},
		"no compare":    {DerivationStandardHistory: {Derive: valid.Derive}},
		"unknown token": {DerivationStandardHistory3: valid},
	} {
		c := newFixture(t, "book-sh", 9).config(t)
		c.CardDerivations = regs
		_, err := Open(context.Background(), c)
		assert.ErrorIs(t, err, ErrInvalid, name)
	}
}

func TestDoctorChecksARegisteredCardThroughItsCompare(t *testing.T) {
	ctx := context.Background()
	policy := DefaultSharePolicy()
	probe := func(compare func(card, policy []byte) (CompareResult, error)) DoctorFinding {
		reg := registeredDerive(nil)
		reg.Compare = compare
		book := registeredBook(t, reg)
		anchorPin(t, book) // doctor builds at an existing checkpoint
		findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: strangerTransport(book, policy)})
		require.NoError(t, err)
		return findingOf(t, findings, DoctorProbeStandardCard)
	}
	// No policy in force: the host still answers, and the report matches.
	var gotPolicy []byte = []byte("unset")
	f := probe(func(card, policy []byte) (CompareResult, error) {
		gotPolicy = policy
		return CompareResult{Window: "3 months", Counted: 2}, nil
	})
	assert.Nil(t, gotPolicy)
	assert.Equal(t, DoctorStateMatch, f.State)
	assert.Contains(t, f.Detail, "window 3 months, 2 deals counted")
	book := registeredBook(t, registeredDerive(nil))
	anchorPin(t, book)
	served := mustEnvelope(t, askStandardHistory(t, book, "carol", "counterparties", anchorPin(t, book)))
	assert.Equal(t, string(served.Artifact), string(f.Card))

	f = probe(func([]byte, []byte) (CompareResult, error) { return CompareResult{Mismatch: "wrong policy"}, nil })
	assert.Equal(t, DoctorStateMismatch, f.State)
	assert.Equal(t, "wrong policy", f.Detail)

	f = probe(func([]byte, []byte) (CompareResult, error) { return CompareResult{}, errors.New("boom") })
	assert.Equal(t, DoctorStateNotChecked, f.State)
	assert.Contains(t, f.Detail, "boom")

	f = probe(func([]byte, []byte) (CompareResult, error) { return CompareResult{}, nil })
	assert.Equal(t, DoctorStateNotChecked, f.State)
}

func TestCheckStapleWithPassesOnlyWhatTheCheckerAccepts(t *testing.T) {
	book := standardHistoryBook(t, "person", nil, nil)
	holder := KeyID(book.signer)
	s, err := legacyStaple(context.Background(), book, DerivationStandardHistory)
	require.NoError(t, err)
	rows := []PropertyRow{{Name: "p", Status: "PASS"}}

	var seen []byte
	got, err := CheckStapleWith(s, holder, func(token string, card []byte) (CardVerdict, error) {
		assert.Equal(t, DerivationStandardHistory, token)
		seen = card
		card[0] = 'X' // a checker cannot alter the signed bytes
		return CardVerdict{State: CardAccept, Properties: rows}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, rows, got.Properties)
	assert.True(t, bytes.HasPrefix(got.Artifact, []byte("{")))
	assert.NotEmpty(t, seen)

	for name, tc := range map[string]struct {
		check CardChecker
		want  error
	}{
		"refuse": {func(string, []byte) (CardVerdict, error) {
			return CardVerdict{State: CardRefuse, Properties: rows}, nil
		}, ErrCardRefused},
		"not checked": {func(string, []byte) (CardVerdict, error) { return CardVerdict{State: CardNotChecked}, nil }, ErrCardNotChecked},
		"error":       {func(string, []byte) (CardVerdict, error) { return CardVerdict{State: CardAccept}, errors.New("boom") }, ErrCardCheckFailed},
		"unknown":     {func(string, []byte) (CardVerdict, error) { return CardVerdict{State: "maybe"}, nil }, ErrCardAnswerNotOne},
		"empty":       {func(string, []byte) (CardVerdict, error) { return CardVerdict{}, nil }, ErrCardAnswerNotOne},
		"nil checker": {nil, ErrNoCardChecker},
	} {
		_, err := CheckStapleWith(s, holder, tc.check)
		require.ErrorIs(t, err, tc.want, name)
		var ce *CardCheckError
		require.True(t, errors.As(err, &ce), name)
		if name == "refuse" {
			assert.ErrorIs(t, err, ErrInvalid)
			assert.Equal(t, rows, ce.Properties)
		}
	}
	// Without a checker a standard_history card never passes; a history card
	// needs none.
	_, err = CheckStaple(s, holder)
	require.ErrorIs(t, err, ErrNoCardChecker)
}

func TestCheckStapleWithStillChecksTheEnvelope(t *testing.T) {
	book := standardHistoryBook(t, "person", nil, nil)
	s, err := legacyStaple(context.Background(), book, DerivationStandardHistory)
	require.NoError(t, err)
	called := false
	_, err = CheckStapleWith(s, strings.Repeat("0", 64), func(string, []byte) (CardVerdict, error) {
		called = true
		return CardVerdict{State: CardAccept}, nil
	})
	require.ErrorIs(t, err, ErrInvalid)
	assert.False(t, called)
}

func TestVerifyHandedMaterialReturnsRecordsOnlyForShownCoverage(t *testing.T) {
	hand := newMaterial(t, nil).m
	records, why := VerifyHandedMaterial(hand)
	assert.Empty(t, why)
	assert.NotEmpty(t, records)

	partial := hand
	partial.Bundles = nil
	records, why = VerifyHandedMaterial(partial)
	assert.Nil(t, records)
	assert.Contains(t, why, "no bundle")

	wrongKey := hand
	wrongKey.Keys = ResponderKeys{Checkpoint: strings.Repeat("0", 64)}
	records, why = VerifyHandedMaterial(wrongKey)
	assert.Nil(t, records)
	assert.Contains(t, why, "does not verify")

	wrongTime := hand
	wrongTime.AnchorTime = "2000-01-01T00:00:00Z"
	records, why = VerifyHandedMaterial(wrongTime)
	assert.Nil(t, records)
	assert.Contains(t, why, "anchor's time")

	wrongAnchor := hand
	wrongAnchor.Anchor = strings.Repeat("0", 64)
	records, why = VerifyHandedMaterial(wrongAnchor)
	assert.Nil(t, records)
	assert.NotEmpty(t, why)
}

// Every case of the shared reply vectors, which the Python and Rust
// responders also replay, is answered byte for byte through a registration
// that returns each scenario's fixed card.
func TestRegisteredCardAnswersTheSharedReplyVectors(t *testing.T) {
	ctx := context.Background()
	raw, err := os.ReadFile(standardHistoryVectorsPath)
	require.NoError(t, err)
	var v standardHistoryVectors
	require.NoError(t, json.Unmarshal(raw, &v))
	replayed := 0
	for _, s := range v.Scenarios {
		cfg := newFixture(t, "book-sh", 9).config(t)
		if s.Source {
			cfg.CardDerivations = map[string]CardDerivation{DerivationStandardHistory: fixedCardRegistration(t, s)}
		}
		book, err := Open(ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = book.Release() })
		for _, e := range v.Entries {
			mustAppend(t, book, Entry{RecordType: e.RecordType, EpistemicType: EpistemicType(e.EpistemicType), CounterpartyRef: e.CounterpartyRef, Statement: e.Statement})
		}
		require.Equal(t, s.Pin, anchorPin(t, book), s.Name)
		for _, c := range s.Cases {
			reply, _ := respondWith(t, book, Message{Octets: []byte(c.Request), MediaType: MediaTypeJSON},
				RespondOptions{AuthenticatedRequester: c.Requester, Policy: DefaultSharePolicy()})
			assert.Equal(t, c.Reply, string(reply.Octets), s.Name+"/"+c.Name)
			replayed++
		}
	}
	assert.Equal(t, 7, replayed)
}

// With a policy in force, Compare is given its canonical bytes and a copy
// of the card, and a callback that rewrites its copy cannot change the
// card the report carries.
func TestDoctorGivesCompareThePolicyInForceAndACopyOfTheCard(t *testing.T) {
	ctx := context.Background()
	policy := DefaultSharePolicy()
	var gotPolicy []byte
	reg := registeredDerive(nil)
	reg.Compare = func(card, held []byte) (CompareResult, error) {
		gotPolicy = held
		clear(card)
		return CompareResult{Window: "3 months", Counted: 2}, nil
	}
	book := registeredBook(t, reg)
	_, _, err := book.AdoptPolicy(ctx, HolderPerson)
	require.NoError(t, err)
	anchorPin(t, book)
	findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: strangerTransport(book, policy)})
	require.NoError(t, err)
	f := findingOf(t, findings, DoctorProbeStandardCard)
	held, err := book.DisclosurePolicy()
	require.NoError(t, err)
	want, err := canonicalJSON(held)
	require.NoError(t, err)
	assert.Equal(t, string(want), string(gotPolicy))
	assert.Equal(t, DoctorStateMatch, f.State)
	assert.True(t, bytes.HasPrefix(f.Card, []byte("{")), "the report's card was rewritten by the callback")
}

// A /3 card with a malformed value is the checker's to judge, not the
// store's: the host's refusal refuses it, and nothing the store reads of it
// passes it.
func TestCheckStapleWithHandsAMalformedCardToTheChecker(t *testing.T) {
	book := standardHistoryBook(t, "person", nil, nil)
	holder := KeyID(book.signer)
	base, err := legacyStaple(context.Background(), book, DerivationStandardHistory)
	require.NoError(t, err)
	got, err := CheckStapleWith(base, holder, acceptAll)
	require.NoError(t, err)
	req := jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Derivation: DerivationStandardHistory3,
		Coverage: Coverage{ExpectedPin: got.Anchor}, Nonce: got.Nonce, Profile: ProfileID})
	card := standardHistory3Card(t, got.Anchor)
	bad := []byte(strings.Replace(string(card), `"window":{"months":12}`, `"window":{"months":"12"}`, 1))
	require.NotEqual(t, string(card), string(bad))
	s := Staple{Request: req, Reply: resigned(t, book, base.Reply, func(e *Envelope) {
		e.Derivation, e.RequestDigest = DerivationStandardHistory3, digestBytes(req.Octets)
		e.Artifact, e.ArtifactDigest = bad, digestBytes(bad)
	})}
	var tokens []string
	refuse := func(token string, c []byte) (CardVerdict, error) {
		tokens = append(tokens, token)
		return CardVerdict{State: CardRefuse}, nil
	}
	_, err = CheckStapleWith(s, holder, refuse)
	require.ErrorIs(t, err, ErrCardRefused)
	assert.Equal(t, []string{DerivationStandardHistory3}, tokens)
	_, err = CheckStapleWith(s, holder, func(string, []byte) (CardVerdict, error) { return CardVerdict{State: CardNotChecked}, nil })
	require.ErrorIs(t, err, ErrCardNotChecked)
}

// An older pin gives the host only what that anchor covers.
func TestRegisteredDeriveSeesOnlyWhatAnOlderAnchorCovers(t *testing.T) {
	var seen []DeriveInput
	book := registeredBook(t, registeredDerive(&seen))
	pin := anchorPin(t, book)
	mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
	require.NotEqual(t, pin, anchorPin(t, book))
	mustEnvelope(t, askStandardHistory(t, book, "carol", "counterparties", pin))
	require.NotEmpty(t, seen)
	last := seen[len(seen)-1]
	assert.Equal(t, pin, last.Anchor)
	observations := 0
	for _, r := range last.Records {
		if r.Header.RecordType == "observation" {
			observations++
		}
	}
	assert.Equal(t, 1, observations)
}

// A signed /1 card is the checker's to judge under CheckStapleWith: the
// checker is handed exactly the signed bytes, and without one nothing passes.
func TestCheckStapleWithHandsTheSignedCardBytesToTheChecker(t *testing.T) {
	book := standardHistoryBook(t, "person", nil, nil)
	holder := KeyID(book.signer)
	s, err := legacyStaple(context.Background(), book, DerivationStandardHistory)
	require.NoError(t, err)
	bad := []byte(`{"not":"a card"}`)
	s.Reply = resigned(t, book, s.Reply, func(e *Envelope) { e.Artifact, e.ArtifactDigest = bad, digestBytes(bad) })
	_, err = CheckStaple(s, holder)
	require.ErrorIs(t, err, ErrNoCardChecker)
	var handed []byte
	_, err = CheckStapleWith(s, holder, func(_ string, card []byte) (CardVerdict, error) {
		handed = card
		return CardVerdict{State: CardRefuse}, nil
	})
	require.ErrorIs(t, err, ErrCardRefused)
	assert.Equal(t, string(bad), string(handed))
}

// acceptAll is a checker that accepts any card, for tests of what the store
// itself checks of a staple.
func acceptAll(string, []byte) (CardVerdict, error) { return CardVerdict{State: CardAccept}, nil }

// fixedCardRegistration serves the card a scenario of the shared reply
// vectors recorded, whatever the input: a card is recipient-free, so every
// answered case of a scenario carries the same bytes.
func fixedCardRegistration(t *testing.T, s standardHistoryVectorScenario) CardDerivation {
	t.Helper()
	var card []byte
	for _, c := range s.Cases {
		if c.Outcome == "artifact" {
			card = []byte(c.Artifact)
			break
		}
	}
	require.NotEmpty(t, card, s.Name)
	return CardDerivation{
		Derive:  func(context.Context, DeriveInput) ([]byte, error) { return bytes.Clone(card), nil },
		Compare: func([]byte, []byte) (CompareResult, error) { return CompareResult{Window: "x"}, nil },
	}
}
