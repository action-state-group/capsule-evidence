// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// live16Key is stevenmih-1's announced key in live-16, which signs its
// envelopes and its checkpoints.
const live16Key = "1dd25d9938ba4841f5e127e39e8dcc71df82b2072d9186ece75e431063ab26d9"

// jcsOf is the JCS of a JSON value, as a requester transmits it.
func jcsOf(t *testing.T, raw []byte) []byte {
	t.Helper()
	value, err := evidencerequest.DecodeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	jcs, err := evidencerequest.EncodeJCS(value)
	if err != nil {
		t.Fatal(err)
	}
	return jcs
}

// TestRecordedRequestOfAnEarlierProfileLoads: a book holds requests it sent
// under evidence-interop/0 or /1 (testdata/live16-ask, evidencebook#245). It
// sends no new one, but still reads those: the digest is the one the
// responder signed over, the nonce is never used again, and the outcome can
// be recorded. The reply is checked under no other profile's rules, so it is
// recorded as an answer not to rely on, with what was not checked named.
func TestRecordedRequestOfAnEarlierProfileLoads(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "asker", 40).open(t)
	for name, profile := range map[string]string{"checkpoints": "evidence-interop/0", "history_card": "evidence-interop/0", "exchange": "evidence-interop/1"} {
		fixture := readJSON[struct {
			Request json.RawMessage `json:"request"`
			Reply   json.RawMessage `json:"reply"`
		}](t, "testdata/live16-ask/"+name+".json")
		octets := jcsOf(t, fixture.Request)
		if !bytes.Contains(octets, []byte(`"profile":"`+profile+`"`)) {
			t.Fatalf("%s: the fixture's request does not name %s", name, profile)
		}
		if _, err := book.RequestSent(ctx, Message{Octets: octets, MediaType: MediaTypeJSON}, "stevenmih-1"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: a new request under %s: %v, want ErrInvalid", name, profile, err)
		}
		nonce := readRecordedRequest(Message{Octets: octets, MediaType: MediaTypeJSON}).request.Nonce
		if nonce == "" {
			t.Fatalf("%s: the recorded request has no nonce", name)
		}
		sent, err := book.recordRequest(ctx, RequestStatement{Request: octets, ResponderRef: "stevenmih-1", ComposedElsewhere: true}, nonce)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := book.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Coverage: fresh(), Nonce: nonce}, "x"); err == nil || !strings.Contains(err.Error(), "nonce already used") {
			t.Fatalf("%s: its nonce again: %v", name, err)
		}
		loaded, err := book.sentLocked(sent.RecordID)
		if err != nil || loaded.request.Profile != profile {
			t.Fatalf("%s: loaded %+v, %v", name, loaded.request, err)
		}
		var reply struct {
			RequestDigest string `json:"request_digest"`
		}
		if err := json.Unmarshal(fixture.Reply, &reply); err != nil {
			t.Fatal(err)
		}
		if sent.Digest != reply.RequestDigest {
			t.Fatalf("%s: recorded digest %s, the reply answers %s", name, sent.Digest, reply.RequestDigest)
		}
		assertNotRecorded(t, book, sent.RecordID, Message{Octets: fixture.Reply, MediaType: MediaTypeJSON}, profile, "capsulectl v0.1.27 reads it")
	}
}

// assertNotRecorded: an answer to a request sent under another profile is
// refused by that version's name, with the next step, and leaves no record
// (capsule-evidence#1245).
func assertNotRecorded(t *testing.T, book *Book, requestID string, reply Message, profile, reader string) {
	t.Helper()
	before := len(book.log)
	_, err := book.RecordResponse(context.Background(), requestID, reply, ResponderKeys{Signer: live16Key, Checkpoint: live16Key})
	want := "profile_version: the request was sent under " + profile + ", which this store does not read, so its answer is not recorded. This call keeps no copy of the reply, so keep the file; " + reader
	if !errors.Is(err, ErrInvalid) || !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("%s: %v", profile, err)
	}
	if len(book.log) != before {
		t.Fatalf("%s: the refusal recorded %d entries", profile, len(book.log)-before)
	}
}

func TestRecordResponseRefusesAnotherProfileVersion(t *testing.T) {
	book := newFixture(t, "asker", 40).open(t)
	for i, c := range []struct{ member, profile, reader string }{
		{`,"profile":"evidence-interop/0"`, "evidence-interop/0", "capsulectl v0.1.27 reads it"},
		{`,"profile":"evidence-interop/1"`, "evidence-interop/1", "capsulectl v0.1.27 reads it"},
		{`,"profile":"evidence-interop/2"`, "evidence-interop/2", "no release reads it"},
		{``, "evidence-interop/0", "capsulectl v0.1.27 reads it"},
	} {
		nonce := fmt.Sprintf("n%d", i)
		octets := jcsOf(t, []byte(`{"coverage":{"min_freshness":0},"nonce":"`+nonce+`"`+c.member+`,"subject":{"checkpoints":null}}`))
		sent, err := book.recordRequest(context.Background(), RequestStatement{Request: octets, ResponderRef: "x", ComposedElsewhere: true}, nonce)
		if err != nil {
			t.Fatal(err)
		}
		// Refused before the reply is read, so even one that does not parse
		// leaves no note.
		assertNotRecorded(t, book, sent.RecordID, Message{Octets: []byte(`{"sig":"x"}`), MediaType: MediaTypeJSON}, c.profile, c.reader)
	}
}

// A recorded request in a form no longer read still used its nonce.
func TestRecordedRequestNoLongerReadKeepsItsNonce(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "asker", 40).open(t)
	old := []byte(`{"coverage":{"min_freshness":1},"nonce":"used","profile":"evidence-interop/1","subject":{"checkpoints":[1,2]}}`)
	if _, err := book.recordRequest(ctx, RequestStatement{Request: old}, "used"); err != nil {
		t.Fatal(err)
	}
	if _, err := book.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Coverage: fresh(), Nonce: "used"}, "x"); err == nil || !strings.Contains(err.Error(), "nonce already used") {
		t.Fatalf("its nonce again: %v", err)
	}
}

// TestRequestSentRefusesWhatWasNotSent: only a well-formed JSON request in
// JCS is recorded, and a nonce is never used twice; a request without one
// is recorded as sent, every time.
func TestRequestSentRefusesWhatWasNotSent(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "asker", 41).open(t)
	sent := func(octets string, mediaType string) error {
		_, err := book.RequestSent(ctx, Message{Octets: []byte(octets), MediaType: mediaType}, "responder")
		return err
	}
	const ok = `{"audience":"a","coverage":{"min_freshness":1},"nonce":"n1","profile":"evidence-interop/3","subject":{"checkpoints":null}}`
	for name, tc := range map[string]struct{ octets, mediaType string }{
		"CBOR":            {ok, MediaTypeCBOR},
		"not JCS":         {`{"subject":{"checkpoints":null},"coverage":{"min_freshness":1}}`, MediaTypeJSON},
		"whitespace":      {`{"coverage": {"min_freshness":1},"profile":"evidence-interop/3","subject":{"checkpoints":null}}`, MediaTypeJSON},
		"no subject":      {`{"coverage":{"min_freshness":1},"profile":"evidence-interop/3"}`, MediaTypeJSON},
		"two coverages":   {`{"coverage":{"expected_pin":"` + strings.Repeat("ab", 32) + `","min_freshness":1},"profile":"evidence-interop/3","subject":{"checkpoints":null}}`, MediaTypeJSON},
		"unknown profile": {`{"coverage":{"min_freshness":1},"profile":"evidence-interop/9","subject":{"checkpoints":null}}`, MediaTypeJSON},
		"profile /2":      {`{"coverage":{"min_freshness":1},"profile":"evidence-interop/2","subject":{"checkpoints":null}}`, MediaTypeJSON},
		"no profile":      {`{"coverage":{"min_freshness":1},"subject":{"checkpoints":null}}`, MediaTypeJSON},
		"not JSON":        {`{"subject":`, MediaTypeJSON},
	} {
		if err := sent(tc.octets, tc.mediaType); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v, want ErrInvalid", name, err)
		}
	}
	if err := sent(ok, MediaTypeJSON); err != nil {
		t.Fatal(err)
	}
	if err := sent(`{"coverage":{"min_freshness":2},"nonce":"n1","profile":"evidence-interop/3","subject":{"checkpoints":null}}`, MediaTypeJSON); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "nonce already used") {
		t.Fatalf("a reused nonce: %v", err)
	}
	// Book.Request refuses a nonce RequestSent used, too.
	if _, err := book.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Coverage: fresh(), Nonce: "n1"}, "responder"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Request reused RequestSent's nonce: %v", err)
	}
	// A request the book composed is not marked.
	made, err := book.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Coverage: fresh()}, "responder")
	if err != nil {
		t.Fatal(err)
	}
	if statement := book.records[made.RecordID].Header.Statement; bytes.Contains(statement, []byte("composed_elsewhere")) {
		t.Fatalf("a request the book composed is marked: %s", statement)
	}
	const noNonce = `{"coverage":{"min_freshness":1},"profile":"evidence-interop/3","subject":{"checkpoints":null}}`
	for range 2 {
		if err := sent(noNonce, MediaTypeJSON); err != nil {
			t.Fatalf("a request without a nonce: %v", err)
		}
	}
}

// TestRequestSentWithCommitment: the commitment a requester held for the
// responder is kept beside the sent request, the request reads back as
// before, a request recorded without one has no commitment member, and a
// commitment that is not a JSON object is refused with nothing recorded.
func TestRequestSentWithCommitment(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "asker", 42).open(t)
	request := func(nonce string) Message {
		return Message{Octets: []byte(`{"coverage":{"min_freshness":1},"nonce":"` + nonce + `","profile":"evidence-interop/3","subject":{"checkpoints":null}}`), MediaType: MediaTypeJSON}
	}
	commitment := json.RawMessage(`{"digest":"` + strings.Repeat("ab", 32) + `","policy":{"stranger_safe":["checkpoints"]}}`)
	sent, err := book.RequestSentWithCommitment(ctx, request("c1"), "responder", commitment)
	if err != nil {
		t.Fatal(err)
	}
	var asked RequestStatement
	if err := json.Unmarshal(book.records[sent.RecordID].Header.Statement, &asked); err != nil {
		t.Fatal(err)
	}
	if !asked.ComposedElsewhere || asked.ResponderRef != "responder" || !bytes.Equal(asked.Request, sent.Bytes) || !bytes.Equal(asked.Commitment, commitment) {
		t.Fatalf("the request record %+v does not keep the request and its commitment", asked)
	}
	book.mu.Lock()
	read, err := book.sentLocked(sent.RecordID)
	book.mu.Unlock()
	if err != nil || read.digest != sent.Digest {
		t.Fatalf("the request reads back as %+v (%v)", read, err)
	}

	plain, err := book.RequestSent(ctx, request("c2"), "responder")
	if err != nil {
		t.Fatal(err)
	}
	if statement := book.records[plain.RecordID].Header.Statement; bytes.Contains(statement, []byte(`"commitment"`)) {
		t.Fatalf("a request recorded without a commitment carries one: %s", statement)
	}

	before := len(book.records)
	for name, bad := range map[string]string{"an array": `[1]`, "null": `null`, "a string": `"x"`, "not JSON": `{"digest":`, "empty": ``, "a duplicate member": `{"digest":"a","digest":"b"}`} {
		if _, err := book.RequestSentWithCommitment(ctx, request("c3"), "responder", json.RawMessage(bad)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v, want ErrInvalid", name, err)
		}
	}
	if len(book.records) != before {
		t.Fatal("a refused commitment was recorded")
	}
}

// TestRespondRefusesAnotherProfile: the book answers ProfileID only. A
// request naming another profile or none is refused with the profile it
// answers (profile §3.3 steps 2 and 4).
func TestRespondRefusesAnotherProfile(t *testing.T) {
	responder := newFixture(t, "responder", 44).open(t)
	const supported = "profiles supported: " + ProfileID
	for member, want := range map[string]string{
		`"profile":"evidence-interop/1",`: supported,
		`"profile":"evidence-interop/9",`: supported,
		"":                                "the request names no profile; " + supported,
	} {
		octets := []byte(`{"coverage":{"min_freshness":1},` + member + `"subject":{"checkpoints":null}}`)
		refusal := mustRefusal(t, respondAs(t, responder, Message{Octets: octets, MediaType: MediaTypeJSON}, ""), ReasonRequestMalformed)
		if refusal.Detail != want {
			t.Fatalf("%s: detail %q, want %q", member, refusal.Detail, want)
		}
	}
}

// TestRecordBodyMatches: a record-set entry's body is the record its digest
// names when it is the capsule preimage, or the capsule as a ledger holds
// it with that digest as its capsule_id; a changed capsule is neither.
func TestRecordBodyMatches(t *testing.T) {
	fixture := readJSON[struct {
		Reply struct {
			Artifact []byte `json:"artifact"`
		} `json:"reply"`
	}](t, "testdata/live16-ask/exchange.json")
	var artifact struct {
		Records []struct {
			Body   string `json:"body"`
			Digest string `json:"digest"`
		} `json:"records"`
	}
	if err := json.Unmarshal(fixture.Reply.Artifact, &artifact); err != nil || len(artifact.Records) != 1 {
		t.Fatalf("%v %d", err, len(artifact.Records))
	}
	capsule, err := hex.DecodeString(artifact.Records[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	digest := artifact.Records[0].Digest
	preimage, err := capsulePreimage(capsule, digest)
	if err != nil {
		t.Fatal(err)
	}
	if !recordBodyMatches(capsule, digest) || !recordBodyMatches(preimage, digest) {
		t.Fatal("the held capsule and its preimage must both match their digest")
	}
	changed := bytes.Replace(capsule, []byte(`"action_type":"fyi"`), []byte(`"action_type":"fyj"`), 1)
	if bytes.Equal(changed, capsule) {
		t.Fatal("the fixture capsule has no action_type to change")
	}
	other := strings.Repeat("ab", 32)
	for name, tc := range map[string]struct {
		body   []byte
		digest string
	}{
		"a changed capsule":           {changed, digest},
		"another digest":              {capsule, other},
		"a preimage under another id": {preimage, other},
		"not JSON":                    {[]byte("not json"), digest},
	} {
		if recordBodyMatches(tc.body, tc.digest) {
			t.Fatalf("%s matched", name)
		}
	}
}
