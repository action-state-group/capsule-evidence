// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// FR-4, profile §11.4.2 and §11.4.3: the manifest says what can be asked,
// never what exists, and is the same before and after any history.
func TestManifestIsHistoryFree(t *testing.T) {
	book := newFixture(t, "book-m", 6).open(t)
	options := ManifestOptions{Bindings: []string{BindingHTTP, BindingStream, BindingHTTP}}
	empty, err := book.Manifest(options)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"bindings":["evidence-request/1","http"],"derivations":["history_card/1","history_card/2"],"drafts":["draft-mih-agent-evidence-request-00","draft-mih-agent-evidence-request-01","draft-mih-agent-evidence-request-02","draft-mih-agent-evidence-request-03"],"profiles":["evidence-interop/3"],"refusal_policy":"specific","subject_forms":["checkpoints","correlation","exchange","full_history","range","record"]}`
	if string(empty) != want {
		t.Fatalf("manifest\n got %s\nwant %s", empty, want)
	}
	for i := range 3 {
		mustAppend(t, book, observation("m", string(rune('a'+i))))
	}
	anchorPin(t, book)
	respondAs(t, book, jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Coverage: fresh()}), "peer-1")
	later, err := book.Manifest(options)
	if err != nil || !bytes.Equal(empty, later) {
		t.Fatalf("the manifest changed with history: %s (%v)", later, err)
	}
	for _, bad := range [][]string{nil, {"grpc"}} {
		if _, err := book.Manifest(ManifestOptions{Bindings: bad}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("bindings %v accepted", bad)
		}
	}
}

// record_payload/1 is listed when the host says it opens payloads, in sorted
// place, and never on the book's own account.
func TestManifestListsRecordPayloadForAHostThatOpensOne(t *testing.T) {
	book := newFixture(t, "book-m", 6).open(t)
	for listed, want := range map[bool]string{
		false: `"derivations":["history_card/1","history_card/2"]`,
		true:  `"derivations":["history_card/1","history_card/2","record_payload/1"]`,
	} {
		manifest, err := book.Manifest(ManifestOptions{Bindings: []string{BindingHTTP}, RecordPayload: listed})
		if err != nil || !strings.Contains(string(manifest), want) {
			t.Fatalf("RecordPayload %v: got %s (%v), want %s", listed, manifest, err, want)
		}
	}
	// With standard_history/1 too, the array stays in code-point order.
	both, err := book.manifest(ManifestOptions{Bindings: []string{BindingHTTP}, RecordPayload: true}, true)
	if err != nil || !strings.Contains(string(both), `"record_payload/1","standard_history/1"]`) {
		t.Fatalf("got %s (%v)", both, err)
	}
}
