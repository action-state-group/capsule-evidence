// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// testRequestURL is where a test book that lists http is asked.
const testRequestURL = "https://book.example/evidence-request"

// FR-4, profile §11.4.2 and §11.4.3: the manifest says what can be asked,
// never what exists, and is the same before and after any history.
func TestManifestIsHistoryFree(t *testing.T) {
	book := newFixture(t, "book-m", 6).open(t)
	options := ManifestOptions{Bindings: []string{BindingHTTP, BindingStream, BindingHTTP}, RequestURL: testRequestURL}
	empty, err := book.Manifest(options)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"bindings":["evidence-request/1","http"],"derivations":["history_card/1","history_card/2"],"drafts":["draft-mih-agent-evidence-request-00","draft-mih-agent-evidence-request-01","draft-mih-agent-evidence-request-02","draft-mih-agent-evidence-request-03"],"profiles":["evidence-interop/3"],"refusal_policy":"specific","request_url":"https://book.example/evidence-request","subject_forms":["checkpoints","correlation","exchange","full_history","range","record"]}`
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
		manifest, err := book.Manifest(ManifestOptions{Bindings: []string{BindingHTTP}, RequestURL: testRequestURL, RecordPayload: listed})
		if err != nil || !strings.Contains(string(manifest), want) {
			t.Fatalf("RecordPayload %v: got %s (%v), want %s", listed, manifest, err, want)
		}
	}
	// With standard_history/1 too, the array stays in code-point order.
	both, err := book.manifest(ManifestOptions{Bindings: []string{BindingHTTP}, RequestURL: testRequestURL, RecordPayload: true}, true)
	if err != nil || !strings.Contains(string(both), `"record_payload/1","standard_history/1"]`) {
		t.Fatalf("got %s (%v)", both, err)
	}
}

// Profile §11.4.2: a manifest that lists http names an absolute http or https
// request URL; one that does not may leave it out.
func TestManifestNamesItsRequestURL(t *testing.T) {
	book := newFixture(t, "book-m", 6).open(t)
	http := []string{BindingHTTP}
	for _, good := range []string{testRequestURL, "http://127.0.0.1:8080/evidence-request", "HTTPS://[2001:db8::1]:443/a%20b?x=/?", "https://book.example"} {
		manifest, err := book.Manifest(ManifestOptions{Bindings: http, RequestURL: good})
		if err != nil {
			t.Fatalf("%q: %v", good, err)
		}
		var got struct {
			RequestURL string `json:"request_url"`
		}
		if err := json.Unmarshal(manifest, &got); err != nil || got.RequestURL != good {
			t.Fatalf("request_url %q, want %q (%v)", got.RequestURL, good, err)
		}
	}
	for _, bad := range []string{"", "/evidence-request", "//book.example/x", "book.example/x", "ftp://book.example/x", "https://", "https:///x", "https://:443/x",
		"https://u:p@book.example/x", "https://book.example/x#f", "https://book.example/a b", "https://book.example/%zz", "https://book.example/?a=%z", "https://book.example/é", "https://[::1/x",
		"https://book.example:x/", "https://book.example/x\n"} {
		if _, err := book.Manifest(ManifestOptions{Bindings: http, RequestURL: bad}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("request URL %q accepted (%v)", bad, err)
		}
	}
	manifest, err := book.Manifest(ManifestOptions{Bindings: []string{BindingStream}})
	if err != nil || strings.Contains(string(manifest), "request_url") {
		t.Fatalf("got %s (%v)", manifest, err)
	}
	if _, err := book.Manifest(ManifestOptions{Bindings: []string{BindingStream}, RequestURL: "/x"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("a relative request URL is accepted without http")
	}
	// The two carriages serve it unchanged, and refuse a manifest without one
	// when they are made.
	withURL := ManifestOptions{Bindings: []string{BindingHTTP, BindingA2A, BindingMCP}, RequestURL: testRequestURL + "?a=1&b=<2>"}
	if _, err := book.Manifest(withURL); !errors.Is(err, ErrInvalid) {
		t.Fatalf("< in a query is accepted (%v)", err)
	}
	withURL.RequestURL = testRequestURL + "?a=1&b=%3C2%3E"
	direct, err := book.Manifest(withURL)
	if err != nil {
		t.Fatal(err)
	}
	overMCP, err := book.MCP(MCPOptions{Manifest: withURL, Policy: DefaultSharePolicy()})
	if err != nil {
		t.Fatal(err)
	}
	overA2A, err := book.A2A(A2AOptions{Manifest: withURL, Policy: DefaultSharePolicy(), Name: "r", URL: "https://r.example/a2a"})
	if err != nil {
		t.Fatal(err)
	}
	served := mcpCall(t, overMCP, "tools/call", map[string]any{"name": MCPToolManifest, "arguments": map[string]any{}, "_meta": mcpMeta}, "")
	var card struct {
		Capabilities struct {
			Extensions []struct {
				Params any `json:"params"`
			} `json:"extensions"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(overA2A.AgentCard(), &card); err != nil || len(card.Capabilities.Extensions) != 1 {
		t.Fatalf("card %+v (%v)", card, err)
	}
	for carriage, value := range map[string]any{"MCP": served["result"].(map[string]any)["structuredContent"], "A2A": card.Capabilities.Extensions[0].Params} {
		if got, err := evidencerequest.EncodeJCS(value); err != nil || !bytes.Equal(got, direct) {
			t.Fatalf("%s serves %s (%v), want %s", carriage, got, err, direct)
		}
	}
	noURL := ManifestOptions{Bindings: []string{BindingHTTP, BindingA2A, BindingMCP}}
	if _, err := book.MCP(MCPOptions{Manifest: noURL, Policy: DefaultSharePolicy()}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("MCP: %v", err)
	}
	if _, err := book.A2A(A2AOptions{Manifest: noURL, Policy: DefaultSharePolicy(), Name: "r", URL: "https://r.example/a2a"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("A2A: %v", err)
	}
}
