// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/httpsig"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const signedURI = "https://seller.example/evidence-requests"

var signedBuyer = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))

// signedRequest writes a request's body and head, signed by key at created,
// and returns their paths.
func signedRequest(t *testing.T, r storeRig, name, body string, key ed25519.PrivateKey, created time.Time) (string, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, signedURI, strings.NewReader(body))
	require.NoError(t, err)
	httpsig.Sign(req, []byte(body), key, created)
	var head strings.Builder
	head.WriteString("POST /evidence-requests HTTP/1.1\r\nHost: seller.example\r\n")
	require.NoError(t, req.Header.Write(&head))
	bodyPath, headPath := filepath.Join(r.dir, name+".body"), filepath.Join(r.dir, name+".head")
	require.NoError(t, os.WriteFile(bodyPath, []byte(body), 0o600))
	require.NoError(t, os.WriteFile(headPath, []byte(head.String()), 0o600))
	return bodyPath, headPath
}

func respondSigned(t *testing.T, r storeRig, body, head, uri, output string) (map[string]any, []byte) {
	t.Helper()
	got := r.run(t, "respond", "--request", body, "--request-head", head, "--target-uri", uri, "--output", output)
	reply, err := os.ReadFile(output)
	require.NoError(t, err)
	return got, reply
}

func TestRespondVerifiesASignedRequest(t *testing.T) {
	r := newStoreRig(t)
	buyer := hex.EncodeToString(signedBuyer.Public().(ed25519.PublicKey))
	published := r.run(t, "publish", "--request", r.request, "--counterparty", buyer)
	r.run(t, "cll", "checkpoint", "create")
	recordID := published["capsule_id"].(string)
	request := func(nonce string) string {
		return `{"coverage":{"min_freshness":1},"nonce":"` + nonce + `","profile":"evidence-interop/3","subject":{"record":"` + recordID + `"}}`
	}
	now := time.Now()
	body, head := signedRequest(t, r, "ok", request("n1"), signedBuyer, now)
	out := filepath.Join(r.dir, "reply")

	first, firstReply := respondSigned(t, r, body, head, signedURI, out)
	assert.Equal(t, "artifact", first["outcome"])
	assert.Equal(t, "counterparty", first["relationship"])
	recorded := r.records(t)

	// The same bytes again get the stored reply, and nothing new is recorded.
	again, againReply := respondSigned(t, r, body, head, signedURI, out+".again")
	assert.Equal(t, first["record_id"], again["record_id"])
	assert.Equal(t, firstReply, againReply)
	assert.Equal(t, recorded, r.records(t))

	refused := func(name, body, head, uri, reason string) {
		t.Helper()
		got, reply := respondSigned(t, r, body, head, uri, filepath.Join(r.dir, name+".reply"))
		assert.Equal(t, "refusal", got["outcome"], name)
		assert.Equal(t, reason, got["reason"], name)
		assert.NotContains(t, string(reply), "artifact", name)
		assert.Equal(t, recorded, r.records(t), name)
	}
	const unauthenticated = "request_unauthenticated"

	// A retry is authenticated like a first request: the body alone, or the
	// head with another body, gets nothing.
	other, _ := signedRequest(t, r, "changed", request("n1")+" ", signedBuyer, now)
	refused("changed body", other, head, signedURI, unauthenticated)
	refused("other URI", body, head, signedURI+"?x=1", unauthenticated)

	raw, err := os.ReadFile(head)
	require.NoError(t, err)
	without := func(field string) string {
		var kept []string
		for _, line := range strings.Split(string(raw), "\r\n") {
			if !strings.HasPrefix(line, field+":") {
				kept = append(kept, line)
			}
		}
		path := filepath.Join(r.dir, "without-"+field)
		require.NoError(t, os.WriteFile(path, []byte(strings.Join(kept, "\r\n")), 0o600))
		return path
	}
	for _, field := range []string{"Signature", "Signature-Input", "Content-Digest"} {
		refused("no "+field, body, without(field), signedURI, unauthenticated)
	}

	// The same nonce with other signed bytes is a replay.
	reused, reusedHead := signedRequest(t, r, "reused", strings.Replace(request("n1"), `"min_freshness":1`, `"min_freshness":2`, 1), signedBuyer, now)
	refused("reused nonce", reused, reusedHead, signedURI, unauthenticated)
	old, oldHead := signedRequest(t, r, "old", request("n2"), signedBuyer, now.Add(-time.Hour))
	refused("old", old, oldHead, signedURI, unauthenticated)
	early, earlyHead := signedRequest(t, r, "early", request("n3"), signedBuyer, now.Add(time.Hour))
	refused("from the future", early, earlyHead, signedURI, unauthenticated)
	bare, bareHead := signedRequest(t, r, "bare", strings.Replace(request("n4"), `"nonce":"n4",`, "", 1), signedBuyer, now)
	refused("no nonce", bare, bareHead, signedURI, "request_malformed")

	// Another key's signature, with its own keyid, is a stranger.
	stranger := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	theirs, theirsHead := signedRequest(t, r, "stranger", request("n5"), stranger, now)
	got, reply := respondSigned(t, r, theirs, theirsHead, signedURI, filepath.Join(r.dir, "stranger.reply"))
	assert.Equal(t, "refusal", got["outcome"])
	assert.NotContains(t, string(reply), "artifact")
}

func TestRespondSignedRequestFlags(t *testing.T) {
	r := newStoreRig(t)
	body, head := signedRequest(t, r, "f", `{}`, signedBuyer, time.Now())
	out := filepath.Join(r.dir, "reply")
	for name, args := range map[string][]string{
		"no target URI":    {"--request-head", head},
		"no head":          {"--target-uri", signedURI},
		"requester too":    {"--request-head", head, "--target-uri", signedURI, "--requester", buyerKey},
		"not an HTTP head": {"--request-head", body, "--target-uri", signedURI},
	} {
		_, err := invoke(t, "", append([]string{"respond", "--profile", r.p.Name, "--request", body, "--output", out}, args...)...)
		require.ErrorIs(t, err, ErrInput, name)
		assert.NoFileExists(t, out, name)
	}
}

func runRespondSignedWithClock(ctx context.Context, r storeRig, clock func() time.Time, body, head, uri, output string) (map[string]any, []byte, string, error) {
	args := []string{"respond", "--request", body, "--request-head", head, "--target-uri", uri, "--output", output, "--profile", r.p.Name}
	root, _ := buildTreeFor(false, args, []*cobra.Command{coreRespondCommandWith(clock)})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	if err := root.ExecuteContext(ctx); err != nil {
		return nil, nil, out.String(), err
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		return nil, nil, out.String(), err
	}
	reply, err := os.ReadFile(output)
	if err != nil {
		return nil, nil, out.String(), err
	}
	return got, reply, out.String(), nil
}

func respondSignedWithClock(t *testing.T, r storeRig, clock func() time.Time, body, head, uri, output string) (map[string]any, []byte) {
	t.Helper()
	got, reply, out, err := runRespondSignedWithClock(t.Context(), r, clock, body, head, uri, output)
	require.NoError(t, err, out)
	return got, reply
}

// identical bytes get the stored reply for a day, whatever the clock says of
// their created time and however the log's history stands; after that they are
// an old request. Expired entries are removed.
func TestRespondSignedRetryWindow(t *testing.T) {
	r := newStoreRig(t)
	start := time.Now()
	at := start
	clock := func() time.Time { return at }
	r.run(t, "cll", "checkpoint", "create")
	// Coverage that cannot be met is refused by the store's own reading.
	body, head := signedRequest(t, r, "w", `{"coverage":{},"nonce":"w1","profile":"evidence-interop/3","subject":{"full_history":null}}`, signedBuyer, start)
	out := func(n string) string { return filepath.Join(r.dir, "w."+n) }

	_, first := respondSignedWithClock(t, r, clock, body, head, "https://seller.example/evidence-requests", out("1"))
	at = start.Add(time.Hour)
	_, later := respondSignedWithClock(t, r, clock, body, head, signedURI, out("2"))
	assert.Equal(t, first, later)

	at = start.Add(signedReplyKept + time.Minute)
	got, _ := respondSignedWithClock(t, r, clock, body, head, signedURI, out("3"))
	assert.Equal(t, "request_unauthenticated", got["reason"])

	fresh, freshHead := signedRequest(t, r, "x", `{"coverage":{"min_freshness":1},"nonce":"x1","profile":"evidence-interop/3","subject":{"checkpoints":null}}`, signedBuyer, at)
	respondSignedWithClock(t, r, clock, fresh, freshHead, signedURI, out("4"))
	entries, err := os.ReadDir(filepath.Join(storeDir(r.p), "replies"))
	require.NoError(t, err)
	assert.Len(t, entries, 1, "the expired entry is removed")
}

// Two concurrent signed-request responders with independent clocks do not share
// clock state or race under -race.
func TestRespondSignedClocksAreIndependentInParallel(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	makeRig := func(name string) storeRig {
		dir := t.TempDir()
		_, private := profileFixture(t)
		public := hex.EncodeToString(private.Public().(ed25519.PublicKey))
		key := filepath.Join(dir, "signing.seed")
		require.NoError(t, os.WriteFile(key, []byte(hex.EncodeToString(private.Seed())), 0o600))
		_, err := invoke(t, "", "profile", "create", "--name", name, "--type", "jsonl", "--jsonl-path", filepath.Join(dir, "db"),
			"--log-id", name+"-log", "--log", "store", "--operator", "test-operator", "--signing-key-file", key, "--trusted-key", public,
			"--checkpoint-signing-key-file", key, "--checkpoint-trusted-key", public)
		require.NoError(t, err)
		p, err := LoadProfile(name)
		require.NoError(t, err)
		_, err = invoke(t, "", "store", "init", "--profile", name)
		require.NoError(t, err)
		reqPath := filepath.Join(dir, "request.json")
		require.NoError(t, os.WriteFile(reqPath, requestFixture(t), 0o600))
		rig := storeRig{p: p, public: public, dir: dir, request: reqPath}
		rig.run(t, "cll", "checkpoint", "create")
		return rig
	}
	rigFresh, rigExpired := makeRig("seller-fresh"), makeRig("seller-expired")
	created := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	reqBody := `{"coverage":{"min_freshness":1},"nonce":"par-1","profile":"evidence-interop/3","subject":{"checkpoints":null}}`
	bFresh, hFresh := signedRequest(t, rigFresh, "pf", reqBody, signedBuyer, created)
	bExp, hExp := signedRequest(t, rigExpired, "pe", reqBody, signedBuyer, created)

	ctx := t.Context()
	var wg sync.WaitGroup
	var gotFresh, gotExp map[string]any
	var outFresh, outExp string
	var errFresh, errExp error
	wg.Add(2)
	go func() {
		defer wg.Done()
		gotFresh, _, outFresh, errFresh = runRespondSignedWithClock(ctx, rigFresh, func() time.Time { return created.Add(time.Minute) }, bFresh, hFresh, signedURI, filepath.Join(rigFresh.dir, "out.json"))
	}()
	go func() {
		defer wg.Done()
		gotExp, _, outExp, errExp = runRespondSignedWithClock(ctx, rigExpired, func() time.Time { return created.Add(time.Hour) }, bExp, hExp, signedURI, filepath.Join(rigExpired.dir, "out.json"))
	}()
	wg.Wait()
	require.NoError(t, errFresh, outFresh)
	require.NoError(t, errExp, outExp)
	assert.Equal(t, "artifact", gotFresh["outcome"])
	assert.Equal(t, "refusal", gotExp["outcome"])
	assert.Equal(t, "request_unauthenticated", gotExp["reason"])
}

// A target with an empty path is signed as "/", and read the same way.
func TestRespondSignedEmptyPath(t *testing.T) {
	r := newStoreRig(t)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://seller.example", strings.NewReader("{}"))
	require.NoError(t, err)
	httpsig.Sign(req, []byte("{}"), signedBuyer, time.Now())
	var head strings.Builder
	head.WriteString("POST / HTTP/1.1\r\nHost: seller.example\r\n")
	require.NoError(t, req.Header.Write(&head))
	body, headPath := filepath.Join(r.dir, "e.body"), filepath.Join(r.dir, "e.head")
	require.NoError(t, os.WriteFile(body, []byte("{}"), 0o600))
	require.NoError(t, os.WriteFile(headPath, []byte(head.String()), 0o600))
	got, _ := respondSigned(t, r, body, headPath, "https://seller.example", filepath.Join(r.dir, "e.reply"))
	assert.Equal(t, "request_malformed", got["reason"], "authenticated: the refusal is about the request")
}

// A retry is given its stored reply though the history can no longer answer a
// new request.
func TestRespondSignedRetryWithABrokenHistory(t *testing.T) {
	r := newStoreRig(t)
	for _, id := range []string{"one", "two", "three"} {
		request := filepath.Join(r.dir, id+".json")
		require.NoError(t, os.WriteFile(request, bytes.ReplaceAll(requestFixture(t), []byte("test-action"), []byte(id)), 0o600))
		r.run(t, "publish", "--request", request)
		r.run(t, "cll", "checkpoint", "create")
	}
	body, head := signedRequest(t, r, "h", `{"coverage":{"min_freshness":1},"nonce":"h1","profile":"evidence-interop/3","subject":{"checkpoints":null}}`, signedBuyer, time.Now())
	_, first := respondSigned(t, r, body, head, signedURI, filepath.Join(r.dir, "h.1"))
	path := filepath.Join(r.p.Connection.Database, "book", "records", "checkpoints.jsonl")
	held, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := bytes.SplitAfter(held, []byte("\n"))
	require.GreaterOrEqual(t, len(lines), 3)
	require.NoError(t, os.WriteFile(path, bytes.Join(lines[1:], nil), 0o600))

	_, again := respondSigned(t, r, body, head, signedURI, filepath.Join(r.dir, "h.2"))
	assert.Equal(t, first, again)
	other, otherHead := signedRequest(t, r, "h2", `{"coverage":{"min_freshness":1},"nonce":"h2","profile":"evidence-interop/3","subject":{"checkpoints":null}}`, signedBuyer, time.Now())
	_, err = invoke(t, "", "respond", "--profile", r.p.Name, "--request", other, "--request-head", otherHead, "--target-uri", signedURI, "--output", filepath.Join(r.dir, "h.3"))
	require.ErrorContains(t, err, "incomplete")
}

// A request refused for its coverage still holds its nonce.
func TestRespondSignedRefusedRequestKeepsItsNonce(t *testing.T) {
	r := newStoreRig(t)
	r.run(t, "cll", "checkpoint", "create")
	request := `{"coverage":{},"nonce":"c1","profile":"evidence-interop/3","subject":{"full_history":null}}`
	body, head := signedRequest(t, r, "c", request, signedBuyer, time.Now())
	respondSigned(t, r, body, head, signedURI, filepath.Join(r.dir, "c.1"))
	reused, reusedHead := signedRequest(t, r, "c2", strings.Replace(request, "full_history", "checkpoints", 1), signedBuyer, time.Now())
	got, _ := respondSigned(t, r, reused, reusedHead, signedURI, filepath.Join(r.dir, "c.2"))
	assert.Equal(t, "request_unauthenticated", got["reason"])
}

// StoredAt decides whether an entry is still kept, not its file time: an
// expired entry with a fresh file time is replaced.
func TestKeepReplyReplacesAnExpiredEntryWithAFreshFileTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replies", "one.json")
	start := time.Now()
	require.NoError(t, keepReply(path, storedReply{RequestDigest: "a", StoredAt: start}))
	later := start.Add(signedReplyKept + time.Hour)
	require.NoError(t, os.Chtimes(path, later, later))
	require.NoError(t, keepReply(path, storedReply{RequestDigest: "b", StoredAt: later}))
	kept, current, err := readStoredReply(path, later)
	require.NoError(t, err)
	assert.True(t, current)
	assert.Equal(t, "b", kept.RequestDigest)
}

// A reply still kept is not removed because its file time is old.
func TestKeepReplyKeepsACurrentEntryWithAnOldFileTime(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "replies")
	start := time.Now()
	current := filepath.Join(dir, "current.json")
	require.NoError(t, keepReply(current, storedReply{RequestDigest: "a", StoredAt: start}))
	old := start.Add(-2 * signedReplyKept)
	require.NoError(t, os.Chtimes(current, old, old))
	require.NoError(t, keepReply(filepath.Join(dir, "next.json"), storedReply{RequestDigest: "b", StoredAt: start}))
	assert.FileExists(t, current)
}
