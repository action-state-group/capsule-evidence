package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/httpsig"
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
		return `{"coverage":{"min_freshness":1},"nonce":"` + nonce + `","profile":"evidence-interop/0","subject":{"record":"` + recordID + `"}}`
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
