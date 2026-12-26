// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A request under a profile this capsulectl does not speak is refused with the
// profile it names, the ones supported and what to do (#1234).
func TestARequestUnderAnotherProfileSaysWhatToDo(t *testing.T) {
	const update, rewrite = "update capsulectl", "write the request again under a profile it supports"
	for name, c := range map[string]struct{ profile, named, next string }{
		"earlier":           {`evidence-interop/1`, `the profile "evidence-interop/1"`, rewrite},
		"later":             {`evidence-interop/4`, `the profile "evidence-interop/4"`, update},
		"later, two digits": {`evidence-interop/12`, `the profile "evidence-interop/12"`, update},
		"another name":      {`something-else/9`, `the profile "something-else/9"`, rewrite},
		"no version":        {`evidence-interop`, `the profile "evidence-interop"`, rewrite},
		"control text":      {`evidence\u001b[31m/9`, `the profile "evidence\x1b[31m/9"`, rewrite},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "request.json")
			body := `{"coverage":{"min_freshness":1},"profile":"` + c.profile + `","subject":{"full_history":null}}`
			require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
			_, _, err := requestOf(path, "application/json")
			require.Error(t, err)
			assert.Equal(t, "--request is under "+c.named+
				", which this capsulectl does not support (profiles supported: evidence-interop/3): "+c.next, err.Error())
		})
	}
}

// A profile from a file is repeated only up to 100 bytes, by both commands.
func TestALongProfileIsNotRepeated(t *testing.T) {
	assert.Equal(t, `the profile "`+strings.Repeat("a", 100)+`"`, profileOfFile(strings.Repeat("a", 100)))
	assert.Equal(t, "a profile", profileOfFile(strings.Repeat("a", 101)))

	long := strings.Repeat("a", 101)
	path := filepath.Join(t.TempDir(), "request.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"coverage":{"min_freshness":1},"profile":"`+long+`","subject":{"full_history":null}}`), 0o600))
	_, _, err := requestOf(path, "application/json")
	require.ErrorContains(t, err, "--request is under a profile, which this capsulectl does not support")

	r := newStoreRig(t)
	_, err = invoke(t, "", "request", "--profile", r.p.Name, "--request", path, "--responder", "seller", "--output", filepath.Join(r.dir, "sent"))
	require.ErrorContains(t, err, "--request is under a profile, not the one this command asks under")
	assert.NotContains(t, err.Error(), long)
}

// The other refusals keep their reason.
func TestAMalformedRequestKeepsItsReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), "request.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"coverage":{"min_freshness":1}}`), 0o600))
	_, _, err := requestOf(path, "application/json")
	require.EqualError(t, err, "--request is not a conforming evidence request (request_malformed): subject is missing")
}

// Both sides of a refusal for the profile version are told what to do (#1308).
func TestARefusalForTheProfileVersionSaysWhatToDo(t *testing.T) {
	for name, c := range map[string]struct{ profile, want string }{
		"earlier":      {`evidence-interop/1`, "the asking side has to update capsulectl and its plugins together"},
		"later":        {`evidence-interop/4`, "later version than this side supports: update capsulectl"},
		"another name": {`something-else/9`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newStoreRig(t)
			path := filepath.Join(r.dir, "asked")
			require.NoError(t, os.WriteFile(path, []byte(`{"coverage":{"min_freshness":1},"nonce":"n","profile":"`+c.profile+`","subject":{"full_history":null}}`), 0o600))
			got := r.run(t, "respond", "--request", path, "--requester", buyerKey, "--output", filepath.Join(r.dir, "reply"))
			assert.Equal(t, "refusal", got["outcome"])
			assert.Equal(t, "profiles supported: evidence-interop/3", got["detail"])
			if c.want == "" {
				assert.NotContains(t, got, "next")
				return
			}
			assert.Contains(t, got["next"], c.want)
		})
	}

	const earlier, later = "supports only earlier versions: it has to update", "supports a later version: update capsulectl"
	for detail, want := range map[string]string{
		"profiles supported: evidence-interop/0, evidence-interop/1":                earlier,
		"profiles supported: evidence-interop/4":                                    later,
		"profiles supported: evidence-interop/2, evidence-interop/4":                later,
		"profiles supported: evidence-interop/3":                                    "",
		"profiles supported: something-else/1":                                      "",
		"profiles supported: evidence-interop/1, run this command":                  "",
		"profiles supported: ":                                                      "",
		"this book cannot answer evidence-interop/3: its log uses the older format": "",
		"": "",
	} {
		if want == "" {
			assert.Empty(t, NextAfterRefusal(evidencerequest.ReasonRequestMalformed, detail), detail)
		} else {
			assert.Contains(t, NextAfterRefusal(evidencerequest.ReasonRequestMalformed, detail), want, detail)
		}
	}
}

// A refusal's detail is unsigned: on a refusal signed for another reason it
// never leads to the advice to update.
func TestOnlyASignedVersionRefusalSaysToUpdate(t *testing.T) {
	r := newStoreRig(t)
	seed, err := os.ReadFile(filepath.Join(r.dir, "signing.seed"))
	require.NoError(t, err)
	raw, err := hex.DecodeString(string(seed))
	require.NoError(t, err)
	ask := filepath.Join(r.dir, "ask")
	require.NoError(t, os.WriteFile(ask, []byte(`{"subject":{"full_history":null},"coverage":{"min_freshness":1}}`), 0o600))
	for reason, want := range map[string]string{
		evidencerequest.ReasonRequestMalformed: "it has to update capsulectl and its plugins together",
		evidencerequest.ReasonPolicyDeclined:   "",
	} {
		sent := r.run(t, "request", "--request", ask, "--responder", "seller", "--output", filepath.Join(r.dir, reason))
		refusal, err := evidencerequest.Refusal{
			RequestDigest: sent["request_digest"].(string), Reason: reason, IssuedAt: evidencerequest.ProfileTime(time.Now()), KeyID: r.public,
		}.SignUnder(t.Context(), seedSigner(raw), evidencerequest.ProfileID)
		require.NoError(t, err)
		refusal.Detail = "profiles supported: evidence-interop/0, evidence-interop/1"
		reply, err := json.Marshal(refusal)
		require.NoError(t, err)
		path := filepath.Join(r.dir, reason+".reply")
		require.NoError(t, os.WriteFile(path, reply, 0o600))
		got := r.run(t, "request", "--for", sent["record_id"].(string), "--response", path, "--responder-key", r.public, "--responder-checkpoint-key", r.public)
		assert.Equal(t, reason, got["reason"])
		if want == "" {
			assert.NotContains(t, got, "next")
			continue
		}
		assert.Contains(t, got["next"], want)
	}
}

type seedSigner []byte

func (s seedSigner) Sign(_ context.Context, message []byte) ([]byte, error) {
	return ed25519.Sign(ed25519.NewKeyFromSeed(s), message), nil
}
