// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runPinCLI executes the real CLI pipeline (runTo) without mutating os.Args
// and returns the exact stdout bytes, exact stderr bytes, and exit code.
func runPinCLI(t *testing.T, ctx context.Context, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	outFile, err := os.CreateTemp(t.TempDir(), "stdout-*")
	require.NoError(t, err)
	root, _ := buildTreeFor(false, args, nil)
	root.SetArgs(args)
	var errBuf bytes.Buffer
	code = runTo(ctx, root, "capsulectl", outFile, &errBuf)
	require.NoError(t, outFile.Close())
	raw, err := os.ReadFile(outFile.Name())
	require.NoError(t, err)
	return string(raw), errBuf.String(), code
}

func fixedPinKey(seedByte byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, ed25519.SeedSize))
}

func TestMonkeypatch1PinHTTPAsk(t *testing.T) {
	key := fixedPinKey(0x21)
	deadline := time.Date(2030, 12, 20, 0, 0, 0, 0, time.UTC)

	newFixture := func(t *testing.T) (dir, reqPath, outPath string, octets, answer []byte) {
		t.Helper()
		dir = t.TempDir()
		octets = requestWith(t, "pin-ask-1", deadline)
		reqPath = filepath.Join(dir, "request.json")
		require.NoError(t, os.WriteFile(reqPath, octets, 0o600))
		outPath = filepath.Join(dir, "reply.json")
		answer = answerFor(t, key, octets)
		return dir, reqPath, outPath, octets, answer
	}

	t.Run("200 envelope via origin discovery", func(t *testing.T) {
		_, reqPath, outPath, octets, answer := newFixture(t)
		r := newHTTPResponder(t, goodManifest, reply200(answer))

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "ask", "--request", reqPath, "--origin", r.URL, "--output", outPath, "--allow-private-network")
		assert.Equal(t, 0, code)
		assert.Equal(t, "", stderr)
		wantOut := fmt.Sprintf(
			`{"content_type":"application/json","http_status":200,"manifest_drafts":["draft-mih-agent-evidence-request-04"],"outcome":"envelope","output":%q,"reply_digest":%q,"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"answered","voice":"silent"}`+"\n",
			outPath, requestDigest(answer), requestDigest(octets), r.URL+"/evidence/request",
		)
		assert.Equal(t, wantOut, stdout)

		written, err := os.ReadFile(outPath)
		require.NoError(t, err)
		assert.Equal(t, answer, written)
		info, err := os.Stat(outPath)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})

	t.Run("202 deferred with HTTP-date Retry-After", func(t *testing.T) {
		_, reqPath, outPath, octets, _ := newFixture(t)
		r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Location", "/evidence/status")
			w.Header().Set("Retry-After", "Sat, 19 Dec 2026 00:01:30 GMT")
			w.WriteHeader(http.StatusAccepted)
		})

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "ask", "--request", reqPath, "--origin", r.URL, "--output", outPath, "--allow-private-network")
		assert.Equal(t, 3, code)
		assert.Equal(t, "capsulectl: verification incomplete\n", stderr)
		wantOut := fmt.Sprintf(
			`{"http_status":202,"location":%q,"manifest_drafts":["draft-mih-agent-evidence-request-04"],"notes":["the responder asks not to be read before 2026-12-19T00:01:30Z: pass it to `+"`http poll --wait --not-before`"+`","after the deadline, read the status resource once with `+"`http poll --location`"+` before recording an absence"],"request_digest":%q,"request_url":%q,"retry_after":"2026-12-19T00:01:30Z","spec_version":"capsule-cli-result/v1","status":"pending","voice":"silent","why":"HTTP 202: the answer was deferred","available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial","retryable":false}`+"\n",
			r.URL+"/evidence/status", requestDigest(octets), r.URL+"/evidence/request",
		)
		assert.Equal(t, wantOut, stdout)
		assert.NoFileExists(t, outPath)
	})

	t.Run("202 deferred with delta-seconds Retry-After uses live clock", func(t *testing.T) {
		_, reqPath, outPath, octets, _ := newFixture(t)
		r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Location", "/evidence/status")
			w.Header().Set("Retry-After", "300")
			w.WriteHeader(http.StatusAccepted)
		})

		before := time.Now().UTC()
		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "ask", "--request", reqPath, "--origin", r.URL, "--output", outPath, "--allow-private-network")
		after := time.Now().UTC()
		assert.Equal(t, 3, code)
		assert.Equal(t, "capsulectl: verification incomplete\n", stderr)

		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &got), stdout)
		retryStr, ok := got["retry_after"].(string)
		require.True(t, ok, stdout)
		retryAt, err := time.Parse(time.RFC3339Nano, retryStr)
		require.NoError(t, err)
		assert.False(t, retryAt.Before(before.Add(300*time.Second)), "retry_after %v before %v", retryAt, before.Add(300*time.Second))
		assert.False(t, retryAt.After(after.Add(300*time.Second)), "retry_after %v after %v", retryAt, after.Add(300*time.Second))

		wantOut := fmt.Sprintf(
			`{"http_status":202,"location":%q,"manifest_drafts":["draft-mih-agent-evidence-request-04"],"notes":["the responder asks not to be read before %s: pass it to `+"`http poll --wait --not-before`"+`","after the deadline, read the status resource once with `+"`http poll --location`"+` before recording an absence"],"request_digest":%q,"request_url":%q,"retry_after":%q,"spec_version":"capsule-cli-result/v1","status":"pending","voice":"silent","why":"HTTP 202: the answer was deferred","available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial","retryable":false}`+"\n",
			r.URL+"/evidence/status", retryStr, requestDigest(octets), r.URL+"/evidence/request", retryStr,
		)
		assert.Equal(t, wantOut, stdout)
		assert.NoFileExists(t, outPath)
	})

	t.Run("direct private address refused without opt-in", func(t *testing.T) {
		_, reqPath, outPath, octets, _ := newFixture(t)
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(tlsSrv.Close)
		target := tlsSrv.URL + "/evidence/request"

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "ask", "--request", reqPath, "--request-url", target, "--output", outPath)
		assert.Equal(t, 3, code)
		assert.Equal(t, "capsulectl: verification incomplete\n", stderr)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &got), stdout)
		why, _ := got["why"].(string)
		assert.Contains(t, why, "not a public address")
		wantOut := fmt.Sprintf(
			`{"notes":["nothing arrived in the reply position: the request is still pending; record `+"`request --absent-until`"+` only once the window has closed"],"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"pending","voice":"silent","why":%q,"available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial","retryable":false}`+"\n",
			requestDigest(octets), target, why,
		)
		assert.Equal(t, wantOut, stdout)
		assert.NoFileExists(t, outPath)
	})

	t.Run("401 unauthorized leaves request pending with signing hint", func(t *testing.T) {
		_, reqPath, outPath, octets, _ := newFixture(t)
		r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
			w.WriteHeader(http.StatusUnauthorized)
		})

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "ask", "--request", reqPath, "--origin", r.URL, "--output", outPath, "--allow-private-network")
		assert.Equal(t, 3, code)
		assert.Equal(t, "capsulectl: verification incomplete\n", stderr)
		wantOut := fmt.Sprintf(
			`{"http_status":401,"manifest_drafts":["draft-mih-agent-evidence-request-04"],"notes":["HTTP 401: the responder may require a signed request (Evidence Request -05 \"Requester Authentication\"): add --signing-key-file SEED_FILE","nothing arrived in the reply position: the request is still pending; record `+"`request --absent-until`"+` only once the window has closed"],"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"pending","voice":"silent","why":"HTTP 401 is not a reply","available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial","retryable":false}`+"\n",
			requestDigest(octets), r.URL+"/evidence/request",
		)
		assert.Equal(t, wantOut, stdout)
		assert.NoFileExists(t, outPath)
	})

	t.Run("200 invalid reply saves bytes and exits 2", func(t *testing.T) {
		_, reqPath, outPath, octets, _ := newFixture(t)
		bad := []byte(`{"artifact_digest":"00","reason":"policy_declined"}`)
		r := newHTTPResponder(t, goodManifest, reply200(bad))

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "ask", "--request", reqPath, "--origin", r.URL, "--output", outPath, "--allow-private-network")
		assert.Equal(t, 2, code)
		wantErr := "the responder sent a reply that fails the reply rules; it is saved and is not an absence: the reply carries both artifact_digest and reason"
		assert.Equal(t, "capsulectl: "+wantErr+"\n", stderr)
		wantOut := fmt.Sprintf(
			`{"content_type":"application/json","http_status":200,"manifest_drafts":["draft-mih-agent-evidence-request-04"],"output":%q,"reply_digest":%q,"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"invalid_reply","voice":"silent","why":"the reply carries both artifact_digest and reason","available_actions":[],"error_class":"invalid_input","reason":"Something in the request was not right.","requirement":"input","retryable":false}`+"\n",
			outPath, requestDigest(bad), requestDigest(octets), r.URL+"/evidence/request",
		)
		assert.Equal(t, wantOut, stdout)
		saved, err := os.ReadFile(outPath)
		require.NoError(t, err)
		assert.Equal(t, bad, saved)
	})

	t.Run("existing output fails before POST and leaves file untouched", func(t *testing.T) {
		_, reqPath, outPath, _, answer := newFixture(t)
		sentinel := []byte("sentinel-existing-file\n")
		require.NoError(t, os.WriteFile(outPath, sentinel, 0o600))
		r := newHTTPResponder(t, goodManifest, reply200(answer))

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "ask", "--request", reqPath, "--origin", r.URL, "--output", outPath, "--allow-private-network")
		assert.Equal(t, 2, code)
		wantErr := outPath + " exists: --output is a new file, the reply is never written over another"
		assert.Equal(t, "capsulectl: "+wantErr+"\n", stderr)
		wantOut := fmt.Sprintf(
			`{"available_actions":[],"error":%q,"error_class":"invalid_input","hold":true,"reason":"Something in the request was not right.","requirement":"input","retryable":false,"say":"I didn't do that, and nothing was recorded, changed or sent.\nThere is already a file named %s, and I don't write over files. Choose another name.","spec_version":"capsule-cli-result/v1","voice":"error"}`+"\n",
			wantErr, filepath.Base(outPath),
		)
		assert.Equal(t, wantOut, stdout)
		assert.Empty(t, r.posted)
		kept, err := os.ReadFile(outPath)
		require.NoError(t, err)
		assert.Equal(t, sentinel, kept)
	})
}

func TestMonkeypatch1PinHTTPPoll(t *testing.T) {
	key := fixedPinKey(0x22)
	pastDeadline := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	futureDeadline := time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)

	newFixture := func(t *testing.T, dl time.Time) (reqPath, outPath string, octets, answer []byte) {
		t.Helper()
		dir := t.TempDir()
		octets = requestWith(t, "pin-poll-1", dl)
		reqPath = filepath.Join(dir, "request.json")
		require.NoError(t, os.WriteFile(reqPath, octets, 0o600))
		outPath = filepath.Join(dir, "reply.json")
		answer = answerFor(t, key, octets)
		return reqPath, outPath, octets, answer
	}

	t.Run("single read 204 after deadline", func(t *testing.T) {
		reqPath, outPath, octets, _ := newFixture(t, pastDeadline)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "poll", "--request", reqPath, "--location", srv.URL+"/s", "--output", outPath, "--allow-private-network")
		assert.Equal(t, 3, code)
		assert.Equal(t, "capsulectl: verification incomplete\n", stderr)
		wantOut := fmt.Sprintf(
			`{"http_status":204,"notes":["the window has closed and the final read found nothing: record `+"`request --absent-until`"+`"],"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"pending","voice":"silent","why":"HTTP 204: still pending","available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial","retryable":false}`+"\n",
			requestDigest(octets), srv.URL+"/s",
		)
		assert.Equal(t, wantOut, stdout)
		assert.NoFileExists(t, outPath)
	})

	t.Run("single read 200 envelope", func(t *testing.T) {
		reqPath, outPath, octets, answer := newFixture(t, pastDeadline)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
			_, _ = w.Write(answer)
		}))
		t.Cleanup(srv.Close)

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "poll", "--request", reqPath, "--location", srv.URL+"/s", "--output", outPath, "--allow-private-network")
		assert.Equal(t, 0, code)
		assert.Equal(t, "", stderr)
		wantOut := fmt.Sprintf(
			`{"content_type":"application/json","http_status":200,"outcome":"envelope","output":%q,"reply_digest":%q,"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"answered","voice":"silent"}`+"\n",
			outPath, requestDigest(answer), requestDigest(octets), srv.URL+"/s",
		)
		assert.Equal(t, wantOut, stdout)
		saved, err := os.ReadFile(outPath)
		require.NoError(t, err)
		assert.Equal(t, answer, saved)
	})

	t.Run("single read refuses private address without opt-in", func(t *testing.T) {
		reqPath, outPath, octets, _ := newFixture(t, pastDeadline)
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(tlsSrv.Close)

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "poll", "--request", reqPath, "--location", tlsSrv.URL+"/s", "--output", outPath)
		assert.Equal(t, 3, code)
		assert.Equal(t, "capsulectl: verification incomplete\n", stderr)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &got), stdout)
		why, _ := got["why"].(string)
		assert.Contains(t, why, "not a public address")
		wantOut := fmt.Sprintf(
			`{"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"pending","voice":"silent","why":%q,"available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial","retryable":false}`+"\n",
			requestDigest(octets), tlsSrv.URL+"/s", why,
		)
		assert.Equal(t, wantOut, stdout)
		assert.NoFileExists(t, outPath)
	})

	t.Run("wait 204 Retry-After 0 then 200 envelope", func(t *testing.T) {
		reqPath, outPath, octets, answer := newFixture(t, futureDeadline)
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
			_, _ = w.Write(answer)
		}))
		t.Cleanup(srv.Close)

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "poll", "--request", reqPath, "--location", srv.URL+"/s", "--output", outPath, "--allow-private-network", "--wait")
		assert.Equal(t, 0, code)
		assert.Equal(t, "", stderr)
		assert.Equal(t, int32(2), calls.Load())
		wantOut := fmt.Sprintf(
			`{"content_type":"application/json","http_status":200,"outcome":"envelope","output":%q,"reply_digest":%q,"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"answered","voice":"silent"}`+"\n",
			outPath, requestDigest(answer), requestDigest(octets), srv.URL+"/s",
		)
		assert.Equal(t, wantOut, stdout)
		saved, err := os.ReadFile(outPath)
		require.NoError(t, err)
		assert.Equal(t, answer, saved)
	})

	t.Run("wait dropped connection before window retries and saves answer", func(t *testing.T) {
		reqPath, outPath, octets, answer := newFixture(t, futureDeadline)
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				hj, _, _ := w.(http.Hijacker).Hijack()
				_ = hj.Close()
				return
			}
			w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
			_, _ = w.Write(answer)
		}))
		t.Cleanup(srv.Close)

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "poll", "--request", reqPath, "--location", srv.URL+"/s", "--output", outPath, "--allow-private-network", "--wait")
		assert.Equal(t, 0, code)
		assert.Equal(t, "", stderr)
		assert.Equal(t, int32(2), calls.Load())
		wantOut := fmt.Sprintf(
			`{"content_type":"application/json","http_status":200,"outcome":"envelope","output":%q,"reply_digest":%q,"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"answered","voice":"silent"}`+"\n",
			outPath, requestDigest(answer), requestDigest(octets), srv.URL+"/s",
		)
		assert.Equal(t, wantOut, stdout)
		saved, err := os.ReadFile(outPath)
		require.NoError(t, err)
		assert.Equal(t, answer, saved)
	})

	t.Run("wait hits max-retries cap with backoff jitter", func(t *testing.T) {
		reqPath, outPath, octets, _ := newFixture(t, futureDeadline)
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "poll", "--request", reqPath, "--location", srv.URL+"/s", "--output", outPath, "--allow-private-network", "--wait", "--max-retries", "2")
		assert.Equal(t, 3, code)
		assert.Equal(t, "capsulectl: verification incomplete\n", stderr)
		assert.Equal(t, int32(2), calls.Load())
		wantOut := fmt.Sprintf(
			`{"http_status":204,"notes":["stopped after 2 reads that found nothing (--max-retries): %s"],"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"pending","voice":"silent","why":"HTTP 204: still pending","available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial","retryable":false}`+"\n",
			stillDue, requestDigest(octets), srv.URL+"/s",
		)
		assert.Equal(t, wantOut, stdout)
		assert.NoFileExists(t, outPath)
	})

	t.Run("wait cancelled during sleep before not-before sends no GET", func(t *testing.T) {
		reqPath, outPath, octets, _ := newFixture(t, futureDeadline)
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		notBefore := time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339)

		stdout, stderr, code := runPinCLI(t, ctx,
			"http", "poll", "--request", reqPath, "--location", srv.URL+"/s", "--output", outPath, "--allow-private-network", "--wait", "--not-before", notBefore)
		assert.Equal(t, 3, code)
		assert.Equal(t, "capsulectl: verification incomplete\n", stderr)
		assert.Zero(t, calls.Load())
		wantOut := fmt.Sprintf(
			`{"notes":[%q],"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"pending","voice":"silent","why":"stopped before the window closed: context deadline exceeded","available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial","retryable":false}`+"\n",
			stillDue, requestDigest(octets), srv.URL+"/s",
		)
		assert.Equal(t, wantOut, stdout)
		assert.NoFileExists(t, outPath)
	})

	t.Run("wait 401 before window stops with signing hint and stillDue", func(t *testing.T) {
		reqPath, outPath, octets, _ := newFixture(t, futureDeadline)
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		t.Cleanup(srv.Close)

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"http", "poll", "--request", reqPath, "--location", srv.URL+"/s", "--output", outPath, "--allow-private-network", "--wait")
		assert.Equal(t, 3, code)
		assert.Equal(t, "capsulectl: verification incomplete\n", stderr)
		assert.Equal(t, int32(1), calls.Load())
		wantOut := fmt.Sprintf(
			`{"http_status":401,"notes":[%q,%q],"request_digest":%q,"request_url":%q,"spec_version":"capsule-cli-result/v1","status":"pending","voice":"silent","why":"HTTP 401 is not a reply","available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial","retryable":false}`+"\n",
			signatureHint(401), stillDue, requestDigest(octets), srv.URL+"/s",
		)
		assert.Equal(t, wantOut, stdout)
		assert.NoFileExists(t, outPath)
	})
}

func TestMonkeypatch1PinRespondSigned(t *testing.T) {
	r := newStoreRig(t)
	buyer := hex.EncodeToString(signedBuyer.Public().(ed25519.PublicKey))
	published := r.run(t, "publish", "--request", r.request, "--counterparty", buyer)
	r.run(t, "cll", "checkpoint", "create")
	recordID := published["capsule_id"].(string)

	reqJSON := func(nonce string) string {
		return `{"coverage":{"min_freshness":1},"nonce":"` + nonce + `","profile":"evidence-interop/3","subject":{"record":"` + recordID + `"}}`
	}

	now := time.Now().UTC()
	body, head := signedRequest(t, r, "pin-ok", reqJSON("pin-n1"), signedBuyer, now)
	reqDigest := BytesDigest([]byte(reqJSON("pin-n1")))
	out1 := filepath.Join(r.dir, "pin-reply-1.json")

	// 1. Success: exact full stdout, empty stderr, exit 0, reply file + stored retry file.
	before := time.Now().UTC()
	stdout1, stderr1, code1 := runPinCLI(t, t.Context(),
		"respond", "--profile", r.p.Name, "--request", body, "--request-head", head, "--target-uri", signedURI, "--output", out1)
	after := time.Now().UTC()
	assert.Equal(t, 0, code1)
	assert.Equal(t, "", stderr1)

	var res1 EvidenceRespondResult
	require.NoError(t, json.Unmarshal([]byte(stdout1), &res1), stdout1)
	require.NotEmpty(t, res1.RecordID)
	wantOut1 := fmt.Sprintf(
		`{"outcome":"artifact","output":%q,"record_id":%q,"relationship":"counterparty","request_digest":%q,"spec_version":"capsule-cli-result/v1","voice":"silent"}`+"\n",
		out1, res1.RecordID, reqDigest,
	)
	assert.Equal(t, wantOut1, stdout1)

	reply1, err := os.ReadFile(out1)
	require.NoError(t, err)
	require.NotEmpty(t, reply1)
	storedPath := replyPath(r.p, buyer, "nonce\npin-n1")
	storedRaw, err := os.ReadFile(storedPath)
	require.NoError(t, err)
	var kept storedReply
	require.NoError(t, json.Unmarshal(storedRaw, &kept))
	assert.Equal(t, reqDigest, kept.RequestDigest)
	assert.Equal(t, reply1, kept.Reply)
	assert.False(t, kept.StoredAt.Before(before.Add(-time.Second)))
	assert.False(t, kept.StoredAt.After(after.Add(time.Second)))
	recordsAfterFirst := r.records(t)

	// 2. Retry of identical bytes returns byte-for-byte identical reply and adds no log record.
	out2 := filepath.Join(r.dir, "pin-reply-2.json")
	stdout2, stderr2, code2 := runPinCLI(t, t.Context(),
		"respond", "--profile", r.p.Name, "--request", body, "--request-head", head, "--target-uri", signedURI, "--output", out2)
	assert.Equal(t, 0, code2)
	assert.Equal(t, "", stderr2)
	wantOut2 := fmt.Sprintf(
		`{"outcome":"artifact","output":%q,"record_id":%q,"relationship":"counterparty","request_digest":%q,"spec_version":"capsule-cli-result/v1","voice":"silent"}`+"\n",
		out2, res1.RecordID, reqDigest,
	)
	assert.Equal(t, wantOut2, stdout2)
	reply2, err := os.ReadFile(out2)
	require.NoError(t, err)
	assert.Equal(t, reply1, reply2)
	assert.Equal(t, recordsAfterFirst, r.records(t))

	// 3. Expired signature (clock check at signedNow): refused, exit 0, not stored in replies/, no log record.
	oldBody, oldHead := signedRequest(t, r, "pin-old", reqJSON("pin-old-1"), signedBuyer, now.Add(-10*time.Minute))
	oldDigest := BytesDigest([]byte(reqJSON("pin-old-1")))
	outOld := filepath.Join(r.dir, "pin-old.json")
	stdoutOld, stderrOld, codeOld := runPinCLI(t, t.Context(),
		"respond", "--profile", r.p.Name, "--request", oldBody, "--request-head", oldHead, "--target-uri", signedURI, "--output", outOld)
	assert.Equal(t, 0, codeOld)
	assert.Equal(t, "", stderrOld)
	wantOutOld := fmt.Sprintf(
		`{"outcome":"refusal","output":%q,"reason":"request_unauthenticated","request_digest":%q,"spec_version":"capsule-cli-result/v1","voice":"silent"}`+"\n",
		outOld, oldDigest,
	)
	assert.Equal(t, wantOutOld, stdoutOld)
	assert.FileExists(t, outOld)
	assert.NoFileExists(t, replyPath(r.p, buyer, "nonce\npin-old-1"))
	assert.Equal(t, recordsAfterFirst, r.records(t))

	// 4. Pre-write failure: existing --output fails exit 2 and leaves file and log untouched.
	sentinel := []byte("do-not-overwrite\n")
	existing := filepath.Join(r.dir, "existing.json")
	require.NoError(t, os.WriteFile(existing, sentinel, 0o600))
	stdoutEx, stderrEx, codeEx := runPinCLI(t, t.Context(),
		"respond", "--profile", r.p.Name, "--request", body, "--request-head", head, "--target-uri", signedURI, "--output", existing)
	assert.Equal(t, 2, codeEx)
	wantErrEx := existing + " exists: --output is a new file, never written over another"
	assert.Equal(t, "capsulectl: "+wantErrEx+"\n", stderrEx)
	wantExOut := fmt.Sprintf(
		`{"available_actions":[],"error":%q,"error_class":"invalid_input","hold":true,"reason":"Something in the request was not right.","requirement":"input","retryable":false,"say":"I couldn't do that the way it was asked. I'll check whether any part of it was done before I try again.\nSomething in the request was not right.","spec_version":"capsule-cli-result/v1","voice":"error"}`+"\n",
		wantErrEx,
	)
	assert.Equal(t, wantExOut, stdoutEx)
	keptSentinel, err := os.ReadFile(existing)
	require.NoError(t, err)
	assert.Equal(t, sentinel, keptSentinel)
	assert.Equal(t, recordsAfterFirst, r.records(t))

	// 5. Mid-write failure: --output under a regular file (ENOTDIR) fails in printReply AFTER
	// keeping the reply; stdout carries the signed reply bytes so they are not lost.
	midBody, midHead := signedRequest(t, r, "pin-mid", reqJSON("pin-mid-1"), signedBuyer, now)
	badOut := filepath.Join(r.request, "reply.json")
	stdoutMid, stderrMid, codeMid := runPinCLI(t, t.Context(),
		"respond", "--profile", r.p.Name, "--request", midBody, "--request-head", midHead, "--target-uri", signedURI, "--output", badOut)
	assert.Equal(t, 1, codeMid)
	assert.Contains(t, stderrMid, "capsulectl: ")
	assert.NoFileExists(t, badOut)
	assert.FileExists(t, replyPath(r.p, buyer, "nonce\npin-mid-1"))
	var midOut map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdoutMid), &midOut), stdoutMid)
	assert.Equal(t, "artifact", midOut["outcome"])
	assert.Equal(t, "counterparty", midOut["relationship"])
	assert.Equal(t, "operation_failed", midOut["error_class"])
	assert.NotEmpty(t, midOut["response"])
	assert.Equal(t, "", midOut["output"])
}

func TestMonkeypatch1PinWitnessDelivery(t *testing.T) {
	t.Run("CommitWitness records live whole-second TimedOutAt and keeps marks on re-arm", func(t *testing.T) {
		_, store, _, _ := witnessReceiptFixture(t)
		defer func() { require.NoError(t, store.Close()) }()
		view := selectedWitness{WitnessStateStore: store, id: "service-test", size: 1}
		current, err := store.GetWitness(t.Context(), "service-test", 1)
		require.NoError(t, err)
		next := current
		next.Attempts++
		next.LastError = timedOutError
		view, submitter := view.recording(failingSubmitter{classifySubmitError(context.DeadlineExceeded, true)})
		_, _ = submitter.Submit(t.Context(), current.Checkpoint)

		before := time.Now()
		require.NoError(t, view.CommitWitness(t.Context(), current.Attempts, next))
		after := time.Now()

		saved, err := store.GetWitness(t.Context(), "service-test", 1)
		require.NoError(t, err)
		assert.Equal(t, timedOutError, saved.LastError)
		require.NotNil(t, saved.Marks.TimedOutAt)
		assert.True(t, saved.Marks.TimedOutAt.Equal(saved.Marks.TimedOutAt.Truncate(time.Second)), "whole second")
		assert.False(t, saved.Marks.TimedOutAt.Before(before.Truncate(time.Second)))
		assert.False(t, saved.Marks.TimedOutAt.After(ceilSecond(after)))

		rearmed := saved
		rearmed.NextAttemptAt = saved.Marks.TimedOutAt.Add(time.Hour)
		require.NoError(t, view.CommitWitness(t.Context(), saved.Attempts, rearmed))
		kept, err := store.GetWitness(t.Context(), "service-test", 1)
		require.NoError(t, err)
		assert.Equal(t, saved.Marks, kept.Marks)
	})

	t.Run("deliverSelected raises 409 NextAttemptAt to live clock and receipt clears marks", func(t *testing.T) {
		store, rows := checkpointRows(t, 2)
		first, second := rows[0].CheckpointSize, rows[1].CheckpointSize
		pastNow := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
		for _, sz := range []uint64{first, second} {
			cur, err := store.GetWitness(t.Context(), "service-test", sz)
			require.NoError(t, err)
			cur.NextAttemptAt = pastNow
			require.NoError(t, store.CommitWitness(t.Context(), cur.Attempts, cur))
		}
		w := newTipWitness(t)
		w.refuse[second] = 1

		before := time.Now()
		got, err := deliverSelected(t.Context(), store, "service-test", second, w, acceptAll{}, nil, pastNow, time.Time{})
		require.NoError(t, err)
		require.True(t, rearmable(got))
		assert.False(t, got.NextAttemptAt.Before(ceilSecond(before)), "NextAttemptAt %v < %v", got.NextAttemptAt, ceilSecond(before))

		got, err = deliverSelected(t.Context(), store, "service-test", second, w, acceptAll{}, nil, got.NextAttemptAt.Add(2*time.Minute), time.Time{})
		require.NoError(t, err)
		require.NotNil(t, got.Receipt)
		assert.Equal(t, cll.WitnessMarks{Version: cll.WitnessMarksVersion}, got.Marks)
		assert.Equal(t, []uint64{first, second, second}, w.sent)
	})

	t.Run("cll checkpoint publish CLI unreachable witness stderr stdout exit and disk state", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		p, key := profileFixture(t)
		p.Type = "jsonl"
		p.Log = LogCLL
		p.Connection.Host, p.Connection.Port, p.Connection.TLS = "", 0, ""
		p.Connection.Database = t.TempDir()
		p.Credentials.Username = ""
		p.Checkpoint.Endpoint = "https://127.0.0.1:1"
		p.Checkpoint.PublicKey = p.TrustedKeys[0]
		target, err := OpenTarget(t.Context(), p, UseInitialization)
		require.NoError(t, err)
		target.Profile = p
		require.NoError(t, SaveProfile(p, false))
		req, err := ParseRequest(requestFixture(t))
		require.NoError(t, err)
		_, err = target.Publish(t.Context(), req, key)
		require.NoError(t, err)
		require.NoError(t, target.Close())
		_, err = invoke(t, "", "cll", "checkpoint", "create", "--profile", p.Name)
		require.NoError(t, err)

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"cll", "checkpoint", "publish", "--profile", p.Name, "--checkpoint", "1")
		assert.Equal(t, 4, code)
		wantStderr := "capsulectl: operation durably saved; delivery pending, retry the same frozen request and target: the witness at https://127.0.0.1:1 could not be reached or sent no usable answer (connection refused, name not found, no network, or a reply that was not a valid witness response): check the checkpoint endpoint in the profile and that the service is running; on an agent host that asks before network access, the site may need a standing grant. pending: it is tried again on a later capsulectl run, after a wait that grows up to an hour.\n"
		assert.Equal(t, wantStderr, stderr)
		var out map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &out), stdout)
		assert.Equal(t, "UNRESOLVED", out["status"])
		assert.Equal(t, true, out["retryable"])
		assert.Equal(t, "pending", out["requirement"])
		assert.Equal(t, "capsule-cli-result/v1", out["spec_version"])
		assert.Equal(t, "silent", out["voice"])
		_, hasError := out["error"]
		assert.False(t, hasError)
		assert.Equal(t, "pending", out["state"])
		assert.Equal(t, float64(1), out["attempts"])
		assert.Nil(t, out["receipt"])
		service, err := ServiceID(p)
		require.NoError(t, err)
		reopened, err := OpenTarget(t.Context(), p, UseCLL)
		require.NoError(t, err)
		defer func() { require.NoError(t, reopened.Close()) }()
		st, err := reopened.Log.GetWitness(t.Context(), service, 1)
		require.NoError(t, err)
		assert.Equal(t, uint32(1), st.Attempts)
		assert.Nil(t, st.Receipt)
		assert.NotEmpty(t, st.LastError)
	})
}

func TestMonkeypatch1PinVerifyUCPCheckout(t *testing.T) {
	t.Run("valid checkout", func(t *testing.T) {
		before := time.Now().UTC().Truncate(time.Second)
		stdout, stderr, code := runPinCLI(t, t.Context(), ucpArgs(nil)...)
		after := time.Now().UTC().Add(time.Second)
		assert.Equal(t, 0, code)
		assert.Equal(t, "", stderr)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &got), stdout)
		checkedAtStr, _ := got["checked_at"].(string)
		checkedAt, err := time.Parse(time.RFC3339Nano, checkedAtStr)
		require.NoError(t, err)
		assert.False(t, checkedAt.Before(before))
		assert.False(t, checkedAt.After(after))
		assert.True(t, strings.HasSuffix(checkedAtStr, "Z"), "UTC timestamp: %s", checkedAtStr)
		want := fmt.Sprintf(
			`{"checked_at":%q,"covers":"valid means: this checkout is signed with a key, and its records with record keys, of the profile you retained for this seller, and they match it. It does not say that the seller is honest or will deliver.","expiry":"no expiry was stated","properties":[{"property":"native_check","status":"PASS","method":"ucp-schema validate --response --op read, UCP v2026-08-25","detail":{"check":"ucp.checkout.schema","object":"ucp.checkout"}},{"property":"native_check","status":"PASS","method":"UCP AP2 Mandates §Business Authorization","detail":{"check":"ucp.merchant_authorization.present","object":"ucp.checkout"}},{"property":"native_check","status":"PASS","method":"RFC 7515 Appendix F detached JWS","detail":{"check":"ucp.merchant_authorization.form","object":"ucp.checkout"}},{"property":"native_check","status":"PASS","method":"AP2 v0.2 algorithm rule","detail":{"check":"ucp.merchant_authorization.alg","object":"ucp.checkout"}},{"property":"native_check","status":"PASS","method":"retained keys[] (https://shop.example/.well-known/ucp)","detail":{"check":"ucp.merchant_authorization.key","object":"ucp.checkout"}},{"property":"native_check","status":"PASS","method":"ES256 over JWS signing input of JCS(checkout − ap2)","detail":{"check":"ucp.merchant_authorization.signature","object":"ucp.checkout"}},{"property":"ucp.business_trust","status":"NOT_CHECKED","method":"relying party policy (unnamed)","detail":"no business-origin policy was supplied"},{"property":"native_check","status":"PASS","method":"docs/interop/ucp-extension.md §3, §6: the retained profile's config.record_kids name keys[] entries; the record keys are the OKP/Ed25519 and ML-DSA (AKP) ones that may verify; the profile is that of the transaction's origin","detail":{"check":"ucp.evidence_link.profile","object":"ucp.evidence_link"}},{"property":"native_check","status":"PASS","method":"agent-action-capsule docs/interop/ucp-extension.md §4, §5: the member's form","detail":{"check":"ucp.evidence_link.member","object":"ucp.evidence_link"}},{"property":"native_check","status":"NOT_CHECKED","method":"docs/interop/ucp-extension.md §4: the extension member of the mandate's embedded checkout equals the session's (compared; not a buyer authorization)","detail":{"check":"ucp.evidence_link.mandate_match","object":"ucp.evidence_link"}},{"property":"native_check","status":"NOT_CHECKED","method":"AP2 checkout_mandate, when it is a plain compact JWS (an SD-JWT with key binding is not read), signature (ES256, ES384 or ES512, JWS signing input header.payload as sent) under the platform key the retained key_sets.ucp.platform_keys lists for the header's kid; NOT_CHECKED without that key set","detail":{"check":"ucp.evidence_link.mandate_signature","object":"ucp.evidence_link"}},{"property":"native_check","status":"PASS","method":"the capsule the caller supplied for the reference's uri (the adapter fetches nothing)","detail":{"check":"ucp.evidence_link.resolved","object":"ucp.evidence_link","target":"terms"}},{"property":"native_check","status":"PASS","method":"AAC capsule_id: SHA-256 of the JCS form without capsule_id, signature and key_id (go/canonical ComputeCapsuleID), equal to the reference's digest","detail":{"check":"ucp.evidence_link.capsule_id","object":"ucp.evidence_link","target":"terms"}},{"property":"native_check","status":"PASS","method":"AAC producer envelope over the recomputed capsule_id (go/envelope VerifyWithKeys); an ML-DSA envelope is verified under the profile's record keys","detail":{"check":"ucp.evidence_link.signature","object":"ucp.evidence_link","target":"terms"}},{"property":"native_check","status":"PASS","method":"the record's key_id names the key the envelope verified under: the Ed25519 public key, or the ML-DSA key's COSE Key Thumbprint (go/envelope RecordSigner)","detail":{"check":"ucp.evidence_link.key_id","object":"ucp.evidence_link","target":"terms"}},{"property":"native_check","status":"PASS","method":"docs/interop/ucp-extension.md §6 Attribution: that key is a record key that config.record_kids names in the retained profile's keys[]","detail":{"check":"ucp.evidence_link.attribution","object":"ucp.evidence_link","target":"terms"}},{"property":"native_check","status":"PASS","method":"docs/interop/ucp-extension.md §6 The terms file and the effect table","detail":{"check":"ucp.evidence_link.terms.role","object":"ucp.evidence_link","target":"terms"}},{"property":"native_check","status":"PASS","method":"docs/interop/ucp-extension.md §6 The terms file and the effect table","detail":{"check":"ucp.evidence_link.terms.standing","object":"ucp.evidence_link","target":"terms"}},{"property":"native_check","status":"PASS","method":"docs/interop/ucp-extension.md §6 The terms file and the effect table","detail":{"check":"ucp.evidence_link.terms.document","object":"ucp.evidence_link","target":"terms"}}],"reasons":[],"spec_version":"capsule-cli-result/v1","verdict":"valid"}`+"\n",
			checkedAtStr,
		)
		assert.Equal(t, want, stdout)
	})

	t.Run("profile from another origin exits 9", func(t *testing.T) {
		stdout, stderr, code := runPinCLI(t, t.Context(), ucpArgs(map[string]string{"--seller-profile-origin": "https://other.example"})...)
		assert.Equal(t, 9, code)
		assert.Equal(t, "capsulectl: refused: the check did not allow this action\n", stderr)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &got), stdout)
		assert.Equal(t, "not_valid", got["verdict"])
		assert.Equal(t, "refused", got["error_class"])
	})

	t.Run("missing checkout flag exits 2", func(t *testing.T) {
		stdout, stderr, code := runPinCLI(t, t.Context(), ucpArgs(map[string]string{"--checkout": ""})...)
		assert.Equal(t, 2, code)
		assert.Equal(t, "capsulectl: --checkout is required\n", stderr)
		want := `{"available_actions":[],"error":"--checkout is required","error_class":"invalid_input","hold":true,"reason":"Something in the request was not right.","requirement":"input","retryable":false,"say":"I couldn't do that the way it was asked. I'll check whether any part of it was done before I try again.\nSomething in the request was not right.","spec_version":"capsule-cli-result/v1","voice":"error"}` + "\n"
		assert.Equal(t, want, stdout)
	})
}
