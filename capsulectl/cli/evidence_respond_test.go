// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var buyerKey, otherKey = strings.Repeat("b1", 32), strings.Repeat("c2", 32)

type storeRig struct {
	p       Profile
	public  string
	dir     string
	request string
}

// newStoreRig creates a --log store profile with the documented command, and
// writes a publish request file.
func newStoreRig(t *testing.T) storeRig {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := t.TempDir()
	_, private := profileFixture(t)
	public := hex.EncodeToString(private.Public().(ed25519.PublicKey))
	key := filepath.Join(dir, "signing.seed")
	require.NoError(t, os.WriteFile(key, []byte(hex.EncodeToString(private.Seed())), 0o600))
	_, err := invoke(t, "", "profile", "create", "--name", "seller", "--type", "jsonl", "--jsonl-path", filepath.Join(dir, "db"),
		"--log-id", "seller-log", "--log", "store", "--operator", "test-operator", "--signing-key-file", key, "--trusted-key", public,
		"--checkpoint-signing-key-file", key, "--checkpoint-trusted-key", public)
	require.NoError(t, err)
	p, err := LoadProfile("seller")
	require.NoError(t, err)
	_, err = invoke(t, "", "store", "init", "--profile", "seller")
	require.NoError(t, err)
	request := filepath.Join(dir, "request.json")
	require.NoError(t, os.WriteFile(request, requestFixture(t), 0o600))
	return storeRig{p: p, public: public, dir: dir, request: request}
}

func (r storeRig) run(t *testing.T, args ...string) map[string]any {
	t.Helper()
	out, err := invoke(t, "", append(args, "--profile", r.p.Name)...)
	require.NoError(t, err, out)
	var result map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &result), out)
	return result
}

// ask writes a history request and returns its path.
func (r storeRig) ask(t *testing.T, subject evidencestore.SubjectKind, derivation, nonce string) string {
	t.Helper()
	latest := r.run(t, "cll", "checkpoint", "create")
	octets, err := evidencestore.EncodeRequest(evidencestore.EvidenceRequest{
		Subject: evidencestore.Subject{Kind: subject}, Derivation: derivation,
		Coverage: evidencestore.Coverage{ExpectedPin: digestHex(decodeBase64(t, latest["statement"].(string)))},
		Nonce:    strings.Repeat(nonce, 32), Profile: evidencestore.ProfileID,
	}, evidencestore.MediaTypeJSON)
	require.NoError(t, err)
	path := filepath.Join(r.dir, "ask-"+nonce+".json")
	require.NoError(t, os.WriteFile(path, octets, 0o600))
	return path
}

func (r storeRig) records(t *testing.T) int {
	t.Helper()
	return len(r.run(t, "cll", "list", "--all", "--limit", "1000")["entries"].([]any))
}

func (r storeRig) respond(t *testing.T, request, name string, extra ...string) map[string]any {
	t.Helper()
	return r.run(t, append([]string{"respond", "--request", request, "--output", filepath.Join(r.dir, name)}, extra...)...)
}

func TestStoreProfileRecordsAndAnswers(t *testing.T) {
	r := newStoreRig(t)
	first := r.run(t, "publish", "--request", r.request)
	again := r.run(t, "publish", "--request", r.request)
	assert.Equal(t, first, again, "a repeated publish returns the record it has")
	got := r.run(t, "get", "--capsule-id", first["capsule_id"].(string))
	assert.NotEmpty(t, got)

	// history_card/1 is public: answered without a requester, unrecorded.
	card := r.ask(t, evidencestore.SubjectCheckpoints, evidencestore.DerivationHistoryCard, "a")
	before := r.records(t)
	result := r.respond(t, card, "public.json")
	assert.Equal(t, evidencestore.OutcomeArtifact, result["outcome"])
	assert.Nil(t, result["record_id"])
	assert.Equal(t, before, r.records(t))
	assert.FileExists(t, filepath.Join(r.dir, "public.json"))

	// With no --requester only public subjects are answered.
	history := r.ask(t, evidencestore.SubjectFullHistory, "", "b")
	before = r.records(t)
	result = r.respond(t, history, "refused.json")
	assert.Equal(t, evidencestore.OutcomeRefusal, result["outcome"])
	assert.Nil(t, result["record_id"])
	assert.Equal(t, before, r.records(t))

	// An authenticated requester's answer or refusal is recorded.
	result = r.respond(t, card, "recorded.json", "--requester", buyerKey)
	assert.NotEmpty(t, result["record_id"])

	// An output that cannot be written still gives the reply.
	out, err := invoke(t, "", "respond", "--profile", "seller", "--request", card, "--output", filepath.Join(r.request, "dir.json"))
	require.Error(t, err)
	assert.Contains(t, out, `"response"`)
}

func TestStoreProfileCommitmentNeedsNoStaple(t *testing.T) {
	r := newStoreRig(t)
	r.run(t, "publish", "--request", r.request)
	out := filepath.Join(r.dir, "commitment")
	report := r.run(t, "commitment", "publish", "--out", out, "--community", "acme-loop", "--binding", "acme/respond")
	assert.Equal(t, r.public, report["node_id"])
	// The store staples only history_card/2, and the node says it answers it.
	files, ok := report["written"].([]any)
	require.True(t, ok)
	written, err := os.ReadFile(files[0].(string))
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(written, &doc))
	assert.Equal(t, "history_card/2", doc["history_cards"].([]any)[0].(map[string]any)["derivation"])
	assert.Equal(t, []any{"history_card/2"}, doc["answers"].(map[string]any)["derivations"])
}

func TestStoreProfileRefusesAnIncompleteHistory(t *testing.T) {
	r := newStoreRig(t)
	path := filepath.Join(r.p.Connection.Database, "book", "records", "checkpoints.jsonl")
	for _, id := range []string{"one", "two", "three"} {
		request := filepath.Join(r.dir, id+".json")
		require.NoError(t, os.WriteFile(request, bytes.ReplaceAll(requestFixture(t), []byte("test-action"), []byte(id)), 0o600))
		r.run(t, "publish", "--request", request)
		r.run(t, "cll", "checkpoint", "create")
	}
	card := r.ask(t, evidencestore.SubjectCheckpoints, evidencestore.DerivationHistoryCard, "c")
	held, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := bytes.SplitAfter(held, []byte("\n"))
	require.GreaterOrEqual(t, len(lines), 4)
	for name, broken := range map[string][]byte{
		"first":  bytes.Join(lines[1:], nil),
		"middle": bytes.Join(append(append([][]byte{}, lines[0]), lines[2:]...), nil),
	} {
		require.NoError(t, os.WriteFile(path, broken, 0o600))
		out, err := invoke(t, "", "respond", "--profile", "seller", "--request", card, "--output", filepath.Join(r.dir, name))
		require.ErrorContains(t, err, "incomplete", name+out)
		assert.NoFileExists(t, filepath.Join(r.dir, name))
	}
	// The newest checkpoint missing from the store is taken back from the log.
	require.NoError(t, os.WriteFile(path, bytes.Join(lines[:len(lines)-2], nil), 0o600))
	assert.Equal(t, evidencestore.OutcomeArtifact, r.respond(t, card, "repaired.json")["outcome"])
}

func TestStoreProfileRefusals(t *testing.T) {
	r := newStoreRig(t)
	for name, args := range map[string][]string{
		"a witness is not delivered":  {"profile", "update", "--profile", "seller", "--checkpoint-endpoint", "https://witness.example", "--checkpoint-public-key", r.public},
		"--operator":                  {"profile", "create", "--name", "x", "--type", "jsonl", "--jsonl-path", r.dir, "--log-id", "x", "--log", "store"},
		"needs a jsonl profile":       {"profile", "create", "--name", "y", "--type", "sqlite", "--sqlite-path", filepath.Join(r.dir, "s.db"), "--log", "store"},
		"does not read a --log store": {"verify", "--profile", "seller"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := invoke(t, "", args...)
			require.Error(t, err, out)
			want := name
			if name == "a witness is not delivered" {
				want = "witness"
			}
			assert.Contains(t, err.Error()+out, want)
		})
	}

	// A plain cll log cannot answer, and the refusal says how to make one that can.
	newJSONLProfile(t, "plain")
	out, err := invoke(t, "", "respond", "--profile", "plain", "--request", r.request, "--output", filepath.Join(r.dir, "plain.json"))
	require.ErrorContains(t, err, "--log store", out)
	require.ErrorContains(t, err, "records aren't copied")

	// The originals are never recreated empty.
	r.run(t, "publish", "--request", r.request)
	require.NoError(t, os.Remove(filepath.Join(r.p.Connection.Database, JSONLArtifactFile)))
	_, err = invoke(t, "", "publish", "--profile", "seller", "--request", r.request)
	require.ErrorContains(t, err, JSONLArtifactFile)
	assert.NoFileExists(t, filepath.Join(r.p.Connection.Database, JSONLArtifactFile))
}

func TestStoreProfileAppendBundleAndLock(t *testing.T) {
	r := newStoreRig(t)
	sealed := filepath.Join(r.dir, "sealed.json")
	_, err := invoke(t, "", "seal", "--profile", "seller", "--request", r.request, "--output", sealed)
	require.NoError(t, err)
	first := r.run(t, "cll", "append", "--capsule", sealed)
	assert.Equal(t, first, r.run(t, "cll", "append", "--capsule", sealed))
	// The same request published afterwards finds the appended record.
	published := r.run(t, "publish", "--request", r.request)
	assert.Equal(t, first["capsule_id"], published["capsule_id"])
	assert.Equal(t, first["sequence"], published["sequence"])

	bundle := filepath.Join(r.dir, "bundle.json")
	_, err = invoke(t, "", "bundle", "--profile", "seller", "--root", first["capsule_id"].(string), "--out", bundle)
	require.NoError(t, err)
	assert.FileExists(t, bundle)

	// A second writer is refused while the store is open, and the lock is
	// released afterwards.
	target, err := OpenTarget(t.Context(), r.p, UsePublication)
	require.NoError(t, err)
	_, err = OpenTarget(t.Context(), r.p, UsePublication)
	require.Error(t, err)
	require.NoError(t, target.Close())
	target, err = OpenTarget(t.Context(), r.p, UsePublication)
	require.NoError(t, err)
	require.NoError(t, target.Close())
}

func decodeBase64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

func TestStoreProfileRecordIsAnsweredToItsCounterpartyOnly(t *testing.T) {
	r := newStoreRig(t)
	published := r.run(t, "publish", "--request", r.request, "--counterparty", buyerKey)
	assert.Equal(t, published, r.run(t, "publish", "--request", r.request, "--counterparty", buyerKey))
	out, err := invoke(t, "", "publish", "--profile", "seller", "--request", r.request, "--counterparty", otherKey)
	require.ErrorContains(t, err, "another counterparty", out)
	latest := r.run(t, "cll", "checkpoint", "create")
	octets, err := evidencestore.EncodeRequest(evidencestore.EvidenceRequest{
		Subject:  evidencestore.Subject{Kind: evidencestore.SubjectRecord, Digest: published["capsule_id"].(string)},
		Coverage: evidencestore.Coverage{ExpectedPin: digestHex(decodeBase64(t, latest["statement"].(string)))},
		Nonce:    strings.Repeat("d", 32), Profile: evidencestore.ProfileID,
	}, evidencestore.MediaTypeJSON)
	require.NoError(t, err)
	ask := filepath.Join(r.dir, "record.json")
	require.NoError(t, os.WriteFile(ask, octets, 0o600))

	got := r.respond(t, ask, "buyer.json", "--requester", buyerKey)
	assert.Equal(t, evidencestore.OutcomeArtifact, got["outcome"], got)
	assert.NotEmpty(t, got["record_id"])
	reply, err := os.ReadFile(filepath.Join(r.dir, "buyer.json"))
	require.NoError(t, err)
	assert.Contains(t, string(reply), "artifact")
	assert.NotEqual(t, published["capsule_id"], published["sealed_id"])
	for name, extra := range map[string][]string{"other": {"--requester", otherKey}, "nobody": nil} {
		got = r.respond(t, ask, name+".json", extra...)
		assert.Equal(t, evidencestore.OutcomeRefusal, got["outcome"], name)
		assert.FileExists(t, filepath.Join(r.dir, name+".json"))
	}

	newJSONLProfile(t, "plain")
	_, err = invoke(t, "", "publish", "--profile", "plain", "--request", r.request, "--counterparty", buyerKey)
	require.ErrorContains(t, err, "--log store")
}

func digestHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// An interrupted append leaves a torn last line in the log journal: `store
// init` repairs it, as it does for a cll profile.
func TestStoreInitRepairsATornLog(t *testing.T) {
	r := newStoreRig(t)
	journal, err := os.OpenFile(storeLogPath(r.p), os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = journal.WriteString(`{"torn`)
	require.NoError(t, err)
	require.NoError(t, journal.Close())
	_, err = invoke(t, "", "publish", "--profile", r.p.Name, "--request", r.request)
	require.Error(t, err)
	r.run(t, "store", "init")
	assert.Equal(t, "appended", r.run(t, "publish", "--request", r.request)["state"])
}
