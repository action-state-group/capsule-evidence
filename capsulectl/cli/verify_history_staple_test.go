// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The vector files are byte copies: staples.json from evidencebook
// testdata/staple at d35127a, and a Goose node's evidence-commitment/1 as
// evidencebook's scripted run writes it (python/examples/goose/scripted_run.py
// at d35127a, #325), the node's own key being the commitment's key_id.
const (
	stapleVectorsSHA256   = "9aaeca0b3b17a4272b638366a5554812b19a7a15ea6d8539c831ca74eac430f7"
	gooseCommitmentSHA256 = "956adc4840ef8937a7576fb714aa06e6c9c89ff134da3935ce1d8a232879eb80"
	gooseNodeKey          = "8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088"
)

type stapleOut struct {
	Kind            string `json:"kind"`
	Verdict         string `json:"verdict"`
	AnchorWitnessed struct {
		Status string `json:"status"`
	} `json:"anchor_witnessed"`
	Staples []StapleRow `json:"staples"`
	raw     string
}

func runStaple(t *testing.T, path string, args ...string) stapleOut {
	t.Helper()
	out, _ := invoke(t, "", append([]string{"verify", "--history", path}, args...)...)
	var got stapleOut
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)
	require.NotEmpty(t, got.Staples, out)
	got.raw = out
	return got
}

func checkedFile(t *testing.T, name, want string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	require.Equal(t, want, hex.EncodeToString(sum[:]))
	return raw
}

// A Goose commitment staples the card as reply octets with no request, so
// it can never be ACCEPTED; every other property is read from the card.
func TestVerifyHistoryStapledGooseCommitment(t *testing.T) {
	checkedFile(t, "goose-commitment-v1/commitment.json", gooseCommitmentSHA256)
	path := filepath.Join("testdata", "goose-commitment-v1", "commitment.json")

	got := runStaple(t, path, "--counterparty-key", gooseNodeKey)
	assert.Equal(t, "history_card/1", got.Kind)
	assert.Equal(t, "NOT_ACCEPTED", got.Verdict)
	assert.Equal(t, "NOT_PRESENT", got.AnchorWitnessed.Status)
	p := got.Staples[0].Properties
	for _, name := range []string{"envelope_signature", "responder_trust", "card_form", "checkpoint_anchor", "checkpoint_signature", "commitment_signature", "stream_match", "commitment_checkpoint_digest", "card_digest"} {
		assert.Equal(t, "PASS", p[name], name)
	}
	assert.Equal(t, "NOT_PRESENT", p["request_binding"])
	assert.Equal(t, "PASS", p["subject_scope"], "the Goose node asks full_history, which a history_card/1 answers as it does checkpoints (AAC#430)")
	assert.Equal(t, "NOT_CHECKED", p["checkpoint_key"], "no accepted log key was given")
	assert.NotContains(t, got.raw, "history_properties", "a history_card/1 has no History properties")

	t.Run("no counterparty key checks nothing about the sender", func(t *testing.T) {
		p := runStaple(t, path).Staples[0].Properties
		assert.Equal(t, "NOT_CHECKED", p["responder_trust"])
		assert.Equal(t, "NOT_CHECKED", p["commitment_signature"])
	})
	// Attack F: a man in the middle re-signs everything under his own key,
	// so every internal check passes; only the key the reader holds differs.
	t.Run("another counterparty key fails", func(t *testing.T) {
		row := runStaple(t, path, "--counterparty-key", hex.EncodeToString(make([]byte, 32))).Staples[0]
		assert.Equal(t, "FAIL", row.Properties["responder_trust"])
		assert.Equal(t, "FAIL", row.Properties["commitment_signature"])
	})
	t.Run("the log key is the reader's, not the sender's", func(t *testing.T) {
		key := checkpointKeyOf(t, path)
		pass := runStaple(t, path, "--counterparty-key", gooseNodeKey, "--checkpoint-key", key).Staples[0]
		assert.Equal(t, "PASS", pass.Properties["checkpoint_key"])
		assert.NotEqual(t, gooseNodeKey, key, "the Goose node signs checkpoints with a separate key")
		fail := runStaple(t, path, "--counterparty-key", gooseNodeKey, "--checkpoint-key", gooseNodeKey).Staples[0]
		assert.Equal(t, "FAIL", fail.Properties["checkpoint_key"])
	})
	t.Run("a tampered commitment fails its signature", func(t *testing.T) {
		var doc map[string]any
		require.NoError(t, json.Unmarshal(checkedFile(t, "goose-commitment-v1/commitment.json", gooseCommitmentSHA256), &doc))
		doc["answers_within"] = "PT1H"
		tampered, err := json.Marshal(doc)
		require.NoError(t, err)
		row := runStaple(t, writeHistory(t, tampered), "--counterparty-key", gooseNodeKey).Staples[0]
		assert.Equal(t, "FAIL", row.Properties["commitment_signature"])
	})
}

// checkpointKeyOf is the key that signed the commitment's checkpoint.
func checkpointKeyOf(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc struct {
		Checkpoint struct {
			Bytes string `json:"bytes"`
		} `json:"checkpoint"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	statement, err := base64.StdEncoding.DecodeString(doc.Checkpoint.Bytes)
	require.NoError(t, err)
	signed, err := evidencestore.ParseSignedCheckpoint(statement)
	require.NoError(t, err)
	return signed.KeyID
}

// Every history_card/1 case of evidencebook's staple vectors, through the
// same file shape a served staple has: the holder key is the reader's input.
func TestVerifyHistoryStapledCardRunsTheStapleVectors(t *testing.T) {
	var vectors []struct {
		Name    string `json:"name"`
		Holder  string `json:"holder"`
		Pass    bool   `json:"pass"`
		Request string `json:"request"`
		Reply   string `json:"reply"`
	}
	require.NoError(t, json.Unmarshal(checkedFile(t, "staple-v0/vectors.json", stapleVectorsSHA256), &vectors))
	ran := 0
	for _, v := range vectors {
		var req struct {
			Derivation string `json:"derivation"`
		}
		if json.Unmarshal([]byte(v.Request), &req) != nil || req.Derivation != "history_card/1" {
			continue
		}
		ran++
		t.Run(v.Name, func(t *testing.T) {
			file, err := json.Marshal(map[string]any{"history": "history_card/1",
				"request": map[string]any{"media_type": "application/json", "octets_text": v.Request},
				"reply":   map[string]any{"media_type": "application/json", "octets_text": v.Reply}})
			require.NoError(t, err)
			got := runStaple(t, writeHistory(t, file), "--counterparty-key", v.Holder)
			row := got.Staples[0]
			assert.Equal(t, "PASS", row.Properties["responder_trust"])
			if v.Pass {
				for _, name := range []string{"envelope_signature", "request_binding", "card_form", "checkpoint_anchor", "checkpoint_signature"} {
					assert.Equal(t, "PASS", row.Properties[name], name)
				}
				return
			}
			assert.Equal(t, "NOT_ACCEPTED", got.Verdict)
			assert.NotEmpty(t, row.Findings, "a negative vector names what failed")
		})
	}
	assert.Positive(t, ran)
}

// With the sender's key and the log key both given, the served staple is
// ACCEPTED; with another log key it is not.
func TestVerifyHistoryStapledCardAcceptedWithBothKeys(t *testing.T) {
	var vectors []struct {
		Name    string `json:"name"`
		Holder  string `json:"holder"`
		Pass    bool   `json:"pass"`
		Request string `json:"request"`
		Reply   string `json:"reply"`
	}
	require.NoError(t, json.Unmarshal(checkedFile(t, "staple-v0/vectors.json", stapleVectorsSHA256), &vectors))
	for _, v := range vectors {
		if v.Name != "history_card/1" {
			continue
		}
		file, err := json.Marshal(map[string]any{"history": "history_card/1",
			"request": map[string]any{"media_type": "application/json", "octets_text": v.Request},
			"reply":   map[string]any{"media_type": "application/json", "octets_text": v.Reply}})
		require.NoError(t, err)
		path := writeHistory(t, file)
		logKey := lastCheckpointKey(t, v.Reply)
		require.NotEmpty(t, logKey, "the card's checkpoint names its signing key")
		ok := runStaple(t, path, "--counterparty-key", v.Holder, "--checkpoint-key", logKey)
		assert.Equal(t, "ACCEPTED", ok.Verdict, ok.raw)
		assert.Equal(t, "PASS", ok.Staples[0].Properties["checkpoint_key"])
		other := runStaple(t, path, "--counterparty-key", v.Holder, "--checkpoint-key", gooseNodeKey)
		assert.Equal(t, "NOT_ACCEPTED", other.Verdict)
		return
	}
	t.Fatal("no history_card/1 vector")
}

// lastCheckpointKey is the key that signed the last checkpoint of a served
// history_card/1 reply.
func lastCheckpointKey(t *testing.T, reply string) string {
	t.Helper()
	rep, err := evidencerequest.ParseReply(evidencerequest.Message{Octets: []byte(reply), MediaType: evidencerequest.MediaTypeJSON})
	require.NoError(t, err)
	statements, _, _, why := cardForm(rep.Envelope)
	require.Empty(t, why)
	signed, err := evidencestore.ParseSignedCheckpoint(statements[len(statements)-1])
	require.NoError(t, err)
	return signed.KeyID
}

// One property flipped at a time on the Goose card: each is a FAIL.
func TestVerifyHistoryStapledGooseCardTampered(t *testing.T) {
	raw := checkedFile(t, "goose-commitment-v1/commitment.json", gooseCommitmentSHA256)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	card := doc["history_cards"].([]any)[0].(map[string]any)
	envBytes, err := base64.StdEncoding.DecodeString(card["bytes"].(string))
	require.NoError(t, err)
	reseal := func(t *testing.T, mutate func(doc, card, env map[string]any)) string {
		t.Helper()
		var d map[string]any
		require.NoError(t, json.Unmarshal(raw, &d))
		c := d["history_cards"].([]any)[0].(map[string]any)
		var env map[string]any
		require.NoError(t, json.Unmarshal(envBytes, &env))
		mutate(d, c, env)
		out, err := json.Marshal(env)
		require.NoError(t, err)
		c["bytes"] = base64.StdEncoding.EncodeToString(out)
		file, err := json.Marshal(d)
		require.NoError(t, err)
		return writeHistory(t, file)
	}
	for name, tc := range map[string]struct {
		mutate   func(doc, card, env map[string]any)
		property string
	}{
		"a card digest that is not the card's": {func(_, c, _ map[string]any) { c["sha256"] = strings.Repeat("0", 64) }, "card_digest"},
		"a stream the card is not of":          {func(_, c, _ map[string]any) { c["stream"] = "goose/other" }, "stream_match"},
		"a commitment checkpoint that is another": {func(d, _, _ map[string]any) {
			d["checkpoint"].(map[string]any)["bytes"] = base64.StdEncoding.EncodeToString([]byte("x"))
		}, "commitment_checkpoint_digest"},
		"an envelope whose artifact changed": {func(_, _, e map[string]any) { e["artifact"] = base64.StdEncoding.EncodeToString([]byte("{}")) }, "envelope_signature"},
	} {
		t.Run(name, func(t *testing.T) {
			got := runStaple(t, reseal(t, tc.mutate), "--counterparty-key", gooseNodeKey)
			assert.Equal(t, "NOT_ACCEPTED", got.Verdict)
			assert.Equal(t, "FAIL", got.Staples[0].Properties[tc.property], got.raw)
		})
	}
}

func TestVerifyHistoryStapleFlagsGoWithAStaple(t *testing.T) {
	path := filepath.Join("testdata", "goose-commitment-v1", "commitment.json")
	_, err := invoke(t, "", "verify", "--history", path, "--holder-key", gooseNodeKey)
	require.Error(t, err)
	c, hist := positiveHistory(t)
	_, err = invoke(t, "", "verify", "--history", hist, "--holder-key", c.Pins.TrustPolicy.ResponderKeys[0], "--counterparty-key", gooseNodeKey)
	require.Error(t, err)
}

// The card's checkpoints must form one chain: the consistency proof of
// entry 1 proves entry 0 extends to it, and any break is a failure.
func TestChainFailureOnTheStapleVectorCard(t *testing.T) {
	var vectors []struct {
		Name  string `json:"name"`
		Reply string `json:"reply"`
	}
	require.NoError(t, json.Unmarshal(checkedFile(t, "staple-v0/vectors.json", stapleVectorsSHA256), &vectors))
	for _, v := range vectors {
		if v.Name != "history_card/1" {
			continue
		}
		rep, err := evidencerequest.ParseReply(evidencerequest.Message{Octets: []byte(v.Reply), MediaType: evidencerequest.MediaTypeJSON})
		require.NoError(t, err)
		statements, proofs, _, why := cardForm(rep.Envelope)
		require.Empty(t, why)
		require.GreaterOrEqual(t, len(statements), 2)
		prev, err := evidencestore.ParseSignedCheckpoint(statements[0])
		require.NoError(t, err)
		next, err := evidencestore.ParseSignedCheckpoint(statements[1])
		require.NoError(t, err)
		assert.Empty(t, chainFailure(prev, next, statements[0], statements[1], proofs[1]))

		bad := append([]byte(nil), proofs[1]...)
		bad[len(bad)-1] ^= 1
		assert.NotEmpty(t, chainFailure(prev, next, statements[0], statements[1], bad), "a flipped proof byte")
		assert.NotEmpty(t, chainFailure(next, prev, statements[1], statements[0], proofs[1]), "checkpoints out of order")
		assert.NotEmpty(t, chainFailure(prev, prev, statements[0], statements[0], proofs[1]), "a checkpoint does not extend itself")
		return
	}
	t.Fatal("no history_card/1 vector")
}

// A history_card/1 answers the checkpoints subject (the staple vector) and
// the full_history subject (the Goose card, checked in its own test); any
// other subject is outside the derivation (TestSubjectInScope).
func TestVerifyHistoryStapleSubjectScope(t *testing.T) {
	var vectors []struct {
		Name    string `json:"name"`
		Holder  string `json:"holder"`
		Request string `json:"request"`
		Reply   string `json:"reply"`
	}
	require.NoError(t, json.Unmarshal(checkedFile(t, "staple-v0/vectors.json", stapleVectorsSHA256), &vectors))
	for _, v := range vectors {
		if v.Name != "history_card/1" {
			continue
		}
		file := func(reply string) string {
			raw, err := json.Marshal(map[string]any{"history": "history_card/1",
				"request": map[string]any{"media_type": "application/json", "octets_text": v.Request},
				"reply":   map[string]any{"media_type": "application/json", "octets_text": reply}})
			require.NoError(t, err)
			return writeHistory(t, raw)
		}
		ok := runStaple(t, file(v.Reply), "--counterparty-key", v.Holder)
		assert.Equal(t, "PASS", ok.Staples[0].Properties["subject_scope"], "checkpoints")

		return
	}
	t.Fatal("no history_card/1 vector")
}

func TestSubjectInScope(t *testing.T) {
	for _, kind := range evidencerequest.SubjectForms {
		want := kind == evidencerequest.SubjectCheckpoints || kind == evidencerequest.SubjectFullHistory
		assert.Equal(t, want, subjectInScope(kind), kind)
	}
}

// A History that is not accepted says so in its own words, not that the file
// was changed.
func TestVerifyHistoryNotAcceptedSaysSo(t *testing.T) {
	got := runStaple(t, filepath.Join("testdata", "goose-commitment-v1", "commitment.json"), "--counterparty-key", hex.EncodeToString(make([]byte, 32)))
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(got.raw), &out))
	assert.Equal(t, BuiltinWording().Entries["say.verify.history_not_accepted"], out["say"])
	assert.NotEmpty(t, got.Staples[0].Findings)
	assert.Contains(t, out["findings"], "staples[0]: "+got.Staples[0].Findings[0], "the failure line is only said with top-level findings to list")
}

// A commitment staple whose every check passes except the two it cannot make
// (no request stapled, no copies to compare) says the card checks out but
// answers no request, and exits 3; the verdict stays NOT_ACCEPTED (#548). A
// staple that really failed keeps the failure wording and exit 1.
func TestVerifyHistoryCleanCommitmentAnswersNoRequest(t *testing.T) {
	path := filepath.Join("testdata", "goose-commitment-v1", "commitment.json")
	key := checkpointKeyOf(t, path)
	exit := func(t *testing.T, args ...string) (map[string]any, int) {
		t.Helper()
		out, err := invoke(t, "", append([]string{"verify", "--history", path}, args...)...)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &got), out)
		return got, ExitCode(err)
	}

	got, code := exit(t, "--counterparty-key", gooseNodeKey, "--checkpoint-key", key)
	assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	assert.Empty(t, got["findings"])
	assert.Equal(t, 3, code)
	assert.Equal(t, BuiltinWording().Entries["say.verify.history_answers_no_request"], got["say"])

	got, code = exit(t, "--counterparty-key", hex.EncodeToString(make([]byte, 32)), "--checkpoint-key", key)
	assert.Equal(t, 1, code, "a wrong counterparty key is a failure")
	assert.Equal(t, BuiltinWording().Entries["say.verify.history_not_accepted"], got["say"])

	// Nothing failed but a key was not given: exit 3 names the checks that
	// could not run, never the failure line over an empty list.
	got, code = exit(t, "--counterparty-key", gooseNodeKey)
	assert.Equal(t, 3, code)
	assert.Empty(t, got["findings"])
	assert.Equal(t, "Nothing failed, but some checks couldn't run: checkpoint_key. Give the keys you hold for this agent to run them.", got["say"])
	got, code = exit(t)
	assert.Equal(t, 3, code)
	assert.Contains(t, got["say"], "commitment_signature, ")
	assert.Contains(t, got["say"], "responder_trust")

	// A witness check the reader asked for that fails is a failure, not "clean".
	policy := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(policy, []byte(`{"witnesses":[{"name":"w","keys":["`+gooseNodeKey+`"]}]}`), 0o600))
	got, code = exit(t, "--counterparty-key", gooseNodeKey, "--checkpoint-key", key, "--receipt", path, "--anchor-witness-policy", policy)
	assert.Equal(t, "FAIL", got["anchor_witnessed"].(map[string]any)["status"])
	assert.NotEmpty(t, got["findings"], "a failed witness check is a finding")
	assert.Equal(t, 1, code, "a failed witness check is a failure")
	assert.Equal(t, BuiltinWording().Entries["say.verify.history_not_accepted"], got["say"])

	_, err := invoke(t, "", "verify", "--history", path, "--counterparty-key", gooseNodeKey, "--checkpoint-key", key)
	assert.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "history checks out but answers no request", SafeError(err))
}

// Evidence the file lacks is a failure with a finding, not a check a key
// would run; and no History instance says "the findings list the checks"
// over an empty list (#550).
func TestVerifyHistoryFailureLineAlwaysHasFindings(t *testing.T) {
	run := func(t *testing.T, file string, args ...string) (map[string]any, int) {
		t.Helper()
		out, err := invoke(t, "", append([]string{"verify", "--history", file}, args...)...)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &got), out)
		return got, ExitCode(err)
	}
	var doc map[string]any
	require.NoError(t, json.Unmarshal(checkedFile(t, "goose-commitment-v1/commitment.json", gooseCommitmentSHA256), &doc))
	delete(doc, "checkpoint")
	noCheckpoint, err := json.Marshal(doc)
	require.NoError(t, err)

	got, code := run(t, writeHistory(t, noCheckpoint))
	assert.Equal(t, 1, code, "no key supplies a missing checkpoint")
	assert.Equal(t, BuiltinWording().Entries["say.verify.history_not_accepted"], got["say"])
	assert.Contains(t, got["findings"], "staples[0]: commitment_checkpoint_digest FAIL: staple_digest: the checkpoint has no text bytes and sha256")

	// Whenever the failure line is said, the top-level findings are not empty.
	got, code = run(t, filepath.Join("testdata", "goose-commitment-v1", "commitment.json"), "--counterparty-key", hex.EncodeToString(make([]byte, 32)))
	assert.Equal(t, 1, code)
	assert.Equal(t, BuiltinWording().Entries["say.verify.history_not_accepted"], got["say"])
	assert.Contains(t, got["findings"], "staples[0]: responder_trust FAIL: the staple's responder is not the counterparty key you hold")

	got, code = run(t, writeHistory(t, []byte(`{"history":"nosuch/1"}`)))
	assert.Equal(t, 1, code)
	assert.Equal(t, []any{"unknown History instance"}, got["findings"])
}

// A history_card/1 staple as the deal plugin prints it (#551).
func TestVerifyHistoryStapledCardAsPrinted(t *testing.T) {
	var vectors []struct {
		Request string `json:"request"`
		Reply   string `json:"reply"`
		Holder  string `json:"holder"`
		Pass    bool   `json:"pass"`
	}
	require.NoError(t, json.Unmarshal(checkedFile(t, "staple-v0/vectors.json", stapleVectorsSHA256), &vectors))
	for _, v := range vectors {
		var req struct {
			Derivation string `json:"derivation"`
		}
		if json.Unmarshal([]byte(v.Request), &req) != nil || req.Derivation != "history_card/1" || !v.Pass {
			continue
		}
		printed, err := json.MarshalIndent(map[string]any{"derivation": "history_card/1",
			"staple": map[string]any{"request": json.RawMessage(v.Request), "reply": json.RawMessage(v.Reply)}}, "", "  ")
		require.NoError(t, err)
		row := runStaple(t, writeHistory(t, printed), "--counterparty-key", v.Holder).Staples[0]
		for _, name := range []string{"envelope_signature", "request_binding", "card_form", "checkpoint_anchor", "checkpoint_signature"} {
			assert.Equal(t, "PASS", row.Properties[name], name)
		}
		return
	}
	t.Fatal("no passing history_card/1 vector")
}

// stapleParity requires StapleVerdict, given the bytes and keys of a
// `verify --history` run on a staple, to return the report the verb printed
// and the outcome it exited with (#567). invoke calls it on every such run,
// so every staple test case is also one of the entry's. Runs with flags the
// entry does not take (--receipt, --anchor-witness-policy, --also-served,
// --holder-key, a file on stdin) and files that are not staples are skipped.
func stapleParity(t *testing.T, path string, args []string, out string, err error) {
	t.Helper()
	var counterparty, checkpoint []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--receipt", "--anchor-witness-policy", "--also-served", "--holder-key", "--log-key", "--witness-key", "--peer-key", "--outcome-policy":
			return
		case "--counterparty-key":
			i++
			counterparty = append(counterparty, args[i])
		case "--checkpoint-key":
			i++
			checkpoint = append(checkpoint, args[i])
		}
	}
	raw, rerr := os.ReadFile(path)
	if rerr != nil {
		return
	}
	if id, named := historyInstanceOf(readPrintedStaple(raw)); !named || !historyInstances[id].staple {
		return
	}
	result, lerr := StapleVerdict(raw, counterparty, checkpoint)
	if errors.Is(err, ErrInput) {
		require.ErrorIs(t, lerr, ErrInput, "verb %v", err)
		assert.Equal(t, SafeError(err), SafeError(lerr))
		return
	}
	require.NoError(t, lerr)
	for _, class := range []error{ErrHistoryAnswersNoRequest, ErrPartial, ErrHistoryNotAccepted} {
		assert.Equal(t, errors.Is(err, class), errors.Is(result.Outcome, class), "outcome %v: verb %v, entry %v", class, err, result.Outcome)
	}
	assert.Equal(t, err == nil, result.Outcome == nil, "verb %v, entry %v", err, result.Outcome)
	var notRun bundlecore.ErrChecksNotRun
	if errors.As(err, &notRun) {
		assert.Equal(t, notRun.Checks, result.NotRun)
	} else {
		assert.Empty(t, result.NotRun)
	}
	assert.Len(t, result.Derivations, len(result.Report.Staples))
	var printed, returned map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &printed), out)
	delete(printed, "spec_version")
	delete(printed, "say")
	delete(printed, "voice")
	data, merr := json.Marshal(result.Report)
	require.NoError(t, merr)
	require.NoError(t, json.Unmarshal(data, &returned))
	assert.Equal(t, printed, returned, "the entry's report is the one the verb prints")
}

// A commitment's top-level checkpoint is read for its digest and nothing
// else (ECC §6 V3), by `verify --history` as by `commitment find`: cards of
// two streams, at most one of them anchored on it, are both read (#788).
func TestVerifyHistoryCommitmentCheckpointIsReadForItsDigestOnly(t *testing.T) {
	_, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	public := hex.EncodeToString(private.Public().(ed25519.PublicKey))
	second := resignEnvelope(t, card1Reply(t), private)
	reply, err := evidencerequest.ParseReply(evidencerequest.Message{Octets: second, MediaType: evidencerequest.MediaTypeJSON})
	require.NoError(t, err)
	var card struct {
		Stream string `json:"evidence_stream"`
	}
	require.NoError(t, json.Unmarshal(reply.Envelope.Artifact, &card))
	logKeys := []string{
		"--checkpoint-key", checkpointKeyOf(t, filepath.Join("testdata", "goose-commitment-v1", "commitment.json")),
		"--checkpoint-key", lastCheckpointKey(t, string(second)),
	}

	// Each case changes the checkpoint before the commitment is signed.
	file := func(t *testing.T, change func(doc map[string]any)) string {
		t.Helper()
		return writeHistory(t, resignWith(t, private, func(doc map[string]any) {
			doc["history_cards"] = append(doc["history_cards"].([]any), stapledEntry(card.Stream, "history_card/1", second))
			if change != nil {
				change(doc)
			}
		}))
	}
	verify := func(t *testing.T, path string) (stapleOut, int) {
		t.Helper()
		out, err := invoke(t, "", append([]string{"verify", "--history", path, "--counterparty-key", public}, logKeys...)...)
		var got stapleOut
		require.NoError(t, json.Unmarshal([]byte(out), &got), out)
		require.Len(t, got.Staples, 2, out)
		got.raw = out
		return got, ExitCode(err)
	}
	findRun := func(t *testing.T, path string) findReport {
		t.Helper()
		rep, _ := find(t, "--file", path, "--no-pin", "--node-key", public)
		return rep
	}

	path := file(t, nil)
	got, code := verify(t, path)
	assert.Equal(t, 3, code, got.raw)
	assert.Equal(t, "NOT_ACCEPTED", got.Verdict)
	var said struct {
		Say string `json:"say"`
	}
	require.NoError(t, json.Unmarshal([]byte(got.raw), &said))
	assert.Equal(t, BuiltinWording().Entries["say.verify.history_answers_no_request"], said.Say)
	for _, row := range got.Staples {
		assert.Equal(t, "PASS", row.Properties["commitment_checkpoint_digest"], got.raw)
		assert.NotContains(t, row.Properties, "commitment_anchor")
	}
	assert.NotEqual(t, got.Staples[0].Stream, got.Staples[1].Stream)
	found := findRun(t, path)
	require.Len(t, found.Nodes, 1)
	assert.Equal(t, verdictVerified, found.Verdict, found.Nodes[0].Findings)
	require.Len(t, found.Nodes[0].Staples, 2)
	assert.NotContains(t, found.Nodes[0].Staples[0].Properties, "commitment_checkpoint_digest", "find's rows gain no property")

	empty := sha(nil)
	for name, change := range map[string]func(doc map[string]any){
		"no checkpoint":  func(d map[string]any) { delete(d, "checkpoint") },
		"another sha256": func(d map[string]any) { d["checkpoint"].(map[string]any)["sha256"] = strings.Repeat("0", 64) },
		"bytes omitted, with the digest of nothing": func(d map[string]any) { d["checkpoint"] = map[string]any{"sha256": empty} },
		"empty bytes, with their digest":            func(d map[string]any) { d["checkpoint"] = map[string]any{"bytes": "", "sha256": empty} },
	} {
		t.Run(name, func(t *testing.T) {
			path := file(t, change)
			got, code := verify(t, path)
			assert.Equal(t, 1, code, got.raw)
			assert.Equal(t, "FAIL", got.Staples[0].Properties["commitment_checkpoint_digest"], got.raw)
			assert.Contains(t, strings.Join(got.Staples[0].Findings, "\n"), "commitment_checkpoint_digest FAIL: staple_digest: ")
			found := findRun(t, path)
			assert.NotEqual(t, verdictVerified, found.Verdict)
			require.Len(t, found.Refused, 1, "find refuses it at V3")
			want := reasonStapleDigest
			if name == "no checkpoint" {
				want = reasonCommitmentForm // the form check comes first
			}
			assert.Equal(t, want, found.Refused[0].Refused)
		})
	}
}

// A number the signature check cannot decode is a failed check in a report,
// not an input error before it.
func TestVerifyHistoryCommitmentWithAnUndecodableNumberStillReports(t *testing.T) {
	raw := checkedFile(t, "goose-commitment-v1/commitment.json", gooseCommitmentSHA256)
	path := writeHistory(t, append([]byte(`{"x":1e1000,`), raw[1:]...))
	out, err := invoke(t, "", "verify", "--history", path, "--counterparty-key", gooseNodeKey)
	assert.Equal(t, 1, ExitCode(err))
	var got stapleOut
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)
	require.Len(t, got.Staples, 1, out)
	assert.Equal(t, "FAIL", got.Staples[0].Properties["commitment_signature"], out)
	assert.Equal(t, "PASS", got.Staples[0].Properties["commitment_checkpoint_digest"], out)
}

// TestVerifyHistoryStapledCardCheckpointKeyFindingOrder pins the exact
// checkpoint_key FAIL finding text and its index-ordered interleaving with
// checkpoint_signature FAIL in checkpointChecks.
func TestVerifyHistoryStapledCardCheckpointKeyFindingOrder(t *testing.T) {
	var vectors []struct {
		Name  string `json:"name"`
		Reply string `json:"reply"`
	}
	require.NoError(t, json.Unmarshal(checkedFile(t, "staple-v0/vectors.json", stapleVectorsSHA256), &vectors))
	var validStmt []byte
	var keyID string
	for _, v := range vectors {
		if v.Name != "history_card/1" {
			continue
		}
		rep, err := evidencerequest.ParseReply(evidencerequest.Message{Octets: []byte(v.Reply), MediaType: evidencerequest.MediaTypeJSON})
		require.NoError(t, err)
		stmts, _, _, why := cardForm(rep.Envelope)
		require.Empty(t, why)
		validStmt = stmts[len(stmts)-1]
		signed, err := evidencestore.ParseSignedCheckpoint(validStmt)
		require.NoError(t, err)
		keyID = signed.KeyID
		break
	}
	require.NotEmpty(t, validStmt)
	badStmt := []byte("not-a-cose-checkpoint")
	wantKey0 := "checkpoint_key FAIL: checkpoint 0 is signed by " + keyID + ", not a key you accept"
	wantKey1 := "checkpoint_key FAIL: checkpoint 1 is signed by " + keyID + ", not a key you accept"

	rowA := cardRow{Properties: map[string]string{}}
	checkpointChecks(&rowA, BytesDigest(badStmt), [][]byte{validStmt, badStmt}, make([][]byte, 2), []string{gooseNodeKey})
	assert.Equal(t, statusFail, rowA.Properties["checkpoint_key"])
	assert.Equal(t, statusFail, rowA.Properties["checkpoint_signature"])
	require.Len(t, rowA.Findings, 2)
	assert.Equal(t, wantKey0, rowA.Findings[0])
	assert.True(t, strings.HasPrefix(rowA.Findings[1], "checkpoint_signature FAIL: checkpoint 1: "), rowA.Findings[1])

	rowB := cardRow{Properties: map[string]string{}}
	checkpointChecks(&rowB, BytesDigest(validStmt), [][]byte{badStmt, validStmt}, make([][]byte, 2), []string{gooseNodeKey})
	assert.Equal(t, statusFail, rowB.Properties["checkpoint_key"])
	assert.Equal(t, statusFail, rowB.Properties["checkpoint_signature"])
	require.Len(t, rowB.Findings, 2)
	assert.True(t, strings.HasPrefix(rowB.Findings[0], "checkpoint_signature FAIL: checkpoint 0: "), rowB.Findings[0])
	assert.Equal(t, wantKey1, rowB.Findings[1])
}
