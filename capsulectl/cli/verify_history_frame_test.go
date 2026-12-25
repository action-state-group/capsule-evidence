// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The vector files are byte copies of agent-action-capsule vectors at
// a2182b58 (their SHA256SUMS), except anchor-witness-v1, which is the copy at
// go/v0.31.0 (d05299a), the one that carries the alg -19 cases.
const (
	anchorWitnessVectorsSHA256 = "36a09f0b09657b6995322fb6eba05ad8bb560cba2495d84d22abd0b3446d1956"
	standardHistoryVectorsSHA  = "4126c66efaa5f5c94fa473432752f1eb596439a190476bd3799204afe3cb43c5"
	// vectors-3.json is the standard_history/3 cases at agent-action-capsule go/v0.22.0.
	standardHistory3VectorsSHA = "fe076a8249d76e3eaa35ebd0d97cd361bb72e6680a286e51058b286fad622df6"
)

func pinnedVectors(t *testing.T, dir, want string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", dir, "vectors.json"))
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	require.Equal(t, want, hex.EncodeToString(sum[:]))
	return raw
}

// Every anchor-witness-v1 case, through the same call `verify --history`
// reports anchor_witnessed with.
func TestAnchorWitnessedRunsTheAnchorWitnessVectors(t *testing.T) {
	var file struct {
		Policies map[string]witness.AnchorWitnessPolicy `json:"policies"`
		Cases    []struct {
			Name     string          `json:"name"`
			Anchor   string          `json:"anchor"`
			Receipts []string        `json:"receipts"`
			Policy   json.RawMessage `json:"policy"`
			Expected struct {
				Status string `json:"status"`
			} `json:"expected"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(pinnedVectors(t, "anchor-witness-v1", anchorWitnessVectorsSHA256), &file))
	require.NotEmpty(t, file.Cases)
	for _, tc := range file.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			// A case names a policy or carries its own. Decode an own policy into a
			// zero value: decoding into a copy of the named one reuses its slices,
			// so one case's keys would overwrite the "default" policy for every
			// later case (eddsa-small-order-key broke pass-ed25519-19-time that way).
			var policy witness.AnchorWitnessPolicy
			var named string
			if json.Unmarshal(tc.Policy, &named) == nil {
				policy = file.Policies[named]
			} else {
				require.NoError(t, json.Unmarshal(tc.Policy, &policy))
			}
			var receipts [][]byte
			for _, h := range tc.Receipts {
				b, err := hex.DecodeString(h)
				require.NoError(t, err)
				receipts = append(receipts, b)
			}
			got := anchorWitnessed(tc.Anchor, receipts, policy)
			assert.Equal(t, tc.Expected.Status, got.Status)
		})
	}
}

func TestVerifyHistoryNamesTheInstanceItCannotEvaluate(t *testing.T) {
	for id, reason := range map[string]string{
		"personal_history_basic/2": "unknown History instance",
		"made-up/9":                "unknown History instance",
	} {
		data, err := json.Marshal(map[string]any{"history": id})
		require.NoError(t, err)
		out, err := invoke(t, "", "verify", "--history", writeHistory(t, data))
		assert.ErrorIs(t, err, ErrHistoryNotAccepted, id)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &got), out)
		assert.Equal(t, "not_evaluable", got["verdict"], id)
		assert.Equal(t, reason, got["reason"], id)
		assert.Equal(t, id, got["kind"])
	}
}

func TestVerifyHistoryReportsAnchorWitnessedNotPresentWithoutAReceipt(t *testing.T) {
	c, path := positiveHistory(t)
	out, err := invoke(t, "", "verify", "--history", path, "--holder-key", c.Pins.TrustPolicy.ResponderKeys[0])
	require.NoError(t, err, out)
	var got struct {
		AnchorWitnessed struct {
			Status string `json:"status"`
		} `json:"anchor_witnessed"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.Equal(t, "NOT_PRESENT", got.AnchorWitnessed.Status)
}

// signedStandardAnswer builds a served standard_history/1 answer for card,
// signed by key, as the file `verify --history` reads.
func signedStandardAnswer(t *testing.T, key ed25519.PrivateKey, card json.RawMessage, anchor string) []byte {
	t.Helper()
	return signedAnswerNaming(t, key, "standard_history/1", "standard_history/1", card, anchor)
}

// signedAnswerNaming is signedStandardAnswer for a request and envelope that
// name derivation, in a file whose history id is id.
func signedAnswerNaming(t *testing.T, key ed25519.PrivateKey, id, derivation string, card json.RawMessage, anchor string) []byte {
	t.Helper()
	artifact, err := evidencerequest.EncodeJCS(mustDecode(t, card))
	require.NoError(t, err)
	return signedAnswerCarrying(t, key, id, derivation, artifact, anchor)
}

// signedAnswerCarrying is signedAnswerNaming for artifact octets as given,
// which need not be canonical.
func signedAnswerCarrying(t *testing.T, key ed25519.PrivateKey, id, derivation string, artifact []byte, anchor string) []byte {
	t.Helper()
	return signedAnswerAbout(t, key, id, derivation, map[string]any{"full_history": nil}, artifact, anchor)
}

// signedAnswerAbout is signedAnswerCarrying for another subject.
func signedAnswerAbout(t *testing.T, key ed25519.PrivateKey, id, derivation string, subject map[string]any, artifact []byte, anchor string) []byte {
	t.Helper()
	encoded, err := json.Marshal(subject)
	require.NoError(t, err)
	request := `{"coverage":{"expected_pin":"` + anchor + `"},"derivation":"` + derivation + `","nonce":"n-1","profile":"evidence-interop/3","subject":` + string(encoded) + `}`
	requestSum := sha256.Sum256([]byte(request))
	artifactSum := sha256.Sum256(artifact)
	pub := key.Public().(ed25519.PublicKey)
	env := map[string]any{
		"profile": "evidence-interop/3", "request_digest": hex.EncodeToString(requestSum[:]),
		"subject": subject, "derivation": derivation,
		"anchor": map[string]any{"digest": anchor}, "artifact_digest": hex.EncodeToString(artifactSum[:]),
		"responder": hex.EncodeToString(pub), "issued_at": "2026-10-15T00:00:15Z",
	}
	body, err := evidencerequest.EncodeJCS(env)
	require.NoError(t, err)
	env["sig"] = hex.EncodeToString(ed25519.Sign(key, body))
	env["artifact"] = base64.RawURLEncoding.EncodeToString(artifact)
	reply, err := evidencerequest.EncodeJCS(env)
	require.NoError(t, err)
	file, err := json.Marshal(map[string]any{
		"history": id,
		"request": map[string]any{"media_type": "application/json", "octets_text": request},
		"reply":   map[string]any{"media_type": "application/json", "octets_text": string(reply)},
	})
	require.NoError(t, err)
	return file
}

func mustDecode(t *testing.T, raw []byte) any {
	t.Helper()
	v, err := evidencerequest.DecodeJSON(raw)
	require.NoError(t, err)
	return v
}

// acceptingChecker installs a built-in plugin that declares tokens and accepts
// every card with one property row, as evidencebook's book plugin does for
// the four routed tokens. The core keeps no check of its own, so a served
// answer is accepted only through a declared checker. It returns the path
// prefix of the files the checker saved what it was handed to (.stdin, .token).
func acceptingChecker(t *testing.T, tokens ...string) string {
	t.Helper()
	root := builtinRoot(t)
	capture := filepath.Join(t.TempDir(), "seen")
	checkerPlugin(t, root, "cards", declares(tokens...), capture, answerWith(checkerAnswer(HistoryCheckAccept, map[string]string{"card_form": "PASS"})))
	return capture
}

// verifiesNotChecked asserts that a served answer whose envelope passes is
// not accepted, with nothing failed, when no checker is declared for token:
// exit 3.
func verifiesNotChecked(t *testing.T, got map[string]any, err error, token string) {
	t.Helper()
	assert.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	assert.Equal(t, "the "+token+" card was not checked", cardFindings(got))
	env, _ := got["envelope_properties"].(map[string]any)
	for _, p := range envelopeMustPass {
		assert.Equal(t, "PASS", env[p], "envelope "+p)
	}
}

// A served standard_history/1 answer: its envelope is verified by the core
// and the card goes to the checker a plugin declares. With a checker that
// accepts, the answer is accepted and the checker's rows are printed; with no
// checker the card is not checked (exit 3, nothing failed).
func TestVerifyHistoryServedStandardHistory(t *testing.T) {
	var file struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs struct {
				Card json.RawMessage `json:"card"`
			} `json:"inputs"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(pinnedVectors(t, "standard-history-v0", standardHistoryVectorsSHA), &file))
	seed := sha256.Sum256([]byte("capsule-cli verify --history: served standard_history/1 test key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	holder := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	for _, tc := range file.Cases {
		if tc.ID != "person-3-months" {
			continue
		}
		var card struct {
			Anchor string `json:"anchor"`
		}
		require.NoError(t, json.Unmarshal(tc.Inputs.Card, &card))
		path := writeHistory(t, signedStandardAnswer(t, key, tc.Inputs.Card, card.Anchor))
		type answer struct {
			Verdict    string            `json:"verdict"`
			Properties map[string]string `json:"history_properties"`
			Envelope   map[string]string `json:"envelope_properties"`
			Anchor     struct {
				Status string `json:"status"`
			} `json:"anchor_witnessed"`
		}
		var got answer
		out, err := invoke(t, "", "verify", "--history", path, "--holder-key", holder)
		require.NoError(t, json.Unmarshal([]byte(out), &got), out)
		assert.ErrorIs(t, err, ErrPartial, "no checker declared")
		assert.Equal(t, "NOT_ACCEPTED", got.Verdict)
		assert.Equal(t, "PASS", got.Envelope["envelope_signature"])

		capture := acceptingChecker(t, "standard_history/1")
		got = answer{}
		out, err = invoke(t, "", "verify", "--history", path, "--holder-key", holder)
		require.NoError(t, err, out)
		require.NoError(t, json.Unmarshal([]byte(out), &got), out)
		assert.Equal(t, "ACCEPTED", got.Verdict)
		assert.Equal(t, "PASS", got.Properties["card_form"])
		assert.Equal(t, "PASS", got.Envelope["envelope_signature"])
		assert.Equal(t, "NOT_PRESENT", got.Anchor.Status)
		handed, err := os.ReadFile(capture + ".stdin")
		require.NoError(t, err)
		assert.Contains(t, string(handed), `"anchor":"`+card.Anchor+`"`, "the checker is handed the signed card")
	}
	// Under another key the envelope's responder_trust FAILs.
	tc := file.Cases[0]
	var card struct {
		Anchor string `json:"anchor"`
	}
	require.NoError(t, json.Unmarshal(tc.Inputs.Card, &card))
	path := writeHistory(t, signedStandardAnswer(t, key, tc.Inputs.Card, card.Anchor))
	_, err := invoke(t, "", "verify", "--history", path, "--holder-key", hex.EncodeToString(make([]byte, 32)))
	assert.ErrorIs(t, err, ErrHistoryNotAccepted)
}

// printedStaple is the carried file rewritten as `deal standard-history
// staple` prints it: {derivation, staple: {request, reply}} with the octets
// embedded as indented JSON values (#551).
func printedStaple(t *testing.T, carriedFile []byte) []byte {
	t.Helper()
	var f struct {
		History string `json:"history"`
		Request struct {
			OctetsText string `json:"octets_text"`
		} `json:"request"`
		Reply struct {
			OctetsText string `json:"octets_text"`
		} `json:"reply"`
	}
	require.NoError(t, json.Unmarshal(carriedFile, &f))
	out, err := json.MarshalIndent(map[string]any{
		"derivation": f.History, "deal_id": "deal-0",
		"staple": map[string]any{"request": json.RawMessage(f.Request.OctetsText), "reply": json.RawMessage(f.Reply.OctetsText)},
	}, "", "  ")
	require.NoError(t, err)
	return out
}

// A staple as the deal plugin prints it reads the same as the carried form
// and as a staple whose request is changed fails request_binding (#551).
func TestVerifyHistoryReadsAStapleAsPrinted(t *testing.T) {
	var file struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs struct {
				Card json.RawMessage `json:"card"`
			} `json:"inputs"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(pinnedVectors(t, "standard-history-v0", standardHistoryVectorsSHA), &file))
	seed := sha256.Sum256([]byte("capsule-cli verify --history: served standard_history/1 test key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	holder := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	var card struct {
		Anchor string `json:"anchor"`
	}
	require.NoError(t, json.Unmarshal(file.Cases[0].Inputs.Card, &card))
	carriedFile := signedStandardAnswer(t, key, file.Cases[0].Inputs.Card, card.Anchor)

	want, werr := invoke(t, "", "verify", "--history", writeHistory(t, carriedFile), "--holder-key", holder)
	got, gerr := invoke(t, "", "verify", "--history", writeHistory(t, printedStaple(t, carriedFile)), "--holder-key", holder)
	assert.Equal(t, want, got)
	assert.Equal(t, ExitCode(werr), ExitCode(gerr))
	assert.Contains(t, got, `"envelope_signature":"PASS"`)

	var f map[string]any
	require.NoError(t, json.Unmarshal(printedStaple(t, carriedFile), &f))
	f["staple"].(map[string]any)["request"].(map[string]any)["nonce"] = "n-2"
	changed, err := json.Marshal(f)
	require.NoError(t, err)
	out, cerr := invoke(t, "", "verify", "--history", writeHistory(t, changed), "--holder-key", holder)
	assert.ErrorIs(t, cerr, ErrHistoryNotAccepted)
	assert.Contains(t, out, `"request_binding":"FAIL"`)
}

// The printed form of `deal standard-history staple` (testdata/deal-staple-printed),
// read as printed, gives the same report as the carried form built
// from the same octets: json.Compact reproduces the signed bytes, so
// request_binding and the envelope signature pass. A request that differs by
// one byte fails closed (#551).
func TestVerifyHistoryReadsTheRealPrinterOutput(t *testing.T) {
	const responder = "677edd9c7a6fbaa5d609dc7005ce8011d54e0314acf89ca172057bc140ede62a"
	for derivation, flag := range map[string]string{"standard": "--holder-key", "card": "--counterparty-key"} {
		t.Run(derivation, func(t *testing.T) {
			path := filepath.Join("testdata", "deal-staple-printed", "staple-"+derivation+".json")
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			var doc struct {
				Derivation string `json:"derivation"`
				Staple     struct {
					Request json.RawMessage `json:"request"`
					Reply   json.RawMessage `json:"reply"`
				} `json:"staple"`
			}
			require.NoError(t, json.Unmarshal(raw, &doc))
			carriedFile, err := json.Marshal(map[string]any{"history": doc.Derivation,
				"request": map[string]any{"media_type": "application/json", "octets_text": compactJSON(t, doc.Staple.Request)},
				"reply":   map[string]any{"media_type": "application/json", "octets_text": compactJSON(t, doc.Staple.Reply)}})
			require.NoError(t, err)

			got, gerr := invoke(t, "", "verify", "--history", path, flag, responder)
			want, werr := invoke(t, "", "verify", "--history", writeHistory(t, carriedFile), flag, responder)
			assert.Equal(t, want, got)
			assert.Equal(t, ExitCode(werr), ExitCode(gerr))
			assert.Contains(t, got, `"envelope_signature":"PASS"`)
			assert.Contains(t, got, `"request_binding":"PASS"`)

			var f map[string]any
			require.NoError(t, json.Unmarshal(raw, &f))
			f["staple"].(map[string]any)["request"].(map[string]any)["nonce"] = "0" + f["staple"].(map[string]any)["request"].(map[string]any)["nonce"].(string)
			changed, err := json.Marshal(f)
			require.NoError(t, err)
			out, cerr := invoke(t, "", "verify", "--history", writeHistory(t, changed), flag, responder)
			assert.NotEqual(t, 0, ExitCode(cerr))
			assert.NotContains(t, out, `"request_binding":"PASS"`)

			// An embedded request that has members named media_type and
			// octets_text is still the octets checked, whole.
			var g map[string]any
			require.NoError(t, json.Unmarshal(raw, &g))
			st := g["staple"].(map[string]any)
			st["request"] = map[string]any{"media_type": "application/json", "octets_text": compactJSON(t, doc.Staple.Request)}
			look, err := json.Marshal(g)
			require.NoError(t, err)
			out, lerr := invoke(t, "", "verify", "--history", writeHistory(t, look), flag, responder)
			assert.NotEqual(t, 0, ExitCode(lerr))
			assert.NotContains(t, out, `"request_binding":"PASS"`)
		})
	}
}

func compactJSON(t *testing.T, v json.RawMessage) string {
	t.Helper()
	var b bytes.Buffer
	require.NoError(t, json.Compact(&b, v))
	return b.String()
}

// The plugin's result writer HTML-escapes an embedded value (<, >, & and the
// line separators); reading it back gives the octets that were signed (#551).
func TestPrintedOctetsReadBackEscapes(t *testing.T) {
	octets := "{\"nonce\":\"a&b<c>d e f\",\"x\":[1,2]}"
	var out bytes.Buffer
	require.NoError(t, json.NewEncoder(&out).Encode(map[string]json.RawMessage{"request": json.RawMessage(octets)}))
	require.Contains(t, out.String(), "\\u0026", "the writer escapes")
	var back map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(out.Bytes(), &back))
	got, ok := printedOctets(back["request"])
	require.True(t, ok)
	assert.Equal(t, octets, got)
	// An escaped backslash before u003c is the text \u003c, not an escape.
	literal := "{\"a\":\"\\\\u003c \\\\\\\\u0026 \\u0041\"}"
	out.Reset()
	require.NoError(t, json.NewEncoder(&out).Encode(map[string]json.RawMessage{"request": json.RawMessage(literal)}))
	require.NoError(t, json.Unmarshal(out.Bytes(), &back))
	got, ok = printedOctets(back["request"])
	require.True(t, ok)
	assert.Equal(t, literal, got)
	_, ok = printedOctets(json.RawMessage(`{`))
	assert.False(t, ok)
}

// The rewrite only applies to the printed form; every other file is read as
// before, and a malformed staple is an input error or an unknown instance.
func TestVerifyHistoryPrintedStapleGuards(t *testing.T) {
	run := func(t *testing.T, doc string) (string, error) {
		return invoke(t, "", "verify", "--history", writeHistory(t, []byte(doc)))
	}
	for name, doc := range map[string]string{
		"a history member keeps the file as it is": `{"history":"standard_history/1","derivation":"x","staple":{"request":{},"reply":{}},"request":1,"reply":1}`,
		"no request":                     `{"derivation":"standard_history/1","staple":{"reply":{}}}`,
		"a null request":                 `{"derivation":"standard_history/1","staple":{"request":null,"reply":{}}}`,
		"a string request":               `{"derivation":"standard_history/1","staple":{"request":"x","reply":{}}}`,
		"a staple that is not an object": `{"derivation":"standard_history/1","staple":3}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := run(t, doc)
			assert.Equal(t, 2, ExitCode(err))
		})
	}
	out, err := run(t, `{"derivation":"nosuch/1","staple":{"request":{},"reply":{}}}`)
	assert.Equal(t, 1, ExitCode(err))
	assert.Contains(t, out, "unknown History instance")
}

// A served standard_history/3 answer (capsule-cli#570): a /3 card under a
// /3 envelope goes to the checker declared for /3, and with none it is not
// checked; a file whose history id is /3 over an answer that names /1 (or the
// other way round) is not accepted, since the id picks the card rules.
func TestVerifyHistoryServedStandardHistory3(t *testing.T) {
	var file struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs struct {
				Card json.RawMessage `json:"card"`
			} `json:"inputs"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(pinnedVectors3(t), &file))
	seed := sha256.Sum256([]byte("capsule-cli verify --history: served standard_history/3 test key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	holder := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	cards := map[string]json.RawMessage{}
	for _, tc := range file.Cases {
		cards[tc.ID] = tc.Inputs.Card
	}
	verify := func(id, derivation, caseID string) (map[string]any, error) {
		var card struct {
			Anchor string `json:"anchor"`
		}
		require.NoError(t, json.Unmarshal(cards[caseID], &card))
		out, err := invoke(t, "", "verify", "--history", writeHistory(t, signedAnswerNaming(t, key, id, derivation, cards[caseID], card.Anchor)), "--holder-key", holder)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &got), out)
		return got, err
	}

	got, err := verify("standard_history/3", "standard_history/3", "outcomes-from-rows")
	verifiesNotChecked(t, got, err, "standard_history/3")

	capture := acceptingChecker(t, "standard_history/3")
	got, err = verify("standard_history/3", "standard_history/3", "outcomes-from-rows")
	require.NoError(t, err, got)
	assert.Equal(t, "ACCEPTED", got["verdict"])
	assert.Equal(t, "standard_history/3", got["kind"])
	assert.Equal(t, "PASS", got["history_properties"].(map[string]any)["card_form"])
	token, err := os.ReadFile(capture + ".token")
	require.NoError(t, err)
	assert.Equal(t, "standard_history/3\n", string(token))

	for name, c := range map[string]struct{ id, derivation, card string }{
		"a /3 file over a /1 answer": {"standard_history/3", "standard_history/1", "outcomes-from-rows"},
		"a /1 file over a /3 answer": {"standard_history/1", "standard_history/3", "outcomes-from-rows"},
	} {
		got, err := verify(c.id, c.derivation, c.card)
		assert.ErrorIs(t, err, ErrHistoryNotAccepted, name)
		assert.Equal(t, "NOT_ACCEPTED", got["verdict"], name)
		assert.Contains(t, fmt.Sprint(got["findings"]), "the answer's derivation is", name)
	}
}

func pinnedVectors3(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "standard-history-v0", "vectors-3.json"))
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	require.Equal(t, standardHistory3VectorsSHA, hex.EncodeToString(sum[:]))
	return raw
}

// A served standard_history/4 answer (capsule-cli#585): a /4 card under a /4
// envelope goes to the checker declared for /4 (none: not checked), and a
// file whose history id is not the answer's derivation is not accepted.
func TestVerifyHistoryServedStandardHistory4(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "standard-history-v0", "vectors-4.json"))
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	// vectors-4.json is the standard_history/4 cases at agent-action-capsule go/v0.23.0.
	require.Equal(t, "21143e7bc1f3d6d9605882870be3077503fd156145d14f00ad43999b0b15eabf", hex.EncodeToString(sum[:]))
	var file struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs struct {
				Card json.RawMessage `json:"card"`
			} `json:"inputs"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	seed := sha256.Sum256([]byte("capsule-cli verify --history: served standard_history/4 test key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	holder := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	cards := map[string]json.RawMessage{}
	for _, tc := range file.Cases {
		cards[tc.ID] = tc.Inputs.Card
	}
	verify := func(id, derivation, caseID string) (map[string]any, error) {
		var card struct {
			Anchor string `json:"anchor"`
		}
		require.NoError(t, json.Unmarshal(cards[caseID], &card))
		out, err := invoke(t, "", "verify", "--history", writeHistory(t, signedAnswerNaming(t, key, id, derivation, cards[caseID], card.Anchor)), "--holder-key", holder)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &got), out)
		return got, err
	}

	got, err := verify("standard_history/4", "standard_history/4", "no-witness-time-card-only")
	verifiesNotChecked(t, got, err, "standard_history/4")

	acceptingChecker(t, "standard_history/4")
	got, err = verify("standard_history/4", "standard_history/4", "no-witness-time-card-only")
	require.NoError(t, err, got)
	assert.Equal(t, "ACCEPTED", got["verdict"])
	assert.Equal(t, "standard_history/4", got["kind"])
	assert.Equal(t, "PASS", got["history_properties"].(map[string]any)["card_form"])

	for name, c := range map[string]struct{ id, derivation string }{
		"a /4 file over a /3 answer": {"standard_history/4", "standard_history/3"},
		"a /3 file over a /4 answer": {"standard_history/3", "standard_history/4"},
	} {
		got, err := verify(c.id, c.derivation, "no-witness-time-card-only")
		assert.ErrorIs(t, err, ErrHistoryNotAccepted, name)
		assert.Equal(t, "NOT_ACCEPTED", got["verdict"], name)
		assert.Contains(t, fmt.Sprint(got["findings"]), "the answer's derivation is", name)
	}
}

// A served standard_history/5 answer (capsule-cli#651): a /5 card under a /5
// envelope goes to the checker declared for /5, with every envelope check
// still PASS; a file whose history id is not the answer's derivation is
// refused for that, in both directions.
func TestVerifyHistoryServedStandardHistory5(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "standard-history-v0", "vectors-5.json"))
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	// vectors-5.json is the standard_history/5 cases at agent-action-capsule go/v0.26.0
	// (vectors/standard-history-v0/SHA256SUMS), a byte copy.
	require.Equal(t, "1046f4b2deb3a91baa0f76bf378b537e5b2e56aeece66c0843bf669c5db60e79", hex.EncodeToString(sum[:]))
	var file struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs struct {
				Card json.RawMessage `json:"card"`
			} `json:"inputs"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	seed := sha256.Sum256([]byte("capsule-cli verify --history: served standard_history/5 test key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	holder := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	cards := map[string]json.RawMessage{}
	for _, tc := range file.Cases {
		cards[tc.ID] = tc.Inputs.Card
	}
	verify := func(id, derivation, caseID string) (map[string]any, error) {
		card, ok := cards[caseID]
		require.True(t, ok, caseID)
		var head struct {
			Anchor string `json:"anchor"`
		}
		require.NoError(t, json.Unmarshal(card, &head))
		out, err := invoke(t, "", "verify", "--history", writeHistory(t, signedAnswerNaming(t, key, id, derivation, card, head.Anchor)), "--holder-key", holder)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &got), out)
		return got, err
	}
	envelopePasses := func(got map[string]any, name string) {
		env, _ := got["envelope_properties"].(map[string]any)
		for _, p := range envelopeMustPass {
			assert.Equal(t, "PASS", env[p], name+": envelope "+p)
		}
	}

	got, err := verify("standard_history/5", "standard_history/5", "shop-purchases-card-only")
	verifiesNotChecked(t, got, err, "standard_history/5")

	acceptingChecker(t, "standard_history/4", "standard_history/5")
	got, err = verify("standard_history/5", "standard_history/5", "shop-purchases-card-only")
	require.NoError(t, err, got)
	assert.Equal(t, "ACCEPTED", got["verdict"])
	assert.Equal(t, "standard_history/5", got["kind"])
	assert.Equal(t, "PASS", got["history_properties"].(map[string]any)["card_form"])
	envelopePasses(got, "accepted")

	// A file whose id is not the answer's derivation is refused for that, in
	// both directions: the finding names the answer's derivation and the file's.
	// A /5 file reads the card under /5 rules, so a /4 card cannot isolate that
	// direction; the /4 file over a /5 answer carries a card that is valid /4,
	// so card_form PASS shows the derivation finding alone refuses it.
	got, err = verify("standard_history/5", "standard_history/4", "shop-purchases-card-only")
	assert.ErrorIs(t, err, ErrHistoryNotAccepted)
	assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	assert.Contains(t, got["findings"], `the answer's derivation is "standard_history/4", not standard_history/5`)
	envelopePasses(got, "a /5 file over a /4 answer")

	raw4, err := os.ReadFile(filepath.Join("testdata", "standard-history-v0", "vectors-4.json"))
	require.NoError(t, err)
	var file4 struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs struct {
				Card json.RawMessage `json:"card"`
			} `json:"inputs"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw4, &file4))
	var card4 json.RawMessage
	for _, tc := range file4.Cases {
		if tc.ID == "no-witness-time-card-only" {
			card4 = tc.Inputs.Card
		}
	}
	require.NotNil(t, card4)
	var head4 struct {
		Anchor string `json:"anchor"`
	}
	require.NoError(t, json.Unmarshal(card4, &head4))
	out, err := invoke(t, "", "verify", "--history", writeHistory(t, signedAnswerNaming(t, key, "standard_history/4", "standard_history/5", card4, head4.Anchor)), "--holder-key", holder)
	assert.ErrorIs(t, err, ErrHistoryNotAccepted)
	got = nil
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)
	assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	assert.Equal(t, "PASS", got["history_properties"].(map[string]any)["card_form"], "the declared checker still ran")
	assert.Equal(t, []any{`the answer's derivation is "standard_history/5", not standard_history/4`}, got["findings"])
	envelopePasses(got, "a /4 file over a /5 answer")
}

// A served standard_history/6 answer takes the same path as /5: the card goes
// to the checker declared for /6, and an answer that was changed or that the
// checker refuses is NOT_ACCEPTED with the reason. The core reads no card
// member, so the card is the /5 case relabelled.
func TestVerifyHistoryServedStandardHistory6(t *testing.T) {
	const token = "standard_history/6"
	seed := sha256.Sum256([]byte("capsule-cli verify --history: served standard_history/6 test key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	holder := hex.EncodeToString(key.Public().(ed25519.PublicKey))

	raw, err := os.ReadFile(filepath.Join("testdata", "standard-history-v0", "vectors-5.json"))
	require.NoError(t, err)
	var file struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs struct {
				Card map[string]any `json:"card"`
			} `json:"inputs"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	var card map[string]any
	for _, tc := range file.Cases {
		if tc.ID == "shop-purchases-card-only" {
			card = tc.Inputs.Card
		}
	}
	require.NotNil(t, card)
	card["derivation"] = token
	anchor, _ := card["anchor"].(string)
	require.NotEmpty(t, anchor)
	cardJSON, err := json.Marshal(card)
	require.NoError(t, err)
	good := signedAnswerNaming(t, key, token, token, cardJSON, anchor)

	verify := func(history []byte) (map[string]any, error) {
		out, err := invoke(t, "", "verify", "--history", writeHistory(t, history), "--holder-key", holder)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &got), out)
		return got, err
	}
	refused := func(history []byte, findings ...string) {
		t.Helper()
		got, err := verify(history)
		assert.ErrorIs(t, err, ErrHistoryNotAccepted)
		assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
		for _, f := range findings {
			assert.Contains(t, got["findings"], f)
		}
	}
	// edit rewrites one carried message of good through change.
	edit := func(member string, change func(map[string]any)) []byte {
		var carried map[string]any
		require.NoError(t, json.Unmarshal(good, &carried))
		msg := carried[member].(map[string]any)
		octets := mustDecode(t, []byte(msg["octets_text"].(string))).(map[string]any)
		change(octets)
		encoded, err := evidencerequest.EncodeJCS(octets)
		require.NoError(t, err)
		msg["octets_text"] = string(encoded)
		out, err := json.Marshal(carried)
		require.NoError(t, err)
		return out
	}

	got, err := verify(good)
	verifiesNotChecked(t, got, err, token)

	// A checker declared only up to /5 does not check a /6 card.
	acceptingChecker(t, "standard_history/5")
	got, err = verify(good)
	verifiesNotChecked(t, got, err, token)

	acceptingChecker(t, token)
	for name, history := range map[string][]byte{"carried": good, "printed staple": printedStaple(t, good)} {
		got, err = verify(history)
		require.NoError(t, err, name)
		assert.Equal(t, "ACCEPTED", got["verdict"], name)
		assert.Equal(t, token, got["kind"], name)
		assert.Equal(t, "PASS", got["history_properties"].(map[string]any)["card_form"], name)
	}

	refused(edit("reply", func(reply map[string]any) {
		sig := reply["sig"].(string)
		first := "0"
		if sig[:1] == first {
			first = "1"
		}
		reply["sig"] = first + sig[1:]
	}), "envelope_signature FAIL")
	refused(edit("request", func(request map[string]any) { request["nonce"] = "n-2" }), "request_binding FAIL")
	refused(edit("reply", func(reply map[string]any) {
		changed := maps.Clone(card)
		changed["holder_kind"] = "company-changed"
		b, err := evidencerequest.EncodeJCS(mustDecode(t, []byte(mustJSON(t, changed))))
		require.NoError(t, err)
		reply["artifact"] = base64.RawURLEncoding.EncodeToString(b)
	}), "artifact_digest FAIL")

	// The answer and the file must name the same token, in both directions.
	refused(signedAnswerNaming(t, key, token, "standard_history/5", cardJSON, anchor),
		`the answer's derivation is "standard_history/5", not standard_history/6`)
	acceptingChecker(t, "standard_history/5")
	refused(signedAnswerNaming(t, key, "standard_history/5", token, cardJSON, anchor),
		`the answer's derivation is "standard_history/6", not standard_history/5`)

	root := builtinRoot(t)
	checkerPlugin(t, root, "cards", declares(token), filepath.Join(t.TempDir(), "seen"), answerWith(checkerAnswer(HistoryCheckRefuse, nil)))
	refused(good, "the card was refused by its checker")

	// A bad /5 entry disables only /5: the /6 declaration still works.
	root = builtinRoot(t)
	checkerPlugin(t, root, "cards", []any{map[string]any{"token": "standard_history/5", "extra": 1}, map[string]any{"token": token}},
		filepath.Join(t.TempDir(), "seen"), answerWith(checkerAnswer(HistoryCheckAccept, nil)))
	got, err = verify(good)
	require.NoError(t, err, got)
	assert.Equal(t, "ACCEPTED", got["verdict"])
}

type anchorWitnessedRun struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// servedAnchorHistory is a served standard_history/1 answer (the vector card
// person-3-months), its signed anchor, and the key that signed it as holder.
func servedAnchorHistory(t *testing.T) (path, holder string, anchor []byte) {
	t.Helper()
	var file struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs struct {
				Card json.RawMessage `json:"card"`
			} `json:"inputs"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(pinnedVectors(t, "standard-history-v0", standardHistoryVectorsSHA), &file))
	seed := sha256.Sum256([]byte("capsule-cli verify --history: served standard_history/1 test key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	for _, tc := range file.Cases {
		if tc.ID != "person-3-months" {
			continue
		}
		var card struct {
			Anchor string `json:"anchor"`
		}
		require.NoError(t, json.Unmarshal(tc.Inputs.Card, &card))
		anchor, err := hex.DecodeString(card.Anchor)
		require.NoError(t, err)
		require.Len(t, anchor, 32)
		return writeHistory(t, signedStandardAnswer(t, key, tc.Inputs.Card, card.Anchor)), hex.EncodeToString(key.Public().(ed25519.PublicKey)), anchor
	}
	t.Fatal("no person-3-months card")
	return "", "", nil
}

// verifyHistoryWithReceipts runs `verify --history` on the served answer with
// the receipts and a policy trusting policyKey, and returns its
// anchor_witnessed member. The exit code is not asserted: the card has no
// declared checker, so the run is NOT_ACCEPTED either way.
func verifyHistoryWithReceipts(t *testing.T, policyKey ed25519.PrivateKey, receipts ...[]byte) anchorWitnessedRun {
	t.Helper()
	path, holder, _ := servedAnchorHistory(t)
	dir := t.TempDir()
	policy, err := json.Marshal(anchorPolicy(t, policyKey))
	require.NoError(t, err)
	policyPath := filepath.Join(dir, "policy.json")
	require.NoError(t, os.WriteFile(policyPath, policy, 0o600))
	args := []string{"verify", "--history", path, "--holder-key", holder, "--anchor-witness-policy", policyPath}
	for i, r := range receipts {
		p := filepath.Join(dir, fmt.Sprintf("receipt-%d.cbor", i))
		require.NoError(t, os.WriteFile(p, r, 0o600))
		args = append(args, "--receipt", p)
	}
	out, _ := invoke(t, "", args...)
	var got struct {
		AnchorWitnessed anchorWitnessedRun `json:"anchor_witnessed"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)
	return got.AnchorWitnessed
}

const cllLeafReason = "No accepted witness key verifies this Receipt over the anchor. A cll-binding witness may have registered a different leaf."

// A Receipt whose leaf is not the anchor (what a cll-binding witness issues)
// stays FAIL and says no accepted key verifies it, without naming a cause.
func TestVerifyHistoryExplainsAnAnchorWitnessedFailWithoutAssertingACause(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	_, _, anchor := servedAnchorHistory(t)
	other := sha256.Sum256(anchor)

	got := verifyHistoryWithReceipts(t, key, mintReceipt(t, other[:], key))
	assert.Equal(t, "FAIL", got.Status)
	assert.Equal(t, cllLeafReason, got.Reason)

	// A wrong key fails the same way, so it gets the same reason.
	_, wrongKey, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	got = verifyHistoryWithReceipts(t, key, mintReceipt(t, anchor, wrongKey))
	assert.Equal(t, "FAIL", got.Status)
	assert.Equal(t, cllLeafReason, got.Reason)
}

func TestVerifyHistoryGivesNoFailReasonToAPassOrAMalformedReceiptsOwnDetail(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	_, _, anchor := servedAnchorHistory(t)
	other := sha256.Sum256(anchor)

	good := mintReceipt(t, anchor, key)
	got := verifyHistoryWithReceipts(t, key, good)
	assert.Equal(t, "PASS", got.Status)
	assert.Empty(t, got.Reason)

	// One passing Receipt among failing ones stays PASS, with no reason.
	got = verifyHistoryWithReceipts(t, key, mintReceipt(t, other[:], key), good)
	assert.Equal(t, "PASS", got.Status)
	assert.Empty(t, got.Reason)

	// A Receipt that is not one keeps the verifier's own detail: it is not a
	// different-leaf case.
	got = verifyHistoryWithReceipts(t, key, []byte("not a receipt"))
	assert.Equal(t, "FAIL", got.Status)
	assert.Equal(t, "not a Receipt in the one form of profile v3 §6.2.2", got.Reason)
}

// The verify --history reference says why a cll-binding witness's Receipt
// fails anchor_witnessed, so a reader does not take it for tampering.
func TestCapsuleCLIReferenceExplainsACllReceiptAtAnchorWitnessed(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "skills", "capsulectl", "references", "capsule-cli.md"))
	require.NoError(t, err)
	doc := strings.Join(strings.Fields(string(raw)), " ")
	for _, want := range []string{
		"A Receipt from a cll-binding witness does not witness a History anchor",
		`interop profile v3 §6.2.2 "The entry"`,
		"A `scrapi+https://` witness's Receipt over the anchor passes when the policy lists that witness's key",
		"With several Receipts, one that passes is enough",
		"`x-standard-history-anchor-witness/v0` extension of a plugin that writes History cards, checked by that plugin's own `reader_witnesses` check",
	} {
		assert.Contains(t, doc, want)
	}
}

// The request the mailbox guide has a person send as it is names the profile
// this capsulectl answers and checks: without it every responder refuses it.
func TestCapsuleCLIReferenceAsksUnderTheProfileItAnswers(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "skills", "capsulectl", "references", "capsule-cli.md"))
	require.NoError(t, err)
	var sent []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, `{"coverage":`) {
			sent = append(sent, line)
		}
	}
	require.Len(t, sent, 1)
	var request map[string]any
	require.NoError(t, json.Unmarshal([]byte(sent[0]), &request))
	assert.Equal(t, evidencerequest.ProfileID, request["profile"])
}
