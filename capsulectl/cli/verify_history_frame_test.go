package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
	request := `{"coverage":{"expected_pin":"` + anchor + `"},"derivation":"` + derivation + `","nonce":"n-1","profile":"evidence-interop/0","subject":{"full_history":null}}`
	requestSum := sha256.Sum256([]byte(request))
	artifactSum := sha256.Sum256(artifact)
	pub := key.Public().(ed25519.PublicKey)
	env := map[string]any{
		"profile": "evidence-interop/0", "request_digest": hex.EncodeToString(requestSum[:]),
		"subject": map[string]any{"full_history": nil}, "derivation": derivation,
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

// A served standard_history/1 answer: its envelope is accepted, its card is
// a standard card, the properties that need the policy, the anchor time or
// the deal entries stay NOT_CHECKED, and a card with a count that has no
// denominator is not accepted.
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
	for _, id := range []string{"person-3-months", "count-without-denominator"} {
		for _, tc := range file.Cases {
			if tc.ID != id {
				continue
			}
			var card struct {
				Anchor string `json:"anchor"`
			}
			require.NoError(t, json.Unmarshal(tc.Inputs.Card, &card))
			path := writeHistory(t, signedStandardAnswer(t, key, tc.Inputs.Card, card.Anchor))
			out, err := invoke(t, "", "verify", "--history", path, "--holder-key", holder)
			var got struct {
				Verdict    string            `json:"verdict"`
				Properties map[string]string `json:"history_properties"`
				Envelope   map[string]string `json:"envelope_properties"`
				Anchor     struct {
					Status string `json:"status"`
				} `json:"anchor_witnessed"`
			}
			require.NoError(t, json.Unmarshal([]byte(out), &got), out)
			assert.Equal(t, "NOT_PRESENT", got.Anchor.Status, id)
			if id == "person-3-months" {
				require.NoError(t, err, out)
				assert.Equal(t, "ACCEPTED", got.Verdict)
				assert.Equal(t, "PASS", got.Properties["card_form"])
				assert.Equal(t, "NOT_CHECKED", got.Properties["counts_recompute"])
				assert.Equal(t, "PASS", got.Envelope["envelope_signature"])
			} else {
				assert.ErrorIs(t, err, ErrHistoryNotAccepted)
				assert.Equal(t, "NOT_ACCEPTED", got.Verdict)
			}
		}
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

// The real `deal standard-history staple` output (testdata/deal-staple-printed,
// unedited), read as printed, gives the same report as the carried form built
// from the same octets: json.Compact reproduces the signed bytes, so
// request_binding and the envelope signature pass. A request that differs by
// one byte fails closed (#551).
func TestVerifyHistoryReadsTheRealPrinterOutput(t *testing.T) {
	const responder = "afd21f256ba7ce8e402793be05cfbb9d613c26a390e90f6f8ec69fb7b08316cc"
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
// /3 envelope is checked as /3 and accepted; a /2 card is not a /3 card; and
// a file whose history id is /3 over an answer that names /1 (or the other
// way round) is not accepted, since the id picks the card rules.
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
	require.NoError(t, err, got)
	assert.Equal(t, "ACCEPTED", got["verdict"])
	assert.Equal(t, "standard_history/3", got["kind"])
	assert.Equal(t, "PASS", got["history_properties"].(map[string]any)["card_form"])
	assert.Equal(t, "NOT_CHECKED", got["history_properties"].(map[string]any)["counts_recompute"])

	for name, c := range map[string]struct{ id, derivation, card string }{
		"a /2 card under /3":              {"standard_history/3", "standard_history/3", "v2-card-for-v3-request"},
		"a /3 file over a /1 answer":      {"standard_history/3", "standard_history/1", "outcomes-from-rows"},
		"a /1 file over a /3 answer":      {"standard_history/1", "standard_history/3", "outcomes-from-rows"},
		"a count without its denominator": {"standard_history/3", "standard_history/3", "remedied-not-did-not-hold"},
	} {
		got, err := verify(c.id, c.derivation, c.card)
		assert.ErrorIs(t, err, ErrHistoryNotAccepted, name)
		assert.Equal(t, "NOT_ACCEPTED", got["verdict"], name)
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
// envelope is accepted, and the same card is not accepted under a /3 file or
// envelope, nor a /3 card under /4, nor a /4 card carrying not_counted.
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
	require.NoError(t, err, got)
	assert.Equal(t, "ACCEPTED", got["verdict"])
	assert.Equal(t, "standard_history/4", got["kind"])
	assert.Equal(t, "PASS", got["history_properties"].(map[string]any)["card_form"])
	assert.Equal(t, "NOT_CHECKED", got["history_properties"].(map[string]any)["counts_recompute"])

	for name, c := range map[string]struct{ id, derivation, card, reason string }{
		"a /4 file over a /3 answer": {"standard_history/4", "standard_history/3", "no-witness-time-card-only", "derivation"},
		"a /3 file over a /4 answer": {"standard_history/3", "standard_history/4", "no-witness-time-card-only", "derivation"},
		"a /3 card under /4":         {"standard_history/4", "standard_history/4", "v3-card-for-v4-request", "card_form"},
		"a /4 card with not_counted": {"standard_history/4", "standard_history/4", "not-counted-member", "card_form"},
	} {
		got, err := verify(c.id, c.derivation, c.card)
		assert.ErrorIs(t, err, ErrHistoryNotAccepted, name)
		assert.Equal(t, "NOT_ACCEPTED", got["verdict"], name)
		// The named reason, so a case cannot pass on another check.
		assert.Contains(t, fmt.Sprint(got["findings"], got["history_properties"]), c.reason, name)
	}
}

// A served standard_history/5 answer (capsule-cli#651): a /5 card under a /5
// envelope is accepted with counts_recompute NOT_CHECKED (a served answer
// carries no deal entries). Each refusal is asserted by its own named finding or
// property value, with every envelope check still PASS, so no case can pass on
// another check.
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
	require.NoError(t, err, got)
	assert.Equal(t, "ACCEPTED", got["verdict"])
	assert.Equal(t, "standard_history/5", got["kind"])
	props := got["history_properties"].(map[string]any)
	assert.Equal(t, "PASS", props["card_form"])
	assert.Equal(t, "NOT_CHECKED", props["counts_recompute"])
	envelopePasses(got, "accepted")

	// The card is refused for the property the vector names.
	for name, c := range map[string]struct{ card, property string }{
		"a /4 card under /5":                 {"v4-card-for-v5-request", "card_form"},
		"a /5 card carrying not_counted":     {"shop-purchases-not-counted", "denominator"},
		"a /5 card with a preauth uncounted": {"shop-preauth-not-the-counted", "denominator"},
	} {
		got, err := verify("standard_history/5", "standard_history/5", c.card)
		assert.ErrorIs(t, err, ErrHistoryNotAccepted, name)
		assert.Equal(t, "NOT_ACCEPTED", got["verdict"], name)
		assert.Equal(t, "FAIL", got["history_properties"].(map[string]any)[c.property], name)
		envelopePasses(got, name)
	}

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
	assert.Equal(t, "PASS", got["history_properties"].(map[string]any)["card_form"])
	assert.Equal(t, []any{`the answer's derivation is "standard_history/5", not standard_history/4`}, got["findings"])
	envelopePasses(got, "a /4 file over a /5 answer")
}
