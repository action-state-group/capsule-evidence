// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/inferencehistory"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pinMeasureAlloc measures bytes allocated during fn using runtime.ReadMemStats.
func pinMeasureAlloc(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	if after.TotalAlloc < before.TotalAlloc {
		return 0
	}
	return after.TotalAlloc - before.TotalAlloc
}

// TestVerdictPinLedgerProfile pins ledger_profile.go's readers and walkers
// (gradeEntry, gradeDisclosure, gradeStamp, gradeBackfill, plainJSON,
// pythonDigest) byte for byte on untouched main, across all adversarial JSON
// classes plus allocation-bounded nesting-cost pins.
func TestVerdictPinLedgerProfile(t *testing.T) {
	opaqueWord := bundlecore.LedgerWords("finding.ledger.opaque", nil)
	bindingWord := bundlecore.LedgerWords("finding.ledger.binding", nil)
	unsignedWord := bundlecore.LedgerWords("finding.ledger.unsigned", nil)
	sigWord := bundlecore.LedgerWords("finding.ledger.signature", nil)
	keyWord := bundlecore.LedgerWords("finding.ledger.key", nil)
	claimsWord := bundlecore.LedgerWords("finding.ledger.statement_claims", nil)
	stmtWord := bundlecore.LedgerWords("finding.ledger.statement", nil)

	signedLine := ledgerLines(t, "mixed")[3]
	signedID := lineField(t, signedLine, "capsule_id")

	t.Run("gradeDisclosure verdicts and adversarial JSON", func(t *testing.T) {
		assert.Equal(t, lineVerdict{}, gradeEntry([]byte(signedLine), signedID))

		// 1. Duplicate member: emit.DecodePayload refuses duplicate -> opaque.
		dup := strings.Replace(signedLine, `"kind":"disclosure_record"`, `"kind":"disclosure_record","kind":"disclosure_record"`, 1)
		assert.Equal(t, lineVerdict{unchecked: opaqueWord}, gradeEntry([]byte(dup), signedID))

		// 2. Case-different members: exact case required; wrong case is ignored or breaks binding.
		caseKind := strings.Replace(signedLine, `"kind":"disclosure_record"`, `"Kind":"disclosure_record"`, 1)
		assert.Equal(t, lineVerdict{unchecked: opaqueWord}, gradeEntry([]byte(caseKind), signedID))

		var doc map[string]any
		require.NoError(t, json.Unmarshal([]byte(signedLine), &doc))
		noSig := maps.Clone(doc)
		delete(noSig, "signature")
		noSig["Signature"] = doc["signature"]
		rawNoSig, err := json.Marshal(noSig)
		require.NoError(t, err)
		// "Signature" is part of the hashed body (not stripped), so digest mismatches -> binding failure!
		assert.Equal(t, lineVerdict{failed: bindingWord}, gradeEntry(rawNoSig, signedID))

		// Missing signature (not replaced) -> unsigned.
		bare := maps.Clone(doc)
		delete(bare, "signature")
		rawBare, err := json.Marshal(bare)
		require.NoError(t, err)
		assert.Equal(t, lineVerdict{unchecked: unsignedWord}, gradeEntry(rawBare, signedID))

		// 3. Number or null where string expected (signature, key_id).
		numSig := maps.Clone(doc)
		numSig["signature"] = 123
		rawNumSig, err := json.Marshal(numSig)
		require.NoError(t, err)
		assert.Equal(t, lineVerdict{unchecked: unsignedWord}, gradeEntry(rawNumSig, signedID))

		nullSig := maps.Clone(doc)
		nullSig["signature"] = nil
		rawNullSig, err := json.Marshal(nullSig)
		require.NoError(t, err)
		assert.Equal(t, lineVerdict{unchecked: unsignedWord}, gradeEntry(rawNullSig, signedID))

		numKey := maps.Clone(doc)
		numKey["key_id"] = 123
		rawNumKey, err := json.Marshal(numKey)
		require.NoError(t, err)
		assert.Equal(t, lineVerdict{failed: keyWord}, gradeEntry(rawNumKey, signedID))

		nullKey := maps.Clone(doc)
		nullKey["key_id"] = nil
		rawNullKey, err := json.Marshal(nullKey)
		require.NoError(t, err)
		assert.Equal(t, lineVerdict{failed: keyWord}, gradeEntry(rawNullKey, signedID))

		badHexSig := maps.Clone(doc)
		badHexSig["signature"] = "zz"
		rawBadHex, err := json.Marshal(badHexSig)
		require.NoError(t, err)
		assert.Equal(t, lineVerdict{unchecked: sigWord}, gradeEntry(rawBadHex, signedID))

		// 4. Unknown member and member named "": included in JCS digest.
		withExtra := maps.Clone(doc)
		withExtra["extra"] = "v"
		rawExtra, err := json.Marshal(withExtra)
		require.NoError(t, err)
		assert.Equal(t, lineVerdict{failed: bindingWord}, gradeEntry(rawExtra, signedID))

		withEmptyKey := maps.Clone(doc)
		withEmptyKey[""] = "v"
		rawEmptyKey, err := json.Marshal(withEmptyKey)
		require.NoError(t, err)
		assert.Equal(t, lineVerdict{failed: bindingWord}, gradeEntry(rawEmptyKey, signedID))

		// Valid unsigned disclosure with member named "" whose id matches its JCS body digest.
		emptyBody := map[string]any{"kind": "disclosure_record", "": "v"}
		emptyJCS, err := canonical.JCS(emptyBody)
		require.NoError(t, err)
		emptyID := BytesDigest(emptyJCS)
		assert.Equal(t, lineVerdict{unchecked: unsignedWord},
			gradeEntry([]byte(`{"kind":"disclosure_record","":"v","capsule_id":"`+emptyID+`"}`), emptyID))

		// 5. Number > 2^53 and float64 overflow (1e400).
		bigID := strings.Repeat("a", 64)
		bigVerdict := gradeEntry([]byte(`{"kind":"disclosure_record","capsule_id":"`+bigID+`","n":9007199254740993}`), bigID)
		assert.Empty(t, bigVerdict.failed)
		assert.Equal(t, "unsafe integer at $.n: outside ±9007199254740991 (§5.1)", bigVerdict.unchecked)

		overflowVerdict := gradeEntry([]byte(`{"kind":"disclosure_record","capsule_id":"`+bigID+`","n":1e400}`), bigID)
		assert.Equal(t, lineVerdict{unchecked: "float at $.n: §5.1 forbids floating-point values in digest-bearing fields"}, overflowVerdict)

		// 6. Two faults at once: wrong capsule_id + bad signature -> binding error first.
		twoFaults := maps.Clone(doc)
		twoFaults["capsule_id"] = strings.Repeat("f", 64)
		twoFaults["signature"] = "zz"
		rawTwo, err := json.Marshal(twoFaults)
		require.NoError(t, err)
		assert.Equal(t, lineVerdict{failed: bindingWord}, gradeEntry(rawTwo, signedID))

		// Wrong body + bad signature with matching capsule_id -> body binding first.
		twoBody := maps.Clone(doc)
		twoBody["extra"] = "changed"
		twoBody["signature"] = "zz"
		rawTwoBody, err := json.Marshal(twoBody)
		require.NoError(t, err)
		assert.Equal(t, lineVerdict{failed: bindingWord}, gradeEntry(rawTwoBody, signedID))
	})

	t.Run("plainJSON and pythonDigest exact outputs and adversarial JSON", func(t *testing.T) {
		// Exact SHA-256 outputs (ASCII, non-ASCII \u escaping, supplementary plane UTF-16 surrogates, sorted keys, big int).
		d, err := pythonDigest([]byte(`{"z":1,"a":"héllo 😀","":true,"b":null,"c":[false,9007199254740993]}`))
		require.NoError(t, err)
		assert.Equal(t, "6e538ff7a5b4812e229d913d4983f3ea7df53d3f629cb0b766c420af429e17ca", d)

		// 1. Duplicate member: last wins (unmarshalNumbers).
		dDup, err := pythonDigest([]byte(`{"a":1,"a":2}`))
		require.NoError(t, err)
		dTwo, err := pythonDigest([]byte(`{"a":2}`))
		require.NoError(t, err)
		assert.Equal(t, dTwo, dDup)
		assert.True(t, plainJSON([]byte(`{"a":1.5,"a":2}`)), "last duplicate integer wins in plainJSON")
		assert.False(t, plainJSON([]byte(`{"a":2,"a":1.5}`)), "last duplicate float fails in plainJSON")

		// 2. Case-different members: both kept distinctly.
		dCase, err := pythonDigest([]byte(`{"a":1,"A":2}`))
		require.NoError(t, err)
		assert.Equal(t, BytesDigest([]byte(`{"A":2,"a":1}`)), dCase)
		assert.True(t, plainJSON([]byte(`{"a":"x","A":true}`)))

		// 3. Number / null / array where plainJSON forbids null & arrays.
		assert.False(t, plainJSON([]byte(`{"a":null}`)))
		assert.False(t, plainJSON([]byte(`{"a":[]}`)))
		assert.True(t, plainJSON([]byte(`{"a":1,"b":true,"c":"s","":{"d":9007199254740993}}`)))

		// 4. Unknown member & member named "".
		dEmptyKey, err := pythonDigest([]byte(`{"":1}`))
		require.NoError(t, err)
		assert.Equal(t, BytesDigest([]byte(`{"":1}`)), dEmptyKey)
		assert.True(t, plainJSON([]byte(`{"":1}`)))

		// 5. Numbers > 2^53, -0, fraction, exponent, float64 overflow (1e400).
		dBig, err := pythonDigest([]byte(`{"n":9007199254740993}`))
		require.NoError(t, err)
		assert.Equal(t, BytesDigest([]byte(`{"n":9007199254740993}`)), dBig)

		_, err = pythonDigest([]byte(`{"n":1e400}`))
		require.Error(t, err)
		assert.Equal(t, "a number with a fraction or exponent cannot be reproduced", err.Error())
		assert.False(t, plainJSON([]byte(`{"n":1e400}`)))

		_, err = pythonDigest([]byte(`{"n":-0}`))
		require.Error(t, err)
		assert.Equal(t, "a number with a fraction or exponent cannot be reproduced", err.Error())

		_, err = pythonDigest([]byte(`{"n":1.5}`))
		require.Error(t, err)
		assert.Equal(t, "a number with a fraction or exponent cannot be reproduced", err.Error())

		// 6. Two faults at once (invalid JSON / backfill bad witness + bad stamp).
		assert.False(t, plainJSON([]byte(`{bad`)))
		badStamp := `{"kind":"checkpoint_stamp","capsule_id":"` + strings.Repeat("a", 64) + `","checkpoint":{"root":"x"},"checkpoint_cose":"zz"}`
		assert.Equal(t, lineVerdict{failed: bindingWord}, gradeEntry([]byte(badStamp), strings.Repeat("a", 64)))
		_ = claimsWord
		_ = stmtWord
	})

	t.Run("nesting cost allocation bounds for plainJSON and pythonDigest", func(t *testing.T) {
		const depth = 4000
		// Each level adds 22 bytes (`{"k0123456789abcdef":` + `}`), total ~88 KiB.
		// Linear O(N) stays well below 100x input length; quadratic O(N^2) re-parsing
		// would exceed 1000x.
		deepObj := []byte(strings.Repeat(`{"k0123456789abcdef":`, depth) + `"leaf"` + strings.Repeat(`}`, depth))
		var ok bool
		allocPlain := pinMeasureAlloc(func() { ok = plainJSON(deepObj) })
		t.Logf("plainJSON depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepObj), allocPlain, float64(allocPlain)/float64(len(deepObj)))
		assert.True(t, ok)
		assert.Less(t, allocPlain, 100*uint64(len(deepObj)), "plainJSON must stay linear in allocated bytes")

		var dig string
		var digErr error
		allocPyObj := pinMeasureAlloc(func() { dig, digErr = pythonDigest(deepObj) })
		t.Logf("pythonDigest(obj) depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepObj), allocPyObj, float64(allocPyObj)/float64(len(deepObj)))
		require.NoError(t, digErr)
		assert.Len(t, dig, 64)
		assert.Less(t, allocPyObj, 100*uint64(len(deepObj)), "pythonDigest(obj) must stay linear in allocated bytes")

		deepArr := []byte(strings.Repeat(`["k0123456789abcdef",`, depth) + `1` + strings.Repeat(`]`, depth))
		var arrDig string
		var arrErr error
		allocPyArr := pinMeasureAlloc(func() { arrDig, arrErr = pythonDigest(deepArr) })
		t.Logf("pythonDigest(arr) depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepArr), allocPyArr, float64(allocPyArr)/float64(len(deepArr)))
		require.NoError(t, arrErr)
		assert.Len(t, arrDig, 64)
		assert.Less(t, allocPyArr, 100*uint64(len(deepArr)), "pythonDigest(arr) must stay linear in allocated bytes")
	})
}

// TestVerdictPinVerifyHistoryService pins verify_history_service.go byte for
// byte on untouched main: full JSON output of inference and outcome history,
// snake_case detail conversion, all adversarial JSON classes, and nesting-cost
// allocation bounds.
func TestVerdictPinVerifyHistoryService(t *testing.T) {
	cases := inferenceCases(t, "inference-service-history-v2", inference2VectorsSHA)
	idx := slices.IndexFunc(cases, func(c inferenceCase) bool { return c.ID == "v2-standard-served" })
	require.GreaterOrEqual(t, idx, 0)
	baseCase := cases[idx]

	t.Run("inference history full JSON and snake_case detail", func(t *testing.T) {
		in := maps.Clone(baseCase.Inputs)
		in["history"] = inferencehistory.Profile2
		data, err := json.Marshal(in)
		require.NoError(t, err)
		out, err := invoke(t, "", append([]string{"verify", "--history", writeHistory(t, data)}, baseCase.args()...)...)
		require.NoError(t, err, out)
		const wantInference = "{\"spec_version\":\"capsule-cli-result/v1\",\"kind\":\"inference-service-history/2\",\"verdict\":\"ACCEPTED\",\"history_properties\":{\"artifact_form\":\"PASS\",\"definition_binding\":\"PASS\",\"definition_form\":\"PASS\",\"history_card_content\":\"PASS\",\"labels\":\"PASS\",\"period_alignment\":\"PASS\",\"period_anchor\":\"PASS\",\"period_floor\":\"PASS\",\"units\":\"PASS\"},\"envelope_properties\":{\"anchor_inclusion\":\"NOT_CHECKED\",\"anchor_match\":\"PASS\",\"artifact_digest\":\"PASS\",\"envelope_signature\":\"PASS\",\"issued_at_form\":\"PASS\",\"profile_version\":\"PASS\",\"request_binding\":\"PASS\",\"responder_key_current\":\"NOT_CHECKED\",\"responder_trust\":\"PASS\",\"subject_binding\":\"PASS\",\"verification_binding\":\"NOT_PRESENT\"},\"findings\":[\"envelope anchor_inclusion NOT_CHECKED\",\"envelope responder_key_current NOT_CHECKED\",\"envelope verification_binding NOT_PRESENT\"],\"detail\":{\"coverage\":{\"declared_kind\":\"stream_interval\",\"properties\":{\"coverage_declaration_anchor\":\"PASS\",\"coverage_declaration_commitment\":\"NOT_CHECKED\",\"coverage_declaration_form\":\"PASS\",\"coverage_declaration_population\":\"NOT_CHECKED\"},\"relative_to\":\"the node's stream at the anchor, under all_records; completeness not established: counts not checked against records\"},\"definition_digest\":\"54a908d2d027a5ba74d311df98eeff75c55a24e4c37a1a25834b775daa8ba465\",\"exchanges\":null,\"witness\":{\"checkpoints\":4,\"no_receipt\":\"\",\"receipts_counted\":2,\"receipts_not_counted\":[{\"checkpoint\":3,\"reason\":\"witness key not configured\"}],\"revision\":2,\"witness_named\":null}},\"voice\":\"report\",\"say\":\"Checked: unchanged since it was locked.\"}\n"
		assert.Equal(t, wantInference, out)
		var rep map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &rep))
		assert.Equal(t, "ACCEPTED", rep["verdict"])
		assert.Equal(t, inferencehistory.Profile2, rep["kind"])
		detail := rep["detail"].(map[string]any)
		// Pin exact snake_case top-level keys of detail and definition_digest.
		assert.Equal(t, []string{"coverage", "definition_digest", "exchanges", "witness"}, slices.Sorted(maps.Keys(detail)))
		assert.Len(t, detail["definition_digest"], 64)
		witnessDetail := detail["witness"].(map[string]any)
		assert.Contains(t, witnessDetail, "receipts_counted")
		// Ensure no camelCase keys survive anywhere in detail.
		detailBytes, err := json.Marshal(detail)
		require.NoError(t, err)
		assert.NotContains(t, string(detailBytes), "ReceiptsCounted")
		assert.NotContains(t, string(detailBytes), "MessageType")
	})

	t.Run("inference history adversarial JSON inputs", func(t *testing.T) {
		in := maps.Clone(baseCase.Inputs)
		in["history"] = inferencehistory.Profile2
		goodBytes, err := json.Marshal(in)
		require.NoError(t, err)

		// 1. Missing definition -> exact decodeDefinition error text.
		noDef := maps.Clone(in)
		delete(noDef, "definition")
		noDefRaw, _ := json.Marshal(noDef)
		_, err = invoke(t, "", append([]string{"verify", "--history", writeHistory(t, noDefRaw)}, baseCase.args()...)...)
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--history definition: the file holds no definition", SafeError(err))

		// 2. Duplicate member inside definition -> refused by evidencerequest.DecodeJSON.
		defBytes, _ := json.Marshal(in["definition"])
		dupDef := strings.Replace(string(defBytes), `"profile":"`+inferencehistory.Profile2+`"`, `"profile":"`+inferencehistory.Profile2+`","profile":"`+inferencehistory.Profile2+`"`, 1)
		dupFile := bytes.Replace(goodBytes, defBytes, []byte(dupDef), 1)
		_, err = invoke(t, "", append([]string{"verify", "--history", writeHistory(t, dupFile)}, baseCase.args()...)...)
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, `--history definition: not well formed: duplicate member "profile"`, SafeError(err))

		// 3. Case-different outer "Definition" vs "definition": encoding/json struct matches case-insensitively.
		caseOuter := bytes.Replace(goodBytes, []byte(`"definition":`), []byte(`"Definition":`), 1)
		out, err := invoke(t, "", append([]string{"verify", "--history", writeHistory(t, caseOuter)}, baseCase.args()...)...)
		require.NoError(t, err, out)
		assert.Contains(t, out, `"verdict":"ACCEPTED"`)

		// Case-different "Profile" inside definition: exact-case profile check ignores it, AAC fails definition_form.
		caseInner := maps.Clone(in)
		defCopy := maps.Clone(in["definition"].(map[string]any))
		delete(defCopy, "profile")
		defCopy["Profile"] = inferencehistory.Profile1
		caseInner["definition"] = defCopy
		caseInnerRaw, _ := json.Marshal(caseInner)
		out, err = invoke(t, "", append([]string{"verify", "--history", writeHistory(t, caseInnerRaw)}, baseCase.args()...)...)
		require.ErrorIs(t, err, ErrHistoryNotAccepted)
		assert.Contains(t, out, `"verdict":"NOT_ACCEPTED"`)

		// 4. Number or null where string expected (definition.profile: 123, definition: null).
		numProf := maps.Clone(in)
		defNum := maps.Clone(in["definition"].(map[string]any))
		defNum["profile"] = 123
		numProf["definition"] = defNum
		numProfRaw, _ := json.Marshal(numProf)
		out, err = invoke(t, "", append([]string{"verify", "--history", writeHistory(t, numProfRaw)}, baseCase.args()...)...)
		require.ErrorIs(t, err, ErrHistoryNotAccepted)
		assert.Contains(t, out, `"definition_form":"FAIL"`)

		nullDef := maps.Clone(in)
		nullDef["definition"] = nil
		nullDefRaw, _ := json.Marshal(nullDef)
		out, err = invoke(t, "", append([]string{"verify", "--history", writeHistory(t, nullDefRaw)}, baseCase.args()...)...)
		require.ErrorIs(t, err, ErrHistoryNotAccepted)
		assert.Contains(t, out, `"verdict":"NOT_ACCEPTED"`)

		// 5. Unknown member and member named "" inside definition.
		for _, extraKey := range []string{"x_extra", ""} {
			extIn := maps.Clone(in)
			defExt := maps.Clone(in["definition"].(map[string]any))
			defExt[extraKey] = "v"
			extIn["definition"] = defExt
			extRaw, _ := json.Marshal(extIn)
			out, err = invoke(t, "", append([]string{"verify", "--history", writeHistory(t, extRaw)}, baseCase.args()...)...)
			require.ErrorIs(t, err, ErrHistoryNotAccepted)
			assert.Contains(t, out, `"verdict":"NOT_ACCEPTED"`)
			assert.Contains(t, out, `"definition_digest":"`)
		}

		// 6. Number > 2^53 and 1e400 inside definition: canonical.JSONDigest refuses -> exact finding text pinned.
		bigIn := maps.Clone(in)
		defBig := maps.Clone(in["definition"].(map[string]any))
		defBig["x_big"] = json.Number("9007199254740993")
		bigIn["definition"] = defBig
		bigRaw, _ := json.Marshal(bigIn)
		out, err = invoke(t, "", append([]string{"verify", "--history", writeHistory(t, bigRaw)}, baseCase.args()...)...)
		require.ErrorIs(t, err, ErrHistoryNotAccepted)
		assert.Contains(t, out, "the definition has no JCS digest: unsafe integer at $.x_big: outside ±9007199254740991 (§5.1)")

		hugeRaw := bytes.Replace(bigRaw, []byte(`9007199254740993`), []byte(`1e400`), 1)
		out, err = invoke(t, "", append([]string{"verify", "--history", writeHistory(t, hugeRaw)}, baseCase.args()...)...)
		require.ErrorIs(t, err, ErrHistoryNotAccepted)
		assert.Contains(t, out, "the definition has no JCS digest: float at $.x_big: §5.1 forbids floating-point values in digest-bearing fields")

		// 7. Two faults at once: mismatched definition.profile + broken request -> profile mismatch checked first.
		twoIn := maps.Clone(in)
		defWrong := maps.Clone(in["definition"].(map[string]any))
		defWrong["profile"] = inferencehistory.Profile1
		twoIn["definition"] = defWrong
		twoIn["request"] = map[string]any{}
		twoRaw, _ := json.Marshal(twoIn)
		_, err = invoke(t, "", append([]string{"verify", "--history", writeHistory(t, twoRaw)}, baseCase.args()...)...)
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, `--history names inference-service-history/2 but its definition's profile is "inference-service-history/1"`, SafeError(err))
	})

	t.Run("outcome history full JSON, snake_case detail, and outcome-policy errors", func(t *testing.T) {
		var corpus struct {
			Predicates struct {
				Document json.RawMessage `json:"document"`
			} `json:"predicates"`
			Cases []struct {
				ID   string `json:"id"`
				Pins struct {
					TrustPolicy struct {
						ResponderKeys []string `json:"responder_keys"`
					} `json:"trust_policy"`
					OutcomeRoles        json.RawMessage `json:"outcome_roles"`
					OutcomeRequirements json.RawMessage `json:"outcome_requirements"`
					NativeObservations  map[string]any  `json:"native_observations"`
				} `json:"pins"`
				Inputs   map[string]json.RawMessage `json:"inputs"`
				Expected struct {
					Accepted    bool `json:"accepted"`
					NotAHistory bool `json:"not_a_history"`
				} `json:"expected"`
			} `json:"cases"`
		}
		raw, err := os.ReadFile(filepath.Join("testdata", "personal-history-outcome-v0", "vectors.json"))
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &corpus))
		i := slices.IndexFunc(corpus.Cases, func(c struct {
			ID   string `json:"id"`
			Pins struct {
				TrustPolicy struct {
					ResponderKeys []string `json:"responder_keys"`
				} `json:"trust_policy"`
				OutcomeRoles        json.RawMessage `json:"outcome_roles"`
				OutcomeRequirements json.RawMessage `json:"outcome_requirements"`
				NativeObservations  map[string]any  `json:"native_observations"`
			} `json:"pins"`
			Inputs   map[string]json.RawMessage `json:"inputs"`
			Expected struct {
				Accepted    bool `json:"accepted"`
				NotAHistory bool `json:"not_a_history"`
			} `json:"expected"`
		}) bool {
			return c.Expected.Accepted && len(c.Pins.NativeObservations) == 0
		})
		require.GreaterOrEqual(t, i, 0)
		tc := corpus.Cases[i]
		in := map[string]any{"history": outcomeInstance}
		for k, v := range tc.Inputs {
			if k != "history" {
				in[k] = v
			}
		}
		inRaw, _ := json.Marshal(in)
		policy, _ := json.Marshal(map[string]any{
			"predicate_table":      corpus.Predicates.Document,
			"outcome_roles":        tc.Pins.OutcomeRoles,
			"outcome_requirements": tc.Pins.OutcomeRequirements,
		})
		args := []string{"verify", "--history", writeHistory(t, inRaw), "--outcome-policy", writeHistory(t, policy)}
		for _, k := range tc.Pins.TrustPolicy.ResponderKeys {
			args = append(args, "--holder-key", k)
		}
		out, err := invoke(t, "", args...)
		require.NoError(t, err, out)
		const wantOutcome = "{\"spec_version\":\"capsule-cli-result/v1\",\"kind\":\"personal_history_outcome/1\",\"verdict\":\"ACCEPTED\",\"history_properties\":{\"artifact_form\":\"PASS\",\"coverage_declaration_form\":\"PASS\",\"definition_binding\":\"PASS\",\"definition_form\":\"PASS\",\"predicate_binding\":\"PASS\",\"record_kinds\":\"PASS\",\"selection_coverage\":\"PASS\",\"single_anchor\":\"PASS\",\"single_signer\":\"PASS\"},\"findings\":[\"exchange 0 anchor_inclusion NOT_CHECKED\",\"exchange 0 responder_key_current NOT_CHECKED\",\"exchange 0 verification_binding NOT_PRESENT\",\"exchange 1 anchor_inclusion NOT_CHECKED\",\"exchange 1 responder_key_current NOT_CHECKED\",\"exchange 1 verification_binding NOT_PRESENT\",\"exchange 2 anchor_inclusion NOT_CHECKED\",\"exchange 2 responder_key_current NOT_CHECKED\",\"exchange 2 verification_binding NOT_PRESENT\"],\"detail\":{\"claims\":[{\"counts\":true,\"deal\":\"50c896dcc67b046d2e960466df3d7ce4\",\"deal_binding\":\"holder_only\",\"predicate\":\"completed\",\"properties\":{\"outcome_form\":\"PASS\",\"outcome_source_allowed\":\"PASS\"},\"record\":\"193cf77949da27aa43b40375b5a5e22d2b4b1d4d94af38299adfc113ff53caea\",\"source\":\"holder_record\",\"verdict\":\"\"}],\"deal_commitment_opening\":{\"50c896dcc67b046d2e960466df3d7ce4\":\"PASS\",\"6d443544e41e7d4878ff95318777cc05\":\"PASS\",\"a34e091973f2480c793ad9b9bc5aa118\":\"PASS\"},\"exchanges\":[{\"accepted\":true,\"envelope_properties\":{\"anchor_inclusion\":\"NOT_CHECKED\",\"anchor_match\":\"PASS\",\"artifact_digest\":\"PASS\",\"envelope_signature\":\"PASS\",\"issued_at_form\":\"PASS\",\"profile_version\":\"PASS\",\"request_binding\":\"PASS\",\"responder_key_current\":\"NOT_CHECKED\",\"responder_trust\":\"PASS\",\"subject_binding\":\"PASS\",\"verification_binding\":\"NOT_PRESENT\"}},{\"accepted\":true,\"envelope_properties\":{\"anchor_inclusion\":\"NOT_CHECKED\",\"anchor_match\":\"PASS\",\"artifact_digest\":\"PASS\",\"envelope_signature\":\"PASS\",\"issued_at_form\":\"PASS\",\"profile_version\":\"PASS\",\"request_binding\":\"PASS\",\"responder_key_current\":\"NOT_CHECKED\",\"responder_trust\":\"PASS\",\"subject_binding\":\"PASS\",\"verification_binding\":\"NOT_PRESENT\"}},{\"accepted\":true,\"envelope_properties\":{\"anchor_inclusion\":\"NOT_CHECKED\",\"anchor_match\":\"PASS\",\"artifact_digest\":\"PASS\",\"envelope_signature\":\"PASS\",\"issued_at_form\":\"PASS\",\"profile_version\":\"PASS\",\"request_binding\":\"PASS\",\"responder_key_current\":\"NOT_CHECKED\",\"responder_trust\":\"PASS\",\"subject_binding\":\"PASS\",\"verification_binding\":\"NOT_PRESENT\"}}],\"requirements\":{\"r-completed\":{\"50c896dcc67b046d2e960466df3d7ce4\":{\"status\":\"UNKNOWN\",\"sufficiency\":\"UNKNOWN\",\"verdict\":\"not_evaluable\"},\"6d443544e41e7d4878ff95318777cc05\":{\"status\":\"GAP\",\"sufficiency\":\"GAP\",\"verdict\":\"not_evaluable\"},\"a34e091973f2480c793ad9b9bc5aa118\":{\"status\":\"GAP\",\"sufficiency\":\"GAP\",\"verdict\":\"not_evaluable\"}},\"r-delivered\":{\"50c896dcc67b046d2e960466df3d7ce4\":{\"status\":\"GAP\",\"sufficiency\":\"GAP\",\"verdict\":\"not_evaluable\"},\"6d443544e41e7d4878ff95318777cc05\":{\"status\":\"GAP\",\"sufficiency\":\"GAP\",\"verdict\":\"not_evaluable\"},\"a34e091973f2480c793ad9b9bc5aa118\":{\"status\":\"GAP\",\"sufficiency\":\"GAP\",\"verdict\":\"not_evaluable\"}},\"r-paid\":{\"50c896dcc67b046d2e960466df3d7ce4\":{\"status\":\"GAP\",\"sufficiency\":\"GAP\",\"verdict\":\"not_evaluable\"},\"6d443544e41e7d4878ff95318777cc05\":{\"status\":\"GAP\",\"sufficiency\":\"GAP\",\"verdict\":\"not_evaluable\"},\"a34e091973f2480c793ad9b9bc5aa118\":{\"status\":\"GAP\",\"sufficiency\":\"GAP\",\"verdict\":\"not_evaluable\"}}}},\"not_run\":[\"native objects (adapter checks) are NOT_CHECKED: this verifier loads no adapter\"],\"voice\":\"report\",\"say\":\"Checked: unchanged since it was locked.\"}\n"
		assert.Equal(t, wantOutcome, out)
		var rep map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &rep))
		assert.Equal(t, "ACCEPTED", rep["verdict"])
		detail := rep["detail"].(map[string]any)
		assert.Equal(t, []string{"claims", "deal_commitment_opening", "exchanges", "requirements"}, slices.Sorted(maps.Keys(detail)))

		// Unknown member and "" member in --outcome-policy refused by DisallowUnknownFields.
		for _, badPol := range []string{`{"extra":1}`, `{"":1}`} {
			_, err := invoke(t, "", "verify", "--history", writeHistory(t, inRaw), "--outcome-policy", writeHistory(t, []byte(badPol)))
			require.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), "--outcome-policy is not {predicate_table, outcome_roles, outcome_requirements}: json: unknown field ")
		}

		// Duplicate member inside predicate_table -> refused by evidencerequest.DecodeJSON.
		dupPol := `{"predicate_table":{"a":1,"a":2}}`
		_, err = invoke(t, "", "verify", "--history", writeHistory(t, inRaw), "--outcome-policy", writeHistory(t, []byte(dupPol)))
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, `--outcome-policy predicate_table: not well formed: duplicate member "a"`, SafeError(err))

		// Case-different member in --outcome-policy ("Predicate_Table") matches struct field case-insensitively.
		casePol := bytes.Replace(policy, []byte(`"predicate_table":`), []byte(`"Predicate_Table":`), 1)
		caseArgs := append([]string{"verify", "--history", writeHistory(t, inRaw), "--outcome-policy", writeHistory(t, casePol)}, args[5:]...)
		caseOut, err := invoke(t, "", caseArgs...)
		require.NoError(t, err, caseOut)
		assert.Equal(t, out, caseOut)

		// Number or null where string expected in outcome_roles.
		_, err = invoke(t, "", "verify", "--history", writeHistory(t, inRaw), "--outcome-policy", writeHistory(t, []byte(`{"outcome_roles":{"counterparty":[123]}}`)))
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--outcome-policy is not {predicate_table, outcome_roles, outcome_requirements}: json: cannot unmarshal number into outcomePolicy.outcome_roles.counterparty.0 of type string", SafeError(err))

		_, err = invoke(t, "", "verify", "--history", writeHistory(t, inRaw), "--outcome-policy", writeHistory(t, []byte(`{"outcome_roles":{"counterparty":[null]}}`)))
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--outcome-policy outcome_roles are raw Ed25519 public keys as 64 lowercase hex characters", SafeError(err))

		// Number > 2^53 and 1e400 inside predicate_table (DecodeJSON preserves JSONNumber; evaluation proceeds to NOT_ACCEPTED).
		for _, num := range []string{"9007199254740993", "1e400"} {
			numPol := `{"predicate_table":{"n":` + num + `}}`
			numOut, numErr := invoke(t, "", append([]string{"verify", "--history", writeHistory(t, inRaw), "--outcome-policy", writeHistory(t, []byte(numPol))}, args[5:]...)...)
			require.ErrorIs(t, numErr, ErrHistoryNotAccepted)
			assert.Contains(t, numOut, `"verdict":"NOT_ACCEPTED"`)
		}

		// Two faults at once: bad role key + duplicate member in predicate_table -> role key checked first.
		twoPol := `{"outcome_roles":{"judge":["not-hex"]},"predicate_table":{"a":1,"a":2}}`
		_, err = invoke(t, "", "verify", "--history", writeHistory(t, inRaw), "--outcome-policy", writeHistory(t, []byte(twoPol)))
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--outcome-policy outcome_roles are raw Ed25519 public keys as 64 lowercase hex characters", SafeError(err))

		// Nesting-cost allocation bound for verifyOutcomeHistory deep predicate_table (~55 KiB).
		deepKey := strings.Repeat("p", 400)
		deepTable := strings.Repeat(`{"`+deepKey+`":`, 120) + `"v"` + strings.Repeat(`}`, 120)
		deepPolBytes := []byte(`{"predicate_table":` + deepTable + `}`)
		deepPolPath := writeHistory(t, deepPolBytes)
		inPath := writeHistory(t, inRaw)
		deepArgs := append([]string{"verify", "--history", inPath, "--outcome-policy", deepPolPath}, args[5:]...)
		var deepOut string
		allocOut := pinMeasureAlloc(func() {
			deepOut, _ = invoke(t, "", deepArgs...)
		})
		t.Logf("verifyOutcomeHistory deep predicate_table input=%dB alloc=%dB ratio=%.1fx", len(deepPolBytes), allocOut, float64(allocOut)/float64(len(deepPolBytes)))
		assert.Contains(t, deepOut, `"verdict":"NOT_ACCEPTED"`)
		assert.Less(t, allocOut, 100*uint64(len(deepPolBytes)), "verifyOutcomeHistory must stay under 100x input size")
	})

	t.Run("nesting cost allocation bound for verifyInferenceHistory deep definition and snakeKeys", func(t *testing.T) {
		in := maps.Clone(baseCase.Inputs)
		in["history"] = inferencehistory.Profile2
		// Depth 120 stays under canonical.MaxNestingDepth (128); 400-byte keys give ~55 KiB so fixed CLI overhead is small.
		const depth = 120
		key := "camelCase" + strings.Repeat("K", 400)
		deep := json.RawMessage(strings.Repeat(`{"`+key+`":`, depth) + `"v"` + strings.Repeat(`}`, depth))
		def := maps.Clone(in["definition"].(map[string]any))
		def["x_nested"] = deep
		in["definition"] = def
		data, err := json.Marshal(in)
		require.NoError(t, err)
		path := writeHistory(t, data)
		fullArgs := append([]string{"verify", "--history", path}, baseCase.args()...)

		var out string
		alloc := pinMeasureAlloc(func() {
			out, _ = invoke(t, "", fullArgs...)
		})
		t.Logf("verifyInferenceHistory depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(data), alloc, float64(alloc)/float64(len(data)))
		assert.Contains(t, out, `"verdict":"NOT_ACCEPTED"`)
		assert.Less(t, alloc, 100*uint64(len(data)), "verifyInferenceHistory must stay under 100x input size")

		// Direct nesting-cost check on snake at depth 120 with 400-byte keys (~50 KiB JSON),
		// staying under 100x even under -race where regexp's sync.Pool drops most cached machines.
		const sDepth = 120
		sKey := "camelCaseKey" + strings.Repeat("A", 800)
		nested := map[string]any{"leafValue": 1}
		for range sDepth {
			nested = map[string]any{sKey: nested}
		}
		rawNested, err := json.Marshal(nested)
		require.NoError(t, err)
		var snaked any
		allocSnake := pinMeasureAlloc(func() {
			snaked = snake(nested)
		})
		t.Logf("snake depth=%d input=%dB alloc=%dB ratio=%.1fx", sDepth, len(rawNested), allocSnake, float64(allocSnake)/float64(len(rawNested)))
		sm, ok := snaked.(map[string]any)
		require.True(t, ok)
		assert.Contains(t, sm, "camel_case_key_"+strings.Repeat("a", 800))
		assert.Less(t, allocSnake, 100*uint64(len(rawNested)), "snake must stay under 100x input size")
	})
}

// TestVerdictPinVerifyCapsule pins verify_capsule.go (capsuleFileShape,
// verifyBareCapsule, unresolvedKeyReport, envelopeKID) byte for byte on main.
func TestVerdictPinVerifyCapsule(t *testing.T) {
	key := bareCapsuleProfile(t)
	p, err := LoadProfile("test")
	require.NoError(t, err)
	p.TrustedKeys = []string{key}
	require.NoError(t, SaveProfile(p, true))

	t.Run("bare capsule exact JSON and error texts", func(t *testing.T) {
		out, err := invoke(t, "", "verify", "--profile", "test", "--capsule", bareCapsuleFixture)
		require.NoError(t, err)
		const wantPass = "{\"business_truth\":\"not_performed\",\"capsule_id\":\"846094f08e050a03a2f6d31b49146066dd10ea3e5182ffcba356983cfa2b6293\",\"capsule_identity\":\"passed\",\"cll_inclusion\":\"not_performed\",\"key_id\":\"b15be7157d9b1b77ce3e92d0e62f08fa5b6cadf50e99a8613d04ac40e5b18974\",\"originals\":\"not carried by a bare capsule: its committed digests are not rehashed here\",\"producer_signature_and_trust\":\"passed\",\"shape\":\"capsule\",\"spec_version\":\"capsule-cli-result/v1\",\"voice\":\"report\",\"say\":\"Checked: unchanged since it was locked.\"}\n"
		assert.Equal(t, wantPass, out)

		raw, err := os.ReadFile(bareCapsuleFixture)
		require.NoError(t, err)
		writeCap := func(b []byte) string {
			f := filepath.Join(t.TempDir(), "cap.json")
			require.NoError(t, os.WriteFile(f, b, 0o600))
			return f
		}

		// 1. Duplicate member: DecodeBundleJSON uses encoding/json where the LAST duplicate wins.
		dupLastValid := bytes.Replace(raw, []byte(`"spec_version":`), []byte(`"spec_version":"0","spec_version":`), 1)
		out, err = invoke(t, "", "verify", "--profile", "test", "--capsule", writeCap(dupLastValid))
		require.NoError(t, err)
		assert.Equal(t, wantPass, out)

		dupLastBad := bytes.Replace(raw, []byte(`"spec_version": "draft-mih-scitt-agent-action-capsule-05"`),
			[]byte(`"spec_version": "draft-mih-scitt-agent-action-capsule-05", "spec_version": "0"`), 1)
		out, err = invoke(t, "", "verify", "--profile", "test", "--capsule", writeCap(dupLastBad))
		require.Error(t, err)
		assert.Contains(t, out, `"capsule_identity":"failed:`)

		// 2. Case-different "Signature" -> treated as unknown member, absent signature -> ErrPartial.
		caseSig := bytes.Replace(raw, []byte(`"signature":`), []byte(`"Signature":`), 1)
		out, err = invoke(t, "", "verify", "--profile", "test", "--capsule", writeCap(caseSig))
		require.Error(t, err)
		assert.Contains(t, out, `"capsule_identity":"failed:`)

		// 3. Number / null where string expected (signature, key_id) — graded BEFORE capsule_identity!
		var doc map[string]any
		require.NoError(t, json.Unmarshal(raw, &doc))
		numSig := maps.Clone(doc)
		numSig["signature"] = 123
		numSig["operator"] = "tampered" // two faults at once: non-string signature wins over identity!
		numSigRaw, _ := json.Marshal(numSig)
		out, err = invoke(t, "", "verify", "--profile", "test", "--capsule", writeCap(numSigRaw))
		require.Error(t, err)
		assert.Equal(t, "capsule verification failed: signature is not a string", err.Error())
		assert.Contains(t, out, `"producer_signature":"failed: signature is not a string"`)

		nullKey := maps.Clone(doc)
		nullKey["key_id"] = nil
		nullKeyRaw, _ := json.Marshal(nullKey)
		out, err = invoke(t, "", "verify", "--profile", "test", "--capsule", writeCap(nullKeyRaw))
		require.Error(t, err)
		assert.Equal(t, "capsule verification failed: key_id is not a string", err.Error())
		assert.Contains(t, out, `"producer_signature":"failed: key_id is not a string"`)

		// 4. Unknown member & member named "" in capsuleFileShape (sent-pair requires len == 2).
		shape, err := capsuleFileShape("x.json", []byte(`{"record":{},"agent_input":{}}`))
		require.NoError(t, err)
		assert.Equal(t, capsuleShapeSent, shape)
		_, err = capsuleFileShape("x.json", []byte(`{"record":{},"agent_input":{},"":1}`))
		require.ErrorIs(t, err, ErrInput)
		assert.Contains(t, SafeError(err), "--capsule x.json is neither shape:")

		// 5. Number > 2^53 and 1e400 in bare capsule.
		bigCap := maps.Clone(doc)
		bigCap["x_big"] = json.Number("9007199254740993")
		bigCapRaw, _ := json.Marshal(bigCap)
		out, err = invoke(t, "", "verify", "--profile", "test", "--capsule", writeCap(bigCapRaw))
		require.Error(t, err)
		assert.Contains(t, out, `"capsule_identity":"failed:`)

		hugeCapRaw := bytes.Replace(bigCapRaw, []byte(`9007199254740993`), []byte(`1e400`), 1)
		out, err = invoke(t, "", "verify", "--profile", "test", "--capsule", writeCap(hugeCapRaw))
		require.Error(t, err)
		assert.Equal(t, "capsule verification failed: float_in_digest_field", err.Error())
		assert.Contains(t, out, `"capsule_identity":"failed: float_in_digest_field"`)
	})

	t.Run("unresolvedKeyReport and envelopeKID exact wording", func(t *testing.T) {
		raw, err := os.ReadFile(bareCapsuleFixture)
		require.NoError(t, err)
		var doc map[string]any
		require.NoError(t, json.Unmarshal(raw, &doc))

		p0 := Profile{Name: "demo"}
		const wantKID = "b15be7157d9b1b77ce3e92d0e62f08fa5b6cadf50e99a8613d04ac40e5b18974"
		assert.Equal(t,
			"no trusted COSE_Key matches the signature's kid "+wantKID+", so the signature was not checked; add the producer's key with capsulectl profile update --profile demo --trusted-cose-key <hex COSE_Key>",
			unresolvedSignatureReport(p0, func() string { s, _ := doc["signature"].(string); return s }()))

		p1 := Profile{Name: "demo", TrustedCOSEKeys: []string{"aa"}}
		assert.Equal(t,
			"no trusted COSE_Key matches the signature's kid "+wantKID+", so the signature was not checked; add the producer's key with capsulectl profile update --profile demo --trusted-cose-key <hex COSE_Key> (the flag sets the whole list: repeat it for each key already listed)",
			unresolvedSignatureReport(p1, func() string { s, _ := doc["signature"].(string); return s }()))

		// Non-string / missing / malformed-hex signature -> empty kid.
		for _, bad := range []map[string]any{{"signature": 123}, {}, {"signature": "zz"}} {
			assert.Equal(t,
				"no trusted COSE_Key matches the signature's kid , so the signature was not checked; add the producer's key with capsulectl profile update --profile demo --trusted-cose-key <hex COSE_Key>",
				unresolvedSignatureReport(p0, func() string { s, _ := bad["signature"].(string); return s }()))
		}

		// verifyRecordCapsule with an unresolved ML-DSA key exercises verify_capsule.go:201.
		mldsaID, _ := mldsaIdentity(t)
		rec, err := SealWith(fixtureRequest(t), mldsaID)
		require.NoError(t, err)
		recBytes, err := json.Marshal(rec)
		require.NoError(t, err)
		recPath := filepath.Join(t.TempDir(), "mldsa-rec.json")
		require.NoError(t, os.WriteFile(recPath, recBytes, 0o600))
		recOut, recErr := invoke(t, "", "verify", "--profile", "test", "--capsule", recPath)
		require.ErrorIs(t, recErr, ErrPartial)
		wantRecKID := hex.EncodeToString(envelope.ProtectedKID(rec.ProducerEnvelope))
		require.Len(t, wantRecKID, 64)
		assert.Contains(t, recOut, `"producer_signature":"not_performed: no trusted COSE_Key matches the signature's kid `+wantRecKID+`, so the signature was not checked; add the producer's key with capsulectl profile update --profile test --trusted-cose-key <hex COSE_Key>"`)
	})

	t.Run("nesting cost allocation bound for verifyBareCapsule", func(t *testing.T) {
		raw, err := os.ReadFile(bareCapsuleFixture)
		require.NoError(t, err)
		var doc map[string]any
		require.NoError(t, json.Unmarshal(raw, &doc))
		key := strings.Repeat("k", 400)
		doc["x_nested"] = json.RawMessage(strings.Repeat(`{"`+key+`":`, 100) + `"v"` + strings.Repeat(`}`, 100))
		deepRaw, err := json.Marshal(doc)
		require.NoError(t, err)
		f := filepath.Join(t.TempDir(), "deep-cap.json")
		require.NoError(t, os.WriteFile(f, deepRaw, 0o600))

		var out string
		alloc := pinMeasureAlloc(func() {
			out, _ = invoke(t, "", "verify", "--profile", "test", "--capsule", f)
		})
		t.Logf("verifyBareCapsule depth=100 input=%dB alloc=%dB ratio=%.1fx", len(deepRaw), alloc, float64(alloc)/float64(len(deepRaw)))
		assert.Contains(t, out, `"capsule_identity":"failed:`)
		assert.Less(t, alloc, 100*uint64(len(deepRaw)), "verifyBareCapsule must stay under 100x input size")
	})
}

// TestVerdictPinVerifyHistoryStaple pins verify_history_staple.go — especially
// the two reflect.DeepEqual sites (cardEnvelopeParts and callerInvariance) —
// plus all adversarial JSON classes on untouched main.
func TestVerdictPinVerifyHistoryStaple(t *testing.T) {
	anchor := strings.Repeat("a", 64)
	makeEnv := func(subj evidencerequest.Subject, artifact []byte) *evidencerequest.Envelope {
		return &evidencerequest.Envelope{
			Derivation: stapleCard,
			Anchor:     evidencerequest.Anchor{Digest: anchor},
			Subject:    subj,
			Artifact:   artifact,
		}
	}
	allowed := []string{"anchor", "derivation", "evidence_stream", "history", "subject"}

	t.Run("cardEnvelopeParts subject equality and adversarial JSON", func(t *testing.T) {
		validArt := func(subjJSON string) []byte {
			return []byte(`{"anchor":"` + anchor + `","derivation":"history_card/1","evidence_stream":"s/1","history":[{"checkpoint":"aa","consistency_from_previous":null}],"subject":` + subjJSON + `}`)
		}

		// Matching checkpoints & full_history subjects pass.
		hist, stream, why := cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectFullHistory}, validArt(`{"full_history":null}`)), stapleCard, allowed)
		assert.Empty(t, why)
		assert.Equal(t, "s/1", stream)
		assert.Len(t, hist, 1)

		hist, stream, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectCheckpoints}, validArt(`{"checkpoints":null}`)), stapleCard, allowed)
		assert.Empty(t, why)
		assert.Equal(t, "s/1", stream)
		assert.Len(t, hist, 1)

		// Matching record / exchange / correlation subjects.
		recDigest := strings.Repeat("b", 64)
		_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectRecord, Digest: recDigest}, validArt(`{"record":"`+recDigest+`"}`)), stapleCard, allowed)
		assert.Empty(t, why)
		_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectRecord, Digest: recDigest}, validArt(`{"record":"`+strings.Repeat("c", 64)+`"}`)), stapleCard, allowed)
		assert.Equal(t, "the card's subject is not the envelope's", why)

		_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectExchange, Digest: recDigest}, validArt(`{"exchange":"`+recDigest+`"}`)), stapleCard, allowed)
		assert.Empty(t, why)
		_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectExchange, Digest: recDigest}, validArt(`{"exchange":"`+strings.Repeat("c", 64)+`"}`)), stapleCard, allowed)
		assert.Equal(t, "the card's subject is not the envelope's", why)

		_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectCorrelation, Correlation: "ex-1"}, validArt(`{"correlation":"ex-1"}`)), stapleCard, allowed)
		assert.Empty(t, why)
		_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectCorrelation, Correlation: "ex-1"}, validArt(`{"correlation":"ex-2"}`)), stapleCard, allowed)
		assert.Equal(t, "the card's subject is not the envelope's", why)

		// Range & checkpoint_range subjects: DecodeJSON yields JSONNumber while Subject.Value() yields uint64 -> reflect.DeepEqual returns false on main.
		_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectRange, Range: [2]uint64{1, 2}}, validArt(`{"range":[1,2]}`)), stapleCard, allowed)
		assert.Equal(t, "the card's subject is not the envelope's", why)
		_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectCheckpointRange, Range: [2]uint64{0, 1}}, validArt(`{"checkpoint_range":[0,1]}`)), stapleCard, allowed)
		assert.Equal(t, "the card's subject is not the envelope's", why)

		// Nesting-cost allocation bound for cardEnvelopeParts on a deeply nested subject (~50 KiB, depth 120 under DecodeJSON's limit).
		const cDepth = 120
		cKey := strings.Repeat("k", 400)
		deepSubj := strings.Repeat(`{"`+cKey+`":`, cDepth) + `"v"` + strings.Repeat(`}`, cDepth)
		deepArt := validArt(deepSubj)
		deepEnv := makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectFullHistory}, deepArt)
		var deepWhy string
		allocCard := pinMeasureAlloc(func() {
			_, _, deepWhy = cardEnvelopeParts(deepEnv, stapleCard, allowed)
		})
		t.Logf("cardEnvelopeParts depth=%d input=%dB alloc=%dB ratio=%.1fx", cDepth, len(deepArt), allocCard, float64(allocCard)/float64(len(deepArt)))
		assert.Equal(t, "the card's subject is not the envelope's", deepWhy)
		assert.Less(t, allocCard, 100*uint64(len(deepArt)), "cardEnvelopeParts must stay under 100x input size")

		// Subject mismatches (different kind, wrong value type, extra key, "" key, null/number subject).
		for name, subjJSON := range map[string]string{
			"wrong kind":       `{"checkpoints":null}`,
			"case variant key": `{"Full_History":null}`,
			"non-null value":   `{"full_history":"bad"}`,
			"number value":     `{"full_history":123}`,
			"extra member":     `{"full_history":null,"x":1}`,
			"empty key":        `{"full_history":null,"":null}`,
			"null subject":     `null`,
			"number subject":   `123`,
		} {
			_, _, why := cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectFullHistory}, validArt(subjJSON)), stapleCard, allowed)
			assert.Equal(t, "the card's subject is not the envelope's", why, name)
		}

		// Duplicate member in artifact -> DecodeJSON fails -> "the card is not a JSON object".
		dupArt := []byte(`{"anchor":"` + anchor + `","anchor":"` + anchor + `","derivation":"history_card/1","evidence_stream":"s/1","history":[{}],"subject":{"full_history":null}}`)
		_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectFullHistory}, dupArt), stapleCard, allowed)
		assert.Equal(t, "the card is not a JSON object", why)

		// Unknown member & "" member on card object -> "the card has members other than the card's".
		for _, k := range []string{"extra", ""} {
			art := []byte(`{"anchor":"` + anchor + `","derivation":"history_card/1","evidence_stream":"s/1","history":[{}],"subject":{"full_history":null},"` + k + `":1}`)
			_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectFullHistory}, art), stapleCard, allowed)
			assert.Equal(t, "the card has members other than the card's", why)
		}

		// Number > 2^53 and 1e400 in subject -> subject mismatch (DecodeJSON preserves both as JSONNumber).
		for _, n := range []string{"9007199254740993", "1e400"} {
			_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectFullHistory}, validArt(`{"full_history":`+n+`}`)), stapleCard, allowed)
			assert.Equal(t, "the card's subject is not the envelope's", why, n)
		}

		// Two faults at once: wrong subject + empty evidence_stream -> subject checked first.
		twoArt := []byte(`{"anchor":"` + anchor + `","derivation":"history_card/1","evidence_stream":"","history":[],"subject":{"checkpoints":null}}`)
		_, _, why = cardEnvelopeParts(makeEnv(evidencerequest.Subject{Kind: evidencerequest.SubjectFullHistory}, twoArt), stapleCard, allowed)
		assert.Equal(t, "the card's subject is not the envelope's", why)
	})

	t.Run("callerInvariance subject matching", func(t *testing.T) {
		rawSeed, err := hex.DecodeString("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
		require.NoError(t, err)
		priv := ed25519.NewKeyFromSeed(rawSeed)
		holder := hex.EncodeToString(priv.Public().(ed25519.PublicKey))

		makeServed := func(subj evidencerequest.Subject, nonce, artifact string) string {
			req, err := evidencerequest.Encode(evidencerequest.MediaTypeJSON, map[string]any{
				"profile": evidencerequest.ProfileID, "derivation": stapleCard, "subject": subj.Value(),
				"coverage": map[string]any{"expected_pin": anchor}, "nonce": nonce,
			})
			require.NoError(t, err)
			env, err := evidencerequest.Envelope{
				Profile: evidencerequest.ProfileID, RequestDigest: evidencerequest.Digest(req), Subject: subj,
				Derivation: stapleCard, Anchor: evidencerequest.Anchor{Digest: anchor},
				ArtifactDigest: evidencerequest.Digest([]byte(artifact)), Responder: holder,
				IssuedAt: "2026-11-02T00:00:00Z", Artifact: []byte(artifact),
			}.Sign(t.Context(), ed25519Signer(priv))
			require.NoError(t, err)
			rep, err := evidencerequest.Encode(evidencerequest.MediaTypeJSON, env.Value())
			require.NoError(t, err)
			file, err := json.Marshal(map[string]any{
				"history": stapleCard,
				"request": map[string]any{"media_type": evidencerequest.MediaTypeJSON, "octets_text": string(req)},
				"reply":   map[string]any{"media_type": evidencerequest.MediaTypeJSON, "octets_text": string(rep)},
			})
			require.NoError(t, err)
			return writeHistory(t, file)
		}

		sFull1 := makeServed(evidencerequest.Subject{Kind: evidencerequest.SubjectFullHistory}, "n1", "card-A")
		sFull2 := makeServed(evidencerequest.Subject{Kind: evidencerequest.SubjectFullHistory}, "n2", "card-B")
		sCP := makeServed(evidencerequest.Subject{Kind: evidencerequest.SubjectCheckpoints}, "n2", "card-B")

		// Same subject (full_history vs full_history) with different artifacts -> FAIL.
		gotFail := runStaple(t, sFull1, "--counterparty-key", holder, "--also-served", sFull2)
		assert.Equal(t, "FAIL", gotFail.Staples[0].Properties["caller_invariance"])

		// Different subject (full_history vs checkpoints) -> NOT_CHECKED (not comparable).
		gotDiffSubj := runStaple(t, sFull1, "--counterparty-key", holder, "--also-served", sCP)
		assert.Equal(t, "NOT_CHECKED", gotDiffSubj.Staples[0].Properties["caller_invariance"])
		assert.Contains(t, gotDiffSubj.Staples[0].Findings, "caller_invariance NOT_CHECKED: no --also-served answer is to the staple's question under its anchor")
	})

	t.Run("StapleVerdict exact Goose JSON", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("testdata", "goose-commitment-v1", "commitment.json"))
		require.NoError(t, err)
		res, err := StapleVerdict(raw, []string{gooseNodeKey}, nil)
		require.NoError(t, err)
		assert.Equal(t, gooseNodeKey, res.CounterpartyKey)
		assert.Equal(t, []string{"checkpoint_key"}, res.NotRun)
		assert.Equal(t, []string{"history_card/1"}, res.Derivations)
		assert.ErrorIs(t, res.Outcome, ErrPartial)
		gotJSON, err := json.Marshal(res.Report)
		require.NoError(t, err)
		const wantReport = `{"kind":"history_card/1","verdict":"NOT_ACCEPTED","anchor_witnessed":{"status":"NOT_PRESENT","reason":"no --receipt was given"},"findings":[],"staples":[{"stream":"goose/node","properties":{"caller_invariance":"NOT_CHECKED","card_digest":"PASS","card_form":"PASS","checkpoint_anchor":"PASS","checkpoint_consistency":"PASS","checkpoint_key":"NOT_CHECKED","checkpoint_signature":"PASS","commitment_checkpoint_digest":"PASS","commitment_signature":"PASS","envelope_signature":"PASS","request_binding":"NOT_PRESENT","responder_trust":"PASS","stream_match":"PASS","subject_scope":"PASS"},"findings":[]}],"not_run":["the staple's nonce and freshness (min_freshness) are the reader's policy","no History property and no count: a history card carries neither","request_binding: a commitment staples the reply octets only, with no request or nonce"]}`
		assert.Equal(t, wantReport, string(gotJSON))
	})
}

// TestVerdictPinStoreLog pins store_log.go's exact behavior on the two
// safetyassert paths (Open checkpoint signing key trust check, sameOriginals
// repeated publish check), plus exact stored/listed bytes and errors.
func TestVerdictPinStoreLog(t *testing.T) {
	r := newStoreRig(t)
	first := r.run(t, "publish", "--request", r.request)
	cid := first["capsule_id"].(string)
	require.Len(t, cid, 64)

	// Repeated publish with the same originals exercises sameOriginals (store_log.go:376) and succeeds identically.
	second := r.run(t, "publish", "--request", r.request)
	assert.Equal(t, cid, second["capsule_id"])
	assert.Equal(t, first["sequence"], second["sequence"])
	assert.Equal(t, "appended", second["state"])

	// Repeated publish with modified originals fails in sameOriginals with exact ErrConflict text.
	reqRaw, err := os.ReadFile(r.request)
	require.NoError(t, err)
	var req Request
	require.NoError(t, json.Unmarshal(reqRaw, &req))
	target, err := openTarget(t.Context(), r.p, UsePublication)
	require.NoError(t, err)
	sl := target.Owned.(*storeLog)
	pubKey, err := publisherKey(r.p)
	require.NoError(t, err)
	plain, err := Seal(req, pubKey)
	require.NoError(t, err)
	assert.NoError(t, sl.sameOriginals(t.Context(), cid, plain, pubKey))

	// Wrong signing key in sameOriginals -> exact ErrInput text (exercises key.Public() check at store_log.go:376).
	_, otherKey := profileFixture(t)
	err = sl.sameOriginals(t.Context(), cid, plain, otherKey)
	require.ErrorIs(t, err, ErrInput)
	assert.Equal(t, "the request's artifacts do not verify against its capsule; fix them in the request", SafeError(err))

	// Modified artifact in sameOriginals -> exact ErrConflict text.
	mutated := plain
	mutated.Artifacts = append(slices.Clone(plain.Artifacts), artifact.Artifact{
		Name: "extra", State: artifact.Present, Content: []byte("extra-bytes"),
	})
	err = sl.sameOriginals(t.Context(), cid, mutated, pubKey)
	require.ErrorIs(t, err, ErrConflict)
	assert.Equal(t, "stored state conflicts with the selected target or identity: this request was published before with other originals; its record keeps the first ones", SafeError(err))
	require.NoError(t, target.Close())

	// Untrusted checkpoint signing key on Open (store_log.go:120).
	badP := r.p
	badP.Checkpoint.TrustedKeys = []string{strings.Repeat("0", 64)}
	_, err = (storeBackend{}).Open(t.Context(), badP, nil)
	require.ErrorIs(t, err, ErrInput)
	assert.Equal(t, "the checkpoint signing key is not in checkpoint.trusted_keys: add its public key with `capsulectl profile update --profile "+r.p.Name+" --checkpoint-trusted-key <64-hex key>`", SafeError(err))

	// List output exact fields (capsules-only and --all).
	items, next, err := (storeBackend{}).List(t.Context(), r.p, 0, 0, 10, false)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), next)
	entries, ok := items.([]storeEntry)
	require.True(t, ok)
	require.Len(t, entries, 1)
	assert.Equal(t, uint64(1), entries[0].Sequence)
	assert.Equal(t, cid, entries[0].RecordID)
	assert.Equal(t, cid, entries[0].CapsuleID)
	assert.Equal(t, recordOwnCapsule, entries[0].RecordType)

	allItems, allNext, err := (storeBackend{}).List(t.Context(), r.p, 0, 0, 10, true)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), allNext)
	allEntries := allItems.([]storeEntry)
	require.Len(t, allEntries, 1)

	// Checkpoint output exact keys and SignedCheckpoint round-trip on the signed bytes.
	out, err := invoke(t, "", "cll", "checkpoint", "create", "--profile", r.p.Name)
	require.NoError(t, err, out)
	var cpRep map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &cpRep))
	assert.Equal(t, float64(3), cpRep["indexed_sequence"])
	assert.Equal(t, r.p.LogID, cpRep["log_id"])
	stmtBytes, err := base64.StdEncoding.DecodeString(cpRep["statement"].(string))
	require.NoError(t, err)
	cpFields, err := SignedCheckpoint(stmtBytes)
	require.NoError(t, err)
	assert.Equal(t, r.p.LogID, cpFields["log_id"])
	assert.Equal(t, r.public, cpFields["key_id"])
}

// TestVerdictPinBaselineKeptReaders pins the baseline-kept files' readers
// (verify_history_frame.go historyInstanceOf/readPrintedStaple, checkpoint.go
// witnessResult, checkpoint_fields.go SignedCheckpoint).
func TestVerdictPinBaselineKeptReaders(t *testing.T) {
	// historyInstanceOf: history wins over profile; case-insensitive struct matching; non-string ignored.
	id, ok := historyInstanceOf([]byte(`{"history":"personal_history_outcome/1","profile":"other"}`))
	assert.True(t, ok)
	assert.Equal(t, "personal_history_outcome/1", id)

	id, ok = historyInstanceOf([]byte(`{"history":123,"profile":"evidence-commitment/1"}`))
	assert.True(t, ok)
	assert.Equal(t, "evidence-commitment/1", id)

	id, ok = historyInstanceOf([]byte(`{"History":"evidence-commitment/1","":1}`))
	assert.True(t, ok)
	assert.Equal(t, "evidence-commitment/1", id)

	_, ok = historyInstanceOf([]byte(`{"history":null,"profile":1e400}`))
	assert.False(t, ok)

	// witnessResult exact keys for pending state.
	wr := witnessResult("https://witness.example/", cll.WitnessState{Attempts: 2})
	assert.Equal(t, "pending", wr["state"])
	assert.Equal(t, uint32(2), wr["attempts"])
	assert.Nil(t, wr["receipt"])
	_, hasWitness := wr["witness"]
	assert.False(t, hasWitness)

	// SignedCheckpoint rejects malformed CBOR.
	_, err := SignedCheckpoint([]byte{0xff})
	require.Error(t, err)
}
