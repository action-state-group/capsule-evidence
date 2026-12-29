// SPDX-License-Identifier: Apache-2.0

package bundlecore_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Typed ExtensionReader stand-ins reproducing the six capsulectl/v0.1.33
// expected files committed by #1522 (tracked in #1531).

type fixedPassReader struct{}

func (fixedPassReader) Name() string { return "fixed-pass-reader" }
func (fixedPassReader) Witnesses(_ *bundlecore.ExtensionContext) (aacbundle.ClaimResult, []bundlecore.ReaderReceipt, bool) {
	return aacbundle.ClaimResult{Status: "pass", Findings: []string{}},
		[]bundlecore.ReaderReceipt{{
			Status: "pass",
			Fields: []bundlecore.ExtensionField{bundlecore.StringField("source", "fixed-reader")},
		}},
		true
}
func (fixedPassReader) Read(ctx *bundlecore.ExtensionContext, kind string) (*bundlecore.ExtensionEntry, []aacbundle.ClaimResult, bool) {
	if kind != "x-custom-ext/v1" {
		return nil, nil, false
	}
	return &bundlecore.ExtensionEntry{
		Status: "pass",
		Fields: []bundlecore.ExtensionField{bundlecore.BoolField("anchored", ctx.Anchored)},
	}, []aacbundle.ClaimResult{{Status: "pass"}}, true
}
func (fixedPassReader) Finish(_ *bundlecore.ExtensionContext) ([]bundlecore.ExtensionEntry, []aacbundle.ClaimResult) {
	return []bundlecore.ExtensionEntry{{Kind: "x-finished-summary/v1", Status: "pass"}}, nil
}

type fixedFailReader struct{}

func (fixedFailReader) Name() string { return "fixed-fail-reader" }
func (fixedFailReader) Witnesses(_ *bundlecore.ExtensionContext) (aacbundle.ClaimResult, []bundlecore.ReaderReceipt, bool) {
	return aacbundle.ClaimResult{Status: "fail", Findings: []string{"reader_witness_failed"}},
		[]bundlecore.ReaderReceipt{{Status: "fail"}},
		true
}
func (fixedFailReader) Read(_ *bundlecore.ExtensionContext, kind string) (*bundlecore.ExtensionEntry, []aacbundle.ClaimResult, bool) {
	if kind != "x-custom-ext/v1" {
		return nil, nil, false
	}
	return &bundlecore.ExtensionEntry{Status: "fail"},
		[]aacbundle.ClaimResult{{Status: "fail", Findings: []string{"custom_ext_mismatch"}}},
		true
}
func (fixedFailReader) Finish(_ *bundlecore.ExtensionContext) ([]bundlecore.ExtensionEntry, []aacbundle.ClaimResult) {
	return nil, nil
}

type fixedNilEntryReader struct{}

func (fixedNilEntryReader) Name() string { return "fixed-nil-reader" }
func (fixedNilEntryReader) Witnesses(*bundlecore.ExtensionContext) (aacbundle.ClaimResult, []bundlecore.ReaderReceipt, bool) {
	return aacbundle.ClaimResult{}, nil, false
}
func (fixedNilEntryReader) Read(_ *bundlecore.ExtensionContext, _ string) (*bundlecore.ExtensionEntry, []aacbundle.ClaimResult, bool) {
	return nil, nil, true
}
func (fixedNilEntryReader) Finish(*bundlecore.ExtensionContext) ([]bundlecore.ExtensionEntry, []aacbundle.ClaimResult) {
	return nil, nil
}

type fixedCoreKindReader struct{}

func (fixedCoreKindReader) Name() string { return "fixed-core-kind-reader" }
func (fixedCoreKindReader) Witnesses(*bundlecore.ExtensionContext) (aacbundle.ClaimResult, []bundlecore.ReaderReceipt, bool) {
	return aacbundle.ClaimResult{}, nil, false
}
func (fixedCoreKindReader) Read(*bundlecore.ExtensionContext, string) (*bundlecore.ExtensionEntry, []aacbundle.ClaimResult, bool) {
	return nil, nil, false
}
func (fixedCoreKindReader) Finish(*bundlecore.ExtensionContext) ([]bundlecore.ExtensionEntry, []aacbundle.ClaimResult) {
	return []bundlecore.ExtensionEntry{{Kind: aacbundle.ComposedKind, Status: "pass"}}, nil
}

type fixedEmptyKindReader struct{}

func (fixedEmptyKindReader) Name() string { return "fixed-empty-kind-reader" }
func (fixedEmptyKindReader) Witnesses(*bundlecore.ExtensionContext) (aacbundle.ClaimResult, []bundlecore.ReaderReceipt, bool) {
	return aacbundle.ClaimResult{}, nil, false
}
func (fixedEmptyKindReader) Read(*bundlecore.ExtensionContext, string) (*bundlecore.ExtensionEntry, []aacbundle.ClaimResult, bool) {
	return nil, nil, false
}
func (fixedEmptyKindReader) Finish(*bundlecore.ExtensionContext) ([]bundlecore.ExtensionEntry, []aacbundle.ClaimResult) {
	return []bundlecore.ExtensionEntry{{Status: "pass"}}, nil
}

type fixedPanicReadReader struct{}

func (fixedPanicReadReader) Name() string { return "fixed-panic-reader" }
func (fixedPanicReadReader) Witnesses(*bundlecore.ExtensionContext) (aacbundle.ClaimResult, []bundlecore.ReaderReceipt, bool) {
	return aacbundle.ClaimResult{}, nil, false
}
func (fixedPanicReadReader) Read(*bundlecore.ExtensionContext, string) (*bundlecore.ExtensionEntry, []aacbundle.ClaimResult, bool) {
	panic("boom-read")
}
func (fixedPanicReadReader) Finish(*bundlecore.ExtensionContext) ([]bundlecore.ExtensionEntry, []aacbundle.ClaimResult) {
	return nil, nil
}

func TestFixedBytesAssessBundleWithKeysExtensionReader(t *testing.T) {
	cases := []struct {
		name      string
		expected  string
		sha256Hex string
		newReader bundlecore.ExtensionReaderFactory
	}{
		{
			name:      "reader-pass",
			expected:  "assess-reader-pass.json",
			sha256Hex: "b6f564cb10f2b1dfd40dc7792973e4c79ab1986677f3f6241b09f7bbb8151c85",
			newReader: func() bundlecore.ExtensionReader { return fixedPassReader{} },
		},
		{
			name:      "reader-fail",
			expected:  "assess-reader-fail.json",
			sha256Hex: "6679c62d431e8089df289bf412958fd08a38e1488f1d7759d5826e5ab6078457",
			newReader: func() bundlecore.ExtensionReader { return fixedFailReader{} },
		},
		{
			name:      "reader-error-nil-entry",
			expected:  "assess-reader-error-nil-entry.json",
			sha256Hex: "6eebe4f487483f1d9ef6ae011fe5be93d12e326ad95a6ad6dad463988aaea4f1",
			newReader: func() bundlecore.ExtensionReader { return fixedNilEntryReader{} },
		},
		{
			name:      "reader-error-core-kind",
			expected:  "assess-reader-error-core-kind.json",
			sha256Hex: "9ab0d71f0c3d05ebad4c579b522e9a372c39623719593b9398aa0d42db546cdd",
			newReader: func() bundlecore.ExtensionReader { return fixedCoreKindReader{} },
		},
		{
			name:      "reader-error-empty-kind",
			expected:  "assess-reader-error-empty-kind.json",
			sha256Hex: "f409d479d9dc97e3ae9b7c24f67d7d5379e0d00b7b9ef8a4cd0076906929c3c9",
			newReader: func() bundlecore.ExtensionReader { return fixedEmptyKindReader{} },
		},
		{
			name:      "reader-error-read-panic",
			expected:  "assess-reader-error-read-panic.json",
			sha256Hex: "0e702a6988c4f0bb7ab51dbf5059b555e530f4215427e8cd5e646acb84d3742a",
			newReader: func() bundlecore.ExtensionReader { return fixedPanicReadReader{} },
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantBytes, err := os.ReadFile(filepath.Join(fixedExpectedDir, c.expected))
			require.NoError(t, err)
			sum := sha256.Sum256(wantBytes)
			assert.Equal(t, c.sha256Hex, hex.EncodeToString(sum[:]), "pinned SHA-256 of %s", c.expected)

			val, err := bundlecore.DecodeBundleJSON(readFixedInputBytes(t, "bundle-extensions-custom.json"))
			require.NoError(t, err)
			verdict, pageVerdict, report, err := bundlecore.AssessBundleWithKeys(val, nil, nil, c.newReader)
			assertMatchesExpectedJSON(t, c.expected, map[string]any{
				"verdict":      verdict,
				"page_verdict": pageVerdict,
				"report":       report,
				"error":        errText(err),
			})
		})
	}
}

func TestFixedBytesPageGateAndUnmetClaimsExtensionReader(t *testing.T) {
	raw := readFixedInputBytes(t, "bundle-extensions-custom.json")

	t.Run("page_gate_reader_fail", func(t *testing.T) {
		val, err := bundlecore.DecodeBundleJSON(raw)
		require.NoError(t, err)
		err = bundlecore.PageGateWithKeys(val, nil, func() bundlecore.ExtensionReader { return fixedFailReader{} })
		const wantErr = "no page written: `verify --bundle` calls this bundle INVALID (verification failed: fixed-fail-reader fail custom_ext_mismatch, fixed-fail-reader fail reader_witness_failed), and a page must never claim more than that; write the bundle with --out and check it with `capsulectl verify --bundle`"
		assert.Equal(t, wantErr, errText(err))
		assert.Equal(t, "evidence bundle verification failed: "+wantErr, safeErrText(err))
		assert.False(t, errors.Is(err, bundlecore.ErrInput))
		assert.True(t, errors.Is(err, bundlecore.ErrBundleInvalid))
		assert.False(t, errors.Is(err, bundlecore.ErrPartial))
	})

	t.Run("page_gate_reader_error_nil_entry", func(t *testing.T) {
		val, err := bundlecore.DecodeBundleJSON(raw)
		require.NoError(t, err)
		err = bundlecore.PageGateWithKeys(val, nil, func() bundlecore.ExtensionReader { return fixedNilEntryReader{} })
		assert.Equal(t, "extension reader: fixed-nil-reader read x-custom-ext/v1 and returned no entry", errText(err))
		assert.Equal(t, "operation failed; check input, selected profile, permissions and service availability (sensitive details suppressed)", safeErrText(err))
		assert.False(t, errors.Is(err, bundlecore.ErrInput))
		assert.False(t, errors.Is(err, bundlecore.ErrBundleInvalid))
		assert.False(t, errors.Is(err, bundlecore.ErrPartial))
	})

	t.Run("unmet_claims_reader_fail_report", func(t *testing.T) {
		val, err := bundlecore.DecodeBundleJSON(raw)
		require.NoError(t, err)
		_, _, report, err := bundlecore.AssessBundleWithKeys(val, nil, nil, func() bundlecore.ExtensionReader { return fixedFailReader{} })
		require.NoError(t, err)
		assert.Equal(t, []string{
			"fixed-fail-reader fail custom_ext_mismatch",
			"fixed-fail-reader fail reader_witness_failed",
		}, bundlecore.UnmetClaims(report))
	})
}

type typedFieldTestReader struct {
	receipts   []bundlecore.ReaderReceipt
	read       *bundlecore.ExtensionEntry
	readClaims []aacbundle.ClaimResult
	finish     []bundlecore.ExtensionEntry
}

func (typedFieldTestReader) Name() string { return "typed-field-reader" }
func (r typedFieldTestReader) Witnesses(*bundlecore.ExtensionContext) (aacbundle.ClaimResult, []bundlecore.ReaderReceipt, bool) {
	if r.receipts == nil {
		return aacbundle.ClaimResult{}, nil, false
	}
	return aacbundle.ClaimResult{Status: "pass"}, r.receipts, true
}
func (r typedFieldTestReader) Read(_ *bundlecore.ExtensionContext, kind string) (*bundlecore.ExtensionEntry, []aacbundle.ClaimResult, bool) {
	if kind != "x-custom-ext/v1" || r.read == nil {
		return nil, nil, false
	}
	return r.read, r.readClaims, true
}
func (r typedFieldTestReader) Finish(*bundlecore.ExtensionContext) ([]bundlecore.ExtensionEntry, []aacbundle.ClaimResult) {
	return r.finish, nil
}

func TestExtensionFieldConstructorsAndValidation(t *testing.T) {
	assert.Equal(t, `true`, string(bundlecore.BoolField("b", true).Value))
	assert.Equal(t, `false`, string(bundlecore.BoolField("b", false).Value))
	assert.Equal(t, `-42`, string(bundlecore.IntField("n", -42).Value))
	assert.Equal(t, `[]`, string(bundlecore.StringsField("s", nil).Value))
	assert.Equal(t, `["a","b"]`, string(bundlecore.StringsField("s", []string{"a", "b"}).Value))

	type samplePayload struct {
		Count int `json:"count"`
	}
	jf, err := bundlecore.JSONField("nested", samplePayload{Count: 3})
	require.NoError(t, err)
	assert.Equal(t, `{"count":3}`, string(jf.Value))
	_, err = bundlecore.JSONField("bad", func() {})
	require.Error(t, err)

	raw := readFixedInputBytes(t, "bundle-extensions-custom.json")

	t.Run("witness_receipt_with_via_and_core_fields_preserved", func(t *testing.T) {
		val, err := bundlecore.DecodeBundleJSON(raw)
		require.NoError(t, err)
		iat := int64(1760702400)
		kid := "k1"
		wr := bundlecore.NewWitnessReceipt(witness.ReceiptResult{
			TSURL:            "https://witness.example",
			Binding:          witness.BindingCLL,
			Status:           witness.StatusPass,
			KeyID:            &kid,
			RegistrationTime: &iat,
		})
		reader := typedFieldTestReader{
			receipts: []bundlecore.ReaderReceipt{{Witness: &wr, Via: "cadence"}},
			read: &bundlecore.ExtensionEntry{
				Kind:   "spoofed-kind",
				Status: "pass",
				Fields: []bundlecore.ExtensionField{
					bundlecore.StringField("kind", "spoofed-field-kind"),
					bundlecore.StringField("read_by", "spoofed-reader"),
					bundlecore.StringField("claims", "spoofed-claims"),
					bundlecore.IntField("count", 7),
					jf,
				},
			},
		}
		_, _, report, err := bundlecore.AssessBundleWithKeys(val, nil, nil, func() bundlecore.ExtensionReader { return reader })
		require.NoError(t, err)
		// Mutate caller's pointers after return to verify report isolation.
		iat = 0
		kid = "mutated"
		encoded, err := json.Marshal(report)
		require.NoError(t, err)
		var decoded struct {
			ReaderWitnesses struct {
				Receipts []struct {
					Binding              string  `json:"binding"`
					KeyID                *string `json:"key_id"`
					RegistrationTime     *int64  `json:"registration_time"`
					RegistrationTimeText string  `json:"registration_time_text"`
					Status               string  `json:"status"`
					TSURL                string  `json:"ts_url"`
					Via                  string  `json:"via"`
				} `json:"receipts"`
			} `json:"reader_witnesses"`
			Extensions []struct {
				Kind   string        `json:"kind"`
				ReadBy string        `json:"read_by"`
				Status string        `json:"status"`
				Count  int           `json:"count"`
				Nested samplePayload `json:"nested"`
				Claims []any         `json:"claims"`
			} `json:"extensions"`
		}
		require.NoError(t, json.Unmarshal(encoded, &decoded))
		require.Len(t, decoded.ReaderWitnesses.Receipts, 1)
		gotR := decoded.ReaderWitnesses.Receipts[0]
		assert.Equal(t, "https://witness.example", gotR.TSURL)
		assert.Equal(t, witness.BindingCLL, gotR.Binding)
		assert.Equal(t, witness.StatusPass, gotR.Status)
		assert.Equal(t, "cadence", gotR.Via)
		require.NotNil(t, gotR.KeyID)
		assert.Equal(t, "k1", *gotR.KeyID)
		require.NotNil(t, gotR.RegistrationTime)
		assert.Equal(t, int64(1760702400), *gotR.RegistrationTime)
		assert.Contains(t, gotR.RegistrationTimeText, "2025-10-17T12:00:00Z")

		require.Len(t, decoded.Extensions, 1)
		gotE := decoded.Extensions[0]
		assert.Equal(t, "x-custom-ext/v1", gotE.Kind)
		assert.Equal(t, "typed-field-reader", gotE.ReadBy)
		assert.Equal(t, "pass", gotE.Status)
		assert.Equal(t, 7, gotE.Count)
		assert.Equal(t, samplePayload{Count: 3}, gotE.Nested)
		assert.Empty(t, gotE.Claims)
	})

	t.Run("invalid_field_name_and_json_reported_as_reader_error", func(t *testing.T) {
		val, err := bundlecore.DecodeBundleJSON(raw)
		require.NoError(t, err)
		_, _, _, err = bundlecore.AssessBundleWithKeys(val, nil, nil, func() bundlecore.ExtensionReader {
			return typedFieldTestReader{
				receipts: []bundlecore.ReaderReceipt{{Fields: []bundlecore.ExtensionField{{Name: "", Value: json.RawMessage(`1`)}}}},
				read:     &bundlecore.ExtensionEntry{Status: "pass", Fields: []bundlecore.ExtensionField{{Name: "bad", Value: json.RawMessage(`{not-json`)}}},
				finish:   []bundlecore.ExtensionEntry{{Kind: "x-fin/v1", Fields: []bundlecore.ExtensionField{{Name: "bad_fin", Value: json.RawMessage(``)}}}},
			}
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "field with an empty name")
		assert.Contains(t, err.Error(), `invalid JSON for field "bad"`)
		assert.Contains(t, err.Error(), `invalid JSON for field "bad_fin"`)
	})

	t.Run("plain_json_preserves_html_chars_and_in_process_report_types", func(t *testing.T) {
		val, err := bundlecore.DecodeBundleJSON(raw)
		require.NoError(t, err)
		hintField := bundlecore.StringField("hint", "<a> & b")
		tagsField := bundlecore.StringsField("tags", []string{"x<y&z>w"})
		objField, err := bundlecore.JSONField("obj", struct {
			Text string `json:"text"`
		}{Text: "<file> & <key>"})
		require.NoError(t, err)
		assert.Equal(t, `"<a> & b"`, string(hintField.Value))
		assert.Equal(t, `["x<y&z>w"]`, string(tagsField.Value))
		assert.Equal(t, `{"text":"<file> & <key>"}`, string(objField.Value))

		_, _, report, err := bundlecore.AssessBundleWithKeys(val, nil, nil, func() bundlecore.ExtensionReader {
			return typedFieldTestReader{
				finish: []bundlecore.ExtensionEntry{{
					Kind:   "x-hint/v1",
					Status: "pass",
					Fields: []bundlecore.ExtensionField{hintField, tagsField, objField, bundlecore.BoolField("flag", true), bundlecore.IntField("n", 7)},
				}},
			}
		})
		require.NoError(t, err)

		// Verify SetEscapeHTML(false) printer (cli/command.go encodePlain) prints unescaped <, >, &.
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		require.NoError(t, enc.Encode(report))
		printed := buf.String()
		assert.Contains(t, printed, `"hint":"<a> & b"`)
		assert.Contains(t, printed, `"tags":["x<y&z>w"]`)
		assert.Contains(t, printed, `"text":"<file> & <key>"`)

		// Verify in-process report map holds decoded Go values (UseNumber), not json.RawMessage.
		exts, ok := report["extensions"].([]map[string]any)
		require.True(t, ok)
		fin := exts[len(exts)-1]
		hint, ok := fin["hint"].(string)
		assert.True(t, ok, "hint type = %T", fin["hint"])
		assert.Equal(t, "<a> & b", hint)
		flag, ok := fin["flag"].(bool)
		assert.True(t, ok, "flag type = %T", fin["flag"])
		assert.True(t, flag)
		num, ok := fin["n"].(json.Number)
		assert.True(t, ok, "n type = %T", fin["n"])
		assert.Equal(t, json.Number("7"), num)
	})

	t.Run("invalid_read_field_still_records_read_claims", func(t *testing.T) {
		val, err := bundlecore.DecodeBundleJSON(raw)
		require.NoError(t, err)
		verdict, _, report, err := bundlecore.AssessBundleWithKeys(val, nil, nil, func() bundlecore.ExtensionReader {
			return typedFieldTestReader{
				read: &bundlecore.ExtensionEntry{
					Status: "fail",
					Fields: []bundlecore.ExtensionField{{Name: "bad", Value: json.RawMessage(`{not-json`)}},
				},
				readClaims: []aacbundle.ClaimResult{{Status: "fail", Findings: []string{"read_rule_failed"}}},
			}
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `invalid JSON for field "bad"`)
		assert.Equal(t, "INVALID", verdict)
		assert.Equal(t, []string{"typed-field-reader fail read_rule_failed"}, bundlecore.UnmetClaims(report))
	})
}
