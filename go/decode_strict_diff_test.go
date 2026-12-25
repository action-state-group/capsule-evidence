// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// decodeStrictJSONV1Oracle preserves the pre-jsontext encoding/json v1 decoder
// for differential testing.
func decodeStrictJSONV1Oracle(payload []byte) (any, error) {
	if !utf8.Valid(payload) {
		return nil, fmt.Errorf("JSON must be UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	decoded, err := decodeJSONValueV1Oracle(decoder, 1)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("trailing JSON value")
		}
		return nil, fmt.Errorf("trailing data: %w", err)
	}
	return decoded, nil
}

func decodeJSONValueV1Oracle(decoder *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, fmt.Errorf("JSON exceeds maximum depth of %d", maxJSONDepth)
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		if token == json.Number("-0") {
			return json.Number("0"), nil
		}
		return token, nil
	}
	switch delimiter {
	case '{':
		result := make(map[string]any)
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, fmt.Errorf("object key is not a string")
			}
			if _, exists := result[key]; exists {
				return nil, fmt.Errorf("duplicate object key %q", key)
			}
			value, err := decodeJSONValueV1Oracle(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			result[key] = value
		}
		if _, err := decoder.Token(); err != nil {
			return nil, err
		}
		return result, nil
	case '[':
		var result []any
		for decoder.More() {
			value, err := decodeJSONValueV1Oracle(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		if _, err := decoder.Token(); err != nil {
			return nil, err
		}
		return result, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}
}

func assertDecodeMatchesV1(t *testing.T, name string, input []byte) {
	t.Helper()
	want, wantErr := decodeStrictJSONV1Oracle(input)
	got, gotErr := decodeStrictJSON(input)
	if (gotErr == nil) != (wantErr == nil) {
		t.Fatalf("%s: accept/reject mismatch for %q:\n  v1:       val=%#v err=%v\n  jsontext: val=%#v err=%v",
			name, input, want, wantErr, got, gotErr)
	}
	if gotErr == nil && !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: value mismatch for %q:\n  v1:       %#v\n  jsontext: %#v",
			name, input, want, got)
	}
}

func TestDecodeStrictJSONDiffVectors(t *testing.T) {
	roots := []string{"testdata"}
	if _, err := os.Stat("../test-vectors"); err == nil {
		roots = append(roots, "../test-vectors")
	}
	if aacRepo := os.Getenv("AAC_REPO"); aacRepo != "" {
		roots = append(roots, filepath.Join(aacRepo, "vectors"))
	}
	var count int
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".json") {
				return err
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			assertDecodeMatchesV1(t, path, raw)
			count++
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	if count == 0 {
		t.Fatal("expected at least one JSON vector file")
	}
}

func TestDecodeStrictJSONDiffCases(t *testing.T) {
	cases := []struct {
		name      string
		input     []byte
		wantErr   string
		checkFunc func(t *testing.T, val any)
	}{
		// Empty containers & exact Go types.
		{
			name:  "empty_array_typed_nil",
			input: []byte(`[]`),
			checkFunc: func(t *testing.T, val any) {
				s, ok := val.([]any)
				if !ok || s != nil {
					t.Fatalf("expected typed-nil []any(nil), got %#v", val)
				}
			},
		},
		{
			name:  "empty_object_non_nil",
			input: []byte(`{}`),
			checkFunc: func(t *testing.T, val any) {
				m, ok := val.(map[string]any)
				if !ok || m == nil || len(m) != 0 {
					t.Fatalf("expected non-nil empty map[string]any{}, got %#v", val)
				}
			},
		},
		{
			name:  "nested_types_and_aliasing_safety",
			input: []byte(`{"first":"alpha","second":"beta","arr":[[],{},true,false,null,"gamma",12345],"nested":{"empty":[]}}`),
		},

		// Surrogates and UTF-8.
		{name: "lone_high_surrogate", input: []byte(`"\ud800"`), checkFunc: func(t *testing.T, val any) {
			if val != "\ufffd" {
				t.Fatalf("got %q, want U+FFFD", val)
			}
		}},
		{name: "lone_high_surrogate_upper", input: []byte(`"\uD800"`)},
		{name: "lone_high_surrogate_end", input: []byte(`"\udbff"`)},
		{name: "lone_low_surrogate", input: []byte(`"\udc00"`)},
		{name: "lone_low_surrogate_end", input: []byte(`"\udfff"`)},
		{name: "double_lone_high", input: []byte(`"\ud800\ud800"`)},
		{name: "reversed_surrogate_pair", input: []byte(`"\udc00\ud800"`)},
		{name: "high_then_valid_pair", input: []byte(`"\ud800\ud83d\ude00"`)},
		{name: "valid_surrogate_pair", input: []byte(`"\ud83d\ude00"`)},
		{name: "surrogate_key", input: []byte(`{"\ud800":1}`)},
		{name: "surrogate_dup_with_fffd", input: []byte("{\"\\ud800\":1,\"\ufffd\":2}"), wantErr: "duplicate object key \"\ufffd\""},
		{name: "surrogate_dup_two_lone", input: []byte(`{"\ud800":1,"\ud801":2}`), wantErr: "duplicate object key \"\ufffd\""},
		{name: "raw_invalid_utf8", input: []byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}, wantErr: "JSON must be UTF-8"},
		{name: "utf8_bom", input: []byte("\xef\xbb\xbf{}")},

		// Depths 999, 1000, 1001.
		{name: "depth_999_empty_array", input: []byte(strings.Repeat("[", 999) + strings.Repeat("]", 999))},
		{name: "depth_999_scalar", input: []byte(strings.Repeat("[", 999) + `"leaf"` + strings.Repeat("]", 999))},
		{name: "depth_1000_empty_array", input: []byte(strings.Repeat("[", 1000) + strings.Repeat("]", 1000))},
		{name: "depth_1000_scalar_fails", input: []byte(strings.Repeat("[", 1000) + `"leaf"` + strings.Repeat("]", 1000)), wantErr: "JSON exceeds maximum depth of 1000"},
		{name: "depth_1001_empty_array_fails", input: []byte(strings.Repeat("[", 1001) + strings.Repeat("]", 1001)), wantErr: "JSON exceeds maximum depth of 1000"},
		{name: "depth_1001_object_scalar_fails", input: []byte(strings.Repeat(`{"a":`, 1000) + `1` + strings.Repeat("}", 1000)), wantErr: "JSON exceeds maximum depth of 1000"},
		{name: "depth_1001_truncated_fails", input: []byte(strings.Repeat("[", 1001)), wantErr: "JSON exceeds maximum depth of 1000"},

		// Numbers.
		{name: "num_zero", input: []byte(`0`)},
		{name: "num_neg_zero", input: []byte(`-0`), checkFunc: func(t *testing.T, val any) {
			if val != json.Number("0") {
				t.Fatalf("got %#v, want json.Number(\"0\")", val)
			}
		}},
		{name: "num_neg_zero_frac", input: []byte(`-0.0`), checkFunc: func(t *testing.T, val any) {
			if val != json.Number("-0.0") {
				t.Fatalf("got %#v, want json.Number(\"-0.0\")", val)
			}
		}},
		{name: "num_neg_zero_exp", input: []byte(`-0e0`)},
		{name: "num_exp", input: []byte(`1e5`)},
		{name: "num_exp_upper_plus", input: []byte(`1E+05`)},
		{name: "num_exp_neg", input: []byte(`1.25e-10`)},
		{name: "num_max_safe", input: []byte(`9007199254740991`)},
		{name: "num_huge_int", input: []byte(`1234567890123456789012345678901234567890`)},
		{name: "num_leading_zero", input: []byte(`01`)},
		{name: "num_plus", input: []byte(`+1`)},
		{name: "num_leading_dot", input: []byte(`.5`)},
		{name: "num_trailing_dot", input: []byte(`1.`)},
		{name: "num_incomplete_exp", input: []byte(`1e`)},
		{name: "num_incomplete_exp_sign", input: []byte(`1e+`)},
		{name: "num_bare_minus", input: []byte(`-`)},
		{name: "num_double_minus", input: []byte(`--1`)},
		{name: "num_nan", input: []byte(`NaN`)},
		{name: "num_inf", input: []byte(`Infinity`)},

		// Duplicate keys.
		{name: "dup_top_level", input: []byte(`{"a":1,"a":2}`), wantErr: `duplicate object key "a"`},
		{name: "dup_nested", input: []byte(`{"x":{"k":1,"k":2}}`), wantErr: `duplicate object key "k"`},
		{name: "dup_escaped_key", input: []byte(`{"a":1,"\u0061":2}`), wantErr: `duplicate object key "a"`},

		// Trailing values and garbage.
		{name: "trailing_object", input: []byte(`{}{}`), wantErr: "trailing JSON value"},
		{name: "trailing_object_spaced", input: []byte(`{} {}`), wantErr: "trailing JSON value"},
		{name: "trailing_numbers", input: []byte(`1 2`), wantErr: "trailing JSON value"},
		{name: "trailing_null", input: []byte(`{} null`), wantErr: "trailing JSON value"},
		{name: "trailing_garbage", input: []byte(`{} x`), wantErr: "trailing data:"},
		{name: "trailing_comma", input: []byte(`{} ,`), wantErr: "trailing data:"},
		{name: "trailing_bracket", input: []byte(`{} ]`), wantErr: "trailing data:"},
		{name: "trailing_brace", input: []byte(`{} }`), wantErr: "trailing data:"},
		{name: "trailing_broken_object", input: []byte(`{} {broken`), wantErr: "trailing JSON value"},
		{name: "trailing_whitespace", input: []byte(" \t\r\n{} \t\r\n")},
		{name: "number_followed_by_letter", input: []byte(`1x`)},
		{name: "number_followed_by_object", input: []byte(`1{}`)},

		// Whitespace, escapes, control chars, structural errors.
		{name: "empty_input", input: []byte(``)},
		{name: "whitespace_only", input: []byte(" \t\r\n")},
		{name: "vertical_tab_leading", input: []byte("\v{}")},
		{name: "form_feed_leading", input: []byte("\f{}")},
		{name: "vertical_tab_trailing", input: []byte("{}\v")},
		{name: "form_feed_trailing", input: []byte("{}\f")},
		{name: "invalid_escape_hex", input: []byte(`"\x20"`)},
		{name: "invalid_escape_bell", input: []byte(`"\a"`)},
		{name: "unescaped_nul", input: []byte("\"\x00\"")},
		{name: "unescaped_lf", input: []byte("\"\n\"")},
		{name: "unescaped_us", input: []byte("\"\x1f\"")},
		{name: "escaped_controls", input: []byte(`"\b\f\n\r\t\"\\\/\u0000\u001f"`)},
		{name: "trailing_comma_array", input: []byte(`[1,]`)},
		{name: "trailing_comma_object", input: []byte(`{"a":1,}`)},
		{name: "missing_colon", input: []byte(`{"a" 1}`)},
		{name: "missing_comma_object", input: []byte(`{"a":1 "b":2}`)},
		{name: "missing_comma_array", input: []byte(`[1 2]`)},
		{name: "unclosed_object", input: []byte(`{"a":1`)},
		{name: "unclosed_array", input: []byte(`[1,2`)},
		{name: "stray_close_brace", input: []byte(`}`)},
		{name: "stray_close_bracket", input: []byte(`]`)},
		{name: "non_string_key", input: []byte(`{1:2}`)},
		{name: "large_string_copy_safety", input: []byte(`["` + strings.Repeat("a", 8192) + `","` + strings.Repeat("b", 8192) + `"]`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertDecodeMatchesV1(t, tc.name, tc.input)
			got, err := decodeStrictJSON(tc.input)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got err=%v, want containing %q", err, tc.wantErr)
				}
			} else if tc.checkFunc != nil {
				if err != nil {
					t.Fatalf("unexpected err=%v", err)
				}
				tc.checkFunc(t, got)
			}
		})
	}
}

func FuzzDecodeStrictJSONDiff(f *testing.F) {
	seeds := []string{
		`{}`, `[]`, `null`, `true`, `false`, `0`, `-0`, `-0.0`, `-0e0`, `1.5e-3`,
		`"hello"`, `"\ud800"`, `"\udc00"`, `"\ud83d\ude00"`, `"\ud800\ud801"`,
		`{"a":1,"a":2}`, `{"a":1,"b":[true,false,null,-0,[]]}`, `{} {}`, `{} x`,
		`[1,]`, `{"a":1,}`, `"\x20"`, "\xef\xbb\xbf{}", "\v{}", "\f{}",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Add([]byte{0xff, 0xfe})
	seedFiles(f,
		"testdata/capsule-emit/producer-envelope-valid-capsule.json",
		"testdata/capsule-emit/slot-composition-valid-capsule.json",
		"testdata/produce-cross-check/input.json",
	)
	if aacRepo := os.Getenv("AAC_REPO"); aacRepo != "" {
		seedFiles(f, filepath.Join(aacRepo, "vectors", "capsule", "*", "input.json"))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<17 {
			return
		}
		want, wantErr := decodeStrictJSONV1Oracle(data)
		got, gotErr := decodeStrictJSON(data)
		if (gotErr == nil) != (wantErr == nil) {
			t.Fatalf("accept/reject mismatch for %q:\n  v1:       val=%#v err=%v\n  jsontext: val=%#v err=%v",
				data, want, wantErr, got, gotErr)
		}
		if gotErr == nil && !reflect.DeepEqual(got, want) {
			t.Fatalf("value mismatch for %q:\n  v1:       %#v\n  jsontext: %#v",
				data, want, got)
		}
	})
}
