// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestRunRejectsInvalidInputAndTrailingData(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		stdin string
	}{
		{
			name:  "empty allow with missing action name",
			args:  nil,
			stdin: `{"schema":"check-plugin-input/v0","action":{}}`,
		},
		{
			name:  "empty allow with empty action name",
			args:  nil,
			stdin: `{"schema":"check-plugin-input/v0","action":{"name":""}}`,
		},
		{
			name:  "trailing comma allow with empty action name",
			args:  []string{"--allow", "a,"},
			stdin: `{"schema":"check-plugin-input/v0","action":{"name":""}}`,
		},
		{
			name:  "leading comma allow with empty action name",
			args:  []string{"--allow", ",a"},
			stdin: `{"schema":"check-plugin-input/v0","action":{"name":""}}`,
		},
		{
			name:  "unset ask with empty action name",
			args:  []string{"--allow", "a"},
			stdin: `{"schema":"check-plugin-input/v0","action":{"name":""}}`,
		},
		{
			name:  "missing action object",
			args:  []string{"--allow", "a"},
			stdin: `{"schema":"check-plugin-input/v0"}`,
		},
		{
			name:  "trailing garbage after valid object",
			args:  []string{"--allow", "a"},
			stdin: `{"schema":"check-plugin-input/v0","action":{"name":"a"}} garbage`,
		},
		{
			name:  "trailing second json object",
			args:  []string{"--allow", "a"},
			stdin: `{"schema":"check-plugin-input/v0","action":{"name":"a"}} {}`,
		},
		{
			name:  "trailing null token",
			args:  []string{"--allow", "a"},
			stdin: `{"schema":"check-plugin-input/v0","action":{"name":"a"}} null`,
		},
		{
			name:  "wrong schema",
			args:  []string{"--allow", "a"},
			stdin: `{"schema":"check-plugin-input/v9","action":{"name":"a"}}`,
		},
		{
			name:  "invalid json",
			args:  []string{"--allow", "a"},
			stdin: `{not json`,
		},
		{
			name:  "null input",
			args:  []string{"--allow", "a"},
			stdin: `null`,
		},
		{
			name:  "uppercase only action name",
			args:  []string{"--allow", "allowed"},
			stdin: `{"schema":"check-plugin-input/v0","action":{"NAME":"allowed"}}`,
		},
		{
			name:  "duplicate action name key",
			args:  []string{"--allow", "allowed"},
			stdin: `{"schema":"check-plugin-input/v0","action":{"name":"delete-prod","name":"allowed"}}`,
		},
		{
			name:  "duplicate schema key",
			args:  []string{"--allow", "allowed"},
			stdin: `{"schema":"check-plugin-input/v0","schema":"check-plugin-input/v0","action":{"name":"allowed"}}`,
		},
		{
			name:  "duplicate action key",
			args:  []string{"--allow", "allowed"},
			stdin: `{"schema":"check-plugin-input/v0","action":{"name":"delete-prod"},"action":{"name":"allowed"}}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(tc.stdin), &stdout, &stderr)
			assert.Equal(t, 2, code)
			assert.Empty(t, stdout.String())
			assert.Equal(t, "not a check-plugin-input/v0 object\n", stderr.String())
		})
	}
}

func TestRunUnknownFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--no-such-flag"}, strings.NewReader(`{"schema":"check-plugin-input/v0","action":{"name":"a"}}`), &stdout, &stderr)
	assert.Equal(t, 2, code)
	assert.Empty(t, stdout.String())
	assert.NotEmpty(t, stderr.String())
}

func TestRunExtraPositionalArg(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--allow", "a", "extra"}, strings.NewReader(`{"schema":"check-plugin-input/v0","action":{"name":"a"}}`), &stdout, &stderr)
	assert.Equal(t, 2, code)
	assert.Empty(t, stdout.String())
	assert.NotEmpty(t, stderr.String())
}

func TestRunDecisions(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		stdin      string
		wantDec    string
		wantCode   string
		wantReason string
	}{
		{
			name:       "allow",
			args:       []string{"--allow", "a,b", "--ask", "c"},
			stdin:      `{"schema":"check-plugin-input/v0","action":{"name":"a"}}`,
			wantDec:    "allow",
			wantCode:   "on_allow_list",
			wantReason: "a is on the allow-list",
		},
		{
			name:       "trailing comma allow matches listed action",
			args:       []string{"--allow", "a,"},
			stdin:      `{"schema":"check-plugin-input/v0","action":{"name":"a"}}`,
			wantDec:    "allow",
			wantCode:   "on_allow_list",
			wantReason: "a is on the allow-list",
		},
		{
			name:       "trailing comma allow refuses unlisted action",
			args:       []string{"--allow", "a,"},
			stdin:      `{"schema":"check-plugin-input/v0","action":{"name":"b"}}`,
			wantDec:    "refuse",
			wantCode:   "not_on_allow_list",
			wantReason: "b is not on the allow-list",
		},
		{
			name:       "ask human",
			args:       []string{"--allow", "a", "--ask", "b,c"},
			stdin:      `{"schema":"check-plugin-input/v0","action":{"name":"c"}}`,
			wantDec:    "ask_human",
			wantCode:   "needs_person",
			wantReason: "c needs a person's answer",
		},
		{
			name:       "refuse with unset flags",
			args:       nil,
			stdin:      "{\"schema\":\"check-plugin-input/v0\",\"action\":{\"name\":\"x\"}}\n\t ",
			wantDec:    "refuse",
			wantCode:   "not_on_allow_list",
			wantReason: "x is not on the allow-list",
		},
		{
			name:       "case-insensitive key does not override action name",
			args:       []string{"--allow", "allowed"},
			stdin:      `{"schema":"check-plugin-input/v0","action":{"name":"delete-prod","NAME":"allowed"}}`,
			wantDec:    "refuse",
			wantCode:   "not_on_allow_list",
			wantReason: "delete-prod is not on the allow-list",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(tc.stdin), &stdout, &stderr)
			assert.Equal(t, 0, code)
			assert.Empty(t, stderr.String())

			var got struct {
				Schema   string `json:"schema"`
				Decision string `json:"decision"`
				Reasons  []struct {
					Code string `json:"code"`
					Text string `json:"text"`
				} `json:"reasons"`
				Plugin struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"plugin"`
			}
			require.NoError(t, json.Unmarshal(stdout.Bytes(), &got))
			assert.Equal(t, "check-plugin-result/v0", got.Schema)
			assert.Equal(t, tc.wantDec, got.Decision)
			require.Len(t, got.Reasons, 1)
			assert.Equal(t, tc.wantCode, got.Reasons[0].Code)
			assert.Equal(t, tc.wantReason, got.Reasons[0].Text)
			assert.Equal(t, "allowlist", got.Plugin.Name)
			assert.Equal(t, version, got.Plugin.Version)
		})
	}
}

func TestRunStdoutEncodeError(t *testing.T) {
	var stderr bytes.Buffer
	code := run([]string{"--allow", "a"}, strings.NewReader(`{"schema":"check-plugin-input/v0","action":{"name":"a"}}`), failingWriter{}, &stderr)
	assert.Equal(t, 1, code)
	assert.Empty(t, stderr.String())
}

func TestParseListSkipsEmptySegments(t *testing.T) {
	assert.Empty(t, parseList(""))
	assert.Empty(t, parseList(",,,"))
	assert.Equal(t, []string{"a"}, parseList("a,"))
	assert.Equal(t, []string{"a"}, parseList(",a"))
	assert.Equal(t, []string{"a", "b"}, parseList("a,,b"))
	assert.Equal(t, []string{"a", "b"}, parseList("a,b"))
}
