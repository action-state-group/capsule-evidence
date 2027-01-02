// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecordTimeExpectMarshal(t *testing.T) {
	tick0, tick10 := uint64(0), uint64(10)
	f, tr := false, true
	cases := []struct {
		name string
		step RecordTimeStep
		want string
	}{
		{
			name: "omitted when nil",
			step: RecordTimeStep{Op: "open"},
			want: "{\n  \"op\": \"open\"\n}\n",
		},
		{
			name: "witness state before tick",
			step: RecordTimeStep{Op: "witness", Expect: &RecordTimeExpect{State: "VERIFIED", Tick: &tick10}},
			want: "{\n  \"op\": \"witness\",\n  \"expect\": {\n    \"state\": \"VERIFIED\",\n    \"tick\": 10\n  }\n}\n",
		},
		{
			name: "witness tick zero preserved",
			step: RecordTimeStep{Op: "witness", Expect: &RecordTimeExpect{State: "VERIFIED", Tick: &tick0}},
			want: "{\n  \"op\": \"witness\",\n  \"expect\": {\n    \"state\": \"VERIFIED\",\n    \"tick\": 0\n  }\n}\n",
		},
		{
			name: "record_time error",
			step: RecordTimeStep{Op: "record_time", Expect: &RecordTimeExpect{Error: "invalid"}},
			want: "{\n  \"op\": \"record_time\",\n  \"expect\": {\n    \"error\": \"invalid\"\n  }\n}\n",
		},
		{
			name: "record_time string",
			step: RecordTimeStep{Op: "record_time", Expect: &RecordTimeExpect{Time: json.RawMessage(`"2026-10-31T16:02:00Z"`)}},
			want: "{\n  \"op\": \"record_time\",\n  \"expect\": {\n    \"time\": \"2026-10-31T16:02:00Z\"\n  }\n}\n",
		},
		{
			name: "record_time null kept distinct from absent",
			step: RecordTimeStep{Op: "record_time", Expect: &RecordTimeExpect{Time: json.RawMessage("null")}},
			want: "{\n  \"op\": \"record_time\",\n  \"expect\": {\n    \"time\": null\n  }\n}\n",
		},
		{
			name: "handover false preserved",
			step: RecordTimeStep{Op: "handover", Expect: &RecordTimeExpect{Witnessed: &f}},
			want: "{\n  \"op\": \"handover\",\n  \"expect\": {\n    \"witnessed\": false\n  }\n}\n",
		},
		{
			name: "handover true",
			step: RecordTimeStep{Op: "handover", Expect: &RecordTimeExpect{Witnessed: &tr}},
			want: "{\n  \"op\": \"handover\",\n  \"expect\": {\n    \"witnessed\": true\n  }\n}\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := marshal(tc.step)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(got))
		})
	}
}
