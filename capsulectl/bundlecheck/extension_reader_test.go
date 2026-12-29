// SPDX-License-Identifier: Apache-2.0

package bundlecheck_test

import (
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/capsule-evidence/capsulectl/bundlecheck"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtensionReaderFieldAndReceiptHelpers(t *testing.T) {
	assert.Equal(t, `"v"`, string(bundlecheck.StringField("k", "v").Value))
	assert.Equal(t, `true`, string(bundlecheck.BoolField("b", true).Value))
	assert.Equal(t, `7`, string(bundlecheck.IntField("n", 7).Value))
	assert.Equal(t, `["x"]`, string(bundlecheck.StringsField("s", []string{"x"}).Value))
	jf, err := bundlecheck.JSONField("obj", struct {
		A int `json:"a"`
	}{A: 1})
	require.NoError(t, err)
	assert.Equal(t, `{"a":1}`, string(jf.Value))

	wr := bundlecheck.NewWitnessReceipt(witness.ReceiptResult{
		TSURL:   "https://witness.example",
		Binding: witness.BindingCLL,
		Status:  witness.StatusPass,
	})
	assert.Equal(t, "https://witness.example", wr.TSURL)
	assert.Equal(t, witness.BindingCLL, wr.Binding)
	assert.Equal(t, witness.StatusPass, wr.Status)
}
