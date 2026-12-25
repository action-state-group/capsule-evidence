// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The plugin names its own node as requester_id when a request names none,
// which changes the bytes the party digests (draft carriage rule 1), so the
// door refuses such a request before anything is sent (#822 point 2).
func TestMeshPluginDoorRefusesARequestWithoutRequesterID(t *testing.T) {
	var calls atomic.Int32
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(node.Close)
	door := meshPluginDoor{endpoint: node.URL, client: node.Client()}
	party := testRequesterID

	for name, request := range map[string]string{
		"absent":       `{"subject":{"kind":"chain_segment","last":1}}`,
		"empty":        `{"requester_id":"","subject":{"kind":"chain_segment","last":1}}`,
		"null":         `{"requester_id":null,"subject":{"kind":"chain_segment","last":1}}`,
		"case variant": `{"REQUESTER_ID":"` + testRequesterID + `","subject":{"kind":"chain_segment","last":1}}`,
		"not json":     `nope`,
		"not a map":    `[1]`,
	} {
		_, err := door.ask(t.Context(), party, []byte(request))
		require.ErrorIs(t, err, ErrInput, name)
	}
	assert.Zero(t, calls.Load(), "a refused request is never sent")

	_, err := door.ask(t.Context(), party, []byte(`{"requester_id":"`+testRequesterID+`","subject":{"kind":"chain_segment","last":1}}`))
	require.NoError(t, err)
	assert.EqualValues(t, 1, calls.Load())
}
