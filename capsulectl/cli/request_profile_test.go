// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A request under a profile this capsulectl does not speak is refused with the
// profile it names, the ones supported and what to do (#1234).
func TestARequestUnderAnotherProfileSaysWhatToDo(t *testing.T) {
	const update, rewrite = "update capsulectl", "write the request again under a profile it supports"
	for name, c := range map[string]struct{ profile, named, next string }{
		"earlier":           {`evidence-interop/1`, `the profile "evidence-interop/1"`, rewrite},
		"later":             {`evidence-interop/4`, `the profile "evidence-interop/4"`, update},
		"later, two digits": {`evidence-interop/12`, `the profile "evidence-interop/12"`, update},
		"another name":      {`something-else/9`, `the profile "something-else/9"`, rewrite},
		"no version":        {`evidence-interop`, `the profile "evidence-interop"`, rewrite},
		"control text":      {`evidence\u001b[31m/9`, `the profile "evidence\x1b[31m/9"`, rewrite},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "request.json")
			body := `{"coverage":{"min_freshness":1},"profile":"` + c.profile + `","subject":{"full_history":null}}`
			require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
			_, _, err := requestOf(path, "application/json")
			require.Error(t, err)
			assert.Equal(t, "--request is under "+c.named+
				", which this capsulectl does not support (profiles supported: evidence-interop/3): "+c.next, err.Error())
		})
	}
}

// A profile from a file is repeated only up to 100 bytes, by both commands.
func TestALongProfileIsNotRepeated(t *testing.T) {
	assert.Equal(t, `the profile "`+strings.Repeat("a", 100)+`"`, profileOfFile(strings.Repeat("a", 100)))
	assert.Equal(t, "a profile", profileOfFile(strings.Repeat("a", 101)))

	long := strings.Repeat("a", 101)
	path := filepath.Join(t.TempDir(), "request.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"coverage":{"min_freshness":1},"profile":"`+long+`","subject":{"full_history":null}}`), 0o600))
	_, _, err := requestOf(path, "application/json")
	require.ErrorContains(t, err, "--request is under a profile, which this capsulectl does not support")

	r := newStoreRig(t)
	_, err = invoke(t, "", "request", "--profile", r.p.Name, "--request", path, "--responder", "seller", "--output", filepath.Join(r.dir, "sent"))
	require.ErrorContains(t, err, "--request is under a profile, not the one this command asks under")
	assert.NotContains(t, err.Error(), long)
}

// The other refusals keep their reason.
func TestAMalformedRequestKeepsItsReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), "request.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"coverage":{"min_freshness":1}}`), 0o600))
	_, _, err := requestOf(path, "application/json")
	require.EqualError(t, err, "--request is not a conforming evidence request (request_malformed): subject is missing")
}
