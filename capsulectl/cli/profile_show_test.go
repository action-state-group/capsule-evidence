// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `profile show` without a name shows the profile selected, or the only one;
// with several and none selected it names them (#1646).
func TestProfileShowWithoutAName(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, err := invoke(t, "", "profile", "show")
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "capsulectl profile create")

	p, _ := profileFixture(t)
	require.NoError(t, SaveProfile(p, false))
	named, err := invoke(t, "", "profile", "show", p.Name)
	require.NoError(t, err)
	only, err := invoke(t, "", "profile", "show")
	require.NoError(t, err)
	assert.Equal(t, named, only)

	second := p
	second.Name = "second"
	require.NoError(t, SaveProfile(second, false))
	_, err = invoke(t, "", "profile", "show")
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "capsulectl profile show second")
	assert.Contains(t, SafeError(err), "capsulectl profile show "+p.Name)

	chosen, err := invoke(t, "", "--profile", p.Name, "profile", "show")
	require.NoError(t, err)
	assert.Equal(t, named, chosen)

	_, err = invoke(t, "", "--profile", "missing", "profile", "show")
	require.ErrorIs(t, err, ErrInput)
	_, err = invoke(t, "", "profile", "show", p.Name, "second")
	require.ErrorIs(t, err, ErrInput)
}
