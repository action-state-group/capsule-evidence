// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The plugin member doctor prints, byte for byte. The expected bytes are those
// the released capsulectl/v0.1.33 prints, except the refused plugin, which that
// release read as not installed.
func TestFixedBytesDoctorPluginCheck(t *testing.T) {
	old := CLIVersion
	t.Cleanup(func() { CLIVersion = old })
	root := pluginRoot(t)
	launcher := filepath.Join(root, "capsulectl-deal")
	resolved, err := filepath.EvalSymlinks(root)
	require.NoError(t, err)
	install := func(version, core string) {
		meta := fmt.Sprintf(`{"name":"deal","vendor":"t","version":%q,"core_version":%q,"plugin_api":"cli-plugin/v1"}`, version, core)
		writeLauncher(t, root, "capsulectl-deal", "#!/bin/sh\nif [ \"$1\" = cli-plugin-metadata ]; then echo '"+meta+"'; exit 0; fi\n", 0o755)
	}
	printed := func() string {
		check, _ := pluginInstallCheck("deal")
		raw, err := marshalPlain(check) // as the CLI prints it, no HTML escaping
		require.NoError(t, err)
		return strings.NewReplacer(filepath.Join(resolved, "capsulectl-deal"), "PATH", launcher, "PATH").Replace(string(raw))
	}

	CLIVersion = "v0.2.0"
	assert.Equal(t, `{"installed":false,"name":"deal"}`, printed())
	install("v1.4.0", "v0.2.0")
	assert.Equal(t, `{"installed":true,"name":"deal","path":"PATH","version":"v1.4.0","version_check":"matches"}`, printed())
	install("v1.4.0", "v0.1.9")
	assert.Equal(t, `{"installed":true,"name":"deal","path":"PATH","version":"v1.4.0","version_check":"mismatch"}`, printed())
	install("", "")
	assert.Equal(t, `{"installed":true,"name":"deal","path":"PATH","version":"","version_check":"not checked: the plugin declares no core_version"}`, printed())
	CLIVersion = "0.1.0-dev"
	install("v1.4.0", "v0.2.0")
	assert.Equal(t, `{"installed":true,"name":"deal","path":"PATH","version":"v1.4.0","version_check":"not checked: development build 0.1.0-dev"}`, printed())
	writeLauncher(t, root, "capsulectl-deal", "#!/bin/sh\nexit 2\n", 0o755)
	assert.Equal(t, `{"installed":true,"name":"deal","refused":true}`, printed())
}
