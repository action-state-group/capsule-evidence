// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"os"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The error object's bytes: its members, their order, and which are left out.
func TestTheErrorObjectKeepsItsBytes(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.RulesChecker = ProfileRulesChecker{Command: []string{"/opt/rules-check"}, SHA256: BytesDigest(nil)}
	require.NoError(t, SaveProfile(p, false))

	pack := writePack(t, nil, func(map[string]string) {})
	_, err := invoke(t, "", "profile", "create", "--name", "one", "--type", "mysql", "--mysql-host", "localhost", "--mysql-database", "local", "--mysql-tls", "false", "--log-id", "log-a")
	require.NoError(t, err)
	_, err = invoke(t, "", "profile", "update", "--profile", "one", "--wording", pack)
	require.NoError(t, err)
	require.NoError(t, os.Remove(pack))
	lostPack := &cobra.Command{Use: "check"}
	lostPack.Flags().String("profile", "one", "")

	policy := &cobra.Command{Use: "check"}
	policy.Flags().String("profile", p.Name, "")
	for _, c := range []struct {
		name string
		cmd  *cobra.Command
		err  error
		want string
	}{
		{"a fault", nil, InputError("--x must be set"), `{"available_actions":[],"error":"--x must be set","error_class":"invalid_input","hold":true,"reason":"Something in the request was not right.","requirement":"input","retryable":false,"say":"I couldn't do that the way it was asked. I'll check whether any part of it was done before I try again.\nSomething in the request was not right.","spec_version":"capsule-cli-result/v1","voice":"error"}` + "\n"},
		{"evidence missing, with policy", policy, ErrPartial, `{"available_actions":[],"error":"verification incomplete","hold":true,"policy":{"name":"rules-check"},"reason":"Part of it could not be checked.","requirement":"partial","retryable":false,"say":"That step didn't finish. I'll check what happened before I try it again.\nPart of it could not be checked.","spec_version":"capsule-cli-result/v1","status":"INSUFFICIENT","voice":"error"}` + "\n"},
		{"a plugin's own exit has no error", &cobra.Command{Use: "deal"}, &PluginExit{Code: 2}, `{"available_actions":[],"error_class":"invalid_input","hold":true,"reason":"Something in the request was not right.","requirement":"input","retryable":false,"say":"I couldn't do that the way it was asked. I'll check whether any part of it was done before I try again.\nSomething in the request was not right.","spec_version":"capsule-cli-result/v1","voice":"error"}` + "\n"},
		{"an offered command", nil, HintActions(errStoreNotInitialized, "it has no log", actionStoreInit), `{"available_actions":[{"action":"store init"}],"error":"store is not initialized: it has no log","error_class":"not_set_up","hold":true,"reason":"Record keeping is not set up on this device yet.","requirement":"not_set_up","retryable":true,"say":"That step didn't finish. I'll check what happened before I try it again.\nRecord keeping is not set up on this device yet.","spec_version":"capsule-cli-result/v1","voice":"error"}` + "\n"},
		{"a pinned pack that is gone", lostPack, InputError("--x must be set"), `{"available_actions":[],"error":"--x must be set","error_class":"invalid_input","hold":true,"reason":"Something in the request was not right.","requirement":"input","retryable":false,"say":"I couldn't do that the way it was asked. I'll check whether any part of it was done before I try again.\nSomething in the request was not right.","spec_version":"capsule-cli-result/v1","voice":"error","wording":"built-in"}` + "\n"},
	} {
		var out bytes.Buffer
		require.NoError(t, encodePlain(&out, errorObject(c.cmd, c.err)))
		assert.Equal(t, c.want, out.String(), c.name)
	}
}
