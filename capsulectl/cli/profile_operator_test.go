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

// A jsonl profile whose log a plugin keeps carries the profile's operator in
// every record the plugin seals, the one party a record names. Such a profile
// is refused without one, at create and at update.

func createBook(t *testing.T, name string, extra ...string) error {
	t.Helper()
	args := append([]string{"profile", "create", "--name", name, "--type", "jsonl",
		"--jsonl-path", filepath.Join(t.TempDir(), "store"), "--namespace", "demo", "--log-id", "log-" + name, "--log", "ledger"}, extra...)
	_, err := invoke(t, "", args...)
	return err
}

func TestProfileCreateRefusesABookWithoutOperator(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing", nil},
		{"empty", []string{"--operator", ""}},
		{"whitespace", []string{"--operator", "   "}},
		{"zero-width-space", []string{"--operator", "\u200b"}},
		{"byte-order-mark", []string{"--operator", "\ufeff"}},
		{"invisible-mix", []string{"--operator", " \u200b\ufeff\u200d "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := createBook(t, "b-"+tc.name, tc.args...)
			require.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), "--operator is required for a profile whose log a plugin keeps")
			_, err = LoadProfile("b-" + tc.name)
			assert.Error(t, err, "a refused profile is not saved")
		})
	}
	require.NoError(t, createBook(t, "named", "--operator", "Example Operator"))
	p, err := LoadProfile("named")
	require.NoError(t, err)
	assert.Equal(t, "Example Operator", p.Operator)
}

func TestProfileUpdateRefusesBlankingABooksOperator(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, createBook(t, "book", "--operator", "Example Operator"))
	for _, blank := range []string{"", "  ", "\u200b", "\ufeff"} {
		_, err := invoke(t, "", "profile", "update", "--profile", "book", "--operator", blank)
		require.ErrorIs(t, err, ErrInput)
		assert.Contains(t, SafeError(err), "--operator is required for a profile whose log a plugin keeps")
	}
	// An update that leaves the operator alone keeps it.
	_, err := invoke(t, "", "profile", "update", "--profile", "book", "--clock-tolerance", "2m")
	require.NoError(t, err)
	p, err := LoadProfile("book")
	require.NoError(t, err)
	assert.Equal(t, "Example Operator", p.Operator)
	assert.Equal(t, "2m", p.ClockTolerance)

	// Turning an artifact-only jsonl profile into a plugin-kept log needs an operator too.
	_, err = invoke(t, "", "profile", "create", "--name", "artifacts", "--type", "jsonl",
		"--jsonl-path", filepath.Join(t.TempDir(), "store"), "--namespace", "demo", "--log-id", "")
	require.NoError(t, err)
	_, err = invoke(t, "", "profile", "update", "--profile", "artifacts", "--log-id", "now-a-book", "--log", "ledger")
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "--operator is required for a profile whose log a plugin keeps")
	_, err = invoke(t, "", "profile", "update", "--profile", "artifacts", "--log-id", "now-a-book", "--log", "ledger", "--operator", "Example Operator")
	require.NoError(t, err)
}

// Profiles that seal no record with the operator still need none: SQLite and
// MySQL profiles (deal and discover records name the profile, not an
// operator), and a jsonl profile without a log_id (artifacts only, no book).
func TestProfileCreateWithoutOperatorWhereNothingSealsIt(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, args := range [][]string{
		{"--name", "lite", "--type", "sqlite", "--sqlite-path", filepath.Join(t.TempDir(), "c.db"), "--log-id", "lite-log"},
		{"--name", "my", "--type", "mysql", "--mysql-host", "db.example", "--mysql-database", "capsules", "--log-id", "my-log"},
		{"--name", "art", "--type", "jsonl", "--jsonl-path", filepath.Join(t.TempDir(), "store"), "--namespace", "demo", "--log-id", ""},
	} {
		_, err := invoke(t, "", append([]string{"profile", "create"}, args...)...)
		require.NoError(t, err, strings.Join(args, " "))
	}
}

// --interactive asks for the operator once the answers make the profile one whose log a plugin keeps.
func TestProfileCreateInteractiveAsksABookForItsOperator(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	args := func(name string) []string {
		return []string{"profile", "create", "--interactive", "--name", name, "--type", "jsonl",
			"--jsonl-path", filepath.Join(t.TempDir(), "store"), "--namespace", "demo", "--log", "ledger"}
	}
	_, err := invoke(t, "asked-log\nExample Operator\n", args("asked")...)
	require.NoError(t, err)
	p, err := LoadProfile("asked")
	require.NoError(t, err)
	assert.Equal(t, "asked-log", p.LogID)
	assert.Equal(t, "Example Operator", p.Operator)

	for i, answer := range []string{"", "\u200b", "\ufeff"} {
		_, err = invoke(t, "blank-log\n"+answer+"\n", args(fmt.Sprintf("blank%d", i))...)
		// The question is asked again; with no further answer, nothing is saved.
		require.ErrorIs(t, err, ErrInput, "answer %q", answer)
		assert.Contains(t, SafeError(err), "requires input")
	}
}

// The operator is stored the same way whether it came from --operator or
// --interactive, for every profile type: without leading or trailing
// whitespace or invisible format characters. What is inside is kept.
func TestProfileOperatorIsStoredTrimmed(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for i, tc := range []struct{ given, stored string }{
		{"  alice  ", "alice"},
		{"\ufeffalice\u200b", "alice"},
		{"\t Anna Lee \n", "Anna Lee"},
		{"ali\u200bce", "ali\u200bce"},
	} {
		name := fmt.Sprintf("trim%d", i)
		require.NoError(t, createBook(t, name, "--operator", tc.given))
		p, err := LoadProfile(name)
		require.NoError(t, err)
		assert.Equal(t, tc.stored, p.Operator, "--operator %q", tc.given)
	}

	_, err := invoke(t, "asked-log\n  Example Operator \u200b\n", "profile", "create", "--interactive", "--name", "asked",
		"--type", "jsonl", "--jsonl-path", filepath.Join(t.TempDir(), "store"), "--namespace", "demo", "--log", "ledger")
	require.NoError(t, err)
	p, err := LoadProfile("asked")
	require.NoError(t, err)
	assert.Equal(t, "Example Operator", p.Operator, "--interactive stores the same trimmed value")

	_, err = invoke(t, "", "profile", "update", "--profile", "asked", "--operator", " bob ")
	require.NoError(t, err)
	p, err = LoadProfile("asked")
	require.NoError(t, err)
	assert.Equal(t, "bob", p.Operator, "update stores it trimmed")

	_, err = invoke(t, "", "profile", "create", "--name", "lite", "--type", "sqlite",
		"--sqlite-path", filepath.Join(t.TempDir(), "c.db"), "--log-id", "lite-log", "--operator", " alice ")
	require.NoError(t, err)
	p, err = LoadProfile("lite")
	require.NoError(t, err)
	assert.Equal(t, "alice", p.Operator, "a profile that is not a book stores it trimmed too")
}
