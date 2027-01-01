// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A newcomer's interactive profile is a local directory: no database is asked
// for, and a log ID brings the question of who keeps the log (#1471).
func TestInteractiveProfileDefaultsToALocalDirectory(t *testing.T) {
	for name, tc := range map[string]struct{ answers, logID, log string }{
		"no log":    {"me\nSTORE\n\n\n", "", ""},
		"plain log": {"me\nSTORE\nmy-log\ncll\n\n", "my-log", "cll"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			store := filepath.Join(t.TempDir(), "store")
			args := []string{"profile", "create", "--interactive"}
			out, err := invoke(t, strings.Replace(tc.answers, "STORE", store, 1), args...)
			require.NoError(t, err, out)
			assert.NotContains(t, out, "MySQL")
			p, err := LoadProfile("me")
			require.NoError(t, err)
			assert.Equal(t, "jsonl", p.Type)
			assert.Equal(t, store, p.Connection.Database)
			assert.Equal(t, tc.logID, p.LogID)
			assert.Equal(t, tc.log, p.Log)
		})
	}
}

// A MySQL flag, or no --interactive, leaves the type MySQL as before.
func TestMySQLStaysTheTypeWhenItIsMeant(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out, err := invoke(t, "me\n", "profile", "create", "--interactive", "--mysql-database", "d")
	require.Error(t, err)
	assert.Contains(t, out, "MySQL host: ")
	_, err = invoke(t, "", "profile", "create", "--name", "me", "--mysql-host", "h", "--mysql-database", "d", "--namespace", "demo")
	require.NoError(t, err)
	p, err := LoadProfile("me")
	require.NoError(t, err)
	assert.Equal(t, "mysql", p.Type)
}

// Ctrl-C cancels the command's context; a prompt waiting for a line ends.
func TestAPromptEndsWhenTheCommandIsInterrupted(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	in, keepOpen := io.Pipe()
	defer keepOpen.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	args := []string{"profile", "create", "--interactive"}
	c := NewCommandFor(args)
	var out bytes.Buffer
	c.SetIn(in)
	c.SetOut(&out)
	c.SetErr(&out)
	c.SetArgs(args)
	done := make(chan error, 1)
	go func() { done <- c.ExecuteContext(ctx) }()
	select {
	case err := <-done:
		assert.ErrorContains(t, err, "was interrupted before its questions were answered")
	case <-time.After(10 * time.Second):
		t.Fatal("the prompt did not end")
	}
}

func createCommand(t *testing.T) *cobra.Command {
	t.Helper()
	c, _, err := NewCommandFor(nil).Find([]string{"profile", "create"})
	require.NoError(t, err)
	return c
}

// The help names exactly the types the flag takes, and says what every flag
// sets.
func TestProfileCreateHelp(t *testing.T) {
	c := createCommand(t)
	usage := c.Flags().Lookup("type").Usage
	listed := usage[strings.Index(usage, ": ")+2 : strings.Index(usage, " (jsonl")]
	assert.Equal(t, profileTypes, strings.Split(listed, ", "))
	for _, kind := range profileTypes {
		err := Profile{Name: "x", Type: kind, Namespace: "n"}.validate()
		if err != nil {
			assert.NotContains(t, err.Error(), "profile needs a valid name", kind)
		}
	}
	assert.ErrorContains(t, Profile{Name: "x", Type: "remote", Namespace: "n"}.validate(), "profile needs a valid name")
	assert.NotContains(t, c.Flags().FlagUsages(), "Profile setting")
	assert.Contains(t, usage, "Unset: mysql, or jsonl with --interactive")
	update, _, err := NewCommandFor(nil).Find([]string{"profile", "update"})
	require.NoError(t, err)
	assert.Equal(t, profileTypeUsage, update.Flags().Lookup("type").Usage)
	for name := range profileFieldUsage {
		assert.NotNil(t, c.Flags().Lookup(name), name)
	}
	assert.NotEmpty(t, c.Long)
}

// The example in the help is the README's first record, command for command.
// Its one comment is the README's sentence about the seed files.
func TestTheHelpExampleIsTheReadmeBlocks(t *testing.T) {
	readme, err := os.ReadFile("../README.md")
	require.NoError(t, err)
	var example []string
	for _, line := range strings.Split(profileCreateExample, "\n") {
		if s := strings.TrimSpace(line); s != "" && !strings.HasPrefix(s, "#") {
			example = append(example, s)
		}
	}
	at := 0
	for _, line := range example {
		i := strings.Index(string(readme)[at:], line)
		require.GreaterOrEqual(t, i, 0, "the README lacks, in order: %s", line)
		at += i
	}
}

// The guided set-up ends in a profile that records, and what it records
// verifies, for each log the core keeps; a wrong answer costs its question
// only.
func TestGuidedSetUpRecordsAndVerifies(t *testing.T) {
	for kind, answers := range map[string]string{
		"cll":   "bad name!\nme\nstore\nBAD ID\nmy-log\nnot a plugin!\ncll\n/no/such.seed\n\n",
		"store": "me\nstore\nmy-log\nstore\n\nMy Org\n\n",
	} {
		t.Run(kind, func(t *testing.T) {
			config, dir := t.TempDir(), t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", config)
			t.Chdir(dir)
			out, err := invoke(t, answers, "profile", "create", "--interactive")
			require.NoError(t, err, out)
			assert.Contains(t, out, "Keep the .seed files private: whoever has them can sign as you.")
			p, err := LoadProfile("me")
			require.NoError(t, err)
			assert.True(t, filepath.IsAbs(p.Connection.Database), p.Connection.Database)
			for _, secret := range []Secret{p.Signing, p.Checkpoint.Signing} {
				info, err := os.Stat(secret.File)
				require.NoError(t, err)
				assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
				seed, err := os.ReadFile(secret.File)
				require.NoError(t, err)
				assert.NotContains(t, out, string(seed))
			}
			assert.NotEqual(t, p.Signing.File, p.Checkpoint.Signing.File)

			run := func(args ...string) string {
				out, err := invoke(t, "", args...)
				require.NoError(t, err, "%v: %s", args, out)
				return out
			}
			run("store", "init", "--profile", "me")
			require.NoError(t, os.WriteFile("seal.json", []byte(`{"spec_version":"capsule-seal-request/v1","capsule":{"ActionID":"first-action","ActionType":"fyi","Operator":"My Org","Developer":"my-agent","Timestamp":"2026-01-02T03:04:05Z"},"payload":{"note":"hello"}}`), 0o600))
			var published struct {
				ID string `json:"capsule_id"`
			}
			require.NoError(t, json.Unmarshal([]byte(run("publish", "--profile", "me", "--request", "seal.json")), &published))
			run("cll", "checkpoint", "create", "--profile", "me")
			run("bundle", "--profile", "me", "--root", published.ID, "--out", "bundle.json")
			assert.Contains(t, run("verify", "--bundle", "bundle.json"), "unchanged since it was locked")
		})
	}
}

// An existing key is used as it is; a second profile never overwrites a seed
// file.
func TestGuidedKeysUseAGivenFileAndOverwriteNothing(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	own := filepath.Join(t.TempDir(), "own.seed")
	_, err := invoke(t, "", "key", "generate", "-o", own)
	require.NoError(t, err)
	out, err := invoke(t, "me\n"+t.TempDir()+"\n\n"+own+"\n", "profile", "create", "--interactive")
	require.NoError(t, err, out)
	p, err := LoadProfile("me")
	require.NoError(t, err)
	assert.Equal(t, own, p.Signing.File)
	assert.Len(t, p.TrustedKeys, 1)
	assert.NotContains(t, out, "New keys")

	dir, err := ProfilesDir()
	require.NoError(t, err)
	left := filepath.Join(dir, "two.signing.seed")
	require.NoError(t, os.WriteFile(left, []byte("keep"), 0o600))
	out, err = invoke(t, "me\ntwo\n"+t.TempDir()+"\n\n\n", "profile", "create", "--interactive")
	require.NoError(t, err, out)
	assert.Contains(t, out, "already exists")
	p, err = LoadProfile("two")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dir, "two.signing-2.seed"), p.Signing.File)
	kept, err := os.ReadFile(left)
	require.NoError(t, err)
	assert.Equal(t, "keep", string(kept))
}

// A SQLite set-up records too; the other types say what they cannot do or
// still lack before they are saved.
func TestGuidedSetUpOfTheOtherTypes(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := t.TempDir()
	t.Chdir(dir)
	out, err := invoke(t, "lite\n\nrecords.db\nmy-log\n\n", "profile", "create", "--interactive", "--type", "sqlite")
	require.NoError(t, err, out)
	out, err = invoke(t, "", "store", "init", "--profile", "lite")
	require.NoError(t, err, out)
	require.NoError(t, os.WriteFile("seal.json", []byte(`{"spec_version":"capsule-seal-request/v1","capsule":{"ActionID":"first-action","ActionType":"fyi","Operator":"My Org","Developer":"my-agent","Timestamp":"2026-01-02T03:04:05Z"},"payload":{"note":"hello"}}`), 0o600))
	out, err = invoke(t, "", "publish", "--profile", "lite", "--request", "seal.json")
	require.NoError(t, err, out)
	var published struct {
		ID string `json:"capsule_id"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &published))
	for _, args := range [][]string{
		{"cll", "checkpoint", "create", "--profile", "lite"},
		{"bundle", "--profile", "lite", "--root", published.ID, "--out", "bundle.json"},
		{"verify", "--bundle", "bundle.json"},
	} {
		out, err = invoke(t, "", args...)
		require.NoError(t, err, "%v: %s", args, out)
	}
	assert.Contains(t, out, "unchanged since it was locked")

	out, err = invoke(t, "books\n"+t.TempDir()+"\n", "profile", "create", "--interactive", "--type", LedgerProfileType)
	require.NoError(t, err, out)
	assert.Contains(t, out, "A ledger profile only reads: it records nothing.")

	out, err = invoke(t, "my\nlocalhost\nrecords\nmy-log\nroot\n\n", "profile", "create", "--interactive", "--type", "mysql")
	require.NoError(t, err, out)
	assert.Contains(t, out, "No MySQL password is set")

	out, err = invoke(t, "far\nnot a url\nhttp://127.0.0.1:8080\nshort\n"+strings.Repeat("a", 64)+"\n\n", "profile", "create", "--interactive", "--type", RemoteProfileType)
	require.NoError(t, err, out)
	assert.Contains(t, out, "it records nothing")
	assert.Contains(t, out, "64 lowercase hex")
}

// Without a log ID the set-up says the profile cannot publish.
func TestGuidedSetUpWithoutALogSaysSo(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out, err := invoke(t, "bare\n"+t.TempDir()+"\n\n\n", "profile", "create", "--interactive")
	require.NoError(t, err, out)
	assert.Contains(t, out, "cannot publish. To publish")
}

// A plugin named as the log's owner must be installed, and the set-up says it
// cannot tell whether that plugin keeps logs.
func TestGuidedSetUpWithAPluginLog(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	writeLauncher(t, pluginRoot(t), "capsulectl-gate", strings.Replace(fakePlugin, `"name":"guard"`, `"name":"gate"`, 1), 0o755)
	out, err := invoke(t, "plug\n"+t.TempDir()+"\nmy-log\nabsent\ngate\nMy Org\n", "profile", "create", "--interactive")
	require.NoError(t, err, out)
	assert.Contains(t, out, "no plugin absent is installed")
	assert.Contains(t, out, "cannot tell whether the gate plugin keeps logs")
	assert.NotContains(t, out, "Signing key file")
}

// A key given by flag is trusted when no list is given; a list that leaves it
// out is refused before the first question.
func TestGuidedSetUpWithKeysGivenByFlag(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	own := filepath.Join(t.TempDir(), "own.seed")
	_, err := invoke(t, "", "key", "generate", "-o", own)
	require.NoError(t, err)
	for _, flag := range []struct{ key, trust string }{
		{"--signing-key-file", "--trusted-key"},
		{"--checkpoint-signing-key-file", "--checkpoint-trusted-key"},
	} {
		out, err := invoke(t, "me\n", "profile", "create", "--interactive", flag.key, own, flag.trust, strings.Repeat("a", 64))
		require.ErrorIs(t, err, ErrInput)
		assert.NotContains(t, out, "Name: ")
		assert.Contains(t, SafeError(err), flag.trust+" does not list")
		_, err = LoadProfile("me")
		require.Error(t, err)
	}
	out, err := invoke(t, "me\n"+t.TempDir()+"\nmy-log\ncll\n", "profile", "create", "--interactive", "--signing-key-file", own, "--checkpoint-signing-key-file", own)
	require.NoError(t, err, out)
	p, err := LoadProfile("me")
	require.NoError(t, err)
	assert.Len(t, p.TrustedKeys, 1)
	assert.Len(t, p.Checkpoint.TrustedKeys, 1)
}

// An answer the next command could not use is asked again, and a trust list
// given by flag is kept as it is.
func TestGuidedSetUpAsksAgain(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	own := filepath.Join(dir, "own.seed")
	out, err := invoke(t, "", "key", "generate", "-o", own)
	require.NoError(t, err)
	var key struct {
		Public string `json:"public_key"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &key))

	out, err = invoke(t, "me\n"+file+"/under\n"+filepath.Join(dir, "store")+"\n\n\n"+own+"\n",
		"profile", "create", "--interactive", "--trusted-key", strings.ToUpper(key.Public))
	require.NoError(t, err, out)
	assert.Contains(t, out, "cannot be a directory")
	assert.Contains(t, out, "new keys would not be on your --trusted-key list")
	p, err := LoadProfile("me")
	require.NoError(t, err)
	assert.Equal(t, []string{strings.ToUpper(key.Public)}, p.TrustedKeys)

	out, err = invoke(t, "lite\n"+dir+"\n"+filepath.Join(dir, "absent", "r.db")+"\n"+filepath.Join(dir, "r.db")+"\n\n\n", "profile", "create", "--interactive", "--type", "sqlite")
	require.NoError(t, err, out)
	assert.Contains(t, out, "cannot be a database file")
	assert.Contains(t, out, "does not exist: make it first")

	out, err = invoke(t, "books\nmysql://db.example/books\n"+t.TempDir()+"\n", "profile", "create", "--interactive", "--type", LedgerProfileType)
	require.NoError(t, err, out)
	assert.Contains(t, out, "a server ledger needs its password")
}

// A name already taken is refused before anything is asked or made, and a
// checkpoint list matters only where a checkpoint key would be made.
func TestGuidedSetUpRefusesEarly(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out, err := invoke(t, "me\n"+t.TempDir()+"\n\n\n", "profile", "create", "--interactive", "--checkpoint-trusted-key", strings.Repeat("a", 64))
	require.NoError(t, err, out)
	out, err = invoke(t, "", "profile", "create", "--interactive", "--name", "me")
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "already exists")
	assert.NotContains(t, out, "Directory")
	dir, err := ProfilesDir()
	require.NoError(t, err)
	seeds, err := filepath.Glob(filepath.Join(dir, "*.seed"))
	require.NoError(t, err)
	assert.Len(t, seeds, 1)
}

// A save that finds another profile under its name takes its own new keys
// back.
func TestSaveWithKeysTakesBackKeysAnotherProfileDoesNotName(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out, err := invoke(t, "me\n"+t.TempDir()+"\n\n\n", "profile", "create", "--interactive")
	require.NoError(t, err, out)
	p, err := LoadProfile("me")
	require.NoError(t, err)
	late := filepath.Join(t.TempDir(), "me.signing-2.seed")
	p.Signing = Secret{File: late}
	require.Error(t, saveWithKeys(p, false, []newKey{{late, make([]byte, 32)}}))
	assert.NoFileExists(t, late)
}

// A checkpoint list given without its key is never written over, on any type.
func TestGuidedSetUpNeverReplacesACheckpointList(t *testing.T) {
	listed := strings.Repeat("a", 64)
	for name, args := range map[string][]string{
		"sqlite": {"--type", "sqlite", "--sqlite-path", "r.db", "--log-id", "my-log"},
		"mysql":  {"--type", "mysql", "--mysql-host", "h", "--mysql-database", "d", "--log-id", "my-log"},
		"cll":    {"--type", "jsonl", "--jsonl-path", "store", "--log-id", "my-log", "--log", "cll"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			t.Chdir(t.TempDir())
			_, err := invoke(t, "me\nroot\n\n", append([]string{"profile", "create", "--interactive", "--checkpoint-trusted-key", listed}, args...)...)
			require.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), "--checkpoint-signing-key-file")
			_, err = LoadProfile("me")
			require.Error(t, err)
		})
	}
}

// A plugin named by flag makes no checkpoint key, so its list stands.
func TestGuidedSetUpOfAPluginNamedByFlagKeepsItsList(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	listed := strings.Repeat("a", 64)
	out, err := invoke(t, "me\n"+t.TempDir()+"\nmy-log\nMy Org\n", "profile", "create", "--interactive", "--log", "ledger", "--checkpoint-trusted-key", listed)
	require.NoError(t, err, out)
	p, err := LoadProfile("me")
	require.NoError(t, err)
	assert.Equal(t, []string{listed}, p.Checkpoint.TrustedKeys)
}

// Following only what the set-up prints reaches a record that verifies, for
// each log kind, in bash and in zsh (capsule-evidence#1480).
func TestTheGuidedSetUpsNextStepsVerify(t *testing.T) {
	bin := buildCapsulectl(t)
	for kind, answers := range map[string]string{
		"cll":   "me\nstore\nmy-log\ncll\n\n",
		"store": "me\nstore\nmy-log\nstore\nO'Brien $HOME `x`\n\n",
	} {
		for _, shell := range []string{"bash", "zsh"} {
			t.Run(kind+" "+shell, func(t *testing.T) {
				path, err := exec.LookPath(shell)
				if err != nil {
					t.Skip(shell + " is not installed")
				}
				env := append(os.Environ(), "XDG_CONFIG_HOME="+t.TempDir(), "PATH="+filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
				dir := t.TempDir()
				create := exec.Command(bin, "profile", "create", "--interactive")
				create.Dir, create.Env, create.Stdin = dir, env, strings.NewReader(answers)
				var printed bytes.Buffer
				create.Stderr = &printed
				require.NoError(t, create.Run(), printed.String())
				_, next, found := strings.Cut(printed.String(), "Next, paste these lines to make a first record and verify it. They add one test record to your log:\n\n")
				require.True(t, found, printed.String())
				assert.NotContains(t, "\n"+next, "\n#")
				run := exec.Command(path, "-c", next)
				run.Dir, run.Env = dir, env
				out, err := run.CombinedOutput()
				require.NoError(t, err, "%s\n%s", next, out)
				assert.Contains(t, string(out), "unchanged since it was locked")

				// A publish that prints an id and then fails stops the lines,
				// and nothing of the person's is written over.
				keep := filepath.Join(dir, "seal.json")
				require.NoError(t, os.WriteFile(keep, []byte("keep"), 0o600))
				fake := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(fake, "capsulectl"), []byte("#!/bin/sh\necho \"ran $1 $2\" >&2\n[ \"$1\" = publish ] && { echo '{\"capsule_id\":\"ab12\"}'; exit 1; }\nexit 0\n"), 0o755))
				again := exec.Command(path, "-c", strings.ReplaceAll(next, shellWord(bin)+" ", "capsulectl "))
				again.Dir, again.Env = dir, append(env, "PATH="+fake+string(os.PathListSeparator)+os.Getenv("PATH"))
				out, err = again.CombinedOutput()
				require.Error(t, err, string(out))
				assert.Contains(t, string(out), "ran publish")
				for _, after := range []string{"ran cll", "ran bundle", "ran verify"} {
					assert.NotContains(t, string(out), after)
				}
				kept, err := os.ReadFile(keep)
				require.NoError(t, err)
				assert.Equal(t, "keep", string(kept))
			})
		}
	}
}

// publish says what it needs, and the help example pastes without an error
// line.
func TestPublishTellsAFirstTimeUserWhatItNeeds(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	assert.NotContains(t, profileCreateExample, "# ")
	help, err := invoke(t, "", "publish", "--help")
	require.NoError(t, err)
	for _, want := range []string{"store init", "capsule-seal-request/v1", "profile create --help"} {
		assert.Contains(t, help, want)
	}
	newJSONLProfile(t, "p")
	_, err = invoke(t, "", "publish", "--profile", "p")
	require.ErrorIs(t, err, ErrInput)
	for _, want := range []string{"--request", "store init --profile p", "profile create --help"} {
		assert.Contains(t, SafeError(err), want)
	}
}

// A read-only profile gets no lines that would fail.
func TestAReadOnlyGuidedProfileHasNoNextSteps(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out, err := invoke(t, "me\n"+t.TempDir()+"\nmy-log\ncll\n\n", "profile", "create", "--interactive", "--read-only")
	require.NoError(t, err, out)
	assert.Contains(t, out, "A read-only profile records nothing.")
	assert.NotContains(t, out, "Next, paste")
}
