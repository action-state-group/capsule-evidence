// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// servedCard is a served standard_history answer for one token: the file
// `verify --history` reads, the key to trust, and the card octets the core
// hands a checker.
type servedCard struct {
	token, file, holder string
	octets              []byte
}

func servedCardFor(t *testing.T, token, vectors, caseID string) servedCard {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "standard-history-v0", vectors))
	require.NoError(t, err)
	var file struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs struct {
				Card json.RawMessage `json:"card"`
			} `json:"inputs"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	for _, tc := range file.Cases {
		if tc.ID != caseID {
			continue
		}
		var head struct {
			Anchor string `json:"anchor"`
		}
		require.NoError(t, json.Unmarshal(tc.Inputs.Card, &head))
		seed := sha256.Sum256([]byte("capsule-cli history checker test key"))
		key := ed25519.NewKeyFromSeed(seed[:])
		octets, err := evidencerequest.EncodeJCS(mustDecode(t, tc.Inputs.Card))
		require.NoError(t, err)
		// The artifact is carried indented, not canonical, so a core that
		// re-encoded the card on its way to the checker would change it.
		var indented bytes.Buffer
		require.NoError(t, json.Indent(&indented, tc.Inputs.Card, "", "  "))
		require.NotEqual(t, octets, indented.Bytes())
		return servedCard{token: token, holder: hex.EncodeToString(key.Public().(ed25519.PublicKey)), octets: indented.Bytes(),
			file: writeHistory(t, signedAnswerCarrying(t, key, token, token, indented.Bytes(), head.Anchor))}
	}
	t.Fatalf("no case %s in %s", caseID, vectors)
	return servedCard{}
}

var servedCases = map[string]func(*testing.T) servedCard{
	"standard_history/1": func(t *testing.T) servedCard {
		return servedCardFor(t, "standard_history/1", "vectors.json", "person-3-months")
	},
	"standard_history/3": func(t *testing.T) servedCard {
		return servedCardFor(t, "standard_history/3", "vectors-3.json", "outcomes-from-rows")
	},
	"standard_history/4": func(t *testing.T) servedCard {
		return servedCardFor(t, "standard_history/4", "vectors-4.json", "no-witness-time-card-only")
	},
	"standard_history/5": func(t *testing.T) servedCard {
		return servedCardFor(t, "standard_history/5", "vectors-5.json", "shop-purchases-card-only")
	},
	"standard_history/6": func(t *testing.T) servedCard {
		return servedCardFor(t, "standard_history/6", "vectors-5.json", "shop-purchases-card-only")
	},
}

// builtinRoot makes a fresh directory the built-in plugin root for the test.
func builtinRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o755))
	trustPresentationsIn(t, root)
	return root
}

// checkerAnswer is a checker's answer as text.
func checkerAnswer(decision string, props map[string]string) string {
	if props == nil {
		props = map[string]string{}
	}
	raw, _ := json.Marshal(map[string]any{"schema": historyCheckerSchema, "decision": decision, "properties": props})
	return string(raw)
}

// checkerPlugin writes capsulectl-<name> whose handshake declares declared
// (any JSON) and whose history-check runs action after saving what it read on
// stdin and its argument to capture.
func checkerPlugin(t *testing.T, root, name string, declared any, capture, action string) string {
	t.Helper()
	member := ""
	if declared != nil {
		raw, err := json.Marshal(declared)
		require.NoError(t, err)
		member = `,"history_checkers":` + string(raw)
	}
	meta := `{"name":"` + name + `","vendor":"Example","version":"1.0.0","plugin_api":"` + PluginAPI + `"` + member + `}`
	body := "#!/bin/sh\nif [ \"$1\" = cli-plugin-metadata ]; then cat <<'JSON'\n" + meta + "\nJSON\nexit 0; fi\n" +
		"if [ \"$1\" = history-check ]; then\n  cat > '" + capture + "'.stdin\n  echo \"$2\" > '" + capture + "'.token\n" + action + "\nfi\nexit 1\n"
	return writeLauncher(t, root, "capsulectl-"+name, body, 0o755)
}

func declares(tokens ...string) []map[string]string {
	var out []map[string]string
	for _, tok := range tokens {
		out = append(out, map[string]string{"token": tok})
	}
	return out
}

func answerWith(text string) string { return "cat <<'JSON'\n" + text + "\nJSON\nexit 0" }

func verifyServed(t *testing.T, s servedCard) (map[string]any, error) {
	t.Helper()
	out, err := invoke(t, "", "verify", "--history", s.file, "--holder-key", s.holder)
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)
	return got, err
}

func cardFindings(got map[string]any) string { return strings.Join(cardStrings(got["findings"]), "; ") }

func cardStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// A declared checker's accept passes the card for each routed token; the core
// hands it the card's bytes exactly and prints its property rows as given.
func TestHistoryCheckerAcceptPassesEachRoutedToken(t *testing.T) {
	for token, build := range servedCases {
		t.Run(token, func(t *testing.T) {
			s := build(t)
			root := builtinRoot(t)
			capture := filepath.Join(t.TempDir(), "seen")
			checkerPlugin(t, root, "cards", declares(token), capture,
				answerWith(checkerAnswer(HistoryCheckAccept, map[string]string{"made_up_row": "PASS", "other_row": "NOT_CHECKED"})))
			got, err := verifyServed(t, s)
			require.NoError(t, err, got)
			assert.Equal(t, "ACCEPTED", got["verdict"])
			assert.Equal(t, map[string]any{"made_up_row": "PASS", "other_row": "NOT_CHECKED"}, got["history_properties"])
			seen, err := os.ReadFile(capture + ".stdin")
			require.NoError(t, err)
			assert.Equal(t, string(s.octets), string(seen), "the checker reads the card's bytes exactly")
			tok, _ := os.ReadFile(capture + ".token")
			assert.Equal(t, token+"\n", string(tok))
		})
	}
}

// Only an accept passes: refuse is not accepted with a finding, and not_checked
// is not accepted with nothing failed (exit 3).
func TestHistoryCheckerRefuseAndNotChecked(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	root := builtinRoot(t)
	capture := filepath.Join(t.TempDir(), "seen")

	checkerPlugin(t, root, "cards", declares(s.token), capture, answerWith(checkerAnswer(HistoryCheckRefuse, map[string]string{"row": "FAIL"})))
	got, err := verifyServed(t, s)
	assert.ErrorIs(t, err, ErrHistoryNotAccepted)
	assert.NotErrorIs(t, err, ErrPartial)
	assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	assert.Equal(t, map[string]any{"row": "FAIL"}, got["history_properties"])

	checkerPlugin(t, root, "cards", declares(s.token), capture, answerWith(checkerAnswer(HistoryCheckNotChecked, map[string]string{"row": "NOT_CHECKED"})))
	got, err = verifyServed(t, s)
	assert.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	assert.Equal(t, "the standard_history/1 card was not checked", cardFindings(got))
}

// A checker that cannot answer, or answers outside the contract, leaves the
// card not checked, never accepted and never handed to the built-in check.
func TestHistoryCheckerThatFailsLeavesTheCardNotChecked(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	accept := checkerAnswer(HistoryCheckAccept, map[string]string{})
	huge := "echo '" + accept + "'; head -c 1100000 /dev/zero | tr '\\0' ' '; exit 0"
	for name, action := range map[string]string{
		"crash":                    "exit 3",
		"no output":                "exit 0",
		"not json":                 answerWith("accept"),
		"wrong schema":             answerWith(strings.Replace(accept, historyCheckerSchema, "check-plugin-result/v0", 1)),
		"unknown decision":         answerWith(checkerAnswer("allow", map[string]string{})),
		"extra member":             answerWith(strings.Replace(accept, `"schema"`, `"extra":1,"schema"`, 1)),
		"repeated member":          answerWith(strings.Replace(accept, `"schema"`, `"schema":"x","schema"`, 1)),
		"two values":               answerWith(accept + "\n" + accept),
		"properties not an object": answerWith(`{"schema":"` + historyCheckerSchema + `","decision":"accept","properties":null}`),
		"property not string":      answerWith(`{"schema":"` + historyCheckerSchema + `","decision":"accept","properties":{"a":1}}`),
		"property null":            answerWith(`{"schema":"` + historyCheckerSchema + `","decision":"accept","properties":{"row":null}}`),
		"property lone surrogate":  answerWith(`{"schema":"` + historyCheckerSchema + `","decision":"accept","properties":{"row":"\ud800"}}`),
		"over one MiB":             huge,
		"exits after accepting":    answerWith(accept)[:len(answerWith(accept))-len("exit 0")] + "exit 5",
	} {
		t.Run(name, func(t *testing.T) {
			root := builtinRoot(t)
			checkerPlugin(t, root, "cards", declares(s.token), filepath.Join(t.TempDir(), "seen"), action)
			got, err := verifyServed(t, s)
			assert.ErrorIs(t, err, ErrPartial)
			assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
			assert.Equal(t, "the standard_history/1 card was not checked", cardFindings(got))
			assert.NotContains(t, got, "history_properties")
		})
	}
}

// A checker that hangs is killed at the timeout, with its children, even when
// a child keeps the pipes open; the card is not checked.
func TestHistoryCheckerThatHangsIsKilled(t *testing.T) {
	old := historyCheckerTimeout
	// Long enough for the script to record its child under load: a kill before
	// that leaves no pid to check.
	historyCheckerTimeout = 5 * time.Second
	t.Cleanup(func() { historyCheckerTimeout = old })
	s := servedCases["standard_history/1"](t)
	root := builtinRoot(t)
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	checkerPlugin(t, root, "cards", declares(s.token), filepath.Join(t.TempDir(), "seen"), "sleep 30 &\necho $! > '"+pidFile+"'\nsleep 30")
	got, err := verifyServed(t, s)
	assert.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	raw, rerr := os.ReadFile(pidFile)
	require.NoError(t, rerr)
	pid, perr := strconv.Atoi(strings.TrimSpace(string(raw)))
	require.NoError(t, perr)
	assert.Eventually(t, func() bool { return syscall.Kill(pid, 0) != nil }, 3*time.Second, 50*time.Millisecond, "the checker's child outlived the timeout")
}

// The checker, not the core, decides: it may accept a card the built-in check
// refuses, and refuse one the built-in check accepts.
func TestHistoryCheckerDecidesInsteadOfTheBuiltInCheck(t *testing.T) {
	good := servedCases["standard_history/1"](t)
	bad := servedCardFor(t, "standard_history/1", "vectors.json", "count-without-denominator")
	root := builtinRoot(t)
	checkerPlugin(t, root, "cards", declares(good.token), filepath.Join(t.TempDir(), "seen"), answerWith(checkerAnswer(HistoryCheckAccept, nil)))
	got, err := verifyServed(t, bad)
	require.NoError(t, err, got)
	assert.Equal(t, "ACCEPTED", got["verdict"])
	checkerPlugin(t, root, "cards", declares(good.token), filepath.Join(t.TempDir(), "seen"), answerWith(checkerAnswer(HistoryCheckRefuse, nil)))
	_, err = verifyServed(t, good)
	assert.ErrorIs(t, err, ErrHistoryNotAccepted)
}

// With no plugin declaring the token, the card is not checked: exit 3,
// naming only the token, never accepted. Another token's declaration does
// not touch it.
func TestHistoryCheckerNoDeclarationLeavesTheCardNotChecked(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	root := builtinRoot(t)
	got, err := verifyServed(t, s)
	assert.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	assert.Equal(t, "the standard_history/1 card was not checked", cardFindings(got))
	// Another token's declaration does not touch this one.
	checkerPlugin(t, root, "cards", declares("standard_history/3"), filepath.Join(t.TempDir(), "seen"), "exit 0")
	got, err = verifyServed(t, s)
	assert.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	assert.Equal(t, "the standard_history/1 card was not checked", cardFindings(got))
}

// A token two launchers declare is a load error for that token only: its card
// is not checked, not accepted by either, and another token still checks.
func TestHistoryCheckerTwoLaunchersDeclaringOneTokenIsAConflict(t *testing.T) {
	s1, s3 := servedCases["standard_history/1"](t), servedCases["standard_history/3"](t)
	root := builtinRoot(t)
	accept := answerWith(checkerAnswer(HistoryCheckAccept, map[string]string{"checker_row": "PASS"}))
	checkerPlugin(t, root, "one", declares(s1.token, s3.token), filepath.Join(t.TempDir(), "a"), accept)
	checkerPlugin(t, root, "two", declares(s1.token), filepath.Join(t.TempDir(), "b"), accept)
	got, err := verifyServed(t, s1)
	assert.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	got, err = verifyServed(t, s3)
	require.NoError(t, err, got)
	assert.Equal(t, "ACCEPTED", got["verdict"])
	assert.Contains(t, got["history_properties"], "checker_row", "the /3 checker decided")
}

// One launcher seen twice (a root linked to another) is not a conflict, and a
// launcher whose name another root also holds is: the shadowed one is read too.
func TestHistoryCheckerSameLauncherTwiceAndSameNameInTwoRoots(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	root := builtinRoot(t)
	accept := answerWith(checkerAnswer(HistoryCheckAccept, nil))
	checkerPlugin(t, root, "cards", declares(s.token), filepath.Join(t.TempDir(), "a"), accept)
	checkerPlugin(t, root, "cards", declares(s.token), filepath.Join(t.TempDir(), "a"), answerWith(checkerAnswer(HistoryCheckAccept, map[string]string{"checker_row": "PASS"})))
	link := filepath.Join(t.TempDir(), "linked")
	require.NoError(t, os.Symlink(root, link))
	PresentationRoots = func() []string { return []string{root, link} }
	got, err := verifyServed(t, s)
	require.NoError(t, err, got)
	assert.Equal(t, "ACCEPTED", got["verdict"])
	assert.Equal(t, map[string]any{"checker_row": "PASS"}, got["history_properties"], "the checker decided, not the built-in check")

	other := t.TempDir()
	require.NoError(t, os.Chmod(other, 0o755))
	checkerPlugin(t, other, "cards", declares(s.token), filepath.Join(t.TempDir(), "b"), answerWith(checkerAnswer(HistoryCheckRefuse, nil)))
	PresentationRoots = func() []string { return []string{root, other} }
	got, err = verifyServed(t, s)
	assert.ErrorIs(t, err, ErrPartial, got)
}

// A checker declared only where CAPSULECTL_PLUGIN_ROOTS points is ignored: the
// token has no declaration, so the card is not checked.
func TestHistoryCheckerIgnoresCAPSULECTLPluginRoots(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	builtinRoot(t)
	env := pluginRoot(t)
	checkerPlugin(t, env, "cards", declares(s.token), filepath.Join(t.TempDir(), "seen"), answerWith(checkerAnswer(HistoryCheckRefuse, nil)))
	got, err := verifyServed(t, s)
	assert.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	assert.Equal(t, "the standard_history/1 card was not checked", cardFindings(got))
}

// A declaration the core cannot read leaves the tokens it affects not
// checked, never the built-in check: a malformed /1 entry leaves a valid /3
// checker usable, and a member with no attributable token makes all four so.
func TestHistoryCheckerMalformedDeclarations(t *testing.T) {
	s1, s3 := servedCases["standard_history/1"](t), servedCases["standard_history/3"](t)
	accept := answerWith(checkerAnswer(HistoryCheckAccept, map[string]string{"checker_row": "PASS"}))

	t.Run("a malformed entry naming /1 spares /3", func(t *testing.T) {
		root := builtinRoot(t)
		declared := []any{map[string]any{"token": s1.token, "extra": true}, map[string]string{"token": s3.token}}
		checkerPlugin(t, root, "cards", declared, filepath.Join(t.TempDir(), "seen"), accept)
		_, err := verifyServed(t, s1)
		assert.ErrorIs(t, err, ErrPartial)
		got, err := verifyServed(t, s3)
		require.NoError(t, err, got)
		assert.Equal(t, "ACCEPTED", got["verdict"])
		assert.Contains(t, got["history_properties"], "checker_row", "the /3 checker decided")
	})
	for name, declared := range map[string]any{
		"a member that is not an array":  map[string]any{"token": s1.token},
		"an entry that is not an object": []any{"standard_history/1"},
		"an entry with no token":         []any{map[string]any{"name": "x"}},
		"a token that is not a string":   []any{map[string]any{"token": 1}},
	} {
		t.Run(name, func(t *testing.T) {
			root := builtinRoot(t)
			checkerPlugin(t, root, "cards", declared, filepath.Join(t.TempDir(), "seen"), accept)
			for _, s := range []servedCard{s1, s3} {
				got, err := verifyServed(t, s)
				assert.ErrorIs(t, err, ErrPartial, name+" "+s.token)
				assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
			}
		})
	}
	t.Run("null and an empty list declare nothing", func(t *testing.T) {
		root := builtinRoot(t)
		for _, declared := range []any{json.RawMessage("null"), []any{}} {
			checkerPlugin(t, root, "cards", declared, filepath.Join(t.TempDir(), "seen"), answerWith(checkerAnswer(HistoryCheckRefuse, nil)))
			got, err := verifyServed(t, s1)
			assert.ErrorIs(t, err, ErrPartial)
			assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
		}
	})
	t.Run("a token the core does not route is ignored", func(t *testing.T) {
		root := builtinRoot(t)
		checkerPlugin(t, root, "cards", declares("standard_history/2", "other/1"), filepath.Join(t.TempDir(), "seen"), accept)
		got, err := verifyServed(t, s1)
		assert.ErrorIs(t, err, ErrPartial)
		assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	})
}

// A launcher that loses its trust between discovery and dispatch runs nothing.
func TestHistoryCheckerLauncherThatLostTrustIsNotRun(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	root := builtinRoot(t)
	capture := filepath.Join(t.TempDir(), "seen")
	path := checkerPlugin(t, root, "cards", declares(s.token), capture, answerWith(checkerAnswer(HistoryCheckAccept, nil)))
	found := discoverHistoryCheckers(t.Context())[s.token]
	require.NotNil(t, found.checker)
	require.NoError(t, os.Chmod(path, 0o757))
	d := runHistoryChecker(t.Context(), found.checker, s.token, s.octets)
	assert.Equal(t, HistoryCheckNotChecked, d.Decision)
	_, err := os.Stat(capture + ".stdin")
	assert.True(t, os.IsNotExist(err), "a launcher that is no longer trusted ran")
}

// A plugin built with NewPluginCommand declares its checkers in its own
// handshake, which the core reads.
func TestHistoryCheckerDeclaredThroughNewPluginCommand(t *testing.T) {
	oldRunning := runningPlugin
	t.Cleanup(func() { runningPlugin = oldRunning })
	cmd := NewPluginCommand(PluginMetadata{Name: "cards", Vendor: "Example", HistoryCheckers: []string{"standard_history/1", "standard_history/5"}})
	var out strings.Builder
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"cli-plugin-metadata"})
	require.NoError(t, cmd.Execute())
	var info pluginInfo
	require.NoError(t, json.Unmarshal([]byte(out.String()), &info))
	declared, invalid := parseHistoryCheckers(info.HistoryCheckers)
	assert.Equal(t, []string{"standard_history/1", "standard_history/5"}, declared)
	assert.Empty(t, invalid)

	none := NewPluginCommand(PluginMetadata{Name: "plain", Vendor: "Example"})
	out.Reset()
	none.SetOut(&out)
	none.SetArgs([]string{"cli-plugin-metadata"})
	require.NoError(t, none.Execute())
	assert.NotContains(t, out.String(), "history_checkers")
}

// A core failure stays a failure whatever the checker answers: exit 3 is only
// for a card that was not checked with every other check passing.
func TestHistoryCheckerCoreFailuresWinOverTheCheckersAnswer(t *testing.T) {
	good := servedCases["standard_history/1"](t)
	for _, decision := range []string{HistoryCheckAccept, HistoryCheckNotChecked} {
		t.Run(decision, func(t *testing.T) {
			root := builtinRoot(t)
			checkerPlugin(t, root, "cards", declares(good.token), filepath.Join(t.TempDir(), "seen"), answerWith(checkerAnswer(decision, nil)))
			// Another key: the envelope's responder_trust fails.
			_, err := invoke(t, "", "verify", "--history", good.file, "--holder-key", hex.EncodeToString(make([]byte, 32)))
			assert.ErrorIs(t, err, ErrHistoryNotAccepted)
			assert.NotErrorIs(t, err, ErrPartial)
			// A file whose id is another token than the envelope's.
			seed := sha256.Sum256([]byte("capsule-cli history checker test key"))
			key := ed25519.NewKeyFromSeed(seed[:])
			raw, rerr := os.ReadFile(filepath.Join("testdata", "standard-history-v0", "vectors-3.json"))
			require.NoError(t, rerr)
			var file struct {
				Cases []struct {
					ID     string `json:"id"`
					Inputs struct {
						Card json.RawMessage `json:"card"`
					} `json:"inputs"`
				} `json:"cases"`
			}
			require.NoError(t, json.Unmarshal(raw, &file))
			var anchor struct {
				Anchor string `json:"anchor"`
			}
			require.NoError(t, json.Unmarshal(file.Cases[0].Inputs.Card, &anchor))
			path := writeHistory(t, signedAnswerNaming(t, key, "standard_history/1", "standard_history/3", file.Cases[0].Inputs.Card, anchor.Anchor))
			_, err = invoke(t, "", "verify", "--history", path, "--holder-key", good.holder)
			assert.ErrorIs(t, err, ErrHistoryNotAccepted)
			assert.NotErrorIs(t, err, ErrPartial)
		})
	}
}

// Declarations and launchers the core cannot attribute fail closed: a null or
// repeated token, a repeated handshake member, a reserved or ill-formed
// launcher name that the plugin rules refuse, an alias that sorts before the
// real launcher, and a launcher replaced by another file after discovery.
func TestHistoryCheckerAmbiguousDeclarationsAndLaunchers(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	refuse := answerWith(checkerAnswer(HistoryCheckRefuse, nil))

	for name, raw := range map[string]string{
		"a null token":                `[{"token":null}]`,
		"a repeated token member":     `[{"token":"standard_history/3","token":"x"}]`,
		"a repeated handshake member": `[{"token":"standard_history/3"}],"history_checkers":[]`,
	} {
		t.Run(name, func(t *testing.T) {
			root := builtinRoot(t)
			meta := `{"name":"cards","vendor":"Example","version":"1.0.0","plugin_api":"` + PluginAPI + `","history_checkers":` + raw + `}`
			writeLauncher(t, root, "capsulectl-cards", "#!/bin/sh\nif [ \"$1\" = cli-plugin-metadata ]; then cat <<'JSON'\n"+meta+"\nJSON\nfi\n", 0o755)
			_, err := verifyServed(t, s)
			assert.ErrorIs(t, err, ErrPartial)
		})
	}

	t.Run("a reserved or ill-formed name never decides", func(t *testing.T) {
		root := builtinRoot(t)
		checkerPlugin(t, root, "verify", declares(s.token), filepath.Join(t.TempDir(), "seen"), refuse)
		checkerPlugin(t, root, "Bad_Name", declares(s.token), filepath.Join(t.TempDir(), "seen2"), refuse)
		got, err := verifyServed(t, s)
		assert.ErrorIs(t, err, ErrPartial)
		assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
	})

	t.Run("an alias that fails the name check does not hide the launcher", func(t *testing.T) {
		root := builtinRoot(t)
		checkerPlugin(t, root, "zcards", declares(s.token), filepath.Join(t.TempDir(), "seen"), refuse)
		require.NoError(t, os.Symlink(filepath.Join(root, "capsulectl-zcards"), filepath.Join(root, "capsulectl-acards")))
		_, err := verifyServed(t, s)
		assert.ErrorIs(t, err, ErrHistoryNotAccepted)
	})

	t.Run("a launcher replaced after discovery runs nothing", func(t *testing.T) {
		root := builtinRoot(t)
		capture := filepath.Join(t.TempDir(), "seen")
		path := checkerPlugin(t, root, "cards", declares(s.token), capture, refuse)
		found := discoverHistoryCheckers(t.Context())[s.token]
		require.NotNil(t, found.checker)
		replacement := checkerPlugin(t, root, "other", declares(s.token), capture, refuse)
		require.NoError(t, os.Rename(replacement, path))
		d := runHistoryChecker(t.Context(), found.checker, s.token, s.octets)
		assert.Equal(t, HistoryCheckNotChecked, d.Decision)
		_, err := os.Stat(capture + ".stdin")
		assert.True(t, os.IsNotExist(err))
	})
}

// A core failure from a corrupted envelope signature stays exit 1 whatever
// the checker answers.
func TestHistoryCheckerCorruptSignatureStaysAFailure(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	root := builtinRoot(t)
	checkerPlugin(t, root, "cards", declares(s.token), filepath.Join(t.TempDir(), "seen"), answerWith(checkerAnswer(HistoryCheckAccept, nil)))
	raw, err := os.ReadFile(s.file)
	require.NoError(t, err)
	var file struct {
		History string         `json:"history"`
		Request map[string]any `json:"request"`
		Reply   map[string]any `json:"reply"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	var env map[string]any
	require.NoError(t, json.Unmarshal([]byte(file.Reply["octets_text"].(string)), &env))
	env["sig"] = strings.Repeat("0", 128)
	bad, err := json.Marshal(env)
	require.NoError(t, err)
	file.Reply["octets_text"] = string(bad)
	out, err := json.Marshal(file)
	require.NoError(t, err)
	got, err := invoke(t, "", "verify", "--history", writeHistory(t, out), "--holder-key", s.holder)
	assert.ErrorIs(t, err, ErrHistoryNotAccepted)
	assert.NotErrorIs(t, err, ErrPartial)
	var parsed struct {
		Envelope map[string]string `json:"envelope_properties"`
	}
	require.NoError(t, json.Unmarshal([]byte(got), &parsed), got)
	assert.Equal(t, "FAIL", parsed.Envelope["envelope_signature"])
}

// A tampered artifact is a binding failure, exit 1, whatever the checker says.
func TestHistoryCheckerTamperedArtifactStaysAFailure(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	root := builtinRoot(t)
	checkerPlugin(t, root, "cards", declares(s.token), filepath.Join(t.TempDir(), "seen"), answerWith(checkerAnswer(HistoryCheckAccept, nil)))
	raw, err := os.ReadFile(s.file)
	require.NoError(t, err)
	var file struct {
		History string         `json:"history"`
		Request map[string]any `json:"request"`
		Reply   map[string]any `json:"reply"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	var env map[string]any
	require.NoError(t, json.Unmarshal([]byte(file.Reply["octets_text"].(string)), &env))
	env["artifact"] = base64.RawURLEncoding.EncodeToString([]byte(`{"tampered":true}`))
	bad, err := json.Marshal(env)
	require.NoError(t, err)
	file.Reply["octets_text"] = string(bad)
	out, err := json.Marshal(file)
	require.NoError(t, err)
	got, err := invoke(t, "", "verify", "--history", writeHistory(t, out), "--holder-key", s.holder)
	assert.ErrorIs(t, err, ErrHistoryNotAccepted)
	assert.NotErrorIs(t, err, ErrPartial)
	var parsed struct {
		Envelope map[string]string `json:"envelope_properties"`
	}
	require.NoError(t, json.Unmarshal([]byte(got), &parsed), got)
	assert.Equal(t, "FAIL", parsed.Envelope["artifact_digest"])
}

// A U+FFFD a checker really writes passes through; invalid UTF-8 and a lone
// surrogate escape, which decoding would turn into one, are refused.
func TestHistoryCheckerAnswerTextIsExact(t *testing.T) {
	prefix := `{"schema":"` + historyCheckerSchema + `","decision":"accept","properties":`
	d, err := parseHistoryCheckerAnswer([]byte(prefix + `{"r\ufffd":"\ufffd","x":"\ud83d\ude00"}}`))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"r\ufffd": "\ufffd", "x": "\U0001F600"}, d.Properties)
	for name, raw := range map[string]string{
		"lone low surrogate":  prefix + `{"a":"\udc00"}}`,
		"lone high surrogate": prefix + `{"a":"\ud800x"}}`,
		"surrogate in a name": prefix + `{"\ud800":"a"}}`,
		"invalid UTF-8":       prefix + "{\"a\":\"\xff\"}}",
	} {
		_, err := parseHistoryCheckerAnswer([]byte(raw))
		assert.Error(t, err, name)
	}
}

// The declaration is read by exact name: a look-alike member or a repeat
// cannot erase it.
func TestHistoryCheckerHandshakeMemberIsReadExactly(t *testing.T) {
	decl := `[{"token":"standard_history/1"}]`
	assert.JSONEq(t, decl, string(exactHistoryCheckers([]byte(`{"name":"x","history_checkers":`+decl+`}`))))
	assert.Nil(t, exactHistoryCheckers([]byte(`{"name":"x"}`)))
	for _, raw := range []string{
		`{"history_checkers":` + decl + `,"HISTORY_CHECKERS":[]}`,
		`{"history_checkers":` + decl + `,"history_checkers":[]}`,
		`{"History_Checkers":` + decl + `}`,
	} {
		declared, invalid := parseHistoryCheckers(exactHistoryCheckers([]byte(raw)))
		assert.Empty(t, declared, raw)
		assert.ElementsMatch(t, historyCheckerTokens, invalid, raw)
	}
}

// A launcher replaced while it answers its handshake cannot be tied to what
// it declared: every routed token is not checked.
func TestHistoryCheckerLauncherReplacedDuringTheHandshake(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	root := builtinRoot(t)
	accept := answerWith(checkerAnswer(HistoryCheckAccept, nil))
	path := checkerPlugin(t, root, "cards", declares(s.token), filepath.Join(t.TempDir(), "seen"), accept)
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	staging := filepath.Join(t.TempDir(), "capsulectl-cards")
	require.NoError(t, os.WriteFile(staging, body, 0o755))
	require.NoError(t, os.Chmod(staging, 0o755))
	// The handshake swaps in another file at its own path before answering.
	swapping := strings.Replace(string(body), "if [ \"$1\" = cli-plugin-metadata ]; then", "if [ \"$1\" = cli-plugin-metadata ]; then mv '"+staging+"' '"+path+"' 2>/dev/null;", 1)
	require.NoError(t, os.WriteFile(path, []byte(swapping), 0o755))
	require.NoError(t, os.Chmod(path, 0o755))
	got, err := verifyServed(t, s)
	assert.ErrorIs(t, err, ErrPartial, got)

	// The same swap, then the handshake fails: the replacement may have
	// declared a checker, so the card is still not checked.
	root = builtinRoot(t)
	path = checkerPlugin(t, root, "cards", declares(s.token), filepath.Join(t.TempDir(), "seen"), accept)
	staging = filepath.Join(t.TempDir(), "capsulectl-cards")
	require.NoError(t, os.WriteFile(staging, body, 0o755))
	require.NoError(t, os.Chmod(staging, 0o755))
	failing := strings.Replace(string(body), "if [ \"$1\" = cli-plugin-metadata ]; then", "if [ \"$1\" = cli-plugin-metadata ]; then mv '"+staging+"' '"+path+"' 2>/dev/null; exit 9;", 1)
	require.NoError(t, os.WriteFile(path, []byte(failing), 0o755))
	require.NoError(t, os.Chmod(path, 0o755))
	got, err = verifyServed(t, s)
	assert.ErrorIs(t, err, ErrPartial, got)
}

// A declaration whose text decoding would repair is refused, not repaired
// into an unsupported token that lets the built-in check decide.
func TestHistoryCheckerDeclarationTextIsExact(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	root := builtinRoot(t)
	meta := `{"name":"cards","vendor":"Example","version":"1.0.0","plugin_api":"` + PluginAPI + `","history_checkers":[{"token":"standard_history/1\ud800"}]}`
	writeLauncher(t, root, "capsulectl-cards", "#!/bin/sh\nif [ \"$1\" = cli-plugin-metadata ]; then cat <<'JSON'\n"+meta+"\nJSON\nfi\n", 0o755)
	_, err := verifyServed(t, s)
	assert.ErrorIs(t, err, ErrPartial)
}

// Cancelling the command stops a handshake that is running, with a child
// that keeps its output open, and the card is not checked.
func TestHistoryCheckerCancelStopsARunningHandshake(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	root := builtinRoot(t)
	writeLauncher(t, root, "capsulectl-slow", "#!/bin/sh\nsleep 30 &\nsleep 30\n", 0o755)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	d := checkHistoryCard(ctx, s.token, s.octets)
	assert.Equal(t, HistoryCheckNotChecked, d.Decision)
	assert.Less(t, time.Since(start), 2*time.Second)
}

// Cancelling also stops a handshake whose launcher already exited while a
// child it started keeps the output open.
func TestHistoryCheckerCancelStopsAnOrphanedHandshakePipe(t *testing.T) {
	s := servedCases["standard_history/1"](t)
	root := builtinRoot(t)
	writeLauncher(t, root, "capsulectl-orphan", "#!/bin/sh\nsleep 30 &\nexit 0\n", 0o755)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(300*time.Millisecond, cancel)
	start := time.Now()
	d := checkHistoryCard(ctx, s.token, s.octets)
	assert.Equal(t, HistoryCheckNotChecked, d.Decision)
	assert.Less(t, time.Since(start), 2*time.Second)
}

// The launchers of one folder are asked side by side: here each answers only
// while the others run too, the checker among them.
func TestHistoryCheckersAreAskedSideBySide(t *testing.T) {
	root, dir := builtinRoot(t), t.TempDir()
	names := []string{"a", "b", "c"}
	for _, name := range names {
		meta := `{"name":"` + name + `","vendor":"t","version":"1","plugin_api":"` + PluginAPI + `","history_checkers":[{"token":"standard_history/1"}]}`
		if name != "b" {
			meta = strings.Replace(meta, `"name":"`+name, `"name":"other`, 1)
		}
		writeLauncher(t, root, "capsulectl-"+name, meetingLauncher(dir, name, meta, len(names)), 0o755)
	}
	found := discoverHistoryCheckers(t.Context())["standard_history/1"]
	require.NotNil(t, found.checker)
	assert.Equal(t, filepath.Join(root, "capsulectl-b"), found.checker.path)
	allMet(t, dir, names)
}

// A launcher that a linked folder holds again is started once.
func TestHistoryCheckerOfALinkedFolderIsStartedOnce(t *testing.T) {
	root := builtinRoot(t)
	starts := filepath.Join(t.TempDir(), "starts")
	meta := `{"name":"cards","vendor":"t","version":"1","plugin_api":"` + PluginAPI + `"}`
	writeLauncher(t, root, "capsulectl-cards", "#!/bin/sh\necho x >> '"+starts+"'\necho '"+meta+"'\n", 0o755)
	link := filepath.Join(t.TempDir(), "linked")
	require.NoError(t, os.Symlink(root, link))
	PresentationRoots = func() []string { return []string{root, link} }
	discoverHistoryCheckers(t.Context())
	raw, err := os.ReadFile(starts)
	require.NoError(t, err)
	assert.Equal(t, "x\n", string(raw))
}

// A cancelled run starts nothing.
func TestCancelledHistoryCheckStartsNoLauncher(t *testing.T) {
	root := builtinRoot(t)
	started := filepath.Join(t.TempDir(), "started")
	writeLauncher(t, root, "capsulectl-cards", "#!/bin/sh\n: > '"+started+"'\n", 0o755)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assert.Empty(t, discoverHistoryCheckers(ctx))
	assert.NoFileExists(t, started)
}
