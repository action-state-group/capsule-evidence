// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hookRig is one profile with an initialized store and a private state
// directory.
type hookRig struct {
	t       *testing.T
	profile Profile
	state   hookState
}

// hookRecord is one log entry as a reader sees it.
type hookRecord struct {
	id      string
	raw     artifact.Record
	capsule map[string]any
	payload map[string]any
}

func (r hookRecord) status() string {
	effect, _ := r.capsule["effect"].(map[string]any)
	s, _ := effect["status"].(string)
	return s
}

func (r hookRecord) parent() string {
	chain, _ := r.capsule["chain"].(map[string]any)
	s, _ := chain["parent_capsule_id"].(string)
	return s
}

func (r hookRecord) pairing() map[string]any {
	m, _ := r.payload["pairing"].(map[string]any)
	return m
}

func newHookRig(t *testing.T, kind string) *hookRig {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.Name, p.Type = "goose", kind
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	if kind == "jsonl" {
		p.Log = LogCLL
	}
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "store", "init", "--profile", p.Name)
	require.NoError(t, err)
	dir, err := defaultHookStateDir(p.Name)
	require.NoError(t, err)
	return &hookRig{t: t, profile: p, state: hookState{dir: dir}}
}

// gooseMessage is a goose hook message. Members set to nil are left out, as goose
// leaves out what it does not have.
func gooseMessage(event, callID, tool string, extra map[string]any) string {
	m := map[string]any{"event": event, "session_id": "20261219_1", "matcher_context": tool, "tool_name": tool, "working_dir": "/work"}
	if callID != "" {
		m["tool_call_id"] = callID
	}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func shellInput(command string) map[string]any {
	return map[string]any{"tool_input": map[string]any{"command": command}}
}

func shellOutput(command, stdout string) map[string]any {
	m := shellInput(command)
	m["tool_output"] = map[string]any{"content": []any{map[string]any{"type": "text", "text": stdout}}, "isError": false}
	return m
}

func (r *hookRig) send(msg string, flags ...string) error {
	r.t.Helper()
	out, err := invoke(r.t, msg, append([]string{"hook", "--host-file", gooseHostFile, "--profile", "goose"}, flags...)...)
	if err == nil {
		assert.Empty(r.t, out, "goose reads any other output on exit 0 as a failed hook")
	}
	return err
}

func (r *hookRig) must(msg string, flags ...string) {
	r.t.Helper()
	require.NoError(r.t, r.send(msg, flags...))
}

func (r *hookRig) records() []hookRecord {
	r.t.Helper()
	target, err := OpenTarget(r.t.Context(), r.profile, UseRead)
	require.NoError(r.t, err)
	defer func() { require.NoError(r.t, target.Close()) }()
	entries, err := target.Log.ScanEntries(r.t.Context(), 0, cll.MaxScanLimit)
	require.NoError(r.t, err)
	var out []hookRecord
	for _, e := range entries {
		id := hex.EncodeToString(e.Value)
		rec, err := target.Artifacts.Get(r.t.Context(), id)
		require.NoError(r.t, err)
		capsule, err := emit.DecodePayload(rec.Capsule)
		require.NoError(r.t, err)
		payload, err := checkPayloadOf(rec)
		require.NoError(r.t, err)
		out = append(out, hookRecord{id: id, raw: rec, capsule: capsule, payload: payload})
	}
	return out
}

func (r *hookRig) markers() []string {
	entries, err := os.ReadDir(r.state.eventsDir())
	require.NoError(r.t, err)
	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestHookRecordsTheFourOutcomes(t *testing.T) {
	for _, kind := range []string{"sqlite", "jsonl"} {
		t.Run(kind, func(t *testing.T) {
			r := newHookRig(t, kind)
			// A built-in shell call that succeeds.
			r.must(gooseMessage("PreToolUse", "c1", "shell", shellInput("touch a")))
			r.must(gooseMessage("PreToolUseResult", "c1", "shell", map[string]any{"decision": "allow"}))
			r.must(gooseMessage("PostToolUse", "c1", "shell", shellOutput("touch a", "")))
			// A call to a second extension that the host reports failed.
			r.must(gooseMessage("PreToolUse", "c2", "orders__submit", map[string]any{"tool_input": map[string]any{"n": 1}}))
			r.must(gooseMessage("PostToolUseFailure", "c2", "orders__submit", map[string]any{"tool_input": map[string]any{"n": 1}, "error": "no such order"}))
			// A call another hook denies: goose sends no post event.
			r.must(gooseMessage("PreToolUse", "c3", "shell", shellInput("rm -r b")))
			r.must(gooseMessage("PreToolUseResult", "c3", "shell", map[string]any{"decision": "deny", "blocked_by": "guard"}))

			recs := r.records()
			require.Len(t, recs, 5)
			assert.Equal(t, []string{"planned", "confirmed", "planned", "failed", "planned"},
				[]string{recs[0].status(), recs[1].status(), recs[2].status(), recs[3].status(), recs[4].status()})
			assert.Equal(t, recs[0].id, recs[1].parent())
			assert.Equal(t, recs[2].id, recs[3].parent())
			assert.Equal(t, "paired", recs[1].pairing()["status"])
			assert.Equal(t, "orders__submit", recs[2].payload["tool"])
			for _, rec := range recs {
				assert.NotContains(t, rec.capsule["effect"], "irreversibility_class", "a hook does not know the class")
			}
			assert.Empty(t, r.markers(), "a handled event leaves no marker")
		})
	}
}

// What a goose user runs afterwards: the log verifies, and one changed byte
// in the store makes the same command fail.
func TestHookLogVerifiesAndOneChangedByteFails(t *testing.T) {
	for kind, files := range map[string][]string{"jsonl": {JSONLArtifactFile, JSONLLogFile}, "sqlite": {""}} {
		r := newHookRig(t, kind)
		r.must(gooseMessage("PreToolUse", "c1", "shell", shellInput("touch a")))
		r.must(gooseMessage("PostToolUse", "c1", "shell", shellOutput("touch a", "")))
		out, err := invoke(t, "", "verify", "--profile", "goose")
		require.NoError(t, err, out)

		last := r.records()[1]
		for _, file := range files {
			t.Run(kind+"/"+file, func(t *testing.T) {
				path := filepath.Join(r.profile.Connection.Database, file)
				good, err := os.ReadFile(path)
				require.NoError(t, err)
				at := strings.LastIndex(string(good), last.id)
				if kind == "sqlite" {
					at = strings.Index(string(good), string(last.raw.Capsule))
					require.Positive(t, at, "the store keeps the capsule's bytes")
					at += strings.Index(string(last.raw.Capsule), "confirmed")
				}
				if at < 0 { // the log stores the identity in another encoding
					at = len(good) - 40
				}
				bad := append([]byte(nil), good...)
				bad[at] ^= 1
				require.NoError(t, os.WriteFile(path, bad, 0o600))
				out, err := invoke(t, "", "verify", "--profile", "goose")
				assert.Error(t, err)
				t.Log(out, err)
				require.NoError(t, os.WriteFile(path, good, 0o600))
				_, err = invoke(t, "", "verify", "--profile", "goose")
				assert.NoError(t, err)
			})
		}
	}
}

func TestHookStoresNoContent(t *testing.T) {
	r := newHookRig(t, "jsonl")
	const secret = "hunter2-SECRET"
	r.must(gooseMessage("PreToolUse", "c1", "shell", shellInput("echo "+secret)))
	r.must(gooseMessage("PostToolUse", "c1", "shell", shellOutput("echo "+secret, secret)))
	r.must(gooseMessage("PreToolUse", "c2", "shell", shellInput("cat "+secret)))
	r.must(gooseMessage("PostToolUseFailure", "c2", "shell", map[string]any{"error": secret}))
	// Fields that should hold identifiers but hold text go in as digests too.
	r.must(gooseMessage("PreToolUse", "id "+secret, "tool "+secret, shellInput(secret)))
	recs := r.records()
	require.Len(t, recs, 5)
	// The store encodes originals, so the decoded records are what is read.
	for _, rec := range recs {
		assert.NotContains(t, string(rec.raw.Capsule), secret)
		require.NotEmpty(t, rec.raw.Artifacts)
		for _, a := range rec.raw.Artifacts {
			assert.NotContains(t, string(a.Content), secret, a.Name)
		}
	}
	require.NoError(t, filepath.WalkDir(r.state.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		assert.NotContains(t, path+string(b), secret)
		return err
	}))
	last := recs[4]
	assert.Contains(t, last.payload, "tool_digest")
	assert.Contains(t, last.payload, "call_id_digest")
}

func TestHookPairsOnlyWhatIsUnambiguous(t *testing.T) {
	pre := func(id string) string { return gooseMessage("PreToolUse", id, "shell", shellInput("make")) }
	post := func(id string) string { return gooseMessage("PostToolUse", id, "shell", shellOutput("make", "ok")) }
	// A host may use one call id again, so the id alone does not pair.
	other := func(event string, extra map[string]any) string {
		m := shellInput("rm -r b")
		for k, v := range extra {
			m[k] = v
		}
		return gooseMessage(event, "a", "shell", m)
	}
	t.Run("interleaved calls pair by call id", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		for _, m := range []string{pre("a"), pre("b"), post("b"), post("a")} {
			r.must(m)
		}
		recs := r.records()
		assert.Equal(t, recs[1].id, recs[2].parent())
		assert.Equal(t, recs[0].id, recs[3].parent())
	})
	t.Run("no id, one open call", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		r.must(pre(""))
		r.must(post(""))
		recs := r.records()
		assert.Equal(t, recs[0].id, recs[1].parent())
	})
	t.Run("no id, two open calls", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		for _, m := range []string{pre(""), pre(""), post(""), post("")} {
			r.must(m)
		}
		recs := r.records()
		require.Len(t, recs, 4)
		assert.Empty(t, recs[2].parent())
		assert.Equal(t, "unresolved", recs[2].pairing()["status"])
		assert.Equal(t, []any{recs[0].id, recs[1].id}, recs[2].pairing()["candidates"])
		assert.Empty(t, recs[3].parent())
		assert.Equal(t, "unresolved", recs[3].pairing()["status"])
	})
	// unresolved checks that rec is chained to nothing and names the calls it
	// can belong to.
	unresolved := func(t *testing.T, rec hookRecord, candidates ...string) {
		t.Helper()
		assert.Empty(t, rec.parent())
		want := []any{}
		for _, id := range candidates {
			want = append(want, id)
		}
		assert.Equal(t, map[string]any{"status": "unresolved", "open_calls": float64(len(want)), "candidates": want}, rec.pairing())
	}
	for name, id := range map[string]string{"no id": "", "a reused id": "a"} {
		t.Run(name+", a call opened between two unresolved outcomes", func(t *testing.T) {
			r := newHookRig(t, "sqlite")
			// A starts, B starts, A ends, C starts, B ends, C ends.
			for _, m := range []string{pre(id), pre(id), post(id), pre(id), post(id), post(id)} {
				r.must(m)
			}
			recs := r.records()
			require.Len(t, recs, 6)
			a, b, c := recs[0].id, recs[1].id, recs[3].id
			unresolved(t, recs[2], a, b)
			unresolved(t, recs[4], a, b, c)
			unresolved(t, recs[5], a, b, c)
			left, err := os.ReadDir(r.state.callsDir())
			require.NoError(t, err)
			assert.Empty(t, left, "every call has ended")

			r.must(pre(id))
			r.must(post(id))
			recs = r.records()
			assert.Equal(t, recs[6].id, recs[7].parent(), "a call opened after they all ended pairs again")
		})
	}
	t.Run("an outcome that fits one call, which may have ended", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		in := func(event, command string) string { return gooseMessage(event, "a", "shell", shellInput(command)) }
		// The outcome without input fits both calls. The next fits only the
		// first, which may be the one that ended.
		for _, m := range []string{in("PreToolUse", "x"), in("PreToolUse", "y"), gooseMessage("PostToolUse", "a", "shell", nil), in("PostToolUse", "x")} {
			r.must(m)
		}
		recs := r.records()
		require.Len(t, recs, 4)
		unresolved(t, recs[2], recs[0].id, recs[1].id)
		unresolved(t, recs[3], recs[0].id)
	})
	t.Run("calls in doubt do not hold back another call", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		for _, m := range []string{pre("a"), pre("a"), other("PreToolUse", nil), post("a"), post("a"), other("PostToolUse", nil)} {
			r.must(m)
		}
		recs := r.records()
		require.Len(t, recs, 6)
		unresolved(t, recs[3], recs[0].id, recs[1].id)
		unresolved(t, recs[4], recs[0].id, recs[1].id)
		assert.Equal(t, recs[2].id, recs[5].parent())
	})
	t.Run("a denial that fits one call in doubt does not end it", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		in := func(event, command string) string {
			return gooseMessage(event, "a", "shell", map[string]any{"tool_input": map[string]any{"command": command}, "decision": "deny"})
		}
		for _, m := range []string{in("PreToolUse", "x"), in("PreToolUse", "y"), gooseMessage("PostToolUse", "a", "shell", nil),
			in("PreToolUseResult", "x"), in("PreToolUse", "x"), in("PostToolUse", "x")} {
			r.must(m)
		}
		recs := r.records()
		require.Len(t, recs, 5, "the denial writes no record")
		unresolved(t, recs[4], recs[0].id, recs[3].id)
	})
	t.Run("a denial that fits two open calls ends neither", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		deny := gooseMessage("PreToolUseResult", "", "shell", map[string]any{"tool_input": map[string]any{"command": "make"}, "decision": "deny"})
		// The denied call may be a third one whose start was missed, so A and B
		// can both still end after C starts.
		for _, m := range []string{pre(""), pre(""), deny, post(""), pre(""), post("")} {
			r.must(m)
		}
		recs := r.records()
		require.Len(t, recs, 5)
		unresolved(t, recs[2], recs[0].id, recs[1].id)
		unresolved(t, recs[4], recs[0].id, recs[1].id, recs[3].id)
	})
	t.Run("a call id reused while its first call is open", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		for _, m := range []string{pre("a"), pre("a"), post("a")} {
			r.must(m)
		}
		assert.Equal(t, "unresolved", r.records()[2].pairing()["status"])
	})
	t.Run("a call id reused after its call ended", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		for _, m := range []string{pre("a"), post("a"), pre("a"), post("a")} {
			r.must(m)
		}
		recs := r.records()
		require.Len(t, recs, 4)
		assert.Equal(t, recs[2].id, recs[3].parent())
	})
	t.Run("an outcome with no start", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		r.must(post("a"))
		recs := r.records()
		require.Len(t, recs, 1)
		assert.Equal(t, "unmatched", recs[0].pairing()["status"])
		assert.Empty(t, recs[0].parent())
	})
	t.Run("a reused id whose own start was missed", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		for _, m := range []string{pre("a"), other("PostToolUse", nil), post("a")} {
			r.must(m)
		}
		recs := r.records()
		require.Len(t, recs, 3)
		assert.Equal(t, "unmatched", recs[1].pairing()["status"])
		assert.Equal(t, recs[0].id, recs[2].parent(), "the first call is still open")
	})
	t.Run("a reused id for another tool", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		r.must(pre("a"))
		r.must(gooseMessage("PostToolUse", "a", "orders__submit", shellInput("make")))
		assert.Equal(t, "unmatched", r.records()[1].pairing()["status"])
	})
	t.Run("a reused id with another input, both open", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		for _, m := range []string{pre("a"), other("PreToolUse", nil), post("a"), other("PostToolUse", nil)} {
			r.must(m)
		}
		recs := r.records()
		assert.Equal(t, recs[0].id, recs[2].parent())
		assert.Equal(t, recs[1].id, recs[3].parent())
	})
	t.Run("a reused id denied before this hook ran", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		for _, m := range []string{pre("a"), other("PreToolUseResult", map[string]any{"decision": "deny"}), post("a")} {
			r.must(m)
		}
		recs := r.records()
		require.Len(t, recs, 3)
		assert.Equal(t, "planned", recs[1].status())
		assert.Equal(t, recs[0].id, recs[2].parent())
	})
	t.Run("a host that sends no input with the outcome", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		r.must(pre("a"))
		r.must(gooseMessage("PostToolUse", "a", "shell", nil))
		assert.Equal(t, "paired", r.records()[1].pairing()["status"])
	})
	t.Run("a reused id after an outcome that could not be sealed", func(t *testing.T) {
		r := newHookRig(t, "jsonl")
		r.must(pre("a"))
		logFile := filepath.Join(r.profile.Connection.Database, JSONLLogFile)
		require.NoError(t, os.Rename(logFile, logFile+".away"))
		require.Error(t, r.send(post("a")))
		require.NoError(t, os.Rename(logFile+".away", logFile))
		r.must(pre("a"))
		r.must(post("a"))
		recs := r.records()
		require.Len(t, recs, 3)
		assert.Equal(t, recs[1].id, recs[2].parent())
		left, err := os.ReadDir(r.state.callsDir())
		require.NoError(t, err)
		assert.Empty(t, left, "a finished call leaves no state")
	})
	t.Run("the same id in another session", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		r.must(pre("a"))
		r.must(strings.Replace(post("a"), "20261219_1", "20261219_2", 1))
		assert.Equal(t, "unmatched", r.records()[1].pairing()["status"])
	})
}

func (r hookRecord) actionID() string {
	s, _ := r.capsule["action_id"].(string)
	return s
}

// One call is one action: its planned record and its outcome share a random
// action_id, and nothing else has it.
func TestHookOneActionIDPerCall(t *testing.T) {
	r := newHookRig(t, "sqlite")
	pre := func(id string) string { return gooseMessage("PreToolUse", id, "shell", shellInput("make")) }
	post := func(id string) string { return gooseMessage("PostToolUse", id, "shell", shellOutput("make", "")) }
	for _, m := range []string{pre("a"), pre("b"), post("b"), post("a"), pre("a"), post("a"), post("x"), post("x")} {
		r.must(m)
	}
	recs := r.records()
	require.Len(t, recs, 8)
	var ids []string
	for _, rec := range recs {
		assert.Regexp(t, `^hook:goose:[0-9a-f]{32}$`, rec.actionID())
		ids = append(ids, rec.actionID())
	}
	assert.Equal(t, ids[0], ids[3], "a")
	assert.Equal(t, ids[1], ids[2], "b")
	assert.Equal(t, ids[4], ids[5], "the call id again, for another call")
	distinct := map[string]bool{}
	for _, id := range ids {
		distinct[id] = true
	}
	assert.Len(t, distinct, 5, "three calls and two outcomes with no start")
}

// The state of a call that was open when the program was updated has no
// action_id.
func TestHookStateWithoutAnActionID(t *testing.T) {
	r := newHookRig(t, "sqlite")
	r.must(gooseMessage("PreToolUse", "a", "shell", shellInput("make")))
	files, err := filepath.Glob(filepath.Join(r.state.callsDir(), "*.json"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	raw, err := os.ReadFile(files[0])
	require.NoError(t, err)
	old := strings.Replace(string(raw), `,"action_id":"`+r.records()[0].actionID()+`"`, "", 1)
	require.NotEqual(t, string(raw), old)
	require.NoError(t, os.WriteFile(files[0], []byte(old), 0o600))
	r.must(gooseMessage("PostToolUse", "a", "shell", shellOutput("make", "")))
	recs := r.records()
	assert.Equal(t, recs[0].id, recs[1].parent())
	assert.Regexp(t, `^hook:goose:[0-9a-f]{32}$`, recs[1].actionID())
}

// Two sessions at once that use the same call ids: the local state keeps them
// apart, and no record says which session it is of.
func TestHookPairsParallelSessionsAndRecordsNoSessionID(t *testing.T) {
	const one, two = "20261219_1", "a session with spaces"
	r := newHookRig(t, "sqlite")
	in := func(session, m string) string { return strings.Replace(m, one, session, 1) }
	pre := gooseMessage("PreToolUse", "a", "shell", shellInput("make"))
	post := gooseMessage("PostToolUse", "a", "shell", shellOutput("make", ""))
	noID := gooseMessage("PreToolUse", "", "shell", shellInput("make"))
	noIDPost := gooseMessage("PostToolUse", "", "shell", shellOutput("make", ""))
	for _, m := range []string{pre, in(two, pre), in(two, post), post, noID, in(two, noID), noIDPost, in(two, noIDPost)} {
		r.must(m)
	}
	// A call id the host made from its session id is left out.
	r.must(gooseMessage("PreToolUse", one+"-call-7", "shell", shellInput("make")))
	r.must(gooseMessage("PostToolUse", one+"-call-7", "shell", shellOutput("make", "")))
	recs := r.records()
	require.Len(t, recs, 10)
	for outcome, planned := range map[int]int{2: 1, 3: 0, 6: 4, 7: 5, 9: 8} {
		assert.Equal(t, recs[planned].id, recs[outcome].parent(), outcome)
		assert.Equal(t, recs[planned].actionID(), recs[outcome].actionID(), outcome)
	}
	assert.NotContains(t, recs[8].payload, "call_id")
	assert.NotContains(t, recs[8].payload, "call_id_digest")
	var never []string
	for _, session := range []string{one, two} {
		_, digest, _ := strings.Cut(textDigest(session), ":")
		never = append(never, session, digest, BytesDigest([]byte(session)))
		for _, id := range []string{"a", "", one + "-call-7"} {
			never = append(never, hookCallKey("goose", hookEvent{Session: session, CallID: id, Tool: "shell", Input: json.RawMessage(`{"command":"make"}`)})[:16])
		}
	}
	for i, rec := range recs {
		held := string(rec.raw.Capsule)
		for _, a := range rec.raw.Artifacts {
			held += string(a.Content)
		}
		for _, v := range never {
			assert.NotContains(t, held, v, i)
		}
	}
}

func TestDropSessionID(t *testing.T) {
	for _, tc := range []struct{ value, session, want string }{
		{"call-1", "", "call-1"},
		{"12345678", "12345678", ""},
		{"call-12345678-1", "12345678", ""},
		{"call-1234567-1", "1234567", "call-1234567-1"},
		{"1", "1", ""},
		{"会话甲-call-7", "会话甲", "会话甲-call-7"},
		{"会话甲乙丙丁戊己-call-7", "会话甲乙丙丁戊己", ""},
	} {
		assert.Equal(t, tc.want, dropSessionID(tc.value, tc.session), tc.value)
	}
}

// A tool named after the session is recorded without its name.
func TestHookToolNamedAfterTheSession(t *testing.T) {
	for _, session := range []string{"20261219_1", "a session with spaces"} {
		r := newHookRig(t, "sqlite")
		r.must(strings.Replace(gooseMessage("PreToolUse", "a", session, shellInput("make")), `"session_id":"20261219_1"`, `"session_id":"`+session+`"`, 1))
		rec := r.records()[0]
		assert.NotContains(t, rec.payload, "tool")
		assert.NotContains(t, rec.payload, "tool_digest")
		assert.Equal(t, "unnamed_tool", rec.capsule["effect"].(map[string]any)["type"])
	}
}

func TestHookDeniedBeforeThisHookRan(t *testing.T) {
	r := newHookRig(t, "sqlite")
	denied := gooseMessage("PreToolUseResult", "a", "shell", map[string]any{"tool_input": map[string]any{"command": "rm x"}, "decision": "deny"})
	r.must(denied)
	recs := r.records()
	require.Len(t, recs, 1)
	assert.Equal(t, "planned", recs[0].status())
}

func TestHookSkipsOnlyKnownReads(t *testing.T) {
	for _, tc := range []struct {
		name, tool string
		flags      []string
		want       int
	}{
		{"a built-in goose marks read-only", "tree", nil, 0},
		{"the same with --record-reads", "tree", []string{"--record-reads"}, 2},
		{"a built-in goose does not mark read-only", "read_image", nil, 2},
		{"a tool only named like a read", "github__list_issues", nil, 2},
		{"another extension's tree", "other__tree", nil, 2},
		// goose sends its own tools under bare names, so a prefixed one is
		// some other extension's.
		{"an extension named developer", "developer__tree", nil, 2},
		{"an extension named analyze", "analyze__analyze", nil, 2},
		{"a tool the operator names", "github__list_issues", []string{"--read-only-tool", "github__list_issues"}, 0},
		{"the operator's name is exact", "github__list_issues_and_close", []string{"--read-only-tool", "github__list_issues"}, 2},
		{"a shell line that only reads", "shell", nil, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newHookRig(t, "sqlite")
			r.must(gooseMessage("PreToolUse", "a", tc.tool, shellInput("ls")), tc.flags...)
			r.must(gooseMessage("PostToolUse", "a", tc.tool, shellOutput("ls", "x")), tc.flags...)
			assert.Len(t, r.records(), tc.want)
		})
	}
}

func TestHookDoesNotRecordASelfSealedActionTwice(t *testing.T) {
	line := `capsulectl --profile goose record action --name "send mail" -- true`
	run := func(r *hookRig) string {
		out, err := invoke(r.t, "", "--profile", "goose", "record", "action", "--name", "send mail", "--", "true")
		require.NoError(r.t, err)
		return out
	}
	t.Run("the command sealed its record", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		r.must(gooseMessage("PreToolUse", "a", "shell", shellInput(line)))
		out := run(r)
		r.must(gooseMessage("PostToolUse", "a", "shell", shellOutput(line, out)))
		recs := r.records()
		require.Len(t, recs, 1)
		assert.Equal(t, checkRecordKind, recs[0].payload["kind"])
	})
	t.Run("a shell tool of another extension", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		r.must(gooseMessage("PreToolUse", "a", "developer__shell", shellInput(line)))
		recs := r.records()
		require.Len(t, recs, 1)
		assert.Equal(t, "planned", recs[0].status())
	})
	t.Run("the command sealed nothing", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		r.must(gooseMessage("PreToolUse", "a", "shell", shellInput(line)))
		r.must(gooseMessage("PostToolUseFailure", "a", "shell", map[string]any{"error": "boom"}))
		recs := r.records()
		require.Len(t, recs, 1)
		assert.Equal(t, "failed", recs[0].status())
		assert.Equal(t, "not_found", recs[0].pairing()["self_sealed"])
	})
	t.Run("the command printed an older record's id", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		old := run(r)
		r.must(gooseMessage("PreToolUse", "a", "shell", shellInput(line)))
		r.must(gooseMessage("PostToolUse", "a", "shell", shellOutput(line, old)))
		assert.Len(t, r.records(), 2)
	})
	t.Run("the command only printed the id of a record its child sealed", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		outer := `capsulectl --profile goose record action --name job -- sh job.sh`
		r.must(gooseMessage("PreToolUse", "a", "shell", shellInput(outer)))
		child := run(r)
		failed := shellOutput(outer, child)
		failed["error"] = "ran but its record is not sealed"
		r.must(gooseMessage("PostToolUseFailure", "a", "shell", failed))
		recs := r.records()
		require.Len(t, recs, 2)
		assert.Equal(t, "failed", recs[1].status())
	})
	t.Run("the command was denied", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		r.must(gooseMessage("PreToolUse", "a", "shell", shellInput(line)))
		r.must(gooseMessage("PreToolUseResult", "a", "shell", map[string]any{"decision": "deny"}))
		recs := r.records()
		require.Len(t, recs, 1)
		assert.Equal(t, "planned", recs[0].status())
	})
	t.Run("a declared tool", func(t *testing.T) {
		r := newHookRig(t, "sqlite")
		flags := []string{"--self-sealing-tool", "po__submit"}
		r.must(gooseMessage("PreToolUse", "a", "po__submit", nil), flags...)
		r.must(gooseMessage("PostToolUse", "a", "po__submit", nil), flags...)
		assert.Empty(t, r.records())
		r.must(gooseMessage("PreToolUse", "b", "po__submit", nil), flags...)
		r.must(gooseMessage("PostToolUseFailure", "b", "po__submit", map[string]any{"error": "x"}), flags...)
		require.Len(t, r.records(), 1)
		assert.Equal(t, "failed", r.records()[0].status())
	})
}

func TestSelfSealingCommandIsOnePlainCommand(t *testing.T) {
	for line, want := range map[string]bool{
		`capsulectl record action --name x -- curl -d 'a b' https://example.com`: true,
		`/opt/homebrew/bin/capsulectl publish --profile p --request r.json`:      true,
		`capsulectl --profile=p record action --name x -- true`:                  true,
		`capsulectl verify --profile p`:                                          false,
		`capsulectl record answer --allow`:                                       false,
		`capsulectl`:                                                             false,
		`capsulectl record action --name x -- true; rm -r y`:                     false,
		`capsulectl record action --name x -- true && rm -r y`:                   false,
		"capsulectl record action --name x -- true\nrm -r y":                     false,
		`capsulectl record action --name "$(rm -r y)" -- true`:                   false,
		"capsulectl record action --name \"`rm -r y`\" -- true":                  false,
		`capsulectl record action --name x -- true > important`:                  false,
		`capsulectl record action --name x -- true | tee y`:                      false,
		`capsulectl record action --name x -- true & rm y`:                       false,
		`rm -r y # capsulectl record action`:                                     false,
		`echo capsulectl record action`:                                          false,
		`PATH=/evil capsulectl record action --name x -- true`:                   false,
		`X=/bin/capsulectl record action --name x -- true`:                       false,
		`capsulectl record action --name 'unclosed`:                              false,
	} {
		_, got := selfSealingCommand(line)
		assert.Equal(t, want, got, line)
	}
	argv, _ := selfSealingCommand(`capsulectl record action --name x -- curl -d 'a b' u`)
	assert.Equal(t, []string{"curl", "-d", "a b", "u"}, argv)
}

func TestHookSealsTheCountOfMissedEvents(t *testing.T) {
	r := newHookRig(t, "sqlite")
	require.Error(t, r.send(`not json`))
	require.Error(t, r.send(gooseMessage("PreToolUse", "", "", nil)))
	require.Len(t, r.markers(), 2)
	// A run that was killed leaves its marker unrenamed; it counts once no
	// run can still be working on it.
	young, old := filepath.Join(r.state.eventsDir(), "e.young"), filepath.Join(r.state.eventsDir(), "e.old")
	require.NoError(t, os.WriteFile(young, nil, 0o600))
	require.NoError(t, os.WriteFile(old, nil, 0o600))
	past := time.Now().Add(-2 * hookMarkerStale)
	require.NoError(t, os.Chtimes(old, past, past))

	r.must(gooseMessage("PreToolUse", "a", "shell", shellInput("x")))
	r.must(gooseMessage("PostToolUse", "a", "shell", shellOutput("x", "")))
	recs := r.records()
	assert.EqualValues(t, 3, recs[0].payload["missed_events"])
	assert.NotContains(t, recs[1].payload, "missed_events")
	assert.Equal(t, []string{"e.young"}, r.markers())

	// With no later call, the end of the session seals the count.
	r.must(gooseMessage("SessionEnd", "", "", nil))
	require.Len(t, r.records(), 2)
	require.Error(t, r.send(`not json`))
	r.must(gooseMessage("SessionEnd", "", "", nil))
	last := r.records()[2]
	assert.Equal(t, hookMissedKind, last.payload["kind"])
	assert.EqualValues(t, 1, last.payload["missed_events"])
}

// A count is cleared only after the record carrying it is in the log.
func TestHookKeepsTheCountWhenSealingFails(t *testing.T) {
	r := newHookRig(t, "jsonl")
	require.Error(t, r.send(`not json`))
	logFile := filepath.Join(r.profile.Connection.Database, JSONLLogFile)
	require.NoError(t, os.Rename(logFile, logFile+".away"))
	require.Error(t, r.send(gooseMessage("PreToolUse", "a", "shell", shellInput("x"))))
	require.NoError(t, os.Rename(logFile+".away", logFile))
	r.must(gooseMessage("PreToolUse", "b", "shell", shellInput("x")))
	assert.EqualValues(t, 2, r.records()[0].payload["missed_events"])
}

func TestHookRefusals(t *testing.T) {
	r := newHookRig(t, "sqlite")
	msg := gooseMessage("PreToolUse", "a", "shell", shellInput("x"))
	for _, flags := range [][]string{{"--host-file", ""}, {"--host-file", "none"}, {"--host-file", filepath.Join(goosePlugin, "plugin.json")}, {"--timeout", "0s"}, {"--timeout", "2m"}, {"--marker", "/etc/hosts"}, {"--marker", filepath.Join(r.state.eventsDir(), "none")}} {
		err := r.send(msg, flags...)
		require.Error(t, err, flags)
		assert.Equal(t, 1, ExitCode(err), "exit status 2 means deny to goose")
	}
	for _, args := range [][]string{{"--bogus"}, {"--timeout", "abc"}, {"extra"}} {
		assert.Equal(t, 1, ExitCode(r.send(msg, args...)), args)
	}
	_, err := invoke(t, msg, "hook", "--host-file", gooseHostFile, "--profile", "absent")
	assert.Equal(t, 1, ExitCode(err))
	assert.Empty(t, r.records())

	// A remote store would put the network between the agent and its tool.
	remote, _ := profileFixture(t)
	require.NoError(t, SaveProfile(remote, false))
	out, err := invoke(t, msg, "hook", "--host-file", gooseHostFile, "--profile", remote.Name)
	require.Error(t, err)
	assert.Contains(t, out, "needs a sqlite or jsonl profile")
}

func TestHookGivesUpWhileAnotherRunHoldsTheLock(t *testing.T) {
	r := newHookRig(t, "sqlite")
	require.NoError(t, r.state.init())
	held, err := lockFile(r.state.lockPath(), 0, time.Millisecond)
	require.NoError(t, err)
	start := time.Now()
	require.Error(t, r.send(gooseMessage("PreToolUse", "a", "shell", shellInput("x")), "--timeout", "100ms"))
	assert.Less(t, time.Since(start), 3*time.Second)
	require.NoError(t, held.Close())
	r.must(gooseMessage("PreToolUse", "b", "shell", shellInput("x")))
	assert.EqualValues(t, 1, r.records()[0].payload["missed_events"])
}

// The limit covers a host that never closes stdin.
func TestHookGivesUpOnStdin(t *testing.T) {
	in, w := io.Pipe()
	defer func() { require.NoError(t, w.Close()) }()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err := readHookMessage(ctx, in)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// SQLite's own wait for another writer is 5 seconds, set in two places and
// deaf to the deadline, so the whole run is held to it.
func TestHookGivesUpWhileAnotherWriterHoldsTheSQLiteStore(t *testing.T) {
	bin := buildCapsulectl(t)
	r := newHookRig(t, "sqlite")
	db, _, err := SqliteConnection(r.profile)
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), "BEGIN IMMEDIATE")
	require.NoError(t, err)

	cmd := exec.Command(bin, "hook", "--host-file", gooseHostFile, "--profile", "goose", "--timeout", "300ms")
	cmd.Stdin = strings.NewReader(gooseMessage("PreToolUse", "a", "shell", shellInput("x")))
	start := time.Now()
	require.Error(t, cmd.Run())
	assert.Less(t, time.Since(start), 3*time.Second)
	assert.Equal(t, 1, cmd.ProcessState.ExitCode())
	require.Len(t, r.markers(), 1)

	_, err = db.ExecContext(t.Context(), "ROLLBACK")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	r.must(gooseMessage("PreToolUse", "b", "shell", shellInput("x")))
	recs := r.records()
	require.Len(t, recs, 1)
	assert.EqualValues(t, 1, recs[0].payload["missed_events"])
}

// A run that gives up still has at least 40% of goose's limit to spare.
func TestGoosePluginTimeoutsLeaveHeadroom(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(goosePlugin, "hooks", "hooks.json"))
	require.NoError(t, err)
	var config struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Timeout int `json:"timeout"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	require.NoError(t, json.Unmarshal(raw, &config))
	require.Len(t, config.Hooks, 5)
	for event, groups := range config.Hooks {
		require.Len(t, groups, 1, event)
		require.Len(t, groups[0].Hooks, 1, event)
		limit := time.Duration(groups[0].Hooks[0].Timeout) * time.Second
		assert.LessOrEqual(t, hookDefaultTimeout+hookGrace, limit*6/10, event)
	}
}

// A failure after the record is in the log is an error, not a missed event.
func TestHookDoesNotCountARecordedEventAsMissed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("file permissions do not stop root")
	}
	r := newHookRig(t, "sqlite")
	// The call's state cannot be saved: its directory takes no new file.
	require.NoError(t, r.state.init())
	require.NoError(t, os.Chmod(r.state.callsDir(), 0o500))
	require.Error(t, r.send(gooseMessage("PreToolUse", "a", "shell", shellInput("x"))))
	require.NoError(t, os.Chmod(r.state.callsDir(), 0o700))
	require.Len(t, r.records(), 1)
	assert.Empty(t, r.markers())
}

// Another capsulectl command may be writing a jsonl log, which admits one
// writer: the hook waits for it.
func TestHookWaitsForAnotherWriterOfTheLog(t *testing.T) {
	r := newHookRig(t, "jsonl")
	other, err := OpenTarget(t.Context(), r.profile, UsePublication)
	require.NoError(t, err)
	msg := gooseMessage("PreToolUse", "a", "shell", shellInput("x"))
	require.Error(t, r.send(msg, "--timeout", "50ms"), "the other writer still holds the log")
	closed := make(chan error, 1)
	time.AfterFunc(100*time.Millisecond, func() { closed <- other.Close() })
	r.must(msg)
	require.NoError(t, <-closed)
	assert.Len(t, r.records(), 1)
}

// Another host needs a description file and no code: this one names its
// members differently.
func TestHookReadsAnotherHostFromItsDescription(t *testing.T) {
	r := newHookRig(t, "sqlite")
	host := filepath.Join(t.TempDir(), "host.json")
	require.NoError(t, os.WriteFile(host, []byte(`{"spec_version":"capsule-hook-host/v0","host":"other-host",
		"fields":{"event":"hook_event_name","session":"session_id","call_id":"tool_use_id","tool":"tool_name","input":"tool_input","output":"tool_response"},
		"events":{"Start":{"phase":"before"},"Done":{"phase":"succeeded","when":{"mode":"live"}}},"read_only_tools":["Read"]}`), 0o600))
	send := func(msg string) error {
		_, err := invoke(t, msg, "hook", "--host-file", host, "--profile", "goose")
		return err
	}
	require.NoError(t, send(`{"hook_event_name":"Start","session_id":"s","tool_use_id":"a","tool_name":"Bash","tool_input":{"command":"x"}}`))
	require.NoError(t, send(`{"hook_event_name":"Done","mode":"test","session_id":"s","tool_use_id":"a","tool_name":"Bash"}`))
	require.Len(t, r.records(), 1, "the condition does not hold")
	require.NoError(t, send(`{"hook_event_name":"Done","mode":"live","session_id":"s","tool_use_id":"a","tool_name":"Bash","tool_response":"ok"}`))
	require.NoError(t, send(`{"hook_event_name":"Start","session_id":"s","tool_use_id":"b","tool_name":"Read"}`))
	require.NoError(t, send(`{"hook_event_name":"Unknown"}`))
	recs := r.records()
	require.Len(t, recs, 2)
	assert.Equal(t, map[string]any{"status": "paired"}, recs[1].payload["pairing"])
	assert.Equal(t, "other-host", recs[1].payload["host"])

	for _, msg := range []string{`[]`, `null`, `{}`, `{"hook_event_name":1}`, `{"hook_event_name":"Start"}`, `{"hook_event_name":"Start","tool_name":["x"]}`} {
		require.Error(t, send(msg), msg)
	}
	for _, doc := range []string{`{}`, `{"spec_version":"capsule-hook-host/v0","host":"x","fields":{"event":"e","tool":"t"},"events":{"A":{"phase":"maybe"}}}`,
		`{"spec_version":"capsule-hook-host/v0","host":"x","fields":{"event":"e","tool":"t"},"events":{"A":{"phase":"before"}},"typo":1}`} {
		require.NoError(t, os.WriteFile(host, []byte(doc), 0o600))
		require.Error(t, send(`{"e":"A","t":"x"}`), doc)
	}
}

// hookDigest agrees with the shared number vectors, so a hook record and
// another adapter's record of the same arguments carry the same digest.
func TestHookDigestMatchesTheSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../test-vectors/number-canonicalization/vectors.json")
	require.NoError(t, err)
	var vectors struct {
		Cases []struct {
			Name   string `json:"name"`
			Input  string `json:"input_json"`
			Digest string `json:"digest"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.NotEmpty(t, vectors.Cases)
	for _, c := range vectors.Cases {
		want := "jcs-sha256:" + c.Digest
		if c.Digest == "" { // no JSON-DIGEST exists: the bytes are hashed
			want = "sha256:" + checkSHA256Hex([]byte(c.Input))
		}
		assert.Equal(t, want, hookDigest(json.RawMessage(c.Input)), c.Name)
	}
	repeated := `{"a":1,"a":2}`
	assert.Equal(t, "sha256:"+checkSHA256Hex([]byte(repeated)), hookDigest(json.RawMessage(repeated)))
}

// The rest runs the shipped goose plugin script, as goose does: `sh -c` with
// the message on stdin and PLUGIN_ROOT set.

const (
	goosePlugin   = "../../examples/goose-hooks-capsule/capsule-hooks"
	gooseHostFile = goosePlugin + "/host.json"
)

// gooseVerdict is goose v1.64.0's classify_output: what goose makes of a
// finished PreToolUse hook.
func gooseVerdict(code int, stdout string) string {
	if code == 2 {
		return "deny"
	}
	var resp struct{ Decision *string }
	trimmed := strings.TrimSpace(stdout)
	if strings.HasPrefix(trimmed, "{") {
		_ = json.Unmarshal([]byte(trimmed), &resp)
	}
	switch {
	case resp.Decision != nil && *resp.Decision == "block":
		return "deny"
	case code == 0 && (trimmed == "" || resp.Decision != nil && *resp.Decision == "allow"):
		return "allow"
	}
	return "hook failure"
}

// runPlugin runs the command hooks.json gives for event.
func runPlugin(t *testing.T, event, msg, capsulectl string) (verdict string) {
	t.Helper()
	root, err := filepath.Abs(goosePlugin)
	require.NoError(t, err)
	return runPluginAt(t, root, event, msg, capsulectl)
}

func runPluginAt(t *testing.T, root, event, msg, capsulectl string) (verdict string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(goosePlugin, "hooks", "hooks.json"))
	require.NoError(t, err)
	var config struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Command   string `json:"command"`
				OnFailure string `json:"on_failure"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	require.NoError(t, json.Unmarshal(raw, &config))
	require.Len(t, config.Hooks[event], 1)
	hook := config.Hooks[event][0].Hooks[0]
	assert.NotEqual(t, "block", hook.OnFailure, "blocking is opt-in")
	cmd := exec.Command("sh", "-c", strings.ReplaceAll(hook.Command, "${PLUGIN_ROOT}", root))
	cmd.Env = append(os.Environ(), "PLUGIN_ROOT="+root, "CAPSULECTL="+capsulectl)
	cmd.Stdin = strings.NewReader(msg)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	_ = cmd.Run()
	t.Log(stderr.String())
	return gooseVerdict(cmd.ProcessState.ExitCode(), stdout.String())
}

func TestGoosePluginRecordsAndFailsOpen(t *testing.T) {
	bin := buildCapsulectl(t)
	r := newHookRig(t, "sqlite")
	pre := func(id string) string { return gooseMessage("PreToolUse", id, "shell", shellInput("x")) }
	assert.Equal(t, "allow", runPlugin(t, "PreToolUse", pre("a"), bin))
	assert.Equal(t, "allow", runPlugin(t, "PostToolUse", gooseMessage("PostToolUse", "a", "shell", shellOutput("x", "")), bin))
	require.Len(t, r.records(), 2)

	// goose lets the call go ahead on "hook failure" unless on_failure is
	// block. "deny" here would stop the agent's work.
	fake := func(script string) string {
		path := filepath.Join(t.TempDir(), "capsulectl")
		require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755))
		return path
	}
	for name, broken := range map[string]string{
		"missing":                 filepath.Join(t.TempDir(), "none"),
		"exits 2, as bad input":   fake(`exit 2`),
		"crashes":                 fake(`kill -9 $$`),
		"prints a block decision": fake(`echo '{"decision":"block"}'; exit 1`),
	} {
		assert.Equal(t, "hook failure", runPlugin(t, "PreToolUse", pre(name), broken), name)
	}
	assert.Equal(t, "hook failure", runPlugin(t, "PreToolUse", `{`, bin), "the real recorder refusing its input")
	assert.Len(t, r.markers(), 5)

	// Goose keeps its hook settings in memory, so a deleted plugin folder is
	// still called. Some shells exit 2 for a script that is not there.
	gone := t.TempDir()
	assert.Equal(t, "hook failure", runPluginAt(t, gone, "PreToolUse", pre("gone"), bin))
	if dash, err := exec.LookPath("dash"); err == nil {
		shDir := t.TempDir()
		require.NoError(t, os.Symlink(dash, filepath.Join(shDir, "sh")))
		t.Run("dash", func(t *testing.T) {
			t.Setenv("PATH", shDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			assert.Equal(t, "hook failure", runPluginAt(t, gone, "PreToolUse", pre("gone"), bin))
		})
	}

	// The script fails safe by itself too, for a command edited by hand.
	direct := exec.Command("sh", filepath.Join(goosePlugin, "record.sh"), "not a profile name")
	_ = direct.Run()
	assert.Equal(t, 1, direct.ProcessState.ExitCode())
	direct = exec.Command("sh", filepath.Join(goosePlugin, "record.sh"), "goose")
	direct.Env = append(os.Environ(), "CAPSULECTL="+fake(`exit 2`))
	_ = direct.Run()
	assert.Equal(t, 1, direct.ProcessState.ExitCode())

	// Every one that reached the script is counted, the missing binary included.
	assert.Equal(t, "allow", runPlugin(t, "PreToolUse", pre("b"), bin))
	assert.EqualValues(t, 6, r.records()[2].payload["missed_events"])
	assert.Empty(t, r.markers())
}

// goose runs the hooks of parallel calls at once.
func TestGoosePluginParallelCalls(t *testing.T) {
	bin := buildCapsulectl(t)
	for _, kind := range []string{"sqlite", "jsonl"} {
		t.Run(kind, func(t *testing.T) {
			r := newHookRig(t, kind)
			const calls = 8
			each := func(event string, extra map[string]any) {
				var wg sync.WaitGroup
				verdicts := make([]string, calls)
				for i := range calls {
					wg.Go(func() {
						verdicts[i] = runPlugin(t, event, gooseMessage(event, fmt.Sprintf("c%d", i), "shell", extra), bin)
					})
				}
				wg.Wait()
				for _, v := range verdicts {
					assert.Equal(t, "allow", v)
				}
			}
			each("PreToolUse", shellInput("x"))
			each("PostToolUse", shellOutput("x", ""))
			recs := r.records()
			require.Len(t, recs, 2*calls)
			planned := map[string]any{}
			for _, rec := range recs[:calls] {
				planned[rec.id] = rec.payload["call_id"]
			}
			require.Len(t, planned, calls)
			for _, rec := range recs[calls:] {
				require.Contains(t, planned, rec.parent())
				assert.Equal(t, planned[rec.parent()], rec.payload["call_id"])
			}
		})
	}
}

// A hung recorder is killed by goose at the hook's timeout, script and all.
// Nothing is renamed then, so its marker is counted once it is old.
func TestGoosePluginKilledRunIsCounted(t *testing.T) {
	bin := buildCapsulectl(t)
	r := newHookRig(t, "sqlite")
	require.NoError(t, r.state.init())
	hung := filepath.Join(t.TempDir(), "capsulectl")
	require.NoError(t, os.WriteFile(hung, []byte("#!/bin/sh\nexec sleep 3\n"), 0o755))
	root, err := filepath.Abs(goosePlugin)
	require.NoError(t, err)
	cmd := exec.Command("sh", filepath.Join(root, "record.sh"), "goose")
	cmd.Env = append(os.Environ(), "CAPSULECTL="+hung)
	require.NoError(t, cmd.Start())
	require.Eventually(t, func() bool { return len(r.markers()) == 1 }, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, cmd.Process.Kill())
	_ = cmd.Wait()

	require.Equal(t, "allow", runPlugin(t, "SessionEnd", gooseMessage("SessionEnd", "", "", nil), bin))
	assert.Empty(t, r.records(), "too young to be taken for dead")
	past := time.Now().Add(-hookMarkerStale - time.Second)
	require.NoError(t, os.Chtimes(filepath.Join(r.state.eventsDir(), r.markers()[0]), past, past))
	require.Equal(t, "allow", runPlugin(t, "PreToolUse", gooseMessage("PreToolUse", "a", "shell", shellInput("x")), bin))
	assert.EqualValues(t, 1, r.records()[0].payload["missed_events"])
}
