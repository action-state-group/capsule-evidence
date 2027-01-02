// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	aacverify "github.com/action-state-group/agent-action-capsule/go/verify"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// atifRig is one profile with an initialized store.
type atifRig struct {
	t       *testing.T
	profile Profile
	config  string // its own, so that a test can go back to an earlier rig
}

// atifRecord is one log entry as a reader sees it.
type atifRecord struct {
	id      string
	raw     artifact.Record
	capsule map[string]any
	payload map[string]any
}

func (r atifRecord) effect(name string) any {
	effect, _ := r.capsule["effect"].(map[string]any)
	return effect[name]
}

func (r atifRecord) outcome() any {
	result, _ := r.payload["result"].(map[string]any)
	return result["outcome"]
}

func newATIFRig(t *testing.T, kind string) *atifRig {
	t.Helper()
	config := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("XDG_STATE_HOME", filepath.Join(config, "state"))
	p, _ := profileFixture(t)
	p.Name, p.Type = "runs", kind
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	if kind == "jsonl" {
		p.Log = LogCLL
	}
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "store", "init", "--profile", p.Name)
	require.NoError(t, err)
	return &atifRig{t: t, profile: p, config: config}
}

func (r *atifRig) try(path string, flags ...string) (string, error) {
	r.t.Helper()
	r.t.Setenv("XDG_CONFIG_HOME", r.config)
	r.t.Setenv("XDG_STATE_HOME", filepath.Join(r.config, "state"))
	return invoke(r.t, "", append([]string{"import", "atif", "--file", path, "--profile", "runs"}, flags...)...)
}

func (r *atifRig) must(path string, flags ...string) atifReport {
	r.t.Helper()
	out, err := r.try(path, flags...)
	require.NoError(r.t, err, out)
	var report atifReport
	require.NoError(r.t, json.Unmarshal([]byte(out), &report), out)
	assert.Equal(r.t, report.Actions, report.Recorded+report.SkippedReads+report.CopiedSteps+report.AlreadyRecorded+report.RecordedLive, "every action is accounted for")
	return report
}

func (r *atifRig) records() []atifRecord {
	r.t.Helper()
	target, err := OpenTarget(r.t.Context(), r.profile, UseRead)
	require.NoError(r.t, err)
	defer func() { require.NoError(r.t, target.Close()) }()
	var out []atifRecord
	require.NoError(r.t, checkScan(r.t.Context(), targetCheckLog{target}, func(id string, rec artifact.Record, payload map[string]any) bool {
		capsule, err := emit.DecodePayload(rec.Capsule)
		require.NoError(r.t, err)
		out = append(out, atifRecord{id: id, raw: rec, capsule: capsule, payload: payload})
		return false
	}))
	return out
}

// publish seals a record the import did not make, in the shape a live
// recorder gives it when payload is one of its payloads.
func (r *atifRig) publish(payload map[string]any, status emit.EffectStatus) string {
	r.t.Helper()
	target, err := OpenTarget(r.t.Context(), r.profile, UsePublication)
	require.NoError(r.t, err)
	defer func() { require.NoError(r.t, target.Close()) }()
	key, err := PrivateKey(r.profile.Signing)
	require.NoError(r.t, err)
	body, err := json.Marshal(payload)
	require.NoError(r.t, err)
	effect := &emit.Effect{Type: "tool", Status: status, IrreversibilityClass: emit.IrreversibilityOneWayConsequential}
	if status != emit.EffectPlanned {
		effect.EffectAttestation = emit.AttestationRuntimeClaimed
	}
	var outcome []artifact.Artifact
	if status == emit.EffectConfirmed {
		effect.ResponseDigest, err = emit.DigestJSON(json.RawMessage(`{}`))
		require.NoError(r.t, err)
		outcome = []artifact.Artifact{{Name: "tool_outcome", Binding: artifact.EffectResponseDigest, State: artifact.Present, Content: []byte(`{}`)}}
	}
	now := time.Now().UTC()
	pub, err := target.Publish(r.t.Context(), Request{Version: "capsule-seal-request/v1", Payload: body, Artifacts: outcome, Capsule: emit.Input{
		ActionID: fmt.Sprintf("live:%d", now.UnixNano()), ActionType: emit.ActionTypeFYI, Operator: "o", Developer: "d", Timestamp: now, Effect: effect,
	}}, key)
	require.NoError(r.t, err)
	return pub.CapsuleID
}

func livePayload(session, call, tool, args, phase string) map[string]any {
	return map[string]any{"kind": "hook-tool-call/v0", "host": "some-host", "phase": phase, "session_id": session, "call_id": call, "tool": tool, "input_digest": hookDigest(json.RawMessage(args))}
}

const (
	atifMetaLine  = `{"type":"meta","meta":{"schema_version":"ATIF-v2.0","document_type":"trajectories"}}`
	atifStartTime = `"start_time":"2026-12-01T10:00:00Z"`
)

// atifRun is a one-trajectory document with one step per action.
func atifRun(actions ...string) string {
	return atifRunWith(`"agent":{"name":"my-agent"}`, actions...)
}

func atifRunWith(trajectory string, actions ...string) string {
	lines := []string{atifMetaLine, fmt.Sprintf(`{"type":"trajectory","session_id":"s1","trajectory_id":"t1","trajectory":{%s,"step_count":%d,%s}}`, trajectory, len(actions), atifStartTime)}
	for i, a := range actions {
		lines = append(lines, fmt.Sprintf(`{"type":"step","session_id":"s1","trajectory_id":"t1","step":{"step_id":%d,"source":"agent","actions":[%s]}}`, i+1, a))
	}
	return strings.Join(lines, "\n") + "\n"
}

func writeATIF(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "run.atif.jsonl")
	require.NoError(t, os.WriteFile(path, []byte(doc), 0o600))
	return path
}

func atifFixture(name string) string {
	return filepath.Join("testdata", "atif-v2", name+".atif.jsonl")
}

// Points 1 and 2 of #1024: what every record says about where it came from.
func TestImportATIFRecordSaysWhatItIsAndCitesTheFile(t *testing.T) {
	for _, kind := range []string{"sqlite", "jsonl"} {
		t.Run(kind, func(t *testing.T) {
			r := newATIFRig(t, kind)
			path := atifFixture("session")
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			sum := sha256.Sum256(raw)
			digest := hex.EncodeToString(sum[:])

			report := r.must(path)
			assert.Equal(t, digest, report.FileSHA256)
			assert.Equal(t, 1, report.Recorded)
			recs := r.records()
			require.Len(t, recs, 1)
			rec := recs[0]
			mode := rec.capsule["provenance_mode"].(map[string]any)
			assert.Equal(t, "backfilled", mode["mode"])
			assert.Equal(t, "self_attested", mode["time_rung"])
			assert.Equal(t, "2026-10-30T18:00:04Z", mode["source_asserted_at"], "the action gives an end time only")
			ref := mode["source_ref"].(map[string]any)
			assert.Equal(t, digest, ref["digest"])
			assert.Equal(t, "SHA-256", ref["digest_alg"])
			assert.Equal(t, "Made from a harness log after the run, not observed live. It shows what the file said when it was imported, not that the log is true.", rec.payload["statement"])
			assert.EqualValues(t, "1", fmt.Sprint(rec.payload["trajectory"]), "its place in the file, not its id")
			assert.Equal(t, "toolu_01", rec.payload["action_id"])
			assert.Equal(t, "claude-code", rec.payload["agent"])
			assert.Equal(t, "collector", rec.capsule["provenance"])
			assert.Equal(t, "runtime_claimed", rec.effect("effect_attestation"))
			assert.NotContains(t, rec.capsule["effect"], "irreversibility_class", "the file does not give the class")

			out, err := invoke(t, "", "verify", "--profile", "runs")
			require.NoError(t, err, out)
		})
	}
}

// Every byte of the file counts, also one that no record was made from.
func TestImportATIFCheckFailsOnAnyChangedByte(t *testing.T) {
	r := newATIFRig(t, "sqlite")
	good, err := os.ReadFile(atifFixture("session"))
	require.NoError(t, err)
	path := writeATIF(t, string(good))
	r.must(path)
	out, err := r.try(path, "--check")
	require.NoError(t, err, out)
	assert.Contains(t, out, `"records_checked":1`)

	changed := 0
	for at := 0; at < len(good); at += 97 {
		bad := bytes.Clone(good)
		bad[at] ^= 1
		require.NoError(t, os.WriteFile(path, bad, 0o600))
		_, err := r.try(path, "--check")
		assert.Errorf(t, err, "byte %d", at)
		changed++
	}
	assert.Greater(t, changed, 40)

	// A change that leaves a well-formed file is told apart by the digest.
	text := strings.Replace(string(good), "All auth tests pass.", "All auth tests fail.", 1)
	require.NotEqual(t, string(good), text)
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
	out, err = r.try(path, "--check")
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "no record in this log cites these exact bytes", out)
	assert.Len(t, r.records(), 1, "--check writes nothing")
}

func TestImportATIFCheckSaysWhatHasNoRecord(t *testing.T) {
	r := newATIFRig(t, "jsonl")
	path := atifFixture("claude-code-streaming-parallel")
	r.must(path)
	out, err := r.try(path, "--check")
	require.NoError(t, err)
	assert.Contains(t, out, `"actions_without_record":3`)
	assert.Contains(t, out, `"records_checked":2`)

	// Nothing was recorded from this one, which is not a change of the file.
	reads := writeATIF(t, atifRun(`{"action_id":"a","name":"Read","canonical":{"type":"file_read","file_read":{"path":"p"}}}`))
	assert.Equal(t, 1, r.must(reads).SkippedReads)
	_, err = r.try(reads, "--check")
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "or the import recorded nothing from it")
}

// A record that cites the right file but says something else about it fails.
func TestImportATIFCheckComparesWhatTheRecordSays(t *testing.T) {
	path := writeATIF(t, atifRun(`{"action_id":"a","name":"Bash","errored":true}`))
	for name, change := range map[string]func(*atifImport, *Request){
		"as it is": nil,
		"the payload": func(imp *atifImport, req *Request) {
			a := imp.doc.Actions[0]
			a.StepID = 7
			var err error
			req.Payload, err = json.Marshal(atifPayload(imp.doc, a))
			require.NoError(t, err)
		},
		"the signed effect status": func(_ *atifImport, req *Request) {
			req.Capsule.Effect.Status, req.Capsule.Effect.EffectAttestation, req.Capsule.Effect.ResponseDigest = emit.EffectPlanned, "", ""
			req.Artifacts = nil
		},
		"the signed effect type": func(_ *atifImport, req *Request) { req.Capsule.Effect.Type = "Read" },
		"the signed time": func(_ *atifImport, req *Request) {
			req.Capsule.ProvenanceMode.SourceAssertedAt = "1999-01-01T00:00:00Z"
		},
		"the signed result": func(_ *atifImport, req *Request) {
			content := json.RawMessage(`{"outcome":"other"}`)
			var err error
			req.Capsule.Effect.ResponseDigest, err = emit.DigestJSON(content)
			require.NoError(t, err)
			req.Artifacts[0].Content = content
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newATIFRig(t, "sqlite")
			doc, err := readATIF(path, false)
			require.NoError(t, err)
			target, err := OpenTarget(t.Context(), r.profile, UsePublication)
			require.NoError(t, err)
			key, err := PrivateKey(r.profile.Signing)
			require.NoError(t, err)
			imp := atifImport{doc: doc, operator: "o", developer: "d"}
			req, err := imp.request(doc.Actions[0], time.Now())
			require.NoError(t, err)
			if change != nil {
				change(&imp, &req)
			}
			pub, err := target.Publish(t.Context(), req, key)
			require.NoError(t, err)
			require.NoError(t, target.Close())
			_, err = r.try(path, "--check")
			if change == nil {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, SafeError(err), pub.CapsuleID)
		})
	}
}

// Point 3: an outcome is read, never guessed.
func TestImportATIFOutcomes(t *testing.T) {
	for _, c := range []struct{ name, action, outcome, status string }{
		{"output", `"output":[{"type":"text","text":"ok"}]`, "finished", "confirmed"},
		{"exit code zero", `"canonical":{"type":"shell_command","shell_command":{"command":"x","exit_code":0}}`, "finished", "confirmed"},
		{"a command that printed nothing", `"errored":false,"end_time":"2026-12-01T10:00:09Z"`, "finished", "confirmed"},
		{"output taken out of the file", `"modified_fields":{"output":{"redactions":[{}]}}`, "finished", "confirmed"},
		{"errored", `"errored":true`, "errored", "failed"},
		{"errored with output", `"errored":true,"output":[{"type":"text","text":"Exit code 1"}]`, "errored", "failed"},
		{"error", `"error":{"message":"boom"}`, "errored", "failed"},
		{"exit code", `"errored":false,"output":[],"canonical":{"type":"shell_command","shell_command":{"command":"x","exit_code":2}}`, "errored", "failed"},
		{"exit code as a string", `"canonical":{"type":"script_exec","script_exec":{"exit_code":"3"}}`, "errored", "failed"},
		{"http status", `"output":[],"canonical":{"type":"web_fetch","web_fetch":{"method":"POST","url":"u","response_status":500}}`, "errored", "failed"},
		{"a failed part of a batch", `"output":[],"canonical":{"type":"multi","multi":{"actions":[{"type":"file_read","file_read":{}},{"type":"shell_command","shell_command":{"exit_code":1}}]}}`, "errored", "failed"},
		{"rejected", `"approval":{"decision":"rejected","authority":"user"}`, "rejected", "planned"},
		{"rejected with the harness's message", `"errored":true,"output":[{"type":"text","text":"no"}],"approval":{"decision":"rejected","authority":"policy"}`, "rejected", "planned"},
		{"approval timeout", `"approval":{"decision":"timeout","authority":"user"}`, "approval_timeout", "planned"},
		{"approved, no result", `"approval":{"decision":"approved","authority":"user"}`, "no_result", "planned"},
		{"a mark on the output that says nothing", `"modified_fields":{"output":null,"output.x":{}}`, "no_result", "planned"},
		{"exit code zero with a fraction", `"canonical":{"shell_command":{"exit_code":0.0}}`, "finished", "confirmed"},
		{"nothing", `"arguments":{}`, "no_result", "planned"},
		{"null is absent", `"output":null,"errored":null,"error":null,"approval":null`, "no_result", "planned"},
		{"an end time is not a result", `"end_time":"2026-12-01T10:00:09Z"`, "no_result", "planned"},
		{"another case is another member", `"Errored":false,"Output":[]`, "no_result", "planned"},
		{"background task", `"task_detached":true,"task_id":"bg1","output":[{"type":"text","text":"started"}]`, "detached", "dispatched"},
		{"background task that failed to start", `"task_detached":true,"errored":true`, "errored", "failed"},
		{"rejected, yet it ran", `"approval":{"decision":"rejected","authority":"user"},"canonical":{"type":"shell_command","shell_command":{"command":"x","exit_code":0}}`, "unclear", "planned"},
		{"unknown decision", `"approval":{"decision":"maybe","authority":"user"},"output":[]`, "unclear", "planned"},
		{"rejected, yet started in the background", `"approval":{"decision":"rejected","authority":"user"},"task_detached":true`, "unclear", "planned"},
		{"timed out, yet started in the background", `"approval":{"decision":"timeout","authority":"user"},"task_detached":true`, "unclear", "planned"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newATIFRig(t, "jsonl")
			report := r.must(writeATIF(t, atifRun(`{"action_id":"a","name":"Tool",`+c.action+`}`)))
			assert.Equal(t, map[atifOutcome]int{atifOutcome(c.outcome): 1}, report.Outcomes)
			recs := r.records()
			require.Len(t, recs, 1)
			assert.Equal(t, c.outcome, recs[0].outcome())
			assert.Equal(t, c.status, recs[0].effect("status"))
		})
	}
}

func TestImportATIFKeepsTheApproval(t *testing.T) {
	r := newATIFRig(t, "jsonl")
	r.must(writeATIF(t, atifRun(`{"action_id":"a","name":"Bash","approval":{"decision":"rejected","authority":"user","reason":"private reason","reviewer":"a person"}}`)))
	assert.Equal(t, map[string]any{"decision": "rejected", "authority": "user"}, r.records()[0].payload["approval"])
}

// Point 4: changes are recorded, plain reads skipped, unknown is a change.
func TestImportATIFWhichActions(t *testing.T) {
	canonical := func(kind, detail string) string {
		return `"canonical":{"type":"` + kind + `","` + kind + `":{` + detail + `}}`
	}
	tools := func(def string) string { return `"agent":{"name":"x","tools":[{"name":"T",` + def + `}]}` }
	plain := `"agent":{"name":"x"}`
	for _, c := range []struct {
		name, trajectory, action string
		read                     bool
	}{
		{"nothing known", plain, ``, false},
		{"file read", plain, canonical("file_read", `"path":"p"`), true},
		{"file search", plain, canonical("file_search", `"query":"q"`), true},
		{"file list", plain, canonical("file_list", `"directory":"d"`), true},
		{"task status", plain, canonical("task_status", `"task_id":"b"`), true},
		{"web search", plain, canonical("search", `"query":"q","source":"web"`), true},
		{"database search may be any SQL", plain, canonical("search", `"query":"DELETE FROM t","source":"database"`), false},
		{"search of something unnamed", plain, canonical("search", `"query":"q"`), false},
		{"GET", plain, canonical("web_fetch", `"url":"u","method":"GET"`), true},
		{"POST", plain, canonical("web_fetch", `"url":"u","method":"POST"`), false},
		{"fetch with no method may be a POST", plain, canonical("web_fetch", `"url":"u"`), false},
		{"file write", plain, canonical("file_write", `"path":"p"`), false},
		{"file delete", plain, canonical("file_delete", `"path":"p"`), false},
		{"every shell call", plain, canonical("shell_command", `"command":"ls"`), false},
		{"subagent", plain, canonical("subagent", `"agent_name":"a"`), false},
		{"an unknown type", plain, canonical("teleport", ``), false},
		{"a read type over a write", plain, `"canonical":{"type":"file_read","shell_command":{"command":"c"}}`, false},
		{"two variants", plain, `"canonical":{"type":"file_read","file_read":{"path":"p"},"shell_command":{"command":"c"}}`, false},
		{"two variants, the read last", plain, `"canonical":{"type":"file_read","shell_command":{"command":"c"},"file_read":{"path":"p"}}`, false},
		{"a stated type that is another", plain, `"canonical":{"type":"shell_command","file_read":{"path":"p"}}`, false},
		{"a read-only mark on a batch with a write", tools(`"annotations":{"read_only_hint":true}`), canonical("multi", `"actions":[{"type":"file_read","file_read":{}},{"type":"file_write","file_write":{}}]`), false},
		{"a read-only mark on a write without detail", tools(`"annotations":{"read_only_hint":true}`), `"canonical":{"type":"file_write"}`, false},
		{"a batch of reads may leave out what was not recognized", plain, canonical("multi", `"actions":[{"type":"file_read","file_read":{}}]`), false},
		{"a read-only mark on a deletion", tools(`"annotations":{"read_only_hint":true}`), canonical("file_delete", `"path":"p"`), false},
		{"tool server tool without a hint", plain, `"canonical":{"type":"file_read","mcp":{"server_name":"s","tool_name":"read"},"file_read":{"path":"p"}}`, false},
		{"external tool without a hint", plain, `"executor":"external",` + canonical("file_read", `"path":"p"`), false},
		{"tool server named in the tool list", tools(`"mcp_server":"s"`), canonical("file_read", `"path":"p"`), false},
		{"tool server tool with a hint", tools(`"mcp_server":"s","annotations":{"read_only_hint":true}`), ``, true},
		{"hint in the other spelling", tools(`"annotations":{"readOnlyHint":true}`), ``, true},
		{"hint says it changes", tools(`"annotations":{"read_only_hint":false}`), canonical("file_read", `"path":"p"`), false},
		{"hints disagree", tools(`"annotations":{"read_only_hint":true,"destructive_hint":true}`), ``, false},
		{"hint is not a boolean", tools(`"annotations":{"read_only_hint":"true"}`), ``, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			action := strings.TrimSuffix(`{"action_id":"a","name":"T",`+c.action, ",") + "}"
			doc, err := parseATIF(strings.NewReader(atifRunWith(c.trajectory, action)), false)
			require.NoError(t, err)
			require.Len(t, doc.Actions, 1)
			for range 100 { // the order of a map's members varies
				doc, err = parseATIF(strings.NewReader(atifRunWith(c.trajectory, action)), false)
				require.NoError(t, err)
				require.Equal(t, c.read, doc.Actions[0].ReadOnly)
			}
		})
	}
	for _, name := range []string{"mcp__unknown__read_file", "MCP_fs_read", "mcp-fs-read", "mcp:fs:read", "call_mcp_tool", "McpToolCall"} {
		doc, err := parseATIF(strings.NewReader(atifRun(`{"action_id":"a","name":"`+name+`","canonical":{"type":"file_read","file_read":{"path":"p"}}}`)), false)
		require.NoError(t, err)
		assert.False(t, doc.Actions[0].ReadOnly, name)
	}
	// A mark on a tool without a name says nothing about an action without one.
	nameless, err := parseATIF(strings.NewReader(atifRunWith(`"agent":{"name":"x","tools":[{"annotations":{"read_only_hint":true}}]}`, `{"action_id":"a"}`)), false)
	require.NoError(t, err)
	assert.False(t, nameless.Actions[0].ReadOnly)
	// A tool listed twice reads only when both entries say so.
	doc, err := parseATIF(strings.NewReader(atifRunWith(`"agent":{"name":"x","tools":[{"name":"T"},{"name":"T","annotations":{"read_only_hint":true}}]}`, `{"action_id":"a","name":"T"}`)), false)
	require.NoError(t, err)
	assert.False(t, doc.Actions[0].ReadOnly)
}

func TestImportATIFCountsSkippedReads(t *testing.T) {
	path := atifFixture("claude-code-streaming-parallel")
	r := newATIFRig(t, "jsonl")
	report := r.must(path)
	assert.Equal(t, 3, report.SkippedReads)
	assert.Equal(t, 2, report.Recorded)
	assert.Equal(t, "Edit", r.records()[0].payload["tool"])
	report = r.must(path, "--record-reads")
	assert.Equal(t, 3, report.Recorded, "the reads that were skipped before")
	assert.Equal(t, 2, report.AlreadyRecorded)

	r = newATIFRig(t, "jsonl")
	report = r.must(path, "--read-only-tool", "Edit")
	assert.Equal(t, 3, report.SkippedReads, "Edit writes a file, whatever the operator calls it")
	assert.Equal(t, 2, report.Recorded)

	r = newATIFRig(t, "jsonl")
	report = r.must(writeATIF(t, atifRun(
		`{"action_id":"a","name":"Ls","output":[]}`,
		`{"action_id":"b","name":"Ls","canonical":{"type":"file_delete","file_delete":{"path":"p"}}}`,
		`{"action_id":"c","name":"Ls","canonical":{"type":"file_move","file_move":{}}}`)), "--read-only-tool", "Ls")
	assert.Equal(t, 1, report.SkippedReads)
	assert.Equal(t, 2, report.Recorded)
}

// Point 5: the same file, the same run exported again, and copied steps.
func TestImportATIFTwiceAddsNothing(t *testing.T) {
	for _, kind := range []string{"sqlite", "jsonl"} {
		r := newATIFRig(t, kind)
		first := r.must(atifFixture("codex-exec-json"))
		assert.Equal(t, 4, first.Recorded)
		before := r.records()
		second := r.must(atifFixture("codex-exec-json"))
		assert.Zero(t, second.Recorded)
		assert.Equal(t, 4, second.AlreadyRecorded)
		assert.Len(t, r.records(), len(before))
	}
}

// Earlier releases wrote a class into every imported record.
func TestImportATIFKnowsARecordThatStatesAClass(t *testing.T) {
	r := newATIFRig(t, "sqlite")
	path := atifFixture("codex-exec-json")
	doc, err := readATIF(path, false)
	require.NoError(t, err)
	target, err := OpenTarget(t.Context(), r.profile, UsePublication)
	require.NoError(t, err)
	key, err := PrivateKey(r.profile.Signing)
	require.NoError(t, err)
	imp := atifImport{doc: doc, target: target, key: key, operator: "o", developer: "d"}
	for _, a := range doc.Actions {
		req, err := imp.request(a, time.Now().UTC())
		require.NoError(t, err)
		req.Capsule.Effect.IrreversibilityClass = emit.IrreversibilityOneWayConsequential
		_, err = target.Publish(t.Context(), req, key)
		require.NoError(t, err)
	}
	require.NoError(t, target.Close())

	report := r.must(path)
	assert.Zero(t, report.Recorded)
	assert.Equal(t, 4, report.AlreadyRecorded)
	assert.Equal(t, 1, report.SkippedReads)
	assert.Len(t, r.records(), len(doc.Actions))
	out, err := r.try(path, "--check")
	require.NoError(t, err, out)
}

// The signed action_id still names a record whose payload was purged.
func TestImportATIFKnowsAPurgedRecord(t *testing.T) {
	r := newATIFRig(t, "sqlite")
	path := atifFixture("session")
	r.must(path)
	target, err := OpenTarget(t.Context(), r.profile, UsePublication)
	require.NoError(t, err)
	purger, ok := target.Artifacts.(interface {
		Purge(context.Context, string) error
	})
	require.True(t, ok)
	require.NoError(t, purger.Purge(t.Context(), r.records()[0].id))
	require.NoError(t, target.Close())
	require.Nil(t, r.records()[0].payload)

	assert.Equal(t, 1, r.must(path).AlreadyRecorded)
	out, err := r.try(path, "--check")
	require.NoError(t, err)
	assert.Contains(t, out, `"payloads_purged":1`)
}

func TestImportATIFSameRunExportedAgain(t *testing.T) {
	r := newATIFRig(t, "jsonl")
	done := `{"action_id":"a","name":"Bash","arguments":{"command":"x"},"output":[],` + atifStartTime + `}`
	pending := `{"action_id":"b","name":"Bash","arguments":{"command":"y"},` + atifStartTime + `}`
	later := `{"action_id":"b","name":"Bash","arguments":{"command":"y"},"output":[],` + atifStartTime + `}`
	assert.Equal(t, 2, r.must(writeATIF(t, atifRun(done, pending))).Recorded)
	report := r.must(writeATIF(t, atifRun(done, later, `{"action_id":"c","name":"Bash","output":[]}`)))
	assert.Equal(t, 1, report.AlreadyRecorded, "a is the same action in another file")
	assert.Equal(t, 2, report.Recorded, "b now has a result, and c is new")

	// Unrelated runs can repeat every id, so what only may be the same is
	// recorded, and the report says so.
	const says = "with another session, time or result"
	assert.Contains(t, strings.Join(report.Notes, " "), "1 of the new records have the trajectory")
	bare := atifRun(`{"action_id":"d","name":"Bash","output":[]}`)
	assert.NotContains(t, strings.Join(r.must(writeATIF(t, bare)).Notes, " "), says)
	report = r.must(writeATIF(t, strings.ReplaceAll(strings.ReplaceAll(bare, "10:00:00Z", "12:00:00Z"), `"session_id":"s1",`, "")))
	assert.Equal(t, 1, report.Recorded)
	assert.Contains(t, strings.Join(report.Notes, " "), says)

	// Trajectory ids repeat between runs that are not related.
	other := strings.ReplaceAll(atifRun(done), "10:00:00Z", "11:00:00Z")
	assert.Equal(t, 1, r.must(writeATIF(t, other)).Recorded)
}

func TestImportATIFCopiedSteps(t *testing.T) {
	step := func(trajectory, origin, action string) string {
		return fmt.Sprintf(`{"type":"step","trajectory_id":"%s","step":{"step_id":1,"source":"agent",%s%s,"actions":[%s]}}`, trajectory, origin, atifStartTime, action)
	}
	trajectory := func(id string) string {
		return `{"type":"trajectory","trajectory_id":"` + id + `","trajectory":{"agent":{"name":"x"}}}`
	}
	from := `"original_trajectory_id":"t1","original_trajectory_reason":"fork",`
	fromCopy := strings.Replace(from, `"t1"`, `"t2"`, 1)
	fromUnknown := strings.Replace(from, `"t1"`, `"(unknown)"`, 1)
	done := `{"action_id":"a","name":"Bash","output":[]}`
	failed := `{"action_id":"a","name":"Bash","errored":true}`
	pending := `{"action_id":"a","name":"Bash"}`
	doc := func(lines ...string) string { return strings.Join(append([]string{atifMetaLine}, lines...), "\n") }
	for _, c := range []struct {
		name, doc        string
		recorded, copied int
		note             bool
	}{
		{"a copy of a step in the file", doc(trajectory("t1"), step("t1", "", done), trajectory("t2"), step("t2", from, done)), 1, 1, false},
		{"the copy comes first", doc(trajectory("t2"), step("t2", from, done), trajectory("t1"), step("t1", "", done)), 1, 1, false},
		{"a copy made before the result came", doc(trajectory("t1"), step("t1", "", done), trajectory("t2"), step("t2", from, pending)), 1, 1, false},
		{"a copy that ended otherwise", doc(trajectory("t1"), step("t1", "", done), trajectory("t2"), step("t2", from, failed)), 2, 0, true},
		{"the original is in another file", doc(trajectory("t2"), step("t2", from, done)), 1, 0, false},
		{"two copies, no original", doc(trajectory("t2"), step("t2", from, done), trajectory("t3"), step("t3", from, done)), 1, 1, false},
		{"a copy of a copy", doc(trajectory("t1"), step("t1", "", done), trajectory("t2"), step("t2", from, done), trajectory("t3"), step("t3", fromCopy, done)), 1, 2, false},
		{"copies that name each other", doc(trajectory("t1"), step("t1", fromCopy, done), trajectory("t2"), step("t2", from, done)), 2, 0, false},
		{"an unknown origin that is in the file", doc(trajectory("t1"), step("t1", "", done), trajectory("t2"), step("t2", fromUnknown, done)), 2, 0, false},
		{"copies of an absent original, one without a result", doc(trajectory("t2"), step("t2", from, pending), trajectory("t3"), step("t3", from, done)), 1, 1, false},
		{"copies of two origins that are not named", doc(trajectory("t2"), step("t2", fromUnknown, done), trajectory("t3"), step("t3", fromUnknown, done)), 2, 0, false},
		{"a fork in its own session, times on the trajectories only", strings.ReplaceAll(strings.ReplaceAll(doc(
			strings.Replace(trajectory("t1"), `"trajectory_id"`, `"session_id":"sA","trajectory_id"`, 1), step("t1", "", done),
			strings.Replace(trajectory("t2"), `"trajectory_id"`, `"session_id":"sB","trajectory_id"`, 1), step("t2", from, done)),
			atifStartTime, `"message_id":"m"`), `"agent":{"name":"x"}`, `"agent":{"name":"x"},`+atifStartTime), 1, 1, false},
		{"the same id in an unrelated trajectory", doc(trajectory("t1"), step("t1", "", done), trajectory("t2"), step("t2", "", done)), 2, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newATIFRig(t, "jsonl")
			report := r.must(writeATIF(t, c.doc))
			assert.Equal(t, c.recorded, report.Recorded)
			assert.Equal(t, c.copied, report.CopiedSteps)
			assert.Equal(t, c.note, strings.Contains(strings.Join(report.Notes, " "), "copied steps that differ"))
		})
	}
	// The original is what is recorded, also when its copy comes first.
	o := newATIFRig(t, "jsonl")
	o.must(writeATIF(t, doc(trajectory("t2"), step("t2", from, done), trajectory("t1"), step("t1", "", done))))
	assert.Equal(t, "2", fmt.Sprint(o.records()[0].payload["trajectory"]))
	assert.NotContains(t, o.records()[0].payload, "copied")

	u := newATIFRig(t, "jsonl")
	assert.Contains(t, strings.Join(u.must(writeATIF(t, doc(trajectory("t2"), step("t2", fromUnknown, done)))).Notes, " "), "whose original the file does not name")
	assert.Equal(t, true, u.records()[0].payload["copied"])
	assert.NotContains(t, u.records()[0].payload, "original_trajectory", "it is not in the file")

	// A fork in another file, made before the result came.
	f := newATIFRig(t, "jsonl")
	f.must(writeATIF(t, doc(trajectory("t1"), step("t1", "", done))))
	report := f.must(writeATIF(t, doc(trajectory("t2"), step("t2", from, pending))))
	assert.Equal(t, 1, report.Recorded, "an unrelated run may use the same ids")
	assert.Contains(t, strings.Join(report.Notes, " "), "may be of the same action")
	report = u.must(writeATIF(t, doc(trajectory("t9"), step("t9", fromUnknown, done))))
	assert.Equal(t, 1, report.Recorded, "two origins that are not named are not the same")
	assert.NotContains(t, strings.Join(report.Notes, " "), "a record from another file")

	// Marked read-only in one trajectory and a change in the other, it is a change.
	marked := func(id, hint string) string {
		return strings.Replace(trajectory(id), `{"name":"x"}`, `{"name":"x","tools":[{"name":"Bash","annotations":{"read_only_hint":`+hint+`}}]}`, 1)
	}
	h := newATIFRig(t, "jsonl")
	assert.Equal(t, 1, h.must(writeATIF(t, doc(marked("t1", "true"), step("t1", "", done), marked("t2", "false"), step("t2", from, done)))).Recorded)

	// A differing copy of a copy is known again in another file, and so is the
	// original it leads to.
	chain := doc(trajectory("t1"), step("t1", "", done), trajectory("t2"), step("t2", from, done), trajectory("t3"), step("t3", fromCopy, failed))
	g := newATIFRig(t, "jsonl")
	assert.Equal(t, 2, g.must(writeATIF(t, chain)).Recorded)
	copied := g.records()[1].payload
	assert.Equal(t, "true 3 2 1", fmt.Sprint(copied["copied"], copied["trajectory"], copied["original_trajectory"], copied["first_trajectory"]))
	again := g.must(writeATIF(t, chain+"\n"))
	assert.Zero(t, again.Recorded)
	assert.Equal(t, 2, again.AlreadyRecorded)
	// So is one in its own session, also when its original is in another file.
	sessions := strings.NewReplacer(`"trajectory_id":"t1","trajectory"`, `"session_id":"sA","trajectory_id":"t1","trajectory"`,
		`"trajectory_id":"t2","trajectory"`, `"session_id":"sB","trajectory_id":"t2","trajectory"`,
		`"trajectory_id":"t3","trajectory"`, `"session_id":"sC","trajectory_id":"t3","trajectory"`)
	for _, run := range []string{sessions.Replace(chain), sessions.Replace(doc(trajectory("t2"), step("t2", from, done)))} {
		s := newATIFRig(t, "jsonl")
		first := s.must(writeATIF(t, run))
		again := s.must(writeATIF(t, run+"\n"))
		assert.Zero(t, again.Recorded)
		assert.Equal(t, first.Recorded, again.AlreadyRecorded)
	}

	// What an earlier import of the same file wrote is not another file's.
	both := writeATIF(t, doc(trajectory("t1"), step("t1", "", done), trajectory("t2"), step("t2", from, failed)))
	resumed := newATIFRig(t, "jsonl")
	parsed, err := readATIF(both, false)
	require.NoError(t, err)
	target, err := OpenTarget(t.Context(), resumed.profile, UsePublication)
	require.NoError(t, err)
	key, err := PrivateKey(resumed.profile.Signing)
	require.NoError(t, err)
	stopped := atifImport{doc: parsed, target: target, key: key, operator: "o", developer: "d"}
	_, err = stopped.seal(t.Context(), parsed.Actions[0], time.Now())
	require.NoError(t, err)
	require.NoError(t, target.Close())
	rest := resumed.must(both)
	assert.Equal(t, 1, rest.Recorded)
	assert.Equal(t, 1, rest.AlreadyRecorded)
	assert.NotContains(t, strings.Join(rest.Notes, " "), "a record from another file")

	// The original, imported later from its own file, is known by its home.
	r := newATIFRig(t, "jsonl")
	r.must(writeATIF(t, doc(trajectory("t2"), step("t2", from, done))))
	assert.Equal(t, 1, r.must(writeATIF(t, doc(trajectory("t1"), step("t1", "", done)))).AlreadyRecorded)
}

func TestImportATIFSkipsWhatWasRecordedLive(t *testing.T) {
	const args = `{"command":"touch a"}`
	run := atifRun(`{"action_id":"c1","name":"shell","arguments":{"command": "touch a"},"output":[]}`)

	t.Run("matched", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		r.publish(livePayload("s1", "c1", "shell", args, "before"), emit.EffectPlanned)
		r.publish(livePayload("s1", "c1", "shell", args, "after"), emit.EffectConfirmed)
		report := r.must(writeATIF(t, run))
		assert.Equal(t, 1, report.RecordedLive)
		assert.Zero(t, report.Recorded)
		assert.Empty(t, report.Notes)
		assert.Len(t, r.records(), 2)
	})
	t.Run("live outcome differs", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		r.publish(livePayload("s1", "c1", "shell", args, "after"), emit.EffectFailed)
		r.publish(livePayload("s1", "c1", "shell", args, "before"), emit.EffectPlanned)
		report := r.must(writeATIF(t, run))
		assert.Equal(t, 1, report.RecordedLive)
		assert.Equal(t, []string{"1 of the actions recorded live have another outcome in the file than in the live record; nothing was added"}, report.Notes)
	})
	t.Run("one live record, two actions with its call id", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		id := r.publish(livePayload("s1", "c1", "shell", args, "before"), emit.EffectPlanned)
		_, second, _ := strings.Cut(run, "\n")
		report := r.must(writeATIF(t, run+strings.ReplaceAll(second, `"t1"`, `"t2"`)))
		assert.Zero(t, report.RecordedLive)
		assert.Equal(t, 2, report.Recorded)
		require.Len(t, report.PossibleDuplicates, 2)
		assert.Equal(t, []string{id}, report.PossibleDuplicates[1].MayDuplicate)
	})
	t.Run("a copy of an origin that is not named", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		id := r.publish(livePayload("s1", "c1", "shell", args, "after"), emit.EffectConfirmed)
		_, second, _ := strings.Cut(run, "\n")
		second = strings.Replace(strings.ReplaceAll(second, `"t1"`, `"t2"`), `"source":"agent"`, `"source":"agent","original_trajectory_id":"(unknown)"`, 1)
		report := r.must(writeATIF(t, run+second))
		assert.Equal(t, 1, report.RecordedLive, "the action itself is still matched")
		require.Len(t, report.PossibleDuplicates, 1)
		assert.Equal(t, []string{id}, report.PossibleDuplicates[0].MayDuplicate)
	})
	t.Run("the file has no result to compare", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		r.publish(livePayload("s1", "c1", "shell", args, "after"), emit.EffectConfirmed)
		report := r.must(writeATIF(t, strings.Replace(run, `,"output":[]`, "", 1)))
		assert.Equal(t, 1, report.RecordedLive)
		assert.Empty(t, report.Notes)
	})
	t.Run("an id that may be content is not printed", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		r.publish(livePayload("s9", "c9", "shell", args, "before"), emit.EffectPlanned)
		report := r.must(writeATIF(t, strings.Replace(run, `"c1"`, `"mail bob"`, 1)))
		require.Len(t, report.PossibleDuplicates, 1)
		assert.Equal(t, textDigest("mail bob"), report.PossibleDuplicates[0].ActionID)
	})
	t.Run("live outcome missing", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		r.publish(livePayload("t1", "c1", "shell", args, "before"), emit.EffectPlanned)
		report := r.must(writeATIF(t, run))
		assert.Equal(t, 1, report.RecordedLive, "a session may be named by its trajectory id")
		assert.Contains(t, strings.Join(report.Notes, " "), "have only a planned record")
	})
	for name, live := range map[string]map[string]any{
		"another session":          livePayload("s9", "c1", "shell", args, "before"),
		"another call id":          livePayload("s1", "c9", "shell", args, "before"),
		"another tool, same call":  livePayload("s1", "c1", "bash", args, "before"),
		"another input, same call": livePayload("s1", "c1", "shell", `{}`, "before"),
	} {
		t.Run(name, func(t *testing.T) {
			r := newATIFRig(t, "jsonl")
			id := r.publish(live, emit.EffectPlanned)
			report := r.must(writeATIF(t, run))
			assert.Equal(t, 1, report.Recorded, "not certain, so it is recorded")
			require.Len(t, report.PossibleDuplicates, 1)
			assert.Equal(t, []string{id}, report.PossibleDuplicates[0].MayDuplicate)
			assert.Equal(t, r.records()[1].id, report.PossibleDuplicates[0].CapsuleID)
			assert.Contains(t, strings.Join(report.Notes, " "), "possible_duplicates")
		})
	}
	t.Run("unrelated", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		r.publish(livePayload("s9", "c1", "shell", `{}`, "before"), emit.EffectPlanned)
		report := r.must(writeATIF(t, run))
		assert.Empty(t, report.PossibleDuplicates)
		assert.Empty(t, report.Notes)
	})
	t.Run("a live record of another action of the file", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		r.publish(livePayload("s1", "c1", "shell", args, "before"), emit.EffectPlanned)
		report := r.must(writeATIF(t, atifRun(`{"action_id":"c1","name":"shell","arguments":`+args+`}`, `{"action_id":"c2","name":"shell","arguments":`+args+`}`)))
		assert.Equal(t, 1, report.RecordedLive)
		assert.Equal(t, 1, report.Recorded)
		assert.Empty(t, report.PossibleDuplicates)
	})
	t.Run("records that name no call", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		id := r.publish(map[string]any{"kind": checkRecordKind}, emit.EffectPlanned)
		report := r.must(writeATIF(t, atifRun(`{"action_id":"c1","name":"shell","output":[{"type":"text","text":"{\n  \"record_capsule_id\": \"`+id+`\"}"}]}`)))
		assert.Contains(t, strings.Join(report.Notes, " "), "1 other records of actions in this log do not name a call")
		require.Len(t, report.PossibleDuplicates, 1, "the action printed that record's id")
		assert.Equal(t, []string{id}, report.PossibleDuplicates[0].MayDuplicate)
	})
	t.Run("ids that are not plain identifiers", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		live := livePayload("s1", "", "shell", args, "before")
		delete(live, "call_id")
		live["call_id_digest"] = textDigest("call one")
		r.publish(live, emit.EffectPlanned)
		report := r.must(writeATIF(t, strings.Replace(run, `"c1"`, `"call one"`, 1)))
		assert.Equal(t, 1, report.RecordedLive)
	})
}

// Since the recorder stopped writing the session id, no live record is certainly
// of an action: each is recorded, and listed when the call or the input agrees.
func TestImportATIFListsALiveRecordWithoutASession(t *testing.T) {
	const args = `{"command":"touch a"}`
	run := atifRun(`{"action_id":"c1","name":"shell","arguments":{"command": "touch a"},"output":[]}`)
	for name, tc := range map[string]struct {
		call, tool, args string
		listed           bool
	}{
		"everything else agrees": {"c1", "shell", args, true},
		"the call id alone":      {"c1", "bash", `{}`, true},
		"tool and input alone":   {"c9", "shell", args, true},
		"a record with no id":    {"", "shell", args, true},
		"no id, another input":   {"", "shell", `{}`, false},
		"nothing agrees":         {"c9", "shell", `{}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := newATIFRig(t, "jsonl")
			live := livePayload("", tc.call, tc.tool, tc.args, "after")
			delete(live, "session_id")
			if tc.call == "" {
				delete(live, "call_id")
			}
			id := r.publish(live, emit.EffectConfirmed)
			report := r.must(writeATIF(t, run))
			assert.Equal(t, 1, report.Recorded)
			assert.Zero(t, report.RecordedLive, "never on the call id, tool and input alone")
			if !tc.listed {
				assert.Empty(t, report.PossibleDuplicates)
				return
			}
			require.Len(t, report.PossibleDuplicates, 1)
			assert.Equal(t, []string{id}, report.PossibleDuplicates[0].MayDuplicate)
			require.Len(t, report.Notes, 1)
			assert.Contains(t, report.Notes[0], "1 of the new records may be of an action that a hook recorded in this log too")
		})
	}
}

// No record holds the id of a session or a trajectory, or a digest of one, and
// what this computer keeps does not hold the id itself.
func TestImportATIFRecordsNoSessionID(t *testing.T) {
	files, err := filepath.Glob(atifFixture("*"))
	require.NoError(t, err)
	// Ids made from the session id are left out too.
	files = append(files, writeATIF(t, strings.NewReplacer(`"s1"`, `"session-0001"`, `"t1"`, `"session-0001#retry-1"`).Replace(
		atifRun(`{"action_id":"session-0001/call-1","parent_action_id":"session-0001#retry-1","task_id":"a session-0001 task","name":"Bash","output":[]}`))))
	for _, path := range files {
		t.Run(filepath.Base(path), func(t *testing.T) {
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			ids := map[string]bool{}
			for _, m := range regexp.MustCompile(`"(?:session_id|trajectory_id|original_trajectory_id)": ?"([^"]+)"`).FindAllStringSubmatch(string(raw), -1) {
				ids[m[1]] = true
			}
			require.NotEmpty(t, ids)
			r := newATIFRig(t, "jsonl")
			r.must(path)
			recs := r.records()
			require.NotEmpty(t, recs)
			kept, err := os.ReadFile(filepath.Join(r.config, "state", "capsule", "atif-import", "runs.jsonl"))
			require.NoError(t, err)
			for id := range ids {
				_, digest, _ := strings.Cut(textDigest(id), ":")
				for _, rec := range recs {
					held := string(rec.raw.Capsule)
					for _, a := range rec.raw.Artifacts {
						held += string(a.Content)
					}
					for _, derived := range []string{id, digest, BytesDigest([]byte(id))} {
						assert.NotContains(t, held, derived)
					}
				}
				assert.NotContains(t, string(kept), id)
			}
		})
	}
}

// A fork carries ids made from the session it was copied from, and a name can
// hold a session id too.
func TestImportATIFRecordsNoSessionIDOfAnOriginal(t *testing.T) {
	r := newATIFRig(t, "jsonl")
	r.must(writeATIF(t, strings.Join([]string{atifMetaLine,
		`{"type":"trajectory","session_id":"session-B1","trajectory_id":"session-B1","trajectory":{"agent":{"name":"agent of session-B1"},"step_count":1}}`,
		`{"type":"step","session_id":"session-B1","trajectory_id":"session-B1","step":{"step_id":1,"source":"agent","original_trajectory_id":"session-A1","original_trajectory_reason":"fork",` + atifStartTime +
			`,"actions":[{"action_id":"session-A1/call-1","parent_action_id":"call-0","name":"session-A1","approval":{"authority":"session-B1","decision":"approved"},"output":[]}]}}`,
	}, "\n")+"\n"))
	recs := r.records()
	require.Len(t, recs, 1)
	assert.Equal(t, "unnamed_tool", recs[0].effect("type"))
	assert.Equal(t, "call-0", recs[0].payload["parent_action_id"])
	for _, name := range []string{"action_id", "action_id_digest", "tool", "tool_digest", "agent", "agent_digest"} {
		assert.NotContains(t, recs[0].payload, name)
	}
	held := string(recs[0].raw.Capsule)
	for _, a := range recs[0].raw.Artifacts {
		held += string(a.Content)
	}
	assert.NotContains(t, held, "session-")
	assert.NotContains(t, held, strings.TrimPrefix(textDigest("session-B1"), "jcs-sha256:"))
}

// Ids the file names anywhere else count too, and --check still agrees with a
// record that an earlier version made under such a name.
func TestImportATIFRecordsNoSessionIDNamedElsewhere(t *testing.T) {
	run := func(tool string) string { return atifRun(`{"action_id":"a","name":"` + tool + `","output":[]}`) }
	for name, doc := range map[string]string{
		"a session record":        run("session-A1/x") + `{"type":"session","session_id":"session-A1","session":{}}` + "\n",
		"its body":                run("session-A1/x") + `{"type":"session","session":{"session_id":"session-A1"}}` + "\n",
		"the manifest's sessions": strings.Replace(run("session-A1/x"), `"document_type":"trajectories"`, `"document_type":"trajectories","manifest":{"sessions":[{"type":"session","session_id":"session-A1","session":{}}]}`, 1),
		"within the manifest":     strings.Replace(run("session-A1/x"), `"document_type":"trajectories"`, `"document_type":"trajectories","manifest":{"trajectories":[{"type":"trajectory","trajectory_id":"t1","trajectory":{"parent_trajectory_id":"session-A1"}}]}`, 1),
		"a parent not there":      strings.Replace(run("session-A1/x"), `"step_count"`, `"parent_trajectory_id":"session-A1","step_count"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			r := newATIFRig(t, "jsonl")
			path := writeATIF(t, doc)
			r.must(path)
			assert.NotContains(t, r.records()[0].payload, "tool")
			assert.NotContains(t, r.records()[0].payload, "tool_digest")
			assert.Equal(t, "unnamed_tool", r.records()[0].effect("type"))
			_, err := r.try(path, "--check")
			require.NoError(t, err)
		})
	}
}

// A call id that is in the file names its own action, not another with the
// same input.
func TestImportATIFListsOnlyTheCallTheHookNamed(t *testing.T) {
	const args = `{"command":"touch a"}`
	r := newATIFRig(t, "jsonl")
	live := livePayload("", "c1", "shell", args, "after")
	delete(live, "session_id")
	id := r.publish(live, emit.EffectConfirmed)
	report := r.must(writeATIF(t, atifRun(`{"action_id":"c1","name":"shell","arguments":`+args+`}`, `{"action_id":"c2","name":"shell","arguments":`+args+`}`)))
	assert.Equal(t, 2, report.Recorded)
	require.Len(t, report.PossibleDuplicates, 1)
	assert.Equal(t, "c1", report.PossibleDuplicates[0].ActionID)
	assert.Equal(t, []string{id}, report.PossibleDuplicates[0].MayDuplicate)
}

// Which run a record is of is known only from what this computer keeps.
func TestImportATIFWithoutWhatThisComputerKeeps(t *testing.T) {
	doc := atifRun(`{"action_id":"a","name":"Bash","arguments":{"command":"x"},"output":[]}`)
	exported := doc + "\n" // another file of the same run
	state := func(r *atifRig) string {
		return filepath.Join(r.config, "state", "capsule", "atif-import", "runs.jsonl")
	}
	t.Run("lost", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		r.must(writeATIF(t, doc))
		require.NoError(t, os.Remove(state(r)))
		report := r.must(writeATIF(t, exported))
		assert.Equal(t, 1, report.Recorded, "not certain, so it is recorded")
		require.Len(t, report.PossibleDuplicates, 1)
		assert.Equal(t, []string{r.records()[0].id}, report.PossibleDuplicates[0].MayDuplicate)
	})
	t.Run("lost, and made again from the same file", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		same := writeATIF(t, doc)
		r.must(same)
		require.NoError(t, os.Remove(state(r)))
		assert.Equal(t, 1, r.must(same).AlreadyRecorded)
		assert.Equal(t, 1, r.must(writeATIF(t, exported)).AlreadyRecorded)
	})
	t.Run("cut short", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		r.must(writeATIF(t, doc))
		good, err := os.ReadFile(state(r))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(state(r), append(good, `{"action_id":"atif:`...), 0o600))
		more := strings.Replace(doc, `"a"`, `"b"`, 1)
		r.must(writeATIF(t, more))
		assert.Equal(t, 1, r.must(writeATIF(t, exported)).AlreadyRecorded)
		assert.Equal(t, 1, r.must(writeATIF(t, more+"\n")).AlreadyRecorded)
	})
	t.Run("of a log that does not hold the record", func(t *testing.T) {
		r, other := newATIFRig(t, "jsonl"), newATIFRig(t, "jsonl")
		r.must(writeATIF(t, doc))
		kept, err := os.ReadFile(state(r))
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(filepath.Dir(state(other)), 0o700))
		require.NoError(t, os.WriteFile(state(other), kept, 0o600))
		assert.Equal(t, 1, other.must(writeATIF(t, exported)).Recorded)
	})
	t.Run("does not belong to the record", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		r.must(writeATIF(t, doc))
		kept, err := os.ReadFile(state(r))
		require.NoError(t, err)
		// The run of another action, under the id of the record there is.
		other := newATIFRig(t, "jsonl")
		more := strings.Replace(doc, `"x"`, `"y"`, 1)
		other.must(writeATIF(t, more))
		wrong, err := os.ReadFile(state(other))
		require.NoError(t, err)
		id := regexp.MustCompile(`"action_id":"[^"]+"`)
		require.NoError(t, os.WriteFile(state(r), id.ReplaceAll(wrong, id.Find(kept)), 0o600))
		assert.Equal(t, 1, r.must(writeATIF(t, more+"\n")).Recorded, "what was never recorded is not skipped")
	})
	t.Run("cannot be written", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes everywhere")
		}
		r := newATIFRig(t, "jsonl")
		dir := filepath.Dir(state(r))
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.Chmod(dir, 0o500))       //nolint:gosec // a directory needs its x bit
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // as it was
		report := r.must(writeATIF(t, doc))
		assert.Equal(t, 1, report.Recorded)
		assert.Contains(t, strings.Join(report.Notes, " "), "could not keep which run the records are of")
	})
	t.Run("cannot be read", func(t *testing.T) {
		r := newATIFRig(t, "jsonl")
		require.NoError(t, os.MkdirAll(filepath.Join(r.config, "state", "capsule"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Dir(state(r)), nil, 0o600))
		_, err := r.try(writeATIF(t, doc))
		require.Error(t, err)
		assert.Empty(t, r.records(), "nothing is written before it is known")
	})
}

// Records as versions before sealed them, with the session and trajectory ids,
// are still known and still agree with their file.
func TestImportATIFKnowsEarlierRecords(t *testing.T) {
	for _, tool := range []string{"Bash", "s1"} { // also a tool named after the session
		t.Run(tool, func(t *testing.T) { knowsEarlierRecords(t, tool) })
	}
}

func knowsEarlierRecords(t *testing.T, tool string) {
	t.Helper()
	doc := atifRun(`{"action_id":"a","name":"` + tool + `","arguments":{"command":"x"},"output":[]}`)
	path := writeATIF(t, doc)
	parsed, err := readATIF(path, false)
	require.NoError(t, err)
	r := newATIFRig(t, "jsonl")
	target, err := OpenTarget(t.Context(), r.profile, UsePublication)
	require.NoError(t, err)
	key, err := PrivateKey(r.profile.Signing)
	require.NoError(t, err)
	before := atifImport{doc: parsed, operator: "o", developer: "d"}
	req, err := before.request(parsed.Actions[0], time.Now())
	require.NoError(t, err)
	req.Capsule.Effect.Type = tool
	req.Payload, err = json.Marshal(atifEarlier(parsed, parsed.Actions[0]))
	require.NoError(t, err)
	_, err = target.Publish(t.Context(), req, key)
	require.NoError(t, err)
	require.NoError(t, target.Close())
	require.Equal(t, "s1", r.records()[0].payload["session_id"])

	out, err := r.try(path, "--check")
	require.NoError(t, err, out)
	_, err = r.try(writeATIF(t, doc+"\n"), "--check")
	require.Error(t, err)
	assert.Equal(t, 1, r.must(writeATIF(t, doc+"\n")).AlreadyRecorded, "the same run from another file")
	assert.Equal(t, 1, r.must(path).AlreadyRecorded)
	assert.Equal(t, 1, r.must(writeATIF(t, strings.ReplaceAll(doc, `"session_id":"s1"`, `"session_id":"s2"`))).Recorded, "another session")
}

// Many live records and many actions are matched by index, not pair by pair.
func TestImportATIFMatchesManyLiveRecords(t *testing.T) {
	const n = 20000
	held := atifLog{byCall: map[string][]int{}, byInput: map[string][]int{}}
	actions := make([]atifAction, n)
	for i := range actions {
		id := fmt.Sprintf("call-%d", i)
		actions[i] = atifAction{Session: "s1", Trajectory: "t1", Home: "t1", ID: id, Tool: "shell", InputDigest: "d"}
		held.byCall[liveField(id)] = []int{i}
		held.live = append(held.live, liveCall{session: liveField("s1"), call: liveField(id), tool: liveField("shell"), input: "d", status: "planned"})
	}
	start := time.Now()
	held.claim(actions)
	for _, a := range actions {
		require.Equal(t, "planned", held.recordedLive(a))
	}
	assert.Less(t, time.Since(start), 10*time.Second, "pair by pair this takes minutes")
}

// Point 6. The store encodes originals, so the decoded records are read.
func TestImportATIFStoresNoContent(t *testing.T) {
	const secret = "hunter2-SECRET"
	r := newATIFRig(t, "jsonl")
	out, err := r.try(writeATIF(t, atifRunWith(`"title":"`+secret+`","agent":{"name":"a `+secret+`","system_instructions":"`+secret+`"}`,
		`{"action_id":"a","name":"Bash","arguments":{"command":"`+secret+`"},"output":[{"type":"text","text":"`+secret+`"}],"canonical":{"type":"shell_command","reason":"`+secret+`","shell_command":{"command":"`+secret+`"}}}`,
		`{"action_id":"b","name":"tool `+secret+`","error":{"message":"`+secret+`"},"extensions":{"x":{"y":"`+secret+`"}}}`,
		`{"action_id":"id `+secret+`","name":"Bash","approval":{"decision":"no `+secret+`","authority":"`+secret+` x","reason":"`+secret+`"}}`)))
	require.NoError(t, err)
	assert.NotContains(t, out, "command")
	recs := r.records()
	require.Len(t, recs, 3)
	for _, rec := range recs {
		assert.NotContains(t, string(rec.raw.Capsule), secret)
		require.NotEmpty(t, rec.raw.Artifacts)
		for _, a := range rec.raw.Artifacts {
			assert.NotContains(t, string(a.Content), secret, a.Name)
		}
	}
	assert.Equal(t, hookDigest(json.RawMessage(`{"command":"`+secret+`"}`)), recs[0].payload["input_digest"])
	assert.Equal(t, "unnamed_tool", recs[1].effect("type"))
	assert.NotEmpty(t, recs[2].payload["action_id_digest"])
}

func TestImportATIFSaysWhenTheFileHoldsAShortenedVersion(t *testing.T) {
	r := newATIFRig(t, "jsonl")
	r.must(writeATIF(t, atifRun(
		`{"action_id":"a","name":"T","arguments":{"k":"[REDACTED]"},"modified_fields":{"arguments.k":{"redactions":[{}]}},"output":[{"type":"text","text":"x","modified_fields":{"text":{"truncation":{}}}}]}`,
		`{"action_id":"b","name":"T","arguments":{},"output":[]}`)))
	recs := r.records()
	assert.Equal(t, true, recs[0].payload["input_altered_in_file"])
	assert.Equal(t, true, recs[0].payload["result"].(map[string]any)["output_altered_in_file"])
	assert.NotContains(t, recs[1].payload, "input_altered_in_file")
	assert.NotContains(t, recs[1].payload["result"], "output_altered_in_file")
}

// Point 7: what it cannot read gives a clear error and no record.
func TestImportATIFRefuses(t *testing.T) {
	good := atifRun(`{"action_id":"a","name":"Bash","output":[]}`, `{"action_id":"b","name":"Bash","output":[]}`)
	lines := strings.SplitAfter(good, "\n")
	v1 := `{"schema_version":"ATIF-v1.7","session_id":"s","agent":{"name":"a"},"steps":[]}`
	var pretty bytes.Buffer
	require.NoError(t, json.Indent(&pretty, []byte(v1), "", "  "))
	events, err := os.ReadFile(filepath.Join("testdata", "atif-v2", "session.atif-e.jsonl"))
	require.NoError(t, err)
	_, headless, _ := strings.Cut(string(events), "\n")
	manifest := strings.Replace(good, `"document_type":"trajectories"`, `"document_type":"trajectories","manifest":{"trajectories":[{"type":"trajectory","trajectory_id":"t1"},{"type":"trajectory","trajectory_id":"t2"}]}`, 1)
	for name, c := range map[string]struct{ doc, says string }{
		"events file":                 {string(events), "events stream"},
		"events without a header":     {headless, "events stream"},
		"v1":                          {v1, "ATIF v1"},
		"v1 over many lines":          {pretty.String(), "ATIF v1"},
		"v3":                          {strings.Replace(good, "ATIF-v2.0", "ATIF-v3.0", 1), "reads ATIF v2 only"},
		"v20":                         {strings.Replace(good, "ATIF-v2.0", "ATIF-v20.0", 1), "reads ATIF v2 only"},
		"no version":                  {strings.Replace(good, `"schema_version":"ATIF-v2.0",`, "", 1), "reads ATIF v2 only"},
		"unknown document type":       {strings.Replace(good, `"trajectories"`, `"other"`, 1), "document_type"},
		"empty":                       {"", "empty"},
		"other JSON":                  {`{"a":1}`, "not an ATIF v2 file"},
		"text":                        {"hello\n", "not an ATIF v2 file"},
		"gzip":                        {"\x1f\x8b\x08xxxx", "compressed"},
		"zstandard":                   {"\x28\xb5\x2f\xfdxxxx", "compressed"},
		"cut inside the last line":    {good[:len(good)-9], "damaged at line 4"},
		"cut at a line end":           {strings.Join(lines[:3], ""), "cut short"},
		"cut after the header":        {lines[0], "cut short"},
		"a trajectory is missing":     {manifest, "cut short"},
		"a line is missing":           {lines[0] + lines[1] + lines[3], "damaged at line 3"},
		"a line is doubled":           {lines[0] + lines[1] + lines[2] + lines[2] + lines[3], "damaged at line 4"},
		"lines out of order":          {lines[0] + lines[2] + lines[1] + lines[3], "damaged at line 2"},
		"second header":               {good + lines[0], "damaged at line 5"},
		"event in a finished file":    {good + `{"type":"event","event":{}}`, "damaged at line 5"},
		"not UTF-8":                   {strings.Replace(good, "Bash", "B\xffsh", 1), "not UTF-8"},
		"repeated member":             {strings.Replace(good, `"output":[]`, `"output":[],"errored":true,"errored":false`, 1), "repeats a member"},
		"repeated action id":          {strings.Replace(good, `"b"`, `"a"`, 1), "repeats an action_id"},
		"no action id":                {strings.Replace(good, `"action_id":"a",`, ``, 1), "no action_id"},
		"an action left out":          {strings.Replace(good, `"actions":[{"action_id":"a"`, `"content":[{"type":"action","action_id":"z"}],"actions":[{"action_id":"a"`, 1), "an action is missing"},
		"errored is not a boolean":    {strings.Replace(good, `"output":[]`, `"errored":"false"`, 1), "errored is not true or false"},
		"output is not an array":      {strings.Replace(good, `"output":[]`, `"output":"x"`, 1), "output is not an array"},
		"exit code is no number":      {strings.Replace(good, `"output":[]`, `"canonical":{"shell_command":{"exit_code":"zero"}}`, 1), "exit_code is not an integer"},
		"time is no time":             {strings.Replace(good, `2026-12-01T10:00:00Z`, `yesterday`, 1), "not an RFC 3339 time"},
		"no time anywhere":            {strings.Replace(good, ","+atifStartTime, ``, 1), "no time at all"},
		"starts after step 1":         {strings.NewReplacer(`"step_count":2`, `"step_count":2,"first_step_id":3`, `"step_id":1`, `"step_id":3`, `"step_id":2`, `"step_id":4`).Replace(good), "starts after step 1"},
		"parent not there":            {strings.Replace(good, `"step_count":2`, `"step_count":2,"parent_steps_excluded":true,"parent_trajectory_id":"t0"`, 1), "a parent that is not before it"},
		"steps after the parent":      {good + `{"type":"trajectory","trajectory_id":"t2","trajectory":{"parent_trajectory_id":"t1","parent_steps_excluded":true,"first_step_id":4}}` + "\n" + `{"type":"step","trajectory_id":"t2","step":{"step_id":4}}`, "missing between a trajectory and its parent"},
		"steps after an empty parent": {good + `{"type":"trajectory","trajectory_id":"t2","trajectory":{"parent_trajectory_id":"t1","parent_steps_excluded":true,"step_count":0}}` + "\n" + `{"type":"trajectory","trajectory_id":"t3","trajectory":{"parent_trajectory_id":"t2","parent_steps_excluded":true,"first_step_id":4}}` + "\n" + `{"type":"step","trajectory_id":"t3","step":{"step_id":4}}`, "missing between a trajectory and its parent"},
		"manifest counts more steps":  {strings.NewReplacer(`"document_type":"trajectories"`, `"document_type":"trajectories","manifest":{"trajectories":[{"type":"trajectory","trajectory_id":"t1","trajectory":{"step_count":9}}]}`, `"step_count":2,`, ``).Replace(good), "cut short"},
		"v1 over one long line":       {`{"meta":1,"schema_version":"ATIF-v1.7","steps":["` + strings.Repeat("z", 2*atifHeadSize) + `"]}`, "ATIF v1"},
		"step names other session":    {strings.Replace(good, `"type":"step","session_id":"s1"`, `"type":"step","session_id":"s2"`, 1), "another session"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newATIFRig(t, "jsonl")
			_, err := r.try(writeATIF(t, c.doc))
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), c.says)
			assert.Contains(t, SafeError(err), "No record was written")
			assert.Empty(t, r.records())
		})
	}
	for _, at := range []string{"10:60:00Z", "10:00:00+05:60", "10:00:00,5Z", "1:00:00Z", "10:00:00+24:00", "12:34:60Z", "10:00:00", "24:00:00Z", "23:59:60Z", "18:59:60-05:00"} {
		_, err := parseATIF(strings.NewReader(strings.ReplaceAll(good, "10:00:00Z", at)), false)
		require.Error(t, err, at)
		assert.Contains(t, SafeError(err), "not an RFC 3339 time", at)
	}
	r := newATIFRig(t, "jsonl")
	assert.Equal(t, 2, r.must(writeATIF(t, good)).Recorded, "the document the cases are made from is good")
	for _, path := range []string{"", filepath.Join(t.TempDir(), "absent"), t.TempDir()} {
		_, err := r.try(path)
		assert.ErrorIs(t, err, ErrInput, path)
	}
}

// What the format tells a reader to accept.
func TestImportATIFAccepts(t *testing.T) {
	good := atifRun(`{"action_id":"a","name":"Bash","output":[]}`)
	for name, doc := range map[string]string{
		"a later minor version":             strings.Replace(good, "ATIF-v2.0", "ATIF-v2.7", 1),
		"no newline at the end":             strings.TrimSuffix(good, "\n"),
		"a byte order mark":                 "\ufeff" + good,
		"integers as strings":               strings.Replace(good, `"step_id":1`, `"step_id":"1"`, 1),
		"an unknown record type":            good + `{"type":"annotation"}` + "\n",
		"an extension record":               good + `{"type":"extension","extension":{}}` + "\n",
		"an unknown member":                 strings.Replace(good, `"name":"Bash"`, `"name":"Bash","new":1`, 1),
		"lower case time":                   strings.ReplaceAll(good, "10:00:00Z", "10:00:00z"),
		"a leap second":                     strings.ReplaceAll(good, "2026-12-01T10:00:00Z", "2026-12-31T23:59:60Z"),
		"a leap second elsewhere":           strings.ReplaceAll(good, "2026-12-01T10:00:00Z", "2026-12-31T18:59:60.5-05:00"),
		"a child before its parent's steps": strings.Replace(good, `{"type":"step"`, `{"type":"trajectory","trajectory_id":"t2","trajectory":{"parent_trajectory_id":"t1","parent_steps_excluded":true,"first_step_id":2}}`+"\n"+`{"type":"step","trajectory_id":"t2","step":{"step_id":2}}`+"\n"+`{"type":"step"`, 1),
		"a child of an empty child":         good + `{"type":"trajectory","trajectory_id":"t2","trajectory":{"parent_trajectory_id":"t1","parent_steps_excluded":true,"step_count":0}}` + "\n" + `{"type":"trajectory","trajectory_id":"t3","trajectory":{"parent_trajectory_id":"t2","parent_steps_excluded":true,"first_step_id":2}}` + "\n" + `{"type":"step","trajectory_id":"t3","step":{"step_id":2}}`,
		"v1 kept in a long header":          strings.Replace(good, `"document_type"`, `"extensions":{"x":{"schema_version":"ATIF-v1.7","y":"`+strings.Repeat("z", 2*atifHeadSize)+`"}},"document_type"`, 1),
		"a delta trajectory":                good + `{"type":"trajectory","trajectory_id":"t2","trajectory":{"parent_trajectory_id":"t1","parent_steps_excluded":true,"first_step_id":2}}` + "\n" + `{"type":"step","trajectory_id":"t2","step":{"step_id":2}}`,
		"Windows line ends":                 strings.ReplaceAll(good, "\n", "\r\n"),
		"a header over the buffer":          strings.Replace(good, `"document_type"`, `"extensions":{"x":{"y":"`+strings.Repeat("z", 2*atifHeadSize)+`"}},"document_type"`, 1),
		"a line over 16 MiB":                strings.Replace(good, `"output":[]`, `"output":[{"type":"text","text":"`+strings.Repeat("z", 17<<20)+`"}]`, 1),
		"numbers over 2^53 as input":        strings.Replace(good, `"output":[]`, `"output":[],"arguments":{"n":90071992547409931}`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			doc, err := parseATIF(strings.NewReader(doc), false)
			require.NoError(t, err)
			assert.Len(t, doc.Actions, 1)
			assert.Equal(t, atifFinished, doc.Actions[0].Outcome)
		})
	}
	r := newATIFRig(t, "jsonl")
	report := r.must(writeATIF(t, good+`{"type":"annotation"}`))
	assert.Contains(t, strings.Join(report.Notes, " "), "1 lines are of a record type")
	report = r.must(writeATIF(t, strings.Replace(good, `"step_count":1,`, "", 1)))
	assert.Contains(t, strings.Join(report.Notes, " "), "1 trajectories do not say how many steps")
	// Odd times are sealed as the verifier takes them.
	for _, at := range []string{"2026-12-01T10:00:00z", "2026-12-31T23:59:60Z"} {
		r := newATIFRig(t, "jsonl")
		r.must(writeATIF(t, strings.ReplaceAll(good, "2026-12-01T10:00:00Z", at)))
		assert.True(t, aacverify.Verify(r.records()[0].capsule, nil, nil).OK, at)
	}
}

// Point 8, on the ATIF project's own documents: every record verifies, the
// file checks, and the outcomes are what a reader of the file would say.
func TestImportATIFProjectDocuments(t *testing.T) {
	want := map[string]map[string]string{
		"session":                         {"toolu_01": "finished"},
		"claude-code-minimal":             {"call_1": "finished"},
		"claude-code-compaction-cancel":   {"t1": "rejected", "t2": "errored"},
		"claude-code-streaming-parallel":  {"t_edit": "finished", "t_write": "finished"},
		"claude-code-subagent-skills-mcp": {"t_sk": "finished", "t_scr": "finished", "t_mcp": "finished", "t_sub": "finished"},
		"codex-minimal":                   {"call_cx_1": "finished"},
		"codex-exec-json":                 {"cmd_1": "finished", "fc_ok": "finished", "fc_fail": "errored", "mcp_1": "errored"},
		"codex-rollout-full":              {"c_patch": "finished"},
		"codex-legacy-chat":               {"call-1": "finished", "tc-sk": "finished"},
		"mid-step-fork-self-contained":    {"call_1": "finished", "call_1 copied": "errored"},
		"multi-trajectory-manifest":       {"spawn_1": "finished"},
	}
	files, err := filepath.Glob(atifFixture("*"))
	require.NoError(t, err)
	require.Len(t, files, len(want))
	for _, kind := range []string{"sqlite", "jsonl"} {
		r := newATIFRig(t, kind)
		for _, path := range files {
			name := strings.TrimSuffix(filepath.Base(path), ".atif.jsonl")
			before := len(r.records())
			r.must(path)
			got := map[string]string{}
			for _, rec := range r.records()[before:] {
				id := rec.payload["action_id"].(string)
				if rec.payload["copied"] != nil {
					id += " copied"
				}
				got[id] = rec.outcome().(string)
			}
			assert.Equal(t, want[name], got, name)
			out, err := r.try(path, "--check")
			require.NoError(t, err, out)
		}
		// The reference verifier, apart from this command.
		for _, rec := range r.records() {
			result := aacverify.Verify(rec.capsule, nil, nil)
			assert.True(t, result.OK, "%v", result.Findings)
			rec.capsule["provenance_mode"].(map[string]any)["import_batch"] = "changed"
			assert.False(t, aacverify.Verify(rec.capsule, nil, nil).OK)
		}
		out, err := invoke(t, "", "verify", "--profile", "runs")
		require.NoError(t, err, out)
	}
}

// One changed byte of a stored record fails the log's own check.
func TestImportATIFLogFailsOnAChangedByte(t *testing.T) {
	r := newATIFRig(t, "sqlite")
	r.must(atifFixture("session"))
	path := r.profile.Connection.Database
	good, err := os.ReadFile(path)
	require.NoError(t, err)
	capsule := r.records()[0].raw.Capsule
	at := bytes.Index(good, capsule)
	require.Positive(t, at, "the store keeps the capsule's bytes")
	at += bytes.Index(capsule, []byte("backfilled"))
	bad := bytes.Clone(good)
	bad[at] ^= 1
	require.NoError(t, os.WriteFile(path, bad, 0o600))
	_, err = invoke(t, "", "verify", "--profile", "runs")
	assert.Error(t, err)
	require.NoError(t, os.WriteFile(path, good, 0o600))
	_, err = invoke(t, "", "verify", "--profile", "runs")
	assert.NoError(t, err)
}

func TestImportATIFNeedsAWritableCoreLog(t *testing.T) {
	r := newATIFRig(t, "jsonl")
	lock, err := lockImport(r.profile)
	require.NoError(t, err)
	_, err = r.try(atifFixture("session"))
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "another import is writing")
	other := r.profile
	other.Name = "same-store"
	_, err = lockImport(other)
	assert.Error(t, err, "another profile on the same store")
	wd, err := os.Getwd()
	require.NoError(t, err)
	other.Connection.Database, err = filepath.Rel(wd, r.profile.Connection.Database)
	require.NoError(t, err)
	_, err = lockImport(other)
	assert.Error(t, err, "the same store by a relative path")
	require.NoError(t, lock.Close())

	_, err = r.try(atifFixture("session"), "--operator", " ")
	assert.ErrorIs(t, err, ErrInput)

	p := r.profile
	p.ReadOnly = true
	require.NoError(t, SaveProfile(p, true))
	_, err = r.try(atifFixture("session"))
	assert.ErrorIs(t, err, ErrReadOnlyCLL)
	assert.Empty(t, r.records())
}

// Review of #1103, P1 #1: two sessions can repeat every other id.
func TestImportATIFAnotherSessionIsAnotherAction(t *testing.T) {
	doc := atifRun(`{"action_id":"a","name":"Bash","arguments":{"command":"x"},"output":[]}`)
	r := newATIFRig(t, "jsonl")
	assert.Equal(t, 1, r.must(writeATIF(t, doc)).Recorded)
	other := r.must(writeATIF(t, strings.ReplaceAll(doc, `"session_id":"s1"`, `"session_id":"s2"`)))
	assert.Equal(t, 1, other.Recorded)
	assert.Zero(t, other.AlreadyRecorded)
	assert.Contains(t, strings.Join(other.Notes, " "), "they may be of the same action")
}

// Review of #1103, P1 #3: two config dirs whose profiles name one store take
// one lock, beside the store.
func TestImportATIFLocksBesideTheStore(t *testing.T) {
	wait := atifLockWait
	atifLockWait = 0
	t.Cleanup(func() { atifLockWait = wait })
	for _, c := range []struct{ name, kind, lock string }{
		{"sqlite", "sqlite", "shared.sqlite" + atifLockSuffix},
		{"sqlite by another name", "sqlite", "shared.sqlite" + atifLockSuffix},
		{"jsonl", "jsonl", filepath.Join("shared.sqlite", "atif-import.lock")},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			database := filepath.Join(dir, "shared.sqlite")
			if c.kind == "jsonl" {
				require.NoError(t, os.Mkdir(database, 0o700))
			}
			profile := func(database string) Profile {
				t.Setenv("XDG_CONFIG_HOME", t.TempDir())
				p, _ := profileFixture(t)
				p.Name, p.Type, p.Connection.Database = "runs", c.kind, database
				return p
			}
			held, err := lockImport(profile(database))
			require.NoError(t, err)
			defer func() { require.NoError(t, held.Close()) }()
			other := database
			if c.name == "sqlite by another name" {
				other = filepath.Join(t.TempDir(), "link.sqlite")
				require.NoError(t, os.WriteFile(database, nil, 0o600))
				require.NoError(t, os.Symlink(database, other))
			}
			_, err = lockImport(profile(other))
			require.Error(t, err)
			assert.Contains(t, SafeError(err), "another import is writing")
			_, err = os.Stat(filepath.Join(dir, c.lock))
			assert.NoError(t, err, "the lock is beside the store")
		})
	}
}

// Review of #1103, P1 #4: a variant the import reads must be an object.
func TestImportATIFRefusesAVariantThatIsNotAnObject(t *testing.T) {
	for _, variant := range []string{`false`, `"p"`, `1`, `[]`} {
		t.Run(variant, func(t *testing.T) {
			r := newATIFRig(t, "jsonl")
			_, err := r.try(writeATIF(t, atifRun(`{"action_id":"a","name":"Tool","canonical":{"type":"file_read","file_read":`+variant+`}}`)))
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), "file_read is not an object")
			assert.Empty(t, r.records())
		})
	}
}

// Review of #1103, P2: a purged payload is still held to the digest the
// record signs.
func TestImportATIFCheckComparesAPurgedPayload(t *testing.T) {
	r := newATIFRig(t, "sqlite")
	path := writeATIF(t, atifRun(`{"action_id":"a","name":"Bash","arguments":{"command":"x"},"output":[]}`))
	doc, err := readATIF(path, false)
	require.NoError(t, err)
	imp := atifImport{doc: doc, operator: "o", developer: "d"}
	req, err := imp.request(doc.Actions[0], time.Now().UTC())
	require.NoError(t, err)
	req.Payload = []byte(strings.Replace(string(req.Payload), `"step_id":1`, `"step_id":9`, 1))
	target, err := OpenTarget(t.Context(), r.profile, UsePublication)
	require.NoError(t, err)
	key, err := PrivateKey(r.profile.Signing)
	require.NoError(t, err)
	pub, err := target.Publish(t.Context(), req, key)
	require.NoError(t, err)

	_, err = r.try(path, "--check")
	require.Error(t, err, "before the purge")
	purger, ok := target.Artifacts.(interface {
		Purge(context.Context, string) error
	})
	require.True(t, ok)
	require.NoError(t, purger.Purge(t.Context(), pub.CapsuleID))
	require.NoError(t, target.Close())
	require.Nil(t, r.records()[0].payload)
	_, err = r.try(path, "--check")
	require.Error(t, err, "after the purge")
	assert.Contains(t, SafeError(err), "does not say what the file says")
}

// Review of #1103, P3: an id alone does not make a record an import.
func TestImportATIFAnIDAloneIsNotAnImport(t *testing.T) {
	r := newATIFRig(t, "jsonl")
	path := writeATIF(t, atifRun(`{"action_id":"a","name":"Bash","arguments":{"command":"x"},"output":[]}`))
	doc, err := readATIF(path, false)
	require.NoError(t, err)
	target, err := OpenTarget(t.Context(), r.profile, UsePublication)
	require.NoError(t, err)
	key, err := PrivateKey(r.profile.Signing)
	require.NoError(t, err)
	now := time.Now().UTC()
	_, err = target.Publish(t.Context(), Request{Version: "capsule-seal-request/v1", Payload: []byte(`{"kind":"atif-action/v0"}`), Capsule: emit.Input{
		ActionID: atifActionID(doc, doc.Actions[0]), ActionType: emit.ActionTypeFYI, Operator: "o", Developer: "d", Timestamp: now,
	}}, key)
	require.NoError(t, err)
	require.NoError(t, target.Close())
	report := r.must(path)
	assert.Equal(t, 1, report.Recorded)
	assert.Zero(t, report.AlreadyRecorded)
}

// PM text edit on #1103: a damaged file under --check is not checked.
func TestImportATIFCheckSaysNotChecked(t *testing.T) {
	r := newATIFRig(t, "jsonl")
	_, err := r.try(writeATIF(t, atifMetaLine+"\n{"), "--check")
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "not checked: the ATIF file is damaged at line 2")
	assert.NotContains(t, SafeError(err), "No record was written")
	_, err = r.try(writeATIF(t, ""), "--check")
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "not checked: the file is empty")
}

// Review of #1103, second round, P2: two copies of one step, from files with
// different sessions and with the original in neither, are one action. The
// second is not recorded, and no note says so (the guide, "No double records").
func TestImportATIFCopiesFromTwoSessionsAreOneAction(t *testing.T) {
	copied := func(session string) string {
		return strings.Join([]string{atifMetaLine,
			`{"type":"trajectory","session_id":"` + session + `","trajectory_id":"t2","trajectory":{"agent":{"name":"x"},"step_count":1}}`,
			`{"type":"step","session_id":"` + session + `","trajectory_id":"t2","step":{"step_id":1,"source":"agent","original_trajectory_id":"t1","original_trajectory_reason":"fork",` + atifStartTime + `,"actions":[{"action_id":"a","name":"Bash","arguments":{"command":"x"},"output":[]}]}}`,
		}, "\n") + "\n"
	}
	r := newATIFRig(t, "jsonl")
	assert.Equal(t, 1, r.must(writeATIF(t, copied("sA"))).Recorded)
	second := r.must(writeATIF(t, copied("sB")))
	assert.Zero(t, second.Recorded)
	assert.Equal(t, 1, second.AlreadyRecorded)
	assert.Empty(t, second.Notes)
	assert.Len(t, r.records(), 1)
}

// Review of #1103, second round, P2: --check fails on a record whose payload
// is absent and was not purged.
func TestImportATIFCheckFailsOnAMissingPayload(t *testing.T) {
	r := newATIFRig(t, "jsonl")
	path := writeATIF(t, atifRun(`{"action_id":"a","name":"Bash","arguments":{"command":"x"},"output":[]}`))
	require.Equal(t, 1, r.must(path).Recorded)
	_, err := r.try(path, "--check")
	require.NoError(t, err, "with the payload")
	// The payload was never kept, which is not a purge.
	originals := filepath.Join(r.profile.Connection.Database, "artifacts.jsonl")
	b, err := os.ReadFile(originals)
	require.NoError(t, err)
	var line map[string]any
	require.NoError(t, json.Unmarshal(b, &line))
	for _, a := range line["artifacts"].([]any) {
		if a := a.(map[string]any); a["name"] == "payload" {
			a["state"] = string(artifact.NeverRetained)
			delete(a, "content")
			delete(a, "content_sha256")
		}
	}
	b, err = json.Marshal(line)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(originals, append(b, '\n'), 0o600))
	require.Nil(t, r.records()[0].payload)
	_, err = r.try(path, "--check")
	require.Error(t, err, "a payload absent without a purge")
	assert.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "has no readable payload, and it was not purged")
}

// Review of #1103, second round, P3: each part of a batch is held to the same
// check as a variant at the top, so a damaged part writes nothing.
func TestImportATIFRefusesAVariantThatIsNotAnObjectInABatch(t *testing.T) {
	for _, part := range []string{
		`{"type":"file_read","file_read":false}`,
		`{"type":"file_read","file_read":"p"}`,
		`{"type":"multi","multi":{"actions":[{"type":"file_read","file_read":1}]}}`,
	} {
		t.Run(part, func(t *testing.T) {
			r := newATIFRig(t, "jsonl")
			_, err := r.try(writeATIF(t, atifRun(`{"action_id":"a","name":"Tool","output":[],"canonical":{"type":"multi","multi":{"actions":[`+part+`]}}}`)))
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), "file_read is not an object")
			assert.Empty(t, r.records())
		})
	}
}
