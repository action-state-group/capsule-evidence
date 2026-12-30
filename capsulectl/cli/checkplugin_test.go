// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allowAnswer is a conforming check-plugin-result/v0 line.
const allowAnswer = `{"schema":"check-plugin-result/v0","decision":"allow","reasons":[],"plugin":{"name":"sh","version":"1"}}`

func TestParseCheckAnswerVectors(t *testing.T) {
	good := []string{
		allowAnswer,
		"  " + allowAnswer + "\n",
		`{"schema":"check-plugin-result/v0","decision":"refuse","reasons":[{"code":"c","text":"t"}],"plugin":{"name":"p","version":"1"}}`,
		`{"schema":"check-plugin-result/v0","decision":"ask_human","reasons":[{"code":"c","text":"t"}],"plugin":{"name":"p","version":"1"}}`,
	}
	for _, g := range good {
		_, err := ParseCheckAnswer([]byte(g))
		assert.NoError(t, err, g)
	}
	bad := map[string]string{
		"wrong schema":          `{"schema":"x","decision":"allow","reasons":[],"plugin":{"name":"p","version":"1"}}`,
		"unknown decision":      `{"schema":"check-plugin-result/v0","decision":"maybe","reasons":[],"plugin":{"name":"p","version":"1"}}`,
		"refuse without reason": `{"schema":"check-plugin-result/v0","decision":"refuse","reasons":[],"plugin":{"name":"p","version":"1"}}`,
		"no plugin version":     `{"schema":"check-plugin-result/v0","decision":"allow","reasons":[],"plugin":{"name":"p"}}`,
		"empty reason text":     `{"schema":"check-plugin-result/v0","decision":"refuse","reasons":[{"code":"c","text":""}],"plugin":{"name":"p","version":"1"}}`,
		"unknown member":        `{"schema":"check-plugin-result/v0","decision":"allow","reasons":[],"plugin":{"name":"p","version":"1"},"extra":1}`,
		"two values":            allowAnswer + allowAnswer,
	}
	for name, b := range bad {
		_, err := ParseCheckAnswer([]byte(b))
		assert.Error(t, err, name)
	}
}

// checkRig is an agent profile on a jsonl store with a check plugin pinned,
// an approver profile, and a counter file the governed command appends to.
type checkRig struct {
	root, store, counter, approverPub string
	approverKey                       ed25519.PrivateKey
}

func newJSONLProfile(t *testing.T, name string, trusted ...string) (Profile, ed25519.PrivateKey) {
	t.Helper()
	p, key := profileFixture(t)
	p.Name, p.Type, p.Log = name, "jsonl", LogCLL
	p.LogID = name + "-log"
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	p.TrustedKeys = append([]string{hex.EncodeToString(key.Public().(ed25519.PublicKey))}, trusted...)
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "store", "init", "--profile", name)
	require.NoError(t, err)
	return p, key
}

func newCheckRig(t *testing.T, pinJSON func(rig *checkRig) string) *checkRig {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	rig := &checkRig{root: pluginRoot(t), counter: filepath.Join(t.TempDir(), "ran")}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rig.approverKey, rig.approverPub = priv, hex.EncodeToString(pub)
	p, _ := newJSONLProfile(t, "agent")
	rig.store = p.Connection.Database
	if pinJSON != nil {
		pin := filepath.Join(t.TempDir(), "pin.json")
		require.NoError(t, os.WriteFile(pin, []byte(pinJSON(rig)), 0o600))
		_, err = invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", pin)
		require.NoError(t, err)
	}
	return rig
}

func (r *checkRig) plugin(t *testing.T, name, script string) string {
	return writeLauncher(t, r.root, name, "#!/bin/sh\n"+script, 0o755)
}

func (r *checkRig) ran(t *testing.T) int {
	b, err := os.ReadFile(r.counter)
	if os.IsNotExist(err) {
		return 0
	}
	require.NoError(t, err)
	return strings.Count(string(b), "x")
}

func (r *checkRig) act(t *testing.T, extra ...string) (map[string]any, error) {
	args := append([]string{"record", "action", "--profile", "agent", "--name", "send"}, extra...)
	args = append(args, "--", "sh", "-c", "printf x >> "+r.counter)
	out, err := invoke(t, "", args...)
	var result map[string]any
	if i := strings.Index(out, "{"); i >= 0 {
		_ = json.Unmarshal([]byte(out[i:]), &result)
	}
	return result, err
}

// payloadOf reads the JSON payload of a sealed capsule from the agent's store.
func (r *checkRig) payloadOf(t *testing.T, id string) map[string]any {
	out := filepath.Join(t.TempDir(), "rec.json")
	_, err := invoke(t, "", "get", "--profile", "agent", "--capsule-id", id, "--raw", "--output", out)
	require.NoError(t, err)
	rec, err := readRecord(out)
	require.NoError(t, err)
	m, err := checkPayloadOf(rec)
	require.NoError(t, err)
	return m
}

func pinFor(command ...string) func(*checkRig) string {
	return func(*checkRig) string {
		b, _ := json.Marshal(map[string]any{"command": command, "protocol": CheckProtocol, "timeout": "2s"})
		return string(b)
	}
}

func buildAllowlist(t *testing.T, root string) string {
	t.Helper()
	tmp := filepath.Join(t.TempDir(), "bin")
	build := exec.Command("go", "build", "-o", tmp, "../examples/check-allowlist")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	b, err := os.ReadFile(tmp)
	require.NoError(t, err)
	return writeLauncher(t, root, "check-allowlist", string(b), 0o755)
}

func TestRecordActionAllowRunsAndSealsAnswerAndRecord(t *testing.T) {
	rig := newCheckRig(t, nil)
	bin := buildAllowlist(t, rig.root)
	pin := filepath.Join(t.TempDir(), "pin.json")
	b, _ := json.Marshal(map[string]any{"command": []string{bin, "--allow", "send,other"}, "protocol": CheckProtocol})
	require.NoError(t, os.WriteFile(pin, b, 0o600))
	_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", pin)
	require.NoError(t, err)

	result, err := rig.act(t)
	require.NoError(t, err)
	assert.Equal(t, 1, rig.ran(t))
	assert.Equal(t, "allow", result["decision"])
	assert.Equal(t, true, result["ran"])
	answer := rig.payloadOf(t, result["answer_capsule_id"].(string))
	assert.Equal(t, checkAnswerKind, answer["kind"])
	assert.Equal(t, "allow", answer["effective_decision"])
	assert.Equal(t, "allowlist", answer["plugin"].(map[string]any)["name"])
	record := rig.payloadOf(t, result["record_capsule_id"].(string))
	assert.Equal(t, checkRecordKind, record["kind"])
	assert.Equal(t, result["answer_capsule_id"], record["answer_capsule_id"], "the action record cites the answer capsule")
	assert.Equal(t, answer["action_digest"], record["action_digest"])
	assert.Equal(t, true, record["ran"])
}

func TestRecordActionRefuseDoesNotRunAndIsRecorded(t *testing.T) {
	rig := newCheckRig(t, nil)
	bin := buildAllowlist(t, rig.root)
	pin := filepath.Join(t.TempDir(), "pin.json")
	b, _ := json.Marshal(map[string]any{"command": []string{bin, "--allow", "other"}, "protocol": CheckProtocol})
	require.NoError(t, os.WriteFile(pin, b, 0o600))
	_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", pin)
	require.NoError(t, err)

	result, err := rig.act(t)
	require.ErrorIs(t, err, ErrRefused)
	assert.Equal(t, 8, ExitCode(err))
	assert.Equal(t, 0, rig.ran(t))
	assert.Equal(t, false, result["ran"])
	record := rig.payloadOf(t, result["record_capsule_id"].(string))
	assert.Equal(t, false, record["ran"])
	assert.Equal(t, rig.payloadOf(t, result["answer_capsule_id"].(string))["effective_decision"], "refuse")
}

func TestRecordActionEveryPluginFailureRefusesAndIsRecorded(t *testing.T) {
	cases := map[string]struct{ script, class string }{
		"crash":         {"cat >/dev/null; echo boom >&2; exit 3\n", checkCrashed},
		"timeout":       {"sleep 20\n", checkTimeout},
		"malformed":     {"cat >/dev/null; echo not json\n", checkMalformed},
		"nonconforming": {"cat >/dev/null; echo '{\"schema\":\"check-plugin-result/v0\",\"decision\":\"maybe\"}'\n", checkNonconforming},
		"oversize":      {"cat >/dev/null; yes '{}' | head -c 2000000\n", checkNonconforming},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rig := newCheckRig(t, nil)
			bin := rig.plugin(t, "checker", tc.script)
			// A passed deadline is classified before the output is read, so only the
			// timeout case may use a short one; the rest get the maximum.
			timeout := "60s"
			if tc.class == checkTimeout {
				timeout = "1s"
			}
			pin := strings.Replace(pinFor(bin)(rig), `"2s"`, `"`+timeout+`"`, 1)
			path := filepath.Join(t.TempDir(), "pin.json")
			require.NoError(t, os.WriteFile(path, []byte(pin), 0o600))
			_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", path)
			require.NoError(t, err)

			result, err := rig.act(t)
			require.ErrorIs(t, err, ErrRefused)
			assert.Equal(t, 0, rig.ran(t), "the action did not run")
			assert.Equal(t, tc.class, result["failure"])
			answer := rig.payloadOf(t, result["answer_capsule_id"].(string))
			assert.Equal(t, "refuse", answer["effective_decision"])
			assert.Equal(t, tc.class, answer["failure"])
			assert.NotEmpty(t, answer["raw_output_sha256"])
		})
	}
}

func TestRecordActionSwappedPluginRefuses(t *testing.T) {
	rig := newCheckRig(t, nil)
	bin := rig.plugin(t, "checker", "cat >/dev/null; echo '"+allowAnswer+"'\n")
	path := filepath.Join(t.TempDir(), "pin.json")
	require.NoError(t, os.WriteFile(path, []byte(pinFor(bin)(rig)), 0o600))
	_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", path)
	require.NoError(t, err)
	rig.plugin(t, "checker", "cat >/dev/null; echo '"+allowAnswer+"'; echo swapped >/dev/null\n")

	result, err := rig.act(t)
	require.ErrorIs(t, err, ErrRefused)
	assert.Equal(t, 0, rig.ran(t))
	assert.Equal(t, checkUnavailable, result["failure"])
}

func TestRecordActionWithNoCheckPluginRunsAndSaysNoCheckRan(t *testing.T) {
	rig := newCheckRig(t, nil)
	result, err := rig.act(t)
	require.NoError(t, err)
	assert.Equal(t, 1, rig.ran(t))
	assert.Equal(t, checkNoneConfig, result["decision"])
	assert.Empty(t, result["answer_capsule_id"])
	assert.Equal(t, checkNoneConfig, rig.payloadOf(t, result["record_capsule_id"].(string))["check"])
}

func TestRecordActionLegacyRulesCheckerPinIsNotACheckPlugin(t *testing.T) {
	rig := newCheckRig(t, nil)
	bin := rig.plugin(t, "checker", "exit 1\n")
	// A pin without a protocol is the deal plugin's (dealcheck.PinRulesChecker);
	// the core refuses to write one, and still holds one a profile file carries.
	path := filepath.Join(t.TempDir(), "pin.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"command":["`+bin+`"]}`), 0o600))
	_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", path)
	require.ErrorContains(t, err, "pinned by the deal plugin")
	p, err := LoadProfile("agent")
	require.NoError(t, err)
	sum, err := TrustedExecutableDigest(bin)
	require.NoError(t, err)
	p.RulesChecker = ProfileRulesChecker{Command: []string{bin}, SHA256: sum}
	require.NoError(t, SaveProfile(p, true))
	result, err := rig.act(t)
	require.NoError(t, err)
	assert.Equal(t, 1, rig.ran(t))
	assert.Equal(t, checkNoneConfig, result["decision"])
}

func TestRulesCheckerPinRefusesMixedProtocolMembers(t *testing.T) {
	root := pluginRoot(t)
	var p Profile
	for name, body := range map[string]string{
		"unknown protocol":  `{"command":["CHECKER"],"protocol":"x/v9"}`,
		"digest with check": `{"command":["CHECKER"],"protocol":"check-plugin/v0","definition_digest":"` + digestA + `"}`,
		"approvers w/o":     `{"command":["CHECKER"],"approver_keys":["` + digestA + `"]}`,
		"bad approver key":  `{"command":["CHECKER"],"protocol":"check-plugin/v0","approver_keys":["zz"]}`,
		"send_payload w/o":  `{"command":["CHECKER"],"send_payload":true}`,
	} {
		assert.Error(t, pinRulesChecker(&p, pinFile(t, root, body)), name)
	}
}

// An empty or null "roles" member says no roles were configured, as it did
// before the deal rules checker moved out of the core.
func TestRulesCheckerPinTakesEmptyRoles(t *testing.T) {
	root := pluginRoot(t)
	for _, roles := range []string{`{}`, `null`, `{ }`, "{\n}"} {
		var p Profile
		require.NoError(t, pinRulesChecker(&p, pinFile(t, root, `{"command":["CHECKER"],"protocol":"check-plugin/v0","roles":`+roles+`}`)), roles)
		assert.Equal(t, CheckProtocol, p.RulesChecker.Protocol)
	}
	var p Profile
	assert.Error(t, pinRulesChecker(&p, pinFile(t, root, `{"command":["CHECKER"],"protocol":"check-plugin/v0","roles":{"buyer":{}}}`)))
}

func TestRecordActionAskHumanWaitsForASignedSingleUseAnswer(t *testing.T) {
	rig := newCheckRig(t, nil)
	ask := `cat >/dev/null; echo '{"schema":"check-plugin-result/v0","decision":"ask_human","reasons":[{"code":"big","text":"large amount"}],"plugin":{"name":"sh","version":"1"}}'` + "\n"
	bin := rig.plugin(t, "checker", ask)
	pinWith := func(approvers ...string) {
		b, _ := json.Marshal(map[string]any{"command": []string{bin}, "protocol": CheckProtocol, "approver_keys": approvers})
		path := filepath.Join(t.TempDir(), "pin.json")
		require.NoError(t, os.WriteFile(path, b, 0o600))
		_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", path)
		require.NoError(t, err)
	}
	pinWith(rig.approverPub)

	// ask_human: the command does not run, the answer is sealed, exit 7.
	result, err := rig.act(t)
	require.ErrorIs(t, err, ErrPaused)
	assert.Equal(t, 7, ExitCode(err))
	assert.Equal(t, 0, rig.ran(t))
	answerID := result["answer_capsule_id"].(string)
	assert.Equal(t, "ask_human", rig.payloadOf(t, answerID)["effective_decision"])

	// An approval signed by the agent's own key is not accepted: only the
	// pinned approver key is. The person's profile holds the approver key and
	// trusts the agent's key, to read its answer.
	agentProfile, err := LoadProfile("agent")
	require.NoError(t, err)
	person, _ := newJSONLProfile(t, "person", agentProfile.TrustedKeys...)
	person.Signing.Value = hex.EncodeToString(rig.approverKey.Seed())
	person.TrustedKeys = append(person.TrustedKeys, rig.approverPub)
	require.NoError(t, SaveProfile(person, true))
	answerFile := filepath.Join(t.TempDir(), "answer.json")
	_, err = invoke(t, "", "get", "--profile", "agent", "--capsule-id", answerID, "--raw", "--output", answerFile)
	require.NoError(t, err)
	approval := filepath.Join(t.TempDir(), "approval.json")
	_, err = invoke(t, "", "record", "answer", "--profile", "person", "--check", answerFile, "--allow", "--reason", "checked with the owner", "--out", approval)
	require.NoError(t, err)

	// A different command with the same approval is refused.
	out, err := invoke(t, "", "record", "action", "--profile", "agent", "--name", "send", "--approval", approval, "--", "sh", "-c", "printf x >> "+rig.counter+"; echo other")
	require.Error(t, err, out)
	assert.Equal(t, 0, rig.ran(t))

	// The same action runs once with it.
	result, err = rig.act(t, "--approval", approval)
	require.NoError(t, err)
	assert.Equal(t, 1, rig.ran(t))
	assert.Equal(t, "allow_by_human", result["decision"])
	record := rig.payloadOf(t, result["record_capsule_id"].(string))
	assert.NotEmpty(t, record["human_answer_capsule_id"])

	// A second use of the same answer is refused, plainly: it is single use.
	_, err = rig.act(t, "--approval", approval)
	require.Error(t, err)
	assert.ErrorContains(t, err, "approval used, command did not run, ask again")
	// The not-run record cites the claim even when the approval was spent by a completed run.
	var spent string
	require.NoError(t, checkScan(t.Context(), targetCheckLog{rigTarget(t)}, func(_ string, _ artifact.Record, m map[string]any) bool {
		if m != nil && m["check"] == "approval_spent" {
			spent, _ = m["claim_capsule_id"].(string)
		}
		return false
	}))
	assert.NotEmpty(t, spent, "the approval_spent record cites a claim capsule")
	assert.Equal(t, 1, rig.ran(t))

	// No approver pinned: nothing can be approved.
	pinWith()
	_, err = rig.act(t, "--approval", approval)
	require.Error(t, err)
	assert.Equal(t, 1, rig.ran(t))
}

func TestRecordActionApprovalSignedByAnotherKeyIsRefused(t *testing.T) {
	rig := newCheckRig(t, nil)
	ask := `cat >/dev/null; echo '{"schema":"check-plugin-result/v0","decision":"ask_human","reasons":[{"code":"big","text":"x"}],"plugin":{"name":"sh","version":"1"}}'` + "\n"
	bin := rig.plugin(t, "checker", ask)
	// The pinned approver is some other key than the one that answers.
	other, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	b, _ := json.Marshal(map[string]any{"command": []string{bin}, "protocol": CheckProtocol, "approver_keys": []string{hex.EncodeToString(other)}})
	path := filepath.Join(t.TempDir(), "pin.json")
	require.NoError(t, os.WriteFile(path, b, 0o600))
	_, err = invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", path)
	require.NoError(t, err)
	result, err := rig.act(t)
	require.ErrorIs(t, err, ErrPaused)
	answerFile := filepath.Join(t.TempDir(), "answer.json")
	_, err = invoke(t, "", "get", "--profile", "agent", "--capsule-id", result["answer_capsule_id"].(string), "--raw", "--output", answerFile)
	require.NoError(t, err)
	// The agent itself answers with its own key.
	approval := filepath.Join(t.TempDir(), "approval.json")
	_, err = invoke(t, "", "record", "answer", "--profile", "agent", "--check", answerFile, "--allow", "--reason", "self", "--out", approval)
	require.NoError(t, err)
	_, err = rig.act(t, "--approval", approval)
	require.Error(t, err)
	assert.Equal(t, 0, rig.ran(t), "an answer from a key that is not pinned does not release the action")
}

// A store that cannot be written stops the action before it runs; one that
// fails after the action ran reports the record as pending and runs nothing twice.
func TestRecordActionSealFailures(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("file permissions do not stop root")
	}
	allow := "cat >/dev/null; echo '" + allowAnswer + "'\n"

	t.Run("answer cannot be sealed: action does not run", func(t *testing.T) {
		rig := newCheckRig(t, nil)
		bin := rig.plugin(t, "checker", allow)
		path := filepath.Join(t.TempDir(), "pin.json")
		require.NoError(t, os.WriteFile(path, []byte(pinFor(bin)(rig)), 0o600))
		_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", path)
		require.NoError(t, err)
		require.NoError(t, filepath.WalkDir(rig.store, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				return os.Chmod(p, 0o400)
			}
			return err
		}))
		t.Cleanup(func() { _ = os.Chmod(rig.store, 0o700) })
		_, err = rig.act(t)
		require.Error(t, err)
		assert.Equal(t, 0, rig.ran(t))
	})

	t.Run("record cannot be sealed after the action ran: pending, ran once", func(t *testing.T) {
		rig := newCheckRig(t, nil)
		out, err := invoke(t, "", "record", "action", "--profile", "agent", "--name", "send", "--",
			"sh", "-c", "printf x >> "+rig.counter+"; find "+rig.store+" -type f -exec chmod 400 {} +; chmod 500 "+rig.store)
		t.Cleanup(func() { _ = os.Chmod(rig.store, 0o700) })
		require.ErrorIs(t, err, ErrPending, out)
		assert.Equal(t, 1, rig.ran(t))
		assert.Contains(t, out, "capsulectl publish --request")
		// Finishing the printed request records the action without running it again.
		require.NoError(t, os.Chmod(rig.store, 0o700))
		require.NoError(t, filepath.WalkDir(rig.store, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				return os.Chmod(p, 0o600)
			}
			return err
		}))
		_, frozen, ok := strings.Cut(out, "request:\n")
		require.True(t, ok)
		frozenPath := filepath.Join(t.TempDir(), "frozen.json")
		require.NoError(t, os.WriteFile(frozenPath, []byte(strings.TrimSpace(frozen)), 0o600))
		_, err = invoke(t, "", "publish", "--profile", "agent", "--request", frozenPath)
		require.NoError(t, err)
		assert.Equal(t, 1, rig.ran(t), "completing the record ran nothing")
	})
}

// The published vectors (schemas/check-plugin-vectors) hold for both the JSON
// Schemas and the parser: valid ones pass both, invalid ones fail the parser
// (and the schema where the schema can express the rule).
func TestCheckPluginVectors(t *testing.T) {
	compile := func(path string) *jsonschema.Schema {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		require.NoError(t, err)
		c := jsonschema.NewCompiler()
		require.NoError(t, c.AddResource(path, doc))
		schema, err := c.Compile(path)
		require.NoError(t, err)
		return schema
	}
	inSchema, outSchema := compile("../schemas/check-plugin-input-v0.json"), compile("../schemas/check-plugin-result-v0.json")
	files, err := filepath.Glob("../schemas/check-plugin-vectors/*.json")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, f := range files {
		name := filepath.Base(f)
		raw, err := os.ReadFile(f)
		require.NoError(t, err)
		doc, docErr := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		switch {
		case strings.HasPrefix(name, "input-"):
			require.NoError(t, docErr, name)
			assert.NoError(t, inSchema.Validate(doc), name)
			var in CheckInput
			require.NoError(t, DecodeJSON(raw, &in), name)
			again, _ := json.Marshal(in)
			assert.JSONEq(t, string(raw), string(again), name)
		case strings.HasPrefix(name, "result-"):
			require.NoError(t, docErr, name)
			assert.NoError(t, outSchema.Validate(doc), name)
			_, err := ParseCheckAnswer(raw)
			assert.NoError(t, err, name)
		case strings.HasPrefix(name, "invalid-result-"):
			_, err := ParseCheckAnswer(raw)
			assert.Error(t, err, name)
			// A JSON Schema cannot express a repeated member: the parser alone refuses it.
			if docErr == nil && !strings.Contains(name, "duplicate") {
				assert.Error(t, outSchema.Validate(doc), name)
			}
		default:
			t.Errorf("vector %s has an unknown prefix", name)
		}
	}
}

func TestCheckPluginBaseSkillCarriesTheOneLine(t *testing.T) {
	for _, f := range []string{"SKILL.md", "AGENTS.md"} {
		b, err := os.ReadFile("../skills/capsulectl/" + f)
		require.NoError(t, err)
		assert.Contains(t, string(b), "it runs the installed check if there is one and records the answer and the action", f)
	}
	_, err := os.Stat("../examples/check-allowlist/SKILL.md")
	assert.NoError(t, err, "the example plugin ships its own skill")
}

func TestRecordActionNonconformingAllowsDoNotRun(t *testing.T) {
	for name, answer := range map[string]string{
		"no reasons member": `{"schema":"check-plugin-result/v0","decision":"allow","plugin":{"name":"p","version":"1"}}`,
		"null reasons":      `{"schema":"check-plugin-result/v0","decision":"allow","reasons":null,"plugin":{"name":"p","version":"1"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			rig := newCheckRig(t, nil)
			bin := rig.plugin(t, "checker", "cat >/dev/null; echo '"+answer+"'\n")
			path := filepath.Join(t.TempDir(), "pin.json")
			require.NoError(t, os.WriteFile(path, []byte(pinFor(bin)(rig)), 0o600))
			_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", path)
			require.NoError(t, err)
			result, err := rig.act(t)
			require.ErrorIs(t, err, ErrRefused)
			assert.Equal(t, 0, rig.ran(t))
			assert.Equal(t, checkNonconforming, result["failure"])
		})
	}
}

// The plugin reads the payload digest and the argv digest by default, and the
// payload itself only when the pin opts in.
func TestRecordActionPluginInputDefaultsToDigestsAndOptsInToPayload(t *testing.T) {
	for _, optIn := range []bool{false, true} {
		rig := newCheckRig(t, nil)
		seen := filepath.Join(t.TempDir(), "stdin.json")
		bin := rig.plugin(t, "checker", "cat > "+seen+"; echo '"+allowAnswer+"'\n")
		b, _ := json.Marshal(map[string]any{"command": []string{bin}, "protocol": CheckProtocol, "send_payload": optIn})
		path := filepath.Join(t.TempDir(), "pin.json")
		require.NoError(t, os.WriteFile(path, b, 0o600))
		_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", path)
		require.NoError(t, err)
		payload := filepath.Join(t.TempDir(), "payload.json")
		require.NoError(t, os.WriteFile(payload, []byte(`{"amount":"12"}`), 0o600))
		_, err = rig.act(t, "--payload", payload)
		require.NoError(t, err)
		raw, err := os.ReadFile(seen)
		require.NoError(t, err)
		var in CheckInput
		require.NoError(t, DecodeJSON(raw, &in))
		assert.Equal(t, CheckInputSchema, in.Schema)
		assert.Equal(t, "sha256:"+checkSHA256Hex([]byte(`{"amount":"12"}`)), in.Action.PayloadDigest)
		assert.Regexp(t, `^sha256:[0-9a-f]{64}$`, in.Action.ArgvDigest)
		if optIn {
			assert.JSONEq(t, `{"amount":"12"}`, string(in.Action.Payload))
		} else {
			assert.Empty(t, in.Action.Payload, "the payload stays off the plugin's stdin unless the pin opts in")
		}
	}
}

func TestRecordActionBindsThePluginsAnswerBytes(t *testing.T) {
	rig := newCheckRig(t, nil)
	bin := rig.plugin(t, "checker", "cat >/dev/null; printf '%s' '"+allowAnswer+"   \n'\n")
	path := filepath.Join(t.TempDir(), "pin.json")
	require.NoError(t, os.WriteFile(path, []byte(pinFor(bin)(rig)), 0o600))
	_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", path)
	require.NoError(t, err)
	result, err := rig.act(t)
	require.NoError(t, err)
	out := filepath.Join(t.TempDir(), "rec.json")
	_, err = invoke(t, "", "get", "--profile", "agent", "--capsule-id", result["answer_capsule_id"].(string), "--raw", "--output", out)
	require.NoError(t, err)
	rec, err := readRecord(out)
	require.NoError(t, err)
	p, _ := LoadProfile("agent")
	keys, _ := ParseKeys(p.TrustedKeys)
	checks, err := artifact.Verify(rec, keys)
	require.NoError(t, err)
	assert.True(t, checks["agent_output"].Bound && checks["agent_output"].Verified, "the plugin's answer is an original-bound agent_output")
	for _, a := range rec.Artifacts {
		if a.Name == "agent_output" {
			assert.Equal(t, allowAnswer+"   \n", string(a.Content), "the retained original is the exact bytes the plugin printed")
		}
	}
}

func TestRecordActionStartFailureIsNotRecordedAsRan(t *testing.T) {
	rig := newCheckRig(t, nil)
	broken := writeLauncher(t, t.TempDir(), "broken", "#!/nonexistent/interpreter\n", 0o755)
	out, err := invoke(t, "", "record", "action", "--profile", "agent", "--name", "send", "--", broken)
	require.Error(t, err, out)
	assert.Equal(t, 1, ExitCode(err))
	assert.Contains(t, out, "could not be started")
	assert.Equal(t, 0, rig.ran(t))
	i := strings.Index(out, `{"`)
	require.GreaterOrEqual(t, i, 0, out)
	var result map[string]any
	require.NoError(t, json.NewDecoder(strings.NewReader(out[i:])).Decode(&result))
	record := rig.payloadOf(t, result["record_capsule_id"].(string))
	assert.Equal(t, false, record["ran"])
	assert.NotEmpty(t, record["start_error"])
}

// A child's own exit status never reads as one of the core's states.
func TestRecordActionChildExitStatusStaysApart(t *testing.T) {
	rig := newCheckRig(t, nil)
	for _, code := range []int{4, 7, 8} {
		out, err := invoke(t, "", "record", "action", "--profile", "agent", "--name", "send", "--", "sh", "-c", "exit "+strconv.Itoa(code))
		require.Error(t, err, out)
		assert.Equal(t, 1, ExitCode(err), "child exit %d", code)
		assert.Contains(t, out, `"exit_status":`+strconv.Itoa(code))
	}
	_ = rig
}

func TestRecordActionApprovalWithoutACheckPluginIsRefused(t *testing.T) {
	rig := newCheckRig(t, nil)
	out, err := invoke(t, "", "record", "action", "--profile", "agent", "--name", "send", "--approval", "nope.json", "--", "sh", "-c", "printf x >> "+rig.counter)
	require.ErrorIs(t, err, ErrInput, out)
	assert.Equal(t, 0, rig.ran(t))
}

// An approval is refused when its payload is an unbound attachment, when the
// answer was never an entry of this log, and when its one-time claim is spent.
func TestRecordActionApprovalGuards(t *testing.T) {
	rig := newCheckRig(t, nil)
	ask := `cat >/dev/null; echo '{"schema":"check-plugin-result/v0","decision":"ask_human","reasons":[{"code":"big","text":"x"}],"plugin":{"name":"sh","version":"1"}}'` + "\n"
	bin := rig.plugin(t, "checker", ask)
	b, _ := json.Marshal(map[string]any{"command": []string{bin}, "protocol": CheckProtocol, "approver_keys": []string{rig.approverPub}})
	path := filepath.Join(t.TempDir(), "pin.json")
	require.NoError(t, os.WriteFile(path, b, 0o600))
	_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", path)
	require.NoError(t, err)
	result, err := rig.act(t)
	require.ErrorIs(t, err, ErrPaused)
	answerID := result["answer_capsule_id"].(string)

	agent, err := LoadProfile("agent")
	require.NoError(t, err)
	person, _ := newJSONLProfile(t, "person", agent.TrustedKeys...)
	person.Signing.Value = hex.EncodeToString(rig.approverKey.Seed())
	person.TrustedKeys = append(person.TrustedKeys, rig.approverPub)
	require.NoError(t, SaveProfile(person, true))
	answerFile := filepath.Join(t.TempDir(), "answer.json")
	_, err = invoke(t, "", "get", "--profile", "agent", "--capsule-id", answerID, "--raw", "--output", answerFile)
	require.NoError(t, err)
	approval := filepath.Join(t.TempDir(), "approval.json")
	_, err = invoke(t, "", "record", "answer", "--profile", "person", "--check", answerFile, "--allow", "--reason", "ok", "--out", approval)
	require.NoError(t, err)

	// Unbound payload: strip the binding from the attachment.
	rec, err := readRecord(approval)
	require.NoError(t, err)
	for i := range rec.Artifacts {
		if rec.Artifacts[i].Name == "payload" {
			rec.Artifacts[i].Binding = ""
		}
	}
	raw, _ := json.Marshal(rec)
	unbound := filepath.Join(t.TempDir(), "unbound.json")
	require.NoError(t, os.WriteFile(unbound, raw, 0o600))
	_, err = rig.act(t, "--approval", unbound)
	require.Error(t, err)
	assert.Equal(t, 0, rig.ran(t))

	// An ask_human answer that only sits in the artifact store, never appended
	// to this profile's log, is not accepted even with a valid approval of it.
	stray, err := ParseRequest([]byte(`{"spec_version":"capsule-seal-request/v1","capsule":{"ActionID":"stray","ActionType":"fyi","Operator":"o","Developer":"d","Timestamp":"2026-09-08T00:00:00Z"},"payload":{"kind":"` + checkAnswerKind + `","effective_decision":"ask_human","action_digest":"` + digestOf(t, answerFile) + `"}}`))
	require.NoError(t, err)
	agentKey, err := PrivateKey(agent.Signing)
	require.NoError(t, err)
	sealed, err := Seal(stray, agentKey)
	require.NoError(t, err)
	tg, err := OpenTarget(t.Context(), agent, UseArtifacts)
	require.NoError(t, err)
	require.NoError(t, tg.Artifacts.Put(t.Context(), sealed))
	require.NoError(t, tg.Close())
	strayFile := filepath.Join(t.TempDir(), "stray.json")
	b2, _ := json.Marshal(sealed)
	require.NoError(t, os.WriteFile(strayFile, b2, 0o600))
	strayApproval := filepath.Join(t.TempDir(), "stray-approval.json")
	_, err = invoke(t, "", "record", "answer", "--profile", "person", "--check", strayFile, "--allow", "--reason", "ok", "--out", strayApproval)
	require.NoError(t, err)
	_, err = rig.act(t, "--approval", strayApproval)
	require.Error(t, err)
	assert.Equal(t, 0, rig.ran(t), "an answer outside this profile's log releases nothing")

	// A spent one-time claim (a run that crashed after claiming) refuses the answer.
	answerRec, err := readRecord(answerFile)
	require.NoError(t, err)
	claimTarget, err := OpenTarget(t.Context(), agent, UsePublication)
	require.NoError(t, err)
	claimSealer := checkSealer{t: claimTarget, key: agentKey, operator: "o", developer: "d"}
	claimID, err := claimSealer.claim(t.Context(), answerRec)
	require.NoError(t, err)
	// A second claim of the same answer, by anyone sharing the log, is the same capsule and not first.
	again, err := claimSealer.claim(t.Context(), answerRec)
	require.ErrorIs(t, err, errApprovalSpent)
	assert.Equal(t, claimID, again, "every claimant seals the same claim capsule")
	require.NoError(t, claimTarget.Close())
	out, err := invoke(t, "", "record", "action", "--profile", "agent", "--name", "send", "--approval", approval, "--", "sh", "-c", "printf x >> "+rig.counter)
	require.Error(t, err, out)
	assert.ErrorContains(t, err, "approval used, command did not run, ask again")
	assert.Contains(t, out, "recorded as not run")
	assert.Equal(t, 0, rig.ran(t))
}

// digestOf reads the action digest an ask_human answer record carries.
func digestOf(t *testing.T, answerFile string) string {
	t.Helper()
	rec, err := readRecord(answerFile)
	require.NoError(t, err)
	m, err := checkPayloadOf(rec)
	require.NoError(t, err)
	return m["action_digest"].(string)
}

// rigTarget opens the agent profile's target for reading its log in a test.
func rigTarget(t *testing.T) *Target {
	t.Helper()
	p, err := LoadProfile("agent")
	require.NoError(t, err)
	tg, err := OpenTarget(t.Context(), p, UseRead)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, tg.Close()) })
	return tg
}

// The agent's own signing key is never an approver: refused when pinned and
// again when an approval arrives.
func TestApproverKeysRefuseTheProfilesOwnKey(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	own := private.Public().(ed25519.PublicKey)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	assert.ErrorIs(t, checkNoOwnKey([]ed25519.PublicKey{other, own}, private), errAgentKeyApprover)
	assert.NoError(t, checkNoOwnKey([]ed25519.PublicKey{other}, private))
	assert.NoError(t, checkNoOwnKey(nil, private))
}

// setAgentOperator rewrites the agent profile's operator (the fixture sets one).
func setAgentOperator(t *testing.T, operator string) {
	t.Helper()
	p, err := LoadProfile("agent")
	require.NoError(t, err)
	p.Operator = operator
	require.NoError(t, SaveProfile(p, true))
}

// A profile with no operator is refused before the check plugin runs, before
// COMMAND starts and before an approval is read, naming --operator and the
// profile field, not the sealing request (capsule-cli#835).
func TestRecordActionWithoutAnOperatorIsRefusedBeforeAnythingRuns(t *testing.T) {
	stdin := filepath.Join(t.TempDir(), "stdin")
	for name, operator := range map[string]string{"empty": "", "whitespace": "  \t", "invisible": "\u200b"} {
		t.Run(name, func(t *testing.T) {
			rig := newCheckRig(t, nil)
			plugin := rig.plugin(t, "saver", "cat > "+stdin+"\nprintf '%s\\n' '"+allowAnswer+"'\n")
			pin := filepath.Join(t.TempDir(), "pin.json")
			b, _ := json.Marshal(map[string]any{"command": []string{plugin}, "protocol": CheckProtocol})
			require.NoError(t, os.WriteFile(pin, b, 0o600))
			_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", pin)
			require.NoError(t, err)
			setAgentOperator(t, operator)
			_ = os.Remove(stdin)

			_, err = rig.act(t)
			require.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), "--operator")
			assert.Contains(t, SafeError(err), `profile "agent" with capsulectl profile update --profile agent --operator NAME`)
			assert.NotContains(t, SafeError(err), "--request")
			assert.Equal(t, 0, rig.ran(t), "COMMAND did not start")
			_, statErr := os.Stat(stdin)
			assert.True(t, os.IsNotExist(statErr), "the plugin was not run")

			// --operator supplies one and the action goes through.
			result, err := rig.act(t, "--operator", "ops@example.com")
			require.NoError(t, err)
			assert.Equal(t, "allow", result["decision"])
			assert.Equal(t, 1, rig.ran(t))
			in, err := os.ReadFile(stdin)
			require.NoError(t, err)
			assert.Contains(t, string(in), `"operator":"ops@example.com"`)
		})
	}
}

func TestRecordActionWithoutAnOperatorAndNoPinIsRefusedBeforeTheCommand(t *testing.T) {
	rig := newCheckRig(t, nil)
	setAgentOperator(t, "")
	_, err := rig.act(t)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "--operator")
	assert.Equal(t, 0, rig.ran(t), "COMMAND did not start")

	// The command line the message suggests runs, and then the action does.
	_, err = invoke(t, "", "profile", "update", "--profile", "agent", "--operator", "ops@example.com")
	require.NoError(t, err)
	_, err = rig.act(t)
	require.NoError(t, err)
	assert.Equal(t, 1, rig.ran(t))
}

func TestRecordActionApprovalWithoutAnOperatorIsRefusedBeforeItIsSpent(t *testing.T) {
	rig := newCheckRig(t, nil)
	ask := `cat >/dev/null; echo '{"schema":"check-plugin-result/v0","decision":"ask_human","reasons":[{"code":"big","text":"large amount"}],"plugin":{"name":"sh","version":"1"}}'` + "\n"
	bin := rig.plugin(t, "checker", ask)
	b, _ := json.Marshal(map[string]any{"command": []string{bin}, "protocol": CheckProtocol, "approver_keys": []string{rig.approverPub}})
	pin := filepath.Join(t.TempDir(), "pin.json")
	require.NoError(t, os.WriteFile(pin, b, 0o600))
	_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", pin)
	require.NoError(t, err)
	result, err := rig.act(t)
	require.ErrorIs(t, err, ErrPaused)
	answerID := result["answer_capsule_id"].(string)

	agentProfile, err := LoadProfile("agent")
	require.NoError(t, err)
	person, _ := newJSONLProfile(t, "person", agentProfile.TrustedKeys...)
	person.Signing.Value = hex.EncodeToString(rig.approverKey.Seed())
	person.TrustedKeys = append(person.TrustedKeys, rig.approverPub)
	require.NoError(t, SaveProfile(person, true))
	answerFile := filepath.Join(t.TempDir(), "answer.json")
	_, err = invoke(t, "", "get", "--profile", "agent", "--capsule-id", answerID, "--raw", "--output", answerFile)
	require.NoError(t, err)
	approval := filepath.Join(t.TempDir(), "approval.json")
	_, err = invoke(t, "", "record", "answer", "--profile", "person", "--check", answerFile, "--allow", "--reason", "ok", "--out", approval)
	require.NoError(t, err)

	// With no operator the valid approval is refused for that reason and is
	// not spent: it still runs the action once the operator is given.
	setAgentOperator(t, "")
	_, err = rig.act(t, "--approval", approval)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "--operator")
	assert.Equal(t, 0, rig.ran(t))
	result, err = rig.act(t, "--approval", approval, "--operator", "ops@example.com")
	require.NoError(t, err)
	assert.Equal(t, "allow_by_human", result["decision"])
	assert.Equal(t, 1, rig.ran(t))
}

func TestRecordAnswerWithoutAnOperatorIsRefusedBeforeSealing(t *testing.T) {
	_ = newCheckRig(t, nil)
	setAgentOperator(t, "")
	out := filepath.Join(t.TempDir(), "approval.json")
	_, err := invoke(t, "", "record", "answer", "--profile", "agent", "--check", "unused.json", "--allow", "--reason", "ok", "--out", out)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "record answer needs an operator")
	assert.Contains(t, SafeError(err), "--operator")
	_, statErr := os.Stat(out)
	assert.True(t, os.IsNotExist(statErr))
}

// The person is told that the pinned plugin changed and what to do, with no
// path and no hash.
func TestAChangedCheckPluginSaysToPinItAgain(t *testing.T) {
	root := pluginRoot(t)
	bin := writeLauncher(t, root, "checker", "#!/bin/sh\n", 0o755)
	_, cleanup, err := checkExecutableCopy(ProfileRulesChecker{Command: []string{bin}, SHA256: strings.Repeat("0", 64)})
	defer cleanup()
	require.Error(t, err)
	assert.Equal(t, 1, ExitCode(err))
	msg := SafeError(err)
	assert.Contains(t, msg, "changed since it was pinned")
	assert.Contains(t, msg, "--rules-checker")
	assert.NotContains(t, msg, root)
}
