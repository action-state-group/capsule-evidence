// SPDX-License-Identifier: Apache-2.0

// Command mcp-tool-call-go follows one MCP tools/call from the caller's record
// to the other side's answers. README.md says what it shows and what it does
// not; run.sh runs it.
//
// The caller's side is capsulectl: `capsulectl hook` records the call in a
// profile's log. The tool host's side is an evidence book from go/store whose
// requests arrive over the MCP carriage (store.MCPServer). The requester's
// side is a second evidence book, which records each request before it is
// sent and verifies each reply offline under the tool host's pinned keys.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/store"
)

const (
	callerName   = "site-agent.example"
	toolHostName = "tool-host.example"
	toolName     = "set_load_limit"
	// The hook sees the call under the host's own call id; the JSON-RPC id
	// (7) is carriage and is in no record.
	hostCallID = "call-0007"
	sessionID  = "session-0001"
)

// The call, as the agent sends it to the tool host: the worked example's
// application call (agent-action-capsule docs/examples/mcp-tool-call-worked-example.md).
const toolsCall = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"set_load_limit","arguments":{"facility":"site-west-04.example","target_delta_kw":"12.0"}}}`

// toolResult is what the tool host returns for the call.
const toolResult = `{"content":[{"type":"text","text":"load limit change accepted"}],"isError":false}`

// start is when the simulated clock of the two evidence books starts. The
// books run on it so that every byte of the exchange is the same on every
// run; `capsulectl hook` seals at the real time.
var start = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func main() {
	capsulectl := flag.String("capsulectl", "", "the capsulectl binary to record the call with")
	here := flag.String("example", ".", "this example's directory (host.json)")
	work := flag.String("work", "", "an empty directory for the run's files")
	flag.Parse()
	if *capsulectl == "" || *work == "" {
		fmt.Fprintln(os.Stderr, "usage: mcp-tool-call-go -capsulectl BIN -work DIR [-example DIR]; run.sh runs it")
		os.Exit(2)
	}
	if err := run(context.Background(), *capsulectl, *here, *work); err != nil {
		fmt.Fprintln(os.Stderr, "mcp-tool-call-go:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, capsulectl, here, work string) error {
	clock := &simClock{now: start}

	section("1", "The call")
	say("tools/call", toolsCall)
	var call struct {
		Params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(toolsCall), &call); err != nil {
		return err
	}

	// The tool host's book, and its MCP server.
	host, err := newToolHost(ctx, filepath.Join(work, "tool-host"), clock)
	if err != nil {
		return err
	}
	defer func() { _ = host.book.Release() }()

	section("2", "The caller records the call: capsulectl hook")
	caller := &hookCaller{bin: capsulectl, work: filepath.Join(work, "caller"), hostFile: filepath.Join(here, "host.json")}
	if err := caller.setUp(); err != nil {
		return err
	}
	if err := caller.hook("before_tool_call", call.Params.Name, call.Params.Arguments, nil); err != nil {
		return err
	}
	// The call reaches the tool host, which runs it and records receiving it.
	result, err := host.handleToolCall(ctx, []byte(toolsCall))
	if err != nil {
		return err
	}
	say("tool host result", string(result))
	var reply struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(result, &reply); err != nil {
		return err
	}
	switch isError, err := resultIsError(reply.Result); {
	case err != nil:
		return fmt.Errorf("the tool host's result: %w", err)
	case isError:
		return errors.New("the tool host's result has isError true")
	}
	if err := caller.hook("tool_call_succeeded", call.Params.Name, call.Params.Arguments, reply.Result); err != nil {
		return err
	}
	planned, confirmed, err := caller.records()
	if err != nil {
		return err
	}
	for _, r := range []hookRecord{planned, confirmed} {
		say(r.label+" capsule_id", r.id)
		say(r.label+" capsule", string(r.capsule))
		say(r.label+" payload", string(r.payloadBytes))
		sum := sha256.Sum256(r.payloadBytes)
		say(r.label+" SHA-256 of the payload", hex.EncodeToString(sum[:]))
		say(r.label+" model_attestation.compute_attestation.agent_input_digest", r.agentInputDigest)
		say(r.label+" effect.status", r.status)
		say(r.label+" payload.input_digest", r.payload.InputDigest)
		say(r.label+" capsulectl verify", r.verified)
	}
	say("confirmed chain.parent_capsule_id", confirmed.parent)
	say("confirmed payload.pairing.status", confirmed.pairing)
	hasSubjectDigest := confirmed.hasSubjectDigest || planned.hasSubjectDigest
	say("hook record carries subject_digest", yesNo(hasSubjectDigest))
	switch {
	case confirmed.parent != planned.id:
		return fmt.Errorf("the confirmed record's parent is %q, not the planned record %q", confirmed.parent, planned.id)
	case confirmed.pairing != "paired":
		return fmt.Errorf("the confirmed record's pairing is %q, not paired", confirmed.pairing)
	case hasSubjectDigest:
		// The README states the hook record carries no subject_digest; if
		// capsulectl starts writing one, that README sentence is stale.
		return errors.New("a hook record carries subject_digest: README.md says it does not")
	}

	section("3", "The tool host's record of the same call")
	say("tool host record_id", host.record.RecordID)
	say("tool host payload", string(host.payload))
	say("retention commitment until", host.until.Format(time.RFC3339))
	say("pinned checkpoint (expected_pin)", host.pin)
	say("tool host signer key", host.keys.Signer)
	say("tool host checkpoint key", host.keys.Checkpoint)

	// The requester's book: the caller's side asking the tool host.
	requester, err := openBook(ctx, filepath.Join(work, "requester"), "site-agent-requests", callerName, "requester", clock, nil)
	if err != nil {
		return err
	}
	defer func() { _ = requester.Release() }()
	ask := asker{book: requester, host: host, clock: clock}

	section("4", "Ask 1: the evidence")
	clock.set(start.Add(5 * time.Minute))
	first, err := ask.over(ctx, 8, "mcp-call-0007-a", "")
	if err != nil {
		return err
	}
	// The join: what the requester holds in its own hook record against what
	// the tool host signed it received.
	var received struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(first.payload, &received); err != nil {
		return err
	}
	digest, err := argumentsDigest(received.Arguments)
	if err != nil {
		return err
	}
	say("tool name, tool host / hook", received.Name+" / "+confirmed.payload.Tool)
	say("arguments digest, tool host", digest)
	say("arguments digest, hook input_digest", confirmed.payload.InputDigest)
	joined := received.Name == confirmed.payload.Tool && digest == confirmed.payload.InputDigest
	say("joined", yesNo(joined))
	if !joined {
		return errors.New("the tool host's record and the hook record do not join")
	}

	section("5", "Ask 2: a signed refusal, policy_declined")
	clock.set(start.Add(6 * time.Minute))
	if _, err := ask.over(ctx, 9, "mcp-call-0007-b", store.ReasonPolicyDeclined); err != nil {
		return err
	}

	section("6", "Ask 3: retention_expired after the payload was erased")
	clock.set(start.Add(48 * time.Hour))
	if _, err := host.book.SetRetention(ctx, host.record.RecordID, store.Deleted, "retention commitment lapsed"); err != nil {
		return err
	}
	say("tool host erased the payload of", host.record.RecordID+" at "+clock.Now().Format(time.RFC3339))
	clock.set(start.Add(48*time.Hour + time.Minute))
	if _, err := ask.over(ctx, 10, "mcp-call-0007-c", store.ReasonRetentionExpired); err != nil {
		return err
	}

	section("7", "Ask 4: no reply")
	clock.set(start.Add(48*time.Hour + 2*time.Minute))
	sent, err := ask.record(ctx, "mcp-call-0007-d")
	if err != nil {
		return err
	}
	say("tools/call (built and recorded, not delivered: a simulated loss)", string(ask.toolsCall(11, sent.Message())))
	clock.set(start.Add(48*time.Hour + 5*time.Minute))
	absent, err := requester.RecordAbsence(ctx, sent.RecordID, start.Add(48*time.Hour+4*time.Minute), "mcp")
	if err != nil {
		return err
	}
	var statement store.AbsenceRecord
	if err := json.Unmarshal(absent.Header.Statement, &statement); err != nil {
		return err
	}
	say("requester absence record", absent.RecordID)
	say("absence outcome", statement.Outcome)
	say("absence window", statement.Window.Opened+" to "+statement.Window.Closed)
	if statement.Outcome != store.RecordTypeAbsence {
		return fmt.Errorf("the absence was recorded as %q", statement.Outcome)
	}
	fmt.Println("\nevery answer verified as expected")
	return nil
}

// simClock is the two books' shared clock.
type simClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *simClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *simClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// testKey is a fixed Ed25519 key for a label: test keys only.
func testKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("mcp-tool-call-go test key: " + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

// publicHex is the public key of testKey(label) in hex: the second half of
// an Ed25519 private key.
func publicHex(label string) string {
	return hex.EncodeToString(testKey(label)[ed25519.SeedSize:])
}

// openBook opens an evidence book in dir on the simulated clock.
func openBook(ctx context.Context, dir, id, operator, keyLabel string, clock *simClock, pack *store.DisclosurePack) (*store.Book, error) {
	records, err := store.OpenFileStore(filepath.Join(dir, "records"))
	if err != nil {
		return nil, err
	}
	substrate, err := store.OpenCLL(filepath.Join(dir, "cll.jsonl"), id+"-log", testKey(keyLabel+" checkpoint"))
	if err != nil {
		return nil, err
	}
	signer, err := store.NewEd25519Signer(testKey(keyLabel + " signer"))
	if err != nil {
		return nil, err
	}
	originals, err := store.OpenOriginalsFile(ctx, filepath.Join(dir, "originals.jsonl"), id, signer.PublicKey())
	if err != nil {
		return nil, err
	}
	return store.Open(ctx, store.Config{
		BookID: id, Operator: operator, Store: records, Substrate: substrate, Originals: originals, Signer: signer, Now: clock.Now,
		Responder: store.ResponderPolicy{RefusalPolicy: store.RefusalPolicySpecific, Pack: pack},
	})
}

// toolHost is the other side: it runs set_load_limit, records receiving the
// call in its evidence book, and answers evidence requests over MCP.
type toolHost struct {
	book    *store.Book
	mcp     *store.MCPServer
	record  store.Record
	payload []byte
	until   time.Time
	pin     string
	keys    store.ResponderKeys
}

func newToolHost(ctx context.Context, dir string, clock *simClock) (*toolHost, error) {
	// The host's policy: every requester may read the payload, once a day. A
	// requester its transport authenticated has a budget of its own; all
	// requesters without a name share one (the Stranger tier). A second ask
	// inside the day is refused policy_declined.
	pack, err := store.DefaultSharePolicy().Pack()
	if err != nil {
		return nil, err
	}
	once := int64(1)
	pack.Tiers.Identified.Budget = &store.PackBudget{Asks: &once, Per: "P1D", Placeholder: true}
	pack.Tiers.Counterparty.Budget = &store.PackBudget{Asks: &once, Per: "P1D", Placeholder: true}
	pack.Tiers.Stranger.Budget = &store.PackBudget{Asks: &once, Per: "P1D", Shared: true, Placeholder: true}
	book, err := openBook(ctx, dir, "tool-host", toolHostName, "tool host", clock, &pack)
	if err != nil {
		return nil, err
	}
	h := &toolHost{book: book}
	h.mcp, err = book.MCP(store.MCPOptions{
		Manifest:     store.ManifestOptions{Bindings: []string{store.BindingMCP}, RecordPayload: true},
		Policy:       store.DefaultSharePolicy(),
		OpenPayloads: func() []string { return []string{h.record.RecordID} },
	})
	if err != nil {
		return nil, err
	}
	h.keys = store.ResponderKeys{Signer: publicHex("tool host signer"), Checkpoint: publicHex("tool host checkpoint")}
	return h, nil
}

// handleToolCall runs the application call and records it: the payload is
// the call's name and arguments, as received, in JCS. The call's answers to
// evidence requests go through the MCP carriage instead (ask.over).
func (h *toolHost) handleToolCall(ctx context.Context, message []byte) ([]byte, error) {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal(message, &m); err != nil || m.Params.Name != toolName {
		return nil, fmt.Errorf("the tool host runs only %s", toolName)
	}
	var arguments any
	if err := json.Unmarshal(m.Params.Arguments, &arguments); err != nil {
		return nil, err
	}
	payload, err := evidencerequest.EncodeJCS(map[string]any{"name": m.Params.Name, "arguments": arguments})
	if err != nil {
		return nil, err
	}
	h.payload = payload
	// The record does not name the caller as its counterparty: the book's
	// disclosure scan releases no record whose capsule carries a
	// counterparty reference the book holds, and record_payload/1 serves
	// the payload only beside its capsule.
	h.record, err = h.book.Append(ctx, store.Entry{RecordType: "tool_call", EpistemicType: store.ObservedEvent, Payloads: [][]byte{payload}})
	if err != nil {
		return nil, err
	}
	h.until = start.Add(time.Hour)
	if _, err := h.book.CommitRetention(ctx, store.Subject{Kind: store.SubjectRecord, Digest: h.record.RecordID}, h.until); err != nil {
		return nil, err
	}
	cp, err := h.book.Checkpoint(ctx)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(cp.Statement)
	h.pin = hex.EncodeToString(sum[:])
	return []byte(`{"jsonrpc":"2.0","id":` + string(m.ID) + `,"result":` + toolResult + `}`), nil
}

// asker is the requester: it records each request, sends it as an MCP
// evidence_request tools/call, and verifies and records the reply.
type asker struct {
	book  *store.Book
	host  *toolHost
	clock *simClock
}

type answer struct {
	payload []byte
}

// record records a record_payload/1 request for the tool host's record.
func (a asker) record(ctx context.Context, nonce string) (store.SentRequest, error) {
	sent, err := a.book.Request(ctx, store.EvidenceRequest{
		Subject:    store.Subject{Kind: store.SubjectRecord, Digest: a.host.record.RecordID},
		Derivation: store.DerivationRecordPayload,
		Coverage:   store.Coverage{ExpectedPin: a.host.pin},
		Nonce:      nonce,
	}, toolHostName)
	if err != nil {
		return store.SentRequest{}, err
	}
	say("request", string(sent.Bytes))
	say("request digest", sent.Digest)
	say("requester request record", sent.RecordID)
	return sent, nil
}

func (a asker) toolsCall(id int, m store.Message) []byte {
	return []byte(fmt.Sprintf(`{"id":%d,"jsonrpc":"2.0","method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/protocolVersion":%q},"arguments":{"media_type":%q,"request":%q},"name":%q}}`,
		id, store.MCPProtocolVersion, m.MediaType, base64.RawURLEncoding.EncodeToString(m.Octets), store.MCPToolRequest))
}

// over asks once over MCP and checks the answer is the one wanted: the
// payload when refusal is empty, otherwise a verified refusal with that
// reason. The host's transport authenticated the caller as callerName; MCP
// itself carries no identity.
func (a asker) over(ctx context.Context, id int, nonce, refusal string) (answer, error) {
	sent, err := a.record(ctx, nonce)
	if err != nil {
		return answer{}, err
	}
	message := a.toolsCall(id, sent.Message())
	say("tools/call", string(message))
	response := a.host.mcp.Handle(ctx, message, callerName)
	say("tools/call result", string(response))
	var envelope struct {
		Result struct {
			IsError           bool `json:"isError"`
			StructuredContent struct {
				MediaType string `json:"media_type"`
				Reply     string `json:"reply"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal(response, &envelope); err != nil {
		return answer{}, err
	}
	if envelope.Result.IsError {
		return answer{}, errors.New("the evidence_request result has isError true")
	}
	octets, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Result.StructuredContent.Reply)
	if err != nil {
		return answer{}, fmt.Errorf("the result carries no reply: %w", err)
	}
	reply := store.Message{Octets: octets, MediaType: envelope.Result.StructuredContent.MediaType}
	say("reply", string(octets))

	// Offline: the requester checks the reply against its own record of the
	// request and the keys it pinned. Nothing is fetched.
	recorded, err := a.book.RecordResponse(ctx, sent.RecordID, reply, a.host.keys)
	if err != nil {
		return answer{}, err
	}
	var statement store.ResponseStatement
	if err := json.Unmarshal(recorded.Header.Statement, &statement); err != nil {
		return answer{}, err
	}
	say("verified offline, outcome", statement.Outcome)
	if statement.Reason != "" {
		say("reason", statement.Reason)
	}
	say("verified under key", statement.KeyID)
	say("requester response record", recorded.RecordID)
	parsed, err := store.ParseReply(reply)
	if err != nil {
		return answer{}, err
	}
	if r := parsed.Refusal; r != nil {
		body, err := r.SigningBody()
		if err != nil {
			return answer{}, err
		}
		say("refusal signing body", string(body))
		say("refusal sig", r.Sig)
	}
	switch {
	case refusal != "" && (statement.Outcome != store.OutcomeRefusal || statement.Reason != refusal):
		return answer{}, fmt.Errorf("wanted a verified refusal %s, got %s %s", refusal, statement.Outcome, statement.Reason)
	case refusal != "":
		return answer{}, nil
	case statement.Outcome != store.OutcomeArtifact:
		return answer{}, fmt.Errorf("wanted the payload, got %s %s", statement.Outcome, statement.Reason)
	}
	say("artifact (the payload)", string(parsed.Envelope.Artifact))
	say("artifact_digest", parsed.Envelope.ArtifactDigest)
	return answer{payload: parsed.Envelope.Artifact}, nil
}

// hookCaller runs capsulectl on the caller's side, in a profile of its own.
type hookCaller struct {
	bin, work, hostFile string
	env                 []string
}

const callerProfile = "caller"

func (c *hookCaller) setUp() error {
	for _, d := range []string{"config", "state"} {
		if err := os.MkdirAll(filepath.Join(c.work, d), 0o700); err != nil {
			return err
		}
	}
	c.env = append(os.Environ(), "XDG_CONFIG_HOME="+filepath.Join(c.work, "config"), "XDG_STATE_HOME="+filepath.Join(c.work, "state"), "CAPSULECTL_JSON=1")
	keys := map[string]string{}
	for _, name := range []string{"signing", "checkpoint"} {
		out, err := c.run(nil, "key", "generate", "--output", filepath.Join(c.work, name+".hex"))
		if err != nil {
			return err
		}
		var k struct {
			PublicKey string `json:"public_key"`
		}
		if err := json.Unmarshal(out, &k); err != nil {
			return fmt.Errorf("key generate: %w", err)
		}
		keys[name] = k.PublicKey
	}
	if _, err := c.run(nil, "profile", "create", "--name", callerProfile, "--type", "sqlite", "--sqlite-path", filepath.Join(c.work, "log.db"),
		"--namespace", "caller", "--log-id", "caller-log", "--operator", callerName,
		"--signing-key-file", filepath.Join(c.work, "signing.hex"), "--trusted-key", keys["signing"],
		"--checkpoint-signing-key-file", filepath.Join(c.work, "checkpoint.hex"), "--checkpoint-trusted-key", keys["checkpoint"]); err != nil {
		return err
	}
	_, err := c.run(nil, "store", "init", "--profile", callerProfile)
	return err
}

// hook sends one hook message, as the agent host's hook would.
func (c *hookCaller) hook(event, tool string, arguments, result json.RawMessage) error {
	m := map[string]any{"event": event, "session_id": sessionID, "call_id": hostCallID, "tool": tool, "arguments": arguments}
	if result != nil {
		m["result"] = result
	}
	message, err := json.Marshal(m)
	if err != nil {
		return err
	}
	say("hook message", string(message))
	_, err = c.run(message, "hook", "--profile", callerProfile, "--host-file", c.hostFile)
	return err
}

// hookRecord is one of the hook's records as the caller reads it back.
type hookRecord struct {
	label, id, status, parent, pairing, verified string
	// capsule and payloadBytes are the record's capsule JSON and its payload
	// artifact, as capsulectl get --raw wrote them.
	capsule, payloadBytes []byte
	payload               struct {
		Tool        string `json:"tool"`
		CallID      string `json:"call_id"`
		InputDigest string `json:"input_digest"`
	}
	agentInputDigest string
	hasSubjectDigest bool
}

// records reads back the planned and the confirmed record and verifies each.
func (c *hookCaller) records() (planned, confirmed hookRecord, err error) {
	out, err := c.run(nil, "cll", "list", "--profile", callerProfile)
	if err != nil {
		return planned, confirmed, err
	}
	var list struct {
		Entries []struct {
			CapsuleID string `json:"capsule_id"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return planned, confirmed, fmt.Errorf("cll list: %w", err)
	}
	var got []hookRecord
	for i, e := range list.Entries {
		raw := filepath.Join(c.work, fmt.Sprintf("record-%d.json", i))
		if _, err := c.run(nil, "get", "--profile", callerProfile, "--capsule-id", e.CapsuleID, "--raw", "--output", raw); err != nil {
			return planned, confirmed, err
		}
		r, err := readHookRecord(raw)
		if err != nil {
			return planned, confirmed, err
		}
		r.id = e.CapsuleID
		verdict, err := c.run(nil, "verify", "--profile", callerProfile, "--capsule", raw)
		if err != nil {
			return planned, confirmed, err
		}
		var v struct {
			Signature string `json:"producer_signature_and_trust"`
			Identity  string `json:"capsule_identity"`
		}
		if err := json.Unmarshal(verdict, &v); err != nil {
			return planned, confirmed, fmt.Errorf("verify: %w", err)
		}
		r.verified = "signature " + v.Signature + ", identity " + v.Identity
		if v.Signature != "passed" || v.Identity != "passed" {
			return planned, confirmed, fmt.Errorf("capsulectl verify of %s: %s", e.CapsuleID, r.verified)
		}
		got = append(got, r)
	}
	if len(got) != 2 || got[0].status != string(emit.EffectPlanned) || got[1].status != string(emit.EffectConfirmed) {
		return planned, confirmed, fmt.Errorf("the hook's log holds %d records, not one planned and one confirmed", len(got))
	}
	got[0].label, got[1].label = "planned", "confirmed"
	return got[0], got[1], nil
}

// readHookRecord reads one record as capsulectl get --raw wrote it: the
// capsule and each artifact, base64 encoded.
func readHookRecord(path string) (hookRecord, error) {
	var r hookRecord
	raw, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	var rec struct {
		Capsule   string `json:"capsule"`
		Artifacts []struct {
			Name    string `json:"name"`
			Binding string `json:"binding"`
			Content string `json:"content"`
		} `json:"artifacts"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return r, fmt.Errorf("%s: %w", path, err)
	}
	if r.capsule, err = base64.StdEncoding.DecodeString(rec.Capsule); err != nil {
		return r, fmt.Errorf("%s capsule: %w", path, err)
	}
	var capsule struct {
		Effect struct {
			Status string `json:"status"`
		} `json:"effect"`
		Chain struct {
			Parent string `json:"parent_capsule_id"`
		} `json:"chain"`
		ModelAttestation struct {
			ComputeAttestation map[string]json.RawMessage `json:"compute_attestation"`
		} `json:"model_attestation"`
	}
	if err := json.Unmarshal(r.capsule, &capsule); err != nil {
		return r, fmt.Errorf("%s capsule: %w", path, err)
	}
	r.status, r.parent = capsule.Effect.Status, capsule.Chain.Parent
	_, r.hasSubjectDigest = capsule.ModelAttestation.ComputeAttestation["subject_digest"]
	if d, ok := capsule.ModelAttestation.ComputeAttestation["agent_input_digest"]; ok {
		if err := json.Unmarshal(d, &r.agentInputDigest); err != nil {
			return r, err
		}
	}
	for _, a := range rec.Artifacts {
		if a.Name != "payload" {
			continue
		}
		if r.payloadBytes, err = base64.StdEncoding.DecodeString(a.Content); err != nil {
			return r, fmt.Errorf("%s payload: %w", path, err)
		}
	}
	if err := json.Unmarshal(r.payloadBytes, &r.payload); err != nil {
		return r, fmt.Errorf("%s payload: %w", path, err)
	}
	var pairing struct {
		Pairing struct {
			Status string `json:"status"`
		} `json:"pairing"`
	}
	if err := json.Unmarshal(r.payloadBytes, &pairing); err != nil {
		return r, err
	}
	r.pairing = pairing.Pairing.Status
	return r, nil
}

func (c *hookCaller) run(stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.Command(c.bin, args...)
	cmd.Env = c.env
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("capsulectl %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// argumentsDigest is the digest the hook writes as input_digest for a JSON
// value: the AAC JSON-DIGEST (SHA-256 of the JCS), prefixed jcs-sha256.
func argumentsDigest(raw json.RawMessage) (string, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", err
	}
	canonical, err := emit.CanonicalizeForDigest(v)
	if err != nil {
		return "", err
	}
	digest, err := emit.DigestJSON(canonical)
	if err != nil {
		return "", err
	}
	return "jcs-sha256:" + digest, nil
}

// resultIsError reads isError from an MCP tools/call result.
func resultIsError(result json.RawMessage) (bool, error) {
	var r struct {
		IsError *bool `json:"isError"`
	}
	if err := json.Unmarshal(result, &r); err != nil {
		return false, err
	}
	if r.IsError == nil {
		return false, errors.New("the result has no isError")
	}
	return *r.IsError, nil
}

func section(n, title string) { fmt.Printf("\n== %s. %s ==\n", n, title) }

func say(label, value string) { fmt.Printf("%s: %s\n", label, value) }

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
