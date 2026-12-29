// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
)

// The MCP and A2A entries of Shelf.Receive: the carriage of the record push
// and its answers (agent-action-capsule spec/bindings/record-push-v0.md,
// cited as RP; spec/shelf-forms-v0.md, cited as SF), evidencebook#577. Like
// the evidence request carriage (interop_mcp.go, interop_a2a.go) they are
// carriage only: they move a record's octets and a stamp proof's JSON octets
// as opaque bytes, hand them to Receive, and return Receive's answer.
const (
	// MCPToolRecordPush is the one tool a receiver that takes pushes over MCP
	// lists (RP §3.1).
	MCPToolRecordPush = "record_push"
	// A2APushExtensionURI is the extension a push is advertised and activated
	// under (RP §4.1). It is an identifier: it resolves only once the
	// Internet-Draft it names is posted, and none is.
	A2APushExtensionURI = "https://datatracker.ietf.org/doc/draft-mih-agent-record-push/"
	// The media type of the push and answer data parts (RP §4.2, §4.3).
	mediaTypeApplicationJSON = "application/json"
)

const (
	pushToolDescription = "Carries one record push (a pushed record, a stamp proof, or both) as opaque octets in base64url without padding, and returns the receiver's answer for each part pushed. The answer is an acknowledgment, never evidence of what the receiver holds."
	pushA2ADescription  = "Takes record pushes. A push is one Message with one data Part holding {\"record\", \"stamp_proof\"}, each base64url octets without padding; the answer is one task Artifact with one data Part holding the answer for each part pushed. The answer is an acknowledgment, never evidence of what the receiver holds."
)

type pushWire struct {
	Record     jsontext.Value `json:"record"`
	StampProof jsontext.Value `json:"stamp_proof"`
}

type pushAnswerDoc struct {
	Record     *pushRecordAnswer `json:"record,omitempty"`
	StampProof *pushProofAnswer  `json:"stamp_proof,omitempty"`
}

type pushRecordAnswer struct {
	AskForBook bool   `json:"ask_for_book"`
	Counted    bool   `json:"counted"`
	Deleted    bool   `json:"deleted"`
	Digest     string `json:"digest"`
	Duplicate  bool   `json:"duplicate"`
	Refused    string `json:"refused"`
	Stored     bool   `json:"stored"`
}

type pushProofAnswer struct {
	Accepted  bool   `json:"accepted"`
	Duplicate bool   `json:"duplicate"`
	Refused   string `json:"refused"`
}

// pushTool is the record_push tool definition: fixed text and the RP §3.1
// schemas, the same for every caller and carrying nothing about what the
// shelf holds (RP §2.3 rule 7). No property carries x-mcp-header.
var pushTool = mcpToolDef{
	Name:        MCPToolRecordPush,
	Title:       "Record push",
	Description: pushToolDescription,
	InputSchema: mcpSchema{
		Type: "object",
		Properties: map[string]mcpSchema{
			"record":      {Type: "string", Pattern: mcpOpaque.String()},
			"stamp_proof": {Type: "string", Pattern: mcpOpaque.String()},
		},
		MinProperties:        1,
		AdditionalProperties: &schemaNoAdditional,
	},
	OutputSchema: &mcpSchema{
		Type: "object",
		Properties: map[string]mcpSchema{
			"record": {
				Type: "object",
				Properties: map[string]mcpSchema{
					"digest":       {Type: "string"},
					"stored":       {Type: "boolean"},
					"duplicate":    {Type: "boolean"},
					"deleted":      {Type: "boolean"},
					"counted":      {Type: "boolean"},
					"ask_for_book": {Type: "boolean"},
					"refused":      {Enum: []string{"", "invalid", "refused", "over_limit", "busy"}},
				},
				Required:             []string{"digest", "stored", "duplicate", "deleted", "counted", "ask_for_book", "refused"},
				AdditionalProperties: &schemaNoAdditional,
			},
			"stamp_proof": {
				Type: "object",
				Properties: map[string]mcpSchema{
					"accepted":  {Type: "boolean"},
					"duplicate": {Type: "boolean"},
					"refused":   {Enum: []string{"", "invalid", "refused"}},
				},
				Required:             []string{"accepted", "duplicate", "refused"},
				AdditionalProperties: &schemaNoAdditional,
			},
		},
		MinProperties:        1,
		AdditionalProperties: &schemaNoAdditional,
	},
}

// PushMCPServer carries the record push over MCP (RP §3): the tool
// record_push, and the server/discover and tools/list requests MCP requires
// around it. It is transport-neutral: Handle takes one received JSON-RPC
// message and returns the message to send back. It takes no transport
// identity: who may push is the receive profile's push rule (SF-6), which
// reads the sender from the record, never from the carriage (RP §2.3 rule 2).
type PushMCPServer struct {
	shelf      *Shelf
	serverInfo mcpServerInfo
}

// PushMCP returns the MCP entry of Receive for this shelf. serverVersion is
// the version in the serverInfo each result carries; empty is "unversioned".
func (s *Shelf) PushMCP(serverVersion string) *PushMCPServer {
	if serverVersion == "" {
		serverVersion = "unversioned"
	}
	return &PushMCPServer{shelf: s, serverInfo: mcpServerInfo{Name: "evidencebook", Version: serverVersion}}
}

// Handle answers one JSON-RPC message received over MCP and returns the
// JSON-RPC message to send back, or nil for a notification. Anything that is
// not a push under RP §3 gets a JSON-RPC error, a transport condition and
// never an answer. A push the receiver could not complete for a reason of
// its own gets an internal error and no answer (RP §2.3 rule 4).
func (p *PushMCPServer) Handle(ctx context.Context, message []byte) []byte {
	return handleMCP(message, p.shelf.pushMaxMessage(), func() mcpServerInfo { return p.serverInfo }, func() []mcpToolDef {
		return []mcpToolDef{pushTool}
	}, func(id jsonRPCID, params mcpParamsWire) []byte {
		if name, _ := jsString(params.Name); name != MCPToolRecordPush {
			return mcpError(id, mcpInvalidParams, "unknown tool", nil)
		}
		arguments, errReply := mcpArguments(id, params)
		if errReply != nil {
			return errReply
		}
		pushed, ok := readPush(arguments)
		if !ok {
			return mcpError(id, mcpInvalidParams, "arguments do not match the record_push input schema", nil)
		}
		answer, err := p.shelf.pushAnswer(ctx, pushed)
		if err != nil {
			return mcpError(id, mcpInternalError, "internal error", nil)
		}
		return mcpToolResult(p.serverInfo, id, answer)
	})
}

// push is a decoded push object (RP §2.1): the octets of each part pushed.
type push struct {
	record []byte // nil when the push had no record
	proof  []byte // nil when the push had no stamp proof
}

// readPush reads a push object (RP §2.1) under the input schema: at least
// one of record and stamp_proof and no other member, each a base64url string
// without padding that decodes strictly to at least one octet.
func readPush(raw jsontext.Value) (push, bool) {
	if raw.Kind() != '{' {
		return push{}, false
	}
	var wire pushWire
	if err := jsonv2.Unmarshal(raw, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		return push{}, false
	}
	if len(wire.Record) == 0 && len(wire.StampProof) == 0 {
		return push{}, false
	}
	decodePart := func(v jsontext.Value) ([]byte, bool) {
		text, ok := jsString(v)
		if !ok || !mcpOpaque.MatchString(text) {
			return nil, false
		}
		octets, err := base64.RawURLEncoding.Strict().DecodeString(text)
		if err != nil || len(octets) == 0 {
			return nil, false
		}
		return octets, true
	}
	var p push
	if len(wire.Record) > 0 {
		octets, ok := decodePart(wire.Record)
		if !ok {
			return push{}, false
		}
		p.record = octets
	}
	if len(wire.StampProof) > 0 {
		octets, ok := decodePart(wire.StampProof)
		if !ok {
			return push{}, false
		}
		p.proof = octets
	}
	return p, true
}

// pushMaxMessage bounds a received message before it is parsed (RP §2.3
// rule 6): twice the receiver's record bound plus 64 KiB, so a record at the
// bound, with a stamp proof, still reaches Receive.
func (s *Shelf) pushMaxMessage() int {
	return int(2*s.cfg.Receive.Bounds.withDefaults().MaxRecordBytes) + 64<<10
}

// pushAnswer hands a push to Receive and builds the answer object (RP §2.2),
// one member for each part pushed. A part's refusal is an answer; anything
// else that went wrong is the receiver's own fault and gets no answer (RP
// §2.3 rule 4).
func (s *Shelf) pushAnswer(ctx context.Context, p push) (*pushAnswerDoc, error) {
	var proof *StampProof
	if p.proof != nil {
		// The proof is read from the decoded octets by SF §5.2: members it
		// does not know are ignored and an absent or null one is its zero
		// value. Octets that are not that JSON read as an empty proof, which
		// SF §6.3 step 1 refuses as invalid.
		proof = &StampProof{}
		if err := json.Unmarshal(p.proof, proof); err != nil {
			proof = &StampProof{}
		}
	}
	result, err := s.Receive(ctx, p.record, proof)
	if (p.record != nil && result.Record == nil) || (p.proof != nil && result.Proof == nil) {
		return nil, err
	}
	if err != nil && !onlyRefusals(err, result) {
		return nil, err
	}
	answer := &pushAnswerDoc{}
	if r := result.Record; r != nil {
		class, ok := refusalClass(r.Refused)
		if !ok {
			return nil, r.Refused
		}
		answer.Record = &pushRecordAnswer{
			Digest: r.Digest, Stored: r.Stored, Duplicate: r.Duplicate,
			Deleted: r.Deleted, Counted: r.Counted, AskForBook: r.AskForBook, Refused: class,
		}
	}
	if o := result.Proof; o != nil {
		class, ok := refusalClass(o.Refused)
		if !ok || class == "over_limit" || class == "busy" {
			return nil, o.Refused
		}
		answer.StampProof = &pushProofAnswer{Accepted: o.Accepted, Duplicate: o.Duplicate, Refused: class}
	}
	return answer, nil
}

// onlyRefusals reports whether every error Receive joined is one part's
// refusal, as against a store, profile or after-receive failure.
func onlyRefusals(err error, result ReceiveResult) bool {
	var refusals []error
	if result.Record != nil && result.Record.Refused != nil {
		refusals = append(refusals, result.Record.Refused)
	}
	if result.Proof != nil && result.Proof.Refused != nil {
		refusals = append(refusals, result.Proof.Refused)
	}
	leaves := []error{err}
	var joined interface{ Unwrap() []error }
	if errors.As(err, &joined) {
		leaves = joined.Unwrap()
	}
	for _, leaf := range leaves {
		if !slices.ContainsFunc(refusals, func(r error) bool { return errors.Is(r, leaf) }) {
			return false
		}
	}
	return true
}

// refusalClass names a part's refusal by its sentinel (SF §6.5); ok is false
// for an error that is not a refusal class.
func refusalClass(err error) (string, bool) {
	switch {
	case err == nil:
		return "", true
	case errors.Is(err, ErrRefused):
		return "refused", true
	case errors.Is(err, ErrOverLimit):
		return "over_limit", true
	case errors.Is(err, ErrBusy):
		return "busy", true
	case errors.Is(err, ErrInvalid):
		return "invalid", true
	}
	return "", false
}

// PushA2AExtension returns the Agent Card extension entry that advertises a
// push (RP §4.1), the same for every caller: a host that also serves the
// evidence request carriage adds it to the one card's capabilities.extensions.
func PushA2AExtension() []byte {
	return mcpMarshal(a2aExtension{URI: A2APushExtensionURI, Description: pushA2ADescription, Required: false})
}

// PushA2AServer carries the record push over A2A (RP §4): SendMessage
// answered with a completed Task holding the answer in one Artifact. It
// keeps no task, mints unpredictable identifiers, and takes no transport
// identity, as PushMCPServer.
type PushA2AServer struct {
	shelf *Shelf
}

// PushA2A returns the A2A entry of Receive for this shelf.
func (s *Shelf) PushA2A() *PushA2AServer { return &PushA2AServer{shelf: s} }

// Handle answers one JSON-RPC message received over A2A. It speaks the
// methods of A2AServer.Handle; of those only SendMessage carries a push.
func (p *PushA2AServer) Handle(ctx context.Context, req A2ARequest) A2AResponse {
	return handleA2A(req, a2aHandler{
		maxMessage:      p.shelf.pushMaxMessage(),
		extURI:          A2APushExtensionURI,
		notActivatedMsg: "the record push extension is not activated in A2A-Extensions",
		badMessageMsg:   "the message is not a record push under the extension",
		badModeMsg:      "the answer is only application/json",
		parse: func(message a2aMessageWire) (string, func() (a2aReplyPart, error), int) {
			pushed, code := a2aPushMessage(message)
			if code != 0 {
				return "", nil, code
			}
			return mediaTypeApplicationJSON, func() (a2aReplyPart, error) {
				answer, err := p.shelf.pushAnswer(ctx, pushed)
				if err != nil {
					return a2aReplyPart{}, err
				}
				return a2aReplyPart{Data: answer, MediaType: mediaTypeApplicationJSON}, nil
			}, 0
		},
	})
}

// a2aPushMessage reads a SendMessage Message under RP §4.2: role ROLE_USER,
// the extension URI in its extensions, exactly one Part whose content is
// data, of media type application/json, holding a push object. It returns
// the A2A error code for anything else.
func a2aPushMessage(message a2aMessageWire) (push, int) {
	part, ok := a2aSinglePart(message, A2APushExtensionURI, "data")
	if !ok || part.Data.Kind() != '{' {
		return push{}, mcpInvalidParams
	}
	if mediaType, _ := jsString(part.MediaType); mediaType != mediaTypeApplicationJSON {
		return push{}, a2aContentTypeNotSupported
	}
	pushed, ok := readPush(part.Data)
	if !ok {
		return push{}, mcpInvalidParams
	}
	return pushed, 0
}
