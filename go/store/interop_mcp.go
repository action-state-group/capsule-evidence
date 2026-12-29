// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// The MCP carriage of the exchange (profile §11.4.5), over MCP 2026-07-28.
const (
	// MCPProtocolVersion is the one MCP revision this carriage speaks.
	MCPProtocolVersion = "2026-07-28"
	// MCPToolManifest returns the manifest (profile §11.4.2) as its
	// structuredContent.
	MCPToolManifest = "evidence_manifest"
	// MCPToolRequest carries one request and returns its reply.
	MCPToolRequest = "evidence_request"
)

// JSON-RPC and MCP error codes this carriage answers with. Every one of them
// is a transport condition to the requester, never a refusal (profile
// §11.4.1 rules 5 and 6).
const (
	mcpParseError                 = -32700
	mcpInvalidRequest             = -32600
	mcpMethodNotFound             = -32601
	mcpInvalidParams              = -32602
	mcpInternalError              = -32603
	mcpUnsupportedProtocolVersion = -32022
)

const (
	mcpMetaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	mcpMetaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	mcpMetaServerInfo         = "io.modelcontextprotocol/serverInfo"
	// mcpListTTL is the caching hint on the tool list and on discovery: both
	// are fixed for the life of the server.
	mcpListTTL = 3_600_000
)

// mcpOpaque is the evidence_request pattern for request and reply: base64url
// without padding (profile §4, §11.4.5).
var mcpOpaque = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// schemaNoAdditional is a shared false pointer for JSON Schema
// additionalProperties: false so leaf schemas omit the member.
var schemaNoAdditional = false

type mcpSchema struct {
	AdditionalProperties *bool                `json:"additionalProperties,omitempty"`
	Enum                 []string             `json:"enum,omitempty"`
	MinProperties        int                  `json:"minProperties,omitempty"`
	Pattern              string               `json:"pattern,omitempty"`
	Properties           map[string]mcpSchema `json:"properties,omitempty"`
	Required             []string             `json:"required,omitempty"`
	Type                 string               `json:"type,omitempty"`
}

type mcpToolDef struct {
	Description  string     `json:"description"`
	InputSchema  mcpSchema  `json:"inputSchema"`
	Name         string     `json:"name"`
	OutputSchema *mcpSchema `json:"outputSchema,omitempty"`
	Title        string     `json:"title"`
}

type mcpServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type mcpResultMeta struct {
	ServerInfo mcpServerInfo `json:"io.modelcontextprotocol/serverInfo"`
}

type mcpDiscoverToolsCap struct {
	ListChanged bool `json:"listChanged"`
}

type mcpDiscoverCaps struct {
	Tools mcpDiscoverToolsCap `json:"tools"`
}

type mcpDiscoverResult struct {
	Meta              mcpResultMeta   `json:"_meta"`
	CacheScope        string          `json:"cacheScope"`
	Capabilities      mcpDiscoverCaps `json:"capabilities"`
	ResultType        string          `json:"resultType"`
	SupportedVersions []string        `json:"supportedVersions"`
	TTLMs             int             `json:"ttlMs"`
}

type mcpToolsListResult struct {
	Meta       mcpResultMeta `json:"_meta"`
	CacheScope string        `json:"cacheScope"`
	ResultType string        `json:"resultType"`
	Tools      []mcpToolDef  `json:"tools"`
	TTLMs      int           `json:"ttlMs"`
}

type mcpToolCallResult struct {
	Meta              mcpResultMeta `json:"_meta"`
	Content           []struct{}    `json:"content"`
	IsError           bool          `json:"isError"`
	ResultType        string        `json:"resultType"`
	StructuredContent any           `json:"structuredContent"`
}

type mcpReplyContent struct {
	MediaType string `json:"media_type"`
	Reply     string `json:"reply"`
}

type unsupportedVersionData struct {
	Requested string   `json:"requested"`
	Supported []string `json:"supported"`
}

type jsonRPCErrorObj struct {
	Code    int                     `json:"code"`
	Data    *unsupportedVersionData `json:"data,omitempty"`
	Message string                  `json:"message"`
}

type jsonRPCEnvelope struct {
	Error   *jsonRPCErrorObj `json:"error,omitempty"`
	ID      jsonRPCID        `json:"id"`
	JSONRPC string           `json:"jsonrpc"`
	Result  any              `json:"result,omitempty"`
}

// jsonRPCID is a validated JSON-RPC 2.0 request id: a string or an integer
// within 18 digits. The zero value marshals as JSON null.
type jsonRPCID struct {
	isStr bool
	str   string
	num   json.RawMessage
}

func (id jsonRPCID) MarshalJSON() ([]byte, error) {
	if id.isStr {
		return marshalJSONNoEscape(id.str)
	}
	if len(id.num) > 0 {
		return id.num, nil
	}
	return []byte("null"), nil
}

type jsonRPCRequestWire struct {
	JSONRPC jsontext.Value `json:"jsonrpc"`
	ID      jsontext.Value `json:"id"`
	Method  jsontext.Value `json:"method"`
	Params  jsontext.Value `json:"params"`
}

type mcpParamsWire struct {
	Meta      jsontext.Value `json:"_meta"`
	Name      jsontext.Value `json:"name"`
	Arguments jsontext.Value `json:"arguments"`
}

type mcpMetaWire struct {
	ProtocolVersion    jsontext.Value `json:"io.modelcontextprotocol/protocolVersion"`
	ClientCapabilities jsontext.Value `json:"io.modelcontextprotocol/clientCapabilities"`
}

type mcpRequestArgsWire struct {
	Request   jsontext.Value `json:"request"`
	MediaType jsontext.Value `json:"media_type"`
}

var mcpReplySchema = mcpOpaqueSchema("reply")

// mcpTools are the two tool definitions, in the order tools/list returns
// them. They are discovery objects (profile §11.4.3): fixed text and the
// §11.4.5 schemas, the same for every caller, carrying nothing about what
// the book holds. No property carries x-mcp-header (P-40).
var mcpTools = []mcpToolDef{
	{
		Name:        MCPToolManifest,
		Title:       "Evidence request manifest",
		Description: "Returns this responder's evidence request manifest (profile evidence-interop/3): the profiles, request drafts, subject forms, derivations and bindings it answers. It says what can be asked, never what exists.",
		InputSchema: mcpSchema{Type: "object", AdditionalProperties: &schemaNoAdditional},
	},
	{
		Name:         MCPToolRequest,
		Title:        "Evidence request",
		Description:  "Carries one evidence request (draft-mih-agent-evidence-request, profile evidence-interop/3) as opaque octets in base64url without padding, and returns the responder's reply octets: a signed response envelope or a signed refusal, in the request's encoding.",
		InputSchema:  mcpOpaqueSchema("request"),
		OutputSchema: &mcpReplySchema,
	},
}

func mcpOpaqueSchema(member string) mcpSchema {
	return mcpSchema{
		Type: "object",
		Properties: map[string]mcpSchema{
			member:       {Type: "string", Pattern: mcpOpaque.String()},
			"media_type": {Enum: []string{MediaTypeCBOR, MediaTypeJSON}},
		},
		Required:             []string{member, "media_type"},
		AdditionalProperties: &schemaNoAdditional,
	}
}

// MCPOptions configures the MCP carriage of a book's responder.
type MCPOptions struct {
	// Manifest is what the host states about its carriers; Bindings must
	// list BindingMCP. The manifest served by evidence_manifest is
	// Book.Manifest(Manifest), byte for byte the one served elsewhere.
	Manifest ManifestOptions
	// Policy is the sharing policy every request is answered under, as for
	// RespondOptions.Policy.
	Policy SharePolicy
	// ConductPacks is RespondOptions.ConductPacks, applied to every request.
	ConductPacks []string
	// OpenPayloads is RespondOptions.OpenPayloads, read for every request, or
	// nil to open none. Manifest.RecordPayload is refused without it.
	OpenPayloads func() []string
	// ServerVersion is the version in the serverInfo each result carries;
	// empty is "unversioned".
	ServerVersion string
}

// MCPServer carries the evidence request exchange over MCP (profile
// §11.4.5): the tools evidence_manifest and evidence_request, and the
// server/discover and tools/list requests MCP requires around them. It is a
// carriage only. It moves the request and reply octets as opaque bytes and
// adds nothing to what Respond answers: the canonical Artifact is the one
// the native stream gets for the same request (FR-8, ER §5).
//
// It is transport-neutral: Handle takes one received JSON-RPC message and
// returns the message to send back. The host owns the transport and its
// authentication.
type MCPServer struct {
	carriage
	serverInfo mcpServerInfo
}

// MCP returns the MCP carriage of this book's responder.
func (b *Book) MCP(opts MCPOptions) (*MCPServer, error) {
	if err := b.load(context.Background()); err != nil {
		return nil, err
	}
	if !slices.Contains(opts.Manifest.Bindings, BindingMCP) {
		return nil, fmt.Errorf("%w: a manifest served over MCP lists the %q binding", ErrInvalid, BindingMCP)
	}
	c, err := b.newCarriage(opts.Manifest, opts.Policy, opts.ConductPacks, opts.OpenPayloads)
	if err != nil {
		return nil, err
	}
	version := opts.ServerVersion
	if version == "" {
		version = "unversioned"
	}
	return &MCPServer{carriage: c, serverInfo: mcpServerInfo{Name: "evidencebook", Version: version}}, nil
}

// opened is what a carriage's OpenPayloads opens for one request.
func opened(open func() []string) []string {
	if open == nil {
		return nil
	}
	return open()
}

func jsString(v jsontext.Value) (string, bool) {
	if v.Kind() != '"' {
		return "", false
	}
	var s string
	if err := jsonv2.Unmarshal(v, &s); err != nil {
		return "", false
	}
	return s, true
}

func jsObjectEmpty(v jsontext.Value) bool {
	if len(v) == 0 {
		return true
	}
	dec := jsontext.NewDecoder(bytes.NewReader(v))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return false
	}
	tok, err := dec.ReadToken()
	return err == nil && tok.Kind() == '}'
}

func jsStringArrayInfo(v jsontext.Value, target string) (isArray bool, count int, found bool) {
	if v.Kind() != '[' {
		return false, 0, false
	}
	var items []jsontext.Value
	if err := jsonv2.Unmarshal(v, &items); err != nil {
		return false, 0, false
	}
	for _, item := range items {
		if s, ok := jsString(item); ok && s == target {
			found = true
		}
	}
	return true, len(items), found
}

func decodeJSONRPC(body []byte, maxMessage int) (id jsonRPCID, method string, paramsRaw jsontext.Value, errReply []byte, notify bool) {
	if len(body) > maxMessage {
		return jsonRPCID{}, "", nil, mcpError(jsonRPCID{}, mcpInvalidRequest, "message too large", nil), false
	}
	if _, err := evidencerequest.DecodeJSON(body); err != nil {
		return jsonRPCID{}, "", nil, mcpError(jsonRPCID{}, mcpParseError, "parse error", nil), false
	}
	if jsontext.Value(body).Kind() != '{' {
		return jsonRPCID{}, "", nil, mcpError(jsonRPCID{}, mcpInvalidRequest, "not a JSON-RPC request object", nil), false
	}
	var wire jsonRPCRequestWire
	if err := jsonv2.Unmarshal(body, &wire); err != nil {
		return jsonRPCID{}, "", nil, mcpError(jsonRPCID{}, mcpParseError, "parse error", nil), false
	}
	hasID := len(wire.ID) > 0
	method, isMethod := jsString(wire.Method)
	if !hasID && isMethod {
		return jsonRPCID{}, "", nil, nil, true
	}
	var ok bool
	id, ok = parseJSONRPCID(wire.ID)
	version, _ := jsString(wire.JSONRPC)
	if !ok || version != "2.0" || !isMethod {
		return jsonRPCID{}, "", nil, mcpError(jsonRPCID{}, mcpInvalidRequest, "invalid JSON-RPC request", nil), false
	}
	return id, method, wire.Params, nil, false
}

func handleMCP(message []byte, maxMessage int, serverInfo func() mcpServerInfo, listTools func() []mcpToolDef, call func(id jsonRPCID, params mcpParamsWire) []byte) []byte {
	id, method, paramsRaw, errReply, notify := decodeJSONRPC(message, maxMessage)
	if notify {
		return nil
	}
	if errReply != nil {
		return errReply
	}
	var params mcpParamsWire
	if len(paramsRaw) > 0 {
		if paramsRaw.Kind() != '{' {
			return mcpError(id, mcpInvalidParams, "params is not an object", nil)
		}
		if err := jsonv2.Unmarshal(paramsRaw, &params); err != nil {
			return mcpError(id, mcpInvalidParams, "params is not an object", nil)
		}
	}
	if method == "server/discover" {
		return mcpMarshal(jsonRPCEnvelope{
			ID: id, JSONRPC: "2.0",
			Result: mcpDiscoverResult{
				Meta:              mcpResultMeta{ServerInfo: serverInfo()},
				CacheScope:        "public",
				Capabilities:      mcpDiscoverCaps{Tools: mcpDiscoverToolsCap{ListChanged: false}},
				ResultType:        "complete",
				SupportedVersions: []string{MCPProtocolVersion},
				TTLMs:             mcpListTTL,
			},
		})
	}
	if method != "tools/list" && method != "tools/call" {
		return mcpError(id, mcpMethodNotFound, "method not found", nil)
	}
	var meta mcpMetaWire
	if params.Meta.Kind() != '{' || jsonv2.Unmarshal(params.Meta, &meta) != nil {
		return mcpError(id, mcpInvalidParams, "_meta lacks the protocol version or client capabilities", nil)
	}
	version, versioned := jsString(meta.ProtocolVersion)
	if !versioned || meta.ClientCapabilities.Kind() != '{' {
		return mcpError(id, mcpInvalidParams, "_meta lacks the protocol version or client capabilities", nil)
	}
	if version != MCPProtocolVersion {
		return mcpError(id, mcpUnsupportedProtocolVersion, "unsupported protocol version",
			&unsupportedVersionData{Supported: []string{MCPProtocolVersion}, Requested: version})
	}
	if method == "tools/list" {
		tools := listTools()
		return mcpMarshal(jsonRPCEnvelope{
			ID: id, JSONRPC: "2.0",
			Result: mcpToolsListResult{
				Meta:       mcpResultMeta{ServerInfo: serverInfo()},
				CacheScope: "public",
				ResultType: "complete",
				Tools:      tools,
				TTLMs:      mcpListTTL,
			},
		})
	}
	return call(id, params)
}

func mcpArguments(id jsonRPCID, params mcpParamsWire) (jsontext.Value, []byte) {
	if len(params.Arguments) == 0 {
		return jsontext.Value("{}"), nil
	}
	if params.Arguments.Kind() != '{' {
		return nil, mcpError(id, mcpInvalidParams, "arguments is not an object", nil)
	}
	return params.Arguments, nil
}

// Handle answers one JSON-RPC message received over MCP and returns the
// JSON-RPC message to send back, or nil for a notification.
//
// authenticated is the requester identity the host's transport established
// by its own authentication of this message (MCP authorization over HTTP, or
// the credentials of a stdio process), exactly as for
// RespondOptions.AuthenticatedRequester, or "" when the caller is not
// authenticated. It is the only identity Respond sees. Nothing inside the
// message is ever read as one: not the MCP _meta (clientInfo included), not
// a tool argument, not the JSON-RPC id, and not the connection the message
// arrived on. MCP 2026-07-28 has no session to read one from either. As in
// Respond, authentication decides whether a subject is answered, never what
// is answered (profile §11.4.1 rule 5).
//
// Every reply, envelope or refusal, is a tool result with isError false and
// structuredContent {"reply", "media_type"} (P-40). Anything that is not a
// request under §11.4.5 gets a JSON-RPC error, which is a transport
// condition and never a refusal.
func (s *MCPServer) Handle(ctx context.Context, message []byte, authenticated string) []byte {
	return handleMCP(message, s.maxMessage(), func() mcpServerInfo { return s.serverInfo }, func() []mcpToolDef {
		if _, err := s.book.carriageManifest(s.manifest, s.policy); errors.Is(err, ErrOlderLog) {
			return []mcpToolDef{} // the book answers under no profile (P-75)
		}
		return mcpTools
	}, func(id jsonRPCID, params mcpParamsWire) []byte {
		name, _ := jsString(params.Name)
		arguments, errReply := mcpArguments(id, params)
		if errReply != nil {
			return errReply
		}
		// inputResponses and requestState are carriage (rule 4): a retry is the
		// same request, answered from its arguments alone.
		switch name {
		case MCPToolManifest:
			if !jsObjectEmpty(arguments) {
				return mcpError(id, mcpInvalidParams, "evidence_manifest takes no arguments", nil)
			}
			manifest, err := s.book.carriageManifest(s.manifest, s.policy)
			if errors.Is(err, ErrOlderLog) {
				return mcpError(id, mcpInvalidParams, "no evidence_manifest: "+olderLogDetail, nil)
			}
			if err != nil {
				return mcpError(id, mcpInternalError, "internal error", nil)
			}
			return mcpToolResult(s.serverInfo, id, json.RawMessage(manifest))
		case MCPToolRequest:
			request, ok := mcpRequestArguments(arguments)
			if !ok {
				return mcpError(id, mcpInvalidParams, "arguments do not match the evidence_request input schema", nil)
			}
			reply, _, err := s.book.Respond(ctx, request, RespondOptions{AuthenticatedRequester: authenticated, Policy: s.policy, ConductPacks: s.conduct, OpenPayloads: opened(s.open)})
			if err != nil {
				return mcpError(id, mcpInternalError, "internal error", nil)
			}
			return mcpToolResult(s.serverInfo, id, mcpReplyContent{
				Reply:     base64.RawURLEncoding.EncodeToString(reply.Octets),
				MediaType: reply.MediaType,
			})
		}
		return mcpError(id, mcpInvalidParams, "unknown tool", nil)
	})
}

// mcpRequestArguments reads the evidence_request arguments under its input
// schema: exactly request and media_type, request base64url without padding.
// The request is the decoded octets exactly; nothing is parsed or
// re-encoded here (profile §11.4.1 rule 1).
func mcpRequestArguments(arguments jsontext.Value) (Message, bool) {
	var wire mcpRequestArgsWire
	if err := jsonv2.Unmarshal(arguments, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		return Message{}, false
	}
	text, ok := jsString(wire.Request)
	mediaType, typed := jsString(wire.MediaType)
	if !ok || !typed || !mcpOpaque.MatchString(text) || (mediaType != MediaTypeCBOR && mediaType != MediaTypeJSON) {
		return Message{}, false
	}
	octets, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil {
		return Message{}, false
	}
	return Message{Octets: octets, MediaType: mediaType}, true
}

// parseJSONRPCID accepts a JSON-RPC id that MCP allows: a string or an
// integer, never null. An integer id is echoed as its token text.
func parseJSONRPCID(raw jsontext.Value) (jsonRPCID, bool) {
	switch raw.Kind() {
	case '"':
		s, ok := jsString(raw)
		if !ok {
			return jsonRPCID{}, false
		}
		return jsonRPCID{isStr: true, str: s}, true
	case '0':
		if mcpInteger.Match(raw) {
			return jsonRPCID{num: json.RawMessage(bytes.Clone(raw))}, true
		}
	}
	return jsonRPCID{}, false
}

var mcpInteger = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,17})$`)

func mcpToolResult(serverInfo mcpServerInfo, id jsonRPCID, structured any) []byte {
	return mcpMarshal(jsonRPCEnvelope{
		ID: id, JSONRPC: "2.0",
		Result: mcpToolCallResult{
			Meta:              mcpResultMeta{ServerInfo: serverInfo},
			Content:           []struct{}{},
			IsError:           false,
			ResultType:        "complete",
			StructuredContent: structured,
		},
	})
}

func mcpError(id jsonRPCID, code int, message string, data *unsupportedVersionData) []byte {
	return mcpMarshal(jsonRPCEnvelope{
		Error:   &jsonRPCErrorObj{Code: code, Data: data, Message: message},
		ID:      id,
		JSONRPC: "2.0",
	})
}

func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func mcpMarshal(v any) []byte {
	out, err := marshalJSONNoEscape(v)
	if err != nil {
		// Every value marshalled here is built from strings, structs, slices,
		// integers and the book's own JCS manifest, so this is unreachable;
		// it is still never an answer.
		return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}`)
	}
	return out
}
