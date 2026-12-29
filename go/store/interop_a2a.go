// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The A2A carriage of the exchange (profile §11.4.4), over A2A 1.0 in its
// JSON-RPC binding.
const (
	// A2AProtocolVersion is the one A2A-Version this carriage speaks.
	A2AProtocolVersion = "1.0"
	// A2AExtensionURI is the extension the exchange is advertised and
	// activated under (P-37): the request draft's Datatracker URL.
	A2AExtensionURI = "https://datatracker.ietf.org/doc/draft-mih-agent-evidence-request/"
	// A2AProtocolBinding is the Agent Card protocolBinding this carriage
	// serves.
	A2AProtocolBinding = "JSONRPC"
)

// A2A error codes in the JSON-RPC binding (A2A §5.4). Like the JSON-RPC
// codes, every one of them is a transport condition to the requester, never
// a refusal (profile §11.4.1 rules 5 and 6).
const (
	a2aTaskNotFound            = -32001
	a2aPushNotSupported        = -32003
	a2aUnsupportedOperation    = -32004
	a2aContentTypeNotSupported = -32005
	a2aVersionNotSupported     = -32009
)

const (
	a2aDescription             = "Answers evidence requests (draft-mih-agent-evidence-request, profile evidence-interop/3). A request is one Message with one raw Part holding the request octets; the reply is one task Artifact with one raw Part holding a signed response envelope or a signed refusal, in the request's encoding. It says what can be asked, never what exists."
	a2aDefaultAgentDescription = "An evidence responder: it answers evidence requests about its own records with signed, verifiable replies."
	a2aTaskStateCompleted      = "TASK_STATE_COMPLETED"
	a2aRoleUser                = "ROLE_USER"
)

// a2aBase64 is ProtoJSON bytes as A2A's JSON bindings write them (A2A §5.5):
// base64 in the standard or URL-safe alphabet, padded or not.
var a2aBase64 = regexp.MustCompile(`^[A-Za-z0-9+/_-]*={0,2}$`)

// A2AOptions configures the A2A carriage of a book's responder.
type A2AOptions struct {
	// Manifest is what the host states about its carriers; Bindings must
	// list BindingA2A. The Agent Card's extension params are
	// Book.Manifest(Manifest), byte for byte the manifest served elsewhere.
	Manifest ManifestOptions
	// Policy is the sharing policy every request is answered under, as for
	// RespondOptions.Policy.
	Policy SharePolicy
	// ConductPacks is RespondOptions.ConductPacks, applied to every request.
	ConductPacks []string
	// OpenPayloads is RespondOptions.OpenPayloads, read for every request, or
	// nil to open none. Manifest.RecordPayload is refused without it.
	OpenPayloads func() []string
	// Name and URL are the Agent Card's name and the JSON-RPC endpoint the
	// host serves Handle at. Both are required.
	Name, URL string
	// Description is the Agent Card's description; empty is a fixed default.
	Description string
	// Version is the Agent Card's version; empty is "unversioned".
	Version string
}

// A2ARequest is one JSON-RPC message received over A2A with the service
// parameters it arrived with (A2A §3.2.6): the A2A-Version value ("" when
// absent) and the A2A-Extensions URIs, which the host splits from their
// comma-separated header or metadata entry.
type A2ARequest struct {
	Version    string
	Extensions []string
	Body       []byte
}

// A2AResponse is the JSON-RPC message to send back, and the extensions this
// carriage activated, to send as the response's A2A-Extensions. Body is nil
// for a notification.
type A2AResponse struct {
	Body       []byte
	Extensions []string
}

type carriage struct {
	book     *Book
	manifest ManifestOptions
	policy   SharePolicy
	conduct  []string
	open     func() []string
}

func (b *Book) newCarriage(manifest ManifestOptions, policy SharePolicy, conduct []string, open func() []string) (carriage, error) {
	if err := policy.Validate(); err != nil {
		return carriage{}, err
	}
	if err := checkConductPacks(conduct); err != nil {
		return carriage{}, err
	}
	if manifest.RecordPayload && open == nil {
		return carriage{}, fmt.Errorf("%w: a manifest that lists record_payload/1 needs OpenPayloads, or every request for a payload is refused", ErrInvalid)
	}
	manifest.Bindings = slices.Clone(manifest.Bindings)
	// Built once here to refuse bad options; each call builds it again.
	if _, err := b.carriageManifest(manifest, policy); err != nil && !errors.Is(err, ErrOlderLog) {
		return carriage{}, err
	}
	return carriage{book: b, manifest: manifest, policy: policy, conduct: conduct, open: open}, nil
}

// maxMessage bounds a received message: a request of the responder's largest
// size in base64url, with room for the JSON-RPC wrapping and metadata.
func (c carriage) maxMessage() int {
	return 2*c.book.responder.maxRequestBytes() + 64<<10
}

type a2aAgentCard struct {
	Capabilities        a2aCapabilities `json:"capabilities"`
	DefaultInputModes   []string        `json:"defaultInputModes"`
	DefaultOutputModes  []string        `json:"defaultOutputModes"`
	Description         string          `json:"description"`
	Name                string          `json:"name"`
	Skills              []struct{}      `json:"skills"`
	SupportedInterfaces []a2aInterface  `json:"supportedInterfaces"`
	Version             string          `json:"version"`
}

type a2aInterface struct {
	ProtocolBinding string `json:"protocolBinding"`
	ProtocolVersion string `json:"protocolVersion"`
	URL             string `json:"url"`
}

type a2aCapabilities struct {
	ExtendedAgentCard bool           `json:"extendedAgentCard"`
	Extensions        []a2aExtension `json:"extensions"`
	PushNotifications bool           `json:"pushNotifications"`
	Streaming         bool           `json:"streaming"`
}

type a2aExtension struct {
	Description string          `json:"description"`
	Params      json.RawMessage `json:"params,omitempty"`
	Required    bool            `json:"required"`
	URI         string          `json:"uri"`
}

type a2aSendParamsWire struct {
	Configuration jsontext.Value `json:"configuration"`
	Message       jsontext.Value `json:"message"`
}

type a2aMessageWire struct {
	ContextID  jsontext.Value `json:"contextId"`
	Extensions jsontext.Value `json:"extensions"`
	Parts      jsontext.Value `json:"parts"`
	Role       jsontext.Value `json:"role"`
	TaskID     jsontext.Value `json:"taskId"`
}

type a2aConfigurationWire struct {
	AcceptedOutputModes        jsontext.Value `json:"acceptedOutputModes"`
	TaskPushNotificationConfig jsontext.Value `json:"taskPushNotificationConfig"`
}

type a2aPartWire struct {
	Data      jsontext.Value `json:"data"`
	MediaType jsontext.Value `json:"mediaType"`
	Raw       jsontext.Value `json:"raw"`
	Text      jsontext.Value `json:"text"`
	URL       jsontext.Value `json:"url"`
}

type a2aListTasksResult struct {
	NextPageToken string     `json:"nextPageToken"`
	PageSize      int        `json:"pageSize"`
	Tasks         []struct{} `json:"tasks"`
	TotalSize     int        `json:"totalSize"`
}

type a2aTaskResult struct {
	Task a2aTask `json:"task"`
}

type a2aTask struct {
	Artifacts []a2aArtifact `json:"artifacts"`
	ContextID string        `json:"contextId"`
	ID        string        `json:"id"`
	Status    a2aTaskStatus `json:"status"`
}

type a2aTaskStatus struct {
	State string `json:"state"`
}

type a2aArtifact struct {
	ArtifactID string         `json:"artifactId"`
	Extensions []string       `json:"extensions"`
	Parts      []a2aReplyPart `json:"parts"`
}

type a2aReplyPart struct {
	Data      *pushAnswerDoc `json:"data,omitempty"`
	MediaType string         `json:"mediaType"`
	Raw       *string        `json:"raw,omitempty"`
}

// A2AServer carries the evidence request exchange over A2A (profile
// §11.4.4): the Agent Card extension entry, and SendMessage answered with a
// completed Task holding the reply in one Artifact. It is a carriage only.
// It moves the request and reply octets as opaque bytes and adds nothing to
// what Respond answers: the canonical Artifact is the one the native stream
// and MCP get for the same request (FR-8, ER §5).
//
// It keeps no task. The Task is returned whole, completed, in the
// SendMessage response; no other client can list or fetch it (§11.4.3), and
// GetTask and CancelTask find nothing. Its identifiers are random, encoding
// no count and no time. It does not stream (capabilities.streaming false)
// and offers no push notifications and no extended Agent Card.
//
// It is transport-neutral: the host owns the HTTP endpoint, the Agent Card
// URL and their authentication.
type A2AServer struct {
	carriage
	// card is the Agent Card without the extension's params, which AgentCard
	// fills with the manifest in force.
	card a2aAgentCard
}

// A2A returns the A2A carriage of this book's responder.
func (b *Book) A2A(opts A2AOptions) (*A2AServer, error) {
	if err := b.load(context.Background()); err != nil {
		return nil, err
	}
	if !slices.Contains(opts.Manifest.Bindings, BindingA2A) {
		return nil, fmt.Errorf("%w: a manifest served over A2A lists the %q binding", ErrInvalid, BindingA2A)
	}
	if opts.Name == "" || opts.URL == "" {
		return nil, fmt.Errorf("%w: an Agent Card names the agent and its endpoint URL", ErrInvalid)
	}
	c, err := b.newCarriage(opts.Manifest, opts.Policy, opts.ConductPacks, opts.OpenPayloads)
	if err != nil {
		return nil, err
	}
	description, version := opts.Description, opts.Version
	if description == "" {
		description = a2aDefaultAgentDescription
	}
	if version == "" {
		version = "unversioned"
	}
	modes := []string{MediaTypeCBOR, MediaTypeJSON}
	card := a2aAgentCard{
		Name:        opts.Name,
		Description: description,
		Version:     version,
		SupportedInterfaces: []a2aInterface{{
			URL: opts.URL, ProtocolBinding: A2AProtocolBinding, ProtocolVersion: A2AProtocolVersion,
		}},
		Capabilities: a2aCapabilities{
			Streaming: false, PushNotifications: false, ExtendedAgentCard: false,
			Extensions: []a2aExtension{{
				URI: A2AExtensionURI, Description: a2aDescription, Required: false,
			}},
		},
		DefaultInputModes:  modes,
		DefaultOutputModes: modes,
		// No AgentSkill: the extension entry advertises the exchange (P-37).
		Skills: []struct{}{},
	}
	return &A2AServer{carriage: c, card: card}, nil
}

// AgentCard returns the Agent Card to serve at the host's well-known URL. It
// is the same for every caller (§11.4.2, §11.4.3): it carries the manifest
// as the extension's params and nothing about what the book holds. A host
// that adds security schemes adds them to this JSON. The manifest follows the
// disclosure policy in force, so a host serves each request a fresh call. If
// the held policy cannot be read, the card lists no standard_history/1. On a
// log in the older format the card has no extension entry (ErrOlderLog).
func (s *A2AServer) AgentCard() []byte {
	manifest, err := s.book.carriageManifest(s.manifest, s.policy)
	if err != nil {
		// The options were accepted by A2A, so only reading the held policy
		// can fail here.
		manifest, err = s.book.manifest(s.manifest, false)
		if err != nil && !errors.Is(err, ErrOlderLog) {
			return nil
		}
	}
	card := s.card
	if err != nil {
		card.Capabilities.Extensions = []a2aExtension{}
		return mcpMarshal(card)
	}
	extension := s.card.Capabilities.Extensions[0]
	extension.Params = json.RawMessage(manifest)
	card.Capabilities.Extensions = []a2aExtension{extension}
	return mcpMarshal(card)
}

type a2aHandler struct {
	maxMessage      int
	extURI          string
	notActivatedMsg string
	badMessageMsg   string
	badModeMsg      string
	allowEmptyModes bool
	parse           func(a2aMessageWire) (mediaType string, run func() (a2aReplyPart, error), code int)
}

func handleA2A(req A2ARequest, h a2aHandler) A2AResponse {
	id, method, paramsRaw, errReply, notify := decodeJSONRPC(req.Body, h.maxMessage)
	if notify {
		return A2AResponse{} // a notification: never answered
	}
	if errReply != nil {
		return A2AResponse{Body: errReply}
	}
	fail := func(code int, message string, data *unsupportedVersionData) A2AResponse {
		return A2AResponse{Body: mcpError(id, code, message, data)}
	}
	// Without A2A-Version a request is read as protocol 0.3 (A2A §3.6.2),
	// which this carriage does not speak.
	if req.Version != A2AProtocolVersion {
		return fail(a2aVersionNotSupported, "unsupported A2A version",
			&unsupportedVersionData{Supported: []string{A2AProtocolVersion}, Requested: req.Version})
	}
	var params a2aSendParamsWire
	if len(paramsRaw) > 0 {
		if paramsRaw.Kind() != '{' {
			return fail(mcpInvalidParams, "params is not an object", nil)
		}
		if err := jsonv2.Unmarshal(paramsRaw, &params); err != nil {
			return fail(mcpInvalidParams, "params is not an object", nil)
		}
	}
	switch method {
	case "SendMessage":
	case "SendStreamingMessage", "SubscribeToTask", "GetExtendedAgentCard":
		return fail(a2aUnsupportedOperation, "not supported by this agent", nil)
	case "GetTask", "CancelTask":
		return fail(a2aTaskNotFound, "task not found", nil)
	case "ListTasks":
		// No task is kept, so none is visible to anyone (§11.4.3).
		return A2AResponse{Body: mcpMarshal(jsonRPCEnvelope{
			ID: id, JSONRPC: "2.0",
			Result: a2aListTasksResult{Tasks: []struct{}{}},
		})}
	case "CreateTaskPushNotificationConfig", "GetTaskPushNotificationConfig",
		"ListTaskPushNotificationConfigs", "DeleteTaskPushNotificationConfig":
		return fail(a2aPushNotSupported, "push notifications are not supported", nil)
	default:
		return fail(mcpMethodNotFound, "method not found", nil)
	}
	if !slices.Contains(req.Extensions, h.extURI) {
		return fail(mcpInvalidParams, h.notActivatedMsg, nil)
	}
	if params.Message.Kind() != '{' {
		return fail(mcpInvalidParams, "params has no message", nil)
	}
	var message a2aMessageWire
	if err := jsonv2.Unmarshal(params.Message, &message); err != nil {
		return fail(mcpInvalidParams, "params has no message", nil)
	}
	if len(message.TaskID) > 0 {
		return fail(a2aTaskNotFound, "task not found", nil)
	}
	mediaType, run, code := h.parse(message)
	if code != 0 {
		return fail(code, h.badMessageMsg, nil)
	}
	if len(params.Configuration) > 0 {
		if params.Configuration.Kind() != '{' {
			return fail(mcpInvalidParams, "configuration is not an object", nil)
		}
		var c a2aConfigurationWire
		if err := jsonv2.Unmarshal(params.Configuration, &c); err != nil {
			return fail(mcpInvalidParams, "configuration is not an object", nil)
		}
		if len(c.TaskPushNotificationConfig) > 0 {
			return fail(a2aPushNotSupported, "push notifications are not supported", nil)
		}
		if len(c.AcceptedOutputModes) > 0 {
			isArray, count, hasMode := jsStringArrayInfo(c.AcceptedOutputModes, mediaType)
			if !isArray {
				return fail(mcpInvalidParams, "acceptedOutputModes is not an array", nil)
			}
			if (!h.allowEmptyModes || count > 0) && !hasMode {
				return fail(a2aContentTypeNotSupported, h.badModeMsg, nil)
			}
		}
	}
	part, err := run()
	if err != nil {
		return fail(mcpInternalError, "internal error", nil)
	}
	contextID, _ := jsString(message.ContextID)
	if contextID == "" {
		contextID = a2aIdentifier()
	}
	task := a2aTask{
		ID:        a2aIdentifier(),
		ContextID: contextID,
		Status:    a2aTaskStatus{State: a2aTaskStateCompleted},
		Artifacts: []a2aArtifact{{
			ArtifactID: a2aIdentifier(),
			Extensions: []string{h.extURI},
			Parts:      []a2aReplyPart{part},
		}},
	}
	return A2AResponse{
		Body:       mcpMarshal(jsonRPCEnvelope{ID: id, JSONRPC: "2.0", Result: a2aTaskResult{Task: task}}),
		Extensions: []string{h.extURI},
	}
}

func a2aSinglePart(message a2aMessageWire, extURI, contentField string) (a2aPartWire, bool) {
	role, _ := jsString(message.Role)
	_, _, hasExt := jsStringArrayInfo(message.Extensions, extURI)
	if role != a2aRoleUser || !hasExt || message.Parts.Kind() != '[' {
		return a2aPartWire{}, false
	}
	var parts []jsontext.Value
	if err := jsonv2.Unmarshal(message.Parts, &parts); err != nil || len(parts) != 1 || parts[0].Kind() != '{' {
		return a2aPartWire{}, false
	}
	var part a2aPartWire
	if err := jsonv2.Unmarshal(parts[0], &part); err != nil {
		return a2aPartWire{}, false
	}
	for _, other := range []struct {
		name string
		raw  jsontext.Value
	}{
		{"text", part.Text},
		{"url", part.URL},
		{"data", part.Data},
		{"raw", part.Raw},
	} {
		if other.name != contentField && len(other.raw) > 0 {
			return a2aPartWire{}, false
		}
	}
	return part, true
}

// Handle answers one JSON-RPC message received over A2A.
//
// authenticated is the requester identity the host's transport established
// through the A2A security scheme it enforces, exactly as for
// RespondOptions.AuthenticatedRequester, or "" when the caller is not
// authenticated. It is the only identity Respond sees. Nothing inside the
// message is ever read as one: not the Agent Card the client presents or
// claims, not the Message or request metadata, messageId, contextId, tenant
// or extensions, not the JSON-RPC id. As in Respond, authentication decides
// whether a subject is answered, never what is answered (profile §11.4.1
// rule 5).
//
// Every reply, envelope or refusal, is a completed Task holding one Artifact
// with the extension URI and one raw Part of the request's media type (P-39).
// Anything that is not a request under §11.4.4 gets a JSON-RPC or A2A error,
// which is a transport condition and never a refusal.
func (s *A2AServer) Handle(ctx context.Context, req A2ARequest, authenticated string) A2AResponse {
	return handleA2A(req, a2aHandler{
		maxMessage:      s.maxMessage(),
		extURI:          A2AExtensionURI,
		notActivatedMsg: "the evidence request extension is not activated in A2A-Extensions",
		badMessageMsg:   "the message is not an evidence request under the extension",
		badModeMsg:      "the reply is only in the request's media type",
		allowEmptyModes: true,
		parse: func(message a2aMessageWire) (string, func() (a2aReplyPart, error), int) {
			request, code := a2aRequestMessage(message)
			if code != 0 {
				return "", nil, code
			}
			return request.MediaType, func() (a2aReplyPart, error) {
				reply, _, err := s.book.Respond(ctx, request, RespondOptions{AuthenticatedRequester: authenticated, Policy: s.policy, ConductPacks: s.conduct, OpenPayloads: opened(s.open)})
				if err != nil {
					return a2aReplyPart{}, err
				}
				raw := base64.StdEncoding.EncodeToString(reply.Octets)
				return a2aReplyPart{Raw: &raw, MediaType: reply.MediaType}, nil
			}, 0
		},
	})
}

// a2aRequestMessage reads a SendMessage Message under §11.4.4 (P-38): role
// ROLE_USER, the extension URI in its extensions, exactly one Part whose
// content is raw and whose mediaType is one of the two. The request is the
// decoded octets exactly; nothing is parsed or re-encoded here (profile
// §11.4.1 rule 1). It returns the A2A error code for anything else.
func a2aRequestMessage(message a2aMessageWire) (Message, int) {
	part, ok := a2aSinglePart(message, A2AExtensionURI, "raw")
	if !ok {
		return Message{}, mcpInvalidParams
	}
	text, ok := jsString(part.Raw)
	if !ok {
		return Message{}, mcpInvalidParams
	}
	mediaType, _ := jsString(part.MediaType)
	if mediaType != MediaTypeCBOR && mediaType != MediaTypeJSON {
		// An unknown media type leaves the encoding unknown (P-38).
		return Message{}, a2aContentTypeNotSupported
	}
	octets, ok := a2aDecodeBytes(text)
	if !ok || len(octets) == 0 {
		return Message{}, mcpInvalidParams
	}
	return Message{Octets: octets, MediaType: mediaType}, 0
}

// a2aDecodeBytes decodes ProtoJSON bytes (A2A §5.5): base64 in either
// alphabet, not mixed, padded correctly or not at all.
func a2aDecodeBytes(text string) ([]byte, bool) {
	if !a2aBase64.MatchString(text) {
		return nil, false
	}
	body := strings.TrimRight(text, "=")
	if body != text && len(text)%4 != 0 {
		return nil, false
	}
	if strings.ContainsAny(body, "+/") && strings.ContainsAny(body, "-_") {
		return nil, false
	}
	octets, err := base64.RawURLEncoding.Strict().DecodeString(strings.NewReplacer("+", "-", "/", "_").Replace(body))
	return octets, err == nil
}

// a2aIdentifier mints a task, context or artifact identifier: 128 random
// bits, so it encodes no count and no time (§11.4.3).
func a2aIdentifier() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return hex.EncodeToString(b[:])
}
