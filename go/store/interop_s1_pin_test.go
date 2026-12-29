// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/base64"
	"fmt"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

var (
	a2aRawTaskIDPattern     = regexp.MustCompile(`"id":"[0-9a-f]{32}"`)
	a2aRawArtifactIDPattern = regexp.MustCompile(`"artifactId":"[0-9a-f]{32}"`)
	a2aRawContextIDPattern  = regexp.MustCompile(`"contextId":"[0-9a-f]{32}"`)
)

// maskA2AIDsRaw verifies and masks the random 32-hex identifiers directly in
// the raw JSON response bytes, without decoding or re-encoding, so key order,
// spacing, escaping, and every other byte stay pinned verbatim.
func maskA2AIDsRaw(t *testing.T, body []byte, maskContext bool) string {
	t.Helper()
	s := string(body)
	require.Len(t, a2aRawTaskIDPattern.FindAllStringIndex(s, -1), 1, "expected one 32-hex task id in %s", s)
	s = a2aRawTaskIDPattern.ReplaceAllString(s, `"id":"<id>"`)
	require.Len(t, a2aRawArtifactIDPattern.FindAllStringIndex(s, -1), 1, "expected one 32-hex artifactId in %s", s)
	s = a2aRawArtifactIDPattern.ReplaceAllString(s, `"artifactId":"<id>"`)
	if maskContext {
		require.Len(t, a2aRawContextIDPattern.FindAllStringIndex(s, -1), 1, "expected one 32-hex contextId in %s", s)
		s = a2aRawContextIDPattern.ReplaceAllString(s, `"contextId":"<id>"`)
	}
	return s
}

// TestInteropS1WireEdgePins pins whole responses byte for byte against main's
// untouched implementations of interop_mcp.go, interop_a2a.go, interop_push.go,
// interop_artifact.go, and interop_cll.go, including letter-case variants and
// combined-invalid inputs.
func TestInteropS1WireEdgePins(t *testing.T) {
	ctx := context.Background()
	book, _ := linkedBook(t)
	mcpSrv := mcpServer(t, book, DefaultSharePolicy())
	a2aSrv := a2aServer(t, book, DefaultSharePolicy())
	v := pushVectors(t)
	shelf, _ := openPushShelf(t, v)
	pushMCP := shelf.PushMCP("1.0")
	pushA2A := shelf.PushA2A()

	const (
		validMeta = `{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

		wantDiscoverSuffix = `,"jsonrpc":"2.0","result":{"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"evidencebook","version":"unversioned"}},"cacheScope":"public","capabilities":{"tools":{"listChanged":false}},"resultType":"complete","supportedVersions":["2026-07-28"],"ttlMs":3600000}}`

		wantMCPToolsList = `{"id":1,"jsonrpc":"2.0","result":{"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"evidencebook","version":"unversioned"}},"cacheScope":"public","resultType":"complete","tools":[{"description":"Returns this responder's evidence request manifest (profile evidence-interop/3): the profiles, request drafts, subject forms, derivations and bindings it answers. It says what can be asked, never what exists.","inputSchema":{"additionalProperties":false,"type":"object"},"name":"evidence_manifest","title":"Evidence request manifest"},{"description":"Carries one evidence request (draft-mih-agent-evidence-request, profile evidence-interop/3) as opaque octets in base64url without padding, and returns the responder's reply octets: a signed response envelope or a signed refusal, in the request's encoding.","inputSchema":{"additionalProperties":false,"properties":{"media_type":{"enum":["application/cbor","application/json"]},"request":{"pattern":"^[A-Za-z0-9_-]+$","type":"string"}},"required":["request","media_type"],"type":"object"},"name":"evidence_request","outputSchema":{"additionalProperties":false,"properties":{"media_type":{"enum":["application/cbor","application/json"]},"reply":{"pattern":"^[A-Za-z0-9_-]+$","type":"string"}},"required":["reply","media_type"],"type":"object"},"title":"Evidence request"}],"ttlMs":3600000}}`

		wantPushToolsList = `{"id":1,"jsonrpc":"2.0","result":{"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"evidencebook","version":"1.0"}},"cacheScope":"public","resultType":"complete","tools":[{"description":"Carries one record push (a pushed record, a stamp proof, or both) as opaque octets in base64url without padding, and returns the receiver's answer for each part pushed. The answer is an acknowledgment, never evidence of what the receiver holds.","inputSchema":{"additionalProperties":false,"minProperties":1,"properties":{"record":{"pattern":"^[A-Za-z0-9_-]+$","type":"string"},"stamp_proof":{"pattern":"^[A-Za-z0-9_-]+$","type":"string"}},"type":"object"},"name":"record_push","outputSchema":{"additionalProperties":false,"minProperties":1,"properties":{"record":{"additionalProperties":false,"properties":{"ask_for_book":{"type":"boolean"},"counted":{"type":"boolean"},"deleted":{"type":"boolean"},"digest":{"type":"string"},"duplicate":{"type":"boolean"},"refused":{"enum":["","invalid","refused","over_limit","busy"]},"stored":{"type":"boolean"}},"required":["digest","stored","duplicate","deleted","counted","ask_for_book","refused"],"type":"object"},"stamp_proof":{"additionalProperties":false,"properties":{"accepted":{"type":"boolean"},"duplicate":{"type":"boolean"},"refused":{"enum":["","invalid","refused"]}},"required":["accepted","duplicate","refused"],"type":"object"}},"type":"object"},"title":"Record push"}],"ttlMs":3600000}}`

		wantMCPManifest = `{"id":1,"jsonrpc":"2.0","result":{"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"evidencebook","version":"unversioned"}},"content":[],"isError":false,"resultType":"complete","structuredContent":{"bindings":["evidence-request/1","mcp"],"derivations":["history_card/1","history_card/2"],"drafts":["draft-mih-agent-evidence-request-00","draft-mih-agent-evidence-request-01","draft-mih-agent-evidence-request-02","draft-mih-agent-evidence-request-03"],"profiles":["evidence-interop/3"],"refusal_policy":"specific","subject_forms":["checkpoints","correlation","exchange","full_history","range","record"]}}}`

		wantA2AListTasks = `{"id":5,"jsonrpc":"2.0","result":{"nextPageToken":"","pageSize":0,"tasks":[],"totalSize":0}}`

		wantA2AAgentCard = `{"capabilities":{"extendedAgentCard":false,"extensions":[{"description":"Answers evidence requests (draft-mih-agent-evidence-request, profile evidence-interop/3). A request is one Message with one raw Part holding the request octets; the reply is one task Artifact with one raw Part holding a signed response envelope or a signed refusal, in the request's encoding. It says what can be asked, never what exists.","params":{"bindings":["a2a","evidence-request/1","mcp"],"derivations":["history_card/1","history_card/2"],"drafts":["draft-mih-agent-evidence-request-00","draft-mih-agent-evidence-request-01","draft-mih-agent-evidence-request-02","draft-mih-agent-evidence-request-03"],"profiles":["evidence-interop/3"],"refusal_policy":"specific","subject_forms":["checkpoints","correlation","exchange","full_history","range","record"]},"required":false,"uri":"https://datatracker.ietf.org/doc/draft-mih-agent-evidence-request/"}],"pushNotifications":false,"streaming":false},"defaultInputModes":["application/cbor","application/json"],"defaultOutputModes":["application/cbor","application/json"],"description":"An evidence responder: it answers evidence requests about its own records with signed, verifiable replies.","name":"responder","skills":[],"supportedInterfaces":[{"protocolBinding":"JSONRPC","protocolVersion":"1.0","url":"https://responder.example/a2a"}],"version":"unversioned"}`

		wantPushA2AExtension = `{"description":"Takes record pushes. A push is one Message with one data Part holding {\"record\", \"stamp_proof\"}, each base64url octets without padding; the answer is one task Artifact with one data Part holding the answer for each part pushed. The answer is an acknowledgment, never evidence of what the receiver holds.","required":false,"uri":"https://datatracker.ietf.org/doc/draft-mih-agent-record-push/"}`

		wantPushStoredRecordJSON = `{"ask_for_book":false,"counted":true,"deleted":false,"digest":"62c1b0f0ce9a2a5f2d4cdd8d15e11249fb5d004544ac89239f0b750158b88b38","duplicate":false,"refused":"","stored":true}`
		wantPushDupRecordJSON    = `{"ask_for_book":false,"counted":true,"deleted":false,"digest":"62c1b0f0ce9a2a5f2d4cdd8d15e11249fb5d004544ac89239f0b750158b88b38","duplicate":true,"refused":"","stored":false}`

		wantDerivArtifact = `{"anchor":"2a18a864311e61c72052bb18fdb04ab9342fe8c8e16ebb9d435cedb7c3ce9f0d","derivation":"893bb701160b5b60ccfe937e567203e3b33e1e39db265e3303ac842d0abbe9c2","evidence_stream":"book-s1-null-log","records":[{"digest":"3f79e95c6bd2b3780420cb65b01af48b45f4d03b3abdfd1aafb244ef6113019e","leaf_index":0,"record_type":"observation","statement":{"keep_null":null,"nested":{"x":42}}},{"digest":"864abbceb48d784f64b937826b3ed0cdf3000741658098fe3ad33bd8b06a8a71","leaf_index":1,"record_type":"index_root"},{"digest":"3215111d20fd2d21545f090fb57906d43ee337fcf3f6994231a7f36553ea6dba","leaf_index":2,"record_type":"index_root"}],"subject":{"full_history":null}}`

		wantSubjectProjection = `{"completeness":"holder_assertion","definition":"1a14a4d9b91a17873850cf3c36540adc52419747a93afe1a1bfe137e005e423f","derivation":"subject_bundle/0","form":"projection","members":[{"record_type":"exchange"},{"record_type":"exchange"}],"root":{"record_type":"subject_root","statement":{"membership":"field:/correlation/exchange_id","subject_id":"exchange-1","subject_kind":"exchange"}},"subject_id":"exchange-1","subject_kind":"exchange"}`
	)

	wantA2APushTask := func(id int, contextID, recordJSON string) string {
		return fmt.Sprintf(
			`{"id":%d,"jsonrpc":"2.0","result":{"task":{"artifacts":[{"artifactId":"<id>","extensions":["%s"],"parts":[{"data":{"record":%s},"mediaType":"application/json"}]}],"contextId":"%s","id":"<id>","status":{"state":"TASK_STATE_COMPLETED"}}}}`,
			id, A2APushExtensionURI, recordJSON, contextID,
		)
	}

	goodB64 := b64([]byte(v.Records["a1"]))
	rawB64 := base64.StdEncoding.EncodeToString([]byte(`{}`))

	sendPushA2A := func(body string) A2AResponse {
		return pushA2A.Handle(ctx, A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2APushExtensionURI}, Body: []byte(body)})
	}
	sendEvidenceA2A := func(body string) A2AResponse {
		return a2aSrv.Handle(ctx, A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2AExtensionURI}, Body: []byte(body)}, "")
	}

	t.Run("mcp_jsonrpc_edge_cases", func(t *testing.T) {
		// Notification without jsonrpc member is still ignored (nil reply).
		require.Nil(t, mcpSrv.Handle(ctx, []byte(`{"method":"notifications/initialized"}`), ""))

		// id: null is present, so not a notification -> invalid JSON-RPC request.
		require.Equal(t,
			`{"error":{"code":-32600,"message":"invalid JSON-RPC request"},"id":null,"jsonrpc":"2.0"}`,
			string(mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":null,"method":"server/discover"}`), "")),
		)

		// Escaped string id with HTML characters echoes unescaped without HTML escaping.
		require.Equal(t,
			`{"id":"a<b&c>"`+wantDiscoverSuffix,
			string(mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":"\u0061<b&c>","method":"server/discover"}`), "")),
		)

		// Valid integer ids (0, -0, negative, 18-digit > 2^53) echo verbatim in full response.
		for _, idTok := range []string{"0", "-0", "-42", "9007199254740993", "-999999999999999999"} {
			got := mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":`+idTok+`,"method":"server/discover"}`), "")
			require.Equal(t, `{"id":`+idTok+wantDiscoverSuffix, string(got), "idTok=%s", idTok)
		}

		// Invalid ids (float, exponent, 19-digit integer, bool, array, object) -> -32600 with id:null.
		for _, idTok := range []string{"1.5", "1e2", "1000000000000000000", "true", "[]", "{}"} {
			got := mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":`+idTok+`,"method":"server/discover"}`), "")
			require.Equal(t,
				`{"error":{"code":-32600,"message":"invalid JSON-RPC request"},"id":null,"jsonrpc":"2.0"}`,
				string(got), "idTok=%s", idTok,
			)
		}

		// Duplicate key -> parse error -32700.
		require.Equal(t,
			`{"error":{"code":-32700,"message":"parse error"},"id":null,"jsonrpc":"2.0"}`,
			string(mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"id":2,"method":"server/discover"}`), "")),
		)

		// params: null -> -32602 even on server/discover.
		require.Equal(t,
			`{"error":{"code":-32602,"message":"params is not an object"},"id":1,"jsonrpc":"2.0"}`,
			string(mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":null}`), "")),
		)

		// Unknown method checked before _meta -> -32601.
		require.Equal(t,
			`{"error":{"code":-32601,"message":"method not found"},"id":1,"jsonrpc":"2.0"}`,
			string(mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/unknown"}`), "")),
		)

		// tools/list exact bytes for both MCPServer and PushMCPServer.
		toolsReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":` + validMeta + `}}`)
		require.Equal(t, wantMCPToolsList, string(mcpSrv.Handle(ctx, toolsReq, "")))
		require.Equal(t, wantPushToolsList, string(pushMCP.Handle(ctx, toolsReq)))

		// evidence_manifest exact bytes (empty object arguments and omitted arguments).
		require.Equal(t, wantMCPManifest, string(mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":`+validMeta+`,"name":"evidence_manifest","arguments":{}}}`), "")))
		require.Equal(t, wantMCPManifest, string(mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":`+validMeta+`,"name":"evidence_manifest"}}`), "")))

		// _meta unsupported protocol version -> -32022 with exact data payload.
		require.Equal(t,
			`{"error":{"code":-32022,"data":{"requested":"2025-01-01","supported":["2026-07-28"]},"message":"unsupported protocol version"},"id":1,"jsonrpc":"2.0"}`,
			string(mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-01-01","io.modelcontextprotocol/clientCapabilities":{}}}}`), "")),
		)

		// _meta clientCapabilities null, array, or string -> -32602.
		for _, caps := range []string{"null", "[]", `"ok"`} {
			req := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}}}`
			require.Equal(t,
				`{"error":{"code":-32602,"message":"_meta lacks the protocol version or client capabilities"},"id":1,"jsonrpc":"2.0"}`,
				string(mcpSrv.Handle(ctx, []byte(req), "")), "caps=%s", caps,
			)
		}

		// evidence_manifest with null arguments -> arguments is not an object; with extra key -> takes no arguments.
		nullArgs := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"evidence_manifest","arguments":null}}`
		require.Equal(t,
			`{"error":{"code":-32602,"message":"arguments is not an object"},"id":1,"jsonrpc":"2.0"}`,
			string(mcpSrv.Handle(ctx, []byte(nullArgs), "")),
		)
		extraArgs := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"evidence_manifest","arguments":{"a":1}}}`
		require.Equal(t,
			`{"error":{"code":-32602,"message":"evidence_manifest takes no arguments"},"id":1,"jsonrpc":"2.0"}`,
			string(mcpSrv.Handle(ctx, []byte(extraArgs), "")),
		)

		// evidence_request with extra member, empty request, or null request -> schema error.
		for _, args := range []string{`{"request":"e30","media_type":"application/json","extra":1}`, `{"request":"","media_type":"application/json"}`, `{"request":null,"media_type":"application/json"}`} {
			req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"evidence_request","arguments":` + args + `}}`
			require.Equal(t,
				`{"error":{"code":-32602,"message":"arguments do not match the evidence_request input schema"},"id":1,"jsonrpc":"2.0"}`,
				string(mcpSrv.Handle(ctx, []byte(req), "")), "args=%s", args,
			)
		}

		// record_push with null member, empty string, or empty-string key -> schema error.
		for _, args := range []string{`{"record":null}`, `{"record":""}`, `{"":"e30"}`} {
			req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"record_push","arguments":` + args + `}}`
			require.Equal(t,
				`{"error":{"code":-32602,"message":"arguments do not match the record_push input schema"},"id":1,"jsonrpc":"2.0"}`,
				string(pushMCP.Handle(ctx, []byte(req))), "args=%s", args,
			)
		}

		// record_push valid call on a fresh shelf pinned whole byte for byte.
		pushMCPShelf, _ := openPushShelf(t, v)
		require.Equal(t,
			`{"id":11,"jsonrpc":"2.0","result":{"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"evidencebook","version":"1.0"}},"content":[],"isError":false,"resultType":"complete","structuredContent":{"record":`+wantPushStoredRecordJSON+`}}}`,
			string(pushMCPShelf.PushMCP("1.0").Handle(ctx, []byte(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"_meta":`+validMeta+`,"name":"record_push","arguments":{"record":"`+goodB64+`"}}}`))),
		)
	})

	t.Run("a2a_edge_cases", func(t *testing.T) {
		// ListTasks pinned byte for byte (exact key order and empty JSON array).
		listResp := a2aSrv.Handle(ctx, A2ARequest{Version: A2AProtocolVersion, Body: []byte(`{"jsonrpc":"2.0","id":5,"method":"ListTasks"}`)}, "")
		require.Nil(t, listResp.Extensions)
		require.Equal(t, wantA2AListTasks, string(listResp.Body))

		// AgentCard and PushA2AExtension pinned byte for byte against main's output.
		require.Equal(t, wantA2AAgentCard, string(a2aSrv.AgentCard()))
		require.Equal(t, wantA2AAgentCard, string(a2aSrv.AgentCard()))
		require.Equal(t, wantPushA2AExtension, string(PushA2AExtension()))

		// taskId: null still triggers task not found (-32001).
		r := sendPushA2A(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","taskId":null,"extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		require.Nil(t, r.Extensions)
		require.Equal(t, `{"error":{"code":-32001,"message":"task not found"},"id":1,"jsonrpc":"2.0"}`, string(r.Body))

		// configuration: null -> -32602.
		r = sendPushA2A(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"configuration":null,"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		require.Nil(t, r.Extensions)
		require.Equal(t, `{"error":{"code":-32602,"message":"configuration is not an object"},"id":1,"jsonrpc":"2.0"}`, string(r.Body))

		// taskPushNotificationConfig: null -> -32003.
		r = sendPushA2A(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"configuration":{"taskPushNotificationConfig":null},"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		require.Nil(t, r.Extensions)
		require.Equal(t, `{"error":{"code":-32003,"message":"push notifications are not supported"},"id":1,"jsonrpc":"2.0"}`, string(r.Body))

		// acceptedOutputModes: null -> -32602.
		r = sendPushA2A(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"configuration":{"acceptedOutputModes":null},"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		require.Nil(t, r.Extensions)
		require.Equal(t, `{"error":{"code":-32602,"message":"acceptedOutputModes is not an array"},"id":1,"jsonrpc":"2.0"}`, string(r.Body))

		// Part with both data and raw: null -> -32602.
		r = sendPushA2A(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"},"raw":null}]}}}`)
		require.Nil(t, r.Extensions)
		require.Equal(t, `{"error":{"code":-32602,"message":"the message is not a record push under the extension"},"id":1,"jsonrpc":"2.0"}`, string(r.Body))

		// Mixed-type extensions and acceptedOutputModes arrays + explicit contextId echo.
		r = sendPushA2A(`{"jsonrpc":"2.0","id":9,"method":"SendMessage","params":{"configuration":{"acceptedOutputModes":[123,"application/json"]},"message":{"role":"ROLE_USER","contextId":"ctx-pin-9","extensions":[42,"` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		require.Equal(t, []string{A2APushExtensionURI}, r.Extensions)
		require.Equal(t, wantA2APushTask(9, "ctx-pin-9", wantPushStoredRecordJSON), maskA2AIDsRaw(t, r.Body, false))

		// Non-string contextId mints a random 32-hex id; duplicate record answer pinned whole.
		r = sendPushA2A(`{"jsonrpc":"2.0","id":10,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":123,"extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		require.Equal(t, []string{A2APushExtensionURI}, r.Extensions)
		require.Equal(t, wantA2APushTask(10, "<id>", wantPushDupRecordJSON), maskA2AIDsRaw(t, r.Body, true))

		// A2AServer.Handle with raw part and text: null -> -32602.
		resp := sendEvidenceA2A(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2AExtensionURI + `"],"parts":[{"mediaType":"application/json","raw":"` + rawB64 + `","text":null}]}}}`)
		require.Nil(t, resp.Extensions)
		require.Equal(t, `{"error":{"code":-32602,"message":"the message is not an evidence request under the extension"},"id":1,"jsonrpc":"2.0"}`, string(resp.Body))
	})

	t.Run("case_variant_members", func(t *testing.T) {
		// MCP / JSON-RPC member names are strictly case-sensitive.
		mcpCases := []struct {
			name string
			req  string
			want string // empty means nil (ignored notification)
		}{
			{
				name: "JSONRPC_upper",
				req:  `{"JSONRPC":"2.0","id":1,"method":"server/discover"}`,
				want: `{"error":{"code":-32600,"message":"invalid JSON-RPC request"},"id":null,"jsonrpc":"2.0"}`,
			},
			{
				name: "ID_upper_is_notification",
				req:  `{"jsonrpc":"2.0","ID":1,"method":"server/discover"}`,
				want: "",
			},
			{
				name: "METHOD_upper",
				req:  `{"jsonrpc":"2.0","id":1,"METHOD":"server/discover"}`,
				want: `{"error":{"code":-32600,"message":"invalid JSON-RPC request"},"id":null,"jsonrpc":"2.0"}`,
			},
			{
				name: "PARAMS_upper_ignored_on_discover",
				req:  `{"jsonrpc":"2.0","id":1,"method":"server/discover","PARAMS":null}`,
				want: `{"id":1` + wantDiscoverSuffix,
			},
			{
				name: "PARAMS_upper_missing_meta",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/list","PARAMS":{"_meta":` + validMeta + `}}`,
				want: `{"error":{"code":-32602,"message":"_meta lacks the protocol version or client capabilities"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "_META_upper",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_META":` + validMeta + `}}`,
				want: `{"error":{"code":-32602,"message":"_meta lacks the protocol version or client capabilities"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "meta_ProtocolVersion_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/ProtocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
				want: `{"error":{"code":-32602,"message":"_meta lacks the protocol version or client capabilities"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "meta_ClientCapabilities_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/ClientCapabilities":{}}}}`,
				want: `{"error":{"code":-32602,"message":"_meta lacks the protocol version or client capabilities"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "NAME_upper",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"NAME":"evidence_manifest","arguments":{}}}`,
				want: `{"error":{"code":-32602,"message":"unknown tool"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "ARGUMENTS_upper_object_ignored_on_manifest",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"evidence_manifest","ARGUMENTS":{"a":1}}}`,
				want: wantMCPManifest,
			},
			{
				name: "ARGUMENTS_upper_array_ignored_on_manifest",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"evidence_manifest","ARGUMENTS":[]}}`,
				want: wantMCPManifest,
			},
			{
				name: "evidence_request_Request_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"evidence_request","arguments":{"Request":"e30","media_type":"application/json"}}}`,
				want: `{"error":{"code":-32602,"message":"arguments do not match the evidence_request input schema"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "evidence_request_MEDIA_TYPE_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"evidence_request","arguments":{"request":"e30","MEDIA_TYPE":"application/json"}}}`,
				want: `{"error":{"code":-32602,"message":"arguments do not match the evidence_request input schema"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "evidence_request_extra_Request_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"evidence_request","arguments":{"request":"e30","media_type":"application/json","Request":"e30"}}}`,
				want: `{"error":{"code":-32602,"message":"arguments do not match the evidence_request input schema"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "envelope_exact_and_upper_case_siblings",
				req:  `{"jsonrpc":"2.0","JSONRPC":"1.0","id":1,"ID":99,"method":"server/discover","METHOD":"tools/unknown","params":{},"PARAMS":null}`,
				want: `{"id":1` + wantDiscoverSuffix,
			},
			{
				name: "meta_exact_and_case_variant_siblings",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/ProtocolVersion":"1999","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/ClientCapabilities":[]},"_META":123}}`,
				want: wantMCPToolsList,
			},
			{
				name: "tools_call_exact_and_upper_case_siblings",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"evidence_manifest","NAME":"no_such_tool","arguments":{},"ARGUMENTS":[]}}`,
				want: wantMCPManifest,
			},
		}
		for _, tc := range mcpCases {
			got := mcpSrv.Handle(ctx, []byte(tc.req), "")
			if tc.want == "" {
				require.Nil(t, got, tc.name)
			} else {
				require.Equal(t, tc.want, string(got), tc.name)
			}
		}

		// Push MCP member names are strictly case-sensitive.
		pushMCPCases := []struct {
			name string
			req  string
			want string
		}{
			{
				name: "NAME_upper",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"NAME":"record_push","arguments":{"record":"` + goodB64 + `"}}}`,
				want: `{"error":{"code":-32602,"message":"unknown tool"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "ARGUMENTS_upper",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"record_push","ARGUMENTS":{"record":"` + goodB64 + `"}}}`,
				want: `{"error":{"code":-32602,"message":"arguments do not match the record_push input schema"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "Record_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"record_push","arguments":{"Record":"` + goodB64 + `"}}}`,
				want: `{"error":{"code":-32602,"message":"arguments do not match the record_push input schema"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "STAMP_PROOF_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"record_push","arguments":{"STAMP_PROOF":"e30"}}}`,
				want: `{"error":{"code":-32602,"message":"arguments do not match the record_push input schema"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "record_and_Record_both",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"record_push","arguments":{"record":"` + goodB64 + `","Record":"` + goodB64 + `"}}}`,
				want: `{"error":{"code":-32602,"message":"arguments do not match the record_push input schema"},"id":1,"jsonrpc":"2.0"}`,
			},
		}
		for _, tc := range pushMCPCases {
			require.Equal(t, tc.want, string(pushMCP.Handle(ctx, []byte(tc.req))), tc.name)
		}

		// A2A error-path case variants.
		a2aPushErrCases := []struct {
			name string
			req  string
			want string
		}{
			{
				name: "Message_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"Message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`,
				want: `{"error":{"code":-32602,"message":"params has no message"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "Role_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"Role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`,
				want: `{"error":{"code":-32602,"message":"the message is not a record push under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "Extensions_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","Extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`,
				want: `{"error":{"code":-32602,"message":"the message is not a record push under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "Parts_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"Parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`,
				want: `{"error":{"code":-32602,"message":"the message is not a record push under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "MediaType_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"MediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`,
				want: `{"error":{"code":-32005,"message":"the message is not a record push under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "Data_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","Data":{"record":"` + goodB64 + `"}}]}}}`,
				want: `{"error":{"code":-32602,"message":"the message is not a record push under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "Data_Record_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"Record":"` + goodB64 + `"}}]}}}`,
				want: `{"error":{"code":-32602,"message":"the message is not a record push under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
		}
		for _, tc := range a2aPushErrCases {
			r := sendPushA2A(tc.req)
			require.Nil(t, r.Extensions, tc.name)
			require.Equal(t, tc.want, string(r.Body), tc.name)
		}

		// A2A ignored-member case variants (uppercase variants of optional/forbidden members do not trigger errors or echo).
		// Use a dedicated shelf seeded with v.Records["a1"] so this subtest passes when run alone.
		caseShelf, _ := openPushShelf(t, v)
		_, err := caseShelf.Receive(ctx, []byte(v.Records["a1"]), nil)
		require.NoError(t, err)
		casePushA2A := caseShelf.PushA2A()
		sendCasePushA2A := func(body string) A2AResponse {
			return casePushA2A.Handle(ctx, A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2APushExtensionURI}, Body: []byte(body)})
		}
		a2aPushOKCases := []struct {
			name        string
			id          int
			req         string
			wantCtx     string
			maskContext bool
		}{
			{
				name:        "TaskId_case_ignored",
				id:          21,
				req:         `{"jsonrpc":"2.0","id":21,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","TaskId":"t1","contextId":"ctx-21","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`,
				wantCtx:     "ctx-21",
				maskContext: false,
			},
			{
				name:        "ContextId_case_ignored_mints_id",
				id:          22,
				req:         `{"jsonrpc":"2.0","id":22,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","ContextId":"ignored-ctx","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`,
				wantCtx:     "<id>",
				maskContext: true,
			},
			{
				name:        "Configuration_case_ignored",
				id:          23,
				req:         `{"jsonrpc":"2.0","id":23,"method":"SendMessage","params":{"Configuration":null,"message":{"role":"ROLE_USER","contextId":"ctx-23","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`,
				wantCtx:     "ctx-23",
				maskContext: false,
			},
			{
				name:        "TaskPushNotificationConfig_and_AcceptedOutputModes_case_ignored",
				id:          24,
				req:         `{"jsonrpc":"2.0","id":24,"method":"SendMessage","params":{"configuration":{"TaskPushNotificationConfig":{},"AcceptedOutputModes":["text/plain"]},"message":{"role":"ROLE_USER","contextId":"ctx-24","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`,
				wantCtx:     "ctx-24",
				maskContext: false,
			},
			{
				name:        "RAW_upper_sibling_ignored",
				id:          25,
				req:         `{"jsonrpc":"2.0","id":25,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"ctx-25","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"},"RAW":null}]}}}`,
				wantCtx:     "ctx-25",
				maskContext: false,
			},
			{
				name:        "a2a_exact_and_case_variant_siblings_together",
				id:          26,
				req:         `{"jsonrpc":"2.0","id":26,"method":"SendMessage","params":{"configuration":{"acceptedOutputModes":["application/json"],"AcceptedOutputModes":["text/plain"],"TaskPushNotificationConfig":{}},"Configuration":null,"message":{"role":"ROLE_USER","Role":"ROLE_AGENT","contextId":"ctx-26","ContextId":"wrong","TaskId":"t1","extensions":["` + A2APushExtensionURI + `"],"Extensions":[],"parts":[{"mediaType":"application/json","MediaType":"text/plain","data":{"record":"` + goodB64 + `"},"Data":"bad","RAW":null}],"Parts":[]},"Message":null}}`,
				wantCtx:     "ctx-26",
				maskContext: false,
			},
		}
		for _, tc := range a2aPushOKCases {
			r := sendCasePushA2A(tc.req)
			require.Equal(t, []string{A2APushExtensionURI}, r.Extensions, tc.name)
			require.Equal(t, wantA2APushTask(tc.id, tc.wantCtx, wantPushDupRecordJSON), maskA2AIDsRaw(t, r.Body, tc.maskContext), tc.name)
		}

		// Evidence A2A case variants: Raw/MediaType fail, while uppercase TEXT sibling is ignored so mediaType error (-32005) wins over -32602.
		evA2ACases := []struct {
			name string
			req  string
			want string
		}{
			{
				name: "Raw_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2AExtensionURI + `"],"parts":[{"mediaType":"application/json","Raw":"` + rawB64 + `"}]}}}`,
				want: `{"error":{"code":-32602,"message":"the message is not an evidence request under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "MediaType_case",
				req:  `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2AExtensionURI + `"],"parts":[{"MediaType":"application/json","raw":"` + rawB64 + `"}]}}}`,
				want: `{"error":{"code":-32005,"message":"the message is not an evidence request under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "TEXT_upper_sibling_ignored_reaches_mediaType",
				req:  `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2AExtensionURI + `"],"parts":[{"mediaType":"text/plain","raw":"` + rawB64 + `","TEXT":null}]}}}`,
				want: `{"error":{"code":-32005,"message":"the message is not an evidence request under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
		}
		for _, tc := range evA2ACases {
			r := sendEvidenceA2A(tc.req)
			require.Nil(t, r.Extensions, tc.name)
			require.Equal(t, tc.want, string(r.Body), tc.name)
		}
	})

	t.Run("two_invalid_members_at_once", func(t *testing.T) {
		// MCP / JSON-RPC precedence when two or more members are invalid simultaneously.
		mcpPrecedence := []struct {
			name string
			req  string
			want string
		}{
			{
				name: "dup_key_and_bad_jsonrpc",
				req:  `{"jsonrpc":"1.0","id":1,"id":2,"method":"server/discover"}`,
				want: `{"error":{"code":-32700,"message":"parse error"},"id":null,"jsonrpc":"2.0"}`,
			},
			{
				name: "bad_jsonrpc_and_float_id",
				req:  `{"jsonrpc":"1.0","id":1.5,"method":"server/discover"}`,
				want: `{"error":{"code":-32600,"message":"invalid JSON-RPC request"},"id":null,"jsonrpc":"2.0"}`,
			},
			{
				name: "bool_id_and_non_string_method",
				req:  `{"jsonrpc":"2.0","id":true,"method":7}`,
				want: `{"error":{"code":-32600,"message":"invalid JSON-RPC request"},"id":null,"jsonrpc":"2.0"}`,
			},
			{
				name: "float_id_and_non_object_params",
				req:  `{"jsonrpc":"2.0","id":1.5,"method":"server/discover","params":[]}`,
				want: `{"error":{"code":-32600,"message":"invalid JSON-RPC request"},"id":null,"jsonrpc":"2.0"}`,
			},
			{
				name: "non_object_params_and_unknown_method",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/unknown","params":"bad"}`,
				want: `{"error":{"code":-32602,"message":"params is not an object"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "unknown_method_and_bad_meta",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/unknown","params":{"_meta":123}}`,
				want: `{"error":{"code":-32601,"message":"method not found"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "unsupported_protocolVersion_and_non_object_clientCapabilities",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-01-01","io.modelcontextprotocol/clientCapabilities":[]}}}`,
				want: `{"error":{"code":-32602,"message":"_meta lacks the protocol version or client capabilities"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "mcp_unknown_tool_and_non_object_arguments",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"no_such_tool","arguments":[]}}`,
				want: `{"error":{"code":-32602,"message":"arguments is not an object"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "evidence_request_bad_request_and_bad_media_type",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"evidence_request","arguments":{"request":"","media_type":"text/plain"}}}`,
				want: `{"error":{"code":-32602,"message":"arguments do not match the evidence_request input schema"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "evidence_request_non_string_request_and_extra_member",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"evidence_request","arguments":{"request":123,"media_type":"application/json","extra":true}}}`,
				want: `{"error":{"code":-32602,"message":"arguments do not match the evidence_request input schema"},"id":1,"jsonrpc":"2.0"}`,
			},
		}
		for _, tc := range mcpPrecedence {
			require.Equal(t, tc.want, string(mcpSrv.Handle(ctx, []byte(tc.req), "")), tc.name)
		}

		// PushMCPServer checks tool name before arguments type (opposite of MCPServer), plus combined bad push args.
		pushMCPPrecedence := []struct {
			name string
			req  string
			want string
		}{
			{
				name: "push_mcp_unknown_tool_and_non_object_arguments",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"no_such_tool","arguments":[]}}`,
				want: `{"error":{"code":-32602,"message":"unknown tool"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "record_push_bad_record_and_bad_stamp_proof",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"record_push","arguments":{"record":"!!!","stamp_proof":123}}}`,
				want: `{"error":{"code":-32602,"message":"arguments do not match the record_push input schema"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "record_push_non_string_record_and_extra_member",
				req:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":` + validMeta + `,"name":"record_push","arguments":{"record":123,"extra":1}}}`,
				want: `{"error":{"code":-32602,"message":"arguments do not match the record_push input schema"},"id":1,"jsonrpc":"2.0"}`,
			},
		}
		for _, tc := range pushMCPPrecedence {
			require.Equal(t, tc.want, string(pushMCP.Handle(ctx, []byte(tc.req))), tc.name)
		}

		// A2A precedence when two or more members/headers are invalid simultaneously.
		a2aPushPrecedence := []struct {
			name string
			req  A2ARequest
			want string
		}{
			{
				name: "wrong_version_and_non_object_params",
				req:  A2ARequest{Version: "0.3", Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":[]}`)},
				want: `{"error":{"code":-32009,"data":{"requested":"0.3","supported":["1.0"]},"message":"unsupported A2A version"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "non_object_params_and_unknown_method",
				req:  A2ARequest{Version: A2AProtocolVersion, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"NoSuchMethod","params":[]}`)},
				want: `{"error":{"code":-32602,"message":"params is not an object"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "missing_extensions_and_missing_message",
				req:  A2ARequest{Version: A2AProtocolVersion, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"configuration":[]}}`)},
				want: `{"error":{"code":-32602,"message":"the record push extension is not activated in A2A-Extensions"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "missing_message_and_non_object_configuration",
				req:  A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2APushExtensionURI}, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"configuration":[]}}`)},
				want: `{"error":{"code":-32602,"message":"params has no message"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "taskId_and_bad_role_and_empty_parts",
				req:  A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2APushExtensionURI}, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"taskId":"t1","role":"ROLE_AGENT","parts":[]}}}`)},
				want: `{"error":{"code":-32001,"message":"task not found"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "bad_message_and_non_object_configuration",
				req:  A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2APushExtensionURI}, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"configuration":123,"message":{"role":"ROLE_AGENT","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"text/plain","data":{}}]}}}`)},
				want: `{"error":{"code":-32602,"message":"the message is not a record push under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "push_part_non_object_data_and_wrong_mediaType",
				req:  A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2APushExtensionURI}, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"text/plain","data":"not-an-object"}]}}}`)},
				want: `{"error":{"code":-32602,"message":"the message is not a record push under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "push_part_forbidden_raw_and_wrong_mediaType",
				req:  A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2APushExtensionURI}, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"text/plain","data":{"record":"` + goodB64 + `"},"raw":null}]}}}`)},
				want: `{"error":{"code":-32602,"message":"the message is not a record push under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "push_part_bad_record_value_and_wrong_mediaType",
				req:  A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2APushExtensionURI}, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"text/plain","data":{"record":"!!!"}}]}}}`)},
				want: `{"error":{"code":-32005,"message":"the message is not a record push under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "taskPushNotificationConfig_and_non_array_acceptedOutputModes",
				req:  A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2APushExtensionURI}, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"configuration":{"taskPushNotificationConfig":{},"acceptedOutputModes":"bad"},"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)},
				want: `{"error":{"code":-32003,"message":"push notifications are not supported"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "taskPushNotificationConfig_null_and_disallowed_acceptedOutputModes",
				req:  A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2APushExtensionURI}, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"configuration":{"taskPushNotificationConfig":null,"acceptedOutputModes":["text/plain"]},"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)},
				want: `{"error":{"code":-32003,"message":"push notifications are not supported"},"id":1,"jsonrpc":"2.0"}`,
			},
		}
		for _, tc := range a2aPushPrecedence {
			r := pushA2A.Handle(ctx, tc.req)
			require.Nil(t, r.Extensions, tc.name)
			require.Equal(t, tc.want, string(r.Body), tc.name)
		}

		// Evidence A2A precedence: non-string raw (-32602) vs bad base64 raw + wrong mediaType (-32005).
		evA2APrecedence := []struct {
			name string
			req  A2ARequest
			want string
		}{
			{
				name: "missing_extensions_and_missing_message",
				req:  A2ARequest{Version: A2AProtocolVersion, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{}}`)},
				want: `{"error":{"code":-32602,"message":"the evidence request extension is not activated in A2A-Extensions"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "non_string_raw_and_wrong_mediaType",
				req:  A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2AExtensionURI}, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2AExtensionURI + `"],"parts":[{"mediaType":"text/plain","raw":123}]}}}`)},
				want: `{"error":{"code":-32602,"message":"the message is not an evidence request under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
			{
				name: "bad_base64_raw_and_wrong_mediaType",
				req:  A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2AExtensionURI}, Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2AExtensionURI + `"],"parts":[{"mediaType":"text/plain","raw":"!!!"}]}}}`)},
				want: `{"error":{"code":-32005,"message":"the message is not an evidence request under the extension"},"id":1,"jsonrpc":"2.0"}`,
			},
		}
		for _, tc := range evA2APrecedence {
			r := a2aSrv.Handle(ctx, tc.req, "")
			require.Nil(t, r.Extensions, tc.name)
			require.Equal(t, tc.want, string(r.Body), tc.name)
		}
	})

	t.Run("artifact_projection_and_mentions_any", func(t *testing.T) {
		// mentionsAny catches JSON object keys, escaped strings, and raw non-JSON bytes, and is case-sensitive.
		strs := map[string]bool{"secret-id": true}
		require.True(t, mentionsAny([]byte(`{"secret-id":1}`), strs))
		require.True(t, mentionsAny([]byte(`{"k":"\u0073ecret-id"}`), strs))
		require.True(t, mentionsAny([]byte(`not json secret-id tail`), strs))
		require.False(t, mentionsAny([]byte(`{"k":"secret-id-other"}`), strs))
		require.False(t, mentionsAny([]byte(`{"k":"SECRET-ID"}`), strs))
		require.False(t, mentionsAny([]byte(`{"SECRET-ID":1}`), strs))

		// Derivation projection preserves explicit null field values and ignores case-variant siblings; whole artifact pinned byte for byte.
		b2 := newFixture(t, "book-s1-null", 1).open(t)
		mustAppend(t, b2, Entry{
			RecordType: "observation", EpistemicType: ObservedEvent, SubjectRef: "o-null",
			Statement: []byte(`{"keep_null":null,"Keep_Null":1,"nested":{"x":42,"X":99,"hidden":"no"}}`),
		})
		id, err := b2.RegisterDerivation(DerivationDefinition{
			Document: []byte(`{"pack":"null-pin"}`), Recipient: "alice",
			Forms:  []SubjectKind{SubjectFullHistory},
			Fields: []string{"record_type", "statement.keep_null", "statement.nested.x"},
		})
		require.NoError(t, err)
		reply, _, err := b2.Respond(ctx, jsonRequest(t, EvidenceRequest{
			Subject: Subject{Kind: SubjectFullHistory}, Derivation: id,
			Coverage: Coverage{ExpectedPin: anchorPin(t, b2)},
		}), RespondOptions{AuthenticatedRequester: "alice", Policy: DefaultSharePolicy()})
		require.NoError(t, err)
		require.Equal(t, wantDerivArtifact, string(mustEnvelope(t, reply).Artifact))

		// SubjectBundle projection whole JSON pinned byte for byte.
		sbBook := projectionBook(t, -1)
		projDef, err := SubjectBundleDefinition(SubjectBundleProjection, []string{"peer"}, []string{"record_type", "statement"})
		require.NoError(t, err)
		projID, err := sbBook.RegisterDerivation(projDef)
		require.NoError(t, err)
		sb, err := sbBook.SubjectBundle(ctx, SubjectBundleRequest{
			SubjectID: testSubject, Derivation: projID, Requester: "peer",
		})
		require.NoError(t, err)
		require.Equal(t, wantSubjectProjection, string(sb.JSON))
	})
}
