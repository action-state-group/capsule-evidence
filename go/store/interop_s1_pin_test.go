// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestInteropS1WireEdgePins pins edge-case carriage and artifact behaviors on
// untouched main before replacing untyped JSON maps in interop_mcp.go,
// interop_a2a.go, interop_push.go, interop_artifact.go, and interop_cll.go.
func TestInteropS1WireEdgePins(t *testing.T) {
	ctx := context.Background()
	book, _ := linkedBook(t)
	mcpSrv := mcpServer(t, book, DefaultSharePolicy())
	a2aSrv := a2aServer(t, book, DefaultSharePolicy())
	v := pushVectors(t)
	shelf, _ := openPushShelf(t, v)
	pushMCP := shelf.PushMCP("1.0")
	pushA2A := shelf.PushA2A()

	t.Run("mcp_jsonrpc_edge_cases", func(t *testing.T) {
		// Notification without jsonrpc member is still ignored (nil reply).
		require.Nil(t, mcpSrv.Handle(ctx, []byte(`{"method":"notifications/initialized"}`), ""))

		// id: null is present, so not a notification -> invalid JSON-RPC request.
		out := mcpDecode(t, mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":null,"method":"server/discover"}`), ""))
		require.EqualValues(t, mcpInvalidRequest, out["error"].(map[string]any)["code"])
		require.Equal(t, "invalid JSON-RPC request", out["error"].(map[string]any)["message"])

		// Escaped string id with HTML characters echoes unescaped without HTML escaping.
		raw := mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":"\u0061<b&c>","method":"server/discover"}`), "")
		require.Contains(t, string(raw), `"id":"a<b&c>"`)

		// Valid integer ids (-0, negative, 18-digit > 2^53) echo verbatim.
		for _, idTok := range []string{"0", "-0", "-42", "9007199254740993", "-999999999999999999"} {
			raw := mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":`+idTok+`,"method":"server/discover"}`), "")
			require.Contains(t, string(raw), `"id":`+idTok, "idTok=%s raw=%s", idTok, raw)
		}

		// Invalid ids (float, exponent, 19-digit integer, bool) -> -32600.
		for _, idTok := range []string{"1.5", "1e2", "1000000000000000000", "true", "[]", "{}"} {
			out := mcpDecode(t, mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":`+idTok+`,"method":"server/discover"}`), ""))
			require.EqualValues(t, mcpInvalidRequest, out["error"].(map[string]any)["code"], "idTok=%s", idTok)
		}

		// Duplicate key -> parse error -32700.
		out = mcpDecode(t, mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"id":2,"method":"server/discover"}`), ""))
		require.EqualValues(t, mcpParseError, out["error"].(map[string]any)["code"])

		// params: null -> -32602 even on server/discover; omitted params succeeds.
		out = mcpDecode(t, mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":null}`), ""))
		require.EqualValues(t, mcpInvalidParams, out["error"].(map[string]any)["code"])
		require.Equal(t, "params is not an object", out["error"].(map[string]any)["message"])

		// Unknown method checked before _meta -> -32601.
		out = mcpDecode(t, mcpSrv.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/unknown"}`), ""))
		require.EqualValues(t, mcpMethodNotFound, out["error"].(map[string]any)["code"])

		// _meta clientCapabilities null or array -> -32602.
		for _, caps := range []string{"null", "[]", `"ok"`} {
			req := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}}}`
			out := mcpDecode(t, mcpSrv.Handle(ctx, []byte(req), ""))
			require.EqualValues(t, mcpInvalidParams, out["error"].(map[string]any)["code"], "caps=%s", caps)
			require.Equal(t, "_meta lacks the protocol version or client capabilities", out["error"].(map[string]any)["message"])
		}

		// MCPServer.Handle checks arguments type before tool name; PushMCPServer.Handle checks tool name before arguments type.
		badArgsUnknownTool := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"no_such_tool","arguments":[]}}`
		out = mcpDecode(t, mcpSrv.Handle(ctx, []byte(badArgsUnknownTool), ""))
		require.Equal(t, "arguments is not an object", out["error"].(map[string]any)["message"])
		out = mcpDecode(t, pushMCP.Handle(ctx, []byte(badArgsUnknownTool)))
		require.Equal(t, "unknown tool", out["error"].(map[string]any)["message"])

		// evidence_manifest with null arguments -> arguments is not an object; with extra key -> takes no arguments.
		nullArgs := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"evidence_manifest","arguments":null}}`
		out = mcpDecode(t, mcpSrv.Handle(ctx, []byte(nullArgs), ""))
		require.Equal(t, "arguments is not an object", out["error"].(map[string]any)["message"])
		extraArgs := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"evidence_manifest","arguments":{"a":1}}}`
		out = mcpDecode(t, mcpSrv.Handle(ctx, []byte(extraArgs), ""))
		require.Equal(t, "evidence_manifest takes no arguments", out["error"].(map[string]any)["message"])

		// evidence_request with extra member or empty request -> schema error.
		for _, args := range []string{`{"request":"e30","media_type":"application/json","extra":1}`, `{"request":"","media_type":"application/json"}`, `{"request":null,"media_type":"application/json"}`} {
			req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"evidence_request","arguments":` + args + `}}`
			out := mcpDecode(t, mcpSrv.Handle(ctx, []byte(req), ""))
			require.Equal(t, "arguments do not match the evidence_request input schema", out["error"].(map[string]any)["message"])
		}

		// record_push with null member, empty string, or empty-string key -> schema error.
		for _, args := range []string{`{"record":null}`, `{"record":""}`, `{"":"e30"}`} {
			req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"record_push","arguments":` + args + `}}`
			out := mcpDecode(t, pushMCP.Handle(ctx, []byte(req)))
			require.Equal(t, "arguments do not match the record_push input schema", out["error"].(map[string]any)["message"])
		}
	})

	t.Run("a2a_edge_cases", func(t *testing.T) {
		// ListTasks returns empty JSON array (not null).
		listResp := a2aSrv.Handle(ctx, A2ARequest{Version: A2AProtocolVersion, Body: []byte(`{"jsonrpc":"2.0","id":5,"method":"ListTasks"}`)}, "")
		require.JSONEq(t, `{"jsonrpc":"2.0","id":5,"result":{"tasks":[],"nextPageToken":"","pageSize":0,"totalSize":0}}`, string(listResp.Body))

		goodB64 := b64([]byte(v.Records["a1"]))
		sendPush := func(body string) A2AResponse {
			return pushA2A.Handle(ctx, A2ARequest{Version: A2AProtocolVersion, Extensions: []string{A2APushExtensionURI}, Body: []byte(body)})
		}

		// taskId: null still triggers task not found (-32001).
		r := sendPush(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","taskId":null,"extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		require.EqualValues(t, a2aTaskNotFound, errorCode(t, r.Body))

		// configuration: null -> -32602.
		r = sendPush(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"configuration":null,"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		out := mcpDecode(t, r.Body)
		require.Equal(t, "configuration is not an object", out["error"].(map[string]any)["message"])

		// taskPushNotificationConfig: null -> -32003.
		r = sendPush(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"configuration":{"taskPushNotificationConfig":null},"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		require.EqualValues(t, a2aPushNotSupported, errorCode(t, r.Body))

		// acceptedOutputModes: null -> -32602.
		r = sendPush(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"configuration":{"acceptedOutputModes":null},"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		out = mcpDecode(t, r.Body)
		require.Equal(t, "acceptedOutputModes is not an array", out["error"].(map[string]any)["message"])

		// Part with both data and raw: null -> -32602.
		r = sendPush(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"},"raw":null}]}}}`)
		require.EqualValues(t, mcpInvalidParams, errorCode(t, r.Body))

		// Mixed-type extensions and acceptedOutputModes arrays + explicit contextId echo.
		r = sendPush(`{"jsonrpc":"2.0","id":9,"method":"SendMessage","params":{"configuration":{"acceptedOutputModes":[123,"application/json"]},"message":{"role":"ROLE_USER","contextId":"ctx-pin-9","extensions":[42,"` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		out = mcpDecode(t, r.Body)
		task := out["result"].(map[string]any)["task"].(map[string]any)
		require.Equal(t, "ctx-pin-9", task["contextId"])

		// Non-string contextId mints a random 32-hex id.
		r = sendPush(`{"jsonrpc":"2.0","id":10,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":123,"extensions":["` + A2APushExtensionURI + `"],"parts":[{"mediaType":"application/json","data":{"record":"` + goodB64 + `"}}]}}}`)
		out = mcpDecode(t, r.Body)
		task = out["result"].(map[string]any)["task"].(map[string]any)
		require.Regexp(t, pushIDPattern, task["contextId"])

		// A2AServer.Handle with raw part and text: null -> -32602.
		rawB64 := base64.StdEncoding.EncodeToString([]byte(`{}`))
		resp := a2aSrv.Handle(ctx, A2ARequest{
			Version:    A2AProtocolVersion,
			Extensions: []string{A2AExtensionURI},
			Body:       []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","extensions":["` + A2AExtensionURI + `"],"parts":[{"mediaType":"application/json","raw":"` + rawB64 + `","text":null}]}}}`),
		}, "")
		require.EqualValues(t, mcpInvalidParams, errorCode(t, resp.Body))

		// AgentCard stays independent across repeated calls.
		c1 := a2aSrv.AgentCard()
		c2 := a2aSrv.AgentCard()
		require.Equal(t, string(c1), string(c2))
	})

	t.Run("artifact_projection_and_mentions_any", func(t *testing.T) {
		// mentionsAny catches JSON object keys, escaped strings, and raw non-JSON bytes.
		strs := map[string]bool{"secret-id": true}
		require.True(t, mentionsAny([]byte(`{"secret-id":1}`), strs))
		require.True(t, mentionsAny([]byte(`{"k":"\u0073ecret-id"}`), strs))
		require.True(t, mentionsAny([]byte(`not json secret-id tail`), strs))
		require.False(t, mentionsAny([]byte(`{"k":"secret-id-other"}`), strs))

		// Derivation projection preserves explicit null field values.
		b2 := newFixture(t, "book-s1-null", 1).open(t)
		mustAppend(t, b2, Entry{
			RecordType: "observation", EpistemicType: ObservedEvent, SubjectRef: "o-null",
			Statement: []byte(`{"keep_null":null,"nested":{"x":42,"hidden":"no"}}`),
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
		rows := artifactRecords(t, mustEnvelope(t, reply))
		found := false
		for _, row := range rows {
			if row["record_type"] == "observation" {
				found = true
				stmt := row["statement"].(map[string]any)
				v, present := stmt["keep_null"]
				require.True(t, present, "keep_null must be present as null")
				require.Nil(t, v)
				require.Equal(t, map[string]any{"x": float64(42)}, stmt["nested"])
			}
		}
		require.True(t, found)

		// SubjectBundle projection preserves declared nested fields only.
		sbBook := projectionBook(t, -1)
		projDef, err := SubjectBundleDefinition(SubjectBundleProjection, []string{"peer"}, []string{"record_type", "statement"})
		require.NoError(t, err)
		projID, err := sbBook.RegisterDerivation(projDef)
		require.NoError(t, err)
		sb, err := sbBook.SubjectBundle(ctx, SubjectBundleRequest{
			SubjectID: testSubject, Derivation: projID, Requester: "peer",
		})
		require.NoError(t, err)
		var parsed SubjectProjection
		require.NoError(t, json.Unmarshal(sb.JSON, &parsed))
		require.NotEmpty(t, parsed.Root)
		require.NotContains(t, parsed.Root, "seq")
		require.Contains(t, parsed.Root, "record_type")
		require.Len(t, parsed.Members, 2)
	})
}
