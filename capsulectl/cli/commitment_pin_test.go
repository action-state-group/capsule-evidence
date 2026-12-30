// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/websocket"
)

func pinDeterministicKeys(t testing.TB) (ed25519.PrivateKey, *btcec.PrivateKey, string) {
	t.Helper()
	raw, err := hex.DecodeString("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	require.NoError(t, err)
	seed := ed25519.NewKeyFromSeed(raw)
	mbKey, _ := btcec.PrivKeyFromBytes(raw)
	pubHex := hex.EncodeToString(seed.Public().(ed25519.PublicKey))
	return seed, mbKey, pubHex
}

func pinStapleJSON(t testing.TB, seed ed25519.PrivateKey, pubHex string) []byte {
	t.Helper()
	rawStaple, err := os.ReadFile(filepath.Join("testdata", "deal-staple-printed", "staple-card.json"))
	require.NoError(t, err)
	var printed struct {
		Derivation string `json:"derivation"`
		Staple     struct {
			Request json.RawMessage `json:"request"`
			Reply   json.RawMessage `json:"reply"`
		} `json:"staple"`
	}
	require.NoError(t, json.Unmarshal(rawStaple, &printed))
	var env map[string]any
	dec := json.NewDecoder(bytes.NewReader(printed.Staple.Reply))
	dec.UseNumber()
	require.NoError(t, dec.Decode(&env))
	artifact := env["artifact"]
	delete(env, "sig")
	delete(env, "artifact")
	env["responder"] = pubHex
	body, err := evidencerequest.EncodeJCS(env)
	require.NoError(t, err)
	env["sig"] = hex.EncodeToString(ed25519.Sign(seed, body))
	env["artifact"] = artifact
	reply, err := evidencerequest.EncodeJCS(env)
	require.NoError(t, err)
	stapleJSON, err := json.Marshal(map[string]any{
		"derivation": printed.Derivation,
		"voice":      "silent",
		"staple":     map[string]any{"request": printed.Staple.Request, "reply": json.RawMessage(reply)},
	})
	require.NoError(t, err)
	return stapleJSON
}

func pinDecodeJSONWithNumbers(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	require.NoError(t, dec.Decode(&m))
	return m
}

// TestCommitmentPinPublishBytesAndSignatures pins, byte for byte on untouched
// main (57bc33f2), every file written by `commitment publish`, the signed JCS
// preimages and Ed25519 signatures, the SHA-256 digests, the merged ARD files
// ("entries" and "resources"), the merged A2A card, the Nostr announce event
// (inline and URI-only), and the CLI publishReport JSON.
func TestCommitmentPinPublishBytesAndSignatures(t *testing.T) {
	seed, mbKey, pubHex := pinDeterministicKeys(t)
	stapleJSON := pinStapleJSON(t, seed, pubHex)
	now := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

	listingRaw := []byte(`{"identifier":"urn:air:seller.example:print:badges","displayName":"Seller <A&B>","type":"application/json","url":"https://seller.example/badges","x-offer":{"z":1,"a":2},"x-big":18446744073709551615,"trustManifest":{"x-m":9007199254740993,"attestations":[{"type":"other/1","x":1},{"type":"evidence-commitment/1","uri":"https://old.example/c.json"}]},"tags":["custom"]}`)

	// Invoke buildPublishPlan through a profile fixture + CLI and directly via
	// the deterministic inputs so every byte of every file is pinned without
	// mutating global clocks.
	var ardCheck map[string]any
	require.NoError(t, decodeObject(listingRaw, &ardCheck))

	plan, err := buildPublishPlan(publishInput{
		Staple:           stapleJSON,
		Seed:             seed,
		Community:        "acme-loop",
		Bindings:         []string{"acme/respond"},
		Subjects:         []string{"checkpoints"},
		PredicateClasses: []string{"performed:counterparty_half"},
		HumanGated:       true,
		AnswersWithin:    "PT24H",
		ShareDealHalf:    "counterparty",
		MailboxKey:       mbKey,
		Relays:           []string{"wss://relay.example"},
		Now:              now,
		CommitmentURI:    "https://seller.example/c.json",
		ARDEntry:         listingRaw,
		WantA2A:          true,
		WantAnnounce:     true,
	})
	require.NoError(t, err)

	const (
		wantPubHex           = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
		wantCommitmentSHA    = "5834803ecdf6c0205d732a0eebfbdbeb156dc0547fbf80f3f02f5a5e6b99d1c5"
		wantCommitmentLen    = 9654
		wantCommitmentJCSSHA = "9f8b1e4f9f67ed3dbd8c35fdb3a9734d8b0e4f5ee6d49db0a5f0a4f146262196"
		wantCommitmentSig    = "jDikSXpCVe9kBLXueWtLe6hXabsis3SeeH3uoqikbqhxmg4TbZmZqs7Ppsoz4DzQB9zLaAVBs2ZOKybY7ejzCw"
		wantPolicySHA        = "1cc5b2dec4821556b1b564be7d69c17cedbbedc2006a12af2d9dbc64838b6e55"
		wantPolicySig        = "mLhg7hS3LdPiCbunQGPQYhlW6dQuRSOpab5ujPkc1QeIuggBmg70KLPt5C0oL5I1HKkDc5awHOZSCdZ8EQGuCQ"
		wantPolicyNoHalfSHA  = "181c5b6252bd154881c465cc02497443ff1ba247475d58aedbb92d471cd7d89d"
		wantAnnounceID       = "952e8de0b60e9215671cc2fdd3800a4dd4cb685770cd277627d1bdb71e13898e"
		wantAnnounceSig      = "a7068ce8e38dd8d0cc3385480655b77c12b4bece216e7fe8ccaad4a0321321df3f6d737ae5f2f869eec44c5f8aa9e6f13e43c729c0caca5bc620ac47a07997e8"
		wantAnnounceSHA      = "2b697b6933a3a5ffaac3bae5da0d87ab37b7297922a48fc1e90348e1da1ae833"
	)

	assert.Equal(t, wantPubHex, plan.KeyID)
	assert.Equal(t, wantPubHex, plan.NodeID)
	assert.Equal(t, wantCommitmentSHA, plan.Digest)
	assert.Equal(t, wantCommitmentSHA, sha(plan.Commitment))
	assert.Equal(t, wantCommitmentLen, len(plan.Commitment))

	// Pin exact signed JCS bytes and Ed25519 signature of commitment.
	comObj := pinDecodeJSONWithNumbers(t, plan.Commitment)
	assert.Equal(t, wantCommitmentSig, comObj["sig"].(map[string]any)["value"])
	delete(comObj, "sig")
	comJCS, err := canonical.JCS(comObj)
	require.NoError(t, err)
	assert.Equal(t, wantCommitmentJCSSHA, sha(comJCS))
	comSigBytes, err := base64.RawURLEncoding.DecodeString(wantCommitmentSig)
	require.NoError(t, err)
	assert.True(t, ed25519.Verify(seed.Public().(ed25519.PublicKey), comJCS, comSigBytes))

	// Pin exact policy octets, signed JCS bytes, and signature.
	const wantPolicyJCS = `{"key_id":"79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664","policy":{"baseline":"disclosure-baseline@1","judged":[],"max_request_bytes":65536,"private":["amounts","counterparty_identities","exact_timestamps","free_text","other_customers","payload_content","reasoning"],"profile":"disclosure-pack/0","tiers":{"counterparty":{"answers":["deal_half"],"budget":{"asks":null,"per":"P7D","placeholder":true}},"identified":{"answers":[],"budget":{"asks":null,"per":"P7D","placeholder":true}},"stranger":{"answers":["history_card/1"],"budget":{"asks":null,"per":"P7D","placeholder":true}},"under_contract":{"answers":[]}}},"profile":"disclosure-policy/0"}`
	const wantPolicyBytes = "{\n" +
		"  \"key_id\": \"79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664\",\n" +
		"  \"policy\": {\n" +
		"    \"baseline\": \"disclosure-baseline@1\",\n" +
		"    \"judged\": [],\n" +
		"    \"max_request_bytes\": 65536,\n" +
		"    \"private\": [\n" +
		"      \"amounts\",\n" +
		"      \"counterparty_identities\",\n" +
		"      \"exact_timestamps\",\n" +
		"      \"free_text\",\n" +
		"      \"other_customers\",\n" +
		"      \"payload_content\",\n" +
		"      \"reasoning\"\n" +
		"    ],\n" +
		"    \"profile\": \"disclosure-pack/0\",\n" +
		"    \"tiers\": {\n" +
		"      \"counterparty\": {\n" +
		"        \"answers\": [\n" +
		"          \"deal_half\"\n" +
		"        ],\n" +
		"        \"budget\": {\n" +
		"          \"asks\": null,\n" +
		"          \"per\": \"P7D\",\n" +
		"          \"placeholder\": true\n" +
		"        }\n" +
		"      },\n" +
		"      \"identified\": {\n" +
		"        \"answers\": [],\n" +
		"        \"budget\": {\n" +
		"          \"asks\": null,\n" +
		"          \"per\": \"P7D\",\n" +
		"          \"placeholder\": true\n" +
		"        }\n" +
		"      },\n" +
		"      \"stranger\": {\n" +
		"        \"answers\": [\n" +
		"          \"history_card/1\"\n" +
		"        ],\n" +
		"        \"budget\": {\n" +
		"          \"asks\": null,\n" +
		"          \"per\": \"P7D\",\n" +
		"          \"placeholder\": true\n" +
		"        }\n" +
		"      },\n" +
		"      \"under_contract\": {\n" +
		"        \"answers\": []\n" +
		"      }\n" +
		"    }\n" +
		"  },\n" +
		"  \"profile\": \"disclosure-policy/0\",\n" +
		"  \"sig\": {\n" +
		"    \"alg\": \"Ed25519\",\n" +
		"    \"canon\": \"jcs\",\n" +
		"    \"value\": \"mLhg7hS3LdPiCbunQGPQYhlW6dQuRSOpab5ujPkc1QeIuggBmg70KLPt5C0oL5I1HKkDc5awHOZSCdZ8EQGuCQ\"\n" +
		"  }\n" +
		"}\n"
	assert.Equal(t, wantPolicyBytes, string(plan.Policy))
	assert.Equal(t, wantPolicySHA, sha(plan.Policy))
	polObj := pinDecodeJSONWithNumbers(t, plan.Policy)
	assert.Equal(t, wantPolicySig, polObj["sig"].(map[string]any)["value"])
	delete(polObj, "sig")
	polJCS, err := canonical.JCS(polObj)
	require.NoError(t, err)
	assert.Equal(t, wantPolicyJCS, string(polJCS))

	// Pin exact ard-entry.json, a2a-extension.json, and nostr-announce.json.
	const wantARDEntry = "{\n" +
		"  \"displayName\": \"Seller <A&B>\",\n" +
		"  \"identifier\": \"urn:air:seller.example:print:badges\",\n" +
		"  \"tags\": [\n" +
		"    \"custom\",\n" +
		"    \"evidence-request\"\n" +
		"  ],\n" +
		"  \"trustManifest\": {\n" +
		"    \"attestations\": [\n" +
		"      {\n" +
		"        \"type\": \"other/1\",\n" +
		"        \"x\": 1\n" +
		"      },\n" +
		"      {\n" +
		"        \"description\": \"Answers evidence requests about its own records; verify the commitment, not this entry\",\n" +
		"        \"digest\": \"sha256:5834803ecdf6c0205d732a0eebfbdbeb156dc0547fbf80f3f02f5a5e6b99d1c5\",\n" +
		"        \"mediaType\": \"application/json\",\n" +
		"        \"type\": \"evidence-commitment/1\",\n" +
		"        \"uri\": \"https://seller.example/c.json\"\n" +
		"      }\n" +
		"    ],\n" +
		"    \"identity\": \"seller.example\",\n" +
		"    \"x-m\": 9007199254740993\n" +
		"  },\n" +
		"  \"type\": \"application/json\",\n" +
		"  \"url\": \"https://seller.example/badges\",\n" +
		"  \"x-big\": 18446744073709551615,\n" +
		"  \"x-offer\": {\n" +
		"    \"a\": 2,\n" +
		"    \"z\": 1\n" +
		"  }\n" +
		"}\n"
	ardEntryBytes, err := dumped(plan.ARDEntry)
	require.NoError(t, err)
	assert.Equal(t, wantARDEntry, string(ardEntryBytes))

	const wantA2AEntry = "{\n" +
		"  \"description\": \"Points to this agent's signed evidence commitment; verify the commitment, not this entry\",\n" +
		"  \"params\": {\n" +
		"    \"commitment_digest\": \"sha256:5834803ecdf6c0205d732a0eebfbdbeb156dc0547fbf80f3f02f5a5e6b99d1c5\",\n" +
		"    \"commitment_uri\": \"https://seller.example/c.json\"\n" +
		"  },\n" +
		"  \"required\": false,\n" +
		"  \"uri\": \"https://github.com/action-state-group/agent-action-capsule/blob/main/spec/bindings/evidence-commitment-carriers-v0.md\"\n" +
		"}\n"
	a2aEntryBytes, err := dumped(plan.A2AEntry)
	require.NoError(t, err)
	assert.Equal(t, wantA2AEntry, string(a2aEntryBytes))

	require.NotNil(t, plan.Announce)
	assert.Equal(t, wantAnnounceID, plan.Announce.ID)
	assert.Equal(t, wantAnnounceSig, plan.Announce.Sig)
	announceBytes, err := json.MarshalIndent(plan.Announce, "", "  ")
	require.NoError(t, err)
	assert.Equal(t, wantAnnounceSHA, sha(announceBytes))

	// Pin empty --share-deal-half policy and --nostr-uri-only announce event.
	planURIOnly, err := buildPublishPlan(publishInput{
		Staple:           stapleJSON,
		Seed:             seed,
		Community:        "acme-loop",
		Bindings:         []string{"acme/respond"},
		Subjects:         []string{"checkpoints"},
		PredicateClasses: []string{"performed:counterparty_half"},
		HumanGated:       true,
		AnswersWithin:    "PT24H",
		ShareDealHalf:    "",
		MailboxKey:       mbKey,
		Relays:           []string{"wss://relay.example"},
		Now:              now,
		CommitmentURI:    "https://seller.example/c.json",
		WantAnnounce:     true,
		AnnounceURIOnly:  true,
	})
	require.NoError(t, err)
	assert.Equal(t, wantPolicyNoHalfSHA, sha(planURIOnly.Policy))
	const wantAnnounceURIOnly = "{\n" +
		"  \"id\": \"589d791932d948329e4f4cd26c944bd3ef556f52c9cd03c65bec26b852a46da8\",\n" +
		"  \"pubkey\": \"84bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0\",\n" +
		"  \"created_at\": 1793793600,\n" +
		"  \"kind\": 34700,\n" +
		"  \"tags\": [\n" +
		"    [\n" +
		"      \"d\",\n" +
		"      \"79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664\"\n" +
		"    ],\n" +
		"    [\n" +
		"      \"t\",\n" +
		"      \"evidence-commitment\"\n" +
		"    ],\n" +
		"    [\n" +
		"      \"x\",\n" +
		"      \"97de302995e606cfdd571ebed51d277588dd7ec1778c44ec38b0bb0a2e94ab08\"\n" +
		"    ],\n" +
		"    [\n" +
		"      \"r\",\n" +
		"      \"https://seller.example/c.json\"\n" +
		"    ]\n" +
		"  ],\n" +
		"  \"content\": \"\",\n" +
		"  \"sig\": \"e3952a8f23f5c9b362faf335b49fbeea977c46c56c8a3ee98f108958535d10b1a6b70401310bf443266430f3e8cc030b005ccb84e01f84e218b90daf32f23449\"\n" +
		"}"
	announceURIOnlyBytes, err := json.MarshalIndent(planURIOnly.Announce, "", "  ")
	require.NoError(t, err)
	assert.Equal(t, wantAnnounceURIOnly, string(announceURIOnlyBytes))

	// Pin merged ARD files ("entries" and "resources") and merged A2A card.
	dir := t.TempDir()
	ardEntriesPath := filepath.Join(dir, "ard-entries.json")
	require.NoError(t, os.WriteFile(ardEntriesPath, []byte(`{"entries":[{"identifier":"urn:air:other.example:print:x","x-id":9007199254740993,"nested":{"b":2,"a":1}},{"identifier":"urn:air:seller.example:print:badges","stale":true}],"x-top":18446744073709551615}`), 0o600))
	require.NoError(t, mergeARDFile(ardEntriesPath, plan.ARDEntry))
	mergedARDEntries, err := os.ReadFile(ardEntriesPath)
	require.NoError(t, err)
	const wantMergedARDEntries = "{\n" +
		"  \"entries\": [\n" +
		"    {\n" +
		"      \"identifier\": \"urn:air:other.example:print:x\",\n" +
		"      \"nested\": {\n" +
		"        \"a\": 1,\n" +
		"        \"b\": 2\n" +
		"      },\n" +
		"      \"x-id\": 9007199254740993\n" +
		"    },\n" +
		"    {\n" +
		"      \"displayName\": \"Seller <A&B>\",\n" +
		"      \"identifier\": \"urn:air:seller.example:print:badges\",\n" +
		"      \"tags\": [\n" +
		"        \"custom\",\n" +
		"        \"evidence-request\"\n" +
		"      ],\n" +
		"      \"trustManifest\": {\n" +
		"        \"attestations\": [\n" +
		"          {\n" +
		"            \"type\": \"other/1\",\n" +
		"            \"x\": 1\n" +
		"          },\n" +
		"          {\n" +
		"            \"description\": \"Answers evidence requests about its own records; verify the commitment, not this entry\",\n" +
		"            \"digest\": \"sha256:5834803ecdf6c0205d732a0eebfbdbeb156dc0547fbf80f3f02f5a5e6b99d1c5\",\n" +
		"            \"mediaType\": \"application/json\",\n" +
		"            \"type\": \"evidence-commitment/1\",\n" +
		"            \"uri\": \"https://seller.example/c.json\"\n" +
		"          }\n" +
		"        ],\n" +
		"        \"identity\": \"seller.example\",\n" +
		"        \"x-m\": 9007199254740993\n" +
		"      },\n" +
		"      \"type\": \"application/json\",\n" +
		"      \"url\": \"https://seller.example/badges\",\n" +
		"      \"x-big\": 18446744073709551615,\n" +
		"      \"x-offer\": {\n" +
		"        \"a\": 2,\n" +
		"        \"z\": 1\n" +
		"      }\n" +
		"    }\n" +
		"  ],\n" +
		"  \"x-top\": 18446744073709551615\n" +
		"}\n"
	assert.Equal(t, wantMergedARDEntries, string(mergedARDEntries))

	ardResPath := filepath.Join(dir, "ard-res.json")
	require.NoError(t, os.WriteFile(ardResPath, []byte(`{"resources":[{"identifier":"urn:air:other.example:print:x","x-id":9007199254740993}]}`), 0o600))
	require.NoError(t, mergeARDFile(ardResPath, plan.ARDEntry))
	mergedARDRes, err := os.ReadFile(ardResPath)
	require.NoError(t, err)
	const wantMergedARDRes = "{\n" +
		"  \"resources\": [\n" +
		"    {\n" +
		"      \"identifier\": \"urn:air:other.example:print:x\",\n" +
		"      \"x-id\": 9007199254740993\n" +
		"    },\n" +
		"    {\n" +
		"      \"displayName\": \"Seller <A&B>\",\n" +
		"      \"identifier\": \"urn:air:seller.example:print:badges\",\n" +
		"      \"tags\": [\n" +
		"        \"custom\",\n" +
		"        \"evidence-request\"\n" +
		"      ],\n" +
		"      \"trustManifest\": {\n" +
		"        \"attestations\": [\n" +
		"          {\n" +
		"            \"type\": \"other/1\",\n" +
		"            \"x\": 1\n" +
		"          },\n" +
		"          {\n" +
		"            \"description\": \"Answers evidence requests about its own records; verify the commitment, not this entry\",\n" +
		"            \"digest\": \"sha256:5834803ecdf6c0205d732a0eebfbdbeb156dc0547fbf80f3f02f5a5e6b99d1c5\",\n" +
		"            \"mediaType\": \"application/json\",\n" +
		"            \"type\": \"evidence-commitment/1\",\n" +
		"            \"uri\": \"https://seller.example/c.json\"\n" +
		"          }\n" +
		"        ],\n" +
		"        \"identity\": \"seller.example\",\n" +
		"        \"x-m\": 9007199254740993\n" +
		"      },\n" +
		"      \"type\": \"application/json\",\n" +
		"      \"url\": \"https://seller.example/badges\",\n" +
		"      \"x-big\": 18446744073709551615,\n" +
		"      \"x-offer\": {\n" +
		"        \"a\": 2,\n" +
		"        \"z\": 1\n" +
		"      }\n" +
		"    }\n" +
		"  ]\n" +
		"}\n"
	assert.Equal(t, wantMergedARDRes, string(mergedARDRes))

	a2aCardPath := filepath.Join(dir, "card.json")
	require.NoError(t, os.WriteFile(a2aCardPath, []byte(`{"name":"Seller <A&B>","x-big":9007199254740993,"capabilities":{"x-cap":{"z":2,"a":1},"extensions":[{"uri":"`+a2aEvidenceRequestExtension+`","params":{"profiles":["evidence-interop/3"]}},{"uri":"`+a2aCommitmentExtension+`","required":false,"params":{"commitment_uri":"https://old.example/c.json","commitment_digest":"sha256:`+strings.Repeat("0", 64)+`"}}]}}`), 0o600))
	require.NoError(t, mergeA2ACard(a2aCardPath, plan.A2AEntry))
	mergedA2ACard, err := os.ReadFile(a2aCardPath)
	require.NoError(t, err)
	const wantMergedA2ACard = "{\n" +
		"  \"capabilities\": {\n" +
		"    \"extensions\": [\n" +
		"      {\n" +
		"        \"params\": {\n" +
		"          \"profiles\": [\n" +
		"            \"evidence-interop/3\"\n" +
		"          ]\n" +
		"        },\n" +
		"        \"uri\": \"https://datatracker.ietf.org/doc/draft-mih-agent-evidence-request/\"\n" +
		"      },\n" +
		"      {\n" +
		"        \"description\": \"Points to this agent's signed evidence commitment; verify the commitment, not this entry\",\n" +
		"        \"params\": {\n" +
		"          \"commitment_digest\": \"sha256:5834803ecdf6c0205d732a0eebfbdbeb156dc0547fbf80f3f02f5a5e6b99d1c5\",\n" +
		"          \"commitment_uri\": \"https://seller.example/c.json\"\n" +
		"        },\n" +
		"        \"required\": false,\n" +
		"        \"uri\": \"https://github.com/action-state-group/agent-action-capsule/blob/main/spec/bindings/evidence-commitment-carriers-v0.md\"\n" +
		"      }\n" +
		"    ],\n" +
		"    \"x-cap\": {\n" +
		"      \"a\": 1,\n" +
		"      \"z\": 2\n" +
		"    }\n" +
		"  },\n" +
		"  \"name\": \"Seller <A&B>\",\n" +
		"  \"x-big\": 9007199254740993\n" +
		"}\n"
	assert.Equal(t, wantMergedA2ACard, string(mergedA2ACard))

	// Pin CLI publishReport JSON shape (draft and submitted to ard, a2a, nostr).
	f := newPublishFixture(t)
	relay := newMemoryRelay(t)
	mbFile := filepath.Join(f.dir, "mb.key")
	require.NoError(t, os.WriteFile(mbFile, []byte("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"), 0o600))
	draftOut, err := f.publish(t)
	require.NoError(t, err, draftOut)
	assert.Contains(t, draftOut, `"submitted":{}`)
	assert.Contains(t, draftOut, `"draft":true`)

	cliARD := filepath.Join(f.dir, "cli-ard.json")
	cliCard := filepath.Join(f.dir, "cli-card.json")
	cliListing := filepath.Join(f.dir, "cli-listing.json")
	require.NoError(t, os.WriteFile(cliCard, []byte(`{"name":"seller"}`), 0o600))
	require.NoError(t, os.WriteFile(cliListing, listingRaw, 0o600))
	subOut, err := f.publish(t,
		"--mailbox-key", mbFile,
		"--nostr-relay", relay.URL,
		"--ard-entry", cliListing,
		"--ard-file", cliARD,
		"--a2a-card", cliCard,
		"--commitment-uri", "https://seller.example/c.json",
		"--yes", "--to", "ard", "--to", "a2a", "--to", "nostr",
		"--allow-private-network",
	)
	require.NoError(t, err, subOut)
	var subRep map[string]any
	require.NoError(t, json.Unmarshal([]byte(subOut), &subRep))
	submitted := subRep["submitted"].(map[string]any)
	relayEvents := relay.Events()
	require.Len(t, relayEvents, 1)
	assert.NoError(t, relayEvents[0].verify())
	assert.Equal(t, relayEvents[0].ID, submitted["nostr"].(map[string]any)["event_id"])
	// Exact JSON key ordering inside "submitted": a2a, ard, nostr; inside nostr: event_id, failed, took.
	wantSubmittedSub, err := json.Marshal(map[string]any{
		"a2a": cliCard,
		"ard": cliARD,
		"nostr": map[string]any{
			"event_id": relayEvents[0].ID,
			"failed":   map[string]string{},
			"took":     []string{relay.URL},
		},
	})
	require.NoError(t, err)
	assert.Contains(t, subOut, `"submitted":`+string(wantSubmittedSub))
	assert.Contains(t, subOut, `"draft":false`)
}

// TestCommitmentPinNostrWireFrames pins, byte for byte, the exact REQ, CLOSE,
// and EVENT frames sent over WebSocket to a Nostr relay.
func TestCommitmentPinNostrWireFrames(t *testing.T) {
	// newMemoryRelay enables ws:// loopback dialing with automatic cleanup.
	_ = newMemoryRelay(t)

	_, mbKey, _ := pinDeterministicKeys(t)
	nodeID := strings.Repeat("a", 64)
	author := nostrPublicKey(mbKey)
	octets := gooseOctets(t)
	ev := signedEvent(t, mbKey, nostrAnnounceKind, [][]string{{"d", nodeID}, {"t", "evidence-commitment"}, {"x", sha(octets)}}, base64.RawURLEncoding.EncodeToString(octets))

	newCaptureRelay := func(t *testing.T, replyEvents ...nostrEvent) (string, func() []string) {
		t.Helper()
		var mu sync.Mutex
		var frames []string
		done := make(chan struct{})
		var once sync.Once
		srv := httptest.NewServer(websocket.Handler(func(ws *websocket.Conn) {
			defer once.Do(func() { close(done) })
			for {
				var msg string
				if err := websocket.Message.Receive(ws, &msg); err != nil {
					return
				}
				mu.Lock()
				frames = append(frames, msg)
				mu.Unlock()
				var arr []json.RawMessage
				if json.Unmarshal([]byte(msg), &arr) != nil || len(arr) < 2 {
					return
				}
				var kind string
				_ = json.Unmarshal(arr[0], &kind)
				switch kind {
				case "REQ":
					var sub string
					_ = json.Unmarshal(arr[1], &sub)
					for _, e := range replyEvents {
						_ = websocket.JSON.Send(ws, []any{"EVENT", sub, e})
					}
					_ = websocket.JSON.Send(ws, []any{"EOSE", sub})
				case "EVENT":
					var got nostrEvent
					_ = json.Unmarshal(arr[1], &got)
					_ = websocket.JSON.Send(ws, []any{"OK", got.ID, true, ""})
					return
				case "CLOSE":
					return
				}
			}
		}))
		t.Cleanup(srv.Close)
		url := "ws" + strings.TrimPrefix(srv.URL, "http")
		return url, func() []string {
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatalf("capture relay handler did not finish")
			}
			mu.Lock()
			defer mu.Unlock()
			out := make([]string, len(frames))
			copy(out, frames)
			return out
		}
	}

	t.Run("direct find REQ and CLOSE frames", func(t *testing.T) {
		relayURL, gotFrames := newCaptureRelay(t, ev)
		_, _, _ = gather(t.Context(), findInput{Relays: []string{relayURL}, NodeID: nodeID, AllowPrivate: true})
		frames := gotFrames()
		require.Len(t, frames, 2)
		assert.Equal(t, `["REQ","capsulectl",{"#d":["`+nodeID+`"],"#t":["evidence-commitment"],"kinds":[34700]}]`, frames[0])
		assert.Equal(t, `["CLOSE","capsulectl"]`, frames[1])
	})

	t.Run("naddr resolvePointer REQ frame", func(t *testing.T) {
		relayURL, gotFrames := newCaptureRelay(t, ev)
		authorBytes, err := hex.DecodeString(author)
		require.NoError(t, err)
		tlv := func(typ byte, v []byte) []byte { return append([]byte{typ, byte(len(v))}, v...) }
		payload := append(tlv(0, []byte(nodeID)), tlv(1, []byte(relayURL))...)
		payload = append(payload, tlv(2, authorBytes)...)
		payload = append(payload, tlv(3, []byte{0, 0, byte(nostrAnnounceKind >> 8), byte(nostrAnnounceKind & 0xff)})...)
		got, _, err := resolvePointer(t.Context(), commitmentPointer{Carrier: "directory", URI: "nostr:" + bech32Encode("naddr", payload)}, 0)
		require.NoError(t, err)
		assert.Equal(t, octets, got)
		frames := gotFrames()
		require.Len(t, frames, 2)
		assert.Equal(t, `["REQ","capsulectl",{"#d":["`+nodeID+`"],"authors":["`+author+`"],"kinds":[34700]}]`, frames[0])
		assert.Equal(t, `["CLOSE","capsulectl"]`, frames[1])
	})

	t.Run("queryRelay direct filter frame", func(t *testing.T) {
		relayURL, gotFrames := newCaptureRelay(t)
		_, err := queryRelay(relayURL, map[string]any{"kinds": []int{nostrAnnounceKind}, "#e": []string{strings.Repeat("b", 64)}})
		require.NoError(t, err)
		frames := gotFrames()
		require.Len(t, frames, 2)
		assert.Equal(t, `["REQ","capsulectl",{"#e":["`+strings.Repeat("b", 64)+`"],"kinds":[34700]}]`, frames[0])
		assert.Equal(t, `["CLOSE","capsulectl"]`, frames[1])
	})

	t.Run("publishRelay EVENT frame", func(t *testing.T) {
		relayURL, gotFrames := newCaptureRelay(t)
		fixedEv, err := signNostrEvent(mbKey, nostrAnnounceKind, [][]string{{"d", nodeID}, {"t", "evidence-commitment"}, {"x", strings.Repeat("b", 64)}, {"r", "https://seller.example/c.json"}}, "", 1793793600)
		require.NoError(t, err)
		require.NoError(t, publishRelay(relayURL, fixedEv))
		frames := gotFrames()
		require.Len(t, frames, 1)
		const wantEventFrame = `["EVENT",{"id":"895f74e1cee01b4bc1c1e853aca2b68f7837943548fee4a831cdc220f3a8da15","pubkey":"84bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0","created_at":1793793600,"kind":34700,"tags":[["d","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],["t","evidence-commitment"],["x","bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],["r","https://seller.example/c.json"]],"content":"","sig":"d17d9360a6b4ee5e606c8ecc38ed4f11344616ae9b861a1f294a59c3edeab7903a2aa33d9f0dba8992737693540bbb75e71f5fde13c8e999723a61e6f726ebd3"}]`
		assert.Equal(t, wantEventFrame, frames[0])
		assert.Equal(t, fixedEv.ID, shaMustSerialize(t, fixedEv))
		assert.NoError(t, fixedEv.verify())
	})
}

func shaMustSerialize(t *testing.T, ev nostrEvent) string {
	t.Helper()
	b, err := ev.serialize()
	require.NoError(t, err)
	return sha(b)
}

// TestCommitmentPinFindAndVerifyJSON pins the whole JSON stdout and full error
// text of `commitment find` and `checkCommitmentOctets` byte for byte on main.
func TestCommitmentPinFindAndVerifyJSON(t *testing.T) {
	dir := t.TempDir()
	goosePath := filepath.Join(dir, "goose.json")
	require.NoError(t, os.WriteFile(goosePath, gooseOctets(t), 0o600))

	t.Run("find verified file full JSON", func(t *testing.T) {
		out, err := invoke(t, "", "commitment", "find", "--file", goosePath, "--node-key", gooseNodeKey, "--no-pin", "--offline")
		require.NoError(t, err)
		got := strings.ReplaceAll(out, goosePath, "<GOOSE_PATH>")
		const want = "{\"carriers\":[{\"reference\":\"<GOOSE_PATH>\",\"carrier\":\"file\",\"commitments\":1}],\"nodes\":[{\"node_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"key_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"verdict\":\"VERIFIED\",\"reasons\":[],\"commitment\":{\"sha256\":\"956adc4840ef8937a7576fb714aa06e6c9c89ff134da3935ce1d8a232879eb80\",\"profile\":\"evidence-commitment/1\",\"node_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"key_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"issued_at\":\"2026-11-02T01:49:49Z\",\"carriers\":[\"file\"],\"status\":\"current\"},\"key_binding\":{\"node_key\":\"PASS\"},\"witness\":{\"label\":\"unwitnessed\",\"reason\":\"no receipt: log age and timing are the node's own word\",\"streams\":[{\"stream\":\"goose/node\",\"status\":\"NOT_PRESENT\"}]},\"live_consistency\":\"NOT_CHECKED: --offline; only the stapled chains were checked\",\"staples\":[{\"stream\":\"goose/node\",\"properties\":{\"caller_invariance\":\"NOT_CHECKED\",\"card_digest\":\"PASS\",\"card_form\":\"PASS\",\"checkpoint_anchor\":\"PASS\",\"checkpoint_consistency\":\"PASS\",\"checkpoint_key\":\"NOT_CHECKED\",\"checkpoint_signature\":\"PASS\",\"commitment_signature\":\"PASS\",\"envelope_signature\":\"PASS\",\"request_binding\":\"NOT_PRESENT\",\"responder_trust\":\"PASS\",\"stream_match\":\"PASS\",\"subject_scope\":\"PASS\"},\"findings\":[]}],\"findings\":[]}],\"not_run\":[\"nothing a carrier says is believed: a digest that is not the octets marks a stale pointer and changes nothing else (ECC §6 V1)\",\"finding a commitment confers no trust; the stapled cards go to your admission pack as history (ECC §6 V5, V6)\"],\"spec_version\":\"capsule-cli-result/v1\",\"verdict\":\"VERIFIED\",\"voice\":\"silent\"}\n"
		assert.Equal(t, want, got)
	})

	t.Run("find key unbound full JSON and error text", func(t *testing.T) {
		out, err := invoke(t, "", "commitment", "find", "--file", goosePath, "--no-pin", "--offline")
		require.ErrorIs(t, err, ErrPartial)
		assert.Equal(t, "verification incomplete", err.Error())
		got := strings.ReplaceAll(out, goosePath, "<GOOSE_PATH>")
		const want = "{\"carriers\":[{\"reference\":\"<GOOSE_PATH>\",\"carrier\":\"file\",\"commitments\":1}],\"nodes\":[{\"node_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"key_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"verdict\":\"KEY_NOT_BOUND\",\"reasons\":[\"key_unbound\"],\"commitment\":{\"sha256\":\"956adc4840ef8937a7576fb714aa06e6c9c89ff134da3935ce1d8a232879eb80\",\"profile\":\"evidence-commitment/1\",\"node_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"key_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"issued_at\":\"2026-11-02T01:49:49Z\",\"carriers\":[\"file\"],\"status\":\"current\"},\"key_binding\":{\"node_key\":\"NOT_CHECKED\"},\"witness\":{\"label\":\"unwitnessed\",\"reason\":\"no receipt: log age and timing are the node's own word\",\"streams\":[{\"stream\":\"goose/node\",\"status\":\"NOT_PRESENT\"}]},\"live_consistency\":\"NOT_CHECKED: the key is not bound, so the endpoint the commitment names is not contacted\",\"staples\":[{\"stream\":\"goose/node\",\"properties\":{\"caller_invariance\":\"NOT_CHECKED\",\"card_digest\":\"PASS\",\"card_form\":\"PASS\",\"checkpoint_anchor\":\"PASS\",\"checkpoint_consistency\":\"PASS\",\"checkpoint_key\":\"NOT_CHECKED\",\"checkpoint_signature\":\"PASS\",\"commitment_signature\":\"NOT_CHECKED\",\"envelope_signature\":\"PASS\",\"request_binding\":\"NOT_PRESENT\",\"responder_trust\":\"NOT_CHECKED\",\"stream_match\":\"PASS\",\"subject_scope\":\"PASS\"},\"findings\":[]}],\"findings\":[\"key_unbound: give --node-key, the key you hold for this node from the deal or request you hold; a commitment under a key nobody gave is only its signer's statement (ECC §6 V5)\"]}],\"not_run\":[\"nothing a carrier says is believed: a digest that is not the octets marks a stale pointer and changes nothing else (ECC §6 V1)\",\"finding a commitment confers no trust; the stapled cards go to your admission pack as history (ECC §6 V5, V6)\"],\"spec_version\":\"capsule-cli-result/v1\",\"verdict\":\"KEY_NOT_BOUND\",\"voice\":\"silent\"}\n"
		assert.Equal(t, want, got)
	})

	t.Run("find refused full JSON and error text", func(t *testing.T) {
		badPath := filepath.Join(dir, "bad.json")
		require.NoError(t, os.WriteFile(badPath, []byte(`{"profile":"evidence-commitment/1","node_id":"bad"}`), 0o600))
		out, err := invoke(t, "", "commitment", "find", "--file", badPath, "--no-pin", "--offline")
		require.ErrorIs(t, err, ErrHistoryNotAccepted)
		assert.Equal(t, "history not accepted", err.Error())
		got := strings.ReplaceAll(out, badPath, "<BAD_PATH>")
		const want = "{\"carriers\":[{\"reference\":\"<BAD_PATH>\",\"carrier\":\"file\",\"commitments\":1}],\"nodes\":null,\"not_run\":[\"nothing a carrier says is believed: a digest that is not the octets marks a stale pointer and changes nothing else (ECC §6 V1)\",\"finding a commitment confers no trust; the stapled cards go to your admission pack as history (ECC §6 V5, V6)\",\"a refused commitment or a malformed carrier entry is listed above and is not read\"],\"refused\":[{\"sha256\":\"bf204fd54f8fe7dae8fe672ef688b8d3a6430670ec035a894c27085fba664570\",\"profile\":\"evidence-commitment/1\",\"node_id\":\"bad\",\"carriers\":[\"file\"],\"refused\":\"commitment_form\",\"detail\":\"node_id and key_id are 64 lowercase hex\"}],\"spec_version\":\"capsule-cli-result/v1\",\"verdict\":\"NOT_VERIFIED\",\"voice\":\"silent\"}\n"
		assert.Equal(t, want, got)
	})

	t.Run("find directory and a2a stale digest full JSON", func(t *testing.T) {
		octets := gooseOctets(t)
		cs := newCarrierServer(t, octets, strings.Repeat("0", 64))
		out, err := invoke(t, "", "commitment", "find", "--directory", cs.URL+"/ard.json", "--a2a-card", cs.URL+"/card.json", "--node-key", gooseNodeKey, "--no-pin")
		require.NoError(t, err)
		got := strings.ReplaceAll(out, cs.URL, "https://carrier.test")
		const want = "{\"carriers\":[{\"reference\":\"https://carrier.test/ard.json\",\"carrier\":\"directory\",\"commitments\":1},{\"reference\":\"https://carrier.test/card.json\",\"carrier\":\"a2a\",\"commitments\":1}],\"nodes\":[{\"node_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"key_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"verdict\":\"VERIFIED\",\"reasons\":[],\"commitment\":{\"sha256\":\"956adc4840ef8937a7576fb714aa06e6c9c89ff134da3935ce1d8a232879eb80\",\"profile\":\"evidence-commitment/1\",\"node_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"key_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"issued_at\":\"2026-11-02T01:49:49Z\",\"carriers\":[\"directory\",\"a2a\"],\"status\":\"current\",\"digest_mismatch\":[\"directory\",\"a2a\"]},\"key_binding\":{\"node_key\":\"PASS\"},\"witness\":{\"label\":\"unwitnessed\",\"reason\":\"no receipt: log age and timing are the node's own word\",\"streams\":[{\"stream\":\"goose/node\",\"status\":\"NOT_PRESENT\"}]},\"live_consistency\":\"NOT_CHECKED: the commitment names no https: endpoint with the http binding to ask; only the stapled chains were checked\",\"staples\":[{\"stream\":\"goose/node\",\"properties\":{\"caller_invariance\":\"NOT_CHECKED\",\"card_digest\":\"PASS\",\"card_form\":\"PASS\",\"checkpoint_anchor\":\"PASS\",\"checkpoint_consistency\":\"PASS\",\"checkpoint_key\":\"NOT_CHECKED\",\"checkpoint_signature\":\"PASS\",\"commitment_signature\":\"PASS\",\"envelope_signature\":\"PASS\",\"request_binding\":\"NOT_PRESENT\",\"responder_trust\":\"PASS\",\"stream_match\":\"PASS\",\"subject_scope\":\"PASS\"},\"findings\":[]}],\"findings\":[\"digest_mismatch: the directory entry's digest is not these octets (a stale pointer; the octets verify on their own)\",\"digest_mismatch: the a2a entry's digest is not these octets (a stale pointer; the octets verify on their own)\"]}],\"not_run\":[\"nothing a carrier says is believed: a digest that is not the octets marks a stale pointer and changes nothing else (ECC §6 V1)\",\"finding a commitment confers no trust; the stapled cards go to your admission pack as history (ECC §6 V5, V6)\"],\"spec_version\":\"capsule-cli-result/v1\",\"verdict\":\"VERIFIED\",\"voice\":\"silent\"}\n"
		assert.Equal(t, want, got)
	})

	t.Run("find nostr relayed full JSON", func(t *testing.T) {
		_, mbKey, _ := pinDeterministicKeys(t)
		octets := gooseOctets(t)
		node := "8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088"
		ev := signedEvent(t, mbKey, nostrAnnounceKind, [][]string{{"d", node}, {"t", "evidence-commitment"}, {"x", sha(octets)}}, base64.RawURLEncoding.EncodeToString(octets))
		relay := relayServing(t, ev)
		out, err := invoke(t, "", "commitment", "find", "--nostr-relay", relay, "--allow-private-network", "--node-id", node, "--node-key", gooseNodeKey, "--no-pin", "--offline")
		require.NoError(t, err)
		got := strings.ReplaceAll(out, relay, "ws://relay.test")
		const want = "{\"carriers\":[{\"reference\":\"ws://relay.test 8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"carrier\":\"nostr\",\"commitments\":1}],\"nodes\":[{\"node_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"key_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"verdict\":\"VERIFIED\",\"reasons\":[],\"commitment\":{\"sha256\":\"956adc4840ef8937a7576fb714aa06e6c9c89ff134da3935ce1d8a232879eb80\",\"profile\":\"evidence-commitment/1\",\"node_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"key_id\":\"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088\",\"issued_at\":\"2026-11-02T01:49:49Z\",\"carriers\":[\"nostr\"],\"status\":\"current\",\"nostr_attribution\":\"relayed\"},\"key_binding\":{\"node_key\":\"PASS\"},\"witness\":{\"label\":\"unwitnessed\",\"reason\":\"no receipt: log age and timing are the node's own word\",\"streams\":[{\"stream\":\"goose/node\",\"status\":\"NOT_PRESENT\"}]},\"live_consistency\":\"NOT_CHECKED: --offline; only the stapled chains were checked\",\"staples\":[{\"stream\":\"goose/node\",\"properties\":{\"caller_invariance\":\"NOT_CHECKED\",\"card_digest\":\"PASS\",\"card_form\":\"PASS\",\"checkpoint_anchor\":\"PASS\",\"checkpoint_consistency\":\"PASS\",\"checkpoint_key\":\"NOT_CHECKED\",\"checkpoint_signature\":\"PASS\",\"commitment_signature\":\"PASS\",\"envelope_signature\":\"PASS\",\"request_binding\":\"NOT_PRESENT\",\"responder_trust\":\"PASS\",\"stream_match\":\"PASS\",\"subject_scope\":\"PASS\"},\"findings\":[]}],\"findings\":[]}],\"not_run\":[\"nothing a carrier says is believed: a digest that is not the octets marks a stale pointer and changes nothing else (ECC §6 V1)\",\"finding a commitment confers no trust; the stapled cards go to your admission pack as history (ECC §6 V5, V6)\"],\"spec_version\":\"capsule-cli-result/v1\",\"verdict\":\"VERIFIED\",\"voice\":\"silent\"}\n"
		assert.Equal(t, want, got)
	})

	t.Run("checkCommitmentOctets goose full JSON", func(t *testing.T) {
		got, err := json.Marshal(checkCommitmentOctets(gooseOctets(t)))
		require.NoError(t, err)
		const want = `{"sha256":"956adc4840ef8937a7576fb714aa06e6c9c89ff134da3935ce1d8a232879eb80","profile":"evidence-commitment/1","node_id":"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088","key_id":"8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088","issued_at":"2026-11-02T01:49:49Z","carriers":null}`
		assert.Equal(t, want, string(got))
	})
}

// TestCommitmentPinReaderEdgeCases feeds every commitment reader all six
// adversarial classes: duplicate members, case-different members, number or
// null where a string is expected, unknown members, numbers above 2^53, and
// two faults at once — pinning exact outputs and full error texts from main.
func TestCommitmentPinReaderEdgeCases(t *testing.T) {
	seed, mbKey, pubHex := pinDeterministicKeys(t)
	digest := "sha256:" + strings.Repeat("a", 64)
	digestHex := strings.Repeat("a", 64)

	// Helper to re-sign a commitment with arbitrary edits using deterministic seed.
	signCommitment := func(t *testing.T, change func(doc map[string]any)) []byte {
		t.Helper()
		return resignWith(t, seed, change)
	}

	t.Run("checkCommitmentOctets", func(t *testing.T) {
		base := signCommitment(t, func(doc map[string]any) {
			doc["ask"] = map[string]any{
				"bindings": []any{"http"},
				"endpoint": "https://node.example/evidence",
				"nostr":    map[string]any{"mailbox_key": nostrPublicKey(mbKey), "relays": []any{"wss://relay.example"}},
			}
			doc["answers"] = map[string]any{
				"subjects":    []any{"checkpoints"},
				"derivations": []any{"history_card/1"},
			}
		})
		require.Empty(t, checkCommitmentOctets(base).Refused)

		// 1. Duplicate member: last duplicate wins.
		// Replace `"profile":"evidence-commitment/1"` with invalid-then-valid vs valid-then-invalid.
		dupValidLast := bytes.Replace(base, []byte(`"profile":"evidence-commitment/1"`), []byte(`"profile":"bad","profile":"evidence-commitment/1"`), 1)
		assert.Empty(t, checkCommitmentOctets(dupValidLast).Refused, "last duplicate profile wins and signature still matches JCS of deduplicated map")

		dupInvalidLast := bytes.Replace(base, []byte(`"profile":"evidence-commitment/1"`), []byte(`"profile":"evidence-commitment/1","profile":"bad"`), 1)
		d := checkCommitmentOctets(dupInvalidLast)
		assert.Equal(t, reasonCommitmentForm, d.Refused)
		assert.Equal(t, "profile is not evidence-commitment/1 or evidence-commitment/0", d.Detail)

		// 2. Members differing only in letter case: exact case wins; wrong-case key is ignored (or part of signed body).
		caseOnly := bytes.Replace(base, []byte(`"profile":"evidence-commitment/1"`), []byte(`"Profile":"evidence-commitment/1"`), 1)
		d = checkCommitmentOctets(caseOnly)
		assert.Equal(t, reasonCommitmentForm, d.Refused)
		assert.Equal(t, "profile is not evidence-commitment/1 or evidence-commitment/0", d.Detail)

		caseBoth := signCommitment(t, func(doc map[string]any) {
			doc["Profile"] = "bad"
			doc["Ask"] = map[string]any{"endpoint": "https://wrong.example", "bindings": []any{"http"}}
			doc["ask"] = map[string]any{"endpoint": "https://right.example", "bindings": []any{"http"}, "nostr": map[string]any{"mailbox_key": nostrPublicKey(mbKey)}}
			doc["Answers"] = map[string]any{"subjects": []any{"record"}, "derivations": []any{"other"}}
			doc["answers"] = map[string]any{"subjects": []any{"checkpoints"}, "derivations": []any{"history_card/1"}}
		})
		d = checkCommitmentOctets(caseBoth)
		assert.Empty(t, d.Refused)
		assert.Equal(t, "evidence-commitment/1", d.Profile)
		subj, ok := cardSubject(d)
		assert.True(t, ok)
		assert.Equal(t, evidencerequest.SubjectCheckpoints, subj)
		deriv, ok := cardDerivationToAsk(d, []cardChain{{Derivation: "history_card/1"}})
		assert.True(t, ok)
		assert.Equal(t, "history_card/1", deriv)
		ev := nostrEvent{Pubkey: nostrPublicKey(mbKey), Tags: [][]string{{"d", d.NodeID}}}
		assert.Equal(t, "announced", nostrAttribution(d, &ev))

		// 3. Number or null where a string is expected.
		numProfile := checkCommitmentOctets([]byte(`{"profile":123}`))
		assert.Equal(t, reasonCommitmentForm, numProfile.Refused)
		assert.Equal(t, "profile is not evidence-commitment/1 or evidence-commitment/0", numProfile.Detail)

		nullNode := checkCommitmentOctets([]byte(`{"profile":"evidence-commitment/1","node_id":null,"key_id":"` + pubHex + `"}`))
		assert.Equal(t, reasonCommitmentForm, nullNode.Refused)
		assert.Equal(t, "node_id and key_id are 64 lowercase hex", nullNode.Detail)

		numSPKI := checkCommitmentOctets([]byte(`{"profile":"evidence-commitment/1","node_id":"` + pubHex + `","key_id":"` + pubHex + `","issued_at":"2026-11-02T01:49:49Z","spki":123}`))
		assert.Equal(t, reasonKeyIDSPKI, numSPKI.Refused)
		assert.Equal(t, "spki is not an Ed25519 SubjectPublicKeyInfo", numSPKI.Detail)

		nullCPBytes := signCommitment(t, func(doc map[string]any) {
			doc["checkpoint"] = map[string]any{"bytes": nil, "sha256": digestHex}
		})
		d = checkCommitmentOctets(nullCPBytes)
		assert.Equal(t, reasonCommitmentForm, d.Refused)
		assert.Equal(t, "checkpoint is not an object with text bytes and sha256", d.Detail)

		nullCardStream := signCommitment(t, func(doc map[string]any) {
			card := doc["history_cards"].([]any)[0].(map[string]any)
			card["stream"] = nil
		})
		d = checkCommitmentOctets(nullCardStream)
		assert.Equal(t, reasonCommitmentForm, d.Refused)
		assert.Equal(t, "history card 0 is not an object with text members", d.Detail)

		nullHistoryCards := signCommitment(t, func(doc map[string]any) {
			doc["history_cards"] = nil
		})
		d = checkCommitmentOctets(nullHistoryCards)
		assert.Equal(t, reasonCommitmentForm, d.Refused)
		assert.Equal(t, "history_cards is not a list", d.Detail)

		// Non-string elements in answers.subjects / ask.bindings alongside valid strings.
		mixedLists := signCommitment(t, func(doc map[string]any) {
			doc["ask"] = map[string]any{"endpoint": nil, "bindings": []any{true, "http"}, "nostr": map[string]any{"mailbox_key": nil}}
			doc["answers"] = map[string]any{"subjects": []any{nil, "full_history"}, "derivations": []any{false, "history_card/1"}}
		})
		d = checkCommitmentOctets(mixedLists)
		assert.Empty(t, d.Refused)
		subj, ok = cardSubject(d)
		assert.True(t, ok)
		assert.Equal(t, evidencerequest.SubjectFullHistory, subj)
		deriv, ok = cardDerivationToAsk(d, []cardChain{{Derivation: "history_card/1"}})
		assert.True(t, ok)
		assert.Equal(t, "history_card/1", deriv)
		assert.Equal(t, "relayed", nostrAttribution(d, &ev))

		// 4. Unknown member: preserved in signed JCS body and accepted.
		withUnknown := signCommitment(t, func(doc map[string]any) {
			doc["x_unknown"] = map[string]any{"nested": "ok", "flag": true}
		})
		assert.Empty(t, checkCommitmentOctets(withUnknown).Refused)

		// 5. Number above 2^53 (and ordinary integer): decoded as float64 on main, refused by canonical.JCS -> commitment_signature.
		withInt := signCommitment(t, func(doc map[string]any) {
			doc["x_int"] = json.Number("1")
		})
		d = checkCommitmentOctets(withInt)
		assert.Equal(t, reasonCommitmentSignature, d.Refused)
		assert.Equal(t, "sig does not verify under the key in spki", d.Detail)

		withBig := bytes.Replace(base, []byte(`"human_gated":true`), []byte(`"human_gated":true,"x_big":9007199254740993`), 1)
		d = checkCommitmentOctets(withBig)
		assert.Equal(t, reasonCommitmentSignature, d.Refused)
		assert.Equal(t, "sig does not verify under the key in spki", d.Detail)

		// 6. Two faults at once: exact check precedence.
		// (a) Bad profile + bad node_id -> profile error first.
		d = checkCommitmentOctets([]byte(`{"profile":"bad","node_id":"bad"}`))
		assert.Equal(t, reasonCommitmentForm, d.Refused)
		assert.Equal(t, "profile is not evidence-commitment/1 or evidence-commitment/0", d.Detail)

		// (b) Missing checkpoint bytes (staple_digest) + history_cards not a list (commitment_form):
		// stapleShapeFailure runs BEFORE stapleDigestFailure, so commitment_form wins!
		shapeBeforeDigest := signCommitment(t, func(doc map[string]any) {
			doc["checkpoint"] = map[string]any{}
			doc["history_cards"] = "not-a-list"
		})
		d = checkCommitmentOctets(shapeBeforeDigest)
		assert.Equal(t, reasonCommitmentForm, d.Refused)
		assert.Equal(t, "history_cards is not a list", d.Detail)

		// (c) Empty checkpoint bytes + bad history card digest -> checkpoint empty error first.
		cpEmptyAndBadCard := signCommitment(t, func(doc map[string]any) {
			doc["checkpoint"] = map[string]any{"bytes": "", "sha256": digestHex}
			doc["history_cards"].([]any)[0].(map[string]any)["sha256"] = strings.Repeat("1", 64)
		})
		d = checkCommitmentOctets(cpEmptyAndBadCard)
		assert.Equal(t, reasonStapleDigest, d.Refused)
		assert.Equal(t, "the checkpoint's bytes are empty", d.Detail)

		// (d) Missing checkpoint bytes/sha256 -> exact staple_digest text.
		cpMissing := signCommitment(t, func(doc map[string]any) {
			doc["checkpoint"] = map[string]any{}
		})
		d = checkCommitmentOctets(cpMissing)
		assert.Equal(t, reasonStapleDigest, d.Refused)
		assert.Equal(t, "the checkpoint has no text bytes and sha256", d.Detail)

		// (e) Valid history_cards entry (index 0) combined with a bad history_card (index 1):
		// both shape failure and digest failure report history card 1.
		validCardsBadSingularShape := signCommitment(t, func(doc map[string]any) {
			doc["history_card"] = map[string]any{"bytes": true, "sha256": digestHex}
		})
		d = checkCommitmentOctets(validCardsBadSingularShape)
		assert.Equal(t, reasonCommitmentForm, d.Refused)
		assert.Equal(t, "history card 1 is not an object with text members", d.Detail)

		validCardsBadSingularDigest := signCommitment(t, func(doc map[string]any) {
			doc["history_card"] = map[string]any{"bytes": "YQ==", "sha256": digestHex, "stream": "s", "derivation": "history_card/1"}
		})
		d = checkCommitmentOctets(validCardsBadSingularDigest)
		assert.Equal(t, reasonStapleDigest, d.Refused)
		assert.Equal(t, "history card 1's sha256 is not the SHA-256 of its bytes", d.Detail)
	})

	t.Run("directoryPointers", func(t *testing.T) {
		// 1. Duplicate member: last wins.
		p, f := directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"http://bad","uri":"https://good.example/c","mediaType":"application/json","digest":"` + digest + `"}]}}`))
		assert.Empty(t, f)
		assert.Equal(t, []commitmentPointer{{Carrier: "directory", URI: "https://good.example/c", Digest: digestHex}}, p)

		p, f = directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"https://good.example/c","uri":"http://bad","mediaType":"application/json","digest":"` + digest + `"}]}}`))
		assert.Empty(t, p)
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "uri is neither an https: URI nor a nostr: naddr"}}, f)

		// 2. Case-different members: exact case only.
		p, f = directoryPointers([]byte(`{"TrustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"https://good.example/c","mediaType":"application/json","digest":"` + digest + `"}]}}`))
		assert.Empty(t, p)
		assert.Empty(t, f)

		p, f = directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","URI":"https://good.example/c","uri":"https://good.example/c","mediaType":"application/json","digest":"` + digest + `"}]}}`))
		assert.Empty(t, p)
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "the entry has the member URI (a size is a count, and no other member is read)"}}, f)

		// 3. Number or null where string expected.
		_, f = directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":123,"mediaType":"application/json","digest":"` + digest + `"}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "uri is neither an https: URI nor a nostr: naddr"}}, f)

		_, f = directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"https://good.example/c","mediaType":"application/json","digest":"` + digest + `","description":null}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "description is not text"}}, f)

		_, f = directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"https://good.example/c","mediaType":null,"digest":"` + digest + `"}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "mediaType is not application/json"}}, f)

		// 4. Unknown member (including empty member name "").
		_, f = directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"https://good.example/c","mediaType":"application/json","digest":"` + digest + `","extra":true}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "the entry has the member extra (a size is a count, and no other member is read)"}}, f)

		_, f = directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"https://good.example/c","mediaType":"application/json","digest":"` + digest + `","":true}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "the entry has the member  (a size is a count, and no other member is read)"}}, f)

		// 5. Number above 2^53.
		p, f = directoryPointers([]byte(`{"x_big":9007199254740993,"trust_manifest":{"attestations":[{"type":"evidence-commitment/1","uri":"https://good.example/c","mediaType":"application/json","digest":"` + digest + `"}]}}`))
		assert.Empty(t, f)
		assert.Equal(t, []commitmentPointer{{Carrier: "directory", URI: "https://good.example/c", Digest: digestHex}}, p)

		_, f = directoryPointers([]byte(`{"trust_manifest":{"attestations":[{"type":"evidence-commitment/1","uri":"https://good.example/c","mediaType":"application/json","digest":"` + digest + `","big":9007199254740993}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "the entry has the member big (a size is a count, and no other member is read)"}}, f)

		// 5b. Number float64 cannot hold (1e309): refused by main's json.Unmarshal into any.
		p, f = directoryPointers([]byte(`{"huge":1e309,"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"https://good.example/c","mediaType":"application/json","digest":"` + digest + `"}]}}`))
		assert.Empty(t, p)
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "the record is not JSON: json: cannot unmarshal number 1e309 into Go struct field .huge of type float64"}}, f)

		// 5c. 9000-deep directory record: decoded once with linear allocation, not re-parsed at each level.
		const depth = 9000
		deepLeaf := `{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"https://deep.example/c","mediaType":"application/json","digest":"` + digest + `"}]}}`
		deepDoc := []byte(strings.Repeat(`{"a":`, depth) + deepLeaf + strings.Repeat(`}`, depth))
		deepAlloc := pinMeasureAlloc(func() {
			p, f = directoryPointers(deepDoc)
		})
		t.Logf("directoryPointers depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepDoc), deepAlloc, float64(deepAlloc)/float64(len(deepDoc)))
		assert.Empty(t, f)
		assert.Equal(t, []commitmentPointer{{Carrier: "directory", URI: "https://deep.example/c", Digest: digestHex}}, p)
		assert.Less(t, deepAlloc, 100*uint64(len(deepDoc)), "9000-deep directory record must stay under 100x input size")

		// 6. Two faults at once: exact check precedence (unknown -> mediaType -> description -> digest -> uri).
		_, f = directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"http://bad","mediaType":"text/plain","digest":"bad","extra":1}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "the entry has the member extra (a size is a count, and no other member is read)"}}, f)

		_, f = directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"http://bad","mediaType":"text/plain","description":123,"digest":"bad"}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "mediaType is not application/json"}}, f)

		_, f = directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"http://bad","mediaType":"application/json","description":123,"digest":"bad"}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "description is not text"}}, f)

		_, f = directoryPointers([]byte(`{"trustManifest":{"attestations":[{"type":"evidence-commitment/1","uri":"http://bad","mediaType":"application/json","digest":"bad"}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "directory", Check: checkDirectoryEntry, Reason: "digest is not sha256: and 64 lowercase hex"}}, f)
	})

	t.Run("a2aPointers", func(t *testing.T) {
		// 1. Duplicate members: last wins at card, extension, and params levels.
		p, f := a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"https://first.example/c","commitment_digest":"` + digest + `"}}]},"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"https://second.example/c","commitment_digest":"` + digest + `"}}]}}`))
		assert.Empty(t, f)
		assert.Equal(t, []commitmentPointer{{Carrier: "a2a", URI: "https://second.example/c", Digest: digestHex}}, p)

		p, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"https://other","uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"http://bad","commitment_uri":"https://good.example/c","commitment_digest":"` + digest + `"}}]}}`))
		assert.Empty(t, f)
		assert.Equal(t, []commitmentPointer{{Carrier: "a2a", URI: "https://good.example/c", Digest: digestHex}}, p)

		// 2. Letter-case differences: outer struct matches case-insensitively (last wins); ext & params are exact-case.
		p, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"https://lower.example/c","commitment_digest":"` + digest + `"}}]},"Capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"https://upper.example/c","commitment_digest":"` + digest + `"}}]}}`))
		assert.Empty(t, f)
		assert.Equal(t, []commitmentPointer{{Carrier: "a2a", URI: "https://upper.example/c", Digest: digestHex}}, p)

		p, f = a2aPointers([]byte(`{"Capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"https://upper.example/c","commitment_digest":"` + digest + `"}}]},"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"https://lower.example/c","commitment_digest":"` + digest + `"}}]}}`))
		assert.Empty(t, f)
		assert.Equal(t, []commitmentPointer{{Carrier: "a2a", URI: "https://lower.example/c", Digest: digestHex}}, p)

		p, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"URI":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"https://good.example/c","commitment_digest":"` + digest + `"}}]}}`))
		assert.Empty(t, p)
		assert.Empty(t, f)

		p, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"Commitment_URI":"https://good.example/c","commitment_uri":"https://good.example/c","commitment_digest":"` + digest + `"}}]}}`))
		assert.Empty(t, p)
		assert.Equal(t, []carrierFailure{{Carrier: "a2a", Check: checkA2AEntry, Reason: "params has the member Commitment_URI (exactly commitment_uri and commitment_digest)"}}, f)

		// 3. Number or null where string / bool / object expected.
		_, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":null,"params":{"commitment_uri":"https://good.example/c","commitment_digest":"` + digest + `"}}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "a2a", Check: checkA2AEntry, Reason: "required is set (a client that ignores the entry still works)"}}, f)

		_, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"description":123,"params":{"commitment_uri":"https://good.example/c","commitment_digest":"` + digest + `"}}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "a2a", Check: checkA2AEntry, Reason: "description is not text"}}, f)

		_, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":null,"commitment_digest":"` + digest + `"}}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "a2a", Check: checkA2AEntry, Reason: "commitment_uri is not an https: URI"}}, f)

		_, f = a2aPointers([]byte(`{"capabilities":{"extensions":[123]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "a2a", Check: checkA2AEntry, Reason: "the card is not JSON: json: cannot unmarshal number into .capabilities.extensions.0 of type map[string]interface {}"}}, f)

		p, f = a2aPointers([]byte(`{"capabilities":{"extensions":[null]}}`))
		assert.Empty(t, p)
		assert.Empty(t, f)

		// 4. Unknown member: allowed on extension, refused in params.
		p, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","x_extra":1,"required":false,"params":{"commitment_uri":"https://good.example/c","commitment_digest":"` + digest + `"}}]}}`))
		assert.Empty(t, f)
		assert.Equal(t, []commitmentPointer{{Carrier: "a2a", URI: "https://good.example/c", Digest: digestHex}}, p)

		_, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"https://good.example/c","commitment_digest":"` + digest + `","extra":1}}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "a2a", Check: checkA2AEntry, Reason: "params has the member extra (exactly commitment_uri and commitment_digest)"}}, f)

		// Empty member name "" in params is an unknown member.
		_, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"https://good.example/c","commitment_digest":"` + digest + `","":1}}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "a2a", Check: checkA2AEntry, Reason: "params has the member  (exactly commitment_uri and commitment_digest)"}}, f)

		// 5. Number above 2^53.
		p, f = a2aPointers([]byte(`{"x_big":9007199254740993,"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"https://good.example/c","commitment_digest":"` + digest + `"}}]}}`))
		assert.Empty(t, f)
		assert.Equal(t, []commitmentPointer{{Carrier: "a2a", URI: "https://good.example/c", Digest: digestHex}}, p)

		_, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"https://good.example/c","commitment_digest":"` + digest + `","big":9007199254740993}}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "a2a", Check: checkA2AEntry, Reason: "params has the member big (exactly commitment_uri and commitment_digest)"}}, f)

		// 6. Two faults at once: exact check precedence.
		_, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":true,"description":123,"params":{"extra":1,"commitment_uri":"http://bad","commitment_digest":"bad"}}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "a2a", Check: checkA2AEntry, Reason: "required is set (a client that ignores the entry still works)"}}, f)

		_, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"description":123,"params":{"extra":1,"commitment_uri":"http://bad","commitment_digest":"bad"}}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "a2a", Check: checkA2AEntry, Reason: "description is not text"}}, f)

		_, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aCommitmentExtension + `","required":false,"params":{"commitment_uri":"http://bad","commitment_digest":"bad"}}]}}`))
		assert.Equal(t, []carrierFailure{{Carrier: "a2a", Check: checkA2AEntry, Reason: "commitment_uri is not an https: URI"}}, f)

		p, f = a2aPointers([]byte(`{"capabilities":{"extensions":[{"uri":"` + a2aEvidenceRequestExtension + `","params":{"commitment_uri":"https://bad.example/c"}},{"uri":"` + a2aCommitmentExtension + `","required":true,"params":{"commitment_uri":"http://bad","commitment_digest":"bad"}}]}}`))
		assert.Nil(t, p)
		assert.Equal(t, []carrierFailure{
			{Carrier: "a2a", Check: checkDiscoveryObject, Reason: "the evidence-request entry carries the commitment member commitment_uri (IP §11.4.3)"},
			{Carrier: "a2a", Check: checkA2AEntry, Reason: "required is set (a client that ignores the entry still works)"},
		}, f)
	})

	t.Run("nostrPointer and relay EVENT decoding", func(t *testing.T) {
		nodeID := strings.Repeat("c", 64)
		// 1. Duplicate tag in nostrPointer.
		_, why := nostrPointer(nostrEvent{Kind: nostrAnnounceKind, Tags: [][]string{{"d", nodeID}, {"d", nodeID}, {"t", "evidence-commitment"}, {"x", digestHex}}, Content: "YWJj"})
		assert.Equal(t, "the event has not exactly one d tag holding a node id", why)

		// 2. Case-different tag name in nostrPointer ("D" instead of "d").
		_, why = nostrPointer(nostrEvent{Kind: nostrAnnounceKind, Tags: [][]string{{"D", nodeID}, {"t", "evidence-commitment"}, {"x", digestHex}}, Content: "YWJj"})
		assert.Equal(t, "the event has not exactly one d tag holding a node id", why)

		// 3. Unknown tag in nostrPointer ignored.
		p, why := nostrPointer(nostrEvent{Kind: nostrAnnounceKind, Tags: [][]string{{"d", nodeID}, {"t", "evidence-commitment"}, {"x", digestHex}, {"unknown", "val", "more"}}, Content: "YWJj"})
		assert.Empty(t, why)
		assert.Equal(t, []byte("abc"), p.Inline)

		// 4. Two faults at once in nostrPointer: exact precedence.
		_, why = nostrPointer(nostrEvent{Kind: 1, Tags: [][]string{{"d", nodeID, "extra"}}})
		assert.Equal(t, "the kind is not the announce kind", why)

		_, why = nostrPointer(nostrEvent{Kind: nostrAnnounceKind, Tags: [][]string{{"d", nodeID, "extra"}}})
		assert.Equal(t, "the d tag has members beyond its value", why)

		_, why = nostrPointer(nostrEvent{Kind: nostrAnnounceKind, Tags: [][]string{{"d", nodeID}, {"t", "evidence-commitment"}, {"x", digestHex}, {"r", "http://bad"}}, Content: ""})
		assert.Equal(t, "the r tag is more than one, or not an https: URI", why)

		// 5. Raw relay EVENT JSON frames: duplicate key, case-variant, wrong type, unknown member, >2^53.
		_ = newMemoryRelay(t)
		rawFrames := []string{
			// Duplicate kind (last wins: 34700), unknown field, >2^53 in unknown field.
			`["EVENT","capsulectl",{"id":"` + strings.Repeat("1", 64) + `","pubkey":"` + nostrPublicKey(mbKey) + `","created_at":1700000000,"kind":1,"kind":34700,"tags":[],"content":"","sig":"` + strings.Repeat("2", 128) + `","x_extra":9007199254740993}]`,
			// Case-different "Kind": 34700.
			`["EVENT","capsulectl",{"id":"` + strings.Repeat("3", 64) + `","pubkey":"` + nostrPublicKey(mbKey) + `","created_at":1700000000,"Kind":34700,"tags":[],"content":"","sig":"` + strings.Repeat("4", 128) + `"}]`,
			// Number where string expected ("content": 123) -> dropped silently by queryRelay.
			`["EVENT","capsulectl",{"id":"` + strings.Repeat("5", 64) + `","pubkey":"` + nostrPublicKey(mbKey) + `","created_at":1700000000,"kind":34700,"tags":[],"content":123,"sig":"` + strings.Repeat("6", 128) + `"}]`,
			`["EOSE","capsulectl"]`,
		}
		srv := httptest.NewServer(websocket.Handler(func(ws *websocket.Conn) {
			var req string
			_ = websocket.Message.Receive(ws, &req)
			for _, f := range rawFrames {
				_ = websocket.Message.Send(ws, f)
			}
			time.Sleep(20 * time.Millisecond)
		}))
		t.Cleanup(srv.Close)
		gotEvs, err := queryRelay("ws"+strings.TrimPrefix(srv.URL, "http"), map[string]any{"kinds": []int{nostrAnnounceKind}})
		require.NoError(t, err)
		require.Len(t, gotEvs, 2)
		assert.Equal(t, nostrAnnounceKind, gotEvs[0].Kind)
		assert.Equal(t, strings.Repeat("1", 64), gotEvs[0].ID)
		assert.Equal(t, nostrAnnounceKind, gotEvs[1].Kind)
		assert.Equal(t, strings.Repeat("3", 64), gotEvs[1].ID)
	})

	t.Run("ard-entry and mergeARDFile via publish", func(t *testing.T) {
		f := newPublishFixture(t)
		writeTmp := func(name, content string) string {
			p := filepath.Join(t.TempDir(), name)
			require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
			return p
		}

		// 1. Duplicate member in listing: last wins.
		dupGood := writeTmp("dup-good.json", `{"identifier":"bad","identifier":"urn:air:seller.example:print:badges"}`)
		out, err := f.publish(t, "--ard-entry", dupGood, "--commitment-uri", "https://seller.example/c.json")
		require.NoError(t, err, out)
		writtenARD, err := os.ReadFile(filepath.Join(f.dir, "out", "ard-entry.json"))
		require.NoError(t, err)
		assert.Contains(t, string(writtenARD), `"identifier": "urn:air:seller.example:print:badges"`)

		dupBad := writeTmp("dup-bad.json", `{"identifier":"urn:air:seller.example:print:badges","identifier":"bad"}`)
		_, err = f.publish(t, "--ard-entry", dupBad, "--commitment-uri", "https://seller.example/c.json")
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--ard-entry's identifier is urn:air:<publisher>:...: its publisher is a fully qualified domain name (ARD §4.5.1)", SafeError(err))

		// 2. Case-different member: exact case required; wrong case kept as unknown.
		caseListing := writeTmp("case.json", `{"Identifier":"urn:air:seller.example:print:badges"}`)
		_, err = f.publish(t, "--ard-entry", caseListing, "--commitment-uri", "https://seller.example/c.json")
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--ard-entry's identifier is urn:air:<publisher>:...: its publisher is a fully qualified domain name (ARD §4.5.1)", SafeError(err))

		// 3. Number or null where string expected (identifier, trustManifest.identity, trustManifest, tags).
		numIdent := writeTmp("num-id.json", `{"identifier":123}`)
		_, err = f.publish(t, "--ard-entry", numIdent, "--commitment-uri", "https://seller.example/c.json")
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--ard-entry's identifier is urn:air:<publisher>:...: its publisher is a fully qualified domain name (ARD §4.5.1)", SafeError(err))

		numTMIdent := writeTmp("num-tm-id.json", `{"identifier":"urn:air:seller.example:print:badges","trustManifest":{"identity":123}}`)
		_, err = f.publish(t, "--ard-entry", numTMIdent, "--commitment-uri", "https://seller.example/c.json")
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--ard-entry's trustManifest.identity is 123 but its publisher is seller.example: they must name the same domain (ARD §4.5.1)", SafeError(err))

		nullTMIdent := writeTmp("null-tm-id.json", `{"identifier":"urn:air:seller.example:print:badges","trustManifest":{"identity":null}}`)
		_, err = f.publish(t, "--ard-entry", nullTMIdent, "--commitment-uri", "https://seller.example/c.json")
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--ard-entry's trustManifest.identity is <nil> but its publisher is seller.example: they must name the same domain (ARD §4.5.1)", SafeError(err))

		// Non-object trustManifest & non-array tags are overwritten cleanly.
		nonObjTM := writeTmp("non-obj.json", `{"identifier":"urn:air:seller.example:print:badges","trustManifest":"bad","tags":"bad"}`)
		_, err = f.publish(t, "--ard-entry", nonObjTM, "--commitment-uri", "https://seller.example/c.json")
		require.NoError(t, err)
		builtNonObjBytes, err := os.ReadFile(filepath.Join(f.dir, "out", "ard-entry.json"))
		require.NoError(t, err)
		assert.Contains(t, string(builtNonObjBytes), "\"identity\": \"seller.example\"")
		assert.Contains(t, string(builtNonObjBytes), "\"tags\": [\n    \"evidence-request\"\n  ]")

		// 4 & 5. Unknown members & >2^53 numbers & case-different "Entries" in mergeARDFile.
		ardPath := writeTmp("ard.json", `{"Entries":[{"identifier":"urn:air:kept.example:x","big":9007199254740993}],"x-big":18446744073709551615}`)
		_, err = f.publish(t, "--yes", "--to", "ard", "--ard-file", ardPath, "--ard-entry", dupGood, "--commitment-uri", "https://seller.example/c.json")
		require.NoError(t, err)
		gotARD, err := os.ReadFile(ardPath)
		require.NoError(t, err)
		assert.Contains(t, string(gotARD), `"Entries": [`)
		assert.Contains(t, string(gotARD), `"entries": [`)
		assert.Contains(t, string(gotARD), `9007199254740993`)
		assert.Contains(t, string(gotARD), `18446744073709551615`)

		// 6. Two faults at once: bad identifier + mismatched trustManifest.identity -> identifier checked first.
		twoFaults := writeTmp("two-faults.json", `{"identifier":"bad","trustManifest":{"identity":"other.example"}}`)
		_, err = f.publish(t, "--ard-entry", twoFaults, "--commitment-uri", "https://seller.example/c.json")
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--ard-entry's identifier is urn:air:<publisher>:...: its publisher is a fully qualified domain name (ARD §4.5.1)", SafeError(err))

		// Non-object and trailing garbage in --ard-entry.
		nullEntry := writeTmp("null.json", `null`)
		_, err = f.publish(t, "--ard-entry", nullEntry, "--commitment-uri", "https://seller.example/c.json")
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--ard-entry is a JSON object: the seller's own listing entry", SafeError(err))

		trailEntry := writeTmp("trail.json", `{} trailing`)
		_, err = f.publish(t, "--ard-entry", trailEntry, "--commitment-uri", "https://seller.example/c.json")
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--ard-entry is a JSON object: the seller's own listing entry", SafeError(err))
	})

	t.Run("mergeA2ACard via publish", func(t *testing.T) {
		f := newPublishFixture(t)
		writeTmp := func(name, content string) string {
			p := filepath.Join(t.TempDir(), name)
			require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
			return p
		}

		// 1. Duplicate capabilities: last wins.
		p1 := writeTmp("dup.json", `{"capabilities":{"x":1},"capabilities":{"y":9007199254740993}}`)
		_, err := f.publish(t, "--yes", "--to", "a2a", "--a2a-card", p1, "--commitment-uri", "https://seller.example/c.json")
		require.NoError(t, err)
		b1, err := os.ReadFile(p1)
		require.NoError(t, err)
		assert.NotContains(t, string(b1), `"x": 1`)
		assert.Contains(t, string(b1), `"y": 9007199254740993`)

		// 2. Case-different "Capabilities": preserved as unknown, lowercase "capabilities" added.
		p2 := writeTmp("case.json", `{"Capabilities":{"keep":true}}`)
		_, err = f.publish(t, "--yes", "--to", "a2a", "--a2a-card", p2, "--commitment-uri", "https://seller.example/c.json")
		require.NoError(t, err)
		b2, err := os.ReadFile(p2)
		require.NoError(t, err)
		assert.Contains(t, string(b2), `"Capabilities":`)
		assert.Contains(t, string(b2), `"capabilities":`)

		// 3. Non-object capabilities (number/null) replaced cleanly; >2^53 preserved.
		p3 := writeTmp("num.json", `{"capabilities":123,"extra":9007199254740993}`)
		_, err = f.publish(t, "--yes", "--to", "a2a", "--a2a-card", p3, "--commitment-uri", "https://seller.example/c.json")
		require.NoError(t, err)
		b3, err := os.ReadFile(p3)
		require.NoError(t, err)
		assert.Contains(t, string(b3), `"extra": 9007199254740993`)
		assert.Contains(t, string(b3), a2aCommitmentExtension)

		// 6. Two faults at once (discovery_object violation + trailing garbage -> object decode fails first).
		orig := `{"capabilities":{"extensions":[{"uri":"` + a2aEvidenceRequestExtension + `","params":{"issued_at":"x"}}]}} garbage`
		p4 := writeTmp("bad.json", orig)
		_, err = f.publish(t, "--yes", "--to", "a2a", "--a2a-card", p4, "--commitment-uri", "https://seller.example/c.json")
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, p4+" is not a JSON object", SafeError(err))
		b4, _ := os.ReadFile(p4)
		assert.Equal(t, orig, string(b4))
	})

	t.Run("stapledReply", func(t *testing.T) {
		// 1. Duplicate derivation: last wins.
		oct, deriv, err := stapledReply([]byte(`{"derivation":"bad","derivation":"history_card/1","staple":{"request":{},"reply":{"a":1}}}`))
		require.NoError(t, err)
		assert.Equal(t, "history_card/1", deriv)
		assert.Equal(t, `{"a":1}`, string(oct))

		// 2. Case-different members: encoding/json struct matching, later wins.
		_, _, err = stapledReply([]byte(`{"derivation":"history_card/1","Derivation":"bad","staple":{"request":{},"reply":{"a":1}}}`))
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--staple holds a bad staple; a commitment staples history_card/1 or history_card/2", SafeError(err))

		// 3. Number or null where string/object expected.
		_, _, err = stapledReply([]byte(`{"derivation":123,"staple":{"request":{},"reply":{"a":1}}}`))
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--staple is a printed staple, {derivation, staple: {request, reply}}, of a history_card/1 or history_card/2", SafeError(err))

		// 4 & 5. Unknown member + >2^53 preserved in reply.
		oct, deriv, err = stapledReply([]byte(`{"derivation":"history_card/2","x_unknown":9007199254740993,"staple":{"request":{},"reply":{"big":9007199254740993}}}`))
		require.NoError(t, err)
		assert.Equal(t, "history_card/2", deriv)
		assert.Equal(t, `{"big":9007199254740993}`, string(oct))

		// 6. Two faults at once: bad derivation + non-JSON string reply -> derivation checked first.
		_, _, err = stapledReply([]byte(`{"derivation":"standard","staple":{"request":{},"reply":"not-json"}}`))
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "--staple holds a standard staple; a commitment staples history_card/1 or history_card/2", SafeError(err))
	})

	t.Run("checkpointDigestFailure", func(t *testing.T) {
		assert.Equal(t, "the checkpoint has no text bytes and sha256", checkpointDigestFailure(map[string]any{}))
		assert.Equal(t, "the checkpoint has no text bytes and sha256", checkpointDigestFailure(map[string]any{"Checkpoint": map[string]any{"bytes": "YQ==", "sha256": sha([]byte("a"))}}))
		assert.Equal(t, "the checkpoint has no text bytes and sha256", checkpointDigestFailure(map[string]any{"checkpoint": map[string]any{"bytes": 123, "sha256": sha([]byte("a"))}}))
		assert.Equal(t, "the checkpoint has no text bytes and sha256", checkpointDigestFailure(map[string]any{"checkpoint": map[string]any{"bytes": "YQ==", "sha256": nil}}))
		assert.Equal(t, "the checkpoint's bytes are empty", checkpointDigestFailure(map[string]any{"checkpoint": map[string]any{"bytes": "", "sha256": sha(nil)}}))
		assert.Equal(t, "checkpoint's sha256 is not the SHA-256 of its bytes", checkpointDigestFailure(map[string]any{"checkpoint": map[string]any{"bytes": "!!!", "sha256": sha(nil)}}))
		assert.Equal(t, "checkpoint's sha256 is not the SHA-256 of its bytes", checkpointDigestFailure(map[string]any{"checkpoint": map[string]any{"bytes": "YQ==", "sha256": digestHex}}))
		assert.Equal(t, "", checkpointDigestFailure(map[string]any{"checkpoint": map[string]any{"bytes": "YQ==", "sha256": sha([]byte("a"))}}))
	})

	// Suppress unused import if schnorr only used indirectly.
	_ = schnorr.SerializePubKey
}

func BenchmarkCommitmentPublish(b *testing.B) {
	seed, mbKey, pubHex := pinDeterministicKeys(b)
	stapleJSON := pinStapleJSON(b, seed, pubHex)
	now := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	listingRaw := []byte(`{"identifier":"urn:air:seller.example:print:badges","displayName":"Seller","type":"application/json","url":"https://seller.example/badges","x-offer":{"z":1,"a":2},"x-big":18446744073709551615}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var ardCheck map[string]any
		if err := decodeObject(listingRaw, &ardCheck); err != nil {
			b.Fatal(err)
		}
		_, err := buildPublishPlan(publishInput{
			Staple:           stapleJSON,
			Seed:             seed,
			Community:        "acme-loop",
			Bindings:         []string{"acme/respond"},
			Subjects:         []string{"checkpoints"},
			PredicateClasses: []string{"performed:counterparty_half"},
			HumanGated:       true,
			AnswersWithin:    "PT24H",
			ShareDealHalf:    "counterparty",
			MailboxKey:       mbKey,
			Relays:           []string{"wss://relay.example"},
			Now:              now,
			CommitmentURI:    "https://seller.example/c.json",
			ARDEntry:         listingRaw,
			WantA2A:          true,
			WantAnnounce:     true,
		})
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCommitmentFind(b *testing.B) {
	octets, err := os.ReadFile(filepath.Join("testdata", "goose-commitment-v1", "commitment.json"))
	if err != nil {
		b.Fatal(err)
	}
	dir := b.TempDir()
	path := filepath.Join(dir, "goose.json")
	if err := os.WriteFile(path, octets, 0o600); err != nil {
		b.Fatal(err)
	}
	in := findInput{
		Files:   []string{path},
		NodeKey: gooseNodeKey,
		Offline: true,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := runFind(b.Context(), in)
		if err != nil || rep.Verdict != verdictVerified {
			b.Fatalf("unexpected find result: verdict=%s err=%v", rep.Verdict, err)
		}
	}
}
