package cli

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/inferencehistory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The vector files are byte copies of agent-action-capsule vectors: /0 and
// Outcome at df8a31f7 (go/v0.20.0), /1 and /2 at go/v0.27.0.
const (
	inferenceVectorsSHA  = "e79ad9030399aafc67e547650b1a8ef8f65365961ed9b5195a85be4681da8db9"
	inference1VectorsSHA = "d52aff389c5320571a5e434835115a58b65f4a346fd12ea3a8f048d600424742"
	inference2VectorsSHA = "61058875200dd7a090d775f96122f7717d4e1e85b220159bee39960d56a13de0"
	// verdictVectorsSHA is the /0 verdict counts set, at go/v0.27.0.
	verdictVectorsSHA = "102609bec7c5a1fc496d4dde63bdd0ca64994175b6321e156e0f568ed038554b"
	outcomeVectorsSHA = "780e3ad5ca167ea443a888b352eb6330be56764121afacba97716200a4e87fb4"
)

type serviceOut struct {
	Kind       string            `json:"kind"`
	Verdict    string            `json:"verdict"`
	Reason     string            `json:"reason"`
	Properties map[string]string `json:"history_properties"`
	Findings   []string          `json:"findings"`
	Envelope   map[string]string `json:"envelope_properties"`
	Detail     struct {
		Witness struct {
			ReceiptsCounted int `json:"receipts_counted"`
		} `json:"witness"`
	} `json:"detail"`
}

func runService(t *testing.T, file any, args ...string) serviceOut {
	t.Helper()
	data, err := json.Marshal(file)
	require.NoError(t, err)
	out, _ := invoke(t, "", append([]string{"verify", "--history", writeHistory(t, data)}, args...)...)
	var got serviceOut
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)
	return got
}

type inferenceCase struct {
	ID   string `json:"id"`
	Pins struct {
		TrustPolicy struct {
			ResponderKeys []string `json:"responder_keys"`
		} `json:"trust_policy"`
		ServiceHistory struct {
			LogKeys     []string `json:"log_keys"`
			WitnessKeys []string `json:"witness_keys"`
			PeerKeys    []string `json:"peer_keys"`
		} `json:"service_history"`
	} `json:"pins"`
	Inputs   map[string]any `json:"inputs"`
	Expected struct {
		Accepted bool              `json:"accepted"`
		Fails    []string          `json:"fails"`
		Props    map[string]string `json:"history_properties"`
	} `json:"expected"`
}

// publishesVerdictCounts reads the reply's Artifact: base64url in the carried
// JSON envelope.
func (tc inferenceCase) publishesVerdictCounts(t *testing.T) bool {
	t.Helper()
	reply, ok := tc.Inputs["reply"].(map[string]any)
	require.True(t, ok)
	text, ok := reply["octets_text"].(string)
	require.True(t, ok)
	var env struct {
		Artifact string `json:"artifact"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &env))
	if env.Artifact == "" {
		return false // a refusal carries no Artifact
	}
	octets, err := base64.RawURLEncoding.DecodeString(env.Artifact)
	require.NoError(t, err)
	var artifact map[string]any
	require.NoError(t, json.Unmarshal(octets, &artifact))
	_, ok = artifact["verdict_counts"]
	return ok
}

func (tc inferenceCase) args() []string {
	args := []string{}
	for flag, keys := range map[string][]string{"--holder-key": tc.Pins.TrustPolicy.ResponderKeys, "--log-key": tc.Pins.ServiceHistory.LogKeys,
		"--witness-key": tc.Pins.ServiceHistory.WitnessKeys, "--peer-key": tc.Pins.ServiceHistory.PeerKeys} {
		for _, k := range keys {
			args = append(args, flag, k)
		}
	}
	return args
}

func inferenceCases(t *testing.T, dir, sha string) []inferenceCase {
	t.Helper()
	var corpus struct {
		Cases []inferenceCase `json:"cases"`
	}
	raw, err := os.ReadFile(filepath.Join("testdata", dir, "vectors.json"))
	require.NoError(t, err)
	require.Equal(t, sha, sha256Hex(raw))
	require.NoError(t, json.Unmarshal(raw, &corpus))
	return corpus.Cases
}

// Every inference-service-history case of AAC's /0, /1 and /2 vectors, through
// the CLI with the case's responder and service-history pins given as flags.
func TestVerifyHistoryRunsTheInferenceServiceHistoryVectors(t *testing.T) {
	for _, set := range []struct{ id, dir, sha string }{
		{inferencehistory.Profile, "inference-service-history-v0", inferenceVectorsSHA},
		{inferencehistory.Profile1, "inference-service-history-v1", inference1VectorsSHA},
		{inferencehistory.Profile2, "inference-service-history-v2", inference2VectorsSHA},
		{inferencehistory.Profile, "inference-service-history-verdicts-v0", verdictVectorsSHA},
	} {
		ran := 0
		for _, tc := range inferenceCases(t, set.dir, set.sha) {
			// A pair of Histories (period_fixed) is not a one-file History.
			if _, single := tc.Inputs["request"]; !single {
				continue
			}
			ran++
			t.Run(set.id+"/"+tc.ID, func(t *testing.T) {
				tc.Inputs["history"] = set.id
				data, err := json.Marshal(tc.Inputs)
				require.NoError(t, err)
				out, err := invoke(t, "", append([]string{"verify", "--history", writeHistory(t, data)}, tc.args()...)...)
				var got serviceOut
				require.NoError(t, json.Unmarshal([]byte(out), &got), out)
				assert.Equal(t, set.id, got.Kind)
				// AAC does not read verdict_counts (agent-action-capsule#723), so
				// on a file that publishes it no property covering it is passed
				// and the History is not accepted, whatever the vector expects.
				unread := tc.publishesVerdictCounts(t)
				// A property AAC does fail stays FAIL, and the exit stays 1.
				failed := slices.Contains(slices.Collect(maps.Values(got.Properties)), "FAIL")
				switch {
				case unread && !failed:
					assert.Equal(t, 3, ExitCode(err))
					assert.Equal(t, "NOT_ACCEPTED", got.Verdict)
				case tc.Expected.Accepted:
					assert.NoError(t, err)
					assert.Equal(t, "ACCEPTED", got.Verdict)
				default:
					assert.Equal(t, 1, ExitCode(err))
					assert.Equal(t, "NOT_ACCEPTED", got.Verdict)
				}
				if unread {
					assert.Contains(t, got.Findings, "artifact_form, units, labels, period_alignment, period_floor: not checked for verdict_counts (agent-action-capsule#723)")
				}
				for p, want := range tc.Expected.Props {
					if unread && slices.Contains(verdictCountsProperties, p) && got.Properties[p] != "FAIL" {
						want = "NOT_CHECKED"
					}
					assert.Equal(t, want, got.Properties[p], p)
				}
			})
		}
		assert.Positive(t, ran, set.id)
	}
}

// --witness-key reaches AAC for the new revisions: receipts are counted with
// it and not without it.
func TestVerifyHistoryCountsReceiptsOnlyUnderAWitnessKey(t *testing.T) {
	for id, set := range map[string]struct{ dir, sha, served string }{
		inferencehistory.Profile1: {"inference-service-history-v1", inference1VectorsSHA, "v1-standard-served"},
		inferencehistory.Profile2: {"inference-service-history-v2", inference2VectorsSHA, "v2-standard-served"},
	} {
		t.Run(id, func(t *testing.T) {
			cases := inferenceCases(t, set.dir, set.sha)
			i := slices.IndexFunc(cases, func(c inferenceCase) bool { return c.ID == set.served })
			require.GreaterOrEqual(t, i, 0)
			tc := cases[i]
			in := maps.Clone(tc.Inputs)
			in["history"] = id
			assert.Positive(t, runService(t, in, tc.args()...).Detail.Witness.ReceiptsCounted)
			tc.Pins.ServiceHistory.WitnessKeys = nil
			assert.Zero(t, runService(t, in, tc.args()...).Detail.Witness.ReceiptsCounted)
		})
	}
}

// AAC picks the floor rule from the definition's profile, so a History naming
// another revision is refused rather than reported under a rule not applied.
func TestVerifyHistoryRefusesADefinitionOfAnotherRevision(t *testing.T) {
	ids := []string{inferencehistory.Profile, inferencehistory.Profile1, inferencehistory.Profile2}
	cases := inferenceCases(t, "inference-service-history-v2", inference2VectorsSHA)
	i := slices.IndexFunc(cases, func(c inferenceCase) bool { return c.ID == "v2-standard-served" })
	require.GreaterOrEqual(t, i, 0)
	for _, outer := range ids {
		for _, inner := range ids {
			if outer == inner {
				continue
			}
			t.Run(outer+" with "+inner, func(t *testing.T) {
				in := maps.Clone(cases[i].Inputs)
				def := maps.Clone(in["definition"].(map[string]any))
				def["profile"] = inner
				in["history"], in["definition"] = outer, def
				data, err := json.Marshal(in)
				require.NoError(t, err)
				out, err := invoke(t, "", append([]string{"verify", "--history", writeHistory(t, data)}, cases[i].args()...)...)
				require.Error(t, err)
				assert.Equal(t, 2, ExitCode(err))
				assert.ErrorContains(t, err, outer)
				assert.ErrorContains(t, err, inner)
				assert.Empty(t, out)
			})
		}
	}
}

// Every personal_history_outcome/1 case of AAC's vectors, through the CLI
// with the case's responder keys as flags and its outcome pins as the
// --outcome-policy file. The cases that need an adapter's check are skipped
// below: this verifier loads no adapter, so a native object is NOT_CHECKED.
func TestVerifyHistoryRunsThePersonalHistoryOutcomeVectors(t *testing.T) {
	var corpus struct {
		Predicates struct {
			Document json.RawMessage `json:"document"`
		} `json:"predicates"`
		Cases []struct {
			ID   string `json:"id"`
			Pins struct {
				TrustPolicy struct {
					ResponderKeys []string `json:"responder_keys"`
				} `json:"trust_policy"`
				OutcomeRoles        json.RawMessage `json:"outcome_roles"`
				OutcomeRequirements json.RawMessage `json:"outcome_requirements"`
				NativeObservations  map[string]any  `json:"native_observations"`
			} `json:"pins"`
			Inputs   map[string]json.RawMessage `json:"inputs"`
			Expected struct {
				Accepted bool              `json:"accepted"`
				Props    map[string]string `json:"history_properties"`
			} `json:"expected"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "personal-history-outcome-v0", "vectors.json"))
	require.NoError(t, err)
	require.Equal(t, outcomeVectorsSHA, sha256Hex(raw))
	require.NoError(t, json.Unmarshal(raw, &corpus))
	ran := 0
	for _, tc := range corpus.Cases {
		if len(tc.Pins.NativeObservations) > 0 {
			continue
		}
		ran++
		t.Run(tc.ID, func(t *testing.T) {
			in := map[string]any{"history": outcomeInstance}
			for k, v := range tc.Inputs {
				if k != "history" {
					in[k] = v
				}
			}
			policy, err := json.Marshal(map[string]any{"predicate_table": corpus.Predicates.Document,
				"outcome_roles": tc.Pins.OutcomeRoles, "outcome_requirements": tc.Pins.OutcomeRequirements})
			require.NoError(t, err)
			args := []string{"--outcome-policy", writeHistory(t, policy)}
			for _, k := range tc.Pins.TrustPolicy.ResponderKeys {
				args = append(args, "--holder-key", k)
			}
			got := runService(t, in, args...)
			assert.Equal(t, outcomeInstance, got.Kind)
			if tc.Expected.Accepted {
				assert.Equal(t, "ACCEPTED", got.Verdict)
			} else {
				assert.Equal(t, "NOT_ACCEPTED", got.Verdict)
			}
			for p, want := range tc.Expected.Props {
				assert.Equal(t, want, got.Properties[p], p)
			}
		})
	}
	assert.Positive(t, ran)
}

func TestVerifyHistoryServiceFlagsGoWithTheirOwnFile(t *testing.T) {
	key := "677edd9c7a6fbaa5d609dc7005ce8011d54e0314acf89ca172057bc140ede62a"
	for name, tc := range map[string]struct {
		history string
		args    []string
	}{
		"log key with an outcome file":        {outcomeInstance, []string{"--log-key", key}},
		"outcome policy with an inference":    {inferencehistory.Profile, []string{"--outcome-policy", "x.json"}},
		"a log key that is not 64 hex digits": {inferencehistory.Profile, []string{"--log-key", "abc"}},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(map[string]any{"history": tc.history})
			require.NoError(t, err)
			_, err = invoke(t, "", append([]string{"verify", "--history", writeHistory(t, data)}, tc.args...)...)
			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrHistoryNotAccepted)
		})
	}
}

// A refusal and a rejected exchange say why, and the report's members are
// snake_case (AAC's result structs have no json tags).
func TestVerifyHistoryServiceReportsWhyAndSnakeCase(t *testing.T) {
	var inference struct {
		Cases []struct {
			ID   string `json:"id"`
			Pins struct {
				TrustPolicy struct {
					ResponderKeys []string `json:"responder_keys"`
				} `json:"trust_policy"`
			} `json:"pins"`
			Inputs map[string]any `json:"inputs"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "inference-service-history-v0", "vectors.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &inference))
	run := func(t *testing.T, id string, withKey bool) map[string]any {
		for _, tc := range inference.Cases {
			if tc.ID != id {
				continue
			}
			tc.Inputs["history"] = inferencehistory.Profile
			data, err := json.Marshal(tc.Inputs)
			require.NoError(t, err)
			args := []string{"verify", "--history", writeHistory(t, data)}
			if withKey {
				for _, k := range tc.Pins.TrustPolicy.ResponderKeys {
					args = append(args, "--holder-key", k)
				}
			}
			out, _ := invoke(t, "", args...)
			var got map[string]any
			require.NoError(t, json.Unmarshal([]byte(out), &got), out)
			return got
		}
		t.Fatalf("no case %s", id)
		return nil
	}
	t.Run("a refusal", func(t *testing.T) {
		got := run(t, "refused-range-interval", true)
		assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
		assert.Contains(t, got["reason"], "not an envelope")
		assert.NotContains(t, got, "detail", "no zero-value coverage for a refusal")
	})
	t.Run("an answer from an unaccepted responder", func(t *testing.T) {
		got := run(t, "standard-served-only", false)
		assert.Equal(t, "NOT_ACCEPTED", got["verdict"])
		assert.Contains(t, got["findings"], "envelope responder_trust FAIL")
		detail, ok := got["detail"].(map[string]any)
		require.True(t, ok, got)
		assert.Regexp(t, "^[0-9a-f]{64}$", detail["definition_digest"])
		keys := func(m any) []string {
			var out []string
			for k := range m.(map[string]any) {
				out = append(out, k)
			}
			sort.Strings(out)
			return out
		}
		// The key set is pinned: an AAC field rename shows here, not silently.
		assert.Equal(t, []string{"declared_kind", "properties", "relative_to"}, keys(detail["coverage"]))
		assert.Equal(t, []string{"checkpoints", "receipts_counted", "receipts_not_counted"}, keys(detail["witness"]))
		for key := range detail["coverage"].(map[string]any) {
			assert.Equal(t, strings.ToLower(key), key, "snake_case member names")
			assert.NotContains(t, key, "A", "no Go field names")
		}
	})
}

func TestVerifyHistoryOutcomePolicyIsStrict(t *testing.T) {
	file, err := json.Marshal(map[string]any{"history": outcomeInstance, "definition": map[string]any{}})
	require.NoError(t, err)
	for name, policy := range map[string]string{
		"a misspelled member":   `{"roles":{}}`,
		"an uppercase role key": `{"outcome_roles":{"judge":["` + strings.Repeat("A", 64) + `"]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := invoke(t, "", "verify", "--history", writeHistory(t, file), "--outcome-policy", writeHistory(t, []byte(policy)))
			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrHistoryNotAccepted)
		})
	}
}

// On a file publishing verdict_counts, a FAIL AAC does report stays a FAIL
// and exit 1, in a History property or in the envelope.
func TestVerifyHistoryVerdictCountsKeepsAFail(t *testing.T) {
	cases := inferenceCases(t, "inference-service-history-verdicts-v0", verdictVectorsSHA)
	run := func(t *testing.T, id string, edit func(map[string]any)) (serviceOut, error) {
		t.Helper()
		i := slices.IndexFunc(cases, func(c inferenceCase) bool { return c.ID == id })
		require.GreaterOrEqual(t, i, 0)
		in := maps.Clone(cases[i].Inputs)
		in["history"] = inferencehistory.Profile
		if edit != nil {
			edit(in)
		}
		data, err := json.Marshal(in)
		require.NoError(t, err)
		out, err := invoke(t, "", append([]string{"verify", "--history", writeHistory(t, data)}, cases[i].args()...)...)
		var got serviceOut
		require.NoError(t, json.Unmarshal([]byte(out), &got), out)
		return got, err
	}
	t.Run("history property", func(t *testing.T) {
		got, err := run(t, "mutant-verdict-counts-undeclared", nil)
		assert.Equal(t, 1, ExitCode(err))
		assert.Equal(t, "FAIL", got.Properties["artifact_form"])
	})
	// verification_content without verification fails verification_binding
	// while AAC still accepts the exchange.
	t.Run("envelope property", func(t *testing.T) {
		got, err := run(t, "verdict-counts-held", func(in map[string]any) {
			reply := maps.Clone(in["reply"].(map[string]any))
			var env map[string]any
			require.NoError(t, json.Unmarshal([]byte(reply["octets_text"].(string)), &env))
			env["verification_content"] = []string{"AA"}
			octets, err := json.Marshal(env)
			require.NoError(t, err)
			reply["octets_text"] = string(octets)
			in["reply"] = reply
		})
		assert.Equal(t, "FAIL", got.Envelope["verification_binding"])
		assert.Equal(t, 1, ExitCode(err))
		assert.Equal(t, "NOT_ACCEPTED", got.Verdict)
	})
}

// A reader that takes no receipt refuses the receipt flags, so none is
// believed checked (capsule-cli#785). The file is refused before it is read.
func TestVerifyHistoryRefusesReceiptFlagsOnInstancesThatDoNotReadThem(t *testing.T) {
	for _, id := range []string{inferencehistory.Profile, inferencehistory.Profile1, inferencehistory.Profile2, outcomeInstance} {
		for _, flag := range []string{"--receipt", "--anchor-witness-policy"} {
			t.Run(id+" "+flag, func(t *testing.T) {
				data, err := json.Marshal(map[string]any{"history": id})
				require.NoError(t, err)
				out, err := invoke(t, "", "verify", "--history", writeHistory(t, data), flag, "no-such-file")
				assert.Equal(t, 2, ExitCode(err))
				assert.ErrorContains(t, err, flag+" goes with")
				assert.Empty(t, out)
			})
		}
	}
}
