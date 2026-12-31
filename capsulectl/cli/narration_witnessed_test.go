// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The first line says when a witness check a reader reported on an extension
// failed, though the verdict stands (#1648).
func TestVerifyLineSaysAFailedWitnessCheck(t *testing.T) {
	const failed = `{"kind":"x-deal-v1","status":"pass","witnessed":{"status":"failed","reason":"a witness receipt does not verify under the witness directory"}}`
	const note = " But the witness's proof for it doesn't check, so only its signer vouches for when it was recorded."
	say := func(report string) string {
		var result map[string]any
		require.NoError(t, json.Unmarshal([]byte(report), &result))
		return VerifyNarration(&cobra.Command{}, result, nil).Say
	}
	plain := say(`{"verdict":"VALID","extensions":[{"kind":"x-deal-v1","status":"pass"}]}`)
	assert.NotContains(t, plain, note)
	assert.Equal(t, plain+note, say(`{"verdict":"VALID","extensions":[`+failed+`]}`))
	member := `{"verdict":"VALID","extensions":[{"kind":"composed/v1","status":"pass","composed":{"members":[{"bundle":{"extensions":[` + failed + `]}}]}}]}`
	assert.Equal(t, plain+note, say(member), "a composed member's")
	for _, status := range []string{"verified", "withheld"} {
		assert.Equal(t, plain, say(`{"verdict":"VALID","extensions":[{"kind":"x-deal-v1","status":"pass","witnessed":{"status":"`+status+`"}}]}`), status)
	}
}

// A pinned pack made before the line keeps its own words; only this sentence
// comes from the built-in pack.
func TestAnOlderWordingPackStillSaysAFailedWitnessCheck(t *testing.T) {
	bundle := producedBundle(t, nil)
	p := ownedProfile(t, "jsonl", "cll")
	entries := maps.Clone(BuiltinWording().Entries)
	delete(entries, "say.verify.witness_failed")
	entries["say.verify.unchanged"] = "Our words."
	raw, err := json.Marshal(map[string]any{"wording_pack_version": "aac.wording-pack/v0", "id": "org.example.own.wording/v0", "locale": "en", "entries": entries})
	require.NoError(t, err)
	pack := filepath.Join(t.TempDir(), "own.json")
	require.NoError(t, os.WriteFile(pack, raw, 0o600))
	_, err = invoke(t, "", "profile", "update", "--profile", p.Name, "--wording", pack)
	require.NoError(t, err)
	out, err := invoke(t, "", "verify", "--bundle", bundle, "--profile", p.Name)
	require.NoError(t, err, out)
	say := decodeResult(t, out)["say"]
	assert.Equal(t, "Our words.", say)
	c, _, err := NewCommand().Find([]string{"verify"})
	require.NoError(t, err)
	require.NoError(t, c.ParseFlags([]string{"--profile", p.Name}))
	result := map[string]any{"verdict": "VALID", "extensions": []any{map[string]any{"witnessed": map[string]any{"status": "failed"}}}}
	assert.Equal(t, "Our words. But the witness's proof for it doesn't check, so only its signer vouches for when it was recorded.", VerifyNarration(c, result, nil).Say)
}
