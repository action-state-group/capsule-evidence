// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/fxamacker/cbor/v2"
)

// olderProfiles are the interop profile revisions evidence-interop/3
// supersedes. An exchange made under one cannot be checked here.
var olderProfiles = []string{"evidence-interop/0", "evidence-interop/1", "evidence-interop/2"}

// olderProfileIn is the superseded profile a History, a stapled card or a
// commitment was made under, or "". A file that also holds a message of
// another profile is not an older one: its mismatch is a failed check. A
// commitment carries no request, so its history_card/1 cards are checked
// whatever the profile and are not counted; the checkpoints of an older
// history_card/2 cannot be read, so one of them makes the commitment an older
// one, whatever its other cards are.
func olderProfileIn(raw []byte) string {
	type exchange struct {
		Request carried `json:"request"`
		Reply   carried `json:"reply"`
	}
	type card struct {
		Bytes string `json:"bytes"`
	}
	// Read one by one: a member of another form leaves the others readable.
	var one exchange
	var many struct {
		Exchanges []exchange `json:"exchanges"`
	}
	var staples struct {
		HistoryCards []card `json:"history_cards"`
		HistoryCard  *card  `json:"history_card"`
	}
	_ = json.Unmarshal(raw, &one)
	_ = json.Unmarshal(raw, &many)
	_ = json.Unmarshal(raw, &staples)

	var profiles []string
	stapledUnder := ""
	add := func(m evidencerequest.Message, stapled bool) {
		var named struct {
			Profile    string `json:"profile" cbor:"profile"`
			Derivation string `json:"derivation" cbor:"derivation"`
		}
		if m.MediaType == evidencerequest.MediaTypeCBOR {
			_ = cbor.Unmarshal(m.Octets, &named)
		} else {
			_ = json.Unmarshal(m.Octets, &named)
		}
		switch {
		case !stapled && named.Profile != "":
			profiles = append(profiles, named.Profile)
		case stapled && named.Derivation == stapleCard2 && stapledUnder == "" && slices.Contains(olderProfiles, named.Profile):
			stapledUnder = named.Profile
		}
	}
	for _, x := range append(many.Exchanges, one) {
		for _, side := range []carried{x.Request, x.Reply} {
			if m, err := side.message(); err == nil {
				add(m, false)
			}
		}
	}
	if staples.HistoryCard != nil {
		staples.HistoryCards = append(staples.HistoryCards, *staples.HistoryCard)
	}
	for _, c := range staples.HistoryCards {
		if octets, err := base64.StdEncoding.DecodeString(c.Bytes); err == nil {
			add(evidencerequest.Message{Octets: octets, MediaType: evidencerequest.MediaTypeJSON}, true)
		}
	}
	if stapledUnder != "" {
		return stapledUnder
	}
	if len(profiles) == 0 || slices.ContainsFunc(profiles, func(p string) bool { return !slices.Contains(olderProfiles, p) }) {
		return ""
	}
	return profiles[0]
}

// lastOlderReader is the last release that checks an answer made under one of
// olderProfiles.
const lastOlderReader = "capsulectl v0.1.27"

// olderProfileText says why nothing in an answer made under older was checked,
// and which release still checks it.
func olderProfileText(older string) string {
	return "made under " + older + ", an older version this capsulectl cannot check; it reads " + evidencerequest.ProfileID + ". " + lastOlderReader + " reads the older one. Nothing in it was checked"
}

// ErrOlderProfile is the ErrInput of a History, a stapled card or a commitment
// made under a superseded profile. A plugin that rewords ErrInput keeps this
// one's message: the file is a History, only of an older version.
var ErrOlderProfile = fmt.Errorf("%w: made under an older profile", ErrInput)

func errOlderProfile(older string) error {
	return Hint(ErrOlderProfile, "--history was "+olderProfileText(older)+". Ask the agent for a new one")
}
