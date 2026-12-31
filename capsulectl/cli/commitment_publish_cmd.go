// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// publishReport is what `commitment publish` prints.
type publishReport struct {
	NodeID string `json:"node_id"`
	KeyID  string `json:"key_id"`
	Stream string `json:"stream"`
	// Digest is the SHA-256 of the commitment octets as written, the digest
	// every carrier entry names.
	Digest string `json:"commitment_digest"`
	// Written are the draft files, always written under --out.
	Written []string `json:"written"`
	// Submitted is empty for a draft: nothing leaves the machine without the
	// seller's yes.
	Submitted publishSubmitted `json:"submitted"`
	Draft     bool             `json:"draft"`
}

// publishSubmitted is what each carrier the seller named was given, its
// members in name order.
type publishSubmitted struct {
	// A2A and ARD are the file written for that carrier.
	A2A   string           `json:"a2a,omitempty"`
	ARD   string           `json:"ard,omitempty"`
	Nostr *nostrSubmission `json:"nostr,omitempty"`
}

// nostrSubmission is the announce event and which relays took it.
type nostrSubmission struct {
	EventID string            `json:"event_id"`
	Failed  map[string]string `json:"failed"`
	Took    []string          `json:"took"`
}

var publishCarriers = []string{"ard", "a2a", "nostr"}

func commitmentPublishCommand() *cobra.Command {
	var flags publishInput
	var staplePath, out, ardFile, a2aFile, ardEntryPath, mailboxPath string
	var yes bool
	cmd := &cobra.Command{Use: "publish", Short: "Sign an evidence commitment under the profile's key with its history card (history_card/1 or history_card/2) stapled, and, after the seller's yes, hand it to the carriers the seller names", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		f := c.Flags()
		in := flags
		in.Now = time.Now().UTC()
		to, _ := f.GetStringSlice("to")
		in.Bindings, _ = f.GetStringSlice("binding")
		in.Subjects, _ = f.GetStringSlice("subject")
		in.Derivs, _ = f.GetStringSlice("derivation")
		// Only a flag left out takes the card's derivation; a given empty list is refused.
		if f.Changed("derivation") && len(in.Derivs) == 0 {
			return InputError("--derivation is empty: name the derivations the node answers, or leave it out")
		}
		in.PredicateClasses, _ = f.GetStringSlice("predicate-class")
		in.Relays, _ = f.GetStringArray("nostr-relay")

		// The seller's yes comes first: a carrier named without it is refused
		// before a key is read or a file written.
		for _, carrier := range to {
			if !slices.Contains(publishCarriers, carrier) {
				return InputError("--to names ard, a2a or nostr")
			}
		}
		switch {
		case len(to) > 0 && !yes:
			return InputError("--to submits the commitment to the carriers it names, and only the seller's yes lets it: add --yes once the seller has agreed, or leave --to out for a draft")
		case yes && len(to) == 0:
			return InputError("--yes says the seller agreed to submit; name the carriers with --to ard, a2a or nostr")
		case out == "":
			return InputError("--out is required: the directory the draft is written to")
		case slices.Contains(to, "ard") && (ardFile == "" || ardEntryPath == "" || in.CommitmentURI == ""):
			return InputError("--to ard needs --ard-file (the seller's own ard.json), --ard-entry (the seller's listing) and --commitment-uri")
		case slices.Contains(to, "a2a") && (a2aFile == "" || in.CommitmentURI == ""):
			return InputError("--to a2a needs --a2a-card (the card file to add the extension to) and --commitment-uri")
		case slices.Contains(to, "nostr") && mailboxPath == "":
			return InputError("--to nostr needs --mailbox-key and --nostr-relay: the announce event is signed by the mailbox key and goes to its relays")
		case in.CommitmentURI != "" && !strings.HasPrefix(in.CommitmentURI, "https://"):
			return InputError("--commitment-uri is an https: URI")
		case in.AnnounceURIOnly && in.CommitmentURI == "":
			return InputError("--nostr-uri-only needs --commitment-uri: the event then points to the octets")
		}

		p, err := selectedProfile(c)
		if err != nil {
			return err
		}
		if p.Signing == (Secret{}) {
			return InputError("profile " + p.Name + " has no signing key: a commitment is signed by the profile's own key")
		}
		if in.Seed, err = PrivateKey(p.Signing); err != nil {
			return err
		}
		if in.CheckpointKey == "" && p.Checkpoint.Signing != (Secret{}) {
			ck, err := PrivateKey(p.Checkpoint.Signing)
			if err != nil {
				return err
			}
			cpPub, ok := ck.Public().(ed25519.PublicKey)
			if !ok {
				return InputError("the checkpoint signing key is not an Ed25519 key")
			}
			in.CheckpointKey = hex.EncodeToString(cpPub)
		}
		switch {
		case staplePath != "":
			if in.Staple, err = ReadInput(staplePath); err != nil {
				return err
			}
		case p.LogOwner() != LogStore:
			return InputError("--staple is required: the History card to staple (a --log store profile makes its own)")
		default:
			if in.Card, err = ownHistoryCard(c.Context(), p); err != nil {
				return err
			}
		}
		if mailboxPath != "" {
			if in.MailboxKey, err = readNostrKey(mailboxPath); err != nil {
				return err
			}
		}
		if ardEntryPath != "" {
			raw, err := ReadInput(ardEntryPath)
			if err != nil {
				return err
			}
			var check map[string]any
			if err := decodeObject(raw, &check); err != nil {
				return InputError("--ard-entry is a JSON object: the seller's own listing entry")
			}
			in.ARDEntry = raw
			if in.CommitmentURI == "" {
				return InputError("--ard-entry needs --commitment-uri: the entry points to where the commitment is served")
			}
		}
		in.WantA2A = in.CommitmentURI != ""
		in.WantAnnounce = in.MailboxKey != nil
		plan, err := buildPublishPlan(in)
		if err != nil {
			return err
		}
		rep := publishReport{NodeID: plan.NodeID, KeyID: plan.KeyID, Stream: plan.Stream, Digest: plan.Digest, Draft: len(to) == 0}
		files := map[string][]byte{plan.NodeID + ".json": plan.Commitment, filepath.Join("policies", plan.NodeID+".json"): plan.Policy}
		for name, doc := range map[string]json.RawMessage{"ard-entry.json": plan.ARDEntry, "a2a-extension.json": plan.A2AEntry} {
			if len(doc) > 0 {
				files[name] = doc
			}
		}
		if plan.Announce != nil {
			if files["nostr-announce.json"], err = json.MarshalIndent(plan.Announce, "", "  "); err != nil {
				return err
			}
		}
		for _, name := range slices.Sorted(maps.Keys(files)) {
			path := filepath.Join(out, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(path, files[name], 0o644); err != nil {
				return err
			}
			rep.Written = append(rep.Written, path)
		}
		var partial bool
		for _, carrier := range to {
			switch carrier {
			case "ard":
				if err := mergeARDFile(ardFile, plan.ARDEntry); err != nil {
					return err
				}
				rep.Submitted.ARD = ardFile
			case "a2a":
				if err := mergeA2ACard(a2aFile, plan.A2AEntry); err != nil {
					return err
				}
				rep.Submitted.A2A = a2aFile
			case "nostr":
				var took []string
				var failed map[string]string
				if err := withPrivateNetwork(c, func() error {
					took, failed = publishAll(in.Relays, *plan.Announce)
					return nil
				}); err != nil {
					return err
				}
				rep.Submitted.Nostr = &nostrSubmission{EventID: plan.Announce.ID, Took: took, Failed: failed}
				if len(took) == 0 {
					_ = Output(c, rep)
					return Hint(ErrInput, "no relay took the announce event")
				}
				partial = partial || len(failed) > 0
			}
		}
		if err := Output(c, rep); err != nil {
			return err
		}
		if partial {
			return ErrPartial
		}
		return nil
	}}
	f := cmd.Flags()
	f.StringVar(&staplePath, "staple", "", "The history card to staple: a printed staple, {derivation, staple: {request, reply}}, of a history_card/1 or history_card/2 (a file, or - for stdin), signed by this profile's signing key. Left out on a --log store profile, which makes its own history_card/2")
	f.StringVar(&out, "out", "", "The directory the draft is written to: <node-id>.json (the commitment, exactly the octets every digest covers), policies/<node-id>.json, and the carrier entries")
	f.StringVar(&flags.Community, "community", "", "The card's community, a lowercase token")
	f.StringVar(&flags.NodeID, "node-id", "", "The node's id, 64 lowercase hex (default: the signing key)")
	f.StringVar(&flags.Endpoint, "endpoint", "", "ask.endpoint, how the node is asked (default: book:<the card's stream>)")
	f.StringSlice("binding", nil, "ask.bindings: the bindings the node answers on, such as acme/respond (required; repeat for each)")
	f.StringSlice("subject", []string{"checkpoints"}, "answers.subjects the node answers (repeat for each)")
	f.StringSlice("derivation", nil, "answers.derivations the node answers (repeat for each); must include the stapled card's derivation. Left out: the stapled card's derivation, or history_card/2 on a card the profile makes itself")
	f.StringSlice("predicate-class", []string{"performed:counterparty_half"}, "lcap.predicate_classes, <class>:<name> (repeat for each)")
	f.BoolVar(&flags.HumanGated, "human-gated", true, "Whether a person approves each answer")
	f.StringVar(&flags.AnswersWithin, "answers-within", "PT24H", "How long an asker should wait, an ISO 8601 duration: not shorter than the node's poll interval")
	f.StringVar(&flags.ShareDealHalf, "share-deal-half", "counterparty", "Who the signed disclosure pack gives the deal half to: counterparty, or empty to share it with no one")
	f.StringVar(&flags.CheckpointKey, "checkpoint-key", "", "The key the card's checkpoints are signed by, 64 lowercase hex (default: read from the card; the profile's checkpoint.signing is checked against it when you give one)")
	f.StringVar(&mailboxPath, "mailbox-key", "", "A file holding the node's Nostr mailbox secret (`mailbox key new`, mode 600): it names ask.nostr.mailbox_key and signs the announce event")
	f.StringArray("nostr-relay", nil, "A relay (wss:) the node reads its mailbox on and announces to (repeat for each); with --mailbox-key it becomes ask.nostr")
	f.StringVar(&flags.CommitmentURI, "commitment-uri", "", "Where you serve the commitment octets (https:): the URI the carrier entries name; serve the file under --out as it is")
	f.StringVar(&ardEntryPath, "ard-entry", "", "Your own listing entry for your ARD file (a JSON object with identifier urn:air:<publisher>:..., displayName, type, url): the verb adds trustManifest.identity (the publisher) and the commitment pointer, and leaves the rest as it is")
	f.StringSlice("to", nil, "Submit to these carriers (ard, a2a, nostr); needs --yes: ard merges the entry into --ard-file, a2a adds the extension to --a2a-card, nostr publishes the announce event to the --nostr-relay relays")
	f.BoolVar(&yes, "yes", false, "The seller's yes to submit: nothing is merged or sent without it, and a draft needs none")
	f.StringVar(&ardFile, "ard-file", "", "With --to ard: the seller's own /.well-known/ard.json, created if absent")
	f.StringVar(&a2aFile, "a2a-card", "", "With --to a2a: the seller's A2A Agent Card file")
	f.BoolVar(&flags.AnnounceURIOnly, "nostr-uri-only", false, "Leave the octets out of the announce event and name --commitment-uri alone, for a commitment too large for a relay")
	f.Bool("allow-private-network", false, "Reach loopback, private and link-local relays")
	f.StringArray("relay-map", nil, relayMapHelp)
	return cmd
}
