// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/ucp"
)

// The two answers of verify ucp-checkout that are not "valid". Each keeps its
// own exit code (ExitCode), apart from a usage error and a failure to run.
var (
	errCheckoutNotValid  = error(noRule{error: fmt.Errorf("checkout not valid: %w", ErrRefused)})
	errCheckoutUncertain = fmt.Errorf("could not tell whether the checkout is valid: %w", ErrPartial)
)

// ucpNow is the time a checkout is judged at. Tests replace it.
var ucpNow = time.Now

func verifyUCPCheckoutCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ucp-checkout",
		Short: "Check a UCP checkout and its records before payment, offline: valid (exit 0), not valid (9) or could not tell (10)",
		Long: "Checks a UCP checkout that is waiting for payment against the seller's business profile and the records you already fetched. It reads only the files you give and needs no capsulectl profile or store.\n\n" +
			"Exit 0: valid, every check the checkout needs passed. Exit 9: not valid, a check failed or the checkout expired. Exit 10: could not tell, something needed is missing or was not checked. Exit 2: an input the command cannot read.\n\n" +
			"Valid does not say that the seller is honest or will deliver.",
		Example: "  capsulectl verify ucp-checkout --checkout checkout.json --seller https://shop.example \\\n    --seller-profile profile.json --seller-profile-origin https://shop.example \\\n    --records records.json --terms-files terms.json",
		Args:    NoArgs,
		RunE:    verifyUCPCheckout,
	}
	f := cmd.Flags()
	f.String("checkout", "", "The checkout JSON, as the seller sent it")
	f.String("seller", "", "The origin (https://host[:port]) of the seller you mean to pay")
	f.String("seller-profile", "", "The seller's business profile (its /.well-known/ucp document), as you retained it")
	f.String("seller-profile-origin", "", "The origin that profile was served from")
	f.String("records", "", "A JSON object {uri: capsule} of the records you fetched for the checkout's references")
	f.String("terms-files", "", "A JSON object {document_uri: terms file} of the terms files you fetched")
	return cmd
}

func verifyUCPCheckout(c *cobra.Command, _ []string) error {
	flag := func(name string) string { v, _ := c.Flags().GetString(name); return v }
	for _, name := range []string{"checkout", "seller", "seller-profile", "seller-profile-origin", "records", "terms-files"} {
		if flag(name) == "" {
			return InputError("--" + name + " is required")
		}
	}
	checkout, err := ReadInput(flag("checkout"))
	if err != nil {
		return err
	}
	// A JSON object, held as written so the adapter reads its octets.
	object := func(name string) (json.RawMessage, error) {
		raw, err := ReadInput(flag(name))
		if err != nil {
			return nil, err
		}
		var members map[string]json.RawMessage
		if json.Unmarshal(raw, &members) != nil || members == nil {
			return nil, InputError("--" + name + " " + flag(name) + " is not a JSON object")
		}
		return raw, nil
	}
	policy := adapter.TrustPolicy{
		Now:      ucpNow().UTC(),
		Pins:     map[string]string{ucp.PinKeysOrigin: flag("seller"), ucp.PinProfileOrigin: flag("seller-profile-origin")},
		KeySets:  map[string]json.RawMessage{},
		Recorded: map[string]json.RawMessage{},
	}
	profile, err := object("seller-profile")
	if err != nil {
		return err
	}
	policy.KeySets[ucp.KeyProfile] = profile
	if policy.Recorded[ucp.RecordedCapsules], err = object("records"); err != nil {
		return err
	}
	if policy.Recorded[ucp.RecordedTermsFiles], err = object("terms-files"); err != nil {
		return err
	}
	judgement := ucp.Judge(checkout, policy)
	if err := Output(c, judgement); err != nil {
		return err
	}
	switch judgement.Verdict {
	case ucp.Valid:
		return nil
	case ucp.NotValid:
		return errCheckoutNotValid
	}
	return errCheckoutUncertain
}
