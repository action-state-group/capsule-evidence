// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// Binding tokens a manifest may list (profile §4, §11.4.2).
const (
	BindingStream = "evidence-request/1"
	BindingHTTP   = "http"
	BindingA2A    = "a2a"
	BindingMCP    = "mcp"
)

// ManifestOptions is what the host states about how it carries the
// exchange. The book knows its own profile, drafts, subject forms,
// derivations and refusal policy; it does not know its carriers.
type ManifestOptions struct {
	// Bindings are the binding tokens the host answers this exchange over.
	Bindings []string
	// RequestURL is the URL a requester POSTs its requests to, an absolute
	// http or https URL. It is required when Bindings lists BindingHTTP
	// (profile §11.4.2). The manifest is the same for every caller, so this is
	// the address the host is reached at, never one taken from a request.
	RequestURL string
	// Retention is a URI where the responder's retention commitments can be
	// fetched, or empty. It must not be an enumerable index open to
	// unauthenticated callers (profile §11.4.3).
	Retention string
	// RecordPayload lists record_payload/1: the host opens the payload of some
	// record (RespondOptions.OpenPayloads), which the book learns only per
	// request. It says that the question can be asked, never of which record,
	// and a host with several carriages sets it alike for all (§11.4.2: one
	// manifest wherever it is served).
	RecordPayload bool
}

// Manifest returns the responder's manifest (ER §10, profile §11.4.2): a
// JSON object, in JCS, whose every value is a text string or a sorted array
// of text strings. It says what can be asked, never what exists: it carries
// no count, digest, anchor, time, principal, counterparty or history card
// (profile §11.4.3), and it is the same for every caller. The book's
// discovery index (Discover) is never part of it. With a host member
// (ResponderPolicy.Pack), the history cards listed are those the member
// answers. standard_history/1 is listed only when the book serves it and the
// disclosure policy it holds, if any, does not switch it off, and
// record_payload/1 only when the host says it opens payloads. The MCP and
// A2A carriages also apply their own SharePolicy, which a held policy
// overrides, as in Respond. A book on a log in the older format answers under
// no profile, and a manifest lists at least one (§11.4.2), so it has none:
// ErrOlderLog.
func (b *Book) Manifest(opts ManifestOptions) ([]byte, error) {
	if err := b.load(context.Background()); err != nil {
		return nil, err
	}
	standard, err := b.listsStandardHistory(SharePolicy{})
	if err != nil {
		return nil, err
	}
	return b.manifest(opts, standard)
}

// listsStandardHistory reports whether Respond, called with share, serves
// standard_history/1 now: the policy the book holds overrides share.
func (b *Book) listsStandardHistory(share SharePolicy) (bool, error) {
	if !b.hasStandardHistory() {
		return false, nil
	}
	b.mu.Lock()
	log := b.logLocked()
	b.mu.Unlock()
	held, ok, err := policyInForce(log)
	if err != nil {
		return false, err
	}
	if ok {
		share = held.overlay(share)
	}
	return share.servesStandardHistory(b.hasStandardHistory()), nil
}

// carriageManifest is the manifest a carriage that answers with share serves
// now. On a log in the older format it is ErrOlderLog: a carriage then
// advertises nothing and still carries the book's signed refusals.
func (b *Book) carriageManifest(opts ManifestOptions, share SharePolicy) ([]byte, error) {
	standard, err := b.listsStandardHistory(share)
	if err != nil {
		return nil, err
	}
	return b.manifest(opts, standard)
}

// absoluteHTTPURL is an http or https URL with a host, and no user name or
// fragment, in the characters RFC 3986 allows: url.Parse alone takes others.
// An IPvFuture host is refused: no such address exists, and url.Parse has none.
var absoluteHTTPURL = regexp.MustCompile(`^(?i:https?)://(?:\[[0-9A-Fa-f:.]+\]|(?:[A-Za-z0-9\-._~!$&'()*+,;=]|%[0-9A-Fa-f]{2})+)(?::[0-9]*)?` +
	`(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-Fa-f]{2})*)?(?:\?(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})*)?$`)

// checkRequestURL holds the manifest's request_url to profile §11.4.2.
func checkRequestURL(requestURL string, bindings []string) error {
	if requestURL == "" {
		if slices.Contains(bindings, BindingHTTP) {
			return fmt.Errorf("%w: a manifest that lists http names its request URL (RequestURL)", ErrInvalid)
		}
		return nil
	}
	if _, err := url.Parse(requestURL); err != nil || !absoluteHTTPURL.MatchString(requestURL) {
		return fmt.Errorf("%w: RequestURL is not an absolute http or https URL without a user name or fragment", ErrInvalid)
	}
	return nil
}

// manifest encodes Manifest, listing standard_history/1 when standard.
func (b *Book) manifest(opts ManifestOptions, standard bool) ([]byte, error) {
	bindings := slices.Clone(opts.Bindings)
	slices.Sort(bindings)
	bindings = slices.Compact(bindings)
	if len(bindings) == 0 {
		return nil, fmt.Errorf("%w: a manifest lists at least one binding", ErrInvalid)
	}
	for _, binding := range bindings {
		if !slices.Contains([]string{BindingStream, BindingHTTP, BindingA2A, BindingMCP}, binding) {
			return nil, fmt.Errorf("%w: %q is not a binding token", ErrInvalid, binding)
		}
	}
	if err := checkRequestURL(opts.RequestURL, bindings); err != nil {
		return nil, err
	}
	// The manifest lists the six forms of the profile it pins (-02, §11.4.2: a
	// responder MUST NOT list a token beyond its profiles'), not -03's
	// checkpoint_range, and it lists checkpoints whatever the log's size:
	// dropping it past the answer cap would make the manifest vary with the
	// log (profile §11.4.3).
	forms := make([]any, len(SubjectForms))
	for i, form := range SubjectForms {
		forms[i] = string(form)
	}
	listed := make([]any, len(bindings))
	for i, binding := range bindings {
		listed[i] = binding
	}
	policy := b.responder.RefusalPolicy
	if policy == "" {
		policy = RefusalPolicyUniform
	}
	// A registered derivation is never listed: one names its recipient.
	// standard_history/1 is a registered token, the same for everyone.
	derivations := []any{DerivationHistoryCard, DerivationHistoryCard2}
	if pack := b.responder.Pack; pack != nil {
		// Only the cards some tier of the host's member lists. This comes
		// from the member, never from what the log holds, so it is the same
		// for every caller.
		derivations = []any{}
		for _, card := range []string{DerivationHistoryCard, DerivationHistoryCard2} {
			if pack.answers(RelationshipCounterparty, card) {
				derivations = append(derivations, card)
			}
		}
	}
	if opts.RecordPayload {
		derivations = append(derivations, DerivationRecordPayload)
	}
	if standard {
		derivations = append(derivations, DerivationStandardHistory)
	}
	if older, err := b.onOlderLog(context.Background()); err != nil {
		return nil, err
	} else if older {
		return nil, ErrOlderLog
	}
	manifest := map[string]any{
		"profiles":       []any{ProfileID},
		"drafts":         []any{RequestDraft, RequestDraft01, RequestDraft02, RequestDraft03},
		"subject_forms":  forms,
		"derivations":    derivations,
		"bindings":       listed,
		"refusal_policy": policy,
	}
	if opts.RequestURL != "" {
		manifest["request_url"] = opts.RequestURL
	}
	if opts.Retention != "" {
		manifest["retention"] = opts.Retention
	}
	return evidencerequest.EncodeJCS(manifest)
}
