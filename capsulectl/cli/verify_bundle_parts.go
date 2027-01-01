// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// `verify --bundle` answers for the whole file (actionstate#4118): a file whose
// parts the core does not read is handed to the plugin that checks them, and a
// part no one checked is never read as a pass.

// dealPlugin is the plugin that checks a deal file.
const dealPlugin = "deal"

// carriedSuffix ends the kind of an extension holding the contents a file
// carries, keyed by digest.
const carriedSuffix = "/payloads"

func carriesContents(kind string) bool { return strings.HasSuffix(kind, carriedSuffix) }

// checkedInPartExit is the exit code of a file checked in part.
const checkedInPartExit = 11

// partPlugins maps each extension kind a plugin checks to that plugin. The file
// never chooses the program: a kind not listed here has none.
var partPlugins = map[string]string{
	dealExtension:                 dealPlugin,
	"x-deal-v0":                   dealPlugin,
	"x-deal-report/v0":            dealPlugin,
	"x-deal-v1-counterparty-half": dealPlugin,
	"x-deal-sale/v0":              dealPlugin,
	"x-deal-seller/v0":            dealPlugin,
	"x-history-selection/v0":      dealPlugin,
	"x-cadence-witness/v0":        dealPlugin,
	// A History card's block, and the receipt for its checkpoint beside it.
	"x-standard-history/v0":                dealPlugin,
	"x-standard-history-anchor-witness/v0": dealPlugin,
}

// subjectSuffix ends the kind of an extension saying what a file holds about a
// subject.
const subjectSuffix = "/subject"

// plainParts is what a person is told a part is, when its kind alone says
// nothing to them.
var plainParts = map[string]string{"contract-report/v1": "the figures in this report"}

// named is each of kinds as the line names it.
func named(kinds []string) []string {
	names := slices.Clone(kinds)
	for i, kind := range kinds {
		plain := plainParts[kind]
		if strings.HasSuffix(kind, subjectSuffix) {
			plain = "that this file holds every record about its subject"
		}
		if plain != "" {
			names[i] = plain + " (" + kind + ")"
		}
	}
	return names
}

// deliveringRelease is the first release of a plugin that says what it checked.
var deliveringRelease = map[string]string{dealPlugin: "actionstate 0.54.0"}

// coreKinds are the kinds the core reads itself in every bundle: the keys it
// verifies with and the witness of the parent log.
var coreKinds = map[string]bool{aacbundle.RecordKeysKind: true, aacbundle.ParentLogWitnessKind: true}

// coreChecked are the kinds of the bundle raw that the core reads itself: the
// keys it verifies with or that only name a key, a subject statement it could
// evaluate, and the carried contents when each one matches its digest and is
// named by what report, the bundle's verify report, holds as signed. short says
// a subject statement does not agree with the records the file carries.
func coreChecked(raw []byte, report partReport) (core map[string]bool, short bool) {
	core = maps.Clone(coreKinds)
	var bundle carryingBundle
	if json.Unmarshal(raw, &bundle) == nil {
		bundle.match(core, &short, report)
	}
	return core, short
}

// subjectAnswer is what raw, a bundle stating it holds every record about a
// subject, shows: checked when the statement could be evaluated, holds when it
// is true. It is evaluated only over a bundle that verifies in full on its own,
// so a failure to verify that is never read as a false statement.
func subjectAnswer(raw []byte) (checked, holds bool) {
	bundle, err := evidencestore.VerifyBundle(raw)
	if err != nil || bundle.FullyVerified() != nil || !bundle.AnchorAuthenticated {
		return false, false
	}
	_, err = evidencestore.VerifySubjectBundle(raw)
	return true, err == nil
}

// carryingBundle is what of a bundle holds contents: its records, disclosures,
// own extensions and the member bundles of a composition. Members are read by their
// exact names, as the verifier reads them.
type carryingBundle struct {
	raw         []byte
	records     json.RawMessage
	disclosures map[string]map[string]json.RawMessage
	extensions  map[string]json.RawMessage
}

// UnmarshalJSON reads the three members; a value that is no object holds nothing.
func (b *carryingBundle) UnmarshalJSON(raw []byte) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return err
	}
	b.raw, b.records = slices.Clone(raw), members["records"]
	if disclosures, ok := members["disclosures"]; ok {
		if err := json.Unmarshal(disclosures, &b.disclosures); err != nil {
			return err
		}
	}
	if extensions, ok := members["extensions"]; ok {
		return json.Unmarshal(extensions, &b.extensions)
	}
	return nil
}

// memberBundles are the members' bundles of a composition, in member order, by
// their exact names.
func memberBundles(block json.RawMessage) []carryingBundle {
	var composed map[string]json.RawMessage
	var members []map[string]json.RawMessage
	if json.Unmarshal(block, &composed) != nil || json.Unmarshal(composed["members"], &members) != nil {
		return nil
	}
	// A member without a bundle keeps its place, as in the report.
	bundles := make([]carryingBundle, len(members))
	for i, member := range members {
		var bundle carryingBundle
		if json.Unmarshal(member["bundle"], &bundle) == nil {
			bundles[i] = bundle
		}
	}
	return bundles
}

// signed is what of b names content under a signature: its records, and the
// disclosures the report matched against them, as a record header is.
func (b carryingBundle) signed(report partReport) []byte {
	signed := slices.Clone([]byte(b.records))
	for _, d := range report.Disclosures {
		if d.Status == "disclosure_match" {
			signed = append(signed, b.disclosures[d.CapsuleID][d.Member]...)
		}
	}
	return signed
}

// match sets, for a key declaration, a subject statement and each kind of
// carried contents in b and in its members, whether every one holds: a
// declaration in the form that is read, a subject's records complete, and every
// content hashing to its key and named under a signature in its own bundle, so
// a replaced one does not match.
func (b carryingBundle) match(matched map[string]bool, short *bool, report partReport) {
	signed := b.signed(report)
	for kind, block := range b.extensions {
		var good bool
		switch {
		case kind == ProducerKeyExtensionKind:
			good = declaresKey(block)
		case kind == evidencestore.ExtensionSubject:
			checked, holds := subjectAnswer(b.raw)
			good = checked
			*short = *short || checked && !holds
		case carriesContents(kind):
			good = blockMatches(block, signed)
		default:
			continue
		}
		was, seen := matched[kind]
		matched[kind] = good && (was || !seen)
	}
	reports := report.members(aacbundle.ComposedKind)
	for i, member := range memberBundles(b.extensions[aacbundle.ComposedKind]) {
		var own partReport
		if i < len(reports) {
			own = reports[i]
		}
		member.match(matched, short, own)
	}
}

// declaresKey reports a producer-key declaration in the form that is read, and
// nothing beside it.
func declaresKey(block json.RawMessage) bool {
	var declared map[string]string
	if json.Unmarshal(block, &declared) != nil || len(declared) != 1 {
		return false
	}
	_, ok := producerKeyHex(declared["public_key"])
	return ok
}

func blockMatches(block json.RawMessage, signed []byte) bool {
	var contents map[string]string
	if json.Unmarshal(block, &contents) != nil || contents == nil {
		return false
	}
	for digest, text := range contents {
		data, err := base64.RawURLEncoding.DecodeString(text)
		sum := sha256.Sum256(data)
		if err != nil || hex.EncodeToString(sum[:]) != digest || !bytes.Contains(signed, []byte(digest)) {
			return false
		}
	}
	return true
}

// typedReport is what of a verify report says which parts were checked.
func typedReport(report any) (partReport, error) {
	var parts partReport
	raw, err := json.Marshal(report)
	if err == nil {
		err = json.Unmarshal(raw, &parts)
	}
	return parts, err
}

// forwardedEnv is set for the plugin a file is handed to: a core it calls back
// hands nothing on, so the two never call each other in a loop.
const forwardedEnv = "CAPSULECTL_VERIFY_FORWARDED"

// partsChecked marks a command whose plugin reported every part checked, so
// its line names none as unread.
const partsChecked = "capsulectl-parts-checked"

// checkedInPart is a file that nothing failed in but that has parts no one
// checked. It reads as ErrPartial and exits with its own code.
type checkedInPart struct {
	kinds []string
	// next says what to do about them, "" when nothing here can check them.
	next string
}

func (checkedInPart) Error() string { return "checked in part" }
func (checkedInPart) Unwrap() error { return ErrPartial }

// answer is the error the command returns, naming the parts.
func (e checkedInPart) answer() error {
	message := strings.Join(e.kinds, ", ") + " not checked"
	if e.next != "" {
		message += ". " + e.next
	}
	return Hint(e, message)
}

// errSubjectShort is a file whose statement about its subject does not agree
// with its records, so its line says that and not that it was changed.
type errSubjectShort struct{ error }

func (e errSubjectShort) Unwrap() error { return e.error }

// pluginOfAll is the one plugin that checks every kind, "" when there is none.
// Carried contents alone do not say whose file it is.
func pluginOfAll(kinds []string) string {
	kinds = slices.DeleteFunc(slices.Clone(kinds), carriesContents)
	if len(kinds) == 0 {
		return ""
	}
	plugin := partPlugins[kinds[0]]
	for _, kind := range kinds {
		if partPlugins[kind] != plugin {
			return ""
		}
	}
	return plugin
}

// markPartsChecked tells c's line that no part is left to name.
func markPartsChecked(c *cobra.Command) {
	if c.Annotations == nil {
		c.Annotations = map[string]string{}
	}
	c.Annotations[partsChecked] = "true"
}

// forwardVerify runs `<plugin> verify --bundle` on raw, the bytes the core
// judged, so both judge the same file, and answers for the whole file from
// what the plugin reports it checked. path is the caller's, which the words
// name in place of the copy's.
func forwardVerify(c *cobra.Command, info pluginInfo, path string, raw []byte, core map[string]bool, found partReport) error {
	dir, err := os.MkdirTemp("", "capsulectl-verify-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	snapshot := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(snapshot, raw, 0o600); err != nil {
		return err
	}
	var out, errOut bytes.Buffer
	stdout, stderr := c.OutOrStdout(), c.ErrOrStderr()
	c.SetOut(&out)
	c.SetErr(&errOut)
	args := pluginVerifyArgs(c, snapshot)
	runErr := execPluginAs(c, info, args, profileInArgs(args), pluginExecOps{}, forwardedEnv+"=1")
	c.SetOut(stdout)
	c.SetErr(stderr)
	if _, err := io.WriteString(stderr, strings.ReplaceAll(errOut.String(), snapshot, path)); err != nil {
		return errors.Join(runErr, err)
	}
	if runErr != nil {
		// The plugin's failure or incomplete answer is the command's.
		if _, err := io.WriteString(stdout, renamePath(out.String(), snapshot, path)); err != nil {
			return errors.Join(runErr, err)
		}
		return runErr
	}
	var report map[string]json.RawMessage
	var parts partReport
	if json.Unmarshal(out.Bytes(), &report) != nil || json.Unmarshal(out.Bytes(), &parts) != nil || string(report["verdict"]) != `"VALID"` {
		return errors.New("the capsulectl-" + info.Name + " plugin did not report what it checked")
	}
	// The plugin's line was written for its own reading; the core words the
	// result from what was checked.
	for _, member := range []string{"spec_version", "voice", "say", "ask", "attach", "hold", "wording", "not_read"} {
		delete(report, member)
	}
	unchecked := coverage{core: core, by: "capsulectl-" + info.Name}.unchecked(found, parts)
	if len(unchecked) == 0 {
		markPartsChecked(c)
		return Output(c, report)
	}
	// The plugin has run, so no part names it as the command to run.
	if report["not_read"], err = json.Marshal(partsNotRead(unchecked, "")); err != nil {
		return err
	}
	report["verdict"] = json.RawMessage(`"INCOMPLETE"`)
	if err := Output(c, report); err != nil {
		return err
	}
	more := "The capsulectl-" + info.Name + " plugin did not report them checked"
	if !parts.tells() {
		more = "Update the capsulectl-" + info.Name + " plugin to the one from " + deliveringRelease[info.Name] + " or newer"
	}
	return checkedInPart{kinds: unchecked, next: more}.answer()
}

// partsNotRead is the not_read of a file checked in part; path is given when
// the plugin's command would check its parts.
func partsNotRead(kinds []string, path string) []bundlecore.NotReadPart {
	parts := make([]bundlecore.NotReadPart, len(kinds))
	for i, kind := range kinds {
		parts[i] = bundlecore.NotReadPart{Kind: kind}
		if path != "" && partPlugins[kind] == dealPlugin {
			parts[i].Command = dealVerify(path)
		}
	}
	return parts
}

// pluginVerifyArgs is `verify --bundle snapshot` with every other flag c was
// given.
func pluginVerifyArgs(c *cobra.Command, snapshot string) []string {
	args := []string{"verify", "--bundle=" + snapshot}
	c.Flags().Visit(func(f *pflag.Flag) {
		if f.Name == "bundle" {
			return
		}
		if slice, ok := f.Value.(pflag.SliceValue); ok {
			for _, v := range slice.GetSlice() {
				args = append(args, "--"+f.Name+"="+v)
			}
			return
		}
		args = append(args, "--"+f.Name+"="+f.Value.String())
	})
	return args
}

// renamePath is out, a JSON result, naming path where it names snapshot.
func renamePath(out, snapshot, path string) string {
	quoted := func(s string) string {
		raw, err := marshalPlain(s)
		if err != nil || len(raw) < 2 {
			return ""
		}
		return string(raw[1 : len(raw)-1])
	}
	out = strings.ReplaceAll(out, quoted(dealVerify(snapshot)), quoted(dealVerify(path)))
	return strings.ReplaceAll(out, quoted(snapshot), quoted(path))
}

// partReport is what of a verify report says which parts were checked.
type partReport struct {
	Extensions  []partEntry       `json:"extensions"`
	Disclosures []disclosedMember `json:"disclosures"`
}

// disclosedMember is what the report says of one disclosed member.
type disclosedMember struct {
	CapsuleID string `json:"capsule_id"`
	Member    string `json:"member"`
	Status    string `json:"status"`
}

type partEntry struct {
	Kind   string `json:"kind"`
	Status string `json:"status"`
	// ReadBy names the plugin that read the entry; the core's own entries
	// have none.
	ReadBy string `json:"read_by"`
	// CheckedParts are the other parts of this bundle the entry's check read.
	// A plugin that does not tell leaves it out.
	CheckedParts *[]string `json:"checked_parts"`
	// UncheckedParts are the parts no one checked in bundles nested in this
	// one.
	UncheckedParts []string `json:"unchecked_parts"`
	Composed       struct {
		Members []struct {
			Bundle *partReport `json:"bundle"`
		} `json:"members"`
	} `json:"composed"`
}

// tells reports a plugin that says what it checked.
func (r partReport) tells() bool {
	return slices.ContainsFunc(r.Extensions, func(e partEntry) bool { return e.CheckedParts != nil })
}

// coverage says, level by level, which parts of the core's report no one
// checked: core are the kinds the core reads itself, and by is the read_by of
// the plugin that ran, "" when none did.
type coverage struct {
	core  map[string]bool
	by    string
	kinds []string
}

// unchecked are the kinds no one checked, in report order without repeats.
// found is the core's report; said is the report of the plugin that ran, or
// found again. A composed member is compared with the same member.
func (v coverage) unchecked(found, said partReport) []string {
	v.walk(found, said)
	return v.kinds
}

func (v *coverage) add(kind string) {
	if !slices.Contains(v.kinds, kind) {
		v.kinds = append(v.kinds, kind)
	}
}

// checked are the kinds of one level the plugin's passing entries cover.
func (v *coverage) checked(said partReport) map[string]bool {
	checked := map[string]bool{}
	for _, e := range said.Extensions {
		if v.by == "" || e.ReadBy != v.by || e.Status != "pass" || e.CheckedParts == nil {
			continue
		}
		checked[e.Kind] = true
		for _, kind := range *e.CheckedParts {
			checked[kind] = true
		}
	}
	return checked
}

func (v *coverage) walk(found, said partReport) {
	checked := v.checked(said)
	note := func(e partEntry) {
		// A plugin's entry that does not pass and say what it covered counts
		// for nothing.
		unread := e.Status == "uninterpreted" || e.ReadBy != ""
		if unread && !checked[e.Kind] && !v.core[e.Kind] {
			v.add(e.Kind)
		}
	}
	for _, e := range found.Extensions {
		note(e)
	}
	for _, e := range said.Extensions {
		note(e)
		for _, kind := range e.UncheckedParts {
			v.add(kind)
		}
	}
	for _, e := range found.Extensions {
		other := said.members(e.Kind)
		for i, member := range e.Composed.Members {
			var told partReport
			if i < len(other) {
				told = other[i]
			}
			if member.Bundle != nil {
				v.walk(*member.Bundle, told)
			}
		}
	}
	// Members only the plugin's report has count as they are.
	for _, e := range said.Extensions {
		for i, member := range said.members(e.Kind) {
			if i >= len(found.members(e.Kind)) {
				v.walk(partReport{}, member)
			}
		}
	}
}

// members are the member reports of r's composed entry of kind, in order; a
// member with no report of its own is an empty one.
func (r partReport) members(kind string) []partReport {
	i := slices.IndexFunc(r.Extensions, func(e partEntry) bool { return e.Kind == kind })
	if i < 0 {
		return nil
	}
	reports := make([]partReport, len(r.Extensions[i].Composed.Members))
	for n, member := range r.Extensions[i].Composed.Members {
		if member.Bundle != nil {
			reports[n] = *member.Bundle
		}
	}
	return reports
}
