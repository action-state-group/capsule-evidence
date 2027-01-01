// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/spf13/cobra"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// CheckpointClaim is part of the bundle check.
func CheckpointClaim(value map[string]interface{}) (aacbundle.ClaimResult, []byte) { //nolint:antislop // for a caller with a decoded map
	return bundlecore.CheckpointClaim(value)
}

// ErrBundleInvalid: a program imports capsulectl/bundlecheck, the import for checking a bundle.
var ErrBundleInvalid = bundlecore.ErrBundleInvalid

// verifyBundleFile checks an Evidence Bundle (evidence-bundle/v2) offline, from
// the file alone: every record's identity, citation closure, interval
// coverage and per-record membership under the checkpoint (authenticated
// when the bundle carries checkpoint.cose), disclosures, a composed/v1
// extension (bundle -03 §8.2, with each member bundle assessed as its own
// Evidence Bundle), and which other extensions and countersignatures were
// carried but not verified here. No network, and
// no profile unless one is named for its ML-DSA keys. Exit 0 when every claim passes, 3 (ErrPartial) when nothing failed
// but something is not shown, 1 (ErrBundleInvalid) when a claim failed.
func verifyBundleFile(c *cobra.Command, path string) error {
	return checkBundleFile(c, path, nil, true)
}

// VerifyBundleFileWith is verifyBundleFile with an optional factory of readers
// for the extensions the core does not read (see ExtensionReader): a caller's
// own verb reuses the page-file extraction, the exit codes and the report.
// The core's verb passes nil. The ML-DSA keys are c's --trusted-cose-key
// values and the trusted_cose_keys of the profile c selects, added together.
func VerifyBundleFileWith(c *cobra.Command, path string, newReader ExtensionReaderFactory) error {
	return checkBundleFile(c, path, newReader, false)
}

// checkBundleFile is VerifyBundleFileWith. wholeFile is the core's own verb,
// which answers for the parts it does not read; a plugin's verb never does, so
// no plugin is run from inside one.
func checkBundleFile(c *cobra.Command, path string, newReader ExtensionReaderFactory, wholeFile bool) error {
	var directory *witness.Directory
	if directoryPath, _ := c.Flags().GetString("witness-directory"); directoryPath != "" {
		rows, err := LoadWitnessDirectory(directoryPath)
		if err != nil {
			return err
		}
		directory = &rows
	}
	keys, profile, err := bundleKeys(c)
	if err != nil {
		return err
	}
	raw, err := ReadBundleInput(path)
	if err != nil {
		return err
	}
	embedded, ok, err := receiptBundleJSON(raw)
	if err != nil {
		return err
	}
	if ok {
		raw = embedded
	}
	value, err := DecodeBundleJSON(raw)
	if err != nil {
		return err
	}
	if value["bundle_kind"] != "evidence-bundle/v2" || value["bundle_version"] != "2" {
		return InputError("--bundle is not an evidence-bundle/v2 file (bundle_kind \"evidence-bundle/v2\", bundle_version \"2\")")
	}
	env := &bundlecore.AssessEnv{Directory: directory, Keys: keys, NewReader: newReader, Path: path}
	if env.LogKeys, err = logKeys(c, profile); err != nil {
		return err
	}
	var receiptKindAlone bool
	verdict, pageVerdict, report := bundlecore.BundleAssessment(value, env, &receiptKindAlone)
	if env.ReaderError != nil {
		return env.ReaderError
	}
	// Only a pass is answered for: a failed or incomplete check stands as the
	// core's, so nothing a plugin says can turn it into a pass.
	var partly *checkedInPart
	var short bool
	if wholeFile && verdict == "VALID" && !env.NoHistory {
		// The decoded bundle, so a duplicate or escaped member is read as the
		// check above read it.
		decoded, err := json.Marshal(value)
		if err != nil {
			return err
		}
		found, err := typedReport(report)
		if err != nil {
			return err
		}
		var core map[string]bool
		core, short = coreChecked(decoded, found)
		if short {
			report["verdict"] = "INVALID"
		}
		kinds := coverage{core: core}.unchecked(found, found)
		var next string
		if plugin := pluginOfAll(kinds); plugin != "" && !short && os.Getenv(forwardedEnv) == "" {
			plugins, refused := discoverPluginFor(plugin)
			// A saved yes closes an open plugin folder first, as before any
			// plugin command; what stops that is said and the core's answer stands.
			plugins, refused, stopped := healForDispatch(c, plugin, plugins, refused)
			if i := slices.IndexFunc(plugins, func(info pluginInfo) bool { return info.Name == plugin }); i >= 0 {
				return forwardVerify(c, plugins[i], path, raw, core, found)
			}
			next = "To check them, install the capsulectl-" + plugin + " plugin: capsulectl plugin install ./capsulectl-" + plugin
			if err := cmp.Or(stopped, refusedPluginError(plugin, refused)); err != nil {
				next = SafeError(err)
			}
		}
		if short {
			// The line is the failure's; what else was not read stays listed.
			delete(report, "not_read")
			if len(kinds) > 0 {
				report["not_read"] = partsNotRead(kinds, path)
			}
		} else if len(kinds) == 0 {
			delete(report, "not_read")
			markPartsChecked(c)
		} else {
			report["verdict"], partly = "INCOMPLETE", &checkedInPart{kinds: kinds, next: next}
			report["not_read"] = partsNotRead(kinds, path)
		}
	}
	if err := Output(c, report); err != nil {
		return err
	}
	if short {
		return errSubjectShort{Hint(ErrBundleInvalid, evidencestore.ExtensionSubject+": what this file says about its subject does not agree with the records it carries")}
	}
	if partly != nil {
		return partly.answer()
	}
	if env.NoHistory {
		history, _ := report["history"].(map[string]any)
		since, _ := history["since"].(string)
		return bundlecore.ErrNoHistory{Since: sinceDate(since)}
	}
	if verdict == "INCOMPLETE" && pageVerdict == "VALID" {
		return errServedRefusalsOnly{}
	}
	var uncovered []bundlecore.Uncovered
	if verdict == "INCOMPLETE" {
		uncovered = env.UncoveredCheckpoints(value)
	}
	if verdict == "INCOMPLETE" && len(uncovered)+len(env.Unchecked)+len(env.Untrusted) > 0 {
		var hints []string
		if len(uncovered) > 0 {
			hints = append(hints, logKeyHint(c, path, uncovered, profile))
		}
		if len(env.Unchecked) > 0 {
			hints = append(hints, uncheckedSignaturesHint(len(env.Unchecked), profile))
		}
		if len(env.Untrusted) > 0 {
			hints = append(hints, untrustedSignersHint(profile))
		}
		hint := Hint(ErrPartial, strings.Join(hints, ". "))
		if len(uncovered) > 0 {
			return errLogKey{error: hint, signers: len(env.Unchecked)+len(env.Untrusted) > 0}
		}
		return hint
	}
	if receiptKindAlone {
		return errReceiptKind{verdictError(verdict)}
	}
	return verdictError(verdict)
}

// errLogKey is a Bundle with an ML-DSA checkpoint that no named key checks, so
// its report line names that key and who has it (#1707). signers is set when a
// record's signature needs a key too. The verdict, exit and hint are ErrPartial's.
type errLogKey struct {
	error
	signers bool
}

func (e errLogKey) Unwrap() error { return e.error }

// errReceiptKind is a Bundle that fails only for witness receipts of a kind
// the format does not allow, so its report line says that and not that the
// file was changed (#1323). The verdict, exit and report are a failure's.
type errReceiptKind struct{ error }

func (e errReceiptKind) Unwrap() error { return e.error }

// bundleKeys are the ML-DSA public keys the command line gives for a bundle:
// the --trusted-cose-key values and the trusted_cose_keys of the profile it
// selects, when it selects one. Only the profile file is read: no store is
// opened and its log's owner is not asked for. The profile returned is the
// zero value when none is selected.
func bundleKeys(c *cobra.Command) ([]cosekey.Key, Profile, error) {
	var values []string
	if c.Flags().Lookup(trustedCOSEKeyFlag) != nil {
		given, err := c.Flags().GetStringSlice(trustedCOSEKeyFlag)
		if err != nil {
			return nil, Profile{}, err
		}
		values = given
	}
	var profile Profile
	if name, _ := c.Flags().GetString("profile"); name != "" || inheritedProfile() != "" {
		selected, err := selectedProfile(c)
		if err != nil {
			return nil, Profile{}, err
		}
		profile = selected
		values = append(values, profile.TrustedCOSEKeys...)
	}
	keys, err := ParseCOSEKeys(values)
	return keys, profile, err
}

const trustedLogKeyFlag = "trusted-log-key"

// logKeys are the ML-DSA log keys the reader names: each --trusted-log-key
// for the log it says, and the selected profile's checkpoint keys for the
// profile's log.
func logKeys(c *cobra.Command, p Profile) ([]bundlecore.LogKey, error) {
	var named []bundlecore.LogKey
	if c.Flags().Lookup(trustedLogKeyFlag) != nil {
		given, err := c.Flags().GetStringArray(trustedLogKeyFlag)
		if err != nil {
			return nil, err
		}
		for _, value := range given {
			// A hex key holds no "=", so the last one ends the log id.
			i := strings.LastIndex(value, "=")
			if i < 1 {
				return nil, InputError("--" + trustedLogKeyFlag + " takes <log_id>=<hex COSE_Key>")
			}
			keys, err := ParseCOSEKeys([]string{value[i+1:]})
			if err != nil {
				return nil, err
			}
			named = append(named, bundlecore.LogKey{LogID: value[:i], Key: keys[0]})
		}
	}
	_, listed, err := parseCheckpointKeys(p.Checkpoint.TrustedKeys)
	if err != nil {
		return nil, err
	}
	for _, key := range listed {
		if p.LogID != "" {
			named = append(named, bundlecore.LogKey{LogID: p.LogID, Key: key})
		}
	}
	return named, nil
}

// logKeyHint says which logs' ML-DSA checkpoints no named key checks, and
// prints the whole command that names them. It carries every key already
// given, and for a log whose checkpoint one of the reader's record keys signed
// it fills that key in, so the reader is the one who says it is the log's. A
// log id comes from the file: one that a terminal would not show as it is gets
// quoted, and no command is printed with it.
func logKeyHint(c *cobra.Command, path string, uncovered []bundlecore.Uncovered, p Profile) string {
	printable := func(s string) bool { return s == terminalSafe(s) }
	logs := make([]string, len(uncovered))
	copyable := c.Flags().Lookup(trustedLogKeyFlag) != nil && printable(path)
	for i, log := range uncovered {
		logs[i] = log.LogID
		if !printable(log.LogID) {
			logs[i], copyable = strconv.QuoteToASCII(log.LogID), false
		}
	}
	hint := "no key named for log " + strings.Join(logs, ", ") + " checks its ML-DSA checkpoint. The log is the one this file names: give a key for it only if that is the sender's log, and get the key from the sender, not from this file"
	if !copyable {
		return hint
	}
	records, err := c.Flags().GetStringSlice(trustedCOSEKeyFlag)
	if err != nil {
		return hint
	}
	named, err := c.Flags().GetStringArray(trustedLogKeyFlag)
	if err != nil {
		return hint
	}
	command := c.CommandPath() + " --bundle " + shellWord(path)
	for _, value := range records {
		command += " --" + trustedCOSEKeyFlag + " " + shellWord(value)
	}
	for _, name := range []string{"profile", "witness-directory"} {
		if flag := c.Flags().Lookup(name); flag != nil && flag.Changed {
			command += " --" + name + " " + shellWord(flag.Value.String())
		}
	}
	for _, value := range named {
		command += " --" + trustedLogKeyFlag + " " + shellWord(value)
	}
	if command != terminalSafe(command) {
		return hint
	}
	for _, log := range uncovered {
		key := "<hex COSE_Key>"
		for _, text := range slices.Concat(records, p.TrustedCOSEKeys) {
			if parsed, err := ParseCOSEKeys([]string{text}); err == nil && log.Signs(parsed[0]) {
				key = text
				break
			}
		}
		command += " --" + trustedLogKeyFlag + " " + shellWord(log.LogID+"="+key)
	}
	if command != terminalSafe(command) {
		return hint
	}
	return hint + ", and name it: " + command
}

// uncheckedSignaturesHint says that n record signatures were not checked for
// want of a key, and how to give it.
func uncheckedSignaturesHint(n int, profile Profile) string {
	given := "no key given with --" + trustedCOSEKeyFlag + " or the profile matches "
	hint := "1 record signature was not checked: " + given + "it"
	if n > 1 {
		hint = fmt.Sprintf("%d record signatures were not checked: %sthem", n, given)
	}
	return hint + "; give the producer's key with --" + trustedCOSEKeyFlag + " <hex COSE_Key>" + profileKeyHint(profile)
}

// untrustedSignersHint says that signatures verified only under keys the bundle
// carries, and how to give a key the reader trusts.
func untrustedSignersHint(profile Profile) string {
	return "the signatures match the key the bundle carries; that key is not one you trust yet; get the producer's key from the producer, not from this file, and give it with --" + trustedCOSEKeyFlag + " <hex COSE_Key>" + profileKeyHint(profile)
}

// profileKeyHint is how to add the key to the selected profile; empty when none
// is selected.
func profileKeyHint(profile Profile) string {
	if profile.Name == "" {
		return ""
	}
	hint := ", or add it to the profile with capsulectl profile update --profile " + profile.Name + " --" + trustedCOSEKeyFlag + " <hex COSE_Key>"
	if len(profile.TrustedCOSEKeys) > 0 {
		hint += " (there the flag sets the whole list: repeat it for each key already listed)"
	}
	return hint
}

const trustedCOSEKeyFlag = "trusted-cose-key"

// sinceDate is the date a reader sees for a checkpoint's timestamp: its UTC
// calendar date, or the text as it is when it does not parse.
func sinceDate(timestamp string) string {
	if t, err := time.Parse(time.RFC3339, timestamp); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	return timestamp
}

// errServedRefusalsOnly is ErrPartial for a bundle that is INCOMPLETE only
// because composed/v1 refusal members are served answers (pageVerdict VALID,
// capsule-cli#513): everything else checked, so the say line can tell it from
// a file that could not be checked. It reads and exits as ErrPartial.
type errServedRefusalsOnly struct{}

func (errServedRefusalsOnly) Error() string { return ErrPartial.Error() }
func (errServedRefusalsOnly) Unwrap() error { return ErrPartial }

// verdictError is the exit for a verdict: none for VALID, ErrPartial for
// INCOMPLETE, ErrBundleInvalid otherwise.
func verdictError(verdict string) error {
	switch verdict {
	case "VALID":
		return nil
	case "INCOMPLETE":
		return ErrPartial
	default:
		return ErrBundleInvalid
	}
}

// bundleVerdict is `verify --bundle`'s verdict on an Evidence Bundle (VALID,
// INCOMPLETE or INVALID) and the result it prints, from the bundle's value
// and an optional witness directory. A page that checks itself is written
// only when pageVerdict (bundleAssessment) is VALID, which differs from this
// verdict only for composed/v1 refusals served by the observer's own key (a
// refused case the page draws), so a page claims no more than verify
// --bundle does about the bundle it carries.
func BundleVerdict(value map[string]interface{}, directory *witness.Directory) (string, map[string]any) { //nolint:antislop // for a caller with a decoded map
	verdict, _, report := bundlecore.BundleAssessment(value, &bundlecore.AssessEnv{Directory: directory})
	return verdict, report
}

// CheckedAgainstChecks is part of the bundle check.
const CheckedAgainstChecks = bundlecore.CheckedAgainstChecks

// CheckedAgainstDraft is part of the bundle check.
const CheckedAgainstDraft = bundlecore.CheckedAgainstDraft

// LeafFormatDraft is part of the bundle check.
const LeafFormatDraft = bundlecore.LeafFormatDraft

// OlderReaderNotice is what a command that writes bundle, or a page with it,
// for someone else tells its user: earlier releases call a file from a log in
// the newer format invalid. It is empty for a bundle they read.
//
// Deprecated: capsulectl no longer says this when it writes a bundle; only an
// old reader has anything to do, and its README says what (#1586).
func OlderReaderNotice(bundle map[string]interface{}) string { //nolint:antislop // for a caller with a decoded map
	if !slices.Contains(bundlecore.StatedLeaves(bundle), any(string(mmr.LeafFormatMMR01))) {
		return ""
	}
	return "Readers older than capsulectl v0.1.27 or actionstate v0.47.0 will call this file invalid. It is not: they need to update."
}

// bundleElementType is the type of the JSON data element a page built by
// capsule-viewer 0.4.0 or later carries its bundle in (capsule-viewer#109):
// the JSON is data, parsed by a fixed script, so a "__proto__" member stays a
// member. A packed page carries it in a packedElementType element instead.
const bundleElementType = "application/json"

// oldBundleScript is where a page built before capsule-viewer 0.4.0 carried
// its bundle: a script assigning an object literal to window.__BUNDLE__.
const oldBundleScript = "window.__BUNDLE__ = "

// receiptBundleJSON returns the Evidence Bundle a self-contained report page
// (a deal receipt.html) embeds, so the page itself can be handed to
// `verify --bundle`. The page is parsed as a browser parses it, so a comment
// or a differently written tag cannot make this read one bundle while the
// page shows another. It reads the page's one data element, plain or packed,
// and refuses rather than guess: a page with two such elements, or one that
// has none but carries the old window.__BUNDLE__ script (which this no longer
// reads), is an error that says which. A file that is not an HTML page is not
// one of these, and returns (nil, false, nil).
func receiptBundleJSON(raw []byte) ([]byte, bool, error) {
	// A byte order mark may precede the page, as a browser reads it.
	if !bytes.HasPrefix(bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\ufeff"))), []byte("<!")) {
		return nil, false, nil
	}
	// endMarker, a name the file cannot hold in advance, follows the file, so that a page the parser does not read
	// to its end is refused: an unclosed element takes the marker into its
	// text, and markup the parser gives up on leaves it out of the page.
	var nonce [16]byte
	_, _ = rand.Read(nonce[:]) // never fails: it crashes the program instead
	endMarker := "data-capsulectl-page-end-" + hex.EncodeToString(nonce[:])
	page, err := html.Parse(io.MultiReader(bytes.NewReader(raw), strings.NewReader("<br "+endMarker+">")))
	if err != nil {
		return nil, false, InputError("--bundle is a page that cannot be read as HTML")
	}
	elements := bundleElements(page)
	for _, element := range elements {
		if strings.Contains(scriptText(element), endMarker) {
			return nil, false, InputError("--bundle is a page whose bundle element is never closed")
		}
	}
	switch {
	case !hasAttribute(page, endMarker):
		return nil, false, InputError("--bundle is a page that cannot be read to its end: it is cut short or its markup is broken")
	case len(elements) == 0:
		if bytes.Contains(raw, []byte(oldBundleScript)) {
			return nil, false, InputError("--bundle is a page in the old format, with its bundle in a window.__BUNDLE__ script, " +
				"written by capsulectl v0.1.0-rc24 or earlier, or capsule-viewer 0.3.0 or earlier; " +
				"this capsulectl reads the bundle from the page's JSON element: " +
				"verify the bundle file the page was made from, or build the page again")
		}
		return nil, false, nil
	case len(elements) > 1:
		return nil, false, InputError("--bundle is a page with more than one bundle element: not guessing which one is the bundle")
	}
	text := scriptText(elements[0])
	if strings.EqualFold(scriptType(elements[0]), packedElementType) {
		inflated, err := inflatePackedBundle(text)
		return inflated, err == nil, err
	}
	return []byte(text), true, nil
}

// hasAttribute reports whether an element under n has the attribute key.
func hasAttribute(n *html.Node, key string) bool {
	for _, a := range n.Attr {
		if a.Key == key {
			return true
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if hasAttribute(c, key) {
			return true
		}
	}
	return false
}

// scriptText is a script element's text, which the parser keeps as raw text.
func scriptText(n *html.Node) string {
	var text strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		text.WriteString(c.Data)
	}
	return text.String()
}

// bundleElements are the page's data elements: HTML scripts, outside any
// template (whose content is not part of the page), of a bundle's two types.
func bundleElements(n *html.Node) []*html.Node {
	if n.Type == html.ElementNode && n.DataAtom == atom.Template && n.Namespace == "" {
		return nil
	}
	var found []*html.Node
	if n.Type == html.ElementNode && n.DataAtom == atom.Script && n.Namespace == "" {
		if t := scriptType(n); strings.EqualFold(t, bundleElementType) || strings.EqualFold(t, packedElementType) {
			found = append(found, n)
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		found = append(found, bundleElements(c)...)
	}
	return found
}

func scriptType(n *html.Node) string {
	for _, a := range n.Attr {
		if a.Namespace == "" && a.Key == "type" {
			return a.Val
		}
	}
	return ""
}

// sameJSONValue is JSON equality with the type kept, as Python's == on the
// decoded values: a string never equals a number ("5" is not 5); two numbers
// are equal when their values are (5 equals 5.0); strings compare exactly.
// Values come from decoders using UseNumber, so numbers are json.Number.
func sameJSONValue(a, b interface{}) bool {
	switch x := a.(type) { //nolint:antislop // equality of any two JSON values
	case json.Number:
		y, ok := b.(json.Number)
		if !ok {
			return false
		}
		if xi, err := x.Int64(); err == nil {
			if yi, err := y.Int64(); err == nil {
				return xi == yi
			}
		}
		xf, errX := x.Float64()
		yf, errY := y.Float64()
		return errX == nil && errY == nil && xf == yf
	case string:
		y, ok := b.(string)
		return ok && x == y
	default:
		return fmt.Sprintf("%T:%v", a, a) == fmt.Sprintf("%T:%v", b, b)
	}
}
