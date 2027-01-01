// SPDX-License-Identifier: Apache-2.0

// Package cli implements the profile-first Capsule command boundary.
//
// It is also the host package the plugins build against: each plugin binary is this command tree
// plus its own commands (NewPluginCommand). Before v1 it carries no
// compatibility promise; a plugin pins an exact capsule-cli release
// (docs/design/326-plugins-leave-the-core.md, section 4.2).
package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"
)

var profileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// The current CLL MySQL schema inherits database collation. Restrict v1 log
// names to lowercase ASCII without whitespace so distinct CLI targets cannot
// alias through case folding, accents or MySQL's trailing-space comparison.
var LogName = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,190}$`)

// Secret permits precisely one explicit source. Environment variables are only
// consulted when named here; they never override another profile setting.
type Secret struct {
	Value string `yaml:"value,omitempty" mapstructure:"value"`
	File  string `yaml:"file,omitempty" mapstructure:"file"`
	Env   string `yaml:"env,omitempty" mapstructure:"env"`
}

func (s Secret) validate() error {
	n := 0
	for _, v := range []string{s.Value, s.File, s.Env} {
		if v != "" {
			n++
		}
	}
	if n > 1 {
		return InputError("a secret may come from only one of a literal value, --*-file or --*-env; the profile sets more than one")
	}
	return nil
}
func emptySecretReason(s Secret) string {
	if s.File != "" {
		return "the secret file " + s.File + " is empty"
	}
	return "the environment variable " + s.Env + " named for a secret is unset or empty"
}

func (s Secret) resolve() (string, error) {
	if err := s.validate(); err != nil {
		return "", err
	}
	if s.File != "" {
		b, e := readProtected(s.File)
		if e != nil {
			return "", InputError("cannot read the secret file " + s.File + ": it must exist, be a regular file, and be readable only by its owner (chmod 600)")
		}
		s.Value = strings.TrimSpace(string(b))
	}
	if s.Env != "" {
		s.Value = os.Getenv(s.Env)
	}
	if (s.File != "" || s.Env != "") && s.Value == "" {
		return "", InputError(emptySecretReason(s))
	}
	return s.Value, nil
}
func (s Secret) redact() Secret {
	if s.Value != "" {
		s.Value = "[redacted]"
	}
	return s
}

type Profile struct {
	Name      string `yaml:"name" mapstructure:"name"`
	Type      string `yaml:"type" mapstructure:"type"`
	LogID     string `yaml:"log_id" mapstructure:"log_id"`
	Namespace string `yaml:"namespace" mapstructure:"namespace"`
	ReadOnly  bool   `yaml:"read_only,omitempty" mapstructure:"read_only"`
	// Log names who keeps the profile's log (capsule-cli#236, #428): LogCLL,
	// the core's own CLL, or the name of the plugin that keeps it. A jsonl
	// profile with a log_id, or a sqlite profile with a namespace, can name a
	// plugin; a profile keeps its owner for good. A jsonl profile with a
	// log_id that names none is OwnerUndeclared.
	Log string `yaml:"log,omitempty" mapstructure:"log" json:",omitempty"`
	// Operator is the AAC operator value the plugin that keeps the profile's
	// log writes into every record it seals; a profile whose log a plugin
	// keeps must carry one.
	Operator string `yaml:"operator,omitempty" mapstructure:"operator"`
	// ClockTolerance (a Go duration, default 5m, at most 1h) is how far the
	// book's last commit time may sit ahead of this machine's clock before
	// the book verbs refuse to write. Within it, a record written while the
	// clock is behind the book is committed at the book's last time, so a
	// record appended up to that long before a period ends may be counted in
	// the next period.
	ClockTolerance string `yaml:"clock_tolerance,omitempty" mapstructure:"clock_tolerance"`
	Connection     struct {
		Host     string `yaml:"host" mapstructure:"host"`
		Port     int    `yaml:"port" mapstructure:"port"`
		Database string `yaml:"database" mapstructure:"database"`
		TLS      string `yaml:"tls" mapstructure:"tls"`
		// URL is the base address of a remote profile type's transport; the
		// storage-backed types leave it empty.
		URL string `yaml:"url,omitempty" mapstructure:"url"`
		// RequesterID is the requester id a remote profile's evidence
		// requests name: the node's own full peer id, set by the operator
		// (never derived), so the party digests the exact request sent.
		RequesterID string `yaml:"requester_id,omitempty" mapstructure:"requester_id"`
	} `yaml:"connection" mapstructure:"connection"`
	Credentials struct {
		Username string `yaml:"username" mapstructure:"username"`
		Password Secret `yaml:"password,omitempty" mapstructure:"password"`
		// Token is an optional bearer token for a remote profile type's URL.
		Token Secret `yaml:"token,omitempty" mapstructure:"token"`
	} `yaml:"credentials" mapstructure:"credentials"`
	Signing     Secret   `yaml:"signing,omitempty" mapstructure:"signing"`
	TrustedKeys []string `yaml:"trusted_keys,omitempty" mapstructure:"trusted_keys"`
	// TrustedCOSEKeys is the verifier-configured list of ML-DSA producer
	// public keys (hex COSE_Key); Ed25519 keys stay in TrustedKeys.
	TrustedCOSEKeys []string `yaml:"trusted_cose_keys,omitempty" mapstructure:"trusted_cose_keys"`
	Checkpoint      struct {
		Signing     Secret   `yaml:"signing,omitempty" mapstructure:"signing"`
		TrustedKeys []string `yaml:"trusted_keys,omitempty" mapstructure:"trusted_keys"`
		Endpoint    string   `yaml:"endpoint,omitempty" mapstructure:"endpoint"`
		PublicKey   string   `yaml:"public_key,omitempty" mapstructure:"public_key"`
		Token       Secret   `yaml:"token,omitempty" mapstructure:"token"`
	} `yaml:"checkpoint,omitempty" mapstructure:"checkpoint"`
	// Cadence is when a deal profile publishes to its witness, its checkpoint
	// cadence: on time alone (Interval, default 5m, each tick moved by a
	// random amount within +/-Jitter, default 1m), never on activity. PadBucket (default 1) pads
	// each tick's entries to a multiple of it with padding records, only while
	// the cadence log is not yet a log of book facts: the ticks of a log of
	// book facts are stamps, which are never padded.
	Cadence struct {
		Interval  string `yaml:"interval,omitempty" mapstructure:"interval"`
		Jitter    string `yaml:"jitter,omitempty" mapstructure:"jitter"`
		PadBucket uint64 `yaml:"pad_bucket,omitempty" mapstructure:"pad_bucket"`
	} `yaml:"cadence,omitempty" mapstructure:"cadence"`
	// Countersign names the one countersigner directory (an HTTPS URL or a
	// file, as countersign verify --directory takes) a plugin resolves the
	// signers of the countersignatures it keeps against, so whether a
	// countersignature counts never depends on who asks. None: no stored
	// countersignature resolves. Setting it is the user's (profile update
	// --countersign-directory): no list is privileged.
	Countersign struct {
		Directory string `yaml:"directory,omitempty" mapstructure:"directory"`
	} `yaml:"countersign,omitempty" mapstructure:"countersign" json:",omitzero"`
	// Materiality names the materiality predicate (a materiality-predicate/v0
	// document) a deal check evaluates to decide which of the agent's own
	// picks pause, pinned by its digest (SHA-256 of its JCS bytes): a check
	// refuses a predicate that no longer matches. None configured: every
	// pick pauses. Setting it is the user's (through the deal plugin): it is
	// policy, never the agent's to change.
	Materiality struct {
		Predicate string `yaml:"predicate,omitempty" mapstructure:"predicate"`
		Digest    string `yaml:"digest,omitempty" mapstructure:"digest"`
	} `yaml:"materiality,omitempty" mapstructure:"materiality"`
	// RulesChecker is a deal profile's external rules checker, run at every
	// deal check (rules_checker.go): the user's policy (profile update
	// --rules-checker), pinned by its executable's SHA-256.
	RulesChecker ProfileRulesChecker `yaml:"rules_checker,omitempty" mapstructure:"rules_checker"`
	// Wording is the wording pack this profile speaks with (narration.go):
	// a complete aac.wording-pack/v0, pinned by its SHA-256 (profile update
	// --wording). None: the built-in neutral pack.
	Wording ProfileWording `yaml:"wording,omitempty" mapstructure:"wording" json:",omitzero"`
}

// ProfileRulesChecker is a pinned external rules checker.
type ProfileRulesChecker struct {
	Command          []string `yaml:"command,omitempty" mapstructure:"command"`
	SHA256           string   `yaml:"sha256,omitempty" mapstructure:"sha256"`
	Timeout          string   `yaml:"timeout,omitempty" mapstructure:"timeout"`
	DefinitionDigest string   `yaml:"definition_digest,omitempty" mapstructure:"definition_digest"`
	// Protocol names the contract the pinned command speaks. Empty is the
	// rules checker (external-check-result/v0); CheckProtocol is a check
	// plugin (docs/CHECK-PLUGIN.md), run by `record action`.
	Protocol string `yaml:"protocol,omitempty" mapstructure:"protocol" json:",omitempty"`
	// ApproverKeys are the Ed25519 keys (hex) whose signed answer may resume an
	// ask_human check: deployment policy, never the agent's own key. None
	// pinned means no human answer is accepted.
	ApproverKeys []string `yaml:"approver_keys,omitempty" mapstructure:"approver_keys" json:",omitempty"`
	// SendPayload sends the action's payload to the check plugin; by default
	// it receives the payload digest only.
	SendPayload bool `yaml:"send_payload,omitempty" mapstructure:"send_payload" json:",omitempty"`
	// Kind is the pinned pack's kind, as its pack-source states it (scope.kind,
	// RulesKinds): "deal" for a party's shared deal terms, "conduct" for a
	// private conduct pack. Empty states none and reads as private. Only a
	// "deal" pack's ruleset id and digest may reach a counterparty
	// (SharesWithCounterparty).
	Kind string `yaml:"kind,omitempty" mapstructure:"kind" json:",omitempty"`
	// DefinitionDigests holds a pinned set of definition digests, and
	// DefinitionDigest is then empty. profile update --rules-checker stores
	// a set of two or more here and one digest in DefinitionDigest alone, as
	// before the set.
	DefinitionDigests []string `yaml:"definition_digests,omitempty" mapstructure:"definition_digests" json:",omitempty"`
	// Roles pins a pack and its definition digests per deal role (RulesRoles).
	// A role listed here is checked against its own pin alone; a role not
	// listed falls back to the flat digests above, so a profile without roles
	// reads and checks as it did before. Swapping one role's pack is a
	// profile update of this map: no code changes.
	Roles map[string]ProfileRulesRole `yaml:"roles,omitempty" mapstructure:"roles" json:",omitempty"`
}

// RulesKinds are the pack kinds a rules checker's pin may state (a pack-source's
// scope.kind).
var RulesKinds = []string{"admission", "live", "after_the_fact", "deal", "conduct"}

// SharesWithCounterparty reports whether the pinned pack is a party's deal
// terms, the one kind whose ruleset id and digest may reach the other side. A
// pin that states no kind, or any other, is private.
func (r ProfileRulesChecker) SharesWithCounterparty() bool { return r.Kind == "deal" }

// RulesRoles are the deal roles a rules checker may be pinned for.
var RulesRoles = []string{"buyer", "seller"}

// ProfileRulesRole is one role's pinned pack: its id as the checker names
// it, and the definition digests its ruleset may report.
type ProfileRulesRole struct {
	Pack              string   `yaml:"pack,omitempty" mapstructure:"pack"`
	DefinitionDigest  string   `yaml:"definition_digest,omitempty" mapstructure:"definition_digest"`
	DefinitionDigests []string `yaml:"definition_digests,omitempty" mapstructure:"definition_digests" json:",omitempty"`
}

// PinnedDigests is the set of definition digests this role's ruleset must
// report one of; none pins no ruleset.
func (r ProfileRulesRole) PinnedDigests() []string {
	if len(r.DefinitionDigests) > 0 {
		return r.DefinitionDigests
	}
	if r.DefinitionDigest != "" {
		return []string{r.DefinitionDigest}
	}
	return nil
}

// WithDigests stores a set the way the flat pin does: one digest alone in
// DefinitionDigest, two or more in DefinitionDigests.
func (r ProfileRulesRole) WithDigests(digests []string) ProfileRulesRole {
	if len(digests) == 1 {
		r.DefinitionDigest = digests[0]
	} else {
		r.DefinitionDigests = digests
	}
	return r
}

// ForRole is the pin a check acting as role runs under: the role's own entry
// in Roles when there is one, else the flat pin (a pack-less default). A role
// entry that names a pack but no digest keeps the flat digests, so naming a
// pack never loosens the digest check. The deal plugin sends the checker only
// this pin and checks its answer against PinnedDigests of it.
func (r ProfileRulesChecker) ForRole(role string) ProfileRulesRole {
	flat := ProfileRulesRole{DefinitionDigest: r.DefinitionDigest, DefinitionDigests: r.DefinitionDigests}
	rp, ok := r.Roles[role]
	if !ok {
		return flat
	}
	if len(rp.PinnedDigests()) == 0 {
		rp.DefinitionDigest, rp.DefinitionDigests = flat.DefinitionDigest, flat.DefinitionDigests
	}
	return rp
}

// MissingRoles are the deal roles with no definition digest pinned: no entry
// in Roles and no flat default, or an entry with a pack
// alone. Only a profile that uses Roles can have one; the flat pin's own
// absence stays the notice it always was.
func (r ProfileRulesChecker) MissingRoles() []string {
	if len(r.Roles) == 0 {
		return nil
	}
	var missing []string
	for _, role := range RulesRoles {
		if len(r.ForRole(role).PinnedDigests()) == 0 {
			missing = append(missing, role)
		}
	}
	return missing
}

// pinnedDigests is the set of definition digests a checker's ruleset must
// report one of; none pins no ruleset.
func (r ProfileRulesChecker) PinnedDigests() []string {
	if len(r.DefinitionDigests) > 0 {
		return r.DefinitionDigests
	}
	if r.DefinitionDigest != "" {
		return []string{r.DefinitionDigest}
	}
	return nil
}

// LogCLL is the Profile.Log of a log the core keeps (a plain CLL). Any other
// value names the plugin that keeps it.
const LogCLL = "cll"

// LogOwner is the plugin that keeps the profile's log, or "" when the core
// does (capsule-cli#428): the plugin Profile.Log names, on a jsonl profile with
// a log_id (a log the plugin keeps itself) or a sqlite profile with a namespace
// (a store the plugin writes and the core only reads).
func (p Profile) LogOwner() string {
	switch {
	case p.Log == LogCLL || p.Log == "":
		return ""
	case (p.Type == "jsonl" && p.LogID != "") || (p.Type == "sqlite" && p.Namespace != ""):
		return p.Log
	}
	return ""
}

// OwnerUndeclared reports a jsonl profile with a log_id that says nothing
// about who keeps its log, as every profile saved before the log field did. The
// core does not guess: a plugin's log in the same directory would be shadowed by
// a new plain CLL.
func (p Profile) OwnerUndeclared() bool { return p.Type == "jsonl" && p.LogID != "" && p.Log == "" }

// HasPluginLog reports whether a plugin keeps the profile's log in a store of
// its own (a jsonl profile): the core needs the plugin's backend to open it.
// A sqlite store a plugin owns is a plain CLL the core reads (HasOwnedStore).
func (p Profile) HasPluginLog() bool { return p.Type == "jsonl" && p.LogOwner() != "" }

// HasOwnedStore reports whether a plugin owns the profile's sqlite store: the
// core reads it and never writes it.
func (p Profile) HasOwnedStore() bool { return p.Type == "sqlite" && p.LogOwner() != "" }

// validLogOwner reports whether name can own a profile's log: LogCLL, or a
// plugin name that is not a core command.
func validLogOwner(name string) bool {
	return name == LogCLL || name == LogStore || (pluginNameGrammar.MatchString(name) && !coreCommandNames()[name])
}

// invisibleRune reports whitespace and format characters (Unicode category
// Cf: U+200B, U+FEFF, U+200D and the like), which print as nothing.
func invisibleRune(r rune) bool { return unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) }

// normalizeOperator is the operator as profile create and update store it,
// whether it came from --operator or --interactive: without leading or
// trailing whitespace or format characters.
func normalizeOperator(s string) string { return strings.TrimFunc(s, invisibleRune) }

// operatorVisible reports whether s has at least one character that prints:
// a graphic rune that is neither whitespace nor a format character.
func operatorVisible(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsGraphic(r) && !invisibleRune(r) })
}

// OperatorMissing reports a profile whose log a plugin keeps and whose operator
// has no visible character: empty, whitespace, or only invisible characters
// such as U+200B. Such a profile is refused when it is created or updated.
func (p Profile) OperatorMissing() bool {
	return p.Type == "jsonl" && p.LogPlugin() != "" && !operatorVisible(p.Operator)
}

func (p Profile) validate() error {
	if _, err := p.ClockToleranceDuration(); err != nil {
		return err
	}
	if !profileName.MatchString(p.Name) || !slices.Contains(profileTypes, p.Type) {
		return InputError("profile needs a valid name and a mysql, sqlite, jsonl, ledger, or " + RemoteProfileType + " type")
	}
	if p.Type != LedgerProfileType && ((p.LogID != "" && !LogName.MatchString(p.LogID)) || (p.Namespace != "" && !profileName.MatchString(p.Namespace))) {
		return InputError("log_id must be lowercase letters, digits and ._:/- (starting with a letter or digit, at most 191 characters); namespace must be letters, digits, _ and - (at most 64)")
	}
	if p.LogID == "" && p.Namespace == "" {
		return InputError("configure an artifact namespace, a log_id, or both")
	}
	switch {
	case p.Log != "" && !validLogOwner(p.Log):
		return InputError("log must be cll (the core keeps the log) or the name of the plugin that keeps it (capsulectl-<name>); a core command name is not a plugin")
	case p.Log != "" && p.Log != LogCLL && !((p.Type == "jsonl" && p.LogID != "") || (p.Type == "sqlite" && p.Namespace != "")):
		return InputError("only a jsonl profile with a log_id or a sqlite profile with a namespace can name a plugin as its log owner (log: " + p.Log + ")")
	}
	if p.Log == LogStore {
		if e := validateStoreProfile(p); e != nil {
			return e
		}
	}
	if p.Type == LedgerProfileType {
		if e := validateLedgerProfile(p); e != nil {
			return e
		}
	} else if p.Type == RemoteProfileType {
		if e := validateRemoteConnection(p); e != nil {
			return e
		}
	} else if p.Type == "sqlite" || p.Type == "jsonl" {
		// SQLite and JSONL are local backends: connection.database is a filesystem
		// path (a file for sqlite; a directory holding artifacts.jsonl and
		// cll.jsonl for jsonl) and no host/port/TLS applies.
		if p.Connection.Database == "" {
			return InputError("sqlite/jsonl profile needs a filesystem path in connection.database")
		}
	} else {
		if p.Connection.Host == "" || p.Connection.Database == "" || p.Connection.Port < 1 || p.Connection.Port > 65535 {
			return InputError("profile needs a MySQL host, port and database")
		}
		if p.Connection.TLS != "true" && p.Connection.TLS != "false" {
			return InputError("mysql TLS must be true or false; insecure fallback is unsupported")
		}
	}
	for _, s := range []Secret{p.Credentials.Password, p.Credentials.Token, p.Signing, p.Checkpoint.Signing, p.Checkpoint.Token} {
		if e := s.validate(); e != nil {
			return e
		}
	}
	if _, e := ParseKeys(p.TrustedKeys); e != nil {
		return e
	}
	if _, e := ParseCOSEKeys(p.TrustedCOSEKeys); e != nil {
		return e
	}
	if _, _, e := parseCheckpointKeys(p.Checkpoint.TrustedKeys); e != nil {
		return e
	}
	if len(p.RulesChecker.DefinitionDigests) > 0 && p.RulesChecker.DefinitionDigest != "" {
		return InputError("rules_checker holds definition_digest or definition_digests, not both: edit the profile file to keep one (profile update reads the file first)")
	}
	for _, d := range p.RulesChecker.DefinitionDigests {
		if !Hex64.MatchString(d) {
			return InputError("rules_checker definition_digests must each be 64 lowercase hex characters: edit the profile file to correct them")
		}
	}
	if pr := p.RulesChecker.Protocol; pr != "" && pr != CheckProtocol {
		return InputError("rules_checker protocol must be " + CheckProtocol + " or left out, not " + pr + ": edit the profile file")
	}
	if _, e := ParseKeys(p.RulesChecker.ApproverKeys); e != nil {
		return InputError("rules_checker approver_keys must be 32-byte Ed25519 public keys in hex: edit the profile file")
	}
	if k := p.RulesChecker.Kind; k != "" && !slices.Contains(RulesKinds, k) {
		return InputError("rules_checker kind must be one of " + strings.Join(RulesKinds, ", ") + ", not " + k + ": edit the profile file")
	}
	// Until the plugin that keeps the log checks a role's answer against
	// ForRole's digests, check time still enforces the flat digests alone, so
	// roles without a flat default would run unpinned. Remove this refusal when
	// a plugin checks per role.
	if len(p.RulesChecker.Roles) > 0 && len(p.RulesChecker.PinnedDigests()) == 0 {
		return InputError("rules_checker roles need a flat definition_digest (or definition_digests) as the default until a plugin checks per role: edit the profile file to add one")
	}
	for role, rp := range p.RulesChecker.Roles {
		switch {
		case !slices.Contains(RulesRoles, role):
			return InputError("rules_checker roles keys must be " + strings.Join(RulesRoles, " or ") + ", not " + role + ": edit the profile file")
		case rp.Pack == "" && len(rp.PinnedDigests()) == 0:
			return InputError("rules_checker roles." + role + " pins neither a pack nor a definition digest: edit the profile file to pin one or remove the entry")
		case len(rp.DefinitionDigests) > 0 && rp.DefinitionDigest != "":
			return InputError("rules_checker roles." + role + " holds definition_digest or definition_digests, not both: edit the profile file to keep one")
		}
		for _, d := range rp.PinnedDigests() {
			if !Hex64.MatchString(d) {
				return InputError("rules_checker roles." + role + " definition digests must each be 64 lowercase hex characters: edit the profile file to correct them")
			}
		}
	}
	return nil
}
func ParseKeys(values []string) ([]ed25519.PublicKey, error) {
	keys := make([]ed25519.PublicKey, 0, len(values))
	for _, v := range values {
		b, e := hex.DecodeString(v)
		if e != nil || len(b) != 32 {
			return nil, InputError("trusted keys must be 32-byte Ed25519 public keys in hex")
		}
		keys = append(keys, ed25519.PublicKey(b))
	}
	return keys, nil
}

// parseCheckpointKeys reads checkpoint.trusted_keys, each entry by its form:
// 64 hex characters are an Ed25519 public key, anything else the hex of an
// ML-DSA COSE_Key.
func parseCheckpointKeys(values []string) (ed []ed25519.PublicKey, mldsa []cosekey.Key, err error) {
	for _, v := range values {
		if len(v) == 2*ed25519.PublicKeySize {
			keys, e := ParseKeys([]string{v})
			if e != nil {
				return nil, nil, e
			}
			ed = append(ed, keys...)
			continue
		}
		keys, e := ParseCOSEKeys([]string{v})
		if e != nil {
			return nil, nil, InputError("checkpoint.trusted_keys takes a 64-hex Ed25519 public key or an ML-DSA public COSE_Key in hex")
		}
		mldsa = append(mldsa, keys...)
	}
	return ed, mldsa, nil
}

// ParseCOSEKeys reads a profile's trusted ML-DSA producer keys: each the hex
// of one COSE_Key of kty AKP (ML-DSA-65 or ML-DSA-87).
func ParseCOSEKeys(values []string) ([]cosekey.Key, error) {
	const want = "trusted COSE keys must be ML-DSA (kty AKP) public COSE_Keys in hex"
	keys := make([]cosekey.Key, 0, len(values))
	for _, v := range values {
		b, e := hex.DecodeString(v)
		if e != nil {
			return nil, InputError(want)
		}
		key, e := cosekey.Parse(b)
		if e != nil {
			return nil, InputError(want + ": " + e.Error())
		}
		if key.Kty != cosekey.KtyAKP {
			return nil, InputError(want)
		}
		keys = append(keys, key)
	}
	return keys, nil
}
func PrivateKey(s Secret) (ed25519.PrivateKey, error) {
	v, e := s.resolve()
	if e != nil {
		return nil, e
	}
	if strings.HasPrefix(v, "-----BEGIN ") {
		return pemPrivateKey(v)
	}
	b, e := hex.DecodeString(v)
	if e != nil || len(b) != ed25519.SeedSize {
		return nil, InputError("signing secret must contain a 32-byte Ed25519 seed in hex, or an unencrypted PEM Ed25519 private key")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// pemPrivateKey reads one unencrypted PKCS#8 Ed25519 key, as
// `openssl genpkey -algorithm ed25519` writes it. No message carries any of
// the key's text.
func pemPrivateKey(text string) (ed25519.PrivateKey, error) {
	const want = "capsulectl reads an unencrypted PKCS#8 Ed25519 private key"
	block, rest := pem.Decode([]byte(text))
	switch {
	// Decode skips a damaged first block to a later one, which would sign with
	// a key other than the one the file starts with.
	case block == nil || len(bytes.TrimSpace(rest)) != 0 || strings.Count(text, "-----BEGIN ") != 1:
		return nil, InputError("the PEM key file does not hold exactly one PEM block: " + want)
	case block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED"):
		return nil, InputError("the PEM key is encrypted: " + want)
	case block.Type != "PRIVATE KEY":
		return nil, InputError("the PEM block is not a \"PRIVATE KEY\": " + want)
	}
	parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, InputError("the PEM key cannot be read: " + want)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, InputError("the PEM key is not an Ed25519 key: " + want)
	}
	return key, nil
}
func readProtected(path string) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, InputError("file must be regular and accessible only to its owner")
	}
	return os.ReadFile(path)
}
func ProfilePath(name string) (string, error) {
	if !profileName.MatchString(name) {
		return "", InputError("a profile name is required: letters, digits, _ and - (starting with a letter or digit, at most 64 characters)")
	}
	dir, e := ProfilesDir()
	if e != nil {
		return "", e
	}
	return filepath.Join(dir, name+".yaml"), nil
}

func ProfilesDir() (string, error) {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, e := os.UserHomeDir()
		if e != nil {
			return "", e
		}
		base = filepath.Join(home, ".config")
	}
	if !filepath.IsAbs(base) {
		return "", InputError("XDG_CONFIG_HOME must be an absolute path when it is set")
	}
	return filepath.Join(base, "capsule", "profiles"), nil
}
func LoadProfile(name string) (Profile, error) {
	path, e := ProfilePath(name)
	if e != nil {
		return Profile{}, e
	}
	raw, e := readProtected(path)
	if e != nil {
		notFound := InputErrorActions("profile "+name+" was not found, or its file is readable by others than its owner (chmod 600): see `capsulectl profile list`, or create it with `capsulectl profile create`", actionProfileList)
		if errors.Is(e, os.ErrNotExist) {
			return Profile{}, missingProfile(name, notFound)
		}
		return Profile{}, notFound
	}
	var p Profile
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	if e = d.Decode(&p); e != nil {
		return Profile{}, InputError("profile " + name + " has a field capsulectl does not know, or a field of the wrong type: compare it with `capsulectl profile show`")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return p, InputError("the profile file must hold exactly one YAML document")
	}
	if p.Name != name {
		return p, InputError("the profile file's name field must match its filename (NAME.yaml holds name: NAME)")
	}
	return p, p.validate()
}

// atomicFile uses link for create-only admission and rename for explicit updates.
// fsync on both the file and directory makes profile changes restart-durable.
func AtomicFile(path string, data []byte, replace bool) error {
	_, err := placeFile(path, data, replace)
	return err
}

// placeFile is AtomicFile, and says whether data is at path: a failure after
// that (the directory sync) leaves it there.
func placeFile(path string, data []byte, replace bool) (placed bool, err error) {
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return false, err
	}
	f, err := os.CreateTemp(dir, ".capsule-*")
	if err != nil {
		return false, err
	}
	name := f.Name()
	defer func() {
		if e := os.Remove(name); e != nil && !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}()
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return false, err
	}
	if replace {
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return false, InputError("update requires an existing owner-protected regular file")
		}
		err = os.Rename(name, path)
	} else {
		err = os.Link(name, path)
	}
	if err != nil {
		return false, err
	}
	d, e := os.Open(dir)
	if e != nil {
		return true, e
	}
	return true, errors.Join(d.Sync(), d.Close())
}
func SaveProfile(p Profile, replace bool) error {
	_, err := saveProfile(p, replace)
	return err
}

// saveProfile is SaveProfile, and says whether the profile is in place.
func saveProfile(p Profile, replace bool) (bool, error) {
	if e := p.validate(); e != nil {
		return false, e
	}
	b, e := yaml.Marshal(p)
	if e != nil {
		return false, e
	}
	path, e := ProfilePath(p.Name)
	if e != nil {
		return false, e
	}
	return placeFile(path, b, replace)
}

// profileNames are the profiles in dir, in order.
func storedProfiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := strings.TrimSuffix(entry.Name(), ".yaml")
		if entry.Type().IsRegular() && filepath.Ext(entry.Name()) == ".yaml" && profileName.MatchString(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// shownProfile is the profile `profile show` prints: the one named, else the
// one selected, else the only one there is.
func shownProfile(c *cobra.Command, args []string) (Profile, error) {
	var name string
	if len(args) == 1 {
		name = args[0]
	} else if flag, _ := c.Flags().GetString("profile"); flag != "" || inheritedProfile() != "" {
		return selectedProfile(c)
	} else {
		dir, err := ProfilesDir()
		if err != nil {
			return Profile{}, err
		}
		names, err := storedProfiles(dir)
		switch {
		case err != nil:
			return Profile{}, err
		case len(names) == 0:
			return Profile{}, InputError("there is no profile yet: capsulectl profile create makes one")
		case len(names) > 1:
			return Profile{}, InputError("there are several profiles: capsulectl profile show " + strings.Join(names, ", or capsulectl profile show "))
		}
		name = names[0]
	}
	p, err := LoadProfile(name)
	if err != nil {
		return p, errors.Join(ErrInput, err)
	}
	return p, nil
}

func profileCommands(retire retireOps) *cobra.Command {
	group := &cobra.Command{Use: "profile", Short: "Create, inspect or explicitly update a named target"}
	list := &cobra.Command{Use: "list", Short: "List configured profile names", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		dir, e := ProfilesDir()
		if e != nil {
			return e
		}
		profiles, e := storedProfiles(dir)
		if e != nil {
			return e
		}
		return Output(c, map[string]any{"profiles": profiles})
	}}
	show := &cobra.Command{Use: "show [NAME]", Short: "Show a profile's identity, backend and key-file paths (secrets redacted)", Args: func(c *cobra.Command, args []string) error {
		if len(args) > 1 {
			return OneArg(c, args)
		}
		return nil
	}, RunE: func(c *cobra.Command, args []string) error {
		p, e := shownProfile(c, args)
		if e != nil {
			return e
		}
		p.Credentials.Password = p.Credentials.Password.redact()
		p.Credentials.Token = p.Credentials.Token.redact()
		p.Signing = p.Signing.redact()
		p.Checkpoint.Signing = p.Checkpoint.Signing.redact()
		p.Checkpoint.Token = p.Checkpoint.Token.redact()
		return Output(c, p)
	}}
	group.AddCommand(list, show, profileRetireCommand(retire))
	for _, update := range []bool{false, true} {
		verb := "create"
		if update {
			verb = "update"
		}
		c := &cobra.Command{Use: verb, Args: NoArgs}
		f := c.Flags()
		f.String("name", "", "New profile name")
		if update {
			// update selects the profile with --profile and ignores --name; the flag
			// stays registered so that existing callers keep their behavior, but
			// its help must not offer it (#1013).
			f.Lookup("name").Hidden = true
		}
		f.Bool("interactive", false, "Ask for missing nonsecret connection fields")
		fields := map[string]string{"type": "type", "log": "log", "log-id": "log_id", "namespace": "namespace", "mysql-host": "connection.host", "mysql-database": "connection.database", "mysql-tls": "connection.tls", "mysql-user": "credentials.username", "checkpoint-endpoint": "checkpoint.endpoint", "checkpoint-public-key": "checkpoint.public_key", "operator": "operator", "clock-tolerance": "clock_tolerance", "url": "connection.url", "requester-id": "connection.requester_id", "countersign-directory": "countersign.directory"}
		for flag := range fields {
			f.String(flag, "", profileFieldUsage[flag])
		}
		if update {
			// An update keeps the profile's type: no default applies to it.
			f.Lookup("type").Usage = profileTypeUsage
		} else {
			f.Lookup("type").Usage = profileTypeUsage + ". Unset: mysql, or jsonl with --interactive and no --mysql-* flag"
			c.Short = "Name a profile: where its log is kept, whose keys sign it, and which keys you trust"
			c.Long = c.Short + ". A local directory (--type jsonl) needs no database. In the example, keep the two .seed files private: whoever has them can sign as you."
			c.Example = profileCreateExample
		}
		f.Lookup("log").Usage = "Who keeps the profile's log: cll (the core's plain log, which can't answer evidence requests), store (the core's own evidence log, which can), or the name of the plugin that keeps it (capsulectl-<name>). Fixed once set. store needs a jsonl profile with a log_id, and a plugin a jsonl profile with a log_id or a sqlite one; a jsonl profile with a log_id must say it"
		f.Lookup("countersign-directory").Usage = "Countersigner directory (HTTPS URL or file) used to identify who signed the countersignatures a plugin stores. Unset: those countersignatures show as unchecked and never count. Empty removes it"
		f.Int("mysql-port", 3306, "MySQL port")
		f.String("sqlite-path", "", "SQLite database file path (sets connection.database for --type sqlite)")
		f.String("jsonl-path", "", "JSONL storage directory (sets connection.database for --type jsonl)")
		f.String("ledger", "", "A ledger directory, or a mysql:// or postgres:// URL without a user or password (sets connection.database for --type ledger; credentials go in --mysql-user and --mysql-password-file or -env)")
		f.Bool("read-only", false, "Reject operations requiring writes")
		f.StringSlice("trusted-key", nil, "Trusted producer public key hex (repeatable). On profile update the keys given here REPLACE the profile's whole list, so name every key that should stay trusted")
		f.StringSlice("trusted-cose-key", nil, "Trusted producer COSE_Key hex, ML-DSA only (repeatable). On profile update the keys given here REPLACE the profile's whole list")
		f.StringSlice("checkpoint-trusted-key", nil, "Trusted checkpoint signer public key hex (repeatable). On profile update the keys given here REPLACE the profile's whole list")
		f.String("wording", "", "The wording pack this profile speaks with: an aac.wording-pack/v0 JSON file, pinned by its SHA-256; a pack that lacks a key of the core's built-in pack or of the plugin's is pinned with a notice and the built-in sentence speaks for each key it lacks; empty to go back to the built-in neutral pack")
		f.String("rules-checker", "", "A check plugin run behind `record action`: a JSON file {\"protocol\": \"check-plugin/v0\", \"command\": [\"/absolute/path\", \"arg\", ...], \"timeout\": \"10s\", \"approver_keys\": [hex Ed25519 keys whose signed answer may resume an ask_human check], \"send_payload\": true to send the payload, not only its digest, to the plugin}, its executable under a trusted plugin root and pinned by its SHA-256 (docs/CHECK-PLUGIN.md); empty to remove it. A deal rules checker (no protocol) is pinned by the deal plugin. Policy: the user's to set, never the agent's")
		secrets := map[string]string{"mysql-password": "credentials.password", "signing-key": "signing", "checkpoint-signing-key": "checkpoint.signing", "checkpoint-token": "checkpoint.token", "token": "credentials.token"}
		for flag := range secrets {
			f.String(flag, "", "Literal secret; prefer file/env reference")
			f.String(flag+"-file", "", "Owner-protected secret file")
			f.String(flag+"-env", "", "Explicit secret environment-variable name")
		}
		c.RunE = func(c *cobra.Command, _ []string) (err error) {
			v := viper.New()
			v.SetConfigType("yaml")
			var before Profile
			interactive, _ := c.Flags().GetBool("interactive")
			if update && !interactive {
				// Held from the read to the save, so that no change made
				// meanwhile is written over. An interactive run takes it only
				// to save: it must not hold it while it asks.
				release, e := lockProfiles(retire.lockHeld)
				if e != nil {
					return e
				}
				defer func() { err = errors.Join(err, release()) }()
			}
			if update {
				p, e := selectedProfile(c)
				if e != nil {
					return e
				}
				before = p
				b, e := yaml.Marshal(p)
				if e != nil {
					return e
				}
				if e = v.ReadConfig(bytes.NewReader(b)); e != nil {
					return e
				}
			} else {
				name, _ := c.Flags().GetString("name")
				v.SetDefault("name", name)
			}
			v.SetDefault("type", defaultProfileType(c, update, interactive))
			v.SetDefault("namespace", "capsule")
			v.SetDefault("connection.tls", "true")
			v.SetDefault("connection.port", 3306)
			binds := maps.Clone(fields)
			maps.Copy(binds, map[string]string{"mysql-port": "connection.port", "read-only": "read_only", "trusted-key": "trusted_keys", "trusted-cose-key": "trusted_cose_keys", "checkpoint-trusted-key": "checkpoint.trusted_keys"})
			for flag, key := range secrets {
				binds[flag] = key + ".value"
				binds[flag+"-file"] = key + ".file"
				binds[flag+"-env"] = key + ".env"
			}
			for flag, key := range binds {
				if e := v.BindPFlag(key, c.Flags().Lookup(flag)); e != nil {
					return e
				}
			}
			var p Profile
			if e := v.UnmarshalExact(&p); e != nil {
				return InputError("the profile settings could not be applied: a value has the wrong type for its field")
			}
			if sp, _ := c.Flags().GetString("sqlite-path"); sp != "" {
				p.Connection.Database = sp
			}
			if jp, _ := c.Flags().GetString("jsonl-path"); jp != "" {
				p.Connection.Database = jp
			}
			if p.Type == LedgerProfileType {
				if location, _ := c.Flags().GetString("ledger"); location != "" {
					p.Connection.Database = location
				}
				if !update {
					p.ReadOnly = true
				}
			}
			var keys []newKey
			if interactive {
				// A key and a trust list that disagree would save a profile
				// that cannot record: refused before the first question.
				if !update {
					if p.Name != "" {
						if e := checkNewProfileName(p.Name); e != nil {
							return e
						}
					}
					if e := checkGivenKeysTrusted(p); e != nil {
						return e
					}
					if e := checkNewCheckpointKeyAllowed(p, p.LogID); e != nil {
						return e
					}
				}
				reader := bufio.NewReader(c.InOrStdin())
				// Prompt only for fields the selected backend needs; SQLite and
				// MySQL are peers, so neither backend's connection fields are asked
				// for the other.
				type prompt struct {
					label  string
					target *string
				}
				prompts := []prompt{{"Name", &p.Name}}
				switch p.Type {
				case LedgerProfileType:
					prompts = append(prompts, prompt{"Ledger directory or URL", &p.Connection.Database})
				case "sqlite":
					prompts = append(prompts, prompt{"SQLite database file path", &p.Connection.Database})
				case "jsonl":
					prompts = append(prompts, prompt{"Directory to keep records in", &p.Connection.Database})
				case RemoteProfileType:
					prompts = append(prompts, prompt{"Base URL", &p.Connection.URL}, prompt{"The node's own full peer id (64 hex)", &p.Connection.RequesterID})
				default:
					prompts = append(prompts, prompt{"MySQL host", &p.Connection.Host}, prompt{"Database", &p.Connection.Database})
				}
				if p.Type != LedgerProfileType {
					prompts = append(prompts, prompt{"Log ID (optional for artifact-only)", &p.LogID})
				}
				if p.Type == "mysql" {
					prompts = append(prompts, prompt{"MySQL user", &p.Credentials.Username})
				}
				// ask puts one question until its answer passes check: a wrong
				// answer costs that question only, never the ones before it.
				ask := func(item prompt, check func(string) error) error {
					if *item.target != "" {
						return nil
					}
					for {
						if _, e := fmt.Fprint(c.ErrOrStderr(), item.label+": "); e != nil {
							return e
						}
						s, e := readLine(c.Context(), reader)
						if c.Context().Err() != nil {
							return InputError("profile create --interactive was interrupted before its questions were answered, so no profile was saved")
						}
						if e != nil {
							return InputError("guided configuration requires input; use flags for automation")
						}
						answer := strings.TrimSpace(s)
						if check != nil {
							if bad := check(answer); bad != nil {
								if _, e := fmt.Fprintln(c.ErrOrStderr(), SafeError(bad)); e != nil {
									return e
								}
								continue
							}
						}
						*item.target = answer
						return nil
					}
				}
				for _, item := range prompts {
					var check func(string) error
					switch item.target {
					case &p.Name:
						if !update {
							check = checkNewProfileName
						}
					case &p.LogID:
						if p.Type != LedgerProfileType {
							check = func(id string) error {
								if e := checkLogID(id); e != nil || update {
									return e
								}
								return checkNewCheckpointKeyAllowed(p, id)
							}
						}
					case &p.Connection.Database:
						switch p.Type {
						case "jsonl":
							check = checkRecordsDirectory
						case "sqlite":
							check = checkDatabaseFile
						case LedgerProfileType:
							check = func(location string) error {
								if e := checkNotBlank(location); e != nil {
									return e
								}
								parsed, e := parseLedgerLocation(location)
								if e == nil && parsed.scheme != "" && p.Credentials.Password == (Secret{}) {
									e = InputError("a server ledger needs its password: give a directory, or stop and run again with --mysql-password-file FILE")
								}
								return e
							}
						default:
							check = checkNotBlank
						}
					case &p.Connection.Host:
						check = checkNotBlank
					case &p.Connection.URL:
						check = func(url string) error {
							var q Profile
							q.Connection.URL, q.Connection.RequesterID = url, strings.Repeat("0", 64)
							return validateRemoteConnection(q)
						}
					case &p.Connection.RequesterID:
						check = func(id string) error {
							if !Hex64.MatchString(id) {
								return InputError("the node's full peer id is 64 lowercase hex characters")
							}
							return nil
						}
					}
					if e := ask(item, check); e != nil {
						return e
					}
				}
				// The directory is kept by its full path, so the profile works
				// from wherever the next command runs.
				if (p.Type == "jsonl" || p.Type == "sqlite") && !update && p.Connection.Database != "" {
					full, e := fullPath(p.Connection.Database)
					if e != nil {
						return e
					}
					p.Connection.Database = full
				}
				// A server ledger also has a name and a database user.
				if p.Type == LedgerProfileType && strings.Contains(p.Connection.Database, "://") {
					if e := ask(prompt{"Ledger name", &p.LogID}, func(name string) error {
						if !ledgerNamePattern.MatchString(name) {
							return ledgerRefusal("error.ledger.name")
						}
						return nil
					}); e != nil {
						return e
					}
					if e := ask(prompt{"Database user", &p.Credentials.Username}, checkNotBlank); e != nil {
						return e
					}
				}
				// A jsonl profile with a log ID must say who keeps the log: the
				// core guesses neither a plugin nor the core.
				if !update && p.OwnerUndeclared() {
					if e := ask(prompt{"Who keeps the log (cll, store or a plugin's name)", &p.Log}, func(owner string) error {
						if !validLogOwner(owner) {
							return InputError("who keeps the log is cll, store or the name of a plugin")
						}
						if owner != LogCLL && owner != LogStore {
							if found, _ := discoverPluginFor(owner); len(found) == 0 {
								return InputError("no plugin " + owner + " is installed: answer cll or store, or install the plugin first with `capsulectl plugin install`")
							}
						}
						q := p
						q.Log = owner
						if e := checkNewCheckpointKeyAllowed(q, q.LogID); e != nil {
							return e
						}
						return checkOwnerAgainstStore(c.Context(), q)
					}); e != nil {
						return e
					}
				}
				// The store log and a plugin's log carry the operator.
				if p.HasPluginLog() {
					if e := ask(prompt{"Operator (who signs the log's records)", &p.Operator}, func(s string) error {
						if !operatorVisible(s) {
							return InputError("the operator needs at least one visible character")
						}
						return nil
					}); e != nil {
						return e
					}
				}
				if (p.Type == "jsonl" || p.Type == "sqlite" || p.Type == "mysql") && !update && p.LogPlugin() == "" {
					var e error
					if keys, e = guidedKeys(&p, func(target *string, check func(string) error) error {
						return ask(prompt{"Signing key file (Enter makes new keys beside the profile)", target}, check)
					}); e != nil {
						return e
					}
				}
			}
			// A ledger has one name, its log ID and namespace; a directory's
			// is fixed.
			if p.Type == LedgerProfileType && !update {
				if p.LogID == "" && !strings.Contains(p.Connection.Database, "://") {
					p.LogID = ledgerName
				}
				if !c.Flags().Changed("namespace") {
					p.Namespace = p.LogID
				}
			}
			// A witness endpoint and its public key travel together: never write a
			// profile whose every witnessed milestone is bound to fail.
			if update && c.Flags().Changed("checkpoint-endpoint") && !c.Flags().Changed("checkpoint-public-key") && p.Checkpoint.Endpoint != "" {
				return Hint(ErrInput, "--checkpoint-endpoint needs --checkpoint-public-key <64-hex Ed25519 key> in the same call: the key identifies that witness")
			}
			if e := checkWitnessConfig(p); e != nil {
				return e
			}
			// Only a value given now is checked and made absolute: an update of
			// another field leaves the stored one exactly as it is.
			if c.Flags().Changed("countersign-directory") && p.Countersign.Directory != "" {
				if _, e := validateDirectory(p.Countersign.Directory); e != nil {
					return Hint(ErrInput, "--countersign-directory must be an absolute HTTPS URL without embedded credentials or a fragment, or a file path")
				}
				// A file is kept by its absolute path, so the directory never
				// depends on where a command runs from.
				if !strings.Contains(p.Countersign.Directory, "://") {
					abs, e := filepath.Abs(p.Countersign.Directory)
					if e != nil {
						return e
					}
					p.Countersign.Directory = abs
				}
			}
			if c.Flags().Changed("rules-checker") {
				path, _ := c.Flags().GetString("rules-checker")
				if e := pinRulesChecker(&p, path); e != nil {
					return e
				}
			}
			var wordingNotice string
			if c.Flags().Changed("wording") {
				path, _ := c.Flags().GetString("wording")
				n, e := pinWording(&p, path)
				if e != nil {
					return e
				}
				wordingNotice = n
			}
			// The log's owner is declared when the profile is made, and a jsonl
			// profile with a log_id must say it (the core guesses neither a plugin
			// nor the core). It never changes afterwards: the other owner would
			// not see the log. A profile saved without one may declare it once,
			// as may one over a store the older owner marker covers.
			if p.OwnerUndeclared() {
				return InputError("--log is required for a jsonl profile with a log_id: cll (the core's plain log), store (the core's evidence log, which can answer evidence requests) or the name of the plugin that keeps it")
			}
			if update && before.LogID != "" && before.LogOwner() != p.LogOwner() && !before.OwnerUndeclared() && !storeRecordsOwner(c.Context(), p) && !legacyUnowned(c.Context(), before) {
				return InputError("a profile's log stays with the owner it was made with (log: " + FirstNonEmpty(before.LogOwner(), LogCLL) + "); make a new profile for the other")
			}
			p.Operator = normalizeOperator(p.Operator)
			if p.OperatorMissing() {
				return InputError("--operator is required for a profile whose log a plugin keeps: the plugin writes it into every record it seals")
			}
			// The store is read only when the profile is new or now names another
			// owner, type or file: an update of anything else (a witness endpoint, say)
			// opens no database, and the write guard covers the rest.
			if !update || before.LogOwner() != p.LogOwner() || before.Type != p.Type || before.Connection.Database != p.Connection.Database {
				if e := checkOwnerAgainstStore(c.Context(), p); e != nil {
					return e
				}
			}
			if update && interactive {
				release, e := lockProfiles(retire.lockHeld)
				if e != nil {
					return e
				}
				defer func() { err = errors.Join(err, release()) }()
				if e = unchangedProfile(before); e != nil {
					return e
				}
			}
			// Say what a new profile cannot do, or still lacks, before it is saved.
			if interactive && !update {
				if note := guidedMissing(p); note != "" {
					if _, e := fmt.Fprintln(c.ErrOrStderr(), note); e != nil {
						return e
					}
				}
			}
			if e := saveWithKeys(p, update, keys); e != nil {
				return e
			}
			if len(keys) > 0 {
				paths := make([]string, len(keys))
				for i, k := range keys {
					paths[i] = k.path
				}
				if _, e := fmt.Fprintf(c.ErrOrStderr(), "New keys are in %s. Keep the .seed files private: whoever has them can sign as you.\n", strings.Join(paths, " and ")); e != nil {
					return e
				}
			}
			if interactive && !update {
				if next := guidedNextSteps(programName(c), p, time.Now()); next != "" {
					if _, e := fmt.Fprint(c.ErrOrStderr(), next); e != nil {
						return e
					}
					// The plain result then names no other next step.
					if c.Annotations == nil {
						c.Annotations = map[string]string{}
					}
					c.Annotations[stepsPrinted] = "yes"
				}
			}
			result := map[string]string{"profile": p.Name, "status": "saved"}
			if wordingNotice != "" {
				result["wording_notice"] = wordingNotice
			}
			return Output(c, result)
		}
		group.AddCommand(c)
	}
	return group
}

// newKey is a signing key the guided set-up makes: written only when the
// profile that names it is about to be saved.
type newKey struct {
	path string
	seed []byte
}

func checkNewProfileName(name string) error {
	path, e := ProfilePath(name)
	if e != nil {
		return e
	}
	if _, e := os.Lstat(path); e == nil {
		return InputError("a profile with that name already exists: give another name")
	}
	return nil
}

func checkLogID(id string) error {
	if id != "" && !LogName.MatchString(id) {
		return InputError("a log ID is lowercase letters, digits and the characters . _ : / - , starting with a letter or digit, at most 191 characters")
	}
	return nil
}

func checkRecordsDirectory(dir string) error {
	full, e := fullPath(dir)
	if dir == "" || e != nil {
		return InputError("name a directory to keep records in")
	}
	// Any other error (a file on the way, no permission) would stop store init.
	info, e := os.Stat(full)
	if (e == nil && !info.IsDir()) || (e != nil && !errors.Is(e, os.ErrNotExist)) {
		return InputError("that path cannot be a directory (a file is in the way, or it cannot be read): name a directory to keep records in")
	}
	return nil
}

func checkDatabaseFile(path string) error {
	full, e := fullPath(path)
	if path == "" || e != nil {
		return InputError("name a file for the SQLite database")
	}
	info, e := os.Stat(full)
	if (e == nil && info.IsDir()) || (e != nil && !errors.Is(e, os.ErrNotExist)) {
		return InputError("that path cannot be a database file (it is a directory, or it cannot be read): name a file for the SQLite database")
	}
	// The database file is made by store init; its directory is not.
	if info, e := os.Stat(filepath.Dir(full)); e != nil || !info.IsDir() {
		return InputError("the directory for that database file does not exist: make it first, or name a file in one that does")
	}
	return nil
}

// fullPath is path as typed at a prompt, made absolute; no shell has expanded
// a leading ~/ there.
func fullPath(path string) (string, error) {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		home, e := os.UserHomeDir()
		if e != nil {
			return "", e
		}
		path = filepath.Join(home, rest)
	}
	return filepath.Abs(path)
}

func checkNotBlank(s string) error {
	if s == "" {
		return InputError("this answer is needed for the profile to work: give one, or press Ctrl-C to stop")
	}
	return nil
}

// guidedMissing is what a profile the guided set-up is about to save cannot
// do or does not have yet; empty when its next commands can record.
func guidedMissing(p Profile) string {
	switch {
	case p.ReadOnly && p.Type != LedgerProfileType && p.Type != RemoteProfileType:
		return "A read-only profile records nothing."
	case p.Type == LedgerProfileType:
		return "A ledger profile only reads: it records nothing."
	case p.Type == RemoteProfileType:
		return "A " + RemoteProfileType + " profile reads another node's records: it records nothing."
	case p.LogPlugin() != "":
		return "capsulectl cannot tell whether the " + p.LogPlugin() + " plugin keeps logs: this log may need that plugin's own set-up."
	case p.LogID == "":
		return "Without a log ID this profile only keeps files and cannot publish. To publish, make a profile with a log ID."
	case p.Type == "mysql" && p.Credentials.Password == (Secret{}):
		return "No MySQL password is set. If the server asks for one, add it: capsulectl profile update --profile " + p.Name + " --mysql-password-file FILE"
	}
	return ""
}

func publicKeyOf(secret Secret) (ed25519.PublicKey, error) {
	private, e := PrivateKey(secret)
	if e != nil {
		return nil, e
	}
	public, ok := private.Public().(ed25519.PublicKey)
	if !ok {
		return nil, InputError("the signing key does not hold an Ed25519 seed (64 hex characters)")
	}
	return public, nil
}

// checkGivenKeysTrusted refuses a signing or checkpoint key given by flag
// that its non-empty trust list leaves out.
func checkGivenKeysTrusted(p Profile) error {
	for _, k := range []struct {
		secret  Secret
		trusted []string
		flag    string
	}{
		{p.Signing, p.TrustedKeys, "--trusted-key"},
		{p.Checkpoint.Signing, p.Checkpoint.TrustedKeys, "--checkpoint-trusted-key"},
	} {
		if k.secret == (Secret{}) || len(k.trusted) == 0 {
			continue
		}
		public, e := publicKeyOf(k.secret)
		if e != nil {
			return e
		}
		if !trustsKey(k.trusted, public) {
			return InputError(k.flag + " does not list the public key of the signing key you gave: add it, or leave " + k.flag + " out to have it trusted")
		}
	}
	return nil
}

// trustsKey compares keys as bytes: a list may spell them in capitals.
func trustsKey(trusted []string, public ed25519.PublicKey) bool {
	keys, _, e := parseCheckpointKeys(trusted)
	return e == nil && slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool { return k.Equal(public) })
}

// checkNewCheckpointKeyAllowed refuses a checkpoint trust list with no key,
// on a profile whose new checkpoint key the set-up would make.
func checkNewCheckpointKeyAllowed(p Profile, logID string) error {
	local := p.Type == "jsonl" || p.Type == "sqlite" || p.Type == "mysql"
	// A jsonl profile has no owner until it is named, and a plugin may be;
	// sqlite and mysql with none are the core's.
	p.LogID = logID // the answer being checked: who owns the log depends on it
	core := p.LogPlugin() == "" && (p.Type != "jsonl" || p.Log != "")
	if local && core && logID != "" && p.Checkpoint.Signing == (Secret{}) && len(p.Checkpoint.TrustedKeys) > 0 {
		return InputError("--checkpoint-trusted-key needs --checkpoint-signing-key-file: a new checkpoint key would not be on your list")
	}
	return nil
}

// guidedNextSteps is what to paste next to get from a profile the guided
// set-up saved to a record that verifies; empty for a profile that cannot
// record. The lines paste into bash and zsh: no comments, and the request
// file is written literally.
func guidedNextSteps(program string, p Profile, now time.Time) string {
	local := p.Type == "jsonl" || p.Type == "sqlite" || p.Type == "mysql"
	if !local || p.ReadOnly || p.LogID == "" || p.LogPlugin() != "" {
		return ""
	}
	operator := p.Operator
	if operator == "" {
		operator = "My Org"
	}
	request, e := json.Marshal(map[string]any{
		"spec_version": "capsule-seal-request/v1",
		"capsule": map[string]string{"ActionID": "first-action", "ActionType": "fyi", "Operator": operator,
			"Developer": "my-agent", "Timestamp": now.UTC().Format("2006-01-02T15:04:05Z")},
		"payload": map[string]string{"note": "hello"},
	})
	if e != nil {
		return ""
	}
	// Each line runs only if the one before it did, so an older bundle is
	// never verified in place of a record that was not made. The files go in
	// a new directory: nothing of the person's is written over.
	return "Next, paste these lines to make a first record and verify it. They add one test record to your log:\n\n" +
		program + " store init --profile " + p.Name + " &&\n" +
		"FIRST=$(mktemp -d \"$PWD/first-record.XXXXXX\") &&\n" +
		"cat > \"$FIRST/request.json\" <<'JSON' &&\n" + string(request) + "\nJSON\n" +
		"PUBLISHED=$(" + program + " publish --profile " + p.Name + " --request \"$FIRST/request.json\") &&\n" +
		"CAPSULE_ID=$(printf '%s' \"$PUBLISHED\" | sed -n 's/.*\"capsule_id\":\"\\([0-9a-f]*\\)\".*/\\1/p') && [ -n \"$CAPSULE_ID\" ] &&\n" +
		program + " cll checkpoint create --profile " + p.Name + " &&\n" +
		program + " bundle --profile " + p.Name + " --root \"$CAPSULE_ID\" --out \"$FIRST/bundle.json\" &&\n" +
		program + " verify --bundle \"$FIRST/bundle.json\"\n\n"
}

// guidedKeys gives a new local profile the keys its next commands need: the
// signing key the person names, or new ones beside the profile, and the
// checkpoint key, never the signing key, when the profile has a log. Each
// public key is trusted.
func guidedKeys(p *Profile, ask func(*string, func(string) error) error) ([]newKey, error) {
	dir, e := ProfilesDir()
	if e != nil {
		return nil, e
	}
	var made []newKey
	generate := func(kind string) (Secret, ed25519.PublicKey, error) {
		public, private, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return Secret{}, nil, e
		}
		path := filepath.Join(dir, p.Name+"."+kind+".seed")
		for n := 2; ; n++ {
			if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
				break
			} else if e != nil {
				return Secret{}, nil, e
			}
			path = filepath.Join(dir, p.Name+"."+kind+"-"+strconv.Itoa(n)+".seed")
		}
		made = append(made, newKey{path, private.Seed()})
		return Secret{File: path}, public, nil
	}
	if p.Signing == (Secret{}) {
		var path string
		if e := ask(&path, func(s string) error {
			// A --trusted-key list is kept as given: only a key on it can record.
			if s == "" {
				if len(p.TrustedKeys) > 0 {
					return InputError("new keys would not be on your --trusted-key list: name the signing key file of a listed key")
				}
				return nil
			}
			var public ed25519.PublicKey
			full, e := fullPath(s)
			if e == nil {
				public, e = publicKeyOf(Secret{File: full})
			}
			if e != nil {
				return InputError("that is not a readable signing key file (as `key generate` writes): give another, or Enter to make new keys")
			}
			if len(p.TrustedKeys) > 0 && !trustsKey(p.TrustedKeys, public) {
				return InputError("that key is not on your --trusted-key list: name the signing key file of a listed key")
			}
			return nil
		}); e != nil {
			return nil, e
		}
		var public ed25519.PublicKey
		if path == "" {
			if p.Signing, public, e = generate("signing"); e != nil {
				return nil, e
			}
		} else {
			full, e := fullPath(path)
			if e != nil {
				return nil, e
			}
			p.Signing = Secret{File: full}
			if public, e = publicKeyOf(p.Signing); e != nil {
				return nil, e
			}
		}
		if len(p.TrustedKeys) == 0 {
			p.TrustedKeys = []string{hex.EncodeToString(public)}
		}
	} else if len(p.TrustedKeys) == 0 {
		public, e := publicKeyOf(p.Signing)
		if e != nil {
			return nil, e
		}
		p.TrustedKeys = []string{hex.EncodeToString(public)}
	}
	if p.LogID != "" && p.Checkpoint.Signing == (Secret{}) {
		// Never write over a list the person gave.
		if len(p.Checkpoint.TrustedKeys) > 0 {
			return nil, InputError("--checkpoint-trusted-key needs --checkpoint-signing-key-file: a new checkpoint key would not be on your list")
		}
		secret, public, e := generate("checkpoint")
		if e != nil {
			return nil, e
		}
		p.Checkpoint.Signing = secret
		p.Checkpoint.TrustedKeys = []string{hex.EncodeToString(public)}
	} else if p.LogID != "" && len(p.Checkpoint.TrustedKeys) == 0 {
		public, e := publicKeyOf(p.Checkpoint.Signing)
		if e != nil {
			return nil, e
		}
		p.Checkpoint.TrustedKeys = []string{hex.EncodeToString(public)}
	}
	return made, nil
}

// saveWithKeys writes the new seed files and then the profile, and takes the
// files back when no profile naming them was written.
func saveWithKeys(p Profile, replace bool, keys []newKey) (err error) {
	var written []string
	placed := false
	defer func() {
		// A profile that is in place names these keys, even when the save then
		// failed: they stay.
		if err != nil && !placed {
			for _, path := range written {
				err = errors.Join(err, os.Remove(path))
			}
		}
	}()
	for _, k := range keys {
		if e := os.MkdirAll(filepath.Dir(k.path), 0o700); e != nil {
			return e
		}
		if e := writeSeedFile(k.path, k.seed); e != nil {
			return e
		}
		written = append(written, k.path)
	}
	placed, err = saveProfile(p, replace)
	return err
}

// profileTypes are the values --type takes.
var profileTypes = []string{"jsonl", "sqlite", "mysql", LedgerProfileType, RemoteProfileType}

// profileTypeUsage is --type's help.
var profileTypeUsage = "Where records are stored: " + strings.Join(profileTypes, ", ") + " (jsonl is a local directory)"

// profileFieldUsage is the help of the flags that set one profile field.
var profileFieldUsage = map[string]string{
	"type":                  profileTypeUsage,
	"log-id":                "The log's name, fixed once records are in it",
	"namespace":             "The name records are kept under inside the storage",
	"mysql-host":            "MySQL server host",
	"mysql-database":        "MySQL database name",
	"mysql-tls":             "MySQL TLS: true or false",
	"mysql-user":            "MySQL user name",
	"checkpoint-endpoint":   "Witness that countersigns checkpoints (URL); needs --checkpoint-public-key",
	"checkpoint-public-key": "The witness's Ed25519 public key (64 hex)",
	"operator":              "The operator named in each record: who runs the agent",
	"clock-tolerance":       "How far another party's clock may differ, such as 5m",
	"url":                   "Base URL of a " + RemoteProfileType + " profile's node",
	"requester-id":          "The node's own full peer id (64 hex), for a " + RemoteProfileType + " profile",
}

// profileCreateExample is a first record from nothing to verified: the
// README's "Set up", "Record", "Show" and "Verify" blocks
// (capsulectl/README.md).
const profileCreateExample = `  SIGNING_PUBLIC_KEY=$(capsulectl key generate -o signing.seed | sed -n 's/.*"public_key":"\([0-9a-f]*\)".*/\1/p')
  CHECKPOINT_PUBLIC_KEY=$(capsulectl key generate -o checkpoint.seed | sed -n 's/.*"public_key":"\([0-9a-f]*\)".*/\1/p')
  capsulectl profile create --name me --type jsonl --jsonl-path "$PWD/store" --log-id my-log \
    --log store --operator "My Org" \
    --signing-key-file "$PWD/signing.seed" --trusted-key "$SIGNING_PUBLIC_KEY" \
    --checkpoint-signing-key-file "$PWD/checkpoint.seed" --checkpoint-trusted-key "$CHECKPOINT_PUBLIC_KEY"
  capsulectl store init --profile me

  cat > seal.json <<JSON
  {"spec_version": "capsule-seal-request/v1",
   "capsule": {"ActionID": "first-action", "ActionType": "fyi", "Operator": "My Org",
               "Developer": "my-agent", "Timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"},
   "payload": {"note": "hello"}}
JSON
  CAPSULE_ID=$(capsulectl publish --profile me --request seal.json | sed -n 's/.*"capsule_id":"\([0-9a-f]*\)".*/\1/p')
  capsulectl cll checkpoint create --profile me

  capsulectl bundle --profile me --root "$CAPSULE_ID" --out bundle.json
  capsulectl verify --bundle bundle.json`

// defaultProfileType is the type a profile gets when none is named: the local
// directory for a person being asked (--interactive) with no --mysql-* flag,
// else mysql, as before.
func defaultProfileType(c *cobra.Command, update, interactive bool) string {
	if update || !interactive {
		return "mysql"
	}
	mysql := false
	c.Flags().Visit(func(f *pflag.Flag) { mysql = mysql || strings.HasPrefix(f.Name, "mysql-") })
	if mysql {
		return "mysql"
	}
	return "jsonl"
}

// readLine reads one line, or stops when ctx ends: Ctrl-C cancels the
// command's context, and a blocked read would not see it.
func readLine(ctx context.Context, r *bufio.Reader) (string, error) {
	type line struct {
		text string
		err  error
	}
	got := make(chan line, 1)
	go func() {
		s, err := r.ReadString('\n')
		got <- line{s, err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case l := <-got:
		return l.text, l.err
	}
}
