// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// A profile may pin an external check: a command the user chose, run at
// every action on the record of what is about to happen (check-plugin/v0,
// docs/CHECK-PLUGIN.md). Pinning is the user's policy (profile update
// --rules-checker FILE): the command's executable must live under a trusted
// plugin root and is pinned by its SHA-256. A checker that was swapped,
// fails, times out or reports anything else pauses the check, saying why. A
// pin without a protocol is the deal plugin's rules checker, which the deal
// plugin pins (dealcheck.PinRulesChecker).

const (
	ExternalCheckSchema = "external-check-result/v0"
	rulesTimeoutDefault = 10 * time.Second
	rulesTimeoutMax     = 60 * time.Second
	RulesMaxOutput      = 1 << 20
	RulesMaxExecutable  = 256 << 20
	ExternalCheckInput  = "external-check-input/v0"
	// The history a checker is given: the profile's sealed acts with an
	// amount, from every deal, sealed in the last rulesHistoryDays days, the
	// most recent rulesHistoryMax of them.
	RulesHistoryDays = 31
)

// rulesCheckerPin is the file `profile update --rules-checker` reads. The
// deal rules checker's own members (kind, definition digests, roles) are read
// only to refuse them here.
type rulesCheckerPin struct {
	Command      []string `json:"command"`
	Protocol     string   `json:"protocol,omitempty"`
	ApproverKeys []string `json:"approver_keys,omitempty"`
	SendPayload  bool     `json:"send_payload,omitempty"`
	Timeout      string   `json:"timeout,omitempty"`

	Kind              string          `json:"kind,omitempty"`
	DefinitionDigest  string          `json:"definition_digest,omitempty"`
	DefinitionDigests []string        `json:"definition_digests,omitempty"`
	Roles             json.RawMessage `json:"roles,omitempty"`
}

// rolesSet reports whether a pin's "roles" member holds roles: absent, null and
// {} all mean none were configured.
func rolesSet(raw json.RawMessage) bool {
	var roles map[string]json.RawMessage
	if err := json.Unmarshal(raw, &roles); err != nil {
		return len(raw) > 0 // not an object: something was configured, refuse it
	}
	return len(roles) > 0
}

var Hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// pinRulesChecker reads a pin file and pins its check plugin in p: the
// command, the SHA-256 of its executable, the timeout and the approvers. An
// empty path removes the pin.
func pinRulesChecker(p *Profile, path string) error {
	if path == "" {
		p.RulesChecker = ProfileRulesChecker{}
		return nil
	}
	raw, err := ReadInput(path)
	if err != nil {
		return err
	}
	var pin rulesCheckerPin
	if err = DecodeJSONAs("--rules-checker "+path, raw, &pin); err != nil {
		return err
	}
	if len(pin.Command) == 0 || !filepath.IsAbs(pin.Command[0]) {
		return InputError(`--rules-checker needs {"command": ["/absolute/path/to/checker", "arg", ...]}: the first element an absolute path`)
	}
	if _, err = RulesTimeout(pin.Timeout); err != nil {
		return err
	}
	if pin.Protocol == "" {
		return InputError("--rules-checker needs protocol " + CheckProtocol + ": a rules checker without a protocol is pinned by the deal plugin")
	}
	if pin.Protocol != CheckProtocol {
		return InputError("--rules-checker protocol must be " + CheckProtocol)
	}
	if pin.Kind != "" || pin.DefinitionDigest != "" || len(pin.DefinitionDigests) > 0 || rolesSet(pin.Roles) {
		return InputError("--rules-checker with protocol " + CheckProtocol + " takes no kind, definition digests or roles")
	}
	approvers, err := ParseKeys(pin.ApproverKeys)
	if err != nil {
		return err
	}
	// When the profile's signing key is readable now, refuse pinning it as an
	// approver; the approval path checks again with the key it signs with.
	if private, perr := PrivateKey(p.Signing); perr == nil {
		if err = checkNoOwnKey(approvers, private); err != nil {
			return err
		}
	}
	sum, err := TrustedExecutableDigest(pin.Command[0])
	if err != nil {
		return err
	}
	p.RulesChecker = ProfileRulesChecker{Command: pin.Command, SHA256: sum, Timeout: pin.Timeout,
		Protocol: pin.Protocol, ApproverKeys: pin.ApproverKeys, SendPayload: pin.SendPayload}
	return nil
}

func RulesTimeout(value string) (time.Duration, error) {
	if value == "" {
		return rulesTimeoutDefault, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 || d > rulesTimeoutMax {
		return 0, InputError("the rules checker's timeout must be a duration above 0 and at most 60s, such as 10s")
	}
	return d, nil
}

// TrustedExecutableDigest is the SHA-256 of an executable under a trusted
// plugin root, refused anywhere else (verifyTrustedPath).
func TrustedExecutableDigest(path string) (string, error) {
	checked, err := CheckedTrustedPath(path)
	if err != nil {
		return "", InputError("the rules checker must live under a trusted plugin root (" + strings.Join(trustedPluginRoots(), ", ") + "): " + err.Error())
	}
	// Read the checked path, not path: a link swapped after the check
	// reaches nothing hashed.
	f, err := os.Open(checked)
	if err != nil {
		return "", InputError("the rules checker cannot be read: " + err.Error())
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
