// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// A plugin may declare a checker for the card a served History answer
// carries (docs/PLUGINS.md, History checkers). The cli-plugin/v1 handshake
// carries it as an optional member that an older capsulectl ignores:
//
//	"history_checkers": [{"token": "standard_history/1"}]
//
// For a token a checker is declared for, `verify --history` hands the reply's
// card bytes to `<launcher> history-check <token>` on stdin and reads one
// answer from stdout. The checker, not the core, decides whether the card is
// acceptable: the core keeps its own signature, binding and verdict logic and
// prints the checker's property rows without naming them.
//
// The answer decides ACCEPTED, so a checker loads only from the built-in
// plugin roots, never from roots CAPSULECTL_PLUGIN_ROOTS names, and is
// executed from the resolved path the trust check judged at dispatch. A
// token declared by two launchers, a declaration the core cannot read, and a
// checker that fails or answers invalidly all leave the card not checked:
// never accepted: the core has no check of its own.
const (
	historyCheckerSchema  = "history-checker-result/v0"
	historyCheckerCommand = "history-check"

	HistoryCheckAccept     = "accept"
	HistoryCheckRefuse     = "refuse"
	HistoryCheckNotChecked = "not_checked"

	historyCheckerMaxOutput = 1 << 20
)

// historyCheckerTimeout bounds one checker run; a test shortens it.
var historyCheckerTimeout = 10 * time.Second

// historyCardDecision is what checking a card came to: the decision, the
// property rows to print.
type historyCardDecision struct {
	Decision   string
	Properties map[string]string
}

func notCheckedCard() historyCardDecision {
	return historyCardDecision{Decision: HistoryCheckNotChecked}
}

// historyChecker is a launcher that declared a checker: the path discovery
// found it by and the resolved path the trust check judged.
type historyChecker struct {
	path    string
	checked string
	// file is the executable that made the declaration; a launcher
	// replaced since is another file and runs nothing.
	file os.FileInfo
}

// historyCheckerResolution is what discovery found for one token: a checker,
// or that the token cannot be checked (two launchers declare it, or a
// declaration for it is unreadable). A token with neither has no declaration
// at all, and its card is not checked.
type historyCheckerResolution struct {
	checker  *historyChecker
	unusable bool
}

// parseHistoryCheckers reads a handshake's history_checkers member. It
// returns the routed tokens declared and the routed tokens a malformed entry
// names. An absent or null member declares nothing; a member that is not an
// array, or an entry that names no token, cannot be attributed to a token, so
// it makes every routed token unusable. A token the core does not route is
// ignored.
func parseHistoryCheckers(raw json.RawMessage) (declared, invalid []string) {
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, nil
	}
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return nil, historyCheckerTokens
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		// An entry that repeats a member, or whose token is not a JSON
		// string (null included), names no token.
		var members map[string]json.RawMessage
		if checkNoDuplicateMembers(json.NewDecoder(bytes.NewReader(entry))) != nil || json.Unmarshal(entry, &members) != nil {
			return nil, historyCheckerTokens
		}
		var token string
		if !bytes.HasPrefix(bytes.TrimSpace(members["token"]), []byte(`"`)) || json.Unmarshal(members["token"], &token) != nil {
			return nil, historyCheckerTokens
		}
		if !isHistoryCheckerToken(token) {
			continue
		}
		if len(members) != 1 {
			invalid = append(invalid, token)
		} else if !seen[token] {
			seen[token] = true
			declared = append(declared, token)
		}
	}
	return declared, invalid
}

func isHistoryCheckerToken(token string) bool {
	for _, t := range historyCheckerTokens {
		if t == token {
			return true
		}
	}
	return false
}

// historyCheckersMember is a plugin's own handshake member for the tokens it
// checks (PluginMetadata.HistoryCheckers).
func historyCheckersMember(tokens []string) json.RawMessage {
	if len(tokens) == 0 {
		return nil
	}
	entries := make([]map[string]string, 0, len(tokens))
	for _, t := range tokens {
		entries = append(entries, map[string]string{"token": t})
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return nil
	}
	return raw
}

// discoverHistoryCheckers scans the built-in plugin roots, never the roots
// CAPSULECTL_PLUGIN_ROOTS names, and returns what each token resolves to. It
// looks at every launcher before any name is deduplicated, so a launcher that
// shadows another's name cannot hide its declaration; one launcher seen twice
// (a root linked into another) counts once.
func discoverHistoryCheckers(ctx context.Context) map[string]historyCheckerResolution {
	found := map[string]historyCheckerResolution{}
	roots := PresentationRoots()
	seen := map[string]bool{}
	mark := func(token string, c *historyChecker) {
		r := found[token]
		if r.checker != nil || r.unusable || c == nil {
			found[token] = historyCheckerResolution{unusable: true}
			return
		}
		found[token] = historyCheckerResolution{checker: c}
	}
	// The launchers of one root are asked side by side, so several that hang
	// cost one wait, and judged in the order they were found.
	type launcher struct {
		name, path, checked string
		before              os.FileInfo
		info                pluginInfo
		err                 error
		replaced            bool
	}
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		var launchers []*launcher
		var asked sync.WaitGroup
		for _, entry := range entries {
			if ctx.Err() != nil {
				break
			}
			base := entry.Name()
			name := strings.TrimPrefix(base, pluginLauncherPrefix)
			// A name `plugin install` would refuse, or a core command's, is
			// never a plugin and never decides a card.
			if !strings.HasPrefix(base, pluginLauncherPrefix) || strings.HasSuffix(base, ".d") || !pluginNameGrammar.MatchString(name) || coreCommandNames()[name] {
				continue
			}
			path := filepath.Join(root, base)
			checked, err := checkedTrustedPathUnder(path, roots)
			if err != nil || seen[checked] {
				continue
			}
			before, err := os.Stat(checked)
			if err != nil {
				continue
			}
			l := &launcher{name: name, path: path, checked: checked, before: before}
			launchers = append(launchers, l)
			asked.Add(1)
			go func() {
				defer asked.Done()
				l.info, l.err = pluginMetadataCtx(ctx, l.checked, l.path, l.name)
				after, err := os.Stat(l.checked)
				l.replaced = err != nil || !os.SameFile(l.before, after)
			}()
		}
		asked.Wait()
		if ctx.Err() != nil {
			return found
		}
		for _, l := range launchers {
			// A launcher replaced while it answered, whatever it answered,
			// cannot be tied to what it declared: every routed token is
			// unusable.
			if l.replaced {
				seen[l.checked] = true
				for _, token := range historyCheckerTokens {
					mark(token, nil)
				}
				continue
			}
			if l.err != nil || seen[l.checked] {
				continue
			}
			// Marked only once the handshake held, so an alias that fails
			// the name check cannot hide the launcher it links to.
			seen[l.checked] = true
			declared, invalid := parseHistoryCheckers(l.info.HistoryCheckers)
			for _, token := range invalid {
				mark(token, nil)
			}
			for _, token := range declared {
				mark(token, &historyChecker{path: l.path, checked: l.checked, file: l.before})
			}
		}
	}
	return found
}

// checkHistoryCard hands a card to the checker declared for its token. With
// none declared, or when anything goes wrong, the card is not checked: the
// core has no check of its own.
func checkHistoryCard(ctx context.Context, token string, card []byte) historyCardDecision {
	if ctx == nil {
		ctx = context.Background()
	}
	found := discoverHistoryCheckers(ctx)
	if ctx.Err() != nil {
		// A cancelled run is neither accepted nor checked.
		return notCheckedCard()
	}
	if r := found[token]; r.checker != nil {
		return runHistoryChecker(ctx, r.checker, token, card)
	}
	return notCheckedCard()
}

// runHistoryChecker runs the checker on card. It never errors: a checker
// that cannot answer leaves the card not checked.
func runHistoryChecker(ctx context.Context, c *historyChecker, token string, card []byte) historyCardDecision {
	if ctx == nil {
		ctx = context.Background()
	}
	// The launcher is judged again now, and must still be the one that made
	// the declaration, so a path that lost its trust or was swapped since
	// discovery runs nothing.
	checked, err := checkedTrustedPathUnder(c.path, PresentationRoots())
	if err != nil || checked != c.checked {
		return notCheckedCard()
	}
	if now, err := os.Stat(checked); err != nil || !os.SameFile(now, c.file) {
		return notCheckedCard()
	}
	ctx, cancel := context.WithTimeout(ctx, historyCheckerTimeout)
	defer cancel()
	cmd := launcherCommand(ctx, checked, c.path, historyCheckerCommand, token)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	cmd.Stdin = bytes.NewReader(card)
	stdout := &capWriter{n: historyCheckerMaxOutput}
	cmd.Stdout = stdout
	KillGroupOnCancel(cmd)
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil || stdout.overflow {
		return notCheckedCard()
	}
	d, err := parseHistoryCheckerAnswer(stdout.buf.Bytes())
	if err != nil {
		return notCheckedCard()
	}
	return d
}

// parseHistoryCheckerAnswer reads a checker's answer strictly: one JSON
// object with exactly the members schema, decision and properties, no member
// repeated, one of the three decisions, and properties an object of strings.
func parseHistoryCheckerAnswer(raw []byte) (historyCardDecision, error) {
	if !utf8.Valid(raw) || loneSurrogateEscape(raw) {
		return historyCardDecision{}, errors.New("invalid UTF-8 or a lone surrogate escape")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := checkNoDuplicateMembers(d); err != nil {
		return historyCardDecision{}, err
	}
	if _, err := d.Token(); err != io.EOF {
		return historyCardDecision{}, errors.New("more than one JSON value")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || len(top) != 3 {
		return historyCardDecision{}, errors.New("not an object of schema, decision and properties")
	}
	var schema string
	var out historyCardDecision
	if json.Unmarshal(top["schema"], &schema) != nil || schema != historyCheckerSchema {
		return out, errors.New("wrong schema")
	}
	if json.Unmarshal(top["decision"], &out.Decision) != nil {
		return out, errors.New("decision is not a string")
	}
	switch out.Decision {
	case HistoryCheckAccept, HistoryCheckRefuse, HistoryCheckNotChecked:
	default:
		return out, errors.New("unknown decision")
	}
	// Every row must be a JSON string as written: null would decode to an
	// empty string. (Invalid UTF-8 and lone surrogate escapes, which decoding
	// would replace with U+FFFD, are refused above; a real U+FFFD is fine.)
	var rows map[string]json.RawMessage
	if !bytes.HasPrefix(bytes.TrimSpace(top["properties"]), []byte("{")) || json.Unmarshal(top["properties"], &rows) != nil {
		return out, errors.New("properties is not an object")
	}
	out.Properties = make(map[string]string, len(rows))
	for name, value := range rows {
		var s string
		if !bytes.HasPrefix(bytes.TrimSpace(value), []byte(`"`)) || json.Unmarshal(value, &s) != nil {
			return out, errors.New("a property is not a string")
		}
		out.Properties[name] = s
	}
	return out, nil
}

// loneSurrogateEscape reports a \u escape of a surrogate that is not half of
// a pair. A backslash occurs only inside a JSON string, so the whole text can
// be scanned.
func loneSurrogateEscape(raw []byte) bool {
	hex4 := func(i int) (rune, bool) {
		if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
			return 0, false
		}
		v, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		return rune(v), err == nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		if i+1 < len(raw) && raw[i+1] != 'u' {
			i++
			continue
		}
		r, ok := hex4(i)
		switch {
		case !ok:
			return true
		case r >= 0xD800 && r < 0xDC00:
			if low, ok := hex4(i + 6); !ok || low < 0xDC00 || low > 0xDFFF {
				return true
			}
			i += 11
		case r >= 0xDC00 && r <= 0xDFFF:
			return true
		default:
			i += 5
		}
	}
	return false
}
