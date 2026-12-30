// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// pluginAPI is the handshake contract version. A plugin's cli-plugin-metadata
// must advertise exactly this; any other value is a loud dispatch failure rather
// than a silently-ignored plugin.
const PluginAPI = "cli-plugin/v1"

// pluginLauncherPrefix names a plugin launcher on a trusted path: capsulectl-<name>.
const pluginLauncherPrefix = "capsulectl-"

// trustedPluginRoots are the ONLY two directories a launcher may live in. Docker's
// plugin model is the reference: discovery scans fixed roots, never installs into
// the core, and refuses anything reachable through a world- or group-writable path.
func trustedPluginRoots() []string {
	if override := os.Getenv("CAPSULECTL_PLUGIN_ROOTS"); override != "" {
		return filepath.SplitList(override)
	}
	roots := []string{"/usr/local/lib/capsulectl/plugins"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		roots = append(roots, filepath.Join(home, ".local", "lib", "capsulectl", "plugins"))
	}
	return roots
}

// The ways a path fails the trust walk, wrapped in its error so a caller can
// tell them apart with errors.Is.
var (
	errNotRegularFile  = errors.New("not a regular file")
	errOutsideRoots    = errors.New("outside the trusted plugin roots")
	errNotTrustedOwner = errors.New("owned by neither the current user nor root")
	errWritable        = errors.New("writable by others")
)

// verifyTrustedPath rejects a launcher whose real path, or any directory between
// it and the matched trusted root (inclusive), is group-writable, other-writable,
// or owned by neither the current user nor root; and rejects any launcher whose
// resolved path escapes the trusted roots (so a symlink cannot redirect discovery
// to an untrusted target) or is not a regular file. The system root's parents
// are system directories, trusted by definition. The per-user root's are not:
// for a path under it, by name or once resolved, userRootAncestryProblems
// also checks every directory from $HOME down.
func VerifyTrustedPath(path string) error {
	_, err := CheckedTrustedPath(path)
	return err
}

// CheckedTrustedPath is VerifyTrustedPath returning the resolved path the
// checks judged. A caller opens or executes that path, never path itself:
// a symlink on path swapped after the check then reaches nothing it runs.
func CheckedTrustedPath(path string) (string, error) {
	return checkedTrustedPathUnder(path, trustedPluginRoots())
}

// verifyTrustedPathUnder is verifyTrustedPath against the given roots: the
// path must resolve inside one of them, and the walk stops at that root.
func verifyTrustedPathUnder(path string, roots []string) error {
	_, err := checkedTrustedPathUnder(path, roots)
	return err
}

// checkedTrustedPathUnder is CheckedTrustedPath against the given roots.
func checkedTrustedPathUnder(path string, roots []string) (string, error) {
	// Absolute from the start, so a relative path or root (a relative
	// CAPSULECTL_PLUGIN_ROOTS entry) compares like for like below.
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("cannot resolve %s: %w", path, err)
	}
	if info, err := os.Lstat(resolved); err != nil {
		return "", err
	} else if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is %w", resolved, errNotRegularFile)
	}
	realRoot := ""
	for _, root := range roots {
		absRoot, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		rr, err := filepath.EvalSymlinks(absRoot)
		if err != nil {
			continue
		}
		if resolved == rr || strings.HasPrefix(resolved, rr+string(os.PathSeparator)) {
			realRoot = rr
			break
		}
	}
	if realRoot == "" {
		return "", fmt.Errorf("%s resolves to %s, %w", path, resolved, errOutsideRoots)
	}
	// Walk from the launcher up to and including the trusted root: any directory
	// BETWEEN the root and the launcher (or the launcher itself) that is
	// group/other-writable or owned by neither the user nor root defeats the
	// trust. The per-user root's ancestry is checked after, for a path under
	// it by name or once resolved: a per-user root linked into the system
	// root is still the per-user root.
	uid := os.Getuid()
	for p := resolved; ; {
		if err := checkTrustedComponent(p, uid, false); err != nil {
			return "", err
		}
		if p == realRoot {
			break
		}
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	if problems := launcherHopProblems(path, resolved, realRoot, roots); len(problems) > 0 {
		return "", newAncestryError("the launcher "+path, problems)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && underUserRoot(path, resolved, userPluginRoot(home)) {
		if problems := userRootAncestryProblems(home); len(problems) > 0 {
			return "", newAncestryError("the plugin root "+userPluginRoot(home), problems)
		}
	}
	return resolved, nil
}

// insideHopRoots reports whether dir is in the root a launcher was found
// under (start) or the one it resolves into (realRoot): the hop check holds
// those to the strict rule and allows a root-owned sticky directory only
// outside both.
func insideHopRoots(dir, start, realRoot string) bool {
	in := func(root string) bool { return dir == root || strings.HasPrefix(dir, root+string(os.PathSeparator)) }
	return in(realRoot) || in(start)
}

// launcherHopProblems checks the symlink hops on path below the root it is
// found under. The walk above judges only the resolved path, so a directory
// that holds a hop but is not on it (R/capsulectl-x -> R/a/link -> R/b/x
// leaves R/a off it) is checked here: path is resolved again one name at a
// time from that root (lookupDirs), every directory a name is looked up in
// must pass checkTrustedComponent (strictly inside the root it was found
// under or resolves into; outside them a root-owned sticky directory is
// accepted, as for the per-user ancestry),
// and every link followed must be owned by the user or root. The lookup
// must also arrive at resolved. A directory above the root (an absolute
// link target passes through them) is left to the root's own rule: the
// system root's parents are trusted, and the per-user root's are judged by
// userRootAncestryProblems. A path under no root by name has no hops below
// one; its caller runs the resolved path all the same.
func launcherHopProblems(path, resolved, realRoot string, roots []string) []unsafePathProblem {
	abs, err := filepath.Abs(path)
	if err != nil {
		return []unsafePathProblem{{path: path, unresolved: true, err: err}}
	}
	under := func(p, dir string) bool { return strings.HasPrefix(p, dir+string(os.PathSeparator)) }
	start, rel := "", ""
	for _, root := range roots {
		lexical, err := filepath.Abs(root)
		if err != nil || !under(abs, lexical) {
			continue
		}
		if start, err = filepath.EvalSymlinks(lexical); err != nil {
			return []unsafePathProblem{{path: root, unresolved: true, err: fmt.Errorf("cannot resolve %s: %w", root, err)}}
		}
		rel, _ = filepath.Rel(lexical, abs)
		break
	}
	if start == "" {
		if !under(abs, realRoot) {
			return nil
		}
		start, _ = filepath.Rel(realRoot, abs)
		start, rel = realRoot, start
	}
	hops := 0
	var links []string
	got, dirs, err := lookupDirs(start, rel, &hops, &links)
	if err != nil {
		return []unsafePathProblem{{path: path, unresolved: true, err: fmt.Errorf("cannot resolve %s: %w", path, err)}}
	}
	if got != resolved {
		return []unsafePathProblem{{path: path, unresolved: true, err: fmt.Errorf("%s resolved to %s, then to %s: it changed during the check", path, resolved, got)}}
	}
	uid := os.Getuid()
	problems := linkOwnerProblems(links, uid)
	seen := map[string]bool{}
	for _, dir := range dirs {
		if seen[dir] {
			continue
		}
		seen[dir] = true
		if under(realRoot, dir) || under(start, dir) {
			continue
		}
		if err := checkTrustedComponent(dir, uid, !insideHopRoots(dir, start, realRoot)); err != nil {
			problems = append(problems, unsafePathProblem{path: dir, owner: errors.Is(err, errNotTrustedOwner), err: err})
		}
	}
	slices.SortFunc(problems, func(a, b unsafePathProblem) int { return strings.Compare(a.path, b.path) })
	return problems
}

// underUserRoot reports whether a launcher looked up as path, resolving to
// resolved, belongs to the per-user root userRoot: path names it under
// userRoot, or resolved lies under userRoot's own resolution.
func underUserRoot(path, resolved, userRoot string) bool {
	under := func(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+string(os.PathSeparator)) }
	if abs, err := filepath.Abs(path); err == nil && under(abs, userRoot) {
		return true
	}
	real, err := filepath.EvalSymlinks(userRoot)
	return err == nil && under(resolved, real)
}

// userRootAncestryProblems checks the directories another user could use to
// swap the per-user root: every directory a name is looked up in while
// $HOME/.local/lib/capsulectl/plugins resolves from $HOME, including those
// inside each symlink's target (so the holder of every hop of a symlink
// chain is seen), the resolved root itself, and the parents of each of
// these up to $HOME, or up to / for one outside $HOME. Each must pass
// checkTrustedComponent, with a root-owned sticky directory (such as /tmp)
// accepted, as install's full-path check accepts it. Every symlink followed
// must be owned by the user or root: in a sticky directory, which only
// stops others from replacing entries they do not own, a link another user
// owns is still theirs to repoint. No group is exempt: a
// group's name or gid proves nothing about who else is in it, so a stock
// Ubuntu (umask 002) ~/.local is refused until chmod g-w. A missing
// component ends the lookup (with no root there is nothing to run); the
// directories looked up in so far are still checked.
func userRootAncestryProblems(home string) []unsafePathProblem {
	if !filepath.IsAbs(home) {
		return []unsafePathProblem{{path: home, unresolved: true, err: fmt.Errorf("HOME=%s is not an absolute path", home)}}
	}
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return []unsafePathProblem{{path: home, unresolved: true, err: fmt.Errorf("cannot resolve %s: %w", home, err)}}
	}
	var problems []unsafePathProblem
	hops := 0
	var links []string
	root, dirs, err := lookupDirs(realHome, filepath.Join(".local", "lib", "capsulectl", "plugins"), &hops, &links)
	if err == nil {
		dirs = append(dirs, root)
	} else if !errors.Is(err, fs.ErrNotExist) {
		problems = append(problems, unsafePathProblem{path: userPluginRoot(home), unresolved: true, err: fmt.Errorf("cannot resolve %s: %w", userPluginRoot(home), err)})
	}
	uid := os.Getuid()
	problems = append(problems, linkOwnerProblems(links, uid)...)
	seen := map[string]bool{}
	for _, dir := range dirs {
		for p := dir; !seen[p]; {
			seen[p] = true
			if err := checkTrustedComponent(p, uid, true); err != nil {
				problems = append(problems, unsafePathProblem{path: p, owner: errors.Is(err, errNotTrustedOwner), err: err})
			}
			parent := filepath.Dir(p)
			if p == realHome || parent == p {
				break
			}
			p = parent
		}
	}
	slices.SortFunc(problems, func(a, b unsafePathProblem) int { return strings.Compare(a.path, b.path) })
	return problems
}

// linkOwnerProblems is every link owned by neither uid nor root.
func linkOwnerProblems(links []string, uid int) []unsafePathProblem {
	var problems []unsafePathProblem
	for _, link := range links {
		info, err := os.Lstat(link)
		if err != nil {
			problems = append(problems, unsafePathProblem{path: link, unresolved: true, err: err})
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			problems = append(problems, unsafePathProblem{path: link, owner: true, err: fmt.Errorf("cannot read ownership of %s", link)})
		} else if int(stat.Uid) != uid && stat.Uid != 0 {
			problems = append(problems, unsafePathProblem{path: link, owner: true, err: fmt.Errorf("%s is a symlink %w", link, errNotTrustedOwner)})
		}
	}
	return problems
}

// lookupDirs resolves the relative path rel from dir, a resolved directory,
// one name at a time as the kernel does, following each symlink through its
// target. It returns the resolved path and every directory a name was
// looked up in, in order, and appends each symlink followed to links. hops
// bounds the symlinks followed.
func lookupDirs(dir, rel string, hops *int, links *[]string) (string, []string, error) {
	cur := dir
	var dirs []string
	for _, name := range strings.Split(rel, string(os.PathSeparator)) {
		switch name {
		case "", ".":
			continue
		case "..":
			dirs = append(dirs, cur)
			cur = filepath.Dir(cur)
			continue
		}
		dirs = append(dirs, cur)
		next := filepath.Join(cur, name)
		info, err := os.Lstat(next)
		if err != nil {
			return "", dirs, err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		*links = append(*links, next)
		if *hops++; *hops > 40 {
			return "", dirs, fmt.Errorf("%s: too many levels of symbolic links", next)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", dirs, err
		}
		base := cur
		if filepath.IsAbs(target) {
			base = string(os.PathSeparator)
		}
		resolved, sub, err := lookupDirs(base, target, hops, links)
		dirs = append(dirs, sub...)
		if err != nil {
			return "", dirs, err
		}
		cur = resolved
	}
	return cur, dirs, nil
}

// ancestryError is the walk's refusal for an unsafe per-user root ancestry:
// install's message and fix, unwrapping to the sentinel the presentation
// loader classifies by.
type ancestryError struct {
	message  string
	sentinel error
}

func (e *ancestryError) Error() string { return e.message }
func (e *ancestryError) Unwrap() error { return e.sentinel }

func newAncestryError(what string, problems []unsafePathProblem) error {
	// A refusal only for paths that do not resolve is a resolution
	// failure, not a permission one.
	sentinel := errOutsideRoots
	for _, p := range problems {
		switch {
		case p.owner:
			sentinel = errNotTrustedOwner
		case !p.unresolved && sentinel != errNotTrustedOwner:
			sentinel = errWritable
		}
	}
	return &ancestryError{message: unsafePathMessage(what, problems), sentinel: sentinel}
}

// checkTrustedComponent is the trust rule for one path component: owned by
// uid or root, and neither group- nor other-writable. allowSticky also
// accepts a root-owned directory with the sticky bit set (such as /tmp),
// where other users cannot rename or remove entries they do not own. Only
// install's full-path check and the per-user root's ancestry check pass it;
// the walk from a launcher up to its root keeps the strict rule.
func checkTrustedComponent(p string, uid int, allowSticky bool) error {
	info, err := os.Lstat(p)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read ownership of %s", p)
	}
	if int(stat.Uid) != uid && stat.Uid != 0 {
		return fmt.Errorf("%s is %w", p, errNotTrustedOwner)
	}
	mode := info.Mode()
	if allowSticky && stat.Uid == 0 && mode.IsDir() && mode&os.ModeSticky != 0 {
		return nil
	}
	if mode&0o020 != 0 {
		return fmt.Errorf("%s is group-writable: %w", p, errWritable)
	} else if mode&0o002 != 0 {
		return fmt.Errorf("%s is other-writable: %w", p, errWritable)
	}
	return nil
}

// coreVersion is the capsulectl release a plugin declares it embeds
// (core_version), which the version check compares with this core's; "" for a
// plugin that declares none, which is then not checked (its own version is
// never read as a core version).
func (i pluginInfo) coreVersion() string { return i.CoreVersion }

type pluginInfo struct {
	Name      string `json:"name"`
	Vendor    string `json:"vendor"`
	Version   string `json:"version"`
	PluginAPI string `json:"plugin_api"`
	// CoreVersion is the capsulectl release a plugin that embeds the core embeds
	// (its CLIVersion). A plugin that declares none is not version-checked.
	CoreVersion string   `json:"core_version,omitempty"`
	Subcommands []string `json:"subcommands,omitempty"`
	// Verbs are the verbs the plugin adds to the core's (plugin_verbs in
	// verb_commands.go); "check" is the only one there is. It is kept raw and
	// read by exact name. An older capsulectl ignores the member.
	Verbs json.RawMessage `json:"verbs,omitempty"`
	// Presentations are the modules the plugin offers a page builder
	// (plugin_presentations.go). An older capsulectl ignores the member.
	Presentations []PluginPresentation `json:"presentations,omitempty"`
	// HistoryCheckers are the History card tokens the plugin checks
	// (history_checker.go), kept raw so a malformed member is attributed
	// to this plugin rather than losing its whole handshake. An older
	// capsulectl ignores the member.
	HistoryCheckers json.RawMessage `json:"history_checkers,omitempty"`
	// Wording is the plugin's own built-in wording pack (RegisterWording),
	// an aac.wording-pack/v0 document, so a pinned pack is checked against
	// the plugin's keys in the core's process too (narration.go
	// profilePacks). An older capsulectl ignores the member.
	Wording json.RawMessage `json:"wording,omitempty"`
	// LedgerOffline is the plugin's own word that it never reads or writes a
	// profile's log, so a ledger profile does not stop it (ledger_profile.go).
	// Absent or null is false. An older capsulectl ignores the member.
	LedgerOffline bool `json:"ledger_offline,omitempty"`
	path          string
	// checked is the path the handshake executed. For a discovered plugin
	// that is the resolved path the trust walk judged, and presentations
	// load beside it; install's handshake on a file it staged itself sets it
	// to that file.
	checked string
	// presentations are the checked modules, or refusal why there are none.
	presentations []PresentationModule
	refusal       *PresentationRefusal
}

// pluginMetadata runs the launcher's cli-plugin-metadata handshake. A launcher
// that does not answer, advertises a different plugin_api, or names a command
// other than its own filename's (capsulectl-<name> must say "name": "<name>")
// is refused (returned as an error) rather than trusted. The name check is what
// lets discovery dedupe on the filename while dispatch uses the metadata name:
// for every accepted launcher the two are the same string.
func pluginMetadata(path, name string) (pluginInfo, error) {
	return pluginMetadataAs(path, path, name)
}

// pluginMetadataAs is pluginMetadata running execPath, the path the trust
// walk checked, with argv[0] and the plugin's recorded path set to argv0,
// the name discovery found it by.
func pluginMetadataAs(execPath, argv0, name string) (pluginInfo, error) {
	return pluginMetadataCtx(context.Background(), execPath, argv0, name)
}

// pluginMetadataCtx is pluginMetadataAs bounded by ctx.
func pluginMetadataCtx(ctx context.Context, execPath, argv0, name string) (pluginInfo, error) {
	info, err := readPluginMetadataCtx(ctx, execPath, argv0, name)
	if err != nil {
		return pluginInfo{}, err
	}
	if info.Name != name {
		return pluginInfo{}, fmt.Errorf("%s: metadata names the command %q, but the launcher's filename names %q; they must match", name, info.Name, name)
	}
	return info, nil
}

// startUpLimit is how long a launcher may take to answer the handshake: long
// enough for a healthy one on a busy computer. Tests shorten it.
var startUpLimit = 15 * time.Second

// errStartUpTimeout follows the launcher's name. Another try can pass.
var errStartUpTimeout = fmt.Errorf("gave no answer to its start-up check within %g seconds; the computer may be busy", startUpLimit.Seconds())

// startUpHint is the input error of a launcher that failed its start-up check,
// which a timeout makes worth another try.
func startUpHint(timedOut bool, message string, actions ...string) error {
	err := InputErrorActions(message, actions...)
	if timedOut {
		return HintActions(slowStart{err}, message, actions...)
	}
	return err
}

// slowStart is the class of an input error that errStartUpTimeout caused.
type slowStart struct{ error }

func (s slowStart) Unwrap() []error { return []error{s.error, errStartUpTimeout} }

// readPluginMetadata runs the handshake and checks plugin_api, but not the
// name: install reads the name from a launcher whose filename carries none.
// label names the launcher in errors.
func readPluginMetadata(path, label string) (pluginInfo, error) {
	return readPluginMetadataAs(path, path, label)
}

// readPluginMetadataAs is readPluginMetadata running execPath with argv[0]
// set to argv0, which is also the path recorded on the result.
func readPluginMetadataAs(execPath, argv0, label string) (pluginInfo, error) {
	return readPluginMetadataCtx(context.Background(), execPath, argv0, label)
}

// readPluginMetadataCtx is readPluginMetadataAs that also stops, with the
// launcher's process group, when ctx does.
func readPluginMetadataCtx(parent context.Context, execPath, argv0, label string) (pluginInfo, error) {
	name := label
	ctx, cancel := context.WithTimeout(parent, startUpLimit)
	defer cancel()
	cmd := launcherCommand(ctx, execPath, argv0, "cli-plugin-metadata")
	if parent.Done() != nil {
		KillGroupOnCancel(cmd)
	}
	// WaitDelay bounds the wait even if a forked descendant keeps the stdout pipe
	// open after the timeout kills the direct process, so a misbehaving launcher
	// cannot hang discovery indefinitely.
	cmd.WaitDelay = 3 * time.Second
	var out []byte
	var err error
	if parent.Done() == nil {
		out, err = cmd.Output()
	} else {
		out, err = outputUntilDone(parent, cmd)
	}
	if err != nil && parent.Err() == nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return pluginInfo{}, fmt.Errorf("%s %w", name, errStartUpTimeout)
	}
	if err != nil {
		return pluginInfo{}, fmt.Errorf("%s could not complete its start-up check (cli-plugin-metadata, %w)", name, err)
	}
	var info pluginInfo
	if err := json.Unmarshal(out, &info); err != nil {
		return pluginInfo{}, fmt.Errorf("%s: cli-plugin-metadata is not JSON: %w", name, err)
	}
	if info.PluginAPI != PluginAPI {
		return pluginInfo{}, fmt.Errorf("%s: plugin_api %q does not match %q", name, info.PluginAPI, PluginAPI)
	}
	// The declaration is read from the handshake's own bytes by exact name,
	// never through the struct tag, which matches any case and keeps the
	// last of a repeated member.
	verbs, err := exactVerbs(out)
	if err != nil {
		return pluginInfo{}, fmt.Errorf("%s: %w", name, err)
	}
	info.Verbs = verbs
	info.HistoryCheckers = exactHistoryCheckers(out)
	info.LedgerOffline = exactLedgerOffline(out)
	info.path, info.checked = argv0, execPath
	return info, nil
}

// exactHistoryCheckers is the handshake's history_checkers member, found by
// its exact name: nil when absent, the value when it appears once, and a
// value that names no token when it is repeated or spelled in another case,
// so the declaration cannot be erased or replaced by a look-alike member.
func exactHistoryCheckers(raw []byte) json.RawMessage {
	value, ambiguous := exactHandshakeMember(raw, "history_checkers")
	if ambiguous {
		return json.RawMessage(`"ambiguous"`)
	}
	return value
}

// exactLedgerOffline is true only when the handshake carries ledger_offline
// once, spelled exactly, with the value true. A repeated or differently
// cased member, or an answer that is not valid UTF-8, is no declaration, so
// a look-alike cannot overwrite an explicit false (the struct tag would take
// the last of them).
func exactLedgerOffline(raw []byte) bool {
	value, ambiguous := exactHandshakeMember(raw, "ledger_offline")
	return !ambiguous && string(value) == "true"
}

// exactVerbs is the handshake's verbs member, found by its exact name: nil
// when absent. A member that is repeated, spelled in another case or not an
// array of strings refuses the handshake, so a declaration is never guessed
// at. A value this core does not know is ignored, so a later verb does not
// break it.
func exactVerbs(raw []byte) (json.RawMessage, error) {
	value, ambiguous := exactHandshakeMember(raw, "verbs")
	if value == nil {
		return nil, nil
	}
	// Each element is checked as written: decoding into []string would take
	// null, for the array or an element, as empty.
	var verbs []json.RawMessage
	invalid := ambiguous || !bytes.HasPrefix(value, []byte("[")) || json.Unmarshal(value, &verbs) != nil
	for _, v := range verbs {
		invalid = invalid || !bytes.HasPrefix(v, []byte(`"`))
	}
	if invalid {
		return nil, errors.New(`cli-plugin-metadata "verbs" must be given once, as an array of strings`)
	}
	return value, nil
}

// exactHandshakeMember is the top-level member of the handshake object named name,
// found by its exact name: its raw value when it appears once, nil when
// absent. ambiguous reports a member repeated or spelled in another case, and
// text decoding would repair (invalid UTF-8, a lone surrogate escape) that can
// hide a member behind a look-alike.
func exactHandshakeMember(raw []byte, name string) (value json.RawMessage, ambiguous bool) {
	if !utf8.Valid(raw) || loneSurrogateEscape(raw) {
		return nil, true
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	seen := 0
	for d.More() {
		key, err := d.Token()
		if err != nil {
			break
		}
		var v json.RawMessage
		if d.Decode(&v) != nil {
			break
		}
		if k, _ := key.(string); strings.EqualFold(k, name) {
			seen++
			value = v
			ambiguous = ambiguous || k != name
		}
	}
	return value, seen > 1 || ambiguous
}

// outputUntilDone is cmd.Output that also stops when ctx does, even after the
// launcher exited while a child it started still holds the output open:
// Wait stops watching the context once it reaps the launcher, so the group is
// killed here (cmd.Cancel, set by KillGroupOnCancel) and the pipe closes.
func outputUntilDone(ctx context.Context, cmd *exec.Cmd) ([]byte, error) {
	var buf bytes.Buffer
	cmd.Stdout = &buf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return buf.Bytes(), err
	case <-ctx.Done():
		if cmd.Cancel != nil {
			_ = cmd.Cancel()
		}
		<-done
		return nil, ctx.Err()
	}
}

// launcherCommand runs checked, the path the trust walk judged, with argv[0]
// set to name, the path the launcher was found by, so a launcher that reads
// its own argv[0] sees what it did before.
func launcherCommand(ctx context.Context, checked, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, checked, args...)
	cmd.Args[0] = name
	return cmd
}

// refusedPlugin is a capsulectl-<name> launcher discovery found on a trusted root
// but did not wire up, with the reason. `plugin ls` reports these so an operator
// learns why a launcher is missing instead of seeing it silently absent.
type refusedPlugin struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	// timedOut: the launcher gave no answer in time, so another try can pass.
	timedOut bool
}

// discoverPlugins scans the trusted roots for capsulectl-<name> launchers, in root
// order (an earlier root shadows a later one for the same name), keeping only those
// that pass the trusted-path check and a valid metadata handshake.
func discoverPlugins() []pluginInfo {
	plugins, _ := discoverPluginsAndRefusals()
	return plugins
}

// discoverPluginsAndRefusals is discoverPlugins plus every refused launcher and
// its reason. Deduplication is by filename: the first accepted
// capsulectl-<name> wins, and a refused one does not shadow a later candidate.
func discoverPluginsAndRefusals() ([]pluginInfo, []refusedPlugin) {
	return discoverSelected(selectAllPlugins)
}

// discoverPluginFor is discoverPluginsAndRefusals for one plugin name: it
// reads the roots but starts only capsulectl-<name>, so a call that needs one
// plugin does not pay for the handshake of every other launcher. Shadowing
// across roots and the refused-does-not-shadow rule are the same as in a full
// scan, for that name.
func discoverPluginFor(name string) ([]pluginInfo, []refusedPlugin) {
	return discoverSelected(pluginSelection{names: []string{name}})
}

// pluginSelection is the launchers a call has a use for: all of them, or only
// those named. The zero value selects none.
type pluginSelection struct {
	all   bool
	names []string
}

var selectAllPlugins = pluginSelection{all: true}

func (s pluginSelection) wants(name string) bool {
	return s.all || slices.Contains(s.names, name)
}

// discoverSelected scans the roots and handshakes only the selected launchers,
// those of one root side by side, so several that hang cost one wait. The roots
// go in order: a launcher that an earlier root shadows is not started.
func discoverSelected(sel pluginSelection) ([]pluginInfo, []refusedPlugin) {
	var plugins []pluginInfo
	var refused []refusedPlugin
	seen := map[string]bool{}
	for _, root := range trustedPluginRoots() {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		type launcher struct {
			name, path string
			info       pluginInfo
			err        error
		}
		var launchers []*launcher
		var asked sync.WaitGroup
		for _, entry := range entries {
			base := entry.Name()
			if !strings.HasPrefix(base, pluginLauncherPrefix) {
				continue
			}
			// A capsulectl-NAME.d directory holds a plugin's presentation
			// files beside its launcher (docs/PLUGINS.md). No plugin name
			// has a dot (pluginNameGrammar), so an entry ending in .d,
			// a directory or a link to one, is never a launcher: it is
			// neither listed nor refused.
			if strings.HasSuffix(base, ".d") {
				continue
			}
			name := strings.TrimPrefix(base, pluginLauncherPrefix)
			if name == "" || seen[name] || !sel.wants(name) {
				continue
			}
			l := &launcher{name: name, path: filepath.Join(root, base)}
			launchers = append(launchers, l)
			asked.Add(1)
			go func() {
				defer asked.Done()
				var checked string
				if checked, l.err = CheckedTrustedPath(l.path); l.err == nil {
					l.info, l.err = pluginMetadataAs(checked, l.path, l.name)
				}
			}()
		}
		asked.Wait()
		for _, l := range launchers {
			if l.err != nil {
				refused = append(refused, refusedPlugin{Path: l.path, Reason: l.err.Error(), timedOut: errors.Is(l.err, errStartUpTimeout)})
				continue
			}
			// A plugin whose presentations are refused still dispatches.
			info, err := l.info, error(nil)
			if info.presentations, err = loadPresentations(info); err != nil {
				info.presentations, info.refusal = nil, asRefusal(err)
			}
			seen[l.name] = true
			plugins = append(plugins, info)
		}
	}
	slices.SortFunc(plugins, func(a, b pluginInfo) int { return strings.Compare(a.Name, b.Name) })
	return plugins, refused
}

// pluginStopDelay is how long a plugin has to finish after an interrupt, or a
// child of it to close its output, before it is cut off. Tests shorten it.
var pluginStopDelay = 10 * time.Second

// pluginExecOps holds the pre-exec and interrupt seams of plugin dispatch; nil
// fields use the real defaults.
type pluginExecOps struct {
	beforeExec func()
	terminal   func() bool
}

// execPlugin re-verifies the launcher's trusted path at dispatch time (closing
// the discovery->dispatch window), then execs the resolved path the check
// judged, never the name it was found by, with the given args passed straight
// through. A symlink on that name swapped after the check reaches nothing
// that runs; what remains is the resolved path's own chain, which the walk
// holds to the user or root (closing that would need an O_PATH fd).
func execPlugin(c *cobra.Command, info pluginInfo, args []string) error {
	return execPluginAs(c, info, args, profileInArgs(args))
}

// execPluginAs is execPlugin with the profile the plugin inherits named, for a
// caller that read the selection with the command's own flags.
func execPluginAs(c *cobra.Command, info pluginInfo, args []string, profile string, extraEnv ...string) error {
	return execPluginWith(c, info, args, profile, pluginExecOps{}, extraEnv...)
}

func execPluginWith(c *cobra.Command, info pluginInfo, args []string, profile string, ops pluginExecOps, extraEnv ...string) error {
	checked, err := CheckedTrustedPath(info.path)
	if err != nil {
		return InputError("refusing to run plugin from an untrusted path")
	}
	if ops.beforeExec != nil {
		ops.beforeExec()
	}
	if warning := driftWarning(info); warning != "" {
		fmt.Fprintln(c.ErrOrStderr(), warning)
	}
	// --result-json is the core's flag, before or after the plugin's name: the
	// plugin gets it as the variable, which an older one ignores.
	args, resultJSON := takeResultJSON(args)
	// What the core holds of a plugin's result (verify) is rendered as this
	// command's.
	resultCommand.Store(c)
	cmd := launcherCommand(c.Context(), checked, info.path, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = c.InOrStdin(), pluginStdout(c.OutOrStdout()), c.ErrOrStderr()
	// The profile a plugin inherits is only the one this run selected
	// (profileInArgs): a CAPSULECTL_PROFILE exported in the operator's shell
	// never reaches it, or the plugin would read it as selected.
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, ProfileEnv+"=") || strings.HasPrefix(kv, pageLineEnv+"=")
	}), "CAPSULECTL_PLUGIN_API="+PluginAPI)
	// The profile this command line selects goes with it, so a command the
	// plugin runs back in the core uses the same one. --profile anywhere in
	// args still wins inside the plugin.
	if profile != "" {
		cmd.Env = append(cmd.Env, ProfileEnv+"="+profile)
	}
	cmd.Env = append(cmd.Env, extraEnv...)
	if on, _ := c.Flags().GetBool(resultJSONFlag); on || resultJSON {
		cmd.Env = append(cmd.Env, resultJSONEnv+"=1")
	}
	// A plugin that calls core back (sealing, verify, profile show) needs to
	// find this binary; on a host whose PATH lacks the install folder (a hosted
	// chat never has ~/.local/bin on it) a bare "capsulectl" fails. Core knows
	// its own path, so it is handed over, unless the caller already set it.
	if os.Getenv("CAPSULECTL_BIN") == "" {
		if self, err := selfExecutable(); err == nil {
			cmd.Env = append(cmd.Env, "CAPSULECTL_BIN="+self)
		}
	}
	// An interrupt is the plugin's to handle: it gets the signal the launcher
	// got, and is killed only if it is still running pluginStopDelay later
	// (#1027). Cancel answers os.ErrProcessDone so that Wait reports how the
	// plugin ended and whether its output was passed on, not that the context
	// was cancelled.
	stops := make(chan os.Signal, 1)
	signal.Notify(stops, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stops)
	if ops.terminal == nil {
		ops.terminal = isTerminalInterrupted
	}
	cmd.Cancel = func() error {
		sig := os.Signal(os.Interrupt)
		select {
		case sig = <-stops:
		case <-time.After(100 * time.Millisecond):
			// Cancelled by something other than a signal.
		}
		if sig == os.Interrupt && ops.terminal() {
			// The plugin has it already. One sent to the launcher alone
			// looks the same, so a plugin still running halfway through the
			// delay is told then.
			time.AfterFunc(pluginStopDelay/2, func() { _ = cmd.Process.Signal(sig) })
			return os.ErrProcessDone
		}
		if err := cmd.Process.Signal(sig); err != nil {
			return cmd.Process.Kill()
		}
		return os.ErrProcessDone
	}
	// The same delay bounds a background child that keeps the plugin's stdout,
	// a pipe the core copies (pluginStdout), open after the plugin exited.
	cmd.WaitDelay = pluginStopDelay
	err = cmd.Run()
	if f, ok := stdoutFile(c.OutOrStdout()).(*os.File); ok && cmd.Stdout == io.Writer(f) && cmd.ProcessState != nil {
		// On a terminal the person read the plugin directly; once it ran, the
		// core adds no object to what they saw.
		outputWritten.Add(1)
	}
	if err != nil {
		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			if exit.ExitCode() < 0 {
				// Killed by a signal: the plugin said nothing, and -1 would
				// reach the shell as 255, a code the plugin could have chosen.
				return Hint(errPluginStopped, fmt.Sprintf("%s stopped before it finished (%s); check the store before retrying", info.Name, exit.String()))
			}
			return &PluginExit{Code: exit.ExitCode()}
		}
		if cmd.ProcessState != nil {
			// It ran, but its output could not be copied.
			return Hint(errPluginStopped, fmt.Sprintf("%s ran, but its output could not be passed on; check the store before retrying", info.Name))
		}
		if errors.Is(err, context.Canceled) {
			return Hint(errPluginStopped, fmt.Sprintf("interrupted before %s started", info.Name))
		}
		// Not started at all (removed, or no longer executable, since
		// discovery): the operator needs the plugin's name, not the generic
		// failure line.
		return errors.Join(HintActions(errPluginStopped, fmt.Sprintf("plugin %s could not be started; check it with `capsulectl plugin ls`", info.Name), actionPluginLs), errPluginNotStarted, err)
	}
	return nil
}

// errPluginStopped is the class of a plugin that did not run to its own
// exit: killed by a signal, or never started.
var errPluginStopped = errors.New("plugin stopped")

// PluginExit is part of the bundle check.
type PluginExit = bundlecore.PluginExit

// selfExecutable is the running capsulectl's path, symlinks resolved when
// they can be, for CAPSULECTL_BIN.
func selfExecutable() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		return resolved, nil
	}
	return self, nil
}

// pluginCommand wraps a discovered launcher as a cobra command that execs it,
// passing the remaining args through unchanged (flag parsing disabled so the
// plugin owns its own flags). A plugin never shadows a core command: cobra does
// NOT ignore a duplicate Use, so addPluginCommands explicitly skips any name
// already reserved by a core command (and by help/completion).
// pluginAnnotation marks the top-level command that dispatches to a
// discovered plugin, so a reader of the tree can tell it from a core command
// of the same name.
const pluginAnnotation = "capsulectl-plugin"

// ledgerOfflineAnnotation is "true" on a plugin's command when its handshake
// declared ledger_offline.
const ledgerOfflineAnnotation = "capsulectl-ledger-offline"

func pluginCommand(info pluginInfo) *cobra.Command { return pluginCommandWith(info, pluginExecOps{}) }

func pluginCommandWith(info pluginInfo, ops pluginExecOps) *cobra.Command {
	annotations := map[string]string{pluginAnnotation: info.Name}
	if info.LedgerOffline {
		annotations[ledgerOfflineAnnotation] = "true"
	}
	return &cobra.Command{
		Use:                info.Name,
		Annotations:        annotations,
		Short:              fmt.Sprintf("%s (plugin · %s)", FirstNonEmpty(pluginShort(info), "external plugin"), FirstNonEmpty(info.Vendor, "unknown vendor")),
		DisableFlagParsing: true,
		RunE: func(c *cobra.Command, args []string) error {
			return execPluginWith(c, info, args, profileInArgs(args), ops)
		},
	}
}

func pluginShort(info pluginInfo) string {
	if len(info.Subcommands) == 0 {
		return ""
	}
	return "subcommands: " + strings.Join(info.Subcommands, ", ")
}

// FirstNonEmpty is part of the bundle check.
func FirstNonEmpty(values ...string) string {
	return bundlecore.FirstNonEmpty(values...)
}

// pluginGroup is the `plugin` command group: `plugin ls` lists the
// discovered launchers, and `plugin install` and `plugin remove` manage the
// per-user root (plugin_install.go). There is no enable/disable state: a
// launcher on a trusted root is the whole of a plugin's installation.
func pluginGroup() *cobra.Command { return pluginGroupWith(pluginInstallOps{}) }

func pluginGroupWith(ops pluginInstallOps) *cobra.Command {
	group := &cobra.Command{Use: "plugin", Short: "List, install and remove capsulectl-* plugins"}
	ls := &cobra.Command{Use: "ls", Short: "List trusted, handshake-valid plugins discovered on the plugin roots", Args: NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			plugins, refused := discoverPluginsAndRefusals()
			rows := make([]map[string]any, 0, len(plugins))
			for _, p := range plugins {
				row := map[string]any{"name": p.Name, "vendor": p.Vendor, "version": p.Version,
					"plugin_api": p.PluginAPI, "subcommands": p.Subcommands, "path": p.path}
				if len(p.Presentations) > 0 {
					modules := []map[string]any{}
					for _, m := range p.presentations {
						modules = append(modules, map[string]any{"id": m.ID, "trust_class": m.TrustClass,
							"presentation_api": m.Manifest["presentation_api"], "runtime_min": m.Manifest["runtime_min"]})
					}
					row["presentations"] = modules
					if p.refusal != nil {
						row["presentations_refused"] = p.refusal
					}
				}
				rows = append(rows, row)
			}
			if refused == nil {
				refused = []refusedPlugin{}
			}
			out := map[string]any{"roots": trustedPluginRoots(), "plugins": rows, "refused": refused}
			if left := leftoverInstalls(); len(left) > 0 {
				out["interrupted_installs"] = left
			}
			return Output(c, out)
		}}
	group.AddCommand(ls, pluginInstallCommand(ops), pluginRemoveCommand())
	return group
}

// addPluginCommands registers the plugin group and every discovered plugin as a
// top-level command. A plugin can never shadow a core command or cobra's built-in
// help/completion: the reserved set seeds those explicitly (help/completion are
// added by cobra at execute time, not visible in root.Commands() here), and a
// launcher whose name is not a single token is skipped, since cobra would derive
// its command name from the first whitespace-delimited token and could otherwise
// alias a core command.
func addPluginCommands(root *cobra.Command, sel pluginSelection) []pluginInfo {
	return addPluginCommandsWith(root, sel, pluginExecOps{})
}

func addPluginCommandsWith(root *cobra.Command, sel pluginSelection, ops pluginExecOps) []pluginInfo {
	reserved := map[string]bool{"help": true, "completion": true}
	for _, c := range root.Commands() {
		reserved[c.Name()] = true
	}
	var added []pluginInfo
	plugins, refused := discoverSelected(sel)
	if !sel.all && len(sel.names) > 0 && len(plugins) == 0 && len(refused) == 0 {
		// The word names no launcher (a typo, or a hidden cobra command such as
		// shell completion's): the error or the completion lists the plugins,
		// so scan them all.
		plugins, refused = discoverPluginsAndRefusals()
	}
	for _, info := range plugins {
		if strings.ContainsAny(info.Name, " \t") {
			continue
		}
		cmd := pluginCommandWith(info, ops)
		if reserved[cmd.Name()] {
			continue
		}
		root.AddCommand(cmd)
		reserved[cmd.Name()] = true
		added = append(added, info)
	}
	// A refused launcher still answers its name, with why and the fix, when
	// the name is one an accepted plugin could have: whoever could write the
	// refused one chose its filename, which must not reach help or errors
	// unchecked. Any other stays in `plugin ls` only.
	for _, r := range refused {
		name := strings.TrimPrefix(filepath.Base(r.Path), pluginLauncherPrefix)
		if !pluginNameGrammar.MatchString(name) || reserved[name] {
			continue
		}
		root.AddCommand(refusedPluginPlaceholder(name, refused))
		reserved[name] = true
	}
	return added
}

// selectPlugins is the launchers a command line needs at tree-build time,
// from the arguments the process was started with (NewCommandFor). A core
// command needs none (`plugin ls` scans them itself); `<plugin> ...` needs that plugin alone, and what follows
// it is the plugin's own; anything else, including help, completion, a word
// that names no command, an ordinary `doctor` (which lists the plugins) and no
// word at all, needs all of them. root holds the core commands only.
func selectPlugins(root *cobra.Command, args []string) pluginSelection {
	word, rest, help, version := rootWord(args)
	switch {
	case word == "":
		// Only --version alone needs none; help lists the plugins.
		if version && !help {
			return pluginSelection{}
		}
		return selectAllPlugins
	case word == "doctor":
		// doctor --install-check looks up the profile's owner itself; an
		// ordinary doctor lists every plugin.
		d := doctorCommand()
		d.Flags().String("profile", "", "") // the root's persistent flag, which takes a value
		d.FParseErrWhitelist = cobra.FParseErrWhitelist{UnknownFlags: true}
		if d.ParseFlags(rest) == nil {
			if on, err := d.Flags().GetBool("install-check"); err == nil && on {
				return pluginSelection{}
			}
		}
		return selectAllPlugins
	case word == "help" || word == "completion":
		return selectAllPlugins
	}
	if c, _, err := root.Find([]string{word}); err == nil && c != root {
		return pluginSelection{}
	}
	return pluginSelection{names: []string{word}}
}

// takeResultJSON removes --result-json from a plugin's arguments, up to a
// first "--", and reports whether it asked for JSON.
func takeResultJSON(args []string) (rest []string, on bool) {
	rest = make([]string, 0, len(args))
	for i, arg := range args {
		if arg == "--" {
			return append(rest, args[i:]...), on
		}
		if arg == "--"+resultJSONFlag {
			on = true
			continue
		}
		if value, found := strings.CutPrefix(arg, "--"+resultJSONFlag+"="); found {
			on, _ = strconv.ParseBool(value)
			continue
		}
		rest = append(rest, arg)
	}
	return rest, on
}

// rootWord is the first word of args that is not a root flag, the arguments
// after it, and whether --help and --version were given before it. pflag reads
// them, as cobra does for the root command: --profile takes a value, a bool
// flag takes =true/false or a bare form, and "--" or a parse error leaves no word.
func rootWord(args []string) (word string, rest []string, help, version bool) {
	fs := pflag.NewFlagSet("capsulectl", pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.SetInterspersed(false)
	fs.String("profile", "", "")
	fs.Bool(resultJSONFlag, false, "")
	fs.BoolVarP(&help, "help", "h", false, "")
	fs.BoolVarP(&version, "version", "v", false, "")
	if fs.Parse(args) != nil || fs.ArgsLenAtDash() >= 0 || fs.NArg() == 0 {
		return "", nil, help, version
	}
	return fs.Arg(0), fs.Args()[1:], help, version
}

// pluginStdout is the stdout a plugin gets. On a terminal a person reads it
// directly, so the plugin is counted as having spoken; otherwise its bytes
// are counted, so a plugin that fails without a word gets the core's failure
// object and one that spoke gets none.
func pluginStdout(w io.Writer) io.Writer {
	dst := stdoutFile(w)
	f, ok := dst.(*os.File)
	if !ok {
		return dst
	}
	if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
		return f
	}
	return countingWriter{f}
}

type countingWriter struct{ w io.Writer }

func (c countingWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	outputWritten.Add(int64(n))
	return n, err
}
