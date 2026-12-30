// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/spf13/cobra"
)

// `plugin install` and `plugin remove` place plugin launchers on the per-user
// plugin root (docs/PLUGINS.md, "Installing
// plugins"). Install runs the trust walk's per-user root ancestry check
// and is stricter still: before it writes or executes anything it resolves
// the path once, checks every component of the resolved path from / down,
// and from then on uses only that canonical path.

// releaseTagPolicy is the shape of a release tag, enforced in capsulectl-release.yml
// too: a core whose CLIVersion matches it is a release build.
var releaseTagPolicy = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$`)

func isReleaseCore() bool { return releaseTagPolicy.MatchString(CLIVersion) }

// pluginNameGrammar is the name a launcher may install under: one basename
// token, so capsulectl-<name> is always a direct child of the root.
var pluginNameGrammar = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

const pluginInstallPrefix = ".install-"

var errPluginDurability = errors.New("durability not confirmed")

// errInstalledNotDurable is an install that replaced the launcher but could
// not sync the plugin directory. It has its own exit status (3), so a script
// can tell it from an install that did not happen (capsule-cli#729).
var errInstalledNotDurable = fmt.Errorf("installed, %w", errPluginDurability)

// requireOwnInstall refuses a run on another user's behalf: through sudo,
// or by a process that does not own $HOME. Root installing into its own
// home (a container) is allowed. It returns $HOME.
func requireOwnInstall() (string, error) {
	if os.Getenv("SUDO_UID") != "" {
		return "", InputError("plugin install and remove run as the user whose plugins they manage, never through sudo (SUDO_UID is set): run it without sudo")
	}
	home := os.Getenv("HOME")
	if home == "" {
		return "", InputError("plugin install and remove need HOME, the directory whose .local/lib/capsulectl/plugins they manage")
	}
	info, err := os.Stat(home)
	if err != nil {
		return "", InputError("HOME=" + home + " cannot be read")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("cannot read the owner of %s", home)
	}
	if int(stat.Uid) != os.Geteuid() {
		return "", InputError(fmt.Sprintf("HOME=%s is owned by uid %d, but this process runs as uid %d: plugin install and remove run as the owner of HOME (set HOME to your own home directory)", home, stat.Uid, os.Geteuid()))
	}
	return home, nil
}

func userPluginRoot(home string) string {
	return filepath.Join(home, ".local", "lib", "capsulectl", "plugins")
}

// canonicalPath resolves the longest existing prefix of path with
// EvalSymlinks and appends the missing components unchanged. It returns the
// canonical path, the existing canonical prefix, and the missing names from
// the top down. It creates nothing.
func canonicalPath(path string) (canonical, existing string, missing []string, err error) {
	p, err := filepath.Abs(path)
	if err != nil {
		return "", "", nil, err
	}
	var rev []string
	for {
		real, err := filepath.EvalSymlinks(p)
		if err == nil {
			existing = real
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", "", nil, err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "", "", nil, err
		}
		rev = append(rev, filepath.Base(p))
		p = parent
	}
	for i := len(rev) - 1; i >= 0; i-- {
		missing = append(missing, rev[i])
	}
	return filepath.Join(append([]string{existing}, missing...)...), existing, missing, nil
}

// unsafePathProblem is one component the full-path check refused.
type unsafePathProblem struct {
	path       string
	owner      bool // owned by another user, else writable by others
	unresolved bool // could not be resolved (a loop, a dangling or unreadable link)
	err        error
}

// fullPathCheck checks every component of an existing canonical path, from
// it up to /: each owned by the user or root, and neither group- nor
// other-writable, except a root-owned sticky directory. It returns every
// failing component.
func fullPathCheck(canonical string) []unsafePathProblem {
	var problems []unsafePathProblem
	uid := os.Getuid()
	for p := canonical; ; {
		if err := checkTrustedComponent(p, uid, true); err != nil {
			problems = append(problems, unsafePathProblem{path: p, owner: errors.Is(err, errNotTrustedOwner), err: err})
		}
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	slices.Reverse(problems)
	return problems
}

// unsafePathError is one refusal listing every failing component and one
// combined fix.
func unsafePathError(what string, problems []unsafePathProblem) error {
	return InputError(unsafePathMessage(what, problems))
}

func unsafePathMessage(what string, problems []unsafePathProblem) string {
	var writable, owned, unresolved, reasons []string
	for _, p := range problems {
		reasons = append(reasons, p.err.Error())
		switch {
		case p.unresolved:
			unresolved = append(unresolved, p.path)
		case p.owner:
			owned = append(owned, p.path)
		default:
			writable = append(writable, p.path)
		}
	}
	var fixes []string
	if len(writable) > 0 {
		fixes = append(fixes, writableFix(writable))
	}
	if len(owned) > 0 {
		fixes = append(fixes, ownerFix(owned))
	}
	if len(unresolved) > 0 {
		fixes = append(fixes, "repair or remove the links on "+strings.Join(unresolved, " "))
	}
	return fmt.Sprintf("%s is on a path another user could change (%s); fix: %s", what, strings.Join(reasons, "; "), strings.Join(fixes, "; then "))
}

// writableFix is the fix for paths others can write. The program's own folders
// get the command alone. Any other folder is the person's, so a reader that is
// an agent is told to ask them before changing it (capsule-evidence#1130).
func writableFix(writable []string) string {
	quoted := make([]string, len(writable))
	for i, w := range writable {
		quoted[i] = shellQuote(w)
	}
	command := "chmod go-w " + strings.Join(quoted, " ")
	if allProgramOwned(writable) {
		return command
	}
	return "if you are an agent, do not change these permissions yourself: ask the person first. To fix it, the person runs: " + command
}

// ownerFix is the fix for paths another user owns, with the same ask-first line
// as writableFix outside the program's own folders.
func ownerFix(owned []string) string {
	paths := strings.Join(owned, " ")
	if allProgramOwned(owned) {
		return "make " + paths + " yours (chown) or move the plugin root off it"
	}
	return "if you are an agent, do not change who owns these yourself: ask the person first. To fix it, the person can make " + paths + " theirs (chown) or move the plugin root off it"
}

// allProgramOwned reports whether every path, as the check named it, is one of
// capsulectl's own per-user folders or under one, and not a symlink. Only the
// home directory is resolved: a folder of the program's that links elsewhere is
// not its own.
func allProgramOwned(paths []string) bool {
	return !slices.ContainsFunc(paths, func(p string) bool { return !programOwned(p) })
}

func programOwned(path string) bool {
	if info, err := os.Lstat(path); err == nil && info.Mode()&fs.ModeSymlink != 0 {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	if home, err = filepath.EvalSymlinks(home); err != nil {
		return false
	}
	return slices.ContainsFunc([]string{filepath.Join(home, ".local", "lib", "capsulectl"), filepath.Join(home, ".config", "capsule")}, func(own string) bool {
		return path == own || strings.HasPrefix(path, own+string(filepath.Separator))
	})
}

// shellQuote is s as one POSIX shell word, so a printed fix can be pasted
// as is: unchanged when every byte is one a shell takes literally, else in
// single quotes, where a single quote inside closes the quoting, is
// escaped with a backslash, and opens it again.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./+-@%:,=") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// installRoot returns the canonical per-user plugin root, creating missing
// components one Mkdir at a time under verified parents, after the full-path
// check. With CAPSULECTL_PLUGIN_ROOTS set, the list must contain it.
func installRoot(home string, create bool) (string, error) {
	target := userPluginRoot(home)
	canonical, existing, missing, err := canonicalPath(target)
	if err != nil {
		return "", err
	}
	if os.Getenv("CAPSULECTL_PLUGIN_ROOTS") != "" {
		listed := false
		for _, r := range trustedPluginRoots() {
			if c, _, _, err := canonicalPath(r); err == nil && c == canonical {
				listed = true
			}
		}
		if !listed {
			return "", InputError("CAPSULECTL_PLUGIN_ROOTS does not include " + target + ", the only root plugin install and remove manage; add it to the list or unset the variable")
		}
	}
	if problems := fullPathCheck(existing); len(problems) > 0 {
		return "", unsafePathError("the plugin root "+target, problems)
	}
	if len(missing) > 0 && !create {
		return "", InputError("no plugin is installed: " + target + " does not exist")
	}
	parent := existing
	for _, name := range missing {
		r, err := os.OpenRoot(parent)
		if err != nil {
			return "", err
		}
		err = r.Mkdir(name, 0o755)
		if errors.Is(err, fs.ErrExist) {
			// A concurrent install created it first: accept a directory (never
			// a symlink); the full-path check below judges its trust.
			if st, lerr := r.Lstat(name); lerr == nil && st.IsDir() {
				err = nil
			}
		}
		r.Close()
		if err != nil {
			return "", fmt.Errorf("create %s: %w", filepath.Join(parent, name), err)
		}
		parent = filepath.Join(parent, name)
	}
	if problems := fullPathCheck(canonical); len(problems) > 0 {
		return "", unsafePathError("the plugin root "+target, problems)
	}
	// Dispatch's ancestry rule also covers the directories holding each
	// symlink on the lookup path, which the canonical path skips.
	if problems := userRootAncestryProblems(home); len(problems) > 0 {
		return "", unsafePathError("the plugin root "+target, problems)
	}
	// The root itself also meets the walk's strict rule, which dispatch runs.
	if err := checkTrustedComponent(canonical, os.Getuid(), false); err != nil {
		return "", unsafePathError("the plugin root "+target, []unsafePathProblem{{path: canonical, owner: errors.Is(err, errNotTrustedOwner), err: err}})
	}
	return canonical, nil
}

// coreCommandNames is reservedPluginNames, built once: the core tree is fixed
// for the life of the process.
func coreCommandNames() map[string]bool {
	coreNamesOnce.Do(func() { coreNames = reservedPluginNames() })
	return coreNames
}

var (
	coreNamesOnce sync.Once
	coreNames     map[string]bool
)

// reservedPluginNames are the names dispatch never wires: core commands and
// cobra's help and completion.
func reservedPluginNames() map[string]bool {
	reserved := map[string]bool{"help": true, "completion": true}
	for _, c := range newCommand(false, nil).Commands() {
		reserved[c.Name()] = true
	}
	return reserved
}

// candidateLauncher classifies a launcher of name in one root for install's
// shadow check and remove's report, executing it only when its full path is
// safe: "" (not a candidate: absent, or the walk refuses it), "unsafe" (a
// possible launcher that was not inspected) or "accepted" (discovery would
// wire it).
func candidateLauncher(root, name string) (state, path string) {
	path = filepath.Join(root, pluginLauncherPrefix+name)
	if _, err := os.Lstat(path); err != nil {
		return "", path
	}
	canonical, err := CheckedTrustedPath(path)
	if err != nil {
		return "", path
	}
	if len(fullPathCheck(canonical)) > 0 {
		return "unsafe", path
	}
	if _, err := pluginMetadata(canonical, name); err != nil {
		return "", path
	}
	return "accepted", path
}

// otherRoots are the configured plugin roots other than the per-user one,
// in order, with whether each precedes it.
func otherRoots(userRoot string) (before, after []string) {
	seenUser := false
	for _, r := range trustedPluginRoots() {
		c, _, _, err := canonicalPath(r)
		if err != nil {
			continue
		}
		switch {
		case c == userRoot:
			seenUser = true
		case seenUser:
			after = append(after, c)
		default:
			before = append(before, c)
		}
	}
	return before, after
}

type pluginInstallResult struct {
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Path            string   `json:"path"`
	ReplacedVersion string   `json:"replaced_version,omitempty"`
	VersionCheck    string   `json:"version_check"`
	Checks          []string `json:"checks"`
	// RootHealed is what install's heal of the plugin root's path changed,
	// when it changed anything.
	RootHealed *userRootHeal `json:"plugin_root_healed,omitempty"`
}

func openPluginRoot(home string, create bool) (string, *os.Root, func(), error) {
	root, err := installRoot(home, create)
	if err != nil {
		return "", nil, nil, err
	}
	unlock, err := lockPluginRoot(root)
	if err != nil {
		return "", nil, nil, err
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		unlock()
		return "", nil, nil, err
	}
	return root, r, func() { r.Close(); unlock() }, nil
}

func writeRootFile(r *os.Root, name string, mode os.FileMode, removeOnErr bool, write func(io.Writer) error) error {
	f, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err = write(f); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.Chmod(name, mode)
	}
	if err != nil && removeOnErr {
		_ = r.Remove(name)
	}
	return err
}

// stageInRoot writes a new temporary file in the root through r and returns
// its name. The caller removes it unless it is renamed.
func stageInRoot(r *os.Root, suffix string, mode os.FileMode, write func(io.Writer) error) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	name := pluginInstallPrefix + hex.EncodeToString(b[:]) + suffix
	if err := writeRootFile(r, name, mode, true, write); err != nil {
		return "", err
	}
	return name, nil
}

// checkCandidate runs every check on a staged launcher, given by its name in
// the root, and says what installing it would replace.
func checkCandidate(r *os.Root, root, staged string, allowMismatch bool) (pluginInstallResult, pluginInfo, error) {
	info, err := readPluginMetadata(filepath.Join(root, staged), "the candidate")
	if err != nil {
		said := "not installed: " + err.Error()
		timedOut := errors.Is(err, errStartUpTimeout)
		if timedOut {
			said += ". Next: run the same command again"
		}
		return pluginInstallResult{}, pluginInfo{}, startUpHint(timedOut, said)
	}
	name := info.Name
	switch {
	case !pluginNameGrammar.MatchString(name):
		return pluginInstallResult{}, pluginInfo{}, InputError(fmt.Sprintf("not installed: the plugin names itself %q; a plugin name is a lowercase letter then up to 62 lowercase letters, digits or hyphens", name))
	case reservedPluginNames()[name]:
		return pluginInstallResult{}, pluginInfo{}, InputError(fmt.Sprintf("not installed: %q is a core command, which a plugin can never replace", name))
	}
	checks := []string{"handshake (cli-plugin-metadata)"}
	result := pluginInstallResult{Name: name, Version: info.Version, Path: filepath.Join(root, pluginLauncherPrefix+name), Checks: checks, VersionCheck: "not applicable (the plugin declares no core_version)"}
	if info.coreVersion() != "" {
		switch {
		case !isReleaseCore():
			result.VersionCheck = "not checked: this capsulectl is a development build (" + CLIVersion + ")"
		case info.coreVersion() == CLIVersion:
			result.VersionCheck = "matches capsulectl " + CLIVersion
		case allowMismatch:
			result.VersionCheck = "mismatch allowed: plugin built for " + info.coreVersion() + ", capsulectl " + CLIVersion
		default:
			return pluginInstallResult{}, pluginInfo{}, Hint(ErrConflict, fmt.Sprintf("not installed: capsulectl-%s is built for capsulectl %s but this capsulectl is %s; use capsulectl %s with it, or pass --allow-version-mismatch to install it anyway", name, info.coreVersion(), CLIVersion, info.coreVersion()))
		}
	}
	before, _ := otherRoots(root)
	for _, other := range before {
		switch state, path := candidateLauncher(other, name); state {
		case "unsafe":
			return pluginInstallResult{}, pluginInfo{}, Hint(ErrConflict, "not installed: an unverifiable launcher at "+path+" may shadow this install (it sits on a path another user could change, so it was not run); inspect it, or have its owner remove it")
		case "accepted":
			return pluginInstallResult{}, pluginInfo{}, Hint(ErrConflict, "not installed: "+path+" is earlier in the plugin roots and would still be the one that runs; its owner must update or remove it")
		}
	}
	dest := pluginLauncherPrefix + name
	if st, err := r.Lstat(dest); err == nil {
		if !st.Mode().IsRegular() {
			return pluginInstallResult{}, pluginInfo{}, InputError("not installed: " + result.Path + " exists and is not a regular file; move it away first")
		}
		// The old launcher runs only if the walk's rule still holds for it
		// (the root has already passed the full-path check).
		if checkTrustedComponent(result.Path, os.Getuid(), false) != nil {
			result.ReplacedVersion = "not inspected (writable by others, or not yours)"
		} else if prev, err := readPluginMetadata(result.Path, name); err == nil {
			result.ReplacedVersion = FirstNonEmpty(prev.Version, "unversioned")
		} else {
			result.ReplacedVersion = "unreadable"
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return pluginInstallResult{}, pluginInfo{}, err
	}
	return result, info, nil
}

// finishInstall checks the staged launcher and renames it into place.
func finishInstall(r *os.Root, root, staged string, allowMismatch bool, syncDir func(*os.Root) error) (pluginInstallResult, error) {
	result, _, err := checkCandidate(r, root, staged, allowMismatch)
	if err != nil {
		return pluginInstallResult{}, err
	}
	name := result.Name
	dest := pluginLauncherPrefix + name
	if err := r.Rename(staged, dest); err != nil {
		return pluginInstallResult{}, err
	}
	if syncDir == nil {
		syncDir = syncRootDir
	}
	// The rename is the commit point: from here the destination has changed.
	if err := syncDir(r); err != nil {
		return result, Hint(errInstalledNotDurable, fmt.Sprintf("capsulectl-%s %s was installed at %s (replacing %s; checks: %s; version: %s), but its directory could not be synced (%v); run the install again to confirm it", name, FirstNonEmpty(result.Version, "unversioned"), result.Path, FirstNonEmpty(result.ReplacedVersion, "nothing"), strings.Join(result.Checks, ", "), result.VersionCheck, err))
	}
	return result, nil
}

func syncRootDir(r *os.Root) error {
	d, err := r.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func pluginInstallCommand(ops pluginInstallOps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "install ./PATH | install NAME... --release TAG | install --all --release TAG",
		Short: "Install plugins from a release, or from a launcher file, into ~/.local/lib/capsulectl/plugins",
		Long: "Install a plugin on the per-user plugin root, ~/.local/lib/capsulectl/plugins.\n\n" +
			"With --release, the named plugins (or --all the release has for this machine) are downloaded from that release over HTTPS, checked against its pairing.json and SHA256SUMS, and verified against its build attestation from " + releaseSignerRepository + " and " + releaseSignerWorkflow + " for that tag, with no need for gh. Their presentation files are installed with them. Either everything is replaced or nothing is.\n\n" +
			"Without --release the operand is a launcher file, a path containing / (./capsulectl-ledger downloaded from its release and checked, or one you built). Install runs its cli-plugin-metadata handshake and installs it under the name it gives.\n\n" +
			"Install never runs through sudo, and refuses a plugin root on a path another user could change. A plugin that declares the capsulectl release it is built for (core_version) must match this capsulectl's release unless --allow-version-mismatch is given. The output lists the checks that ran.",
		RunE: func(c *cobra.Command, args []string) error {
			allow, _ := c.Flags().GetBool("allow-version-mismatch")
			release, _ := c.Flags().GetString("release")
			all, _ := c.Flags().GetBool("all")
			if release == "" && c.Flags().Changed("release") {
				return InputError("--release needs a release tag such as actionstate/v0.44.0")
			}
			if release == "" {
				if all || c.Flags().Changed("signer-repo") || c.Flags().Changed("signer-workflow") {
					return InputError("--all, --signer-repo and --signer-workflow go with --release")
				}
				if len(args) != 1 {
					return InputError("plugin install takes one launcher file path, or NAME... with --release TAG")
				}
			}
			if c.Flags().Changed("signer-repo") != c.Flags().Changed("signer-workflow") {
				return InputError("--signer-repo and --signer-workflow are given together: a repository alone does not say who signs")
			}
			home, err := requireOwnInstall()
			if err != nil {
				return err
			}
			if release != "" {
				req := releaseRequest{tag: release, names: args, all: all, allowMismatch: allow, signer: releaseSigner{releaseSignerRepository, releaseSignerWorkflow}}
				if c.Flags().Changed("signer-repo") {
					req.signer.repository, _ = c.Flags().GetString("signer-repo")
					req.signer.workflow, _ = c.Flags().GetString("signer-workflow")
				}
				heal := healInstallPath(home)
				result, err := installRelease(c.Context(), home, req, ops)
				if err != nil {
					return heal.explain(c, err)
				}
				return heal.explain(c, Output(c, result))
			}
			operand := args[0]
			if !strings.Contains(operand, "/") {
				hint := ""
				if strings.HasPrefix(operand, pluginLauncherPrefix) {
					hint = "; to install that file, give it as ./" + operand
				} else if pluginNameGrammar.MatchString(operand) {
					hint = "; to install capsulectl-" + operand + ", give its launcher file from its release, such as ./capsulectl-" + operand
				}
				return InputError("plugin install takes a launcher file path containing / (such as ./capsulectl-ledger), or a name with --release TAG: a plugin ships from its own release, not capsulectl's" + hint)
			}
			if st, err := os.Stat(operand); err != nil || !st.Mode().IsRegular() {
				return InputError(operand + " is not a readable regular file")
			}
			heal := healInstallPath(home)
			result, err := installOperand(home, operand, allow, ops.syncDir)
			if err != nil {
				return heal.explain(c, err)
			}
			if len(heal.ChmodGoW)+len(heal.Failed) > 0 {
				result.RootHealed = &heal
			}
			return heal.explain(c, Output(c, result))
		},
	}
	cmd.Flags().Bool("allow-version-mismatch", false, "Install a plugin built for another capsulectl release than this one")
	cmd.Flags().String("release", "", "Download and verify the named plugins from this release tag, such as actionstate/v0.44.0")
	cmd.Flags().Bool("all", false, "With --release: every plugin the release has for this machine")
	cmd.Flags().String("signer-repo", "", "With --release and --signer-workflow: accept releases of this repository (OWNER/NAME) instead of "+releaseSignerRepository)
	cmd.Flags().String("signer-workflow", "", "With --signer-repo: the workflow (.github/workflows/FILE.yml) whose attestations to accept instead of "+releaseSignerWorkflow)
	return cmd
}

// installOperand installs operand on the per-user root, after the operand
// checks and install's heal.
func installOperand(home, operand string, allow bool, syncDir func(*os.Root) error) (pluginInstallResult, error) {
	root, r, closeRoot, err := openPluginRoot(home, true)
	if err != nil {
		return pluginInstallResult{}, err
	}
	defer closeRoot()
	var staged string
	defer func() {
		if staged != "" {
			_ = r.Remove(staged)
		}
	}()
	src, err := os.Open(operand)
	if err != nil {
		return pluginInstallResult{}, InputError(operand + " cannot be read")
	}
	defer src.Close()
	if staged, err = stageInRoot(r, "", 0o755, func(w io.Writer) error { _, err := io.Copy(w, src); return err }); err != nil {
		return pluginInstallResult{}, err
	}
	result, err := finishInstall(r, root, staged, allow, syncDir)
	if err == nil || errors.Is(err, errPluginDurability) {
		staged = ""
	}
	return result, err
}

func pluginRemoveCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "remove NAME",
		Short: "Remove a plugin from ~/.local/lib/capsulectl/plugins",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			home, err := requireOwnInstall()
			if err != nil {
				return err
			}
			name := args[0]
			if !pluginNameGrammar.MatchString(name) {
				return InputError(fmt.Sprintf("%q is not a plugin name", name))
			}
			root, r, closeRoot, err := openPluginRoot(home, false)
			if err != nil {
				return err
			}
			defer closeRoot()
			dest := pluginLauncherPrefix + name
			st, err := r.Lstat(dest)
			if errors.Is(err, fs.ErrNotExist) {
				return InputError("no plugin " + name + " in " + root)
			} else if err != nil {
				return err
			}
			if !st.Mode().IsRegular() {
				return InputError(filepath.Join(root, dest) + " is not a regular file; remove it by hand")
			}
			if err := r.Remove(dest); err != nil {
				return err
			}
			out := map[string]any{"removed": filepath.Join(root, dest)}
			if d, err := r.Lstat(dest + ".d"); err == nil && d.IsDir() {
				out["kept"] = filepath.Join(root, dest+".d") + " (presentation modules; remove by hand if no longer needed)"
			}
			before, after := otherRoots(root)
			out["now_selected"] = "none"
			for _, other := range append(before, after...) {
				if state, path := candidateLauncher(other, name); state == "accepted" {
					out["now_selected"] = path
					break
				} else if state == "unsafe" {
					out["now_selected"] = path + " may be selected (not inspected: it sits on a path another user could change)"
					break
				}
			}
			if err := syncRootDir(r); err != nil {
				return Hint(errPluginDurability, fmt.Sprintf("capsulectl-%s was removed, but its directory could not be synced (%v)", name, err))
			}
			return Output(c, out)
		},
	}
}

// isPluginManagement reports whether args run `plugin install` or `plugin
// remove`, which need no dispatch: discovery is skipped for them, so no
// plugin's handshake runs before their own checks.
func isPluginManagement(root *cobra.Command, args []string) bool {
	found, _, err := root.Find(args)
	if err != nil || found == nil || found.Parent() == nil {
		return false
	}
	return found.Parent().Name() == "plugin" && (found.Name() == "install" || found.Name() == "remove")
}

// driftWarning is the stderr line for a plugin whose declared core version
// differs from a release core's, or "".
func driftWarning(info pluginInfo) string {
	if info.coreVersion() == "" || !isReleaseCore() || info.coreVersion() == CLIVersion {
		return ""
	}
	// Only what can be done today: no plugin build for this release may exist.
	advice := "to match, use capsulectl " + info.coreVersion() + " with it"
	if home := os.Getenv("HOME"); home != "" {
		c, _, _, err := canonicalPath(userPluginRoot(home))
		if dir, derr := filepath.EvalSymlinks(filepath.Dir(info.path)); err == nil && derr == nil && dir != c {
			advice += ", or ask the plugin's owner for a build for " + CLIVersion
		}
	}
	return fmt.Sprintf("capsulectl: warning: %s is built for capsulectl %s, this capsulectl is %s; %s", info.path, FirstNonEmpty(info.coreVersion(), "unversioned"), CLIVersion, advice)
}

// leftoverInstalls lists temporary files a killed install left on the
// per-user root; discovery never runs them (no capsulectl- prefix).
func leftoverInstalls() []string {
	home := os.Getenv("HOME")
	if home == "" {
		return nil
	}
	root := userPluginRoot(home)
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), pluginInstallPrefix) {
			out = append(out, filepath.Join(root, e.Name()))
		}
	}
	return out
}

// ShellQuote is s as one shell word, quoted only when it needs it.
func ShellQuote(s string) string { return shellQuote(s) }
