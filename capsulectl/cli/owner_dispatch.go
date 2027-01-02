// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/mod/semver"
)

// Commands a plugin extends with flags of its own (capsule-cli#428) cannot be
// parsed by the core when the selected profile's log is a plugin's: the flags
// are the plugin's. They take their raw command line, find the profile it
// selects, and hand the line to the plugin that keeps the profile's log when
// this process cannot serve it. Only then do they parse their flags.

// commandPath is c's path below the root, as forwarded argv starts.
func commandPath(c *cobra.Command) []string {
	var path []string
	for cmd := c; cmd.HasParent(); cmd = cmd.Parent() {
		path = append([]string{cmd.Name()}, path...)
	}
	return path
}

// helpRequested reports a --help or -h before any "--".
func helpRequested(args []string) bool {
	for _, a := range args {
		switch a {
		case "--":
			return false
		case "--help", "-h":
			return true
		}
	}
	return false
}

// rawValue stands in for a flag's value while the selected profile is read from
// a raw command line: it takes anything, so only where each flag's value
// begins and ends matters.
type rawValue struct{ set func(string) }

func (v rawValue) Set(s string) error {
	if v.set != nil {
		v.set(s)
	}
	return nil
}
func (rawValue) String() string { return "" }
func (rawValue) Type() string   { return "raw" }

// rawFlags reads what c's raw command line selects, with c's own flags so
// that a flag's value that looks like --profile=x or --html=x is not taken for
// it: the last --profile value (else the inherited one), and whether --html
// names a file. Flags c does not define (a plugin's) are skipped.
func rawFlags(c *cobra.Command, args []string) (profile string, html, help bool) {
	profile, html, help, _ = readRawFlags(c, args)
	return profile, html, help
}

// readRawFlags also reports depthGiven: the command line has --closure-depth,
// and no flag the core does not define.
func readRawFlags(c *cobra.Command, args []string) (profile string, html, help, depthGiven bool) {
	fs := pflag.NewFlagSet("route", pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.ParseErrorsAllowlist.UnknownFlags = true
	c.InheritedFlags() // merges the persistent flags into c.Flags()
	c.Flags().VisitAll(func(f *pflag.Flag) {
		clone := &pflag.Flag{Name: f.Name, Shorthand: f.Shorthand, NoOptDefVal: f.NoOptDefVal, Value: rawValue{}}
		switch f.Name {
		case "profile":
			clone.Value = rawValue{set: func(s string) { profile = s }}
		case "html":
			clone.Value = rawValue{set: func(s string) { html = s != "" }}
		case "help":
			// The last --help[=VALUE] wins, as pflag's own parse has it.
			clone.Value = rawValue{set: func(s string) { on, err := strconv.ParseBool(s); help = err == nil && on }}
		}
		switch f.Name {
		case "closure-depth":
			// A negative depth asks for the default, which opens what the
			// root cites without having asked: it is no depth.
			clone.Value = rawValue{set: func(s string) { n, err := strconv.Atoi(s); depthGiven = err == nil && n >= 0 }}
		}
		fs.AddFlag(clone)
	})
	_ = fs.Parse(args)
	// Past a flag the core does not define it cannot tell a value from a
	// flag, so it cannot say that a depth was given.
	if depthGiven {
		fs.ParseErrorsAllowlist.UnknownFlags = false
		// ParseAll sets nothing: what the first parse read stands.
		depthGiven = fs.ParseAll(args, func(*pflag.Flag, string) error { return nil }) == nil
	}
	return cmp.Or(profile, inheritedProfile()), html, help, depthGiven
}

// unknownFlags reports whether c's raw command line has a flag c does not
// define.
func unknownFlags(c *cobra.Command, args []string) bool {
	fs := pflag.NewFlagSet("route", pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c.InheritedFlags() // merges the persistent flags into c.Flags()
	c.Flags().VisitAll(func(f *pflag.Flag) {
		fs.AddFlag(&pflag.Flag{Name: f.Name, Shorthand: f.Shorthand, NoOptDefVal: f.NoOptDefVal, Value: rawValue{}})
	})
	var unknown *pflag.NotExistError
	return errors.As(fs.ParseAll(args, func(*pflag.Flag, string) error { return nil }), &unknown)
}

// selectedProfileName is the profile c's raw command line selects.
func selectedProfileName(c *cobra.Command, args []string) string {
	name, _, _ := rawFlags(c, args)
	return name
}

// routeToOwner runs c's raw command line in the plugin that keeps the log of
// the profile it selects, and reports whether it did. A profile that cannot be
// loaded is reported at once, as Selected would. It does not route when no
// profile is selected (the command then says so itself, after parsing), when
// the core keeps the log, or when this process serves the
// owner's logs: it is the owner, or has its backend.
func routeToOwner(c *cobra.Command, args []string) (bool, error) {
	name := selectedProfileName(c, args)
	if name == "" {
		return false, nil
	}
	p, err := LoadProfile(name)
	if err != nil {
		return true, Hint(ErrInput, err.Error())
	}
	owner := p.LogOwner()
	if owner == "" || owner == runningPlugin || backendFor(p) != nil {
		return false, nil
	}
	return true, forwardToPluginAs(c, owner, append(commandPath(c), args...), name)
}

// firstRootOnlyCore is the first capsulectl release whose disclose and
// permalink open the root alone when no depth is given.
const firstRootOnlyCore = "v0.1.36"

// refuseSilentOpening refuses to hand a plain disclose or permalink, given no
// depth, to a plugin built on an earlier core: it would open what the root cites
// and may not say so. A line with a flag the core does not define is the
// plugin's own matter, which it may well answer without opening anything cited:
// it runs, after saying what an older plugin may open.
func refuseSilentOpening(c *cobra.Command, info pluginInfo, args []string) error {
	if c.Name() != "disclose" && c.Name() != "permalink" {
		return nil
	}
	if _, _, _, depthGiven := readRawFlags(c, args); depthGiven {
		return nil
	}
	// The same build as this one, unless neither names a release: two
	// development builds can be of any age.
	built := info.coreVersion()
	if built == CLIVersion && built != devVersion || semver.IsValid(built) && semver.Compare(built, firstRootOnlyCore) >= 0 {
		return nil
	}
	if unknownFlags(c, args) {
		_, err := fmt.Fprintf(c.ErrOrStderr(), "This runs in capsulectl-%s, which is built on an older capsulectl (%s). It may also open records that this one cites. Read the %s before you send it.\n", info.Name, FirstNonEmpty(built, "unversioned"), sentAs(c.Name() == "permalink"))
		return err
	}
	return Hint(ErrConflict, fmt.Sprintf("nothing was written: capsulectl-%s is built on capsulectl %s, which opens the contents of the records this one cites; update the plugin to open this record alone, or give --closure-depth 2 to open them too", info.Name, FirstNonEmpty(built, "(unversioned)")))
}

// ownerRouted makes cmd take its flags only after routeToOwner has declined,
// and then after each later route in routes has too.
func ownerRouted(cmd *cobra.Command, routes ...func(*cobra.Command, []string) (bool, error)) *cobra.Command {
	run, check := cmd.RunE, cmd.Args
	cmd.Args, cmd.DisableFlagParsing = nil, true
	cmd.RunE = func(c *cobra.Command, args []string) error {
		if helpRequested(args) {
			return c.Help()
		}
		if done, err := routeToOwner(c, args); done {
			return err
		}
		for _, route := range routes {
			if done, err := route(c, args); done {
				return err
			}
		}
		// ParseFlags does nothing while DisableFlagParsing is set.
		c.DisableFlagParsing = false
		err := c.ParseFlags(args)
		c.DisableFlagParsing = true
		if err != nil {
			return flagError(c, err)
		}
		if help, _ := c.Flags().GetBool("help"); help {
			return c.Help()
		}
		rest := c.Flags().Args()
		if check != nil {
			if err := check(c, rest); err != nil {
				return err
			}
		}
		return run(c, rest)
	}
	return cmd
}

// BundleExtension adds a plugin's flags and behavior to `bundle`, `disclose`
// and `permalink` in the plugin's own process.
type BundleExtension struct {
	// Flags defines the plugin's flags on the command named by use. It must
	// skip a flag the command already has.
	Flags func(f *pflag.FlagSet, use string)
	// Run runs first, with the flags parsed. When it reports handled, the
	// command is done and returns its error.
	//
	// With disclose's --withhold-payload set, Run is called only when
	// Withholds is true, and the command is refused when a flag this
	// extension added is also set: a handler that never heard of the option
	// would otherwise disclose the payloads the caller asked to leave out.
	Run func(c *cobra.Command, use string) (handled bool, err error)
	// Page builds the self-contained page that `bundle --html` and
	// `disclose --html` write, from the assembled bundle; htmlPath is the file
	// it will be written to, which the page names in its checker line. A
	// process that registers one builds pages itself; any other forwards
	// --html to the presentation plugin (routeToPresentation).
	Page func(bundle map[string]interface{}, htmlPath string) ([]byte, error) //nolint:antislop // exported signature kept, page builders register it
	// Withholds says Run honors disclose's --withhold-payload.
	Withholds bool
}

var bundleExtensions []BundleExtension

// pluginFlagsAnnotation lists, on a bundle command, the flags the registered
// extensions added to it.
const pluginFlagsAnnotation = "capsulectl/plugin-flags"

// ExtendBundle registers ext. A plugin calls it before building its tree.
func ExtendBundle(ext BundleExtension) { bundleExtensions = append(bundleExtensions, ext) }

type graft struct {
	path  []string
	build func() *cobra.Command
}

var grafts []graft

// GraftCommand puts the command build returns under the core command at path
// (such as "cll", "checkpoint"), replacing a child of the same name. A plugin
// calls it before building its tree. build runs once for each tree the
// process builds, since a command keeps the flag values of its last run. A path
// that names no core command is a programming error. Register every graft
// before the first tree is built. Building a tree only reads the registered
// grafts, so trees may be built at once if build is safe to call at once.
func GraftCommand(path []string, build func() *cobra.Command) {
	if len(path) == 0 {
		panic("GraftCommand: a path names the core command to graft under")
	}
	grafts = append(grafts, graft{path: append([]string(nil), path...), build: build})
}

// applyGrafts mounts the registered grafts on root and returns, for each, its
// path and the name of the command build returned. The names belong to this
// tree: the registered grafts are only read, so trees can be built at once.
func applyGrafts(root *cobra.Command) []string {
	var mounted []string
	for _, g := range grafts {
		parent := root
		for _, name := range g.path {
			var next *cobra.Command
			for _, child := range parent.Commands() {
				if child.Name() == name {
					next = child
				}
			}
			if next == nil {
				panic(fmt.Sprintf("GraftCommand: no core command %q on the path %s", name, strings.Join(g.path, " ")))
			}
			parent = next
		}
		built := g.build()
		mounted = append(mounted, strings.Join(g.path, " ")+" "+built.Name())
		replaceCommands(parent, []*cobra.Command{built})
	}
	return mounted
}

// pageBuilder is the page builder this process registered, or nil.
func pageBuilder() func(map[string]interface{}, string) ([]byte, error) { //nolint:antislop // returns BundleExtension.Page's type
	for _, ext := range bundleExtensions {
		if ext.Page != nil {
			return ext.Page
		}
	}
	return nil
}

// presentationPluginName is the plugin that renders pages: the commands that write
// one (`bundle --html`, `disclose --html`) run in it.
const presentationPluginName = "presentation"

// pageLineEnv marks a command line the core forwarded to the presentation
// plugin for a page, so the plugin runs the embedded core command it names;
// without it, `capsulectl presentation <core command>` is not a command. The
// plugin host drops an inherited value before it starts any plugin, so only a
// forward from routeToPresentation sets it, and only `bundle` and `disclose`
// (pageLineCommands) are let through on it.
const pageLineEnv = "CAPSULECTL_PAGE_LINE"

var pageLineCommands = map[string]bool{"bundle": true, "disclose": true}

// routeToPresentation runs a raw `bundle` or `disclose` line that asks for a
// page in the presentation plugin when this process has no page builder, and
// reports whether it did. It runs before the command reads its flags, opens
// anything or puts a disclosure on record, so a missing plugin refuses with
// nothing written. It does not route when no profile is selected (the command
// says so itself) or when the profile's log is a plugin's: such a bundle never
// carries a page (errJSONLPage), so it needs no renderer.
func routeToPresentation(c *cobra.Command, args []string) (bool, error) {
	if pageBuilder() != nil {
		return false, nil
	}
	name, html, help := rawFlags(c, args)
	if !html || name == "" || help {
		return false, nil
	}
	p, err := LoadProfile(name)
	if err != nil {
		return true, Hint(ErrInput, err.Error())
	}
	if p.HasPluginLog() || p.HasOwnedStore() || p.OwnerUndeclared() {
		// The log's owner (or the command's own refusal, with its fix) answers.
		return false, nil
	}
	if runningPlugin == presentationPluginName {
		return true, InputError("capsulectl-presentation was built without a page builder, so it cannot write a page")
	}
	return true, forwardToPluginAs(c, presentationPluginName, append(commandPath(c), args...), name, pageLineEnv+"=1")
}
