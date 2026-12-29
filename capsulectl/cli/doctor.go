// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// witnessProbeTimeout bounds doctor's witness probe.
var witnessProbeTimeout = 3 * time.Second

// The fields of doctor's report are in the order of their member names, the
// order it has always printed.

type doctorOutput struct {
	BinaryCommit  string         `json:"binary_commit"`
	BinaryVersion string         `json:"binary_version"`
	Plugins       doctorPlugins  `json:"plugins"`
	Profile       doctorProfile  `json:"profile"`
	Witness       *witnessReport `json:"witness"`
}

type doctorPlugins struct {
	Discovered []doctorPlugin `json:"discovered"`
	Doctors    []string       `json:"doctors"`
	Roots      []string       `json:"roots"`
	UserRoot   userRootHeal   `json:"user_root"`
}

type doctorPlugin struct {
	Name      string `json:"name"`
	PluginAPI string `json:"plugin_api"`
	Vendor    string `json:"vendor"`
	Version   string `json:"version"`
}

type doctorProfile struct {
	ConfiguredProfiles *int           `json:"configured_profiles,omitempty"`
	Issue              *string        `json:"issue,omitempty"`
	Present            bool           `json:"present"`
	RulesChecker       *doctorChecker `json:"rules_checker,omitempty"`
	Selected           string         `json:"selected"`
	SigningKey         *doctorKey     `json:"signing_key,omitempty"`
	Type               *string        `json:"type,omitempty"`
	Wording            *doctorWording `json:"wording,omitempty"`
}

type doctorChecker struct {
	DefinitionDigests []string              `json:"definition_digests"`
	MissingRoles      []string              `json:"missing_roles,omitempty"`
	Notice            string                `json:"notice,omitempty"`
	Roles             map[string]doctorRole `json:"roles,omitempty"`
	SHA256            string                `json:"sha256"`
}

type doctorRole struct {
	DefinitionDigests []string `json:"definition_digests"`
	Notice            string   `json:"notice,omitempty"`
	Pack              string   `json:"pack"`
}

type doctorKey struct {
	EnvVar string         `json:"env_var,omitempty"`
	File   *doctorKeyFile `json:"file,omitempty"`
	Note   string         `json:"note,omitempty"`
	Set    *bool          `json:"set,omitempty"`
	Source string         `json:"source"`
}

type doctorKeyFile struct {
	OK     bool   `json:"ok"`
	Path   string `json:"path"`
	Reason string `json:"reason,omitempty"`
}

type doctorWording struct {
	ID     *string `json:"id,omitempty"`
	Issue  string  `json:"issue,omitempty"`
	Notice string  `json:"notice,omitempty"`
	Pinned string  `json:"pinned"`
	SHA256 string  `json:"sha256"`
	Used   string  `json:"used"`
}

type witnessReport struct {
	Checked    bool          `json:"checked"`
	Consent    string        `json:"consent,omitempty"`
	Issue      string        `json:"issue,omitempty"`
	OK         *bool         `json:"ok,omitempty"`
	PublicKey  *witnessKey   `json:"public_key,omitempty"`
	Reachable  *bool         `json:"reachable,omitempty"`
	Reason     string        `json:"reason,omitempty"`
	Request    *probeRequest `json:"request,omitempty"`
	StatusCode int           `json:"status_code,omitempty"`
	TimedOut   bool          `json:"timed_out,omitempty"`
}

type witnessKey struct {
	Issue string `json:"issue,omitempty"`
	OK    bool   `json:"ok"`
}

type probeRequest struct {
	Method string `json:"method"`
	URL    string `json:"url"`
}

// checkpointReachability is a doctor-only best-effort probe: an unauthenticated
// GET of the witness's health endpoint (<endpoint>/health), read-only, with
// no Authorization header attached (doctor never carries a token onto the
// wire, so a captured request never discloses one) and a short timeout so a
// misconfigured or unreachable witness cannot hang the whole report. A
// witness that answers is reachable; only a 2xx answer is ok (a HEAD, or a
// path the service does not serve, can be answered 405 by a witness that is
// up, and that is not a witness that works).
//
// reachable means the witness answered. A probe that got a connection to
// the witness but no answer before its deadline is not reachable and also
// reports timed_out: the witness or the network to it is slow, which is not
// a network-consent problem (traceConnection).
func checkpointReachability(ctx context.Context, endpoint string) *witnessReport {
	ctx, cancel := context.WithTimeout(ctx, witnessProbeTimeout)
	defer cancel()
	ctx, connected := traceConnection(ctx)
	url := strings.TrimRight(endpoint, "/") + "/health"
	reachable := false
	report := &witnessReport{Checked: true, Request: &probeRequest{Method: http.MethodGet, URL: url}, Reachable: &reachable}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return report
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		report.TimedOut = connected.Load() && timedOut(err)
		return report
	}
	defer resp.Body.Close()
	reachable, report.StatusCode = true, resp.StatusCode
	return report
}

// keyFilePermissions reports whether a signing key's --file source is a regular,
// owner-only file, without ever opening it -- doctor confirms the file is
// protected, it never reads (and so never risks printing) the key material.
func keyFilePermissions(path string) *doctorKeyFile {
	info, err := os.Lstat(path)
	if err != nil {
		return &doctorKeyFile{Path: path, Reason: "cannot stat file"}
	}
	if !info.Mode().IsRegular() {
		return &doctorKeyFile{Path: path, Reason: "not a regular file"}
	}
	if info.Mode().Perm()&0o077 != 0 {
		return &doctorKeyFile{Path: path, Reason: "accessible beyond its owner"}
	}
	return &doctorKeyFile{Path: path, OK: true}
}

// signingKeySummary reports where a profile's signing secret comes from and,
// for each source, only what doctor can confirm without ever resolving the
// secret's value: a file's permissions, or whether an environment variable
// name is set -- never the file's bytes or the variable's value.
func signingKeySummary(s Secret) *doctorKey {
	switch {
	case s.File != "":
		return &doctorKey{Source: "file", File: keyFilePermissions(s.File)}
	case s.Env != "":
		_, set := os.LookupEnv(s.Env)
		return &doctorKey{Source: "environment", EnvVar: s.Env, Set: &set}
	case s.Value != "":
		return &doctorKey{Source: "inline_value", Note: "stored directly in the profile file (owner-only permissions already required to load the profile)"}
	default:
		return &doctorKey{Source: "none", Note: "no signing key configured"}
	}
}

func doctorCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Environment sanity: binary version, plugin trust, profile presence, key permissions; never prints a token",
		Args:  NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if install, _ := c.Flags().GetBool("install-check"); install {
				return installCheck(c)
			}
			// Heal first, so the plugins listed are the ones that now load.
			userRoot := doctorUserRoot()
			plugins := discoverPlugins()
			pluginRows := make([]doctorPlugin, 0, len(plugins))
			// A plugin whose metadata declares a doctor subcommand checks
			// what it owns itself; the core names it, never what it checks.
			// Only a plugin this tree dispatches to is listed: one named like
			// a core command, or not a single token, is never registered
			// (addPluginCommands), so its command would not reach it.
			dispatched := map[string]bool{}
			for _, cmd := range c.Root().Commands() {
				if name, ok := cmd.Annotations[pluginAnnotation]; ok {
					dispatched[name] = true
				}
			}
			doctors := []string{}
			for _, p := range plugins {
				pluginRows = append(pluginRows, doctorPlugin{Name: p.Name, Vendor: p.Vendor, Version: p.Version, PluginAPI: p.PluginAPI})
				if dispatched[p.Name] && slices.Contains(p.Subcommands, "doctor") {
					doctors = append(doctors, "capsulectl "+p.Name+" doctor")
				}
			}
			report := doctorOutput{
				BinaryVersion: CLIVersion,
				BinaryCommit:  CLICommit,
				Plugins: doctorPlugins{
					Roots:      trustedPluginRoots(),
					Discovered: pluginRows,
					UserRoot:   userRoot,
					Doctors:    doctors,
				},
			}

			name, _ := c.Flags().GetString("profile")
			checkWitness, _ := c.Flags().GetBool("check-witness")
			profileReport := &report.Profile
			profileReport.Selected = name
			if name == "" {
				dir, e := ProfilesDir()
				count := 0
				if e == nil {
					if entries, e := os.ReadDir(dir); e == nil {
						for _, entry := range entries {
							if entry.Type().IsRegular() && filepath.Ext(entry.Name()) == ".yaml" && profileName.MatchString(strings.TrimSuffix(entry.Name(), ".yaml")) {
								count++
							}
						}
					}
				}
				profileReport.ConfiguredProfiles = &count
				report.Witness = &witnessReport{Reason: "no --profile selected"}
				return Output(c, report)
			}

			p, e := LoadProfile(name)
			if e != nil {
				issue := SafeError(e)
				profileReport.Issue = &issue
				report.Witness = &witnessReport{Reason: "profile did not load"}
				return Output(c, report)
			}
			profileReport.Present = true
			profileReport.Type = &p.Type
			profileReport.SigningKey = signingKeySummary(p.Signing)
			// A pinned rules checker: its executable's digest and every
			// definition digest its ruleset may report.
			if pin := p.RulesChecker; len(pin.Command) > 0 {
				digests := pin.PinnedDigests()
				checker := &doctorChecker{SHA256: pin.SHA256, DefinitionDigests: digests}
				if len(digests) == 0 && len(pin.Roles) == 0 {
					checker.DefinitionDigests = []string{}
					checker.Notice = "no definition digest pinned: whatever ruleset the checker reports is evaluated"
				}
				if len(pin.Roles) > 0 {
					checker.Roles = map[string]doctorRole{}
					for _, role := range RulesRoles {
						rp := pin.ForRole(role)
						entry := doctorRole{Pack: rp.Pack, DefinitionDigests: append([]string{}, rp.PinnedDigests()...)}
						if len(rp.PinnedDigests()) == 0 {
							entry.Notice = "no definition digest pinned: whatever ruleset the checker reports for this role is evaluated"
						}
						checker.Roles[role] = entry
					}
					if len(digests) == 0 {
						checker.DefinitionDigests = []string{}
					}
					checker.MissingRoles = pin.MissingRoles()
				}
				profileReport.RulesChecker = checker
			}
			// The wording pack the profile speaks with, checked against the
			// core's keys and those of the plugin that keeps its log. A pinned
			// pack that cannot be used is an issue: the whole built-in pack
			// speaks instead (narration.go).
			if p.Wording.Path != "" {
				wording := &doctorWording{Pinned: p.Wording.Path, SHA256: p.Wording.SHA256}
				w, problem, notice := profileWording(p)
				wording.Used, wording.Notice = w.Source, notice
				if problem != "" {
					wording.Issue = problem
				} else {
					wording.ID = &w.ID
				}
				profileReport.Wording = wording
			}

			switch {
			case !checkWitness:
				report.Witness = &witnessReport{Reason: "opt-in: pass --check-witness"}
			case p.Checkpoint.Endpoint == "":
				report.Witness = &witnessReport{Reason: "profile has no checkpoint.endpoint configured"}
			default:
				witness := checkpointReachability(c.Context(), witnessHTTPS(p.Checkpoint.Endpoint))
				report.Witness = witness
				reachable := *witness.Reachable
				switch {
				case !reachable && !witness.TimedOut:
					witness.Consent = WitnessConsentText(p.Checkpoint.Endpoint)
				default:
					// Answered, or connected and then slow: the connection
					// was made, so the text says reached, not consent.
					witness.Consent = WitnessConsentReached(p.Checkpoint.Endpoint)
				}
				if issue := witnessKeyIssue(p); issue != "" {
					// Reachable or not, no receipt from this endpoint can be
					// verified: report it as a failure, with the fix.
					witness.OK, witness.PublicKey = new(bool), &witnessKey{Issue: issue}
					if e := Output(c, report); e != nil {
						return e
					}
					return ErrPartial
				}
				// ok needs both a well-formed key and an endpoint that answered
				// the probe with success: any 4xx or 5xx is not ok, and says so.
				witness.PublicKey = &witnessKey{OK: true}
				status := witness.StatusCode
				ok := reachable && status >= 200 && status < 300
				witness.OK = &ok
				switch {
				case witness.TimedOut:
					witness.Issue = fmt.Sprintf("the checkpoint endpoint was reached but did not answer the probe within %s: the witness or the network to it is slow", witnessProbeTimeout)
				case !reachable:
					witness.Issue = "the checkpoint endpoint did not answer the probe: check the URL and the network"
				case !ok:
					witness.Issue = fmt.Sprintf("the checkpoint endpoint answered HTTP %d to %s %s: a witness that works answers it with success; check the URL", status, witness.Request.Method, witness.Request.URL)
				}
			}
			return Output(c, report)
		},
	}
	cmd.Flags().Bool("install-check", false, "Check a fresh install before its first use: the expected release, exactly one skill named like the plugin that keeps the profile's log (or capsulectl-<plugin>), that plugin installed and built for this release, a witness endpoint with its key; one JSON object, exit 3 on any issue")
	cmd.Flags().String("expect-version", "", "With --install-check: the release tag this binary must report")
	cmd.Flags().String("expect-commit", "", "With --install-check: the full commit this binary must report, exactly")
	cmd.Flags().String("evidence-out", "", "With --install-check: also write the body of an evidence note that seals this result (the plugin's `note --kind evidence --input FILE`)")
	cmd.Flags().String("expect-skill-sha256", "", "With --install-check: the sha256 of the release's SKILL.md for that plugin")
	cmd.Flags().String("skills-dir", "", "With --install-check: the directory the agent loads skills from")
	cmd.Flags().Bool("check-witness", false, "Also probe the profile's checkpoint endpoint with an unauthenticated, read-only GET of its /health (opt-in; prints exactly what would leave); ok only on a 2xx answer")
	return cmd
}
