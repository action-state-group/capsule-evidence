#!/usr/bin/env bash
# check-neutral-deps.sh -- the donatable core depends only on neutral modules
# (capsule-cli#326). Every github.com/action-state-group module in the core
# module's build graph, tests included, must be on the list below. A
# company-OSS module (evidencebook, capsule-engine, ...) or any module not yet
# listed fails, so a new one is added here on purpose, after a boundary check.
set -euo pipefail
cd "$(dirname "$0")/.."

self=$(go list -m) || { echo "::error::go list -m failed; the module path could not be read; go list failed"; exit 1; }
neutral=(
  github.com/action-state-group/agent-action-capsule/go
  "$self"
  github.com/action-state-group/capsule-evidence/go
  github.com/action-state-group/checkpointed-local-log/go
)

# Listed first, and on its own: a failed go list must fail the check, never
# leave it with nothing to compare.
if ! mods=$(go list -deps -test -f '{{with .Module}}{{.Path}}{{end}}' ./...); then
  echo "::error::go list failed; the core's build graph could not be read"
  exit 1
fi
bad=0
while read -r mod; do
  case " ${neutral[*]} " in
    *" $mod "*) ;;
    *) echo "::error::the core's build graph includes $mod, which is not on the neutral list in scripts/check-neutral-deps.sh"; bad=1 ;;
  esac
done < <(printf '%s\n' "$mods" | grep '^github.com/action-state-group/' | sort -u)
# go.mod itself names no company-OSS module, not even in a line the build graph
# above leaves out (a replace, an exclude or a comment).
if grep -n evidencebook go.mod; then
  echo "::error::the core go.mod requires evidencebook"
  bad=1
fi
# The base verbs' package (record, ask, verify, show and the plugin host)
# carries no non-base code and no page runtime: capsule-viewer is the
# presentation plugin's (capsule-cli#719), and every other capsule-cli package
# (the plugins in the capsule-cli repository) builds on cli, never the other
# way round (capsule-cli#837, #838). The bundle check, internal/bundlecore, which
# bundlecheck also gives a library user (capsule-evidence#1382), is part of that
# base: one list holds the dependencies of all three, and of this module it may
# name only them.
if ! cli_deps=$(go list -deps ./cli ./internal/bundlecore ./bundlecheck); then
  echo "::error::go list failed; the cli package's dependencies could not be read"
  exit 1
fi
if printf '%s\n' "$cli_deps" | grep -q '^github.com/action-state-group/capsule-viewer/'; then
  echo "::error::package cli depends on capsule-viewer: the page renderer belongs in presentationplugin"
  bad=1
fi
own=$(printf '%s\n' "$cli_deps" | grep -E "^$self(/|\$)" | grep -vx -e "$self/cli" -e "$self/internal/bundlecore" -e "$self/bundlecheck" || true)
if [[ -n "$own" ]]; then
  printf '%s\n' "$own" | sed 's/^/::error::package cli depends on non-base package /'
  bad=1
fi
exit "$bad"
