#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# goose hook: record one tool call event with `capsulectl hook`.
#
#   record.sh PROFILE [capsulectl hook flags...]
#
# goose reads exit status 2 from a PreToolUse hook as "deny this call", and
# capsulectl exits 2 on bad input (an unknown profile, or a version with no
# `hook` command). So every failure here exits 1: a failed hook, which goose
# lets pass unless hooks.json sets "on_failure": "block". hooks.json adds
# `|| exit 1` for the failures before this line, such as this file being gone,
# where some shells exit 2. Nothing is written
# to stdout, where goose looks for a decision.
export CAPSULECTL_JSON=1 # capsulectl prints JSON at a terminal too
umask 077
profile=${1:-}
case $profile in
'' | *[!A-Za-z0-9_-]*)
  echo "record.sh: the first argument must be a capsulectl profile name" >&2
  exit 1
  ;;
esac
shift

here=$(dirname "$0")

# A desktop app starts goose with a short PATH.
PATH="${PATH:-/usr/bin:/bin}:/usr/local/bin:/opt/homebrew/bin:${HOME:-}/.local/bin"
export PATH

# The marker says "an event is being recorded". capsulectl removes it once the
# event is handled. One that stays is a missed event, also when capsulectl is
# missing or was killed, and a later record carries the count.
state="${XDG_STATE_HOME:-${HOME:-}/.local/state}/capsule/hook/$profile"
marker=
if mkdir -p "$state/events" 2>/dev/null; then
  marker=$(mktemp "$state/events/e.XXXXXXXXXX" 2>/dev/null) || marker=
fi

"${CAPSULECTL:-capsulectl}" hook --host-file "$here/host.json" --profile "$profile" --state "$state" \
  --marker "$marker" "$@" >/dev/null && exit 0

if [ -n "$marker" ] && [ -e "$marker" ]; then
  mv "$marker" "$marker.missed"
fi
exit 1
