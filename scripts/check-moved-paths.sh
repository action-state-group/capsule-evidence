#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fails when code that moved out of this repository comes back as a second copy:
#   rust/capsule-emit-evidence-request                 now the crate evidence-request in agent-action-capsule
#   rust/capsule-emit-store/src/standard_history.rs    the standard_history/1 derivation, now actionstate's
#                                                      deal/rust (actionstate#1624)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
status=0
for path in rust/capsule-emit-evidence-request rust/capsule-emit-store/src/standard_history.rs; do
  if [ -n "$(git ls-files -- "$path")" ]; then
    echo "$path: this code moved to another repository; depend on it there"
    status=1
  fi
done
exit "$status"
