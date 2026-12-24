### Fixed (Collector): the release-set check runs again (#1177)

`go/otelcollector` builds against the released `capsule-evidence/go` v0.11.0 and `agent-action-capsule/go` v0.32.0, the versions release set 10 names, in place of a `replace` line that pointed at this checkout. While that line was there, `scripts/check-release-set.sh` exited before comparing anything; the script no longer has that exit.
