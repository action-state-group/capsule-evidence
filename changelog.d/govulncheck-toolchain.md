### Fixed: the vulnerability scan uses the toolchain go.mod names

`capsulectl/scripts/govulncheck.sh` now sets `GOTOOLCHAIN` to the `toolchain` line of the module it scans and fails when a different Go runs. Before, a newer Go installed on the machine scanned its own standard library instead of the one a release is built with.
