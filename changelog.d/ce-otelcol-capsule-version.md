### Fixed (otelcollector): `otelcol-capsule --version` names the build

- `otelcol-capsule --version` prints the module version the binary was built from, or `dev-<commit>` for a build from a checkout, instead of always `dev`.
