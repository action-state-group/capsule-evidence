### Changed (capsulectl): `verify --profile` reads a `--log store` profile (#1247)

It checks every record, log position and original, as `store verify` does, and says whether the last checkpoint covers them. Before, it refused and pointed to `bundle` and `verify --bundle`.
