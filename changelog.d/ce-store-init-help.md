### Changed (capsulectl): `store init --help` names the one profile write

The help said `store init` writes nothing to the profile. With `--record-key ml-dsa-65` the plugin that keeps the log may add the new record key to the profile's `trusted_cose_keys`; the help now says so.
