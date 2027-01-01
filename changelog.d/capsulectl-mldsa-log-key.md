### Added (capsulectl): name an ML-DSA log key for `verify --bundle`

`verify --bundle` had no way to take the public key of an ML-DSA checkpoint, so
every file of the current Python package was INCOMPLETE.
`--trusted-log-key <log_id>=<hex COSE_Key>` names the key for a log, and the
error prints the whole command. A profile's `checkpoint.trusted_keys` also takes
an ML-DSA COSE_Key, for that profile's log. `--trusted-cose-key` stays for record
signers
([#1677](https://github.com/action-state-group/capsule-evidence/issues/1677),
[#1681](https://github.com/action-state-group/capsule-evidence/issues/1681)).
