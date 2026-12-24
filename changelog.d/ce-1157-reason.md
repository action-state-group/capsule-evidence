### Changed (capsulectl): a wrong release tag or plugin name is said in plain words

`plugin install --release` now answers `That release does not exist.` or `That release has no such plugin for this device.` instead of `Something went wrong on this device.`, with `requirement` `no_such_release` or `no_such_plugin`. The exit code and `error` are unchanged. ([#1157](https://github.com/action-state-group/capsule-evidence/issues/1157))
