### Changed (capsulectl): a wrong release tag or plugin name is said in plain words

`plugin install --release` now says why nothing was installed instead of `Something went wrong on this device.`: `There are no plugins to install under that release tag.` (`requirement` `no_plugins_under_tag`), `That release has no such plugin for this device.` (`no_such_plugin`) or, with `--all`, `That release has no plugins for this device.` (`no_plugins_for_device`). The exit code and `error` are unchanged. ([#1157](https://github.com/action-state-group/capsule-evidence/issues/1157))
