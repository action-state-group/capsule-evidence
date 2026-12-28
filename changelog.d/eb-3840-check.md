### Added (capsulectl): a plugin can declare the `check` verb

A plugin's handshake may carry `"verbs": ["check"]` (`PluginMetadata.Verbs`). When one installed plugin does, `capsulectl check` runs that plugin's `check` and the first screen of `--help` shows it; two are refused by name. ([actionstate#3840](https://github.com/action-state-group/actionstate/issues/3840))
