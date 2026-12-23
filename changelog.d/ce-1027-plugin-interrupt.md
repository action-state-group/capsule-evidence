### Fixed (capsulectl): Ctrl-C lets a running plugin finish

An interrupt is now passed on to the plugin, which has 10 seconds to finish before it is killed. A plugin that exits 0 after it is a success, and a command interrupted before its plugin started no longer says the plugin could not be started. ([#1027](https://github.com/action-state-group/capsule-evidence/issues/1027))
