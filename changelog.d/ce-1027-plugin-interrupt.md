### Fixed (capsulectl): Ctrl-C lets a running plugin finish

An interrupted plugin is no longer killed at once. It gets the interrupt or terminate signal (a terminal's Ctrl-C reaches it directly, and the launcher sends it again only if the plugin still runs 5 seconds later) and has 10 seconds to finish before it is killed. A plugin that then exits 0 with its output passed on is a success, and a command interrupted before its plugin started no longer says the plugin could not be started. ([#1027](https://github.com/action-state-group/capsule-evidence/issues/1027))
