### Fixed (capsulectl): a plugin that starts slowly on a busy computer is no longer refused

`capsulectl` gave a plugin 3 seconds to answer its start-up check and then refused it, also when nothing was wrong with it. It now waits up to 15 seconds. A plugin that never answers is still stopped. A command that needs it, `plugin install` included, then fails with a message that says that the plugin gave no answer in time, that the computer may be busy and to try again, and with `retryable` true; the message no longer says `signal: killed`. `plugin ls` still succeeds and lists the plugin under `refused` with that reason.

The plugins of one folder are now asked at the same time, in `plugin ls` and when a history card is verified, so several that hang cost one wait. `plugin ls` starts each plugin once, no longer twice. ([#1279](https://github.com/action-state-group/capsule-evidence/issues/1279))
