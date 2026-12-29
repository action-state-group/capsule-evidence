### Changed (capsulectl): plugin handshakes are decoded after one warm-up decode

- Each plugin scan decodes an empty plugin declaration once before it starts the goroutines that ask the installed plugins, for the race-detector report of [#1534](https://github.com/action-state-group/capsule-evidence/issues/1534). No behaviour changes.
