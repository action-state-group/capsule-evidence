### Changed (capsulectl): plugin handshakes are decoded after one warm-up decode

- capsulectl decodes an empty plugin declaration once before it asks the installed plugins at the same time, so `go test -race` no longer reports the first concurrent decode ([#1534](https://github.com/action-state-group/capsule-evidence/issues/1534)). No behaviour changes.
