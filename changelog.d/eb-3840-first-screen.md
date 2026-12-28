### Changed (capsulectl): the way from the first screen to a first record (#1471)

- `profile create --interactive` with no `--type` and no `--mysql-*` flag now makes a local directory (`jsonl`) profile and asks for no database. It asks who keeps the log when a log ID is given, and Ctrl-C ends it.
- `profile create --help` describes the command, shows a first record as typed, lists the `--type` values and says what each flag sets; the first screen points to it.
- A failed command at a terminal prints its one line and no JSON error object. A program that reads stdout through a pipe or a file gets the object as before.
