### Changed (capsulectl): a terminal gets plain lines, a program gets JSON (#1503)

- At a terminal, a command prints its result as a few lines, with the next command where there is one. Captured output (a pipe, `$( )`, a file) is the same JSON, byte for byte, and exit codes are the same. A program that runs commands inside a terminal gets the JSON with `--result-json` or `CAPSULECTL_JSON=1`.
