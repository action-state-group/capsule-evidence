### Changed (capsulectl): a new plain log stays in the older format

A log that capsulectl keeps itself (`--log cll`, SQLite and MySQL included) starts in the older leaf format (`cll-02`), as in every release so far. Released actionstate plugins and capsulectl v0.1.26 or earlier read files from such a log. A log that already has an `mmr-profile-01` leaf keeps it.

A profile that answers the new requests (`--log store`) writes its log in the new format. capsulectl v0.1.26 or earlier and actionstate v0.45.0 or earlier call such a file invalid. The file is not invalid: update to capsulectl v0.1.27 or actionstate v0.47.0 or later to read it.

`bundle` and `disclose` now say this on stderr when they write such a file, and with `--out` also on stdout, as `reader_notice` in a result object. For a file from an older-format log nothing is printed, as before.
