### Changed, breaking (capsulectl): a new log gets the `mmr-profile-01` leaf

`capsulectl cll checkpoint create` now writes the `mmr-profile-01` leaf to a new log. A log that already has a `cll-02` leaf keeps it, and `cll verify --proof` accepts a proof from either.

A bundle from a new log is read by agent-action-capsule Go go/v0.34.1, Python 0.26.0, npm 0.24.0 and Rust 0.23.0 or later; earlier readers refuse it.

Update every program that reads or writes a shared log together: an earlier capsulectl cannot open a new log (MySQL, PostgreSQL), read or write it (JSONL), or checkpoint it (SQLite).

An earlier capsulectl (checked with v0.1.27) on such a log prints only `capsulectl: operation failed; check input, selected profile, permissions and service availability (sensitive details suppressed)`: on a JSONL log from every command that reads or writes it, on a SQLite log from `cll checkpoint create` when there is something new to checkpoint. On SQLite it can still append records (the newer capsulectl signs them at its next checkpoint), and with nothing pending it reports the existing checkpoint.
