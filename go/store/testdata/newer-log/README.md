# What a later version makes over logs in the newer format

This version starts no log in the `mmr-profile-01` leaf format; it reads what a later one made.

- `handover.json` with its `handover-result.json`, and `receive-script.json` with its `receive-after.json`: the vectors of `testdata/shelf` as capsule-evidence `cd91654dc4d2c298e492f25ab4e7db1317d43844` (#1183) writes them over new logs.
- `counterparty-half-newer.json`: from the counterparty's half of a deal page over new logs, made on 2026-12-24 by the actionstate deal plugin's demo built on #1183: the stamp proof, and the book's one record. The keys were made for that run.
- `counterparty-half-older.json`: the same from a deal copy over older logs, actionstate `deal/go/internal/deal/testdata/v1-witnessed/keep.json`.
