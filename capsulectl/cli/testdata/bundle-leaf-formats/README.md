# Bundles over the two leaf formats

The first two files hold the booking of `examples/two-organizations/booking.json`, published on a `--log store` profile and written by `capsulectl disclose`. The keys were made for these files and are not kept.

- `older-log.json`: capsulectl v0.1.26, a log in the older leaf format. The certificate has no `leaf`.
- `new-log.json`: capsulectl built from capsule-evidence `ab24ec3ba9c920ec66d4bcd33c0cb3f3b88569dd` (#1183), a log in the `mmr-profile-01` format.
- `new-parent-log.json`: the bundle of `pos-parent-leaf-mmr-profile-01` in agent-action-capsule `vectors/bundle/parent-log-witness` at `eef3b145`: a log in the older format whose parent log is in the new one.
