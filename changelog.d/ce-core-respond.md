### Added (capsulectl): a profile whose log the core keeps can answer an evidence request, with no plugin

`profile create --log store` keeps the profile's log as an evidence store (`go/store`). On such a profile the new `capsulectl respond` answers a received request with a signed artifact or refusal and records it for an authenticated requester, `publish --counterparty` names the other party to a record so that they can ask for it, `commitment publish` makes its own history card, and `capsulectl request` records an evidence request and, with `--response`, checks the answer against the responder's keys and prints the verified record. `--log cll` profiles are unchanged; `respond` on one is refused with the command that makes a store profile. ([#1087](https://github.com/action-state-group/capsule-evidence/issues/1087))

The README now has the "Agent skill" section the skill points at (install, keys, profile), the release notes check only the downloaded files (`sha256sum -c --ignore-missing`), and the command reference no longer names a presentation file the release does not ship.

`respond --request-head HEAD --target-uri URI` verifies a signed HTTP request itself (Evidence Request -04) and takes the signing key as the requester.

capsulectl now requires the go module 0.11.0. The card `commitment publish` makes on a `--log store` profile is `history_card/2`, the only derivation a store staples since that release. Left out, `--derivation` is the stapled card's derivation, on a `--staple` card too (it was `history_card/1`).
